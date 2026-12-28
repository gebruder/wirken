//! `wirken backup`: one zip archive holding a consistent copy of each
//! database in the data directory, and the configuration files.
//!
//! The device key is never in it, nor any private key file. A file that
//! is neither database nor configuration is left out and named.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, OpenFlags};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// Directories, relative to the data directory, that hold neither
/// databases nor configuration, and what each holds.
const LEFT_OUT_DIRS: &[(&str, &str)] = &[
    ("operator", "the operator key"),
    ("workspace", "the default workspace"),
    ("workspace-history", "replaced workspace files"),
    ("proxy-run", "proxied programs' home directories"),
    ("skills", "installed skills"),
    ("presets", "installed presets"),
    ("logs", "service logs"),
];

/// Left out without a line: the device key has its own, and the rest
/// lives no longer than a run.
const UNNAMED_DIRS: &[&str] = &["keychain", "sockets", "mcp-scratch", "ram", "sessions"];

/// The operator's Lyrik settings, inputs and walks: every file is
/// configuration, whatever its name.
const CONFIG_TREE: &str = "lyrik/";

const DATABASE_EXTENSIONS: &[&str] = &["db", "sqlite", "sqlite3"];
const CONFIG_EXTENSIONS: &[&str] = &["json", "toml", "pub", "url"];

/// How long a copy waits for a database another process has locked.
const BUSY_WAIT: Duration = Duration::from_secs(30);

#[derive(Debug, PartialEq)]
enum Kind {
    Database,
    Config,
}

#[derive(Default)]
struct Plan {
    /// Relative paths, `/`-separated.
    files: Vec<(String, Kind)>,
    left_out: Vec<String>,
}

fn kind_of(rel: &str) -> Option<Kind> {
    let extension = rel.rsplit('/').next()?.rsplit_once('.')?.1;
    if DATABASE_EXTENSIONS.contains(&extension) {
        return Some(Kind::Database);
    }
    (CONFIG_EXTENSIONS.contains(&extension) || rel.starts_with(CONFIG_TREE)).then_some(Kind::Config)
}

/// Written at every start, or part of a database copied whole.
fn is_transient(rel: &str) -> bool {
    matches!(rel, "webchat.json" | "gateway.lock")
        || ["-wal", "-shm", "-journal", ".tmp"]
            .iter()
            .any(|end| rel.ends_with(end))
}

fn plan(data_dir: &Path) -> Result<Plan> {
    let mut plan = Plan::default();
    walk(data_dir, "", &mut plan)?;
    // The vault last: it then holds the wrapping key of every key
    // database copied before it.
    plan.files
        .sort_by_key(|(rel, _)| (rel == "vault.db", rel.clone()));
    plan.left_out.sort();
    Ok(plan)
}

fn walk(data_dir: &Path, prefix: &str, plan: &mut Plan) -> Result<()> {
    let dir = data_dir.join(prefix);
    for entry in std::fs::read_dir(&dir).with_context(|| format!("read {}", dir.display()))? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            bail!("{} has a name that is not UTF-8", entry.path().display());
        };
        let rel = match prefix {
            "" => name,
            _ => format!("{prefix}/{name}"),
        };
        if entry.file_type()?.is_dir() {
            if let Some((_, what)) = LEFT_OUT_DIRS.iter().find(|(dir, _)| *dir == rel) {
                plan.left_out.push(format!("{rel}/ ({what})"));
            } else if agent_directory(&rel) {
                plan.left_out.push(format!("{rel}/"));
            } else if !UNNAMED_DIRS.contains(&rel.as_str()) {
                walk(data_dir, &rel, plan)?;
            }
            continue;
        }
        // Followed, so a configuration file kept elsewhere and linked
        // here is in the copy.
        let is_file = std::fs::metadata(entry.path()).is_ok_and(|m| m.is_file());
        if is_transient(&rel) {
            continue;
        }
        match kind_of(&rel) {
            Some(kind) if is_file => plan.files.push((rel, kind)),
            _ => plan.left_out.push(rel),
        }
    }
    Ok(())
}

/// `agents/<id>/workspace` and `agents/<id>/skills`.
fn agent_directory(rel: &str) -> bool {
    let mut parts = rel.split('/');
    parts.next() == Some("agents")
        && parts.next().is_some()
        && matches!(parts.next(), Some("workspace" | "skills"))
        && parts.next().is_none()
}

/// Copy a live database to `dest`, in one read: a writer in another
/// process neither changes the copy nor waits for it.
fn snapshot(source: &Path, dest: &Path) -> Result<()> {
    let src = Connection::open_with_flags(source, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    src.busy_timeout(BUSY_WAIT)?;
    let mut dst = Connection::open(dest)?;
    let backup = Backup::new(&src, &mut dst)?;
    let deadline = std::time::Instant::now() + BUSY_WAIT;
    loop {
        match backup.step(-1)? {
            StepResult::Done => return Ok(()),
            _ if std::time::Instant::now() >= deadline => {
                bail!(
                    "locked by another process for {} seconds",
                    BUSY_WAIT.as_secs()
                )
            }
            _ => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// The unfinished archive and the database copy it is reading, removed
/// however the command ends.
struct Scratch(PathBuf);

impl Scratch {
    fn beside(file: &Path) -> Result<Self> {
        let name = file
            .file_name()
            .with_context(|| format!("{} names no file", file.display()))?
            .to_string_lossy();
        let dir = file.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
        let builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        builder
            .create(&dir)
            .with_context(|| format!("create {}", dir.display()))?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn create_private(path: &Path) -> std::io::Result<File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn add(zip: &mut ZipWriter<File>, rel: &str, from: &Path) -> Result<()> {
    let mut source = File::open(from)?;
    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(1))
        .unix_permissions(0o600)
        .large_file(source.metadata()?.len() >= u64::from(u32::MAX));
    zip.start_file(rel, options)?;
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let n = source.read(&mut buffer)?;
        if n == 0 {
            return Ok(());
        }
        zip.write_all(&buffer[..n])?;
    }
}

/// Write the archive at `file`, which must not exist.
fn write(data_dir: &Path, file: &Path) -> Result<Plan> {
    if file.symlink_metadata().is_ok() {
        bail!("{} exists; name a new file", file.display());
    }
    let plan = plan(data_dir)?;
    if plan.files.is_empty() {
        bail!("{} holds nothing to back up", data_dir.display());
    }
    let scratch = Scratch::beside(file)?;
    let unfinished = scratch.0.join("archive");
    let mut zip = ZipWriter::new(create_private(&unfinished)?);
    for (rel, kind) in &plan.files {
        let source = data_dir.join(rel);
        let copied = match kind {
            Kind::Config => add(&mut zip, rel, &source),
            Kind::Database => {
                let copy = scratch.0.join("database");
                snapshot(&source, &copy)
                    .and_then(|()| add(&mut zip, rel, &copy))
                    .and_then(|()| Ok(std::fs::remove_file(&copy)?))
            }
        };
        copied.with_context(|| format!("copy {}", source.display()))?;
    }
    zip.finish()?.sync_all()?;
    // A link, not a rename: it does not replace a file made meanwhile.
    std::fs::hard_link(&unfinished, file)
        .or_else(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => Err(e),
            // A filesystem without links.
            _ => std::fs::rename(&unfinished, file),
        })
        .with_context(|| format!("write {}", file.display()))?;
    Ok(plan)
}

pub fn run(file: &Path) -> Result<()> {
    let data_dir = super::config().data_dir;
    let plan = write(&data_dir, file)?;
    let databases = plan
        .files
        .iter()
        .filter(|(_, kind)| *kind == Kind::Database)
        .count();
    println!(
        "Wrote {}: {databases} databases and {} configuration files.",
        file.display(),
        plan.files.len() - databases
    );
    let kept = if data_dir.join("keychain").is_dir() {
        format!("{}", data_dir.join("keychain").display())
    } else {
        "the OS keychain".to_string()
    };
    println!(
        "The device key is not in it. It stays in {kept}; without it nobody can read the \
         credentials in the copy, you included. Keep a copy of the key somewhere else."
    );
    println!("Sessions, messages and configuration in it are not encrypted.");
    if !plan.left_out.is_empty() {
        println!("Also left out:");
        for path in &plan.left_out {
            println!("  {path}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touch(root: &Path, rel: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, rel).unwrap();
    }

    fn names(plan: &Plan) -> Vec<&str> {
        plan.files.iter().map(|(rel, _)| rel.as_str()).collect()
    }

    #[test]
    fn keys_and_working_files_are_left_out() {
        let dir = tempfile::tempdir().unwrap();
        for rel in [
            "adapters.db",
            "agents/a/identity.key",
            "agents/a/identity.pub",
            "agents/a/mcp.json",
            "agents/a/workspace/notes.json",
            "audit.db",
            "audit.db-wal",
            "audit/audit-signing.key",
            "audit/audit-signing.pub",
            "gateway.lock",
            "keychain/device-key.age",
            "keychain/planted.json",
            "lyrik/targets/00/rubric.md",
            "operator/operator.key",
            "provider.json",
            "signing-key.hex",
            "vault.db",
            "vault.db.pre-binding-1.bak",
            "webchat.json",
            "workspace/package.json",
            "zirkel/aggregator.db",
        ] {
            touch(dir.path(), rel);
        }
        let plan = plan(dir.path()).unwrap();
        assert_eq!(
            names(&plan),
            [
                "adapters.db",
                "agents/a/identity.pub",
                "agents/a/mcp.json",
                "audit.db",
                "audit/audit-signing.pub",
                "lyrik/targets/00/rubric.md",
                "provider.json",
                "zirkel/aggregator.db",
                "vault.db",
            ]
        );
        assert_eq!(
            plan.left_out,
            [
                "agents/a/identity.key",
                "agents/a/workspace/",
                "audit/audit-signing.key",
                "operator/ (the operator key)",
                "signing-key.hex",
                "vault.db.pre-binding-1.bak",
                "workspace/ (the default workspace)",
            ]
        );
    }

    #[test]
    fn a_database_is_copied_whole_while_it_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        // Two tables that agree after every transaction, the rows only
        // in the write-ahead log.
        let live = Connection::open(data.join("audit.db")).unwrap();
        live.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
             CREATE TABLE a(n); CREATE TABLE b(n);",
        )
        .unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut n = 0;
                while n < 10 || !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    live.execute_batch(&format!(
                        "BEGIN; INSERT INTO a VALUES ({n}); INSERT INTO b VALUES ({n}); COMMIT;"
                    ))
                    .unwrap();
                    n += 1;
                }
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        let file = dir.path().join("copy.zip");
        write(&data, &file).unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        writer.join().unwrap();

        let mut zip = zip::ZipArchive::new(File::open(&file).unwrap()).unwrap();
        let copy = dir.path().join("copy.db");
        std::io::copy(
            &mut zip.by_name("audit.db").unwrap(),
            &mut File::create(&copy).unwrap(),
        )
        .unwrap();
        let copy = Connection::open(copy).unwrap();
        let count = |sql: &str| copy.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        assert!(count("SELECT count(*) FROM a") > 0);
        assert_eq!(
            count("SELECT count(*) FROM a"),
            count("SELECT count(*) FROM b")
        );
        assert_eq!(
            copy.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
        // Nothing beside the archive, and the archive is the owner's.
        let beside: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.contains("tmp"))
            .collect();
        assert!(beside.is_empty(), "{beside:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn an_existing_file_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        touch(dir.path(), "data/provider.json");
        touch(dir.path(), "taken.zip");
        let taken = dir.path().join("taken.zip");
        assert!(write(&dir.path().join("data"), &taken).is_err());
        assert_eq!(std::fs::read_to_string(taken).unwrap(), "taken.zip");
    }
}
