//! The content a `write_file` or an `exec` replaced in an agent's
//! workspace, kept so `wirken agents rollback` can put it back.
//!
//! Each content is one object, named by its SHA-256, under
//! `workspace-history/` in the data directory, encrypted with
//! XChaCha20-Poly1305 under a key of its own. That key is kept in
//! `workspace_history_keys.db`, wrapped under the history key the vault
//! holds, as the proxy archive keeps its body keys. Destroying a key
//! removes the object with it and marks the hash, so the same content
//! is not kept readable again.
//!
//! An object is `WKH1`, a 24-byte nonce, then the ciphertext. The hash
//! is bound in as associated data, so an object moved under another
//! name does not open.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use wirken_audit::{HashHex, WorkspaceChange};
use zeroize::Zeroizing;

/// File name of the per-object key store in the data directory.
pub const KEYS_FILE: &str = "workspace_history_keys.db";
/// Directory of the encrypted objects in the data directory.
pub const OBJECTS_DIR: &str = "workspace-history";
/// The vault entry holding the history key.
pub const KEY_ENTRY: &str = "workspace-history-key";
/// Directories a walk leaves out, at any depth.
pub const EXCLUDED: &[&str] = &[".git", "node_modules", "target", ".venv", "__pycache__"];

const MAGIC: &[u8; 4] = b"WKH1";
const NONCE_BYTES: usize = 24;

/// How much one walk of a workspace may take.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Files in the workspace, outside the excluded directories.
    pub files: usize,
    /// Bytes read in one walk. A file whose size and times are as the
    /// last walk saw them is not read again.
    pub bytes: u64,
    /// A file larger than this is watched by its size and times, and
    /// its content is not kept.
    pub file_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            files: 20_000,
            bytes: 512 * 1024 * 1024,
            file_bytes: 64 * 1024 * 1024,
        }
    }
}

/// The state of one object's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// Held, wrapped under the history key.
    Held,
    /// Destroyed by a redaction.
    Destroyed,
    /// Never kept here.
    Absent,
}

/// Why a walk did not finish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalkError {
    /// Over a limit; the reason names it.
    OverLimit(String),
    /// The workspace could not be read.
    Io(String),
}

impl std::fmt::Display for WalkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OverLimit(why) | Self::Io(why) => f.write_str(why),
        }
    }
}

/// What identifies a file's version without reading it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stat {
    len: u64,
    modified: i128,
    changed: i128,
    inode: u64,
}

impl Stat {
    fn of(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Self {
                len: meta.len(),
                modified: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
                changed: i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec()),
                inode: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i128)
                .unwrap_or(0);
            Self {
                len: meta.len(),
                modified,
                changed: 0,
                inode: 0,
            }
        }
    }
}

/// One file as a walk found it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    /// Its content, kept under this hash.
    Kept(String),
    /// Too large to keep, or it could not be kept: known by its stat.
    Unkept(Stat),
}

/// A workspace as one walk found it: every regular file outside the
/// excluded directories, by its path from the root.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    files: BTreeMap<String, Entry>,
}

impl Snapshot {
    /// The hash of `path`'s content, when it was kept.
    pub fn hash_of(&self, path: &str) -> Option<&str> {
        match self.files.get(path) {
            Some(Entry::Kept(sha)) => Some(sha),
            _ => None,
        }
    }
}

/// What changed between two walks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    pub changes: Vec<WorkspaceChange>,
    /// Changed files whose content was not kept.
    pub unobserved: Vec<String>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty() && self.unobserved.is_empty()
    }
}

/// The changes from `before` to `after`, by path.
pub fn diff(before: &Snapshot, after: &Snapshot) -> Diff {
    let paths: BTreeSet<&String> = before.files.keys().chain(after.files.keys()).collect();
    let mut out = Diff::default();
    for path in paths {
        let (b, a) = (before.files.get(path), after.files.get(path));
        if b == a {
            continue;
        }
        let hash = |e: Option<&Entry>| match e {
            Some(Entry::Kept(sha)) => Ok(Some(HashHex(sha.clone()))),
            Some(Entry::Unkept(_)) => Err(()),
            None => Ok(None),
        };
        match (hash(b), hash(a)) {
            (Ok(before), Ok(after)) => out.changes.push(WorkspaceChange {
                path: path.clone(),
                before,
                after,
            }),
            _ => out.unobserved.push(path.clone()),
        }
    }
    out
}

/// SHA-256 of `bytes`, lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn random<const N: usize>() -> [u8; N] {
    use rand::Rng;
    let mut bytes = [0u8; N];
    rand::rng().fill_bytes(&mut bytes);
    bytes
}

fn aad(sha256: &str) -> Vec<u8> {
    format!("wirken-workspace-history/v1\0{sha256}").into_bytes()
}

fn seal(key: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|e| e.to_string())?;
    let nonce = random::<NONCE_BYTES>();
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "encryption failed".to_string())?;
    Ok([nonce.as_slice(), ciphertext.as_slice()].concat())
}

fn open(key: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, String> {
    if sealed.len() < NONCE_BYTES {
        return Err("too short to hold a nonce".into());
    }
    let (nonce, ciphertext) = sealed.split_at(NONCE_BYTES);
    let nonce: [u8; NONCE_BYTES] = nonce.try_into().map_err(|_| "bad nonce".to_string())?;
    XChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| e.to_string())?
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| "it does not decrypt under its key".to_string())
}

#[cfg(unix)]
fn owner_only(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn owner_only(_path: &Path, _mode: u32) {}

/// What one workspace's last walk saw of each file, by path.
type SeenFiles = HashMap<String, (Stat, Entry)>;

/// The kept contents of every workspace in one data directory.
pub struct WorkspaceHistory {
    objects: PathBuf,
    keys: Mutex<Connection>,
    /// `None` on a history opened only to destroy keys.
    master: Option<Zeroizing<Vec<u8>>>,
    /// What the last walk of each workspace saw, so a file whose stat
    /// has not moved is not read again.
    seen: Mutex<HashMap<PathBuf, SeenFiles>>,
}

impl WorkspaceHistory {
    /// Open the history in `data_dir` under the 32-byte `master` key.
    pub fn open(data_dir: &Path, master: Zeroizing<Vec<u8>>) -> Result<Self, String> {
        if master.len() != 32 {
            return Err("the history key is not 32 bytes".into());
        }
        Self::open_with(data_dir, Some(master))
    }

    fn open_with(data_dir: &Path, master: Option<Zeroizing<Vec<u8>>>) -> Result<Self, String> {
        let objects = data_dir.join(OBJECTS_DIR);
        std::fs::create_dir_all(&objects)
            .map_err(|e| format!("create {}: {e}", objects.display()))?;
        owner_only(&objects, 0o700);
        let path = data_dir.join(KEYS_FILE);
        let conn = Connection::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        owner_only(&path, 0o600);
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA secure_delete=ON;
             CREATE TABLE IF NOT EXISTS object_keys (
                 sha256 TEXT PRIMARY KEY,
                 wrapped BLOB,
                 destroyed_at TEXT
             );",
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            objects,
            keys: Mutex::new(conn),
            master,
            seen: Mutex::new(HashMap::new()),
        })
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.keys.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn master(&self) -> Result<&[u8], String> {
        self.master
            .as_deref()
            .map(Vec::as_slice)
            .ok_or_else(|| "this history was opened without its key".to_string())
    }

    fn object_path(&self, sha256: &str) -> Result<PathBuf, String> {
        if !is_sha256_hex(sha256) {
            return Err(format!("{sha256:?} is not a SHA-256 hash"));
        }
        let fan = sha256
            .get(..2)
            .ok_or("a hash shorter than two characters")?;
        Ok(self.objects.join(fan).join(sha256))
    }

    fn state_in(conn: &Connection, sha256: &str) -> Result<(Kept, Option<Vec<u8>>), String> {
        let row: Option<(Option<Vec<u8>>, Option<String>)> = conn
            .query_row(
                "SELECT wrapped, destroyed_at FROM object_keys WHERE sha256 = ?1",
                params![sha256],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        Ok(match row {
            Some((Some(wrapped), None)) => (Kept::Held, Some(wrapped)),
            Some(_) => (Kept::Destroyed, None),
            None => (Kept::Absent, None),
        })
    }

    /// Whether the content with this hash is kept.
    pub fn state(&self, sha256: &str) -> Result<Kept, String> {
        Ok(Self::state_in(&self.conn(), sha256)?.0)
    }

    /// Keep `content`, unless it is kept already or its hash was
    /// redacted. Returns its hash and whether it is kept now.
    pub fn keep(&self, content: &[u8]) -> Result<(String, Kept), String> {
        let sha256 = sha256_hex(content);
        self.master()?;
        let conn = self.conn();
        match Self::state_in(&conn, &sha256)?.0 {
            Kept::Held => return Ok((sha256, Kept::Held)),
            Kept::Destroyed => return Ok((sha256, Kept::Destroyed)),
            Kept::Absent => {}
        }
        let key = Zeroizing::new(random::<32>());
        let bound = aad(&sha256);
        let sealed = seal(key.as_slice(), &bound, content)?;
        let path = self.object_path(&sha256)?;
        let parent = path.parent().expect("an object path has a parent");
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        owner_only(parent, 0o700);
        let tmp = parent.join(format!(".{sha256}.{}", hex(&random::<8>())));
        let object = [MAGIC.as_slice(), sealed.as_slice()].concat();
        std::fs::write(&tmp, &object).map_err(|e| format!("{}: {e}", tmp.display()))?;
        owner_only(&tmp, 0o600);
        std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("{}: {e}", path.display())
        })?;
        let wrapped = seal(self.master()?, &bound, key.as_slice())?;
        conn.execute(
            "INSERT INTO object_keys (sha256, wrapped) VALUES (?1, ?2)",
            params![sha256, wrapped],
        )
        .map_err(|e| e.to_string())?;
        Ok((sha256, Kept::Held))
    }

    /// The content with this hash, or `None` when it is not kept.
    pub fn read(&self, sha256: &str) -> Result<Option<Vec<u8>>, String> {
        let (state, wrapped) = Self::state_in(&self.conn(), sha256)?;
        let Some(wrapped) = wrapped.filter(|_| state == Kept::Held) else {
            return Ok(None);
        };
        let bound = aad(sha256);
        let key = Zeroizing::new(
            open(self.master()?, &bound, &wrapped)
                .map_err(|e| format!("the key of {sha256} does not unwrap: {e}"))?,
        );
        let path = self.object_path(sha256)?;
        let object = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let sealed = object
            .strip_prefix(MAGIC.as_slice())
            .ok_or_else(|| format!("{} is not a kept object", path.display()))?;
        let content =
            open(key.as_slice(), &bound, sealed).map_err(|e| format!("{}: {e}", path.display()))?;
        if sha256_hex(&content) != sha256 {
            return Err(format!("{} does not hash to its name", path.display()));
        }
        Ok(Some(content))
    }

    /// Destroy the key of the content with this hash and remove its
    /// object. A hash with no key is marked too, so the same content is
    /// not kept readable later. Returns whether a held key was
    /// destroyed.
    pub fn destroy(&self, sha256: &str) -> Result<bool, String> {
        use wirken_time::TimestampExt as _;
        let path = self.object_path(sha256)?;
        let now = wirken_time::Timestamp::now().to_rfc3339();
        let conn = self.conn();
        let destroyed = conn
            .execute(
                "UPDATE object_keys SET wrapped = NULL, destroyed_at = ?1
                 WHERE sha256 = ?2 AND wrapped IS NOT NULL",
                params![now, sha256],
            )
            .map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR IGNORE INTO object_keys (sha256, wrapped, destroyed_at)
             VALUES (?1, NULL, ?2)",
            params![sha256, now],
        )
        .map_err(|e| e.to_string())?;
        // The freed pages are overwritten (secure_delete), and the
        // write-ahead log is folded back so no copy of the key waits in
        // it.
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        drop(conn);
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
        Ok(destroyed > 0)
    }

    /// Walk `workspace`, keeping the content of every file not kept
    /// already.
    pub fn snapshot(&self, workspace: &Path, limits: &Limits) -> Result<Snapshot, WalkError> {
        let mut snapshot = Snapshot::default();
        let mut read = 0u64;
        let mut dirs = vec![(workspace.to_path_buf(), String::new())];
        while let Some((dir, prefix)) = dirs.pop() {
            let entries = std::fs::read_dir(&dir)
                .map_err(|e| WalkError::Io(format!("{}: {e}", dir.display())))?;
            for entry in entries {
                let entry = entry.map_err(|e| WalkError::Io(format!("{}: {e}", dir.display())))?;
                // A name that is not UTF-8 cannot be named on a row.
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                let rel = if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}/{name}")
                };
                let kind = entry
                    .file_type()
                    .map_err(|e| WalkError::Io(format!("{rel}: {e}")))?;
                if kind.is_dir() {
                    if !EXCLUDED.contains(&name.as_str()) {
                        dirs.push((entry.path(), rel));
                    }
                    continue;
                }
                // Links are not followed and not kept.
                if !kind.is_file() {
                    continue;
                }
                if snapshot.files.len() >= limits.files {
                    return Err(WalkError::OverLimit(format!(
                        "the workspace holds more than {} files",
                        limits.files
                    )));
                }
                let meta = entry
                    .metadata()
                    .map_err(|e| WalkError::Io(format!("{rel}: {e}")))?;
                let stat = Stat::of(&meta);
                let seen = self
                    .seen
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(workspace)
                    .and_then(|files| files.get(&rel))
                    .filter(|(was, _)| *was == stat)
                    .map(|(_, entry)| entry.clone());
                let found = match seen {
                    Some(entry) => entry,
                    None if stat.len > limits.file_bytes => Entry::Unkept(stat),
                    None => {
                        read += stat.len;
                        if read > limits.bytes {
                            return Err(WalkError::OverLimit(format!(
                                "the workspace changed by more than {} bytes since it was last read",
                                limits.bytes
                            )));
                        }
                        match std::fs::read(entry.path()) {
                            Ok(content) => match self.keep(&content) {
                                Ok((sha256, _)) => Entry::Kept(sha256),
                                Err(e) => {
                                    tracing::warn!(path = %rel, "workspace history: {e}");
                                    Entry::Unkept(stat)
                                }
                            },
                            Err(e) => return Err(WalkError::Io(format!("{rel}: {e}"))),
                        }
                    }
                };
                self.seen
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .entry(workspace.to_path_buf())
                    .or_default()
                    .insert(rel.clone(), (stat, found.clone()));
                snapshot.files.insert(rel, found);
            }
        }
        Ok(snapshot)
    }
}

/// Destroy the keys of the content with these hashes in `data_dir`'s
/// history and remove their objects, as [`WorkspaceHistory::destroy`]
/// does. Needs no history key: a redaction runs without one. Returns
/// how many held keys were destroyed.
pub fn destroy_in(data_dir: &Path, hashes: &[String]) -> Result<usize, String> {
    let history = WorkspaceHistory::open_with(data_dir, None)?;
    let mut destroyed = 0;
    for sha256 in hashes {
        if history.destroy(sha256)? {
            destroyed += 1;
        }
    }
    Ok(destroyed)
}

/// Remove what `data_dir`'s history keeps under these hashes, key and
/// object, leaving no mark: the rows that named them were pruned, and
/// the same content may be kept again later. Returns how many were
/// held.
pub fn forget_in(data_dir: &Path, hashes: &[String]) -> Result<usize, String> {
    let history = WorkspaceHistory::open_with(data_dir, None)?;
    let mut forgotten = 0;
    for sha256 in hashes {
        let path = history.object_path(sha256)?;
        let conn = history.conn();
        forgotten += conn
            .execute(
                "DELETE FROM object_keys WHERE sha256 = ?1 AND wrapped IS NOT NULL",
                params![sha256],
            )
            .map_err(|e| e.to_string())?;
        drop(conn);
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    let _ = history
        .conn()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    Ok(forgotten)
}

/// `path` as a row names it: its parts from the workspace root, joined
/// by `/`. `None` for a path that leaves the root or names nothing.
pub fn row_path(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in Path::new(path).components() {
        match part {
            std::path::Component::Normal(p) => parts.push(p.to_str()?),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop()?;
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return None,
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// What a rollback did, or with `dry_run` would do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Restore {
    /// Each file put back: `before` what was there, `after` what was
    /// written, `None` for a file removed.
    pub restored: Vec<WorkspaceChange>,
    /// Files changed since the call that wrote them, left as they are.
    pub conflicts: BTreeSet<String>,
    /// Files whose earlier content is not kept: redacted, never kept,
    /// or named by a row that does not name a workspace file.
    pub unavailable: BTreeSet<String>,
    /// Changes already undone: the file is as it was before the call.
    pub already: usize,
}

/// A file as it is now.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Now {
    Absent,
    File(String),
    /// A directory, a link or anything else that is not a file.
    Other,
}

impl Now {
    fn hash(&self) -> Option<&str> {
        match self {
            Self::File(sha) => Some(sha),
            _ => None,
        }
    }

    fn is(&self, recorded: &Option<HashHex>) -> bool {
        match (self, recorded) {
            (Self::Absent, None) => true,
            (Self::File(now), Some(was)) => *now == was.0,
            _ => false,
        }
    }
}

/// Undo `changes`, newest first, in `workspace`. Each file named is
/// put back to what the oldest of its changes replaced, but only when
/// it is now what one of its changes left: anything else is a conflict
/// and is left, unless `force`. A file is removed only when its oldest
/// change recorded that there was none before it and it is now what a
/// change left, `force` or not. Paths no change names are never
/// touched. With `dry_run` nothing is written.
pub fn restore(
    workspace: &Path,
    history: &WorkspaceHistory,
    changes: &[WorkspaceChange],
    force: bool,
    dry_run: bool,
) -> Result<Restore, String> {
    use cap_std::ambient_authority;
    let dir = cap_std::fs::Dir::open_ambient_dir(workspace, ambient_authority())
        .map_err(|e| format!("{}: {e}", workspace.display()))?;
    let mut out = Restore::default();
    // Each path's changes, newest first, paths in the order first met.
    let mut order: Vec<&str> = Vec::new();
    let mut by_path: HashMap<&str, Vec<&WorkspaceChange>> = HashMap::new();
    for change in changes {
        let path = change.path.as_str();
        // A redacted row, or one naming something outside the files a
        // walk records.
        if row_path(path).as_deref() != Some(path)
            || path.split('/').any(|part| EXCLUDED.contains(&part))
        {
            out.unavailable.insert(path.to_string());
            continue;
        }
        by_path
            .entry(path)
            .or_insert_with(|| {
                order.push(path);
                Vec::new()
            })
            .push(change);
    }
    for path in order {
        let path_changes = &by_path[path];
        let target = &path_changes
            .last()
            .expect("a path is listed with its changes")
            .before;
        let current = match dir.symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Now::Absent,
            Err(e) => return Err(format!("{path}: {e}")),
            Ok(meta) if meta.is_file() => Now::File(sha256_hex(
                &dir.read(path).map_err(|e| format!("{path}: {e}"))?,
            )),
            Ok(_) => Now::Other,
        };
        if current.is(target) {
            out.already += 1;
            continue;
        }
        let left_by_a_change = path_changes.iter().any(|c| current.is(&c.after));
        let removes = target.is_none();
        if current == Now::Other || (!left_by_a_change && (!force || removes)) {
            out.conflicts.insert(path.to_string());
            continue;
        }
        match target {
            None => {
                if !dry_run {
                    dir.remove_file(path).map_err(|e| format!("{path}: {e}"))?;
                }
            }
            Some(before) => {
                let Some(content) = history.read(&before.0)? else {
                    out.unavailable.insert(path.to_string());
                    continue;
                };
                if !dry_run {
                    write_replacing(&dir, path, &content)?;
                }
            }
        }
        out.restored.push(WorkspaceChange {
            path: path.to_string(),
            before: current.hash().map(|h| HashHex(h.to_string())),
            after: target.clone(),
        });
    }
    Ok(out)
}

/// Write `content` at `path` through a file beside it, renamed over it,
/// so a reader never sees half of it and a link at `path` is replaced
/// rather than followed.
fn write_replacing(dir: &cap_std::fs::Dir, path: &str, content: &[u8]) -> Result<(), String> {
    let at = Path::new(path);
    let parent = at.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        dir.create_dir_all(parent)
            .map_err(|e| format!("{path}: {e}"))?;
    }
    let name = at
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{path} names no file"))?;
    let tmp_name = format!(".{name}.rollback-{}", hex(&random::<6>()));
    let tmp = match parent {
        Some(parent) => parent.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };
    dir.write(&tmp, content)
        .map_err(|e| format!("{path}: {e}"))?;
    dir.rename(&tmp, dir, path).map_err(|e| {
        let _ = dir.remove_file(&tmp);
        format!("{path}: {e}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn history(dir: &Path) -> WorkspaceHistory {
        WorkspaceHistory::open(dir, Zeroizing::new(vec![7u8; 32])).unwrap()
    }

    /// Kept content reads back as it was, and the object on disk holds
    /// none of it.
    #[test]
    fn kept_content_is_encrypted_and_reads_back() {
        let tmp = tempfile::tempdir().unwrap();
        let h = history(tmp.path());
        let (sha, kept) = h.keep(b"the old line").unwrap();
        assert_eq!(kept, Kept::Held);
        assert_eq!(h.read(&sha).unwrap().as_deref(), Some(&b"the old line"[..]));
        let object = std::fs::read(h.object_path(&sha).unwrap()).unwrap();
        assert!(object.starts_with(MAGIC));
        assert!(!object.windows(12).any(|w| w == b"the old line"));
    }

    /// Destroying a key removes its object and the content cannot be
    /// read, or kept again under the same hash.
    #[test]
    fn a_destroyed_key_leaves_nothing_readable() {
        let tmp = tempfile::tempdir().unwrap();
        let h = history(tmp.path());
        let (sha, _) = h.keep(b"secret draft").unwrap();
        assert!(h.destroy(&sha).unwrap());
        assert_eq!(h.state(&sha).unwrap(), Kept::Destroyed);
        assert_eq!(h.read(&sha).unwrap(), None);
        assert!(!h.object_path(&sha).unwrap().exists());
        assert_eq!(h.keep(b"secret draft").unwrap().1, Kept::Destroyed);
        assert!(!h.object_path(&sha).unwrap().exists());
    }

    /// A name off a row that is not a hash never becomes a path.
    #[test]
    fn a_name_that_is_not_a_hash_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let h = history(tmp.path());
        assert_eq!(h.read("../../vault.db").unwrap(), None);
        assert!(h.destroy("../../vault.db").is_err());
    }

    /// Two walks around a change name what changed, what was made and
    /// what was removed, with the content each replaced kept.
    #[test]
    fn a_walk_names_each_change_and_keeps_what_it_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::write(ws.join("src/a.txt"), "a1").unwrap();
        std::fs::write(ws.join("gone.txt"), "bye").unwrap();
        std::fs::write(ws.join(".git/HEAD"), "ref").unwrap();
        let h = history(&data);
        let limits = Limits::default();
        let before = h.snapshot(&ws, &limits).unwrap();
        assert!(before.hash_of(".git/HEAD").is_none());

        std::fs::write(ws.join("src/a.txt"), "a2, longer").unwrap();
        std::fs::remove_file(ws.join("gone.txt")).unwrap();
        std::fs::write(ws.join("new.txt"), "hi").unwrap();
        std::fs::write(ws.join(".git/HEAD"), "moved").unwrap();
        let after = h.snapshot(&ws, &limits).unwrap();

        let d = diff(&before, &after);
        let h2 = |s: &str| Some(HashHex(sha256_hex(s.as_bytes())));
        assert_eq!(
            d.changes,
            [
                WorkspaceChange {
                    path: "gone.txt".into(),
                    before: h2("bye"),
                    after: None
                },
                WorkspaceChange {
                    path: "new.txt".into(),
                    before: None,
                    after: h2("hi")
                },
                WorkspaceChange {
                    path: "src/a.txt".into(),
                    before: h2("a1"),
                    after: h2("a2, longer")
                },
            ]
        );
        assert!(d.unobserved.is_empty());
        assert_eq!(h.read(&sha256_hex(b"bye")).unwrap().unwrap(), b"bye");
        assert_eq!(h.read(&sha256_hex(b"a1")).unwrap().unwrap(), b"a1");
    }

    /// A file over the size kept is reported as changed and unobserved,
    /// and a walk over the file limit stops.
    #[test]
    fn a_large_file_is_unobserved_and_a_large_tree_is_over_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("big.bin"), vec![1u8; 64]).unwrap();
        let h = history(&tmp.path().join("data"));
        let limits = Limits {
            files: 2,
            bytes: 1 << 20,
            file_bytes: 16,
        };
        let before = h.snapshot(&ws, &limits).unwrap();
        std::fs::write(ws.join("big.bin"), vec![2u8; 65]).unwrap();
        let after = h.snapshot(&ws, &limits).unwrap();
        let d = diff(&before, &after);
        assert!(d.changes.is_empty());
        assert_eq!(d.unobserved, ["big.bin"]);

        for n in 0..3 {
            std::fs::write(ws.join(format!("f{n}")), "x").unwrap();
        }
        assert!(matches!(
            h.snapshot(&ws, &limits),
            Err(WalkError::OverLimit(_))
        ));
    }

    fn change(path: &str, before: Option<&str>, after: Option<&str>) -> WorkspaceChange {
        let h = |s: &str| HashHex(sha256_hex(s.as_bytes()));
        WorkspaceChange {
            path: path.into(),
            before: before.map(h),
            after: after.map(h),
        }
    }

    /// A file put back to what each change replaced, newest change
    /// first; a file a change made is removed; a file changed since is
    /// left and named; a file no change names is not touched.
    #[test]
    fn a_rollback_puts_back_what_was_replaced_and_leaves_conflicts() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(ws.join("d")).unwrap();
        let h = history(&tmp.path().join("data"));
        for kept in ["v1", "v2", "orig"] {
            h.keep(kept.as_bytes()).unwrap();
        }
        std::fs::write(ws.join("a.txt"), "v3").unwrap();
        std::fs::write(ws.join("made.txt"), "new").unwrap();
        std::fs::write(ws.join("d/edited.txt"), "the operator's").unwrap();
        std::fs::write(ws.join("untouched.txt"), "mine").unwrap();
        // Newest first.
        let changes = [
            change("made.txt", None, Some("new")),
            change("a.txt", Some("v2"), Some("v3")),
            change("d/edited.txt", Some("orig"), Some("agent")),
            change("a.txt", Some("v1"), Some("v2")),
        ];

        let dry = restore(&ws, &h, &changes, false, true).unwrap();
        assert_eq!(std::fs::read_to_string(ws.join("a.txt")).unwrap(), "v3");
        assert!(ws.join("made.txt").exists());

        let done = restore(&ws, &h, &changes, false, false).unwrap();
        assert_eq!(done, dry);
        assert_eq!(std::fs::read_to_string(ws.join("a.txt")).unwrap(), "v1");
        assert!(!ws.join("made.txt").exists());
        assert_eq!(
            std::fs::read_to_string(ws.join("d/edited.txt")).unwrap(),
            "the operator's"
        );
        assert_eq!(
            std::fs::read_to_string(ws.join("untouched.txt")).unwrap(),
            "mine"
        );
        assert_eq!(done.conflicts, BTreeSet::from(["d/edited.txt".to_string()]));
        assert_eq!(done.restored.len(), 2);
        // No temporary file is left behind.
        let left: Vec<_> = std::fs::read_dir(&ws)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().into_string().unwrap())
            .collect();
        assert!(left.iter().all(|n| !n.contains("rollback")), "{left:?}");

        // Run again: nothing left to undo, and the conflict stands.
        let again = restore(&ws, &h, &changes, false, false).unwrap();
        assert!(again.restored.is_empty());
        assert_eq!(again.already, 2);
        assert_eq!(again.conflicts, done.conflicts);
    }

    /// `force` overwrites a conflict. Content a redaction destroyed is
    /// unavailable, and a row naming a path outside the files a walk
    /// records touches nothing.
    #[test]
    fn force_overwrites_and_destroyed_content_is_unavailable() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let h = history(&tmp.path().join("data"));
        let (orig, _) = h.keep(b"orig").unwrap();
        let (gone, _) = h.keep(b"gone").unwrap();
        h.destroy(&gone).unwrap();
        std::fs::write(ws.join("x.txt"), "changed since").unwrap();
        std::fs::write(ws.join("y.txt"), "after").unwrap();
        std::fs::write(ws.join("made.txt"), "edited since").unwrap();
        let changes = [
            change("made.txt", None, Some("made")),
            change("x.txt", Some("orig"), Some("agent")),
            change("y.txt", Some("gone"), Some("after")),
            change("../outside.txt", Some("orig"), None),
            change(".git/config", Some("orig"), None),
        ];
        let done = restore(&ws, &h, &changes, true, false).unwrap();
        assert_eq!(std::fs::read_to_string(ws.join("x.txt")).unwrap(), "orig");
        assert_eq!(std::fs::read_to_string(ws.join("y.txt")).unwrap(), "after");
        assert!(!tmp.path().join("outside.txt").exists());
        // A file a change made and that changed since is not removed.
        assert_eq!(
            std::fs::read_to_string(ws.join("made.txt")).unwrap(),
            "edited since"
        );
        assert_eq!(done.conflicts, BTreeSet::from(["made.txt".to_string()]));
        assert_eq!(
            done.unavailable,
            BTreeSet::from([
                ".git/config".to_string(),
                "../outside.txt".to_string(),
                "y.txt".to_string()
            ])
        );
        let _ = orig;
    }

    /// Forgetting removes the key and the object and leaves no mark: the
    /// same content can be kept again. A redacted hash stays redacted.
    #[test]
    fn forgotten_content_can_be_kept_again() {
        let tmp = tempfile::tempdir().unwrap();
        let h = history(tmp.path());
        let (sha, _) = h.keep(b"pruned").unwrap();
        let (gone, _) = h.keep(b"redacted").unwrap();
        h.destroy(&gone).unwrap();
        assert_eq!(
            forget_in(tmp.path(), &[sha.clone(), gone.clone()]).unwrap(),
            1
        );
        assert_eq!(h.state(&sha).unwrap(), Kept::Absent);
        assert!(!h.object_path(&sha).unwrap().exists());
        assert_eq!(h.state(&gone).unwrap(), Kept::Destroyed);
        assert_eq!(h.keep(b"pruned").unwrap().1, Kept::Held);
    }

    #[test]
    fn a_row_path_stays_inside_the_root() {
        assert_eq!(row_path("./a/../b/c.txt").as_deref(), Some("b/c.txt"));
        assert_eq!(row_path("../x"), None);
        assert_eq!(row_path("/etc/passwd"), None);
        assert_eq!(row_path("."), None);
    }
}
