//! What the gateway confines an adapter and the MCP proxy to, applied
//! between fork and exec. A Landlock ruleset covers only the thread
//! that installs it, and both processes start threads at once, so the
//! gateway installs it in the child before the program runs; every
//! thread and process the child starts inherits it.
//!
//! An adapter reads and executes the system's directories and its own
//! program, and writes only what its channel keeps: Matrix its state
//! directory. It reaches the gateway and signal-cli over Unix sockets,
//! which Landlock does not hold at the rights it handles here. No vault,
//! no key file, no data directory, no home.
//!
//! The MCP proxy reads and executes the system's directories, its own
//! program and the sidecar's, and, for each MCP server run with the
//! sandbox off, the tree it is installed in; it reads and writes the
//! data directory, the temporary directory and the memory-backed
//! directory it keeps secret files in. Nothing else of the home
//! directory.
//! From all of it the vault and the key files are left out: `vault.db`
//! and its siblings, `keychain/`, `operator/`, the audit signing key,
//! the skill signing key, and each agent's `identity.key`.
//!
//! It also reaches each path an `mcp.json` grants a server run with
//! the sandbox off, read-only or read and write as granted.
//!
//! The rules are fixed when the child starts. A file the child is
//! granted by its own entry, as the data directory's are, is not
//! replaced by one created later under the same name.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use wirken_sandbox::confine::{Prepared, Rules, beneath_except, resolver_files, system};

use wirken_mcp_proxy::host_paths::key_files;

/// `path`, canonical where it exists.
fn canonical(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

/// The certificate file and directory a TLS client is pointed at, when
/// the environment names them.
fn certificate_paths() -> Vec<PathBuf> {
    ["SSL_CERT_FILE", "SSL_CERT_DIR"]
        .iter()
        .filter_map(std::env::var_os)
        .filter(|v| !v.is_empty())
        .map(|v| canonical(Path::new(&v)))
        .collect()
}

/// Each of `roots`, canonical, less what `excluded` names beneath it.
fn granted(roots: Vec<PathBuf>, excluded: &[PathBuf]) -> Vec<PathBuf> {
    roots
        .iter()
        .flat_map(|root| beneath_except(&canonical(root), excluded))
        .collect()
}

/// What every confined child reads and executes: the system, the files
/// a name lookup reads, the certificates and its own program.
fn base(exe: &Path) -> Vec<PathBuf> {
    let mut read_exec = system();
    read_exec.extend(resolver_files());
    read_exec.extend(certificate_paths());
    read_exec.push(exe.to_path_buf());
    read_exec
}

/// What adapter `adapter_id` may reach.
pub(crate) fn adapter_rules(adapter_id: &str, data_dir: &Path, exe: &Path) -> Rules {
    let data_dir = canonical(data_dir);
    let mut excluded = key_files(&data_dir);
    excluded.push(data_dir.clone());
    let mut read_write = granted(vec![PathBuf::from("/dev/null")], &excluded);
    if adapter_id == "matrix" {
        let state = data_dir.join("matrix-state");
        let _ = std::fs::create_dir_all(&state);
        read_write.push(canonical(&state));
    }
    Rules {
        read_exec: granted(base(exe), &excluded),
        read_write,
        network: wirken_sandbox::confine::Network::Host,
    }
}

/// The scratch directory MCP servers run with the sandbox off write
/// under; made before the proxy starts, so its rules cover it.
pub(crate) fn mcp_scratch(data_dir: &Path) -> PathBuf {
    data_dir.join("mcp-scratch")
}

/// What the MCP proxy may reach.
pub(crate) fn mcp_proxy_rules(data_dir: &Path, exe: &Path) -> Rules {
    let _ = std::fs::create_dir_all(mcp_scratch(data_dir));
    let data_dir = canonical(data_dir);
    let keys = key_files(&data_dir);
    let mut read_exec = base(exe);
    read_exec.extend(wirken_mcp_proxy::container::sidecar_binary(&data_dir));
    let mut read_write = vec![
        data_dir.clone(),
        PathBuf::from("/dev/null"),
        std::env::temp_dir(),
        PathBuf::from("/dev/shm"),
    ];
    if let Some(run) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        read_write.push(PathBuf::from(run));
    }
    // What servers run with the sandbox off read and write, which
    // reach no further than the proxy that starts them: each one's
    // install tree, found as the proxy finds it, and the paths its
    // entry grants. A grant the proxy refuses at load is left out here
    // too.
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from);
    let path_var = std::env::var("PATH").ok();
    for server in wirken_mcp_proxy::host_paths::off_servers(&data_dir) {
        read_exec.extend(wirken_mcp_proxy::host_paths::install_tree(
            &server.command,
            server.path_var.as_deref().or(path_var.as_deref()),
            home.as_deref(),
            &data_dir,
        ));
        for off in server.paths {
            if let Ok(path) = wirken_mcp_proxy::host_paths::check_grant(&off.path, &data_dir) {
                if off.writable {
                    read_write.push(path);
                } else {
                    read_exec.push(path);
                }
            }
        }
    }
    Rules {
        read_exec: granted(read_exec, &keys),
        read_write: granted(read_write, &keys),
        network: wirken_sandbox::confine::Network::Host,
    }
}

/// Have `cmd`'s child confined to `rules` before its program runs. The
/// Landlock ABI in use when it is, or why it cannot be.
pub(crate) fn confine(cmd: &mut tokio::process::Command, rules: &Rules) -> Result<i32, String> {
    let prepared = Arc::new(Prepared::new(rules, None, false, None)?);
    // SAFETY: Prepared::apply makes system calls only and is written for
    // the window between fork and exec.
    unsafe {
        cmd.pre_exec(move || prepared.apply());
    }
    Ok(wirken_sandbox::confine::abi())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data_dir() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        for dir in ["keychain", "operator", "audit", "agents/a", "sockets"] {
            std::fs::create_dir_all(d.join(dir)).unwrap();
        }
        for (file, body) in [
            ("vault.db", "vault"),
            ("vault.db-wal", "wal"),
            ("keychain/device-key.age", "device"),
            ("operator/operator.key", "operator"),
            ("audit/audit-signing.key", "audit"),
            ("audit/audit-signing.pub", "pub"),
            ("agents/a/identity.key", "agent"),
            ("agents/a/identity.pub", "pub"),
            ("signing-key.hex", "skill"),
            ("audit.db", "rows"),
            ("permissions.db", "perms"),
        ] {
            std::fs::write(d.join(file), body).unwrap();
        }
        tmp
    }

    /// Run `script` under `rules` and return what it printed.
    async fn run(rules: &Rules, script: &str) -> String {
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.arg("-c").arg(script);
        confine(&mut cmd, rules).unwrap();
        let out = cmd.output().await.unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn reads(paths: &[PathBuf]) -> String {
        paths
            .iter()
            .map(|p| {
                format!(
                    "cat {} >/dev/null 2>&1 && echo yes || echo no;",
                    p.display()
                )
            })
            .collect()
    }

    /// An adapter reads the system and nothing of the data directory: no
    /// vault, no key file, no audit log.
    #[tokio::test]
    async fn an_adapter_reads_no_vault_key_or_data_file() {
        if wirken_sandbox::confine::abi() < wirken_sandbox::confine::REQUIRED_ABI {
            eprintln!(
                "skipping: no Landlock ABI {}",
                wirken_sandbox::confine::REQUIRED_ABI
            );
            return;
        }
        let tmp = data_dir();
        let d = tmp.path().canonicalize().unwrap();
        let rules = adapter_rules("slack", &d, Path::new("/bin/sh"));
        let paths = [
            PathBuf::from("/etc/passwd"),
            d.join("vault.db"),
            d.join("keychain/device-key.age"),
            d.join("operator/operator.key"),
            d.join("agents/a/identity.key"),
            d.join("audit.db"),
        ];
        let out = run(&rules, &reads(&paths)).await;
        assert_eq!(
            out.split_whitespace().collect::<Vec<_>>(),
            ["yes", "no", "no", "no", "no", "no"]
        );
    }

    /// The proxy reaches each path `mcp.json` grants a server run with
    /// the sandbox off, as granted, and none that reaches a key file.
    #[test]
    fn the_mcp_proxy_reaches_what_an_off_server_is_granted() {
        let tmp = data_dir();
        let d = tmp.path().canonicalize().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let (docs, projects) = (outside.path().join("docs"), outside.path().join("projects"));
        std::fs::create_dir_all(&docs).unwrap();
        std::fs::create_dir_all(&projects).unwrap();
        let entry = |paths: serde_json::Value| serde_json::json!({"command": "x", "sandbox": {"off": true, "paths": paths}});
        std::fs::write(
            d.join("mcp.json"),
            serde_json::json!({"servers": {
                "fs": entry(serde_json::json!([
                    {"path": docs.display().to_string()},
                    {"path": projects.display().to_string(), "writable": true}
                ])),
                "bad": entry(serde_json::json!([
                    {"path": d.join("keychain").display().to_string(), "writable": true}
                ])),
            }})
            .to_string(),
        )
        .unwrap();
        let rules = mcp_proxy_rules(&d, Path::new("/bin/sh"));
        assert!(rules.read_exec.contains(&docs.canonicalize().unwrap()));
        assert!(rules.read_write.contains(&projects.canonicalize().unwrap()));
        assert!(!rules.read_write.contains(&d.join("keychain")));
        if let Some(home) = std::env::var_os("HOME") {
            let home = canonical(Path::new(&home));
            assert!(
                !rules
                    .read_exec
                    .iter()
                    .chain(&rules.read_write)
                    .any(|p| home.starts_with(p)),
                "the proxy reads the whole home directory"
            );
        }
    }

    /// The MCP proxy reads and writes the data directory but the vault
    /// and the key files, and makes files only where it may.
    #[tokio::test]
    async fn the_mcp_proxy_reaches_the_data_dir_but_the_vault_and_keys() {
        if wirken_sandbox::confine::abi() < wirken_sandbox::confine::REQUIRED_ABI {
            eprintln!(
                "skipping: no Landlock ABI {}",
                wirken_sandbox::confine::REQUIRED_ABI
            );
            return;
        }
        let tmp = data_dir();
        let d = tmp.path().canonicalize().unwrap();
        let rules = mcp_proxy_rules(&d, Path::new("/bin/sh"));
        let paths = [
            d.join("audit.db"),
            d.join("permissions.db"),
            d.join("audit/audit-signing.pub"),
            d.join("agents/a/identity.pub"),
            d.join("vault.db"),
            d.join("vault.db-wal"),
            d.join("keychain/device-key.age"),
            d.join("operator/operator.key"),
            d.join("audit/audit-signing.key"),
            d.join("agents/a/identity.key"),
            d.join("signing-key.hex"),
        ];
        let script = format!(
            "{} touch {s}/new && echo yes || echo no; touch {k}/new 2>/dev/null && echo yes || \
             echo no;",
            reads(&paths),
            s = d.join("sockets").display(),
            k = d.join("keychain").display(),
        );
        let out = run(&rules, &script).await;
        assert_eq!(
            out.split_whitespace().collect::<Vec<_>>(),
            [
                "yes", "yes", "yes", "yes", "no", "no", "no", "no", "no", "no", "no", "yes", "no"
            ]
        );
        assert!(d.join("mcp-scratch").is_dir());
    }
}
