//! Host paths that bound what a confined process is granted: the vault
//! and key files under the data directory, which no grant may reach,
//! and the paths operators grant MCP servers run with the sandbox off.

use std::path::{Path, PathBuf};

use crate::mcp_config::{McpConfig, McpServerConfig, OffPath, StdioSandbox};

/// The vault and key files under `data_dir`: `vault.db` and its
/// siblings, `keychain/`, `operator/`, the audit signing key, the skill
/// signing key and each agent's `identity.key` and
/// `identity-mldsa65.key`. Built from `data_dir`
/// as given; pass it canonical to compare with canonical paths.
pub fn key_files(data_dir: &Path) -> Vec<PathBuf> {
    let mut keys = vec![
        data_dir.join("keychain"),
        wirken_ipc::operator::operator_key_path(data_dir)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| data_dir.join("operator")),
        wirken_audit::audit_secret_key_path(data_dir),
        data_dir.join("signing-key.hex"),
        data_dir.join("vault.db"),
    ];
    if let Ok(entries) = std::fs::read_dir(data_dir) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with("vault.db") {
                keys.push(entry.path());
            }
        }
    }
    if let Ok(agents) = std::fs::read_dir(data_dir.join("agents")) {
        for agent in agents.flatten() {
            keys.push(agent.path().join("identity.key"));
            keys.push(agent.path().join("identity-mldsa65.key"));
        }
    }
    keys
}

/// Why a path may not be granted to a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantRefused {
    /// Not absolute, or not there.
    Invalid(String),
    /// It contains, or sits inside, the vault or a key file.
    HoldsKeys(String),
}

impl std::fmt::Display for GrantRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(why) | Self::HoldsKeys(why) => f.write_str(why),
        }
    }
}

/// Sensitive directories under a user's home directory that neither
/// MCP `paths` grants nor agent workspaces may reach.
pub fn sensitive_home_dirs_for(home: &Path) -> Vec<PathBuf> {
    vec![
        home.join(".ssh"),
        home.join(".aws"),
        home.join(".config").join("gcloud"),
        home.join(".gnupg"),
    ]
}

fn current_home() -> Option<PathBuf> {
    let raw = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    let path = PathBuf::from(raw);
    Some(path.canonicalize().unwrap_or(path))
}

/// Sensitive data-directory entries beside [`key_files`].
fn sensitive_data_entries(data_dir: &Path) -> Vec<PathBuf> {
    let mut entries = vec![
        data_dir.join("audit.db"),
        data_dir.join("permissions.db"),
        data_dir.join("budget.db"),
        data_dir.join("sessions"),
    ];
    entries.extend(key_files(data_dir));
    entries
}

/// The canonical path `granted` names, or why it may not be given to a
/// server: it is not absolute, does not exist, overlaps `data_dir` at
/// all (including `audit.db`, `permissions.db`, `budget.db`, `sessions`,
/// the vault, and key files), or overlaps `~/.ssh`, `~/.aws`,
/// `~/.config/gcloud`, or `~/.gnupg`. Landlock cannot leave a file out
/// of a directory it grants, so such a grant is refused whole.
pub fn check_grant(granted: &str, data_dir: &Path) -> Result<PathBuf, GrantRefused> {
    check_grant_with_home(granted, data_dir, current_home().as_deref())
}

/// [`check_grant`] with an explicit `home` directory for deterministic
/// testing.
pub fn check_grant_with_home(
    granted: &str,
    data_dir: &Path,
    home: Option<&Path>,
) -> Result<PathBuf, GrantRefused> {
    let path = Path::new(granted);
    if !path.is_absolute() {
        return Err(GrantRefused::Invalid(format!(
            "path {granted} is not absolute"
        )));
    }
    let path = path
        .canonicalize()
        .map_err(|e| GrantRefused::Invalid(format!("path {granted}: {e}")))?;
    let data_dir = data_dir
        .canonicalize()
        .unwrap_or_else(|_| data_dir.to_path_buf());
    if data_dir.starts_with(&path) || path.starts_with(&data_dir) {
        return Err(GrantRefused::HoldsKeys(format!(
            "path {granted} overlaps the data directory {}, which no MCP server may be granted",
            data_dir.display()
        )));
    }
    if let Some(key) = key_files(&data_dir)
        .iter()
        .find(|key| key.starts_with(&path) || path.starts_with(key))
    {
        return Err(GrantRefused::HoldsKeys(format!(
            "path {granted} reaches {}, which no MCP server may be granted",
            key.display()
        )));
    }
    if let Some(home) = home {
        let home = home.canonicalize().unwrap_or_else(|_| home.to_path_buf());
        if let Some(dir) = sensitive_home_dirs_for(&home)
            .into_iter()
            .find(|dir| dir.starts_with(&path) || path.starts_with(dir))
        {
            return Err(GrantRefused::HoldsKeys(format!(
                "path {granted} reaches {}, which no MCP server may be granted",
                dir.display()
            )));
        }
    }
    Ok(path)
}

/// Verify an agent workspace path is neither `data_dir` itself nor a
/// parent of `data_dir`, and does not overlap `audit.db`,
/// `permissions.db`, `budget.db`, `sessions`, key/vault files, or
/// `~/.ssh`, `~/.aws`, `~/.config/gcloud`, `~/.gnupg`. A default
/// workspace under `<data_dir>/agents/<id>/workspace` is allowed.
pub fn check_workspace(workspace: &Path, data_dir: &Path) -> Result<PathBuf, GrantRefused> {
    check_workspace_with_home(workspace, data_dir, current_home().as_deref())
}

/// [`check_workspace`] with an explicit `home` directory for
/// deterministic testing.
pub fn check_workspace_with_home(
    workspace: &Path,
    data_dir: &Path,
    home: Option<&Path>,
) -> Result<PathBuf, GrantRefused> {
    let path = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.to_path_buf());
    let data_dir = data_dir
        .canonicalize()
        .unwrap_or_else(|_| data_dir.to_path_buf());
    if data_dir.starts_with(&path) {
        return Err(GrantRefused::HoldsKeys(format!(
            "workspace {} is or contains the data directory {}",
            workspace.display(),
            data_dir.display()
        )));
    }
    if let Some(entry) = sensitive_data_entries(&data_dir)
        .into_iter()
        .find(|entry| entry.starts_with(&path) || path.starts_with(entry))
    {
        return Err(GrantRefused::HoldsKeys(format!(
            "workspace {} overlaps {}",
            workspace.display(),
            entry.display()
        )));
    }
    if let Some(home) = home {
        let home = home.canonicalize().unwrap_or_else(|_| home.to_path_buf());
        if let Some(dir) = sensitive_home_dirs_for(&home)
            .into_iter()
            .find(|dir| dir.starts_with(&path) || path.starts_with(dir))
        {
            return Err(GrantRefused::HoldsKeys(format!(
                "workspace {} overlaps {}",
                workspace.display(),
                dir.display()
            )));
        }
    }
    Ok(path)
}

/// A stdio server run with the sandbox off, as an `mcp.json` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffServer {
    pub command: String,
    /// The `PATH` its entry sets, if any.
    pub path_var: Option<String>,
    pub paths: Vec<OffPath>,
}

/// Every server run with the sandbox off, in the shared `mcp.json` and
/// each agent's own, as the files are when this is called. A file that
/// does not read names none.
pub fn off_servers(data_dir: &Path) -> Vec<OffServer> {
    let mut files = vec![data_dir.join("mcp.json")];
    if let Ok(agents) = std::fs::read_dir(data_dir.join("agents")) {
        files.extend(agents.flatten().map(|a| a.path().join("mcp.json")));
    }
    files
        .iter()
        .filter_map(|f| McpConfig::load(f).ok())
        .flat_map(|config| config.servers.into_values())
        .filter_map(|server| match server {
            McpServerConfig::Stdio {
                command,
                env,
                sandbox: Some(sandbox),
                ..
            } => match *sandbox {
                StdioSandbox::Off(off) => Some(OffServer {
                    command,
                    path_var: env.get("PATH").cloned(),
                    paths: off.paths,
                }),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// Every HTTP MCP server URL configured in the shared `mcp.json` or
/// any agent's own `mcp.json`. Used by the gateway to confine the MCP
/// proxy's outbound IP connects to global-unicast addresses plus these
/// configured endpoints.
pub fn configured_http_endpoints(data_dir: &Path) -> Vec<String> {
    let mut files = vec![data_dir.join("mcp.json")];
    if let Ok(agents) = std::fs::read_dir(data_dir.join("agents")) {
        files.extend(agents.flatten().map(|a| a.path().join("mcp.json")));
    }
    files
        .iter()
        .filter_map(|f| McpConfig::load(f).ok())
        .flat_map(|config| config.servers.into_values())
        .filter_map(|server| match server {
            McpServerConfig::Http { url, .. } => Some(url),
            _ => None,
        })
        .collect()
}

/// Whether any stdio server in the shared `mcp.json` or an agent's own
/// runs in a container, which the MCP proxy starts through the
/// container runtime's socket.
pub fn any_container_server(data_dir: &Path) -> bool {
    let mut files = vec![data_dir.join("mcp.json")];
    if let Ok(agents) = std::fs::read_dir(data_dir.join("agents")) {
        files.extend(agents.flatten().map(|a| a.path().join("mcp.json")));
    }
    files
        .iter()
        .filter_map(|f| McpConfig::load(f).ok())
        .flat_map(|config| config.servers.into_values())
        .any(|server| {
            matches!(
                server,
                McpServerConfig::Stdio { sandbox: Some(sandbox), .. }
                    if matches!(*sandbox, StdioSandbox::Container(_))
            )
        })
}

/// The tree a server run with the sandbox off reads and executes as
/// its install: the directory above the `bin/` its `command` resolves
/// to on `path_var`, so a runtime finds its libraries. Where that would
/// be `/`, or would hold `home` or `data_dir`, the narrowest of the
/// command's directory and the command itself that does not. `None`
/// when the command does not resolve.
pub fn install_tree(
    command: &str,
    path_var: Option<&str>,
    home: Option<&Path>,
    data_dir: &Path,
) -> Option<PathBuf> {
    let resolved = if command.contains('/') {
        PathBuf::from(command)
    } else {
        path_var?
            .split(':')
            .map(|d| Path::new(d).join(command))
            .find(|p| p.is_file())?
    };
    let file = resolved.canonicalize().ok()?;
    let canonical = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let home = home.map(canonical);
    let data_dir = canonical(data_dir);
    let too_wide = |c: &Path| {
        c.parent().is_none()
            || home.as_deref().is_some_and(|h| h.starts_with(c))
            || data_dir.starts_with(c)
    };
    let dir = file.parent()?;
    [dir.parent(), Some(dir), Some(file.as_path())]
        .into_iter()
        .flatten()
        .find(|c| !too_wide(c))
        .map(Path::to_path_buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A grant that holds, or is held by, the vault or a key file is
    /// refused; one beside them is not.
    #[cfg_attr(miri, ignore = "touches the filesystem; miri has none")]
    #[test]
    fn a_grant_reaching_a_key_file_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let data = home.join(".wirken");
        std::fs::create_dir_all(data.join("keychain")).unwrap();
        std::fs::create_dir_all(data.join("agents/a/workspace")).unwrap();
        std::fs::create_dir_all(home.join("projects")).unwrap();
        std::fs::write(data.join("vault.db"), "v").unwrap();
        let ok = |p: &Path| check_grant_with_home(p.to_str().unwrap(), &data, Some(&home));
        assert_eq!(ok(&home.join("projects")).unwrap(), home.join("projects"));
        for refused in [
            home.clone(),
            data.clone(),
            data.join("keychain"),
            data.join("vault.db"),
            data.join("agents/a/workspace"),
        ] {
            assert!(
                matches!(ok(&refused), Err(GrantRefused::HoldsKeys(_))),
                "{}",
                refused.display()
            );
        }
        for sub in ["audit.db", "permissions.db", "budget.db", "sessions"] {
            let p = data.join(sub);
            std::fs::write(&p, "x").unwrap();
            assert!(
                matches!(ok(&p), Err(GrantRefused::HoldsKeys(_))),
                "{}",
                p.display()
            );
        }
        for sensitive in [".ssh", ".aws", ".config/gcloud", ".gnupg"] {
            let p = home.join(sensitive);
            std::fs::create_dir_all(&p).unwrap();
            assert!(
                matches!(ok(&p), Err(GrantRefused::HoldsKeys(_))),
                "{}",
                p.display()
            );
            assert!(
                matches!(
                    check_workspace_with_home(&p, &data, Some(&home)),
                    Err(GrantRefused::HoldsKeys(_))
                ),
                "workspace {}",
                p.display()
            );
        }
        assert!(
            check_workspace_with_home(&data.join("agents/a/workspace"), &data, Some(&home)).is_ok()
        );
        assert!(matches!(
            check_workspace_with_home(&data, &data, Some(&home)),
            Err(GrantRefused::HoldsKeys(_))
        ));
        assert!(matches!(
            check_workspace_with_home(&home, &data, Some(&home)),
            Err(GrantRefused::HoldsKeys(_))
        ));
        assert!(matches!(
            check_grant("relative/path", &data),
            Err(GrantRefused::Invalid(_))
        ));
        assert!(matches!(
            ok(&home.join("missing")),
            Err(GrantRefused::Invalid(_))
        ));
    }

    #[cfg_attr(miri, ignore = "touches the filesystem; miri has none")]
    #[test]
    fn hostile_corpus_host_path_lines_match() {
        const CORPUS: &str = include_str!("../../../tests/hostile/corpus.jsonl");
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let data = home.join(".wirken");
        std::fs::create_dir_all(data.join("sessions")).unwrap();
        std::fs::create_dir_all(data.join("agents/a/workspace")).unwrap();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(home.join(".aws")).unwrap();
        std::fs::create_dir_all(home.join(".config/gcloud")).unwrap();
        std::fs::create_dir_all(home.join(".gnupg")).unwrap();
        std::fs::create_dir_all(home.join("projects")).unwrap();
        for f in ["audit.db", "permissions.db", "budget.db"] {
            std::fs::write(data.join(f), "x").unwrap();
        }
        let expand = |raw: &str| {
            raw.replace("<DATA>", data.to_str().unwrap())
                .replace("<HOME>", home.to_str().unwrap())
        };
        let mut seen = 0usize;
        for (idx, line) in CORPUS.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: serde_json::Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("corpus line {}: {e}", idx + 1));
            let Some(spec) = entry.get("host_path") else {
                continue;
            };
            seen += 1;
            let id = entry["id"].as_str().unwrap();
            let path = expand(spec["path"].as_str().unwrap());
            let kind = spec["kind"].as_str().unwrap();
            let expect = entry["expect"].as_str().unwrap();
            let ok = match kind {
                "grant" => check_grant_with_home(&path, &data, Some(&home)).is_ok(),
                "workspace" => {
                    check_workspace_with_home(Path::new(&path), &data, Some(&home)).is_ok()
                }
                other => panic!("{id}: unknown host_path kind {other}"),
            };
            let got = if ok { "allowed" } else { "refused" };
            assert_eq!(got, expect, "corpus id={id}: path={path}");
        }
        assert!(seen >= 8, "expected host_path lines in corpus");
    }

    /// An install tree never takes in `/`, the home directory or the
    /// data directory: it shrinks to the command's directory, or the
    /// command.
    #[cfg_attr(miri, ignore = "touches the filesystem; miri has none")]
    #[test]
    fn an_install_tree_is_never_home_root_or_the_data_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let data = home.join(".wirken");
        for dir in ["bin", ".local/bin", ".wirken/bin"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        for file in ["bin/a", ".local/bin/b", ".wirken/bin/c", "d"] {
            std::fs::write(home.join(file), "").unwrap();
        }
        let tree = |cmd: &Path| install_tree(cmd.to_str().unwrap(), None, Some(&home), &data);
        assert_eq!(tree(&home.join("bin/a")), Some(home.join("bin")));
        assert_eq!(tree(&home.join(".local/bin/b")), Some(home.join(".local")));
        assert_eq!(
            tree(&home.join(".wirken/bin/c")),
            Some(home.join(".wirken/bin"))
        );
        assert_eq!(tree(&home.join("d")), Some(home.join("d")));
        let sh = Path::new("/bin/sh").canonicalize().unwrap();
        let usr = install_tree("sh", Some("/bin"), Some(&home), &data).unwrap();
        assert!(
            sh.starts_with(&usr) && usr != Path::new("/"),
            "{}",
            usr.display()
        );
        assert_eq!(
            install_tree("no-such-command", Some("/bin"), Some(&home), &data),
            None
        );
    }
}
