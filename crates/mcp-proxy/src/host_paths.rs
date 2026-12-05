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

/// The canonical path `granted` names, or why it may not be given to a
/// server: it is not absolute, does not exist, or contains or sits
/// inside the vault or a key file of `data_dir`. Landlock cannot leave a
/// file out of a directory it grants, so such a grant is refused whole.
pub fn check_grant(granted: &str, data_dir: &Path) -> Result<PathBuf, GrantRefused> {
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
    if let Some(key) = key_files(&data_dir)
        .iter()
        .find(|key| key.starts_with(&path) || path.starts_with(key))
    {
        return Err(GrantRefused::HoldsKeys(format!(
            "path {granted} reaches {}, which no MCP server may be granted",
            key.display()
        )));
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
        let ok = |p: &Path| check_grant(p.to_str().unwrap(), &data);
        assert_eq!(ok(&home.join("projects")).unwrap(), home.join("projects"));
        assert!(ok(&data.join("agents/a/workspace")).is_ok());
        for refused in [
            home.clone(),
            data.clone(),
            data.join("keychain"),
            data.join("vault.db"),
        ] {
            assert!(
                matches!(ok(&refused), Err(GrantRefused::HoldsKeys(_))),
                "{}",
                refused.display()
            );
        }
        assert!(matches!(
            check_grant("relative/path", &data),
            Err(GrantRefused::Invalid(_))
        ));
        assert!(matches!(
            ok(&home.join("missing")),
            Err(GrantRefused::Invalid(_))
        ));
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
