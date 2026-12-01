//! Host paths that bound what a confined process is granted: the vault
//! and key files under the data directory, which no grant may reach,
//! and the paths operators grant MCP servers run with the sandbox off.

use std::path::{Path, PathBuf};

use crate::mcp_config::{McpConfig, McpServerConfig, OffPath, StdioSandbox};

/// The vault and key files under `data_dir`: `vault.db` and its
/// siblings, `keychain/`, `operator/`, the audit signing key, the skill
/// signing key and each agent's `identity.key`. Built from `data_dir`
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

/// Every path an MCP server run with the sandbox off is granted, in the
/// shared `mcp.json` and each agent's own, as the files are when this is
/// called. A file that does not read grants nothing.
pub fn off_paths(data_dir: &Path) -> Vec<OffPath> {
    let mut files = vec![data_dir.join("mcp.json")];
    if let Ok(agents) = std::fs::read_dir(data_dir.join("agents")) {
        files.extend(agents.flatten().map(|a| a.path().join("mcp.json")));
    }
    files
        .iter()
        .filter_map(|f| McpConfig::load(f).ok())
        .flat_map(|config| config.servers.into_values())
        .flat_map(|server| match server {
            McpServerConfig::Stdio {
                sandbox: Some(sandbox),
                ..
            } => match *sandbox {
                StdioSandbox::Off(off) => off.paths,
                _ => Vec::new(),
            },
            _ => Vec::new(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A grant that holds, or is held by, the vault or a key file is
    /// refused; one beside them is not.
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
}
