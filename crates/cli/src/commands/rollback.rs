//! The history of what agents' `write_file` and `exec` replaced in their
//! workspaces: its key, kept in the vault, and `wirken agents rollback`,
//! which puts it back.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};

use wirken_agent::workspace_history::{KEY_ENTRY, WorkspaceHistory};
use wirken_vault::CredentialStore;
use zeroize::Zeroizing;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// The history key, read from the vault, or made there on first use
/// when `create` is set.
pub(crate) fn history_key(
    vault: &CredentialStore,
    create: bool,
) -> Result<Zeroizing<Vec<u8>>, String> {
    match vault.retrieve(KEY_ENTRY) {
        Ok((key, _)) => unhex(key.expose())
            .filter(|k| k.len() == 32)
            .map(Zeroizing::new)
            .ok_or_else(|| format!("the history key '{KEY_ENTRY}' is not 32 bytes of hex")),
        Err(wirken_vault::VaultError::NotFound(_)) if create => {
            let mut key = Zeroizing::new(vec![0u8; 32]);
            rand::Rng::fill_bytes(&mut rand::rng(), key.as_mut_slice());
            vault
                .store(
                    KEY_ENTRY,
                    "workspace-history",
                    &wirken_vault::VaultSecret::new(hex(&key)),
                    None,
                    None,
                )
                .map_err(|e| format!("store the history key '{KEY_ENTRY}': {e}"))?;
            tracing::info!(
                "made the history key '{KEY_ENTRY}' in the vault. Content kept from here on \
                 cannot be read without it and {}",
                wirken_agent::workspace_history::KEYS_FILE
            );
            Ok(key)
        }
        Err(e) => Err(format!("the history key '{KEY_ENTRY}': {e}")),
    }
}

/// The workspace history of `data_dir`, its key made on first use.
pub(crate) fn open_history(
    vault: &CredentialStore,
    data_dir: &Path,
) -> Result<WorkspaceHistory, String> {
    WorkspaceHistory::open(data_dir, history_key(vault, true)?)
}

/// Every hash of kept content a row names: the before and after of each
/// change on a `WorkspaceChanged` row, a recorded run's piece. Empty for
/// any other row.
pub(crate) fn kept_hashes(event: &wirken_audit::SessionEvent) -> Vec<String> {
    match event {
        wirken_audit::SessionEvent::ProxyRunTerminalChunk { sha256, .. } => vec![sha256.0.clone()],
        wirken_audit::SessionEvent::WorkspaceChanged { changes, .. } => changes
            .iter()
            .flat_map(|c| [&c.before, &c.after])
            .flatten()
            .map(|h| h.0.clone())
            .collect(),
        _ => Vec::new(),
    }
}

/// The workspace `wirken run` gives agent `id`: its own under `agents/`,
/// or for the implicit `default` agent with no registered config, the
/// data directory's `workspace/`.
fn workspace_of(cfg: &wirken_gateway::config::GatewayConfig, id: &str) -> PathBuf {
    let registered = || {
        wirken_gateway::agent_config::AgentConfigStore::open(&cfg.agent_config_db_path())
            .ok()
            .is_some_and(|store| store.get(id).is_ok())
    };
    if id == "default" && !registered() {
        cfg.data_dir.join("workspace")
    } else {
        cfg.agent_workspace(id)
    }
}

/// The changes recorded for `agent_id` on `lanes`, newest first; with
/// `after`, only those on rows numbered above it.
fn recorded_changes(
    log: &wirken_audit::SqliteSessionLog,
    lanes: &[String],
    agent_id: &str,
    after: Option<u64>,
) -> Result<Vec<wirken_audit::WorkspaceChange>> {
    use wirken_audit::{SessionEvent, SessionLog as _};
    let mut rows = Vec::new();
    for lane in lanes {
        let handle = log.handle_for(wirken_audit::SessionId::new(lane.clone()));
        for row in log
            .get_since(&handle, after.map_or(0, |seq| seq + 1))
            .with_context(|| format!("read session {lane}"))?
        {
            if let SessionEvent::WorkspaceChanged {
                agent_id: whose,
                changes,
                ..
            } = row.event
                && whose == agent_id
            {
                rows.push((row.id, changes));
            }
        }
    }
    // The log's own row id is the order rows were written in, across
    // lanes.
    rows.sort_by_key(|(id, _)| std::cmp::Reverse(*id));
    Ok(rows.into_iter().flat_map(|(_, c)| c).collect())
}

/// `wirken agents rollback`.
pub fn rollback(
    id: &str,
    session: Option<&str>,
    to: Option<u64>,
    dry_run: bool,
    force: bool,
) -> Result<()> {
    use wirken_audit::SessionLog as _;
    if std::env::var_os(wirken_agent::tool::EXEC_MARKER_ENV).is_some() {
        bail!(
            "wirken agents rollback refuses to run inside a Wirken exec ({} is set); run it \
             yourself, from a terminal",
            wirken_agent::tool::EXEC_MARKER_ENV
        );
    }
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        bail!("wirken agents rollback is run by the operator at a terminal");
    }
    let cfg = super::config();
    super::agents::known_agent(&cfg, id)?;
    let workspace = workspace_of(&cfg, id);
    let log = super::open_signed_session_log(&cfg)?;
    let lanes = match session {
        Some(lane) => vec![lane.to_string()],
        None => log.list_session_ids().context("list sessions")?,
    };
    let changes = recorded_changes(&log, &lanes, id, to)?;
    if changes.is_empty() {
        println!("  No change of agent '{id}' is recorded to roll back.");
        return Ok(());
    }

    let passphrase = super::cached_vault_passphrase()?;
    let keychain = wirken_vault::probe_keychain(&cfg.data_dir, move || passphrase);
    let vault = CredentialStore::open(&cfg.vault_db_path(), keychain.as_ref())
        .context("open the vault for the history key")?;
    let key = history_key(&vault, false).map_err(|e| anyhow::anyhow!(e))?;
    let history = WorkspaceHistory::open(&cfg.data_dir, key).map_err(|e| anyhow::anyhow!(e))?;
    let done =
        wirken_agent::workspace_history::restore(&workspace, &history, &changes, force, dry_run)
            .map_err(|e| anyhow::anyhow!("the rollback stopped: {e}"))?;

    let verb = if dry_run {
        "Would put back"
    } else {
        "Put back"
    };
    for c in &done.restored {
        let what = if c.after.is_none() {
            "remove"
        } else {
            "restore"
        };
        println!("  {verb}: {} ({what})", c.path);
    }
    for path in &done.conflicts {
        println!("  Left, changed since the agent wrote it: {path}");
    }
    for path in &done.unavailable {
        println!("  Left, its earlier content is not kept: {path}");
    }
    println!(
        "  {} file(s) {}, {} already as they were, {} conflict(s), {} unavailable.",
        done.restored.len(),
        if dry_run {
            "would be put back"
        } else {
            "put back"
        },
        done.already,
        done.conflicts.len(),
        done.unavailable.len()
    );
    if !done.conflicts.is_empty() && !force {
        println!("  --force puts back a changed file; it never removes one.");
    }
    if dry_run {
        return Ok(());
    }
    let handle = log.handle_for(wirken_audit::SessionId::new(
        wirken_audit::OPERATOR_COMMANDS_SESSION.to_string(),
    ));
    log.append(
        &handle,
        wirken_audit::TrustLevel::User,
        wirken_audit::SessionEvent::WorkspaceRestored {
            agent_id: id.to_string(),
            scope: session.unwrap_or(id).to_string(),
            to_seq: to,
            restored: done.restored,
            conflicts: done.conflicts.into_iter().collect(),
            unavailable: done.unavailable.into_iter().collect(),
            forced: force,
            run_by: super::local_operator(),
        },
    )
    .context("the files are put back, but the rollback could not be recorded")?;
    super::seal_operator_lane(&log, wirken_audit::OPERATOR_COMMANDS_SESSION);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wirken_audit::{HashHex, SessionEvent, SessionLog as _, WorkspaceChange};

    fn row(agent: &str, path: &str) -> SessionEvent {
        SessionEvent::WorkspaceChanged {
            agent_id: agent.into(),
            tool: "exec".into(),
            changes: vec![WorkspaceChange {
                path: path.into(),
                before: None,
                after: Some(HashHex("00".repeat(32))),
            }],
            excluded: Vec::new(),
            unobserved: Vec::new(),
        }
    }

    /// The agent's own changes, newest first, from every lane given; a
    /// sub-agent's changes on its parent's lane are the child's; `after`
    /// keeps only the rows numbered above it.
    #[test]
    fn the_changes_rolled_back_are_the_agents_own_newest_first() {
        let log = wirken_audit::SqliteSessionLog::open_in_memory().unwrap();
        let a = log.handle_for(wirken_audit::SessionId::new("a/web/1".to_string()));
        let b = log.handle_for(wirken_audit::SessionId::new("a/web/2".to_string()));
        let t = wirken_audit::TrustLevel::Tool;
        log.append(&a, t, row("a", "one")).unwrap();
        log.append(&b, t, row("a", "two")).unwrap();
        log.append(&a, t, row("child", "theirs")).unwrap();
        log.append(&a, t, row("a", "three")).unwrap();
        let lanes = vec!["a/web/1".to_string(), "a/web/2".to_string()];
        let paths = |after| -> Vec<String> {
            recorded_changes(&log, &lanes, "a", after)
                .unwrap()
                .into_iter()
                .map(|c| c.path)
                .collect()
        };
        assert_eq!(paths(None), ["three", "two", "one"]);
        assert_eq!(
            recorded_changes(&log, &lanes[..1], "a", Some(0))
                .unwrap()
                .into_iter()
                .map(|c| c.path)
                .collect::<Vec<_>>(),
            ["three"]
        );
    }
}
