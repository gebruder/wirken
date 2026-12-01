//! The history of what agents' `write_file` and `exec` replaced in their
//! workspaces: its key, kept in the vault.

use std::path::Path;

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
/// change on a `WorkspaceChanged` row. Empty for any other row.
pub(crate) fn kept_hashes(event: &wirken_audit::SessionEvent) -> Vec<String> {
    match event {
        wirken_audit::SessionEvent::WorkspaceChanged { changes, .. } => changes
            .iter()
            .flat_map(|c| [&c.before, &c.after])
            .flatten()
            .map(|h| h.0.clone())
            .collect(),
        _ => Vec::new(),
    }
}
