//! The credentials an adapter process, or the MCP proxy, starts with,
//! handed over on stdin.
//!
//! The gateway resolves the child's credentials from the vault, writes
//! them to its stdin at spawn and closes the pipe. The child reads stdin
//! once and never opens the vault, so it holds neither the vault
//! passphrase nor any credential outside its own set.
//!
//! The set is decided by name, not by the vault's `channel` column:
//! `wirken credentials add` writes an empty channel when none is given,
//! so a re-added adapter credential can carry one.
//!
//! Wire format: the header line `wirken-adapter-handoff-v1\n`, then
//! zero or more entries, each a name and a value, each written as a
//! little-endian `u32` byte length followed by that many UTF-8 bytes.
//! End of input ends the hand-off.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail};
use tokio::process::Command;
use wirken_vault::{CredentialStore, VaultError, VaultSecret};
use zeroize::Zeroizing;

const HEADER: &[u8] = b"wirken-adapter-handoff-v1\n";

/// Upper bound on a hand-off. The largest set, WhatsApp's five
/// credentials, is well under a kilobyte.
const MAX_HANDOFF_BYTES: usize = 64 * 1024;

/// Every vault name `adapter_id`'s process starts with: its token, its
/// adapter key, and the entries its channel needs on top of those.
pub(crate) fn credential_names(adapter_id: &str) -> Vec<String> {
    let extra: &[&str] = match adapter_id {
        "slack" => &["app-token"],
        "teams" => &["app-id"],
        "matrix" => &["homeserver", "username"],
        "whatsapp" => &["app-secret", "phone-number-id", "verify-token"],
        "signal" => &["endpoint", "phone-number", "allowed-senders"],
        "google-chat" => &["project-number"],
        "imessage" => &["bluebubbles-url", "server-password"],
        _ => &[],
    };
    ["token", "adapter-key"]
        .iter()
        .chain(extra)
        .map(|suffix| format!("{adapter_id}-{suffix}"))
        .collect()
}

/// An adapter's credentials, keyed by vault name.
#[derive(Default)]
pub(crate) struct Handoff {
    credentials: BTreeMap<String, VaultSecret>,
}

impl Handoff {
    /// Resolve `adapter_id`'s set from the vault. A name the vault does
    /// not hold, or holds expired, is left out, and the adapter reports
    /// a missing required credential as it did when it read the vault
    /// itself. A credential whose binding does not allow this adapter
    /// refuses the whole hand-off, with the names refused.
    /// Each value read is learned by `leak`; each hand-off and refusal
    /// is recorded on `log` when given.
    pub(crate) fn resolve(
        store: &CredentialStore,
        adapter_id: &str,
        leak: &wirken_gateway::leak::LeakMatcher,
        log: Option<&dyn wirken_audit::SessionLog>,
    ) -> Result<Self, Vec<String>> {
        let destination = wirken_vault::Destination::Adapter(adapter_id.to_string());
        let mut credentials = BTreeMap::new();
        let mut refused = Vec::new();
        for name in credential_names(adapter_id) {
            match store.retrieve_for(&name, &destination) {
                Ok((secret, meta)) => {
                    if !meta.binding.providers.is_empty() {
                        super::destinations::refused(
                            log,
                            &name,
                            &destination,
                            &format!("adapter {adapter_id}"),
                        );
                        refused.push(name);
                    } else {
                        leak.learn(&name, secret.expose(), meta.kind);
                        credentials.insert(name, secret);
                    }
                }
                Err(VaultError::NotPermitted { .. }) => {
                    super::destinations::refused(
                        log,
                        &name,
                        &destination,
                        &format!("adapter {adapter_id}"),
                    );
                    refused.push(name);
                }
                Err(VaultError::NotFound(_)) => {}
                Err(e) => tracing::warn!(
                    adapter = adapter_id,
                    credential = %name,
                    error = %e,
                    "adapter credential left out of the hand-off"
                ),
            }
        }
        if !refused.is_empty() {
            return Err(refused);
        }
        if let Some(log) = log {
            for name in credentials.keys() {
                super::destinations::handed_out(log, name, &destination);
            }
        }
        Ok(Self { credentials })
    }

    /// A hand-off of exactly `credentials`.
    pub(crate) fn from_entries(credentials: BTreeMap<String, VaultSecret>) -> Self {
        Self { credentials }
    }

    /// Every entry, by name.
    pub(crate) fn into_entries(self) -> BTreeMap<String, VaultSecret> {
        self.credentials
    }

    /// The names this hand-off carries.
    pub(crate) fn names(&self) -> impl Iterator<Item = &str> {
        self.credentials.keys().map(String::as_str)
    }

    /// The value of `name`, left in the hand-off.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn peek(&self, name: &str) -> Option<&str> {
        self.credentials.get(name).map(|v| v.expose())
    }

    /// Take `name` out of the hand-off.
    pub(crate) fn take(&mut self, name: &str) -> Option<VaultSecret> {
        self.credentials.remove(name)
    }

    /// The wire form, in a buffer sized once and zeroed on drop.
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let len = HEADER.len()
            + self
                .credentials
                .iter()
                .map(|(name, value)| 8 + name.len() + value.expose().len())
                .sum::<usize>();
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        out.extend_from_slice(HEADER);
        for (name, value) in &self.credentials {
            push_field(&mut out, name.as_bytes());
            push_field(&mut out, value.expose().as_bytes());
        }
        out
    }

    /// Read a hand-off from `reader` until end of input. The buffer is
    /// sized once, so it is never reallocated, and is zeroed when this
    /// returns.
    pub(crate) fn read_from(reader: impl Read) -> Result<Self> {
        let mut buf = Zeroizing::new(Vec::with_capacity(MAX_HANDOFF_BYTES + 1));
        reader
            .take(MAX_HANDOFF_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .context("read the credential hand-off")?;
        if buf.len() > MAX_HANDOFF_BYTES {
            bail!("credential hand-off is larger than {MAX_HANDOFF_BYTES} bytes");
        }
        Self::decode(&buf)
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let Some(mut rest) = bytes.strip_prefix(HEADER) else {
            bail!("credential hand-off does not start with the wirken-adapter-handoff-v1 header");
        };
        let mut credentials = BTreeMap::new();
        while !rest.is_empty() {
            let name = take_field(&mut rest).context("credential hand-off name")?;
            let value = take_field(&mut rest).context("credential hand-off value")?;
            let name = std::str::from_utf8(name)
                .context("credential hand-off name is not UTF-8")?
                .to_owned();
            let Ok(value) = std::str::from_utf8(value) else {
                bail!("credential hand-off value for '{name}' is not UTF-8");
            };
            let value = VaultSecret::new(value.to_owned());
            if credentials.insert(name.clone(), value).is_some() {
                bail!("credential hand-off names '{name}' twice");
            }
        }
        Ok(Self { credentials })
    }
}

fn push_field(out: &mut Vec<u8>, bytes: &[u8]) {
    // A field over `u32::MAX` bytes would be far past `MAX_HANDOFF_BYTES`
    // and refused by the reader, so saturating here cannot pass one off
    // as a shorter field: the length no longer matches what follows.
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
}

fn take_field<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8]> {
    let Some((len, tail)) = rest.split_first_chunk::<4>() else {
        bail!("truncated length");
    };
    let len = usize::try_from(u32::from_le_bytes(*len)).context("length")?;
    let Some((field, tail)) = tail.split_at_checked(len) else {
        bail!("truncated field");
    };
    *rest = tail;
    Ok(field)
}

/// Arguments and environment for an adapter child. Stdin is piped for
/// the hand-off. The vault passphrase is removed, so the child cannot
/// inherit it from the gateway's own environment.
/// The exit status of an adapter that found what it bridges to absent
/// at start, said so, and is not to be restarted: `EX_UNAVAILABLE`.
/// The gateway runs on without it until the next `wirken run`.
pub(crate) const ADAPTER_DISABLED: i32 = 69;

pub(crate) fn configure_adapter_command<'a>(
    cmd: &'a mut Command,
    adapter_id: &str,
    data_dir: &Path,
    socket: &Path,
) -> &'a mut Command {
    use wirken_agent::child_env;
    #[cfg(unix)]
    wirken_sandbox::open_files::restore_in_child(cmd);
    cmd.arg("adapter")
        .arg(adapter_id)
        .env_clear()
        .envs(child_env::minimal())
        .envs(child_env::inherit(child_env::NETWORK_CLIENT))
        .envs(child_env::inherit(ADAPTER_PASSTHROUGH))
        .env("WIRKEN_DATA_DIR", data_dir)
        .env("WIRKEN_SOCKET", socket)
        .stdin(std::process::Stdio::piped())
        .kill_on_drop(true)
}

/// What an adapter process reads from the gateway's environment beyond
/// the minimal set and the network-client variables: its log filter
/// and the per-channel knobs `wirken adapter` and the Signal adapter
/// read. Everything else the gateway was started with stays with the
/// gateway.
pub(crate) const ADAPTER_PASSTHROUGH: &[&str] = &[
    "RUST_LOG",
    "WIRKEN_TEAMS_PORT",
    "WIRKEN_WHATSAPP_PORT",
    "WIRKEN_GOOGLE_CHAT_PORT",
    "WIRKEN_IMESSAGE_PORT",
    "WIRKEN_SIGNAL_RECONNECT_WAIT_S",
    "WIRKEN_SIGNAL_FORWARD_LINKED_DEVICE_SENDS",
];

/// Configure `cmd` to run as the MCP proxy for `data_dir`, answering
/// on `socket` and asking the gateway for refreshes on
/// `refresh_socket`. Like an adapter it starts from the minimal
/// environment and gets, by name, the network-client variables, its
/// log filter, the signing bypass and sidecar override the proxy
/// reads, the memory-backed directory it keeps secret files in, and
/// the Docker connection variables `bollard` reads.
pub(crate) fn configure_mcp_proxy_command<'a>(
    cmd: &'a mut Command,
    data_dir: &Path,
    socket: &Path,
    refresh_socket: &Path,
) -> &'a mut Command {
    use wirken_agent::child_env;
    #[cfg(unix)]
    wirken_sandbox::open_files::restore_in_child(cmd);
    cmd.arg("mcp-proxy")
        .env_clear()
        .envs(child_env::minimal())
        .envs(child_env::inherit(child_env::NETWORK_CLIENT))
        .envs(child_env::inherit(MCP_PROXY_PASSTHROUGH))
        .env("WIRKEN_DATA_DIR", data_dir)
        .env("WIRKEN_MCP_SOCKET", socket)
        .env(
            wirken_mcp_proxy::credentials::GATEWAY_SOCKET_ENV,
            refresh_socket,
        )
        .stdin(std::process::Stdio::piped())
        .kill_on_drop(true)
}

/// What the MCP proxy reads from the gateway's environment beyond the
/// minimal set and the network-client variables.
pub(crate) const MCP_PROXY_PASSTHROUGH: &[&str] = &[
    "RUST_LOG",
    "WIRKEN_ALLOW_UNSIGNED_MCP",
    "WIRKEN_SIDECAR_BINARY",
    "XDG_RUNTIME_DIR",
    "DOCKER_HOST",
    "DOCKER_CERT_PATH",
    "DOCKER_TLS_VERIFY",
];

/// Spawn `cmd`, write `handoff` to its stdin and close the pipe. The
/// write runs on its own task; the payload is zeroed when it finishes.
pub(crate) fn spawn_with_handoff(
    cmd: &mut Command,
    handoff: Handoff,
) -> std::io::Result<tokio::process::Child> {
    // Names are not secrets; the values never reach a log.
    tracing::debug!(
        credentials = ?handoff.names().collect::<Vec<_>>(),
        "handing credentials to a child process"
    );
    let payload = handoff.encode();
    drop(handoff);
    let mut child = cmd.spawn()?;
    let Some(mut stdin) = child.stdin.take() else {
        return Err(std::io::Error::other("child stdin is not piped"));
    };
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        if let Err(e) = stdin.write_all(&payload).await {
            tracing::warn!(error = %e, "credential hand-off to a child process failed");
        }
        // Dropping the handle closes the pipe, which ends the hand-off.
        drop(stdin);
    });
    Ok(child)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wirken_vault::AgeFileKeychain;

    /// What each adapter retrieved from the vault itself before the
    /// hand-off, read off the pre-change `adapter.rs`.
    const BEFORE: &[(&str, &[&str])] = &[
        ("telegram", &["telegram-token", "telegram-adapter-key"]),
        ("discord", &["discord-token", "discord-adapter-key"]),
        (
            "slack",
            &["slack-token", "slack-adapter-key", "slack-app-token"],
        ),
        (
            "teams",
            &["teams-token", "teams-adapter-key", "teams-app-id"],
        ),
        (
            "matrix",
            &[
                "matrix-token",
                "matrix-adapter-key",
                "matrix-homeserver",
                "matrix-username",
            ],
        ),
        (
            "whatsapp",
            &[
                "whatsapp-token",
                "whatsapp-adapter-key",
                "whatsapp-app-secret",
                "whatsapp-phone-number-id",
                "whatsapp-verify-token",
            ],
        ),
        (
            "signal",
            &[
                "signal-token",
                "signal-adapter-key",
                "signal-endpoint",
                "signal-phone-number",
                "signal-allowed-senders",
            ],
        ),
        (
            "google-chat",
            &[
                "google-chat-token",
                "google-chat-adapter-key",
                "google-chat-project-number",
            ],
        ),
        (
            "imessage",
            &[
                "imessage-token",
                "imessage-adapter-key",
                "imessage-bluebubbles-url",
                "imessage-server-password",
            ],
        ),
    ];

    fn sorted(names: impl IntoIterator<Item = impl Into<String>>) -> Vec<String> {
        let mut v: Vec<String> = names.into_iter().map(Into::into).collect();
        v.sort();
        v
    }

    fn value_for(name: &str) -> String {
        format!("value-of-{name}")
    }

    /// A vault holding every adapter's credentials, a provider key, an
    /// MCP bearer token and an OAuth entry. `telegram-token` is stored
    /// with an empty channel, as `wirken credentials add` leaves it.
    fn full_vault(dir: &Path) -> CredentialStore {
        let kc = AgeFileKeychain::new(dir.join("keychain"), "test-passphrase".into());
        let store = CredentialStore::open(&dir.join("vault.db"), &kc).unwrap();
        for (adapter, names) in BEFORE {
            for name in *names {
                let channel = if *name == "telegram-token" {
                    ""
                } else {
                    adapter
                };
                store
                    .store(
                        name,
                        channel,
                        &VaultSecret::new(value_for(name)),
                        None,
                        None,
                    )
                    .unwrap();
            }
        }
        for (name, channel) in [
            ("anthropic-api-key", "anthropic"),
            ("linear-token", ""),
            ("notion-oauth", "oauth"),
        ] {
            store
                .store(
                    name,
                    channel,
                    &VaultSecret::new(value_for(name)),
                    None,
                    None,
                )
                .unwrap();
        }
        store
    }

    #[test]
    fn each_adapter_is_handed_the_names_it_read_before() {
        for (adapter, names) in BEFORE {
            assert_eq!(
                sorted(credential_names(adapter)),
                sorted(names.iter().copied()),
                "{adapter}"
            );
        }
    }

    #[test]
    fn resolve_hands_each_adapter_exactly_its_own_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let store = full_vault(dir.path());
        for (adapter, names) in BEFORE {
            let mut handoff = Handoff::resolve(
                &store,
                adapter,
                &wirken_gateway::leak::LeakMatcher::new(),
                None,
            )
            .unwrap();
            assert_eq!(
                sorted(handoff.names()),
                sorted(names.iter().copied()),
                "{adapter} was handed something other than its own set"
            );
            for name in *names {
                let secret = handoff.take(name).unwrap();
                assert_eq!(secret.expose(), value_for(name));
            }
        }
    }

    /// Each secret a hand-off reads is learned by leak detection, so a
    /// value rotated since the start is known; an identifier is not.
    #[test]
    fn resolve_teaches_leak_detection_the_secrets_it_reads() {
        let dir = tempfile::tempdir().unwrap();
        let store = full_vault(dir.path());
        let leak = wirken_gateway::leak::LeakMatcher::new();
        Handoff::resolve(&store, "signal", &leak, None).unwrap();
        for name in ["signal-token", "signal-adapter-key"] {
            assert_eq!(
                leak.find(&format!("x {} y", value_for(name))).as_deref(),
                Some(name)
            );
        }
        assert_eq!(leak.find(&value_for("signal-phone-number")), None);
        assert_eq!(leak.find(&value_for("telegram-token")), None, "not read");
    }

    #[test]
    fn resolve_leaves_out_missing_and_expired_names() {
        let dir = tempfile::tempdir().unwrap();
        let kc = AgeFileKeychain::new(dir.path().join("keychain"), "test-passphrase".into());
        let store = CredentialStore::open(&dir.path().join("vault.db"), &kc).unwrap();
        let past = wirken_time::now() - wirken_time::SignedDuration::from_hours(1);
        store
            .store(
                "signal-token",
                "signal",
                &VaultSecret::new("t".into()),
                None,
                None,
            )
            .unwrap();
        store
            .store(
                "signal-phone-number",
                "signal",
                &VaultSecret::new("p".into()),
                Some(past),
                None,
            )
            .unwrap();
        let handoff = Handoff::resolve(
            &store,
            "signal",
            &wirken_gateway::leak::LeakMatcher::new(),
            None,
        )
        .unwrap();
        assert_eq!(sorted(handoff.names()), sorted(["signal-token"]));
    }

    #[test]
    fn a_handoff_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let store = full_vault(dir.path());
        for (adapter, names) in BEFORE {
            let encoded = Handoff::resolve(
                &store,
                adapter,
                &wirken_gateway::leak::LeakMatcher::new(),
                None,
            )
            .unwrap()
            .encode();
            let mut decoded = Handoff::read_from(&encoded[..]).unwrap();
            assert_eq!(sorted(decoded.names()), sorted(names.iter().copied()));
            for name in *names {
                assert_eq!(decoded.take(name).unwrap().expose(), value_for(name));
            }
        }
    }

    #[test]
    fn an_empty_handoff_is_the_header_alone() {
        let encoded = Handoff::default().encode();
        assert_eq!(&encoded[..], HEADER);
        assert_eq!(Handoff::read_from(&encoded[..]).unwrap().names().count(), 0);
    }

    #[test]
    fn malformed_handoffs_are_refused() {
        let mut good = HEADER.to_vec();
        push_field(&mut good, b"telegram-token");
        push_field(&mut good, b"t");

        let no_header = good[HEADER.len()..].to_vec();
        let truncated = good[..good.len() - 1].to_vec();
        let mut twice = good.clone();
        twice.extend_from_slice(&good[HEADER.len()..]);
        let mut not_utf8 = HEADER.to_vec();
        push_field(&mut not_utf8, b"telegram-token");
        push_field(&mut not_utf8, &[0xff, 0xfe]);
        let mut oversized = HEADER.to_vec();
        oversized.resize(MAX_HANDOFF_BYTES + 1, b'x');

        for (what, bytes) in [
            ("no header", no_header),
            ("truncated", truncated),
            ("a name twice", twice),
            ("non-UTF-8 value", not_utf8),
            ("oversized", oversized),
        ] {
            assert!(
                Handoff::read_from(&bytes[..]).is_err(),
                "{what} was accepted"
            );
        }
        assert!(Handoff::read_from(&good[..]).is_ok());
    }

    /// An adapter starts from the minimal environment plus what it is
    /// named for; nothing else the gateway holds, the vault passphrase
    /// and any other `WIRKEN_*` included, reaches it. `sh -c env`
    /// stands in for the adapter binary, with the sentinels set on the
    /// command first the way an inherited variable would be.
    #[cfg(unix)]
    #[tokio::test]
    async fn adapter_child_inherits_nothing_it_is_not_named() {
        use crate::commands::child_env_tests::{SENTINELS, assert_inherits_nothing};
        let dir = tempfile::tempdir().unwrap();
        for (adapter, _) in BEFORE {
            let mut cmd = Command::new("sh");
            cmd.arg("-c")
                .arg("env")
                .envs(SENTINELS.iter().copied())
                .stdout(std::process::Stdio::piped());
            configure_adapter_command(&mut cmd, adapter, dir.path(), &dir.path().join("gw.sock"));
            let out = cmd.output().await.unwrap();
            let env = String::from_utf8(out.stdout).unwrap();
            assert_inherits_nothing(adapter, &env);
            assert!(env.contains("WIRKEN_DATA_DIR="), "{adapter}");
            assert!(env.contains("WIRKEN_SOCKET="), "{adapter}");
        }
    }

    /// The MCP proxy starts the same way, with its own named set.
    #[cfg(unix)]
    #[tokio::test]
    async fn mcp_proxy_child_inherits_nothing_it_is_not_named() {
        use crate::commands::child_env_tests::{SENTINELS, assert_inherits_nothing};
        let dir = tempfile::tempdir().unwrap();
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg("env")
            .envs(SENTINELS.iter().copied())
            .env("WIRKEN_ALLOW_UNSIGNED_MCP", "set-on-the-command")
            .stdout(std::process::Stdio::piped());
        configure_mcp_proxy_command(
            &mut cmd,
            dir.path(),
            &dir.path().join("mcp.sock"),
            &dir.path().join("refresh.sock"),
        );
        let out = cmd.output().await.unwrap();
        let env = String::from_utf8(out.stdout).unwrap();
        assert_inherits_nothing("mcp-proxy", &env);
        for name in ["WIRKEN_DATA_DIR", "WIRKEN_MCP_SOCKET"] {
            assert!(env.contains(&format!("{name}=")), "{name} missing:\n{env}");
        }
        // A named variable comes from the parent process, not from what
        // happened to be set on the command.
        assert!(
            !env.contains("WIRKEN_ALLOW_UNSIGNED_MCP=set-on-the-command"),
            "{env}"
        );
    }

    /// `spawn_with_handoff` delivers the hand-off once and closes the
    /// pipe: `sh -c cat` echoes stdin and exits only at end of input.
    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_writes_the_handoff_and_closes_stdin() {
        let dir = tempfile::tempdir().unwrap();
        let store = full_vault(dir.path());
        for (adapter, names) in BEFORE {
            let mut cmd = Command::new("sh");
            cmd.arg("-c")
                .arg("cat")
                .stdout(std::process::Stdio::piped());
            configure_adapter_command(&mut cmd, adapter, dir.path(), &dir.path().join("gw.sock"));
            let child = spawn_with_handoff(
                &mut cmd,
                Handoff::resolve(
                    &store,
                    adapter,
                    &wirken_gateway::leak::LeakMatcher::new(),
                    None,
                )
                .unwrap(),
            )
            .unwrap();
            let out =
                tokio::time::timeout(std::time::Duration::from_secs(20), child.wait_with_output())
                    .await
                    .expect("stdin was not closed")
                    .unwrap();
            let received = Handoff::read_from(&out.stdout[..]).unwrap();
            assert_eq!(sorted(received.names()), sorted(names.iter().copied()));
        }
    }

    /// A credential no longer allowed to its adapter stops the hand-off.
    #[test]
    fn a_credential_not_allowed_to_its_adapter_refuses_the_handoff() {
        let dir = tempfile::tempdir().unwrap();
        let store = full_vault(dir.path());
        store
            .update_binding_exclusive("slack-app-token", std::time::Duration::from_secs(1), |b| {
                let mut b = b.clone();
                b.revoke(&wirken_vault::Destination::Adapter("slack".into()));
                Some(b)
            })
            .unwrap();
        let refused = Handoff::resolve(
            &store,
            "slack",
            &wirken_gateway::leak::LeakMatcher::new(),
            None,
        )
        .err()
        .unwrap();
        assert_eq!(refused, vec!["slack-app-token".to_string()]);
        assert!(
            Handoff::resolve(
                &store,
                "discord",
                &wirken_gateway::leak::LeakMatcher::new(),
                None
            )
            .is_ok()
        );
    }

    /// A credential bound to a model provider is refused at adapter
    /// handoff even when its binding also names that adapter, and the
    /// refusal is recorded on the credentials lane.
    #[test]
    fn a_provider_bound_credential_is_refused_at_adapter_handoff() {
        use wirken_audit::{CREDENTIALS_SESSION, SessionEvent, SessionId, SessionLog as _};
        let dir = tempfile::tempdir().unwrap();
        let store = full_vault(dir.path());
        store
            .update_binding_exclusive("slack-token", std::time::Duration::from_secs(1), |b| {
                let mut b = b.clone();
                b.grant(crate::commands::destinations::provider(
                    "anthropic",
                    "https://api.anthropic.com",
                ));
                Some(b)
            })
            .unwrap();
        let log = wirken_audit::SqliteSessionLog::open_in_memory().unwrap();
        let refused = Handoff::resolve(
            &store,
            "slack",
            &wirken_gateway::leak::LeakMatcher::new(),
            Some(&log),
        )
        .err()
        .unwrap();
        assert_eq!(refused, vec!["slack-token".to_string()]);
        let rows = log
            .get_since(&log.handle_for(SessionId::new(CREDENTIALS_SESSION)), 0)
            .unwrap();
        assert!(rows.iter().any(|r| matches!(
            &r.event,
            SessionEvent::CredentialDestinationRefused {
                credential,
                destination_kind,
                destination,
                ..
            } if credential == "slack-token"
                && destination_kind == "adapter"
                && destination == "slack"
        )));
    }
}
