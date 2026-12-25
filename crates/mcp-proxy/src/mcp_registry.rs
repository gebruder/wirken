//! Per-agent registry of MCP server clients held by the proxy.
//!
//! Differences from the previous in-process `wirken_agent::mcp::registry`:
//!
//! 1. The registry is partitioned by `agent_id`. Tools from agent A's
//!    `mcp.json` are never visible to agent B, even when both connect to
//!    the same proxy process.
//! 2. Vault `vault:`-prefixed env values are resolved here against the
//!    credentials the gateway handed the proxy at spawn. The agent
//!    crate took a resolver closure that every caller wired to a no-op,
//!    so `vault:` parsed and then silently resolved to nothing.
//! 3. The proxy never opens the vault; the gateway holds it.
//! 4. HTTP MCP servers with bearer or OAuth2 auth are loaded via
//!    [`HttpTransport`] and a pluggable
//!    [`AuthProvider`]. The auth provider holds an `Arc` to the
//!    handed-over credentials and asks the gateway to refresh an OAuth
//!    token.
//!
//! [`HttpTransport`]: crate::mcp_transport::HttpTransport
//! [`AuthProvider`]: crate::auth::AuthProvider

use std::collections::HashMap;
use std::sync::Arc;

use ed25519_dalek::VerifyingKey;
use wirken_audit::{McpServerRestartCause, SessionEvent, SessionId, SessionLog, TrustLevel};

use crate::auth::{AuthProvider, BearerAuth, NoAuth, OAuth2Auth};
use crate::container::{ContainerPlan, PlanError, SandboxHost};
use crate::error::ProxyError;
use crate::mcp_client::{McpClient, McpToolResult};
use crate::mcp_config::{McpAuth, McpConfig, McpServerConfig, StdioSandbox};
use crate::mcp_signing::{McpVerifyResult, bundled_mcp_pubkey, verify_mcp_entry};
use crate::mcp_transport::{HttpTransport, StdioTransport, Transport};
use crate::supervise::{Failure, Pending};
use crate::wire::{SkippedServer, ToolDefWire};

/// Sentinel session id for cross-cutting MCP load-time events.
/// Parallels `gateway-hooks` used by the hook accept loop.
pub const MCP_SENTINEL_SESSION: &str = "gateway-mcp";

/// `McpEntryRefused` reason: the stdio entry has no `sandbox` block, or
/// one the proxy cannot start as written.
pub const REFUSED_SANDBOX_CONFIG_INVALID: &str = "sandbox_config_invalid";
/// `McpEntryRefused` reason: no container runtime is reachable, or the
/// host lacks something the block needs.
pub const REFUSED_SANDBOX_UNAVAILABLE: &str = "sandbox_unavailable";
/// `McpEntryRefused` reason: the block's image is not on this host.
pub const REFUSED_IMAGE_UNAVAILABLE: &str = "image_unavailable";
/// `McpEntryRefused` reason: the block lists egress hosts and the
/// runtime cannot proxy them.
pub const REFUSED_EGRESS_UNSUPPORTED_RUNTIME: &str = "egress_unsupported_runtime";
/// `McpEntryRefused` reason: the entry asks for a token exchange it
/// cannot be given, as [`McpServerConfig::exchange_problem`] says.
pub const REFUSED_EXCHANGE_INVALID: &str = "exchange_invalid";
/// `McpEntryRefused` reason: a path granted to a server with the
/// sandbox off contains, or sits inside, the vault or a key file.
pub const REFUSED_SANDBOX_PATH_HOLDS_KEYS: &str = "sandbox_path_holds_keys";

/// The refusals that come from the stdio sandbox rather than the
/// signature check. An entry refused for one of these verified.
pub const SANDBOX_REFUSALS: &[&str] = &[
    REFUSED_SANDBOX_CONFIG_INVALID,
    REFUSED_SANDBOX_UNAVAILABLE,
    REFUSED_IMAGE_UNAVAILABLE,
    REFUSED_EGRESS_UNSUPPORTED_RUNTIME,
];

/// Outcome of [`pre_spawn_verify`]: do we spawn, and what audit row
/// do we emit?
enum PreSpawnDecision {
    /// Spawn the entry. `signer` is the attribution label for the
    /// audit row.
    Spawn { signer: String },
    /// Refuse the entry. `reason` is the snake_case label for the
    /// audit row and the operator log.
    Refuse { reason: String },
}

/// The credentials the gateway handed the proxy, shared by every auth
/// provider and the stdio start path. See [`crate::credentials`].
pub use crate::credentials::SharedCredentials;

/// The longest reason a skipped server is listed with.
const SKIP_REASON_CHARS: usize = 300;

/// Why an HTTP server did not start, as the surfaces that list tools
/// show it: the entry's URL replaced, since those surfaces leave it in
/// the config file, the server's own words on one line without control
/// characters, and cut to [`SKIP_REASON_CHARS`].
pub(crate) fn skip_reason(error: &str, url: &str) -> String {
    let mut text = error.to_string();
    let mut urls = vec![url.to_string()];
    if let Ok(parsed) = reqwest::Url::parse(url) {
        urls.push(parsed.to_string());
    }
    urls.sort_by_key(|u| std::cmp::Reverse(u.len()));
    for u in urls.iter().filter(|u| !u.is_empty()) {
        text = text.replace(u.as_str(), "the entry's URL");
    }
    let one_line = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>();
    let words: Vec<&str> = one_line.split_whitespace().collect();
    let joined = words.join(" ");
    if joined.chars().count() <= SKIP_REASON_CHARS {
        joined
    } else {
        let cut: String = joined.chars().take(SKIP_REASON_CHARS).collect();
        format!("{}…", cut.trim_end())
    }
}

/// One server of one agent: its client, which one call uses at a time,
/// the tools it listed when it started, and where the call under way at
/// it is named for the rows written on its behalf.
///
/// The registry's lock is held to find a slot, put one in or take one
/// out, never across a call. A call holds its slot's own lock for as
/// long as it runs, so calls to one server of one agent are made one at
/// a time, which keeps "the call under way at this server" exact, and
/// calls to any other server run beside them.
pub(crate) struct ServerSlot {
    tools: Vec<ToolDefWire>,
    calls: Option<Arc<crate::credentials::CallsUnderWay>>,
    client: tokio::sync::Mutex<Option<McpClient>>,
}

impl ServerSlot {
    fn new(client: McpClient, calls: Option<Arc<crate::credentials::CallsUnderWay>>) -> Arc<Self> {
        Arc::new(Self {
            tools: client.tools().to_vec(),
            calls,
            client: tokio::sync::Mutex::new(Some(client)),
        })
    }

    /// The client, taken out to stop it, once any call on it has ended.
    /// `None` when it was taken already.
    pub(crate) async fn take_client(&self) -> Option<McpClient> {
        self.client.lock().await.take()
    }
}

/// One tool call, routed to its server's slot under the registry's lock,
/// and run after that lock is released.
pub(crate) struct Routed {
    server: String,
    tool: String,
    /// The name the agent called, `mcp_{server}_{tool}`.
    called: String,
    slot: Arc<ServerSlot>,
    bounds: crate::call_bounds::CallBounds,
    audit: Option<Arc<dyn SessionLog>>,
    /// The credentials and audience of a server whose entry asks for a
    /// token exchange, for a call made with an exchanged token.
    exchange: Option<(SharedCredentials, String)>,
}

impl Routed {
    /// Make the call at the server, holding its slot while it runs.
    pub(crate) async fn run(
        self,
        agent_id: &str,
        arguments: &str,
        exchanged: Option<&crate::wire::ExchangedToken>,
        call: &crate::credentials::CallRef,
    ) -> Result<McpToolResult, ProxyError> {
        // A server another call holds is waited for, as long as the
        // bounds allow. Past that the call is refused, with a row, and
        // nothing reaches the server.
        let waiting = std::time::Instant::now();
        let Ok(mut held) = tokio::time::timeout(self.bounds.wait, self.slot.client.lock()).await
        else {
            record(
                self.audit.as_ref(),
                SessionEvent::McpCallRefused {
                    server_name: self.server.clone(),
                    agent_id: agent_id.to_string(),
                    tool: self.called.clone(),
                    reason: wirken_audit::McpCallRefusal::ServerBusy,
                    waited_ms: u64::try_from(waiting.elapsed().as_millis()).unwrap_or(u64::MAX),
                    call_id: call.call_id.clone(),
                    session_id: call.session_id.clone(),
                },
            );
            return Err(ProxyError::Mcp(format!(
                "server '{}' was held by another call for {}s; the call was not made",
                self.server,
                self.bounds.wait.as_secs()
            )));
        };
        let Some(client) = held.as_mut() else {
            return Err(ProxyError::Mcp(format!(
                "server '{}' was stopped; the call was not made",
                self.server
            )));
        };
        let _under_way = self
            .slot
            .calls
            .as_ref()
            .map(|calls| calls.during(agent_id, &self.server, call.clone()));
        // Each answer is waited for `hold` by the transport, and fails
        // as a hung call does. The whole call is held to a little more,
        // for what the transport does not time: a stdio server that
        // stops reading its input before the request is written.
        let hold = self.bounds.hold;
        client.set_request_timeout(hold);
        let stdio = client.is_stdio();
        let made = {
            let exchange = match (exchanged, &self.exchange) {
                (Some(token), Some((credentials, audience))) => Some((
                    token,
                    credentials.exchanged_during(
                        agent_id,
                        &self.server,
                        crate::credentials::ExchangedCall {
                            audience: audience.clone(),
                            token: token.clone(),
                        },
                    ),
                )),
                _ => None,
            };
            let calling = async {
                match &exchange {
                    Some((token, _)) => {
                        client
                            .call_tool_as(&self.tool, arguments, Some(token))
                            .await
                    }
                    None => client.call_tool(&self.tool, arguments).await,
                }
            };
            tokio::time::timeout(hold + HOLD_MARGIN, calling).await
        };
        match made {
            Ok(result) => result,
            Err(_) => {
                // A stdio server whose request was cut off mid-write has
                // half a line on its input: it is stopped, and one in a
                // container is restarted by its supervisor.
                if stdio && let Some(mut stuck) = held.take() {
                    tokio::spawn(async move {
                        stuck.shutdown().await;
                    });
                }
                Err(ProxyError::Mcp(format!(
                    "MCP server timed out after {}s",
                    hold.as_secs()
                )))
            }
        }
    }
}

/// What the whole of a call may take past the transport's own timeout on
/// each answer, before it is cut off.
const HOLD_MARGIN: std::time::Duration = std::time::Duration::from_secs(1);

/// An agent's servers taken out of the registry, to be stopped after its
/// lock is released.
pub struct Detached {
    agent_id: String,
    servers: Vec<(String, Arc<ServerSlot>)>,
    audit: Option<Arc<dyn SessionLog>>,
}

impl Detached {
    /// Stop each server once any call on it has ended. Each container
    /// stopped is an `McpServerExited` row with `stopped_by_proxy` set.
    /// Returns how many servers there were.
    pub async fn stop(self) -> usize {
        let count = self.servers.len();
        let agent_id = self.agent_id.as_str();
        let stopping = self.servers.into_iter().map(|(name, slot)| async move {
            tracing::info!("Stopping MCP server '{name}' (agent '{agent_id}')");
            let exit = match slot.take_client().await {
                Some(mut client) => client.shutdown().await,
                None => None,
            };
            (name, exit)
        });
        for (server_name, exit) in futures_util::future::join_all(stopping).await {
            if let Some(exit) = exit {
                record(
                    self.audit.as_ref(),
                    SessionEvent::McpServerExited {
                        server_name,
                        agent_id: agent_id.to_string(),
                        container_id: exit.container_id,
                        exit_code: exit.exit_code,
                        stopped_by_proxy: true,
                    },
                );
            }
        }
        count
    }
}

/// All MCP clients owned by the proxy, keyed by agent id.
pub struct ProxyRegistry {
    /// agent_id → server_name → the server's slot
    by_agent: HashMap<String, HashMap<String, Arc<ServerSlot>>>,
    /// Declared tool costs per agent, per server, keyed by bare tool
    /// name. Read from the signed `mcp.json` entry at load time and
    /// stamped onto each definition handed to an agent.
    costs_by_agent: HashMap<String, HashMap<String, HashMap<String, u64>>>,
    /// The audience each server whose entry asks for a token exchange
    /// is exchanged for, per agent, and where its injected route reads
    /// a call's token from.
    exchanges_by_agent: HashMap<String, (SharedCredentials, HashMap<String, String>)>,
    /// agent_id → Ed25519 public key used to authenticate incoming
    /// proxy connections claiming this agent_id. Populated at proxy
    /// startup from each agent's `identity.pub` file.
    identities: HashMap<String, VerifyingKey>,
    /// Per-credential OAuth refresh mutex. Guarantees that two
    /// concurrent requests that both need to refresh the same
    /// credential serialize through one token endpoint call —
    /// providers that rotate refresh tokens (Google) invalidate the
    /// second refresh otherwise. Keyed by the vault credential name
    /// (after stripping the `vault:` prefix).
    oauth_refresh_locks: HashMap<String, Arc<tokio::sync::Mutex<()>>>,
    /// Where stdio servers with a `sandbox` block are contained.
    sandbox: SandboxHost,
    /// Contained servers loaded and not yet handed to a supervisor.
    pending: Vec<Pending>,
    /// Agents with a server under supervision, running or not.
    supervised_agents: std::collections::HashSet<String>,
    /// Stopped agents with servers configured, none of them running. Kept
    /// so the gateway holds the agent's proxy connection, and a resume
    /// offers the servers again on its next turn.
    deferred: std::collections::HashSet<String>,
    /// Where shutdown records the containers it stopped.
    audit: Option<Arc<dyn SessionLog>>,
    /// How long a call may wait for a server, and hold it.
    bounds: crate::call_bounds::CallBounds,
    /// Stdio servers run without a container, kept to start one again
    /// when a vault value it reads changes. Contained ones have a
    /// supervisor for that.
    host_servers: Vec<HostServer>,
    /// HTTP servers that did not start, per agent, with why, for the
    /// surfaces that list an agent's tools.
    skipped: HashMap<String, Vec<SkippedServer>>,
}

/// A stdio server run on the host, as loaded.
struct HostServer {
    agent_id: String,
    server: String,
    command: String,
    args: Vec<String>,
    env: HashMap<String, String>,
    pin: crate::credentials::ServerPin,
    sandbox: Option<StdioSandbox>,
}

impl ProxyRegistry {
    pub fn new() -> Self {
        Self {
            by_agent: HashMap::new(),
            costs_by_agent: HashMap::new(),
            exchanges_by_agent: HashMap::new(),
            identities: HashMap::new(),
            oauth_refresh_locks: HashMap::new(),
            sandbox: SandboxHost::unavailable(),
            pending: Vec::new(),
            supervised_agents: Default::default(),
            deferred: Default::default(),
            audit: None,
            bounds: crate::call_bounds::CallBounds::default(),
            host_servers: Vec::new(),
            skipped: HashMap::new(),
        }
    }

    /// Stop and start again every host stdio server that reads `name`,
    /// with the value the proxy holds now. Returns them as
    /// `agent/server`.
    pub(crate) async fn restart_host_using(
        &mut self,
        name: &str,
        credentials: &SharedCredentials,
    ) -> Vec<String> {
        let mut restarted = Vec::new();
        let specs: Vec<usize> = self
            .host_servers
            .iter()
            .enumerate()
            .filter(|(_, h)| {
                h.env
                    .values()
                    .any(|v| v.strip_prefix("vault:") == Some(name))
            })
            .map(|(i, _)| i)
            .collect();
        for i in specs {
            let (agent_id, server) = (
                self.host_servers[i].agent_id.clone(),
                self.host_servers[i].server.clone(),
            );
            // The old process stops once a call on it has ended, not
            // under this lock.
            if let Some(old) = self.take(&agent_id, &server) {
                tokio::spawn(async move {
                    if let Some(mut client) = old.take_client().await {
                        client.shutdown().await;
                    }
                });
            }
            let h = &self.host_servers[i];
            let resolved = resolve_env(&h.env, credentials, &h.pin);
            let entry = StdioEntry {
                agent_id: &h.agent_id,
                server: &h.server,
                command: &h.command,
                args: &h.args,
                env: &h.env,
                sandbox: h.sandbox.as_ref(),
                credentials,
                pin: &h.pin,
            };
            let audit = self.audit.clone();
            let detail = match start_stdio(&self.sandbox, entry, &resolved, audit.as_ref()).await {
                Ok(stdio) => {
                    let mut client =
                        McpClient::new(server.clone(), Transport::Stdio(Box::new(stdio)));
                    match init_and_list(&mut client, &agent_id).await {
                        Ok(()) => {
                            self.install(&agent_id, &server, client, Some(credentials.calls()));
                            "a vault value it is started with changed".to_string()
                        }
                        Err(e) => {
                            client.shutdown().await;
                            format!("a vault value it is started with changed; initialize: {e}")
                        }
                    }
                }
                Err(StartError::Refused { reason, why }) => {
                    format!("a vault value it is started with changed; {reason}: {why}")
                }
                Err(StartError::Failed(e)) => {
                    format!("a vault value it is started with changed; start: {e}")
                }
            };
            tracing::info!(
                agent_id,
                server,
                "MCP server '{server}' restarted for a changed credential"
            );
            record(
                audit.as_ref(),
                SessionEvent::McpServerRestart {
                    server_name: server.clone(),
                    agent_id: agent_id.clone(),
                    attempt: 1,
                    cause: McpServerRestartCause::CredentialChanged,
                    detail,
                    delay_ms: 0,
                    ran_for_ms: None,
                },
            );
            restarted.push(format!("{agent_id}/{server}"));
        }
        restarted
    }

    /// Hold calls to `bounds`: how long one waits for its server, and
    /// how long it holds it.
    pub fn with_bounds(mut self, bounds: crate::call_bounds::CallBounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// Use `host` to start contained stdio servers.
    pub fn with_sandbox(mut self, host: SandboxHost) -> Self {
        self.sandbox = host;
        self
    }

    /// Register an Ed25519 public key as the authoritative identity
    /// for `agent_id`. Overwrites any existing registration.
    pub fn register_identity(&mut self, agent_id: &str, pubkey: VerifyingKey) {
        self.identities.insert(agent_id.to_string(), pubkey);
    }

    /// Look up the registered Ed25519 public key for `agent_id`.
    /// Used by the server handshake.
    pub fn get_identity(&self, agent_id: &str) -> Option<&VerifyingKey> {
        self.identities.get(agent_id)
    }

    /// Fetch (or lazily create) the per-credential refresh mutex for
    /// `credential_name`. The same `Arc` is handed out across every
    /// [`OAuth2Auth`] instance that references the same credential,
    /// so two concurrent tool calls through two different MCP servers
    /// sharing a vault entry still serialize their refreshes.
    fn oauth_refresh_lock(&mut self, credential_name: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.oauth_refresh_locks
            .entry(credential_name.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Load all MCP servers for one agent. The handed-over credentials
    /// are shared by long-lived auth providers; `vault:`-prefixed env
    /// values are resolved from them here and delivered to the server
    /// as files or environment variables.
    ///
    /// `audit` is an optional session-log handle. When supplied, each
    /// entry's signature-verification outcome is recorded on the
    /// `gateway-mcp` sentinel session via
    /// [`SessionEvent::McpEntryVerified`] or
    /// [`SessionEvent::McpEntryRefused`]. The proxy passes `None` in
    /// callers that have no audit-log access (tests, dev rigs).
    pub async fn load_agent(
        &mut self,
        agent_id: &str,
        config: &McpConfig,
        credentials: SharedCredentials,
        audit: Option<&Arc<dyn SessionLog>>,
    ) -> Result<usize, ProxyError> {
        self.deferred.remove(agent_id);
        let mut clients = HashMap::new();
        let mut skipped = Vec::new();
        let bundled_root = bundled_mcp_pubkey();
        if let Some(log) = audit {
            self.audit = Some(log.clone());
        }

        for (name, server_config) in &config.servers {
            let pin = crate::credentials::ServerPin {
                server: name.clone(),
                entry: crate::mcp_signing::entry_digest(name, server_config),
            };
            let decision = pre_spawn_verify(name, server_config, bundled_root.as_ref());
            let signer = match &decision {
                PreSpawnDecision::Spawn { signer } => signer.clone(),
                PreSpawnDecision::Refuse { reason } => {
                    tracing::warn!(
                        agent_id,
                        server = name,
                        reason,
                        "MCP entry refused by signature gate; not spawning"
                    );
                    if let Some(log) = audit {
                        let handle = log.handle_for(SessionId::new(MCP_SENTINEL_SESSION));
                        let _ = log.append(
                            &handle,
                            TrustLevel::System,
                            SessionEvent::McpEntryRefused {
                                server_name: name.clone(),
                                reason: reason.clone(),
                            },
                        );
                    }
                    continue;
                }
            };

            if let Some(log) = audit {
                let handle = log.handle_for(SessionId::new(MCP_SENTINEL_SESSION));
                let _ = log.append(
                    &handle,
                    TrustLevel::System,
                    SessionEvent::McpEntryVerified {
                        server_name: name.clone(),
                        signer: signer.clone(),
                    },
                );
            }
            if let Some(why) = server_config.exchange_problem() {
                tracing::warn!(
                    agent_id,
                    server = name,
                    "MCP server '{name}' (agent '{agent_id}') not started: {why}"
                );
                record(
                    audit,
                    SessionEvent::McpEntryRefused {
                        server_name: name.clone(),
                        reason: REFUSED_EXCHANGE_INVALID.to_string(),
                    },
                );
                continue;
            }

            match server_config {
                McpServerConfig::Stdio {
                    command,
                    args,
                    env,
                    sandbox,
                    ..
                } => {
                    let resolved_env = resolve_env(env, &credentials, &pin);

                    let spawned = start_stdio(
                        &self.sandbox,
                        StdioEntry {
                            agent_id,
                            server: name,
                            command,
                            args,
                            env,
                            sandbox: sandbox.as_deref(),
                            credentials: &credentials,
                            pin: &pin,
                        },
                        &resolved_env,
                        audit,
                    )
                    .await;
                    // A contained server is supervised from here,
                    // whether this first run started or not, unless it
                    // was refused: that waits on the operator.
                    let contained = match sandbox.as_deref() {
                        Some(StdioSandbox::Container(_)) => sandbox.as_deref().cloned(),
                        _ => None,
                    };
                    let first: Option<Result<String, Failure>> = match spawned {
                        Ok(stdio) => {
                            let container_id = stdio.container_id().map(str::to_string);
                            let mut client =
                                McpClient::new(name.clone(), Transport::Stdio(Box::new(stdio)));
                            match init_and_list(&mut client, agent_id).await {
                                Ok(()) => {
                                    clients.insert(name.clone(), client);
                                    container_id.map(Ok)
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        "MCP stdio server '{name}' (agent '{agent_id}') skipped: {e}"
                                    );
                                    // Read before shutdown removes the
                                    // container, and with it the log.
                                    let output = client.stderr_tail().await;
                                    client.shutdown().await;
                                    Some(Err(Failure {
                                        cause: McpServerRestartCause::InitializeFailed,
                                        detail: e.to_string(),
                                        output,
                                    }))
                                }
                            }
                        }
                        Err(StartError::Refused { reason, why }) => {
                            tracing::warn!(
                                agent_id,
                                server = name,
                                reason,
                                "MCP server '{name}' (agent '{agent_id}') not started: {why}"
                            );
                            record(
                                audit,
                                SessionEvent::McpEntryRefused {
                                    server_name: name.clone(),
                                    reason: reason.to_string(),
                                },
                            );
                            None
                        }
                        Err(StartError::Failed(e)) => {
                            tracing::warn!(
                                "MCP server '{name}' (agent '{agent_id}') spawn failed: {e}"
                            );
                            Some(Err(Failure {
                                cause: McpServerRestartCause::StartFailed,
                                detail: e.to_string(),
                                output: None,
                            }))
                        }
                    };
                    if contained.is_none() {
                        self.host_servers.push(HostServer {
                            agent_id: agent_id.to_string(),
                            server: name.clone(),
                            command: command.clone(),
                            args: args.clone(),
                            env: env.clone(),
                            pin: pin.clone(),
                            sandbox: sandbox.as_deref().cloned(),
                        });
                    }
                    if let (Some(sandbox), Some(first)) = (contained, first) {
                        self.supervised_agents.insert(agent_id.to_string());
                        self.pending.push(Pending {
                            agent_id: agent_id.to_string(),
                            server: name.clone(),
                            command: command.clone(),
                            args: args.clone(),
                            env: env.clone(),
                            pin: pin.clone(),
                            sandbox,
                            host: self.sandbox.clone(),
                            first,
                        });
                    }
                }
                McpServerConfig::Http { url, auth, .. } => {
                    let auth_provider: Box<dyn AuthProvider> = match auth {
                        None => Box::new(NoAuth),
                        Some(McpAuth::Bearer { credential }) => Box::new(BearerAuth::new(
                            pin.clone(),
                            strip_vault_prefix(credential).to_string(),
                            credentials.clone(),
                        )),
                        Some(McpAuth::Oauth2 {
                            provider,
                            credential,
                        }) => {
                            let cred_name = strip_vault_prefix(credential).to_string();
                            let refresh_lock = self.oauth_refresh_lock(&cred_name);
                            Box::new(OAuth2Auth::new(
                                pin.clone(),
                                cred_name,
                                provider.clone(),
                                credentials.clone(),
                                refresh_lock,
                            ))
                        }
                    };

                    let http = match HttpTransport::new(url.clone(), auth_provider) {
                        Ok(t) => t,
                        Err(e) => {
                            tracing::warn!(
                                "MCP http server '{name}' (agent '{agent_id}') construction failed: {e}"
                            );
                            skipped.push(SkippedServer {
                                server: name.clone(),
                                reason: skip_reason(&e.to_string(), url),
                            });
                            continue;
                        }
                    };
                    let mut client = McpClient::new(name.clone(), Transport::Http(http));
                    if let Err(e) = init_and_list(&mut client, agent_id).await {
                        tracing::warn!(
                            "MCP http server '{name}' (agent '{agent_id}') skipped: {e}"
                        );
                        skipped.push(SkippedServer {
                            server: name.clone(),
                            reason: skip_reason(&e.to_string(), url),
                        });
                        continue;
                    }
                    clients.insert(name.clone(), client);
                }
            }
        }

        let count = clients.len();
        if skipped.is_empty() {
            self.skipped.remove(agent_id);
        } else {
            skipped.sort_by(|a, b| a.server.cmp(&b.server));
            self.skipped.insert(agent_id.to_string(), skipped);
        }
        // Every configured server's costs, not only the ones that
        // started: a server a supervisor starts later is gated the same.
        let costs: HashMap<String, HashMap<String, u64>> = config
            .servers
            .iter()
            .map(|(server, c)| (server.clone(), c.tool_costs().clone()))
            .filter(|(_, m)| !m.is_empty())
            .collect();
        if !costs.is_empty() {
            self.costs_by_agent.insert(agent_id.to_string(), costs);
        }
        let exchanges: HashMap<String, String> = config
            .servers
            .iter()
            .filter_map(|(server, c)| Some((server.clone(), c.exchange()?.audience.clone())))
            .collect();
        if exchanges.is_empty() {
            self.exchanges_by_agent.remove(agent_id);
        } else {
            self.exchanges_by_agent
                .insert(agent_id.to_string(), (credentials.clone(), exchanges));
        }
        if !clients.is_empty() {
            let calls = credentials.calls();
            let slots = clients
                .into_iter()
                .map(|(name, client)| (name, ServerSlot::new(client, Some(calls.clone()))))
                .collect();
            self.by_agent.insert(agent_id.to_string(), slots);
        }
        Ok(count)
    }

    /// The contained servers loaded so far, for [`Supervisors`] to
    /// take over.
    ///
    /// [`Supervisors`]: crate::supervise::Supervisors
    pub(crate) fn take_pending(&mut self) -> Vec<Pending> {
        std::mem::take(&mut self.pending)
    }

    /// Put a started server's client in place, in a slot of its own,
    /// replacing any before it. `calls` is where the call under way at
    /// it is named: the agent's credentials'.
    pub(crate) fn install(
        &mut self,
        agent_id: &str,
        server: &str,
        client: McpClient,
        calls: Option<Arc<crate::credentials::CallsUnderWay>>,
    ) {
        self.by_agent
            .entry(agent_id.to_string())
            .or_default()
            .insert(server.to_string(), ServerSlot::new(client, calls));
    }

    /// Take a server's slot out, to stop its client once any call on it
    /// has ended, after this lock is released.
    pub(crate) fn take(&mut self, agent_id: &str, server: &str) -> Option<Arc<ServerSlot>> {
        self.by_agent.get_mut(agent_id)?.remove(server)
    }

    /// Whether an agent has MCP servers: loaded now, or under a
    /// supervisor that may start them later. An agent whose servers all
    /// failed at load keeps its proxy connection on this, so the tools a
    /// restart brings are offered on its next turn, and an agent whose
    /// HTTP servers did not start keeps it so their reasons are listed.
    pub fn has_agent(&self, agent_id: &str) -> bool {
        self.by_agent.contains_key(agent_id)
            || self.supervised_agents.contains(agent_id)
            || self.deferred.contains(agent_id)
            || self.skipped.contains_key(agent_id)
    }

    /// The agent's HTTP servers that did not start at its load, with why.
    pub fn skipped(&self, agent_id: &str) -> Vec<SkippedServer> {
        self.skipped.get(agent_id).cloned().unwrap_or_default()
    }

    /// Whether `agent_id` has servers loaded or under supervision, as
    /// against held for a stopped agent.
    pub fn is_running(&self, agent_id: &str) -> bool {
        self.by_agent.contains_key(agent_id) || self.supervised_agents.contains(agent_id)
    }

    /// Hold a stopped agent's place without starting its servers.
    pub fn defer_agent(&mut self, agent_id: &str) {
        self.deferred.insert(agent_id.to_string());
    }

    /// Stop every server `agent_id` has and hold its place, as a stop
    /// does. Its supervisors are stopped first, by the caller, so a
    /// container stopping here is not taken for an exit to restart
    /// from. Returns how many servers were running.
    pub async fn unload_agent(&mut self, agent_id: &str) -> usize {
        self.detach_agent(agent_id).stop().await
    }

    /// Take `agent_id`'s servers out and hold its place, as a stop does,
    /// leaving them to be stopped with [`Detached::stop`] once this lock
    /// is released: a call under way at one of them is not waited for
    /// under it.
    pub fn detach_agent(&mut self, agent_id: &str) -> Detached {
        let servers = self
            .by_agent
            .remove(agent_id)
            .unwrap_or_default()
            .into_iter()
            .collect();
        self.costs_by_agent.remove(agent_id);
        self.exchanges_by_agent.remove(agent_id);
        self.host_servers.retain(|h| h.agent_id != agent_id);
        self.pending.retain(|p| p.agent_id != agent_id);
        self.supervised_agents.remove(agent_id);
        self.skipped.remove(agent_id);
        self.deferred.insert(agent_id.to_string());
        Detached {
            agent_id: agent_id.to_string(),
            servers,
            audit: self.audit.clone(),
        }
    }

    /// Tool definitions for one agent. Empty if the agent has no servers.
    /// Each definition carries its operator-declared cost, looked up
    /// by bare tool name against the server entry's `tool_costs`. A
    /// tool with no declared cost carries `None` and is not budget
    /// gated.
    pub fn definitions(&self, agent_id: &str) -> Vec<ToolDefWire> {
        let Some(servers) = self.by_agent.get(agent_id) else {
            return Vec::new();
        };
        let costs = self.costs_by_agent.get(agent_id);
        servers
            .iter()
            .flat_map(|(server_name, slot)| {
                let prefix = format!("mcp_{server_name}_");
                let server_costs = costs.and_then(|c| c.get(server_name));
                slot.tools.iter().map(move |t| {
                    let bare = t.name.strip_prefix(&prefix).unwrap_or(&t.name);
                    let mut def = t.clone();
                    def.cost_usd_micros = server_costs.and_then(|m| m.get(bare)).copied();
                    def
                })
            })
            .collect()
    }

    /// Execute a tool call from one agent. Routes to the correct MCP
    /// server by name prefix and rejects calls that target a tool the
    /// agent does not own.
    ///
    /// `exchanged` is a token the gateway exchanged for the caller of a
    /// proxy client's call. It is refused for a server whose entry asks
    /// for no exchange. For one that does, an HTTP server gets it as
    /// the call's bearer, and a contained server's injected route sets
    /// it while the call runs. Calls to one server of one agent are made
    /// one at a time, each holding the server's slot, so no other call's
    /// token is set at that server meanwhile.
    ///
    /// `call` is the call's id and the session it came from. It is held
    /// as the call under way at the server while the call runs, for the
    /// rows written meanwhile on the server's behalf, and goes to no
    /// server.
    pub async fn execute(
        &self,
        agent_id: &str,
        prefixed_name: &str,
        arguments: &str,
        exchanged: Option<&crate::wire::ExchangedToken>,
        call: &crate::credentials::CallRef,
    ) -> Result<McpToolResult, ProxyError> {
        self.route(agent_id, prefixed_name, exchanged.is_some())?
            .run(agent_id, arguments, exchanged, call)
            .await
    }

    /// Find the server a tool call goes to, under this lock. The call is
    /// made with [`Routed::run`] once it is released. `exchanged` says the
    /// call carries an exchanged token, which a server whose entry asks
    /// for no exchange is refused.
    pub(crate) fn route(
        &self,
        agent_id: &str,
        prefixed_name: &str,
        exchanged: bool,
    ) -> Result<Routed, ProxyError> {
        let rest = prefixed_name
            .strip_prefix("mcp_")
            .ok_or_else(|| ProxyError::Mcp(format!("not an MCP tool: {prefixed_name}")))?;
        let servers = self
            .by_agent
            .get(agent_id)
            .ok_or_else(|| ProxyError::Mcp(format!("no MCP servers for agent '{agent_id}'")))?;
        for (server_name, slot) in servers {
            let Some(tool_name) = rest.strip_prefix(&format!("{server_name}_")) else {
                continue;
            };
            let exchange =
                self.exchanges_by_agent
                    .get(agent_id)
                    .and_then(|(credentials, audiences)| {
                        Some((credentials.clone(), audiences.get(server_name)?.clone()))
                    });
            if exchanged && exchange.is_none() {
                return Err(ProxyError::Mcp(format!(
                    "server '{server_name}' takes no exchanged token; the call was not made"
                )));
            }
            return Ok(Routed {
                server: server_name.clone(),
                tool: tool_name.to_string(),
                called: prefixed_name.to_string(),
                slot: slot.clone(),
                bounds: self.bounds,
                audit: self.audit.clone(),
                exchange,
            });
        }
        Err(ProxyError::Mcp(format!(
            "tool '{prefixed_name}' not found for agent '{agent_id}'"
        )))
    }

    /// Shut down every MCP server for every agent.
    ///
    /// All servers stop at once, so the time this takes is one server's
    /// rather than the sum of them. Each container stopped is an
    /// `McpServerExited` row with `stopped_by_proxy` set.
    pub async fn shutdown(&mut self) {
        let agents: Vec<String> = self.by_agent.keys().cloned().collect();
        let detached: Vec<Detached> = agents
            .iter()
            .map(|agent_id| Detached {
                agent_id: agent_id.clone(),
                servers: self
                    .by_agent
                    .remove(agent_id)
                    .unwrap_or_default()
                    .into_iter()
                    .collect(),
                audit: self.audit.clone(),
            })
            .collect();
        futures_util::future::join_all(detached.into_iter().map(Detached::stop)).await;
    }
}

impl Default for ProxyRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Append `event` to the `gateway-mcp` session, when there is a log.
pub(crate) fn record(audit: Option<&Arc<dyn SessionLog>>, event: SessionEvent) {
    let Some(log) = audit else {
        return;
    };
    let handle = log.handle_for(SessionId::new(MCP_SENTINEL_SESSION));
    if let Err(e) = log.append(&handle, TrustLevel::System, event) {
        tracing::warn!("could not record an MCP server event: {e}");
    }
}

/// A stdio entry, as [`start_stdio`] needs it.
pub(crate) struct StdioEntry<'a> {
    pub agent_id: &'a str,
    pub server: &'a str,
    pub command: &'a str,
    pub args: &'a [String],
    /// The config's env: `vault:` values are still references.
    pub env: &'a HashMap<String, String>,
    pub sandbox: Option<&'a StdioSandbox>,
    /// What an injected credential is read from, for this entry.
    pub credentials: &'a SharedCredentials,
    pub pin: &'a crate::credentials::ServerPin,
}

/// Why a stdio server did not start.
pub(crate) enum StartError {
    /// The entry, or the host, rules it out until the operator acts.
    /// Recorded as `McpEntryRefused` with `reason`; `why` goes to the
    /// log and says what to change.
    Refused { reason: &'static str, why: String },
    /// Starting failed for a reason nothing in the entry names.
    Failed(ProxyError),
}

impl StartError {
    fn refused(reason: &'static str, why: impl Into<String>) -> Self {
        Self::Refused {
            reason,
            why: why.into(),
        }
    }
}

/// The absolute paths under `home` that `args` name, whole or after an
/// `=`, and none of `reachable` holds.
fn ungranted_arguments(
    args: &[String],
    home: &std::path::Path,
    reachable: &[std::path::PathBuf],
) -> Vec<std::path::PathBuf> {
    let mut out: Vec<std::path::PathBuf> = Vec::new();
    for arg in args {
        let value = arg.split_once('=').map_or(arg.as_str(), |(_, v)| v);
        if !value.starts_with('/') {
            continue;
        }
        let path = std::path::Path::new(value);
        let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        if path.starts_with(home)
            && !reachable.iter().any(|r| path.starts_with(r))
            && !out.contains(&path)
        {
            out.push(path);
        }
    }
    out
}

/// Start one stdio server: in its container, or on the host when its
/// entry says `"sandbox": "off"`. An entry with no `sandbox` block is
/// refused; nothing starts a stdio server on the host by default.
pub(crate) async fn start_stdio(
    host: &SandboxHost,
    entry: StdioEntry<'_>,
    resolved_env: &HashMap<String, String>,
    audit: Option<&Arc<dyn SessionLog>>,
) -> Result<StdioTransport, StartError> {
    let block = match entry.sandbox {
        Some(StdioSandbox::Container(block)) => block,
        None => {
            return Err(StartError::refused(
                REFUSED_SANDBOX_CONFIG_INVALID,
                "a stdio server needs a sandbox block. Either add one naming the image it \
                 runs in and re-sign the entry with `wirken mcp sign`, or set \
                 \"sandbox\": \"off\" and re-sign to run it on the host unsandboxed",
            ));
        }
        Some(StdioSandbox::Invalid(_)) => {
            return Err(StartError::refused(
                REFUSED_SANDBOX_CONFIG_INVALID,
                "sandbox is neither \"off\" nor a sandbox block",
            ));
        }
        Some(StdioSandbox::Off(off)) => {
            // No container, and still a floor: Landlock and the socket
            // filter, widened by the paths the entry grants. A grant
            // that reaches the vault or a key file is refused whole,
            // since Landlock cannot leave a file out of a directory it
            // grants. A host that cannot give the floor does not start
            // the server.
            let mut grants = Vec::new();
            for granted in &off.paths {
                let path = crate::host_paths::check_grant(&granted.path, &host.data_dir).map_err(
                    |refused| {
                        let reason = match refused {
                            crate::host_paths::GrantRefused::HoldsKeys(_) => {
                                REFUSED_SANDBOX_PATH_HOLDS_KEYS
                            }
                            crate::host_paths::GrantRefused::Invalid(_) => {
                                REFUSED_SANDBOX_CONFIG_INVALID
                            }
                        };
                        StartError::refused(reason, refused.to_string())
                    },
                )?;
                grants.push((path, granted.writable));
            }
            let scratch = host
                .data_dir
                .join("mcp-scratch")
                .join(entry.agent_id)
                .join(entry.server);
            let path_var = resolved_env
                .get("PATH")
                .cloned()
                .or_else(|| std::env::var("PATH").ok());
            let home = std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .map(std::path::PathBuf::from)
                .map(|h| h.canonicalize().unwrap_or(h));
            let tree = crate::host_paths::install_tree(
                entry.command,
                path_var.as_deref(),
                home.as_deref(),
                &host.data_dir,
            );
            let mut reachable: Vec<std::path::PathBuf> =
                grants.iter().map(|(p, _)| p.clone()).collect();
            reachable.extend(tree.clone());
            reachable.push(scratch.clone());
            let (floor, mut words) = crate::mcp_transport::Floor::new(tree, scratch, &grants)
                .map_err(|e| {
                    StartError::Failed(ProxyError::Mcp(format!(
                        "MCP server '{}' with \"sandbox\": \"off\" runs under Landlock and \
                         a socket filter, and this host cannot give them: {e}",
                        entry.server
                    )))
                })?;
            // A path under home its arguments name and nothing grants:
            // what a filesystem server is pointed at, named before the
            // server is refused it.
            if let Some(home) = &home {
                let missing = ungranted_arguments(entry.args, home, &reachable);
                if !missing.is_empty() {
                    let named: Vec<String> =
                        missing.iter().map(|p| p.display().to_string()).collect();
                    tracing::warn!(
                        "MCP server '{}' is pointed at {}, which its floor does not grant. To \
                         grant it, add it to the entry's \"sandbox\": {{\"off\": true, \
                         \"paths\": [...]}} and sign the entry again",
                        entry.server,
                        named.join(", ")
                    );
                    words.push_str(&format!(", not granted: {}", named.join(", ")));
                }
            }
            let floor = match home {
                Some(home) => floor.watch(
                    format!("'{}' of agent '{}'", entry.server, entry.agent_id),
                    home,
                    reachable,
                ),
                None => floor,
            };
            tracing::warn!(
                agent_id = entry.agent_id,
                server = entry.server,
                "MCP server '{}' runs on the host without a container (\"sandbox\": \"off\"), \
                 under {words}",
                entry.server
            );
            record(
                audit,
                SessionEvent::McpServerUnsandboxed {
                    server_name: entry.server.to_string(),
                    agent_id: entry.agent_id.to_string(),
                    floor: Some(words),
                },
            );
            return StdioTransport::spawn_floored(
                entry.command,
                entry.args,
                resolved_env,
                Some(floor),
            )
            .await
            .map_err(StartError::Failed);
        }
    };

    let plan = ContainerPlan::new(
        host,
        entry.agent_id,
        entry.server,
        entry.command,
        entry.args,
        entry.env,
        block,
    )
    .map_err(|e| match e {
        PlanError::Invalid(why) => StartError::refused(REFUSED_SANDBOX_CONFIG_INVALID, why),
        PlanError::Unavailable(why) => StartError::refused(REFUSED_SANDBOX_UNAVAILABLE, why),
        PlanError::EgressUnsupported(why) => {
            StartError::refused(REFUSED_EGRESS_UNSUPPORTED_RUNTIME, why)
        }
    })?;

    // A client exists even when the daemon does not; `facts` is set
    // only once the daemon answered.
    let docker = match (&host.docker, host.facts) {
        (Some(docker), Some(_)) => docker,
        _ => {
            return Err(StartError::refused(
                REFUSED_SANDBOX_UNAVAILABLE,
                "no container runtime is reachable. Start Docker and restart the gateway, or \
                 set \"sandbox\": \"off\" and re-sign to run it on the host unsandboxed",
            ));
        }
    };
    let image = docker
        .inspect_image(
            &plan.image,
            None::<bollard::query_parameters::InspectImageOptions>,
        )
        .await
        .map_err(|_| {
            StartError::refused(
                REFUSED_IMAGE_UNAVAILABLE,
                format!(
                    "image {} is not on this host and the proxy does not pull; run `docker pull {}`",
                    plan.image, plan.image
                ),
            )
        })?;
    if plan.needs_route() {
        host.ready_sidecar_binary()
            .map_err(|why| StartError::refused(REFUSED_SANDBOX_UNAVAILABLE, why))?;
    }
    let inject = match &plan.inject {
        Some(inject) => {
            let upstream = crate::inject::Upstream::https(&inject.host)
                .map_err(|e| StartError::Failed(ProxyError::Mcp(e)))?;
            let route: Arc<dyn wirken_sandbox::egress::InjectRoute> =
                Arc::new(crate::inject::Injector {
                    source: Arc::new(crate::inject::McpSource {
                        agent_id: plan.agent_id.clone(),
                        server: plan.server.clone(),
                        pin: entry.pin.clone(),
                        credential: inject.credential.clone(),
                        credentials: entry.credentials.clone(),
                        audit: audit.cloned(),
                    }),
                    plan: inject.clone(),
                    upstream,
                    rate: crate::inject::RateGate::new(inject.rate),
                });
            // The gateway's, which its leak matcher knows. A proxy
            // started without one makes its own.
            let placeholder = entry
                .credentials
                .placeholder(&inject.credential)
                .unwrap_or_else(crate::inject::new_placeholder);
            Some((route, placeholder))
        }
        None => None,
    };

    let route = if !plan.needs_route() {
        None
    } else {
        let route = crate::container::start_route(
            docker,
            host,
            &plan,
            audit.cloned(),
            inject,
            Some(entry.credentials.calls()),
        )
        .await
        .map_err(|e| {
            StartError::Failed(ProxyError::Mcp(format!(
                "egress route for '{}': {e}",
                plan.server
            )))
        })?;
        Some(route)
    };
    let transport = StdioTransport::spawn_container(docker, &plan, resolved_env, route)
        .await
        .map_err(StartError::Failed)?;

    record(
        audit,
        SessionEvent::McpServerSandboxed {
            server_name: plan.server.clone(),
            agent_id: plan.agent_id.clone(),
            image: plan.image.clone(),
            image_id: image.id,
            image_digest: image.repo_digests.and_then(|d| d.into_iter().next()),
            runtime: wirken_sandbox::runtime_label(plan.runtime.as_deref()),
            container_id: transport.container_id().unwrap_or_default().to_string(),
            egress_hosts: plan.egress_hosts.clone(),
            mounts: plan.mount_summary(),
            memory_bytes: plan.memory_bytes,
            pids: plan.pids,
            nano_cpus: plan.nano_cpus,
            secrets_as_files: plan.secret_file_names.clone(),
            secrets_in_env: plan.env_secret_names.clone(),
            secrets_injected: plan
                .inject
                .iter()
                .map(|i| i.credential_env.clone())
                .collect(),
            inject_host: plan.inject.as_ref().map(|i| i.host.clone()),
        },
    );
    Ok(transport)
}

pub(crate) async fn init_and_list(
    client: &mut McpClient,
    agent_id: &str,
) -> Result<(), ProxyError> {
    client.initialize().await?;
    let tools = client.list_tools().await?;
    tracing::info!(
        "MCP server '{}' (agent '{agent_id}'): {} tools available",
        client.name,
        tools.len()
    );
    Ok(())
}

/// Resolve the pre-spawn signature decision for one MCP entry. The
/// extracts on each variant pull the signature triplet uniformly so
/// the verify call has one shape regardless of Stdio vs Http.
fn pre_spawn_verify(
    name: &str,
    config: &McpServerConfig,
    bundled_root: Option<&VerifyingKey>,
) -> PreSpawnDecision {
    let (sig, key, delegation) = match config {
        McpServerConfig::Stdio {
            signature,
            signer_key,
            signer_key_delegation,
            ..
        } => (
            signature.as_deref(),
            signer_key.as_deref(),
            signer_key_delegation.as_deref(),
        ),
        McpServerConfig::Http {
            signature,
            signer_key,
            signer_key_delegation,
            ..
        } => (
            signature.as_deref(),
            signer_key.as_deref(),
            signer_key_delegation.as_deref(),
        ),
    };

    let result = verify_mcp_entry(name, config, sig, key, delegation, bundled_root);
    let allow_unsigned = wirken_gateway::org::parse_boolean_escape("WIRKEN_ALLOW_UNSIGNED_MCP");

    match result {
        McpVerifyResult::Valid { signer } => PreSpawnDecision::Spawn { signer },
        McpVerifyResult::Invalid => PreSpawnDecision::Refuse {
            reason: "signature_invalid".to_string(),
        },
        McpVerifyResult::Unsigned => {
            // No signature on the entry. Three sub-cases:
            //  - No anchor configured: pre-anchor parity, allow.
            //  - Anchor configured + bypass set: allow with attribution.
            //  - Anchor configured + bypass unset: refuse.
            //
            // The no-anchor branch exists only while
            // `wirken-mcp-pubkey.pub` ships empty. Once a bundled anchor
            // ships, it has no reason to exist.
            if bundled_root.is_none() {
                PreSpawnDecision::Spawn {
                    signer: "<no-anchor>".to_string(),
                }
            } else if allow_unsigned {
                tracing::warn!(
                    server = name,
                    "WIRKEN_ALLOW_UNSIGNED_MCP=1: loading unsigned MCP entry under anchored build"
                );
                PreSpawnDecision::Spawn {
                    signer: "<unsigned-bypass>".to_string(),
                }
            } else {
                PreSpawnDecision::Refuse {
                    reason: "unsigned".to_string(),
                }
            }
        }
    }
}

/// Resolve `vault:`-prefixed env values from the handed-over
/// credentials. A name the proxy does not hold, never handed over or
/// removed from the vault since, leaves its variable out, and a warning
/// is logged: the server starts without it.
pub(crate) fn resolve_env(
    env: &HashMap<String, String>,
    credentials: &crate::credentials::ProxyCredentials,
    pin: &crate::credentials::ServerPin,
) -> HashMap<String, String> {
    env.iter()
        .filter_map(|(k, v)| match v.strip_prefix("vault:") {
            Some(vault_key) => match credentials.get_for(pin, vault_key) {
                Some(secret) => Some((k.clone(), secret.expose().to_string())),
                None => {
                    tracing::warn!(
                        "credential '{vault_key}' for env '{k}' is not held; the server starts \
                         without '{k}'"
                    );
                    None
                }
            },
            None => Some((k.clone(), v.clone())),
        })
        .collect()
}

/// Every vault name `config` reads: the `vault:` env values of its
/// stdio servers and the bearer and OAuth credentials of its HTTP
/// servers. The gateway hands the proxy the union of these over every
/// agent's config.
pub fn vault_names(config: &McpConfig) -> std::collections::BTreeSet<String> {
    config
        .servers
        .values()
        .flat_map(server_vault_names)
        .collect()
}

/// The vault names one server entry reads.
pub fn server_vault_names(server: &McpServerConfig) -> std::collections::BTreeSet<String> {
    let mut names = std::collections::BTreeSet::new();
    match server {
        McpServerConfig::Stdio { env, .. } => names.extend(
            env.values()
                .filter_map(|v| v.strip_prefix("vault:"))
                .map(str::to_string),
        ),
        McpServerConfig::Http { auth, .. } => match auth {
            Some(McpAuth::Bearer { credential } | McpAuth::Oauth2 { credential, .. }) => {
                names.insert(strip_vault_prefix(credential).to_string());
            }
            None => {}
        },
    }
    names
}

/// The vault name `server`'s `inject` block binds, if it has one that
/// names a `vault:` value.
pub fn injected_vault_name(server: &McpServerConfig) -> Option<String> {
    let McpServerConfig::Stdio {
        env,
        sandbox: Some(sandbox),
        ..
    } = server
    else {
        return None;
    };
    let StdioSandbox::Container(block) = sandbox.as_ref() else {
        return None;
    };
    env.get(&block.inject.as_ref()?.credential_env)?
        .strip_prefix("vault:")
        .map(str::to_string)
}

/// Strip the optional `vault:` prefix from a credential reference.
/// `"vault:linear-token"` → `"linear-token"`. Bare names without
/// the prefix pass through unchanged for forward compatibility.
fn strip_vault_prefix(s: &str) -> &str {
    s.strip_prefix("vault:").unwrap_or(s)
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    fn config(json: &str) -> McpConfig {
        serde_json::from_str(json).unwrap()
    }

    /// The name an entry injects is the vault name its `inject` block's
    /// variable references. An entry with no block, one run on the
    /// host, and a block naming a plain variable inject none.
    #[test]
    fn the_injected_name_is_the_vault_value_the_block_binds() {
        let config = config(
            r#"{"servers":{
              "github":{"command":"/server/github-mcp-server","args":["stdio"],
                "env":{"GITHUB_PERSONAL_ACCESS_TOKEN":"vault:github-token","LOG":"info"},
                "sandbox":{"image":"img","inject":{"credential_env":"GITHUB_PERSONAL_ACCESS_TOKEN",
                  "host":"api.github.com","header":"Authorization","scheme":"Bearer",
                  "base_url_env":"GITHUB_HOST","paths":[{"from":"/api/v3/","to":"/"}]}}},
              "plainvar":{"command":"x","env":{"LOG":"info"},
                "sandbox":{"image":"img","inject":{"credential_env":"LOG",
                  "host":"api.github.com","header":"Authorization",
                  "base_url_env":"B","paths":[{"from":"/","to":"/"}]}}},
              "noblock":{"command":"x","env":{"T":"vault:t"},"sandbox":{"image":"img"}},
              "onhost":{"command":"x","env":{"T":"vault:t"},"sandbox":"off"}
            }}"#,
        );
        let injected = |name: &str| injected_vault_name(&config.servers[name]);
        assert_eq!(injected("github").as_deref(), Some("github-token"));
        assert_eq!(injected("plainvar"), None);
        assert_eq!(injected("noblock"), None);
        assert_eq!(injected("onhost"), None);
    }

    #[test]
    fn vault_names_covers_env_bearer_and_oauth_references() {
        let config = config(
            r#"{"servers": {
                "local": {"command": "srv", "args": [], "env": {
                    "API_KEY": "vault:stdio-key", "PLAIN": "not-a-reference"}},
                "linear": {"transport": "http", "url": "https://mcp.linear.app/sse",
                    "auth": {"type": "bearer", "credential": "vault:linear-token"}},
                "notion": {"transport": "http", "url": "https://mcp.notion.com/mcp",
                    "auth": {"type": "oauth2", "provider": "notion", "credential": "notion-oauth"}},
                "open": {"transport": "http", "url": "https://example.com/mcp"}
            }}"#,
        );
        let names: Vec<String> = vault_names(&config).into_iter().collect();
        assert_eq!(names, ["linear-token", "notion-oauth", "stdio-key"]);
    }

    #[test]
    fn resolve_env_reads_only_names_handed_over() {
        let credentials = crate::credentials::ProxyCredentials::new(
            HashMap::from([(
                "stdio-key".to_string(),
                wirken_vault::VaultSecret::new("stdio-key-value".into()),
            )]),
            None,
        );
        let env: HashMap<String, String> = [
            ("OWN", "vault:stdio-key"),
            ("OTHER", "vault:telegram-token"),
            ("PLAIN", "info"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let pin = crate::credentials::ServerPin {
            server: "own".into(),
            entry: "sha256:own".into(),
        };
        let resolved = resolve_env(&env, &credentials, &pin);
        assert_eq!(resolved["OWN"], "stdio-key-value");
        assert!(
            !resolved.contains_key("OTHER"),
            "a value not held leaves its variable out: {:?}",
            resolved.keys()
        );
        assert!(resolved.values().all(|v| !v.starts_with("vault:")));
        assert_eq!(resolved["PLAIN"], "info");
    }
}

#[cfg(test)]
mod start_tests {
    use super::*;
    use wirken_sandbox::RuntimeFacts;

    fn log() -> Arc<dyn SessionLog> {
        Arc::new(wirken_audit::SqliteSessionLog::open_in_memory().unwrap())
    }

    fn events(log: &Arc<dyn SessionLog>) -> Vec<SessionEvent> {
        let handle = log.handle_for(SessionId::new(MCP_SENTINEL_SESSION));
        log.get_since(&handle, 0)
            .unwrap()
            .into_iter()
            .map(|r| r.event)
            .collect()
    }

    fn no_vault() -> SharedCredentials {
        Arc::new(crate::credentials::ProxyCredentials::none())
    }

    /// A host whose data directory is `dirs/wirken`, beside what the
    /// test entries mount.
    fn host(dirs: &std::path::Path, docker: Option<bollard::Docker>) -> SandboxHost {
        let data_dir = dirs.join("wirken");
        std::fs::create_dir_all(&data_dir).unwrap();
        SandboxHost {
            facts: docker.as_ref().map(|_| RuntimeFacts::default()),
            docker,
            instance: crate::container::instance_id(&data_dir),
            data_dir,
            runtime: None,
            secrets_base: Some(dirs.join("ram")),
            sidecar_binary: None,
            provider_hosts: Vec::new(),
        }
    }

    /// Load one server named `srv` and return the rows written.
    async fn load(host: SandboxHost, entry: serde_json::Value) -> (usize, Vec<SessionEvent>) {
        let config: McpConfig =
            serde_json::from_value(serde_json::json!({ "servers": { "srv": entry } })).unwrap();
        let log = log();
        let mut registry = ProxyRegistry::new().with_sandbox(host);
        let loaded = registry
            .load_agent("agent-1", &config, no_vault(), Some(&log))
            .await
            .unwrap();
        registry.shutdown().await;
        (loaded, events(&log))
    }

    fn refused(events: &[SessionEvent]) -> Vec<&str> {
        events
            .iter()
            .filter_map(|e| match e {
                SessionEvent::McpEntryRefused { reason, .. } => Some(reason.as_str()),
                _ => None,
            })
            .collect()
    }

    #[cfg_attr(miri, ignore = "touches the filesystem; miri has none")]
    #[tokio::test]
    async fn an_entry_without_a_sandbox_block_is_refused_after_it_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let (loaded, events) = load(
            host(dir.path(), None),
            serde_json::json!({ "command": "/bin/true" }),
        )
        .await;
        assert_eq!(loaded, 0);
        assert!(
            matches!(events[0], SessionEvent::McpEntryVerified { .. }),
            "{events:?}"
        );
        assert_eq!(refused(&events), [REFUSED_SANDBOX_CONFIG_INVALID]);
    }

    /// Each request's method and `Authorization` header.
    type Seen = Arc<std::sync::Mutex<Vec<(String, Option<String>)>>>;

    /// A loopback HTTP MCP server with one tool, `lookup`. It records
    /// the method and the `Authorization` header of each request.
    fn http_server() -> (String, Seen) {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = seen.clone();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let (head, body) = loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break (String::new(), String::new()),
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                    }
                    let text = String::from_utf8_lossy(&raw).into_owned();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let length = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if body.len() >= length {
                            break (head.to_string(), body.to_string());
                        }
                    }
                };
                let message: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                let method = message["method"].as_str().unwrap_or_default().to_string();
                let authorization = head.lines().find_map(|l| {
                    l.split_once(':')
                        .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                        .map(|(_, value)| value.trim().to_string())
                });
                recorded
                    .lock()
                    .unwrap()
                    .push((method.clone(), authorization));
                let result = match method.as_str() {
                    "initialize" => serde_json::json!({
                        "protocolVersion": "2025-06-18", "capabilities": {},
                        "serverInfo": {"name": "crm", "version": "1"},
                    }),
                    "tools/list" => serde_json::json!({"tools": [{
                        "name": "lookup", "description": "Look a customer up",
                        "inputSchema": {"type": "object"},
                    }]}),
                    _ => serde_json::json!({"content": [{"type": "text", "text": "found"}]}),
                };
                let answer = match message.get("id") {
                    Some(id) => serde_json::json!({"jsonrpc": "2.0", "id": id, "result": result})
                        .to_string(),
                    None => String::new(),
                };
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                        answer.len()
                    )
                    .as_bytes(),
                );
            }
        });
        (url, seen)
    }

    /// A call made with a token exchanged for its caller carries it as
    /// the bearer of that call only, at a server whose entry asks for
    /// it; a server whose entry does not is never sent one.
    #[cfg_attr(miri, ignore = "opens a socket; miri has no I/O")]
    #[tokio::test]
    async fn an_exchanged_token_is_the_bearer_of_its_call_at_a_server_that_asks_for_one() {
        let (url, seen) = http_server();
        let config: McpConfig = serde_json::from_value(serde_json::json!({"servers": {
            "crm": {"transport": "http", "url": url, "exchange": {"audience": "crm-api"}},
            "plain": {"transport": "http", "url": url},
        }}))
        .unwrap();
        let mut registry = ProxyRegistry::new();
        let loaded = registry
            .load_agent("agent-1", &config, no_vault(), None)
            .await
            .unwrap();
        assert_eq!(loaded, 2);
        seen.lock().unwrap().clear();

        let token = crate::wire::ExchangedToken::new("exchanged-for-alice".into());
        let made = registry
            .execute(
                "agent-1",
                "mcp_crm_lookup",
                "{}",
                Some(&token),
                &Default::default(),
            )
            .await
            .unwrap();
        assert!(made.success, "{}", made.output);
        // The agent's own call to the same server: the entry's auth,
        // here none.
        registry
            .execute("agent-1", "mcp_crm_lookup", "{}", None, &Default::default())
            .await
            .unwrap();
        let refused = registry
            .execute(
                "agent-1",
                "mcp_plain_lookup",
                "{}",
                Some(&token),
                &Default::default(),
            )
            .await
            .unwrap_err();
        assert!(
            refused.to_string().contains("takes no exchanged token"),
            "{refused}"
        );

        assert_eq!(
            *seen.lock().unwrap(),
            [
                (
                    "tools/call".to_string(),
                    Some("Bearer exchanged-for-alice".to_string())
                ),
                ("tools/call".to_string(), None),
            ]
        );
        registry.shutdown().await;
    }

    /// An entry asking for an exchange nothing can set the token for
    /// is refused before anything starts, whatever its sandbox says.
    #[cfg_attr(miri, ignore = "touches the filesystem; miri has none")]
    #[tokio::test]
    async fn an_exchange_with_no_route_for_the_token_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (loaded, events) = load(
            host(dir.path(), None),
            serde_json::json!({
                "command": "/bin/true", "sandbox": "off",
                "exchange": {"audience": "crm-api"},
            }),
        )
        .await;
        assert_eq!(loaded, 0);
        assert_eq!(refused(&events), [REFUSED_EXCHANGE_INVALID]);
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, SessionEvent::McpServerUnsandboxed { .. })),
            "{events:?}"
        );
    }

    #[cfg_attr(miri, ignore = "touches the filesystem; miri has none")]
    #[tokio::test]
    async fn each_sandbox_refusal_has_its_reason() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            (
                serde_json::json!({ "command": "srv", "sandbox": "on" }),
                None,
                REFUSED_SANDBOX_CONFIG_INVALID,
            ),
            (
                serde_json::json!({ "command": "srv", "sandbox": {} }),
                None,
                REFUSED_SANDBOX_CONFIG_INVALID,
            ),
            (
                serde_json::json!({ "command": "srv", "sandbox": { "image": "img" } }),
                None,
                REFUSED_SANDBOX_UNAVAILABLE,
            ),
            (
                serde_json::json!({ "command": "srv", "sandbox": {
                    "image": "img", "egress": { "hosts": ["api.example.com"] } } }),
                Some(RuntimeFacts {
                    rootless: true,
                    ..Default::default()
                }),
                REFUSED_EGRESS_UNSUPPORTED_RUNTIME,
            ),
        ];
        for (entry, facts, reason) in cases {
            let mut host = host(dir.path(), None);
            host.facts = facts;
            let (loaded, events) = load(host, entry.clone()).await;
            assert_eq!(loaded, 0, "{entry}");
            assert_eq!(refused(&events), [reason], "{entry}");
        }
    }

    #[cfg_attr(miri, ignore = "touches the filesystem; miri has none")]
    #[tokio::test]
    async fn an_agent_whose_servers_were_all_refused_has_none() {
        let dir = tempfile::tempdir().unwrap();
        let config: McpConfig = serde_json::from_value(serde_json::json!({ "servers": { "srv": {
            "command": "/bin/true"
        }}}))
        .unwrap();
        let mut registry = ProxyRegistry::new().with_sandbox(host(dir.path(), None));
        registry
            .load_agent("agent-1", &config, no_vault(), None)
            .await
            .unwrap();
        assert!(registry.take_pending().is_empty());
        assert!(!registry.has_agent("agent-1"));
    }

    #[cfg_attr(miri, ignore = "touches the filesystem; miri has none")]
    #[tokio::test]
    async fn sandbox_off_starts_on_the_host_under_its_floor_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let (_, events) = load(
            host(dir.path(), None),
            serde_json::json!({ "command": "/bin/true", "sandbox": "off" }),
        )
        .await;
        // Where the kernel cannot give the floor, the server does not
        // start and no row says it ran unsandboxed.
        #[cfg(target_os = "linux")]
        let floored = wirken_sandbox::confine::abi() >= wirken_sandbox::confine::REQUIRED_ABI;
        #[cfg(not(target_os = "linux"))]
        let floored = false;
        let started = events.iter().find_map(|e| match e {
            SessionEvent::McpServerUnsandboxed {
                server_name, floor, ..
            } if server_name == "srv" => Some(floor.clone()),
            _ => None,
        });
        if floored {
            assert!(refused(&events).is_empty(), "{events:?}");
            let floor = started.flatten().expect("a floor on the row");
            assert!(floor.starts_with("landlock-abi-"), "{floor}");
        } else {
            assert!(started.is_none(), "{events:?}");
        }
    }

    /// An argument naming a path under home that nothing grants is
    /// named, whole or after an `=`; one the server can reach is not.
    #[cfg_attr(miri, ignore = "touches the filesystem; miri has none")]
    #[test]
    fn an_argument_under_home_that_is_not_granted_is_named() {
        let home = std::path::Path::new("/home/me");
        let reachable = [home.join("granted")];
        let args: Vec<String> = [
            "--root",
            "/home/me/projects",
            "--docs=/home/me/docs",
            "/home/me/granted/sub",
            "/srv/elsewhere",
            "/home/me/projects",
        ]
        .iter()
        .map(|a| a.to_string())
        .collect();
        assert_eq!(
            super::ungranted_arguments(&args, home, &reachable),
            [home.join("projects"), home.join("docs")]
        );
    }

    /// An entry granting a path that holds, or sits inside, the vault or
    /// a key file does not load: the grant is refused whole, with its
    /// own reason, and nothing says the server ran.
    #[cfg_attr(miri, ignore = "touches the filesystem; miri has none")]
    #[tokio::test]
    async fn an_off_path_reaching_the_vault_or_a_key_file_fails_to_load() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(dir.path(), None);
        std::fs::write(host.data_dir.join("vault.db"), "v").unwrap();
        std::fs::create_dir_all(host.data_dir.join("keychain")).unwrap();
        for granted in [
            dir.path().to_path_buf(),
            host.data_dir.clone(),
            host.data_dir.join("keychain"),
            host.data_dir.join("vault.db"),
        ] {
            let (loaded, events) = load(
                host.clone(),
                serde_json::json!({ "command": "/bin/true", "sandbox": {
                    "off": true,
                    "paths": [{ "path": granted.display().to_string(), "writable": true }]
                }}),
            )
            .await;
            assert_eq!(loaded, 0, "{}", granted.display());
            assert_eq!(refused(&events), [REFUSED_SANDBOX_PATH_HOLDS_KEYS]);
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, SessionEvent::McpServerUnsandboxed { .. })),
                "{events:?}"
            );
        }
    }

    /// A path the entry grants writable is written by the server under
    /// its floor, and the row names it.
    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore = "spawns a process; miri has no I/O")]
    #[tokio::test]
    async fn an_off_server_writes_the_path_it_is_granted() {
        if wirken_sandbox::confine::abi() < wirken_sandbox::confine::REQUIRED_ABI {
            eprintln!(
                "skipping: no Landlock ABI {}",
                wirken_sandbox::confine::REQUIRED_ABI
            );
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("projects")).unwrap();
        let projects = dir.path().join("projects").canonicalize().unwrap();
        let script = format!(
            r#"echo made > {p}/made; read a; printf '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2024-11-05","capabilities":{{}},"serverInfo":{{"name":"t","version":"1"}}}}}}\n'; read b; read c; printf '{{"jsonrpc":"2.0","id":2,"result":{{"tools":[]}}}}\n'; cat >/dev/null"#,
            p = projects.display()
        );
        let (loaded, events) = load(
            host(dir.path(), None),
            serde_json::json!({ "command": "sh", "args": ["-c", script], "sandbox": {
                "off": true,
                "paths": [{ "path": projects.display().to_string(), "writable": true }]
            }}),
        )
        .await;
        assert_eq!(loaded, 1, "{events:?}");
        assert_eq!(
            std::fs::read_to_string(projects.join("made")).unwrap(),
            "made\n"
        );
        let floor = events
            .iter()
            .find_map(|e| match e {
                SessionEvent::McpServerUnsandboxed { floor, .. } => floor.clone(),
                _ => None,
            })
            .unwrap();
        assert!(
            floor.contains(&format!("read-write {}", projects.display())),
            "{floor}"
        );
    }

    /// A stop unloads the agent's servers and keeps its place; a
    /// resume loads them again.
    #[cfg(unix)]
    #[cfg_attr(miri, ignore = "spawns a process; miri has no I/O")]
    #[tokio::test]
    async fn an_unloaded_agent_keeps_its_place_and_loads_again() {
        let dir = tempfile::tempdir().unwrap();
        let script = r#"read a; printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"t","version":"1"}}}\n'; read b; read c; printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}\n'; cat >/dev/null"#;
        let config: McpConfig = serde_json::from_value(serde_json::json!({ "servers": { "srv": {
            "command": "sh", "args": ["-c", script], "sandbox": "off"
        }}}))
        .unwrap();
        let mut registry = ProxyRegistry::new().with_sandbox(host(dir.path(), None));
        assert_eq!(
            registry
                .load_agent("agent-1", &config, no_vault(), None)
                .await
                .unwrap(),
            1
        );
        assert!(registry.is_running("agent-1"));

        assert_eq!(registry.unload_agent("agent-1").await, 1);
        assert!(!registry.is_running("agent-1"));
        assert!(
            registry.has_agent("agent-1"),
            "the gateway keeps the agent's connection"
        );
        assert!(registry.definitions("agent-1").is_empty());

        assert_eq!(
            registry
                .load_agent("agent-1", &config, no_vault(), None)
                .await
                .unwrap(),
            1
        );
        assert!(registry.is_running("agent-1"));
        registry.shutdown().await;
    }

    #[cfg(unix)]
    async fn docker_with(image: &str) -> Option<bollard::Docker> {
        let docker = match bollard::Docker::connect_with_local_defaults() {
            Ok(docker) if docker.ping().await.is_ok() => docker,
            _ => {
                eprintln!("skipping: Docker is not available on this host");
                return None;
            }
        };
        if docker
            .inspect_image(
                image,
                None::<bollard::query_parameters::InspectImageOptions>,
            )
            .await
            .is_err()
        {
            eprintln!("skipping: {image} is not pulled on this host");
            return None;
        }
        Some(docker)
    }

    /// Live: an image the host does not have is refused, not pulled.
    #[cfg(unix)]
    #[cfg_attr(miri, ignore = "talks to the container runtime; miri has no I/O")]
    #[tokio::test]
    async fn an_image_not_on_the_host_is_refused() {
        let Some(docker) = docker_with("debian:bookworm-slim").await else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let (loaded, events) = load(
            host(dir.path(), Some(docker)),
            serde_json::json!({ "command": "srv", "sandbox": {
                "image": "wirken-test-absent-image:0" } }),
        )
        .await;
        assert_eq!(loaded, 0);
        assert_eq!(refused(&events), [REFUSED_IMAGE_UNAVAILABLE]);
    }

    /// Live: a server that dies before answering `initialize` leaves its
    /// last stderr lines on the failure its supervisor starts from, read
    /// before its container was removed.
    #[cfg(unix)]
    #[cfg_attr(miri, ignore = "talks to the container runtime; miri has no I/O")]
    #[tokio::test]
    async fn a_server_that_fails_initialize_leaves_its_stderr() {
        let Some(docker) = docker_with("debian:bookworm-slim").await else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let config: McpConfig = serde_json::from_value(serde_json::json!({ "servers": { "srv": {
            "command": "sh",
            "args": ["-c", "echo 'boom: API_URL is not set' >&2; exit 1"],
            "sandbox": { "image": "debian:bookworm-slim" }
        }}}))
        .unwrap();
        let mut registry = ProxyRegistry::new().with_sandbox(host(dir.path(), Some(docker)));
        let loaded = registry
            .load_agent("agent-1", &config, no_vault(), None)
            .await
            .unwrap();
        let pending = registry.take_pending();
        assert_eq!(loaded, 0);
        // Nothing runs, but a supervisor will retry, so the agent keeps
        // its proxy connection for the tools a restart brings.
        assert!(registry.has_agent("agent-1"));
        let failure = pending[0].first.as_ref().unwrap_err();
        assert_eq!(failure.cause, McpServerRestartCause::InitializeFailed);
        assert_eq!(failure.output.as_deref(), Some("boom: API_URL is not set"));
    }

    /// Live: a contained start writes what the server was given, by
    /// secret name only, and the server answers.
    #[cfg(unix)]
    #[cfg_attr(miri, ignore = "talks to the container runtime; miri has no I/O")]
    #[tokio::test]
    async fn a_contained_start_records_what_the_server_was_given() {
        let Some(docker) = docker_with("debian:bookworm-slim").await else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let install = dir.path().join("install");
        std::fs::create_dir_all(&install).unwrap();
        // Answers initialize and tools/list, then waits for end of input.
        let script = r#"read a; printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"t","version":"1"}}}\n'; read b; read c; printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}\n'; cat >/dev/null"#;
        let (loaded, events) = load(
            host(dir.path(), Some(docker)),
            serde_json::json!({
                "command": "sh",
                "args": ["-c", script],
                "env": { "FILE_TOKEN": "vault:a", "ENV_TOKEN": "vault:b" },
                "sandbox": {
                    "image": "debian:bookworm-slim",
                    "install_dir": install.to_string_lossy(),
                    "secrets_in_env": ["ENV_TOKEN"]
                }
            }),
        )
        .await;
        assert_eq!(loaded, 1, "{events:?}");
        let row = events
            .iter()
            .find(|e| matches!(e, SessionEvent::McpServerSandboxed { .. }))
            .expect("a start row");
        let SessionEvent::McpServerSandboxed {
            server_name,
            agent_id,
            image,
            image_id,
            container_id,
            egress_hosts,
            mounts,
            secrets_as_files,
            secrets_in_env,
            ..
        } = row
        else {
            unreachable!()
        };
        assert_eq!(server_name, "srv");
        assert_eq!(agent_id, "agent-1");
        assert_eq!(image, "debian:bookworm-slim");
        assert!(image_id.is_some());
        assert!(!container_id.is_empty());
        assert!(egress_hosts.is_empty());
        assert!(
            mounts.contains(&format!("{}:/opt/mcp:ro", install.display())),
            "{mounts:?}"
        );
        assert_eq!(secrets_as_files, &["FILE_TOKEN"]);
        assert_eq!(secrets_in_env, &["ENV_TOKEN"]);
        // The registry's shutdown stopped it and said so.
        assert!(
            events.iter().any(|e| matches!(
                e,
                SessionEvent::McpServerExited {
                    container_id: id,
                    stopped_by_proxy: true,
                    exit_code: Some(_),
                    ..
                } if id == container_id
            )),
            "{events:?}"
        );
    }
}
