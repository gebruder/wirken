//! `AgentFactory`: the only public way to construct an [`Agent`].
//!
//! The factory holds per-agent static configuration (workspace,
//! LLM config, API key, skills, MCP client, permissions) plus a
//! shared session log. Inbound messages are routed by the gateway
//! to `factory.wake(agent_id, session_id)`, which returns an
//! `Arc<Mutex<Agent>>` whose conversation has been reconstructed
//! from the session log via [`Agent::from_session_log`].
//!
//! ## Per-conversation isolation
//!
//! The session id format is `{agent_id}/{channel}/{conversation_id}`.
//! [`session_id_for`] is the canonical helper. Two channels routed
//! to the same agent get separate sessions and separate conversation
//! state. Keying on the full triple is what keeps a multi-channel
//! agent from mashing every conversation into one history.
//!
//! ## Cache contract
//!
//! An LRU cache (default 64 entries) keyed by session id holds the
//! `Arc<Mutex<Agent>>` for hot sessions. The cache is a pure
//! optimization: cache-hit and cache-miss MUST produce identical
//! session log output. The `WIRKEN_CACHE_MODE=drop` env var bypasses
//! the cache for the entire factory lifetime; the CI test uses it
//! to assert behavioral equivalence.
//!
//! ## Concurrency
//!
//! The cache uses double-checked locking. Construction (replay from
//! the session log) happens outside the cache mutex so other threads
//! waking different sessions are not blocked. Two threads racing on
//! the same session id may both construct, but only one inserts —
//! the second discards its build and returns the cached entry.
//! Subsequent callers serialize through the inner `Mutex<Agent>` on
//! the cached entry, which is the existing single-writer guarantee.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex, Weak};

use lru::LruCache;
use tokio::sync::Mutex as AsyncMutex;
use wirken_audit::{ApprovalScopeKind, SessionEvent, SessionId, SessionLog};
use wirken_gateway::agent_config::SubagentCeiling;
use wirken_gateway::budget::{BudgetConfig, BudgetStore};
use wirken_gateway::org::OrgPermissions;
use wirken_gateway::permissions::{PermissionStore, PermissionTier};

use crate::error::AgentError;
use crate::llm::LlmConfig;
use crate::mcp::McpProxyClient;
use crate::runtime::{Agent, SUBAGENT_SESSION_MARKER, ToolGate};
use crate::skill::Skill;

/// A lock a panic poisoned, found while waking an agent.
fn poisoned<T>(_: std::sync::PoisonError<T>) -> AgentError {
    AgentError::Wake("a lock was poisoned by an earlier panic; restart the gateway".into())
}

/// Default LRU capacity. 64 hot sessions per process — covers
/// chatty Slack DM bots and most expected workloads. Override with
/// `WIRKEN_AGENT_CACHE_SIZE`.
const DEFAULT_CACHE_CAPACITY: usize = 64;

/// Build the canonical session id for `(agent_id, channel,
/// conversation_id)`. Format is human-readable for debugging:
/// `{agent_id}/{channel}/{conversation_id}`. None of the supported
/// channel conversation_ids contain `/`, so collisions are not a
/// concern in practice. Reserved sentinels `__system__` and
/// `__pre_migration__` are unaffected: they don't go through this
/// helper.
///
/// A sub-agent's session is its parent's id plus a `#sub-N` suffix,
/// and the id is read for that suffix: the budget a session is charged
/// to and how deep it nests. A conversation id is the channel's, so a
/// marker in one is written as `%23sub-` and a channel's session never
/// reads as a sub-agent's.
pub fn session_id_for(agent_id: &str, channel: &str, conversation_id: &str) -> String {
    let conversation_id = conversation_id.replace(SUBAGENT_SESSION_MARKER, "%23sub-");
    format!("{agent_id}/{channel}/{conversation_id}")
}

/// Extract the channel segment from a canonical session id built by
/// [`session_id_for`]. Returns `None` for reserved sentinel ids
/// (`__system__`, `__pre_migration__`) and any id that does not
/// contain at least two `/` separators. Callers that need channel
/// routing should treat `None` as "fall back to the agent's default
/// `llm_config`" — the per-channel override is skipped.
pub(crate) fn channel_from_session_id(session_id: &str) -> Option<&str> {
    let mut parts = session_id.splitn(3, '/');
    let _agent = parts.next()?;
    let channel = parts.next()?;
    // A well-formed session id always has a conversation_id too;
    // require the third part so `{agent}/` prefix-only ids don't
    // accidentally match.
    parts.next()?;
    Some(channel)
}

/// The session a sub-agent session was spawned from, through every
/// level: `{parent}#sub-N#sub-M` gives `{parent}`. Any other id is its
/// own root. A surface that reaches its client by the session the
/// client's turn runs on finds a sub-agent's request by this.
/// The conversation of `channel` a session id built by
/// [`session_id_for`] names, for the session or the root session a
/// sub-agent's descends from. `None` for a session of another channel
/// or one that does not parse, and for one whose conversation would not
/// build the same id back.
pub fn conversation_from_session_id(session_id: &str, channel: &str) -> Option<String> {
    let root = root_session_id(session_id);
    let mut parts = root.splitn(3, '/');
    let (agent, session_channel, encoded) = (parts.next()?, parts.next()?, parts.next()?);
    if session_channel != channel || encoded.is_empty() {
        return None;
    }
    let conversation = encoded.replace("%23sub-", SUBAGENT_SESSION_MARKER);
    (session_id_for(agent, channel, &conversation) == root).then_some(conversation)
}

pub fn root_session_id(session_id: &str) -> &str {
    session_id
        .split_once(SUBAGENT_SESSION_MARKER)
        .map_or(session_id, |(root, _)| root)
}

/// The agent whose budget a session runs on and is charged to. A
/// sub-agent session, at any depth, takes the agent that leads its
/// root session id; every other session takes its own agent.
fn budget_agent_for<'a>(agent_id: &'a str, session_id: &'a str) -> &'a str {
    if !session_id.contains(SUBAGENT_SESSION_MARKER) {
        return agent_id;
    }
    root_session_id(session_id)
        .split('/')
        .next()
        .unwrap_or(agent_id)
}

/// Paired LLM config + API key selected for a specific channel. A
/// provider and its credential are always chosen together, so the
/// factory treats them as one record rather than two parallel maps
/// that can drift out of sync.
///
/// In-memory this struct carries the raw key, matching the default
/// `AgentStaticConfig::api_key` pattern. On-disk config files should
/// instead name a vault slot (`"provider-api-key"` etc.) and let
/// startup resolve the slot to the key material before constructing
/// the `AgentStaticConfig`.
#[derive(Clone, Debug)]
pub struct ChannelOverride {
    pub llm_config: LlmConfig,
    pub api_key: Option<String>,
    /// Vault entry name that resolved to `api_key`. Carried alongside
    /// the secret so the waked Agent can stamp it on every
    /// `LlmRequest` / `LlmResponse` for SIEM correlation. `None` for
    /// overrides whose `api_key` came from a path that doesn't surface
    /// a slot name (raw value, env override).
    pub api_key_credential: Option<String>,
}

/// Per-agent static configuration held by the factory and injected
/// into every waked Agent.
pub struct AgentStaticConfig {
    pub agent_id: String,
    pub workspace: PathBuf,
    pub llm_config: LlmConfig,
    /// Optional per-channel (LLM config + API key) override. When
    /// the waked session id names a channel with an entry in this
    /// map, the factory builds the Agent with that override's
    /// provider and credential instead of the defaults. Missing
    /// channels fall through to the agent-wide defaults. Empty map
    /// means every channel uses the agent-wide defaults.
    #[doc(alias = "per-channel-provider")]
    pub channel_overrides: HashMap<String, ChannelOverride>,
    pub api_key: Option<String>,
    /// Vault entry name that resolved to `api_key`. See
    /// [`ChannelOverride::api_key_credential`]; same role at the
    /// agent-wide-default level.
    pub api_key_credential: Option<String>,
    pub skills: Vec<Skill>,
    /// Long-lived MCP proxy connection shared across every waked
    /// Agent for this agent_id. Concurrent waked Agents serialize
    /// through this Mutex on each MCP call. The contention is
    /// bounded by MCP call latency which already dwarfs lock
    /// acquisition; per-wake fresh MCP connections are a future
    /// optimization if profiling shows it.
    pub mcp_client: Option<Arc<AsyncMutex<McpProxyClient>>>,
    /// Optional Ed25519 signing identity for session attestation.
    /// When set, the harness loop auto-signs the
    /// chain head after every turn that crosses the trigger
    /// threshold. The factory clones this into every waked Agent.
    pub identity: Option<crate::identity::AgentIdentity>,
    /// Child agents this agent may spawn via the built-in
    /// `spawn_subagent` tool, with per-child capability
    /// ceilings. Empty by default. The factory injects a clone into
    /// every waked Agent so the harness can read the ceiling
    /// without re-querying the gateway config store.
    pub allowed_subagents: BTreeMap<String, SubagentCeiling>,
    /// Sandbox configuration for shell exec. Defaults to
    /// `SandboxMode::ExecOnly`. Operators override via
    /// `provider.json` (or per-agent config in a future pass). The
    /// factory clones this into every waked Agent's `ToolRegistry`.
    pub sandbox: crate::sandbox::SandboxConfig,
    /// Per-channel sandbox egress policy from the agent's
    /// `AgentConfig`. Empty means no channel has egress, which is
    /// the deny posture. The factory clones this into every waked
    /// Agent, which re-resolves it per turn against the channel that
    /// turn arrived on.
    pub channel_egress: BTreeMap<String, wirken_gateway::agent_config::ChannelEgress>,
    /// Additional [`InboundInterceptor`]s registered on every waked
    /// Agent for this agent_id, in registration order, after the
    /// built-in slash interceptor. The Arc is shared across wakes —
    /// interceptors hold their own internal state (SQLite handle,
    /// etc.) and are `Send + Sync`. Empty by default; the gateway's
    /// startup wire-up populates this from `wirken_zirkel`'s
    /// bindings table when zirkel is configured.
    ///
    /// [`InboundInterceptor`]: crate::inbound_interceptor::InboundInterceptor
    pub extra_interceptors: Vec<Arc<dyn crate::inbound_interceptor::InboundInterceptor>>,
    /// Path to the zirkel aggregator SQLite database, configured for
    /// agents that carry the librarian skill. The factory calls
    /// [`crate::runtime::Agent::attach_zirkel_db`] on every waked
    /// Agent when this is `Some`. None disables the `sqlite_query`
    /// tool for the agent (the tool returns a clear error if invoked
    /// without the path bound).
    pub zirkel_db_path: Option<PathBuf>,
    /// For an agent in plan mode: the token source over its sign-in
    /// entry, shared by every agent on that entry. Attached to every
    /// waked Agent that runs on the agent-wide defaults. A channel
    /// override never gets it, so an override cannot run on the plan.
    pub plan_token_source: Option<Arc<crate::plan_auth::PlanTokenSource>>,
}

/// Cache mode resolved at factory construction time. Tests pass it
/// explicitly; production code reads `WIRKEN_CACHE_MODE` via
/// [`CacheMode::from_env`] and forwards the result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheMode {
    /// Standard production mode: LRU cache active.
    Cached,
    /// Drop mode: bypass the cache, wake on every call. Used by the
    /// CI test that asserts behavioral equivalence between cached
    /// and uncached operation. Set via `WIRKEN_CACHE_MODE=drop` in
    /// production; passed directly in tests to avoid env-var leakage
    /// across parallel tests.
    Drop,
}

impl CacheMode {
    pub fn from_env() -> Self {
        match std::env::var("WIRKEN_CACHE_MODE").as_deref() {
            Ok("drop") => Self::Drop,
            _ => Self::Cached,
        }
    }
}

/// The agent factory.
/// Budget enforcement resources shared across every waked Agent: the
/// durable spend store and the global-default budget. Injected by the
/// CLI via [`AgentFactory::attach_budget`]; absent when no budget
/// wiring is configured (the gate stays a no-op).
struct BudgetWiring {
    store: Arc<StdMutex<BudgetStore>>,
    config: BudgetConfig,
}

/// The ceiling a parent grants a child it spawns, which
/// [`AgentFactory::wake_subagent`] applies to the child and records
/// on the child's own chain as its `SubagentSessionBound` row.
pub(crate) struct SubagentBinding {
    /// The child's nesting depth, one more than its parent's.
    pub(crate) depth: usize,
    /// The highest tier the child may act at without being refused.
    pub(crate) max_permission_tier: PermissionTier,
    /// The tools the child is offered: the ceiling's allowlist,
    /// narrowed to what the parent asked for when it asked.
    pub(crate) tools_granted: BTreeSet<String>,
    pub(crate) parent_session_id: String,
}

/// Where a newly built agent's sub-agent binding comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BindingSource {
    /// The session's own `SubagentSessionBound` row, if it has one.
    /// Every wake that resumes a session takes this.
    Replay,
    /// The spawn that is creating the session, which binds the agent
    /// once it is built. The lane is empty, so there is nothing to
    /// replay, and reading its absence as a lost binding would be
    /// wrong.
    Spawn,
}

fn already_woken(child_session_id: &str) -> AgentError {
    AgentError::SessionLog(format!(
        "sub-agent session {child_session_id} is already woken; refusing to bind it"
    ))
}

/// What a factory is waking agents for.
///
/// The two differ only where a session's recorded state is
/// incomplete. Running an agent under an unknown constraint has to
/// fail closed, because the agent will act; rebuilding one for
/// inspection has to avoid inventing the constraint, because a guess
/// would be reported as though it were what happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactoryPurpose {
    /// Waking agents that will run.
    Live,
    /// Rebuilding recorded sessions for offline inspection.
    Verify,
}

/// Model key sources by (agent id, channel override).
type ProviderKeys =
    std::sync::RwLock<HashMap<(String, Option<String>), Arc<dyn crate::llm::ProviderKeySource>>>;

pub struct AgentFactory {
    static_configs: HashMap<String, AgentStaticConfig>,
    session_log: Arc<dyn SessionLog>,
    /// The gate every agent this factory wakes runs under.
    permissions: ToolGate,
    /// Org-level tool allow/deny policy, applied before the per-tier
    /// permission check. Shared across every waked Agent because org
    /// policy is a gateway-wide setting, not a per-agent one.
    org_permissions: Option<Arc<OrgPermissions>>,
    /// Cross-channel memory store, shared by every agent this
    /// factory wakes. Interior-mutable and set after construction,
    /// mirroring the other gateway-wide injections. `None` leaves the
    /// memory tools unconfigured.
    memory_store: std::sync::RwLock<Option<Arc<StdMutex<wirken_gateway::memory::MemoryStore>>>>,
    /// Imported-archive store, shared by every agent this factory
    /// wakes. `None` leaves the imported tools unconfigured.
    imported_store: std::sync::RwLock<Option<Arc<StdMutex<wirken_gateway::imported::ImportStore>>>>,
    /// Key for the imported-search query digest, shared by every agent
    /// this factory wakes.
    imported_search_key: std::sync::RwLock<Option<Vec<u8>>>,
    /// External veto-hook dispatcher. Defaults to `NoopDispatcher`
    /// so factories built without a hook layer pay no cost. The CLI
    /// runs `attach_veto_dispatcher` after constructing the factory
    /// to install the real `HookDispatcher` populated by the hooks
    /// accept loop. Interior-mutable so the CLI can install it after
    /// the factory is already in an `Arc`.
    veto_dispatcher: std::sync::RwLock<Arc<dyn wirken_gateway::hook_dispatcher::VetoDispatcher>>,
    /// External egress-hook dispatcher. Defaults to
    /// `NoopEgressDispatcher` so factories built without a hook
    /// layer pay no cost. The CLI runs `attach_egress_dispatcher`
    /// after constructing the factory to install the real
    /// `EgressDispatcher` populated by the hooks accept loop.
    /// Interior-mutable for the same reason as `veto_dispatcher`.
    egress_dispatcher:
        std::sync::RwLock<Arc<dyn wirken_gateway::egress_dispatcher::EgressHookDispatcher>>,
    /// Host-side credential resolver for the `http_request` tool,
    /// injected into every waked Agent. `None` (the default) means a
    /// build with no vault wiring: an `http_request` naming a credential
    /// refuses rather than proceeding. The CLI runs
    /// `attach_credential_resolver` after opening the vault.
    credential_resolver: std::sync::RwLock<Option<Arc<dyn crate::http_tool::CredentialResolver>>>,
    /// Where waked agents keep what `write_file` and `exec` replace.
    /// Set by `attach_workspace_history`.
    workspace_history: std::sync::RwLock<Option<Arc<crate::workspace_history::WorkspaceHistory>>>,
    /// Where each agent reads its model key on every call, by agent id
    /// and channel override (`None` for the agent's own key). An agent
    /// with no entry uses the key in its static config.
    provider_keys: ProviderKeys,
    /// Agents whose `exec` and MCP tool output does not count toward the
    /// `http_request` escalation.
    exempt_exec_mcp_output: std::sync::RwLock<std::collections::HashSet<String>>,
    /// Per-agent limit on `spawn_subagent` calls in one model round.
    /// An agent with no entry uses the default.
    max_spawns_per_round: std::sync::RwLock<HashMap<String, u32>>,
    /// Each agent's `http_request` rate per host, (per minute, burst).
    http_rates: std::sync::RwLock<HashMap<String, (u32, u32)>>,
    /// Credentials granted to each agent's `exec`.
    exec_grants: std::sync::RwLock<HashMap<String, Vec<crate::exec_credentials::ExecGrant>>>,
    /// The stored secrets every waked Agent refuses to let model-authored
    /// content carry. Empty (the default) refuses nothing; the CLI
    /// attaches one seeded from the vault.
    leak_matcher: std::sync::RwLock<Arc<wirken_gateway::leak::LeakMatcher>>,
    /// Default approval gate injected into every waked Agent.
    /// `None` preserves the pre-out-of-band behavior — `NeedsApproval`
    /// short-circuits with a terminal deny. The daemon-mode `wirken
    /// run` path attaches a `CliApprovalGate` here so calls hitting
    /// `NeedsApproval` queue for an operator decision via
    /// `wirken permissions pending approve`. `wirken ask` continues
    /// to attach its own `StdinApprovalGate` per-agent and does NOT
    /// inherit this default.
    /// Default approval gate for sessions that aren't channel-
    /// routable (CLI invocations, cron, subagent paths) and the
    /// fallback for channels with no dedicated gate installed.
    approval_gate: std::sync::RwLock<Option<Arc<dyn crate::approval_gate::ApprovalGate>>>,
    /// Channel-specific approval gate for Telegram sessions
    /// (`{agent}/telegram/{conv}` session-id format). Installed by
    /// `wirken run` when a telegram adapter is registered AND has
    /// an `approval_chat_id` configured. `None` when telegram is
    /// not configured; the factory falls back to `approval_gate`.
    telegram_approval_gate: std::sync::RwLock<Option<Arc<dyn crate::approval_gate::ApprovalGate>>>,
    /// Channel-specific approval gate for Signal sessions
    /// (`{agent}/signal/{conversation_id}`). Set when the gateway
    /// has an `approver_chat` (group/DM conversation id) configured
    /// for the Signal adapter. `None` when Signal is not
    /// configured; the factory falls back to `approval_gate`.
    signal_approval_gate: std::sync::RwLock<Option<Arc<dyn crate::approval_gate::ApprovalGate>>>,
    discord_approval_gate: std::sync::RwLock<Option<Arc<dyn crate::approval_gate::ApprovalGate>>>,
    slack_approval_gate: std::sync::RwLock<Option<Arc<dyn crate::approval_gate::ApprovalGate>>>,
    /// Channel-specific approval gate for webchat sessions
    /// (`{agent}/webchat/{conv}` session-id format). Installed by
    /// the `wirken webchat` command when serving locally; webchat
    /// is loopback-only and bound to the gateway's owner. There is
    /// no per-user allowlist: anything that can reach the loopback
    /// port is treated as the owner.
    sse_approval_gate: std::sync::RwLock<Option<Arc<dyn crate::approval_gate::ApprovalGate>>>,
    /// Channel-specific approval gate for terminal sessions
    /// (`{agent}/terminal/{conv}`), the `wirken chat` client of a
    /// running gateway. Installed by `wirken run`; `None` elsewhere,
    /// and the factory falls back to `approval_gate`.
    terminal_approval_gate: std::sync::RwLock<Option<Arc<dyn crate::approval_gate::ApprovalGate>>>,
    /// Budget enforcement wiring (spend store + global default),
    /// shared across every waked Agent. `None` until the CLI calls
    /// [`Self::attach_budget`]; absent means the budget gate is a
    /// no-op.
    budget_wiring: std::sync::RwLock<Option<BudgetWiring>>,
    /// Configured model-provider hostnames (from `provider.json`,
    /// `agent_config.db`, and `proxy.json`) refused on sandboxed `exec`
    /// egress even under a `"*"` allowlist.
    provider_hosts: std::sync::RwLock<Vec<String>>,
    /// What this factory wakes agents for. See [`FactoryPurpose`].
    purpose: FactoryPurpose,
    cache: StdMutex<LruCache<String, Arc<AsyncMutex<Agent>>>>,
    cache_mode: CacheMode,
    /// `Weak<Self>` of this very factory, captured at construction
    /// via [`Arc::new_cyclic`]. The harness uses this to re-enter
    /// the factory from inside `spawn_subagent`
    /// without leaking the strong Arc into every waked Agent (which
    /// would form an unbreakable cycle through the LRU cache).
    self_weak: Weak<AgentFactory>,
}

impl AgentFactory {
    /// Record the configured model-provider hostnames that every woken
    /// agent's sandboxed `exec` egress must refuse, even under `"*"`.
    pub fn set_provider_hosts(&self, hosts: Vec<String>) {
        if let Ok(mut g) = self.provider_hosts.write() {
            *g = hosts;
        }
    }

    fn all_provider_hosts(&self) -> Result<Vec<String>, AgentError> {
        let mut hosts: std::collections::BTreeSet<String> = self
            .provider_hosts
            .read()
            .map_err(poisoned)?
            .iter()
            .cloned()
            .collect();
        for cfg in self.static_configs.values() {
            if let Some(h) = wirken_gateway::config::host_from_url(&cfg.llm_config.base_url) {
                hosts.insert(h);
            }
            for ov in cfg.channel_overrides.values() {
                if let Some(h) = wirken_gateway::config::host_from_url(&ov.llm_config.base_url) {
                    hosts.insert(h);
                }
            }
        }
        Ok(hosts.into_iter().collect())
    }

    /// Borrow the session log every waked agent appends to.
    ///
    /// The gateway needs it for rows that belong to a conversation
    /// but are not produced by an agent turn, such as the delivery
    /// result an adapter returns after the turn has finished.
    /// The live permission store the factory's agents check, when it
    /// has one: a surface that records a session grant writes here, so
    /// the session's next call sees it without a rebuild.
    pub fn permission_store(&self) -> Option<Arc<StdMutex<PermissionStore>>> {
        match &self.permissions {
            ToolGate::Store(perms) => Some(perms.clone()),
            ToolGate::ReplayOnly => None,
        }
    }

    pub fn session_log(&self) -> Arc<dyn SessionLog> {
        self.session_log.clone()
    }

    /// Create a new factory with the given static configs and
    /// session log, in cached mode with the default capacity.
    /// Convenience for tests and the common production path; the
    /// CLI uses [`Self::with_options`] to wire up `WIRKEN_CACHE_MODE`
    /// and `WIRKEN_AGENT_CACHE_SIZE`.
    pub fn new(
        static_configs: HashMap<String, AgentStaticConfig>,
        session_log: Arc<dyn SessionLog>,
        permissions: Arc<StdMutex<PermissionStore>>,
    ) -> Arc<Self> {
        Self::with_options(
            static_configs,
            session_log,
            permissions,
            None,
            CacheMode::Cached,
            DEFAULT_CACHE_CAPACITY,
        )
    }

    /// Construct with explicit cache mode and capacity. The CLI
    /// reads the env vars (`WIRKEN_CACHE_MODE`,
    /// `WIRKEN_AGENT_CACHE_SIZE`) and forwards them. Tests pass the
    /// mode directly so parallel test runs don't fight over env
    /// state.
    ///
    /// Returns `Arc<Self>` so [`Arc::new_cyclic`] can capture a
    /// `Weak<Self>` reference for the spawn_subagent re-entry path.
    pub fn with_options(
        static_configs: HashMap<String, AgentStaticConfig>,
        session_log: Arc<dyn SessionLog>,
        permissions: Arc<StdMutex<PermissionStore>>,
        org_permissions: Option<Arc<OrgPermissions>>,
        cache_mode: CacheMode,
        cache_capacity: usize,
    ) -> Arc<Self> {
        Self::with_purpose(
            static_configs,
            session_log,
            ToolGate::Store(permissions),
            org_permissions,
            cache_mode,
            cache_capacity,
            FactoryPurpose::Live,
        )
    }

    /// A factory for rebuilding recorded sessions offline. Wakes no
    /// agent that will run, so an incomplete session is reported
    /// rather than guessed at. See [`FactoryPurpose`]. Its agents are
    /// [`ToolGate::ReplayOnly`]: they dispatch no tool.
    pub fn for_verify(
        static_configs: HashMap<String, AgentStaticConfig>,
        session_log: Arc<dyn SessionLog>,
    ) -> Arc<Self> {
        Self::with_purpose(
            static_configs,
            session_log,
            ToolGate::ReplayOnly,
            None,
            CacheMode::Drop,
            1,
            FactoryPurpose::Verify,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_purpose(
        static_configs: HashMap<String, AgentStaticConfig>,
        session_log: Arc<dyn SessionLog>,
        permissions: ToolGate,
        org_permissions: Option<Arc<OrgPermissions>>,
        cache_mode: CacheMode,
        cache_capacity: usize,
        purpose: FactoryPurpose,
    ) -> Arc<Self> {
        if cache_mode == CacheMode::Drop {
            tracing::info!("AgentFactory: cache disabled (drop mode)");
        }
        let capacity = NonZeroUsize::new(cache_capacity)
            .unwrap_or_else(|| NonZeroUsize::new(DEFAULT_CACHE_CAPACITY).unwrap());
        Arc::new_cyclic(|weak| Self {
            static_configs,
            session_log,
            permissions,
            org_permissions,
            veto_dispatcher: std::sync::RwLock::new(Arc::new(
                wirken_gateway::hook_dispatcher::NoopDispatcher,
            )),
            egress_dispatcher: std::sync::RwLock::new(Arc::new(
                wirken_gateway::egress_dispatcher::NoopEgressDispatcher,
            )),
            memory_store: std::sync::RwLock::new(None),
            imported_store: std::sync::RwLock::new(None),
            imported_search_key: std::sync::RwLock::new(None),
            credential_resolver: std::sync::RwLock::new(None),
            workspace_history: std::sync::RwLock::new(None),
            provider_keys: Default::default(),
            exempt_exec_mcp_output: Default::default(),
            max_spawns_per_round: Default::default(),
            http_rates: Default::default(),
            exec_grants: Default::default(),
            provider_hosts: Default::default(),
            leak_matcher: std::sync::RwLock::new(
                Arc::new(wirken_gateway::leak::LeakMatcher::new()),
            ),
            approval_gate: std::sync::RwLock::new(None),
            telegram_approval_gate: std::sync::RwLock::new(None),
            signal_approval_gate: std::sync::RwLock::new(None),
            discord_approval_gate: std::sync::RwLock::new(None),
            slack_approval_gate: std::sync::RwLock::new(None),
            sse_approval_gate: std::sync::RwLock::new(None),
            terminal_approval_gate: std::sync::RwLock::new(None),
            budget_wiring: std::sync::RwLock::new(None),
            purpose,
            cache: StdMutex::new(LruCache::new(capacity)),
            cache_mode,
            self_weak: weak.clone(),
        })
    }

    /// Install a default approval gate for every Agent this factory
    /// wakes. Called by `wirken run` once, after the
    /// `PendingApprovalQueue` is built and the permissions-IPC
    /// accept loop is bound. Per-agent overrides (e.g. `wirken ask`
    /// attaching its own `StdinApprovalGate`) take precedence because
    /// they call `agent.set_approval_gate` AFTER the factory injects
    /// this default.
    pub fn attach_default_approval_gate(&self, gate: Arc<dyn crate::approval_gate::ApprovalGate>) {
        *self.approval_gate.write().unwrap() = Some(gate);
    }

    /// Install the Telegram-specific approval gate. Sessions whose
    /// id parses with channel `"telegram"` route through this gate;
    /// other sessions fall back to the default gate. The factory
    /// picks the gate at wake; a gate never dispatches on channel
    /// itself.
    pub fn attach_telegram_approval_gate(&self, gate: Arc<dyn crate::approval_gate::ApprovalGate>) {
        *self.telegram_approval_gate.write().unwrap() = Some(gate);
    }

    /// Install the Signal-specific approval gate. Sessions whose
    /// id parses with channel `"signal"` will route through this
    /// gate; everything else falls back to the default.
    pub fn attach_signal_approval_gate(&self, gate: Arc<dyn crate::approval_gate::ApprovalGate>) {
        *self.signal_approval_gate.write().unwrap() = Some(gate);
    }

    /// Install the gate for sessions on channel `"discord"`.
    pub fn attach_discord_approval_gate(&self, gate: Arc<dyn crate::approval_gate::ApprovalGate>) {
        *self.discord_approval_gate.write().unwrap() = Some(gate);
    }

    /// Install the gate for sessions on channel `"slack"`.
    pub fn attach_slack_approval_gate(&self, gate: Arc<dyn crate::approval_gate::ApprovalGate>) {
        *self.slack_approval_gate.write().unwrap() = Some(gate);
    }

    /// Install the SSE webchat approval gate. Sessions whose id
    /// parses with channel `"webchat"` route through this gate.
    /// Installed by the `wirken webchat` command when constructing
    /// the per-process registry; standalone tools that don't run
    /// webchat leave it unset and webchat-channel sessions (which
    /// shouldn't exist in those contexts anyway) fall back to the
    /// default gate.
    pub fn attach_sse_approval_gate(&self, gate: Arc<dyn crate::approval_gate::ApprovalGate>) {
        *self.sse_approval_gate.write().unwrap() = Some(gate);
    }

    /// Install the terminal approval gate. Sessions whose id parses
    /// with channel `"terminal"` route through this gate.
    pub fn attach_terminal_approval_gate(&self, gate: Arc<dyn crate::approval_gate::ApprovalGate>) {
        *self.terminal_approval_gate.write().unwrap() = Some(gate);
    }

    /// Pick the right gate for a session id. Channel-specific
    /// gates win when installed for the session's channel;
    /// everything else falls back to the default gate. `None`
    /// means no gate is configured at all (NeedsApproval fails
    /// terminally — pre-bf974c9 behavior).
    fn approval_gate_for(
        &self,
        session_id: &str,
    ) -> Result<Option<Arc<dyn crate::approval_gate::ApprovalGate>>, AgentError> {
        match channel_from_session_id(session_id) {
            Some("telegram") => {
                if let Some(g) = self
                    .telegram_approval_gate
                    .read()
                    .map_err(poisoned)?
                    .clone()
                {
                    return Ok(Some(g));
                }
            }
            Some("signal") => {
                if let Some(g) = self.signal_approval_gate.read().map_err(poisoned)?.clone() {
                    return Ok(Some(g));
                }
            }
            Some("discord") => {
                if let Some(g) = self.discord_approval_gate.read().map_err(poisoned)?.clone() {
                    return Ok(Some(g));
                }
            }
            Some("slack") => {
                if let Some(g) = self.slack_approval_gate.read().map_err(poisoned)?.clone() {
                    return Ok(Some(g));
                }
            }
            Some("webchat") => {
                if let Some(g) = self.sse_approval_gate.read().map_err(poisoned)?.clone() {
                    return Ok(Some(g));
                }
            }
            Some("terminal") => {
                if let Some(g) = self
                    .terminal_approval_gate
                    .read()
                    .map_err(poisoned)?
                    .clone()
                {
                    return Ok(Some(g));
                }
            }
            _ => {}
        }
        Ok(self.approval_gate.read().map_err(poisoned)?.clone())
    }

    /// Install the veto-hook dispatcher. Called by the CLI after the
    /// hooks accept loop has built the dispatcher and connected the
    /// active set. Subsequent calls to [`Self::wake`] inject this
    /// dispatcher into every constructed Agent. Idempotent; the
    /// last writer wins.
    /// Install the cross-channel memory store. Called by the CLI
    /// after opening it, before any agent is woken.
    /// Install the imported-archive store. Called by the CLI once the
    /// store is open; a process that never calls it wakes agents whose
    /// imported tools read nothing.
    /// Install the key imported-search audit rows digest under. A
    /// process that never calls it leaves the digest off those rows
    /// rather than writing an unkeyed one.
    pub fn attach_imported_search_key(&self, key: Vec<u8>) {
        if let Ok(mut g) = self.imported_search_key.write() {
            *g = Some(key);
        }
    }

    pub fn attach_imported_store(
        &self,
        store: Arc<StdMutex<wirken_gateway::imported::ImportStore>>,
    ) {
        if let Ok(mut g) = self.imported_store.write() {
            *g = Some(store);
        }
    }

    pub fn attach_memory_store(&self, store: Arc<StdMutex<wirken_gateway::memory::MemoryStore>>) {
        if let Ok(mut g) = self.memory_store.write() {
            *g = Some(store);
        }
    }

    pub fn attach_veto_dispatcher(
        &self,
        dispatcher: Arc<dyn wirken_gateway::hook_dispatcher::VetoDispatcher>,
    ) {
        *self.veto_dispatcher.write().unwrap() = dispatcher;
    }

    fn current_veto_dispatcher(
        &self,
    ) -> Result<Arc<dyn wirken_gateway::hook_dispatcher::VetoDispatcher>, AgentError> {
        Ok(self.veto_dispatcher.read().map_err(poisoned)?.clone())
    }

    /// Install the post-execution egress-hook dispatcher. Same
    /// shape and life cycle as [`Self::attach_veto_dispatcher`].
    pub fn attach_egress_dispatcher(
        &self,
        dispatcher: Arc<dyn wirken_gateway::egress_dispatcher::EgressHookDispatcher>,
    ) {
        *self.egress_dispatcher.write().unwrap() = dispatcher;
    }

    fn current_egress_dispatcher(
        &self,
    ) -> Result<Arc<dyn wirken_gateway::egress_dispatcher::EgressHookDispatcher>, AgentError> {
        Ok(self.egress_dispatcher.read().map_err(poisoned)?.clone())
    }

    /// Install the host-side credential resolver used by `http_request`.
    /// Applied to every subsequently-waked Agent. Same interior-mutable
    /// life cycle as [`Self::attach_egress_dispatcher`].
    /// Read `agent_id`'s model key from `source` on every call: its own
    /// key with `channel` `None`, or that channel override's.
    pub fn attach_provider_key(
        &self,
        agent_id: &str,
        channel: Option<&str>,
        source: Arc<dyn crate::llm::ProviderKeySource>,
    ) {
        self.provider_keys
            .write()
            .unwrap()
            .insert((agent_id.to_string(), channel.map(str::to_string)), source);
    }

    /// Leave `exec` and MCP tool output out of `agent_id`'s
    /// `http_request` escalation.
    pub fn exempt_exec_mcp_output(&self, agent_id: &str) {
        self.exempt_exec_mcp_output
            .write()
            .unwrap()
            .insert(agent_id.to_string());
    }

    /// Limit the `spawn_subagent` calls one model round of `agent_id`
    /// may fan out.
    /// Hold `agent_id`'s `http_request` to `per_minute` a minute per
    /// host, `burst` at once.
    pub fn set_http_rate(&self, agent_id: &str, per_minute: u32, burst: u32) {
        self.http_rates
            .write()
            .unwrap()
            .insert(agent_id.to_string(), (per_minute, burst));
    }

    /// The credentials granted to `agent_id`'s `exec`.
    pub fn set_exec_grants(&self, agent_id: &str, grants: Vec<crate::exec_credentials::ExecGrant>) {
        self.exec_grants
            .write()
            .unwrap()
            .insert(agent_id.to_string(), grants);
    }

    pub fn set_max_spawns_per_round(&self, agent_id: &str, limit: u32) {
        self.max_spawns_per_round
            .write()
            .unwrap()
            .insert(agent_id.to_string(), limit);
    }

    pub fn attach_credential_resolver(
        &self,
        resolver: Arc<dyn crate::http_tool::CredentialResolver>,
    ) {
        *self.credential_resolver.write().unwrap() = Some(resolver);
    }

    /// Keep what the `write_file` and `exec` of every agent waked from
    /// here on replace in its workspace.
    pub fn attach_workspace_history(
        &self,
        history: Arc<crate::workspace_history::WorkspaceHistory>,
    ) {
        *self.workspace_history.write().unwrap() = Some(history);
    }

    /// Install the leak matcher every subsequently-waked Agent checks
    /// model-authored content against.
    pub fn attach_leak_matcher(&self, matcher: Arc<wirken_gateway::leak::LeakMatcher>) {
        *self.leak_matcher.write().unwrap() = matcher;
    }

    /// Install the budget enforcement wiring (spend store + budget
    /// config) shared across every waked Agent. Called once by the CLI
    /// after opening `budget.db` and loading `budget.json`.
    pub fn attach_budget(&self, store: Arc<StdMutex<BudgetStore>>, config: BudgetConfig) {
        *self.budget_wiring.write().unwrap() = Some(BudgetWiring { store, config });
    }

    /// A `Weak<Self>` reference to this factory. Used internally by
    /// `wake` to inject the back-pointer into newly constructed
    /// Agents so they can re-enter the factory from
    /// `spawn_subagent`.
    pub(crate) fn weak(&self) -> Weak<AgentFactory> {
        self.self_weak.clone()
    }

    /// List the agent ids known to this factory.
    pub fn known_agent_ids(&self) -> Vec<String> {
        self.static_configs.keys().cloned().collect()
    }

    /// The skills `agent_id` is built with, as (name, description,
    /// reached by `/name` only), for a surface that lists them without
    /// waking the agent. Empty for an agent this factory does not know.
    pub fn agent_skills(&self, agent_id: &str) -> Vec<(String, String, bool)> {
        self.static_configs
            .get(agent_id)
            .map(|c| {
                c.skills
                    .iter()
                    .filter(|s| s.available)
                    .map(|s| {
                        (
                            s.name.clone(),
                            s.description.clone(),
                            s.disable_model_invocation,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The egress mode `agent_id` has on `channel` as configured, or
    /// `None` when no channel policy is set for it.
    pub fn agent_channel_egress(&self, agent_id: &str, channel: &str) -> Option<String> {
        self.static_configs
            .get(agent_id)
            .and_then(|c| c.channel_egress.get(channel))
            .map(|e| e.mode.clone())
    }

    /// The model and sandbox settings `agent_id` runs with, for a
    /// surface that reports them. `None` for an agent this factory does
    /// not know.
    pub fn agent_settings(
        &self,
        agent_id: &str,
    ) -> Option<(LlmConfig, crate::sandbox::SandboxConfig)> {
        self.static_configs
            .get(agent_id)
            .map(|c| (c.llm_config.clone(), c.sandbox.clone()))
    }

    /// The budget in force for `agent_id`, with what it has spent in the
    /// current window, in USD micros and then in milliseconds of model
    /// time, each when the ledger can be read. `None` when no budget
    /// applies.
    pub fn budget_state(
        &self,
        agent_id: &str,
    ) -> Option<(
        wirken_gateway::budget::AgentBudget,
        Option<u64>,
        Option<u64>,
    )> {
        let wiring = self.budget_wiring.read().ok()?;
        let wiring = wiring.as_ref()?;
        let budget = wiring.config.resolve(agent_id)?;
        let start = budget
            .window
            .window_start(wirken_gateway::budget::now_unix_secs());
        let store = wiring.store.lock().ok();
        let spent = store
            .as_ref()
            .and_then(|s| s.window_spend(agent_id, start).ok());
        let model_millis = store
            .as_ref()
            .and_then(|s| s.window_model_millis(agent_id, start).ok());
        Some((budget, spent, model_millis))
    }

    /// The grants the permission store holds for `agent_id`. `None` when
    /// this factory gates with no store or the store cannot be read.
    pub fn stored_grants(
        &self,
        agent_id: &str,
    ) -> Option<Vec<wirken_gateway::permissions::Approval>> {
        match &self.permissions {
            ToolGate::Store(store) => store.lock().ok()?.list(agent_id).ok(),
            ToolGate::ReplayOnly => None,
        }
    }

    /// The org tool policy every woken agent is gated by, as loaded at
    /// start.
    pub fn org_permissions(&self) -> Option<&OrgPermissions> {
        self.org_permissions.as_deref()
    }

    /// Whether the operator has stopped `agent_id`, read from the
    /// permission store on every call. A factory with no store has no
    /// stopped agents.
    pub fn is_stopped(&self, agent_id: &str) -> bool {
        match &self.permissions {
            ToolGate::Store(perms) => crate::stop::is_stopped(perms, agent_id),
            ToolGate::ReplayOnly => false,
        }
    }

    /// [`Self::is_stopped`] for a report: `None` when the store cannot
    /// be read, where the gate reads stopped.
    pub fn stopped_state(&self, agent_id: &str) -> Option<bool> {
        match &self.permissions {
            ToolGate::Store(perms) => crate::stop::stopped_state(perms, agent_id),
            ToolGate::ReplayOnly => Some(false),
        }
    }

    fn refuse_if_stopped(&self, agent_id: &str) -> Result<(), AgentError> {
        if self.is_stopped(agent_id) {
            return Err(AgentError::AgentStopped {
                agent_id: agent_id.to_string(),
            });
        }
        Ok(())
    }

    /// Whether this factory has a static config for `agent_id`.
    pub fn has_agent(&self, agent_id: &str) -> bool {
        self.static_configs.contains_key(agent_id)
    }

    /// The agent's HTTP MCP servers the proxy did not start, each with
    /// why: empty when it has no proxy connection, `None` while a call
    /// holds the connection.
    pub fn mcp_skipped(
        &self,
        agent_id: &str,
    ) -> Option<Vec<wirken_mcp_proxy::wire::SkippedServer>> {
        let Some(mcp) = self
            .static_configs
            .get(agent_id)
            .and_then(|c| c.mcp_client.as_ref())
        else {
            return Some(Vec::new());
        };
        mcp.try_lock().ok().map(|c| c.skipped().to_vec())
    }

    /// Wake the agent that owns `session_id`. Returns the cached
    /// `Arc<Mutex<Agent>>` if present (cache mode), or a fresh Agent
    /// reconstructed by replaying the session log (cache miss or
    /// drop mode).
    ///
    /// `agent_id` must be a known static config; otherwise returns
    /// `AgentError::ToolNotFound` (slightly abusive but the closest
    /// existing variant; a dedicated `UnknownAgent` would be a
    /// future cleanup).
    pub fn wake(
        &self,
        agent_id: &str,
        session_id: &str,
    ) -> Result<Arc<AsyncMutex<Agent>>, AgentError> {
        self.refuse_if_stopped(agent_id)?;
        // Cache lookup (cached mode only).
        if self.cache_mode == CacheMode::Cached
            && let Some(cached) = self
                .cache
                .lock()
                .map_err(poisoned)?
                .get(session_id)
                .cloned()
        {
            return Ok(cached);
        }

        let agent = self.build_agent(agent_id, session_id, BindingSource::Replay)?;
        let arc = Arc::new(AsyncMutex::new(agent));

        // Insert into cache (cached mode only). Double-checked: if
        // another thread inserted between our lookup and now, return
        // theirs and discard ours.
        if self.cache_mode == CacheMode::Cached {
            let mut cache = self.cache.lock().map_err(poisoned)?;
            if let Some(existing) = cache.get(session_id).cloned() {
                return Ok(existing);
            }
            cache.put(session_id.to_string(), arc.clone());
        }

        Ok(arc)
    }

    /// Wake the child a spawn names, and bind it before anyone can
    /// use it.
    ///
    /// A plain [`Self::wake`] on a child's lane at spawn finds no
    /// binding row, because the spawn has not written it yet, and
    /// treats the lane as a child whose binding was lost. Binding
    /// here, between the build and the return, puts the row on the
    /// child's chain before any caller holds the agent. The agent is
    /// cached only once it is bound, so a bind that fails leaves
    /// nothing behind for a later wake to find clamped but unbound.
    ///
    /// Refuses, binding nothing, a lane that already has rows or a
    /// session id already in the cache. A child's id derives from its
    /// parent's spawn count, so a new spawn names a lane nothing has
    /// written to or woken. Either one means the slot is not new, and
    /// binding over it would put a second ceiling on a chain that may
    /// already be running under the first.
    pub(crate) async fn wake_subagent(
        &self,
        agent_id: &str,
        child_session_id: &str,
        binding: SubagentBinding,
    ) -> Result<Arc<AsyncMutex<Agent>>, AgentError> {
        self.refuse_if_stopped(agent_id)?;
        if self.cache_mode == CacheMode::Cached
            && self
                .cache
                .lock()
                .map_err(poisoned)?
                .contains(child_session_id)
        {
            return Err(already_woken(child_session_id));
        }
        let handle = self
            .session_log
            .handle_for(SessionId::new(child_session_id.to_string()));
        let last = self
            .session_log
            .last_index(&handle)
            .map_err(|e| AgentError::SessionLog(e.to_string()))?;
        if last.is_some() {
            return Err(AgentError::SessionLog(format!(
                "sub-agent session {child_session_id} already has rows; refusing to bind it"
            )));
        }

        let mut agent = self.build_agent(agent_id, child_session_id, BindingSource::Spawn)?;
        agent
            .bind_as_subagent(
                binding.depth,
                binding.max_permission_tier,
                binding.tools_granted,
                &binding.parent_session_id,
            )
            .await?;
        let arc = Arc::new(AsyncMutex::new(agent));

        // Unlike `wake`, an entry that appeared while this one was
        // binding is not handed back. It is another agent on the same
        // lane, one this call did not bind, so the call refuses.
        if self.cache_mode == CacheMode::Cached {
            let mut cache = self.cache.lock().map_err(poisoned)?;
            if cache.contains(child_session_id) {
                return Err(already_woken(child_session_id));
            }
            cache.put(child_session_id.to_string(), arc.clone());
        }

        Ok(arc)
    }

    /// Construct the agent for `session_id` from its session log and
    /// this factory's configuration. Shared by [`Self::wake`] and
    /// [`Self::wake_subagent`]; neither the cache nor the sub-agent
    /// bind is its concern.
    fn build_agent(
        &self,
        agent_id: &str,
        session_id: &str,
        binding: BindingSource,
    ) -> Result<Agent, AgentError> {
        let cfg = self
            .static_configs
            .get(agent_id)
            .ok_or_else(|| AgentError::ToolNotFound(format!("unknown agent_id '{agent_id}'")))?;

        // The limits below are read back from this lane's rows. An
        // altered row still decodes, and a row cut from the end leaves
        // a whole chain without it. An agent woken only to verify the
        // lane reports the break itself.
        if self.purpose == FactoryPurpose::Live {
            let handle = self
                .session_log
                .handle_for(SessionId::new(session_id.to_string()));
            let chain = self
                .session_log
                .verify_to_recorded_head(&handle)
                .map_err(|e| {
                    AgentError::Wake(format!("the session's hash chain could not be read: {e}"))
                })?;
            if let wirken_audit::SessionVerifyResult::Broken {
                seq, actual_hash, ..
            } = chain
            {
                let what = if actual_hash.is_empty() {
                    format!(
                        "the session no longer has its signed head at row {seq}: rows are missing"
                    )
                } else {
                    format!("the session's hash chain is broken at row {seq}")
                };
                return Err(AgentError::Wake(format!(
                    "{what}; run `wirken sessions verify {session_id}`"
                )));
            }
        }

        // Per-channel LLM override. Extract the channel segment
        // from the session id and pick the matching entry from
        // `channel_overrides` — an override carries both the
        // `LlmConfig` and the `api_key` so the agent ends up with
        // the credential that matches the provider it will call.
        // Any non-conforming session id (system sentinels,
        // unit-test short ids) falls back to the defaults.
        let override_for_channel =
            channel_from_session_id(session_id).and_then(|ch| cfg.channel_overrides.get(ch));
        let (llm_config, api_key, api_key_credential) = match override_for_channel {
            Some(ov) => (
                ov.llm_config.clone(),
                ov.api_key.clone(),
                ov.api_key_credential.clone(),
            ),
            None => (
                cfg.llm_config.clone(),
                cfg.api_key.clone(),
                cfg.api_key_credential.clone(),
            ),
        };

        let mut agent = Agent::from_session_log(
            session_id.to_string(),
            cfg.workspace.clone(),
            llm_config,
            api_key,
            api_key_credential,
            self.session_log.clone(),
            cfg.sandbox.clone(),
            self.permissions.clone(),
        )?;
        // Name the agent before anything can gate on it. `agent_id`
        // is the key this config was looked up under, so a sub-agent
        // woken as a different config carries that config's id and is
        // checked against its own grants rather than its caller's.
        agent.set_agent_id(agent_id);
        if override_for_channel.is_none()
            && let Some(source) = &cfg.plan_token_source
        {
            agent.set_plan_token_source(source.clone());
        }
        if let Some(limit) = self
            .max_spawns_per_round
            .read()
            .map_err(poisoned)?
            .get(agent_id)
        {
            agent.set_max_spawns_per_round(*limit);
        }
        if let Some((per_minute, burst)) = self.http_rates.read().map_err(poisoned)?.get(agent_id) {
            agent.set_http_rate(*per_minute, *burst);
        }
        if let Some(grants) = self.exec_grants.read().map_err(poisoned)?.get(agent_id) {
            agent.set_exec_grants(grants.clone());
        }
        if self
            .exempt_exec_mcp_output
            .read()
            .map_err(poisoned)?
            .contains(agent_id)
        {
            agent.set_exempt_exec_mcp_output(true);
        }
        let key_channel = override_for_channel
            .and(channel_from_session_id(session_id))
            .map(str::to_string);
        if let Some(source) = self
            .provider_keys
            .read()
            .map_err(poisoned)?
            .get(&(agent_id.to_string(), key_channel))
        {
            agent.set_api_key_source(source.clone());
        }
        // Before the skills: a skill is checked against it as it loads.
        agent.set_leak_matcher(self.leak_matcher.read().map_err(poisoned)?.clone());
        // Inject the per-agent shared resources.
        agent.attach_skills(cfg.skills.clone())?;
        if let ToolGate::Store(perms) = &self.permissions {
            // Replay session-scoped approval events for this
            // session id so a wake-after-crash re-establishes any
            // grants the operator made before the crash. Persisted
            // approvals are not touched: SQLite is their source of
            // truth and PermissionStore::open already loads them.
            // The replay also drops grants another process ended,
            // which this store may still hold, so a read failure
            // fails the wake.
            replay_session_scoped_approvals(perms, &self.session_log, session_id)?;
        }
        // Replay PhaseEntered / PhaseExited events to re-establish
        // any active phase
        // overlay across the wake. Runs AFTER `attach_skills` so the
        // base `PhasedEffective` is in place: `attach_skills` resets
        // the overlay slot, so the replay's `set_overlay` is the
        // last write. The overlay only denies, so a read failure
        // fails the wake.
        replay_phase_overlay(&mut agent, &self.session_log, session_id)
            .map_err(|e| AgentError::Wake(format!("the active phase could not be read: {e}")))?;
        // A sub-agent session carries its own clamp. Replaying it
        // means a child woken from its session alone comes back
        // constrained, on crash recovery and on offline verify
        // alike. A read failure would leave the agent unclamped, so
        // it fails the wake. A spawn has no row to replay: it binds
        // the agent once this returns.
        if binding == BindingSource::Replay {
            replay_subagent_binding(&mut agent, &self.session_log, session_id, self.purpose)
                .map_err(|e| {
                    AgentError::Wake(format!("the sub-agent's limits could not be read: {e}"))
                })?;
        }
        if let Some(org) = &self.org_permissions {
            agent.set_org_permissions(org.clone());
        }
        agent.set_veto_dispatcher(self.current_veto_dispatcher()?);
        agent.set_egress_dispatcher(self.current_egress_dispatcher()?);
        if let Some(resolver) = self.credential_resolver.read().map_err(poisoned)?.clone() {
            agent.set_credential_resolver(resolver);
        }
        if let Some(history) = self.workspace_history.read().map_err(poisoned)?.clone() {
            agent.set_workspace_history(history);
        }
        if let Some(bw) = self.budget_wiring.read().map_err(poisoned)?.as_ref() {
            // Per-agent override (keyed by the base agent id) beats the
            // global default; an explicit per-agent off opts out.
            //
            // A sub-agent session runs on the budget of the agent at
            // the top of its spawn chain, which is also the agent its
            // calls are charged to (`Agent::budget_key`). Resolving the
            // child's own entry here would check the parent's ledger
            // row against a different ceiling, and a child with no
            // entry would charge nothing at all.
            let budget_agent = budget_agent_for(agent_id, session_id);
            let effective = bw.config.resolve(budget_agent);
            agent.set_budget(effective, Some(bw.store.clone()));
            agent.set_budget_name(if bw.config.agents.contains_key(budget_agent) {
                format!("the budget.json budget agents.{budget_agent}")
            } else {
                "the budget.json default budget".to_string()
            });
        }
        if let Some(gate) = self.approval_gate_for(session_id)? {
            agent.set_approval_gate(gate);
        }
        if let Some(mcp) = &cfg.mcp_client {
            agent.attach_mcp(mcp.clone());
        }
        if let Some(identity) = &cfg.identity {
            agent.attach_identity(identity.clone());
        }
        // Hand the freshly built Agent its own factory back-pointer
        // plus the per-agent subagent ceilings
        // so the spawn_subagent intercept inside the harness loop
        // can validate and dispatch a child without re-querying
        // the gateway config store.
        agent.attach_factory(self.weak());
        agent.attach_subagent_ceilings(cfg.allowed_subagents.clone());
        agent.set_channel_egress(cfg.channel_egress.clone());
        agent.set_provider_hosts(self.all_provider_hosts()?);
        if let Some(store) = self.imported_store.read().ok().and_then(|g| g.clone()) {
            agent.set_imported_store(store);
        }
        if let Some(key) = self.imported_search_key.read().ok().and_then(|g| g.clone()) {
            agent.set_imported_search_key(key);
        }
        if let Some(store) = self.memory_store.read().ok().and_then(|g| g.clone()) {
            agent.set_memory_store(store);
        }
        for interceptor in &cfg.extra_interceptors {
            agent.attach_interceptor(interceptor.clone());
        }
        if let Some(path) = &cfg.zirkel_db_path {
            agent.attach_zirkel_db(path.clone());
        }

        Ok(agent)
    }

    /// Test-only: whether `session_id` is in the cache, without
    /// waking it.
    #[cfg(test)]
    pub(crate) fn is_cached_for_test(&self, session_id: &str) -> bool {
        self.cache.lock().unwrap().contains(session_id)
    }
}

/// Walk the session log for `session_id` and re-apply any
/// session-scoped approval lifecycle events to the perm-store
/// cache. Insertion order matches the log's `seq` order, so a
/// `SessionScopedApprovalsCleared` followed by a fresh
/// `PermissionApproved` correctly re-establishes the later grant
/// (the user's "clear wins iff no further grants" semantics fall
/// out of last-event-wins replay).
///
/// `PermissionApproved` with `scope == Persisted` is intentionally a
/// no-op here: SQLite is the source of truth for persisted
/// approvals, and `PermissionStore::open` has already loaded them.
/// `PermissionRenewed` and `PermissionGrantExpired` are no-ops for
/// the same reason. Both describe persisted rows, and both describe
/// a change SQLite already carries by the time a replay runs: the
/// renewal is the row, and the expiry already revoked it.
/// Variants other than the two permission-lifecycle ones are
/// ignored; this pass is concerned with the cache only.
fn replay_session_scoped_approvals(
    perms: &Arc<StdMutex<PermissionStore>>,
    log: &Arc<dyn SessionLog>,
    session_id: &str,
) -> Result<(), AgentError> {
    let handle = log.handle_for(SessionId::new(session_id.to_string()));
    let events = log
        .get_since(&handle, 0)
        .map_err(|e| AgentError::Wake(format!("the session's approvals could not be read: {e}")))?;
    let store = perms.lock().map_err(poisoned)?;
    for stored in events {
        match stored.event {
            SessionEvent::PermissionApproved {
                action_key,
                agent_id,
                approved_by,
                scope: ApprovalScopeKind::Session,
                session_id: Some(sid),
                grant_id,
                ..
            } => {
                store.restore_session_scoped_approval(
                    action_key,
                    agent_id,
                    approved_by,
                    sid,
                    stored.ts,
                    grant_id,
                );
            }
            SessionEvent::SessionScopedApprovalsCleared {
                session_id: sid, ..
            } => {
                store.clear_session_scope(&sid);
            }
            SessionEvent::SessionGrantRevoked {
                session_id: sid,
                action_key,
                ..
            } => {
                store.revoke_session_key(&sid, &action_key);
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Live wakes on this thread that found a sub-agent lane with no
    /// binding row, the case [`replay_subagent_binding`] logs at ERROR.
    /// Tests read this
    /// rather than capturing that line: tracing caches each callsite's
    /// interest process-wide, so a scoped capture in one test thread
    /// can miss events another thread's activity has made it skip.
    pub(crate) static MISSING_BINDING_WAKES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Re-apply a `SubagentSessionBound` row to the freshly woken agent.
///
/// The row is written on the child's own chain at spawn and carries
/// the clamp the parent's ceiling imposed. Replaying it means a child
/// woken from its session alone comes back constrained, whether that
/// wake is crash recovery on a live daemon or `wirken sessions
/// verify` rebuilding the session offline. Without it the rebuild is
/// an unclamped agent and every recomputation over its tool set is
/// wrong.
///
/// The parent's chain is never consulted. Last row wins, so a session
/// re-bound across restarts reflects the most recent binding.
///
/// Fails closed in one specific way: a row naming a tier label this
/// build does not recognise clamps to `Tier1`, the most restricting,
/// rather than leaving the agent unclamped.
fn replay_subagent_binding(
    agent: &mut Agent,
    log: &Arc<dyn SessionLog>,
    session_id: &str,
    purpose: FactoryPurpose,
) -> Result<(), wirken_audit::AuditError> {
    let handle = log.handle_for(SessionId::new(session_id.to_string()));
    let events = log.get_since(&handle, 0)?;
    let mut latest: Option<(usize, String, Vec<String>)> = None;
    for stored in events {
        if let SessionEvent::SubagentSessionBound {
            depth,
            max_permission_tier,
            tools_granted,
            ..
        } = stored.event
        {
            latest = Some((depth, max_permission_tier, tools_granted));
        }
    }
    let Some((depth, tier_label, tools_granted)) = latest else {
        // A session whose id has the sub-agent shape but carries no
        // binding row. Two ways to get here, and neither is a session
        // that should run unclamped: a chain written before 80fb023,
        // when the binding was held in memory and never recorded, or
        // one where the row is missing because the write failed or
        // the chain was truncated.
        //
        // Treated as the unrecognised-tier case is treated, and for
        // the same reason: the clamp is what is unknown, and an
        // unknown clamp is not an absent one. `tier1` is the most
        // restricting cap. The tool allowlist is not recoverable
        // without the row, so only the tier is clamped; that still
        // refuses every Tier 2 and Tier 3 action, which is the part
        // a ceiling exists to bound.
        //
        // Depth comes from the id, which encodes one `#sub-` per
        // level, so nesting stays capped without the row.
        if session_id.contains(SUBAGENT_SESSION_MARKER) {
            let depth = session_id.matches(SUBAGENT_SESSION_MARKER).count();
            match purpose {
                FactoryPurpose::Live => {
                    // This agent will act, and the constraint it
                    // should act under is unrecoverable, so it gets
                    // the tightest one there is: `tier1` and no
                    // tools. Deliberately unusable. A child whose
                    // binding is gone cannot be resumed faithfully,
                    // and the move is to respawn it from its parent
                    // rather than let it continue under a guess.
                    tracing::error!(
                        session_id,
                        depth,
                        "factory: sub-agent session has no binding row; clamping to tier1 with \
                         an empty tool set. It cannot be resumed under its original ceiling, \
                         because that ceiling is not recorded on this session. Respawn the \
                         child from its parent."
                    );
                    #[cfg(test)]
                    MISSING_BINDING_WAKES.with(|n| n.set(n.get() + 1));
                    agent.set_subagent_runtime(
                        depth,
                        wirken_gateway::permissions::PermissionTier::Tier1,
                        Default::default(),
                    );
                }
                FactoryPurpose::Verify => {
                    // Nothing will act, so nothing has to fail
                    // closed, and inventing a ceiling here would be
                    // worse than reporting none: the recomputation
                    // would attest a tool set this function chose
                    // rather than one the session recorded. Leave
                    // the agent as configured and mark the session,
                    // so `verify` says the tools are not attestable
                    // instead of comparing against a made-up number.
                    tracing::warn!(
                        session_id,
                        depth,
                        "factory: sub-agent session has no binding row; the tools it was \
                         offered are not attestable for this session"
                    );
                    agent.mark_subagent_binding_missing();
                }
            }
        }
        return Ok(());
    };
    let max_tier = match tier_label.as_str() {
        "tier1" => wirken_gateway::permissions::PermissionTier::Tier1,
        "tier2" => wirken_gateway::permissions::PermissionTier::Tier2,
        "tier3" => wirken_gateway::permissions::PermissionTier::Tier3,
        other => {
            tracing::warn!(
                "subagent binding for {session_id} names an unrecognised tier {other:?}; \
                 clamping to tier1"
            );
            wirken_gateway::permissions::PermissionTier::Tier1
        }
    };
    agent.set_subagent_runtime(depth, max_tier, tools_granted.into_iter().collect());
    Ok(())
}

/// Walk the session log for `session_id` and re-apply the
/// PhaseEntered / PhaseExited lifecycle events to the agent's
/// effective permissions, last-event-wins. Mirrors
/// `replay_session_scoped_approvals` in shape but targets the
/// per-pass deny overlay.
///
/// Semantics:
/// - `PhaseEntered` reconstructs a [`PhaseDenyOverlay`] from the
///   wire-shape [`wirken_audit::PhaseDenyContent`] on the event and
///   makes it the current overlay. Multiple `PhaseEntered` events
///   without an intervening `PhaseExited` (a corrupted-log shape
///   the live path's `AlreadyActive` guard normally prevents) are
///   tolerated defensively: the latest one wins.
/// - `PhaseExited` clears the current overlay. An orphan
///   `PhaseExited` (no preceding `PhaseEntered`) is a no-op.
/// - The reason on `PhaseExited` is intentionally ignored at
///   replay: `TurnEnd`, `PhaseChange`, and `SkillUnloaded` all
///   produce the same "no active phase" terminal state.
///
/// Variants other than the two phase-lifecycle ones are ignored;
/// this pass is concerned with the overlay only. Runs AFTER
/// [`Agent::attach_skills`] because attach_skills resets the overlay
/// slot to None; the replay's final write wins.
fn replay_phase_overlay(
    agent: &mut Agent,
    log: &Arc<dyn SessionLog>,
    session_id: &str,
) -> Result<(), wirken_audit::AuditError> {
    let handle = log.handle_for(SessionId::new(session_id.to_string()));
    let events = log.get_since(&handle, 0)?;
    let mut current: Option<crate::skill_perms::PhaseDenyOverlay> = None;
    for stored in events {
        match stored.event {
            SessionEvent::PhaseEntered {
                skill_id,
                phase_name,
                denied,
            } => {
                current = Some(crate::skill_perms::PhaseDenyOverlay {
                    skill_id,
                    phase_name,
                    entered_at: stored.ts,
                    tools: denied.tools.into_iter().collect(),
                    egress_hosts: denied.egress_hosts.into_iter().collect(),
                    paths_read: denied.paths_read.into_iter().map(PathBuf::from).collect(),
                    paths_write: denied.paths_write.into_iter().map(PathBuf::from).collect(),
                    inference_providers: denied.inference_providers.into_iter().collect(),
                });
            }
            SessionEvent::PhaseExited { .. } => {
                current = None;
            }
            _ => {}
        }
    }
    if let Some(overlay) = current {
        agent.restore_phase_overlay(overlay);
    }
    Ok(())
}

#[cfg(test)]
#[path = "wake_read_tests.rs"]
mod wake_read_tests;

#[cfg(test)]
mod replay_tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use wirken_audit::{SqliteSessionLog, TrustLevel};
    use wirken_gateway::permissions::{
        Action, PermissionCheck, PermissionStore, PermissionTier, SESSION_CLEAR_REASON_ENDED,
    };

    fn make_store() -> Arc<StdMutex<PermissionStore>> {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        // Leak the tempfile path: each test owns a fresh one in
        // process-wide /tmp, dropped on test process exit. The
        // NamedTempFile guard would otherwise drop the DB the
        // moment this helper returns. The leak is bounded to the
        // test process; no shipping code path is affected.
        let path = tmp.into_temp_path();
        let perm_path = path.keep().unwrap();
        Arc::new(StdMutex::new(PermissionStore::open(&perm_path).unwrap()))
    }

    #[test]
    fn a_conversation_id_cannot_make_a_channel_session_a_sub_agents() {
        let session = session_id_for("default", "telegram", "c1#sub-0");
        assert_eq!(session, "default/telegram/c1%23sub-0");
        assert_eq!(root_session_id(&session), session);
        assert_eq!(budget_agent_for("default", &session), "default");
        assert!(!session.contains(SUBAGENT_SESSION_MARKER));
    }

    #[test]
    fn a_sub_agents_root_is_the_session_it_was_spawned_from() {
        assert_eq!(
            root_session_id("default/terminal/c1"),
            "default/terminal/c1"
        );
        assert_eq!(
            root_session_id("default/terminal/c1#sub-0"),
            "default/terminal/c1"
        );
        assert_eq!(
            root_session_id("default/terminal/c1#sub-0#sub-3"),
            "default/terminal/c1"
        );
    }

    /// A lock a panic poisoned fails the wake with an error.
    #[test]
    fn a_poisoned_lock_fails_the_wake_with_an_error() {
        let workspace = tempfile::TempDir::new().unwrap();
        let config = AgentStaticConfig {
            agent_id: "a".into(),
            workspace: workspace.path().to_path_buf(),
            llm_config: LlmConfig::ollama("test"),
            channel_overrides: HashMap::new(),
            api_key: None,
            api_key_credential: None,
            skills: Vec::new(),
            mcp_client: None,
            identity: None,
            allowed_subagents: Default::default(),
            sandbox: Default::default(),
            extra_interceptors: Vec::new(),
            zirkel_db_path: None,
            plan_token_source: None,
            channel_egress: Default::default(),
        };
        let factory = AgentFactory::new(
            HashMap::from([("a".to_string(), config)]),
            make_log(),
            make_store(),
        );
        assert!(factory.wake("a", "a/cli/before").is_ok());

        let held = factory.clone();
        std::thread::spawn(move || {
            let _guard = held.http_rates.write().unwrap();
            panic!("poison the lock");
        })
        .join()
        .unwrap_err();

        let failed = factory.wake("a", "a/cli/after").err().unwrap();
        assert!(matches!(failed, AgentError::Wake(_)), "{failed}");
        assert!(failed.to_string().contains("poisoned"), "{failed}");
        // The agent already awake is still served.
        assert!(factory.wake("a", "a/cli/before").is_ok());
    }

    fn make_log() -> Arc<dyn SessionLog> {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.into_temp_path();
        let audit_path = path.keep().unwrap();
        Arc::new(SqliteSessionLog::open(&audit_path).unwrap()) as Arc<dyn SessionLog>
    }

    fn shell_ls() -> Action {
        Action::ShellExec {
            pattern: "ls".to_string(),
        }
    }

    fn shell_cat() -> Action {
        Action::ShellExec {
            pattern: "cat".to_string(),
        }
    }

    /// Append a synthetic PermissionApproved(Session) event for
    /// `action_key` under `session_id`. Mirrors what the CLI
    /// surface emits through
    /// `wirken_gateway::permissions::approve_and_log`; the test
    /// fakes the emission to keep the replay assertion focused.
    fn append_session_grant(
        log: &Arc<dyn SessionLog>,
        session_id: &str,
        action_key: &str,
        agent_id: &str,
    ) {
        let handle = log.handle_for(SessionId::new(session_id.to_string()));
        log.append(
            &handle,
            TrustLevel::System,
            SessionEvent::PermissionApproved {
                action_key: action_key.to_string(),
                agent_id: agent_id.to_string(),
                approved_by: "operator".to_string(),
                scope: ApprovalScopeKind::Session,
                session_id: Some(session_id.to_string()),
                approved_via: None,
                adapter_id: None,
                sender_id: None,
                tier: None,
                expires_at: None,
                exec_location: None,
                approver_display: None,
                channel: None,
                call_id: None,
                grant_id: None,
            },
        )
        .unwrap();
    }

    fn append_session_clear(log: &Arc<dyn SessionLog>, session_id: &str, count: u32) {
        let handle = log.handle_for(SessionId::new(session_id.to_string()));
        log.append(
            &handle,
            TrustLevel::System,
            SessionEvent::SessionScopedApprovalsCleared {
                session_id: session_id.to_string(),
                count,
                reason: SESSION_CLEAR_REASON_ENDED.to_string(),
            },
        )
        .unwrap();
    }

    #[test]
    fn replay_reconstructs_cache_from_permission_approved_session() {
        let perms = make_store();
        let log = make_log();
        let session = "default/webchat/conv-1";

        append_session_grant(&log, session, "shell:ls", "default");
        append_session_grant(&log, session, "shell:cat", "default");

        replay_session_scoped_approvals(&perms, &log, session).unwrap();

        let store = perms.lock().unwrap();
        assert_eq!(
            store.check(&shell_ls(), session, Some("default")).unwrap(),
            PermissionCheck::Allowed,
        );
        assert_eq!(
            store.check(&shell_cat(), session, Some("default")).unwrap(),
            PermissionCheck::Allowed,
        );
    }

    #[test]
    fn replay_drops_the_one_key_turned_off_and_keeps_the_others() {
        // grant ls + grant cat + turn off ls: a rebuild finds cat and
        // not ls. The turn-off row names its key; the session's other
        // grants are untouched.
        let perms = make_store();
        let log = make_log();
        let session = "default/webchat/conv-revoke";

        append_session_grant(&log, session, "shell:ls", "default");
        append_session_grant(&log, session, "shell:cat", "default");
        let handle = log.handle_for(SessionId::new(session.to_string()));
        log.append(
            &handle,
            TrustLevel::System,
            SessionEvent::SessionGrantRevoked {
                session_id: session.to_string(),
                action_key: "shell:ls".to_string(),
                revoked_by: "webchat:abcd1234".to_string(),
            },
        )
        .unwrap();

        replay_session_scoped_approvals(&perms, &log, session).unwrap();

        let store = perms.lock().unwrap();
        assert_eq!(
            store.check(&shell_ls(), session, Some("default")).unwrap(),
            PermissionCheck::NeedsApproval {
                tier: PermissionTier::Tier2,
                lapsed_at: None,
            },
        );
        assert_eq!(
            store.check(&shell_cat(), session, Some("default")).unwrap(),
            PermissionCheck::Allowed,
        );
        let listed: Vec<String> =
            wirken_gateway::permissions::list_active_session_scoped_grants_in_session(
                log.as_ref(),
                session,
            )
            .unwrap()
            .into_iter()
            .map(|g| g.action_key)
            .collect();
        assert_eq!(listed, ["shell:cat"], "the listing replays the same way");
    }

    #[test]
    fn replay_respects_session_scoped_approvals_cleared_tombstone() {
        // grant + clear → cache empty on wake. Mirrors the clean
        // session-end path: the cache was cleared and the tombstone
        // emitted; a later wake on the same session id must not
        // re-establish the grants from the earlier PermissionApproved
        // rows that survived in the log.
        let perms = make_store();
        let log = make_log();
        let session = "default/webchat/conv-2";

        append_session_grant(&log, session, "shell:ls", "default");
        append_session_clear(&log, session, 1);

        replay_session_scoped_approvals(&perms, &log, session).unwrap();

        let store = perms.lock().unwrap();
        assert_eq!(
            store.check(&shell_ls(), session, Some("default")).unwrap(),
            PermissionCheck::NeedsApproval {
                tier: PermissionTier::Tier2,
                lapsed_at: None,
            },
        );
    }

    #[test]
    fn replay_re_grants_after_clear_when_log_has_later_approval() {
        // grant + clear + grant → cache has the last grant. The
        // user's "if both, the clear wins" applies when the clear
        // is the terminal event; a later grant on the same session
        // is a fresh authorization that supersedes the clear.
        let perms = make_store();
        let log = make_log();
        let session = "default/webchat/conv-3";

        append_session_grant(&log, session, "shell:ls", "default");
        append_session_clear(&log, session, 1);
        append_session_grant(&log, session, "shell:ls", "default");

        replay_session_scoped_approvals(&perms, &log, session).unwrap();

        let store = perms.lock().unwrap();
        assert_eq!(
            store.check(&shell_ls(), session, Some("default")).unwrap(),
            PermissionCheck::Allowed,
        );
    }

    #[test]
    fn replay_skips_permission_approved_with_persisted_scope() {
        // Persisted grants in the log are no-ops on the cache path:
        // SQLite is the source of truth for them. The replay must
        // not double-apply by inserting them into the in-memory
        // cache (it would still work, but it would be wrong by
        // design and would leak persisted grants into a structure
        // sized for ephemeral state).
        let perms = make_store();
        let log = make_log();
        let session = "default/webchat/conv-4";

        let handle = log.handle_for(SessionId::new(session.to_string()));
        log.append(
            &handle,
            TrustLevel::System,
            SessionEvent::PermissionApproved {
                action_key: "shell:ls".to_string(),
                agent_id: "default".to_string(),
                approved_by: "operator".to_string(),
                scope: ApprovalScopeKind::Persisted,
                session_id: None,
                approved_via: None,
                adapter_id: None,
                sender_id: None,
                tier: None,
                expires_at: None,
                exec_location: None,
                approver_display: None,
                channel: None,
                call_id: None,
                grant_id: None,
            },
        )
        .unwrap();

        replay_session_scoped_approvals(&perms, &log, session).unwrap();

        // Cache must be empty (no session entry). Check returns
        // NeedsApproval because SQLite is also empty in this test.
        let store = perms.lock().unwrap();
        assert_eq!(
            store.check(&shell_ls(), session, Some("default")).unwrap(),
            PermissionCheck::NeedsApproval {
                tier: PermissionTier::Tier2,
                lapsed_at: None,
            },
        );
    }

    #[test]
    fn replay_crash_mid_session_re_establishes_active_grants() {
        // The canonical "crash recovery" path: the session log has
        // a PermissionApproved(Session) row but no terminal
        // SessionScopedApprovalsCleared. A later wake replays the
        // log and resurrects the grant.
        let perms = make_store();
        let log = make_log();
        let session = "default/signal/sender-1";

        append_session_grant(&log, session, "shell:ls", "default");
        // No clear event: the process ended before the session did.

        replay_session_scoped_approvals(&perms, &log, session).unwrap();

        let store = perms.lock().unwrap();
        assert_eq!(
            store.check(&shell_ls(), session, Some("default")).unwrap(),
            PermissionCheck::Allowed,
        );
    }

    #[test]
    fn replay_clean_session_end_leaves_cache_empty() {
        // Symmetric counterpart to the crash test: the log has
        // matching grant + clear pairs (the session ended cleanly), so a
        // wake on this session must produce an empty cache.
        let perms = make_store();
        let log = make_log();
        let session = "default/signal/sender-2";

        append_session_grant(&log, session, "shell:ls", "default");
        append_session_grant(&log, session, "shell:cat", "default");
        append_session_clear(&log, session, 2);

        replay_session_scoped_approvals(&perms, &log, session).unwrap();

        let store = perms.lock().unwrap();
        for action in [shell_ls(), shell_cat()] {
            assert_eq!(
                store.check(&action, session, Some("default")).unwrap(),
                PermissionCheck::NeedsApproval {
                    tier: PermissionTier::Tier2,
                    lapsed_at: None,
                },
                "{} must require approval after clean clear",
                action,
            );
        }
    }

    // -----------------------------------------------------------------
    // replay_phase_overlay
    // -----------------------------------------------------------------

    use crate::llm::LlmConfig;
    use crate::runtime::Agent;
    use std::path::PathBuf;
    use tempfile::TempDir;
    use wirken_audit::PhaseDenyContent;

    /// Build an Agent with a fresh-per-test SqliteSessionLog so the
    /// replay function can read its own log. Returns
    /// `(agent, log_arc, session_id, _tmp)` where `_tmp` keeps the
    /// audit DB alive for the test's lifetime. The agent's
    /// permission profile is the default `Legacy` shape; the phase
    /// overlay sits on top of it and is what the replay
    /// reconstructs.
    fn agent_for_phase_replay() -> (Agent, Arc<SqliteSessionLog>, String, TempDir) {
        let tmp = TempDir::new().unwrap();
        let log_path = tmp.path().join("audit.db");
        let concrete = Arc::new(SqliteSessionLog::open(&log_path).unwrap());
        let log_dyn: Arc<dyn SessionLog> = concrete.clone();
        let session_id = "default/webchat/replay-phase".to_string();
        let agent = Agent::new(
            session_id.clone(),
            tmp.path().to_path_buf(),
            LlmConfig::ollama("test"),
            None,
            None,
            log_dyn,
            crate::tests::test_permissions(),
        )
        .unwrap();
        (agent, concrete, session_id, tmp)
    }

    /// Append a PhaseEntered event for `session_id`. Mirrors the
    /// emission shape of `Agent::enter_phase_intercept`.
    fn append_phase_entered(
        log: &Arc<SqliteSessionLog>,
        session_id: &str,
        skill_id: &str,
        phase_name: &str,
        denied_tools: &[&str],
    ) {
        let handle = log.handle_for(SessionId::new(session_id.to_string()));
        log.append(
            &handle,
            TrustLevel::System,
            SessionEvent::PhaseEntered {
                skill_id: skill_id.to_string(),
                phase_name: phase_name.to_string(),
                denied: PhaseDenyContent {
                    tools: denied_tools.iter().map(|s| s.to_string()).collect(),
                    ..Default::default()
                },
            },
        )
        .unwrap();
    }

    fn append_phase_exited(
        log: &Arc<SqliteSessionLog>,
        session_id: &str,
        skill_id: &str,
        phase_name: &str,
    ) {
        let handle = log.handle_for(SessionId::new(session_id.to_string()));
        log.append(
            &handle,
            TrustLevel::System,
            SessionEvent::PhaseExited {
                skill_id: skill_id.to_string(),
                phase_name: phase_name.to_string(),
                reason: wirken_audit::PhaseExitReason::PhaseChange,
            },
        )
        .unwrap();
    }

    fn append_subagent_binding(
        log: &Arc<SqliteSessionLog>,
        session_id: &str,
        agent_id: &str,
        tier: &str,
        tools: &[&str],
    ) {
        let handle = log.handle_for(SessionId::new(session_id.to_string()));
        log.append(
            &handle,
            TrustLevel::System,
            SessionEvent::SubagentSessionBound {
                agent_id: agent_id.to_string(),
                parent_session_id: "parent/webchat/c1".to_string(),
                depth: 1,
                max_permission_tier: tier.to_string(),
                tools_granted: tools.iter().map(|t| t.to_string()).collect(),
                offered_tools: tools.iter().map(|t| t.to_string()).collect(),
            },
        )
        .unwrap();
    }

    /// A child woken from its own session comes back clamped.
    ///
    /// Nothing reads the parent's chain. The binding row is the whole
    /// input, which is what lets a sub-agent session be verified on
    /// its own.
    #[test]
    fn replay_restores_the_clamp_from_the_childs_own_row() {
        let (mut agent, log, session_id, _tmp) = agent_for_phase_replay();
        append_subagent_binding(&log, &session_id, "researcher", "tier2", &["exec"]);
        let log_dyn: Arc<dyn SessionLog> = log.clone();

        super::replay_subagent_binding(&mut agent, &log_dyn, &session_id, FactoryPurpose::Live)
            .unwrap();

        let offered: Vec<String> = agent
            .build_turn_tool_defs(Vec::new())
            .into_inner()
            .into_iter()
            .map(|d| d.name)
            .collect();
        assert_eq!(
            offered,
            vec!["exec".to_string()],
            "the clamp must be the whole offered set",
        );
    }

    /// A sub-agent session with no binding row clamps to tier1.
    ///
    /// The state arises from a chain written before the row existed,
    /// or one missing it. Either way the clamp is unknown, and an
    /// unknown clamp is not an absent one.
    #[test]
    fn a_subagent_session_with_no_binding_row_clamps_to_tier1() {
        let tmp = TempDir::new().unwrap();
        let log_path = tmp.path().join("audit.db");
        let concrete = Arc::new(SqliteSessionLog::open(&log_path).unwrap());
        let log_dyn: Arc<dyn SessionLog> = concrete.clone();
        // The sub-agent shape, and nothing else on the chain.
        let session_id = "parent/webchat/c1#sub-0".to_string();
        let mut agent = Agent::new(
            session_id.clone(),
            tmp.path().to_path_buf(),
            LlmConfig::ollama("test"),
            None,
            None,
            log_dyn.clone(),
            crate::tests::test_permissions(),
        )
        .unwrap();

        super::replay_subagent_binding(&mut agent, &log_dyn, &session_id, FactoryPurpose::Live)
            .unwrap();

        assert_eq!(
            agent.auto_deny_above_tier_for_test(),
            Some(wirken_gateway::permissions::PermissionTier::Tier1),
            "an unknown clamp is not an absent one",
        );
        assert!(
            agent.build_turn_tool_defs(Vec::new()).is_empty(),
            "a live rewake gets no tools: the session cannot be resumed under its original \
             ceiling, so it is not resumed under a guessed one either",
        );
    }

    /// The same session rebuilt for inspection is not clamped, and is
    /// marked instead.
    ///
    /// Clamping here would have the recomputation attest a tool set
    /// chosen by the replay rather than recorded by the session.
    #[test]
    fn a_subagent_session_with_no_binding_row_is_marked_not_clamped_under_verify() {
        let tmp = TempDir::new().unwrap();
        let log_path = tmp.path().join("audit.db");
        let concrete = Arc::new(SqliteSessionLog::open(&log_path).unwrap());
        let log_dyn: Arc<dyn SessionLog> = concrete.clone();
        let session_id = "parent/webchat/c1#sub-0".to_string();
        let mut agent = Agent::new(
            session_id.clone(),
            tmp.path().to_path_buf(),
            LlmConfig::ollama("test"),
            None,
            None,
            log_dyn.clone(),
            crate::tests::test_permissions(),
        )
        .unwrap();

        super::replay_subagent_binding(&mut agent, &log_dyn, &session_id, FactoryPurpose::Verify)
            .unwrap();

        assert_eq!(
            agent.auto_deny_above_tier_for_test(),
            None,
            "verify must not invent a ceiling",
        );
        assert!(
            agent.build_turn_tool_defs(Vec::new()).len() > 1,
            "and must not invent a tool set",
        );
        assert!(
            agent.subagent_binding_missing_for_test(),
            "the session is marked so verify can report it",
        );
    }

    /// Nesting depth comes from the id when the row is absent, so a
    /// deeper session does not read as a direct child.
    #[test]
    fn depth_without_a_binding_row_comes_from_the_session_id() {
        let tmp = TempDir::new().unwrap();
        let log_path = tmp.path().join("audit.db");
        let concrete = Arc::new(SqliteSessionLog::open(&log_path).unwrap());
        let log_dyn: Arc<dyn SessionLog> = concrete.clone();
        let session_id = "parent/webchat/c1#sub-0#sub-1".to_string();
        let mut agent = Agent::new(
            session_id.clone(),
            tmp.path().to_path_buf(),
            LlmConfig::ollama("test"),
            None,
            None,
            log_dyn.clone(),
            crate::tests::test_permissions(),
        )
        .unwrap();
        super::replay_subagent_binding(&mut agent, &log_dyn, &session_id, FactoryPurpose::Live)
            .unwrap();
        assert_eq!(agent.subagent_depth_for_test(), 2);
    }

    /// No binding row means no clamp, which is every non-sub-agent
    /// session.
    #[test]
    fn replay_without_a_binding_row_leaves_the_agent_unclamped() {
        let (mut agent, log, session_id, _tmp) = agent_for_phase_replay();
        let log_dyn: Arc<dyn SessionLog> = log.clone();
        super::replay_subagent_binding(&mut agent, &log_dyn, &session_id, FactoryPurpose::Live)
            .unwrap();
        let offered = agent.build_turn_tool_defs(Vec::new()).len();
        assert!(
            offered > 1,
            "an ordinary session keeps its full tool set, got {offered}",
        );
    }

    /// The latest binding wins, so a session re-bound across restarts
    /// reflects the most recent one.
    #[test]
    fn replay_takes_the_latest_binding() {
        let (mut agent, log, session_id, _tmp) = agent_for_phase_replay();
        append_subagent_binding(
            &log,
            &session_id,
            "researcher",
            "tier2",
            &["exec", "read_file"],
        );
        append_subagent_binding(&log, &session_id, "researcher", "tier2", &["read_file"]);
        let log_dyn: Arc<dyn SessionLog> = log.clone();
        super::replay_subagent_binding(&mut agent, &log_dyn, &session_id, FactoryPurpose::Live)
            .unwrap();
        let offered: Vec<String> = agent
            .build_turn_tool_defs(Vec::new())
            .into_inner()
            .into_iter()
            .map(|d| d.name)
            .collect();
        assert_eq!(offered, vec!["read_file".to_string()]);
    }

    /// A tier label this build does not know clamps to the most
    /// restricting tier rather than leaving the agent unclamped.
    #[test]
    fn an_unknown_tier_label_clamps_closed() {
        let (mut agent, log, session_id, _tmp) = agent_for_phase_replay();
        append_subagent_binding(&log, &session_id, "researcher", "tier9000", &["exec"]);
        let log_dyn: Arc<dyn SessionLog> = log.clone();
        super::replay_subagent_binding(&mut agent, &log_dyn, &session_id, FactoryPurpose::Live)
            .unwrap();
        // The tool clamp still applies, and the tier cap is Tier1, so
        // a Tier 2 action is auto-denied rather than admitted.
        assert_eq!(
            agent.auto_deny_above_tier_for_test(),
            Some(wirken_gateway::permissions::PermissionTier::Tier1),
        );
    }

    #[test]
    fn replay_reconstructs_overlay_from_phase_entered() {
        let (mut agent, log, session_id, _tmp) = agent_for_phase_replay();
        // Drive a full-payload PhaseEntered: tools axis plus another
        // axis to confirm reconstruction covers more than tools.
        let handle = log.handle_for(SessionId::new(session_id.clone()));
        log.append(
            &handle,
            TrustLevel::System,
            SessionEvent::PhaseEntered {
                skill_id: "test-skill".to_string(),
                phase_name: "scoring".to_string(),
                denied: PhaseDenyContent {
                    tools: vec!["read_file".to_string(), "exec".to_string()],
                    paths_read: vec!["/etc/secrets".to_string()],
                    inference_providers: vec!["openai".to_string()],
                    ..Default::default()
                },
            },
        )
        .unwrap();
        let log_dyn: Arc<dyn SessionLog> = log.clone();

        super::replay_phase_overlay(&mut agent, &log_dyn, &session_id).unwrap();

        let overlay = agent.current_phase().expect("overlay re-established");
        assert_eq!(overlay.skill_id, "test-skill");
        assert_eq!(overlay.phase_name, "scoring");
        assert!(overlay.tools.contains("read_file"));
        assert!(overlay.tools.contains("exec"));
        assert!(overlay.paths_read.contains(&PathBuf::from("/etc/secrets")));
        assert!(overlay.inference_providers.contains("openai"));
    }

    #[test]
    fn replay_clears_overlay_on_phase_exited_tombstone() {
        let (mut agent, log, session_id, _tmp) = agent_for_phase_replay();
        append_phase_entered(&log, &session_id, "test-skill", "scoring", &["exec"]);
        append_phase_exited(&log, &session_id, "test-skill", "scoring");
        let log_dyn: Arc<dyn SessionLog> = log.clone();

        super::replay_phase_overlay(&mut agent, &log_dyn, &session_id).unwrap();

        assert!(agent.current_phase().is_none());
    }

    #[test]
    fn replay_takes_latest_unmatched_enter() {
        // Enter-Exit-Enter: the third event is the live phase at the
        // end of the log; replay should re-establish it.
        let (mut agent, log, session_id, _tmp) = agent_for_phase_replay();
        append_phase_entered(&log, &session_id, "test-skill", "recon", &["read_file"]);
        append_phase_exited(&log, &session_id, "test-skill", "recon");
        append_phase_entered(&log, &session_id, "test-skill", "scoring", &["exec"]);
        let log_dyn: Arc<dyn SessionLog> = log.clone();

        super::replay_phase_overlay(&mut agent, &log_dyn, &session_id).unwrap();

        let overlay = agent.current_phase().expect("scoring overlay active");
        assert_eq!(overlay.phase_name, "scoring");
        assert!(overlay.tools.contains("exec"));
        assert!(!overlay.tools.contains("read_file"));
    }

    #[test]
    fn replay_ignores_orphan_phase_exited() {
        // PhaseExited with no preceding PhaseEntered: defensive
        // tolerance for log-corruption or out-of-order replay.
        // Replay leaves the overlay empty, no panic, no error.
        let (mut agent, log, session_id, _tmp) = agent_for_phase_replay();
        append_phase_exited(&log, &session_id, "test-skill", "scoring");
        let log_dyn: Arc<dyn SessionLog> = log.clone();

        super::replay_phase_overlay(&mut agent, &log_dyn, &session_id).unwrap();

        assert!(agent.current_phase().is_none());
    }

    #[test]
    fn replay_crash_mid_phase() {
        // Crash-recovery framing: the log has PhaseEntered with no
        // PhaseExited (the host crashed before exit_phase or
        // clear_phase_at_turn_end ran). Replay re-establishes the
        // overlay so the next wake's tool calls are still subject
        // to the deny.
        let (mut agent, log, session_id, _tmp) = agent_for_phase_replay();
        append_phase_entered(&log, &session_id, "lyrik", "scoring", &["exec"]);
        let log_dyn: Arc<dyn SessionLog> = log.clone();

        super::replay_phase_overlay(&mut agent, &log_dyn, &session_id).unwrap();

        let overlay = agent
            .current_phase()
            .expect("crash recovery resurrects overlay");
        assert_eq!(overlay.skill_id, "lyrik");
        assert_eq!(overlay.phase_name, "scoring");
    }

    #[test]
    fn replay_clean_phase_exit_leaves_no_overlay() {
        // Symmetric counterpart to the crash test: the log has a
        // matching Enter/Exit pair, so the wake produces no
        // overlay. The reason on the Exit does not matter at
        // replay (PhaseChange, SkillUnloaded, and TurnEnd are all
        // treated as terminal).
        let (mut agent, log, session_id, _tmp) = agent_for_phase_replay();
        append_phase_entered(&log, &session_id, "lyrik", "scoring", &["exec"]);
        let handle = log.handle_for(SessionId::new(session_id.clone()));
        log.append(
            &handle,
            TrustLevel::System,
            SessionEvent::PhaseExited {
                skill_id: "lyrik".to_string(),
                phase_name: "scoring".to_string(),
                reason: wirken_audit::PhaseExitReason::TurnEnd,
            },
        )
        .unwrap();
        let log_dyn: Arc<dyn SessionLog> = log.clone();

        super::replay_phase_overlay(&mut agent, &log_dyn, &session_id).unwrap();

        assert!(agent.current_phase().is_none());
    }
}
