use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

use crate::error::GatewayError;
use crate::permissions::PermissionTier;

/// Per-child ceiling for [`AgentConfig::allowed_subagents`].
///
/// The parent harness clamps whatever the LLM passes to
/// `spawn_subagent` against these caps, so the LLM can narrow a
/// child's tools and permission tier within the ceiling and can never
/// widen them past it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubagentCeiling {
    /// Hard tool allowlist. Tools the parent's LLM passes are
    /// intersected with this list; anything outside is silently
    /// dropped (and logged at debug level).
    pub tool_allowlist: Vec<String>,
    /// Hard permission tier cap. Any tool inside the child whose
    /// action exceeds this tier is auto-denied at the child's
    /// session level — children run headless, no interactive
    /// approvals.
    pub max_permission_tier: PermissionTier,
    /// Maximum number of LLM rounds the child may run before the
    /// parent gives up and reports `status: "rounds_exceeded"`.
    pub max_rounds: usize,
    /// Wall-clock timeout for the entire child invocation. On
    /// elapse the parent reports `status: "timeout"` and the child's
    /// session log is preserved for offline inspection.
    pub max_runtime_secs: u64,
}

/// Most `spawn_subagent` calls one model round may fan out when the
/// operator has not set a limit. Eight covers ordinary parallel
/// delegation; a round past it is a runaway fan-out.
pub const DEFAULT_MAX_SPAWNS_PER_ROUND: u32 = 8;

/// Operator-configured egress posture for one channel's sandboxed
/// `exec`, stored per channel on [`AgentConfig::channel_egress`].
///
/// This is inert data here. The gateway crate cannot depend on the
/// agent crate (the dependency runs the other way), so
/// `wirken_agent::sandbox_egress::SandboxEgressPolicy::from_config`
/// turns these strings into the enforced policy. Keeping the stored
/// shape stringly-typed also means an unrecognized mode written by a
/// newer build reads back here without a deserialize failure, and is
/// resolved to the deny posture at enforcement time.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ChannelEgress {
    /// `none` (default), `allowlist`, or `open`. Any other value is
    /// treated as `none` when resolved.
    #[serde(default)]
    pub mode: String,
    /// Domain patterns for `allowlist` mode. `*` and `*.example.com`
    /// are honoured, matching skill-side `egress.domains` semantics.
    /// Ignored in `none` and `open` modes.
    #[serde(default)]
    pub domains: Vec<String>,
}

/// How an agent authenticates to its provider.
///
/// `Key` is every provider's API key or no credential at all, and the
/// default, so an agent row or `provider.json` written before this
/// existed reads as it always did. `Plan` is a sign-in mode one
/// provider offers: the credential is an OAuth grant on the operator's
/// plan, refreshed per call, and requests go to the provider's
/// Responses endpoint at a fixed base URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderAuth {
    #[default]
    Key,
    Plan,
}

impl ProviderAuth {
    /// The value `provider.json` and the agent store carry.
    pub fn as_str(self) -> &'static str {
        match self {
            ProviderAuth::Key => "key",
            ProviderAuth::Plan => "plan",
        }
    }

    /// Parse a stored value. Absent or empty is `Key`; anything else
    /// unrecognized is an error rather than a guess, since reading an
    /// unknown mode as an API key would send a request the operator
    /// did not configure.
    pub fn parse(raw: Option<&str>) -> Result<Self, GatewayError> {
        match raw.unwrap_or("") {
            "" | "key" => Ok(ProviderAuth::Key),
            "plan" => Ok(ProviderAuth::Plan),
            other => Err(GatewayError::Config(format!(
                "unknown auth mode '{other}'; expected 'key' or 'plan'"
            ))),
        }
    }

    pub fn is_key(&self) -> bool {
        *self == ProviderAuth::Key
    }

    pub fn is_plan(&self) -> bool {
        *self == ProviderAuth::Plan
    }
}

/// Persistent configuration for a registered agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    /// Unique agent identifier.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// LLM provider (openai, anthropic, ollama, custom).
    pub provider: String,
    /// Model ID.
    pub model: String,
    /// API base URL.
    pub base_url: String,
    /// Vault credential name for the API key (empty for ollama).
    pub api_key_credential: String,
    /// Channels bound to this agent (wildcard routing).
    pub channels: Vec<String>,
    /// Child agents this agent is allowed to spawn via the built-in
    /// `spawn_subagent` tool, keyed by child agent
    /// id, with a per-child capability ceiling. Empty by default —
    /// when empty, the harness omits the `spawn_subagent` tool from
    /// the LLM's tool list entirely.
    #[serde(default)]
    pub allowed_subagents: BTreeMap<String, SubagentCeiling>,
    /// Per-agent override for `LlmConfig.tools_enabled`.
    /// `Some(true)` forces tools on (useful for ollama models that
    /// support tool calling). `Some(false)` forces off. `None` uses
    /// the provider default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_enabled: Option<bool>,
    /// Optional reference to a `Preset` (see `wirken_agent::preset`)
    /// by name.
    /// When set, the persona view materialised by
    /// `wirken_agent::persona::Persona::materialize` resolves the
    /// preset at lookup time and surfaces the bundled skills.
    /// Defaulted on deserialize so a row written before the column
    /// existed reads as `None` (no preset reference); a
    /// row whose preset name later disappears surfaces as a
    /// `PersonaError::DanglingPresetReference` at materialize time
    /// rather than at row read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    /// Per-channel sandbox egress policy, keyed by channel name. A
    /// channel with no entry gets no egress: the sandboxed `exec`
    /// container runs with no networking at all. Egress is granted
    /// per channel rather than per agent because the channel is the
    /// trust boundary an operator reasons about.
    #[serde(default)]
    pub channel_egress: BTreeMap<String, ChannelEgress>,
    /// How the agent authenticates to its provider. `Key` for every
    /// row written before the column existed. A `Plan` agent's
    /// `api_key_credential` names its sign-in entry and its `base_url`
    /// is not used.
    #[serde(default, skip_serializing_if = "ProviderAuth::is_key")]
    pub auth: ProviderAuth,
}

/// The Hetzner Inference API's OpenAI-compatible base.
pub const HETZNER_BASE_URL: &str = "https://inference.hetzner.com/v1";

/// The base the Hetzner inference experiment was reached at, which
/// earlier releases' setup wrote. The Inference API answers it with
/// 404.
pub const HETZNER_EXPERIMENT_BASE_URL: &str = "https://inference.hetzner.com/api/v1";

fn is_hetzner_experiment_base(url: &str) -> bool {
    url.trim_end_matches('/') == HETZNER_EXPERIMENT_BASE_URL
}

/// What [`move_hetzner_provider_json`] and the store's open tell an
/// operator whose Hetzner configuration they moved.
const HETZNER_TOKEN_NOTE: &str = "a token made for the inference experiment is refused; \
     store an Inference Token from Hetzner Console with `wirken credentials rotate \
     hetzner-api-key`, or `wirken agents set <id> --api-key` for an agent with its own key";

/// Move `provider.json` in `data_dir`, and each of its
/// `channel_overrides`, from the Hetzner experiment's base to
/// [`HETZNER_BASE_URL`] where its provider is `hetzner`. Any other
/// provider, a `custom` one pointed at Hetzner included, is left as it
/// is. The file is replaced whole, owner-only, so a reader sees the old
/// file or the new one. Returns how many entries moved; an absent or
/// unreadable file moves none.
pub fn move_hetzner_provider_json(data_dir: &Path) -> Result<usize, GatewayError> {
    let path = data_dir.join("provider.json");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Ok(0);
    };
    let Ok(mut json) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Ok(0);
    };
    let mut moved = 0;
    let mut move_entry = |entry: &mut serde_json::Value| {
        if entry.get("provider").and_then(|p| p.as_str()) == Some("hetzner")
            && entry
                .get("base_url")
                .and_then(|u| u.as_str())
                .is_some_and(is_hetzner_experiment_base)
        {
            entry["base_url"] = HETZNER_BASE_URL.into();
            moved += 1;
        }
    };
    move_entry(&mut json);
    if let Some(overrides) = json
        .get_mut("channel_overrides")
        .and_then(|o| o.as_object_mut())
    {
        overrides.values_mut().for_each(&mut move_entry);
    }
    if moved == 0 {
        return Ok(0);
    }
    let body = serde_json::to_string_pretty(&json)
        .map_err(|e| GatewayError::Config(format!("serialize provider.json: {e}")))?;
    let staged = data_dir.join(".provider.json.moving");
    crate::org::write_with_secret_perms(&staged, body.as_bytes())
        .and_then(|()| std::fs::rename(&staged, &path))
        .map_err(|e| GatewayError::Config(format!("rewrite {}: {e}", path.display())))?;
    tracing::warn!(
        "provider.json: moved {moved} hetzner entr{} from {HETZNER_EXPERIMENT_BASE_URL}, which \
         answers 404, to {HETZNER_BASE_URL}; {HETZNER_TOKEN_NOTE}",
        if moved == 1 { "y" } else { "ies" }
    );
    Ok(moved)
}

/// Persistent registry of agent configurations.
pub struct AgentConfigStore {
    conn: Connection,
}

impl AgentConfigStore {
    pub fn open(db_path: &Path) -> Result<Self, GatewayError> {
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS agents (
                 id TEXT PRIMARY KEY,
                 name TEXT NOT NULL,
                 provider TEXT NOT NULL,
                 model TEXT NOT NULL,
                 base_url TEXT NOT NULL,
                 api_key_credential TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE IF NOT EXISTS agent_channels (
                 agent_id TEXT NOT NULL,
                 channel TEXT NOT NULL,
                 PRIMARY KEY (agent_id, channel),
                 FOREIGN KEY (agent_id) REFERENCES agents(id) ON DELETE CASCADE
             );",
        )?;

        // Additive migration for the `allowed_subagents` JSON column.
        // SQLite has no IF NOT EXISTS for ALTER TABLE, so the only way
        // to tell "already migrated" from a real failure is the error
        // text; anything that is not a duplicate column propagates.
        if let Err(e) = conn.execute(
            "ALTER TABLE agents ADD COLUMN allowed_subagents TEXT NOT NULL DEFAULT '{}'",
            [],
        ) && !e.to_string().contains("duplicate column")
        {
            return Err(e.into());
        }

        // Additive migration for the per-agent tools_enabled
        // override, on the same duplicate-column terms as above.
        if let Err(e) = conn.execute(
            "ALTER TABLE agents ADD COLUMN tools_enabled TEXT DEFAULT NULL",
            [],
        ) && !e.to_string().contains("duplicate column")
        {
            return Err(e.into());
        }

        // Additive migration for the optional `preset` reference, on
        // the same terms. NULL default so a row written before the
        // column existed round-trips as `preset = None` rather than
        // failing to deserialize.
        if let Err(e) = conn.execute("ALTER TABLE agents ADD COLUMN preset TEXT DEFAULT NULL", [])
            && !e.to_string().contains("duplicate column")
        {
            return Err(e.into());
        }

        // Per-channel sandbox egress. Default `'{}'` so every row
        // written before this column existed reads back as "no
        // channel has egress", which is the deny posture.
        if let Err(e) = conn.execute(
            "ALTER TABLE agents ADD COLUMN channel_egress TEXT NOT NULL DEFAULT '{}'",
            [],
        ) && !e.to_string().contains("duplicate column")
        {
            return Err(e.into());
        }

        // Provider auth mode. Default `''` so every row written before
        // this column existed reads back as an API-key agent.
        if let Err(e) = conn.execute(
            "ALTER TABLE agents ADD COLUMN auth TEXT NOT NULL DEFAULT ''",
            [],
        ) && !e.to_string().contains("duplicate column")
        {
            return Err(e.into());
        }

        // Whether exec and MCP tool output stop counting as restricting
        // reads for this agent's http_request. Default 0: they count.
        if let Err(e) = conn.execute(
            "ALTER TABLE agents ADD COLUMN exempt_exec_mcp_output INTEGER NOT NULL DEFAULT 0",
            [],
        ) && !e.to_string().contains("duplicate column")
        {
            return Err(e.into());
        }

        // Most `spawn_subagent` calls one model round may fan out.
        // NULL: the default, `DEFAULT_MAX_SPAWNS_PER_ROUND`.
        if let Err(e) = conn.execute(
            "ALTER TABLE agents ADD COLUMN max_spawns_per_round INTEGER",
            [],
        ) && !e.to_string().contains("duplicate column")
        {
            return Err(e.into());
        }

        // `http_request` rate per host, `<per minute>/<burst>`. NULL:
        // not limited.
        if let Err(e) = conn.execute("ALTER TABLE agents ADD COLUMN http_rate TEXT", [])
            && !e.to_string().contains("duplicate column")
        {
            return Err(e.into());
        }

        // Credentials granted to the agent's `exec`, a JSON list of
        // {credential, route}. NULL: none.
        if let Err(e) = conn.execute("ALTER TABLE agents ADD COLUMN exec_credentials TEXT", [])
            && !e.to_string().contains("duplicate column")
        {
            return Err(e.into());
        }

        // One-sentence role the operator set for the agent. NULL: none
        // set; readers fall back to the preset description.
        if let Err(e) = conn.execute("ALTER TABLE agents ADD COLUMN role TEXT", [])
            && !e.to_string().contains("duplicate column")
        {
            return Err(e.into());
        }

        // Hetzner agents an earlier setup pointed at the experiment's
        // base, which the Inference API answers with 404. A `custom`
        // agent pointed there is the operator's own endpoint and stays.
        let moved: Vec<String> = {
            let mut stmt = conn.prepare(
                "SELECT id, base_url FROM agents WHERE provider = 'hetzner' ORDER BY id",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut moved = Vec::new();
            for row in rows {
                let (id, base_url) = row?;
                if is_hetzner_experiment_base(&base_url) {
                    moved.push(id);
                }
            }
            moved
        };
        for id in &moved {
            conn.execute(
                "UPDATE agents SET base_url = ?1 WHERE id = ?2",
                params![HETZNER_BASE_URL, id],
            )?;
        }
        if !moved.is_empty() {
            tracing::warn!(
                "agents {}: moved from {HETZNER_EXPERIMENT_BASE_URL}, which answers 404, to \
                 {HETZNER_BASE_URL}; {HETZNER_TOKEN_NOTE}",
                moved.join(", ")
            );
        }
        if let Some(data_dir) = db_path.parent()
            && let Err(e) = move_hetzner_provider_json(data_dir)
        {
            tracing::warn!("{e}");
        }

        Ok(Self { conn })
    }

    /// Register a new agent.
    pub fn register(&self, config: &AgentConfig) -> Result<(), GatewayError> {
        let allowed_subagents_json = serde_json::to_string(&config.allowed_subagents)
            .map_err(|e| GatewayError::Config(format!("serialize allowed_subagents: {e}")))?;
        let tools_enabled_str = config
            .tools_enabled
            .map(|b| if b { "true" } else { "false" });
        let channel_egress_json = serde_json::to_string(&config.channel_egress)
            .map_err(|e| GatewayError::Config(format!("serialize channel_egress: {e}")))?;
        self.conn.execute(
            "INSERT INTO agents (id, name, provider, model, base_url, api_key_credential, allowed_subagents, tools_enabled, preset, channel_egress, auth)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                config.id,
                config.name,
                config.provider,
                config.model,
                config.base_url,
                config.api_key_credential,
                allowed_subagents_json,
                tools_enabled_str,
                config.preset,
                channel_egress_json,
                stored_auth(config.auth),
            ],
        )?;

        for channel in &config.channels {
            self.conn.execute(
                "INSERT OR REPLACE INTO agent_channels (agent_id, channel) VALUES (?1, ?2)",
                params![config.id, channel],
            )?;
        }

        Ok(())
    }

    /// Remove an agent and its channel bindings.
    pub fn remove(&self, agent_id: &str) -> Result<(), GatewayError> {
        let changes = self
            .conn
            .execute("DELETE FROM agents WHERE id = ?1", params![agent_id])?;
        if changes == 0 {
            return Err(GatewayError::Config(format!(
                "agent '{agent_id}' not found"
            )));
        }
        self.conn.execute(
            "DELETE FROM agent_channels WHERE agent_id = ?1",
            params![agent_id],
        )?;
        Ok(())
    }

    /// Bind a channel to an agent. Unbinds it from any other agent first.
    pub fn bind_channel(&self, agent_id: &str, channel: &str) -> Result<(), GatewayError> {
        // Remove from any existing agent
        self.conn.execute(
            "DELETE FROM agent_channels WHERE channel = ?1",
            params![channel],
        )?;
        self.conn.execute(
            "INSERT INTO agent_channels (agent_id, channel) VALUES (?1, ?2)",
            params![agent_id, channel],
        )?;
        Ok(())
    }

    /// Unbind a channel from its agent.
    pub fn unbind_channel(&self, channel: &str) -> Result<(), GatewayError> {
        self.conn.execute(
            "DELETE FROM agent_channels WHERE channel = ?1",
            params![channel],
        )?;
        Ok(())
    }

    /// Get a single agent config.
    pub fn get(&self, agent_id: &str) -> Result<AgentConfig, GatewayError> {
        let row = self
            .conn
            .query_row(
                "SELECT id, name, provider, model, base_url, api_key_credential, allowed_subagents, tools_enabled, preset, channel_egress, auth
                 FROM agents WHERE id = ?1",
                params![agent_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, Option<String>>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, String>(10)?,
                    ))
                },
            )
            .map_err(|_| GatewayError::Config(format!("agent '{agent_id}' not found")))?;

        let channels = self.get_channels(agent_id)?;
        let allowed_subagents = parse_allowed_subagents(&row.6)?;
        let tools_enabled = parse_tools_enabled(row.7.as_deref());
        let channel_egress = parse_channel_egress(&row.9, agent_id);
        let auth = ProviderAuth::parse(Some(&row.10))
            .map_err(|e| GatewayError::Config(format!("agent '{agent_id}': {e}")))?;

        Ok(AgentConfig {
            id: row.0,
            name: row.1,
            provider: row.2,
            model: row.3,
            base_url: row.4,
            api_key_credential: row.5,
            channels,
            allowed_subagents,
            tools_enabled,
            preset: row.8,
            channel_egress,
            auth,
        })
    }

    /// List all agent configs.
    /// The ids of the agents in the store at `db_path`, read without
    /// writing ([`crate::read_only`]), so a process that may read the
    /// file and create nothing beside it, the confined MCP proxy, can
    /// list them. None when the file or its
    /// table is not there.
    pub fn agent_ids(db_path: &Path) -> Result<Vec<String>, GatewayError> {
        if !db_path.exists() {
            return Ok(Vec::new());
        }
        let conn = crate::read_only::open(db_path)?;
        let has_table: bool = conn.query_row(
            "SELECT count(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'agents'",
            [],
            |r| r.get(0),
        )?;
        if !has_table {
            return Ok(Vec::new());
        }
        let mut stmt = conn.prepare("SELECT id FROM agents ORDER BY id")?;
        let ids = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ids)
    }

    pub fn list(&self) -> Result<Vec<AgentConfig>, GatewayError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, provider, model, base_url, api_key_credential, allowed_subagents, tools_enabled, preset, channel_egress, auth
             FROM agents ORDER BY id",
        )?;

        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, String>(9)?,
                row.get::<_, String>(10)?,
            ))
        })?;

        let mut agents = Vec::new();
        for row in rows {
            let (
                id,
                name,
                provider,
                model,
                base_url,
                api_key_credential,
                allowed_subagents_json,
                tools_enabled_raw,
                preset,
                channel_egress_json,
                auth_raw,
            ) = row?;
            let channels = self.get_channels(&id)?;
            let allowed_subagents = parse_allowed_subagents(&allowed_subagents_json)?;
            let tools_enabled = parse_tools_enabled(tools_enabled_raw.as_deref());
            let channel_egress = parse_channel_egress(&channel_egress_json, &id);
            let auth = ProviderAuth::parse(Some(&auth_raw))
                .map_err(|e| GatewayError::Config(format!("agent '{id}': {e}")))?;
            agents.push(AgentConfig {
                id,
                name,
                provider,
                model,
                base_url,
                api_key_credential,
                channels,
                allowed_subagents,
                tools_enabled,
                preset,
                channel_egress,
                auth,
            });
        }

        Ok(agents)
    }

    /// Whether `exec` output and MCP tool output stop counting as
    /// restricting reads for this agent's `http_request`. Off unless set.
    pub fn exempt_exec_mcp_output(&self, agent_id: &str) -> Result<bool, GatewayError> {
        let value: i64 = self.conn.query_row(
            "SELECT exempt_exec_mcp_output FROM agents WHERE id = ?1",
            params![agent_id],
            |row| row.get(0),
        )?;
        Ok(value != 0)
    }

    /// Set [`Self::exempt_exec_mcp_output`] for an existing agent.
    pub fn set_exempt_exec_mcp_output(
        &self,
        agent_id: &str,
        exempt: bool,
    ) -> Result<(), GatewayError> {
        let changes = self.conn.execute(
            "UPDATE agents SET exempt_exec_mcp_output = ?1 WHERE id = ?2",
            params![i64::from(exempt), agent_id],
        )?;
        if changes == 0 {
            return Err(GatewayError::Config(format!(
                "agent '{agent_id}' not found"
            )));
        }
        Ok(())
    }

    /// The most `spawn_subagent` calls one model round of this agent
    /// may fan out. [`DEFAULT_MAX_SPAWNS_PER_ROUND`] unless set.
    pub fn max_spawns_per_round(&self, agent_id: &str) -> Result<u32, GatewayError> {
        let value: Option<i64> = self.conn.query_row(
            "SELECT max_spawns_per_round FROM agents WHERE id = ?1",
            params![agent_id],
            |row| row.get(0),
        )?;
        Ok(value
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(DEFAULT_MAX_SPAWNS_PER_ROUND))
    }

    /// Set [`Self::max_spawns_per_round`] for an existing agent.
    pub fn set_max_spawns_per_round(&self, agent_id: &str, limit: u32) -> Result<(), GatewayError> {
        let changes = self.conn.execute(
            "UPDATE agents SET max_spawns_per_round = ?1 WHERE id = ?2",
            params![i64::from(limit), agent_id],
        )?;
        if changes == 0 {
            return Err(GatewayError::Config(format!(
                "agent '{agent_id}' not found"
            )));
        }
        Ok(())
    }

    /// The rate this agent's `http_request` is held to per host, as
    /// (per minute, burst); `None` when it is not limited.
    pub fn http_rate(&self, agent_id: &str) -> Result<Option<(u32, u32)>, GatewayError> {
        let value: Option<String> = self.conn.query_row(
            "SELECT http_rate FROM agents WHERE id = ?1",
            params![agent_id],
            |row| row.get(0),
        )?;
        Ok(value.and_then(|v| parse_http_rate(&v).ok()))
    }

    /// Set or clear [`Self::http_rate`] for an existing agent.
    pub fn set_http_rate(
        &self,
        agent_id: &str,
        rate: Option<(u32, u32)>,
    ) -> Result<(), GatewayError> {
        let changes = self.conn.execute(
            "UPDATE agents SET http_rate = ?1 WHERE id = ?2",
            params![rate.map(|(n, b)| format!("{n}/{b}")), agent_id],
        )?;
        if changes == 0 {
            return Err(GatewayError::Config(format!(
                "agent '{agent_id}' not found"
            )));
        }
        Ok(())
    }

    /// The credentials granted to this agent's `exec`, as the JSON list
    /// the agent crate reads; `None` when there are none.
    pub fn exec_credentials(&self, agent_id: &str) -> Result<Option<String>, GatewayError> {
        Ok(self.conn.query_row(
            "SELECT exec_credentials FROM agents WHERE id = ?1",
            params![agent_id],
            |row| row.get(0),
        )?)
    }

    /// Set or clear [`Self::exec_credentials`] for an existing agent.
    pub fn set_exec_credentials(
        &self,
        agent_id: &str,
        json: Option<&str>,
    ) -> Result<(), GatewayError> {
        let changes = self.conn.execute(
            "UPDATE agents SET exec_credentials = ?1 WHERE id = ?2",
            params![json, agent_id],
        )?;
        if changes == 0 {
            return Err(GatewayError::Config(format!(
                "agent '{agent_id}' not found"
            )));
        }
        Ok(())
    }

    /// The operator-set role of this agent, `None` when unset.
    pub fn role(&self, agent_id: &str) -> Result<Option<String>, GatewayError> {
        Ok(self.conn.query_row(
            "SELECT role FROM agents WHERE id = ?1",
            params![agent_id],
            |row| row.get(0),
        )?)
    }

    /// Set or clear (`None`) [`Self::role`] for an existing agent.
    /// The role is stored trimmed. A role that is empty after trimming,
    /// longer than [`MAX_ROLE_CHARS`] characters, or that contains a
    /// newline or other control character is refused.
    pub fn set_role(&self, agent_id: &str, role: Option<&str>) -> Result<(), GatewayError> {
        let role = role.map(validate_role).transpose()?;
        let changes = self.conn.execute(
            "UPDATE agents SET role = ?1 WHERE id = ?2",
            params![role, agent_id],
        )?;
        if changes == 0 {
            return Err(GatewayError::Config(format!(
                "agent '{agent_id}' not found"
            )));
        }
        Ok(())
    }

    /// Replace the per-channel egress policy for an existing agent.
    pub fn set_channel_egress(
        &self,
        agent_id: &str,
        channel_egress: &BTreeMap<String, ChannelEgress>,
    ) -> Result<(), GatewayError> {
        let json = serde_json::to_string(channel_egress)
            .map_err(|e| GatewayError::Config(format!("serialize channel_egress: {e}")))?;
        let changes = self.conn.execute(
            "UPDATE agents SET channel_egress = ?1 WHERE id = ?2",
            params![json, agent_id],
        )?;
        if changes == 0 {
            return Err(GatewayError::Config(format!(
                "agent '{agent_id}' not found"
            )));
        }
        Ok(())
    }

    /// Replace the `allowed_subagents` ceilings for an existing
    /// agent.
    ///
    /// Replaces rather than merges: the caller passes the whole map,
    /// so removing a child is expressible and a partial write cannot
    /// leave a ceiling nobody intended behind.
    pub fn set_allowed_subagents(
        &self,
        agent_id: &str,
        allowed_subagents: &BTreeMap<String, SubagentCeiling>,
    ) -> Result<(), GatewayError> {
        let json = serde_json::to_string(allowed_subagents)
            .map_err(|e| GatewayError::Config(format!("serialize allowed_subagents: {e}")))?;
        let changes = self.conn.execute(
            "UPDATE agents SET allowed_subagents = ?1 WHERE id = ?2",
            params![json, agent_id],
        )?;
        if changes == 0 {
            return Err(GatewayError::Config(format!(
                "agent '{agent_id}' not found"
            )));
        }
        Ok(())
    }

    /// Update the `tools_enabled` override for an agent. `None`
    /// resets to the provider default; `Some(true/false)` forces
    /// tools on or off.
    pub fn set_tools_enabled(
        &self,
        agent_id: &str,
        value: Option<bool>,
    ) -> Result<(), GatewayError> {
        let raw = value.map(|b| if b { "true" } else { "false" });
        let changes = self.conn.execute(
            "UPDATE agents SET tools_enabled = ?1 WHERE id = ?2",
            params![raw, agent_id],
        )?;
        if changes == 0 {
            return Err(GatewayError::Config(format!(
                "agent '{agent_id}' not found"
            )));
        }
        Ok(())
    }

    /// Replace every non-key column on an existing row with the
    /// values in `config`. The row identified by `config.id` is
    /// overwritten; channel bindings are reset to the new
    /// `config.channels` set. Errors if no row with that id exists.
    /// Used by the persona-edit flow for read-modify-write updates;
    /// per-field setters above remain available for targeted writes
    /// that do not want to round-trip the whole row.
    pub fn update(&self, config: &AgentConfig) -> Result<(), GatewayError> {
        let allowed_subagents_json = serde_json::to_string(&config.allowed_subagents)
            .map_err(|e| GatewayError::Config(format!("serialize allowed_subagents: {e}")))?;
        let tools_enabled_str = config
            .tools_enabled
            .map(|b| if b { "true" } else { "false" });

        let changes = self.conn.execute(
            "UPDATE agents
             SET name = ?2, provider = ?3, model = ?4, base_url = ?5,
                 api_key_credential = ?6, allowed_subagents = ?7,
                 tools_enabled = ?8, preset = ?9, auth = ?10
             WHERE id = ?1",
            params![
                config.id,
                config.name,
                config.provider,
                config.model,
                config.base_url,
                config.api_key_credential,
                allowed_subagents_json,
                tools_enabled_str,
                config.preset,
                stored_auth(config.auth),
            ],
        )?;
        if changes == 0 {
            return Err(GatewayError::Config(format!(
                "agent '{}' not found",
                config.id
            )));
        }

        // Replace this agent's channel set. Channel collisions with
        // other agents are left alone; the `bind_channel` path remains
        // the operator-facing route that enforces single-agent-per-
        // channel routing.
        self.conn.execute(
            "DELETE FROM agent_channels WHERE agent_id = ?1",
            params![config.id],
        )?;
        for channel in &config.channels {
            self.conn.execute(
                "INSERT OR REPLACE INTO agent_channels (agent_id, channel) VALUES (?1, ?2)",
                params![config.id, channel],
            )?;
        }

        Ok(())
    }

    fn get_channels(&self, agent_id: &str) -> Result<Vec<String>, GatewayError> {
        let mut stmt = self
            .conn
            .prepare("SELECT channel FROM agent_channels WHERE agent_id = ?1 ORDER BY channel")?;
        let rows = stmt.query_map(params![agent_id], |row| row.get::<_, String>(0))?;
        let mut channels = Vec::new();
        for row in rows {
            channels.push(row?);
        }
        Ok(channels)
    }
}

/// The `auth` column for `auth`: empty for an API-key agent, the value
/// every row written before the column existed carries, so the two
/// read the same.
fn stored_auth(auth: ProviderAuth) -> &'static str {
    match auth {
        ProviderAuth::Key => "",
        ProviderAuth::Plan => ProviderAuth::Plan.as_str(),
    }
}

/// Decode the `tools_enabled` column. NULL → None, "true" → Some(true), "false" → Some(false).
fn parse_tools_enabled(raw: Option<&str>) -> Option<bool> {
    match raw {
        Some("true") => Some(true),
        Some("false") => Some(false),
        _ => None,
    }
}

/// Decode the `allowed_subagents` column. Empty / NULL / `'{}'` all
/// map to an empty map without error.
/// Decode the stored per-channel egress map.
///
/// Unlike [`parse_allowed_subagents`], a malformed blob here does
/// not abort the read: it resolves to an empty map, which is the
/// deny-everything posture. Refusing to load the agent would be the
/// stricter-looking choice but the wrong one, because the failure
/// mode this protects against is a policy blob that no longer parses
/// silently granting the reach it used to describe. An empty map
/// grants nothing, and the warning names the agent so an operator
/// can repair it.
fn parse_channel_egress(raw: &str, agent_id: &str) -> BTreeMap<String, ChannelEgress> {
    if raw.is_empty() {
        return BTreeMap::new();
    }
    match serde_json::from_str(raw) {
        Ok(map) => map,
        Err(e) => {
            tracing::warn!(
                "agent '{agent_id}' has a malformed channel_egress blob ({e}); \
                 denying all sandbox egress for this agent until it is fixed"
            );
            BTreeMap::new()
        }
    }
}

fn parse_allowed_subagents(raw: &str) -> Result<BTreeMap<String, SubagentCeiling>, GatewayError> {
    if raw.is_empty() {
        return Ok(BTreeMap::new());
    }
    serde_json::from_str(raw)
        .map_err(|e| GatewayError::Config(format!("decode allowed_subagents: {e}")))
}

/// Longest role, in characters.
pub const MAX_ROLE_CHARS: usize = 200;

fn validate_role(role: &str) -> Result<&str, GatewayError> {
    let role = role.trim();
    if role.is_empty() {
        return Err(GatewayError::Config(
            "role is empty; use --clear-role to remove it".into(),
        ));
    }
    if role.chars().count() > MAX_ROLE_CHARS {
        return Err(GatewayError::Config(format!(
            "role is longer than {MAX_ROLE_CHARS} characters"
        )));
    }
    if role.chars().any(char::is_control) {
        return Err(GatewayError::Config(
            "role must be one line: it contains a newline or control character".into(),
        ));
    }
    Ok(role)
}

/// `<per minute>` or `<per minute>/<burst>`, each at least 1; a burst
/// left out is 1.
pub fn parse_http_rate(text: &str) -> Result<(u32, u32), String> {
    let (n, b) = text.split_once('/').unwrap_or((text, "1"));
    let parse = |v: &str| v.trim().parse::<u32>().ok().filter(|v| *v > 0);
    match (parse(n), parse(b)) {
        (Some(n), Some(b)) => Ok((n, b)),
        _ => Err(format!(
            "{text:?} is not <per minute> or <per minute>/<burst>, each at least 1"
        )),
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn an_http_rate_is_per_minute_and_an_optional_burst() {
        assert_eq!(super::parse_http_rate("60"), Ok((60, 1)));
        assert_eq!(super::parse_http_rate("60/5"), Ok((60, 5)));
        assert!(super::parse_http_rate("0").is_err());
        assert!(super::parse_http_rate("60/").is_err());
        assert!(super::parse_http_rate("fast").is_err());
    }

    use super::*;
    use tempfile::TempDir;

    fn agent(id: &str, provider: &str, base_url: &str) -> AgentConfig {
        AgentConfig {
            id: id.into(),
            name: id.into(),
            provider: provider.into(),
            model: "m".into(),
            base_url: base_url.into(),
            api_key_credential: String::new(),
            channels: vec![],
            allowed_subagents: Default::default(),
            tools_enabled: None,
            preset: None,
            channel_egress: Default::default(),
            auth: Default::default(),
        }
    }

    /// A hetzner agent or provider.json entry on the experiment's base,
    /// which answers 404, is moved to the Inference API's `/v1` when the
    /// store opens, a trailing slash included and a channel override's
    /// too. A `custom` entry pointed at the same base is the operator's
    /// own and is not touched, nor is any other provider. The rewritten
    /// file keeps its other keys and is owner-only.
    #[test]
    fn hetzner_on_the_experiment_base_moves_to_v1_and_custom_stays() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("agent_config.db");
        let store = AgentConfigStore::open(&db).unwrap();
        for config in [
            agent("old", "hetzner", HETZNER_EXPERIMENT_BASE_URL),
            agent("slash", "hetzner", "https://inference.hetzner.com/api/v1/"),
            agent("new", "hetzner", HETZNER_BASE_URL),
            agent("mine", "custom", HETZNER_EXPERIMENT_BASE_URL),
        ] {
            store.register(&config).unwrap();
        }
        drop(store);
        let provider = tmp.path().join("provider.json");
        std::fs::write(
            &provider,
            serde_json::json!({
                "provider": "hetzner",
                "model": "zai-org/GLM-5.3",
                "base_url": HETZNER_EXPERIMENT_BASE_URL,
                "channel_overrides": {
                    "signal": { "provider": "hetzner", "base_url": HETZNER_EXPERIMENT_BASE_URL },
                    "slack": { "provider": "custom", "base_url": HETZNER_EXPERIMENT_BASE_URL },
                },
            })
            .to_string(),
        )
        .unwrap();

        let store = AgentConfigStore::open(&db).unwrap();
        for (id, base_url) in [
            ("old", HETZNER_BASE_URL),
            ("slash", HETZNER_BASE_URL),
            ("new", HETZNER_BASE_URL),
            ("mine", HETZNER_EXPERIMENT_BASE_URL),
        ] {
            assert_eq!(store.get(id).unwrap().base_url, base_url, "{id}");
        }
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&provider).unwrap()).unwrap();
        assert_eq!(json["base_url"], HETZNER_BASE_URL);
        assert_eq!(json["model"], "zai-org/GLM-5.3");
        assert_eq!(
            json["channel_overrides"]["signal"]["base_url"],
            HETZNER_BASE_URL
        );
        assert_eq!(
            json["channel_overrides"]["slack"]["base_url"],
            HETZNER_EXPERIMENT_BASE_URL
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&provider).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Nothing left to move: the file is not rewritten again.
        assert_eq!(move_hetzner_provider_json(tmp.path()).unwrap(), 0);
        let other =
            serde_json::json!({ "provider": "openai", "base_url": HETZNER_EXPERIMENT_BASE_URL });
        std::fs::write(&provider, other.to_string()).unwrap();
        assert_eq!(move_hetzner_provider_json(tmp.path()).unwrap(), 0);
    }

    #[test]
    fn register_and_get_agent() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();

        let config = AgentConfig {
            id: "work".into(),
            name: "Work Agent".into(),
            provider: "openai".into(),
            model: "gpt-4o".into(),
            base_url: "https://api.openai.com/v1".into(),
            api_key_credential: "work-openai-key".into(),
            channels: vec!["slack".into(), "teams".into()],
            allowed_subagents: Default::default(),
            tools_enabled: None,
            preset: None,
            channel_egress: Default::default(),
            auth: Default::default(),
        };

        store.register(&config).unwrap();
        let got = store.get("work").unwrap();

        assert_eq!(got.id, "work");
        assert_eq!(got.name, "Work Agent");
        assert_eq!(got.model, "gpt-4o");
        assert_eq!(got.channels, vec!["slack", "teams"]);
    }

    /// The ids are read from a store in a directory nothing can be
    /// created in, as the confined MCP proxy reads it; a missing store
    /// lists none.
    #[cfg(unix)]
    #[test]
    fn agent_ids_are_read_without_writing() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("data");
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("agent_config.db");
        let store = AgentConfigStore::open(&path).unwrap();
        for id in ["work", "ops"] {
            store
                .register(&AgentConfig {
                    id: id.into(),
                    name: id.into(),
                    provider: "openai".into(),
                    model: "gpt-4o".into(),
                    base_url: String::new(),
                    api_key_credential: String::new(),
                    channels: vec![],
                    allowed_subagents: Default::default(),
                    tools_enabled: None,
                    preset: None,
                    channel_egress: Default::default(),
                    auth: Default::default(),
                })
                .unwrap();
        }
        drop(store);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let ids = AgentConfigStore::agent_ids(&path);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(ids.unwrap(), ["ops", "work"]);
        assert!(
            AgentConfigStore::agent_ids(&dir.join("missing.db"))
                .unwrap()
                .is_empty()
        );
    }

    /// The exec and MCP output exemption is off for a new agent, sticks
    /// once set, survives an update of the rest of the row, and is
    /// refused for an agent that does not exist.
    #[test]
    fn the_exec_mcp_output_exemption_is_off_until_set() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();
        let config = AgentConfig {
            id: "ops".into(),
            name: "Ops".into(),
            provider: "openai".into(),
            model: "gpt-4o".into(),
            base_url: "https://api.openai.com/v1".into(),
            api_key_credential: String::new(),
            channels: vec![],
            allowed_subagents: Default::default(),
            tools_enabled: None,
            preset: None,
            channel_egress: Default::default(),
            auth: Default::default(),
        };
        store.register(&config).unwrap();
        assert!(!store.exempt_exec_mcp_output("ops").unwrap());
        store.set_exempt_exec_mcp_output("ops", true).unwrap();
        assert!(store.exempt_exec_mcp_output("ops").unwrap());
        store.update(&config).unwrap();
        assert!(store.exempt_exec_mcp_output("ops").unwrap());
        store.set_exempt_exec_mcp_output("ops", false).unwrap();
        assert!(!store.exempt_exec_mcp_output("ops").unwrap());
        assert!(store.set_exempt_exec_mcp_output("nobody", true).is_err());
    }

    /// The per-round spawn limit reads as the default until the
    /// operator sets it, then as the set value, and survives an update
    /// of the rest of the row.
    #[test]
    fn the_spawn_limit_per_round_reads_the_default_until_set() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();
        let config = AgentConfig {
            id: "ops".into(),
            name: "Ops".into(),
            provider: "openai".into(),
            model: "gpt-4o".into(),
            base_url: "https://api.openai.com/v1".into(),
            api_key_credential: String::new(),
            channels: vec![],
            allowed_subagents: Default::default(),
            tools_enabled: None,
            preset: None,
            channel_egress: Default::default(),
            auth: Default::default(),
        };
        store.register(&config).unwrap();
        assert_eq!(
            store.max_spawns_per_round("ops").unwrap(),
            DEFAULT_MAX_SPAWNS_PER_ROUND
        );
        store.set_max_spawns_per_round("ops", 3).unwrap();
        assert_eq!(store.max_spawns_per_round("ops").unwrap(), 3);
        store.update(&config).unwrap();
        assert_eq!(store.max_spawns_per_round("ops").unwrap(), 3);
        assert!(store.set_max_spawns_per_round("nobody", 3).is_err());
    }

    #[test]
    fn role_sets_reads_survives_update_and_clears() {
        let dir = tempfile::tempdir().unwrap();
        let store = AgentConfigStore::open(&dir.path().join("agents.db")).unwrap();
        let config = AgentConfig {
            id: "ops".into(),
            name: "Ops".into(),
            provider: "openai".into(),
            model: "gpt-4o".into(),
            base_url: "https://api.openai.com/v1".into(),
            api_key_credential: String::new(),
            channels: vec![],
            allowed_subagents: Default::default(),
            tools_enabled: None,
            preset: None,
            channel_egress: Default::default(),
            auth: Default::default(),
        };
        store.register(&config).unwrap();
        assert_eq!(store.role("ops").unwrap(), None);
        store
            .set_role("ops", Some("  Triages the on-call queue.  "))
            .unwrap();
        assert_eq!(
            store.role("ops").unwrap().as_deref(),
            Some("Triages the on-call queue.")
        );
        store.update(&config).unwrap();
        assert_eq!(
            store.role("ops").unwrap().as_deref(),
            Some("Triages the on-call queue.")
        );
        store.set_role("ops", None).unwrap();
        assert_eq!(store.role("ops").unwrap(), None);
        assert!(store.set_role("nobody", Some("x")).is_err());
        assert!(store.role("nobody").is_err());
    }

    #[test]
    fn role_refuses_empty_long_and_multiline_values() {
        let dir = tempfile::tempdir().unwrap();
        let store = AgentConfigStore::open(&dir.path().join("agents.db")).unwrap();
        store
            .register(&AgentConfig {
                id: "ops".into(),
                name: "Ops".into(),
                provider: "openai".into(),
                model: "gpt-4o".into(),
                base_url: "https://api.openai.com/v1".into(),
                api_key_credential: String::new(),
                channels: vec![],
                allowed_subagents: Default::default(),
                tools_enabled: None,
                preset: None,
                channel_egress: Default::default(),
                auth: Default::default(),
            })
            .unwrap();
        let at_limit = "a".repeat(MAX_ROLE_CHARS);
        store.set_role("ops", Some(&at_limit)).unwrap();
        let over = "a".repeat(MAX_ROLE_CHARS + 1);
        for (bad, why) in [
            ("", "empty"),
            ("   ", "empty"),
            (over.as_str(), "longer"),
            ("one\ntwo", "one line"),
            ("one\rtwo", "one line"),
            ("tab\there", "one line"),
            ("bell\u{7}", "one line"),
        ] {
            let err = store.set_role("ops", Some(bad)).unwrap_err().to_string();
            assert!(err.contains(why), "{bad:?}: {err}");
            assert_eq!(
                store.role("ops").unwrap().as_deref(),
                Some(at_limit.as_str())
            );
        }
    }

    /// Changing an agent's model keeps everything else about it.
    ///
    /// Before `agents set` could reach the model, the only way to
    /// change one was to remove the agent and add it back, which drops
    /// its channel bindings and its subagent ceilings on the floor.
    /// `update` replaces the agent's channel set, so this pins that a
    /// change to an unrelated column does not empty it.
    #[test]
    fn updating_a_model_keeps_the_agent_s_bindings_and_ceilings() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();

        let mut ceilings = std::collections::BTreeMap::new();
        ceilings.insert(
            "child".to_string(),
            SubagentCeiling {
                tool_allowlist: vec!["read_file".into()],
                max_permission_tier: PermissionTier::Tier1,
                max_rounds: 3,
                max_runtime_secs: 30,
            },
        );
        let config = AgentConfig {
            id: "work".into(),
            name: "Work Agent".into(),
            provider: "anthropic".into(),
            model: "a-model".into(),
            base_url: "https://api.anthropic.com/v1".into(),
            api_key_credential: "work-anthropic-key".into(),
            channels: vec!["slack".into(), "teams".into()],
            allowed_subagents: ceilings,
            tools_enabled: Some(true),
            preset: None,
            channel_egress: Default::default(),
            auth: Default::default(),
        };
        store.register(&config).unwrap();

        let mut updated = store.get("work").unwrap();
        updated.model = "another-model".into();
        updated.base_url = "https://elsewhere.invalid/v1".into();
        store.update(&updated).unwrap();

        let got = store.get("work").unwrap();
        assert_eq!(got.model, "another-model");
        assert_eq!(got.base_url, "https://elsewhere.invalid/v1");
        assert_eq!(
            got.channels,
            vec!["slack", "teams"],
            "a model change must not unbind the agent's channels",
        );
        assert_eq!(
            got.allowed_subagents.keys().collect::<Vec<_>>(),
            vec!["child"],
            "nor drop its subagent ceilings",
        );
        assert_eq!(got.tools_enabled, Some(true));
        assert_eq!(got.api_key_credential, "work-anthropic-key");
    }

    #[test]
    fn register_and_list_multiple() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();

        store
            .register(&AgentConfig {
                id: "personal".into(),
                name: "Personal".into(),
                provider: "anthropic".into(),
                model: "model-a".into(),
                base_url: "https://api.anthropic.com/v1".into(),
                api_key_credential: "personal-anthropic-key".into(),
                channels: vec!["telegram".into(), "discord".into()],
                allowed_subagents: Default::default(),
                tools_enabled: None,
                preset: None,
                channel_egress: Default::default(),
                auth: Default::default(),
            })
            .unwrap();

        store
            .register(&AgentConfig {
                id: "work".into(),
                name: "Work".into(),
                provider: "openai".into(),
                model: "gpt-4o".into(),
                base_url: "https://api.openai.com/v1".into(),
                api_key_credential: "work-openai-key".into(),
                channels: vec!["slack".into()],
                allowed_subagents: Default::default(),
                tools_enabled: None,
                preset: None,
                channel_egress: Default::default(),
                auth: Default::default(),
            })
            .unwrap();

        let agents = store.list().unwrap();
        assert_eq!(agents.len(), 2);
        assert_eq!(agents[0].id, "personal");
        assert_eq!(agents[1].id, "work");
    }

    #[test]
    fn remove_agent() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();

        store
            .register(&AgentConfig {
                id: "temp".into(),
                name: "Temp".into(),
                provider: "ollama".into(),
                model: "llama3".into(),
                base_url: "http://localhost:11434/v1".into(),
                api_key_credential: String::new(),
                channels: vec!["telegram".into()],
                allowed_subagents: Default::default(),
                tools_enabled: None,
                preset: None,
                channel_egress: Default::default(),
                auth: Default::default(),
            })
            .unwrap();

        store.remove("temp").unwrap();
        assert!(store.get("temp").is_err());
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn bind_channel_moves_between_agents() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();

        store
            .register(&AgentConfig {
                id: "a".into(),
                name: "A".into(),
                provider: "ollama".into(),
                model: "m".into(),
                base_url: "u".into(),
                api_key_credential: String::new(),
                channels: vec!["telegram".into()],
                allowed_subagents: Default::default(),
                tools_enabled: None,
                preset: None,
                channel_egress: Default::default(),
                auth: Default::default(),
            })
            .unwrap();
        store
            .register(&AgentConfig {
                id: "b".into(),
                name: "B".into(),
                provider: "ollama".into(),
                model: "m".into(),
                base_url: "u".into(),
                api_key_credential: String::new(),
                channels: vec![],
                allowed_subagents: Default::default(),
                tools_enabled: None,
                preset: None,
                channel_egress: Default::default(),
                auth: Default::default(),
            })
            .unwrap();

        // Move telegram from agent A to agent B
        store.bind_channel("b", "telegram").unwrap();

        let a = store.get("a").unwrap();
        let b = store.get("b").unwrap();
        assert!(a.channels.is_empty());
        assert_eq!(b.channels, vec!["telegram"]);
    }

    #[test]
    fn persists_across_opens() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("agents.db");

        {
            let store = AgentConfigStore::open(&path).unwrap();
            store
                .register(&AgentConfig {
                    id: "persist".into(),
                    name: "P".into(),
                    provider: "ollama".into(),
                    model: "m".into(),
                    base_url: "u".into(),
                    api_key_credential: String::new(),
                    channels: vec!["discord".into()],
                    allowed_subagents: Default::default(),
                    tools_enabled: None,
                    preset: None,
                    channel_egress: Default::default(),
                    auth: Default::default(),
                })
                .unwrap();
        }

        let store = AgentConfigStore::open(&path).unwrap();
        let got = store.get("persist").unwrap();
        assert_eq!(got.channels, vec!["discord"]);
    }

    #[test]
    fn allowed_subagents_round_trip_through_store() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();

        let mut ceilings = BTreeMap::new();
        ceilings.insert(
            "researcher".to_string(),
            SubagentCeiling {
                tool_allowlist: vec!["read_file".into(), "web_search".into()],
                max_permission_tier: PermissionTier::Tier2,
                max_rounds: 8,
                max_runtime_secs: 60,
            },
        );
        let cfg = AgentConfig {
            id: "boss".into(),
            name: "Boss".into(),
            provider: "openai".into(),
            model: "gpt-4o".into(),
            base_url: "https://api.openai.com/v1".into(),
            api_key_credential: "boss-key".into(),
            channels: vec!["slack".into()],
            allowed_subagents: ceilings,
            tools_enabled: None,
            preset: None,
            channel_egress: Default::default(),
            auth: Default::default(),
        };
        store.register(&cfg).unwrap();

        let got = store.get("boss").unwrap();
        assert_eq!(got.allowed_subagents.len(), 1);
        let r = got.allowed_subagents.get("researcher").unwrap();
        assert_eq!(r.tool_allowlist, vec!["read_file", "web_search"]);
        assert_eq!(r.max_permission_tier, PermissionTier::Tier2);
        assert_eq!(r.max_rounds, 8);
        assert_eq!(r.max_runtime_secs, 60);
    }

    #[test]
    fn allowed_subagents_default_empty_for_legacy_rows() {
        // A pre-item-6 row written before the migration column was
        // added; the additive ALTER preserves it with the default
        // empty JSON.
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();
        store
            .register(&AgentConfig {
                id: "legacy".into(),
                name: "Legacy".into(),
                provider: "ollama".into(),
                model: "m".into(),
                base_url: "u".into(),
                api_key_credential: String::new(),
                channels: vec![],
                allowed_subagents: Default::default(),
                tools_enabled: None,
                preset: None,
                channel_egress: Default::default(),
                auth: Default::default(),
            })
            .unwrap();
        let got = store.get("legacy").unwrap();
        assert!(got.allowed_subagents.is_empty());
    }

    #[test]
    fn update_round_trips_full_row_including_preset() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();

        store
            .register(&AgentConfig {
                id: "alice".into(),
                name: "Alice".into(),
                provider: "openai".into(),
                model: "gpt-4o".into(),
                base_url: "https://api.openai.com/v1".into(),
                api_key_credential: "alice-key".into(),
                channels: vec!["slack".into()],
                allowed_subagents: Default::default(),
                tools_enabled: None,
                preset: None,
                channel_egress: Default::default(),
                auth: Default::default(),
            })
            .unwrap();

        let updated = AgentConfig {
            id: "alice".into(),
            name: "Alice Updated".into(),
            provider: "anthropic".into(),
            model: "model-a".into(),
            base_url: "https://api.anthropic.com/v1".into(),
            api_key_credential: "alice-anthropic-key".into(),
            channels: vec!["discord".into(), "telegram".into()],
            allowed_subagents: Default::default(),
            tools_enabled: Some(true),
            preset: Some("researcher".into()),
            channel_egress: Default::default(),
            auth: Default::default(),
        };
        store.update(&updated).unwrap();

        let got = store.get("alice").unwrap();
        assert_eq!(got.name, "Alice Updated");
        assert_eq!(got.provider, "anthropic");
        assert_eq!(got.preset.as_deref(), Some("researcher"));
        assert_eq!(got.tools_enabled, Some(true));
        assert_eq!(got.channels, vec!["discord", "telegram"]);
    }

    #[test]
    fn update_errors_when_row_missing() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();
        let cfg = AgentConfig {
            id: "ghost".into(),
            name: "Ghost".into(),
            provider: "openai".into(),
            model: "gpt-4o".into(),
            base_url: "https://api.openai.com/v1".into(),
            api_key_credential: String::new(),
            channels: vec![],
            allowed_subagents: Default::default(),
            tools_enabled: None,
            preset: None,
            channel_egress: Default::default(),
            auth: Default::default(),
        };
        let err = store.update(&cfg).unwrap_err();
        assert!(
            err.to_string().contains("not found"),
            "expected not-found error, got: {err}",
        );
    }

    #[test]
    fn update_clears_preset_when_set_to_none() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();

        let mut cfg = AgentConfig {
            id: "bob".into(),
            name: "Bob".into(),
            provider: "openai".into(),
            model: "gpt-4o".into(),
            base_url: "https://api.openai.com/v1".into(),
            api_key_credential: String::new(),
            channels: vec![],
            allowed_subagents: Default::default(),
            tools_enabled: None,
            preset: Some("starter".into()),
            channel_egress: Default::default(),
            auth: Default::default(),
        };
        store.register(&cfg).unwrap();
        assert_eq!(store.get("bob").unwrap().preset.as_deref(), Some("starter"));

        cfg.preset = None;
        store.update(&cfg).unwrap();
        assert!(store.get("bob").unwrap().preset.is_none());
    }

    #[test]
    fn set_allowed_subagents_replaces_existing() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();
        store
            .register(&AgentConfig {
                id: "boss".into(),
                name: "Boss".into(),
                provider: "ollama".into(),
                model: "m".into(),
                base_url: "u".into(),
                api_key_credential: String::new(),
                channels: vec![],
                allowed_subagents: Default::default(),
                tools_enabled: None,
                preset: None,
                channel_egress: Default::default(),
                auth: Default::default(),
            })
            .unwrap();
        let mut ceilings = BTreeMap::new();
        ceilings.insert(
            "child".into(),
            SubagentCeiling {
                tool_allowlist: vec!["read_file".into()],
                max_permission_tier: PermissionTier::Tier1,
                max_rounds: 3,
                max_runtime_secs: 10,
            },
        );
        store.set_allowed_subagents("boss", &ceilings).unwrap();
        let got = store.get("boss").unwrap();
        assert_eq!(got.allowed_subagents.len(), 1);
        assert!(got.allowed_subagents.contains_key("child"));
    }

    fn base_config(id: &str) -> AgentConfig {
        AgentConfig {
            id: id.into(),
            name: id.into(),
            provider: "openai".into(),
            model: "gpt-4".into(),
            base_url: "https://api.openai.com/v1".into(),
            api_key_credential: "openai_key".into(),
            channels: vec!["slack".into()],
            allowed_subagents: Default::default(),
            tools_enabled: None,
            preset: None,
            channel_egress: Default::default(),
            auth: Default::default(),
        }
    }

    /// A row written before the `auth` column existed is an API-key
    /// agent; a plan agent round-trips through register, update, get
    /// and list; a value this build does not know is refused rather
    /// than read as a key.
    #[test]
    fn auth_defaults_to_key_round_trips_plan_and_refuses_unknown() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("agents.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE agents (
                     id TEXT PRIMARY KEY, name TEXT NOT NULL, provider TEXT NOT NULL,
                     model TEXT NOT NULL, base_url TEXT NOT NULL,
                     api_key_credential TEXT NOT NULL DEFAULT ''
                 );
                 INSERT INTO agents VALUES ('old', 'old', 'openai', 'm', 'https://x', 'k');",
            )
            .unwrap();
        }
        let store = AgentConfigStore::open(&path).unwrap();
        assert_eq!(store.get("old").unwrap().auth, ProviderAuth::Key);

        let mut plan = base_config("p");
        plan.auth = ProviderAuth::Plan;
        store.register(&plan).unwrap();
        assert_eq!(store.get("p").unwrap().auth, ProviderAuth::Plan);
        let mut back = store.get("p").unwrap();
        back.auth = ProviderAuth::Key;
        store.update(&back).unwrap();
        assert_eq!(store.get("p").unwrap().auth, ProviderAuth::Key);
        back.auth = ProviderAuth::Plan;
        store.update(&back).unwrap();
        let listed = store.list().unwrap();
        assert_eq!(
            listed.iter().find(|a| a.id == "p").unwrap().auth,
            ProviderAuth::Plan
        );

        store
            .conn
            .execute("UPDATE agents SET auth = 'other' WHERE id = 'p'", [])
            .unwrap();
        assert!(store.get("p").is_err());
        assert!(store.list().is_err());
    }

    #[test]
    fn channel_egress_defaults_to_empty_which_is_deny() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();
        store.register(&base_config("a1")).unwrap();

        let got = store.get("a1").unwrap();
        assert!(
            got.channel_egress.is_empty(),
            "a freshly registered agent must grant no channel egress"
        );
    }

    #[test]
    fn channel_egress_round_trips_per_channel() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();
        let mut config = base_config("a2");
        config.channel_egress.insert(
            "slack".into(),
            ChannelEgress {
                mode: "allowlist".into(),
                domains: vec!["api.example.com".into(), "*.internal.example".into()],
            },
        );
        store.register(&config).unwrap();

        let got = store.get("a2").unwrap();
        let slack = got.channel_egress.get("slack").expect("slack entry");
        assert_eq!(slack.mode, "allowlist");
        assert_eq!(
            slack.domains,
            vec![
                "api.example.com".to_string(),
                "*.internal.example".to_string()
            ]
        );
        // A channel that was never configured stays absent, which the
        // agent side resolves to the deny posture.
        assert!(!got.channel_egress.contains_key("signal"));
    }

    #[test]
    fn set_channel_egress_replaces_the_stored_policy() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();
        store.register(&base_config("a3")).unwrap();

        let mut policy = BTreeMap::new();
        policy.insert(
            "slack".into(),
            ChannelEgress {
                mode: "open".into(),
                domains: vec![],
            },
        );
        store.set_channel_egress("a3", &policy).unwrap();
        assert_eq!(store.get("a3").unwrap().channel_egress, policy);

        store.set_channel_egress("a3", &BTreeMap::new()).unwrap();
        assert!(store.get("a3").unwrap().channel_egress.is_empty());
    }

    #[test]
    fn set_channel_egress_on_missing_agent_errors() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();
        assert!(store.set_channel_egress("ghost", &BTreeMap::new()).is_err());
    }

    #[test]
    fn malformed_channel_egress_blob_denies_rather_than_granting() {
        // A policy blob that no longer parses must not read back as
        // the reach it used to describe. Empty map is the deny
        // posture; the read itself still succeeds so the rest of the
        // agent config stays usable.
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("agents.db");
        let store = AgentConfigStore::open(&db).unwrap();
        let mut config = base_config("a4");
        config.channel_egress.insert(
            "slack".into(),
            ChannelEgress {
                mode: "open".into(),
                domains: vec![],
            },
        );
        store.register(&config).unwrap();
        drop(store);

        let conn = Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE agents SET channel_egress = ?1 WHERE id = ?2",
            params!["{not valid json", "a4"],
        )
        .unwrap();
        drop(conn);

        let store = AgentConfigStore::open(&db).unwrap();
        let got = store.get("a4").unwrap();
        assert!(
            got.channel_egress.is_empty(),
            "malformed egress policy must resolve to no egress"
        );
        assert_eq!(got.id, "a4", "the rest of the row must still load");
    }

    #[test]
    fn rows_written_before_the_column_existed_read_back_as_deny() {
        // Simulates the pre-migration row shape: the ALTER TABLE
        // default must land the deny posture, not a NULL that fails
        // the read.
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("agents.db");
        let store = AgentConfigStore::open(&db).unwrap();
        store.register(&base_config("a5")).unwrap();
        drop(store);

        let conn = Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE agents SET channel_egress = '{}' WHERE id = 'a5'",
            [],
        )
        .unwrap();
        drop(conn);

        let store = AgentConfigStore::open(&db).unwrap();
        assert!(store.get("a5").unwrap().channel_egress.is_empty());
    }

    #[test]
    fn list_carries_channel_egress() {
        let tmp = TempDir::new().unwrap();
        let store = AgentConfigStore::open(&tmp.path().join("agents.db")).unwrap();
        let mut config = base_config("a6");
        config.channel_egress.insert(
            "signal".into(),
            ChannelEgress {
                mode: "allowlist".into(),
                domains: vec!["one.example".into()],
            },
        );
        store.register(&config).unwrap();

        let listed = store.list().unwrap();
        let got = listed.iter().find(|a| a.id == "a6").expect("a6 listed");
        assert_eq!(got.channel_egress.get("signal").unwrap().mode, "allowlist");
    }
}
