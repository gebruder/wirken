use anyhow::{Context, Result};
use dialoguer::Input;

use wirken_gateway::agent_config::{
    AgentConfig, AgentConfigStore, ChannelEgress, ProviderAuth, SubagentCeiling,
};
use wirken_gateway::permissions::PermissionTier;
use wirken_vault::{CredentialStore, VaultSecret, probe_keychain};

use super::config;

/// What `agents add` was told on the command line. Every field empty
/// is the interactive form; `id`, `provider` and `model` together are
/// enough to run without prompting.
#[derive(Debug, Default)]
pub struct AddArgs {
    pub id: Option<String>,
    pub name: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub base_url: Option<String>,
    pub channels: Option<String>,
    pub api_key_env: Option<String>,
    /// `key` or `plan`.
    pub auth: Option<String>,
    /// The plan sign-in entry, with `--auth plan`.
    pub credential: Option<String>,
}

impl AddArgs {
    /// Whether this invocation is the scripted form.
    ///
    /// Any flag that names the agent itself means the operator is
    /// scripting, and the missing ones are reported rather than
    /// prompted for: a command that drops into a prompt inside a
    /// pipeline hangs it instead of failing it. Deliberately not "all
    /// three present" -- that would silently prompt for the rest of a
    /// half-written command line.
    fn is_scripted(&self) -> bool {
        self.id.is_some()
            || self.provider.is_some()
            || self.model.is_some()
            || self.base_url.is_some()
            || self.api_key_env.is_some()
            || self.auth.is_some()
            || self.credential.is_some()
            || self.channels.is_some()
            || self.name.is_some()
    }
}

pub async fn add(args: AddArgs) -> Result<()> {
    let cfg = config();
    cfg.ensure_dirs()?;

    if args.is_scripted() {
        return add_noninteractive(args).await;
    }

    println!();
    println!("  Add a new agent");
    println!();

    let id: String = Input::new()
        .with_prompt("  Agent ID (e.g., work, personal, dev)")
        .interact_text()?;

    let name: String = Input::new()
        .with_prompt("  Display name")
        .default(id.clone())
        .interact_text()?;

    // The same menu setup asks, so every provider setup offers is
    // offered here too.
    let choice = super::provider_pick::pick(&cfg).await?;
    let super::provider_pick::ProviderChoice {
        provider,
        model,
        base_url,
        key,
        auth,
        credential,
        ..
    } = choice;

    // The agent keeps its own copy of the key, stored or typed, under
    // its own name: `agents set --api-key` replaces the key under that
    // name, which must not reach the key another agent or the default
    // one runs on. A plan agent names the sign-in entry instead, which
    // every agent on that account shares.
    let api_key_credential = if auth.is_plan() {
        credential.unwrap_or_else(|| super::plan_sign_in::DEFAULT_ENTRY.to_string())
    } else if let Some(key) = key {
        let cred_name = format!("{id}-{provider}-key");
        let pp = super::cached_vault_passphrase()?;
        let keychain = probe_keychain(&cfg.data_dir, move || pp);
        let store = CredentialStore::open(&cfg.vault_db_path(), keychain.as_ref())
            .context("Failed to open credential store")?;

        let secret = VaultSecret::new(key.secret);
        let rotation_due = wirken_time::now() + wirken_time::days(90);
        super::destinations::store_provider_key(
            &store,
            &cred_name,
            &provider,
            &base_url,
            &secret,
            Some(rotation_due),
        )
        .context("Failed to store API key")?;

        println!("  API key encrypted as '{cred_name}'.");
        cred_name
    } else {
        String::new()
    };

    // Pick channels to bind
    let adapter_store =
        wirken_gateway::adapter_registry::AdapterRegistry::open(&cfg.adapters_db_path())
            .context("Failed to open adapter registry")?;

    let available_channels: Vec<String> = adapter_store
        .list()
        .into_iter()
        .map(|a| a.channel)
        .collect();

    let channels = if available_channels.is_empty() {
        println!("  No channels configured. Add channels later with `wirken agents bind`.");
        vec![]
    } else {
        let selections = dialoguer::MultiSelect::new()
            .with_prompt("  Bind channels to this agent")
            .items(&available_channels)
            .interact()?;

        selections
            .into_iter()
            .map(|i| available_channels[i].clone())
            .collect()
    };

    // Register the agent
    let agent_store = AgentConfigStore::open(&cfg.agent_config_db_path())
        .context("Failed to open agent config store")?;

    let agent_config = AgentConfig {
        id: id.clone(),
        name: name.clone(),
        provider,
        model: model.clone(),
        base_url,
        api_key_credential,
        channels: channels.clone(),
        allowed_subagents: Default::default(),
        tools_enabled: None,
        preset: None,
        // No sandbox egress for any channel. Operators grant it
        // explicitly per channel; a newly registered agent starts
        // with none.
        channel_egress: Default::default(),
        auth,
    };

    agent_store
        .register(&agent_config)
        .context(format!("Failed to register agent '{id}'"))?;

    // Create per-agent directories
    let ws = cfg.agent_workspace(&id);
    wirken_mcp_proxy::host_paths::check_workspace(&ws, &cfg.data_dir)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    std::fs::create_dir_all(&ws)?;
    std::fs::create_dir_all(cfg.agent_skills_dir(&id))?;

    println!();
    println!("  Agent '{name}' ({id}) registered.");
    println!("  Model: {model}");
    println!("  Workspace: {}", cfg.agent_workspace(&id).display());
    if channels.is_empty() {
        println!("  Channels: none (bind with `wirken agents bind {id} <channel>`)");
    } else {
        let display: Vec<&str> = channels
            .iter()
            .map(|id| super::channel::display_name(id))
            .collect();
        println!("  Channels: {}", display.join(", "));
    }
    println!();
    super::note_operator_command("agents add", &id, "");

    Ok(())
}

/// `agents add` without prompts.
///
/// Everything an agent needs comes from flags or from the provider's
/// own defaults, and anything missing is named rather than prompted
/// for: a command that blocks on a prompt in a script hangs a pipeline
/// instead of failing it.
async fn add_noninteractive(args: AddArgs) -> Result<()> {
    let cfg = config();

    let id = args
        .id
        .ok_or_else(|| anyhow::anyhow!("--id is required when adding an agent from flags"))?;
    let provider = args
        .provider
        .ok_or_else(|| anyhow::anyhow!("--provider is required when adding an agent from flags"))?;
    let model = args
        .model
        .ok_or_else(|| anyhow::anyhow!("--model is required when adding an agent from flags"))?;

    if !super::provider_pick::IDS.contains(&provider.as_str()) {
        anyhow::bail!(
            "unknown --provider '{provider}'; expected one of {}",
            super::provider_pick::IDS.join(", ")
        );
    }

    let auth =
        ProviderAuth::parse(args.auth.as_deref()).map_err(|e| anyhow::anyhow!("--auth: {e}"))?;
    if auth.is_plan() {
        let rest = AddArgs {
            name: args.name,
            base_url: args.base_url,
            channels: args.channels,
            api_key_env: args.api_key_env,
            credential: args.credential,
            ..Default::default()
        };
        return add_plan_noninteractive(&cfg, id, provider, model, rest).await;
    }
    if args.credential.is_some() {
        anyhow::bail!("--credential names a plan sign-in and applies only with --auth plan");
    }

    let base_url = match args.base_url {
        Some(url) => url,
        None => super::provider_pick::default_base_url(&provider)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "--base-url is required for provider '{provider}', which has no fixed endpoint"
                )
            })?
            .to_string(),
    };

    let name = args.name.unwrap_or_else(|| id.clone());

    // The key arrives through the environment, never as an argument:
    // arguments are visible in the process table to every other user
    // on the machine.
    let api_key_credential = match args.api_key_env {
        Some(var) => {
            let api_key = std::env::var(&var).map_err(|_| {
                anyhow::anyhow!("--api-key-env named '{var}', which is not set in this environment")
            })?;
            if api_key.is_empty() {
                anyhow::bail!("environment variable '{var}' is empty");
            }
            let cred_name = format!("{id}-{provider}-key");
            // The vault passphrase comes from the environment on this
            // path, the same place the key did. `cached_vault_passphrase`
            // falls back to a prompt, which fails with a message naming
            // the variable rather than sealing the vault under an empty
            // string.
            let pp = super::cached_vault_passphrase()?;
            let keychain = probe_keychain(&cfg.data_dir, move || pp);
            let store = CredentialStore::open(&cfg.vault_db_path(), keychain.as_ref())
                .context("Failed to open credential store")?;
            let secret = VaultSecret::new(api_key);
            let rotation_due = wirken_time::now() + wirken_time::days(90);
            super::destinations::store_provider_key(
                &store,
                &cred_name,
                &provider,
                &base_url,
                &secret,
                Some(rotation_due),
            )
            .context("Failed to store API key")?;
            println!("  API key encrypted as '{cred_name}'.");
            cred_name
        }
        None => String::new(),
    };

    let channels: Vec<String> = args
        .channels
        .map(|c| {
            c.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let agent_store = AgentConfigStore::open(&cfg.agent_config_db_path())
        .context("Failed to open agent config store")?;

    let agent_config = AgentConfig {
        id: id.clone(),
        name: name.clone(),
        provider,
        model: model.clone(),
        base_url,
        api_key_credential,
        channels: channels.clone(),
        allowed_subagents: Default::default(),
        tools_enabled: None,
        preset: None,
        // Same posture as the interactive path: no sandbox egress for
        // any channel until an operator grants it per channel.
        channel_egress: Default::default(),
        auth,
    };

    agent_store
        .register(&agent_config)
        .context(format!("Failed to register agent '{id}'"))?;

    let ws = cfg.agent_workspace(&id);
    wirken_mcp_proxy::host_paths::check_workspace(&ws, &cfg.data_dir)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    std::fs::create_dir_all(&ws)?;
    std::fs::create_dir_all(cfg.agent_skills_dir(&id))?;

    println!("  Agent '{name}' ({id}) registered.");
    println!("  Model: {model}");
    if channels.is_empty() {
        println!("  Channels: none (bind with `wirken agents bind {id} <channel>`)");
    } else {
        println!("  Channels: {}", channels.join(", "));
    }
    super::note_operator_command("agents add", &id, &format!("model {model}"));

    Ok(())
}

/// `agents add --auth plan` without prompts. The sign-in must already
/// be stored (`wirken credentials authorize`); its name is checked
/// without the vault passphrase. A plan agent takes no key and no base
/// URL.
async fn add_plan_noninteractive(
    cfg: &wirken_gateway::config::GatewayConfig,
    id: String,
    provider: String,
    model: String,
    args: AddArgs,
) -> Result<()> {
    if provider != wirken_agent::plan_auth::PROVIDER {
        anyhow::bail!("--auth plan applies to --provider openai only");
    }
    if args.api_key_env.is_some() {
        anyhow::bail!(
            "--api-key-env does not apply with --auth plan: the agent runs on the sign-in named \
             by --credential"
        );
    }
    if args.base_url.is_some() {
        anyhow::bail!("--base-url does not apply with --auth plan: the endpoint is fixed");
    }
    let entry = args
        .credential
        .unwrap_or_else(|| super::plan_sign_in::DEFAULT_ENTRY.to_string());
    let names = CredentialStore::names(&cfg.vault_db_path()).unwrap_or_default();
    if !names.iter().any(|n| n == &entry) {
        anyhow::bail!(
            "no sign-in is stored as '{entry}'. Run `wirken credentials authorize {entry}` first."
        );
    }
    let name = args.name.unwrap_or_else(|| id.clone());
    let channels: Vec<String> = args
        .channels
        .map(|c| {
            c.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let agent_store = AgentConfigStore::open(&cfg.agent_config_db_path())
        .context("Failed to open agent config store")?;
    agent_store
        .register(&AgentConfig {
            id: id.clone(),
            name: name.clone(),
            provider,
            model: model.clone(),
            base_url: wirken_agent::plan_auth::PLAN_BASE_URL.to_string(),
            api_key_credential: entry.clone(),
            channels: channels.clone(),
            allowed_subagents: Default::default(),
            tools_enabled: None,
            preset: None,
            channel_egress: Default::default(),
            auth: ProviderAuth::Plan,
        })
        .context(format!("Failed to register agent '{id}'"))?;
    let ws = cfg.agent_workspace(&id);
    wirken_mcp_proxy::host_paths::check_workspace(&ws, &cfg.data_dir)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    std::fs::create_dir_all(&ws)?;
    std::fs::create_dir_all(cfg.agent_skills_dir(&id))?;
    println!("  Agent '{name}' ({id}) registered.");
    println!("  Model: {model} (plan sign-in '{entry}')");
    if channels.is_empty() {
        println!("  Channels: none (bind with `wirken agents bind {id} <channel>`)");
    } else {
        println!("  Channels: {}", channels.join(", "));
    }
    super::note_operator_command(
        "agents add",
        &id,
        &format!("model {model}; plan sign-in {entry}"),
    );
    Ok(())
}

pub async fn list() -> Result<()> {
    let cfg = config();

    let path = cfg.agent_config_db_path();
    if !path.exists() {
        println!("  No agents configured. Run `wirken agents add` or `wirken setup`.");
        return Ok(());
    }

    let store = AgentConfigStore::open(&path).context("Failed to open agent config store")?;

    let agents = store.list().context("Failed to list agents")?;

    if agents.is_empty() {
        println!("  No agents configured.");
        return Ok(());
    }

    // The MODEL column is as wide as its longest label. `(plan)` on a plan
    // agent's model makes a label longer than the 20 columns it was fixed at.
    let labels: Vec<String> = agents
        .iter()
        .map(|agent| {
            format!(
                "{}/{}{}",
                agent.provider,
                agent.model,
                if agent.auth.is_plan() { " (plan)" } else { "" }
            )
        })
        .collect();
    let model_w = super::column_width("MODEL", labels.iter().map(String::len), 20);
    println!(
        "  {:12}  {:16}  {:model_w$}  CHANNELS",
        "ID", "NAME", "MODEL"
    );
    println!(
        "  {}  {}  {}  {}",
        "─".repeat(12),
        "─".repeat(16),
        "─".repeat(model_w),
        "─".repeat(30)
    );

    for (agent, label) in agents.iter().zip(&labels) {
        let channels = if agent.channels.is_empty() {
            "(none)".to_string()
        } else {
            agent.channels.join(", ")
        };
        println!(
            "  {:12}  {:16}  {:model_w$}  {}",
            agent.id, agent.name, label, channels,
        );
        if let Ok(Some(role)) = store.role(&agent.id) {
            println!("  {:12}  └─ role: {role}", "");
        }
        // Only channels with a granted egress policy are listed. A
        // channel with no entry has no sandbox egress, which is the
        // default and not worth a line each.
        for (chan, egress) in &agent.channel_egress {
            if egress.mode == "none" {
                continue;
            }
            let scope = if egress.domains.is_empty() {
                String::new()
            } else {
                format!(" [{}]", egress.domains.join(", "))
            };
            println!("  {:12}  └─ egress {chan}: {}{scope}", "", egress.mode);
        }
    }
    println!();

    Ok(())
}

pub async fn remove(id: &str) -> Result<()> {
    let cfg = config();
    let store = AgentConfigStore::open(&cfg.agent_config_db_path())
        .context("Failed to open agent config store")?;

    store
        .remove(id)
        .context(format!("Failed to remove agent '{id}'"))?;

    println!("  Agent '{id}' removed.");
    super::note_operator_command("agents remove", id, "");
    Ok(())
}

/// An agent id `stop` and `resume` act on: a configured agent, or the
/// implicit `default`.
pub(crate) fn known_agent(cfg: &wirken_gateway::config::GatewayConfig, id: &str) -> Result<()> {
    if id == "default" {
        return Ok(());
    }
    let store = AgentConfigStore::open(&cfg.agent_config_db_path())
        .context("Failed to open agent config store")?;
    store.get(id).context(format!("Agent '{id}' not found"))?;
    Ok(())
}

/// Tombstone the session-scoped grants recorded on `agent_id`'s own
/// sessions, so a wake does not replay them. Sub-agent lanes are the
/// child's and are left alone. Returns how many grants.
fn clear_logged_session_grants(
    log: &wirken_audit::SqliteSessionLog,
    agent_id: &str,
) -> Result<u32> {
    use wirken_gateway::permissions::{
        SESSION_CLEAR_REASON_AGENT_STOPPED, count_active_session_scoped_approvals,
        emit_session_scoped_approvals_cleared,
    };
    let prefix = format!("{agent_id}/");
    let mut cleared = 0;
    for session in log.list_session_ids()? {
        if !session.starts_with(&prefix) || session.contains("#sub-") {
            continue;
        }
        let active = count_active_session_scoped_approvals(log, &session)?;
        if active > 0 {
            emit_session_scoped_approvals_cleared(
                log,
                &session,
                active,
                SESSION_CLEAR_REASON_AGENT_STOPPED,
            )?;
            cleared += active;
        }
    }
    Ok(cleared)
}

/// `wirken agents stop`: written to the permission store, which every
/// turn, tool call, inbound message, cron firing and child spawn asks,
/// so it holds with the gateway down and across restarts.
pub async fn stop(id: &str, revoke_all: bool) -> Result<()> {
    use wirken_audit::SessionLog as _;
    let cfg = config();
    known_agent(&cfg, id)?;
    let store = super::open_permission_store(&cfg)?;
    let operator = super::local_operator();
    let newly = store
        .stop_agent(id, &operator)
        .context(format!("Failed to stop agent '{id}'"))?;
    // An earlier stop that failed part way can have left grants on the
    // agent's sessions, which a wake after a resume would replay.
    let mut session_grants_cleared = 0;
    if !newly && !revoke_all {
        session_grants_cleared =
            clear_logged_session_grants(&*super::open_signed_session_log(&cfg)?, id)?;
        if session_grants_cleared == 0 {
            println!("  Agent '{id}' is already stopped.");
            return Ok(());
        }
    }
    let grants_revoked = if revoke_all {
        store
            .revoke_all(id)
            .context(format!("Failed to revoke the grants of '{id}'"))? as u32
    } else {
        0
    };
    let log = super::open_signed_session_log(&cfg)?;
    session_grants_cleared += clear_logged_session_grants(&log, id)?;
    let handle = log.handle_for(wirken_audit::SessionId::new(
        wirken_audit::OPERATOR_COMMANDS_SESSION.to_string(),
    ));
    log.append(
        &handle,
        wirken_audit::TrustLevel::User,
        wirken_audit::SessionEvent::AgentStopped {
            agent_id: id.to_string(),
            stopped_by: operator,
            grants_revoked,
            session_grants_cleared,
        },
    )
    .context("Failed to record the stop in the audit chain")?;
    super::seal_operator_lane(&log, wirken_audit::OPERATOR_COMMANDS_SESSION);
    // Everything is done before the first line is printed, so a closed
    // stdout cannot end the command before the gateway hears.
    let told = tell_gateway_stopped(id).await;

    println!("  Agent '{id}' stopped. Nothing runs under it until `wirken agents resume {id}`.");
    if revoke_all {
        println!("  Removed {grants_revoked} persisted grant(s).");
    }
    if session_grants_cleared > 0 {
        println!("  Dropped {session_grants_cleared} session-scoped grant(s) from its sessions.");
    }
    told.print();
    Ok(())
}

/// What the running gateway said to a stop or resume, printed after the
/// command's own lines.
struct GatewayTold {
    out: Vec<String>,
    err: Option<String>,
}

impl GatewayTold {
    fn print(&self) {
        for line in &self.out {
            println!("{line}");
        }
        if let Some(err) = &self.err {
            eprintln!("{err}");
        }
    }
}

/// Have a running gateway act on the stop now. The stop is recorded and
/// holds either way; this returns what the gateway did, for printing
/// once the command has nothing left to do.
async fn tell_gateway_stopped(id: &str) -> GatewayTold {
    use wirken_ipc::permissions::{PermissionsRequest, PermissionsResponse};
    let req = PermissionsRequest::AgentStop {
        agent_id: id.to_string(),
        stopped_by: super::local_operator(),
    };
    let mut told = GatewayTold {
        out: Vec::new(),
        err: None,
    };
    match super::permission::gateway_rpc(&req).await {
        Ok(None) => told
            .out
            .push("  No gateway is running; the stop holds when it starts.".into()),
        Ok(Some(PermissionsResponse::AgentStopped {
            approvals_denied,
            turns_ended,
            session_grants_cleared,
            mcp_told,
        })) => {
            told.out.push(format!(
                "  The running gateway denied {approvals_denied} pending approval(s), ended \
                 {turns_ended} turn(s) and dropped {session_grants_cleared} cached session \
                 grant(s)."
            ));
            if mcp_told {
                told.out
                    .push("  The MCP proxy was told to stop the agent's servers.".into());
            }
        }
        Ok(Some(PermissionsResponse::Error { message })) => {
            told.err = Some(format!(
                "  The running gateway did not act on the stop: {message}"
            ))
        }
        Ok(Some(other)) => {
            told.err = Some(format!(
                "  The running gateway answered unexpectedly: {other:?}"
            ))
        }
        Err(e) => {
            told.err = Some(format!(
                "  Could not reach the running gateway ({e:#}); the stop holds at its next check."
            ))
        }
    }
    told
}

/// `wirken agents resume`.
pub async fn resume(id: &str) -> Result<()> {
    use wirken_audit::SessionLog as _;
    let cfg = config();
    known_agent(&cfg, id)?;
    let store = super::open_permission_store(&cfg)?;
    let was = store
        .resume_agent(id)
        .context(format!("Failed to resume agent '{id}'"))?;
    if !was {
        println!("  Agent '{id}' is not stopped.");
        return Ok(());
    }
    let log = super::open_signed_session_log(&cfg)?;
    let handle = log.handle_for(wirken_audit::SessionId::new(
        wirken_audit::OPERATOR_COMMANDS_SESSION.to_string(),
    ));
    log.append(
        &handle,
        wirken_audit::TrustLevel::User,
        wirken_audit::SessionEvent::AgentResumed {
            agent_id: id.to_string(),
            resumed_by: super::local_operator(),
        },
    )
    .context("Failed to record the resume in the audit chain")?;
    super::seal_operator_lane(&log, wirken_audit::OPERATOR_COMMANDS_SESSION);
    let told = tell_gateway_resumed(id).await;
    println!("  Agent '{id}' resumed.");
    told.print();
    Ok(())
}

/// Have a running gateway start the agent's MCP servers again. Returns
/// what it said, for printing once the command has nothing left to do.
async fn tell_gateway_resumed(id: &str) -> GatewayTold {
    use wirken_ipc::permissions::{PermissionsRequest, PermissionsResponse};
    let req = PermissionsRequest::AgentResume {
        agent_id: id.to_string(),
    };
    let mut told = GatewayTold {
        out: Vec::new(),
        err: None,
    };
    match super::permission::gateway_rpc(&req).await {
        Ok(None) => told
            .out
            .push("  No gateway is running; its MCP servers start with it.".into()),
        Ok(Some(PermissionsResponse::AgentResumed { mcp_told })) => {
            if mcp_told {
                told.out
                    .push("  The MCP proxy was told to start the agent's servers.".into());
            }
        }
        Ok(Some(PermissionsResponse::Error { message })) => {
            told.err = Some(format!(
                "  The running gateway did not act on the resume: {message}"
            ))
        }
        Ok(Some(other)) => {
            told.err = Some(format!(
                "  The running gateway answered unexpectedly: {other:?}"
            ))
        }
        Err(e) => {
            told.err = Some(format!(
                "  Could not reach the running gateway ({e:#}); its MCP servers start at its \
                 next start."
            ))
        }
    }
    told
}

pub async fn bind(agent_id: &str, channel: &str) -> Result<()> {
    let cfg = config();
    let store = AgentConfigStore::open(&cfg.agent_config_db_path())
        .context("Failed to open agent config store")?;

    // Verify agent exists
    store
        .get(agent_id)
        .context(format!("Agent '{agent_id}' not found"))?;

    store
        .bind_channel(agent_id, channel)
        .context(format!("Failed to bind '{channel}' to '{agent_id}'"))?;

    println!("  Channel '{channel}' bound to agent '{agent_id}'.");
    super::note_operator_command("agents bind", agent_id, &format!("channel {channel}"));
    Ok(())
}

pub async fn allow_subagent(
    parent: &str,
    child: &str,
    tools: &str,
    max_tier: &str,
    max_rounds: usize,
    max_runtime: u64,
) -> Result<()> {
    let cfg = config();
    let store = AgentConfigStore::open(&cfg.agent_config_db_path())
        .context("Failed to open agent config store")?;

    let parent_cfg = store
        .get(parent)
        .context(format!("Parent agent '{parent}' not found"))?;

    // Verify child agent exists
    store
        .get(child)
        .context(format!("Child agent '{child}' not found"))?;

    let tier = match max_tier {
        "tier1" => PermissionTier::Tier1,
        "tier2" => PermissionTier::Tier2,
        "tier3" => PermissionTier::Tier3,
        other => anyhow::bail!("unknown tier '{other}'; expected tier1, tier2, or tier3"),
    };

    let tool_allowlist: Vec<String> = if tools.is_empty() {
        Vec::new()
    } else {
        tools.split(',').map(|s| s.trim().to_string()).collect()
    };

    let mut ceilings = parent_cfg.allowed_subagents;
    ceilings.insert(
        child.to_string(),
        SubagentCeiling {
            tool_allowlist: tool_allowlist.clone(),
            max_permission_tier: tier,
            max_rounds,
            max_runtime_secs: max_runtime,
        },
    );
    store
        .set_allowed_subagents(parent, &ceilings)
        .context("Failed to update allowed_subagents")?;

    let tools_display = if tool_allowlist.is_empty() {
        "(none)".to_string()
    } else {
        tool_allowlist.join(", ")
    };
    println!("  Agent '{parent}' may now spawn '{child}'.");
    println!("  Tools: {tools_display}");
    println!("  Max tier: {max_tier}");
    println!("  Max rounds: {max_rounds}");
    println!("  Max runtime: {max_runtime}s");
    super::note_operator_command(
        "agents allow-subagent",
        parent,
        &format!(
            "child {child}; tools {tools_display}; max tier {max_tier}; max rounds {max_rounds}; \
             max runtime {max_runtime}s"
        ),
    );
    Ok(())
}

pub async fn deny_subagent(parent: &str, child: &str) -> Result<()> {
    let cfg = config();
    let store = AgentConfigStore::open(&cfg.agent_config_db_path())
        .context("Failed to open agent config store")?;

    let parent_cfg = store
        .get(parent)
        .context(format!("Parent agent '{parent}' not found"))?;

    let mut ceilings = parent_cfg.allowed_subagents;
    if ceilings.remove(child).is_none() {
        println!("  Agent '{parent}' does not have '{child}' in its allowed subagents.");
        return Ok(());
    }

    store
        .set_allowed_subagents(parent, &ceilings)
        .context("Failed to update allowed_subagents")?;

    println!("  Removed '{child}' from '{parent}' allowed subagents.");
    super::note_operator_command("agents deny-subagent", parent, &format!("child {child}"));
    Ok(())
}

/// A running `wirken run` keeps the agent config it started with.
const RESTART_HINT: &str = "  A running `wirken run` keeps the agent config it started with; this takes effect at its next start.";

#[allow(clippy::too_many_arguments)]
pub async fn set(
    id: &str,
    tools_enabled: Option<&str>,
    model: Option<&str>,
    base_url: Option<&str>,
    replace_api_key: bool,
    exempt_exec_mcp_output: Option<bool>,
    max_spawns_per_round: Option<u32>,
    http_rate: Option<&str>,
    role: Option<&str>,
    clear_role: bool,
) -> Result<()> {
    let cfg = config();
    let store = AgentConfigStore::open(&cfg.agent_config_db_path())
        .context("Failed to open agent config store")?;

    // Verify agent exists.
    let existing = store.get(id).context(format!("Agent '{id}' not found"))?;

    let mut changed = false;
    let mut details: Vec<String> = Vec::new();

    // A plan agent has no key to replace and a fixed endpoint; a typed
    // key would overwrite its sign-in with a value it cannot use.
    if existing.auth.is_plan() {
        let entry = super::plan_sign_in::agent_plan_entry(&existing);
        if replace_api_key {
            anyhow::bail!(
                "agent '{id}' runs on the plan sign-in '{entry}', which has no API key. To sign \
                 in again, run `wirken credentials authorize {entry}`."
            );
        }
        if base_url.is_some() {
            anyhow::bail!(
                "agent '{id}' runs in plan mode, whose endpoint is fixed; --base-url does not apply"
            );
        }
    }

    // Model, base url and key live on the agent row and had no route
    // to them: an operator whose provider retired a model, or who
    // rotated a key, had to remove the agent and add it back, losing
    // its channel bindings and subagent ceilings with it.
    if model.is_some() || base_url.is_some() {
        let mut updated = existing.clone();
        if let Some(url) = base_url {
            updated.base_url = url.to_string();
        }
        if let Some(m) = model {
            // `--model list` asks the provider rather than taking the
            // literal word as an id.
            updated.model = if m == "list" && existing.auth.is_plan() {
                // The signed-in account's catalogue, read with the
                // entry's current bearer through a token source, so a
                // refresh here is serialized with the gateway's.
                let entry = super::plan_sign_in::agent_plan_entry(&existing);
                let models = super::plan_sign_in::models(&cfg, &entry)
                    .await
                    .unwrap_or_else(|e| {
                        println!("  Models could not be listed: {e}");
                        Vec::new()
                    });
                super::plan_sign_in::pick_plan_model(models)?
            } else if m == "list" {
                let key = resolve_api_key(
                    &cfg,
                    &existing.api_key_credential,
                    &super::destinations::provider(&updated.provider, &updated.base_url),
                );
                let models = super::provider_pick::list_models(
                    &updated.provider,
                    &updated.base_url,
                    key.as_deref().unwrap_or(""),
                )
                .await;
                super::pick_model(models)?
            } else {
                m.to_string()
            };
        }
        store
            .update(&updated)
            .context("Failed to update agent model or base url")?;
        println!(
            "  Agent '{id}' now runs {}/{} at {}.",
            updated.provider, updated.model, updated.base_url
        );
        details.push(format!(
            "runs {}/{} at {}",
            updated.provider, updated.model, updated.base_url
        ));
        changed = true;
    }

    if replace_api_key {
        let api_key = super::read_secret("  New API key: ")?;
        // Reuse the credential name already on the row when there is
        // one, so the vault entry the gateway resolves is the entry
        // that gets replaced. A row with none gets the same name
        // `agents add` would have given it.
        let cred_name = if existing.api_key_credential.is_empty() {
            format!("{id}-{}-key", existing.provider)
        } else {
            existing.api_key_credential.clone()
        };
        let pp = super::cached_vault_passphrase()?;
        let keychain = probe_keychain(&cfg.data_dir, move || pp);
        let vault = CredentialStore::open(&cfg.vault_db_path(), keychain.as_ref())
            .context("Failed to open credential store")?;
        let secret = VaultSecret::new(api_key);
        let rotation_due = wirken_time::now() + wirken_time::days(90);
        let current = store.get(id).context("Failed to re-read agent")?;
        super::destinations::store_provider_key(
            &vault,
            &cred_name,
            &current.provider,
            &current.base_url,
            &secret,
            Some(rotation_due),
        )
        .context("Failed to store API key")?;
        if existing.api_key_credential != cred_name {
            let mut updated = store.get(id).context("Failed to re-read agent")?;
            updated.api_key_credential = cred_name.clone();
            store
                .update(&updated)
                .context("Failed to record the credential name")?;
        }
        println!("  Agent '{id}' API key replaced in '{cred_name}'.");
        details.push(format!("API key replaced in {cred_name}"));
        changed = true;
    }

    if let Some(val) = tools_enabled {
        let parsed = match val {
            "true" => Some(true),
            "false" => Some(false),
            "auto" => None,
            other => anyhow::bail!(
                "invalid --tools-enabled value '{other}'; expected true, false, or auto"
            ),
        };
        store
            .set_tools_enabled(id, parsed)
            .context("Failed to update tools_enabled")?;
        let display = match parsed {
            Some(true) => "true (tools always on)",
            Some(false) => "false (tools always off)",
            None => "auto (provider default)",
        };
        println!("  Agent '{id}' tools_enabled set to {display}.");
        details.push(format!("tools_enabled {val}"));
        changed = true;
    }

    if let Some(exempt) = exempt_exec_mcp_output {
        store
            .set_exempt_exec_mcp_output(id, exempt)
            .context("Failed to update exempt_exec_mcp_output")?;
        if exempt {
            println!(
                "  Agent '{id}': exec and MCP tool output no longer send its http_request to \
                 the operator. Each turn where that applies is recorded."
            );
        } else {
            println!(
                "  Agent '{id}': exec and MCP tool output send its http_request to the \
                 operator again."
            );
        }
        details.push(format!("exempt_exec_mcp_output {exempt}"));
        changed = true;
    }

    if let Some(limit) = max_spawns_per_round {
        store
            .set_max_spawns_per_round(id, limit)
            .context("Failed to update max_spawns_per_round")?;
        println!("  Agent '{id}': at most {limit} spawn_subagent calls per model round.");
        details.push(format!("max_spawns_per_round {limit}"));
        changed = true;
    }

    if let Some(rate) = http_rate {
        let parsed = if rate == "off" {
            None
        } else {
            Some(
                wirken_gateway::agent_config::parse_http_rate(rate)
                    .map_err(|e| anyhow::anyhow!("--http-rate {e}"))?,
            )
        };
        store
            .set_http_rate(id, parsed)
            .context("Failed to update http_rate")?;
        match parsed {
            Some((n, b)) => {
                println!("  Agent '{id}': http_request at most {n} a minute per host, {b} at once.")
            }
            None => println!("  Agent '{id}': http_request is not rate-limited."),
        }
        details.push(format!("http_rate {rate}"));
        changed = true;
    }

    if let Some(role) = role {
        store
            .set_role(id, Some(role))
            .context("Failed to update role")?;
        println!("  Agent '{id}': role set.");
        details.push("role set".to_string());
        changed = true;
    } else if clear_role {
        store.set_role(id, None).context("Failed to clear role")?;
        println!("  Agent '{id}': role cleared.");
        details.push("role cleared".to_string());
        changed = true;
    }

    if !changed {
        println!(
            "  No settings to change. Use --model, --base-url, --api-key, \
             --tools-enabled <true|false|auto>, --exempt-exec-mcp-output <true|false>, \
             --max-spawns-per-round <N>, --role <SENTENCE> or --clear-role."
        );
    } else {
        super::note_operator_command("agents set", id, &details.join("; "));
        println!("{RESTART_HINT}");
    }

    Ok(())
}

/// Read an agent's API key out of the vault for a model listing.
///
/// Best effort: a locked vault, a missing entry or a row with no
/// credential all yield `None`, and the listing then comes back empty
/// and the operator types the id. Not being able to list is not a
/// reason to refuse the command.
fn resolve_api_key(
    cfg: &wirken_gateway::config::GatewayConfig,
    credential: &str,
    destination: &wirken_vault::Destination,
) -> Option<String> {
    if credential.is_empty() {
        return None;
    }
    // Never prompts: this is a listing convenience, and a command that
    // blocks on a passphrase to offer a menu is worse than one that
    // asks for the model id.
    let pp = super::vault_passphrase_source().unwrap_or_default();
    let keychain = probe_keychain(&cfg.data_dir, move || pp);
    let store = CredentialStore::open(&cfg.vault_db_path(), keychain.as_ref()).ok()?;
    let (secret, _) = store.retrieve_for(credential, destination).ok()?;
    Some(secret.expose().to_string())
}

/// Grant or revoke sandbox egress for one of an agent's channels.
///
/// Validation is strict here on purpose. The runtime resolver fails
/// closed on anything it does not recognize, which is the right
/// behaviour in the hot path but the wrong behaviour at config time:
/// an operator who mistypes a mode should get an error, not a silently
/// denied channel that looks configured.
pub async fn set_egress(id: &str, channel: &str, mode: &str, domains: Option<&str>) -> Result<()> {
    let cfg = config();
    let store = AgentConfigStore::open(&cfg.agent_config_db_path())
        .context("Failed to open agent config store")?;

    let agent = store.get(id).context(format!("Agent '{id}' not found"))?;

    if !agent.channels.iter().any(|c| c == channel) {
        anyhow::bail!(
            "channel '{channel}' is not bound to agent '{id}' (bound: {}). \
             Bind it first with `wirken agents bind {id} {channel}`, or fix the \
             channel name; egress on an unbound channel would never take effect",
            if agent.channels.is_empty() {
                "none".to_string()
            } else {
                agent.channels.join(", ")
            },
        );
    }

    let mode = match mode {
        "none" | "allowlist" | "open" => mode,
        other => anyhow::bail!("invalid --mode '{other}'; expected none, allowlist, or open"),
    };

    let parsed: Vec<String> = domains
        .map(|d| {
            d.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    if mode != "allowlist" && !parsed.is_empty() {
        anyhow::bail!(
            "--domains is only meaningful with --mode allowlist; mode '{mode}' ignores it"
        );
    }
    if mode == "allowlist" && parsed.is_empty() {
        anyhow::bail!(
            "--mode allowlist needs --domains; an empty allowlist denies everything, \
             which is what --mode none already says more clearly"
        );
    }
    for d in &parsed {
        validate_egress_domain(d)?;
    }
    if parsed.iter().any(|d| d == "*") && parsed.len() > 1 {
        anyhow::bail!("--domains cannot mix the '*' wildcard with specific hosts");
    }

    let mut channel_egress = agent.channel_egress.clone();
    channel_egress.insert(
        channel.to_string(),
        ChannelEgress {
            mode: mode.to_string(),
            domains: parsed.clone(),
        },
    );
    store
        .set_channel_egress(id, &channel_egress)
        .context("Failed to update channel egress")?;

    match mode {
        "none" => println!("  Agent '{id}' channel '{channel}': no sandbox egress."),
        "open" => println!(
            "  Agent '{id}' channel '{channel}': egress OPEN (any domain, \
             443/80 only, IP literals refused)."
        ),
        _ => println!(
            "  Agent '{id}' channel '{channel}': egress allowlist [{}].",
            parsed.join(", ")
        ),
    }
    if mode != "none" {
        println!(
            "  Under a container mode it needs rootful Docker, and under a rootless \
             runtime exec is refused rather than run unproxied. Under sandbox mode \
             landlock, allowlist is served on the host and open is refused."
        );
    }
    let detail = if parsed.is_empty() {
        format!("channel {channel}; {mode}")
    } else {
        format!("channel {channel}; {mode} [{}]", parsed.join(", "))
    };
    super::note_operator_command("agents set-egress", id, &detail);

    Ok(())
}

/// Reject anything that cannot work as a sandbox egress allowlist
/// entry. Mirrors the skill-side host rules (no scheme, path,
/// credentials, port, or whitespace) and adds the sandbox-specific
/// one: an IP literal is refused by the proxy before the allowlist is
/// consulted, so allowlisting one is always a silent no-op.
fn validate_egress_domain(s: &str) -> Result<()> {
    if s.is_empty() {
        anyhow::bail!("invalid domain: empty entry");
    }
    if s.contains("://") || s.contains('/') || s.contains('@') || s.contains(':') || s.contains(' ')
    {
        anyhow::bail!(
            "invalid domain '{s}': expected a bare host like example.com or \
             *.example.com, with no scheme, path, port, or credentials"
        );
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '*')
    {
        anyhow::bail!("invalid domain '{s}': only letters, digits, '-', '.', and '*' are allowed");
    }
    if wirken_agent::sandbox_egress::is_ip_literal(s) {
        anyhow::bail!(
            "invalid domain '{s}': sandbox egress matches on domains only, and the \
             proxy refuses IP-literal targets before consulting the allowlist, so \
             this entry could never match"
        );
    }
    Ok(())
}

/// The credentials granted to `id`'s `exec`, as stored.
fn exec_grants(
    store: &AgentConfigStore,
    id: &str,
) -> Result<Vec<wirken_agent::exec_credentials::ExecGrant>> {
    match store.exec_credentials(id)? {
        Some(json) => wirken_agent::exec_credentials::parse_grants(&json)
            .map_err(|e| anyhow::anyhow!("agent '{id}': {e}")),
        None => Ok(Vec::new()),
    }
}

fn store_exec_grants(
    store: &AgentConfigStore,
    id: &str,
    grants: &[wirken_agent::exec_credentials::ExecGrant],
) -> Result<()> {
    let json = (!grants.is_empty())
        .then(|| serde_json::to_string(grants))
        .transpose()?;
    store
        .set_exec_credentials(id, json.as_deref())
        .context("Failed to update the exec credentials")?;
    Ok(())
}

/// `wirken agents grant-exec-credential`.
pub fn grant_exec_credential(id: &str, credential: &str, route: &std::path::Path) -> Result<()> {
    let cfg = config();
    let store = AgentConfigStore::open(&cfg.agent_config_db_path())
        .context("Failed to open agent config store")?;
    store.get(id).context(format!("Agent '{id}' not found"))?;
    let text =
        std::fs::read_to_string(route).with_context(|| format!("--route {}", route.display()))?;
    let block: wirken_mcp_proxy::mcp_config::SandboxInject = serde_json::from_str(&text)
        .with_context(|| format!("--route {} is not an inject block", route.display()))?;
    let grant = wirken_agent::exec_credentials::ExecGrant {
        credential: credential.to_string(),
        route: block,
    };
    let plan = grant.plan().map_err(|e| anyhow::anyhow!("--route: {e}"))?;
    refuse_provider_credential(credential)?;
    let mut grants = exec_grants(&store, id)?;
    grants.retain(|g| g.credential != credential);
    if grants
        .iter()
        .any(|g| g.route.credential_env == grant.route.credential_env)
    {
        anyhow::bail!(
            "another credential granted to '{id}' uses the variable {}",
            grant.route.credential_env
        );
    }
    grants.push(grant);
    store_exec_grants(&store, id, &grants)?;
    println!(
        "  Agent '{id}': exec may use {credential} at {} through the gateway; its command holds \
         a placeholder in {} and the route's base URL in {}.",
        plan.host, plan.credential_env, plan.base_url_env
    );
    println!(
        "  The vault entry must allow {}: `wirken credentials grant {credential} --host {}`.",
        plan.host, plan.host
    );
    println!("{RESTART_HINT}");
    super::note_operator_command(
        "agents grant-exec-credential",
        id,
        &format!("{credential} to {}", plan.host),
    );
    Ok(())
}

/// Refuse a credential the vault binds to a model provider. A vault
/// that cannot be read refuses too: the binding is what is checked.
fn refuse_provider_credential(credential: &str) -> Result<()> {
    let cfg = config();
    let pp = super::cached_vault_passphrase()?;
    let keychain = wirken_vault::probe_keychain(&cfg.data_dir, move || pp);
    let store = wirken_vault::CredentialStore::open(&cfg.vault_db_path(), keychain.as_ref())
        .context("Failed to open the vault to check the credential's binding")?;
    let providers = match store.peek(credential) {
        Ok((_, meta)) => super::run::provider_names(&meta.binding),
        Err(wirken_vault::VaultError::NotFound(_)) => Vec::new(),
        Err(e) => return Err(anyhow::anyhow!("credential '{credential}': {e}")),
    };
    match wirken_agent::exec_credentials::provider_refusal(credential, &providers) {
        Some(reason) => anyhow::bail!("{reason}"),
        None => Ok(()),
    }
}

/// `wirken agents revoke-exec-credential`.
pub fn revoke_exec_credential(id: &str, credential: &str) -> Result<()> {
    let cfg = config();
    let store = AgentConfigStore::open(&cfg.agent_config_db_path())
        .context("Failed to open agent config store")?;
    store.get(id).context(format!("Agent '{id}' not found"))?;
    let mut grants = exec_grants(&store, id)?;
    let before = grants.len();
    grants.retain(|g| g.credential != credential);
    if grants.len() == before {
        anyhow::bail!("{credential} is not granted to '{id}''s exec");
    }
    store_exec_grants(&store, id, &grants)?;
    println!("  Agent '{id}': exec no longer uses {credential}.");
    println!("{RESTART_HINT}");
    super::note_operator_command("agents revoke-exec-credential", id, credential);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_and_wildcard_hosts_accepted() {
        for d in ["example.com", "api.example.com", "*.example.com", "*"] {
            assert!(validate_egress_domain(d).is_ok(), "{d} should be accepted");
        }
    }

    #[test]
    fn ip_literals_rejected_because_the_proxy_never_matches_them() {
        // The proxy refuses IP-literal targets before consulting the
        // allowlist, so accepting one here would store an entry that
        // can never match.
        for d in ["169.254.169.254", "127.0.0.1", "93.184.216.34"] {
            assert!(validate_egress_domain(d).is_err(), "{d} should be rejected");
        }
    }

    #[test]
    fn schemes_ports_paths_and_credentials_rejected() {
        for d in [
            "https://example.com",
            "example.com:8443",
            "example.com/path",
            "user@example.com",
            "exa mple.com",
        ] {
            assert!(validate_egress_domain(d).is_err(), "{d} should be rejected");
        }
    }

    #[test]
    fn empty_domain_rejected() {
        assert!(validate_egress_domain("").is_err());
    }

    #[test]
    fn any_agent_naming_flag_means_the_scripted_form() {
        assert!(
            !AddArgs::default().is_scripted(),
            "no flags is the prompt form"
        );
        for args in [
            AddArgs {
                id: Some("a".into()),
                ..Default::default()
            },
            AddArgs {
                provider: Some("ollama".into()),
                ..Default::default()
            },
            AddArgs {
                model: Some("m".into()),
                ..Default::default()
            },
            AddArgs {
                channels: Some("webchat".into()),
                ..Default::default()
            },
            AddArgs {
                api_key_env: Some("VAR".into()),
                ..Default::default()
            },
            AddArgs {
                auth: Some("plan".into()),
                ..Default::default()
            },
        ] {
            assert!(
                args.is_scripted(),
                "a half-written command line must be reported, not completed by prompts: {args:?}",
            );
        }
    }
}
