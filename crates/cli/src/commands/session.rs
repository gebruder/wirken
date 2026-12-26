use anyhow::{Context, Result};
use serde::Serialize;

use wirken_audit::SessionLog;
use wirken_gateway::permissions::{
    SESSION_CLEAR_REASON_ENDED, count_active_session_scoped_approvals,
    emit_session_scoped_approvals_cleared,
};
use wirken_gateway::session::SessionStore;

use super::config;

/// Resolve a CLI session-id argument to the composite log id
/// (`{agent_id}/{channel}/{conversation_id}`) the session log keys
/// on. Accepts either form so the CLI's "Use
/// STORE ID for `wirken sessions close`, LOG ID for `wirken sessions
/// verify`" message stays operator-friendly:
///
/// - composite (contains `/`): returned unchanged.
/// - hex store id: looked up in `SessionStore`, joined with the
///   agent id resolved from `AgentConfigStore`, defaulting to
///   `"default"` if no agent owns the session's channel.
///
/// Returns `None` when a hex id has no matching `SessionStore` row;
/// the caller surfaces that as a "session not found" error.
fn resolve_to_composite_log_id(
    cfg: &wirken_gateway::config::GatewayConfig,
    raw_id: &str,
) -> Option<String> {
    if raw_id.contains('/') {
        return Some(raw_id.to_string());
    }
    let store = SessionStore::open(&cfg.sessions_db_path(), cfg.session_expiry_secs).ok()?;
    let sess = store.get(raw_id).ok()?;
    let agent_id =
        wirken_gateway::agent_config::AgentConfigStore::open(&cfg.agent_config_db_path())
            .ok()
            .and_then(|s| s.list().ok())
            .and_then(|agents| {
                agents
                    .into_iter()
                    .find(|a| a.channels.iter().any(|c| c == &sess.channel))
                    .map(|a| a.id)
            })
            .unwrap_or_else(|| "default".into());
    Some(format!(
        "{}/{}/{}",
        agent_id, sess.channel, sess.conversation_id
    ))
}

/// One active session as structured data, shared by the
/// `wirken sessions list` printer and the webchat `GET /api/sessions`
/// endpoint. `log_id` is the composite `{agent}/{channel}/{conversation}`
/// that the session log keys on; `store_id` is the hex primary key in
/// the sessions DB.
#[derive(Serialize)]
pub struct SessionRow {
    pub store_id: String,
    pub log_id: String,
    pub channel: String,
    pub message_count: i64,
    #[serde(with = "wirken_time::serde_z")]
    pub last_activity: wirken_time::Timestamp,
}

/// Gather active sessions (optionally filtered by channel) as structured
/// rows. The channel-to-agent binding resolution and the composite
/// log-id assembly live here once; both `list` and the webchat sessions
/// endpoint call this rather than duplicating the query.
pub fn active_session_rows(
    cfg: &wirken_gateway::config::GatewayConfig,
    channel: Option<&str>,
) -> Result<Vec<SessionRow>> {
    let store = SessionStore::open(&cfg.sessions_db_path(), cfg.session_expiry_secs)
        .context("Failed to open session store")?;

    let sessions = store
        .list_active(channel)
        .context("Failed to list sessions")?;

    // Resolve channel -> agent bindings so we can build the composite
    // session-log id (`<agent>/<channel>/<conversation>`) that the
    // session log keys on. The store's hex id is only a primary key
    // inside the sessions DB.
    let binding_map =
        match wirken_gateway::agent_config::AgentConfigStore::open(&cfg.agent_config_db_path()) {
            Ok(agent_store) => {
                let mut map = std::collections::HashMap::new();
                if let Ok(agents) = agent_store.list() {
                    for agent in agents {
                        for ch in agent.channels {
                            map.insert(ch, agent.id.clone());
                        }
                    }
                }
                map
            }
            Err(_) => std::collections::HashMap::new(),
        };

    Ok(sessions
        .into_iter()
        .map(|session| {
            // The conversation's own agent where the channel names one
            // (WebChat), else the channel's binding.
            let agent_id = session
                .agent_id
                .clone()
                .or_else(|| binding_map.get(&session.channel).cloned())
                .unwrap_or_else(|| "default".to_string());
            SessionRow {
                log_id: format!(
                    "{}/{}/{}",
                    agent_id, session.channel, session.conversation_id
                ),
                store_id: session.id,
                channel: session.channel,
                message_count: session.message_count,
                last_activity: session.last_activity,
            }
        })
        .collect())
}

pub async fn list(channel: Option<String>, parent: Option<String>) -> Result<()> {
    let cfg = config();

    // --parent shows child sessions by querying
    // session_events for session_ids that start with the parent's
    // id followed by "#sub-".
    if let Some(ref parent_id) = parent {
        let log = wirken_audit::SqliteSessionLog::open(&cfg.sessions_db_path())
            .or_else(|_| wirken_audit::SqliteSessionLog::open(&cfg.audit_db_path()))
            .context("Failed to open session log")?;
        let children = log.list_child_sessions(parent_id);
        if children.is_empty() {
            println!("  No child sessions for '{parent_id}'.");
        } else {
            println!("  Child sessions of {parent_id}:");
            for child_id in &children {
                let h = log.handle_for(wirken_audit::SessionId::new(child_id.clone()));
                let count = log
                    .last_index(&h)
                    .unwrap_or(None)
                    .map(|n| n + 1)
                    .unwrap_or(0);
                println!("    {child_id}  ({count} events)");
            }
            println!();
            println!("  {} child session(s).", children.len());
        }
        return Ok(());
    }

    let rows = active_session_rows(&cfg, channel.as_deref())?;

    if rows.is_empty() {
        println!("  No active sessions.");
        return Ok(());
    }

    // The composite LOG ID (`<agent>/<channel>/<conversation>`) is what
    // `wirken sessions verify` accepts; the STORE ID is the hex primary
    // key `wirken sessions close` takes. Printing both removes the "ID
    // from list does not work with verify" paper cut.
    println!(
        "  {:16}  {:40}  {:12}  {:>6}  {:20}",
        "STORE ID", "LOG ID", "CHANNEL", "MSGS", "LAST ACTIVITY"
    );
    println!(
        "  {}  {}  {}  {}  {}",
        "─".repeat(16),
        "─".repeat(40),
        "─".repeat(12),
        "─".repeat(6),
        "─".repeat(20)
    );

    for row in &rows {
        let short_id: String = row.store_id.chars().take(16).collect();
        println!(
            "  {:16}  {:40}  {:12}  {:>6}  {:20}",
            short_id,
            truncate_for_display(&row.log_id, 40),
            row.channel,
            row.message_count,
            row.last_activity.strftime("%Y-%m-%d %H:%M:%S"),
        );
    }

    println!();
    println!("  {} active sessions.", rows.len());
    println!("  Use STORE ID for `wirken sessions close`, LOG ID for `wirken sessions verify`.");
    Ok(())
}

/// Close (mark expired) a session and tombstone any active
/// session-scoped approval grants in its audit chain. The store-side
/// flip is what `wirken sessions list` reflects; the audit tombstone
/// is what the replay-on-wake path in `AgentFactory::wake` consumes
/// to leave the in-memory cache empty on the next wake.
///
/// The running daemon does not need to be told. Its permission store
/// asks whether a session is live before serving a session-scoped
/// grant from its cache, and the store row this marks expired is what
/// it asks about, so the next check after this returns
/// `NeedsApproval` and the cached entry is dropped. The tombstone
/// emitted below is for the replay path on the next wake; the store
/// row is what the live gate reads.
pub async fn close(id: &str) -> Result<()> {
    let cfg = config();
    let store = SessionStore::open(&cfg.sessions_db_path(), cfg.session_expiry_secs)
        .context("Failed to open session store")?;

    store
        .close(id)
        .context(format!("Failed to close session '{id}'"))?;

    // Tombstone any session-scoped approvals. The CLI may have
    // received a hex store id or a composite log id; the audit
    // chain keys on the composite, so translate before emitting.
    // Translation failure is non-fatal: a session that has no
    // composite mapping (or no SessionStore row) cannot have had
    // session-scoped grants emitted under it, so the tombstone
    // would be a no-op anyway.
    if let Some(composite) = resolve_to_composite_log_id(&cfg, id) {
        let log = super::open_signed_session_log(&cfg)?;
        let active = count_active_session_scoped_approvals(&*log, &composite)
            .context("Failed to count active session-scoped approvals")?;
        if active > 0 {
            emit_session_scoped_approvals_cleared(
                &*log,
                &composite,
                active,
                SESSION_CLEAR_REASON_ENDED,
            )
            .context("Failed to emit SessionScopedApprovalsCleared")?;
        }
    }

    println!("  Session '{id}' closed.");
    Ok(())
}

/// The hash a report shows for a row that did not match, empty when the
/// row is not on the session any more.
fn stored_hash(actual_hash: &str) -> &str {
    if actual_hash.is_empty() {
        "none, the row is gone"
    } else {
        actual_hash
    }
}

/// `wirken sessions verify <session_id> [--strict]`.
///
/// Walks the session log for `session_id` and verifies what can be
/// verified: chain integrity, LlmRequest input hashes (against the
/// conversation projection at each point with the same `fit()`
/// applied), and deterministic tool re-execution. Prints a structured
/// report.
///
/// Exit codes:
///   0  fully verified clean
///   1  at least one divergence
///   2  --strict and at least one unverifiable event with no divergences
///   3  underlying chain broken
///   4  command setup failure (agent_id not found, log unreachable, …)
/// The agent a sub-agent session was woken as, read from the
/// `SubagentSessionBound` row on that session's own chain.
///
/// `None` when the session carries no such row, which is every
/// non-sub-agent session and every sub-agent session recorded before
/// the row existed. Those keep the prefix-derived agent id, which is
/// what they had.
fn subagent_agent_id(
    cfg: &wirken_gateway::config::GatewayConfig,
    session_id: &str,
) -> Option<String> {
    use wirken_audit::SessionLog;
    let log = wirken_audit::SqliteSessionLog::open(&cfg.audit_db_path()).ok()?;
    let handle = log.handle_for(wirken_audit::SessionId::new(session_id.to_string()));
    let events = log.get_since(&handle, 0).ok()?;
    events
        .into_iter()
        .rev()
        .find_map(|stored| match stored.event {
            wirken_audit::SessionEvent::SubagentSessionBound { agent_id, .. } => Some(agent_id),
            _ => None,
        })
}

/// The session-log id for what an operator typed: the composite id
/// itself, or the one the hex store id from `wirken sessions list`
/// stands for.
fn composite_session_id(cfg: &wirken_gateway::config::GatewayConfig, session_id: &str) -> String {
    use wirken_gateway::agent_config::AgentConfigStore;
    if session_id.contains('/') {
        session_id.to_string()
    } else {
        match wirken_gateway::session::SessionStore::open(
            &cfg.sessions_db_path(),
            cfg.session_expiry_secs,
        )
        .ok()
        .and_then(|s| s.get(session_id).ok())
        {
            Some(sess) => {
                let agent_id = match AgentConfigStore::open(&cfg.agent_config_db_path()) {
                    Ok(agent_store) => agent_store
                        .list()
                        .ok()
                        .and_then(|agents| {
                            agents
                                .into_iter()
                                .find(|a| a.channels.iter().any(|c| c == &sess.channel))
                                .map(|a| a.id)
                        })
                        .unwrap_or_else(|| "default".into()),
                    Err(_) => "default".into(),
                };
                wirken_agent::factory::session_id_for(
                    &agent_id,
                    &sess.channel,
                    &sess.conversation_id,
                )
            }
            None => session_id.to_string(),
        }
    }
}

/// `wirken sessions export --format atif`: write one session as an
/// ATIF trajectory, to `output` or to stdout.
///
/// The document is built from the rows the chain holds now, so a row
/// a redaction rewrote is exported as rewritten. A proxied session's
/// messages are read from its archived bodies when an archive is
/// configured; a body that was made unreadable, or that cannot be
/// read, is left out. The document is checked against the format
/// before anything is written, and one that fails is not written.
pub async fn export(
    session_id: &str,
    output: Option<&std::path::Path>,
    skip_archive: bool,
) -> Result<()> {
    use wirken_audit::SessionLog as _;
    let cfg = config();
    let session_id_owned = if super::proxy_archive::is_proxy_session(session_id) {
        session_id.to_string()
    } else {
        composite_session_id(&cfg, session_id)
    };
    let session_id = session_id_owned.as_str();
    let log = wirken_audit::SqliteSessionLog::open(&cfg.audit_db_path())
        .context("Failed to open session log")?;
    let handle = log.handle_for(wirken_audit::SessionId::new(session_id.to_string()));
    let rows = log
        .get_since(&handle, 0)
        .context("session log query failed")?;
    if rows.is_empty() {
        eprintln!("  No events for session '{session_id}'.");
        std::process::exit(4);
    }
    let bodies = super::proxy_archive::session_bodies(&rows, skip_archive).await?;
    let document = wirken_audit::atif::export(
        session_id,
        &rows,
        &bodies,
        &wirken_audit::atif::Producer {
            name: "wirken",
            version: env!("CARGO_PKG_VERSION"),
        },
    );
    let errors = wirken_audit::atif::validate(&document);
    if !errors.is_empty() {
        anyhow::bail!(
            "the export is not a valid {} trajectory and was not written:\n  {}",
            wirken_audit::atif::SCHEMA_VERSION,
            errors.join("\n  ")
        );
    }
    let text = serde_json::to_string_pretty(&document)?;
    match output {
        Some(path) => {
            std::fs::write(path, format!("{text}\n"))
                .with_context(|| format!("write {}", path.display()))?;
            eprintln!(
                "  Wrote {} steps of session '{session_id}' to {} ({}).",
                document["steps"].as_array().map_or(0, Vec::len),
                path.display(),
                wirken_audit::atif::SCHEMA_VERSION
            );
        }
        None => println!("{text}"),
    }
    Ok(())
}

pub async fn verify(
    session_id: &str,
    strict: bool,
    with_parent: bool,
    with_children: bool,
    skip_archive: bool,
) -> Result<()> {
    // A proxy lane holds no agent's turns to replay: its chain is
    // checked, and its archived bodies against it.
    if super::proxy_archive::is_proxy_session(session_id) {
        let status = super::proxy_archive::verify_session(session_id, skip_archive).await?;
        if status != 0 {
            std::process::exit(status);
        }
        return Ok(());
    }
    use std::collections::HashMap;
    use std::sync::Arc;

    use wirken_agent::llm::LlmConfig;
    use wirken_agent::{AgentFactory, AgentStaticConfig};
    use wirken_audit::SqliteSessionLog;
    use wirken_gateway::agent_config::AgentConfigStore;

    let cfg = config();

    // Accept either the composite session-log id or the hex store id
    // that `wirken sessions list` prints. Translating the store id
    // into the composite via SessionStore lookup lets operators copy
    // from either column of the list output. For composite input
    // (contains `/`) we pass through unchanged.
    let session_id_owned = composite_session_id(&cfg, session_id);
    let session_id = session_id_owned.as_str();

    // Parse agent_id from session_id. The format is
    // `{agent_id}/{channel}/{conversation_id}`; an older session used
    // the bare agent_id, so a value that will not split is treated as
    // the agent_id rather than rejected.
    let agent_id = match session_id.split_once('/') {
        Some((aid, _)) => aid.to_string(),
        None => session_id.to_string(),
    };

    // A sub-agent session's id names its parent, so the prefix above
    // resolves to the wrong agent for one. The child records the agent
    // it was woken as on its own chain at spawn; read it from there.
    // The parent's session is never opened.
    let agent_id = match subagent_agent_id(&cfg, session_id) {
        Some(child_agent) => {
            println!();
            println!("  Sub-agent session: resolved agent '{child_agent}' from its own chain.");
            child_agent
        }
        None => agent_id,
    };

    // Open the session log early so a Lyrik session whose workspace or
    // staged skills cannot be resolved still gets its hash chain
    // checked and is reported unverifiable (exit 6) rather than falling
    // back to `provider.json`.
    let session_log: Arc<dyn wirken_audit::SessionLog> = Arc::new(
        SqliteSessionLog::open(&cfg.audit_db_path()).context("Failed to open session log")?,
    );
    let probe_handle = session_log.handle_for(wirken_audit::SessionId::new(session_id.to_string()));

    // Look up the agent's static config. Lyrik sessions (`lyrik-*`)
    // resolve their own run metadata (target workspace + staged skills)
    // and never fall back to `provider.json` or the default workspace.
    let agent_config_path = cfg.agent_config_db_path();
    // Every input to the tool set the model was offered is rebuilt
    // here the way `wirken run` builds the agent: its model config
    // (including a tools override), its skills attached with their
    // permission blocks, and its sub-agent ceilings. Rebuilding any of
    // them differently reports a divergence for a session that was
    // recorded correctly.
    let (workspace, llm_config, allowed_subagents, skills, mutable_read_prefixes) =
        if agent_config_path.exists()
            && let Ok(store) = AgentConfigStore::open(&agent_config_path)
            && let Ok(agent_cfg) = store.get(&agent_id)
        {
            // A `v2` `tools_hash` covers `spawn_subagent`, which the agent
            // is offered only when a ceiling is configured.
            (
                cfg.agent_workspace(&agent_cfg.id),
                super::llm_config_for_agent(&agent_cfg),
                agent_cfg.allowed_subagents.clone(),
                super::skills_for_agent(&cfg, &agent_cfg)?,
                Vec::new(),
            )
        } else if agent_id.starts_with("lyrik-") {
            let is_top_level_run = !session_id.contains('/');
            let root_has_events = session_log
                .last_index(&probe_handle)
                .context("session log query failed")?
                .is_some();
            let unverifiable = |reason: &str| -> ! {
                let chain_status = session_log
                    .verify_to_recorded_head(&probe_handle)
                    .unwrap_or(wirken_audit::SessionVerifyResult::Empty);
                println!();
                println!("  wirken sessions verify {session_id}");
                println!("  ──────────────────────");
                println!("  agent:               {agent_id}");
                println!("  status:              unverifiable");
                println!("  reason:              {reason}");
                match &chain_status {
                    wirken_audit::SessionVerifyResult::Ok { rows_verified } => {
                        println!("  chain:               OK ({rows_verified} rows)");
                    }
                    wirken_audit::SessionVerifyResult::Empty => {
                        println!("  chain:               EMPTY");
                    }
                    wirken_audit::SessionVerifyResult::Broken {
                        seq,
                        expected_hash,
                        actual_hash,
                        ..
                    } => {
                        println!(
                            "  chain:               BROKEN at seq {seq}: expected {expected_hash}, got {}",
                            stored_hash(actual_hash)
                        );
                        println!();
                        std::process::exit(3);
                    }
                }
                println!();
                std::process::exit(6);
            };
            let meta = match super::lyrik::load_run_verify_metadata(&cfg.data_dir, &agent_id) {
                Ok(Some(meta)) => meta,
                Ok(None) => {
                    if !root_has_events {
                        eprintln!("  No events for session '{session_id}'.");
                        std::process::exit(4);
                    }
                    unverifiable(&format!(
                        "no Lyrik run metadata found for '{agent_id}'; target workspace and staged \
                     skills cannot be resolved offline"
                    ))
                }
                Err(e) => {
                    if !root_has_events {
                        eprintln!("  No events for session '{session_id}'.");
                        std::process::exit(4);
                    }
                    unverifiable(&e)
                }
            };
            let any_lane_has_events = meta.lanes.iter().any(|l| {
                let h = session_log.handle_for(wirken_audit::SessionId::new(l.session_id.clone()));
                session_log.last_index(&h).ok().flatten().is_some()
            });
            if !root_has_events && !(is_top_level_run && any_lane_has_events) {
                eprintln!("  No events for session '{session_id}'.");
                std::process::exit(4);
            }
            let staged_skills = match super::lyrik::load_staged_run_skills_for_verify(&meta) {
                Ok(skills) => skills,
                Err(reason) => unverifiable(&reason),
            };
            if is_top_level_run && !meta.lanes.is_empty() {
                let code = verify_lyrik_multi_lane(
                    &meta,
                    &staged_skills,
                    session_id,
                    strict,
                    session_log.clone(),
                )
                .await?;
                if code != 0 {
                    std::process::exit(code);
                }
                return Ok(());
            }
            let rows = session_log
                .get_since(&probe_handle, 0)
                .context("session log query failed")?;
            let mut system_prompts = 0usize;
            let mut turn_steps = std::collections::BTreeSet::new();
            for r in &rows {
                match &r.event {
                    wirken_audit::SessionEvent::SystemPromptSet { .. } => system_prompts += 1,
                    wirken_audit::SessionEvent::LlmRequest {
                        purpose,
                        step: Some(step),
                        ..
                    } if purpose.is_turn() => {
                        turn_steps.insert(step.clone());
                    }
                    _ => {}
                }
            }
            if system_prompts > 1 || turn_steps.len() > 1 {
                let steps: Vec<&str> = turn_steps.iter().map(String::as_str).collect();
                let detail = if turn_steps.len() > 1 {
                    format!(
                        "multiple Lyrik walk/replay conversations ({}) share one session lane",
                        steps.join(", ")
                    )
                } else {
                    format!(
                        "{system_prompts} interleaved Lyrik agent conversations share one session lane"
                    )
                };
                unverifiable(&format!(
                    "session '{session_id}' is not linearly replayable: {detail}, so per-turn \
                 messages_hash cannot be recomputed across separate conversations"
                ));
            }
            let lane_override = meta.lanes.iter().find(|l| l.session_id == session_id);
            let model = lane_override
                .and_then(|l| l.model.as_deref())
                .unwrap_or(&meta.model);
            let mut llm = LlmConfig::from_provider(&meta.provider, &meta.base_url, model);
            llm.context_window = lane_override
                .and_then(|l| l.context_window)
                .unwrap_or(meta.context_window);
            let run_dir = meta
                .target
                .join(".lyrik")
                .join("state")
                .join("runs")
                .join(&meta.run_id);
            (
                meta.target,
                llm,
                Default::default(),
                staged_skills,
                vec![run_dir],
            )
        } else {
            // Fall back to provider.json (the default agent's config).
            if let Err(e) = wirken_gateway::agent_config::move_hetzner_provider_json(&cfg.data_dir)
            {
                tracing::warn!("{e}");
            }
            let provider_path = cfg.data_dir.join("provider.json");
            if !provider_path.exists() {
                eprintln!("  No agent '{agent_id}' configured. Run `wirken setup` first.");
                std::process::exit(4);
            }
            let provider_json: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&provider_path)?)?;
            let provider = provider_json["provider"].as_str().unwrap_or("ollama");
            let model = provider_json["model"].as_str().unwrap_or("llama3");
            let base_url = provider_json["base_url"]
                .as_str()
                .unwrap_or("http://localhost:11434/v1");
            (
                cfg.data_dir.join("workspace"),
                LlmConfig::from_provider(provider, base_url, model),
                // The provider.json fallback has no AgentConfig row, so
                // it has no ceilings to carry.
                Default::default(),
                super::skills_for_default_agent(&cfg)?,
                Vec::new(),
            )
        };

    // MCP tool definitions come from the running servers and are not
    // on the chain, so with servers configured the offered tool set
    // cannot be rebuilt offline.
    let mcp_config = mcp_servers_configured(&cfg.mcp_config_path(&agent_id));

    // Verify the session has events at all.
    let event_count = session_log
        .last_index(&probe_handle)
        .context("session log query failed")?;
    if event_count.is_none() {
        eprintln!("  No events for session '{session_id}'.");
        std::process::exit(4);
    }

    // Build a one-shot factory and wake the agent. The factory is
    // the only public path to `Agent::from_session_log` (which
    // replays + heals partial tool rounds).
    let mut configs: HashMap<String, AgentStaticConfig> = HashMap::new();
    configs.insert(
        agent_id.clone(),
        AgentStaticConfig {
            agent_id: agent_id.clone(),
            workspace,
            llm_config,
            channel_overrides: HashMap::new(),
            api_key: None, // verify never calls the LLM
            api_key_credential: None,
            skills,
            mcp_client: None,
            identity: None, // verify never signs new attestations
            allowed_subagents,
            // verify re-executes deterministic read-only tools against
            // the current workspace; no shell exec is ever replayed,
            // so the sandbox config is inert here. Use the default
            // rather than loading provider.json to keep verify
            // independent of the runtime sandbox selection.
            sandbox: Default::default(),
            // Inert for the same reason as `sandbox`: verify never
            // replays shell exec, so there is no egress to police.
            channel_egress: Default::default(),
            extra_interceptors: vec![],
            zirkel_db_path: None,
            plan_token_source: None,
        },
    );
    let factory = AgentFactory::for_verify(configs, session_log.clone());

    let agent_arc = factory
        .wake(&agent_id, session_id)
        .map_err(|e| anyhow::anyhow!("factory.wake('{agent_id}', '{session_id}') failed: {e}"))?;
    let agent = agent_arc.lock().await;

    println!();
    println!("  wirken sessions verify {session_id}");
    println!("  ──────────────────────");
    println!("  agent: {agent_id}");
    println!("  Note: deterministic tools (read_file, list_files) are re-executed against the");
    println!("        CURRENT workspace, not the workspace state at the time of execution.");
    println!();

    let report = agent
        .verify_with(wirken_agent::VerifyOptions {
            tools_unrecomputable: mcp_config.is_some(),
            mutable_read_prefixes,
        })
        .await
        .context("verify failed")?;

    // Print the report.
    println!("  events_total:        {}", report.events_total);
    println!("  events_verified:     {}", report.events_verified);
    println!("  events_unverifiable: {}", report.events_unverifiable);
    println!("  events_divergent:    {}", report.events_divergent.len());
    // A clean report over V1 rows attests less than the same report
    // over V2 rows. Say which, rather than leaving the reader to
    // assume the stronger reading.
    if report.tools_not_attestable_rows > 0 {
        println!(
            "  tools not attestable: {} (of the LLM requests walked)",
            report.tools_not_attestable_rows,
        );
        println!("        This sub-agent session carries no binding row, so the tool set it");
        println!("        was offered is not recorded anywhere and the recorded tools_hash");
        println!("        has nothing to be checked against. Everything else still verified.");
    }
    if report.tools_hash_unrecomputable_rows > 0 {
        println!(
            "  tools_hash unverifiable: {} (of the LLM requests walked)",
            report.tools_hash_unrecomputable_rows,
        );
        if let Some(path) = &mcp_config {
            println!(
                "        This agent has MCP servers configured ({}). Their tool",
                path.display()
            );
            println!("        definitions come from the running servers and are not recorded on");
            println!("        the chain, so the tool set the model was offered cannot be rebuilt");
            println!("        here. The hashes are reported unverifiable, not divergent.");
        }
    }
    if report.policy_refused_rows > 0 {
        println!(
            "  reads not re-executed: {} (policy now refuses this path)",
            report.policy_refused_rows,
        );
        println!("        Each read succeeded under the permissions the session ran with, and");
        println!("        today's skills refuse it, so verify does not run it again. Those rows");
        println!("        are counted unverifiable.");
    }
    if report.tools_hash_v1_rows > 0 {
        println!(
            "  tools_hash v1 rows:  {} (of the LLM requests walked)",
            report.tools_hash_v1_rows,
        );
        println!("        Those rows were recorded before the tools_hash covered a configured");
        println!("        sub-agent ceiling or a sub-agent's restricted tool set. They verify");
        println!("        against the tools recorded at the time, which did not include either.");
    }
    {
        let handle = session_log.handle_for(wirken_audit::SessionId::new(session_id.to_string()));
        if let Ok(rows) = session_log.get_since(&handle, 0) {
            print_sources(&rows);
        }
    }
    match &report.chain_status {
        wirken_audit::SessionVerifyResult::Ok { rows_verified } => {
            println!("  chain:               OK ({rows_verified} rows)");
        }
        wirken_audit::SessionVerifyResult::Empty => {
            println!("  chain:               EMPTY");
        }
        wirken_audit::SessionVerifyResult::Broken {
            seq,
            expected_hash,
            actual_hash,
            ..
        } => {
            println!(
                "  chain:               BROKEN at seq {seq}: expected {expected_hash}, got {}",
                stored_hash(actual_hash)
            );
        }
    }

    if !report.events_divergent.is_empty() {
        println!();
        println!("  Divergences:");
        let tools_diverged = report
            .events_divergent
            .iter()
            .any(|d| d.kind == "tools_hash");
        for d in &report.events_divergent {
            println!(
                "    seq {} [{}]: expected {} found {}",
                d.seq,
                d.kind,
                truncate_for_display(&d.expected, 64),
                truncate_for_display(&d.found, 64),
            );
        }
        for d in report
            .events_divergent
            .iter()
            .filter(|d| d.kind == "exec_location")
        {
            println!();
            println!("  The approval at seq {} told the operator:", d.seq);
            println!("    {}", d.expected);
            println!("  and the exec {}.", d.found);
        }
        if !report.exec_location_findings.is_empty() {
            match record_exec_location_findings(&cfg, session_id, &report.exec_location_findings) {
                Ok(0) => println!("  Already recorded on the '{VERIFY_FINDINGS_SESSION}' lane."),
                Ok(n) => println!(
                    "  Recorded {n} on the '{VERIFY_FINDINGS_SESSION}' lane, which the SIEM \
                     forwarder sends by default."
                ),
                Err(e) => eprintln!(
                    "  Could not record the finding on the '{VERIFY_FINDINGS_SESSION}' lane: {e}"
                ),
            }
        }
        if tools_diverged {
            println!();
            println!("  A tools_hash divergence means the tool set rebuilt from today's");
            println!("  configuration differs from the one the session recorded. Possible causes:");
            println!(
                "    - the agent's skills, preset or tools setting changed since the session;"
            );
            println!("    - the session was recorded by `wirken ask` before 1.26.0, which");
            println!("      offered every tool whatever the loaded skills allowed.");
            println!("  An edited row does not show here: it breaks the chain, reported above.");
        }
    }

    // Cross-chain check, opt-in. The two rows record the same grant
    // from the two sides and are written by different code at
    // different moments; each verifies inside its own chain, so a
    // disagreement is not a tampered row but either a spawn-path bug
    // or two chains that do not belong together.
    let mut cross_check_failed = false;
    if with_parent {
        println!();
        match wirken_audit::cross_check_subagent_session(&*session_log, session_id) {
            Ok(check) => match check.status {
                wirken_audit::CrossCheckStatus::NotASubagentSession => {
                    println!(
                        "  parent cross-check:  n/a (no sub-agent binding row on this session)"
                    );
                }
                wirken_audit::CrossCheckStatus::ParentRowMissing => {
                    cross_check_failed = true;
                    println!(
                        "  parent cross-check:  NO MATCHING SPAWN ROW on '{}'",
                        check.parent_session_id.as_deref().unwrap_or("?"),
                    );
                    println!("        This session says it was spawned by that parent, and that");
                    println!("        parent's chain records no spawn of it. Either the parent's");
                    println!("        chain is absent, or the two do not correspond.");
                }
                wirken_audit::CrossCheckStatus::Checked if check.disagreements.is_empty() => {
                    println!(
                        "  parent cross-check:  OK (agrees with '{}')",
                        check.parent_session_id.as_deref().unwrap_or("?"),
                    );
                    if !check.parent_tier_recorded {
                        println!(
                            "        Tier not compared: the parent's spawn row predates the field."
                        );
                    }
                }
                wirken_audit::CrossCheckStatus::Checked => {
                    cross_check_failed = true;
                    println!(
                        "  parent cross-check:  DISAGREES with '{}'",
                        check.parent_session_id.as_deref().unwrap_or("?"),
                    );
                    for d in &check.disagreements {
                        println!(
                            "    {}: parent says {}, child says {}",
                            d.field,
                            truncate_for_display(&d.parent_value, 48),
                            truncate_for_display(&d.child_value, 48),
                        );
                    }
                }
            },
            Err(e) => {
                cross_check_failed = true;
                println!("  parent cross-check:  FAILED to read: {e}");
            }
        }
    }

    // Parent-side cross-check, opt-in. Each spawn row on this session's
    // chain is paired with the child lane it names. The comparison is the
    // one `--with-parent` uses, read from the other side.
    if with_children {
        println!();
        match wirken_audit::cross_check_spawned_children(&*session_log, session_id) {
            Ok(checks) if checks.is_empty() => {
                println!("  children cross-check: n/a (no sub-agent spawns on this session)");
            }
            Ok(checks) => {
                let findings: Vec<_> = checks.iter().filter(|c| c.is_finding()).collect();
                if findings.is_empty() {
                    println!(
                        "  children cross-check: OK ({} checked, none disagree)",
                        checks.len()
                    );
                } else {
                    cross_check_failed = true;
                    println!(
                        "  children cross-check: {} of {} need attention",
                        findings.len(),
                        checks.len()
                    );
                    for c in findings {
                        match c.status {
                            wirken_audit::ChildCheckStatus::Unbound => println!(
                                "    {}: has rows but no binding row, under a spawn that records a tier",
                                c.child_session_id
                            ),
                            wirken_audit::ChildCheckStatus::NeverWoken => println!(
                                "    {}: the spawn is recorded, but the child lane is empty",
                                c.child_session_id
                            ),
                            _ => {
                                println!(
                                    "    {}: disagrees with its spawn row",
                                    c.child_session_id
                                );
                                for d in &c.disagreements {
                                    println!(
                                        "      {}: parent says {}, child says {}",
                                        d.field,
                                        truncate_for_display(&d.parent_value, 48),
                                        truncate_for_display(&d.child_value, 48),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            Err(e) => {
                cross_check_failed = true;
                println!("  children cross-check: FAILED to read: {e}");
            }
        }
    }

    println!();

    // Determine exit code.
    if matches!(
        report.chain_status,
        wirken_audit::SessionVerifyResult::Broken { .. }
    ) {
        std::process::exit(3);
    }
    if !report.events_divergent.is_empty() {
        std::process::exit(1);
    }
    // Its own code: a hash that could not be recomputed is neither a
    // broken chain nor a divergence, and passes for neither.
    if report.tools_hash_unrecomputable_rows > 0 {
        std::process::exit(6);
    }
    if strict && report.events_unverifiable > 0 {
        std::process::exit(2);
    }
    // Its own code: a cross-chain disagreement is a different finding
    // from a divergence inside one chain, and a caller scripting this
    // should be able to tell them apart.
    if cross_check_failed {
        std::process::exit(5);
    }
    Ok(())
}

/// Verify a multi-lane Lyrik run (`lyrik-<run-id>`): checks the run-level
/// root lane chain and replays every walk/replay/fix lane independently
/// against the run's target workspace and verified staged skills,
/// reporting per lane without stopping early on the first divergence.
async fn verify_lyrik_multi_lane(
    meta: &super::lyrik::LyrikRunVerifyMeta,
    staged_skills: &[wirken_agent::skill::Skill],
    session_id: &str,
    strict: bool,
    session_log: std::sync::Arc<dyn wirken_audit::SessionLog>,
) -> Result<i32> {
    use std::collections::HashMap;
    use wirken_agent::llm::LlmConfig;
    use wirken_agent::{AgentFactory, AgentStaticConfig};

    println!();
    println!("  wirken sessions verify {session_id}");
    println!("  ──────────────────────");
    println!("  agent: {}", meta.agent_id);
    println!("  Note: deterministic tools (read_file, list_files) are re-executed against the");
    println!("        CURRENT workspace, not the workspace state at the time of execution.");
    println!();

    let mut any_broken = false;
    let mut any_divergent = false;
    let mut any_unverifiable = false;
    let mut total_unverifiable = 0usize;

    // Verify the run-level root lane (probe, sign-off, runner-direct
    // sandbox calls, Semgrep seeds) when it holds rows.
    let root_handle = session_log.handle_for(wirken_audit::SessionId::new(session_id.to_string()));
    if session_log.last_index(&root_handle)?.is_some() {
        match session_log.verify_to_recorded_head(&root_handle)? {
            wirken_audit::SessionVerifyResult::Ok { rows_verified } => {
                println!("  run lane ({session_id}): OK ({rows_verified} rows)");
            }
            wirken_audit::SessionVerifyResult::Empty => {
                println!("  run lane ({session_id}): EMPTY");
            }
            wirken_audit::SessionVerifyResult::Broken {
                seq,
                expected_hash,
                actual_hash,
                ..
            } => {
                any_broken = true;
                println!(
                    "  run lane ({session_id}): BROKEN at seq {seq}: expected {expected_hash}, got {}",
                    stored_hash(&actual_hash)
                );
            }
        }
        println!();
    }

    for lane in &meta.lanes {
        println!("  walk: {} ({})", lane.name, lane.session_id);
        let lane_handle =
            session_log.handle_for(wirken_audit::SessionId::new(lane.session_id.clone()));
        if session_log.last_index(&lane_handle)?.is_none() {
            any_unverifiable = true;
            println!("  status:              UNVERIFIABLE (no events recorded on lane)");
            println!("  chain:               EMPTY");
            println!();
            continue;
        }

        let model = lane.model.as_deref().unwrap_or(&meta.model);
        let mut llm_config = LlmConfig::from_provider(&meta.provider, &meta.base_url, model);
        llm_config.context_window = lane.context_window.unwrap_or(meta.context_window);

        let mut configs: HashMap<String, AgentStaticConfig> = HashMap::new();
        configs.insert(
            meta.agent_id.clone(),
            AgentStaticConfig {
                agent_id: meta.agent_id.clone(),
                workspace: meta.target.clone(),
                llm_config,
                channel_overrides: HashMap::new(),
                api_key: None,
                api_key_credential: None,
                skills: staged_skills.to_vec(),
                mcp_client: None,
                identity: None,
                allowed_subagents: Default::default(),
                sandbox: Default::default(),
                channel_egress: Default::default(),
                extra_interceptors: vec![],
                zirkel_db_path: None,
                plan_token_source: None,
            },
        );
        let factory = AgentFactory::for_verify(configs, session_log.clone());
        let agent_arc = factory
            .wake(&meta.agent_id, &lane.session_id)
            .map_err(|e| {
                anyhow::anyhow!(
                    "factory.wake('{}', '{}') failed: {e}",
                    meta.agent_id,
                    lane.session_id
                )
            })?;
        let agent = agent_arc.lock().await;
        let run_dir = meta
            .target
            .join(".lyrik")
            .join("state")
            .join("runs")
            .join(&meta.run_id);
        let report = agent
            .verify_with(wirken_agent::VerifyOptions {
                tools_unrecomputable: false,
                mutable_read_prefixes: vec![run_dir],
            })
            .await
            .with_context(|| format!("verify failed for lane '{}'", lane.session_id))?;

        let broken = matches!(
            report.chain_status,
            wirken_audit::SessionVerifyResult::Broken { .. }
        );
        let divergent = !report.events_divergent.is_empty();
        let unrecomputable = report.tools_hash_unrecomputable_rows > 0;
        if broken {
            any_broken = true;
        }
        if divergent {
            any_divergent = true;
        }
        if unrecomputable {
            any_unverifiable = true;
        }
        total_unverifiable += report.events_unverifiable;

        let status_label = if broken {
            "BROKEN"
        } else if divergent {
            "DIVERGENT"
        } else if unrecomputable {
            "UNVERIFIABLE"
        } else {
            "OK"
        };
        println!("  status:              {status_label}");
        println!("  events_total:        {}", report.events_total);
        println!("  events_verified:     {}", report.events_verified);
        println!("  events_unverifiable: {}", report.events_unverifiable);
        println!("  events_divergent:    {}", report.events_divergent.len());
        match &report.chain_status {
            wirken_audit::SessionVerifyResult::Ok { rows_verified } => {
                println!("  chain:               OK ({rows_verified} rows)");
            }
            wirken_audit::SessionVerifyResult::Empty => {
                println!("  chain:               EMPTY");
            }
            wirken_audit::SessionVerifyResult::Broken {
                seq,
                expected_hash,
                actual_hash,
                ..
            } => {
                println!(
                    "  chain:               BROKEN at seq {seq}: expected {expected_hash}, got {}",
                    stored_hash(actual_hash)
                );
            }
        }
        if divergent {
            println!("  Divergences:");
            for d in &report.events_divergent {
                println!(
                    "    seq {} [{}]: expected {} found {}",
                    d.seq,
                    d.kind,
                    truncate_for_display(&d.expected, 64),
                    truncate_for_display(&d.found, 64),
                );
            }
        }
        println!();
    }

    if any_broken {
        return Ok(3);
    }
    if any_divergent {
        return Ok(1);
    }
    if any_unverifiable {
        return Ok(6);
    }
    if strict && total_unverifiable > 0 {
        return Ok(2);
    }
    Ok(0)
}

/// The lane `sessions verify` records its findings on. A sentinel lane
/// like `gateway-permissions`: the session it verified stays as it was
/// recorded, and the SIEM forwarder picks the rows up from here.
pub const VERIFY_FINDINGS_SESSION: &str = "gateway-verify";

/// Record each exec-location finding on the verify lane once. A second
/// verify of the same session finds the same disagreements and writes
/// nothing new. Returns how many rows were written.
fn record_exec_location_findings(
    cfg: &wirken_gateway::config::GatewayConfig,
    verified_session_id: &str,
    findings: &[wirken_agent::ExecLocationFinding],
) -> Result<usize> {
    use wirken_audit::{SessionEvent, SessionId, SessionLog as _, TrustLevel};

    let log = super::open_signed_session_log(cfg)?;
    let handle = log.handle_for(SessionId::new(VERIFY_FINDINGS_SESSION.to_string()));
    let recorded: std::collections::HashSet<(String, u64)> = log
        .get_since(&handle, 0)?
        .into_iter()
        .filter_map(|row| match row.event {
            SessionEvent::ExecLocationDisagreement {
                verified_session_id,
                approval_seq,
                ..
            } => Some((verified_session_id, approval_seq)),
            _ => None,
        })
        .collect();
    let mut written = 0;
    for f in findings {
        if recorded.contains(&(verified_session_id.to_string(), f.approval_seq)) {
            continue;
        }
        log.append(
            &handle,
            TrustLevel::System,
            SessionEvent::ExecLocationDisagreement {
                verified_session_id: verified_session_id.to_string(),
                approval_seq: f.approval_seq,
                result_seq: f.result_seq,
                told: f.told.clone(),
                ran: f.ran.clone(),
                agent_id: f.agent_id.clone(),
                adapter_id: f.adapter_id.clone(),
                sender_id: f.sender_id.clone(),
            },
        )?;
        written += 1;
    }
    if written > 0 {
        super::seal_operator_lane(&log, VERIFY_FINDINGS_SESSION);
    }
    Ok(written)
}

/// The MCP config at `path` when it names at least one server, the
/// same test `wirken run` applies before starting the MCP proxy.
fn mcp_servers_configured(path: &std::path::Path) -> Option<std::path::PathBuf> {
    let body = std::fs::read_to_string(path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&body).ok()?;
    let servers = val.get("servers")?.as_object()?;
    (!servers.is_empty()).then(|| path.to_path_buf())
}

#[allow(
    clippy::string_slice,
    reason = "end is walked back to a char boundary before slicing"
)]
fn truncate_for_display(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        let mut end = max;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…", &s[..end])
    }
}

/// The recorders the lane last named, live and not, as `sessions verify`
/// prints them beside its verdict. Nothing for a lane that names none.
pub(crate) fn print_sources(rows: &[wirken_audit::StoredSessionEvent]) {
    let Some(sources) = rows.iter().rev().find_map(|r| match &r.event {
        wirken_audit::SessionEvent::ObservationSources { sources } => Some(sources),
        _ => None,
    }) else {
        return;
    };
    for source in sources {
        let state = if source.live { "live" } else { "not live" };
        println!(
            "  {:<20} {state}: {}",
            format!("{}:", source.name),
            source.detail
        );
    }
}

/// `wirken sessions redact`.
pub fn redact(session_id: &str, reason: &str) -> Result<()> {
    if std::env::var_os(wirken_agent::tool::EXEC_MARKER_ENV).is_some() {
        anyhow::bail!(
            "wirken sessions redact refuses to run inside a Wirken exec ({} is set); run it \
             yourself, from a terminal",
            wirken_agent::tool::EXEC_MARKER_ENV
        );
    }
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        anyhow::bail!("wirken sessions redact is run by the operator at a terminal");
    }
    if reason.trim().is_empty() {
        anyhow::bail!("--reason is recorded on the chain and cannot be empty");
    }
    let cfg = config();
    let session_id = composite_session_id(&cfg, session_id);
    if super::proxy_archive::is_proxy_session(&session_id) {
        anyhow::bail!(
            "{session_id} is a proxy session; `wirken proxy archive redact --session` redacts it \
             with its archived bodies"
        );
    }
    if session_id.starts_with("gateway-") {
        anyhow::bail!("{session_id} is a gateway lane, not an agent's session");
    }
    let log = super::open_signed_session_log(&cfg)?;
    let rows = super::proxy::redact_rows_in(
        &log,
        &cfg.data_dir,
        &session_id,
        reason,
        &super::local_operator(),
    )?;
    super::note_operator_command("sessions redact", &session_id, reason);
    println!(
        "  Session {session_id}: {rows} row{} rewritten, and the kept content they named \
         destroyed. Each rewrite is recorded on the session's chain with the hash it had.",
        if rows == 1 { "" } else { "s" }
    );
    Ok(())
}
