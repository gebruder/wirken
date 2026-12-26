use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};

use wirken_agent::Agent;
use wirken_agent::llm::LlmConfig;
use wirken_gateway::agent_config::AgentConfigStore;
use wirken_vault::{CredentialStore, probe_keychain};

use super::{config, open_permission_store};

/// Open the session log with the gateway's audit signing key when one
/// is available, so an `ask` session carries signed chain heads the
/// way a `wirken run` session does. Falls back to an unsigned log with
/// a warning rather than refusing to answer: losing the signature is
/// worse than losing the turn only if the operator is relying on it,
/// and the warning is what tells them.
///
/// Returns the concrete type because emitting a head needs it; callers
/// clone it into the `dyn SessionLog` the runtime takes.
fn open_signed_session_log(
    cfg: &wirken_gateway::config::GatewayConfig,
) -> Result<Arc<wirken_audit::SqliteSessionLog>> {
    let signer = match wirken_audit::AuditSigningKey::load_or_create(&cfg.data_dir) {
        Ok(k) => Some(Arc::new(k)),
        Err(e) => {
            tracing::warn!(
                error = %e,
                "this ask will write to an unsigned audit chain: could not load or \
                 generate the gateway audit signing key"
            );
            None
        }
    };
    Ok(Arc::new(match signer {
        Some(s) => wirken_audit::SqliteSessionLog::open_with_signer(&cfg.audit_db_path(), s)
            .context("Failed to open session log with signer")?,
        None => wirken_audit::SqliteSessionLog::open(&cfg.audit_db_path())
            .context("Failed to open session log")?,
    }))
}

/// Close the ask's range with a `SessionEnd` head.
///
/// `wirken ask` is a one-shot. The `SessionStart` head fires on the
/// first append inside the runtime, and nothing else ever closes the
/// range, so without this every row the ask wrote stays in the
/// unsigned tail and `wirken audit verify --require-signed` reports
/// the session as having no signed heads. Consecutive asks share one
/// session id, so each terminal head chains onto the last.
///
/// Best-effort by construction: the turn has already happened and its
/// rows are already on the chain, so a failure to seal is logged and
/// not propagated. A missing signer returns `Ok(None)` and is not an
/// error.
fn seal_session(log: &Arc<wirken_audit::SqliteSessionLog>, session_id: &str) {
    use wirken_audit::SessionLog as _;
    let handle = log.handle_for(wirken_audit::SessionId::new(session_id.to_string()));
    if let Err(e) = log.emit_chain_head(&handle, wirken_audit::ChainHeadReason::SessionEnd) {
        tracing::warn!(
            error = %e,
            session_id,
            "could not write the terminal chain head for this ask; the rows it \
             wrote stay in the unsigned tail"
        );
    }
}

/// Grants `keys` to this ask alone: in its own store, which goes with
/// the process, with a row each on the ask's lane.
fn allow_for_this_ask(
    perms: &wirken_gateway::permissions::PermissionStore,
    keys: &[String],
    agent_id: &str,
    log: &dyn wirken_audit::SessionLog,
) -> Result<()> {
    if let Some(key) = keys
        .iter()
        .find(|key| !wirken_gateway::permissions::is_chat_grantable_key(key))
    {
        anyhow::bail!(
            "--allow {key}: only the shell's inspection verbs can be allowed beforehand, \
             such as shell:ls or shell:wc. Anything else is asked for each time."
        );
    }
    let handle = log.handle_for(wirken_audit::SessionId::new(agent_id.to_string()));
    for key in keys {
        wirken_gateway::permissions::approve_and_log_by_key_with_expiry(
            perms,
            key,
            agent_id,
            "",
            &super::local_operator(),
            wirken_gateway::permissions::ApprovalScope::Session {
                session_id: agent_id.to_string(),
            },
            log,
            &handle,
            None,
            None,
            None,
        )?;
    }
    Ok(())
}

/// Records that what [`allow_for_this_ask`] granted ended with the ask.
fn end_ask_grants(log: &dyn wirken_audit::SessionLog, session_id: &str, granted: usize) {
    use wirken_gateway::permissions as p;
    if granted > 0
        && let Err(e) = p::emit_session_scoped_approvals_cleared(
            log,
            session_id,
            granted as u32,
            p::SESSION_CLEAR_REASON_ENDED,
        )
    {
        tracing::warn!("could not record that this ask's grants ended: {e}");
    }
}

pub async fn send(message: &str, agent_id: &str, allow: &[String]) -> Result<()> {
    let cfg = config();
    // The rates a cost in another currency is recorded at. `ask` runs
    // no budget; a budget.json that does not load leaves the cost in
    // the provider's currency only, as `wirken run` would refuse it.
    if let Ok(budget) = wirken_gateway::budget::load_budget_config(&cfg.budget_config_path()) {
        wirken_audit::pricing::set_usd_rates(budget.usd_rates());
    }

    // Try to load agent config from the multi-agent store first
    let agent_config_path = cfg.agent_config_db_path();
    if agent_config_path.exists()
        && let Ok(store) = AgentConfigStore::open(&agent_config_path)
        && let Ok(agent_cfg) = store.get(agent_id)
    {
        return send_with_agent_config(message, &agent_cfg, &cfg, allow).await;
    }

    // Fall back to legacy provider.json for "default" agent
    if agent_id != "default" {
        anyhow::bail!(
            "Persona / agent '{agent_id}' not found.\n\
             Run `wirken persona list` to see configured personas,\n\
             `wirken persona create {agent_id}` to register one,\n\
             or use --agent default."
        );
    }

    // A hetzner entry on the experiment's base answers 404: moved first.
    if let Err(e) = wirken_gateway::agent_config::move_hetzner_provider_json(&cfg.data_dir) {
        tracing::warn!("{e}");
    }
    let provider_path = cfg.data_dir.join("provider.json");
    if !provider_path.exists() {
        anyhow::bail!("No AI provider configured. Run `wirken setup` first.");
    }

    let provider_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&provider_path)?)?;

    let provider = provider_json["provider"].as_str().unwrap_or("ollama");
    let model = provider_json["model"].as_str().unwrap_or("llama3");
    let base_url = provider_json["base_url"]
        .as_str()
        .unwrap_or("http://localhost:11434/v1");

    // Plan mode: no key. The bearer comes from the sign-in entry per
    // call, through a token source attached below.
    if super::plan_sign_in::provider_auth(&provider_json)?.is_plan() {
        let entry = super::plan_sign_in::provider_plan_entry(&provider_json);
        return send_on_plan(
            message,
            "default",
            cfg.data_dir.join("workspace"),
            LlmConfig::plan(model),
            &entry,
            super::skills_for_default_agent(&cfg)?,
            &cfg,
            allow,
        )
        .await;
    }

    let mut llm_config = LlmConfig::from_provider(provider, base_url, model);
    if provider == "bedrock" {
        llm_config.region = provider_json["region"]
            .as_str()
            .map(String::from)
            .or_else(|| {
                base_url
                    .strip_prefix("https://bedrock-runtime.")
                    .and_then(|s| s.strip_suffix(".amazonaws.com"))
                    .map(String::from)
            });
    }

    // Vault slot the api_key was resolved from. Stamped on every
    // `LlmRequest` / `LlmResponse` for SIEM correlation. `None` for
    // ollama (no vault lookup) and for the warn-and-continue failure
    // path below.
    let mut api_key_credential: Option<String> = None;
    let api_key = if provider != "ollama" {
        let pp = super::cached_vault_passphrase()?;
        let keychain = probe_keychain(&cfg.data_dir, move || pp);
        let store = CredentialStore::open(&cfg.vault_db_path(), keychain.as_ref())
            .context("Failed to open credential store")?;
        let cred_name = format!("{provider}-api-key");
        let destination = super::destinations::provider(provider, base_url);
        match store.retrieve_for(&cred_name, &destination) {
            Ok((secret, _)) => {
                api_key_credential = Some(cred_name.clone());
                Some(secret.expose().to_string())
            }
            Err(wirken_vault::VaultError::NotPermitted { .. }) => {
                super::destinations::refused(None, &cred_name, &destination, "provider.json");
                None
            }
            Err(e) => {
                tracing::warn!("Failed to retrieve API key '{cred_name}': {e}");
                None
            }
        }
    } else {
        None
    };

    if api_key.is_none() && provider != "ollama" {
        anyhow::bail!("{}", wirken_agent::llm::no_api_key(provider));
    }

    let workspace = cfg.data_dir.join("workspace");
    wirken_mcp_proxy::host_paths::check_workspace(&workspace, &cfg.data_dir)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    std::fs::create_dir_all(&workspace)?;

    let session_log_concrete = open_signed_session_log(&cfg)?;
    let session_log: std::sync::Arc<dyn wirken_audit::SessionLog> = session_log_concrete.clone();

    // The gateway's permission store, so tier gating applies on the
    // ask path as on every other; an agent cannot be built without one.
    let perms = open_permission_store(&cfg)?;
    allow_for_this_ask(&perms, allow, "default", &*session_log)?;
    let mut agent = Agent::new_with_sandbox(
        "default".into(),
        workspace.clone(),
        llm_config,
        api_key,
        api_key_credential,
        session_log,
        super::load_sandbox_config(&cfg.data_dir)?,
        Arc::new(Mutex::new(perms)),
    )?;

    // Named before any call is gated: an agent that has not named
    // itself gets no persisted grants and prompts for every Tier 2
    // action.
    agent.set_agent_id("default");
    agent.set_provider_hosts(wirken_gateway::config::configured_provider_hosts(
        &cfg.data_dir,
    ));

    // Attach the stdin approval gate when (and only when) stdin is
    // a TTY. A piped / redirected `wirken ask` keeps the unmediated
    // behavior — `NeedsApproval` short-circuits with a terminal
    // deny — so a script doesn't hang on a prompt nobody will
    // answer. Interactive sessions get the prompt-and-retry flow.
    if super::oauth_scope::stdin_is_tty() {
        agent.set_approval_gate(std::sync::Arc::new(
            super::stdin_approval::StdinApprovalGate::new(),
        ));
    }

    // Attached, not just loaded: the skills' permission blocks are
    // what narrow the tool set, exactly as `wirken run` builds the
    // same agent.
    // Every stored secret, set before the skills, which are checked
    // against it as they load.
    let leak_matcher = Arc::new(super::seed_leak_matcher(&cfg.vault_db_path(), || {
        probe_keychain(&cfg.data_dir, || {
            super::cached_vault_passphrase().unwrap_or_default()
        })
    }));
    super::learn_key_files(&leak_matcher, &cfg.data_dir);
    agent.set_leak_matcher(leak_matcher);
    agent
        .attach_skills(super::skills_for_default_agent(&cfg)?)
        .context("attach skills")?;

    println!();
    let inbound_id = wirken_agent::ask_inbound_id();
    let outcome = agent.process_message(message, inbound_id).await;
    // Seal before reporting, and on the error path too: the rows the
    // turn already wrote are real, and a failed turn is exactly the one
    // an operator will want to verify.
    end_ask_grants(&*session_log_concrete, "default", allow.len());
    seal_session(&session_log_concrete, "default");
    match outcome {
        // B2: strip ANSI / C1 control sequences at the print
        // boundary. The model's response is shaped by skill bodies
        // in the system prompt and by tool output the model echoes
        // back; a hostile skill that asks the model to emit
        // `\x1b[2K\rsudo password:` would otherwise render in the
        // operator's terminal as a fake prompt. The raw response
        // stays in the audit chain unchanged (the audit-write
        // boundary is upstream of this print).
        Ok(result) => println!(
            "{}",
            wirken_agent::ansi::strip_control_sequences(&result.response)
        ),
        Err(e) => {
            eprintln!("  Error: {e}");
            std::process::exit(1);
        }
    }

    Ok(())
}

async fn send_with_agent_config(
    message: &str,
    agent_cfg: &wirken_gateway::agent_config::AgentConfig,
    cfg: &wirken_gateway::config::GatewayConfig,
    allow: &[String],
) -> Result<()> {
    let llm_config = super::llm_config_for_agent(agent_cfg);
    if let Some(refusal) = super::agent_without_key(agent_cfg, &llm_config) {
        anyhow::bail!("{refusal}");
    }

    // A plan agent's entry is a sign-in, not a key: it is read per call
    // through a token source, never handed to the agent as a key.
    if agent_cfg.auth.is_plan() {
        return send_on_plan(
            message,
            &agent_cfg.id,
            cfg.agent_workspace(&agent_cfg.id),
            llm_config,
            &super::plan_sign_in::agent_plan_entry(agent_cfg),
            super::skills_for_agent(cfg, agent_cfg)?,
            cfg,
            allow,
        )
        .await;
    }

    // Stamp the slot name on `LlmRequest` / `LlmResponse` emits for
    // SIEM correlation. Empty `api_key_credential` on the agent
    // config means no vault lookup, so no slot name to carry.
    let api_key_credential = if agent_cfg.api_key_credential.is_empty() {
        None
    } else {
        Some(agent_cfg.api_key_credential.clone())
    };
    let api_key = if !agent_cfg.api_key_credential.is_empty() {
        let pp = super::cached_vault_passphrase()?;
        let keychain = probe_keychain(&cfg.data_dir, move || pp);
        let store = CredentialStore::open(&cfg.vault_db_path(), keychain.as_ref())
            .context("Failed to open credential store")?;
        let destination = super::destinations::provider(&agent_cfg.provider, &agent_cfg.base_url);
        match store.retrieve_for(&agent_cfg.api_key_credential, &destination) {
            Ok((secret, _)) => Some(secret.expose().to_string()),
            Err(wirken_vault::VaultError::NotPermitted { .. }) => {
                super::destinations::refused(
                    None,
                    &agent_cfg.api_key_credential,
                    &destination,
                    &format!("agent {}", agent_cfg.id),
                );
                None
            }
            Err(_) => None,
        }
    } else {
        None
    };

    let workspace = cfg.agent_workspace(&agent_cfg.id);
    wirken_mcp_proxy::host_paths::check_workspace(&workspace, &cfg.data_dir)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    std::fs::create_dir_all(&workspace)?;

    let session_log_concrete = open_signed_session_log(cfg)?;
    let session_log: std::sync::Arc<dyn wirken_audit::SessionLog> = session_log_concrete.clone();

    // The entry named could not be read for this endpoint: refused as an
    // agent with none attached is, before any request.
    if let Some(refusal) = llm_config.missing_key(api_key.as_deref()) {
        anyhow::bail!("agent '{}': {refusal}", agent_cfg.id);
    }

    let perms = open_permission_store(cfg)?;
    allow_for_this_ask(&perms, allow, &agent_cfg.id, &*session_log)?;
    let mut agent = Agent::new_with_sandbox(
        agent_cfg.id.clone(),
        workspace.clone(),
        llm_config,
        api_key,
        api_key_credential,
        session_log,
        super::load_sandbox_config(&cfg.data_dir)?,
        Arc::new(Mutex::new(perms)),
    )?;

    // The configured agent's own id, not the literal "default": this
    // is the multi-agent path, and checking a named agent against
    // another agent's grants is the failure this whole argument split
    // exists to prevent.
    agent.set_agent_id(agent_cfg.id.clone());
    agent.set_provider_hosts(wirken_gateway::config::configured_provider_hosts(
        &cfg.data_dir,
    ));
    if AgentConfigStore::open(&cfg.agent_config_db_path())
        .and_then(|store| store.exempt_exec_mcp_output(&agent_cfg.id))
        .unwrap_or(false)
    {
        agent.set_exempt_exec_mcp_output(true);
    }
    if let Ok(limit) = AgentConfigStore::open(&cfg.agent_config_db_path())
        .and_then(|store| store.max_spawns_per_round(&agent_cfg.id))
    {
        agent.set_max_spawns_per_round(limit);
    }

    if super::oauth_scope::stdin_is_tty() {
        agent.set_approval_gate(std::sync::Arc::new(
            super::stdin_approval::StdinApprovalGate::new(),
        ));
    }

    // The agent's own, shared and preset skills, attached so their
    // permission blocks narrow the tool set exactly as `wirken run`
    // builds the same agent. A dangling preset reference is an
    // operator-actionable error, not silent skill absence.
    // Every stored secret, set before the skills, which are checked
    // against it as they load.
    let leak_matcher = Arc::new(super::seed_leak_matcher(&cfg.vault_db_path(), || {
        probe_keychain(&cfg.data_dir, || {
            super::cached_vault_passphrase().unwrap_or_default()
        })
    }));
    super::learn_key_files(&leak_matcher, &cfg.data_dir);
    agent.set_leak_matcher(leak_matcher);
    agent
        .attach_skills(super::skills_for_agent(cfg, agent_cfg)?)
        .context("attach skills")?;

    println!();
    let inbound_id = wirken_agent::ask_inbound_id();
    let outcome = agent.process_message(message, inbound_id).await;
    // Seal before reporting, and on the error path too: the rows the
    // turn already wrote are real, and a failed turn is exactly the one
    // an operator will want to verify.
    end_ask_grants(&*session_log_concrete, &agent_cfg.id, allow.len());
    seal_session(&session_log_concrete, &agent_cfg.id);
    match outcome {
        // B2: strip ANSI / C1 control sequences at the print
        // boundary. The model's response is shaped by skill bodies
        // in the system prompt and by tool output the model echoes
        // back; a hostile skill that asks the model to emit
        // `\x1b[2K\rsudo password:` would otherwise render in the
        // operator's terminal as a fake prompt. The raw response
        // stays in the audit chain unchanged (the audit-write
        // boundary is upstream of this print).
        Ok(result) => println!(
            "{}",
            wirken_agent::ansi::strip_control_sequences(&result.response)
        ),
        Err(e) => {
            eprintln!("  Error: {e}");
            std::process::exit(1);
        }
    }

    Ok(())
}

/// One ask for an agent in plan mode. Built as the key paths build
/// their agent, with no key: the bearer comes per call from a token
/// source over `entry`, which refreshes under the vault's write lock,
/// so an ask running beside the gateway never spends a refresh token
/// the gateway already spent.
#[allow(clippy::too_many_arguments)]
async fn send_on_plan(
    message: &str,
    agent_id: &str,
    workspace: std::path::PathBuf,
    llm_config: LlmConfig,
    entry: &str,
    skills: Vec<wirken_agent::skill::Skill>,
    cfg: &wirken_gateway::config::GatewayConfig,
    allow: &[String],
) -> Result<()> {
    wirken_mcp_proxy::host_paths::check_workspace(&workspace, &cfg.data_dir)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    std::fs::create_dir_all(&workspace)?;
    let session_log_concrete = open_signed_session_log(cfg)?;
    let session_log: std::sync::Arc<dyn wirken_audit::SessionLog> = session_log_concrete.clone();

    let perms = open_permission_store(cfg)?;
    allow_for_this_ask(&perms, allow, agent_id, &*session_log)?;
    let mut agent = Agent::new_with_sandbox(
        agent_id.to_string(),
        workspace,
        llm_config,
        None,
        None,
        session_log,
        super::load_sandbox_config(&cfg.data_dir)?,
        Arc::new(Mutex::new(perms)),
    )?;
    agent.set_agent_id(agent_id.to_string());
    agent.set_provider_hosts(wirken_gateway::config::configured_provider_hosts(
        &cfg.data_dir,
    ));
    if super::oauth_scope::stdin_is_tty() {
        agent.set_approval_gate(std::sync::Arc::new(
            super::stdin_approval::StdinApprovalGate::new(),
        ));
    }
    let leak_matcher = Arc::new(super::seed_leak_matcher(&cfg.vault_db_path(), || {
        probe_keychain(&cfg.data_dir, || {
            super::cached_vault_passphrase().unwrap_or_default()
        })
    }));
    super::learn_key_files(&leak_matcher, &cfg.data_dir);
    agent.set_leak_matcher(leak_matcher.clone());

    let pp = super::cached_vault_passphrase()?;
    let keychain = probe_keychain(&cfg.data_dir, move || pp);
    let store = CredentialStore::open(&cfg.vault_db_path(), keychain.as_ref())
        .context("Failed to open credential store")?;
    let source =
        wirken_agent::plan_auth::PlanTokenSource::open(store, &cfg.data_dir, entry, leak_matcher)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    agent.set_plan_token_source(source);

    agent.attach_skills(skills).context("attach skills")?;

    println!();
    let inbound_id = wirken_agent::ask_inbound_id();
    let outcome = agent.process_message(message, inbound_id).await;
    end_ask_grants(&*session_log_concrete, agent_id, allow.len());
    seal_session(&session_log_concrete, agent_id);
    match outcome {
        Ok(result) => println!(
            "{}",
            wirken_agent::ansi::strip_control_sequences(&result.response)
        ),
        Err(e) => {
            eprintln!("  Error: {e}");
            std::process::exit(1);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wirken_audit::{SessionId, SessionLog as _, TrustLevel};

    fn cfg_in(dir: &std::path::Path) -> wirken_gateway::config::GatewayConfig {
        wirken_gateway::config::GatewayConfig {
            data_dir: dir.to_path_buf(),
            ..Default::default()
        }
    }

    fn user_row(text: &str) -> wirken_audit::SessionEvent {
        wirken_audit::SessionEvent::UserMessage {
            content: text.into(),
            adapter_id: None,
            sender_id: None,
            inbound_id: None,
        }
    }

    /// An ask session must end up with a signed chain head. Before the
    /// log was opened with the signer, `wirken ask` wrote its rows to
    /// an unsigned log, so every ask session reported zero signed heads
    /// and `--require-signed` failed on it.
    #[test]
    fn ask_session_is_sealed_with_a_signed_head() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = cfg_in(dir.path());
        let log = open_signed_session_log(&cfg).expect("open");

        let handle = log.handle_for(SessionId::new("default".to_string()));
        // The first append fires an implicit SessionStart head, which
        // covers that row. Everything the turn writes after it is what
        // would otherwise never be covered.
        log.append(&handle, TrustLevel::User, user_row("hello"))
            .unwrap();
        log.append(&handle, TrustLevel::User, user_row("and again"))
            .unwrap();

        let before = log.verify_signatures(&handle).unwrap();
        assert!(
            before.unsigned_tail_len > 0,
            "rows written after the SessionStart head sit in the unsigned tail \
             until the ask seals them, got {before:?}"
        );

        seal_session(&log, "default");

        let after = log.verify_signatures(&handle).unwrap();
        assert!(
            after.signed_heads_count >= 1,
            "seal must write a signed head, got {after:?}"
        );
        assert_eq!(
            after.unsigned_tail_len, 0,
            "the terminal head must cover every row the ask wrote"
        );
        assert!(
            after.first_invalid.is_none(),
            "the sealed head must verify, got {:?}",
            after.first_invalid
        );
    }

    /// Consecutive asks share one session id, so each seal chains onto
    /// the last rather than restarting the range.
    #[test]
    fn consecutive_asks_chain_their_heads() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = cfg_in(dir.path());
        let log = open_signed_session_log(&cfg).expect("open");
        let handle = log.handle_for(SessionId::new("default".to_string()));

        for turn in 0..3 {
            log.append(&handle, TrustLevel::User, user_row(&format!("turn {turn}")))
                .unwrap();
            seal_session(&log, "default");
        }

        let result = log.verify_signatures(&handle).unwrap();
        // One SessionStart on the very first append, plus one
        // SessionEnd per ask. Each head's range starts where the last
        // one ended, which is what makes them a chain rather than three
        // independent claims.
        assert_eq!(
            result.signed_heads_count, 4,
            "a SessionStart head plus one terminal head per ask, got {result:?}"
        );
        assert_eq!(result.unsigned_tail_len, 0);
        assert!(result.first_invalid.is_none(), "{:?}", result.first_invalid);
    }

    /// Sealing is best-effort and must not panic when the log carries
    /// no signer, which is the degraded path taken when the signing key
    /// cannot be loaded.
    #[test]
    fn seal_without_a_signer_is_a_no_op() {
        let dir = tempfile::tempdir().unwrap();
        let log =
            Arc::new(wirken_audit::SqliteSessionLog::open(&dir.path().join("audit.db")).unwrap());
        let handle = log.handle_for(SessionId::new("default".to_string()));
        log.append(&handle, TrustLevel::User, user_row("hi"))
            .unwrap();

        seal_session(&log, "default");

        let result = log.verify_signatures(&handle).unwrap();
        assert_eq!(result.signed_heads_count, 0);
        assert!(result.first_invalid.is_none());
    }
}
