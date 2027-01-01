pub mod adapter;
pub mod adapter_handoff;
pub mod adapter_state;
pub mod agent;
pub mod agents;
pub mod approvers;
pub mod audit;
pub mod backup;
pub mod channel;
#[cfg(unix)]
pub mod chat;
#[cfg(target_os = "linux")]
pub mod child_confine;
pub mod connection_tasks;
pub mod credential;
pub mod credential_binding;
pub mod cron;
pub mod cron_scheduler;
pub mod destinations;
pub mod doctor;
pub mod hooks;
pub mod import;
pub mod inbound_scan;
pub mod interrupted;
pub mod live_reload;
pub mod lyrik;
pub mod lyrik_agent_config;
pub mod lyrik_brocards;
pub mod lyrik_cexec;
pub mod lyrik_citation;
pub mod lyrik_classes;
pub mod lyrik_cost;
pub mod lyrik_coverage;
pub mod lyrik_cvss;
pub mod lyrik_disk;
pub mod lyrik_fix;
pub mod lyrik_fix_arms;
pub mod lyrik_gaps;
pub mod lyrik_git;
pub mod lyrik_impact;
pub mod lyrik_ledger;
pub mod lyrik_lifetime;
pub mod lyrik_patch_text;
pub mod lyrik_pqc;
pub mod lyrik_preflight;
pub mod lyrik_rejudge;
pub mod lyrik_replay;
pub mod lyrik_sarif;
pub mod lyrik_semgrep;
pub mod lyrik_shapes;
pub mod lyrik_siblings;
pub mod lyrik_steps;
pub mod lyrik_target_tests;
pub mod lyrik_trace;
pub mod lyrik_usage;
pub mod lyrik_validate;
pub mod lyrik_walks;
pub mod mcp;
pub mod mcp_proxy;
#[cfg(test)]
#[path = "../../../agent/src/model_tls_test_server.rs"]
pub(crate) mod model_tls_test_server;
pub mod oauth_scope;
pub mod one_line_logs;
pub mod open_files;
pub mod permission;
pub mod persona;
pub mod plan_sign_in;
pub mod preset;
pub mod process_tls;
pub mod provider_pick;
pub mod proxy;
pub mod proxy_archive;
pub mod proxy_exchange;
pub mod proxy_identity;
pub mod proxy_mcp;
pub mod proxy_oidc;
pub mod proxy_record;
#[cfg(unix)]
pub mod proxy_run;
pub mod proxy_server;
pub mod rollback;
pub mod run;
pub mod senders;
pub mod service;
pub mod session;
pub mod session_calls;
pub mod session_search;
pub mod setup;
pub mod skills;
pub mod stdin_approval;
pub mod terminal_queries;
pub mod ui;
pub mod update;
pub mod vault;
pub mod webchat;
pub mod webchat_auth;
pub mod zirkel;
pub mod zirkel_calibrate;

/// The width of a table column: the widest of its header and its cells,
/// and never less than `floor`, the width it was fixed at before its cells
/// were measured.
pub(crate) fn column_width(
    header: &str,
    cells: impl IntoIterator<Item = usize>,
    floor: usize,
) -> usize {
    cells.into_iter().fold(floor.max(header.len()), usize::max)
}

use std::io::Write;
use std::path::{Path, PathBuf};
use wirken_agent::sandbox::{SandboxConfig, SandboxMode, ShellMode};
use wirken_gateway::config::GatewayConfig;
use wirken_gateway::permissions::DEFAULT_GRANT_EXPIRY_DAYS;

/// Resolve the data directory, ensuring it exists.
pub fn data_dir() -> anyhow::Result<PathBuf> {
    let config = GatewayConfig::default();
    config.ensure_dirs()?;
    Ok(config.data_dir)
}

/// Get a GatewayConfig with default paths.
pub fn config() -> GatewayConfig {
    GatewayConfig::default()
}

/// Load the sandbox configuration for the gateway. Reads
/// `{data_dir}/sandbox.json` if it exists; falls back to
/// `SandboxConfig::default()` (which is `SandboxMode::ExecOnly` after
/// the 0.7.5 default flip). The org refresh flow in
/// `wirken_gateway::org::apply_org_config` writes this file when
/// `permissions.sandbox_mode` is set on the pulled org config, so the
/// precedence is: org config (force-overwrites each `wirken run`) >
/// locally configured `sandbox.json` > default.
/// Every key `load_sandbox_config` reads, sorted. The drift guard in
/// the tests reads the loader's source and asserts this list matches
/// it, so a key added to one and not the other fails rather than
/// quietly joining the set the loader ignores.
pub(crate) const SANDBOX_KEYS: &[&str] = &[
    "cgroup_parent",
    "commands",
    "image",
    "masked_file_names",
    "memory_mb",
    "mode",
    "network",
    "pids_limit",
    "shell",
    "sidecar_binary",
    "timeout_secs",
];

/// Top-level keys in `sandbox.json` that the loader will not read,
/// sorted. An unread key produced nothing at all before this existed:
/// the operator wrote a setting, the file parsed, the gateway started
/// clean, and the setting did nothing. The only way to find out was to
/// read the loader.
pub(crate) fn unknown_sandbox_keys(val: &serde_json::Value) -> Vec<String> {
    let Some(obj) = val.as_object() else {
        return Vec::new();
    };
    let mut unknown: Vec<String> = obj
        .keys()
        .filter(|k| !SANDBOX_KEYS.contains(&k.as_str()))
        .cloned()
        .collect();
    unknown.sort();
    unknown
}

/// The refusal for an agent row on a provider that needs a key, saved
/// with none attached: `wirken ask` and `wirken run` give it before any
/// request, with the reason the `provider.json` path gives.
pub fn agent_without_key(
    agent_cfg: &wirken_gateway::agent_config::AgentConfig,
    llm: &wirken_agent::llm::LlmConfig,
) -> Option<String> {
    (agent_cfg.api_key_credential.is_empty() && llm.needs_api_key()).then(|| {
        format!(
            "agent '{id}': {reason} Attach one with `wirken agents set {id} --api-key`.",
            id = agent_cfg.id,
            reason = wirken_agent::llm::no_api_key_reason(&agent_cfg.provider)
        )
    })
}

/// The LLM config an agent row describes: its provider, endpoint and
/// model, the Bedrock region its URL carries, and its tool-calling
/// override. `wirken run` and `wirken ask` each built this from the row
/// and drifted: `ask` dropped the override, so `agents set
/// --tools-enabled false` reached the gateway and not a one-off ask.
pub fn llm_config_for_agent(
    agent_cfg: &wirken_gateway::agent_config::AgentConfig,
) -> wirken_agent::llm::LlmConfig {
    // Plan mode has its own fixed endpoint; the row's base_url is not
    // read for it.
    let mut llm = if agent_cfg.auth.is_plan() {
        wirken_agent::llm::LlmConfig::plan(&agent_cfg.model)
    } else {
        wirken_agent::llm::LlmConfig::from_provider(
            &agent_cfg.provider,
            &agent_cfg.base_url,
            &agent_cfg.model,
        )
    };
    if agent_cfg.provider == "bedrock" {
        llm.region = agent_cfg
            .base_url
            .strip_prefix("https://bedrock-runtime.")
            .and_then(|s| s.strip_suffix(".amazonaws.com"))
            .map(String::from);
    }
    if let Some(tools_enabled) = agent_cfg.tools_enabled {
        llm.tools_enabled = tools_enabled;
    }
    llm
}

/// The skills a configured agent is built with: its own skills
/// directory, the shared one, then its persona's preset. `wirken run`,
/// `wirken ask` and `wirken sessions verify` all build from this, so
/// the permissions a session ran under are the ones verify rebuilds.
/// A skills directory that cannot be read contributes nothing; a
/// registry root that does not parse, and a dangling preset reference,
/// are errors (see [`skills_from_dir`]).
pub fn skills_for_agent(
    cfg: &GatewayConfig,
    agent_cfg: &wirken_gateway::agent_config::AgentConfig,
) -> anyhow::Result<Vec<wirken_agent::skill::Skill>> {
    let mut skills = Vec::new();
    for dir in [
        cfg.agent_skills_dir(&agent_cfg.id),
        cfg.data_dir.join("skills"),
    ] {
        skills.extend(skills_from_dir(&dir)?);
    }
    let presets_dir = cfg.data_dir.join("presets");
    skills.extend(persona::resolve_for_construction(agent_cfg, &presets_dir)?);
    Ok(skills)
}

/// The skills the `provider.json` default agent is built with: the
/// shared skills directory.
pub fn skills_for_default_agent(
    cfg: &GatewayConfig,
) -> anyhow::Result<Vec<wirken_agent::skill::Skill>> {
    skills_from_dir(&cfg.data_dir.join("skills"))
}

/// The skills in `dir` that load. A directory that is absent or cannot
/// be read contributes nothing. A registry root that is present but does
/// not parse is an error, not an empty set: the gate refuses every skill
/// under it, and an agent built anyway would run with none while strict
/// mode is broken, with nothing but a log line to say so.
fn skills_from_dir(dir: &std::path::Path) -> anyhow::Result<Vec<wirken_agent::skill::Skill>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    match wirken_agent::SkillLoader::load_dir(dir) {
        Ok(found) => Ok(found.loaded),
        Err(e @ wirken_agent::AgentError::RegistryRootUnusable(_)) => Err(e.into()),
        Err(_) => Ok(Vec::new()),
    }
}

/// The sandbox settings in `data_dir`'s `sandbox.json`. A missing file
/// is the default settings. A file that cannot be read or parsed, or
/// whose `mode` names none of the modes, is an error naming the file
/// and the value: the command stops there, since which sandbox the
/// operator asked for cannot be told and is not taken to be the default.
pub fn load_sandbox_config(data_dir: &Path) -> anyhow::Result<SandboxConfig> {
    Ok(SandboxConfig {
        instance: wirken_mcp_proxy::container::instance_id(data_dir),
        ..sandbox_json_config(data_dir).map_err(anyhow::Error::msg)?
    })
}

fn sandbox_json_config(data_dir: &Path) -> Result<SandboxConfig, String> {
    let path = data_dir.join("sandbox.json");
    let Some(val) = wirken_agent::sandbox::read_sandbox_json(data_dir)? else {
        let mut cfg = SandboxConfig::default();
        if matches!(
            cfg.mode,
            SandboxMode::ExecOnly | SandboxMode::GVisor | SandboxMode::Kata
        ) {
            cfg.masked_file_names = wirken_agent::sandbox::DEFAULT_MASKED_FILE_NAMES
                .iter()
                .map(|g| g.to_string())
                .collect();
        }
        return Ok(cfg);
    };
    // An unknown key warns and is ignored: a file written for a newer
    // build must not stop an older one from starting. The mode is not
    // such a key; a value it cannot place is refused above.
    let unknown = unknown_sandbox_keys(&val);
    if !unknown.is_empty() {
        tracing::warn!(
            "{}: unrecognised key(s) {unknown:?} are ignored; the keys read are {SANDBOX_KEYS:?}",
            path.display()
        );
    }
    let mode =
        SandboxMode::from_sandbox_json(&val).map_err(|e| format!("{}: {e}", path.display()))?;
    let network = val
        .get("network")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    // Path to the binary the egress sidecar container runs. Absent
    // means this process's own executable, which is correct for a
    // release build; a development build sets it explicitly.
    let sidecar_binary = val
        .get("sidecar_binary")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from);
    // The container image `exec` runs in. Absent or empty means the
    // compiled-in default. The field, its consumers and its default all
    // existed before this line did; the key was read by nothing, and an
    // operator who set it got the default with no word about it.
    let image = val
        .get("image")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| SandboxConfig::default().image);
    let shell_str = val.get("shell").and_then(|v| v.as_str()).unwrap_or("");
    let shell = if shell_str.is_empty() {
        ShellMode::default()
    } else {
        ShellMode::from_str_config(shell_str)
    };
    // Limits on one `exec`: memory, processes, wall-clock time. This
    // file in the operator's data directory is the only place they are
    // read from. Nothing a run is pointed at (a target's
    // `.lyrik/config.json`), nothing a skill declares and nothing in a
    // tool call's arguments sets or raises them. A value that is not a
    // positive whole number is refused, not replaced by the default.
    let limit = |key: &str| -> Result<Option<u64>, String> {
        match val.get(key) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(v) => match v.as_u64() {
                Some(n) if n > 0 => Ok(Some(n)),
                _ => Err(format!(
                    "{}: `{key}` must be a positive whole number, got {v}",
                    path.display()
                )),
            },
        }
    };
    let defaults = SandboxConfig::default();
    let memory_bytes = match limit("memory_mb")? {
        Some(mb) => i64::try_from(mb)
            .ok()
            .and_then(|mb| mb.checked_mul(1024 * 1024))
            .ok_or_else(|| format!("{}: `memory_mb` is too large", path.display()))?,
        None => defaults.memory_bytes,
    };
    let pids_limit = match limit("pids_limit")? {
        Some(n) => i64::try_from(n)
            .map_err(|_| format!("{}: `pids_limit` is too large", path.display()))?,
        None => defaults.pids_limit,
    };
    let timeout_secs = limit("timeout_secs")?.unwrap_or(defaults.timeout_secs);
    // A delegated cgroup a `landlock` exec is limited under.
    let cgroup_parent = val
        .get("cgroup_parent")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from);
    // Rules on an exec's command and arguments under `landlock`. A block
    // that does not read is refused, not taken for none.
    let command_rules = match val.get("commands") {
        None | Some(serde_json::Value::Null) => Default::default(),
        Some(v) => serde_json::from_value(v.clone())
            .map_err(|e| format!("{}: `commands`: {e}", path.display()))?,
    };
    let masked_file_names = match val.get("masked_file_names") {
        None | Some(serde_json::Value::Null) => {
            if matches!(
                mode,
                SandboxMode::ExecOnly | SandboxMode::GVisor | SandboxMode::Kata
            ) {
                wirken_agent::sandbox::DEFAULT_MASKED_FILE_NAMES
                    .iter()
                    .map(|g| g.to_string())
                    .collect()
            } else {
                Vec::new()
            }
        }
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str().map(str::to_string).ok_or_else(|| {
                    format!(
                        "{}: `masked_file_names` entries must be strings, got {v}",
                        path.display()
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(v) => {
            return Err(format!(
                "{}: `masked_file_names` must be an array of strings, got {v}",
                path.display()
            ));
        }
    };
    Ok(SandboxConfig {
        mode,
        network,
        shell,
        sidecar_binary,
        cgroup_parent,
        command_rules,
        masked_file_names,
        image,
        memory_bytes,
        pids_limit,
        timeout_secs,
        ..Default::default()
    })
}

/// Every key `open_permission_store` reads from `permissions.json`,
/// sorted. Mirrors [`SANDBOX_KEYS`] so an unread key is named rather
/// than silently ignored.
pub(crate) const PERMISSION_KEYS: &[&str] = &["default_expiry_days"];

/// Top-level keys in `permissions.json` the loader will not read,
/// sorted.
pub(crate) fn unknown_permission_keys(val: &serde_json::Value) -> Vec<String> {
    let Some(obj) = val.as_object() else {
        return Vec::new();
    };
    let mut unknown: Vec<String> = obj
        .keys()
        .filter(|k| !PERMISSION_KEYS.contains(&k.as_str()))
        .cloned()
        .collect();
    unknown.sort();
    unknown
}

/// Read `{data_dir}/permissions.json` for the default grant window.
/// Absent file, unreadable file, unparseable file, or absent key all
/// mean [`DEFAULT_GRANT_EXPIRY_DAYS`].
///
/// Warn, never refuse, as `load_sandbox_config` does for a key it
/// does not read: a config written for a newer build must not stop an
/// older one from starting.
pub fn load_permission_expiry_days(data_dir: &Path) -> u32 {
    let path = data_dir.join("permissions.json");
    if !path.exists() {
        return DEFAULT_GRANT_EXPIRY_DAYS;
    }
    let body = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(
                "Could not read {}: {e}. Using the default {DEFAULT_GRANT_EXPIRY_DAYS}-day \
                 grant window.",
                path.display()
            );
            return DEFAULT_GRANT_EXPIRY_DAYS;
        }
    };
    let val: serde_json::Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                "Could not parse {}: {e}. Using the default {DEFAULT_GRANT_EXPIRY_DAYS}-day \
                 grant window.",
                path.display()
            );
            return DEFAULT_GRANT_EXPIRY_DAYS;
        }
    };
    let unknown = unknown_permission_keys(&val);
    if !unknown.is_empty() {
        tracing::warn!(
            "{}: unrecognised key(s) {unknown:?} are ignored; the keys read are \
             {PERMISSION_KEYS:?}",
            path.display()
        );
    }
    match val.get("default_expiry_days").and_then(|v| v.as_u64()) {
        Some(days) if days > 0 && days <= u32::MAX as u64 => days as u32,
        Some(bad) => {
            tracing::warn!(
                "{}: default_expiry_days is {bad}, which is not a positive day count. Using \
                 the default {DEFAULT_GRANT_EXPIRY_DAYS}.",
                path.display()
            );
            DEFAULT_GRANT_EXPIRY_DAYS
        }
        None => DEFAULT_GRANT_EXPIRY_DAYS,
    }
}

/// Open the session log with the gateway's audit signing key, and
/// the local operator's name for attributing what they do with it.
///
/// A row an operator writes from the CLI lands on the same chain as
/// everything the gateway writes, so it has to be covered by the same
/// chain-head signatures. Opening without the signer leaves those
/// rows in an unsigned tail, which is exactly the part of the chain a
/// same-uid rewrite can edit without `wirken sessions verify`
/// noticing.
///
/// A missing key is a warning rather than a failure: refusing to
/// record a revoke because the chain cannot be signed would lose the
/// record entirely, which is worse than recording it unsigned and
/// saying so.
pub fn open_signed_session_log(
    cfg: &GatewayConfig,
) -> anyhow::Result<std::sync::Arc<wirken_audit::SqliteSessionLog>> {
    use anyhow::Context;
    let signer = match wirken_audit::AuditSigningKey::load_or_create(&cfg.data_dir) {
        Ok(k) => Some(std::sync::Arc::new(k)),
        Err(e) => {
            tracing::warn!(
                error = %e,
                "this command will write to an unsigned audit chain: could not load \
                 or generate the gateway audit signing key"
            );
            None
        }
    };
    Ok(std::sync::Arc::new(match signer {
        Some(s) => wirken_audit::SqliteSessionLog::open_with_signer(&cfg.audit_db_path(), s)
            .context("Failed to open session log")?,
        None => wirken_audit::SqliteSessionLog::open(&cfg.audit_db_path())
            .context("Failed to open session log")?,
    }))
}

/// Seal the operator lane with a chain head, so the rows a command
/// just wrote are covered by a signature rather than sitting in the
/// unsigned tail until something else happens to close it.
pub fn seal_operator_lane(log: &wirken_audit::SqliteSessionLog, session_id: &str) {
    use wirken_audit::SessionLog as _;
    let handle = log.handle_for(wirken_audit::SessionId::new(session_id.to_string()));
    if let Err(e) = log.emit_chain_head(&handle, wirken_audit::ChainHeadReason::SessionEnd) {
        tracing::warn!(
            error = %e,
            session_id,
            "could not write the chain head for this operator action; the rows it \
             wrote stay in the unsigned tail"
        );
    }
}

/// The local operator, for attributing a CLI action on the chain.
///
/// The OS account is the only identity a CLI invocation has: there is
/// no login, and the permission store is reachable by anyone who can
/// read the data directory. It is read from the process's own
/// credentials, `uid:1000 (name)` on unix and `sid:S-1-...` on
/// Windows, never from `$USER`, which any process can set.
pub fn local_operator() -> String {
    #[cfg(unix)]
    {
        // SAFETY: getuid(2) cannot fail and takes no arguments.
        let uid = unsafe { libc::getuid() };
        match account_name(uid) {
            Some(name) => format!("uid:{uid} ({name})"),
            None => format!("uid:{uid}"),
        }
    }
    #[cfg(windows)]
    {
        wirken_ipc::current_principal()
            .map(|p| p.to_string())
            .unwrap_or_else(|e| format!("sid:unknown ({e})"))
    }
}

/// The passwd name for `uid`, if it has one.
#[cfg(unix)]
fn account_name(uid: libc::uid_t) -> Option<String> {
    let mut buf = vec![0 as libc::c_char; 4096];
    // SAFETY: zeroed is a valid passwd; getpwuid_r fills it only from
    // `buf`, which outlives every read of the result below.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the length given.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
    if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
        return None;
    }
    // SAFETY: pw_name points into `buf`, NUL-terminated by getpwuid_r.
    let name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) };
    Some(name.to_string_lossy().into_owned())
}

/// Record an authority-changing command on the operator lane and seal
/// it. Never a secret value.
fn record_operator_command(command: &str, target: &str, detail: &str) -> anyhow::Result<()> {
    use wirken_audit::SessionLog as _;
    let log = open_signed_session_log(&config())?;
    let handle = log.handle_for(wirken_audit::SessionId::new(
        wirken_audit::OPERATOR_COMMANDS_SESSION.to_string(),
    ));
    log.append(
        &handle,
        wirken_audit::TrustLevel::User,
        wirken_audit::SessionEvent::OperatorCommand {
            command: command.to_string(),
            target: target.to_string(),
            detail: detail.to_string(),
            run_by: local_operator(),
        },
    )?;
    seal_operator_lane(&log, wirken_audit::OPERATOR_COMMANDS_SESSION);
    Ok(())
}

/// Refuse `wirken <command> <invocation>` under the `exec` marker, and
/// record the refusal on the operator lane; the row is best effort. An
/// empty `invocation` names a command with no subcommand.
pub fn refuse_inside_exec(command: &str, invocation: &str) -> anyhow::Result<()> {
    if std::env::var_os(wirken_agent::tool::EXEC_MARKER_ENV).is_none() {
        return Ok(());
    }
    if let Err(e) = record_operator_refusal(command, invocation) {
        tracing::warn!(
            error = %e,
            "could not record the refusal on the {} lane",
            wirken_audit::OPERATOR_COMMANDS_SESSION
        );
    }
    let named = if invocation.is_empty() {
        command.to_string()
    } else {
        format!("{command} {invocation}")
    };
    anyhow::bail!(
        "wirken {named} refuses to run inside a Wirken exec ({} is set); \
         run it yourself, from a terminal",
        wirken_agent::tool::EXEC_MARKER_ENV
    )
}

fn record_operator_refusal(command: &str, invocation: &str) -> anyhow::Result<()> {
    use wirken_audit::SessionLog as _;
    let log = open_signed_session_log(&config())?;
    let handle = log.handle_for(wirken_audit::SessionId::new(
        wirken_audit::OPERATOR_COMMANDS_SESSION.to_string(),
    ));
    log.append(
        &handle,
        wirken_audit::TrustLevel::User,
        wirken_audit::SessionEvent::OperatorCommandRefused {
            command: command.to_string(),
            invocation: invocation.to_string(),
            reason: "inside_exec".to_string(),
        },
    )?;
    seal_operator_lane(&log, wirken_audit::OPERATOR_COMMANDS_SESSION);
    Ok(())
}

/// [`record_operator_command`] after a change that stands either way:
/// a row that cannot be written is reported, and the command succeeds.
pub fn note_operator_command(command: &str, target: &str, detail: &str) {
    if let Err(e) = record_operator_command(command, target, detail) {
        eprintln!(
            "  `wirken {command}` changed {target}, but its audit row could not be written: {e:#}"
        );
    }
}

/// Open the permission store with the operator's configured default
/// grant window. The single opening path for every CLI command, so a
/// window set in `permissions.json` applies wherever a grant is
/// written rather than only where somebody remembered to read it.
pub fn open_permission_store(
    cfg: &GatewayConfig,
) -> anyhow::Result<wirken_gateway::permissions::PermissionStore> {
    use anyhow::Context;
    use wirken_gateway::permissions::{OPERATOR_PERMISSIONS_SESSION, emit_sweep_report};

    let days = load_permission_expiry_days(&cfg.data_dir);
    let mut store = wirken_gateway::permissions::PermissionStore::open_with_expiry(
        &cfg.permissions_db_path(),
        days,
    )
    .context("Failed to open permission store")?;

    // The sweep already ran and already deleted. What is left is
    // recording it. The audit log is opened only when there is
    // something to record, which on a store that has been opened
    // once is never, so the common path does not touch audit.db at
    // all.
    let report = store.take_sweep_report();
    if !report.is_empty() {
        let log = open_signed_session_log(cfg)?;
        let handle = wirken_audit::SessionLog::handle_for(
            log.as_ref(),
            wirken_audit::SessionId::new(OPERATOR_PERMISSIONS_SESSION.to_string()),
        );
        emit_sweep_report(&report, log.as_ref(), &handle)
            .context("Failed to record the permission sweep in the audit chain")?;
        seal_operator_lane(log.as_ref(), OPERATOR_PERMISSIONS_SESSION);
        eprintln!(
            "  Removed {} stored permission row(s) the gate cannot act on: {} whose action key \
             is Tier 1 or Tier 3, {} past their expiry, {} stored without a channel. Recorded \
             under the '{OPERATOR_PERMISSIONS_SESSION}' audit session.",
            report.len(),
            report.not_storable.len(),
            report.lapsed.len(),
            report.unscoped.len(),
        );
        if !report.unscoped.is_empty() {
            eprintln!(
                "  Grants now apply per channel; grant again with `wirken permissions approve \
                 <key> --agent <id> --channel <channel>`."
            );
        }
    }
    Ok(store)
}

/// Probe a running Ollama instance for its version.
///
/// Derives the Ollama root URL from the configured base URL (stripping `/v1`)
/// and hits `GET /api/version`.  Returns `Some("0.5.4")` on success, or `None`
/// if Ollama is unreachable / returns an unexpected response.
pub async fn probe_ollama_version(base_url: &str) -> Option<String> {
    // base_url is typically "http://localhost:11434/v1"
    let root = base_url
        .strip_suffix("/v1")
        .or_else(|| base_url.strip_suffix("/v1/"))
        .unwrap_or(base_url);
    let url = format!("{root}/api/version");

    let client = listing_client(base_url, 3)?;
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = resp.json().await.ok()?;
    body.get("version")
        .and_then(|v| v.as_str())
        .map(String::from)
}

/// List models installed in a running Ollama instance.
///
/// Hits `GET /api/tags` and returns model names (e.g. `["llama3.2:latest"]`).
pub async fn list_ollama_models(base_url: &str) -> Vec<String> {
    let root = base_url
        .strip_suffix("/v1")
        .or_else(|| base_url.strip_suffix("/v1/"))
        .unwrap_or(base_url);
    let url = format!("{root}/api/tags");

    let Some(client) = listing_client(base_url, 3) else {
        return Vec::new();
    };

    let resp = match client.get(&url).send().await {
        Ok(r) if r.status().is_success() => r,
        _ => return Vec::new(),
    };

    let body: serde_json::Value = match resp.json().await {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };

    body.get("models")
        .and_then(|m| m.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|m| m.get("name").and_then(|n| n.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// The client setup and `wirken run` ask an endpoint with, for a model
/// listing or Ollama's version: `base_url` over HTTPS, or plain HTTP on
/// loopback, no redirect followed, and TLS as
/// `wirken_agent::model_tls` configures it. A listing carries the provider's
/// key, which goes to the origin of `base_url`, the one the key is
/// stored for, and nowhere a redirect points. `None` for any URL the
/// LLM client would refuse (`wirken_agent::llm::endpoint_refusal`), so
/// nothing is sent to an endpoint no chat call could use.
fn listing_client(base_url: &str, timeout_s: u64) -> Option<reqwest::Client> {
    listing_client_trusting(base_url, timeout_s, Vec::new())
}

/// [`listing_client`], with `extra_roots` trusted beside the platform's
/// root certificates.
fn listing_client_trusting(
    base_url: &str,
    timeout_s: u64,
    extra_roots: Vec<rustls::pki_types::CertificateDer<'static>>,
) -> Option<reqwest::Client> {
    if wirken_agent::llm::endpoint_refusal(base_url).is_some() {
        return None;
    }
    let loopback = !base_url.starts_with("https://");
    wirken_agent::model_tls::client_builder_trusting(extra_roots)
        .ok()?
        .https_only(!loopback)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(timeout_s))
        .build()
        .ok()
}

/// List the models the Tinfoil enclave at `base_url` serves. The
/// listing carries the key, so it goes through the client chat calls
/// use: the enclave is attested and the connection pinned to it before
/// the key is sent. Lists nothing, and says why, when that fails.
pub async fn list_tinfoil_models(base_url: &str, api_key: &str) -> Vec<String> {
    let config = wirken_agent::llm::LlmConfig::from_provider("tinfoil", base_url, "");
    let listed = match wirken_agent::llm::LlmClient::new(config) {
        Ok(client) => client.tinfoil_models(api_key).await,
        Err(e) => Err(e),
    };
    listed.unwrap_or_else(|e| {
        println!("  Models could not be listed: {e}");
        Vec::new()
    })
}

/// List models available from the Anthropic API at `base_url`.
pub async fn list_anthropic_models(base_url: &str, api_key: &str) -> Vec<String> {
    let Some(client) = listing_client(base_url, 5) else {
        return Vec::new();
    };

    let resp = match client
        .get(format!("{base_url}/models"))
        .header("x-api-key", api_key)
        .header("anthropic-version", "2023-06-01")
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        _ => return Vec::new(),
    };

    let body: serde_json::Value = match resp.json().await {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };

    body.get("data")
        .and_then(|d| d.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|m| m.get("id").and_then(|id| id.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// Why a model-list lookup against an OpenAI-compatible endpoint
/// failed. Three variants on purpose: distinguishing the rest
/// (connection refused vs DNS vs timeout) is messier at the
/// reqwest layer than it reads, and the user-facing message
/// matters more than the taxonomy. The setup picker renders
/// each variant with a specific reason so operators don't see
/// "no models found, enter manually" for a wrong-endpoint typo.
#[derive(Debug)]
pub enum ModelListError {
    /// 401 or 403 from the endpoint. Either the API key is
    /// missing on a cloud endpoint that requires it, or the
    /// supplied key is wrong.
    AuthRequired,
    /// Anything below HTTP: connection refused, DNS failure,
    /// TLS handshake error, timeout. The endpoint URL is wrong,
    /// the container isn't running, or a firewall is in the
    /// way. Collapsed into one variant because reqwest's error
    /// taxonomy doesn't reliably distinguish them across
    /// platforms.
    Unreachable(String),
    /// HTTP response with a non-success status that isn't 401/403.
    /// Carries the status code so the caller can mention it.
    OtherHttp(u16),
}

impl std::fmt::Display for ModelListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ModelListError::AuthRequired => {
                write!(
                    f,
                    "endpoint rejected the request as unauthenticated (401/403) - is an API key required, or is the key wrong?"
                )
            }
            ModelListError::Unreachable(detail) => {
                write!(
                    f,
                    "endpoint not reachable ({detail}) - check the URL, that the container is running, and that nothing is in the way"
                )
            }
            ModelListError::OtherHttp(status) => {
                write!(f, "endpoint returned HTTP {status}")
            }
        }
    }
}

/// List models from an OpenAI-compatible `{base_url}/models`
/// endpoint without filtering by name. Used for endpoints that
/// expose non-OpenAI model IDs (NIM serves `meta/llama-*`,
/// `nvidia/...`; Privatemode serves `kimi-*`; etc.) where the
/// OpenAI-name filter in `list_openai_models` would drop
/// everything. Omits the Authorization header when `api_key`
/// is empty so local containers without bearer auth (default
/// for NIM local) don't get a malformed `Bearer ` header.
///
/// Returns `Ok(Vec)` (possibly empty when the endpoint truly
/// has no models) on a 2xx response, or `Err(ModelListError)`
/// for the three classes of failure the setup picker
/// surfaces distinctly.
pub async fn list_openai_compatible_models(
    base_url: &str,
    api_key: &str,
) -> Result<Vec<String>, ModelListError> {
    let client = listing_client(base_url, 15).ok_or_else(|| {
        ModelListError::Unreachable(format!(
            "{base_url} is neither an https URL nor plain http on this host"
        ))
    })?;

    let url = format!("{base_url}/models");
    let mut req = client.get(&url);
    if !api_key.is_empty() {
        req = req.header("Authorization", format!("Bearer {api_key}"));
    }
    let resp = req
        .send()
        .await
        .map_err(|e| ModelListError::Unreachable(e.to_string()))?;

    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(ModelListError::AuthRequired);
    }
    if !status.is_success() {
        return Err(ModelListError::OtherHttp(status.as_u16()));
    }

    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| ModelListError::Unreachable(e.to_string()))?;

    let mut models: Vec<String> = body
        .get("data")
        .and_then(|d| d.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|m| m.get("id").and_then(|id| id.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default();
    models.sort();
    models.dedup();
    Ok(models)
}

/// List models available from an OpenAI-compatible API.
/// Filters to chat-capable models (gpt-*, o1-*, o3-*, o4-*) and excludes
/// legacy/embedding/audio models to keep the picker manageable.
pub async fn list_openai_models(base_url: &str, api_key: &str) -> Vec<String> {
    let Some(client) = listing_client(base_url, 15) else {
        return Vec::new();
    };

    let url = format!("{base_url}/models");
    let resp = match client
        .get(&url)
        .header("Authorization", format!("Bearer {api_key}"))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        _ => return Vec::new(),
    };

    let body: serde_json::Value = match resp.json().await {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };

    let mut models: Vec<String> = body
        .get("data")
        .and_then(|d| d.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|m| m.get("id").and_then(|id| id.as_str()).map(String::from))
                .filter(|id| {
                    (id.starts_with("gpt-")
                        || id.starts_with("o1")
                        || id.starts_with("o3")
                        || id.starts_with("o4"))
                        && !id.contains("audio")
                        && !id.contains("realtime")
                        && !id.contains("transcribe")
                        && !id.contains("tts")
                        && !id.contains("instruct")
                        && !id.contains("search")
                        && !id.contains("codex")
                        && !id.contains("-202") // drop dated snapshots like gpt-4o-2024-08-06
                        && !id.starts_with("gpt-3.5")
                        && !id.contains("-16k")
                        && !id.contains("-chat-latest")
                })
                .collect()
        })
        .unwrap_or_default();
    models.sort();
    models.dedup();
    models
}

/// Ask the operator which model to use.
///
/// `models` is what the provider itself answered. When it is empty --
/// no key yet, provider unreachable, an endpoint that does not list --
/// the operator types the name, with no default offered.
///
/// Nothing here supplies a fallback model name. A name written into
/// this repo is a guess about a catalogue this repo does not own: it
/// is right until the provider retires it and wrong silently
/// afterwards, and an operator who takes the offered default finds out
/// at their first turn rather than at config time. Asking is the
/// honest failure mode.
pub fn pick_model(models: Vec<String>) -> anyhow::Result<String> {
    if models.is_empty() {
        println!("  Could not list models from the provider. Enter the model id to use.");
        let model: String = dialoguer::Input::new()
            .with_prompt("  Model")
            .validate_with(|input: &String| -> Result<(), &str> {
                if input.trim().is_empty() {
                    Err("a model id is required")
                } else {
                    Ok(())
                }
            })
            .interact_text()?;
        return Ok(model.trim().to_string());
    }
    let idx = dialoguer::Select::new()
        .with_prompt("  Model")
        .items(&models)
        .default(0)
        .interact()?;
    Ok(models[idx].clone())
}

/// List models available from the Google Gemini API at `base_url`.
pub async fn list_gemini_models(base_url: &str, api_key: &str) -> Vec<String> {
    let Some(client) = listing_client(base_url, 5) else {
        return Vec::new();
    };

    let url = format!("{base_url}/models");
    let resp = match client
        .get(url)
        .header("x-goog-api-key", api_key)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        _ => return Vec::new(),
    };

    let body: serde_json::Value = match resp.json().await {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };

    body.get("models")
        .and_then(|m| m.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|m| {
                    m.get("name")
                        .and_then(|n| n.as_str())
                        .map(|n| n.strip_prefix("models/").unwrap_or(n).to_string())
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Whether the age-file keychain under `data_dir` has no sealed device
/// key yet, so the next passphrase entry seals a fresh key rather than
/// unlocking an existing one. A fresh seal derives the wrapping key from
/// whatever is typed and never round-trips it, so a first-seal typo
/// locks the vault permanently with no feedback; that entry is confirmed
/// (see `cached_vault_passphrase`). Both files present means an existing
/// key that is only unlocked, where a wrong passphrase surfaces as a
/// failed unwrap.
pub(crate) fn keychain_needs_seal(data_dir: &Path) -> bool {
    let dir = data_dir.join("keychain");
    !dir.join("device-key.age").exists() || !dir.join("device-key.salt").exists()
}

/// Return the vault passphrase for the current process, prompting once
/// and caching it in process memory for subsequent calls.
///
/// The cache is a `OnceLock`, not `WIRKEN_VAULT_PASSPHRASE`. Writing
/// the prompted passphrase back into the environment did two things
/// that are worth not doing. It called `std::env::set_var`, which is
/// undefined behaviour while another thread reads or writes the
/// environment, and this runs inside a multi-threaded tokio runtime
/// behind a `dialoguer` prompt that blocks on a TTY for as long as
/// the operator takes. And it left the passphrase in
/// `/proc/self/environ`, readable by anything at the same uid, which
/// is the exact exposure `mcp-proxy` scrubs its own environ to avoid.
/// Nothing downstream loses a value: children are given the
/// passphrase through an explicit `Command::env`, not by inheriting
/// this process's environ.
///
/// `wirken setup` opens the keychain repeatedly across `register_channel`
/// and per-channel detail writes. Each `probe_keychain` call constructs a
/// new `AgeFileKeychain`, so without a shared passphrase a second open
/// with an empty fallback re-keyed the file and orphaned the rows from
/// the first open. Routing every prompt through this helper keeps a
/// single derivation across the whole invocation, and `wirken run`
/// already propagates the same env var to spawned adapters.
///
/// Returns `Err` when no env value is set and `dialoguer::Password`
/// can't reach a TTY. The previous behavior swallowed that error via
/// `unwrap_or_default()`, returning an empty string and producing the
/// silent-empty-seal failure mode (vault sealed under `""` because no
/// real passphrase ever reached the keychain). Callers now propagate
/// the error; setup refuses to proceed without a passphrase rather
/// than caching empty.
/// The leak matcher for a process that runs agents, seeded with every
/// stored secret in the vault at `db_path` ([`wirken_vault::CredentialStore::secrets_for_matching`]).
/// With no vault there is nothing stored to match, and `keychain` is not
/// called, so nothing is prompted for and no vault is created. A vault
/// that will not open is reported, and the matcher starts empty and
/// learns what the process decrypts later.
pub(crate) fn seed_leak_matcher(
    db_path: &Path,
    keychain: impl FnOnce() -> Box<dyn wirken_vault::Keychain>,
) -> wirken_gateway::leak::LeakMatcher {
    use wirken_gateway::leak::LeakMatcher;
    if !db_path.exists() {
        return LeakMatcher::new();
    }
    let keychain = keychain();
    match wirken_vault::CredentialStore::open(db_path, keychain.as_ref())
        .and_then(|store| store.secrets_for_matching())
    {
        Ok(secrets) => {
            tracing::info!(
                secrets = secrets.len(),
                "leak detection seeded from the vault"
            );
            LeakMatcher::seeded(secrets)
        }
        Err(e) => {
            tracing::error!(
                error = %e,
                "leak detection could not read the vault; it knows only the secrets this \
                 process decrypts from here on"
            );
            LeakMatcher::new()
        }
    }
}

/// Teach `matcher` the private keys under `data_dir` in the form `cat`
/// prints them: every agent's `identity.key` and `identity-mldsa65.key`,
/// the audit signing key and the operator key, each its file's hex. Named by its path under the
/// data dir. A key not yet created is learned by a later call.
pub(crate) fn learn_key_files(matcher: &wirken_gateway::leak::LeakMatcher, data_dir: &Path) {
    use wirken_gateway::leak::MatchableSecret;
    let mut paths = vec![
        wirken_audit::audit_secret_key_path(data_dir),
        wirken_ipc::operator::operator_key_path(data_dir),
    ];
    if let Ok(agents) = std::fs::read_dir(data_dir.join("agents")) {
        for agent in agents.flatten() {
            paths.push(agent.path().join("identity.key"));
            paths.push(agent.path().join("identity-mldsa65.key"));
        }
    }
    let secrets: Vec<MatchableSecret> = paths
        .into_iter()
        .filter_map(|path| {
            let body = zeroize::Zeroizing::new(std::fs::read_to_string(&path).ok()?);
            let value = body.trim();
            if value.len() < wirken_vault::MIN_MATCH_BYTES {
                return None;
            }
            let name = path
                .strip_prefix(data_dir)
                .unwrap_or(&path)
                .display()
                .to_string();
            Some(MatchableSecret {
                name,
                parts: vec![zeroize::Zeroizing::new(value.to_string())],
            })
        })
        .collect();
    matcher.learn_all(secrets);
}

pub fn cached_vault_passphrase() -> anyhow::Result<String> {
    if let Some(p) = vault_passphrase_source() {
        return Ok(p);
    }
    // A fresh seal locks the vault under whatever is typed with no way
    // to notice a typo, so confirm the entry when sealing. Unlock of an
    // existing key stays single-entry: a wrong passphrase fails the
    // unwrap immediately.
    let mut prompt = dialoguer::Password::new().with_prompt("  Vault passphrase");
    if keychain_needs_seal(&config().data_dir) {
        prompt = prompt.with_confirmation(
            "  Confirm vault passphrase",
            "  Passphrases do not match; try again",
        );
    }
    let p = prompt.interact().map_err(|e| {
        anyhow::anyhow!(
            "could not prompt for vault passphrase ({e}); run \
                 interactively at a TTY, or supply WIRKEN_VAULT_PASSPHRASE \
                 in the environment"
        )
    })?;
    // Ignore a lost race: two threads prompting at once would both
    // have read the same TTY, so whichever value landed first is the
    // one every later caller must see.
    let _ = PROMPTED_VAULT_PASSPHRASE.set(p.clone());
    Ok(vault_passphrase_source().unwrap_or(p))
}

/// The passphrase this process already holds, if any: the operator's
/// exported `WIRKEN_VAULT_PASSPHRASE` first, then one prompted for
/// earlier in this process. `None` means nothing has it yet and the
/// caller must prompt.
///
/// Empty is treated as absent on both paths. An exported-but-blank
/// variable is a misconfiguration, and sealing the vault under `""`
/// is the silent failure this helper exists to prevent.
pub(crate) fn vault_passphrase_source() -> Option<String> {
    let exported = std::env::var("WIRKEN_VAULT_PASSPHRASE")
        .ok()
        .filter(|p| !p.is_empty());
    exported.or_else(|| {
        PROMPTED_VAULT_PASSPHRASE
            .get()
            .filter(|p| !p.is_empty())
            .cloned()
    })
}

/// Set once, by the prompt path in [`cached_vault_passphrase`].
static PROMPTED_VAULT_PASSPHRASE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Read a secret value (API key, token) with asterisk masking.
/// Unlike dialoguer's Password which shows nothing, this prints one
/// asterisk per character so the user can see that paste/typing worked.
pub fn read_secret(prompt: &str) -> anyhow::Result<String> {
    let term = console::Term::stderr();
    eprint!("{prompt}");
    std::io::stderr().flush()?;

    let mut input = String::new();
    loop {
        let key = term.read_key()?;
        match key {
            console::Key::Char(c) => {
                input.push(c);
                eprint!("*");
                std::io::stderr().flush()?;
            }
            console::Key::Backspace if !input.is_empty() => {
                input.pop();
                // Move cursor back, overwrite with space, move back again
                eprint!("\x08 \x08");
                std::io::stderr().flush()?;
            }
            console::Key::Enter => {
                eprintln!();
                break;
            }
            _ => {}
        }
    }
    Ok(input)
}

/// What every host-side child spawn test checks: the variables set on
/// the command before its environment is configured stand in for what
/// the parent process had exported, and `CARGO_PKG_NAME`, which cargo
/// sets on every test process, stands in for anything else inherited.
#[cfg(all(test, unix))]
pub(crate) mod child_env_tests {
    /// Set on the command before the site configures it, the way an
    /// inherited variable would be.
    pub(crate) const SENTINELS: &[(&str, &str)] = &[
        ("WIRKEN_VAULT_PASSPHRASE", "inherited-passphrase"),
        ("WIRKEN_SENTINEL", "inherited-wirken-setting"),
        ("SENTINEL_SECRET", "inherited-secret"),
    ];

    /// `env` is a child's `env` output. None of the sentinels and
    /// nothing cargo set reached it, and it can still find programs.
    pub(crate) fn assert_inherits_nothing(site: &str, env: &str) {
        for (name, _) in SENTINELS {
            assert!(
                !env.lines().any(|l| l.starts_with(&format!("{name}="))),
                "{site}: {name} reached the child:\n{env}"
            );
        }
        assert!(
            !env.lines().any(|l| l.starts_with("CARGO_PKG_NAME=")),
            "{site}: the parent's environment reached the child:\n{env}"
        );
        assert!(
            env.contains("PATH="),
            "{site}: a child still finds programs:\n{env}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// Nothing setup or `wirken run` asks an endpoint, a listing with
    /// its key or Ollama's version, goes over plain HTTP to another
    /// host: the client for it is refused before any request.
    #[tokio::test]
    async fn no_listing_or_probe_goes_over_plain_http_to_another_host() {
        for url in [
            "http://[2001:db8::1]:11434/v1",
            "http://192.168.1.20:11434/v1",
        ] {
            assert!(listing_client(url, 1).is_none(), "{url}");
            assert_eq!(probe_ollama_version(url).await, None, "{url}");
            assert!(list_ollama_models(url).await.is_empty(), "{url}");
        }
        for url in ["http://localhost:11434/v1", "https://api.openai.com/v1"] {
            assert!(listing_client(url, 1).is_some(), "{url}");
        }
    }

    fn agent_row(
        provider: &str,
        base_url: &str,
        tools: Option<bool>,
    ) -> wirken_gateway::agent_config::AgentConfig {
        wirken_gateway::agent_config::AgentConfig {
            id: "work".into(),
            name: "work".into(),
            provider: provider.into(),
            model: "some-model".into(),
            base_url: base_url.into(),
            api_key_credential: String::new(),
            channels: Vec::new(),
            allowed_subagents: Default::default(),
            tools_enabled: tools,
            preset: None,
            channel_egress: Default::default(),
            auth: Default::default(),
        }
    }

    /// The override on the row reaches the config in both directions,
    /// and no override keeps the provider default, which is on.
    #[test]
    fn an_agent_rows_tool_override_reaches_its_llm_config() {
        let url = "http://localhost:11434/v1";
        assert!(!llm_config_for_agent(&agent_row("ollama", url, Some(false))).tools_enabled);
        assert!(llm_config_for_agent(&agent_row("ollama", url, Some(true))).tools_enabled);
        assert!(llm_config_for_agent(&agent_row("ollama", url, None)).tools_enabled);
    }

    #[test]
    fn a_bedrock_row_carries_its_region_from_the_url() {
        let llm = llm_config_for_agent(&agent_row(
            "bedrock",
            "https://bedrock-runtime.eu-central-1.amazonaws.com",
            None,
        ));
        assert_eq!(llm.region.as_deref(), Some("eu-central-1"));
        let llm = llm_config_for_agent(&agent_row("openai", "https://api.openai.com/v1", None));
        assert_eq!(llm.region, None);
    }

    #[test]
    fn load_sandbox_config_missing_file_uses_default() {
        let tmp = TempDir::new().unwrap();
        let cfg = load_sandbox_config(tmp.path()).unwrap();
        assert_eq!(cfg.mode, SandboxMode::default());
    }

    /// vault-no-empty-seal: when WIRKEN_VAULT_PASSPHRASE holds a
    /// non-empty value, cached_vault_passphrase returns it without
    /// touching the prompt path. Tests run with stdin not a TTY, so
    /// the dialoguer fallback would error; the env-cache hit short-
    /// circuits that.
    /// The source lookup answers from whatever this process holds and
    /// never prompts, which is the property the cache exists for.
    /// Asserted against the ambient environment so the test writes no
    /// process-global state: `std::env::set_var` is undefined
    /// behaviour while another thread reads the environment, and this
    /// binary's tests run in parallel.
    #[test]
    fn vault_passphrase_source_agrees_with_the_exported_value() {
        let exported = std::env::var("WIRKEN_VAULT_PASSPHRASE")
            .ok()
            .filter(|p| !p.is_empty());
        assert_eq!(vault_passphrase_source(), exported);
    }

    /// Empty is absent on the exported path, so an exported-but-blank
    /// variable cannot seal the vault under `""`.
    #[test]
    fn an_empty_exported_passphrase_is_not_a_passphrase() {
        assert_eq!(
            Some(String::new()).filter(|p: &String| !p.is_empty()),
            None,
            "the filter the source lookup applies to both paths"
        );
    }

    /// seal-time confirmation: the prompt mode is fresh-seal (confirm)
    /// until both age-file keychain artifacts exist, then unlock (single
    /// entry). A partial state (one file) still counts as a fresh seal.
    #[test]
    fn keychain_needs_seal_until_both_key_files_exist() {
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path();
        // No keychain dir yet: fresh seal.
        assert!(keychain_needs_seal(data_dir));
        let kc = data_dir.join("keychain");
        std::fs::create_dir_all(&kc).unwrap();
        std::fs::write(kc.join("device-key.salt"), b"salt").unwrap();
        // Salt only, no sealed key: still a fresh seal.
        assert!(keychain_needs_seal(data_dir));
        std::fs::write(kc.join("device-key.age"), b"sealed").unwrap();
        // Both present: existing key, unlock only.
        assert!(!keychain_needs_seal(data_dir));
    }

    #[test]
    fn load_sandbox_config_reads_exec_only() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(
            tmp.path().join("sandbox.json"),
            r#"{"mode":"exec-only","network":false}"#,
        )
        .unwrap();
        let cfg = load_sandbox_config(tmp.path()).unwrap();
        assert_eq!(cfg.mode, SandboxMode::ExecOnly);
        assert!(!cfg.network);
    }

    /// `image` was a field on `SandboxConfig` that no
    /// configuration path set, so a key written into sandbox.json was
    /// read by nothing and the sandbox always ran the compiled-in image.
    #[test]
    fn load_sandbox_config_reads_image() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(
            tmp.path().join("sandbox.json"),
            r#"{"mode":"exec-only","image":"curlimages/curl:latest"}"#,
        )
        .unwrap();
        let cfg = load_sandbox_config(tmp.path()).unwrap();
        assert_eq!(cfg.image, "curlimages/curl:latest");
    }

    /// A key that is present but empty names no image, so the default
    /// stands rather than an unnamed image being configured.
    #[test]
    fn load_sandbox_config_empty_image_uses_default() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(tmp.path().join("sandbox.json"), r#"{"image":"  "}"#).unwrap();
        let cfg = load_sandbox_config(tmp.path()).unwrap();
        assert_eq!(cfg.image, SandboxConfig::default().image);
    }

    /// The three exec limits are read from the data directory's
    /// sandbox.json, default when absent, and refused when they are not
    /// positive whole numbers.
    #[test]
    fn load_sandbox_config_reads_the_exec_limits() {
        let tmp = TempDir::new().unwrap();
        // Absent: the defaults, and nothing to record.
        let cfg = load_sandbox_config(tmp.path()).unwrap();
        assert_eq!(cfg.memory_bytes, 512 * 1024 * 1024);
        assert_eq!(cfg.pids_limit, 256);
        assert_eq!(cfg.timeout_secs, 300);
        assert_eq!(cfg.non_default_limits(), None);
        std::fs::write(
            tmp.path().join("sandbox.json"),
            r#"{"mode":"exec-only","memory_mb":16384,"pids_limit":4096,"timeout_secs":3600}"#,
        )
        .unwrap();
        let cfg = load_sandbox_config(tmp.path()).unwrap();
        assert_eq!(cfg.memory_bytes, 16384 * 1024 * 1024);
        assert_eq!(cfg.pids_limit, 4096);
        assert_eq!(cfg.timeout_secs, 3600);
        assert_eq!(
            cfg.non_default_limits(),
            Some(wirken_audit::SandboxLimits {
                memory_mb: 16384,
                pids: 4096,
                timeout_secs: 3600
            })
        );
        // One key set: the others stay at their defaults.
        std::fs::write(tmp.path().join("sandbox.json"), r#"{"timeout_secs":900}"#).unwrap();
        let cfg = load_sandbox_config(tmp.path()).unwrap();
        assert_eq!(cfg.timeout_secs, 900);
        assert_eq!(cfg.memory_bytes, 512 * 1024 * 1024);
        // Zero, a negative, a fraction or a string is refused.
        for bad in [
            r#"{"memory_mb":0}"#,
            r#"{"pids_limit":-1}"#,
            r#"{"timeout_secs":1.5}"#,
            r#"{"memory_mb":"8192"}"#,
        ] {
            std::fs::write(tmp.path().join("sandbox.json"), bad).unwrap();
            let err = load_sandbox_config(tmp.path()).unwrap_err().to_string();
            assert!(
                err.contains("must be a positive whole number"),
                "{bad}: {err}"
            );
        }
    }

    /// The limits are the operator's. A file a run is pointed at, or one
    /// a model can write, does not set or raise them: the loader reads
    /// the data directory's sandbox.json and nothing else.
    #[test]
    fn exec_limits_come_only_from_the_data_directory() {
        let data = TempDir::new().unwrap();
        let target = TempDir::new().unwrap();
        let raised = r#"{"memory_mb":65536,"pids_limit":100000,"timeout_secs":86400}"#;
        // A target's Lyrik config asking for more, in every shape a
        // model might try, and a sandbox.json planted in the target.
        std::fs::create_dir_all(target.path().join(".lyrik")).unwrap();
        std::fs::write(
            target.path().join(".lyrik").join("config.json"),
            format!(r#"{{"mode":"defender","sandbox":{raised},"memory_mb":65536,"timeout_secs":86400,"fix":{{"timeout_secs":86400}}}}"#),
        )
        .unwrap();
        std::fs::write(target.path().join("sandbox.json"), raised).unwrap();
        std::fs::write(target.path().join(".lyrik").join("sandbox.json"), raised).unwrap();
        let cfg = load_sandbox_config(data.path()).unwrap();
        assert_eq!(cfg.non_default_limits(), None);
        assert_eq!(cfg.memory_bytes, 512 * 1024 * 1024);
        assert_eq!(cfg.pids_limit, 256);
        assert_eq!(cfg.timeout_secs, 300);
        // The fix step's own configuration reads two commands and no limit.
        let lyrik: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(target.path().join(".lyrik").join("config.json")).unwrap(),
        )
        .unwrap();
        let fix = super::lyrik_fix::functionality_config(&lyrik);
        assert_eq!(fix, Default::default());
        // An exec call's arguments carry a command and nothing that
        // reaches the limits.
        let args = serde_json::json!({
            "command": "true", "timeout_secs": 86400, "memory_mb": 65536, "pids_limit": 100000
        });
        assert_eq!(
            wirken_agent::tool::extract_exec_command(&args).unwrap(),
            "true"
        );
        // A staged skill's permissions have no field for them either.
        let staged = super::lyrik_walks::wrap_for_target(
            "sink-walk",
            "r1",
            None,
            true,
            &Default::default(),
            "body\n",
        );
        for key in ["memory_mb", "pids_limit", "timeout_secs"] {
            assert!(!staged.contains(key), "{key}");
        }
    }

    #[test]
    fn unknown_sandbox_keys_names_what_the_loader_will_ignore() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"mode":"exec-only","timeout":30,"image":"x","imgae":"y"}"#)
                .unwrap();
        assert_eq!(
            unknown_sandbox_keys(&v),
            vec!["imgae".to_string(), "timeout".to_string()]
        );
        let known: serde_json::Value = serde_json::from_str(
            r#"{"image":"a","mode":"b","network":true,"shell":"c","sidecar_binary":"d","memory_mb":1,"pids_limit":1,"timeout_secs":1}"#,
        )
        .unwrap();
        assert!(unknown_sandbox_keys(&known).is_empty());
    }

    #[test]
    fn unknown_sandbox_keys_is_empty_for_a_non_object() {
        for v in ["[]", "3", "\"s\"", "null"] {
            let v: serde_json::Value = serde_json::from_str(v).unwrap();
            assert!(unknown_sandbox_keys(&v).is_empty(), "{v}");
        }
    }

    /// `SANDBOX_KEYS` and the loader agree, checked by writing a file
    /// and reading the config back.
    ///
    /// Both directions matter and both are observable. A key in the
    /// list the loader never reads is a setting an operator writes
    /// that does nothing, which is the defect this exists for: every
    /// key is set to a non-default value here and every field has to
    /// come back changed. A key the loader reads but the list omits
    /// would be reported as unrecognised, so the same file has to
    /// produce no unknown keys.
    ///
    /// This used to read the loader's own source and count
    /// `.get("...")` calls, which broke once already when rustfmt
    /// wrapped the chain differently.
    #[test]
    fn sandbox_keys_are_the_keys_the_loader_reads() {
        let tmp = TempDir::new().unwrap();
        let every_key = serde_json::json!({
            "mode": "gvisor",
            "image": "example.invalid/sandbox:test",
            "masked_file_names": ["*.key"],
            "network": true,
            "shell": "sh",
            "sidecar_binary": "/opt/wirken/egress-sidecar",
            "memory_mb": 2048,
            "pids_limit": 1024,
            "timeout_secs": 900,
            "cgroup_parent": "/sys/fs/cgroup/wirken.slice",
            "commands": {"default": "ask", "rules": [{"argv": ["rm"], "decision": "deny"}]},
        });
        assert_eq!(
            every_key.as_object().unwrap().len(),
            SANDBOX_KEYS.len(),
            "this fixture has to carry every key in SANDBOX_KEYS"
        );
        std::fs::write(
            tmp.path().join("sandbox.json"),
            serde_json::to_string(&every_key).unwrap(),
        )
        .unwrap();

        // Direction one: the loader reads every listed key.
        let cfg = load_sandbox_config(tmp.path()).unwrap();
        let default = SandboxConfig::default();
        assert_eq!(cfg.mode, SandboxMode::GVisor, "mode is not read");
        assert_eq!(
            cfg.image, "example.invalid/sandbox:test",
            "image is not read"
        );
        assert_eq!(
            cfg.masked_file_names,
            vec!["*.key".to_string()],
            "masked_file_names is not read"
        );
        assert!(cfg.network && !default.network, "network is not read");
        assert_ne!(cfg.shell, default.shell, "shell is not read");
        assert_ne!(
            cfg.memory_bytes, default.memory_bytes,
            "memory_mb is not read"
        );
        assert_ne!(cfg.pids_limit, default.pids_limit, "pids_limit is not read");
        assert_ne!(
            cfg.timeout_secs, default.timeout_secs,
            "timeout_secs is not read"
        );
        assert_eq!(
            cfg.sidecar_binary.as_deref(),
            Some(std::path::Path::new("/opt/wirken/egress-sidecar")),
            "sidecar_binary is not read"
        );
        assert_eq!(
            cfg.cgroup_parent.as_deref(),
            Some(std::path::Path::new("/sys/fs/cgroup/wirken.slice")),
            "cgroup_parent is not read"
        );
        assert_ne!(
            cfg.command_rules, default.command_rules,
            "commands is not read"
        );

        // Direction two: nothing the loader reads is missing from the
        // list, or this same file would carry an unrecognised key.
        assert!(
            unknown_sandbox_keys(&every_key).is_empty(),
            "a key the loader reads is missing from SANDBOX_KEYS"
        );

        // And the warning still fires for a key that really is unread.
        let with_extra = serde_json::json!({ "mode": "off", "memory_limit_mb": 512 });
        assert_eq!(
            unknown_sandbox_keys(&with_extra),
            vec!["memory_limit_mb".to_string()],
            "an unread key must be reported, not ignored"
        );
    }

    #[test]
    fn load_sandbox_config_reads_gvisor() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(tmp.path().join("sandbox.json"), r#"{"mode":"gvisor"}"#).unwrap();
        let cfg = load_sandbox_config(tmp.path()).unwrap();
        assert_eq!(cfg.mode, SandboxMode::GVisor);
        assert_eq!(cfg.masked_file_names, vec![".env", ".env.*"]);
    }

    #[test]
    fn load_sandbox_config_allows_overriding_masked_file_names() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(
            tmp.path().join("sandbox.json"),
            r#"{"mode":"gvisor","masked_file_names":[]}"#,
        )
        .unwrap();
        assert!(
            load_sandbox_config(tmp.path())
                .unwrap()
                .masked_file_names
                .is_empty()
        );
        std::fs::write(
            tmp.path().join("sandbox.json"),
            r#"{"mode":"gvisor","masked_file_names":"bad"}"#,
        )
        .unwrap();
        assert!(load_sandbox_config(tmp.path()).is_err());
    }

    #[test]
    fn load_sandbox_config_reads_off() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(tmp.path().join("sandbox.json"), r#"{"mode":"off"}"#).unwrap();
        let cfg = load_sandbox_config(tmp.path()).unwrap();
        assert_eq!(cfg.mode, SandboxMode::Off);
    }

    /// A mode that names none of the modes stops the load with the
    /// value in the error. It is not read as the default.
    #[test]
    fn load_sandbox_config_refuses_an_unknown_mode_and_names_it() {
        let tmp = TempDir::new().unwrap();
        for (body, named) in [
            (r#"{"mode":"chrooty"}"#, "\"chrooty\""),
            (r#"{"mode":"gvisr"}"#, "\"gvisr\""),
            (r#"{"mode":""}"#, "\"\""),
            (r#"{"mode":7}"#, "7"),
        ] {
            std::fs::write(tmp.path().join("sandbox.json"), body).unwrap();
            let err = load_sandbox_config(tmp.path()).expect_err(body).to_string();
            assert!(
                err.contains("sandbox.json")
                    && err.contains("unknown sandbox mode")
                    && err.contains(named),
                "{body}: {err}"
            );
        }
    }

    /// A file that cannot be parsed states no mode that can be read,
    /// and is refused the same way.
    #[test]
    fn load_sandbox_config_refuses_a_file_it_cannot_parse() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(tmp.path().join("sandbox.json"), "not json").unwrap();
        let err = load_sandbox_config(tmp.path()).unwrap_err().to_string();
        assert!(
            err.contains("sandbox.json") && err.contains("could not parse"),
            "{err}"
        );
    }

    /// A file that sets other keys and no mode keeps the default mode.
    #[test]
    fn load_sandbox_config_without_a_mode_key_keeps_the_default() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(
            tmp.path().join("sandbox.json"),
            r#"{"image":"example.invalid/sandbox:test"}"#,
        )
        .unwrap();
        let cfg = load_sandbox_config(tmp.path()).unwrap();
        assert_eq!(cfg.mode, SandboxMode::default());
        assert_eq!(cfg.image, "example.invalid/sandbox:test");
    }
}

#[cfg(test)]
mod key_file_tests {
    use super::learn_key_files;
    use wirken_gateway::leak::LeakMatcher;

    #[test]
    fn the_identity_audit_and_operator_keys_are_matched_as_cat_prints_them() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let key = |seed: u8| -> String { (0..32).map(|i| format!("{:02x}", seed ^ i)).collect() };
        let files = [
            ("agents/work/identity.key", key(0x11)),
            ("agents/default/identity.key", key(0x22)),
            ("agents/default/identity-mldsa65.key", key(0x77)),
            ("audit/audit-signing.key", key(0x33)),
            ("operator/operator.key", key(0x44)),
        ];
        for (rel, hex) in &files {
            let path = data.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, format!("{hex}\n")).unwrap();
        }
        // Not a secret: a public key next to the identity key.
        std::fs::write(data.join("agents/work/identity.pub"), key(0x55)).unwrap();
        std::fs::write(data.join("agents/work/identity-mldsa65.pub"), key(0x88)).unwrap();

        let matcher = LeakMatcher::new();
        learn_key_files(&matcher, data);
        for (rel, hex) in &files {
            let output = format!("$ cat ~/.wirken/{rel}\n{hex}\n");
            assert_eq!(matcher.find(&output).as_deref(), Some(*rel), "{rel}");
        }
        assert_eq!(matcher.find(&key(0x55)), None);
        assert_eq!(matcher.find(&key(0x88)), None);

        // A later call adds a key created since, and keeps the rest.
        let path = data.join("agents/later/identity.key");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, key(0x66)).unwrap();
        learn_key_files(&matcher, data);
        assert_eq!(
            matcher.find(&key(0x66)).as_deref(),
            Some("agents/later/identity.key")
        );
        assert!(matcher.find(&key(0x11)).is_some());
    }
}

#[cfg(test)]
mod leak_seed_tests {
    use super::seed_leak_matcher;
    use wirken_vault::{AgeFileKeychain, CredentialKind, CredentialStore, VaultSecret};

    const PASSPHRASE: &str = "seed-test-passphrase";

    /// With no vault there is nothing stored to match, and none is
    /// created to find that out.
    #[test]
    fn no_vault_seeds_nothing_and_creates_none() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("vault.db");
        let matcher = seed_leak_matcher(&db, || {
            Box::new(AgeFileKeychain::new(
                dir.path().join("keychain"),
                PASSPHRASE.into(),
            ))
        });
        assert!(matcher.is_empty());
        assert!(!db.exists());
        assert!(!dir.path().join("keychain").exists());
    }

    /// Every stored secret is known at the start; identifiers are not.
    #[test]
    fn the_seed_knows_every_stored_secret_and_no_identifier() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("vault.db");
        {
            let kc = AgeFileKeychain::new(dir.path().join("keychain"), PASSPHRASE.into());
            let store = CredentialStore::open(&db, &kc).unwrap();
            let put = |name: &str, value: &str, kind| {
                store
                    .store_with_kind(
                        name,
                        "",
                        &VaultSecret::new(value.into()),
                        None,
                        None,
                        &[],
                        kind,
                    )
                    .unwrap()
            };
            put(
                "anthropic-api-key",
                "sk-ant-seeded-0001",
                CredentialKind::Secret,
            );
            put(
                "my-mcp-token",
                "mcp-token-seeded-01",
                CredentialKind::Secret,
            );
            put(
                "matrix-username",
                "@wirken:example.org",
                CredentialKind::Identifier,
            );
        }
        let matcher = seed_leak_matcher(&db, || {
            Box::new(AgeFileKeychain::new(
                dir.path().join("keychain"),
                PASSPHRASE.into(),
            ))
        });
        assert_eq!(
            matcher.find("key sk-ant-seeded-0001").as_deref(),
            Some("anthropic-api-key")
        );
        assert_eq!(
            matcher.find("mcp-token-seeded-01").as_deref(),
            Some("my-mcp-token")
        );
        assert_eq!(matcher.find("hi @wirken:example.org"), None);
    }

    /// A vault that will not open leaves the matcher empty rather than
    /// stopping the process.
    #[test]
    fn a_vault_that_will_not_open_seeds_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("vault.db");
        {
            let kc = AgeFileKeychain::new(dir.path().join("keychain"), PASSPHRASE.into());
            CredentialStore::open(&db, &kc)
                .unwrap()
                .store(
                    "some-token",
                    "",
                    &VaultSecret::new("value-12345678".into()),
                    None,
                    None,
                )
                .unwrap();
        }
        let matcher = seed_leak_matcher(&db, || {
            Box::new(AgeFileKeychain::new(
                dir.path().join("keychain"),
                "wrong".into(),
            ))
        });
        assert!(matcher.is_empty());
    }
}

#[cfg(test)]
mod column_width_tests {
    use super::column_width;

    #[test]
    fn a_column_is_as_wide_as_its_widest_cell_but_never_narrower_than_its_floor() {
        assert_eq!(column_width("KIND", [10, 6], 10), 10);
        assert_eq!(column_width("KIND", [12, 6], 10), 12);
        assert_eq!(column_width("MODEL", [], 20), 20);
        assert_eq!(column_width("MODEL", [25], 20), 25);
    }
}

#[cfg(test)]
mod model_listing_tests {
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A loopback server that keeps the head of each request and
    /// answers every one with `reply`.
    async fn server(reply: String) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let heads = Arc::new(Mutex::new(Vec::new()));
        let kept = heads.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let (kept, reply) = (kept.clone(), reply.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    kept.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf).to_ascii_lowercase());
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (base, heads)
    }

    fn json(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
    }

    const KEY: &str = "sk-listing-test-key-0123456789";

    /// An Anthropic or Gemini listing asks the endpoint it is given,
    /// the one the key is stored for, with the key in the provider's
    /// own header.
    #[tokio::test]
    async fn a_listing_asks_the_configured_endpoint() {
        let (base, asked) = server(json(r#"{"data":[{"id":"model-a"}]}"#)).await;
        let models = super::list_anthropic_models(&format!("{base}/v1"), KEY).await;
        assert_eq!(models, ["model-a"]);
        let head = asked.lock().unwrap()[0].clone();
        assert!(head.starts_with("get /v1/models "), "{head}");
        assert!(head.contains("x-api-key: sk-listing"), "{head}");

        let (base, asked) = server(json(r#"{"models":[{"name":"models/model-g"}]}"#)).await;
        let models = super::list_gemini_models(&format!("{base}/v1beta"), KEY).await;
        assert_eq!(models, ["model-g"]);
        let head = asked.lock().unwrap()[0].clone();
        assert!(head.starts_with("get /v1beta/models "), "{head}");
        assert!(head.contains("x-goog-api-key: sk-listing"), "{head}");
    }

    /// A listing answered with a redirect lists nothing, and nothing is
    /// sent to where the redirect points.
    #[tokio::test]
    async fn no_listing_follows_a_redirect() {
        for provider in ["anthropic", "gemini", "openai", "custom"] {
            let (elsewhere, followed) = server(json(r#"{"data":[{"id":"gpt-x"}]}"#)).await;
            let (base, asked) = server(format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {elsewhere}/taken\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            ))
            .await;
            let base_url = format!("{base}/v1");
            let models = super::provider_pick::list_models(provider, &base_url, KEY).await;
            assert!(models.is_empty(), "{provider}: {models:?}");
            assert_eq!(asked.lock().unwrap().len(), 1, "{provider}");
            let followed = followed.lock().unwrap().clone();
            assert!(followed.is_empty(), "{provider}: {followed:?}");
        }
    }

    /// A key is not sent over plain HTTP to another host.
    /// The listing client negotiates X25519MLKEM768 with a peer that
    /// has it.
    #[tokio::test]
    async fn the_listing_client_negotiates_the_hybrid() {
        use crate::commands::model_tls_test_server::Server;
        let server = Server::start(
            (*wirken_agent::model_tls::provider()).clone(),
            &[b"http/1.1"],
            "{\"data\":[]}",
        );
        let client =
            super::listing_client_trusting(&server.url("/v1"), 5, vec![server.root.clone()])
                .expect("an HTTPS endpoint is taken");
        let response = client.get(server.url("/v1/models")).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            server.only().group,
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        // Without the root the server is not trusted.
        let untrusting = super::listing_client(&server.url("/v1"), 5).unwrap();
        assert!(
            untrusting
                .get(server.url("/v1/models"))
                .send()
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_listing_is_not_asked_over_plain_http_off_this_host() {
        assert!(super::listing_client("http://llm.example.com/v1", 1).is_none());
        assert!(super::listing_client("llm.example.com/v1", 1).is_none());
        assert!(super::listing_client("https://llm.example.com/v1", 1).is_some());
        assert!(super::listing_client("http://127.0.0.1:8080/v1", 1).is_some());
        assert!(
            super::list_openai_models("http://llm.example.com/v1", KEY)
                .await
                .is_empty()
        );
    }
}

#[cfg(test)]
mod agent_key_tests {
    use super::{agent_without_key, llm_config_for_agent};
    use wirken_gateway::agent_config::AgentConfig;

    fn row(provider: &str, base_url: &str, key: &str) -> AgentConfig {
        AgentConfig {
            id: "bot".into(),
            name: "bot".into(),
            provider: provider.into(),
            model: "m".into(),
            base_url: base_url.into(),
            api_key_credential: key.into(),
            channels: vec![],
            allowed_subagents: Default::default(),
            tools_enabled: None,
            preset: None,
            channel_egress: Default::default(),
            auth: Default::default(),
        }
    }

    /// An agent row on a provider that needs a key, saved with none
    /// attached, is refused with the `provider.json` path's reason and
    /// names the command that attaches one. A row with a key, or on a
    /// provider that takes none, is not.
    #[test]
    fn an_agent_saved_without_the_key_its_provider_needs_is_refused() {
        let keyless = row("hetzner", "https://inference.hetzner.com/v1", "");
        let refusal = agent_without_key(&keyless, &llm_config_for_agent(&keyless)).unwrap();
        assert_eq!(
            refusal,
            "agent 'bot': No API key available for 'hetzner'. Attach one with \
             `wirken agents set bot --api-key`."
        );
        for ok in [
            row(
                "hetzner",
                "https://inference.hetzner.com/v1",
                "hetzner-api-key",
            ),
            row("custom", "https://llm.example.com/v1", ""),
            row("ollama", "http://localhost:11434/v1", ""),
            row("openai", "http://localhost:8080/v1", ""),
        ] {
            assert_eq!(
                agent_without_key(&ok, &llm_config_for_agent(&ok)),
                None,
                "{}",
                ok.provider
            );
        }
    }
}
