use anyhow::Result;

use super::config;
use wirken_audit::{AlarmLog, AlarmVerifyStatus, AuditLog, VerifyResult};
use wirken_gateway::adapter_registry::AdapterRegistry;
use wirken_mcp_proxy::mcp_config::{McpConfig, McpServerConfig, StdioSandbox};
use wirken_mcp_proxy::mcp_signing::{McpVerifyResult, bundled_mcp_pubkey, verify_mcp_entry};
use wirken_vault::probe_keychain;

pub async fn run(sandbox: bool) -> Result<()> {
    if sandbox {
        return run_sandbox_probes().await;
    }
    println!();
    println!("  wirken doctor");
    println!("  ─────────────");
    println!();

    let cfg = config();
    let mut issues = 0;

    // Check data directory
    print_check("Data directory", &cfg.data_dir.display().to_string());
    if !cfg.data_dir.exists() {
        print_warn("  Data directory does not exist. Run `wirken setup`.");
        issues += 1;
    } else {
        print_ok();
    }

    // Check provider config
    let provider_path = cfg.data_dir.join("provider.json");
    print_check("AI provider", "provider.json");
    if provider_path.exists() {
        let content = std::fs::read_to_string(&provider_path).unwrap_or_default();
        let json: serde_json::Value = serde_json::from_str(&content).unwrap_or_default();
        let provider = json["provider"].as_str().unwrap_or("unknown");
        let model = json["model"].as_str().unwrap_or("unknown");
        print_ok();
        println!("    {provider}/{model}");
    } else {
        print_warn("  Not configured. Run `wirken setup`.");
        issues += 1;
    }

    // Check vault
    print_check(
        "Credential vault",
        &cfg.vault_db_path().display().to_string(),
    );
    if cfg.vault_db_path().exists() {
        print_ok();
    } else {
        print_warn("  No credentials stored yet.");
    }

    // Check adapters
    print_check(
        "Adapter registry",
        &cfg.adapters_db_path().display().to_string(),
    );
    if cfg.adapters_db_path().exists() {
        match AdapterRegistry::open(&cfg.adapters_db_path()) {
            Ok(reg) => {
                let adapters = reg.list();
                print_ok();
                if adapters.is_empty() {
                    println!("    No channels configured.");
                } else {
                    for a in &adapters {
                        println!("    {} ({})", a.adapter_id, a.channel);
                    }
                }
            }
            Err(e) => {
                print_fail(&format!("  {e}"));
                issues += 1;
            }
        }
    } else {
        print_warn("  No channels configured.");
    }

    // Check MCP signing posture
    let mcp_path = cfg.data_dir.join("mcp.json");
    print_check("MCP signing", &mcp_path.display().to_string());
    if !mcp_path.exists() {
        print_ok();
        println!("    No MCP servers configured.");
    } else {
        match McpConfig::load(&mcp_path) {
            Ok(mcp_cfg) if mcp_cfg.servers.is_empty() => {
                print_ok();
                println!("    No MCP servers configured.");
            }
            Ok(mcp_cfg) => {
                let bundled_root = bundled_mcp_pubkey();
                let mut invalid = 0usize;
                let mut unsigned = 0usize;
                let mut signed = 0usize;
                let mut entries: Vec<(&String, &McpServerConfig)> =
                    mcp_cfg.servers.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(b.0));
                let mut details: Vec<String> = Vec::new();
                for (name, entry) in entries {
                    let (sig, key, delegation) = match entry {
                        McpServerConfig::Stdio {
                            signature,
                            signer_key,
                            signer_key_delegation,
                            ..
                        }
                        | McpServerConfig::Http {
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
                    match verify_mcp_entry(name, entry, sig, key, delegation, bundled_root.as_ref())
                    {
                        McpVerifyResult::Valid { signer } => {
                            signed += 1;
                            #[allow(
                                clippy::string_slice,
                                reason = "signer is key hex the ASCII-checked decoder accepted as 32 bytes: 64 ASCII chars"
                            )]
                            details.push(format!("{name}: valid (signer {}...)", &signer[..16]));
                        }
                        McpVerifyResult::Invalid => {
                            invalid += 1;
                            details.push(format!("{name}: INVALID"));
                        }
                        McpVerifyResult::Unsigned => {
                            unsigned += 1;
                            details.push(format!("{name}: unsigned"));
                        }
                    }
                }

                if invalid > 0 {
                    print_fail(&format!("  {invalid} MCP entry signature(s) invalid"));
                    issues += 1;
                } else if unsigned > 0 && bundled_root.is_some() {
                    print_warn(&format!(
                        "  {unsigned} MCP entry/entries unsigned under anchored build; \
                         set WIRKEN_ALLOW_UNSIGNED_MCP=1 to load anyway (logged on every spawn)"
                    ));
                } else {
                    print_ok();
                    if bundled_root.is_none() {
                        println!(
                            "    No MCP anchor in this build (default posture). \
                             Signed entries verify against their inline signer_key; \
                             unsigned entries load."
                        );
                    }
                }
                if signed > 0 || unsigned > 0 || invalid > 0 {
                    for d in details.iter().take(5) {
                        println!("    {d}");
                    }
                    if details.len() > 5 {
                        println!("    ... and {} more", details.len() - 5);
                    }
                }
            }
            Err(e) => {
                print_fail(&format!("  {e}"));
                issues += 1;
            }
        }
    }

    // Check that every stdio MCP server can start: the proxy refuses one
    // with no sandbox block rather than run it on the host.
    if let Ok(mcp_cfg) = McpConfig::load(&mcp_path) {
        let mut names: Vec<&String> = mcp_cfg.servers.keys().collect();
        names.sort();
        let (mut refused, mut unsandboxed) = (Vec::new(), Vec::new());
        for name in names {
            let McpServerConfig::Stdio { sandbox, .. } = &mcp_cfg.servers[name] else {
                continue;
            };
            match sandbox.as_deref() {
                None | Some(StdioSandbox::Invalid(_)) => refused.push(name.as_str()),
                Some(StdioSandbox::Off(_)) => unsandboxed.push(name.as_str()),
                Some(StdioSandbox::Container(_)) => {}
            }
        }
        print_check("MCP sandbox", &mcp_path.display().to_string());
        if !refused.is_empty() {
            print_fail(&format!(
                "  {} will not start: a stdio server needs a sandbox block. Add one naming \
                 its image, or set \"sandbox\": \"off\", then re-sign (wirken mcp sign)",
                refused.join(", ")
            ));
            issues += 1;
        } else if !unsandboxed.is_empty() {
            print_warn(&format!(
                "  {} run on the host unsandboxed (\"sandbox\": \"off\")",
                unsandboxed.join(", ")
            ));
        } else {
            print_ok();
        }
    }

    // Check audit log
    print_check("Audit log", &cfg.audit_db_path().display().to_string());
    if cfg.audit_db_path().exists() {
        match AuditLog::open(&cfg.audit_db_path()) {
            Ok(log) => match log.verify() {
                Ok(VerifyResult::Ok {
                    rows_verified,
                    signed_heads_count,
                    ..
                }) => {
                    print_ok();
                    println!(
                        "    {rows_verified} events, hash chain intact, \
                         {signed_heads_count} signed chain heads."
                    );
                }
                Ok(VerifyResult::Empty) => {
                    print_ok();
                    println!("    Empty.");
                }
                Ok(VerifyResult::Broken {
                    session_id, seq, ..
                }) => {
                    print_fail(&format!(
                        "  Hash chain broken at session {session_id} seq {seq}!"
                    ));
                    issues += 1;
                }
                Ok(VerifyResult::SignatureInvalid {
                    session_id,
                    seq,
                    signing_key_id,
                    ..
                }) => {
                    print_fail(&format!(
                        "  Chain head signature invalid at session {session_id} seq {seq} \
                         (key {signing_key_id})"
                    ));
                    issues += 1;
                }
                Ok(VerifyResult::MissingChainHead { session_id, .. }) => {
                    // Doctor runs in transition mode (no
                    // --require-signed), so this branch is reachable
                    // only when the verifier's caller asked for it.
                    print_fail(&format!("  Session {session_id} has no signed chain heads"));
                    issues += 1;
                }
                Err(e) => {
                    print_fail(&format!("  {e}"));
                    issues += 1;
                }
            },
            Err(e) => {
                print_fail(&format!("  {e}"));
                issues += 1;
            }
        }

        // Attestation chain check across all sessions.
        print_check("Attestation chain", "all sessions");
        match AuditLog::open(&cfg.audit_db_path()) {
            Ok(log) => match log.list_session_ids() {
                Ok(ids) => {
                    let session_log = log.session_log();
                    // The verifying keys come from each agent's
                    // configured identity on disk, never from the
                    // attestation row.
                    let data_dir = cfg.data_dir.clone();
                    let resolve_log = session_log.clone();
                    let resolve = move |sid: &str| {
                        let agent = super::audit::agent_for_session(resolve_log.as_ref(), sid);
                        wirken_agent::identity::load_attestation_keys(&data_dir, &agent)
                            .ok()
                            .flatten()
                    };
                    match wirken_agent::attestation::verify_recent_attestations(
                        session_log.as_ref(),
                        &ids,
                        &resolve,
                    ) {
                        Ok(wirken_agent::attestation::RecentAttestationResult::Ok {
                            sessions_checked,
                            attestations_verified,
                            attestations_hybrid,
                            attestations_classical,
                            sessions_unpinned,
                            attestations_unpinned,
                        }) => {
                            if sessions_unpinned == 0 {
                                print_ok();
                            } else {
                                print_fail(&format!(
                                    "  {sessions_unpinned} sessions ({attestations_unpinned} \
                                     attestations) have no configured identity, or no \
                                     ML-DSA-65 public key, to pin them to"
                                ));
                                issues += 1;
                            }
                            println!(
                                "    {sessions_checked} sessions, \
                                 {attestations_verified} attestation signatures verified \
                                 against the agent's configured identity."
                            );
                            println!(
                                "    {attestations_hybrid} carry Ed25519 and ML-DSA-65 \
                                 signatures, {attestations_classical} carry Ed25519 alone."
                            );
                        }
                        Ok(other) => {
                            print_fail(&format!("  {other:?}"));
                            issues += 1;
                        }
                        Err(e) => {
                            print_fail(&format!("  {e}"));
                            issues += 1;
                        }
                    }
                }
                Err(e) => {
                    print_fail(&format!("  list session ids: {e}"));
                    issues += 1;
                }
            },
            Err(e) => {
                print_fail(&format!("  {e}"));
                issues += 1;
            }
        }
    } else {
        print_ok();
        println!("    Not created yet (starts on first event).");
    }

    // Out-of-chain alarm log. Surfaces continuous-verify integrity
    // alarms even when the in-chain audit row was tampered along
    // with the rest of the chain. Try to load the HMAC signing key
    // from the keychain; on success, doctor shows per-record verify
    // status. On failure (missing OS keychain, no passphrase
    // available), doctor reads in unsigned mode and surfaces the
    // posture.
    let alarm_log = {
        let kc = probe_keychain(&cfg.data_dir, String::new);
        match wirken_vault::load_or_create_alarm_log_key(kc.as_ref()) {
            Ok(key) => AlarmLog::with_signing_key(&cfg.data_dir, key),
            Err(_) => AlarmLog::new(&cfg.data_dir),
        }
    };
    print_check("Audit alarm log", &alarm_log.path().display().to_string());
    let signed = alarm_log.is_signed();
    match alarm_log.read_all() {
        Ok(records) if records.is_empty() => {
            print_ok();
            println!("    No alarms.");
            if !signed {
                println!(
                    "    Note: HMAC key unavailable; running in unsigned-read mode. \
                     Records will show as NoKey or Unsigned when present."
                );
            }
        }
        Ok(records) => {
            let tampered = records
                .iter()
                .filter(|v| v.status == AlarmVerifyStatus::Tampered)
                .count();
            if tampered > 0 {
                print_fail(&format!(
                    "  {} alarm(s); {tampered} TAMPERED",
                    records.len()
                ));
            } else {
                print_fail(&format!("  {} integrity alarm(s) on file", records.len()));
            }
            for v in records.iter().take(5) {
                let r = &v.record;
                let badge = match v.status {
                    AlarmVerifyStatus::Verified => "[verified]",
                    AlarmVerifyStatus::NoKey => "[no-key]",
                    AlarmVerifyStatus::Unsigned => "[unsigned]",
                    AlarmVerifyStatus::Tampered => "[TAMPERED]",
                };
                println!(
                    "    {badge} [{}] {} session={} seq={} expected={} actual={}",
                    r.timestamp,
                    r.alarm_type,
                    r.session_id.as_deref().unwrap_or("-"),
                    r.seq.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    r.expected_hash.as_deref().unwrap_or("-"),
                    r.actual_hash.as_deref().unwrap_or("-"),
                );
            }
            if records.len() > 5 {
                println!("    ... and {} more", records.len() - 5);
            }
            if !signed {
                println!(
                    "    Note: HMAC key unavailable; integrity verdicts shown as \
                     NoKey reflect the reader's posture, not the writer's."
                );
            }
            issues += 1;
        }
        Err(e) => {
            print_fail(&format!("  {e}"));
            issues += 1;
        }
    }

    // Check sandbox runtimes
    print_check("Docker runtime", "sandbox");
    match wirken_agent::sandbox::detect_runtime().await {
        Some(rt) => {
            print_ok();
            println!("    {rt}");

            // Check gVisor
            print_check("gVisor (runsc)", "sandbox");
            if wirken_agent::sandbox::detect_gvisor().await {
                print_ok();
                println!("    Available as Docker runtime");
            } else {
                print_ok();
                println!("    Not installed (optional)");
            }

            // Kata Containers, for sandbox mode `kata`.
            print_check("Kata Containers (kata)", "sandbox");
            print_ok();
            if wirken_agent::sandbox::detect_kata().await {
                println!(
                    "    Available as Docker runtime: sandbox mode kata runs exec in a virtual \
                     machine"
                );
            } else {
                println!("    Not installed (optional)");
            }
        }
        None => {
            print_ok();
            println!("    Not available (sandbox features disabled)");
        }
    }

    // Landlock, for sandbox mode `landlock`.
    print_check("Landlock", "sandbox");
    print_ok();
    println!("    {}", landlock_words());

    println!();
    if issues == 0 {
        println!("  All checks passed.");
    } else {
        println!("  {issues} issue(s) found.");
    }
    println!();

    Ok(())
}

/// The Landlock ABI this kernel offers, against what sandbox mode
/// `landlock` needs, and whether it may make a user and network
/// namespace.
fn landlock_words() -> String {
    #[cfg(target_os = "linux")]
    {
        let abi = wirken_sandbox::confine::abi();
        let need = wirken_sandbox::confine::REQUIRED_ABI;
        if abi == 0 {
            return format!("not offered by this kernel; sandbox mode landlock needs ABI {need}");
        }
        let fits = if abi >= need {
            format!(
                "sandbox mode landlock runs exec and proxy run clients with it (needs ABI \
                 {need})"
            )
        } else {
            format!("sandbox mode landlock needs ABI {need} and refuses exec")
        };
        let namespaces = if wirken_agent::landlock_exec::namespaces() {
            "unprivileged user and network namespaces allowed"
        } else {
            "unprivileged user and network namespaces refused by the kernel"
        };
        let egress = match wirken_sandbox::confine::connect_supervision() {
            Ok(()) => "allowlist egress served by answering each connect".to_string(),
            Err(e) => format!("allowlist egress refused: {e}"),
        };
        format!("ABI {abi}: {fits}; {namespaces}; {egress}")
    }
    #[cfg(not(target_os = "linux"))]
    {
        "a Linux interface; not on this system".to_string()
    }
}

fn print_check(name: &str, _detail: &str) {
    print!("  {name:.<30} ");
}

fn print_ok() {
    println!("OK");
}

fn print_warn(msg: &str) {
    println!("WARN");
    println!("  {msg}");
}

fn print_fail(msg: &str) {
    println!("FAIL");
    println!("  {msg}");
}

async fn run_sandbox_probes() -> Result<()> {
    use wirken_agent::sandbox_probe::{ProbeStatus, run_boundary_probes};

    println!();
    println!("  wirken doctor --sandbox");
    println!("  ───────────────────────");
    println!();

    let cfg = config();
    let sandbox_cfg = super::load_sandbox_config(&cfg.data_dir)?;
    println!("  Mode: {}", sandbox_cfg.mode.config_name());
    println!();

    let (provider_host, provider_port) = provider_host_and_port(&cfg.data_dir);
    let env_passphrase = std::env::var("WIRKEN_VAULT_PASSPHRASE").ok();
    let secrets: Vec<&str> = env_passphrase.as_deref().into_iter().collect();
    let workspace =
        std::env::temp_dir().join(format!("wirken-sandbox-probe-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&workspace)?;
    struct CleanDir(std::path::PathBuf);
    impl Drop for CleanDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _clean = CleanDir(workspace.clone());

    let results = run_boundary_probes(
        &workspace,
        sandbox_cfg,
        provider_host.as_deref(),
        provider_port,
        &secrets,
    )
    .await;

    let mut failed = 0usize;
    for r in &results {
        print_check(r.name, "");
        match r.status {
            ProbeStatus::Pass => {
                println!("PASS");
                println!("    {}", r.detail);
            }
            ProbeStatus::Skip => {
                println!("SKIP");
                println!("    {}", r.detail);
            }
            ProbeStatus::Fail => {
                println!("FAIL");
                println!("    {}", r.detail);
                failed += 1;
            }
        }
    }
    println!();
    if failed > 0 {
        anyhow::bail!("{failed} sandbox boundary probe(s) failed");
    }
    println!("  All sandbox boundary probes passed.");
    println!();
    Ok(())
}

fn provider_host_and_port(data_dir: &std::path::Path) -> (Option<String>, u16) {
    let Ok(content) = std::fs::read_to_string(data_dir.join("provider.json")) else {
        return (None, 443);
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&content) else {
        return (None, 443);
    };
    let base_url = json["base_url"].as_str().unwrap_or("");
    if let Ok(parsed) = url::Url::parse(base_url)
        && let Some(host) = parsed.host_str()
    {
        return (
            Some(host.to_string()),
            parsed.port_or_known_default().unwrap_or(443),
        );
    }
    let default_host = match json["provider"].as_str().unwrap_or("") {
        "anthropic" => Some("api.anthropic.com".to_string()),
        "openai" => Some("api.openai.com".to_string()),
        "gemini" => Some("generativelanguage.googleapis.com".to_string()),
        _ => None,
    };
    (default_host, 443)
}
