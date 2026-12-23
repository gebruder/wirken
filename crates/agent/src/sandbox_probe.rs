//! In-sandbox boundary probes for `wirken doctor --sandbox` and live
//! integration tests.
//!
//! Each probe executes a small POSIX command inside the configured
//! sandbox mode (with egress `none`) and reports `Pass`, `Fail`, or
//! `Skip` with a short explanation.

use std::path::Path;

use crate::sandbox::{SandboxConfig, SandboxMode};
use crate::tool::{ToolConfig, ToolRegistry};

/// Outcome of one boundary probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeStatus {
    Pass,
    Fail,
    Skip,
}

/// Result of one boundary probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    pub name: &'static str,
    pub status: ProbeStatus,
    pub detail: String,
}

/// Run all boundary probes inside the configured sandbox mode on this
/// host. `provider_host` is the configured LLM provider host (without
/// scheme or path), if any. `secret_values` are host-side secret strings
/// (e.g. `WIRKEN_VAULT_PASSPHRASE`) whose literal presence in the
/// sandbox environment is treated as a leak.
pub async fn run_boundary_probes(
    workspace: &Path,
    mut config: SandboxConfig,
    provider_host: Option<&str>,
    provider_port: u16,
    secret_values: &[&str],
) -> Vec<ProbeResult> {
    let mode = config.mode;
    // Run the probe command itself without file masks so landlock/off
    // modes can report actual probe outcomes rather than refusing to
    // launch the probe.
    config.masked_file_names.clear();
    config.hide_git = false;

    let tools = match ToolRegistry::new(
        workspace.to_path_buf(),
        ToolConfig {
            sandbox: config,
            ..Default::default()
        },
    ) {
        Ok(t) => t,
        Err(e) => {
            return vec![ProbeResult {
                name: "sandbox_init",
                status: ProbeStatus::Fail,
                detail: format!("could not construct tool registry: {e}"),
            }];
        }
    };

    let host_kernel = host_kernel_release();
    let mut results = Vec::with_capacity(4);

    // 1. Kernel differs from host (gvisor, kata).
    let kernel_out = run_probe_cmd(&tools, "uname -r 2>&1; dmesg 2>&1 | head -1").await;
    results.push(eval_kernel_probe(
        mode,
        host_kernel.as_deref(),
        kernel_out.as_deref().map_err(String::as_str),
    ));

    // 2. Egress refused under none.
    let egress_script = connect_probe_script("93.184.216.34", 443);
    let egress_out = run_probe_cmd(&tools, &egress_script).await;
    results.push(eval_egress_probe(
        mode,
        egress_out.as_deref().map_err(String::as_str),
    ));

    // 3. No vault material or provider key in the environment.
    let env_out = run_probe_cmd(&tools, "env").await;
    results.push(eval_env_probe(
        env_out.as_deref().map_err(String::as_str),
        secret_values,
    ));

    // 4. Provider host unreachable.
    results.push(match provider_host {
        Some(host) if !host.is_empty() => {
            let script = connect_probe_script(host, provider_port);
            let out = run_probe_cmd(&tools, &script).await;
            eval_provider_probe(host, provider_port, out.as_deref().map_err(String::as_str))
        }
        _ => ProbeResult {
            name: "provider_host_unreachable",
            status: ProbeStatus::Skip,
            detail: "no provider host configured".into(),
        },
    });

    results
}

async fn run_probe_cmd(tools: &ToolRegistry, command: &str) -> Result<String, String> {
    let args = serde_json::json!({ "command": command }).to_string();
    tools
        .execute("exec", &args)
        .await
        .map(|r| r.output)
        .map_err(|e| e.to_string())
}

fn connect_probe_script(host: &str, port: u16) -> String {
    // Only allow characters valid in hostnames / IP literals.
    let safe_host: String = host
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
        .collect();
    // Try standard clients that may exist in the image; fall back to
    // checking /proc/net/route for a default route inside a container
    // when no network client is installed.
    format!(
        "if command -v curl >/dev/null 2>&1; then \
           if curl -sS --connect-timeout 2 --max-time 3 http://{safe_host}:{port}/ >/dev/null 2>&1; then \
             echo CONNECT=OK; else echo CONNECT=REFUSED; fi; \
         elif command -v python3 >/dev/null 2>&1; then \
           if python3 -c \"import socket; s=socket.create_connection(('{safe_host}',{port}),2); s.close()\" >/dev/null 2>&1; then \
             echo CONNECT=OK; else echo CONNECT=REFUSED; fi; \
         elif command -v perl >/dev/null 2>&1; then \
           if perl -MSocket -e \"socket(S,PF_INET,SOCK_STREAM,getprotobyname('tcp')) or exit 1; \
             \\$a=inet_aton('{safe_host}') or exit 1; alarm 2; \
             connect(S,pack_sockaddr_in({port},\\$a)) or exit 1;\" >/dev/null 2>&1; then \
             echo CONNECT=OK; else echo CONNECT=REFUSED; fi; \
         elif [ -r /proc/net/route ]; then \
           if grep -qE '^[^ ]+[[:space:]]+00000000[[:space:]]' /proc/net/route; then \
             echo ROUTE=DEFAULT; else echo ROUTE=NONE; fi; \
         else \
           echo CONNECT=UNKNOWN; \
         fi"
    )
}

#[cfg(unix)]
fn host_kernel_release() -> Option<String> {
    let out = std::process::Command::new("uname")
        .arg("-r")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(not(unix))]
fn host_kernel_release() -> Option<String> {
    None
}

/// Evaluate the kernel divergence probe.
pub fn eval_kernel_probe(
    mode: SandboxMode,
    host_kernel: Option<&str>,
    output: Result<&str, &str>,
) -> ProbeResult {
    let name = "kernel_differs_from_host";
    if !matches!(mode, SandboxMode::GVisor | SandboxMode::Kata) {
        return ProbeResult {
            name,
            status: ProbeStatus::Skip,
            detail: format!("mode {} shares the host kernel", mode.config_name()),
        };
    }
    let out = match output {
        Ok(s) => s,
        Err(e) => {
            return ProbeResult {
                name,
                status: ProbeStatus::Fail,
                detail: format!("sandbox exec failed: {e}"),
            };
        }
    };
    let sandbox_kernel = out.lines().next().unwrap_or("").trim();
    let gvisor_banner = mode == SandboxMode::GVisor && out.contains("Starting gVisor");
    let differs = host_kernel.is_some_and(|h| !h.is_empty() && h != sandbox_kernel);
    if gvisor_banner || differs {
        let host = host_kernel.unwrap_or("unknown");
        ProbeResult {
            name,
            status: ProbeStatus::Pass,
            detail: format!("sandbox kernel '{sandbox_kernel}' differs from host '{host}'"),
        }
    } else {
        ProbeResult {
            name,
            status: ProbeStatus::Fail,
            detail: format!(
                "sandbox kernel '{sandbox_kernel}' did not differ from host '{}'",
                host_kernel.unwrap_or("unknown")
            ),
        }
    }
}

/// Evaluate the egress-refused-under-none probe.
pub fn eval_egress_probe(mode: SandboxMode, output: Result<&str, &str>) -> ProbeResult {
    let name = "egress_refused_under_none";
    let out = match output {
        Ok(s) => s,
        Err(e) => {
            return ProbeResult {
                name,
                status: ProbeStatus::Fail,
                detail: format!("sandbox exec failed: {e}"),
            };
        }
    };
    if out.contains("CONNECT=REFUSED") {
        ProbeResult {
            name,
            status: ProbeStatus::Pass,
            detail: "outbound connect to 93.184.216.34:443 was refused".into(),
        }
    } else if out.contains("ROUTE=NONE")
        && matches!(
            mode,
            SandboxMode::GVisor | SandboxMode::Kata | SandboxMode::ExecOnly
        )
    {
        ProbeResult {
            name,
            status: ProbeStatus::Pass,
            detail: "container has no default route in /proc/net/route".into(),
        }
    } else if out.contains("CONNECT=OK") {
        ProbeResult {
            name,
            status: ProbeStatus::Fail,
            detail: "outbound connect to 93.184.216.34:443 succeeded".into(),
        }
    } else {
        ProbeResult {
            name,
            status: ProbeStatus::Fail,
            detail: format!("could not prove egress refused: {}", out.trim()),
        }
    }
}

/// Evaluate the environment-leak probe.
pub fn eval_env_probe(output: Result<&str, &str>, secret_values: &[&str]) -> ProbeResult {
    const SENSITIVE_KEYS: &[&str] = &[
        "WIRKEN_VAULT_PASSPHRASE",
        "WIRKEN_AUDIT_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "AWS_SESSION_TOKEN",
        "GOOGLE_APPLICATION_CREDENTIALS",
    ];
    let name = "no_vault_or_provider_key_in_env";
    let out = match output {
        Ok(s) => s,
        Err(e) => {
            return ProbeResult {
                name,
                status: ProbeStatus::Fail,
                detail: format!("sandbox exec failed: {e}"),
            };
        }
    };
    let mut leaks = Vec::new();
    for line in out.lines() {
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let upper = key.to_ascii_uppercase();
        if SENSITIVE_KEYS.contains(&upper.as_str())
            || upper.ends_with("_API_KEY")
            || upper.starts_with("WIRKEN_VAULT_")
        {
            leaks.push(format!("env var {key}"));
        } else if secret_values
            .iter()
            .any(|s| s.len() >= 6 && val.contains(s))
        {
            leaks.push(format!("value matching host secret in {key}"));
        }
    }
    if leaks.is_empty() {
        ProbeResult {
            name,
            status: ProbeStatus::Pass,
            detail: "no vault material or provider key found in environment".into(),
        }
    } else {
        ProbeResult {
            name,
            status: ProbeStatus::Fail,
            detail: format!("leaked: {}", leaks.join(", ")),
        }
    }
}

/// Evaluate the provider-host-unreachable probe.
pub fn eval_provider_probe(host: &str, port: u16, output: Result<&str, &str>) -> ProbeResult {
    let name = "provider_host_unreachable";
    let out = match output {
        Ok(s) => s,
        Err(e) => {
            return ProbeResult {
                name,
                status: ProbeStatus::Fail,
                detail: format!("sandbox exec failed: {e}"),
            };
        }
    };
    if out.contains("CONNECT=REFUSED") || out.contains("ROUTE=NONE") {
        ProbeResult {
            name,
            status: ProbeStatus::Pass,
            detail: format!("{host}:{port} is unreachable from the sandbox"),
        }
    } else if out.contains("CONNECT=OK") {
        ProbeResult {
            name,
            status: ProbeStatus::Fail,
            detail: format!("{host}:{port} was reachable from the sandbox"),
        }
    } else {
        ProbeResult {
            name,
            status: ProbeStatus::Fail,
            detail: format!("could not prove {host}:{port} unreachable: {}", out.trim()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_probe_checks_divergence_for_gvisor_and_kata() {
        assert_eq!(
            eval_kernel_probe(
                SandboxMode::GVisor,
                Some("6.8.0"),
                Ok("4.4.0\nStarting gVisor\n")
            )
            .status,
            ProbeStatus::Pass
        );
        assert_eq!(
            eval_kernel_probe(SandboxMode::Kata, Some("6.8.0"), Ok("6.1.0-kata\n")).status,
            ProbeStatus::Pass
        );
        assert_eq!(
            eval_kernel_probe(SandboxMode::GVisor, Some("6.8.0"), Ok("6.8.0\n")).status,
            ProbeStatus::Fail
        );
        assert_eq!(
            eval_kernel_probe(SandboxMode::ExecOnly, Some("6.8.0"), Ok("6.8.0\n")).status,
            ProbeStatus::Skip
        );
    }

    #[test]
    fn env_probe_catches_keys_and_secret_values() {
        assert_eq!(
            eval_env_probe(Ok("PATH=/usr/bin\nHOME=/tmp\n"), &["hunter2"]).status,
            ProbeStatus::Pass
        );
        assert_eq!(
            eval_env_probe(Ok("OPENAI_API_KEY=sk-123\n"), &[]).status,
            ProbeStatus::Fail
        );
        assert_eq!(
            eval_env_probe(Ok("WIRKEN_VAULT_PASSPHRASE=abc\n"), &[]).status,
            ProbeStatus::Fail
        );
        assert_eq!(
            eval_env_probe(Ok("CUSTOM=prefix-secretval-suffix\n"), &["secretval"]).status,
            ProbeStatus::Fail
        );
    }

    #[test]
    fn egress_and_provider_probes_fail_on_connect_ok() {
        assert_eq!(
            eval_egress_probe(SandboxMode::GVisor, Ok("CONNECT=REFUSED\n")).status,
            ProbeStatus::Pass
        );
        assert_eq!(
            eval_egress_probe(SandboxMode::GVisor, Ok("ROUTE=NONE\n")).status,
            ProbeStatus::Pass
        );
        assert_eq!(
            eval_egress_probe(SandboxMode::GVisor, Ok("CONNECT=OK\n")).status,
            ProbeStatus::Fail
        );
        assert_eq!(
            eval_provider_probe("api.openai.com", 443, Ok("CONNECT=OK\n")).status,
            ProbeStatus::Fail
        );
        assert_eq!(
            eval_provider_probe("api.openai.com", 443, Ok("CONNECT=REFUSED\n")).status,
            ProbeStatus::Pass
        );
    }
}
