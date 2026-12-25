//! Hidden subcommand `wirken mcp-proxy`. Spawned by `wirken run` as a
//! sibling process; not intended to be invoked directly by users.
//!
//! The gateway hands the proxy its credentials on stdin, in the same
//! format adapters get theirs: the values its `mcp.json` entries
//! reference, OAuth credentials without their refresh token, and the
//! token that admits it to the gateway's refresh socket. The proxy never
//! opens the vault. All other wiring lives in `wirken_mcp_proxy::run()`.

use std::io::IsTerminal;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use wirken_mcp_proxy::credentials::{
    GATEWAY_SOCKET_ENV, GATEWAY_TOKEN_ENTRY, GatewayLink, PLACEHOLDERS_ENTRY, ProxyCredentials,
    SERVERS_ENTRY,
};
use zeroize::Zeroizing;

use super::adapter_handoff::Handoff;

pub async fn run() -> Result<()> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        bail!(
            "`wirken mcp-proxy` is started by `wirken run`, which hands it its credentials \
             on stdin; it does not run from a terminal"
        );
    }
    let mut entries = Handoff::read_from(stdin.lock())?.into_entries();
    let token = entries
        .remove(GATEWAY_TOKEN_ENTRY)
        .map(|t| Zeroizing::new(t.expose().to_string()));
    let socket = std::env::var_os(GATEWAY_SOCKET_ENV).map(PathBuf::from);
    let gateway = match (socket, token) {
        (Some(socket), Some(token)) => Some(GatewayLink::new(socket, token)),
        _ => None,
    };
    // Each credential resolves only for the server entries named here; a
    // hand-off without the list resolves none.
    let pins = entries
        .remove(SERVERS_ENTRY)
        .and_then(|p| serde_json::from_str(p.expose()).ok())
        .unwrap_or_default();
    let placeholders = entries
        .remove(PLACEHOLDERS_ENTRY)
        .and_then(|p| serde_json::from_str(p.expose()).ok())
        .unwrap_or_default();
    let credentials = ProxyCredentials::new(entries.into_iter().collect(), gateway)
        .with_pins(pins)
        .with_placeholders(placeholders);
    wirken_mcp_proxy::run(credentials)
        .await
        .context("MCP proxy exited with error")
}

/// `wirken mcp-proxy --supervise`: start the proxy as this process's
/// child, confined under Landlock, and answer its connects until it is
/// gone. The proxy's Unix connects reach only the gateway's refresh
/// socket, the container runtime's when a server runs in a container,
/// and the name lookup's. This process outlives the gateway, so a proxy
/// whose gateway was killed can still reach the container runtime to
/// remove its containers. The hand-off on stdin passes to the child
/// unread. A stop signal is passed on, and the child's exit status is
/// this process's. Where the confinement cannot be built, this process
/// becomes the proxy, keeping the pid the gateway knows.
#[cfg(target_os = "linux")]
pub async fn supervise() -> Result<()> {
    use std::os::unix::process::CommandExt as _;
    use tokio::signal::unix::{SignalKind, signal};

    let exe = std::env::current_exe().context("this program's path")?;
    let data_dir = wirken_gateway::config::GatewayConfig::default().data_dir;
    let refresh = std::env::var_os(GATEWAY_SOCKET_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| data_dir.join("sockets/mcp-refresh.sock"));
    let mut cmd = tokio::process::Command::new(&exe);
    cmd.arg("mcp-proxy").kill_on_drop(true);
    let confined = super::child_confine::confine(
        &mut cmd,
        &super::child_confine::mcp_proxy_rules(&data_dir, &exe),
        super::child_confine::mcp_proxy_sockets(&data_dir, &refresh),
        super::child_confine::mcp_proxy_ip_policy(&data_dir),
        std::sync::Arc::new(|_: &std::path::Path| {}),
    );
    let supervision = match confined {
        Ok(supervision) => supervision,
        Err(e) => {
            tracing::warn!("the MCP proxy runs without its Landlock rules: {e}");
            let err = std::process::Command::new(&exe).arg("mcp-proxy").exec();
            bail!("start the MCP proxy: {err}");
        }
    };
    let mut child = cmd.spawn().context("start the MCP proxy")?;
    if let Err(e) = supervision.start() {
        let _ = child.start_kill();
        bail!("the MCP proxy's connects: {e}");
    }
    let pid = child.id().unwrap_or(0) as libc::pid_t;
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let mut hup = signal(SignalKind::hangup())?;
    let status = loop {
        let forward = tokio::select! {
            status = child.wait() => break status?,
            _ = term.recv() => libc::SIGTERM,
            _ = int.recv() => libc::SIGINT,
            _ = hup.recv() => libc::SIGHUP,
        };
        if pid != 0 {
            // SAFETY: kill(2) on the child this process waits on.
            unsafe { libc::kill(pid, forward) };
        }
    };
    std::process::exit(status.code().unwrap_or(1));
}

/// Other systems have no confinement to supervise: the proxy runs.
#[cfg(not(target_os = "linux"))]
pub async fn supervise() -> Result<()> {
    run().await
}
