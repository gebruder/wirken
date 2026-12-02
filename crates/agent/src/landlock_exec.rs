//! One `exec` under sandbox mode `landlock`: the command runs on the
//! host as a child confined before it execs.
//!
//! It may read and execute the system's directories, read and write the
//! workspace and a temporary directory of its own, write `/dev/null`,
//! and nothing else: not the data directory, not the operator's home,
//! not `/proc`. It opens no socket of any family, a Unix one included.
//! Where the kernel lets an unprivileged process make them, it gets a
//! user and a network namespace of its own; where `sandbox.json` names a
//! delegated `cgroup_parent`, a cgroup of its own with the memory and
//! process limits.
//!
//! Under a channel whose egress is an allowlist, it may open IPv4 and
//! IPv6 stream sockets and nothing else, and every `connect` it makes is
//! answered by the gateway with a socket of the gateway's own, connected
//! to a listener the gateway serves as the egress sidecar does, asking
//! the exec's broker for every request. Wherever the command dials, it
//! reaches that listener; the proxy variables name it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use wirken_sandbox::confine::{
    ConnectPolicy, ConnectSupervisor, ConnectTargets, Network, NotifyChannel, Prepared, Rules,
};

/// The address the proxy variables name. Every connect is answered by
/// the gateway, so it is a name, not where the bytes go.
pub const PROXY_ADDR: &str = "127.0.0.1:3128";

/// Whether this kernel lets an unprivileged process make a user and a
/// network namespace, asked once.
pub fn namespaces() -> bool {
    static ALLOWED: OnceLock<bool> = OnceLock::new();
    *ALLOWED.get_or_init(wirken_sandbox::confine::namespaces_allowed)
}

/// Whether `parent` is a cgroup a confined exec can be limited under,
/// or why not.
pub fn cgroup_usable(parent: &Path) -> Result<(), String> {
    let controllers = std::fs::read_to_string(parent.join("cgroup.subtree_control"))
        .map_err(|e| format!("{}: {e}", parent.display()))?;
    for needed in ["memory", "pids"] {
        if !controllers.split_whitespace().any(|c| c == needed) {
            return Err(format!(
                "{} does not delegate the {needed} controller",
                parent.display()
            ));
        }
    }
    Ok(())
}

/// What one confined `exec` holds until its command ends: the
/// confinement, its temporary directory and its cgroup, the last two
/// removed when it is dropped.
pub struct Confined {
    prepared: Arc<Prepared>,
    tmp: tempfile::TempDir,
    cgroup: Option<PathBuf>,
    workspace: PathBuf,
    /// Where the notify descriptor comes back, under an allowlist
    /// channel.
    channel: Option<NotifyChannel>,
}

impl Confined {
    /// The confinement for one exec in `workspace`; with `egress`, its
    /// connects answered by the gateway.
    pub fn new(
        workspace: &Path,
        config: &crate::sandbox::SandboxConfig,
        egress: bool,
    ) -> Result<Self, String> {
        let tmp = tempfile::Builder::new()
            .prefix("wirken-exec-")
            .tempdir()
            .map_err(|e| format!("the exec's temporary directory: {e}"))?;
        let cgroup = config.cgroup_parent.as_ref().and_then(|parent| {
            let name = format!("wirken-exec-{}", uuid::Uuid::new_v4().simple());
            match wirken_sandbox::confine::cgroup_for(
                parent,
                &name,
                u64::try_from(config.memory_bytes).unwrap_or(u64::MAX),
                u64::try_from(config.pids_limit).unwrap_or(u64::MAX),
            ) {
                Ok(path) => Some(path),
                Err(e) => {
                    tracing::warn!("landlock exec runs without its cgroup limits: {e}");
                    None
                }
            }
        });
        let workspace = workspace
            .canonicalize()
            .unwrap_or_else(|_| workspace.to_path_buf());
        let rules = Rules {
            read_exec: wirken_sandbox::confine::system(),
            read_write: vec![
                workspace.clone(),
                tmp.path().to_path_buf(),
                PathBuf::from("/dev/null"),
            ],
            network: if egress {
                Network::Proxied
            } else {
                Network::None
            },
        };
        let channel = if egress {
            Some(NotifyChannel::new().map_err(|e| format!("notify channel: {e}"))?)
        } else {
            None
        };
        let prepared = Prepared::new(&rules, cgroup.as_deref(), namespaces(), channel.as_ref())?;
        Ok(Self {
            prepared: Arc::new(prepared),
            tmp,
            cgroup,
            workspace,
            channel,
        })
    }

    /// The spawned child's notify descriptor, under an allowlist
    /// channel.
    pub fn take_notify(&mut self) -> Option<Result<std::os::fd::OwnedFd, String>> {
        let channel = self.channel.take()?;
        Some(
            channel
                .receive(std::time::Duration::from_secs(10))
                .map_err(|e| format!("the exec's connect supervision: {e}")),
        )
    }

    /// Set the command's home and temporary directory, and have it
    /// confined between fork and exec.
    pub fn prepare(&self, cmd: &mut tokio::process::Command) {
        cmd.env("HOME", &self.workspace);
        cmd.env("TMPDIR", self.tmp.path());
        if self.channel.is_some() {
            let url = format!("http://{PROXY_ADDR}");
            for name in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
                cmd.env(name, &url);
            }
            // An inherited NO_PROXY would carve holes in the allowlist.
            cmd.env("NO_PROXY", "");
            cmd.env("no_proxy", "");
        }
        let prepared = self.prepared.clone();
        // SAFETY: Prepared::apply makes system calls only and is written
        // for the window between fork and exec.
        unsafe {
            cmd.pre_exec(move || prepared.apply());
        }
    }
}

impl Drop for Confined {
    fn drop(&mut self) {
        if let Some(cgroup) = &self.cgroup {
            wirken_sandbox::confine::remove_cgroup(cgroup);
        }
    }
}

/// One landlock exec's egress: its broker, on a socket in a directory
/// of its own, the sidecar serving a listener on the gateway's loopback,
/// and the supervisor that answers the command's every `connect` with a
/// socket connected to that listener. All end when it is dropped, and
/// the broker then records the requests turned away before asking.
pub struct EgressHold {
    broker: wirken_sandbox::egress::EgressBroker,
    _dir: tempfile::TempDir,
    sidecar: Option<tokio::task::JoinHandle<()>>,
    /// The listener for the exec's granted credentials.
    injects: Option<tokio::task::JoinHandle<()>>,
    supervisor: Option<ConnectSupervisor>,
}

impl EgressHold {
    /// Bind the broker for `decider`.
    pub async fn bind(
        decider: Arc<dyn wirken_sandbox::egress::EgressDecider>,
    ) -> Result<Self, String> {
        let dir = tempfile::Builder::new()
            .prefix("wirken-egress-")
            .tempdir()
            .map_err(|e| format!("the egress socket directory: {e}"))?;
        let broker = wirken_sandbox::egress::EgressBroker::bind(
            dir.path().join("broker.sock"),
            decider,
            None,
            0o600,
        )
        .await
        .map_err(|e| format!("bind the egress broker: {e}"))?;
        Ok(Self {
            broker,
            _dir: dir,
            sidecar: None,
            injects: None,
            supervisor: None,
        })
    }

    /// Serve the sidecar, wait until it has told the broker it is up,
    /// and answer the command's connects from `notify`: one naming an
    /// address in `direct` is connected there, one naming
    /// `127.0.0.1:<relay port>` to `inject` where there is one, every
    /// other to the sidecar.
    pub async fn serve(
        &mut self,
        notify: std::os::fd::OwnedFd,
        direct: Vec<std::net::SocketAddrV4>,
        inject: Option<Arc<dyn wirken_sandbox::egress::InjectRoute>>,
    ) -> Result<(), String> {
        // The sockets put in the command's place, by local address: each
        // listener here admits those alone, each once.
        let ours: Arc<std::sync::Mutex<std::collections::HashSet<std::net::SocketAddr>>> =
            Arc::default();
        let admit = {
            let ours = ours.clone();
            Arc::new(move |peer: std::net::SocketAddr| {
                ours.lock()
                    .map(|mut set| set.remove(&peer))
                    .unwrap_or(false)
            })
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("the exec's sidecar listener: {e}"))?;
        let sidecar = v4(&listener)?;
        let socket = self.broker.socket_path().to_path_buf();
        let sidecar_admit = admit.clone();
        self.sidecar = Some(tokio::spawn(async move {
            if let Err(e) =
                wirken_sandbox::egress::serve_sidecar_on(socket, listener, sidecar_admit).await
            {
                tracing::warn!("landlock exec egress sidecar ended: {e}");
            }
        }));
        let mut owned = vec![sidecar];
        let mut mapped: Vec<_> = direct.into_iter().map(|a| (a, a)).collect();
        if let Some(route) = inject {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|e| format!("the exec's credential listener: {e}"))?;
            let at = v4(&listener)?;
            owned.push(at);
            mapped.push((
                std::net::SocketAddrV4::new(
                    std::net::Ipv4Addr::LOCALHOST,
                    crate::exec_credentials::RELAY_PORT,
                ),
                at,
            ));
            self.injects = Some(tokio::spawn(async move {
                loop {
                    let Ok((stream, peer)) = listener.accept().await else {
                        continue;
                    };
                    if !admit(peer) {
                        continue;
                    }
                    let route = route.clone();
                    tokio::spawn(async move { route.serve(Box::new(stream)).await });
                }
            }));
        }
        self.broker
            .await_sidecar(std::time::Duration::from_secs(10))
            .await?;
        let connected = Arc::new(
            move |local: std::net::SocketAddr, target: std::net::SocketAddrV4| {
                if owned.contains(&target)
                    && let Ok(mut set) = ours.lock()
                {
                    set.insert(local);
                }
            },
        );
        self.supervisor = Some(ConnectSupervisor::start(
            notify,
            ConnectPolicy::Redirect {
                targets: ConnectTargets {
                    sidecar,
                    direct: mapped,
                },
                connected,
            },
        ));
        Ok(())
    }
}

/// A listener's IPv4 address.
fn v4(listener: &tokio::net::TcpListener) -> Result<std::net::SocketAddrV4, String> {
    match listener.local_addr() {
        Ok(std::net::SocketAddr::V4(addr)) => Ok(addr),
        other => Err(format!("a listener on {other:?}")),
    }
}

impl Drop for EgressHold {
    fn drop(&mut self) {
        // The supervisor first: a connect still waiting is refused, not
        // answered with a socket to a sidecar that is going.
        drop(self.supervisor.take());
        for task in [self.sidecar.take(), self.injects.take()]
            .into_iter()
            .flatten()
        {
            task.abort();
        }
    }
}
