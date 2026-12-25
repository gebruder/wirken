//! Docker/Podman sandbox for tool execution.
//!
//! Every container an `exec` creates, and its egress sidecar and
//! networks, carry labels naming this data directory's instance and the
//! process that started them. They are removed when the call returns,
//! and from `Drop` when the call's future is dropped first, as when a
//! turn is aborted. [`sweep_leftovers`] removes what a process that
//! ended without either left behind.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};

use bollard::Docker;
use bollard::container::LogOutput;
use bollard::models::ContainerCreateBody;
use bollard::models::HostConfig;
use bollard::query_parameters::{
    AttachContainerOptions, CreateContainerOptions, DownloadFromContainerOptions,
    ListContainersOptions, ListNetworksOptions, RemoveContainerOptions, WaitContainerOptions,
};
use futures_util::StreamExt;

#[cfg(unix)]
use wirken_sandbox::egress_net::{EgressRoute, SidecarSpec};

use crate::error::AgentError;
use crate::sandbox_egress::SandboxEgressContext;
use crate::sandbox_identity::SandboxUser;
use crate::tool::ToolResult;

const DEFAULT_IMAGE: &str = "debian:bookworm-slim";

/// Marks an `exec` container, its egress sidecar and its networks.
pub const LABEL_ROLE: &str = "wirken.exec";
/// The data directory's instance; see [`SandboxConfig::instance`].
pub const LABEL_INSTANCE: &str = "wirken.exec.instance";
/// The process that created the object. The sweep leaves a live one's alone.
pub const LABEL_PID: &str = "wirken.exec.pid";
/// Sandbox mode, shared with MCP server containers.
pub use wirken_sandbox::SandboxMode;
/// The `sandbox.json` reader both the gateway and the MCP proxy use.
pub use wirken_sandbox::read_sandbox_json;
/// What a sandbox mode runs under and whether it can; see
/// [`runtime_status`].
pub use wirken_sandbox::{DaemonRuntimes, RuntimeStatus};

/// What `exec` under `mode` runs under on this host, asked of the local
/// container runtime now. `off` asks nothing. A runtime that does not
/// answer, and a `gvisor` mode whose `runsc` is not registered, come
/// back unavailable with the reason; the caller refuses, and nothing
/// here chooses another runtime.
pub async fn runtime_status(mode: SandboxMode) -> RuntimeStatus {
    if matches!(mode, SandboxMode::Off | SandboxMode::Landlock) {
        return RuntimeStatus::resolve(mode, None);
    }
    let daemon = match Docker::connect_with_local_defaults() {
        Ok(docker) => DaemonRuntimes::probe(&docker).await,
        Err(_) => None,
    };
    RuntimeStatus::resolve(mode, daemon.as_ref())
}
pub(crate) use wirken_sandbox::runtime_label;
/// Container CPU, memory and PID caps, shared with MCP server
/// containers. Public so the webchat status route reports the value
/// the sandbox actually applies rather than a copy of it.
pub use wirken_sandbox::{CPU_LIMIT, MEMORY_LIMIT, PIDS_LIMIT};

/// Which interpreter the `exec` tool uses when running commands on
/// the host (i.e. when `SandboxMode::Off` is configured).
///
/// `Auto` is the default and the only sensible choice for
/// cross-platform skill portability: on unix it always resolves to
/// `Sh`; on windows it probes PATH in order `sh > powershell > cmd`
/// so that a skill written against POSIX shell semantics keeps
/// working when the operator has Git for Windows installed.
///
/// Operators can pin a specific shell via `sandbox.json`'s `shell`
/// field if their skill set assumes a particular interpreter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShellMode {
    /// Probe PATH at exec time. `sh > powershell > cmd` on windows;
    /// always `sh` on unix.
    #[default]
    Auto,
    /// POSIX `sh -c`. Available everywhere on unix, and on windows
    /// when Git for Windows (or another sh implementation) is on
    /// PATH.
    Sh,
    /// PowerShell: prefers `pwsh.exe` (PowerShell Core) and falls
    /// back to `powershell.exe` (Windows PowerShell 5.1) via
    /// `-Command`.
    Powershell,
    /// `cmd.exe /C`. Windows-native, semantically distinct from sh.
    Cmd,
}

impl ShellMode {
    pub fn from_str_config(s: &str) -> Self {
        match s {
            "auto" => Self::Auto,
            "sh" => Self::Sh,
            "powershell" | "pwsh" => Self::Powershell,
            "cmd" => Self::Cmd,
            "" => Self::default(),
            _ => {
                tracing::warn!("Unknown exec shell '{s}', falling back to auto");
                Self::Auto
            }
        }
    }

    /// Resolve to a concrete shell invocation by probing PATH.
    /// Returns `None` if no candidate executable is found, in which
    /// case the `exec` tool refuses rather than guessing.
    pub fn resolve(self) -> Option<ResolvedShell> {
        match self {
            Self::Auto => auto_resolve(),
            Self::Sh => find_executable("sh").map(|p| ResolvedShell {
                program: p,
                arg_flag: "-c",
                kind: ShellKind::Sh,
            }),
            Self::Powershell => find_executable("pwsh")
                .or_else(|| find_executable("powershell"))
                .map(|p| ResolvedShell {
                    program: p,
                    arg_flag: "-Command",
                    kind: ShellKind::Powershell,
                }),
            Self::Cmd => find_executable("cmd").map(|p| ResolvedShell {
                program: p,
                arg_flag: "/C",
                kind: ShellKind::Cmd,
            }),
        }
    }
}

/// A resolved shell invocation: which program to run and which flag
/// it expects before the command string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedShell {
    pub program: std::path::PathBuf,
    pub arg_flag: &'static str,
    pub kind: ShellKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKind {
    Sh,
    Powershell,
    Cmd,
}

impl std::fmt::Display for ShellKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sh => write!(f, "sh"),
            Self::Powershell => write!(f, "powershell"),
            Self::Cmd => write!(f, "cmd"),
        }
    }
}

#[cfg(unix)]
fn auto_resolve() -> Option<ResolvedShell> {
    // sh is part of the POSIX baseline; assume it's at /bin/sh and
    // let Command resolve via PATH if it isn't.
    Some(ResolvedShell {
        program: std::path::PathBuf::from("sh"),
        arg_flag: "-c",
        kind: ShellKind::Sh,
    })
}

#[cfg(windows)]
fn auto_resolve() -> Option<ResolvedShell> {
    if let Some(p) = find_executable("sh") {
        return Some(ResolvedShell {
            program: p,
            arg_flag: "-c",
            kind: ShellKind::Sh,
        });
    }
    if let Some(p) = find_executable("pwsh").or_else(|| find_executable("powershell")) {
        return Some(ResolvedShell {
            program: p,
            arg_flag: "-Command",
            kind: ShellKind::Powershell,
        });
    }
    if let Some(p) = find_executable("cmd") {
        return Some(ResolvedShell {
            program: p,
            arg_flag: "/C",
            kind: ShellKind::Cmd,
        });
    }
    None
}

/// Walk PATH for an executable named `name`. On windows, tries
/// `name`, `name.exe`, `name.cmd`, `name.bat` in each directory.
fn find_executable(name: &str) -> Option<std::path::PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    let extensions: &[&str] = if cfg!(windows) {
        &["", ".exe", ".cmd", ".bat"]
    } else {
        &[""]
    };
    for dir in std::env::split_paths(&path_env) {
        for ext in extensions {
            let candidate = if ext.is_empty() {
                dir.join(name)
            } else {
                dir.join(format!("{name}{ext}"))
            };
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// How long an exited container's attach is given to deliver the rest
/// of its output and close.
const OUTPUT_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// A task aborted when this is dropped, unless [`Self::finish`] took
/// its result first.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> AbortOnDrop<T> {
    /// The task's result, or `None` when it does not end within
    /// `within` or did not run to its end.
    async fn finish(mut self, within: std::time::Duration) -> Option<T> {
        tokio::time::timeout(within, &mut self.0).await.ok()?.ok()
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What an `exec` may touch of the workspace, for a caller that
/// confines it. With a scope the workspace is mounted read-only; each
/// `writable` directory is mounted read-write over it, each `masked`
/// directory is covered by an empty read-only tmpfs, so nothing in it
/// can be read or written, and each `rebound` directory is seen at
/// another path, read-write. All are directories relative to the
/// workspace. Without a scope the whole workspace is mounted read-write.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceScope {
    pub writable: Vec<PathBuf>,
    pub masked: Vec<PathBuf>,
    pub rebound: Vec<Rebound>,
}

/// A directory of the workspace that a command finds at another path of
/// it: `from` is mounted read-write at `at`, so what the command reads
/// at `at` is `from`'s, and what it writes there lands in `from`. The
/// directory at `at` is covered, not changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rebound {
    pub at: PathBuf,
    pub from: PathBuf,
}

impl WorkspaceScope {
    /// Refuse a scope the mounts cannot express as written: a path
    /// that is absolute, leaves the workspace, or carries a `:` (the
    /// separator of a bind), and a directory that is not there to
    /// mount. Checked before a container is created, so an `exec`
    /// under a scope that cannot be enforced does not run.
    pub fn check(&self, workspace: &Path) -> Result<(), String> {
        let rebound = self.rebound.iter().flat_map(|r| [&r.at, &r.from]);
        for rel in self.writable.iter().chain(&self.masked).chain(rebound) {
            let plain = rel.components().all(|c| matches!(c, Component::Normal(_)));
            if !plain || rel.as_os_str().is_empty() || rel.to_string_lossy().contains(':') {
                return Err(format!(
                    "{} is not a plain path inside the workspace",
                    rel.display()
                ));
            }
            let dir = workspace.join(rel);
            let real = dir
                .canonicalize()
                .map_err(|e| format!("{} cannot be mounted: {e}", dir.display()))?;
            if !real.is_dir() || real != dir {
                return Err(format!(
                    "{} is not a directory of the workspace itself",
                    dir.display()
                ));
            }
        }
        Ok(())
    }
}

/// Configuration for the sandbox.
#[derive(Debug, Clone)]
pub struct SandboxConfig {
    pub mode: SandboxMode,
    pub image: String,
    /// Wall-clock limit on one command, in seconds.
    pub timeout_secs: u64,
    /// Memory cap on the container a command runs in, in bytes.
    pub memory_bytes: i64,
    /// Process cap on that container.
    pub pids_limit: i64,
    /// Allow network access from sandbox (default: false).
    pub network: bool,
    /// Which interpreter the host-exec fallback uses when
    /// `SandboxMode::Off` is configured. Default `Auto`.
    pub shell: ShellMode,
    /// Binary the egress sidecar container runs, bind-mounted into
    /// it read-only. `None` means this process's own executable,
    /// which is the shipping shape: wirken releases are statically
    /// linked, so the gateway can mount itself into any image. A
    /// dynamically linked development build cannot run in the
    /// sandbox image, so this override exists for those builds and
    /// for the live tests.
    pub sidecar_binary: Option<std::path::PathBuf>,
    /// A delegated cgroup with `memory` and `pids` for its children,
    /// under which each `landlock` exec gets a cgroup of its own with
    /// `memory_bytes` and `pids_limit`. `None`, or one that cannot be
    /// used, runs it unlimited, and the lane's sources say so.
    pub cgroup_parent: Option<std::path::PathBuf>,
    /// Rules on an `exec`'s command and arguments under mode
    /// `landlock`.
    pub command_rules: CommandRules,
    /// Names the data directory on container labels, as MCP server
    /// containers carry it. Empty labels nothing with an instance, and
    /// [`sweep_leftovers`] then removes nothing.
    pub instance: String,
    /// What an `exec` may touch of the workspace. `None` mounts the
    /// whole workspace read-write.
    pub workspace_scope: Option<WorkspaceScope>,
    /// File-name globs (`*.key`, `id_rsa*`, `.env`) whose files an
    /// `exec` does not see: each one in the workspace is covered by an
    /// empty read-only file, found anew at every command. Empty masks
    /// nothing. Set, only a container can run the command; the host and
    /// `landlock` modes refuse it.
    pub masked_file_names: Vec<String>,
    /// Hide every `.git` in the workspace from an `exec`: a directory
    /// behind an empty read-only tmpfs, a `.git` file (a submodule's or
    /// a worktree's link) behind an empty read-only file. A command then
    /// reads nothing of the repository's objects or history. Set, only a
    /// container can run the command.
    pub hide_git: bool,
}

/// Default file-name globs masked from container `exec` calls unless
/// overridden by `masked_file_names` in `sandbox.json`.
pub const DEFAULT_MASKED_FILE_NAMES: &[&str] = &[".env", ".env.*"];

/// Default wall-clock limit on one command.
pub const DEFAULT_TIMEOUT_SECS: u64 = 300;

impl SandboxConfig {
    /// The limits a command runs under, when any differs from the
    /// default. `None` under the defaults.
    pub fn non_default_limits(&self) -> Option<wirken_audit::SandboxLimits> {
        let default = self.timeout_secs == DEFAULT_TIMEOUT_SECS
            && self.memory_bytes == MEMORY_LIMIT
            && self.pids_limit == PIDS_LIMIT;
        (!default).then(|| wirken_audit::SandboxLimits {
            memory_mb: u64::try_from(self.memory_bytes / (1024 * 1024)).unwrap_or(0),
            pids: u64::try_from(self.pids_limit).unwrap_or(0),
            timeout_secs: self.timeout_secs,
        })
    }
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            mode: SandboxMode::ExecOnly,
            image: DEFAULT_IMAGE.into(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            memory_bytes: MEMORY_LIMIT,
            pids_limit: PIDS_LIMIT,
            network: false,
            shell: ShellMode::Auto,
            sidecar_binary: None,
            cgroup_parent: None,
            command_rules: CommandRules::default(),
            instance: String::new(),
            workspace_scope: None,
            masked_file_names: Vec::new(),
            hide_git: false,
        }
    }
}

/// The labels every object one `exec` creates carries.
fn exec_labels(instance: &str) -> HashMap<String, String> {
    HashMap::from([
        (LABEL_ROLE.to_string(), "1".to_string()),
        (LABEL_INSTANCE.to_string(), instance.to_string()),
        (LABEL_PID.to_string(), std::process::id().to_string()),
    ])
}

/// What one `exec` has created on the daemon. [`Self::release`] removes
/// it on every return path; `Drop` removes it when the future holding it
/// is dropped first.
struct ExecResources {
    client: Docker,
    /// The container's id, from [`DockerSandbox::create_held`]: a
    /// container still being created is held by the task creating it.
    container: Option<String>,
    #[cfg(unix)]
    route: Option<EgressRoute>,
}

impl ExecResources {
    /// Take over the container `held` holds. No await separates the
    /// two, so the container is held by one of them at every point.
    fn adopt(&mut self, mut held: ExecResources) {
        self.container = held.container.take();
    }

    fn new(client: Docker) -> Self {
        Self {
            client,
            container: None,
            #[cfg(unix)]
            route: None,
        }
    }

    async fn release(mut self) {
        let client = self.client.clone();
        let container = self.container.take();
        #[cfg(unix)]
        let route = self.route.take();
        remove_container_by_id(&client, container).await;
        #[cfg(unix)]
        if let Some(route) = route {
            route.teardown(&client).await;
        }
    }
}

impl Drop for ExecResources {
    /// Must not panic: this can run while a panic unwinds.
    fn drop(&mut self) {
        let container = self.container.take();
        #[cfg(unix)]
        let route = self.route.take();
        #[cfg(unix)]
        let nothing = container.is_none() && route.is_none();
        #[cfg(not(unix))]
        let nothing = container.is_none();
        if nothing {
            return;
        }
        let client = self.client.clone();
        spawn_cleanup(async move {
            remove_container_by_id(&client, container).await;
            #[cfg(unix)]
            if let Some(route) = route {
                route.teardown(&client).await;
            }
        });
    }
}

async fn remove_container_by_id(client: &Docker, container: Option<String>) {
    let Some(id) = container else {
        return;
    };
    let _ = client.kill_container(&id, None).await;
    let _ = client
        .remove_container(
            &id,
            Some(RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        )
        .await;
}

/// Removals started from `Drop`, held so [`drain_cleanups`] can wait
/// for them before the runtime goes.
static CLEANUPS: LazyLock<Mutex<tokio::task::JoinSet<()>>> =
    LazyLock::new(|| Mutex::new(tokio::task::JoinSet::new()));

/// Run `cleanup` on the current runtime, or on a thread of its own
/// where there is none. Never panics.
fn spawn_cleanup(cleanup: impl std::future::Future<Output = ()> + Send + 'static) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let mut set = CLEANUPS.lock().unwrap_or_else(PoisonError::into_inner);
        while set.try_join_next().is_some() {}
        set.spawn_on(cleanup, &handle);
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("wirken-exec-cleanup".into())
        .spawn(move || {
            match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(cleanup),
                Err(e) => tracing::warn!("could not remove an exec container: {e}"),
            }
        });
    if let Err(e) = spawned {
        tracing::warn!("could not remove an exec container: {e}");
    }
}

/// Wait for every removal `Drop` started. Shutdown calls this after it
/// has stopped the turns, so the runtime does not end with one pending.
/// One drain runs at a time: a second caller would otherwise find the
/// set already taken by the first and return before its removals end.
pub async fn drain_cleanups() {
    static DRAINING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one_at_a_time = DRAINING.lock().await;
    loop {
        let mut set = std::mem::take(&mut *CLEANUPS.lock().unwrap_or_else(PoisonError::into_inner));
        if set.is_empty() {
            return;
        }
        while set.join_next().await.is_some() {}
    }
}

/// Whether `pid` names a running process. Assumed so where it cannot be
/// asked, which leaves an object in place rather than removing a live
/// one.
fn pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Ok(pid) = libc::pid_t::try_from(pid) else {
            return true;
        };
        // SAFETY: signal 0 performs only the existence and permission
        // check; no signal is delivered.
        let rc = unsafe { libc::kill(pid, 0) };
        rc == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

/// Whether an object with these labels was left by a process that has
/// ended.
fn left_behind(labels: Option<&HashMap<String, String>>) -> bool {
    labels
        .and_then(|l| l.get(LABEL_PID))
        .and_then(|p| p.parse::<u32>().ok())
        .is_some_and(|pid| !pid_alive(pid))
}

/// [`sweep_leftovers`] against the local daemon; 0 where none answers.
pub async fn sweep_local_leftovers(instance: &str) -> usize {
    match Docker::connect_with_local_defaults() {
        Ok(docker) => sweep_leftovers(&docker, instance).await,
        Err(_) => 0,
    }
}

/// Remove the `exec` containers, sidecars and networks `instance` left
/// behind: those whose creating process has ended, as after a kill or a
/// crash. Returns how many containers. An empty `instance` removes
/// nothing.
pub async fn sweep_leftovers(docker: &Docker, instance: &str) -> usize {
    if instance.is_empty() {
        return 0;
    }
    let filters = || {
        HashMap::from([(
            "label".to_string(),
            vec![format!("{LABEL_INSTANCE}={instance}")],
        )])
    };
    let Ok(containers) = docker
        .list_containers(Some(ListContainersOptions {
            all: true,
            filters: Some(filters()),
            ..Default::default()
        }))
        .await
    else {
        return 0;
    };
    let mut removed = 0;
    for c in containers {
        if left_behind(c.labels.as_ref()) {
            remove_container_by_id(docker, c.id).await;
            removed += 1;
        }
    }
    // Networks after containers: one with a container still attached
    // cannot be removed.
    if let Ok(networks) = docker
        .list_networks(Some(ListNetworksOptions {
            filters: Some(filters()),
        }))
        .await
    {
        for n in networks {
            if !left_behind(n.labels.as_ref()) {
                continue;
            }
            if let Some(name) = n.name
                && let Err(e) = docker.remove_network(&name).await
            {
                tracing::warn!("could not remove exec egress network {name}: {e}");
            }
        }
    }
    removed
}

/// Docker sandbox executor.
pub struct DockerSandbox {
    client: Docker,
    config: SandboxConfig,
    /// How the exec seccomp profile is handed to this runtime, decided
    /// once: as JSON to Docker, as the path of a file holding it to
    /// Podman, whose API reads a path.
    seccomp: tokio::sync::OnceCell<Result<wirken_sandbox::seccomp::Seccomp, String>>,
    /// The binds that name the sandbox user, by image id; see
    /// [`crate::sandbox_identity`].
    identity: tokio::sync::Mutex<IdentityFiles>,
    #[cfg(test)]
    create_pause: Mutex<Option<CreatePause>>,
    /// A user a test runs `exec` as in place of the operator.
    #[cfg(test)]
    run_as: Mutex<Option<SandboxUser>>,
}

/// Where a test holds a create: before the request is sent, or after
/// the daemon has answered it.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CreateStage {
    BeforeRequest,
    AfterResponse,
}

/// A create held for a test. `reached` is notified when the create gets
/// to `stage`, which then waits for `release`.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct CreatePause {
    pub prefix: &'static str,
    pub stage: CreateStage,
    pub reached: std::sync::Arc<tokio::sync::Notify>,
    pub release: std::sync::Arc<tokio::sync::Notify>,
}

#[cfg(test)]
impl CreatePause {
    async fn at(&self, stage: CreateStage) {
        if stage == self.stage {
            self.reached.notify_one();
            self.release.notified().await;
        }
    }
}

/// Where the files that name the sandbox user are kept, and the binds
/// built for each image. The directory is this process's own, mode
/// 0700, and goes with it.
#[derive(Default)]
struct IdentityFiles {
    dir: Option<tempfile::TempDir>,
    binds: HashMap<String, Vec<String>>,
}

impl DockerSandbox {
    /// Connect to the Docker daemon.
    pub fn new(config: SandboxConfig) -> Result<Self, AgentError> {
        let client = Docker::connect_with_local_defaults()
            .map_err(|e| AgentError::Sandbox(format!("Docker connect: {e}")))?;
        Ok(Self {
            client,
            config,
            seccomp: tokio::sync::OnceCell::new(),
            identity: tokio::sync::Mutex::new(IdentityFiles::default()),
            #[cfg(test)]
            create_pause: Mutex::new(None),
            #[cfg(test)]
            run_as: Mutex::new(None),
        })
    }

    /// The user `exec` runs as: the operator, and never root.
    fn user(&self) -> SandboxUser {
        #[cfg(test)]
        if let Some(user) = *self.run_as.lock().unwrap_or_else(PoisonError::into_inner) {
            return user;
        }
        SandboxUser::of_operator()
    }

    /// Run `exec` as `uid:gid`, as it runs for an operator with those.
    #[cfg(test)]
    pub(crate) fn run_as(&self, uid: u32, gid: u32) {
        *self.run_as.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(SandboxUser::for_ids(uid, gid));
    }

    /// Create a container so that a cancel at any point in the create
    /// leaves none once the daemon has finished. The request runs on a
    /// task of its own, held with the removals [`drain_cleanups`] waits
    /// for. What it creates comes back inside an [`ExecResources`],
    /// which removes it when dropped: a caller that has gone, before
    /// the answer or with it still in the channel, drops that, and the
    /// container goes with it.
    async fn create_held(
        &self,
        name: String,
        body: ContainerCreateBody,
    ) -> Result<(ExecResources, bollard::models::ContainerCreateResponse), String> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let client = self.client.clone();
        #[cfg(test)]
        let pause = self.create_pause_for(&name);
        spawn_cleanup(async move {
            #[cfg(test)]
            if let Some(pause) = &pause {
                pause.at(CreateStage::BeforeRequest).await;
            }
            let created = client
                .create_container(
                    Some(CreateContainerOptions {
                        name: Some(name),
                        platform: String::new(),
                    }),
                    body,
                )
                .await
                .map(|created| {
                    let mut held = ExecResources::new(client.clone());
                    held.container = Some(created.id.clone());
                    (held, created)
                })
                .map_err(|e| e.to_string());
            #[cfg(test)]
            if let Some(pause) = &pause {
                pause.at(CreateStage::AfterResponse).await;
            }
            // Refused when the caller has gone: the answer is dropped
            // here, and with it the container.
            let _ = tx.send(created);
        });
        rx.await
            .unwrap_or_else(|_| Err("the create ended without an answer".into()))
    }

    #[cfg(test)]
    fn create_pause_for(&self, name: &str) -> Option<CreatePause> {
        self.create_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .filter(|p| name.starts_with(p.prefix))
    }

    /// Hold the next create of a container whose name starts with
    /// `pause.prefix` at `pause.stage`, until the test releases it.
    #[cfg(test)]
    pub(crate) fn pause_create(&self, pause: CreatePause) {
        *self
            .create_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(pause);
    }

    /// The read-only binds that give the sandbox's uid and gid a name
    /// in the image, empty where the image names them already. A
    /// failure is logged and the exec runs without them: the name is a
    /// convenience inside the container, not part of what confines it.
    async fn identity_binds(&self) -> Vec<String> {
        match self.try_identity_binds().await {
            Ok(binds) => binds,
            Err(e) => {
                let uid = self.user().uid;
                tracing::warn!("exec sandbox: uid {uid} is left without a name: {e}");
                Vec::new()
            }
        }
    }

    async fn try_identity_binds(&self) -> Result<Vec<String>, String> {
        use crate::sandbox_identity::{with_sandbox_group, with_sandbox_user};
        let image = self
            .client
            .inspect_image(
                &self.config.image,
                None::<bollard::query_parameters::InspectImageOptions>,
            )
            .await
            .map_err(|e| format!("inspect {}: {e}", self.config.image))?;
        let id = image.id.ok_or("the image has no id")?;
        let user = self.user();
        let mut cache = self.identity.lock().await;
        if let Some(binds) = cache.binds.get(&id) {
            return Ok(binds.clone());
        }
        let [passwd, group] = self.read_image_files(["/etc/passwd", "/etc/group"]).await?;
        let files = [
            (
                "passwd",
                passwd.as_deref().and_then(|p| with_sandbox_user(p, user)),
            ),
            (
                "group",
                group
                    .as_deref()
                    .and_then(|g| with_sandbox_group(g, user.gid)),
            ),
        ];
        let mut binds = Vec::new();
        for (name, content) in files {
            let Some(content) = content else { continue };
            if cache.dir.is_none() {
                cache.dir = Some(
                    tempfile::Builder::new()
                        .prefix("wirken-exec-identity-")
                        .tempdir()
                        .map_err(|e| format!("create the identity directory: {e}"))?,
                );
            }
            let dir = cache
                .dir
                .as_ref()
                .map(|d| d.path().to_path_buf())
                .unwrap_or_default();
            let short: String = id.trim_start_matches("sha256:").chars().take(12).collect();
            let path = dir.join(format!("{short}-{name}"));
            std::fs::write(&path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
            // Read by the container's user, which need not be this
            // process's: an operator who is root runs it as another.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                    .map_err(|e| format!("chmod {}: {e}", path.display()))?;
            }
            binds.push(format!("{}:/etc/{name}:ro", path.display()));
        }
        cache.binds.insert(id, binds.clone());
        Ok(binds)
    }

    /// Files of the configured image, read from a container that is
    /// created and never started, so nothing in the image runs. A path
    /// the image does not hold as a regular file is `None`. The
    /// container is removed on every way out, a dropped future
    /// included; see [`Self::create_held`].
    async fn read_image_files<const N: usize>(
        &self,
        paths: [&str; N],
    ) -> Result<[Option<String>; N], String> {
        let created = self
            .create_held(
                format!("wirken-identity-{}", short_id()),
                ContainerCreateBody {
                    image: Some(self.config.image.clone()),
                    cmd: Some(vec!["true".into()]),
                    labels: Some(exec_labels(&self.config.instance)),
                    host_config: Some(HostConfig {
                        network_mode: Some("none".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .await;
        let (reader, created) = match created {
            Ok(created) => created,
            Err(e) => return Err(format!("create a container to read the image: {e}")),
        };
        let mut out: [Option<String>; N] = std::array::from_fn(|_| None);
        for (slot, path) in out.iter_mut().zip(paths) {
            let mut archive = Vec::new();
            let mut stream = self.client.download_from_container(
                &created.id,
                Some(DownloadFromContainerOptions {
                    path: path.to_string(),
                }),
            );
            let mut read = true;
            while let Some(chunk) = stream.next().await {
                match chunk {
                    Ok(bytes) => archive.extend_from_slice(&bytes),
                    Err(_) => {
                        read = false;
                        break;
                    }
                }
            }
            if read {
                *slot = crate::sandbox_identity::first_file(&archive)
                    .map(|b| String::from_utf8_lossy(&b).into_owned());
            }
        }
        // Dropped, not released: the removal then runs on its own, and a
        // cancel that lands while it is under way cannot cut it short.
        drop(reader);
        Ok(out)
    }

    /// The seccomp choice for the runtime behind the socket. A
    /// runtime that cannot be asked is taken as Docker: the profile is
    /// then sent as JSON, and a runtime that cannot take it refuses
    /// the container. An `Err` is a profile file that could not be
    /// written for Podman; the exec is refused on it.
    async fn seccomp(&self) -> Result<wirken_sandbox::seccomp::Seccomp, AgentError> {
        self.seccomp
            .get_or_init(|| async {
                let podman = wirken_sandbox::RuntimeFacts::probe(&self.client)
                    .await
                    .is_ok_and(|f| f.podman);
                wirken_sandbox::seccomp::for_runtime(podman)
            })
            .await
            .clone()
            .map_err(AgentError::Sandbox)
    }

    /// Execute a command inside an ephemeral container.
    /// The workspace is bind-mounted at /workspace. What the command
    /// printed comes back through [`exec_output`].
    ///
    /// `egress` carries the channel's egress policy plus the
    /// attribution this exec's denials are recorded under. `None`,
    /// or a policy whose mode is `none`, runs the container with no
    /// networking at all: the proxy path is entered only when the
    /// operator configured reach for this channel.
    pub async fn exec(
        &self,
        command: &str,
        workspace: &Path,
        egress: Option<&SandboxEgressContext>,
    ) -> Result<ToolResult, AgentError> {
        self.exec_with(command, workspace, egress, None).await
    }

    /// [`Self::exec`], with the routes of the credentials granted to the
    /// agent's `exec`: the command starts under the loopback relay, its
    /// variables hold placeholders and base URLs, and the sidecar hands
    /// each connection to the relay's port to `inject`.
    pub async fn exec_with(
        &self,
        command: &str,
        workspace: &Path,
        egress: Option<&SandboxEgressContext>,
        inject: Option<crate::exec_credentials::ExecRoutes>,
    ) -> Result<ToolResult, AgentError> {
        #[cfg(not(unix))]
        if inject.is_some() {
            return Err(AgentError::Sandbox(
                "a credential is granted to exec, and its route needs a Unix host".into(),
            ));
        }
        let workspace_str = workspace
            .canonicalize()
            .unwrap_or_else(|_| workspace.to_path_buf())
            .to_string_lossy()
            .to_string();

        if let Some(scope) = &self.config.workspace_scope {
            scope
                .check(Path::new(&workspace_str))
                .map_err(|e| AgentError::Sandbox(format!("exec refused: {e}")))?;
        }
        // Found at each command, so a file made by an earlier one is
        // covered too. A mask that cannot be made refuses the command.
        let masks = if self.config.masked_file_names.is_empty() && !self.config.hide_git {
            Vec::new()
        } else {
            masks_for(
                Path::new(&workspace_str),
                &self.config.masked_file_names,
                self.config.hide_git,
                self.config.workspace_scope.as_ref(),
            )
            .and_then(|masks| mask_mounts(&masks))
            .map_err(|e| AgentError::Sandbox(format!("exec refused: {e}")))?
        };

        let mut resources = ExecResources::new(self.client.clone());

        // Provision the internal network and this exec's proxy
        // before the container exists, so the container is never
        // startable without the enforcement point already up. Both
        // are torn down on every exit path below.
        // A granted credential needs the sidecar whatever the egress
        // mode: its route is the one way to the bound host. With no
        // channel policy the mode is `none`, and the route is all the
        // command reaches.
        #[cfg(unix)]
        let none = SandboxEgressContext {
            policy: Default::default(),
            attribution: Default::default(),
            audit: None,
            observed: Default::default(),
            approval: None,
        };
        #[cfg(unix)]
        let proxied = match (egress, &inject) {
            (Some(ctx), _) if ctx.policy.mode.needs_proxy() => Some(ctx),
            (Some(ctx), Some(_)) => Some(ctx),
            (None, Some(_)) => Some(&none),
            _ => None,
        };
        #[cfg(unix)]
        if let Some(ctx) = proxied {
            let route = inject.as_ref().map(|r| (r.route.clone(), r.hosts.clone()));
            resources.route = Some(self.provision_egress_with(ctx, route).await?);
        }
        // Platforms without the broker transport refuse here. The
        // refusal is recorded before it is returned; see
        // `provision_egress`.
        #[cfg(not(unix))]
        if let Some(ctx) = egress.filter(|c| c.policy.mode.needs_proxy()) {
            return Err(self.refuse_egress(ctx));
        }
        // Fail closed one last time before the sandbox exists: if
        // the sidecar died between reporting ready and now, refuse
        // rather than start a sandbox whose only route is gone.
        #[cfg(unix)]
        if let Some(route) = resources.route.as_ref()
            && !route.sidecar_running(&self.client).await
        {
            resources.release().await;
            return Err(AgentError::Sandbox(
                "egress sidecar is not running; refusing to exec rather than run \
                 without an egress proxy"
                    .into(),
            ));
        }
        #[cfg(unix)]
        let decision = egress_decision(
            egress.is_some() || inject.is_some(),
            resources
                .route
                .as_ref()
                .map(|s| s.internal_network.as_str()),
        );
        // No broker transport here, so a proxy-needing policy has
        // already refused above. A policy that needs no proxy still
        // decided, and decided deny.
        #[cfg(not(unix))]
        let decision = egress_decision(egress.is_some(), None);
        #[cfg(unix)]
        let mut env = resources
            .route
            .as_ref()
            .map(EgressRoute::proxy_env)
            .unwrap_or_default();
        #[cfg(not(unix))]
        let mut env: Vec<String> = Vec::new();
        let reach = reach_value();
        env.push(format!("{REACH_ENV}={reach}"));
        let assert_value = reach_value();
        env.push(format!("{ASSERT_ENV}={assert_value}"));
        // Under the relay: the credentials' variables, and the command as
        // the relay's child.
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut cmd = vec!["sh".to_string(), "-c".to_string(), command.to_string()];
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut entrypoint = None;
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut relay_bind = None;
        #[cfg(unix)]
        if let Some(routes) = &inject {
            let to = resources
                .route
                .as_ref()
                .and_then(EgressRoute::inject_addr)
                .ok_or_else(|| AgentError::Sandbox("the credential route did not start".into()))?;
            env.retain(|e| !e.starts_with("NO_PROXY=") && !e.starts_with("no_proxy="));
            env.extend(routes.env.iter().cloned());
            relay_bind = Some(format!(
                "{}:{EXEC_RELAY_TARGET}:ro",
                self.sidecar_binary()?.display()
            ));
            entrypoint = Some(vec![EXEC_RELAY_TARGET.to_string()]);
            cmd = [
                "inject-relay".to_string(),
                "--listen".to_string(),
                format!("127.0.0.1:{}", crate::exec_credentials::RELAY_PORT),
                "--to".to_string(),
                to.to_string(),
                "--".to_string(),
            ]
            .into_iter()
            .chain(cmd)
            .collect();
        }
        let env = Some(env);

        // The same profile on either runtime, handed over the way that
        // runtime takes it. Decided before anything is provisioned, so
        // a refusal here leaves nothing behind.
        let seccomp = self.seccomp().await?;
        let identity = self.identity_binds().await;

        let container_config = ContainerCreateBody {
            image: Some(self.config.image.clone()),
            entrypoint,
            cmd: Some(cmd),
            working_dir: Some("/workspace".into()),
            user: Some({
                let user = self.user();
                format!("{}:{}", user.uid, user.gid)
            }),
            env,
            host_config: Some({
                let mut host = build_host_config(&self.config, &workspace_str, decision);
                host.mounts.get_or_insert_with(Vec::new).extend(masks);
                wirken_sandbox::seccomp::apply(&mut host, &seccomp);
                // `/etc/passwd` and `/etc/group` with a name for the
                // sandbox's uid, read-only over the image's own.
                host.binds.get_or_insert_with(Vec::new).extend(identity);
                host.binds.get_or_insert_with(Vec::new).extend(relay_bind);
                host
            }),
            labels: Some(exec_labels(&self.config.instance)),
            ..Default::default()
        };

        let result = self
            .run_container(container_config, (&reach, &assert_value), &mut resources)
            .await;

        // Tear down unconditionally. The proxy dies with its handle;
        // the network needs an explicit removal, and leaking one per
        // exec would exhaust Docker's address pool.
        resources.release().await;
        result
    }

    /// Create, run, and read one container. The caller removes it
    /// through `resources`, which holds its name from before the create.
    async fn run_container(
        &self,
        container_config: ContainerCreateBody,
        (reach, assert_value): (&str, &str),
        resources: &mut ExecResources,
    ) -> Result<ToolResult, AgentError> {
        let runtime = runtime_label(
            container_config
                .host_config
                .as_ref()
                .and_then(|host| host.runtime.as_deref()),
        );

        let (held, container) = self
            .create_held(format!("wirken-sandbox-{}", short_id()), container_config)
            .await
            .map_err(|e| AgentError::Sandbox(format!("create container: {e}")))?;
        resources.adopt(held);

        // The id Docker returned for the container this command ran
        // in, not a name this process chose.
        let provenance = wirken_audit::SandboxProvenance {
            mode: self.config.mode.label(),
            runtime,
            container_id: Some(container.id.clone()),
            limits: self.config.non_default_limits(),
            timed_out: false,
            reached: false,
            asserted: false,
            sanitizer_report: None,
        };

        // Attached before the start, so nothing the command prints is
        // missed. The daemon keeps no log of this container
        // (`wirken_sandbox::no_daemon_log`); the attach is the only
        // place its output goes.
        let attached = self
            .client
            .attach_container(
                &container.id,
                Some(AttachContainerOptions {
                    stream: true,
                    stdout: true,
                    stderr: true,
                    ..Default::default()
                }),
            )
            .await
            .map_err(|e| AgentError::Sandbox(format!("attach to container: {e}")))?;
        let mut output = attached.output;
        let reader = tokio::spawn(async move {
            let mut stdout = String::new();
            let mut stderr = String::new();
            while let Some(chunk) = output.next().await {
                match chunk {
                    Ok(LogOutput::StdOut { message }) => {
                        stdout.push_str(&String::from_utf8_lossy(&message));
                    }
                    Ok(LogOutput::StdErr { message }) => {
                        stderr.push_str(&String::from_utf8_lossy(&message));
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            (stdout, stderr)
        });
        // Ends the attach on every path that does not read it out.
        let reader = AbortOnDrop(reader);

        self.client
            .start_container(&container.id, None)
            .await
            .map_err(|e| AgentError::Sandbox(format!("start container: {e}")))?;

        // Wait for container to finish, with timeout.
        // Bollard surfaces any container exit with status_code > 0
        // as `DockerContainerWaitError`; treat it as a successful
        // wait with a non-zero exit code rather than a sandbox error.
        let timeout = std::time::Duration::from_secs(self.config.timeout_secs);
        let wait_result = tokio::time::timeout(timeout, async {
            let mut stream = self.client.wait_container(
                &container.id,
                Some(WaitContainerOptions {
                    condition: "not-running".into(),
                }),
            );
            if let Some(result) = stream.next().await {
                match result {
                    Ok(exit) => return Ok(exit.status_code),
                    Err(bollard::errors::Error::DockerContainerWaitError { code, .. }) => {
                        return Ok(code);
                    }
                    Err(e) => return Err(AgentError::Sandbox(format!("wait: {e}"))),
                }
            }
            Ok(0i64)
        })
        .await;

        let exit_code = match wait_result {
            Ok(Ok(code)) => code,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Ok(ToolResult {
                    output: format!(
                        "Command timed out after {}s (sandbox)",
                        self.config.timeout_secs
                    ),
                    success: false,
                    sandbox: Some(wirken_audit::SandboxProvenance {
                        timed_out: true,
                        ..provenance
                    }),
                });
            }
        };

        // The attach closes when the container has exited and its
        // output has been sent. An attach that does not close is an
        // error: the command ran and what it printed cannot be told.
        let (stdout, stderr) = reader.finish(OUTPUT_DRAIN_TIMEOUT).await.ok_or_else(|| {
            AgentError::Sandbox("read container output: attach did not end".into())
        })?;

        let (stdout, reached) = take_reach(&stdout, reach);
        let (stdout, asserted) = take_reach(&stdout, assert_value);
        // Taken from the whole output, before `exec_output` cuts it to size.
        let report = sanitizer_report(&stdout, &stderr);
        Ok(ToolResult {
            output: exec_output(&stdout, &stderr),
            success: exit_code == 0,
            sandbox: Some(wirken_audit::SandboxProvenance {
                reached,
                asserted,
                sanitizer_report: report,
                ..provenance
            }),
        })
    }

    /// Create this exec's two networks, start its sidecar proxy, and
    /// bring up the host-side decision broker.
    ///
    /// Every failure is an error, never a downgrade to an unproxied
    /// container: an operator who configured egress must not silently
    /// get either wide-open networking or a network-less sandbox.
    #[cfg(not(unix))]
    fn refuse_egress(&self, ctx: &SandboxEgressContext) -> AgentError {
        // The broker carries decisions over a bind-mounted Unix
        // socket, which has no equivalent here. Refuse rather than
        // run the sandbox unproxied: a channel configured for egress
        // must not silently get either wide-open networking or a
        // silently network-less sandbox.
        //
        // The refusal goes on the hash chain, not just to stderr. An
        // operator on this platform has a channel configured for
        // egress that will never carry any, and that belongs in the
        // audit log with the rest of the enforcement record. Recorded
        // once per refused exec, since nothing reaches a proxy here.
        // The refusal stands either way; a row that did not land is
        // named in the error rather than passed over.
        let unrecorded = match ctx.record_unsupported() {
            Ok(()) => String::new(),
            Err(e) => format!(" ({e})"),
        };
        AgentError::Sandbox(format!(
            "sandbox egress modes 'allowlist' and 'open' are unavailable on this platform: \
             the decision broker needs a Unix socket. Refusing the exec rather than running \
             it unproxied; set the channel's egress mode to 'none'{unrecorded}"
        ))
    }

    #[cfg(unix)]
    /// Provision this exec's internal network, sidecar and broker, with
    /// the injected route of its granted credentials and the hosts that
    /// route alone reaches, which the broker then refuses directly.
    async fn provision_egress_with(
        &self,
        ctx: &SandboxEgressContext,
        inject: Option<(
            std::sync::Arc<dyn wirken_sandbox::egress::InjectRoute>,
            Vec<String>,
        )>,
    ) -> Result<EgressRoute, AgentError> {
        // Resolve the sidecar binary before allocating anything.
        // This is the one check that can fail on pure configuration,
        // and doing it first means the fail-closed path leaves no
        // network, socket, or container behind.
        let sidecar_binary = self.sidecar_binary()?;

        // A runtime that cannot be asked is taken as rootful. Were it
        // rootless, the sidecar's uid would not be the operator's, it
        // could not open the socket, and the exec is refused when the
        // sidecar never reports ready.
        let rootless = wirken_sandbox::RuntimeFacts::probe(&self.client)
            .await
            .is_ok_and(|f| f.rootless);
        let mut spec = exec_sidecar_spec(
            short_id(),
            self.config.image.clone(),
            sidecar_binary,
            rootless,
        );
        spec.labels = exec_labels(&self.config.instance);
        // The profile the exec container gets, handed to this runtime
        // the same way.
        spec.seccomp = self.seccomp().await?;
        let decider: std::sync::Arc<dyn wirken_sandbox::egress::EgressDecider> = match inject {
            Some((route, hosts)) => {
                spec.inject = Some(route);
                std::sync::Arc::new(crate::sandbox_egress::InjectedHosts {
                    inner: ctx.clone(),
                    hosts,
                })
            }
            None => std::sync::Arc::new(ctx.clone()),
        };
        let route = wirken_sandbox::egress_net::provision(&self.client, spec, decider)
            .await
            .map_err(AgentError::Sandbox)?;
        tracing::info!(
            "sandbox egress for exec on {} (mode={})",
            route.internal_network,
            ctx.policy.mode.as_str(),
        );
        Ok(route)
    }

    #[cfg(unix)]
    /// Path to the binary the sidecar container runs.
    ///
    /// Defaults to this process's own executable, which is the
    /// shipping shape: wirken releases are statically linked, so the
    /// gateway can mount itself into any image. A dynamically linked
    /// development build cannot run in the sandbox image, so
    /// `sandbox.json`'s `sidecar_binary` overrides the path, which is
    /// also what lets the live tests exercise this path without a
    /// release build.
    fn sidecar_binary(&self) -> Result<std::path::PathBuf, AgentError> {
        if let Some(p) = &self.config.sidecar_binary {
            if !p.exists() {
                return Err(AgentError::Sandbox(format!(
                    "configured sidecar_binary {} does not exist; refusing to run \
                     exec without an egress proxy",
                    p.display()
                )));
            }
            return Ok(p.clone());
        }
        std::env::current_exe().map_err(|e| {
            AgentError::Sandbox(format!(
                "cannot resolve own executable for the sidecar: {e}"
            ))
        })
    }

    /// Check if Docker is available.
    pub async fn check(&self) -> Result<String, AgentError> {
        let version = self
            .client
            .version()
            .await
            .map_err(|e| AgentError::Sandbox(format!("Docker version: {e}")))?;

        let ver_str = version.version.unwrap_or_else(|| "unknown".into());
        Ok(format!("Docker {ver_str}"))
    }
}

/// Which of the three states this exec is in.
///
/// `policy_present` is whether a `SandboxEgressContext` reached
/// `exec`; `proxy_network` is the internal network of the provisioned
/// proxy, which exists only for a policy whose mode needs one. A
/// policy present with no proxy network is therefore a policy that
/// granted no egress: a decision, not an absence, and the distinction
/// the two-state form could not carry.
///
/// Takes the network name rather than the `EgressSetup` that carries
/// it, because that struct is unix-only and this mapping is not.
///
/// Its own function so the mapping is reachable without Docker. The
/// three-state type alone does not prevent the collapse; something has
/// to assert that a deny policy is read as `Denied` rather than folded
/// back into `Unset`, and that assertion needs a callable seam.
/// Where the relay binary is mounted in an `exec` container that holds
/// a granted credential's placeholder.
pub const EXEC_RELAY_TARGET: &str = "/wirken-relay";

/// What a command rule says of an `exec`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CommandDecision {
    /// The permission gate decides, as without a rule.
    #[default]
    Allow,
    /// The operator is asked, every time: no stored grant covers it.
    Ask,
    /// Refused before the gate, with a row.
    Deny,
}

/// One rule: a command whose words begin with `argv`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct CommandRule {
    pub argv: Vec<String>,
    pub decision: CommandDecision,
}

/// `sandbox.json`'s `commands`: rules on an `exec`'s command and
/// arguments, under mode `landlock`. The strictest rule that matches
/// wins; with none, `default`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
pub struct CommandRules {
    #[serde(default)]
    pub default: CommandDecision,
    #[serde(default)]
    pub rules: Vec<CommandRule>,
}

impl CommandRules {
    /// What the rules say of `command`. Each simple command between
    /// `;`, `&`, `|` and newlines is matched on its words, the first
    /// by its file name; one the words of which cannot be told apart,
    /// a substitution or a redirection, is asked at least.
    pub fn decide(&self, command: &str) -> CommandDecision {
        if self.rules.is_empty() && self.default == CommandDecision::Allow {
            return CommandDecision::Allow;
        }
        let opaque = ["$(", "`", ">", "<", "\\"]
            .iter()
            .any(|m| command.contains(m));
        let mut decision = CommandDecision::Allow;
        let mut any = false;
        for segment in command.split([';', '&', '|', '\n']) {
            let words: Vec<String> = segment
                .split_whitespace()
                .map(|w| w.trim_matches(|c| c == '\'' || c == '"').to_string())
                .collect();
            let Some(first) = words.first() else {
                continue;
            };
            any = true;
            let name = std::path::Path::new(first)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(first);
            let segment_decision = self
                .rules
                .iter()
                .filter(|rule| {
                    rule.argv.first().is_some_and(|a| a == name)
                        && rule.argv.len() <= words.len()
                        && rule.argv[1..] == words[1..rule.argv.len()]
                })
                .map(|rule| rule.decision)
                .max()
                .unwrap_or(self.default);
            decision = decision.max(segment_decision);
        }
        if !any {
            decision = self.default;
        }
        if opaque {
            decision = decision.max(CommandDecision::Ask);
        }
        decision
    }
}

pub fn egress_decision(policy_present: bool, proxy_network: Option<&str>) -> EgressDecision<'_> {
    match (policy_present, proxy_network) {
        (_, Some(network)) => EgressDecision::Proxied(network),
        (true, None) => EgressDecision::Denied,
        (false, None) => EgressDecision::Unset,
    }
}

/// What the egress layer decided about this exec's network, as three
/// states rather than two.
///
/// The distinction that matters is between *no decision* and a
/// decision of *deny*. Both used to arrive as `None` alongside a
/// network name, so a channel whose policy said "no egress" was
/// indistinguishable from an exec that had no policy at all, and both
/// fell through to the legacy `network` flag. With that flag set, the
/// deny case joined Docker's default bridge: the strictest policy
/// produced the widest network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressDecision<'a> {
    /// No egress policy reached this exec. The legacy `network` flag
    /// decides, as it did before per-channel egress existed.
    Unset,
    /// A policy decided: no egress. Nothing to proxy because nothing
    /// is granted, so the container gets no network whatever the
    /// legacy flag says.
    Denied,
    /// A policy decided: egress through the proxy on this internal
    /// network.
    Proxied(&'a str),
}

/// Build the `HostConfig` for a sandboxed exec. Extracted so the
/// hardening settings can be asserted without spinning up Docker.
///
/// The fixed hardening (no capabilities, no privilege elevation,
/// read-only root, tmpfs `/tmp`) comes from
/// [`wirken_sandbox::hardened_host_config`], the same function MCP server
/// containers use. What is particular to `exec` is set here:
///
/// * the seccomp profile in [`wirken_sandbox::seccomp`], which refuses
///   `unshare`, `mount` and a namespace-making `clone` on its own terms
///   rather than on the runtime default's;
/// * the agent workspace, bind-mounted read-write at `/workspace`, or
///   under a [`WorkspaceScope`] read-only with only the scope's
///   directories writable;
/// * the memory, PID, and CPU caps;
/// * `egress`: what the egress layer decided. `Proxied` joins the
///   named Docker network, created `Internal` with inter-container
///   communication off, so the only address it can reach is the
///   gateway where this exec's egress proxy listens. DNS is pinned to
///   an address with nothing behind it: the container must not resolve
///   names itself, because the proxy resolves them after the allowlist
///   decision. `Denied` gets no network. `Unset` means no policy
///   reached this exec and the legacy flag decides.
/// * `/etc/resolv.conf`: Docker writes the host's resolver and search
///   domains into it even for a container with no network. Every exec
///   but one on Docker's default bridge gets the loopback resolver and
///   no search domain instead, so the file names nothing of the host's
///   network.
pub fn build_host_config(
    config: &SandboxConfig,
    workspace_str: &str,
    egress: EgressDecision<'_>,
) -> HostConfig {
    // An egress decision wins over the legacy `network` bool, in both
    // directions. The proxy path is the bounded one, and letting
    // `network: true` widen it back to unrestricted host networking
    // would defeat the allowlist the operator configured. A decision
    // of `Denied` is equally a decision: it is not the absence of one,
    // and it does not hand the question back to a flag that predates
    // per-channel egress. Only `Unset` does that.
    let network_mode = match (egress, config.network) {
        (EgressDecision::Proxied(name), _) => Some(name.to_string()),
        (EgressDecision::Denied, _) => Some("none".to_string()),
        (EgressDecision::Unset, true) => None,
        (EgressDecision::Unset, false) => Some("none".to_string()),
    };
    // On the egress network the container must not resolve names
    // itself. With no network it cannot, and the pin is there for what
    // the file would otherwise say: the host's resolver and search
    // domains. Only an exec on Docker's default bridge, the legacy
    // flag with no policy, keeps the host's, because it resolves.
    let on_default_bridge = network_mode.is_none();
    let (dns, dns_search) = if on_default_bridge {
        (None, None)
    } else {
        (
            Some(vec!["127.0.0.1".to_string()]),
            Some(vec![".".to_string()]),
        )
    };
    let (binds, mounts) = workspace_mounts(workspace_str, config.workspace_scope.as_ref());
    wirken_sandbox::hardened_host_config(wirken_sandbox::HostSettings {
        binds,
        mounts,
        network_mode,
        dns,
        dns_search,
        memory: config.memory_bytes,
        pids: config.pids_limit,
        nano_cpus: Some(CPU_LIMIT),
        runtime: config.mode.runtime_name(),
        seccomp: wirken_sandbox::seccomp::Seccomp::Profile,
    })
}

/// The workspace's mounts: all of it read-write, or under a
/// [`WorkspaceScope`] read-only with the scope's writable directories
/// bound over it and its masked ones behind an empty read-only tmpfs.
fn workspace_mounts(
    workspace_str: &str,
    scope: Option<&WorkspaceScope>,
) -> (Vec<String>, Vec<bollard::models::Mount>) {
    let Some(scope) = scope else {
        return (vec![format!("{workspace_str}:/workspace:rw")], Vec::new());
    };
    let mut binds = vec![format!("{workspace_str}:/workspace:ro")];
    for rel in &scope.writable {
        let rel = rel.to_string_lossy();
        binds.push(format!("{workspace_str}/{rel}:/workspace/{rel}:rw"));
    }
    for r in &scope.rebound {
        binds.push(format!(
            "{workspace_str}/{}:/workspace/{}:rw",
            r.from.to_string_lossy(),
            r.at.to_string_lossy()
        ));
    }
    let mounts = scope
        .masked
        .iter()
        .map(|rel| bollard::models::Mount {
            target: Some(format!("/workspace/{}", rel.to_string_lossy())),
            typ: Some(bollard::models::MountType::TMPFS),
            read_only: Some(true),
            tmpfs_options: Some(bollard::models::MountTmpfsOptions {
                size_bytes: Some(4096),
                mode: Some(0o555),
                ..Default::default()
            }),
            ..Default::default()
        })
        .collect();
    (binds, mounts)
}

/// Whether a file name matches one glob: `*` at the start or the end,
/// or none; compared without case.
pub fn name_matches_glob(name: &str, glob: &str) -> bool {
    let (name, glob) = (name.to_ascii_lowercase(), glob.to_ascii_lowercase());
    if let Some(suffix) = glob.strip_prefix('*') {
        name.len() > suffix.len() && name.ends_with(suffix)
    } else if let Some(prefix) = glob.strip_suffix('*') {
        name.starts_with(prefix)
    } else {
        name == glob
    }
}

/// The most files one command can have masked. A workspace with more
/// refuses the command rather than run it with some unmasked.
pub const MAX_MASKED_FILES: usize = 4096;

/// What one command does not see of the workspace, relative to it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Masks {
    /// Covered by an empty read-only file.
    pub files: Vec<PathBuf>,
    /// Covered by an empty read-only tmpfs.
    pub dirs: Vec<PathBuf>,
}

/// The files of `workspace` an exec under `globs` must not see, relative
/// to it. See [`masks_for`].
pub fn masked_files(
    workspace: &Path,
    globs: &[String],
    scope: Option<&WorkspaceScope>,
) -> Result<Vec<PathBuf>, String> {
    masks_for(workspace, globs, false, scope).map(|m| m.files)
}

/// What an exec under `globs` and `hide_git` must not see: every regular
/// file whose name matches, and the file inside the workspace a symlink
/// whose name matches resolves to (a symlink with another name that
/// leads to a matching file reaches the mask on that file); with
/// `hide_git`, every `.git` directory and `.git` file. `.git` is not
/// walked, nor a directory `scope` masks, nor a symlinked directory.
pub fn masks_for(
    workspace: &Path,
    globs: &[String],
    hide_git: bool,
    scope: Option<&WorkspaceScope>,
) -> Result<Masks, String> {
    let matches = |name: &str| globs.iter().any(|g| name_matches_glob(name, g));
    let masked_dirs: Vec<&PathBuf> = scope.map(|s| s.masked.iter().collect()).unwrap_or_default();
    let mut out = Masks::default();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let dir = workspace.join(&rel);
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| format!("{} cannot be read: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("{} cannot be read: {e}", dir.display()))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Err(format!(
                    "{} has a name that is not UTF-8 and cannot be masked",
                    entry.path().display()
                ));
            };
            let child = rel.join(name);
            let meta = std::fs::symlink_metadata(entry.path())
                .map_err(|e| format!("{} cannot be read: {e}", entry.path().display()))?;
            if name == ".git" {
                if hide_git && meta.is_dir() {
                    out.dirs.push(child);
                } else if hide_git {
                    out.files.push(child);
                }
            } else if meta.is_dir() {
                if !masked_dirs.iter().any(|m| child.starts_with(m)) {
                    stack.push(child);
                }
            } else if matches(name) {
                if meta.file_type().is_symlink() {
                    // What a command would read through it, when that is
                    // in the workspace; elsewhere it reads nothing.
                    if let Ok(real) = entry.path().canonicalize()
                        && real.is_file()
                        && let Ok(inside) = real.strip_prefix(workspace)
                    {
                        out.files.push(inside.to_path_buf());
                    }
                } else {
                    out.files.push(child);
                }
            }
        }
    }
    out.files.sort();
    out.files.dedup();
    out.dirs.sort();
    let count = out.files.len() + out.dirs.len();
    if count > MAX_MASKED_FILES {
        return Err(format!(
            "{count} files are to be masked, more than {MAX_MASKED_FILES}"
        ));
    }
    Ok(out)
}

/// An empty read-only file in a directory only this process's user
/// reads, bound over each masked file.
fn empty_file() -> Result<PathBuf, String> {
    static EMPTY: std::sync::OnceLock<Result<tempfile::TempDir, String>> =
        std::sync::OnceLock::new();
    let dir = EMPTY
        .get_or_init(|| {
            let dir = tempfile::Builder::new()
                .prefix("wirken-mask-")
                .tempdir()
                .map_err(|e| format!("the empty file for masks cannot be made: {e}"))?;
            let file = dir.path().join("empty");
            std::fs::write(&file, b"")
                .map_err(|e| format!("the empty file for masks cannot be made: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444))
                    .map_err(|e| format!("the empty file for masks cannot be made: {e}"))?;
            }
            Ok(dir)
        })
        .as_ref()
        .map_err(Clone::clone)?;
    Ok(dir.path().join("empty"))
}

/// One read-only bind of the empty file over each masked file, and an
/// empty read-only tmpfs over each masked directory.
pub fn mask_mounts(masks: &Masks) -> Result<Vec<bollard::models::Mount>, String> {
    let mut out = Vec::new();
    if !masks.files.is_empty() {
        let source = empty_file()?.to_string_lossy().to_string();
        out.extend(masks.files.iter().map(|rel| bollard::models::Mount {
            target: Some(format!("/workspace/{}", rel.to_string_lossy())),
            source: Some(source.clone()),
            typ: Some(bollard::models::MountType::BIND),
            read_only: Some(true),
            ..Default::default()
        }));
    }
    out.extend(masks.dirs.iter().map(|rel| bollard::models::Mount {
        target: Some(format!("/workspace/{}", rel.to_string_lossy())),
        typ: Some(bollard::models::MountType::TMPFS),
        read_only: Some(true),
        tmpfs_options: Some(bollard::models::MountTmpfsOptions {
            size_bytes: Some(4096),
            mode: Some(0o555),
            ..Default::default()
        }),
        ..Default::default()
    }));
    Ok(out)
}

/// The sidecar for one exec. It runs as the operator, so the broker's
/// socket directory and socket admit the operator alone: no other local
/// user can ask the broker for decisions or write rows through it.
#[cfg(unix)]
pub(crate) fn exec_sidecar_spec(
    id: String,
    image: String,
    binary: std::path::PathBuf,
    rootless: bool,
) -> SidecarSpec {
    SidecarSpec {
        name_prefix: "wirken-egress".into(),
        socket_dir: std::env::temp_dir().join(format!("wirken-egress-{id}")),
        id,
        image,
        binary,
        labels: Default::default(),
        user: Some(wirken_sandbox::operator_user(rootless)),
        socket_dir_mode: 0o700,
        socket_mode: 0o600,
        // As JSON, which is how Docker takes it; `provision_egress`
        // replaces it with the runtime's own form.
        seccomp: wirken_sandbox::seccomp::Seccomp::Profile,
        inject: None,
    }
}

/// Detect if Docker is available.
pub async fn detect_runtime() -> Option<String> {
    if let Ok(docker) = Docker::connect_with_local_defaults()
        && docker.version().await.is_ok()
    {
        return Some("docker".into());
    }
    None
}

/// Detect whether the given image is present locally. Returns false
/// if Docker is unreachable or the image is not pulled. Used by the
/// Docker-backed integration tests to skip cleanly when the sandbox
/// base image has not been pulled on the host (CI runners, for
/// example, do not pre-pull `debian:bookworm-slim`).
pub async fn detect_image(image: &str) -> bool {
    let Ok(docker) = Docker::connect_with_local_defaults() else {
        return false;
    };
    docker
        .inspect_image(
            image,
            None::<bollard::query_parameters::InspectImageOptions>,
        )
        .await
        .is_ok()
}

/// Detect if gVisor (runsc) is available as a Docker runtime.
/// Checks both that Docker is running and that `runsc` is listed in its runtimes.
/// Whether `kata` is registered as a Docker runtime.
pub async fn detect_kata() -> bool {
    let Ok(docker) = Docker::connect_with_local_defaults() else {
        return false;
    };
    let Ok(info) = docker.info().await else {
        return false;
    };
    info.runtimes.is_some_and(|r| r.contains_key("kata"))
}

pub async fn detect_gvisor() -> bool {
    let Ok(docker) = Docker::connect_with_local_defaults() else {
        return false;
    };
    let Ok(info) = docker.info().await else {
        return false;
    };
    // Docker info returns runtimes as a map. Check if "runsc" is a key.
    if let Some(runtimes) = info.runtimes {
        return runtimes.contains_key("runsc");
    }
    false
}

/// What an `exec` reports for a command's two streams, on the host
/// and in a container alike: stdout as printed, then stderr behind a
/// `[stderr] ` prefix on a line of its own, `(no output)` when both are
/// empty, cut at 32,000 bytes. Everything from the first line that
/// starts with `[stderr] ` on is stderr, which is how a reader of the
/// session log tells the two apart.
/// The variable every `exec` is given a fresh value in. A harness that
/// shows a defect prints the value on a line of its own once it
/// reaches its assertion, and the result row records that it did
/// ([`wirken_audit::SandboxProvenance::reached`]), with the line taken
/// out of the output it records. A fixed word could
/// be printed by the code under test, or sit in its files; this value
/// exists only in the command's environment, from the moment it
/// starts.
pub const REACH_ENV: &str = "LYRIK_REACHED";

/// The variable every `exec` is given a second fresh value in. A harness
/// prints it on a line of its own immediately before it exits with its
/// assertion's verdict; [`REACH_ENV`]'s line marks its arrival at the
/// attack. A run that printed the first and not the second reached the
/// attack and did not get to its assertion: the code it attacked ended
/// it, by an exception, an exit or a refusal.
pub const ASSERT_ENV: &str = "LYRIK_ASSERTED";

/// A fresh value for [`REACH_ENV`].
pub fn reach_value() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Whether `command` sets [`REACH_ENV`] itself, so that what its harness
/// prints is a value of the command's own and not the runner's: a shell
/// assignment (`LYRIK_REACHED=x cmd`, `export LYRIK_REACHED=x`,
/// `env LYRIK_REACHED=x cmd`), `unset LYRIK_REACHED`, or in inline code
/// `os.environ["LYRIK_REACHED"] = x`, `setenv("LYRIK_REACHED", ...)` and
/// `putenv("LYRIK_REACHED=...")`. Reading it is not setting it:
/// `$LYRIK_REACHED`, `${LYRIK_REACHED}`, `os.environ["LYRIK_REACHED"]`.
pub fn sets_reach(command: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut from = 0;
    while let Some(i) = command.get(from..).and_then(|s| s.find(REACH_ENV)) {
        let at = from + i;
        let end = at + REACH_ENV.len();
        from = end;
        let before = command.get(..at).unwrap_or_default();
        let after = command.get(end..).unwrap_or_default();
        if before.chars().next_back().is_some_and(word) || after.chars().next().is_some_and(word) {
            continue;
        }
        if matches!(before.chars().next_back(), Some('$' | '{')) {
            continue;
        }
        let quoted = before.trim_end_matches(['"', '\'']);
        if quoted.ends_with("setenv(") || quoted.ends_with("putenv(") {
            return true;
        }
        let head = before.trim_end();
        if head
            .strip_suffix("unset")
            .is_some_and(|rest| !rest.chars().next_back().is_some_and(word))
        {
            return true;
        }
        let rest = after.trim_start_matches(['"', '\'', ']']).trim_start();
        if rest.starts_with('=') && !rest.starts_with("==") {
            return true;
        }
    }
    false
}

/// `stdout` without the lines that are `value`, and whether there was
/// one. The row keeps the fact and not the value, so two runs of one
/// harness record the same output, and no reader learns a value to
/// print another time.
pub fn take_reach(stdout: &str, value: &str) -> (String, bool) {
    let mut reached = false;
    let mut kept = String::with_capacity(stdout.len());
    for line in stdout.split_inclusive('\n') {
        if line.trim() == value {
            reached = true;
        } else {
            kept.push_str(line);
        }
    }
    (kept, reached)
}

pub fn exec_output(stdout: &str, stderr: &str) -> String {
    let mut result = String::new();
    if !stdout.is_empty() {
        result.push_str(stdout);
    }
    if !stderr.is_empty() {
        if !result.is_empty() {
            result.push('\n');
        }
        result.push_str("[stderr] ");
        result.push_str(stderr);
    }
    if result.is_empty() {
        result.push_str("(no output)");
    }
    if result.len() > 32_000 {
        let mut cut = 32_000;
        while !result.is_char_boundary(cut) {
            cut -= 1;
        }
        result.truncate(cut);
        result.push_str("\n... (truncated)");
    }
    result
}

/// The most of a command's sanitizer reports kept on its record.
const SANITIZER_REPORT_BYTES: usize = 16_000;

/// The sanitizer reports in a command's output, in the order printed: each
/// AddressSanitizer, LeakSanitizer, MemorySanitizer or ThreadSanitizer block
/// from its `ERROR` or `WARNING` line through its `SUMMARY` or `ABORTING`
/// line, and each UndefinedBehaviorSanitizer `runtime error` line with the
/// stack frames under it. `None` when there is none.
pub fn sanitizer_report(stdout: &str, stderr: &str) -> Option<String> {
    let opens = |l: &str| {
        (l.contains("==ERROR: ") && l.contains("Sanitizer"))
            || l.contains("WARNING: MemorySanitizer")
            || l.contains("WARNING: ThreadSanitizer")
    };
    let mut out = String::new();
    for text in [stderr, stdout] {
        let mut lines = text.lines().peekable();
        while let Some(l) = lines.next() {
            if opens(l) {
                out.push_str(l);
                out.push('\n');
                for m in lines.by_ref() {
                    out.push_str(m);
                    out.push('\n');
                    if m.contains("==ABORTING") || m.starts_with("SUMMARY: ") {
                        break;
                    }
                }
            } else if l.contains(": runtime error: ") {
                out.push_str(l);
                out.push('\n');
                while let Some(m) = lines.next_if(|m| m.trim_start().starts_with('#')) {
                    out.push_str(m);
                    out.push('\n');
                }
            } else if l.starts_with("SUMMARY: UndefinedBehaviorSanitizer") {
                out.push_str(l);
                out.push('\n');
            }
        }
    }
    if out.is_empty() {
        return None;
    }
    if out.len() > SANITIZER_REPORT_BYTES {
        let mut cut = SANITIZER_REPORT_BYTES;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        out.push_str("\n... (truncated)");
    }
    Some(out)
}

#[allow(
    clippy::string_slice,
    reason = "a simple UUID string is 32 ASCII hex digits"
)]
fn short_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..12].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_container_carries_cpu_cap_and_keeps_default_timeout() {
        let cfg = SandboxConfig::default();
        assert_eq!(cfg.timeout_secs, DEFAULT_TIMEOUT_SECS);
        let host = build_host_config(&cfg, "/workspace", EgressDecision::Denied);
        assert_eq!(host.nano_cpus, Some(CPU_LIMIT));
        assert_eq!(host.memory, Some(MEMORY_LIMIT));
        assert_eq!(host.pids_limit, Some(PIDS_LIMIT));
    }
}
