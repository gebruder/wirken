//! One `exec` under sandbox mode `landlock`: the command runs on the
//! host as a child confined before it execs.
//!
//! It may read and execute the system's directories, read and write the
//! workspace and a temporary directory of its own, write `/dev/null`,
//! and nothing else: not the data directory, not the operator's home,
//! not `/proc`. Every network socket but a Unix one is refused. Where
//! the kernel lets an unprivileged process make them, it gets a user and
//! a network namespace of its own; where `sandbox.json` names a
//! delegated `cgroup_parent`, a cgroup of its own with the memory and
//! process limits.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use wirken_sandbox::confine::{Prepared, Rules};

/// The system's directories, read and execute.
const SYSTEM: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt",
];

/// Devices a shell reads.
const READ_DEVICES: &[&str] = &["/dev/zero", "/dev/random", "/dev/urandom"];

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
}

impl Confined {
    pub fn new(workspace: &Path, config: &crate::sandbox::SandboxConfig) -> Result<Self, String> {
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
            read_exec: SYSTEM
                .iter()
                .chain(READ_DEVICES)
                .map(PathBuf::from)
                .collect(),
            read_write: vec![
                workspace.clone(),
                tmp.path().to_path_buf(),
                PathBuf::from("/dev/null"),
            ],
            no_network: true,
        };
        let prepared = Prepared::new(&rules, cgroup.as_deref(), namespaces())?;
        Ok(Self {
            prepared: Arc::new(prepared),
            tmp,
            cgroup,
            workspace,
        })
    }

    /// Set the command's home and temporary directory, and have it
    /// confined between fork and exec.
    pub fn prepare(&self, cmd: &mut tokio::process::Command) {
        cmd.env("HOME", &self.workspace);
        cmd.env("TMPDIR", self.tmp.path());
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
