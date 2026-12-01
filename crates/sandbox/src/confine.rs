//! Unprivileged kernel confinement: Landlock, and a seccomp filter that
//! refuses network sockets.
//!
//! What a confined process may touch is built in the parent, before the
//! fork: the Landlock ruleset as a file descriptor, the seccomp filter as
//! a compiled program, the cgroup it joins as a path. The child, between
//! fork and exec, only makes the system calls that apply them, in the
//! order the kernel needs: the namespaces, the cgroup, `no_new_privs`,
//! the ruleset, the filter. Each is one-way: nothing the child does can
//! lift it, and every process it starts inherits it.
//!
//! The ruleset hard-requires [`REQUIRED_ABI`]. A kernel without it is a
//! refusal, never a process run with less.

use std::ffi::CString;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

/// The Landlock ABI the rules need: file access with `Refer` (2) and
/// `Truncate` (3).
pub const REQUIRED_ABI: i32 = 3;

const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;

/// The Landlock ABI the running kernel offers, 0 for none.
pub fn abi() -> i32 {
    // SAFETY: landlock_create_ruleset with a null attribute, size 0 and
    // the VERSION flag only reports the ABI; it creates nothing.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    i32::try_from(rc).unwrap_or(0).max(0)
}

/// What a confined process may reach.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    /// Read and execute beneath each.
    pub read_exec: Vec<PathBuf>,
    /// Read, write, create and remove beneath each.
    pub read_write: Vec<PathBuf>,
    /// Refuse every socket but a Unix one, and `io_uring`, which opens
    /// sockets without the `socket` call.
    pub no_network: bool,
}

/// A path that exists, so the ruleset can open it. Paths that do not are
/// left out rather than refused: `/lib64` is not on every system.
fn existing(paths: &[PathBuf]) -> impl Iterator<Item = &PathBuf> {
    paths.iter().filter(|p| p.exists())
}

/// The Landlock ruleset for `rules`, created and not yet applied.
fn ruleset(rules: &Rules) -> Result<landlock::RulesetCreated, String> {
    let have = abi();
    if have < REQUIRED_ABI {
        return Err(format!(
            "the kernel offers Landlock ABI {have}, and the rules need {REQUIRED_ABI}"
        ));
    }
    let all = AccessFs::from_all(ABI::V3);
    let read_exec = AccessFs::from_read(ABI::V3);
    let mut created = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(all)
        .map_err(|e| format!("landlock: {e}"))?
        .create()
        .map_err(|e| format!("landlock: {e}"))?;
    // A file takes only the rights that apply to a file.
    let for_path = |path: &Path, access: landlock::BitFlags<AccessFs>| {
        if path.is_dir() {
            access
        } else {
            access & AccessFs::from_file(ABI::V3)
        }
    };
    for (paths, access) in [(&rules.read_exec, read_exec), (&rules.read_write, all)] {
        for path in existing(paths) {
            let fd = PathFd::new(path).map_err(|e| format!("landlock {}: {e}", path.display()))?;
            created = created
                .add_rule(PathBeneath::new(fd, for_path(path, access)))
                .map_err(|e| format!("landlock {}: {e}", path.display()))?;
        }
    }
    Ok(created)
}

/// The filter that refuses network sockets.
fn network_filter() -> Result<BpfProgram, String> {
    #[cfg(target_arch = "x86_64")]
    let arch = TargetArch::x86_64;
    #[cfg(target_arch = "aarch64")]
    let arch = TargetArch::aarch64;
    let not_unix = SeccompRule::new(vec![
        SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Ne,
            libc::AF_UNIX as u64,
        )
        .map_err(|e| format!("seccomp: {e}"))?,
    ])
    .map_err(|e| format!("seccomp: {e}"))?;
    let rules = [
        (libc::SYS_socket, vec![not_unix]),
        (libc::SYS_io_uring_setup, Vec::new()),
    ]
    .into_iter()
    .collect();
    SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EACCES as u32),
        arch,
    )
    .map_err(|e| format!("seccomp: {e}"))?
    .try_into()
    .map_err(|e: seccompiler::BackendError| format!("seccomp: {e}"))
}

/// A confinement built in the parent, applied in a child before exec.
pub struct Prepared {
    ruleset: OwnedFd,
    filter: Option<BpfProgram>,
    /// `cgroup.procs` of the cgroup the child joins.
    cgroup_procs: Option<CString>,
    /// Try a user and network namespace; a kernel that refuses one
    /// leaves the child without it, still under the ruleset and filter.
    namespaces: bool,
}

impl Prepared {
    /// Build `rules`, the child to join `cgroup` when one is given.
    pub fn new(rules: &Rules, cgroup: Option<&Path>, namespaces: bool) -> Result<Self, String> {
        let ruleset: Option<OwnedFd> = ruleset(rules)?.into();
        let ruleset = ruleset.ok_or("landlock: the ruleset was not created")?;
        let filter = rules.no_network.then(network_filter).transpose()?;
        let cgroup_procs = cgroup
            .map(|c| CString::new(c.join("cgroup.procs").as_os_str().as_encoded_bytes()))
            .transpose()
            .map_err(|e| format!("cgroup path: {e}"))?;
        Ok(Self {
            ruleset,
            filter,
            cgroup_procs,
            namespaces,
        })
    }

    /// Apply in the child, between fork and exec.
    ///
    /// # Safety
    ///
    /// Call only in a child after `fork` and before `exec`, as
    /// `pre_exec` does: it changes the calling process for good. It
    /// makes system calls only, and allocates nothing.
    pub unsafe fn apply(&self) -> std::io::Result<()> {
        let fail = || Err(std::io::Error::last_os_error());
        if self.namespaces {
            // SAFETY: unshare in the single-threaded child; a refusal
            // is ignored, the ruleset and filter below still apply.
            unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) };
        }
        if let Some(procs) = &self.cgroup_procs {
            // SAFETY: a path the parent built, opened and written with
            // the child's own pid, "0".
            let fd = unsafe { libc::open(procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                return fail();
            }
            // SAFETY: two bytes from a static buffer to an open fd.
            let n = unsafe { libc::write(fd, b"0\n".as_ptr().cast(), 2) };
            // SAFETY: closing the fd opened above.
            unsafe { libc::close(fd) };
            if n < 0 {
                return fail();
            }
        }
        // SAFETY: prctl with constant arguments.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return fail();
        }
        // SAFETY: landlock_restrict_self with a ruleset fd the parent
        // created and holds open, and no flags.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_restrict_self,
                self.ruleset.as_raw_fd(),
                0u32,
            )
        };
        if rc != 0 {
            return fail();
        }
        if let Some(filter) = &self.filter {
            seccompiler::apply_filter(filter).map_err(std::io::Error::other)?;
        }
        Ok(())
    }
}

/// Confine the calling process to `rules`, for good, with
/// `no_new_privs`. For a process that confines itself at start, before
/// it starts any thread that could be left out.
pub fn confine_self(rules: &Rules) -> Result<(), String> {
    let status = ruleset(rules)?
        .restrict_self()
        .map_err(|e| format!("landlock: {e}"))?;
    if status.ruleset != landlock::RulesetStatus::FullyEnforced {
        return Err(format!("landlock enforced {:?}", status.ruleset));
    }
    if rules.no_network {
        seccompiler::apply_filter(&network_filter()?).map_err(|e| format!("seccomp: {e}"))?;
    }
    Ok(())
}

/// Whether this kernel lets an unprivileged process make a user and a
/// network namespace: a child that tries is spawned and waited for.
pub fn namespaces_allowed() -> bool {
    let mut cmd = std::process::Command::new("/bin/true");
    // SAFETY: unshare in the single-threaded child before exec; the
    // child exits non-zero when it is refused.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut cmd, || {
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.status().is_ok_and(|s| s.success())
}

/// A cgroup for one confined process under `parent`, a delegated cgroup
/// with `memory` and `pids` enabled for its children, with the limits
/// written. Removed by [`remove_cgroup`] once the process is gone.
pub fn cgroup_for(parent: &Path, name: &str, memory: u64, pids: u64) -> Result<PathBuf, String> {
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
    let path = parent.join(name);
    std::fs::create_dir(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let write = |file: &str, value: String| {
        std::fs::write(path.join(file), value).map_err(|e| format!("{file}: {e}"))
    };
    if let Err(e) =
        write("memory.max", memory.to_string()).and_then(|()| write("pids.max", pids.to_string()))
    {
        let _ = std::fs::remove_dir(&path);
        return Err(e);
    }
    Ok(path)
}

/// Remove a cgroup [`cgroup_for`] made, once nothing is in it.
pub fn remove_cgroup(path: &Path) {
    let _ = std::fs::remove_dir(path);
}

/// The system's directories, read and execute.
pub const SYSTEM: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt",
];

/// Devices a process reads.
pub const READ_DEVICES: &[&str] = &["/dev/zero", "/dev/random", "/dev/urandom"];

/// [`SYSTEM`] and [`READ_DEVICES`].
pub fn system() -> Vec<PathBuf> {
    SYSTEM
        .iter()
        .chain(READ_DEVICES)
        .map(PathBuf::from)
        .collect()
}

/// The files a name lookup reads, where `/etc` links them outside the
/// system's directories, as `/etc/resolv.conf` is under
/// systemd-resolved. Landlock checks the file a link resolves to.
pub fn resolver_files() -> Vec<PathBuf> {
    [
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/nsswitch.conf",
        "/etc/localtime",
    ]
    .iter()
    .filter_map(|p| Path::new(p).canonicalize().ok())
    .filter(|p| !SYSTEM.iter().any(|s| p.starts_with(s)))
    .collect()
}

/// The paths that grant everything beneath `root` but `excluded`: `root`
/// itself when nothing excluded is beneath it, else each entry of it,
/// taken the same way. A symbolic link that resolves to an excluded
/// path, or to a directory holding one, is left out, since a rule
/// follows the link. Paths are compared as given; pass them
/// canonical. What is created beneath an entry left out later is not
/// covered.
pub fn beneath_except(root: &Path, excluded: &[PathBuf]) -> Vec<PathBuf> {
    let touches = |p: &Path| {
        excluded
            .iter()
            .any(|e| e.starts_with(p) || p.starts_with(e))
    };
    if excluded.iter().any(|e| root.starts_with(e)) {
        return Vec::new();
    }
    if !touches(root) {
        return vec![root.to_path_buf()];
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if entry.file_type().is_ok_and(|t| t.is_symlink()) {
            match path.canonicalize() {
                Ok(target) if !touches(&target) => out.push(path),
                _ => {}
            }
            continue;
        }
        out.extend(beneath_except(&path, excluded));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On a kernel with the ABI, a child confined to read the system
    /// and write one directory can do that and nothing more: a file
    /// outside is not read, nothing is written outside, and no network
    /// socket opens.
    #[test]
    fn a_confined_child_reaches_only_what_its_rules_allow() {
        if abi() < REQUIRED_ABI {
            eprintln!("skipping: the kernel offers Landlock ABI {}", abi());
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), "s").unwrap();
        let rules = Rules {
            read_exec: ["/usr", "/bin", "/lib", "/lib64", "/etc"]
                .iter()
                .map(PathBuf::from)
                .collect(),
            read_write: vec![work.clone(), PathBuf::from("/dev/null")],
            no_network: true,
        };
        let prepared = std::sync::Arc::new(Prepared::new(&rules, None, false).unwrap());
        let script = format!(
            "echo ok > {w}/made && cat {o}/secret; echo read=$?; touch {o}/new; echo write=$?; \
             exec 3<>/dev/tcp/127.0.0.1/9 2>/dev/null; echo net=$?",
            w = work.display(),
            o = outside.display()
        );
        let mut cmd = std::process::Command::new("/bin/bash");
        cmd.arg("-c").arg(script);
        let p = prepared.clone();
        // SAFETY: Prepared::apply is written for pre_exec.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || p.apply());
        }
        let out = cmd.output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(work.join("made").exists(), "{text}");
        assert!(text.contains("read=1"), "{text}");
        assert!(text.contains("write=1"), "{text}");
        assert!(text.contains("net=1"), "{text}");
        assert!(!outside.join("new").exists());
    }

    /// Everything beneath a root is granted but the excluded paths, and
    /// a link to one of them is not followed into it.
    #[test]
    fn beneath_except_leaves_out_the_excluded_and_links_to_them() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("a/keys")).unwrap();
        std::fs::create_dir_all(root.join("b")).unwrap();
        std::fs::write(root.join("a/keys/k"), "k").unwrap();
        std::fs::write(root.join("a/open"), "o").unwrap();
        std::fs::write(root.join("vault.db"), "v").unwrap();
        std::os::unix::fs::symlink(root.join("a"), root.join("link-a")).unwrap();
        std::os::unix::fs::symlink(root.join("b"), root.join("link-b")).unwrap();
        let excluded = [root.join("a/keys"), root.join("vault.db")];
        let mut got = beneath_except(&root, &excluded);
        got.sort();
        assert_eq!(
            got,
            [root.join("a/open"), root.join("b"), root.join("link-b")]
        );
        assert_eq!(beneath_except(&root.join("b"), &excluded), [root.join("b")]);
        assert!(beneath_except(&root.join("a/keys"), &excluded).is_empty());
    }
}
