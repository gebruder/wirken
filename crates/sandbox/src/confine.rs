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
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset,
    RulesetAttr, RulesetCreatedAttr,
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
    /// Which sockets it may open.
    pub network: Network,
}

/// The sockets a confined process may open. `io_uring`, which opens
/// sockets without the `socket` call, is refused under every kind, and
/// so is any x32 system call, which the per-call rules would not see.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Network {
    /// Sockets of any family, and every `connect` answered by the parent
    /// under [`ConnectPolicy::Admit`]: an IPv4 or IPv6 one to wherever it
    /// names, a Unix one only to a path the parent admits. For the
    /// gateway's own processes, which reach the network and the gateway.
    Admitted,
    /// No socket of any family, a Unix one included: Landlock below ABI
    /// 9 does not hold a connect to a Unix socket, so the filter is
    /// what keeps it from the container runtime's socket, the session
    /// bus or an agent socket. `socketpair` is left: it reaches no path.
    #[default]
    None,
    /// IPv4 and IPv6 stream sockets only, and every `connect` on one
    /// answered by the parent ([`ConnectSupervisor`]): the kernel never
    /// connects the child's own socket. The parent puts a socket of its
    /// own, connected where it chooses, in its place. `bind`, `listen`
    /// and TCP Fast Open sends are refused, and where the kernel has
    /// Landlock ABI 4 the child may itself neither bind nor connect a
    /// TCP socket.
    Proxied,
}

/// `path` opened for a rule, and whether it is a directory, or `None`
/// where it does not exist. A path that is not there is left out rather
/// than refused: `/lib64` is not on every system, and a file listed a
/// moment ago, a journal in the data directory or another process's
/// temporary directory, may be gone by now. The open is the check, and
/// what was opened is what is asked about, so nothing changes between
/// the two.
fn opened(path: &Path) -> Result<Option<(PathFd, bool)>, String> {
    use std::os::fd::AsFd as _;
    let failed = |e: &dyn std::fmt::Display| format!("landlock {}: {e}", path.display());
    let fd = match PathFd::new(path) {
        Ok(fd) => fd,
        Err(landlock::PathFdError::OpenCall { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(None);
        }
        Err(e) => return Err(failed(&e)),
    };
    let is_dir = fd
        .as_fd()
        .try_clone_to_owned()
        .and_then(|fd| std::fs::File::from(fd).metadata())
        .map_err(|e| failed(&e))?
        .is_dir();
    Ok(Some((fd, is_dir)))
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
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(all)
        .map_err(|e| format!("landlock: {e}"))?;
    // Under a proxied network, where the kernel has TCP rules: no bind
    // and no connect of the child's own. A socket the parent connected
    // and put in its place is already connected.
    if rules.network == Network::Proxied && have >= 4 {
        ruleset = ruleset
            .handle_access(AccessNet::from_all(ABI::V4))
            .map_err(|e| format!("landlock: {e}"))?;
    }
    let mut created = ruleset.create().map_err(|e| format!("landlock: {e}"))?;
    for (paths, access) in [(&rules.read_exec, read_exec), (&rules.read_write, all)] {
        for path in paths {
            let Some((fd, is_dir)) = opened(path)? else {
                continue;
            };
            // A file takes only the rights that apply to a file.
            let access = if is_dir {
                access
            } else {
                access & AccessFs::from_file(ABI::V3)
            };
            created = created
                .add_rule(PathBeneath::new(fd, access))
                .map_err(|e| format!("landlock {}: {e}", path.display()))?;
        }
    }
    Ok(created)
}

#[cfg(target_arch = "x86_64")]
const ARCH: TargetArch = TargetArch::x86_64;
#[cfg(target_arch = "aarch64")]
const ARCH: TargetArch = TargetArch::aarch64;

/// A placeholder action the notify filter is compiled with, then
/// rewritten to `SECCOMP_RET_USER_NOTIF`, which the compiler has no
/// action for.
const NOTIFY_MARK: u32 = 0x7a11;

/// Compile `rules`, matched calls returning `action`, with the x32
/// guard after the architecture check.
fn compile(
    rules: std::collections::BTreeMap<i64, Vec<SeccompRule>>,
    action: SeccompAction,
) -> Result<BpfProgram, String> {
    let mut program: BpfProgram = SeccompFilter::new(rules, SeccompAction::Allow, action, ARCH)
        .map_err(|e| format!("seccomp: {e}"))?
        .try_into()
        .map_err(|e: seccompiler::BackendError| format!("seccomp: {e}"))?;
    // The compiler's first three instructions check the architecture.
    // An x32 call carries bit 30 in its number under the x86_64
    // architecture and would match no rule: it is killed instead.
    #[cfg(target_arch = "x86_64")]
    {
        const X32_BIT: u32 = 0x4000_0000;
        let guard = [
            seccompiler::sock_filter {
                code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
                jt: 0,
                jf: 0,
                k: 0,
            },
            seccompiler::sock_filter {
                code: (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16,
                jt: 0,
                jf: 1,
                k: X32_BIT,
            },
            seccompiler::sock_filter {
                code: (libc::BPF_RET | libc::BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_KILL_PROCESS,
            },
        ];
        program.splice(3..3, guard);
    }
    Ok(program)
}

/// One condition on argument `arg`.
fn cond(arg: u8, op: SeccompCmpOp, value: u64) -> Result<SeccompCondition, String> {
    SeccompCondition::new(arg, SeccompCmpArgLen::Dword, op, value)
        .map_err(|e| format!("seccomp: {e}"))
}

fn rule(conditions: Vec<SeccompCondition>) -> Result<SeccompRule, String> {
    SeccompRule::new(conditions).map_err(|e| format!("seccomp: {e}"))
}

/// The refusing filter for `network`.
fn socket_filter(network: Network) -> Result<Option<BpfProgram>, String> {
    let mut rules = std::collections::BTreeMap::new();
    let fast_open = libc::MSG_FASTOPEN as u64;
    match network {
        Network::Admitted => {
            // Refuse TCP Fast Open sends so a child cannot open a TCP
            // connection past the `connect` supervisor.
            for (call, flags_arg) in [
                (libc::SYS_sendto, 3u8),
                (libc::SYS_sendmsg, 2),
                (libc::SYS_sendmmsg, 3),
            ] {
                rules.insert(
                    call,
                    vec![rule(vec![cond(
                        flags_arg,
                        SeccompCmpOp::MaskedEq(fast_open),
                        fast_open,
                    )?])?],
                );
            }
        }
        // Every call to `socket` matches, whatever its family.
        Network::None => {
            rules.insert(libc::SYS_socket, Vec::new());
        }
        Network::Proxied => {
            // A family other than IPv4 and IPv6, or a type other than a
            // stream, the flags masked off.
            let mut refused = vec![rule(vec![
                cond(0, SeccompCmpOp::Ne, libc::AF_INET as u64)?,
                cond(0, SeccompCmpOp::Ne, libc::AF_INET6 as u64)?,
            ])?];
            for kind in 0..16u64 {
                if kind != libc::SOCK_STREAM as u64 {
                    refused.push(rule(vec![cond(1, SeccompCmpOp::MaskedEq(0xf), kind)?])?);
                }
            }
            rules.insert(libc::SYS_socket, refused);
            rules.insert(libc::SYS_bind, Vec::new());
            rules.insert(libc::SYS_listen, Vec::new());
            for (call, flags_arg) in [
                (libc::SYS_sendto, 3u8),
                (libc::SYS_sendmsg, 2),
                (libc::SYS_sendmmsg, 3),
            ] {
                rules.insert(
                    call,
                    vec![rule(vec![cond(
                        flags_arg,
                        SeccompCmpOp::MaskedEq(fast_open),
                        fast_open,
                    )?])?],
                );
            }
        }
    }
    rules.insert(libc::SYS_io_uring_setup, Vec::new());
    compile(rules, SeccompAction::Errno(libc::EACCES as u32)).map(Some)
}

/// The filter that sends every `connect` to the parent.
fn notify_filter() -> Result<BpfProgram, String> {
    let rules = [(libc::SYS_connect, Vec::new())].into_iter().collect();
    let mut program = compile(rules, SeccompAction::Trace(NOTIFY_MARK))?;
    let marked = libc::SECCOMP_RET_TRACE | NOTIFY_MARK;
    for insn in &mut program {
        if insn.code == (libc::BPF_RET | libc::BPF_K) as u16 && insn.k == marked {
            insn.k = libc::SECCOMP_RET_USER_NOTIF;
        }
    }
    Ok(program)
}

/// The channel a [`Network::Proxied`] child hands its notify
/// descriptor over: a Unix socket pair made before the spawn, the
/// child's end closed on exec.
pub struct NotifyChannel {
    parent: OwnedFd,
    child: Option<OwnedFd>,
}

impl NotifyChannel {
    pub fn new() -> std::io::Result<Self> {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: socketpair writes two descriptors into `fds`.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: both descriptors were just made and are owned here.
        let (parent, child) =
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        Ok(Self {
            parent,
            child: Some(child),
        })
    }

    fn child_fd(&self) -> RawFd {
        self.child.as_ref().map_or(-1, |c| c.as_raw_fd())
    }

    /// The child's notify descriptor, once it is spawned. The child's
    /// end is closed here first, so a child gone without sending is an
    /// error rather than a wait.
    pub fn receive(mut self, timeout: std::time::Duration) -> std::io::Result<OwnedFd> {
        drop(self.child.take());
        let fd = self.parent.as_raw_fd();
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        // SAFETY: one pollfd for a descriptor owned here.
        if unsafe { libc::poll(&mut poll, 1, millis) } <= 0 {
            return Err(std::io::Error::other(
                "the confined child sent no descriptor",
            ));
        }
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut control = [0u64; 4];
        // SAFETY: a zeroed msghdr is valid; the fields set point at
        // buffers that outlive the call.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&control) as _;
        // SAFETY: recvmsg into the buffers above.
        if unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) } <= 0 {
            return Err(std::io::Error::other(
                "the confined child sent no descriptor",
            ));
        }
        // SAFETY: walking the control buffer recvmsg filled.
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        let rights = !cmsg.is_null()
            // SAFETY: a non-null header inside `control`.
            && unsafe {
                (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS
            };
        if !rights {
            return Err(std::io::Error::other(
                "the confined child sent no descriptor",
            ));
        }
        // SAFETY: an SCM_RIGHTS payload holds at least one descriptor.
        let raw = unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>()) };
        // SAFETY: passed to this process and owned by nothing else here.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

/// Which IPv4 and IPv6 destinations a [`ConnectPolicy::Admit`] child
/// may connect to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum IpPolicy {
    /// Any IPv4 or IPv6 destination (used by the MCP proxy, which may
    /// connect to operator-configured local HTTP MCP servers).
    #[default]
    Any,
    /// Only global-unicast addresses (per
    /// [`crate::egress::is_global_unicast`]), plus the specific
    /// non-global `ip:port` endpoints named in `allow` (such as local
    /// DNS stub resolvers on port 53 or an adapter's own configured
    /// local server). Blocks host loopback and private-network services
    /// such as a local Ollama on `127.0.0.1:11434`.
    GlobalOnly { allow: Vec<std::net::SocketAddr> },
}

/// Normalize an IPv4-mapped IPv6 address to its IPv4 equivalent so
/// `[::ffff:127.0.0.1]:11434` is judged identically to `127.0.0.1:11434`.
fn normalize_socket_addr(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    match addr {
        std::net::SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => std::net::SocketAddr::V4(std::net::SocketAddrV4::new(v4, v6.port())),
            None => std::net::SocketAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Whether `policy` allows connecting to `addr`. Pure, so callers and
/// regression tests can assert the IP policy without spawning a child.
pub fn ip_target_allowed(policy: &IpPolicy, addr: std::net::SocketAddr) -> bool {
    match policy {
        IpPolicy::Any => true,
        IpPolicy::GlobalOnly { allow } => {
            let target = normalize_socket_addr(addr);
            crate::egress::is_global_unicast(target.ip())
                || allow.iter().any(|a| normalize_socket_addr(*a) == target)
        }
    }
}

/// What a [`ConnectSupervisor`] does with each `connect`.
pub enum ConnectPolicy {
    /// For a [`Network::Proxied`] child: connect a socket of the
    /// parent's own to `targets`, and put it in place of the child's.
    /// Each socket connected is named to `connected` by its local
    /// address, with its target, before the child is given it, so a
    /// listener there can tell its connections from others.
    Redirect {
        targets: ConnectTargets,
        connected:
            std::sync::Arc<dyn Fn(std::net::SocketAddr, std::net::SocketAddrV4) + Send + Sync>,
    },
    /// For a [`Network::Admitted`] child: connect the child's own
    /// socket, from the parent. The family is read from the socket, not
    /// from the address: an IPv4 or IPv6 socket is checked against `ip`,
    /// a Unix one only to a path in `unix`, compared resolved, which is
    /// told to `admitted`; any other is refused. The socket connected is
    /// the one checked, so a descriptor swapped after the check gains
    /// nothing, and an address rewritten after it reaches one the policy
    /// admits or nothing.
    Admit {
        unix: Vec<PathBuf>,
        ip: IpPolicy,
        admitted: std::sync::Arc<dyn Fn(&Path) + Send + Sync>,
    },
}

/// Answers a supervised child's `connect` calls on its own thread until
/// the child and everything it started are gone, under a
/// [`ConnectPolicy`]. The call returns what the parent's connect did.
pub struct ConnectSupervisor {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// Where a [`ConnectPolicy::Redirect`] connects for the child.
#[derive(Debug, Clone)]
pub struct ConnectTargets {
    /// Where every connect goes, unless it names one of `direct`.
    pub sidecar: std::net::SocketAddrV4,
    /// Addresses a connect may name, each with where it is connected
    /// instead of the sidecar. The child's address is read for this
    /// choice alone: whatever it writes there after the read, it gets
    /// one of these targets or the sidecar, all of which the parent
    /// allows.
    pub direct: Vec<(std::net::SocketAddrV4, std::net::SocketAddrV4)>,
}

impl ConnectSupervisor {
    /// Serve `notify` under `policy`.
    pub fn start(notify: OwnedFd, policy: ConnectPolicy) -> Self {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopping = stop.clone();
        let policy = std::sync::Arc::new(policy);
        let thread = std::thread::spawn(move || {
            supervise(std::sync::Arc::new(notify), policy, &stopping);
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }

    /// Leave the supervisor serving until the child and what it started
    /// are gone, without a handle to stop it.
    pub fn detach(mut self) {
        drop(self.thread.take());
    }
}

impl Drop for ConnectSupervisor {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            self.stop.store(true, std::sync::atomic::Ordering::Release);
            let _ = thread.join();
        }
    }
}

fn supervise(
    notify: std::sync::Arc<OwnedFd>,
    policy: std::sync::Arc<ConnectPolicy>,
    stop: &std::sync::atomic::AtomicBool,
) {
    let fd = notify.as_raw_fd();
    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one pollfd for a descriptor this thread holds.
        let n = unsafe { libc::poll(&mut poll, 1, 200) };
        if n == 0 {
            continue;
        }
        if n < 0 || poll.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            return;
        }
        // SAFETY: a zeroed notification is what NOTIF_RECV expects.
        let mut notif: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        // SAFETY: NOTIF_RECV fills `notif`.
        if unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_RECV, &mut notif) } != 0 {
            // The caller went away between the poll and the receive.
            continue;
        }
        if notif.data.nr != libc::SYS_connect as i32 {
            answer(fd, notif.id, -libc::EACCES);
            continue;
        }
        match policy.as_ref() {
            ConnectPolicy::Redirect { targets, connected } => {
                let named = if targets.direct.is_empty() {
                    None
                } else {
                    dialled(&notif)
                };
                let target = named
                    .and_then(|addr| {
                        targets
                            .direct
                            .iter()
                            .find(|(name, _)| *name == addr)
                            .map(|(_, to)| *to)
                    })
                    .unwrap_or(targets.sidecar);
                let tell = |local: std::net::SocketAddr| connected(local, target);
                let error = match replace_connect(fd, &notif, target, &tell) {
                    Ok(()) => 0,
                    Err(e) => -e.raw_os_error().unwrap_or(libc::ECONNREFUSED),
                };
                answer(fd, notif.id, error);
            }
            // A connect to a remote host can take a while: each on a
            // thread of its own, holding the descriptor it answers on.
            ConnectPolicy::Admit { .. } => {
                let (notify, policy) = (notify.clone(), policy.clone());
                std::thread::spawn(move || {
                    let ConnectPolicy::Admit { unix, ip, admitted } = policy.as_ref() else {
                        return;
                    };
                    let error = match admit_connect(
                        notify.as_raw_fd(),
                        &notif,
                        unix,
                        ip,
                        admitted.as_ref(),
                    ) {
                        Ok(()) => 0,
                        Err(e) => -e.raw_os_error().unwrap_or(libc::EACCES),
                    };
                    answer(notify.as_raw_fd(), notif.id, error);
                });
            }
        }
    }
}

/// Answer notification `id` with `error`, a negative errno or 0.
fn answer(notify: RawFd, id: u64, error: i32) {
    let mut resp = libc::seccomp_notif_resp {
        id,
        val: 0,
        error,
        flags: 0,
    };
    // SAFETY: answering a notification received on `notify`; one that is
    // no longer valid fails, which leaves nothing to undo.
    unsafe { libc::ioctl(notify, libc::SECCOMP_IOCTL_NOTIF_SEND, &mut resp) };
}

/// The thread group `tid` belongs to, whose descriptor table it shares.
fn thread_group(tid: u32) -> std::io::Result<u32> {
    std::fs::read_to_string(format!("/proc/{tid}/status"))?
        .lines()
        .find_map(|l| l.strip_prefix("Tgid:"))
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ESRCH))
}

/// Connect the child's own socket from here, under the admit policy.
fn admit_connect(
    notify: RawFd,
    notif: &libc::seccomp_notif,
    unix: &[PathBuf],
    ip_policy: &IpPolicy,
    admitted: &(dyn Fn(&Path) + Send + Sync),
) -> std::io::Result<()> {
    let last = || std::io::Error::last_os_error();
    let tgid = thread_group(notif.pid)?;
    // SAFETY: pidfd_open on a thread group id; the result is owned below.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, tgid as libc::pid_t, 0) };
    if pidfd < 0 {
        return Err(last());
    }
    // SAFETY: a descriptor just made, owned from here.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as RawFd) };
    // The pid is the caller's still, not a reused one, once this holds.
    let mut id = notif.id;
    // SAFETY: NOTIF_ID_VALID on the listener the notification came on.
    if unsafe { libc::ioctl(notify, libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id) } != 0 {
        return Err(last());
    }
    // SAFETY: pidfd_getfd copies the child's descriptor into this
    // process; the result is owned below.
    let sock = unsafe {
        libc::syscall(
            libc::SYS_pidfd_getfd,
            pidfd.as_raw_fd(),
            notif.data.args[0] as i32,
            0,
        )
    };
    if sock < 0 {
        return Err(last());
    }
    // SAFETY: a descriptor just made, owned from here.
    let sock = unsafe { OwnedFd::from_raw_fd(sock as RawFd) };
    let mut domain: libc::c_int = 0;
    let mut domain_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: getsockopt into an int.
    if unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            (&mut domain as *mut libc::c_int).cast(),
            &mut domain_len,
        )
    } != 0
    {
        return Err(last());
    }
    let mut buf = [0u8; 128];
    let len = usize::try_from(notif.data.args[2])
        .unwrap_or(0)
        .min(buf.len());
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: len,
    };
    let remote = libc::iovec {
        iov_base: notif.data.args[1] as *mut libc::c_void,
        iov_len: len,
    };
    // SAFETY: reads `len` bytes of the child's memory into `buf`.
    let read = unsafe { libc::process_vm_readv(tgid as libc::pid_t, &local, 1, &remote, 1, 0) };
    if read < 2 {
        return Err(std::io::Error::from_raw_os_error(libc::EFAULT));
    }
    let read = read as usize;
    let mut admitted_path = None;
    let (addr, addr_len): (Vec<u8>, usize) = match domain {
        libc::AF_UNIX => {
            let path = &buf[2..read];
            // An abstract name, or none, is not a path that can be
            // admitted.
            if path.first().is_none_or(|b| *b == 0) {
                return Err(std::io::Error::from_raw_os_error(libc::EACCES));
            }
            let end = path.iter().position(|b| *b == 0).unwrap_or(path.len());
            let named = PathBuf::from(
                <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(&path[..end]),
            );
            let named = if named.is_absolute() {
                named
            } else {
                std::fs::read_link(format!("/proc/{tgid}/cwd"))?.join(named)
            };
            let resolved = named
                .canonicalize()
                .map_err(|_| std::io::Error::from_raw_os_error(libc::ENOENT))?;
            if !unix.contains(&resolved) {
                return Err(std::io::Error::from_raw_os_error(libc::EACCES));
            }
            let bytes = resolved.as_os_str().as_encoded_bytes();
            // SAFETY: a zeroed sockaddr_un is a valid value.
            let mut sun: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            if bytes.len() >= sun.sun_path.len() {
                return Err(std::io::Error::from_raw_os_error(libc::ENAMETOOLONG));
            }
            sun.sun_family = libc::AF_UNIX as libc::sa_family_t;
            for (to, from) in sun.sun_path.iter_mut().zip(bytes) {
                *to = *from as libc::c_char;
            }
            let size = std::mem::size_of::<libc::sockaddr_un>();
            // SAFETY: viewing the sockaddr_un's bytes to pass them on.
            let raw = unsafe {
                std::slice::from_raw_parts((&sun as *const libc::sockaddr_un).cast::<u8>(), size)
            };
            let raw = raw.to_vec();
            admitted_path = Some(resolved);
            (raw, size)
        }
        // The socket's own family: check against `ip_policy` before
        // connecting the copied bytes, so a child under `GlobalOnly`
        // cannot reach host loopback or private services such as a
        // local Ollama.
        libc::AF_INET | libc::AF_INET6 => {
            if !matches!(ip_policy, IpPolicy::Any) {
                let sa_family = u16::from_ne_bytes([buf[0], buf[1]]) as i32;
                if sa_family != libc::AF_UNSPEC {
                    let target = match (domain, sa_family) {
                        (libc::AF_INET, libc::AF_INET)
                            if read >= std::mem::size_of::<libc::sockaddr_in>() =>
                        {
                            let port = u16::from_be_bytes([buf[2], buf[3]]);
                            let ip = std::net::Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
                            std::net::SocketAddr::V4(std::net::SocketAddrV4::new(ip, port))
                        }
                        (libc::AF_INET6, libc::AF_INET6)
                            if read >= std::mem::size_of::<libc::sockaddr_in6>() =>
                        {
                            let port = u16::from_be_bytes([buf[2], buf[3]]);
                            let mut octets = [0u8; 16];
                            octets.copy_from_slice(&buf[8..24]);
                            let ip = std::net::Ipv6Addr::from(octets);
                            std::net::SocketAddr::V6(std::net::SocketAddrV6::new(ip, port, 0, 0))
                        }
                        _ => return Err(std::io::Error::from_raw_os_error(libc::EACCES)),
                    };
                    if !ip_target_allowed(ip_policy, target) {
                        return Err(std::io::Error::from_raw_os_error(libc::EACCES));
                    }
                }
            }
            (buf[..read].to_vec(), read)
        }
        _ => return Err(std::io::Error::from_raw_os_error(libc::EACCES)),
    };
    // SAFETY: connect the copied socket to an address this function
    // built or checked the family of.
    let rc = unsafe {
        libc::connect(
            sock.as_raw_fd(),
            addr.as_ptr().cast(),
            addr_len as libc::socklen_t,
        )
    };
    let outcome = if rc == 0 { Ok(()) } else { Err(last()) };
    let connecting = match &outcome {
        Ok(()) => true,
        Err(e) => e.raw_os_error() == Some(libc::EINPROGRESS),
    };
    if connecting && let Some(path) = &admitted_path {
        admitted(path);
    }
    outcome
}

/// Connect a socket of this process to `target` and put it in place of
/// the descriptor the child's `connect` named, matching its blocking
/// mode.
fn replace_connect(
    notify: RawFd,
    notif: &libc::seccomp_notif,
    target: std::net::SocketAddrV4,
    connected: &dyn Fn(std::net::SocketAddr),
) -> std::io::Result<()> {
    let child_fd = notif.data.args[0] as i32;
    let nonblocking = descriptor_flags(notif.pid, child_fd)? & libc::O_NONBLOCK as u32 != 0;
    // SAFETY: a socket made, bound and connected here, owned below.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: owned from here on.
    let sock = unsafe { OwnedFd::from_raw_fd(sock) };
    // SAFETY: an all-zero sockaddr_in is a valid value.
    let mut local: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    local.sin_family = libc::AF_INET as libc::sa_family_t;
    local.sin_addr.s_addr = u32::from(*target.ip()).to_be();
    let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: bind to an ephemeral port on the target's address.
    if unsafe {
        libc::bind(
            sock.as_raw_fd(),
            (&local as *const libc::sockaddr_in).cast(),
            len,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: an all-zero sockaddr_in is a valid value.
    let mut bound: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut bound_len = len;
    // SAFETY: getsockname into a sockaddr_in.
    if unsafe {
        libc::getsockname(
            sock.as_raw_fd(),
            (&mut bound as *mut libc::sockaddr_in).cast(),
            &mut bound_len,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    connected(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
        *target.ip(),
        u16::from_be(bound.sin_port),
    )));
    // SAFETY: an all-zero sockaddr_in is a valid value.
    let mut remote: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    remote.sin_family = libc::AF_INET as libc::sa_family_t;
    remote.sin_port = target.port().to_be();
    remote.sin_addr.s_addr = u32::from(*target.ip()).to_be();
    // SAFETY: a blocking connect to the loopback target.
    if unsafe {
        libc::connect(
            sock.as_raw_fd(),
            (&remote as *const libc::sockaddr_in).cast(),
            len,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    if nonblocking {
        // SAFETY: fcntl on a descriptor owned here.
        unsafe { libc::fcntl(sock.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
    }
    let mut id = notif.id;
    // SAFETY: the notification is still waiting, or this fails.
    if unsafe { libc::ioctl(notify, libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut addfd = libc::seccomp_notif_addfd {
        id: notif.id,
        flags: libc::SECCOMP_ADDFD_FLAG_SETFD as u32,
        srcfd: sock.as_raw_fd() as u32,
        newfd: child_fd as u32,
        newfd_flags: 0,
    };
    // SAFETY: install the socket at the child's descriptor number.
    if unsafe { libc::ioctl(notify, libc::SECCOMP_IOCTL_NOTIF_ADDFD, &mut addfd) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The IPv4 address a `connect` names, read from the child's memory;
/// an IPv4-mapped IPv6 address is taken as its IPv4 one. `None` for
/// anything else or a read that fails.
fn dialled(notif: &libc::seccomp_notif) -> Option<std::net::SocketAddrV4> {
    let mut buf = [0u8; 28];
    let len = usize::try_from(notif.data.args[2]).ok()?.min(buf.len());
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: len,
    };
    let remote = libc::iovec {
        iov_base: notif.data.args[1] as *mut libc::c_void,
        iov_len: len,
    };
    // SAFETY: reads `len` bytes of the child's memory into `buf`.
    let read =
        unsafe { libc::process_vm_readv(notif.pid as libc::pid_t, &local, 1, &remote, 1, 0) };
    if read < 8 {
        return None;
    }
    let family = u16::from_ne_bytes([buf[0], buf[1]]) as i32;
    let port = u16::from_be_bytes([buf[2], buf[3]]);
    match family {
        libc::AF_INET => Some(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]),
            port,
        )),
        libc::AF_INET6 if read >= 24 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[8..24]);
            std::net::Ipv6Addr::from(octets)
                .to_ipv4_mapped()
                .map(|v4| std::net::SocketAddrV4::new(v4, port))
        }
        _ => None,
    }
}

/// The status flags of descriptor `fd` of task `pid`, from its
/// `fdinfo`.
fn descriptor_flags(pid: u32, fd: i32) -> std::io::Result<u32> {
    let info = std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}"))?;
    info.lines()
        .find_map(|l| l.strip_prefix("flags:"))
        .and_then(|v| u32::from_str_radix(v.trim(), 8).ok())
        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EBADF))
}

/// A confinement built in the parent, applied in a child before exec.
pub struct Prepared {
    ruleset: OwnedFd,
    filter: Option<BpfProgram>,
    /// Under [`Network::Proxied`], the filter that sends `connect` to
    /// the parent, and where the child hands its descriptor.
    notify: Option<(BpfProgram, RawFd)>,
    /// `cgroup.procs` of the cgroup the child joins.
    cgroup_procs: Option<CString>,
    /// Try a user and network namespace; a kernel that refuses one
    /// leaves the child without it, still under the ruleset and filter.
    namespaces: bool,
}

impl Prepared {
    /// Build `rules`, the child to join `cgroup` when one is given.
    /// Under [`Network::Proxied`], `channel` is where the child hands
    /// its notify descriptor; it has to outlive the spawn.
    pub fn new(
        rules: &Rules,
        cgroup: Option<&Path>,
        namespaces: bool,
        channel: Option<&NotifyChannel>,
    ) -> Result<Self, String> {
        let ruleset: Option<OwnedFd> = ruleset(rules)?.into();
        let ruleset = ruleset.ok_or("landlock: the ruleset was not created")?;
        let filter = socket_filter(rules.network)?;
        let notify = match (rules.network, channel) {
            (Network::Proxied | Network::Admitted, Some(channel)) => {
                Some((notify_filter()?, channel.child_fd()))
            }
            (Network::Proxied | Network::Admitted, None) => {
                return Err("a supervised network needs a notify channel".into());
            }
            _ => None,
        };
        let cgroup_procs = cgroup
            .map(|c| CString::new(c.join("cgroup.procs").as_os_str().as_encoded_bytes()))
            .transpose()
            .map_err(|e| format!("cgroup path: {e}"))?;
        Ok(Self {
            ruleset,
            filter,
            notify,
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
        if let Some((program, channel)) = &self.notify {
            // SAFETY: installs a filter the parent compiled and sends
            // the descriptor it returns; system calls only.
            unsafe { install_notify(program, *channel)? };
        }
        Ok(())
    }
}

/// In the child: install the notify filter and send its descriptor on
/// `channel`, then close both. Installed last, so nothing before it
/// waits on a parent that is not yet answering.
///
/// # Safety
///
/// Call only between fork and exec. System calls only, no allocation.
unsafe fn install_notify(program: &BpfProgram, channel: RawFd) -> std::io::Result<()> {
    let fail = || Err(std::io::Error::last_os_error());
    let prog = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_ptr() as *mut libc::sock_filter,
    };
    // SAFETY: each call below is a system call on arguments built on
    // this stack or descriptors made here.
    unsafe {
        let notify = libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &prog as *const libc::sock_fprog,
        );
        if notify < 0 {
            return fail();
        }
        let notify = notify as RawFd;
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut control = [0u64; 4];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), notify);
        let sent = libc::sendmsg(channel, &msg, 0);
        libc::close(notify);
        libc::close(channel);
        if sent < 0 {
            return fail();
        }
    }
    Ok(())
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
    if let Some(filter) = socket_filter(rules.network)? {
        seccompiler::apply_filter(&filter).map_err(|e| format!("seccomp: {e}"))?;
    }
    Ok(())
}

/// Whether this kernel can answer a confined child's connects: a child
/// installs the notify filter and hands its descriptor back, as a
/// [`Network::Proxied`] child does. Why not, when it cannot.
pub fn connect_supervision() -> Result<(), String> {
    let program = notify_filter()?;
    let channel = NotifyChannel::new().map_err(|e| e.to_string())?;
    let child_fd = channel.child_fd();
    let mut cmd = std::process::Command::new("/bin/true");
    // SAFETY: prctl and install_notify make system calls only, between
    // fork and exec.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            install_notify(&program, child_fd)
        });
    }
    let mut child = cmd.spawn().map_err(|e| format!("seccomp notify: {e}"))?;
    let got = channel.receive(std::time::Duration::from_secs(5));
    let _ = child.wait();
    got.map(|_| ()).map_err(|e| e.to_string())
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

    /// A path that is removed while the ruleset is being built is left
    /// out, as one that was never there is. Directories are made and
    /// removed beside the build, as a data directory's journals and
    /// another process's temporary directories are.
    #[test]
    fn a_path_removed_while_the_ruleset_is_built_is_left_out() {
        if abi() < REQUIRED_ABI {
            eprintln!("skipping: the kernel offers Landlock ABI {}", abi());
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let kept = tmp.path().join("kept");
        std::fs::create_dir(&kept).unwrap();
        let churned: Vec<PathBuf> = (0..32)
            .map(|i| tmp.path().join(format!("churned-{i}")))
            .collect();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let churn = {
            let (churned, stop) = (churned.clone(), stop.clone());
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    for dir in &churned {
                        let _ = std::fs::create_dir(dir);
                        let _ = std::fs::remove_dir(dir);
                    }
                }
            })
        };
        let rules = Rules {
            read_exec: vec![kept],
            read_write: churned,
            network: Network::Admitted,
        };
        let built: Result<(), String> = (0..3000).try_for_each(|_| ruleset(&rules).map(|_| ()));
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        churn.join().unwrap();
        built.expect("a path that went away is left out");
    }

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
            network: Network::None,
        };
        let prepared = std::sync::Arc::new(Prepared::new(&rules, None, false, None).unwrap());
        // A Unix socket it could otherwise connect to.
        let sock = outside.join("sock");
        let _listening = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let python = std::path::Path::new("/usr/bin/python3").exists();
        let script = format!(
            "echo ok > {w}/made && cat {o}/secret; echo read=$?; touch {o}/new; echo write=$?; \
             (exec 3<>/dev/tcp/127.0.0.1/9) 2>/dev/null; echo net=$?; \
             /usr/bin/python3 -c 'import socket; socket.socket(socket.AF_UNIX).connect(\"{s}\")' \
             2>/dev/null; echo unix=$?",
            w = work.display(),
            o = outside.display(),
            s = sock.display()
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
        if python {
            assert!(text.contains("unix=1"), "{text}");
        }
        assert!(!outside.join("new").exists());
    }

    /// A proxied child's every connect lands on the listener the
    /// parent names, wherever it dialled; it opens no Unix or datagram
    /// socket and binds nothing.
    #[test]
    fn a_proxied_child_reaches_the_parents_listener_wherever_it_dials() {
        if abi() < REQUIRED_ABI {
            eprintln!("skipping: the kernel offers Landlock ABI {}", abi());
            return;
        }
        let rules = Rules {
            read_exec: ["/usr", "/bin", "/lib", "/lib64", "/etc"]
                .iter()
                .map(PathBuf::from)
                .collect(),
            read_write: vec![PathBuf::from("/dev/null")],
            network: Network::Proxied,
        };
        let channel = NotifyChannel::new().unwrap();
        let prepared =
            std::sync::Arc::new(Prepared::new(&rules, None, false, Some(&channel)).unwrap());
        let python = std::path::Path::new("/usr/bin/python3").exists();
        let script = "exec 3<>/dev/tcp/1.2.3.4/80 && echo ping >&3 && read reply <&3; \
                      echo reply=$reply; \
                      /usr/bin/python3 -c 'import socket; socket.socket(socket.AF_UNIX)' \
                      2>/dev/null; echo unix=$?; \
                      /usr/bin/python3 -c 'import socket; socket.socket(type=socket.SOCK_DGRAM)' \
                      2>/dev/null; echo udp=$?; \
                      /usr/bin/python3 -c 'import socket; socket.socket().bind((\"127.0.0.1\", 0))' \
                      2>/dev/null; echo bind=$?";
        let mut cmd = std::process::Command::new("/bin/bash");
        cmd.arg("-c").arg(script);
        cmd.stdout(std::process::Stdio::piped());
        let p = prepared.clone();
        // SAFETY: Prepared::apply is written for pre_exec.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || p.apply());
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = match listener.local_addr().unwrap() {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        let child = cmd.spawn().unwrap();
        let notify = channel.receive(std::time::Duration::from_secs(5)).unwrap();
        let ours = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = ours.clone();
        let _supervisor = ConnectSupervisor::start(
            notify,
            ConnectPolicy::Redirect {
                targets: ConnectTargets {
                    sidecar: target,
                    direct: Vec::new(),
                },
                connected: std::sync::Arc::new(move |a, _| seen.lock().unwrap().push(a)),
            },
        );
        let served = std::thread::spawn(move || {
            use std::io::{BufRead, Write};
            let (stream, peer) = listener.accept().unwrap();
            let mut line = String::new();
            std::io::BufReader::new(&stream)
                .read_line(&mut line)
                .unwrap();
            (&stream).write_all(b"pong\n").unwrap();
            (line, peer)
        });
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let (line, peer) = served.join().unwrap();
        assert_eq!(line, "ping\n");
        assert_eq!(
            *ours.lock().unwrap(),
            [peer],
            "the peer is the parent's socket"
        );
        assert!(text.contains("reply=pong"), "{text}");
        if python {
            assert!(text.contains("unix=1"), "{text}");
            assert!(text.contains("udp=1"), "{text}");
            assert!(text.contains("bind=1"), "{text}");
        }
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

    /// A child that races its own `connect`: one thread calls it on a
    /// buffer while another flips the buffer between an allowed TCP
    /// address and the path of a Unix socket the child may not reach.
    /// Prints how many connects succeeded.
    const RACER: &str = r#"
import ctypes, socket, struct, sys, threading
libc = ctypes.CDLL(None, use_errno=True)
port, evil, family, rounds = int(sys.argv[1]), sys.argv[2].encode(), sys.argv[3], int(sys.argv[4])
inet = struct.pack("=H", socket.AF_INET) + struct.pack(">H", port) + bytes([127, 0, 0, 1]) + bytes(8)
unix = struct.pack("=H", socket.AF_UNIX) + evil + bytes(108 - len(evil))
size = len(unix)
buf = ctypes.create_string_buffer(size)
ctypes.memmove(buf, inet, len(inet))
stop = False
def flip():
    while not stop:
        ctypes.memmove(buf, unix, len(unix))
        ctypes.memmove(buf, inet, len(inet))
racer = threading.Thread(target=flip)
racer.start()
ok = 0
for _ in range(rounds):
    s = socket.socket(socket.AF_INET if family == "inet" else socket.AF_UNIX, socket.SOCK_STREAM)
    if libc.connect(s.fileno(), buf, size) == 0:
        ok += 1
    s.close()
stop = True
racer.join()
print("connects", ok)
"#;

    /// Accepts on `listener` until told to stop, counting.
    fn counting(
        listener: std::os::unix::net::UnixListener,
    ) -> (
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<usize>,
    ) {
        listener.set_nonblocking(true).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopping = stop.clone();
        let thread = std::thread::spawn(move || {
            let mut n = 0;
            while !stopping.load(std::sync::atomic::Ordering::Acquire) {
                match listener.accept() {
                    Ok(_) => n += 1,
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(1)),
                }
            }
            n
        });
        (stop, thread)
    }

    /// Run the racer under `network` and `policy`, its every connect
    /// answered; return its output.
    fn race(network: Network, policy: ConnectPolicy, args: &[String], scratch: &Path) -> String {
        let rules = Rules {
            read_exec: ["/usr", "/bin", "/lib", "/lib64", "/etc"]
                .iter()
                .map(PathBuf::from)
                .collect(),
            read_write: vec![scratch.to_path_buf(), PathBuf::from("/dev/null")],
            network,
        };
        let channel = NotifyChannel::new().unwrap();
        let prepared =
            std::sync::Arc::new(Prepared::new(&rules, None, false, Some(&channel)).unwrap());
        let mut cmd = std::process::Command::new("/usr/bin/python3");
        cmd.arg("-c").arg(RACER).args(args);
        cmd.stdout(std::process::Stdio::piped());
        let p = prepared.clone();
        // SAFETY: Prepared::apply is written for pre_exec.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || p.apply());
        }
        let child = cmd.spawn().unwrap();
        let notify = channel.receive(std::time::Duration::from_secs(5)).unwrap();
        let _supervisor = ConnectSupervisor::start(notify, policy);
        let out = child.wait_with_output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Whichever way the race goes, a connect the supervisor admits as a
    /// network one, or a Unix one checked against its list, never lands
    /// on a Unix socket outside the list: the supervisor connects what it
    /// read, itself, and never lets the child's own call go on.
    #[test]
    fn a_connect_whose_address_is_rewritten_mid_call_never_reaches_another_socket() {
        if abi() < REQUIRED_ABI || !Path::new("/usr/bin/python3").exists() {
            eprintln!("skipping: no Landlock ABI {REQUIRED_ABI} or no python3");
            return;
        }
        const ROUNDS: usize = 300;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        // The stand-in for the container runtime's socket.
        let evil = root.join("docker.sock");
        let (stop_evil, evil_accepts) =
            counting(std::os::unix::net::UnixListener::bind(&evil).unwrap());
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        let target = match tcp.local_addr().unwrap() {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        // Drained throughout, so no connect waits on a full backlog.
        tcp.set_nonblocking(true).unwrap();
        let stop_tcp = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let draining = {
            let stop = stop_tcp.clone();
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Acquire) {
                    if tcp.accept().is_err() {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                }
            })
        };
        let args = |family: &str| {
            vec![
                port.to_string(),
                evil.display().to_string(),
                family.to_string(),
                ROUNDS.to_string(),
            ]
        };
        let admit = || ConnectPolicy::Admit {
            unix: vec![root.join("gateway.sock")],
            ip: IpPolicy::Any,
            admitted: std::sync::Arc::new(|_: &Path| {}),
        };
        let mut outputs = Vec::new();
        // The adapters' and the MCP proxy's policy, from an IPv4 socket
        // and from a Unix one.
        for family in ["inet", "unix"] {
            outputs.push(race(Network::Admitted, admit(), &args(family), &root));
        }
        // The exec's and proxy run's policy: IPv4 only, every connect to
        // the parent's own target.
        outputs.push(race(
            Network::Proxied,
            ConnectPolicy::Redirect {
                targets: ConnectTargets {
                    sidecar: target,
                    direct: Vec::new(),
                },
                connected: std::sync::Arc::new(|_, _| {}),
            },
            &args("inet"),
            &root,
        ));
        eprintln!("racers: {outputs:?}");
        stop_tcp.store(true, std::sync::atomic::Ordering::Release);
        draining.join().unwrap();
        stop_evil.store(true, std::sync::atomic::Ordering::Release);
        let reached = evil_accepts.join().unwrap();
        assert_eq!(reached, 0, "the other socket was reached: {outputs:?}");
        // The race ran: the network connects went through.
        let made = |o: &String| {
            o.trim()
                .strip_prefix("connects ")
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or(0)
        };
        assert!(made(&outputs[0]) > 0, "{outputs:?}");
        assert!(made(&outputs[2]) > 0, "{outputs:?}");
        assert_eq!(made(&outputs[1]), 0, "{outputs:?}");
    }

    #[test]
    fn global_only_ip_policy_blocks_local_ollama_and_allows_global_and_explicit() {
        let policy = IpPolicy::GlobalOnly {
            allow: vec![
                "127.0.0.53:53".parse().unwrap(),
                "127.0.0.1:1234".parse().unwrap(),
            ],
        };
        for denied in [
            "127.0.0.1:11434",
            "[::1]:11434",
            "[::ffff:127.0.0.1]:11434",
            "0.0.0.0:11434",
            "[::]:11434",
            "169.254.169.254:80",
            "10.0.0.1:11434",
            "192.168.1.10:11434",
            "127.0.0.1:18791",
            "127.0.0.53:11434",
        ] {
            assert!(
                !ip_target_allowed(&policy, denied.parse().unwrap()),
                "{denied} must be refused"
            );
        }
        for allowed in [
            "93.184.216.34:443",
            "[2606:2800:220:1:248:1893:25c8:1946]:443",
            "127.0.0.53:53",
            "127.0.0.1:1234",
            "[::ffff:127.0.0.1]:1234",
        ] {
            assert!(
                ip_target_allowed(&policy, allowed.parse().unwrap()),
                "{allowed} must be allowed"
            );
        }
    }

    /// A confined child under `IpPolicy::GlobalOnly` has `connect` to
    /// `127.0.0.1`, `::1`, `::ffff:127.0.0.1` and `0.0.0.0` refused
    /// with `EACCES`, while a `connect` to a global-unicast address is
    /// admitted by the supervisor rather than refused with `EACCES`.
    #[test]
    fn a_confined_child_refuses_loopback_and_unspecified_and_admits_global() {
        if abi() < REQUIRED_ABI || !Path::new("/usr/bin/python3").exists() {
            eprintln!("skipping: no Landlock ABI {REQUIRED_ABI} or no python3");
            return;
        }
        let v4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let v4_port = v4.local_addr().unwrap().port();
        let v6 = std::net::TcpListener::bind("[::1]:0").ok();
        let v6_port = v6
            .as_ref()
            .map(|l| l.local_addr().unwrap().port())
            .unwrap_or(v4_port);

        let rules = Rules {
            read_exec: system(),
            read_write: vec![PathBuf::from("/dev/null")],
            network: Network::Admitted,
        };
        let channel = NotifyChannel::new().unwrap();
        let prepared =
            std::sync::Arc::new(Prepared::new(&rules, None, false, Some(&channel)).unwrap());

        let script = format!(
            concat!(
                "import errno, socket\n",
                "def probe(name, family, socktype, addr, v6only=None, nonblock=False):\n",
                "    s = socket.socket(family, socktype)\n",
                "    try:\n",
                "        if v6only is not None:\n",
                "            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, v6only)\n",
                "        if nonblock:\n",
                "            s.setblocking(False)\n",
                "            rc = s.connect_ex(addr)\n",
                "            print(name, 'ok' if rc == 0 else f'err={{rc}}')\n",
                "        else:\n",
                "            s.connect(addr)\n",
                "            print(name, 'ok')\n",
                "    except OSError as e:\n",
                "        print(name, f'err={{e.errno}}')\n",
                "    finally:\n",
                "        s.close()\n",
                "probe('v4_loopback', socket.AF_INET, socket.SOCK_STREAM, ('127.0.0.1', {v4_port}))\n",
                "probe('v6_loopback', socket.AF_INET6, socket.SOCK_STREAM, ('::1', {v6_port}))\n",
                "probe('v4_mapped', socket.AF_INET6, socket.SOCK_STREAM, ('::ffff:127.0.0.1', {v4_port}), v6only=0)\n",
                "probe('unspecified', socket.AF_INET, socket.SOCK_STREAM, ('0.0.0.0', {v4_port}))\n",
                "probe('global_udp', socket.AF_INET, socket.SOCK_DGRAM, ('93.184.216.34', 443))\n",
                "probe('global_tcp', socket.AF_INET, socket.SOCK_STREAM, ('93.184.216.34', 443), nonblock=True)\n",
            ),
            v4_port = v4_port,
            v6_port = v6_port,
        );

        let mut cmd = std::process::Command::new("/usr/bin/python3");
        cmd.arg("-c")
            .arg(&script)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let p = prepared.clone();
        // SAFETY: Prepared::apply is written for pre_exec.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || p.apply());
        }
        let child = cmd.spawn().unwrap();
        let notify = channel.receive(std::time::Duration::from_secs(5)).unwrap();
        let _supervisor = ConnectSupervisor::start(
            notify,
            ConnectPolicy::Admit {
                unix: Vec::new(),
                ip: IpPolicy::GlobalOnly { allow: Vec::new() },
                admitted: std::sync::Arc::new(|_: &Path| {}),
            },
        );
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "child failed: {text}\n{stderr}");

        let eacces = format!("err={}", libc::EACCES);
        let line_for = |name: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(&format!("{name} ")))
                .unwrap_or_else(|| panic!("missing probe line for {name} in:\n{text}"))
        };
        for refused in ["v4_loopback", "v6_loopback", "v4_mapped", "unspecified"] {
            assert_eq!(
                line_for(refused),
                eacces,
                "{refused} must be refused with EACCES:\n{text}"
            );
        }
        // Global-unicast connects clear `admit_connect` and reach the
        // kernel: UDP connect returns 0 (or ENETUNREACH offline) and
        // non-blocking TCP returns 0 / EINPROGRESS / ENETUNREACH — never
        // the supervisor's EACCES.
        for admitted in ["global_udp", "global_tcp"] {
            let result = line_for(admitted);
            assert_ne!(
                result, eacces,
                "{admitted} must be admitted, not refused with EACCES:\n{text}"
            );
        }
        drop((v4, v6));
    }
}
