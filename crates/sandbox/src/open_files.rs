//! The soft limit on open files for the children of a process that
//! raised its own. The gateway raises its limit as it starts; the
//! commands, adapters and proxy it starts get the limit it had before.

use std::sync::OnceLock;

/// The soft limit this process had before it raised it.
static BEFORE_RAISE: OnceLock<libc::rlim_t> = OnceLock::new();

/// Note that this process raised its soft limit from `soft`. The first
/// note holds.
pub fn raised_from(soft: libc::rlim_t) {
    let _ = BEFORE_RAISE.set(soft);
}

/// Have `cmd`'s child take the soft limit this process had before it
/// raised its own, between fork and exec. The hard limit is left as it
/// is. Without a raise there is nothing to set.
///
/// Call before the child's confinement is registered: `pre_exec`
/// closures run in the order they were given.
pub fn restore_in_child(cmd: &mut tokio::process::Command) {
    let Some(&soft) = BEFORE_RAISE.get() else {
        return;
    };
    // SAFETY: getrlimit and setrlimit on a local rlimit, system calls
    // only, between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            limit.rlim_cur = soft.min(limit.rlim_max);
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}
