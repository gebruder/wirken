//! The gateway's limit on open files. Every agent awake holds a
//! descriptor, so the gateway raises its soft limit to the hard limit
//! as it starts.

/// The soft limit on open files before and after [`raise`].
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Raised {
    pub(crate) old: u64,
    pub(crate) new: u64,
}

/// Raise the soft limit to the hard limit, and read back what holds.
#[cfg(unix)]
#[allow(
    clippy::unnecessary_cast,
    clippy::useless_conversion,
    reason = "rlim_t is not u64 on every unix"
)]
pub(crate) fn raise() -> std::io::Result<Raised> {
    let read = || {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes one rlimit through the pointer.
        match unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } {
            0 => Ok(limit),
            _ => Err(std::io::Error::last_os_error()),
        }
    };
    let before = read()?;
    let wanted = libc::rlimit {
        rlim_cur: before.rlim_max,
        rlim_max: before.rlim_max,
    };
    // SAFETY: setrlimit reads one rlimit through the pointer.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &wanted) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(std::io::Error::other(format!(
            "{e} (soft {}, hard {})",
            before.rlim_cur, before.rlim_max
        )));
    }
    // What the gateway's children are given.
    wirken_sandbox::open_files::raised_from(before.rlim_cur);
    Ok(Raised {
        old: before.rlim_cur as u64,
        new: read()?.rlim_cur as u64,
    })
}

/// What the gateway says of the outcome: the line for its start output,
/// or the warning when the limit stays as it was.
#[cfg(unix)]
fn outcome(raised: std::io::Result<Raised>) -> Result<String, String> {
    match raised {
        Ok(Raised { old, new }) => Ok(format!("Open files: soft limit was {old}, is {new}")),
        Err(e) => Err(format!(
            "the soft limit on open files could not be raised to the hard limit: {e}; \
             continuing with the limit as it is"
        )),
    }
}

/// Raise the limit at gateway start and say what came of it. A limit
/// that cannot be raised is a warning.
#[cfg(unix)]
pub(crate) fn raise_at_start() {
    match outcome(raise()) {
        Ok(line) => println!("  {line}"),
        Err(warning) => tracing::warn!("{warning}"),
    }
}

/// Windows has no such limit to raise.
#[cfg(not(unix))]
pub(crate) fn raise_at_start() {}

#[cfg(all(test, unix))]
mod tests {
    use super::{Raised, outcome, raise};

    /// Runs in a child process, since the limit is the whole process's.
    #[test]
    fn the_soft_limit_is_raised_to_the_hard_limit() {
        const CHILD: &str = "WIRKEN_TEST_OPEN_FILES";
        const NAME: &str =
            "commands::open_files::tests::the_soft_limit_is_raised_to_the_hard_limit";
        if std::env::var_os(CHILD).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && said.contains("1 passed"),
                "{said}{}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        // A hard limit of its own, below any the host sets, which every
        // platform lets the soft limit reach.
        let limit = libc::rlimit {
            rlim_cur: 128,
            rlim_max: 200,
        };
        // SAFETY: setrlimit reads one rlimit through the pointer.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
        assert_eq!(raise().unwrap(), Raised { old: 128, new: 200 });
        // Already there: nothing changes and nothing fails.
        assert_eq!(raise().unwrap(), Raised { old: 200, new: 200 });
    }

    #[test]
    fn the_outcome_names_both_values_or_warns() {
        assert_eq!(
            outcome(Ok(Raised {
                old: 1024,
                new: 4096
            })),
            Ok("Open files: soft limit was 1024, is 4096".to_string())
        );
        let warning = outcome(Err(std::io::Error::from_raw_os_error(libc::EPERM))).unwrap_err();
        assert!(warning.contains("could not be raised"), "{warning}");
        assert!(warning.contains("continuing"), "{warning}");
    }
}
