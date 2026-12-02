//! `wirken proxy run` under sandbox mode `landlock`: the client runs on
//! this host as a child of the run, with no container runtime.
//!
//! It is confined between fork and exec as a landlock `exec` is: it may
//! read and execute the system's directories, the tree its command is
//! installed in and the read-only folders, and read and write the
//! workspace, a home of its own, a temporary directory of its own and
//! its terminal, nothing else. With `--require-signed-instructions`, the
//! instruction files are held read-only as verified: the workspace is
//! granted entry by entry, those files left out and granted read-only,
//! so a directory that holds one is readable but takes no new entry and
//! loses none, while every directory below it is writable as usual.
//!
//! It opens IPv4 and IPv6 stream sockets and nothing else, and each
//! `connect` it makes is answered by this process: one naming the
//! listener is connected to the listener, where its token is checked,
//! every other to a sidecar this process serves, which asks the run's
//! broker as the container's sidecar does, `--egress-ask` included.
//!
//! The client gets a terminal of its own, which this process holds and
//! copies to and from the operator's, so `--record` keeps what it keeps
//! of a container.

use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use wirken_audit::{SessionEvent, SessionId, SessionLog, TrustLevel};
use wirken_sandbox::confine::{Network, NotifyChannel, Prepared, Rules, beneath_except};

use super::{
    AskOperator, Bind, Ended, GatewayAsk, HOME_TARGET, MEMORY_BYTES, NANO_CPUS, PIDS, RawTerminal,
    Recording, RunEgress, RunPlan, WORKSPACE_TARGET, run_sources,
};

/// What a run's rows name as its container: the client's process.
pub fn container_name(pid: u32) -> String {
    format!("pid:{pid}")
}

/// The client's terminal: this process holds the master, the client
/// gets the slave as its controlling terminal.
struct Pty {
    master: OwnedFd,
    /// Given up once the client holds it.
    slave: Option<OwnedFd>,
    path: PathBuf,
}

impl Pty {
    fn open() -> Result<Self> {
        let (cols, rows) = crossterm::terminal::size().unwrap_or((80, 24));
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let (mut master, mut slave) = (0, 0);
        // SAFETY: openpty writes two descriptors; the name is not asked.
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                &size,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error()).context("open the client's terminal");
        }
        // SAFETY: both descriptors were just made and are owned here.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        let path = std::fs::read_link(format!("/proc/self/fd/{}", slave.as_raw_fd()))
            .context("name the client's terminal")?;
        Ok(Self {
            master,
            slave: Some(slave),
            path,
        })
    }

    /// Give the client's terminal the operator's size.
    fn resize(&self) {
        if let Ok((cols, rows)) = crossterm::terminal::size() {
            let size = libc::winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // SAFETY: TIOCSWINSZ on the master this process holds.
            unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ, &size) };
        }
    }
}

/// The source of the bind at `target`, if the plan has one.
fn source(plan: &RunPlan, target: &str) -> Option<PathBuf> {
    plan.binds
        .iter()
        .find(|b| b.target == target)
        .map(|b| b.source.clone())
}

/// What the client may reach on this host.
fn rules(plan: &RunPlan, tree: Option<PathBuf>, tmp: &Path, tty: &Path) -> Rules {
    let mut read_exec = wirken_sandbox::confine::system();
    read_exec.extend(tree);
    let mut read_write = vec![
        tmp.to_path_buf(),
        PathBuf::from("/dev/null"),
        PathBuf::from("/dev/tty"),
        tty.to_path_buf(),
    ];
    read_write.extend(source(plan, HOME_TARGET));
    // The read-only folders; the instruction file copies a signed run
    // binds are left out here, as the workspace's own files are held.
    read_exec.extend(
        plan.binds
            .iter()
            .filter(|b| !b.writable && b.target.starts_with(super::READ_ONLY_ROOT))
            .map(|b| b.source.clone()),
    );
    if let Some(workspace) = source(plan, WORKSPACE_TARGET) {
        if plan.instructions_signed {
            let held: Vec<PathBuf> = plan
                .instructions
                .iter()
                .map(|f| workspace.join(&f.path))
                .collect();
            read_exec.push(workspace.clone());
            read_write.extend(beneath_except(&workspace, &held));
        } else {
            read_write.push(workspace);
        }
    }
    Rules {
        read_exec,
        read_write,
        network: Network::Proxied,
    }
}

/// The environment the client starts with: what a shell needs, the
/// operator's terminal type, its home, and the listener and token under
/// the names the clients read, as in a container.
fn environment(plan: &RunPlan, token: &str, home: &Path, tmp: &Path) -> Vec<(String, String)> {
    let url = format!("http://{}", plan.listener);
    let proxy = format!("http://{}", wirken_agent::landlock_exec::PROXY_ADDR);
    let mut env: Vec<(String, String)> = wirken_sandbox::child_env::minimal()
        .into_iter()
        .filter(|(k, _)| k != "HOME" && k != "TMPDIR")
        .map(|(k, v)| (k, v.to_string_lossy().into_owned()))
        .collect();
    for (k, v) in [
        ("HOME", home.display().to_string()),
        ("TMPDIR", tmp.display().to_string()),
        ("HTTP_PROXY", proxy.clone()),
        ("HTTPS_PROXY", proxy.clone()),
        ("http_proxy", proxy.clone()),
        ("https_proxy", proxy),
        ("NO_PROXY", "127.0.0.1,localhost".into()),
        ("no_proxy", "127.0.0.1,localhost".into()),
        ("WIRKEN_PROXY_URL", url.clone()),
        ("WIRKEN_PROXY_TOKEN", token.into()),
        ("ANTHROPIC_BASE_URL", url.clone()),
        ("ANTHROPIC_AUTH_TOKEN", token.into()),
        ("OPENAI_BASE_URL", format!("{url}/v1")),
        ("OPENAI_API_KEY", token.into()),
    ] {
        env.push((k.to_string(), v));
    }
    if let Ok(term) = std::env::var("TERM") {
        env.push(("TERM".into(), term));
    }
    env
}

/// A run's client on this host, from its start to its end. Returns the
/// name its rows carry once it started, with how it ended or why the
/// run failed.
#[allow(clippy::too_many_arguments)]
pub async fn hosted(
    plan: &RunPlan,
    data_dir: &Path,
    cgroup_parent: Option<&Path>,
    (token_id, token): (&str, &str),
    lane: &str,
    log: Arc<dyn SessionLog>,
    recording: Option<Recording>,
) -> std::result::Result<(Option<String>, Ended), (Option<String>, anyhow::Error)> {
    let fail = |id: Option<String>| move |e: anyhow::Error| (id, e);
    let std::net::SocketAddr::V4(listener) = plan.listener else {
        return Err((
            None,
            anyhow::anyhow!(
                "a run under sandbox mode landlock reaches the listener over IPv4, and it is at {}",
                plan.listener
            ),
        ));
    };
    let path_var = std::env::var("PATH").ok();
    let home_dir = std::env::var_os("HOME").map(PathBuf::from);
    let command = plan.command[0].as_str();
    let program = resolve(command, path_var.as_deref())
        .with_context(|| format!("{command} is not on PATH"))
        .map_err(fail(None))?;
    let tree = wirken_mcp_proxy::host_paths::install_tree(
        command,
        path_var.as_deref(),
        home_dir.as_deref(),
        data_dir,
    );
    let home = source(plan, HOME_TARGET).unwrap_or_else(|| data_dir.join("proxy-run"));
    let tmp = TempDir::make().map_err(fail(None))?;
    let mut pty = Pty::open().map_err(fail(None))?;
    let channel = NotifyChannel::new()
        .context("the client's connect channel")
        .map_err(fail(None))?;
    let cgroup = cgroup_parent.and_then(|parent| {
        let name = format!("wirken-run-{}", super::random_id());
        wirken_sandbox::confine::cgroup_for(parent, &name, MEMORY_BYTES as u64, PIDS as u64)
            .map_err(|e| eprintln!("  The client runs without its cgroup limits: {e}"))
            .ok()
    });
    let prepared = Prepared::new(
        &rules(plan, tree.clone(), tmp.path(), &pty.path),
        cgroup.as_deref(),
        wirken_agent::landlock_exec::namespaces(),
        Some(&channel),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
    .map_err(fail(None))?;

    let decider = RunEgress {
        lane: lane.to_string(),
        sender: format!("proxy-token:{token_id}"),
        hosts: plan.egress.clone(),
        audit: Some(log.clone()),
        ask: plan
            .egress_ask
            .then(|| Arc::new(GatewayAsk) as Arc<dyn AskOperator>),
        answers: Default::default(),
        asking: Default::default(),
    };
    let mut egress = wirken_agent::landlock_exec::EgressHold::bind(Arc::new(decider))
        .await
        .map_err(|e| anyhow::anyhow!("the run's route out: {e}"))
        .map_err(fail(None))?;

    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(&plan.command[1..])
        .env_clear()
        .envs(environment(plan, token, &home, tmp.path()))
        .current_dir(source(plan, WORKSPACE_TARGET).unwrap_or_else(|| home.clone()))
        .kill_on_drop(true);
    for stdio in 0..3 {
        let fd = pty
            .slave
            .as_ref()
            .context("the client's terminal")
            .and_then(|s| s.try_clone().context("the client's terminal"))
            .map_err(fail(None))?;
        match stdio {
            0 => cmd.stdin(std::process::Stdio::from(fd)),
            1 => cmd.stdout(std::process::Stdio::from(fd)),
            _ => cmd.stderr(std::process::Stdio::from(fd)),
        };
    }
    let prepared = Arc::new(prepared);
    // SAFETY: setsid, the terminal ioctl and Prepared::apply make system
    // calls only, between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            prepared.apply()
        });
    }

    // What can and cannot be seen of the run, then the row saying what
    // it was given: no client runs without both.
    let record = |event: SessionEvent| {
        log.append(
            &log.handle_for(SessionId::new(lane.to_string())),
            TrustLevel::System,
            event,
        )
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("the run could not be recorded, so it was not started: {e}"))
    };
    record(SessionEvent::ObservationSources {
        sources: run_sources(
            plan,
            recording.is_some(),
            recording.as_ref().is_some_and(|r| r.archive.is_some()),
        ),
    })
    .map_err(fail(None))?;

    let raw = RawTerminal::enter().map_err(fail(None))?;
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            drop(raw);
            return Err((None, anyhow::anyhow!("start the client {command}: {e}")));
        }
    };
    let pid = child.id().unwrap_or(0);
    let name = container_name(pid);
    // The command keeps its copies of the terminal's slave end: with
    // them gone, and this process's own, the master reads its end when
    // the client's group is gone.
    drop(cmd);
    drop(pty.slave.take());
    let served = match channel.receive(std::time::Duration::from_secs(10)) {
        Ok(notify) => egress
            .serve(notify, vec![listener], None)
            .await
            .map_err(|e| anyhow::anyhow!("the run's route out: {e}")),
        Err(e) => Err(anyhow::anyhow!("the client's connects: {e}")),
    };
    if let Err(e) = served {
        let _ = child.start_kill();
        drop(raw);
        return Err((None, e));
    }
    let started = record(SessionEvent::ProxyRunStarted {
        token_id: token_id.to_string(),
        image: String::new(),
        image_id: Some(format!(
            "landlock-abi-{}; {}",
            wirken_sandbox::confine::abi(),
            program.display()
        )),
        image_digest: None,
        runtime: wirken_audit::SandboxRuntimeLabel::Host,
        container_id: name.clone(),
        command: plan.command.clone(),
        mounts: plan.binds.iter().map(Bind::summary).collect(),
        egress_hosts: plan.egress.clone(),
        egress_ask: plan.egress_ask,
        instructions: plan.instructions.clone(),
        instructions_signed: plan.instructions_signed,
        recorded: recording.is_some(),
        memory_bytes: if cgroup.is_some() { MEMORY_BYTES } else { 0 },
        pids: if cgroup.is_some() { PIDS } else { 0 },
        nano_cpus: if cgroup.is_some() { NANO_CPUS } else { 0 },
    });
    if let Err(e) = started {
        let _ = child.start_kill();
        drop(raw);
        return Err((None, e));
    }

    let ended = attend(&mut child, pid, &pty, lane, token_id, &log, recording).await;
    drop(raw);
    drop(egress);
    if let Some(cgroup) = &cgroup {
        wirken_sandbox::confine::remove_cgroup(cgroup);
    }
    match ended {
        Ok(ended) => Ok((Some(name), ended)),
        Err(e) => Err((Some(name), e)),
    }
}

/// The client's temporary directory, owner-only, removed with what is
/// in it when the run ends.
struct TempDir(PathBuf);

impl TempDir {
    fn make() -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt as _;
        let path = std::env::temp_dir().join(format!("wirken-run-{}", super::random_id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .with_context(|| format!("the client's temporary directory {}", path.display()))?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `command` as `PATH` finds it, or as given when it has a slash.
fn resolve(command: &str, path_var: Option<&str>) -> Option<PathBuf> {
    if command.contains('/') {
        return Some(PathBuf::from(command)).filter(|p| p.is_file());
    }
    path_var?
        .split(':')
        .map(|d| Path::new(d).join(command))
        .find(|p| p.is_file())
}

/// Copy the operator's terminal to and from the client's until the
/// client's group is gone, recording as asked.
#[allow(clippy::too_many_arguments)]
async fn attend(
    child: &mut tokio::process::Child,
    pid: u32,
    pty: &Pty,
    lane: &str,
    token_id: &str,
    log: &Arc<dyn SessionLog>,
    recording: Option<Recording>,
) -> Result<Ended> {
    use std::io::{Read as _, Write as _};
    use tokio::io::AsyncWriteExt as _;
    use tokio::signal::unix::{SignalKind, signal};

    let mut writer = std::fs::File::from(pty.master.try_clone().context("the client's terminal")?);
    let mut reader = std::fs::File::from(pty.master.try_clone().context("the client's terminal")?);
    let (out_tx, mut output) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let (keys_tx, mut keys) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin();
        let mut buf = [0u8; 4096];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if keys_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut winch = signal(SignalKind::window_change()).context("watch the terminal's size")?;
    let mut term = signal(SignalKind::terminate()).context("watch for SIGTERM")?;
    let mut hup = signal(SignalKind::hangup()).context("watch for SIGHUP")?;
    let mut int = signal(SignalKind::interrupt()).context("watch for SIGINT")?;
    let archive = recording.as_ref().and_then(|r| r.archive.clone());
    let kept_in = recording.as_ref().map(|r| r.history.clone());
    let mut recorder = recording.map(|r| {
        super::super::proxy_record::Recorder::new(
            r.history,
            r.leak,
            log.clone(),
            lane,
            token_id,
            crossterm::terminal::size().unwrap_or((80, 24)),
        )
    });
    let mut stdout = tokio::io::stdout();
    let mut stopped = false;
    let mut status = None;
    // Set once the client is gone: what is still on its terminal is
    // read for this long, then the run ends whatever holds it.
    let mut drain: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
    loop {
        tokio::select! {
            _ = async { drain.as_mut().expect("guarded").await }, if drain.is_some() => break,
            chunk = output.recv() => match chunk {
                Some(bytes) => {
                    if let Some(recorder) = recorder.as_mut() {
                        recorder.output(&bytes);
                    }
                    let _ = stdout.write_all(&bytes).await;
                    let _ = stdout.flush().await;
                }
                // The terminal closed: everything holding it is gone.
                None => break,
            },
            Some(bytes) = keys.recv() => {
                if let Some(recorder) = recorder.as_mut() {
                    recorder.input(&bytes);
                }
                let _ = writer.write_all(&bytes);
            }
            done = child.wait(), if status.is_none() => {
                status = Some(done.ok());
                drain = Some(Box::pin(tokio::time::sleep(std::time::Duration::from_secs(2))));
                // What the client left running holds its terminal open:
                // its group goes with it.
                if pid != 0 {
                    // SAFETY: signalling the process group the client leads.
                    unsafe { libc::kill(-(pid as libc::pid_t), libc::SIGKILL) };
                }
            }
            _ = winch.recv() => pty.resize(),
            _ = term.recv() => { stopped = true; break; }
            _ = hup.recv() => { stopped = true; break; }
            _ = int.recv() => { stopped = true; break; }
        }
    }
    // The client leads its own session: end what it left behind.
    if pid != 0 {
        // SAFETY: signalling the process group the client leads.
        unsafe { libc::kill(-(pid as libc::pid_t), libc::SIGKILL) };
    }
    let status = match status {
        Some(status) => status,
        None => child.wait().await.ok(),
    };
    if let Some(recorder) = recorder {
        let (failed, pieces) = recorder.finish();
        if let Some(why) = failed {
            eprintln!("  The recording stopped before the run ended: {why}");
        }
        if let (Some(archive), Some(history)) = (&archive, &kept_in) {
            let row = super::super::proxy_record::archive_pieces(
                archive.as_ref(),
                history,
                &pieces,
                token_id,
            )
            .await;
            if let Err(e) = log.append(
                &log.handle_for(SessionId::new(lane.to_string())),
                TrustLevel::System,
                row,
            ) {
                eprintln!("  The recording's archive row was not written: {e}");
            }
        }
    }
    Ok(Ended {
        exit_code: status.and_then(|s| s.code()).map(i64::from),
        stopped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(workspace: &Path, home: &Path, signed: bool) -> RunPlan {
        RunPlan {
            image: String::new(),
            binds: vec![
                Bind {
                    source: workspace.to_path_buf(),
                    target: WORKSPACE_TARGET.to_string(),
                    writable: true,
                },
                Bind {
                    source: home.to_path_buf(),
                    target: HOME_TARGET.to_string(),
                    writable: true,
                },
            ],
            egress: Vec::new(),
            egress_ask: false,
            instructions: vec![wirken_audit::InstructionFile {
                path: "AGENTS.md".into(),
                sha256: wirken_audit::HashHex("00".repeat(32)),
                signer: None,
            }],
            instructions_signed: signed,
            workspace_kept: (false, String::new()),
            command: vec!["sh".into()],
            listener: "127.0.0.1:18791".parse().unwrap(),
            on_host: true,
        }
    }

    /// With signed instructions the client writes the workspace's other
    /// files and every directory below, and neither changes an
    /// instruction file nor adds an entry beside it; without, the
    /// workspace is the client's.
    #[test]
    fn signed_instruction_files_are_held_read_only_on_the_host() {
        if wirken_sandbox::confine::abi() < wirken_sandbox::confine::REQUIRED_ABI {
            eprintln!(
                "skipping: no Landlock ABI {}",
                wirken_sandbox::confine::REQUIRED_ABI
            );
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let (ws, home, scratch) = (root.join("ws"), root.join("home"), root.join("tmp"));
        for dir in [ws.join("src"), home.clone(), scratch.clone()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(ws.join("AGENTS.md"), "be brief").unwrap();
        std::fs::write(ws.join("notes.txt"), "n").unwrap();
        let script = format!(
            "cd {ws}; (echo x >> notes.txt) 2>/dev/null; echo notes=$?; \
             (echo x > src/new.rs) 2>/dev/null; echo sub=$?; \
             (echo x >> AGENTS.md) 2>/dev/null; echo instr=$?; \
             rm -f AGENTS.md 2>/dev/null; echo remove=$?; \
             (echo x > added.txt) 2>/dev/null; echo added=$?",
            ws = ws.display()
        );
        let run = |signed: bool| {
            let rules = rules(
                &plan(&ws, &home, signed),
                None,
                &scratch,
                Path::new("/dev/null"),
            );
            let rules = Rules {
                network: Network::None,
                ..rules
            };
            let prepared = Arc::new(Prepared::new(&rules, None, false, None).unwrap());
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.arg("-c").arg(&script);
            // SAFETY: Prepared::apply is written for pre_exec.
            unsafe {
                std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || prepared.apply());
            }
            String::from_utf8_lossy(&cmd.output().unwrap().stdout).into_owned()
        };
        let held = run(true);
        for expected in ["notes=0", "sub=0"] {
            assert!(held.contains(expected), "{expected}: {held}");
        }
        for refused in ["instr", "remove", "added"] {
            assert!(held.contains(&format!("{refused}=")), "{refused}: {held}");
            assert!(!held.contains(&format!("{refused}=0")), "{refused}: {held}");
        }
        assert_eq!(
            std::fs::read_to_string(ws.join("AGENTS.md")).unwrap(),
            "be brief"
        );
        let open = run(false);
        for expected in ["instr=0", "remove=0", "added=0"] {
            assert!(open.contains(expected), "{expected}: {open}");
        }
    }
}
