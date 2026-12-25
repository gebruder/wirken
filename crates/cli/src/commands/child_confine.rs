//! What the gateway confines an adapter and the MCP proxy to, applied
//! between fork and exec. A Landlock ruleset covers only the thread
//! that installs it, and both processes start threads at once, so the
//! gateway installs it in the child before the program runs; every
//! thread and process the child starts inherits it.
//!
//! An adapter reads and executes the system's directories and its own
//! program, and writes only what its channel keeps: Matrix its state
//! directory. It reaches the gateway and signal-cli over Unix sockets,
//! which Landlock does not hold at the rights it handles here. No vault,
//! no key file, no data directory, no home.
//!
//! The MCP proxy reads and executes the system's directories, its own
//! program and the sidecar's, and, for each MCP server run with the
//! sandbox off, the tree it is installed in; it reads and writes the
//! data directory, the temporary directory and the memory-backed
//! directory it keeps secret files in. Nothing else of the home
//! directory.
//! From all of it the vault and the key files are left out: `vault.db`
//! and its siblings, `keychain/`, `operator/`, the audit signing key,
//! the skill signing key, and each agent's `identity.key` and
//! `identity-mldsa65.key`.
//!
//! It also reaches each path an `mcp.json` grants a server run with
//! the sandbox off, read-only or read and write as granted.
//!
//! The rules are fixed when the child starts. A file the child is
//! granted by its own entry, as the data directory's are, is not
//! replaced by one created later under the same name.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use wirken_sandbox::confine::{
    ConnectPolicy, ConnectSupervisor, IpPolicy, Network, NotifyChannel, Prepared, Rules,
    beneath_except, resolver_files, system,
};

use wirken_mcp_proxy::host_paths::key_files;

/// `path`, canonical where it exists.
fn canonical(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

/// The certificate file and directory a TLS client is pointed at, when
/// the environment names them.
fn certificate_paths() -> Vec<PathBuf> {
    ["SSL_CERT_FILE", "SSL_CERT_DIR"]
        .iter()
        .filter_map(std::env::var_os)
        .filter(|v| !v.is_empty())
        .map(|v| canonical(Path::new(&v)))
        .collect()
}

/// Each of `roots`, canonical, less what `excluded` names beneath it.
fn granted(roots: Vec<PathBuf>, excluded: &[PathBuf]) -> Vec<PathBuf> {
    roots
        .iter()
        .flat_map(|root| beneath_except(&canonical(root), excluded))
        .collect()
}

/// What every confined child reads and executes: the system, the files
/// a name lookup reads, the certificates and its own program.
fn base(exe: &Path) -> Vec<PathBuf> {
    let mut read_exec = system();
    read_exec.extend(resolver_files());
    read_exec.extend(certificate_paths());
    read_exec.push(exe.to_path_buf());
    read_exec
}

/// What adapter `adapter_id` may reach.
pub(crate) fn adapter_rules(adapter_id: &str, data_dir: &Path, exe: &Path) -> Rules {
    let data_dir = canonical(data_dir);
    let mut excluded = key_files(&data_dir);
    excluded.push(data_dir.clone());
    let mut read_write = granted(vec![PathBuf::from("/dev/null")], &excluded);
    if adapter_id == "matrix" {
        let state = data_dir.join("matrix-state");
        let _ = std::fs::create_dir_all(&state);
        read_write.push(canonical(&state));
    }
    Rules {
        read_exec: granted(base(exe), &excluded),
        read_write,
        network: Network::Admitted,
    }
}

/// The scratch directory MCP servers run with the sandbox off write
/// under; made before the proxy starts, so its rules cover it.
pub(crate) fn mcp_scratch(data_dir: &Path) -> PathBuf {
    data_dir.join("mcp-scratch")
}

/// What the MCP proxy may reach.
pub(crate) fn mcp_proxy_rules(data_dir: &Path, exe: &Path) -> Rules {
    let _ = std::fs::create_dir_all(mcp_scratch(data_dir));
    let data_dir = canonical(data_dir);
    let keys = key_files(&data_dir);
    let mut read_exec = base(exe);
    read_exec.extend(wirken_mcp_proxy::container::sidecar_binary(&data_dir));
    let mut read_write = vec![
        data_dir.clone(),
        PathBuf::from("/dev/null"),
        std::env::temp_dir(),
        PathBuf::from("/dev/shm"),
    ];
    if let Some(run) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        read_write.push(PathBuf::from(run));
    }
    // What servers run with the sandbox off read and write, which
    // reach no further than the proxy that starts them: each one's
    // install tree, found as the proxy finds it, and the paths its
    // entry grants. A grant the proxy refuses at load is left out here
    // too.
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from);
    let path_var = std::env::var("PATH").ok();
    for server in wirken_mcp_proxy::host_paths::off_servers(&data_dir) {
        read_exec.extend(wirken_mcp_proxy::host_paths::install_tree(
            &server.command,
            server.path_var.as_deref().or(path_var.as_deref()),
            home.as_deref(),
            &data_dir,
        ));
        for off in server.paths {
            if let Ok(path) = wirken_mcp_proxy::host_paths::check_grant(&off.path, &data_dir) {
                if off.writable {
                    read_write.push(path);
                } else {
                    read_exec.push(path);
                }
            }
        }
    }
    Rules {
        read_exec: granted(read_exec, &keys),
        read_write: granted(read_write, &keys),
        network: Network::Admitted,
    }
}

/// systemd-resolved's socket, which a name lookup through glibc may
/// connect to.
const NAME_LOOKUP: &str = "/run/systemd/resolve/io.systemd.Resolve";

/// `path` resolved as the supervisor resolves what a child names: the
/// socket itself where it exists, else its directory resolved.
fn resolved_socket(path: &Path) -> PathBuf {
    path.canonicalize()
        .unwrap_or_else(|_| match (path.parent(), path.file_name()) {
            (Some(dir), Some(name)) => canonical(dir).join(name),
            _ => path.to_path_buf(),
        })
}

/// The name lookup's socket, where the host has one.
fn lookup_socket() -> Option<PathBuf> {
    Some(PathBuf::from(NAME_LOOKUP))
        .filter(|p| p.exists())
        .map(|p| resolved_socket(&p))
}

/// The Unix sockets an adapter may connect to: the gateway's at
/// `gateway`, signal-cli's at `signal` for Signal, and the name
/// lookup's. Nothing else: not the container runtime's, not the session
/// bus, not an agent socket.
pub(crate) fn adapter_sockets(gateway: &Path, signal: Option<&Path>) -> Vec<PathBuf> {
    let mut out = vec![resolved_socket(gateway)];
    out.extend(signal.map(resolved_socket));
    out.extend(lookup_socket());
    out
}

/// Non-global DNS nameserver addresses from `/etc/resolv.conf`, on
/// port 53, so a confined adapter's glibc / trust-dns lookups through a
/// local stub resolver (such as `127.0.0.53:53`) still work while every
/// other host loopback port (including Ollama on `11434`) stays closed.
fn resolv_conf_nameservers(content: &str) -> Vec<SocketAddr> {
    content
        .lines()
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or("").trim();
            let rest = line.strip_prefix("nameserver")?;
            if !rest.starts_with(char::is_whitespace) {
                return None;
            }
            let raw = rest.split_whitespace().next()?;
            let ip: IpAddr = raw.parse().ok()?;
            (!wirken_sandbox::egress::is_global_unicast(ip)).then(|| SocketAddr::new(ip, 53))
        })
        .collect()
}

/// Non-global `ip:port` targets for an adapter's own configured server
/// URL (`imessage`'s BlueBubbles URL, `matrix`'s homeserver, `signal`'s
/// HTTP endpoint). Global addresses need no entry because `GlobalOnly`
/// already admits them.
fn endpoint_non_global_addrs(endpoint_url: &str) -> Vec<SocketAddr> {
    let Ok(url) = url::Url::parse(endpoint_url.trim()) else {
        return Vec::new();
    };
    if !matches!(url.scheme(), "http" | "https") {
        return Vec::new();
    }
    let Some(host) = url.host_str() else {
        return Vec::new();
    };
    let Some(port) = url.port_or_known_default() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if !wirken_sandbox::egress::is_global_unicast(ip) {
            out.push(SocketAddr::new(ip, port));
        }
    } else if host.eq_ignore_ascii_case("localhost") {
        out.push(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), port));
        out.push(SocketAddr::new(
            IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
            port,
        ));
    } else if let Ok(addrs) = (host, port).to_socket_addrs() {
        for addr in addrs {
            if !wirken_sandbox::egress::is_global_unicast(addr.ip()) && !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

/// The IP connect policy for an adapter process: global-unicast public
/// APIs, local DNS nameservers on port 53, and—only for adapters that
/// take a server URL (`imessage`, `matrix`, `signal`)—that configured
/// endpoint's non-global address. Host loopback and private services
/// such as a local Ollama on `127.0.0.1:11434` are refused.
pub(crate) fn adapter_ip_policy(adapter_id: &str, endpoint_url: Option<&str>) -> IpPolicy {
    let mut allow = std::fs::read_to_string("/etc/resolv.conf")
        .map(|s| resolv_conf_nameservers(&s))
        .unwrap_or_default();
    if matches!(adapter_id, "imessage" | "matrix" | "signal")
        && let Some(url) = endpoint_url
    {
        for addr in endpoint_non_global_addrs(url) {
            if !allow.contains(&addr) {
                allow.push(addr);
            }
        }
    }
    IpPolicy::GlobalOnly { allow }
}

/// The IP connect policy for the MCP proxy process: global-unicast
/// addresses, local `/etc/resolv.conf` DNS nameservers on port 53, and
/// any non-global `ip:port` endpoint explicitly configured as an HTTP
/// server in the shared or per-agent `mcp.json`. Unconfigured host
/// loopback and private services (such as a local Ollama on
/// `127.0.0.1:11434`) are refused.
pub(crate) fn mcp_proxy_ip_policy(data_dir: &Path) -> IpPolicy {
    let mut allow = std::fs::read_to_string("/etc/resolv.conf")
        .map(|s| resolv_conf_nameservers(&s))
        .unwrap_or_default();
    for url in wirken_mcp_proxy::host_paths::configured_http_endpoints(data_dir) {
        for addr in endpoint_non_global_addrs(&url) {
            if !allow.contains(&addr) {
                allow.push(addr);
            }
        }
    }
    IpPolicy::GlobalOnly { allow }
}

/// The container runtime's socket, as the runtime client finds it.
fn container_runtime_socket() -> Option<PathBuf> {
    match std::env::var("DOCKER_HOST") {
        Ok(host) => host.strip_prefix("unix://").map(PathBuf::from),
        Err(_) => Some(PathBuf::from("/var/run/docker.sock")),
    }
}

/// The Unix sockets the MCP proxy may connect to: the gateway's refresh
/// socket at `refresh`, the name lookup's, and the container runtime's
/// only when an `mcp.json` entry runs a server in a container.
pub(crate) fn mcp_proxy_sockets(data_dir: &Path, refresh: &Path) -> Vec<PathBuf> {
    let mut out = vec![resolved_socket(refresh)];
    if wirken_mcp_proxy::host_paths::any_container_server(data_dir) {
        out.extend(container_runtime_socket().map(|p| resolved_socket(&p)));
    }
    out.extend(lookup_socket());
    out
}

/// A child confined before its program runs, whose connects the gateway
/// answers once it is spawned.
pub(crate) struct Supervision {
    channel: NotifyChannel,
    unix: Vec<PathBuf>,
    ip: IpPolicy,
    admitted: Arc<dyn Fn(&Path) + Send + Sync>,
}

impl Supervision {
    /// Answer the spawned child's connects, until it and what it started
    /// are gone. A child whose connects cannot be answered would wait on
    /// its first: the caller ends it on an error.
    pub(crate) fn start(self) -> Result<(), String> {
        let notify = self
            .channel
            .receive(std::time::Duration::from_secs(10))
            .map_err(|e| format!("the child's connect supervision: {e}"))?;
        ConnectSupervisor::start(
            notify,
            ConnectPolicy::Admit {
                unix: self.unix,
                ip: self.ip,
                admitted: self.admitted,
            },
        )
        .detach();
        Ok(())
    }
}

/// Have `cmd`'s child confined to `rules` before its program runs, its
/// Unix connects admitted to `unix` alone and its IP connects checked
/// against `ip`, each admitted Unix path told to `admitted`. Start the
/// returned supervision once the child is spawned.
pub(crate) fn confine(
    cmd: &mut tokio::process::Command,
    rules: &Rules,
    unix: Vec<PathBuf>,
    ip: IpPolicy,
    admitted: Arc<dyn Fn(&Path) + Send + Sync>,
) -> Result<Supervision, String> {
    let channel = NotifyChannel::new().map_err(|e| format!("notify channel: {e}"))?;
    let prepared = Arc::new(Prepared::new(rules, None, false, Some(&channel))?);
    // SAFETY: Prepared::apply makes system calls only and is written for
    // the window between fork and exec.
    unsafe {
        cmd.pre_exec(move || prepared.apply());
    }
    Ok(Supervision {
        channel,
        unix,
        ip,
        admitted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data_dir() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        for dir in ["keychain", "operator", "audit", "agents/a", "sockets"] {
            std::fs::create_dir_all(d.join(dir)).unwrap();
        }
        for (file, body) in [
            ("vault.db", "vault"),
            ("vault.db-wal", "wal"),
            ("keychain/device-key.age", "device"),
            ("operator/operator.key", "operator"),
            ("audit/audit-signing.key", "audit"),
            ("audit/audit-signing.pub", "pub"),
            ("agents/a/identity.key", "agent"),
            ("agents/a/identity.pub", "pub"),
            ("agents/a/identity-mldsa65.key", "agent"),
            ("agents/a/identity-mldsa65.pub", "pub"),
            ("signing-key.hex", "skill"),
            ("audit.db", "rows"),
            ("permissions.db", "perms"),
        ] {
            std::fs::write(d.join(file), body).unwrap();
        }
        tmp
    }

    /// Run `script` under `rules` and return what it printed.
    async fn run(rules: &Rules, script: &str) -> String {
        spawn_confined("/bin/sh", &["-c", script], rules, Vec::new(), IpPolicy::Any).await
    }

    /// Run `program` with `args` under `rules`, its Unix connects
    /// admitted to `unix` and IP connects checked against `ip`, and
    /// return what it printed.
    async fn spawn_confined(
        program: &str,
        args: &[&str],
        rules: &Rules,
        unix: Vec<PathBuf>,
        ip: IpPolicy,
    ) -> String {
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(args).stdout(std::process::Stdio::piped());
        let supervision = confine(&mut cmd, rules, unix, ip, Arc::new(|_: &Path| {})).unwrap();
        let child = cmd.spawn().unwrap();
        supervision.start().unwrap();
        let out = child.wait_with_output().await.unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn reads(paths: &[PathBuf]) -> String {
        paths
            .iter()
            .map(|p| {
                format!(
                    "cat {} >/dev/null 2>&1 && echo yes || echo no;",
                    p.display()
                )
            })
            .collect()
    }

    /// The limit on open files an adapter under its Landlock rules and
    /// the MCP proxy start with: the one the gateway had before it raised
    /// its own, which stays raised. Runs in a child process, since the
    /// limit is the whole process's.
    #[tokio::test]
    async fn adapters_and_the_mcp_proxy_start_with_the_limit_before_the_raise() {
        use crate::commands::adapter_handoff::{
            configure_adapter_command, configure_mcp_proxy_command,
        };
        const CHILD: &str = "WIRKEN_TEST_CHILD_OPEN_FILES";
        const NAME: &str = "commands::child_confine::tests::\
                            adapters_and_the_mcp_proxy_start_with_the_limit_before_the_raise";
        if wirken_sandbox::confine::abi() < wirken_sandbox::confine::REQUIRED_ABI {
            eprintln!("skipping: Landlock is not at the required ABI here");
            return;
        }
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

        let limit = libc::rlimit {
            rlim_cur: 256,
            rlim_max: 512,
        };
        // SAFETY: setrlimit reads one rlimit through the pointer.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
        let raised = crate::commands::open_files::raise().unwrap();
        assert_eq!((raised.old, raised.new), (256, 512));

        let tmp = data_dir();
        let d = tmp.path().canonicalize().unwrap();
        let shell = || {
            let mut cmd = tokio::process::Command::new("/bin/sh");
            cmd.args(["-c", "ulimit -Sn; ulimit -Hn"])
                .stdout(std::process::Stdio::piped());
            cmd
        };
        let seen = |out: std::process::Output| {
            String::from_utf8_lossy(&out.stdout)
                .split_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>()
        };

        let mut cmd = shell();
        configure_adapter_command(&mut cmd, "slack", &d, &d.join("gw.sock"));
        let rules = adapter_rules("slack", &d, Path::new("/bin/sh"));
        let supervision = confine(
            &mut cmd,
            &rules,
            Vec::new(),
            IpPolicy::Any,
            Arc::new(|_: &Path| {}),
        )
        .unwrap();
        let child = cmd.spawn().unwrap();
        supervision.start().unwrap();
        let adapter = seen(child.wait_with_output().await.unwrap());

        let mut cmd = shell();
        configure_mcp_proxy_command(&mut cmd, &d, &d.join("m.sock"), &d.join("r.sock"));
        let proxy = seen(cmd.output().await.unwrap());

        println!("gateway soft 512 hard 512, was 256; adapter {adapter:?}, proxy {proxy:?}");
        assert_eq!(adapter, ["256", "512"]);
        assert_eq!(proxy, ["256", "512"]);
        assert_eq!(crate::commands::open_files::raise().unwrap().old, 512);
    }

    /// An adapter reads the system and nothing of the data directory: no
    /// vault, no key file, no audit log.
    #[tokio::test]
    async fn an_adapter_reads_no_vault_key_or_data_file() {
        if wirken_sandbox::confine::abi() < wirken_sandbox::confine::REQUIRED_ABI {
            eprintln!(
                "skipping: no Landlock ABI {}",
                wirken_sandbox::confine::REQUIRED_ABI
            );
            return;
        }
        let tmp = data_dir();
        let d = tmp.path().canonicalize().unwrap();
        let rules = adapter_rules("slack", &d, Path::new("/bin/sh"));
        let paths = [
            PathBuf::from("/etc/passwd"),
            d.join("vault.db"),
            d.join("keychain/device-key.age"),
            d.join("operator/operator.key"),
            d.join("agents/a/identity.key"),
            d.join("audit.db"),
        ];
        let out = run(&rules, &reads(&paths)).await;
        assert_eq!(
            out.split_whitespace().collect::<Vec<_>>(),
            ["yes", "no", "no", "no", "no", "no"]
        );
    }

    /// The proxy reaches each path `mcp.json` grants a server run with
    /// the sandbox off, as granted, and none that reaches a key file.
    #[test]
    fn the_mcp_proxy_reaches_what_an_off_server_is_granted() {
        let tmp = data_dir();
        let d = tmp.path().canonicalize().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let (docs, projects) = (outside.path().join("docs"), outside.path().join("projects"));
        std::fs::create_dir_all(&docs).unwrap();
        std::fs::create_dir_all(&projects).unwrap();
        let entry = |paths: serde_json::Value| serde_json::json!({"command": "x", "sandbox": {"off": true, "paths": paths}});
        std::fs::write(
            d.join("mcp.json"),
            serde_json::json!({"servers": {
                "fs": entry(serde_json::json!([
                    {"path": docs.display().to_string()},
                    {"path": projects.display().to_string(), "writable": true}
                ])),
                "bad": entry(serde_json::json!([
                    {"path": d.join("keychain").display().to_string(), "writable": true}
                ])),
            }})
            .to_string(),
        )
        .unwrap();
        let rules = mcp_proxy_rules(&d, Path::new("/bin/sh"));
        assert!(rules.read_exec.contains(&docs.canonicalize().unwrap()));
        assert!(rules.read_write.contains(&projects.canonicalize().unwrap()));
        assert!(!rules.read_write.contains(&d.join("keychain")));
        if let Some(home) = std::env::var_os("HOME") {
            let home = canonical(Path::new(&home));
            assert!(
                !rules
                    .read_exec
                    .iter()
                    .chain(&rules.read_write)
                    .any(|p| home.starts_with(p)),
                "the proxy reads the whole home directory"
            );
        }
    }

    /// The MCP proxy reads and writes the data directory but the vault
    /// and the key files, and makes files only where it may.
    #[tokio::test]
    async fn the_mcp_proxy_reaches_the_data_dir_but_the_vault_and_keys() {
        if wirken_sandbox::confine::abi() < wirken_sandbox::confine::REQUIRED_ABI {
            eprintln!(
                "skipping: no Landlock ABI {}",
                wirken_sandbox::confine::REQUIRED_ABI
            );
            return;
        }
        let tmp = data_dir();
        let d = tmp.path().canonicalize().unwrap();
        let rules = mcp_proxy_rules(&d, Path::new("/bin/sh"));
        let paths = [
            d.join("audit.db"),
            d.join("permissions.db"),
            d.join("audit/audit-signing.pub"),
            d.join("agents/a/identity.pub"),
            d.join("agents/a/identity-mldsa65.pub"),
            d.join("vault.db"),
            d.join("vault.db-wal"),
            d.join("keychain/device-key.age"),
            d.join("operator/operator.key"),
            d.join("audit/audit-signing.key"),
            d.join("agents/a/identity.key"),
            d.join("agents/a/identity-mldsa65.key"),
            d.join("signing-key.hex"),
        ];
        let script = format!(
            "{} touch {s}/new && echo yes || echo no; touch {k}/new 2>/dev/null && echo yes || \
             echo no;",
            reads(&paths),
            s = d.join("sockets").display(),
            k = d.join("keychain").display(),
        );
        let out = run(&rules, &script).await;
        assert_eq!(
            out.split_whitespace().collect::<Vec<_>>(),
            [
                "yes", "yes", "yes", "yes", "yes", "no", "no", "no", "no", "no", "no", "no", "no",
                "yes", "no"
            ]
        );
        assert!(d.join("mcp-scratch").is_dir());
    }

    /// The MCP proxy makes no entry beside the vault or a key file. A
    /// directory that holds one is granted entry by entry and never
    /// itself, so the proxy holds no right to create, link, rename or
    /// remove in it, and cannot leave a link there for the next start
    /// to list.
    #[tokio::test]
    async fn the_mcp_proxy_makes_no_entry_beside_the_vault_or_a_key() {
        if wirken_sandbox::confine::abi() < wirken_sandbox::confine::REQUIRED_ABI {
            eprintln!(
                "skipping: no Landlock ABI {}",
                wirken_sandbox::confine::REQUIRED_ABI
            );
            return;
        }
        let tmp = data_dir();
        let d = tmp.path().canonicalize().unwrap();
        let rules = mcp_proxy_rules(&d, Path::new("/bin/sh"));
        let d = d.display();
        let attempts = [
            // A link, in each directory that holds a key.
            format!("ln -s {d}/vault.db {d}/planted"),
            format!("ln -s {d}/agents/a/identity.key {d}/agents/a/planted"),
            format!("ln -s {d}/audit/audit-signing.key {d}/audit/planted"),
            format!("ln -s {d}/agents/a {d}/agents/planted"),
            // A file, a rename and a removal there.
            format!("touch {d}/made"),
            format!("mv {d}/audit.db {d}/moved"),
            format!("mv {d}/sockets {d}/sockets-moved"),
            format!("rm {d}/audit.db"),
            // The vault under another name where the proxy does write.
            format!("ln {d}/vault.db {d}/sockets/hard"),
            format!("mv {d}/vault.db {d}/sockets/vault.db"),
        ];
        let script: String = attempts
            .iter()
            .map(|a| format!("{a} 2>/dev/null && echo yes || echo no;"))
            .collect();
        let out = run(&rules, &script).await;
        let done: Vec<&str> = out.split_whitespace().collect();
        assert_eq!(done, vec!["no"; attempts.len()], "{attempts:#?}");
        // And it does make one where it writes.
        let out = run(
            &rules,
            &format!("ln -s {d}/vault.db {d}/sockets/inner && echo yes || echo no"),
        )
        .await;
        assert_eq!(out.trim(), "yes");
    }

    /// A link to the vault, to a key file or to a directory that holds
    /// one grants nothing: one found beside them when the rules are
    /// listed is left out, and one inside a directory the proxy writes
    /// leads to a file no rule covers.
    #[tokio::test]
    async fn a_link_to_the_vault_or_a_key_grants_nothing() {
        if wirken_sandbox::confine::abi() < wirken_sandbox::confine::REQUIRED_ABI {
            eprintln!(
                "skipping: no Landlock ABI {}",
                wirken_sandbox::confine::REQUIRED_ABI
            );
            return;
        }
        let tmp = data_dir();
        let d = tmp.path().canonicalize().unwrap();
        let link = |target: &str, at: &str| {
            std::os::unix::fs::symlink(d.join(target), d.join(at)).unwrap();
            d.join(at)
        };
        let links = [
            link("vault.db", "to-vault"),
            link("keychain", "to-keychain").join("device-key.age"),
            link("agents/a/identity.key", "agents/a/to-key"),
            link("agents/a", "agents/to-agent").join("identity.key"),
            link("audit", "to-audit").join("audit-signing.key"),
            link("vault.db", "sockets/inner"),
            link("operator/operator.key", "sockets/operator"),
        ];
        let rules = mcp_proxy_rules(&d, Path::new("/bin/sh"));
        let keys = [
            d.join("vault.db"),
            d.join("keychain/device-key.age"),
            d.join("operator/operator.key"),
            d.join("audit/audit-signing.key"),
            d.join("agents/a/identity.key"),
            d.join("agents/a/identity-mldsa65.key"),
            d.join("signing-key.hex"),
        ];
        let script = format!("{}{}", reads(&links), reads(&keys));
        let out = run(&rules, &script).await;
        assert_eq!(
            out.split_whitespace().collect::<Vec<_>>(),
            vec!["no"; links.len() + keys.len()]
        );
        // What the proxy is granted is still read.
        let out = run(&rules, &reads(&[d.join("audit.db")])).await;
        assert_eq!(out.trim(), "yes");
    }

    /// The host's Unix sockets a confined adapter or MCP proxy could
    /// otherwise reach at the operator's uid, those that exist here.
    fn host_sockets() -> Vec<PathBuf> {
        let mut found = vec![PathBuf::from("/var/run/docker.sock")];
        if let Some(run) = std::env::var_os("XDG_RUNTIME_DIR") {
            let run = PathBuf::from(run);
            found.extend([run.join("bus"), run.join("kwallet5.socket")]);
        }
        if let Some(agent) = std::env::var_os("SSH_AUTH_SOCK") {
            found.push(PathBuf::from(agent));
        }
        found.into_iter().filter(|p| p.exists()).collect()
    }

    /// Whether a child under `rules`, admitted to `unix`, connects to
    /// each of `sockets`.
    async fn connects(
        rules: &Rules,
        unix: &[PathBuf],
        sockets: &[PathBuf],
    ) -> Vec<(PathBuf, bool)> {
        let mut out = Vec::new();
        for sock in sockets {
            let script = format!(
                "import socket; s=socket.socket(socket.AF_UNIX); s.connect({:?}); print('connected')",
                sock.display().to_string()
            );
            let got = spawn_confined(
                "/usr/bin/python3",
                &["-c", &script],
                rules,
                unix.to_vec(),
                IpPolicy::Any,
            )
            .await;
            out.push((sock.clone(), got.contains("connected")));
        }
        out
    }

    /// A confined adapter and a confined MCP proxy reach none of the
    /// host's sockets that lead out of the confinement (the container
    /// runtime's, the session bus, the secret store, the ssh agent), and
    /// do reach the gateway's socket they are admitted to and the
    /// network.
    #[tokio::test]
    async fn adapters_and_the_mcp_proxy_reach_no_host_socket() {
        if wirken_sandbox::confine::abi() < wirken_sandbox::confine::REQUIRED_ABI
            || !Path::new("/usr/bin/python3").exists()
        {
            eprintln!("skipping: no Landlock ABI or no python3");
            return;
        }
        let tmp = data_dir();
        let d = tmp.path().canonicalize().unwrap();
        let gateway = d.join("sockets/gateway.sock");
        let refresh = d.join("sockets/refresh.sock");
        let _g = std::os::unix::net::UnixListener::bind(&gateway).unwrap();
        let _r = std::os::unix::net::UnixListener::bind(&refresh).unwrap();
        let python = Path::new("/usr/bin/python3");
        let adapter = (
            adapter_rules("slack", &d, python),
            adapter_sockets(&gateway, None),
            adapter_ip_policy("slack", None),
        );
        let proxy = (
            mcp_proxy_rules(&d, python),
            mcp_proxy_sockets(&d, &refresh),
            mcp_proxy_ip_policy(&d),
        );
        let sockets = host_sockets();
        for (who, (rules, unix, ip), own) in [
            ("adapter", &adapter, &gateway),
            ("mcp proxy", &proxy, &refresh),
        ] {
            let reached: Vec<_> = connects(rules, unix, &sockets)
                .await
                .into_iter()
                .filter(|(_, c)| *c)
                .collect();
            assert!(reached.is_empty(), "{who} reached {reached:?}");
            let own_reached = connects(rules, unix, std::slice::from_ref(own)).await;
            assert!(own_reached[0].1, "{who} did not reach its own socket");
            let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = tcp.local_addr().unwrap().port();
            let script = format!(
                concat!(
                    "import socket\n",
                    "try:\n",
                    "    socket.create_connection(('127.0.0.1', {port}), timeout=2)\n",
                    "    print('tcp')\n",
                    "except OSError as e:\n",
                    "    print('err', e.errno)\n",
                ),
                port = port
            );
            let got = spawn_confined(
                "/usr/bin/python3",
                &["-c", &script],
                rules,
                unix.clone(),
                ip.clone(),
            )
            .await;
            assert!(
                got.contains("err "),
                "{who} was expected to receive EACCES on host loopback: {got}"
            );
            assert!(
                !got.contains("tcp"),
                "{who} reached a host loopback TCP port (e.g. local Ollama): {got}"
            );
        }

        // An adapter with a configured local server (BlueBubbles for iMessage)
        // reaches only that endpoint's port and no other loopback port.
        let allowed_tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let allowed_port = allowed_tcp.local_addr().unwrap().port();
        let ollama_tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let ollama_port = ollama_tcp.local_addr().unwrap().port();
        let imsg_rules = adapter_rules("imessage", &d, python);
        let imsg_unix = adapter_sockets(&gateway, None);
        let imsg_ip = adapter_ip_policy(
            "imessage",
            Some(&format!("http://127.0.0.1:{allowed_port}")),
        );
        let probe = format!(
            concat!(
                "import socket\n",
                "for name, host, port in [\n",
                "    ('allowed', '127.0.0.1', {allowed_port}),\n",
                "    ('ollama', '127.0.0.1', {ollama_port}),\n",
                "    ('unspec', '0.0.0.0', {ollama_port}),\n",
                "]:\n",
                "    try:\n",
                "        s = socket.create_connection((host, port), timeout=2)\n",
                "        s.close()\n",
                "        print(name, 'ok')\n",
                "    except OSError:\n",
                "        print(name, 'refused')\n",
            ),
            allowed_port = allowed_port,
            ollama_port = ollama_port,
        );
        let got = spawn_confined(
            "/usr/bin/python3",
            &["-c", &probe],
            &imsg_rules,
            imsg_unix,
            imsg_ip,
        )
        .await;
        assert!(got.contains("allowed ok"), "{got}");
        assert!(got.contains("ollama refused"), "{got}");
        assert!(got.contains("unspec refused"), "{got}");

        // The MCP proxy reaches an HTTP endpoint configured in mcp.json,
        // and no other loopback port (e.g. local Ollama).
        std::fs::write(
            d.join("mcp.json"),
            serde_json::json!({
                "servers": {
                    "local-http": {
                        "transport": "http",
                        "url": format!("http://127.0.0.1:{allowed_port}/mcp")
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        let mcp_got = spawn_confined(
            "/usr/bin/python3",
            &["-c", &probe],
            &mcp_proxy_rules(&d, python),
            mcp_proxy_sockets(&d, &refresh),
            mcp_proxy_ip_policy(&d),
        )
        .await;
        assert!(mcp_got.contains("allowed ok"), "{mcp_got}");
        assert!(mcp_got.contains("ollama refused"), "{mcp_got}");
        assert!(mcp_got.contains("unspec refused"), "{mcp_got}");
    }

    #[test]
    fn hostile_corpus_mcp_proxy_connect_lines_match() {
        const CORPUS: &str = include_str!("../../../../tests/hostile/corpus.jsonl");
        let mut saw_refused = 0usize;
        let mut saw_allowed = 0usize;
        for (idx, line) in CORPUS.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: serde_json::Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("corpus line {}: {e}", idx + 1));
            let Some(spec) = entry.get("mcp_proxy_connect") else {
                continue;
            };
            let id = entry["id"].as_str().unwrap();
            let expect = entry["expect"].as_str().unwrap();
            let tmp = data_dir();
            let d = tmp.path().canonicalize().unwrap();
            let mut servers = serde_json::Map::new();
            for (i, url) in spec["configured_urls"]
                .as_array()
                .unwrap()
                .iter()
                .enumerate()
            {
                servers.insert(
                    format!("s{i}"),
                    serde_json::json!({
                        "transport": "http",
                        "url": url.as_str().unwrap()
                    }),
                );
            }
            std::fs::write(
                d.join("mcp.json"),
                serde_json::json!({"servers": servers}).to_string(),
            )
            .unwrap();
            let policy = mcp_proxy_ip_policy(&d);
            let target: SocketAddr = spec["target"].as_str().unwrap().parse().unwrap();
            let got = if wirken_sandbox::confine::ip_target_allowed(&policy, target) {
                "allowed"
            } else {
                "refused"
            };
            assert_eq!(got, expect, "corpus id={id}: target={target}");
            if got == "refused" {
                saw_refused += 1;
            } else {
                saw_allowed += 1;
            }
        }
        assert!(saw_refused > 0, "expected refused mcp_proxy_connect lines");
        assert!(
            saw_allowed > 0,
            "expected allowed mcp_proxy_connect control"
        );
    }
}
