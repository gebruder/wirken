//! Stdio JSON-RPC transport to a single MCP server subprocess.
//!
//! Moved here from `crates/agent/src/mcp/transport.rs` as part of the
//! out-of-process MCP proxy split. Logic is unchanged — the only edit
//! is the error type (ProxyError instead of AgentError).

use std::collections::HashMap;
use std::pin::Pin;

use futures_util::StreamExt;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};

use crate::container::{ContainerHandle, ContainerPlan, ServerRoute};

use crate::error::ProxyError;

/// JSON-RPC 2.0 request.
#[derive(Debug, serde::Serialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: &'static str,
    pub id: Option<u64>,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

/// JSON-RPC 2.0 response.
#[derive(Debug, serde::Deserialize)]
pub struct JsonRpcResponse {
    #[allow(dead_code)]
    pub jsonrpc: String,
    pub id: Option<serde_json::Value>,
    pub result: Option<serde_json::Value>,
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, serde::Deserialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
}

/// What a stdio MCP server with its sandbox off inherits beyond the
/// minimal host-child set (`wirken_sandbox::child_env::BASE`), which
/// every host-side child starts from. Anything outside the two lists
/// is dropped before the child starts.
///
/// These are the extra variables real-world MCP servers (npx-based,
/// python/uvx-based, native binaries) read for locale, time zone and
/// their config and cache directories. Notably **excluded**:
///
/// - `WIRKEN_VAULT_PASSPHRASE`, and every other `WIRKEN_*` variable
///   the proxy was started with. The proxy itself has not held the
///   passphrase since 2.0.0; a child that inherited one from an
///   operator's shell could open `~/.wirken/vault.db` at the same UID.
/// - `SSH_*`, `AWS_*`, `GOOGLE_*`, `AZURE_*`, etc.: cloud and SSH
///   credentials the operator may have in their shell.
/// - `DISPLAY`, `XAUTHORITY`: X11 authority handles.
/// - Any other operator-environment leak.
///
/// Per-MCP `env` from `mcp.json` (including `vault:`-resolved
/// secrets) is applied AFTER both lists, so the operator can override
/// any of these per-server if they need to.
const SAFE_ENV_PASSTHROUGH: &[&str] = &[
    "LC_CTYPE",
    "LC_MESSAGES",
    "LC_TIME",
    "LC_NUMERIC",
    "TZ",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
];

/// Build the env map a spawned MCP child should see. Pure function so
/// the env-isolation property can be tested without spawning a real
/// child.
///
/// `parent_env` is any iterator of `(name, value)` pairs representing
/// the host process's environment (typically `std::env::vars()`).
/// `mcp_env` is the per-server env from `mcp.json` (already
/// `vault:`-resolved by the caller).
///
/// Output: only allowlisted vars from `parent_env`, then `mcp_env`
/// (which can override). Anything in `parent_env` not on the
/// allowlist is dropped — including secrets that have no business
/// reaching an external MCP process.
pub(crate) fn build_spawn_env(
    parent_env: impl IntoIterator<Item = (String, String)>,
    mcp_env: &HashMap<String, String>,
) -> HashMap<String, String> {
    use wirken_sandbox::child_env;
    let parent: Vec<(std::ffi::OsString, std::ffi::OsString)> = parent_env
        .into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .collect();
    let mut out = HashMap::new();
    for (k, v) in child_env::inherit_from(child_env::BASE, parent.iter().cloned())
        .into_iter()
        .chain(child_env::inherit_from(SAFE_ENV_PASSTHROUGH, parent))
    {
        out.insert(k, v.to_string_lossy().into_owned());
    }
    for (k, v) in mcp_env {
        out.insert(k.clone(), v.clone());
    }
    out
}

/// Stdio transport: JSON-RPC over the server's stdin and stdout, whether
/// the server is a host child or runs in a container.
pub struct StdioTransport {
    process: StdioProcess,
    stdin: Pin<Box<dyn AsyncWrite + Send>>,
    reader: Pin<Box<dyn AsyncBufRead + Send>>,
    next_id: u64,
}

/// The confinement an MCP server run with the sandbox off gets on the
/// host: Landlock and the network-socket filter, built, the scratch
/// directory it may write, and what to name when it is refused a path.
pub struct Floor {
    #[cfg(target_os = "linux")]
    prepared: wirken_sandbox::confine::Prepared,
    #[cfg(target_os = "linux")]
    scratch: std::path::PathBuf,
    /// Set by [`Self::watch`].
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    watch: Option<DenialWatch>,
}

/// What a floored server's stderr is read for: a refusal naming a path
/// under `home` that nothing granted it, logged with that path once.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct DenialWatch {
    label: String,
    home: std::path::PathBuf,
    granted: Vec<std::path::PathBuf>,
}

impl Floor {
    /// The floor: read and execute the system's directories and `tree`,
    /// the server's install, read and write `scratch`, each of `grants`
    /// read-only or read and write as its flag says, no network socket.
    /// Refused on a kernel without the Landlock ABI it needs, and
    /// anywhere Landlock is not.
    pub fn new(
        tree: Option<std::path::PathBuf>,
        scratch: std::path::PathBuf,
        grants: &[(std::path::PathBuf, bool)],
    ) -> Result<(Self, String), String> {
        #[cfg(target_os = "linux")]
        {
            std::fs::create_dir_all(&scratch).map_err(|e| format!("{}: {e}", scratch.display()))?;
            let mut read_exec = wirken_sandbox::confine::system();
            let mut words = format!(
                "landlock-abi-{}, no network sockets",
                wirken_sandbox::confine::abi()
            );
            if let Some(tree) = tree {
                words.push_str(&format!(", install {}", tree.display()));
                read_exec.push(tree);
            }
            let mut read_write = vec![scratch.clone(), std::path::PathBuf::from("/dev/null")];
            for (path, writable) in grants {
                if *writable {
                    read_write.push(path.clone());
                    words.push_str(&format!(", read-write {}", path.display()));
                } else {
                    read_exec.push(path.clone());
                    words.push_str(&format!(", read {}", path.display()));
                }
            }
            let rules = wirken_sandbox::confine::Rules {
                read_exec,
                read_write,
                network: wirken_sandbox::confine::Network::None,
            };
            let prepared = wirken_sandbox::confine::Prepared::new(&rules, None, false, None)?;
            Ok((
                Self {
                    prepared,
                    scratch,
                    watch: None,
                },
                words,
            ))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (tree, scratch, grants);
            Err("Landlock is a Linux interface".into())
        }
    }

    /// Read the server's stderr for refusals of paths under `home` that
    /// none of `granted` holds, and log each once under `label` with
    /// how to grant it.
    pub fn watch(
        mut self,
        label: String,
        home: std::path::PathBuf,
        granted: Vec<std::path::PathBuf>,
    ) -> Self {
        self.watch = Some(DenialWatch {
            label,
            home,
            granted,
        });
        self
    }
}

/// The absolute paths a line of stderr says were refused: in a line
/// that says "permission denied", "EACCES" or "operation not
/// permitted", each word that starts with `/`, less the quotes and the
/// punctuation around it. What `cat`, Node and Python print on a
/// refused open all read this way.
pub fn refused_paths(line: &str) -> Vec<std::path::PathBuf> {
    let lower = line.to_ascii_lowercase();
    if !["permission denied", "eacces", "operation not permitted"]
        .iter()
        .any(|w| lower.contains(w))
    {
        return Vec::new();
    }
    line.split_whitespace()
        .map(|w| {
            w.trim_matches(|c: char| {
                matches!(
                    c,
                    '\'' | '"' | '`' | ',' | ':' | ';' | '(' | ')' | '[' | ']'
                )
            })
        })
        .filter(|w| w.starts_with('/'))
        .map(std::path::PathBuf::from)
        .collect()
}

/// Read `stderr` into `tail`, and log each refused path `watch` names,
/// once.
#[cfg(target_os = "linux")]
fn read_floored_stderr(
    stderr: tokio::process::ChildStderr,
    tail: crate::container::StderrTail,
    watch: Option<DenialWatch>,
) {
    tokio::spawn(async move {
        let mut lines = BufReader::new(stderr).lines();
        let mut named = std::collections::HashSet::new();
        while let Ok(Some(line)) = lines.next_line().await {
            tail.push(line.as_bytes());
            tail.push(b"\n");
            let Some(watch) = &watch else { continue };
            for path in refused_paths(&line) {
                if path.starts_with(&watch.home)
                    && !watch.granted.iter().any(|g| path.starts_with(g))
                    && named.insert(path.clone())
                {
                    tracing::warn!(
                        "MCP server {} was refused {}: its floor does not grant it. To grant \
                         it, add it to the entry's \"sandbox\": {{\"off\": true, \"paths\": \
                         [...]}} and sign the entry again",
                        watch.label,
                        path.display()
                    );
                }
            }
        }
    });
}

/// What the stdio stream is attached to.
enum StdioProcess {
    /// A host child, and for a floored one what it wrote to stderr.
    Host(Child, Option<crate::container::StderrTail>),
    Container(Box<ContainerHandle>),
}

impl StdioTransport {
    /// Spawn a child process with the given command, args, and environment.
    pub async fn spawn(
        command: &str,
        args: &[String],
        env: &HashMap<String, String>,
    ) -> Result<Self, ProxyError> {
        Self::spawn_floored(command, args, env, None).await
    }

    /// [`Self::spawn`], the child confined before it execs by `floor`
    /// when one is given.
    pub async fn spawn_floored(
        command: &str,
        args: &[String],
        env: &HashMap<String, String>,
        floor: Option<Floor>,
    ) -> Result<Self, ProxyError> {
        let mut cmd = Command::new(command);
        cmd.args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(if floor.is_some() {
                std::process::Stdio::piped()
            } else {
                std::process::Stdio::null()
            });

        // Strip inherited env, then re-add only the allowlisted
        // shell variables and the per-MCP env. See
        // `SAFE_ENV_PASSTHROUGH` for what this drops and why
        // (most importantly, `WIRKEN_VAULT_PASSPHRASE`).
        cmd.env_clear();
        let spawn_env = build_spawn_env(std::env::vars(), env);
        cmd.envs(spawn_env);
        #[cfg(target_os = "linux")]
        let mut watch = None;
        #[cfg(target_os = "linux")]
        if let Some(floor) = floor {
            watch = Some(floor.watch);
            cmd.env("HOME", &floor.scratch);
            cmd.env("TMPDIR", &floor.scratch);
            cmd.current_dir(&floor.scratch);
            let prepared = std::sync::Arc::new(floor.prepared);
            // SAFETY: Prepared::apply makes system calls only and is
            // written for the window between fork and exec.
            unsafe {
                cmd.pre_exec(move || prepared.apply());
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = floor;

        let mut child = cmd
            .spawn()
            .map_err(|e| ProxyError::Mcp(format!("spawn '{command}': {e}")))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| ProxyError::Mcp("no stdin on child".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ProxyError::Mcp("no stdout on child".into()))?;
        #[cfg(target_os = "linux")]
        let tail = match (child.stderr.take(), watch) {
            (Some(stderr), Some(watch)) => {
                let kept = crate::container::StderrTail::default();
                read_floored_stderr(stderr, kept.clone(), watch);
                Some(kept)
            }
            _ => None,
        };
        #[cfg(not(target_os = "linux"))]
        let tail = None;

        Ok(Self {
            process: StdioProcess::Host(child, tail),
            stdin: Box::pin(stdin),
            reader: Box::pin(BufReader::new(stdout)),
            next_id: 1,
        })
    }

    /// Start `plan`'s container and attach to its stdin and stdout.
    ///
    /// The attach comes before the start, so nothing the server writes
    /// first is lost. Any failure after the container exists removes it.
    /// `secrets` holds the resolved `vault:` values: those the plan
    /// delivers as files are written before the container is created,
    /// the rest go into its environment. `route` is the server's way
    /// out when its plan lists egress hosts; the container owns it from
    /// here, and every failure tears it down.
    pub async fn spawn_container(
        docker: &bollard::Docker,
        plan: &ContainerPlan,
        secrets: &HashMap<String, String>,
        route: Option<ServerRoute>,
    ) -> Result<Self, ProxyError> {
        use bollard::container::LogOutput;
        use bollard::query_parameters::{AttachContainerOptions, CreateContainerOptions};

        let mut handle = ContainerHandle::new(
            docker.clone(),
            String::new(),
            plan.secrets_dir.clone(),
            route,
        );
        let prepared = (|| {
            if let Some(dir) = &plan.scratch_dir {
                create_private_dir(dir)
                    .map_err(|e| format!("create scratch dir {}: {e}", dir.display()))?;
            }
            if let Some(dir) = &plan.secrets_dir {
                crate::container::write_secret_files(dir, &plan.secret_file_names, secrets)
                    .map_err(|e| format!("write secret files for '{}': {e}", plan.server))?;
            }
            Ok::<(), String>(())
        })();
        if let Err(e) = prepared {
            handle.remove().await;
            return Err(ProxyError::Mcp(e));
        }

        let name = format!("wirken-mcp-{}", random_suffix());
        let created = docker
            .create_container(
                Some(CreateContainerOptions {
                    name: Some(name),
                    platform: String::new(),
                }),
                plan.create_body(secrets, handle.route.as_ref()),
            )
            .await;
        match created {
            Ok(created) => handle.id = created.id,
            Err(e) => {
                handle.remove().await;
                return Err(ProxyError::Mcp(format!(
                    "create container for '{}': {e}",
                    plan.server
                )));
            }
        }

        let attached = match docker
            .attach_container(
                &handle.id,
                Some(AttachContainerOptions {
                    stream: true,
                    stdin: true,
                    stdout: true,
                    stderr: true,
                    ..Default::default()
                }),
            )
            .await
        {
            Ok(a) => a,
            Err(e) => {
                handle.remove().await;
                return Err(ProxyError::Mcp(format!("attach to '{}': {e}", plan.server)));
            }
        };
        if let Err(e) = docker.start_container(&handle.id, None).await {
            handle.remove().await;
            return Err(ProxyError::Mcp(format!(
                "start container for '{}': {e}",
                plan.server
            )));
        }

        // Only stdout carries JSON-RPC. Stderr is kept as a tail for
        // the operator log, since the daemon keeps no log of this
        // container. One task reads the attach for the container's
        // whole life, so a server writing to stderr never waits on a
        // request being in flight.
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let tail = handle.stderr.clone();
        let mut output = attached.output;
        handle.reader = Some(tokio::spawn(async move {
            while let Some(item) = output.next().await {
                let forwarded = match item {
                    Ok(LogOutput::StdOut { message }) | Ok(LogOutput::Console { message }) => {
                        tx.send(Ok(message)).await
                    }
                    Ok(LogOutput::StdErr { message }) => {
                        tail.push(&message);
                        Ok(())
                    }
                    Ok(_) => Ok(()),
                    Err(e) => tx.send(Err(std::io::Error::other(e))).await,
                };
                if forwarded.is_err() {
                    break;
                }
            }
        }));
        let stdout = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        Ok(Self {
            process: StdioProcess::Container(Box::new(handle)),
            stdin: attached.input,
            reader: Box::pin(tokio_util::io::StreamReader::new(Box::pin(stdout))),
            next_id: 1,
        })
    }

    /// Send a JSON-RPC request and read the response.
    pub async fn request(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> Result<JsonRpcResponse, ProxyError> {
        let id = self.next_id;
        self.next_id += 1;

        let request = JsonRpcRequest {
            jsonrpc: "2.0",
            id: Some(id),
            method: method.to_string(),
            params,
        };

        let payload =
            serde_json::to_string(&request).map_err(|e| ProxyError::Mcp(e.to_string()))?;

        self.stdin
            .write_all(payload.as_bytes())
            .await
            .map_err(|e| ProxyError::Mcp(format!("write to MCP server: {e}")))?;
        self.stdin
            .write_all(b"\n")
            .await
            .map_err(|e| ProxyError::Mcp(format!("write newline: {e}")))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| ProxyError::Mcp(format!("flush stdin: {e}")))?;

        let timeout = std::time::Duration::from_secs(30);
        let response = tokio::time::timeout(timeout, self.read_response(id)).await;

        match response {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(ProxyError::Mcp(format!(
                "MCP server timed out after {}s",
                timeout.as_secs()
            ))),
        }
    }

    /// Send a notification (no id, no response expected).
    pub async fn notify(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> Result<(), ProxyError> {
        let request = JsonRpcRequest {
            jsonrpc: "2.0",
            id: None,
            method: method.to_string(),
            params,
        };

        let payload =
            serde_json::to_string(&request).map_err(|e| ProxyError::Mcp(e.to_string()))?;

        self.stdin
            .write_all(payload.as_bytes())
            .await
            .map_err(|e| ProxyError::Mcp(format!("write notification: {e}")))?;
        self.stdin
            .write_all(b"\n")
            .await
            .map_err(|e| ProxyError::Mcp(format!("write newline: {e}")))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| ProxyError::Mcp(format!("flush: {e}")))?;

        Ok(())
    }

    async fn read_response(&mut self, expected_id: u64) -> Result<JsonRpcResponse, ProxyError> {
        loop {
            let mut line = String::new();
            let n = self
                .reader
                .read_line(&mut line)
                .await
                .map_err(|e| ProxyError::Mcp(format!("read from MCP server: {e}")))?;

            if n == 0 {
                return Err(ProxyError::Mcp("MCP server closed stdout".into()));
            }

            let line = line.trim();
            if line.is_empty() {
                continue;
            }

            let response: JsonRpcResponse = match serde_json::from_str(line) {
                Ok(r) => r,
                Err(_) => continue,
            };

            if let Some(ref id) = response.id {
                let matches = match id {
                    serde_json::Value::Number(n) => n.as_u64() == Some(expected_id),
                    _ => false,
                };
                if matches {
                    return Ok(response);
                }
            }
        }
    }

    /// The last lines a contained or floored server wrote to stderr;
    /// `None` for another host child, whose stderr is not kept.
    pub async fn stderr_tail(&mut self) -> Option<String> {
        match &mut self.process {
            StdioProcess::Host(_, tail) => tail.as_ref().and_then(|t| t.read()),
            StdioProcess::Container(handle) => handle.stderr_tail().await,
        }
    }

    /// The container's id, for a contained server.
    pub fn container_id(&self) -> Option<&str> {
        match &self.process {
            StdioProcess::Host(..) => None,
            StdioProcess::Container(handle) => Some(&handle.id),
        }
    }

    /// Kill the host child, or stop and remove the container and say
    /// how it exited.
    pub async fn shutdown(&mut self) -> Option<ContainerExit> {
        match &mut self.process {
            StdioProcess::Host(child, _) => {
                let _ = child.kill().await;
                None
            }
            StdioProcess::Container(handle) => {
                let exit_code = handle.stop_and_remove().await;
                Some(ContainerExit {
                    container_id: handle.id.clone(),
                    exit_code,
                })
            }
        }
    }
}

/// How a contained server's container ended when the proxy stopped it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerExit {
    pub container_id: String,
    /// The runtime's recorded exit code, when it gave one.
    pub exit_code: Option<i64>,
}

/// Create `dir` and its parents, the last one readable only by its owner.
fn create_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Twelve random hex characters for a container name.
pub(crate) fn random_suffix() -> String {
    use rand::Rng;
    let mut bytes = [0u8; 6];
    rand::rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// HTTP transport
// ---------------------------------------------------------------------------

/// HTTP JSON-RPC transport, the Streamable HTTP transport of MCP. Sends
/// each message as a POST to a remote URL and reads the JSON-RPC
/// response from the body, as one JSON object or from an event stream.
/// Auth headers come from a pluggable [`crate::auth::AuthProvider`]
/// so OAuth refresh and bearer-token resolution stay outside the
/// transport itself.
///
/// Every POST accepts both reply forms. The session id and protocol
/// version a server answers `initialize` with are sent on each later
/// POST; a server that gives no session id gets none.
pub struct HttpTransport {
    client: reqwest::Client,
    url: String,
    auth: Box<dyn crate::auth::AuthProvider>,
    next_id: u64,
    /// `Mcp-Session-Id` from the `initialize` response, when the
    /// server set one.
    session: Option<reqwest::header::HeaderValue>,
    /// `protocolVersion` from the `initialize` result.
    protocol_version: Option<reqwest::header::HeaderValue>,
}

/// What a client accepts on a POST: both reply forms, as every revision
/// of the transport requires.
const ACCEPT_BOTH: &str = "application/json, text/event-stream";
const SESSION_HEADER: &str = "mcp-session-id";
const PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";
/// The largest event a reply stream may carry. A stream is read one
/// event at a time; a larger event fails the call.
const MAX_STREAM_EVENT: usize = 16 * 1024 * 1024;

impl HttpTransport {
    /// Construct an HTTP transport for `url` with the given auth
    /// provider. The reqwest client is configured with HTTPS-only
    /// for non-localhost URLs and a 30s request timeout.
    pub fn new(url: String, auth: Box<dyn crate::auth::AuthProvider>) -> Result<Self, ProxyError> {
        let is_localhost = plain_http_to_loopback(&url);
        if !url.starts_with("https://") && !is_localhost {
            return Err(ProxyError::Mcp(format!(
                "MCP HTTP endpoint must use HTTPS (got {url}); only localhost may use http://"
            )));
        }
        // No redirect is followed. The signed entry names this URL,
        // and a redirect would send the call's body to an origin the
        // entry does not name.
        let client = reqwest::Client::builder()
            .https_only(!is_localhost)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| ProxyError::Mcp(format!("HTTP client: {e}")))?;
        Ok(Self {
            client,
            url,
            auth,
            next_id: 1,
            session: None,
            protocol_version: None,
        })
    }

    /// A POST of `payload` with the headers every message carries.
    fn post(&self, payload: &JsonRpcRequest) -> reqwest::RequestBuilder {
        let mut req = self
            .client
            .post(&self.url)
            .json(payload)
            .header(reqwest::header::ACCEPT, ACCEPT_BOTH);
        if let Some(session) = &self.session {
            req = req.header(SESSION_HEADER, session.clone());
        }
        if let Some(version) = &self.protocol_version {
            req = req.header(PROTOCOL_VERSION_HEADER, version.clone());
        }
        req
    }

    /// Send a JSON-RPC request and parse the response.
    pub async fn request(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> Result<JsonRpcResponse, ProxyError> {
        self.request_as(method, params, None).await
    }

    /// [`Self::request`], with `bearer` as the request's credential in
    /// place of what the entry's auth gives, when it is set: a token
    /// exchanged for the caller of this one call.
    pub async fn request_as(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
        bearer: Option<&crate::wire::ExchangedToken>,
    ) -> Result<JsonRpcResponse, ProxyError> {
        let id = self.next_id;
        self.next_id += 1;

        // A new `initialize` starts a new session: it carries neither
        // the old session id nor the old version.
        let initialize = method == "initialize";
        if initialize {
            self.session = None;
            self.protocol_version = None;
        }

        let payload = JsonRpcRequest {
            jsonrpc: "2.0",
            id: Some(id),
            method: method.to_string(),
            params,
        };

        let mut req = self.post(&payload);
        let header = match bearer {
            Some(token) => {
                let mut value =
                    reqwest::header::HeaderValue::from_str(&format!("Bearer {}", token.expose()))
                        .map_err(|_| {
                        ProxyError::Mcp(format!(
                            "MCP HTTP {method}: the exchanged token is not a header value"
                        ))
                    })?;
                value.set_sensitive(true);
                Some(value)
            }
            None => self.auth.authorization_header().await?,
        };
        if let Some(header) = header {
            req = req.header(reqwest::header::AUTHORIZATION, header);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| ProxyError::Mcp(format!("MCP HTTP {method}: {e}")))?;

        let status = resp.status();
        if let Some(redirected) = redirect_refusal(method, status, resp.headers()) {
            return Err(redirected);
        }
        if bearer.is_some() && credential_refused(status, resp.headers()) {
            // The caller's token, not the vault's: there is nothing in
            // the vault to fetch again.
            let body = resp.text().await.unwrap_or_default();
            return Err(ProxyError::Mcp(format!(
                "MCP HTTP {method} returned {status} for the token exchanged for the caller: \
                 {body}"
            )));
        }
        if credential_refused(status, resp.headers()) {
            let body = resp.text().await.unwrap_or_default();
            let after = match self.auth.refused().await {
                Ok(true) => {
                    "; the next request carries the credential's current value from the vault"
                        .to_string()
                }
                Ok(false) => String::new(),
                Err(e) => format!("; fetching the credential's current value failed: {e}"),
            };
            return Err(ProxyError::Mcp(format!(
                "MCP HTTP {method} returned {status}: {body}{after}"
            )));
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ProxyError::Mcp(format!(
                "MCP HTTP {method} returned {status}: {body}"
            )));
        }

        let session = resp.headers().get(SESSION_HEADER).cloned();
        let stream = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.trim_start()
                    .to_ascii_lowercase()
                    .starts_with("text/event-stream")
            });
        let parsed: JsonRpcResponse = if stream {
            response_from_stream(method, id, resp).await?
        } else {
            resp.json()
                .await
                .map_err(|e| ProxyError::Mcp(format!("MCP HTTP {method} body parse: {e}")))?
        };
        if initialize && parsed.error.is_none() {
            self.session = session;
            self.protocol_version = parsed
                .result
                .as_ref()
                .and_then(|r| r.get("protocolVersion"))
                .and_then(|v| v.as_str())
                .and_then(|v| reqwest::header::HeaderValue::from_str(v).ok());
        }
        Ok(parsed)
    }

    /// Send a notification. HTTP MCP servers may or may not honor
    /// notifications; we POST and ignore the response body.
    pub async fn notify(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> Result<(), ProxyError> {
        let payload = JsonRpcRequest {
            jsonrpc: "2.0",
            id: None,
            method: method.to_string(),
            params,
        };
        let mut req = self.post(&payload);
        if let Some(header) = self.auth.authorization_header().await? {
            req = req.header(reqwest::header::AUTHORIZATION, header);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| ProxyError::Mcp(format!("MCP HTTP notify {method}: {e}")))?;
        match redirect_refusal(method, resp.status(), resp.headers()) {
            Some(redirected) => Err(redirected),
            None => Ok(()),
        }
    }

    /// HTTP transports have no persistent connection; shutdown is a no-op.
    pub async fn shutdown(&mut self) -> Option<ContainerExit> {
        None
    }
}

/// The response to request `id` from a reply sent as an event stream.
/// Events before it, a priming event with no data, or a notification or
/// request the server sends first, are passed over.
async fn response_from_stream(
    method: &str,
    id: u64,
    mut resp: reqwest::Response,
) -> Result<JsonRpcResponse, ProxyError> {
    let mut events = EventStream::default();
    loop {
        let chunk = resp
            .chunk()
            .await
            .map_err(|e| ProxyError::Mcp(format!("MCP HTTP {method} event stream: {e}")))?;
        let ended = chunk.is_none();
        let data = match chunk {
            Some(bytes) => events.feed(&bytes),
            None => events.finish(),
        }
        .map_err(|e| ProxyError::Mcp(format!("MCP HTTP {method} event stream: {e}")))?;
        for event in data {
            if let Some(found) = response_in(&event, id) {
                return serde_json::from_value(found)
                    .map_err(|e| ProxyError::Mcp(format!("MCP HTTP {method} event stream: {e}")));
            }
        }
        if ended {
            return Err(ProxyError::Mcp(format!(
                "MCP HTTP {method}: the event stream ended without the response"
            )));
        }
    }
}

/// The JSON-RPC response to `id` in one event's data: the message
/// itself, or the member of a batch that answers it.
fn response_in(data: &str, id: u64) -> Option<serde_json::Value> {
    let message: serde_json::Value = serde_json::from_str(data).ok()?;
    let answers = |m: &serde_json::Value| {
        let same = match m.get("id") {
            Some(serde_json::Value::Number(n)) => n.as_u64() == Some(id),
            Some(serde_json::Value::String(s)) => s == &id.to_string(),
            _ => false,
        };
        same && m.get("method").is_none() && (m.get("result").is_some() || m.get("error").is_some())
    };
    match message {
        serde_json::Value::Array(batch) => batch.into_iter().find(answers),
        m if answers(&m) => Some(m),
        _ => None,
    }
}

/// A server-sent event stream read as it arrives: the data of each
/// event, its other fields and comments dropped. Lines end at CRLF, LF
/// or CR.
#[derive(Default)]
struct EventStream {
    line: Vec<u8>,
    data: String,
    /// The last byte fed was a CR, so an LF next ends nothing.
    after_cr: bool,
}

impl EventStream {
    /// Feed bytes; the data of each event they complete.
    fn feed(&mut self, bytes: &[u8]) -> Result<Vec<String>, String> {
        let mut done = Vec::new();
        for &b in bytes {
            let after_cr = std::mem::replace(&mut self.after_cr, b == b'\r');
            if b == b'\n' && after_cr {
                continue;
            }
            if b == b'\n' || b == b'\r' {
                let line = std::mem::take(&mut self.line);
                self.take_line(&line, &mut done)?;
            } else {
                self.line.push(b);
                if self.line.len() > MAX_STREAM_EVENT {
                    return Err("an event is larger than the proxy reads".into());
                }
            }
        }
        Ok(done)
    }

    /// The end of the stream: an event it cut off is taken as ended.
    fn finish(&mut self) -> Result<Vec<String>, String> {
        let mut done = Vec::new();
        let line = std::mem::take(&mut self.line);
        if !line.is_empty() {
            self.take_line(&line, &mut done)?;
        }
        self.take_line(b"", &mut done)?;
        Ok(done)
    }

    fn take_line(&mut self, line: &[u8], done: &mut Vec<String>) -> Result<(), String> {
        if line.is_empty() {
            let data = std::mem::take(&mut self.data);
            if let Some(data) = data.strip_suffix('\n') {
                done.push(data.to_string());
            }
            return Ok(());
        }
        let line = String::from_utf8_lossy(line);
        let (field, value) = match line.split_once(':') {
            Some(("", _)) => return Ok(()),
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line.as_ref(), ""),
        };
        if field == "data" {
            if self.data.len() + value.len() > MAX_STREAM_EVENT {
                return Err("an event is larger than the proxy reads".into());
            }
            self.data.push_str(value);
            self.data.push('\n');
        }
        Ok(())
    }
}

/// The error for a response that is a redirect. It names the target,
/// without its query or any credentials in it, so the operator can
/// put the server's real URL in the entry and sign that.
fn redirect_refusal(
    method: &str,
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
) -> Option<ProxyError> {
    if !status.is_redirection() {
        return None;
    }
    let target = headers
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(|location| match reqwest::Url::parse(location) {
            Ok(mut url) => {
                url.set_query(None);
                url.set_fragment(None);
                let _ = url.set_username("");
                let _ = url.set_password(None);
                url.to_string()
            }
            // A relative target: its path, without the query.
            Err(_) => location
                .split(['?', '#'])
                .next()
                .unwrap_or_default()
                .to_string(),
        })
        .unwrap_or_else(|| "no location".to_string());
    Some(ProxyError::Mcp(format!(
        "MCP HTTP {method} returned {status}, a redirect to {target}. The proxy follows no \
         redirect: the call goes only to the URL the entry names. If {target} is the \
         server's URL, set it in mcp.json and sign the entry again"
    )))
}

/// Whether a response says the server refused the request's
/// credential: a 401, or any status whose `WWW-Authenticate` challenge
/// carries `error="invalid_token"` (RFC 6750 section 3.1).
fn credential_refused(status: reqwest::StatusCode, headers: &reqwest::header::HeaderMap) -> bool {
    status == reqwest::StatusCode::UNAUTHORIZED
        || headers
            .get_all(reqwest::header::WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.to_ascii_lowercase().contains("invalid_token"))
}

// ---------------------------------------------------------------------------
// Unified Transport enum
// ---------------------------------------------------------------------------

/// Either of the two MCP transport flavors. The proxy holds one of
/// these per server and dispatches `request` / `notify` / `shutdown`
/// to the right variant. An enum (rather than `Box<dyn Transport>`)
/// avoids needing async-trait on the transport itself.
///
/// `StdioTransport` is heap-boxed to keep the enum size balanced
/// between variants — `StdioTransport` carries a `Child` and
/// `BufReader<ChildStdout>` which together are several hundred
/// bytes, while `HttpTransport` is much smaller.
pub enum Transport {
    Stdio(Box<StdioTransport>),
    Http(HttpTransport),
}

impl Transport {
    pub async fn request(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> Result<JsonRpcResponse, ProxyError> {
        self.request_as(method, params, None).await
    }

    /// [`Self::request`] for a call made with a token exchanged for
    /// its caller. An HTTP server gets it as the bearer. A stdio
    /// server never sees it: its injected route sets it.
    pub async fn request_as(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
        bearer: Option<&crate::wire::ExchangedToken>,
    ) -> Result<JsonRpcResponse, ProxyError> {
        match self {
            Transport::Stdio(t) => t.request(method, params).await,
            Transport::Http(t) => t.request_as(method, params, bearer).await,
        }
    }

    pub async fn notify(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> Result<(), ProxyError> {
        match self {
            Transport::Stdio(t) => t.notify(method, params).await,
            Transport::Http(t) => t.notify(method, params).await,
        }
    }

    /// The last lines a contained server wrote to stderr.
    pub async fn stderr_tail(&mut self) -> Option<String> {
        match self {
            Transport::Stdio(t) => t.stderr_tail().await,
            Transport::Http(_) => None,
        }
    }

    pub async fn shutdown(&mut self) -> Option<ContainerExit> {
        match self {
            Transport::Stdio(t) => t.shutdown().await,
            Transport::Http(t) => t.shutdown().await,
        }
    }

    /// OAuth context for typed error reporting on the tool-call path.
    /// Stdio transports always return `None` (no auth provider).
    /// HTTP transports delegate to the underlying
    /// [`crate::auth::AuthProvider::oauth_context`]; `OAuth2Auth`
    /// returns `Some((credential, provider))`, other auth providers
    /// return `None`.
    pub fn oauth_context(&self) -> Option<(String, String)> {
        match self {
            Transport::Stdio(_) => None,
            Transport::Http(t) => t.auth.oauth_context(),
        }
    }
}

#[cfg(test)]
mod env_isolation_tests {
    use super::{SAFE_ENV_PASSTHROUGH, build_spawn_env};
    use std::collections::HashMap;

    fn parent(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn vault_passphrase_is_dropped() {
        // The headline property: a compromised MCP child must not be
        // able to read the vault passphrase from its inherited env.
        let p = parent(&[
            ("WIRKEN_VAULT_PASSPHRASE", "supersecret"),
            ("PATH", "/usr/bin:/bin"),
        ]);
        let out = build_spawn_env(p, &HashMap::new());
        assert!(!out.contains_key("WIRKEN_VAULT_PASSPHRASE"));
        assert_eq!(out.get("PATH"), Some(&"/usr/bin:/bin".to_string()));
    }

    #[test]
    fn ssh_aws_cloud_creds_are_dropped() {
        // The operator's shell may carry SSH agent sockets, AWS
        // session tokens, GCP / Azure credentials. None of those
        // belong in an external MCP server's environ.
        let p = parent(&[
            ("SSH_AUTH_SOCK", "/tmp/ssh-XXX/agent.123"),
            ("AWS_SESSION_TOKEN", "AQoDYXdzEJr"),
            ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            ("GOOGLE_APPLICATION_CREDENTIALS", "/home/me/.gcp/key.json"),
            ("AZURE_CLIENT_SECRET", "secret"),
            ("PATH", "/usr/bin"),
        ]);
        let out = build_spawn_env(p, &HashMap::new());
        for k in [
            "SSH_AUTH_SOCK",
            "AWS_SESSION_TOKEN",
            "AWS_ACCESS_KEY_ID",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "AZURE_CLIENT_SECRET",
        ] {
            assert!(!out.contains_key(k), "{k} must be dropped");
        }
        assert!(out.contains_key("PATH"));
    }

    #[test]
    fn x11_handles_are_dropped() {
        let p = parent(&[("DISPLAY", ":0"), ("XAUTHORITY", "/home/me/.Xauthority")]);
        let out = build_spawn_env(p, &HashMap::new());
        assert!(!out.contains_key("DISPLAY"));
        assert!(!out.contains_key("XAUTHORITY"));
    }

    #[test]
    fn allowlisted_shell_vars_pass_through() {
        // npx, python, uvx need PATH and HOME to find their
        // interpreter and config dirs; locale + tz keep date /
        // string handling sane. The two lists are exhaustive.
        let names: Vec<&str> = wirken_sandbox::child_env::BASE
            .iter()
            .chain(SAFE_ENV_PASSTHROUGH)
            .copied()
            .collect();
        let inputs: Vec<(String, String)> = names
            .iter()
            .map(|name| ((*name).to_string(), format!("val-{name}")))
            .collect();
        let out = build_spawn_env(inputs, &HashMap::new());
        for name in &names {
            assert_eq!(
                out.get(*name),
                Some(&format!("val-{name}")),
                "{name} must pass through"
            );
        }
    }

    #[test]
    fn per_mcp_env_overrides_allowlist() {
        // The operator can pin a per-server PATH (e.g., to point
        // at a specific node toolchain) by listing it in mcp.json.
        let p = parent(&[("PATH", "/usr/bin:/bin")]);
        let mut mcp = HashMap::new();
        mcp.insert("PATH".to_string(), "/opt/node/bin".to_string());
        mcp.insert("GITHUB_TOKEN".to_string(), "ghp_xxx".to_string());
        let out = build_spawn_env(p, &mcp);
        assert_eq!(out.get("PATH"), Some(&"/opt/node/bin".to_string()));
        assert_eq!(out.get("GITHUB_TOKEN"), Some(&"ghp_xxx".to_string()));
    }

    #[test]
    fn empty_parent_env_yields_only_mcp_env() {
        // Defence against a future call path that ignores
        // std::env::vars() and synthesises its own input.
        let mut mcp = HashMap::new();
        mcp.insert("MY_VAR".to_string(), "1".to_string());
        let out = build_spawn_env(Vec::<(String, String)>::new(), &mcp);
        assert_eq!(out.len(), 1);
        assert_eq!(out.get("MY_VAR"), Some(&"1".to_string()));
    }

    #[test]
    fn unrelated_wirken_env_vars_are_also_dropped() {
        // Any operator-side `WIRKEN_*` config that happens to be
        // in the parent shell does not belong in an MCP server's
        // environ, even if not directly secret.
        let p = parent(&[
            ("WIRKEN_DATA_DIR", "/home/me/.wirken"),
            ("WIRKEN_LOG", "debug"),
            ("WIRKEN_VAULT_PASSPHRASE", "secret"),
            ("WIRKEN_SENTINEL", "inherited-wirken-setting"),
            ("SENTINEL_SECRET", "inherited-secret"),
        ]);
        let out = build_spawn_env(p, &HashMap::new());
        assert!(out.is_empty(), "{out:?}");
    }

    /// The spawn path applies the mapping to the real process
    /// environment: a server sees nothing cargo set on this test
    /// process, and still finds programs.
    #[cfg(unix)]
    #[cfg_attr(miri, ignore = "starts a process; miri cannot")]
    #[tokio::test]
    async fn a_host_child_starts_from_the_minimal_environment() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("env");
        let args = vec![
            "-c".to_string(),
            "env > \"$1\"".to_string(),
            "sh".to_string(),
            out.display().to_string(),
        ];
        let _transport = super::StdioTransport::spawn("sh", &args, &HashMap::new())
            .await
            .unwrap();
        let mut env = String::new();
        for _ in 0..200 {
            env = std::fs::read_to_string(&out).unwrap_or_default();
            if !env.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            !env.lines().any(|l| l.starts_with("CARGO_PKG_NAME=")),
            "the proxy's environment reached the server:\n{env}"
        );
        assert!(env.contains("PATH="), "{env}");
    }

    #[test]
    fn allowlist_contents_are_pinned_to_documented_minimum() {
        // Companion to `allowlisted_shell_vars_pass_through`: that
        // test iterates whatever is in `SAFE_ENV_PASSTHROUGH` and
        // verifies pass-through, so it would silently accept a
        // newly-added key. This test pins the exact list so a
        // "just one more key" addition fails review and the change
        // author has to argue why the new key is safe to cross
        // the gateway → MCP child trust boundary.
        let expected: &[&str] = &[
            "LC_CTYPE",
            "LC_MESSAGES",
            "LC_TIME",
            "LC_NUMERIC",
            "TZ",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
            "XDG_RUNTIME_DIR",
        ];
        assert_eq!(
            SAFE_ENV_PASSTHROUGH, expected,
            "SAFE_ENV_PASSTHROUGH drifted. Adding a key here expands \
             the surface that crosses gateway → MCP child; document \
             the reason in the SAFE_ENV_PASSTHROUGH docstring and \
             update this test in the same commit."
        );
    }
}

#[cfg(test)]
mod refused_credential_tests {
    use super::credential_refused;
    use reqwest::StatusCode;
    use reqwest::header::{HeaderMap, HeaderValue, WWW_AUTHENTICATE};

    fn challenge(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(WWW_AUTHENTICATE, HeaderValue::from_str(value).unwrap());
        headers
    }

    #[test]
    fn a_401_or_an_invalid_token_challenge_is_a_refused_credential() {
        assert!(credential_refused(
            StatusCode::UNAUTHORIZED,
            &HeaderMap::new()
        ));
        assert!(credential_refused(
            StatusCode::FORBIDDEN,
            &challenge(r#"Bearer realm="mcp", error="invalid_token""#)
        ));
        // A missing scope is not a refused credential: a new value of
        // the same grant would not help.
        assert!(!credential_refused(
            StatusCode::FORBIDDEN,
            &challenge(r#"Bearer error="insufficient_scope", scope="repo""#)
        ));
        assert!(!credential_refused(
            StatusCode::FORBIDDEN,
            &HeaderMap::new()
        ));
        assert!(!credential_refused(
            StatusCode::INTERNAL_SERVER_ERROR,
            &HeaderMap::new()
        ));
        assert!(!credential_refused(StatusCode::OK, &HeaderMap::new()));
    }
}

/// Whether `url` is plain HTTP to this host, the one case reached
/// without TLS. The host is parsed out and compared whole, so a name
/// that only starts like a loopback one is not one.
pub(crate) fn plain_http_to_loopback(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| {
        u.scheme() == "http" && matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
    })
}

#[cfg(test)]
mod plain_http_tests {
    use super::HttpTransport;
    use crate::auth::NoAuth;

    fn accepted(url: &str) -> bool {
        HttpTransport::new(url.to_string(), Box::new(NoAuth)).is_ok()
    }

    /// The host is compared whole, whatever follows it in the name.
    #[test]
    fn a_loopback_host_is_matched_whole() {
        use super::plain_http_to_loopback;
        for url in [
            "http://localhost:3000/mcp",
            "http://127.0.0.1/mcp",
            "http://[::1]:3000/mcp",
        ] {
            assert!(plain_http_to_loopback(url), "{url}");
        }
        for url in [
            "http://localhost.example.com/mcp",
            "http://127.0.0.1.example.com/mcp",
            "http://localhost@example.com/mcp",
            "https://localhost/mcp",
            "localhost",
        ] {
            assert!(!plain_http_to_loopback(url), "{url}");
        }
    }

    /// Plain HTTP reaches this host and no other: a name that only
    /// starts like a loopback one is some other host.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "builds an HTTP client, which reads the filesystem; miri has none"
    )]
    fn plain_http_is_for_a_loopback_host_and_no_name_that_starts_like_one() {
        for url in [
            "http://localhost:3000/mcp",
            "http://127.0.0.1:3000/mcp",
            "http://[::1]:3000/mcp",
            "https://mcp.example.com/mcp",
        ] {
            assert!(accepted(url), "{url}");
        }
        for url in [
            "http://localhost.example.com/mcp",
            "http://127.0.0.1.example.com/mcp",
            "http://localhost@example.com/mcp",
            "http://example.com/mcp",
        ] {
            assert!(!accepted(url), "{url}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{EventStream, response_in};

    /// An event stream read one byte at a time, so a CRLF falls across
    /// two reads: the priming event and the comment carry nothing, and
    /// the response is found after the messages before it.
    #[test]
    fn a_reply_stream_read_a_byte_at_a_time_yields_the_response() {
        let stream = "id: 1\r\ndata:\r\n\r\n: ping\r\n\r\n\
                      data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\n\
                      data: [{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{}},\r\n\
                      data: {\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"ok\":true}}]\r\n\r\n";
        let mut events = EventStream::default();
        let mut data = Vec::new();
        for b in stream.as_bytes() {
            data.extend(events.feed(std::slice::from_ref(b)).unwrap());
        }
        data.extend(events.finish().unwrap());
        // The priming event dispatches empty data; the comment nothing.
        assert_eq!(data.len(), 3, "{data:?}");
        assert_eq!(data[0], "");
        assert!(response_in(&data[0], 4).is_none());
        assert!(response_in(&data[1], 4).is_none());
        let found = response_in(&data[2], 4).expect("the batch answers 4");
        assert_eq!(found["result"]["ok"], true);
        assert!(response_in(&data[2], 5).is_none());
    }
}

#[cfg(test)]
mod refused_path_tests {
    use super::refused_paths;
    use std::path::PathBuf;

    /// The refusals `cat`, Node and Python print each name their path;
    /// a line that is not a refusal names none.
    #[test]
    fn a_refusal_names_its_path() {
        for line in [
            "cat: /home/me/plain: Permission denied",
            "Error: EACCES: permission denied, open '/home/me/plain'",
            "PermissionError: [Errno 13] Permission denied: '/home/me/plain'",
        ] {
            assert_eq!(
                refused_paths(line),
                [PathBuf::from("/home/me/plain")],
                "{line}"
            );
        }
        assert!(refused_paths("reading /home/me/plain").is_empty());
    }
}
