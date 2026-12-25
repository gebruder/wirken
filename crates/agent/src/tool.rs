use base64::Engine;
use cap_std::ambient_authority;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, RwLock};

use crate::error::AgentError;
use crate::sandbox::{DockerSandbox, RuntimeStatus, SandboxConfig, SandboxMode};
use wirken_gateway::permissions::Action;

/// Maximum bytes a built-in tool will buffer from an HTTP response
/// body. Mirrors zirkel's `MAX_FETCH_BYTES`. The cap exists so a
/// hostile or misbehaving upstream cannot drive an unbounded
/// allocation through the tool dispatcher.
const MAX_TOOL_BODY_BYTES: u64 = 32 * 1024 * 1024;

/// Stream `resp.body` into a Vec<u8>, refusing to accumulate more
/// than [`MAX_TOOL_BODY_BYTES`]. Returned errors carry the cap so a
/// caller can decide whether to surface the limit to the LLM verbatim.
async fn read_capped(resp: reqwest::Response) -> Result<Vec<u8>, AgentError> {
    use futures_util::StreamExt as _;
    let mut buf: Vec<u8> = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| AgentError::Tool(format!("read response chunk: {e}")))?;
        if (buf.len() as u64) + (chunk.len() as u64) > MAX_TOOL_BODY_BYTES {
            return Err(AgentError::Tool(format!(
                "response body exceeded {MAX_TOOL_BODY_BYTES}-byte cap; aborting"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Tool definition for the LLM (OpenAI function calling format).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
}

/// Result of executing a tool.
#[derive(Debug, Clone, Default)]
pub struct ToolResult {
    pub output: String,
    pub success: bool,
    /// Where an `exec` ran, set by whichever branch dispatched the
    /// command. `None` for every tool that runs inside this process,
    /// which is every tool but `exec`.
    pub sandbox: Option<wirken_audit::SandboxProvenance>,
}

/// Configuration for tools that need external services.
#[derive(Debug, Clone, Default)]
pub struct ToolConfig {
    pub api_key: Option<String>,
    /// Read for the key on each call instead of `api_key`, when set.
    pub api_key_source: Option<Arc<dyn crate::llm::ProviderKeySource>>,
    pub provider: Option<String>,
    pub base_url: Option<String>,
    pub sandbox: SandboxConfig,
}

/// Where this registry's `exec` runs.
enum ExecSandbox {
    /// On the host: the operator set `"mode": "off"`.
    Host,
    /// In a container under the runtime the mode names.
    Container(Box<DockerSandbox>),
    /// Nowhere: the runtime the mode names cannot run a container.
    Unavailable(RuntimeStatus),
    /// On the host, confined by Landlock and a socket filter.
    Landlock,
}

/// Built-in tool implementations.
pub struct ToolRegistry {
    /// Path form of the workspace. Kept for the `exec` tool's
    /// current-dir and sandbox bind-mount; those paths still go
    /// through the OS by filename. All file tools use
    /// [`Self::workspace_dir`] instead. Also surfaced via
    /// [`Self::workspace`] so the agent's `attach_skills` can expand
    /// the `<workspace>` token in filesystem permission paths.
    workspace: PathBuf,
    /// Capability-based handle to the agent workspace. File tools
    /// (`read_file`, `write_file`, `list_files`, `generate_image`)
    /// operate exclusively through this `Dir`. cap-std uses
    /// `openat2` with `RESOLVE_BENEATH` on Linux (and equivalent
    /// semantics on macOS/Windows) so any path that escapes the
    /// workspace via `..` or an absolute component is refused at
    /// the syscall layer. Replaces the previous `resolve_path` /
    /// `resolve_path_for_write` / `symlink_metadata` leaf check.
    workspace_dir: Arc<cap_std::fs::Dir>,
    tools: HashMap<String, ToolDef>,
    /// HTTP client used by built-in tools that touch the network
    /// (`web_search`, `generate_image`). Wrapped with the egress
    /// allowlist enforcement. The agent updates the enforcement at
    /// `attach_skills` time. The per-host rate limiter sits between
    /// this wrapper and `reqwest::Client`, not outside it, so a
    /// rate-limited retry is still egress-checked. See
    /// [`crate::egress`].
    http: crate::egress::EgressClient,
    config: ToolConfig,
    /// Lazily provisioned on first use of a sandboxed tool. The outer
    /// `OnceCell` is set exactly once; the inner `Option` records whether
    /// provisioning succeeded. A failed first attempt stays failed for the
    /// lifetime of this registry — restart `wirken run` to retry.
    sandbox: tokio::sync::OnceCell<ExecSandbox>,
    sandbox_config: SandboxConfig,
    /// Path to the zirkel aggregator SQLite database, set when the
    /// agent is configured for the librarian skill. `None` means the
    /// `sqlite_query` tool is unavailable for this agent (it returns
    /// a clear error rather than silently failing). Set via
    /// [`Self::set_zirkel_db_path`].
    zirkel_db_path: Option<PathBuf>,
    /// Host-side resolver for `http_request` credentials, injected by
    /// the CLI where the vault is opened. `None` means naming a
    /// `credential` returns a clear refusal. Interior-mutable, set once,
    /// mirroring [`Self::set_egress_enforcement`].
    credential_resolver: RwLock<Option<Arc<dyn crate::http_tool::CredentialResolver>>>,
    /// Audit sink for the `http_request` row, built from the agent's own
    /// session log at attach time. `None` disables the extra row (the
    /// generic ToolResult row still lands).
    http_audit: RwLock<Option<crate::http_tool::HttpAuditCtx>>,
    /// Cross-channel memory: the entry store plus the origin
    /// labels this agent's writes are stamped with. `None` leaves the
    /// three memory tools out of the LLM's tool list entirely, which
    /// is the posture for any agent the gateway has not wired a store
    /// into.
    memory: RwLock<Option<crate::memory_tool::MemoryContext>>,
    /// Egress policy and attribution for sandboxed `exec`, resolved
    /// from the bound channel's `AgentConfig` entry. `None` is the
    /// deny-everything posture: the container runs with no
    /// networking, which is also what an unconfigured channel gets.
    sandbox_egress: RwLock<Option<crate::sandbox_egress::SandboxEgressContext>>,
    /// Imported-archive store and this turn's attribution. `None`
    /// leaves the imported tools reporting themselves unconfigured.
    imported: RwLock<Option<crate::imported_tool::ImportedContext>>,
    /// Where `write_file` and `exec` keep the content they replace,
    /// recorded on the session's lane through the `http_audit`
    /// context. `None` keeps nothing and records nothing.
    history: RwLock<Option<Arc<crate::workspace_history::WorkspaceHistory>>>,
    /// `http_request`'s rate per host, (per minute, burst), and a bucket
    /// for each host it has reached. `None` is not limited.
    http_rate: RwLock<Option<(u32, u32)>>,
    /// Credentials the operator granted to this agent's `exec`.
    exec_grants: RwLock<Vec<crate::exec_credentials::ExecGrant>>,
    http_buckets: std::sync::Mutex<HashMap<String, Arc<wirken_mcp_proxy::inject::RateGate>>>,
}

impl ToolRegistry {
    /// Create a new tool registry with built-in tools. Opens a
    /// capability handle to `workspace`; returns `AgentError` if the
    /// directory does not exist or cannot be opened. The parent
    /// workspace directory is created if it doesn't yet exist.
    pub fn new(workspace: PathBuf, config: ToolConfig) -> Result<Self, AgentError> {
        std::fs::create_dir_all(&workspace).map_err(|e| {
            AgentError::Tool(format!(
                "workspace setup failed for {}: {e}",
                workspace.display()
            ))
        })?;
        let workspace_dir = cap_std::fs::Dir::open_ambient_dir(&workspace, ambient_authority())
            .map_err(|e| {
                AgentError::Tool(format!(
                    "opening workspace dir {} as capability failed: {e}",
                    workspace.display()
                ))
            })?;
        let workspace_dir = Arc::new(workspace_dir);
        let mut tools = HashMap::new();

        tools.insert(
            "exec".into(),
            ToolDef {
                name: "exec".into(),
                description: "Execute a shell command and return its output.".into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "command": {
                            "type": "string",
                            "description": "The shell command to execute"
                        }
                    },
                    "required": ["command"]
                }),
            },
        );

        tools.insert("read_file".into(), read_file_def());

        tools.insert(
            "write_file".into(),
            ToolDef {
                name: "write_file".into(),
                description: "Write content to a file.".into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Path to the file to write"
                        },
                        "content": {
                            "type": "string",
                            "description": "Content to write to the file"
                        }
                    },
                    "required": ["path", "content"]
                }),
            },
        );

        tools.insert(
            "list_files".into(),
            ToolDef {
                name: "list_files".into(),
                description: "List files in a directory.".into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Directory path to list (default: workspace root)"
                        }
                    },
                    "required": []
                }),
            },
        );

        tools.insert(
            "web_search".into(),
            ToolDef {
                name: "web_search".into(),
                description: "Search the web and return results with titles, URLs, and snippets."
                    .into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "The search query"
                        },
                        "num_results": {
                            "type": "integer",
                            "description": "Maximum number of results (default: 5, max: 10)"
                        }
                    },
                    "required": ["query"]
                }),
            },
        );

        tools.insert(
            "memory_write".into(),
            ToolDef {
                name: "memory_write".into(),
                description: "Record a note in this agent's memory for later recall. \
                              The note is labelled with the current channel automatically."
                    .into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "content": {
                            "type": "string",
                            "description": "What to remember"
                        }
                    },
                    "required": ["content"]
                }),
            },
        );

        tools.insert(
            "memory_read".into(),
            ToolDef {
                name: "memory_read".into(),
                description: "Read notes this agent recorded on the current channel.".into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "limit": {
                            "type": "integer",
                            "description": "Maximum entries to return (default 20)"
                        }
                    }
                }),
            },
        );

        tools.insert(
            "search_imported_chats".into(),
            ToolDef {
                name: "search_imported_chats".into(),
                description: "Search imported archives of a different assistant account. \
                              Omit 'source' to search every archive, which is a wider \
                              question and asks the operator separately. Requires \
                              operator approval every time."
                    .into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Full-text query"
                        },
                        "source": {
                            "type": "string",
                            "description": "Optional import source id to search within"
                        }
                    },
                    "required": ["query"]
                }),
            },
        );

        tools.insert(
            "read_imported_chat".into(),
            ToolDef {
                name: "read_imported_chat".into(),
                description: "Read one conversation out of an imported archive of a \
                              different assistant account. An archive is that account's \
                              whole history, so this requires operator approval every \
                              time, per archive."
                    .into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "source": {
                            "type": "string",
                            "description": "Import source id the conversation belongs to"
                        },
                        "conversation": {
                            "type": "string",
                            "description": "Conversation uuid to read"
                        }
                    },
                    "required": ["source", "conversation"]
                }),
            },
        );

        tools.insert(
            "memory_read_channel".into(),
            ToolDef {
                name: "memory_read_channel".into(),
                description: "Read notes this agent recorded on a DIFFERENT channel. \
                              Channels are separate trust zones, so this requires \
                              operator approval every time."
                    .into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "channel": {
                            "type": "string",
                            "description": "Channel to read from, e.g. 'signal'"
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Maximum entries to return (default 20)"
                        }
                    },
                    "required": ["channel"]
                }),
            },
        );

        tools.insert(
            "sqlite_query".into(),
            ToolDef {
                name: "sqlite_query".into(),
                description: "Run a named query against the zirkel kept-items database. \
                              Returns structured JSON rows verbatim; do not paraphrase \
                              or summarize the results. Available named queries: \
                              kept_recent (params: days), kept_by_keyword (params: term), \
                              kept_by_theme (params: theme), kept_by_source (params: source), \
                              kept_in_run (params: run_id), recent_themes (params: days)."
                    .into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "enum": [
                                "kept_recent",
                                "kept_by_keyword",
                                "kept_by_theme",
                                "kept_by_source",
                                "kept_in_run",
                                "recent_themes"
                            ],
                            "description": "Name of the query to run"
                        },
                        "params": {
                            "type": "object",
                            "description": "Parameters per the named query's signature",
                            "additionalProperties": true
                        }
                    },
                    "required": ["query"]
                }),
            },
        );

        tools.insert(
            "generate_image".into(),
            ToolDef {
                name: "generate_image".into(),
                description: "Generate an image from a text prompt. Saves to the workspace. \
                              Requires an OpenAI-compatible provider."
                    .into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "prompt": {
                            "type": "string",
                            "description": "Text description of the image to generate"
                        },
                        "filename": {
                            "type": "string",
                            "description": "Filename (without extension). Default: auto-generated."
                        },
                        "size": {
                            "type": "string",
                            "description": "Image size: '1024x1024', '1792x1024', or '1024x1792'. Default: '1024x1024'."
                        }
                    },
                    "required": ["prompt"]
                }),
            },
        );

        tools.insert(
            "http_request".into(),
            ToolDef {
                name: "http_request".into(),
                description: "Make a scoped outbound HTTPS request to an allowlisted host, \
                              optionally attaching a vault credential by name. The credential \
                              value is resolved host-side and never visible to you. GET and HEAD \
                              are always allowed; POST only to an endpoint the skill declared as \
                              a search path. Returns status, headers, and body."
                    .into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "method": {
                            "type": "string",
                            "enum": ["GET", "HEAD", "POST"],
                            "description": "HTTP method. POST is limited to declared search paths."
                        },
                        "url": {
                            "type": "string",
                            "description": "Absolute https:// URL. The host must be on the skill's egress allowlist."
                        },
                        "headers": {
                            "type": "object",
                            "description": "Optional request headers. Authorization is refused; use 'credential'."
                        },
                        "body": {
                            "type": "string",
                            "description": "Optional request body, sent for POST only."
                        },
                        "credential": {
                            "type": "string",
                            "description": "Optional name of a vault slot declared in the skill's permissions.credentials.allow. Injected as a Bearer token host-side."
                        },
                        "timeout_ms": {
                            "type": "integer",
                            "description": "Optional request timeout in ms (default 30000, max 60000)."
                        }
                    },
                    "required": ["method", "url"]
                }),
            },
        );

        let sandbox_config = config.sandbox.clone();

        Ok(Self {
            workspace,
            workspace_dir,
            tools,
            http: crate::egress::EgressClient::new()?,
            config,
            sandbox: tokio::sync::OnceCell::new(),
            sandbox_config,
            zirkel_db_path: None,
            credential_resolver: RwLock::new(None),
            http_audit: RwLock::new(None),
            sandbox_egress: RwLock::new(None),
            imported: RwLock::new(None),
            memory: RwLock::new(None),
            history: RwLock::new(None),
            http_rate: RwLock::new(None),
            exec_grants: RwLock::new(Vec::new()),
            http_buckets: Default::default(),
        })
    }

    /// What `sandbox.json`'s command rules say of this `exec` call:
    /// under mode `landlock` only; any other mode allows.
    pub fn command_decision(&self, args: &serde_json::Value) -> crate::sandbox::CommandDecision {
        if self.sandbox_config.mode != SandboxMode::Landlock {
            return crate::sandbox::CommandDecision::Allow;
        }
        let command = extract_exec_command(args).unwrap_or_default();
        self.sandbox_config.command_rules.decide(&command)
    }

    /// The credentials the operator granted to this agent's `exec`.
    pub fn set_exec_grants(&self, grants: Vec<crate::exec_credentials::ExecGrant>) {
        if let Ok(mut g) = self.exec_grants.write() {
            *g = grants;
        }
    }

    fn exec_grants(&self) -> Vec<crate::exec_credentials::ExecGrant> {
        self.exec_grants
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Hold `http_request` to `per_minute` a minute per host, `burst` at
    /// once.
    pub fn set_http_rate(&self, per_minute: u32, burst: u32) {
        if let Ok(mut g) = self.http_rate.write() {
            *g = Some((per_minute, burst));
        }
    }

    /// Whether a request to `url`'s host is within the rate; `Err`
    /// names the rate when it is spent.
    pub(crate) fn take_http_rate(&self, url: &str) -> Result<(), String> {
        let Some((per_minute, burst)) = self.http_rate.read().ok().and_then(|g| *g) else {
            return Ok(());
        };
        let host = url::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .unwrap_or_default();
        let gate = self
            .http_buckets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(host.clone())
            .or_insert_with(|| {
                Arc::new(wirken_mcp_proxy::inject::RateGate::new(Some(
                    wirken_mcp_proxy::mcp_config::InjectRate { per_minute, burst },
                )))
            })
            .clone();
        if gate.take() {
            Ok(())
        } else {
            Err(format!(
                "http_request to {host} is over its rate of {per_minute} a minute; try again later"
            ))
        }
    }

    /// Keep what `write_file` and `exec` replace in this workspace.
    pub fn set_workspace_history(&self, history: Arc<crate::workspace_history::WorkspaceHistory>) {
        if let Ok(mut g) = self.history.write() {
            *g = Some(history);
        }
    }

    /// The history and the lane its rows go on, when both are set.
    fn history_ctx(
        &self,
    ) -> Option<(
        Arc<crate::workspace_history::WorkspaceHistory>,
        crate::http_tool::HttpAuditCtx,
    )> {
        let history = self.history.read().ok()?.clone()?;
        let audit = self.http_audit.read().ok()?.clone()?;
        Some((history, audit))
    }

    /// Record one file a tool wrote: what it replaced and what is there
    /// now.
    fn record_write(
        audit: &crate::http_tool::HttpAuditCtx,
        tool: &str,
        path: &str,
        replaced: Replaced,
        content: &[u8],
    ) {
        let path = crate::workspace_history::row_path(path).unwrap_or_else(|| path.to_string());
        let after = Some(wirken_audit::HashHex(crate::workspace_history::sha256_hex(
            content,
        )));
        let (changes, unobserved) = match replaced {
            Replaced::Content(before) => (
                vec![wirken_audit::WorkspaceChange {
                    path,
                    before: before.map(wirken_audit::HashHex),
                    after,
                }],
                Vec::new(),
            ),
            Replaced::Unkept => (Vec::new(), vec![path]),
        };
        Self::record_workspace(
            audit,
            wirken_audit::SessionEvent::WorkspaceChanged {
                agent_id: audit.agent_id.clone(),
                tool: tool.to_string(),
                changes,
                excluded: Vec::new(),
                unobserved,
            },
        );
    }

    /// Record what a call changed in the workspace. A row that cannot
    /// be written is logged: the change has already happened.
    fn record_workspace(audit: &crate::http_tool::HttpAuditCtx, event: wirken_audit::SessionEvent) {
        if let Err(e) = audit
            .log
            .append(&audit.handle, wirken_audit::TrustLevel::Tool, event)
        {
            tracing::error!("the workspace change row was not written: {e}");
        }
    }

    /// Inject the host-side credential resolver used by `http_request`.
    /// Called by the CLI after opening the vault. Set-once semantics.
    pub fn set_credential_resolver(&self, resolver: Arc<dyn crate::http_tool::CredentialResolver>) {
        if let Ok(mut g) = self.credential_resolver.write() {
            *g = Some(resolver);
        }
    }

    /// Push the audit context for the `http_request` row. Called by the
    /// agent at `attach_skills` time with its own session log/handle/id.
    pub fn set_http_audit(&self, ctx: crate::http_tool::HttpAuditCtx) {
        if let Ok(mut g) = self.http_audit.write() {
            *g = Some(ctx);
        }
    }

    /// Install the cross-channel memory store and this turn's origin
    /// labels. Called per turn, because the labels are per turn.
    /// Leaving it unset means the memory tools are unavailable.
    pub fn set_memory(&self, ctx: crate::memory_tool::MemoryContext) {
        if let Ok(mut g) = self.memory.write() {
            *g = Some(ctx);
        }
    }

    /// Install the sandbox egress policy and the attribution its
    /// denials are recorded under. Called by the agent once the
    /// bound channel is known. Leaving it unset denies all sandbox
    /// egress, so a wiring gap fails closed.
    /// Install the imported-archive context. Until this is called the
    /// imported tools read nothing and say so.
    pub fn set_imported(&self, ctx: crate::imported_tool::ImportedContext) {
        if let Ok(mut g) = self.imported.write() {
            *g = Some(ctx);
        }
    }

    /// Which per-turn contexts `Agent::begin_turn` has installed.
    /// Observes the wiring only: what each tool does once configured
    /// is covered by that tool's own tests. Ordered
    /// (sandbox_egress, memory, imported).
    #[cfg(test)]
    pub(crate) fn installed_turn_contexts(&self) -> (bool, bool, bool) {
        (
            self.sandbox_egress.read().is_ok_and(|g| g.is_some()),
            self.memory.read().is_ok_and(|g| g.is_some()),
            self.imported.read().is_ok_and(|g| g.is_some()),
        )
    }

    /// Where an `exec` dispatched now would run: this registry's
    /// sandbox settings and the channel's egress policy for the turn,
    /// the same two inputs the dispatch uses.
    pub fn exec_location(&self) -> wirken_audit::ExecLocation {
        let egress = self
            .sandbox_egress
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|ctx| ctx.policy.clone()));
        let mut location = crate::exec_location::describe(
            &self.sandbox_config,
            egress.as_ref(),
            &crate::exec_location::host_user(),
        );
        // Every card prints this line: a credential granted to the exec
        // is named on it.
        if let Some(credentials) = crate::exec_credentials::card_words(&self.exec_grants()) {
            location.text = format!("{}; {credentials}", location.text);
        }
        location
    }

    /// What an `exec` dispatched now would reach on the network, in the
    /// words of [`Self::exec_location`]: the same two inputs.
    pub fn exec_network(&self) -> String {
        let egress = self
            .sandbox_egress
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|ctx| ctx.policy.clone()));
        crate::exec_location::network_words(&self.sandbox_config, egress.as_ref())
    }

    /// The sandbox egress context the last turn installed.
    #[cfg(all(test, unix))]
    pub(crate) fn sandbox_egress_for_test(
        &self,
    ) -> Option<crate::sandbox_egress::SandboxEgressContext> {
        self.sandbox_egress.read().ok().and_then(|g| g.clone())
    }

    pub fn set_sandbox_egress(&self, ctx: crate::sandbox_egress::SandboxEgressContext) {
        if let Ok(mut g) = self.sandbox_egress.write() {
            *g = Some(ctx);
        }
    }

    /// Configure the path the `sqlite_query` librarian tool opens.
    /// Called by the agent factory when the agent's static config
    /// names a zirkel-bound database. The tool itself enforces
    /// read-only access via `SQLITE_OPEN_READ_ONLY`; the path here
    /// is the only DB the tool will ever touch.
    /// Read the provider key for each call from `source`, instead of the
    /// key this registry was built with.
    pub fn set_api_key_source(&mut self, source: Arc<dyn crate::llm::ProviderKeySource>) {
        self.config.api_key = None;
        self.config.api_key_source = Some(source);
    }

    pub fn set_zirkel_db_path(&mut self, path: PathBuf) {
        self.zirkel_db_path = Some(path);
    }

    /// Whether the sandbox `OnceCell` has been initialized. Test-only helper
    /// used to assert lazy provisioning.
    #[cfg(test)]
    pub(crate) fn sandbox_initialized(&self) -> bool {
        self.sandbox.initialized()
    }

    /// Whether `exec` runs confined by Landlock, and what that holds.
    fn landlock_source(&self) -> wirken_audit::ObservationSource {
        let source = |live: bool, detail: String| wirken_audit::ObservationSource {
            name: "landlock".to_string(),
            live,
            detail,
        };
        if self.sandbox_config.mode != SandboxMode::Landlock {
            return source(
                false,
                format!(
                    "sandbox mode {} does not confine exec with Landlock",
                    self.sandbox_config.mode.config_name()
                ),
            );
        }
        #[cfg(target_os = "linux")]
        {
            let abi = wirken_sandbox::confine::abi();
            if abi < wirken_sandbox::confine::REQUIRED_ABI {
                return source(
                    false,
                    format!("the kernel offers Landlock ABI {abi}; exec is refused"),
                );
            }
            let namespaces = if crate::landlock_exec::namespaces() {
                "a user and network namespace of its own".to_string()
            } else {
                "no namespace: the kernel refuses an unprivileged one".to_string()
            };
            let cgroup = match &self.sandbox_config.cgroup_parent {
                None => "no cgroup limits: sandbox.json names no cgroup_parent".to_string(),
                Some(parent) => match crate::landlock_exec::cgroup_usable(parent) {
                    Ok(()) => format!("memory and pids limited under {}", parent.display()),
                    Err(e) => format!("no cgroup limits: {e}"),
                },
            };
            source(
                true,
                format!(
                    "Landlock ABI {abi}, {namespaces}, no socket of any family unless a channel's \
                     allowlist or a granted credential gives it IPv4 and IPv6 streams, each \
                     connect answered by the gateway, {cgroup}"
                ),
            )
        }
        #[cfg(not(target_os = "linux"))]
        source(false, "Landlock is a Linux interface".to_string())
    }

    /// The recorders that watch what this registry's tools do, live or
    /// not, for the lane's `ObservationSources` row.
    pub fn observation_sources(&self) -> Vec<wirken_audit::ObservationSource> {
        let source = |name: &str, live: bool, detail: &str| wirken_audit::ObservationSource {
            name: name.to_string(),
            live,
            detail: detail.to_string(),
        };
        let kept = self.history.read().ok().is_some_and(|h| h.is_some());
        let host = matches!(self.sandbox_config.mode, SandboxMode::Off);
        vec![
            if kept {
                source(
                    "rollback",
                    true,
                    "write_file, generate_image and exec keep what they replace; each change \
                     is a row",
                )
            } else {
                source(
                    "rollback",
                    false,
                    "nothing is kept: the vault was not open when the gateway started",
                )
            },
            if host {
                source(
                    "exec_sandbox",
                    false,
                    "exec runs on the host: sandbox mode off",
                )
            } else {
                source("exec_sandbox", true, self.sandbox_config.mode.config_name())
            },
            if self.sandbox_config.mode == SandboxMode::Kata {
                source(
                    "container_syscalls",
                    false,
                    "the exec seccomp profile is not applied inside the virtual machine, whose \
                     own kernel is the boundary; no syscall is recorded",
                )
            } else {
                source(
                    "container_syscalls",
                    false,
                    "a syscall the exec seccomp profile refuses is not recorded",
                )
            },
            self.landlock_source(),
            match crate::exec_credentials::card_words(&self.exec_grants()) {
                Some(words) => source(
                    "exec_credentials",
                    true,
                    &format!("{words}; each request is an exec_credential_injected row"),
                ),
                None => source(
                    "exec_credentials",
                    false,
                    "no credential is granted to exec",
                ),
            },
            match self.sandbox_config.mode {
                SandboxMode::Off => source(
                    "egress_unasked",
                    false,
                    "exec runs with no egress sidecar under this sandbox mode",
                ),
                SandboxMode::Landlock => source(
                    "egress_unasked",
                    true,
                    "refusals the gateway's sidecar for a landlock exec makes before asking \
                     are counted into one sandbox_egress_unasked row when the exec ends",
                ),
                _ => source(
                    "egress_unasked",
                    true,
                    "refusals the exec sidecar makes before asking are counted into one \
                     sandbox_egress_unasked row when the exec ends",
                ),
            },
            source(
                "terminal_capture",
                false,
                "an agent's session has no terminal; proxy run --record keeps a client's",
            ),
        ]
    }

    /// Decide, on the first `exec`, where `exec` runs for the life of
    /// this registry: on the host under `off`, in a container under the
    /// runtime the mode names, or nowhere when that runtime cannot run
    /// one. A runtime found unavailable stays unavailable until the
    /// agent is restarted; it is never replaced by another.
    async fn sandbox(&self) -> &ExecSandbox {
        self.sandbox
            .get_or_init(|| async {
                if self.sandbox_config.mode == SandboxMode::Off {
                    return ExecSandbox::Host;
                }
                let status = crate::sandbox::runtime_status(self.sandbox_config.mode).await;
                if self.sandbox_config.mode == SandboxMode::Landlock {
                    if !status.available {
                        tracing::warn!("{status}. exec is refused for the lifetime of this agent.");
                        return ExecSandbox::Unavailable(status);
                    }
                    return ExecSandbox::Landlock;
                }
                if !status.available {
                    tracing::warn!(
                        "{status}. exec is refused for the lifetime of this agent; fix the \
                         runtime and restart, or change `mode` in sandbox.json."
                    );
                    return ExecSandbox::Unavailable(status);
                }
                match DockerSandbox::new(self.sandbox_config.clone()) {
                    Ok(s) => {
                        tracing::info!(
                            "sandbox provisioned: {status}, image={}",
                            self.sandbox_config.image,
                        );
                        ExecSandbox::Container(Box::new(s))
                    }
                    Err(e) => {
                        let status = RuntimeStatus {
                            available: false,
                            reason: Some(e.to_string()),
                            ..status
                        };
                        tracing::warn!(
                            "{status}. exec is refused for the lifetime of this agent; fix the \
                             runtime and restart, or change `mode` in sandbox.json."
                        );
                        ExecSandbox::Unavailable(status)
                    }
                }
            })
            .await
    }

    /// Mark this registry's `exec` runtime as found unavailable, as the
    /// first `exec` would on a host that lacks it.
    #[cfg(test)]
    pub(crate) fn set_exec_runtime_unavailable(&self, status: RuntimeStatus) {
        let _ = self.sandbox.set(ExecSandbox::Unavailable(status));
    }

    /// Get all tool definitions (for sending to the LLM).
    pub fn definitions(&self) -> Vec<ToolDef> {
        self.tools.values().cloned().collect()
    }

    /// Whether a built-in tool with `name` is registered.
    pub fn has_tool(&self, name: &str) -> bool {
        self.tools.contains_key(name)
    }

    /// Workspace directory in OS path form. The agent uses this to
    /// expand the `<workspace>` token in skill permission paths.
    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    /// Update the egress enforcement policy on the registry's HTTP
    /// client. Called by the agent at `attach_skills` time.
    /// Whether an `http_request` to `url` would clear the egress
    /// allowlist. See [`crate::egress::EgressClient::request_would_pass`].
    pub fn http_request_would_pass(&self, url: &str) -> bool {
        self.http.request_would_pass(url)
    }

    /// Replace the resolver `http_request` asks for its host's
    /// addresses. Tests use this to answer for a name without a network.
    pub fn set_http_resolver(&self, resolver: Arc<dyn crate::egress::HostResolver>) {
        self.http.set_resolver(resolver);
    }

    pub fn set_egress_enforcement(&self, enforcement: crate::egress::EgressEnforcement) {
        self.http.set_enforcement(enforcement);
    }

    /// Phase-overlay sync. Push a phase deny set onto the HTTP
    /// client so subsequent egress checks consult the overlay
    /// before the base enforcement. Called from
    /// `Agent::sync_phase_overlay_to_egress` after every phase
    /// transition (enter, exit, turn-end auto-clear, wake-replay).
    pub fn set_phase_overlay_egress(&self, deny: crate::egress::PhaseEgressDeny) {
        self.http.set_phase_overlay_deny(deny);
    }

    /// Phase-overlay clear. Drop any installed phase deny
    /// from the HTTP client. Pair with [`Self::set_phase_overlay_egress`].
    pub fn clear_phase_overlay_egress(&self) {
        self.http.clear_phase_overlay_deny();
    }

    /// Execute a tool by name with the given JSON arguments.
    pub async fn execute(&self, name: &str, arguments: &str) -> Result<ToolResult, AgentError> {
        let arg_str = if arguments.is_empty() {
            "{}"
        } else {
            arguments
        };
        let args: serde_json::Value = serde_json::from_str(arg_str)
            .map_err(|e| AgentError::Tool(format!("invalid arguments: {e}")))?;

        match name {
            "exec" => self.exec_recorded(&args).await,
            "read_file" => self.read_file(&args).await,
            "write_file" => self.write_file(&args).await,
            "list_files" => self.list_files(&args).await,
            "web_search" => self.web_search(&args).await,
            "http_request" => self.http_request(&args).await,
            "sqlite_query" => self.sqlite_query(&args).await,
            "memory_write" | "memory_read" | "memory_read_channel" => {
                let ctx = self.memory.read().ok().and_then(|g| g.clone());
                match ctx {
                    Some(ctx) => crate::memory_tool::execute(&ctx, name, &args).await,
                    None => Ok(ToolResult {
                        output: "memory is not configured for this agent".into(),
                        success: false,
                        sandbox: None,
                    }),
                }
            }
            "read_imported_chat" | "search_imported_chats" => {
                // No context attached means no import store was
                // installed for this agent. The tool reports that and
                // reads nothing, exactly as the memory tools do when
                // memory is unconfigured. This is what makes the tool
                // unreachable on a path that installs no store.
                match self.imported.read().ok().and_then(|g| g.clone()) {
                    Some(ctx) => crate::imported_tool::execute(&ctx, name, &args).await,
                    None => Ok(ToolResult {
                        output: "imported archives are not configured for this agent".into(),
                        success: false,
                        sandbox: None,
                    }),
                }
            }
            "generate_image" => self.generate_image(&args).await,
            _ => Err(AgentError::ToolNotFound(name.to_string())),
        }
    }

    /// `exec`, with the workspace walked before and after it when a
    /// history is set: the content each change replaced is kept, and
    /// one `WorkspaceChanged` row names the changes, or one
    /// `WorkspaceUnobserved` row says why they were not recorded.
    async fn exec_recorded(&self, args: &serde_json::Value) -> Result<ToolResult, AgentError> {
        let Some((history, audit)) = self.history_ctx() else {
            return self.exec_command(args).await;
        };
        let limits = crate::workspace_history::Limits::default();
        let walk = |history: Arc<crate::workspace_history::WorkspaceHistory>,
                    workspace: PathBuf| async move {
            tokio::task::spawn_blocking(move || history.snapshot(&workspace, &limits))
                .await
                .unwrap_or_else(|e| {
                    Err(crate::workspace_history::WalkError::Io(format!(
                        "the walk did not finish: {e}"
                    )))
                })
        };
        let before = walk(history.clone(), self.workspace.clone()).await;
        let result = self.exec_command(args).await;
        let unobserved = |reason: String| wirken_audit::SessionEvent::WorkspaceUnobserved {
            agent_id: audit.agent_id.clone(),
            tool: "exec".into(),
            reason,
        };
        match before {
            Err(e) => Self::record_workspace(&audit, unobserved(e.to_string())),
            Ok(before) => match walk(history, self.workspace.clone()).await {
                Err(e) => Self::record_workspace(&audit, unobserved(e.to_string())),
                Ok(after) => {
                    let diff = crate::workspace_history::diff(&before, &after);
                    if !diff.is_empty() {
                        Self::record_workspace(
                            &audit,
                            wirken_audit::SessionEvent::WorkspaceChanged {
                                agent_id: audit.agent_id.clone(),
                                tool: "exec".into(),
                                changes: diff.changes,
                                excluded: crate::workspace_history::EXCLUDED
                                    .iter()
                                    .map(|d| d.to_string())
                                    .collect(),
                                unobserved: diff.unobserved,
                            },
                        );
                    }
                }
            },
        }
        result
    }

    async fn exec_command(&self, args: &serde_json::Value) -> Result<ToolResult, AgentError> {
        let command = extract_exec_command(args)?;
        // The reach value is the runner's: a command that sets it would
        // print a value of its own, which is never read as reached.
        if crate::sandbox::sets_reach(&command) {
            return Err(AgentError::Tool(format!(
                "exec refused: the command sets {reach} itself. Every exec is given a fresh \
                 value in {reach}, and a harness shows it reached its assertion by printing \
                 that value (`echo \"${reach}\"`); a value the command sets is not the \
                 runner's and is never read as reached. Run it without setting {reach}.",
                reach = crate::sandbox::REACH_ENV
            )));
        }

        // Decided on the first call: a container under the runtime the
        // mode names, a refusal when that runtime cannot run one, or
        // the host when the operator set `off`.
        let chosen = self.sandbox().await;
        // Files are masked by the container's mounts, which only a
        // container has.
        if (!self.sandbox_config.masked_file_names.is_empty() || self.sandbox_config.hide_git)
            && !matches!(chosen, ExecSandbox::Container(_))
        {
            return Err(AgentError::Sandbox(format!(
                "exec refused: files are masked from this command, and sandbox mode {} runs \
                 no container to mask them in",
                self.sandbox_config.mode.config_name()
            )));
        }
        match chosen {
            ExecSandbox::Container(sandbox) => {
                let egress = self.sandbox_egress.read().ok().and_then(|g| g.clone());
                let resolver = self.credential_resolver.read().ok().and_then(|g| g.clone());
                let audit = self.http_audit.read().ok().and_then(|g| g.clone());
                let routes = crate::exec_credentials::routes(&self.exec_grants(), resolver, audit)
                    .map_err(|e| AgentError::Sandbox(format!("exec refused: {e}")))?;
                return sandbox
                    .exec_with(&command, &self.workspace, egress.as_ref(), routes)
                    .await;
            }
            ExecSandbox::Unavailable(status) => {
                return Err(AgentError::SandboxRuntimeUnavailable(Box::new(
                    status.clone(),
                )));
            }
            ExecSandbox::Host => {}
            ExecSandbox::Landlock => {
                // An allowlist is served on the command's own loopback;
                // open egress is not.
                let egress = self.sandbox_egress.read().ok().and_then(|g| g.clone());
                if egress.as_ref().is_some_and(|ctx| {
                    ctx.policy.mode == crate::sandbox_egress::SandboxEgressMode::Open
                }) {
                    return Err(AgentError::Sandbox(
                        "exec refused: sandbox mode landlock serves egress mode allowlist, and \
                         this channel's egress mode is open; set it to allowlist or none"
                            .into(),
                    ));
                }
            }
        }
        #[cfg(target_os = "linux")]
        let landlock_egress = match self.sandbox().await {
            ExecSandbox::Landlock => self
                .sandbox_egress
                .read()
                .ok()
                .and_then(|g| g.clone())
                .filter(|ctx| ctx.policy.mode.needs_proxy()),
            _ => None,
        };
        #[cfg(target_os = "linux")]
        let landlock = matches!(self.sandbox().await, ExecSandbox::Landlock);
        #[cfg(not(target_os = "linux"))]
        let landlock = false;

        // A granted credential is set by a route: a container's relay, or
        // under `landlock` the connects the gateway answers. A plain host
        // exec has neither.
        if !landlock && !self.exec_grants().is_empty() {
            return Err(AgentError::Sandbox(
                "exec refused: a credential is granted to this agent's exec, which reaches it \
                 only from a container or under sandbox mode landlock, and the sandbox mode \
                 runs it on the host"
                    .into(),
            ));
        }
        #[cfg(target_os = "linux")]
        let landlock_routes = if landlock {
            let resolver = self.credential_resolver.read().ok().and_then(|g| g.clone());
            let audit = self.http_audit.read().ok().and_then(|g| g.clone());
            crate::exec_credentials::routes(&self.exec_grants(), resolver, audit)
                .map_err(|e| AgentError::Sandbox(format!("exec refused: {e}")))?
        } else {
            None
        };
        // Host execution: reached only under `off`, which the match
        // above is the one way into.
        let resolved = self.sandbox_config.shell.resolve().ok_or_else(|| {
            AgentError::Tool(format!(
                "exec: no shell found for shell mode {:?}; install one of sh / powershell / cmd, or set `\"shell\"` in sandbox.json explicitly",
                self.sandbox_config.shell
            ))
        })?;

        let mut cmd = tokio::process::Command::new(&resolved.program);
        cmd.arg(resolved.arg_flag)
            .arg(&command)
            .current_dir(&self.workspace)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // The gateway's environment is not the command's. It can carry
        // the vault passphrase and anything else the operator exported
        // to start the gateway, so the command starts from nothing and
        // gets back only what a shell needs to find programs and run
        // them. Stdin is closed for the same reason: under
        // `wirken ask` it is the operator's terminal, where approval
        // answers are typed.
        host_exec_env(&mut cmd);
        let reach = crate::sandbox::reach_value();
        cmd.env(crate::sandbox::REACH_ENV, &reach);
        let assert_value = crate::sandbox::reach_value();
        cmd.env(crate::sandbox::ASSERT_ENV, &assert_value);
        // The gateway's raised limit on open files is its own.
        #[cfg(unix)]
        wirken_sandbox::open_files::restore_in_child(&mut cmd);
        // Under `landlock`: a private temporary directory, the workspace
        // as home, and the confinement applied in the child before it
        // execs. Held until the command ends.
        #[cfg(target_os = "linux")]
        let mut confined = if landlock {
            let held = crate::landlock_exec::Confined::new(
                &self.workspace,
                &self.sandbox_config,
                landlock_egress.is_some() || landlock_routes.is_some(),
            )
            .map_err(|e| AgentError::Sandbox(format!("exec refused: {e}")))?;
            held.prepare(&mut cmd);
            // The placeholders and base URLs, after the proxy variables:
            // the relay port is reached directly, its connects answered
            // with the credential route.
            for pair in landlock_routes.iter().flat_map(|r| r.env.iter()) {
                if let Some((name, value)) = pair.split_once('=') {
                    cmd.env(name, value);
                }
            }
            Some(held)
        } else {
            None
        };
        // Under an allowlist channel, this exec's broker, bound before
        // the command starts: the same decider, rows and operator
        // questions an exec container's sidecar asks through.
        // A granted credential's hosts are refused on the direct route,
        // as for a container; with no channel policy the mode is `none`
        // and the routes are all the command reaches.
        #[cfg(target_os = "linux")]
        let mut broker = if landlock_egress.is_some() || landlock_routes.is_some() {
            let ctx = landlock_egress.clone().unwrap_or_else(|| {
                crate::sandbox_egress::SandboxEgressContext {
                    policy: Default::default(),
                    attribution: Default::default(),
                    audit: None,
                    observed: Default::default(),
                    approval: None,
                }
            });
            let decider: std::sync::Arc<dyn wirken_sandbox::egress::EgressDecider> =
                match &landlock_routes {
                    Some(routes) => std::sync::Arc::new(crate::sandbox_egress::InjectedHosts {
                        inner: ctx,
                        hosts: routes.hosts.clone(),
                    }),
                    None => std::sync::Arc::new(ctx),
                };
            Some(
                crate::landlock_exec::EgressHold::bind(decider)
                    .await
                    .map_err(|e| AgentError::Sandbox(format!("exec refused: {e}")))?,
            )
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let _ = landlock;
        // The shell leads a process group of its own, so everything it
        // starts and does not move out of the group (`&`, `nohup`, a
        // double fork) can be ended with it. See `HostGroup`.
        #[cfg(unix)]
        cmd.process_group(0);
        let child = cmd
            .spawn()
            .map_err(|e| AgentError::Tool(format!("exec failed: {e}")))?;
        #[cfg(unix)]
        let _group = HostGroup(child.id());
        // The child's connects, answered from here until the command
        // ends.
        #[cfg(target_os = "linux")]
        if let (Some(held), Some(hold)) = (confined.as_mut(), broker.as_mut())
            && let Some(notify) = held.take_notify()
        {
            let notify = notify.map_err(|e| AgentError::Sandbox(format!("exec refused: {e}")))?;
            hold.serve(
                notify,
                Vec::new(),
                landlock_routes.as_ref().map(|r| r.route.clone()),
            )
            .await
            .map_err(|e| AgentError::Sandbox(format!("exec refused: {e}")))?;
        }
        #[cfg(target_os = "linux")]
        let _held = (confined, broker);

        // The same knob the container path reads, so a host exec
        // and a sandboxed one are cut at the same configured limit
        // and a test can drive the branch without waiting it out.
        // `SandboxConfig::default().timeout_secs` is 300, which is
        // the literal this replaced.
        let timeout = std::time::Duration::from_secs(self.sandbox_config.timeout_secs);
        let output = match tokio::time::timeout(timeout, child.wait_with_output()).await {
            Ok(result) => result.map_err(|e| AgentError::Tool(format!("exec failed: {e}")))?,
            Err(_) => {
                return Ok(ToolResult {
                    output: format!("Command timed out after {}s", timeout.as_secs()),
                    success: false,
                    sandbox: Some(wirken_audit::SandboxProvenance {
                        mode: self.sandbox_config.mode.label(),
                        runtime: wirken_audit::SandboxRuntimeLabel::Host,
                        container_id: None,
                        limits: self.sandbox_config.non_default_limits(),
                        timed_out: true,
                        reached: false,
                        asserted: false,
                        sanitizer_report: None,
                    }),
                });
            }
        };

        // B3: strip ANSI / C1 control sequences from the captured
        // stdout / stderr before either is fed back into the model
        // turn. The exec sink runs untrusted commands (a Tier 3
        // prompt approves each non-allowlisted verb); their output
        // is attacker-influenced text that gets injected verbatim
        // into the next LLM turn. A response carrying a fake `sudo`
        // prompt or window-title escape can otherwise confuse the
        // model about what ran.
        //
        // The audit chain sees the same stripped string because the
        // `SessionEvent::ToolResult` emit in `runtime.rs` clones
        // `output` from the value returned here. The strip drops
        // formatting and control bytes; printable character content
        // is preserved, so an auditor reviewing `audit.db` still
        // sees what files were listed, what stdout reported, etc.,
        // just without the color codes and cursor moves.
        let stdout = crate::ansi::strip_control_sequences(&String::from_utf8_lossy(&output.stdout));
        let (stdout, reached) = crate::sandbox::take_reach(&stdout, &reach);
        let (stdout, asserted) = crate::sandbox::take_reach(&stdout, &assert_value);
        let stderr = crate::ansi::strip_control_sequences(&String::from_utf8_lossy(&output.stderr));

        Ok(ToolResult {
            output: crate::sandbox::exec_output(&stdout, &stderr),
            success: output.status.success(),
            // Reached only when the operator set `"mode":"off"`: the
            // branch above refuses rather than falling back, so a
            // host row cannot be a sandbox that quietly failed open.
            sandbox: Some(wirken_audit::SandboxProvenance {
                mode: self.sandbox_config.mode.label(),
                runtime: wirken_audit::SandboxRuntimeLabel::Host,
                container_id: None,
                limits: self.sandbox_config.non_default_limits(),
                timed_out: false,
                reached,
                asserted,
                sanitizer_report: None,
            }),
        })
    }

    async fn read_file(&self, args: &serde_json::Value) -> Result<ToolResult, AgentError> {
        let path_str = args["path"]
            .as_str()
            .ok_or_else(|| AgentError::Tool("missing 'path' argument".into()))?
            .to_string();
        let request = crate::read_page::PageRequest::from_args(args).map_err(AgentError::Tool)?;

        let dir = self.workspace_dir.clone();
        let path_for_err = path_str.clone();
        let result = tokio::task::spawn_blocking(move || dir.read_to_string(&path_str))
            .await
            .map_err(|e| AgentError::Tool(format!("read_file join: {e}")))?;

        match result {
            Ok(content) => match crate::read_page::page(&path_for_err, &content, request) {
                Ok(output) => Ok(ToolResult {
                    output,
                    success: true,
                    sandbox: None,
                }),
                Err(output) => Ok(ToolResult {
                    output,
                    success: false,
                    sandbox: None,
                }),
            },
            Err(e) => Ok(ToolResult {
                output: format!("Error reading {path_for_err}: {e}"),
                success: false,
                sandbox: None,
            }),
        }
    }

    /// `read_file` as it ran before it took `offset` and `limit`: the
    /// whole file, cut at 64,000 bytes, with any other argument ignored.
    /// `sessions verify` re-executes a read recorded under that tool with
    /// this, so the comparison is against what the tool then returned.
    pub async fn read_file_legacy(&self, arguments: &str) -> Result<ToolResult, AgentError> {
        let args: serde_json::Value = serde_json::from_str(arguments)
            .map_err(|e| AgentError::Tool(format!("invalid arguments: {e}")))?;
        let path_str = args["path"]
            .as_str()
            .ok_or_else(|| AgentError::Tool("missing 'path' argument".into()))?
            .to_string();
        let dir = self.workspace_dir.clone();
        let path_for_err = path_str.clone();
        let result = tokio::task::spawn_blocking(move || dir.read_to_string(&path_str))
            .await
            .map_err(|e| AgentError::Tool(format!("read_file join: {e}")))?;
        Ok(match result {
            Ok(content) => ToolResult {
                output: crate::read_page::legacy_whole_file(&content),
                success: true,
                sandbox: None,
            },
            Err(e) => ToolResult {
                output: format!("Error reading {path_for_err}: {e}"),
                success: false,
                sandbox: None,
            },
        })
    }

    async fn write_file(&self, args: &serde_json::Value) -> Result<ToolResult, AgentError> {
        let path_str = args["path"]
            .as_str()
            .ok_or_else(|| AgentError::Tool("missing 'path' argument".into()))?
            .to_string();
        let content = args["content"]
            .as_str()
            .ok_or_else(|| AgentError::Tool("missing 'content' argument".into()))?
            .to_string();

        let dir = self.workspace_dir.clone();
        let path_for_err = path_str.clone();
        let content_len = content.len();
        let history = self.history_ctx();
        let keeps = history.as_ref().map(|(h, _)| h.clone());
        let result = tokio::task::spawn_blocking(move || {
            // The content this write replaces is kept first. One that
            // cannot be kept stops the write: nothing is overwritten that
            // a rollback could not put back.
            let replaced = match &keeps {
                Some(history) => Some(keep_replaced(history, &dir, &path_str)?),
                None => None,
            };
            if let Some(parent) = std::path::Path::new(&path_str).parent()
                && !parent.as_os_str().is_empty()
            {
                dir.create_dir_all(parent)?;
            }
            dir.write(&path_str, content.as_bytes())?;
            Ok::<_, std::io::Error>(replaced.map(|replaced| (replaced, content)))
        })
        .await
        .map_err(|e| AgentError::Tool(format!("write_file join: {e}")))?;

        let result = result.map(|written| {
            if let (Some((replaced, content)), Some((_, audit))) = (written, &history) {
                Self::record_write(
                    audit,
                    "write_file",
                    &path_for_err,
                    replaced,
                    content.as_bytes(),
                );
            }
        });

        match result {
            Ok(()) => Ok(ToolResult {
                output: format!("Wrote {content_len} bytes to {path_for_err}"),
                success: true,
                sandbox: None,
            }),
            Err(e) => Ok(ToolResult {
                output: format!("Error writing {path_for_err}: {e}"),
                success: false,
                sandbox: None,
            }),
        }
    }

    async fn list_files(&self, args: &serde_json::Value) -> Result<ToolResult, AgentError> {
        let path_str = args
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or(".")
            .to_string();

        let dir = self.workspace_dir.clone();
        let path_for_err = path_str.clone();
        let result = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<String>> {
            let mut names = Vec::new();
            for entry in dir.read_dir(&path_str)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().to_string();
                let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
                if is_dir {
                    names.push(format!("{name}/"));
                } else {
                    names.push(name);
                }
            }
            names.sort();
            Ok(names)
        })
        .await
        .map_err(|e| AgentError::Tool(format!("list_files join: {e}")))?;

        match result {
            Ok(names) => Ok(ToolResult {
                output: names.join("\n"),
                success: true,
                sandbox: None,
            }),
            Err(e) => Ok(ToolResult {
                output: format!("Error listing {path_for_err}: {e}"),
                success: false,
                sandbox: None,
            }),
        }
    }

    async fn web_search(&self, args: &serde_json::Value) -> Result<ToolResult, AgentError> {
        let query = args["query"]
            .as_str()
            .ok_or_else(|| AgentError::Tool("missing 'query' argument".into()))?;

        let max_results = args
            .get("num_results")
            .and_then(|v| v.as_u64())
            .unwrap_or(5)
            .min(10) as usize;

        let resp = self
            .http
            .post("https://html.duckduckgo.com/html/")
            .await
            .map_err(map_http_access_denied)?
            .header("User-Agent", "Wirken/1.0")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(format!("q={}", urlencoding_encode(query)))
            .send()
            .await
            .map_err(|e| AgentError::Tool(format!("web search failed: {e}")))?;

        if !resp.status().is_success() {
            return Ok(ToolResult {
                output: format!("Search failed: HTTP {}", resp.status()),
                success: false,
                sandbox: None,
            });
        }

        let body = read_capped(resp).await?;
        let html = String::from_utf8(body)
            .map_err(|e| AgentError::Tool(format!("response not utf-8: {e}")))?;

        let results = parse_ddg_html(&html, max_results);

        if results.is_empty() {
            return Ok(ToolResult {
                output: format!("No results found for '{query}'."),
                success: true,
                sandbox: None,
            });
        }

        let mut output = String::new();
        for (i, r) in results.iter().enumerate() {
            output.push_str(&format!("{}. {}\n   {}\n", i + 1, r.title, r.url));
            if !r.snippet.is_empty() {
                output.push_str(&format!("   {}\n", r.snippet));
            }
            output.push('\n');
        }

        Ok(ToolResult {
            output,
            success: true,
            sandbox: None,
        })
    }

    /// The `http_request` built-in tool. Thin wrapper: reads the
    /// injected resolver + audit context and delegates to
    /// [`crate::http_tool::execute`], which owns URL validation,
    /// credential injection, redaction, response cap, and the audit row.
    /// Credential/method/POST-path scoping is gated upstream in
    /// `runtime.rs` before this runs.
    async fn http_request(&self, args: &serde_json::Value) -> Result<ToolResult, AgentError> {
        if let Err(over) = self.take_http_rate(args["url"].as_str().unwrap_or_default()) {
            return Ok(ToolResult {
                output: over,
                success: false,
                sandbox: None,
            });
        }
        let resolver = self.credential_resolver.read().ok().and_then(|g| g.clone());
        // A poisoned lock would read as no audit context, and the
        // request would run with no row.
        let Ok(audit) = self.http_audit.read().map(|g| g.clone()) else {
            return Ok(ToolResult {
                output: "http_request refused: its audit context is unavailable".into(),
                success: false,
                sandbox: None,
            });
        };
        crate::http_tool::execute(&self.http, resolver.as_ref(), audit.as_ref(), args).await
    }

    /// Run a named query against the zirkel kept-items database.
    ///
    /// Trust posture: the LLM does not write SQL. It picks one of a
    /// small set of named queries and fills typed parameters; the
    /// tool runs the parameterized SQL the librarian skill committed
    /// to. Free-form SQL would let the LLM hallucinate column names,
    /// construct unbounded scans, or drift from the query shape the
    /// audit log expects.
    ///
    /// The DB connection is opened with `SQLITE_OPEN_READ_ONLY`, so
    /// a write attempt is refused at the connection layer (not by
    /// string-pattern checks on the SQL). Caller must have set
    /// `zirkel_db_path` via [`Self::set_zirkel_db_path`]; otherwise
    /// the tool returns a clear error.
    ///
    /// Output is structured JSON. The librarian skill body
    /// instructs the LLM to render rows verbatim — title, source,
    /// date, url — without paraphrase. That's how retrieval-only
    /// becomes structural rather than aspirational.
    async fn sqlite_query(&self, args: &serde_json::Value) -> Result<ToolResult, AgentError> {
        let Some(db_path) = self.zirkel_db_path.clone() else {
            return Ok(ToolResult {
                output: "sqlite_query is not configured for this agent (no zirkel database path bound). \
                         Bind a librarian skill on an agent whose static config sets zirkel_db_path."
                    .into(),
                success: false,
                sandbox: None,
            });
        };

        let query_name = args
            .get("query")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AgentError::Tool("missing required 'query' parameter".into()))?
            .to_string();
        let params = args
            .get("params")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));

        // Run blocking SQLite ops on a tokio blocking task so the
        // async runtime isn't held up by file I/O.
        let result =
            tokio::task::spawn_blocking(move || run_named_query(&db_path, &query_name, &params))
                .await
                .map_err(|e| AgentError::Tool(format!("sqlite_query task panic: {e}")))?;

        match result {
            Ok(rows_json) => Ok(ToolResult {
                output: rows_json,
                success: true,
                sandbox: None,
            }),
            Err(e) => Ok(ToolResult {
                output: format!("sqlite_query error: {e}"),
                success: false,
                sandbox: None,
            }),
        }
    }

    async fn generate_image(&self, args: &serde_json::Value) -> Result<ToolResult, AgentError> {
        let provider = self.config.provider.as_deref().unwrap_or("unknown");
        if !matches!(provider, "openai" | "custom") {
            return Ok(ToolResult {
                output: format!(
                    "Image generation not supported for provider '{provider}'. \
                     Use an OpenAI-compatible provider, or use the exec tool with curl."
                ),
                success: false,
                sandbox: None,
            });
        }

        let from_source = match &self.config.api_key_source {
            Some(source) => match source.key() {
                Ok(key) => Some(key),
                Err(why) => {
                    return Ok(ToolResult {
                        output: format!("Image generation has no usable API key: {why}"),
                        success: false,
                        sandbox: None,
                    });
                }
            },
            None => None,
        };
        let api_key = match from_source.as_deref().or(self.config.api_key.as_deref()) {
            Some(k) => k,
            None => {
                return Ok(ToolResult {
                    output: "Image generation requires an API key.".into(),
                    success: false,
                    sandbox: None,
                });
            }
        };

        let base_url = self
            .config
            .base_url
            .as_deref()
            .unwrap_or("https://api.openai.com/v1");

        let prompt = args["prompt"]
            .as_str()
            .ok_or_else(|| AgentError::Tool("missing 'prompt' argument".into()))?;

        let size = args
            .get("size")
            .and_then(|v| v.as_str())
            .unwrap_or("1024x1024");

        let filename = args
            .get("filename")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("img_{}", uuid::Uuid::new_v4()));

        let url = format!("{base_url}/images/generations");
        let body = serde_json::json!({
            "model": "dall-e-3",
            "prompt": prompt,
            "n": 1,
            "size": size,
            "response_format": "b64_json",
        });

        let resp = self
            .http
            .post(&url)
            .await
            .map_err(map_http_access_denied)?
            .header("Authorization", format!("Bearer {api_key}"))
            .json(&body)
            .send()
            .await
            .map_err(|e| AgentError::Tool(format!("image generation request failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Ok(ToolResult {
                output: format!("Image generation failed: HTTP {status}: {body}"),
                success: false,
                sandbox: None,
            });
        }

        let body = read_capped(resp).await?;
        let resp_json: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| AgentError::Tool(format!("parse image response: {e}")))?;

        let b64_data = resp_json
            .get("data")
            .and_then(|d| d.as_array())
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("b64_json"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| AgentError::Tool("no image data in response".into()))?;

        let image_bytes = base64::engine::general_purpose::STANDARD
            .decode(b64_data)
            .map_err(|e| AgentError::Tool(format!("decode image: {e}")))?;

        // Save to workspace/generated_images/. Open that directory
        // as a sub-capability so the filename cannot escape it via
        // `../`, an absolute path, or a symlink staged by `exec`.
        // cap-std's `Dir::create_dir_all` + `open_dir` + `write`
        // path is enforced by openat2(RESOLVE_BENEATH) on Linux and
        // equivalent semantics on macOS/Windows.
        let dir = self.workspace_dir.clone();
        let filename_for_err = filename.clone();
        let bytes_len = image_bytes.len();
        let history = self.history_ctx();
        let keeps = history.as_ref().map(|(h, _)| h.clone());
        let write_result =
            tokio::task::spawn_blocking(move || -> std::io::Result<(Option<Replaced>, Vec<u8>)> {
                dir.create_dir_all("generated_images")?;
                let leaf = format!("{filename}.png");
                // What the image replaces is kept first, as for
                // `write_file`.
                let replaced = match &keeps {
                    Some(history) => Some(keep_replaced(
                        history,
                        &dir,
                        &format!("generated_images/{leaf}"),
                    )?),
                    None => None,
                };
                let images_dir = dir.open_dir("generated_images")?;
                images_dir.write(&leaf, &image_bytes)?;
                Ok((replaced, image_bytes))
            })
            .await
            .map_err(|e| AgentError::Tool(format!("generate_image join: {e}")))?;
        let (replaced, image_bytes) = write_result
            .map_err(|e| AgentError::Tool(format!("write image {filename_for_err}: {e}")))?;
        if let (Some(replaced), Some((_, audit))) = (replaced, &history) {
            Self::record_write(
                audit,
                "generate_image",
                &format!("generated_images/{filename_for_err}.png"),
                replaced,
                &image_bytes,
            );
        }

        let file_path = self
            .workspace
            .join("generated_images")
            .join(format!("{filename_for_err}.png"));

        Ok(ToolResult {
            output: format!("Image saved to {} ({bytes_len} bytes)", file_path.display()),
            success: true,
            sandbox: None,
        })
    }
}

struct SearchResult {
    title: String,
    url: String,
    snippet: String,
}

/// The complete set of query names `sqlite_query` accepts. Closed by
/// construction: there is no path that takes SQL.
///
/// Load-bearing for the read-sensitivity classifier, which marks
/// `sqlite_query` non-restricting because these six can only address
/// the zirkel corpus schema and the handle is read-only. Widening this
/// set, or adding a path that accepts SQL, invalidates that
/// classification. `tool_to_read_sensitivity` points back here, and
/// `sqlite_query_accepts_exactly_the_corpus_query_names` fails if the
/// set changes.
pub const KNOWN_ZIRKEL_QUERIES: &[&str] = &[
    "kept_recent",
    "kept_by_keyword",
    "kept_by_theme",
    "kept_by_source",
    "kept_in_run",
    "recent_themes",
];

/// Run one of the librarian's named queries against the zirkel
/// database. Read-only by construction (`SQLITE_OPEN_READ_ONLY`);
/// caller has already verified that the path is configured.
///
/// Each branch hardcodes the SQL, so the LLM cannot inject column
/// names or join shape. Parameters are bound positionally so a
/// hostile param value (which a typo'd name could synthesize)
/// cannot escape into the query body.
///
/// Result is JSON-serialized as `{"rows": [...], "count": N}` for
/// item-shaped queries, or `{"themes": [...], "count": N}` for the
/// `recent_themes` query. The librarian skill body tells the LLM
/// which key to read and to relay rows verbatim (title, source,
/// date, url) without paraphrase.
fn run_named_query(
    db_path: &Path,
    query_name: &str,
    params: &serde_json::Value,
) -> Result<String, String> {
    let conn = rusqlite::Connection::open_with_flags(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("open zirkel db: {e}"))?;

    match query_name {
        "kept_recent" => kept_recent(&conn, params),
        "kept_by_keyword" => kept_by_keyword(&conn, params),
        "kept_by_theme" => kept_by_theme(&conn, params),
        "kept_by_source" => kept_by_source(&conn, params),
        "kept_in_run" => kept_in_run(&conn, params),
        "recent_themes" => recent_themes(&conn, params),
        other => Err(format!(
            "unknown named query '{other}'. Known: {}",
            KNOWN_ZIRKEL_QUERIES.join(", ")
        )),
    }
}

/// Cap on rows returned per query. Bounds the response payload so
/// a query that would otherwise return thousands of rows stays
/// manageable for the LLM's context. The librarian skill explains
/// this to the operator: "if you want everything, narrow the
/// query."
const KEPT_ROW_LIMIT: i64 = 100;
const THEMES_ROW_LIMIT: i64 = 50;

fn kept_recent(conn: &rusqlite::Connection, params: &serde_json::Value) -> Result<String, String> {
    let days = extract_days(params, 7);
    let mut stmt = conn
        .prepare(
            "SELECT c.title, c.source_name, c.url, COALESCE(c.published_at, '') AS pub_date, \
                    COALESCE(c.llm_why_surfaced, '') AS why, \
                    d.resolved_at AS kept_at, COALESCE(t.name, '') AS theme \
             FROM digest_items di \
             JOIN candidates c ON c.id = di.candidate_id \
             JOIN digests d ON d.id = di.digest_id \
             LEFT JOIN themes t ON t.id = c.cluster_id \
             WHERE di.decision = 'kept' \
               AND d.resolved_at IS NOT NULL \
               AND d.resolved_at >= datetime('now', ?1 || ' days') \
             ORDER BY d.resolved_at DESC, c.llm_relevance_score DESC \
             LIMIT ?2",
        )
        .map_err(|e| format!("prepare kept_recent: {e}"))?;
    let days_arg = format!("-{days}");
    let rows = collect_kept_rows(&mut stmt, rusqlite::params![days_arg, KEPT_ROW_LIMIT])?;
    Ok(serialize_rows("rows", rows))
}

fn kept_by_keyword(
    conn: &rusqlite::Connection,
    params: &serde_json::Value,
) -> Result<String, String> {
    let term = extract_required_string(params, "term")?;
    let pattern = format!("%{}%", term.to_lowercase());
    let mut stmt = conn
        .prepare(
            "SELECT c.title, c.source_name, c.url, COALESCE(c.published_at, '') AS pub_date, \
                    COALESCE(c.llm_why_surfaced, '') AS why, \
                    d.resolved_at AS kept_at, COALESCE(t.name, '') AS theme \
             FROM digest_items di \
             JOIN candidates c ON c.id = di.candidate_id \
             JOIN digests d ON d.id = di.digest_id \
             LEFT JOIN themes t ON t.id = c.cluster_id \
             WHERE di.decision = 'kept' \
               AND d.resolved_at IS NOT NULL \
               AND (LOWER(c.title) LIKE ?1 OR LOWER(c.body) LIKE ?1) \
             ORDER BY d.resolved_at DESC \
             LIMIT ?2",
        )
        .map_err(|e| format!("prepare kept_by_keyword: {e}"))?;
    let rows = collect_kept_rows(&mut stmt, rusqlite::params![pattern, KEPT_ROW_LIMIT])?;
    Ok(serialize_rows("rows", rows))
}

fn kept_by_theme(
    conn: &rusqlite::Connection,
    params: &serde_json::Value,
) -> Result<String, String> {
    let theme = extract_required_string(params, "theme")?;
    let mut stmt = conn
        .prepare(
            "SELECT c.title, c.source_name, c.url, COALESCE(c.published_at, '') AS pub_date, \
                    COALESCE(c.llm_why_surfaced, '') AS why, \
                    d.resolved_at AS kept_at, t.name AS theme \
             FROM digest_items di \
             JOIN candidates c ON c.id = di.candidate_id \
             JOIN digests d ON d.id = di.digest_id \
             JOIN themes t ON t.id = c.cluster_id \
             WHERE di.decision = 'kept' \
               AND d.resolved_at IS NOT NULL \
               AND LOWER(t.name) = LOWER(?1) \
             ORDER BY d.resolved_at DESC \
             LIMIT ?2",
        )
        .map_err(|e| format!("prepare kept_by_theme: {e}"))?;
    let rows = collect_kept_rows(&mut stmt, rusqlite::params![theme, KEPT_ROW_LIMIT])?;
    Ok(serialize_rows("rows", rows))
}

fn kept_by_source(
    conn: &rusqlite::Connection,
    params: &serde_json::Value,
) -> Result<String, String> {
    let source = extract_required_string(params, "source")?;
    let mut stmt = conn
        .prepare(
            "SELECT c.title, c.source_name, c.url, COALESCE(c.published_at, '') AS pub_date, \
                    COALESCE(c.llm_why_surfaced, '') AS why, \
                    d.resolved_at AS kept_at, COALESCE(t.name, '') AS theme \
             FROM digest_items di \
             JOIN candidates c ON c.id = di.candidate_id \
             JOIN digests d ON d.id = di.digest_id \
             LEFT JOIN themes t ON t.id = c.cluster_id \
             WHERE di.decision = 'kept' \
               AND d.resolved_at IS NOT NULL \
               AND c.source_name = ?1 \
             ORDER BY d.resolved_at DESC \
             LIMIT ?2",
        )
        .map_err(|e| format!("prepare kept_by_source: {e}"))?;
    let rows = collect_kept_rows(&mut stmt, rusqlite::params![source, KEPT_ROW_LIMIT])?;
    Ok(serialize_rows("rows", rows))
}

fn kept_in_run(conn: &rusqlite::Connection, params: &serde_json::Value) -> Result<String, String> {
    let run_id = extract_required_string(params, "run_id")?;
    let mut stmt = conn
        .prepare(
            "SELECT c.title, c.source_name, c.url, COALESCE(c.published_at, '') AS pub_date, \
                    COALESCE(c.llm_why_surfaced, '') AS why, \
                    d.resolved_at AS kept_at, COALESCE(t.name, '') AS theme \
             FROM digest_items di \
             JOIN candidates c ON c.id = di.candidate_id \
             JOIN digests d ON d.id = di.digest_id \
             LEFT JOIN themes t ON t.id = c.cluster_id \
             WHERE di.decision = 'kept' \
               AND c.run_id = ?1 \
             ORDER BY c.llm_relevance_score DESC, c.id ASC \
             LIMIT ?2",
        )
        .map_err(|e| format!("prepare kept_in_run: {e}"))?;
    let rows = collect_kept_rows(&mut stmt, rusqlite::params![run_id, KEPT_ROW_LIMIT])?;
    Ok(serialize_rows("rows", rows))
}

fn recent_themes(
    conn: &rusqlite::Connection,
    params: &serde_json::Value,
) -> Result<String, String> {
    let days = extract_days(params, 7);
    let mut stmt = conn
        .prepare(
            "SELECT name, member_count, run_id, created_at \
             FROM themes \
             WHERE created_at >= datetime('now', ?1 || ' days') \
             ORDER BY created_at DESC, member_count DESC \
             LIMIT ?2",
        )
        .map_err(|e| format!("prepare recent_themes: {e}"))?;
    let days_arg = format!("-{days}");
    let mut rows: Vec<serde_json::Value> = Vec::new();
    let mapped = stmt
        .query_map(rusqlite::params![days_arg, THEMES_ROW_LIMIT], |row| {
            Ok(serde_json::json!({
                "name": row.get::<_, String>(0)?,
                "member_count": row.get::<_, i64>(1)?,
                "run_id": row.get::<_, String>(2)?,
                "created_at": row.get::<_, String>(3)?,
            }))
        })
        .map_err(|e| format!("query recent_themes: {e}"))?;
    for r in mapped {
        rows.push(r.map_err(|e| format!("read theme row: {e}"))?);
    }
    Ok(serialize_rows("themes", rows))
}

/// Build the JSON envelope the LLM sees. Always includes `count`
/// so the librarian skill body can say "you have 5 items kept this
/// week" without relying on the LLM to count an array.
fn serialize_rows(key: &str, rows: Vec<serde_json::Value>) -> String {
    let count = rows.len();
    let envelope = serde_json::json!({
        key: rows,
        "count": count,
    });
    serde_json::to_string(&envelope).unwrap_or_else(|_| "{}".to_string())
}

fn collect_kept_rows<P: rusqlite::Params>(
    stmt: &mut rusqlite::Statement<'_>,
    params: P,
) -> Result<Vec<serde_json::Value>, String> {
    let mapped = stmt
        .query_map(params, |row| {
            Ok(serde_json::json!({
                "title": row.get::<_, String>(0)?,
                "source": row.get::<_, String>(1)?,
                "url": row.get::<_, String>(2)?,
                "date": row.get::<_, String>(3)?,
                "why_surfaced": row.get::<_, String>(4)?,
                "kept_at": row.get::<_, String>(5)?,
                "theme": row.get::<_, String>(6)?,
            }))
        })
        .map_err(|e| format!("query: {e}"))?;
    let mut out = Vec::new();
    for r in mapped {
        out.push(r.map_err(|e| format!("read row: {e}"))?);
    }
    Ok(out)
}

fn extract_days(params: &serde_json::Value, default_days: i64) -> i64 {
    params
        .get("days")
        .and_then(|v| v.as_i64())
        .filter(|n| *n > 0 && *n <= 365)
        .unwrap_or(default_days)
}

fn extract_required_string(params: &serde_json::Value, name: &str) -> Result<String, String> {
    let s = params
        .get(name)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("missing required parameter '{name}' (expected string)"))?
        .trim()
        .to_string();
    if s.is_empty() {
        return Err(format!("parameter '{name}' must not be empty"));
    }
    Ok(s)
}

/// Map an [`crate::egress::HttpAccessDenied`] from the wrapped HTTP
/// client into an [`AgentError`]. The agent's tool dispatcher
/// intercepts both variants and emits the appropriate
/// `SkillPermissionDenied` audit event before surfacing a non-success
/// `ToolResult`. The agent-tool case (web_search / generate_image)
/// runs with an unrestricted rate limit by default so the
/// `RateLimit` arm only fires when an operator has deliberately
/// installed a stricter config.
fn map_http_access_denied(e: crate::egress::HttpAccessDenied) -> AgentError {
    match e {
        crate::egress::HttpAccessDenied::Egress(d) => AgentError::EgressDenied(d),
        crate::egress::HttpAccessDenied::RateLimit(d) => AgentError::Tool(format!("{d}")),
        e @ crate::egress::HttpAccessDenied::Resolution { .. } => AgentError::Tool(e.to_string()),
    }
}

/// Parse DuckDuckGo HTML Lite search results.
fn parse_ddg_html(html: &str, max: usize) -> Vec<SearchResult> {
    let mut results = Vec::new();

    // DuckDuckGo HTML Lite results are in <a class="result__a"> for title/URL
    // and <a class="result__snippet"> for snippets.
    for chunk in html.split("result__body") {
        if results.len() >= max {
            break;
        }

        let title_url = extract_between(chunk, "result__a\" href=\"", "\"");
        let title_text = extract_between(chunk, "result__a\"", "</a>");
        let snippet = extract_between(chunk, "result__snippet", "</a>");

        if let (Some(url), Some(raw_title)) = (title_url, title_text) {
            // Clean the title text (remove the tag close >)
            let title = raw_title
                .split_once('>')
                .map(|(_, t)| t)
                .unwrap_or(raw_title);
            let title = strip_html_tags(title).trim().to_string();

            let snippet = snippet
                .map(|s| {
                    let s = s.split_once('>').map(|(_, t)| t).unwrap_or(s);
                    strip_html_tags(s).trim().to_string()
                })
                .unwrap_or_default();

            if !title.is_empty() && !url.is_empty() {
                // DuckDuckGo wraps URLs in a redirect — extract the actual URL
                let actual_url = if let Some(rest) = url.strip_prefix("//duckduckgo.com/l/?uddg=") {
                    urlencoding_decode(rest.split('&').next().unwrap_or(rest))
                } else {
                    url.to_string()
                };

                results.push(SearchResult {
                    title,
                    url: actual_url,
                    snippet,
                });
            }
        }
    }

    results
}

#[allow(
    clippy::string_slice,
    reason = "both offsets come from str::find, so they are char boundaries"
)]
fn extract_between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let start_idx = text.find(start)? + start.len();
    let remaining = &text[start_idx..];
    let end_idx = remaining.find(end)?;
    Some(&remaining[..end_idx])
}

fn strip_html_tags(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => result.push(c),
            _ => {}
        }
    }
    // Decode common HTML entities
    result
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&nbsp;", " ")
}

fn urlencoding_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                String::from(b as char)
            }
            b' ' => "+".to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn urlencoding_decode(s: &str) -> String {
    let mut result = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(byte) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
        {
            result.push(byte);
            i += 3;
            continue;
        }
        result.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&result).into_owned()
}

/// What a `write_file` replaced.
enum Replaced {
    /// The hash of the file it replaced, kept; `None` when there was no
    /// file.
    Content(Option<String>),
    /// A file larger than a history keeps, or not a regular file.
    Unkept,
}

/// Keep the content at `path` before a write replaces it. An error
/// means it could not be kept, and the write does not happen.
fn keep_replaced(
    history: &crate::workspace_history::WorkspaceHistory,
    dir: &cap_std::fs::Dir,
    path: &str,
) -> std::io::Result<Replaced> {
    let meta = match dir.symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Replaced::Content(None)),
        Err(e) => return Err(e),
    };
    if !meta.is_file() || meta.len() > crate::workspace_history::Limits::default().file_bytes {
        return Ok(Replaced::Unkept);
    }
    let content = dir.read(path)?;
    let (sha256, _) = history.keep(&content).map_err(|e| {
        std::io::Error::other(format!("the content it replaces could not be kept: {e}"))
    })?;
    Ok(Replaced::Content(Some(sha256)))
}

/// Extract the shell command string from an `exec` tool call's args.
/// Accepts either `command: "curl foo"` (string) or
/// `command: ["curl", "foo"]` (array of strings, space-joined for
/// both tier classification and sandbox execution).
///
/// Returns an error for missing, null, object, or array-with-
/// non-string-elements forms. This matters for tier enforcement:
/// the pre-fix code swallowed non-string `command` via `as_str()`,
/// yielding an empty pattern that fell through to Tier 2 even for
/// high-risk prefixes like `curl` or `ssh`.
pub fn extract_exec_command(args: &serde_json::Value) -> Result<String, AgentError> {
    match args.get("command") {
        Some(serde_json::Value::String(s)) => Ok(s.clone()),
        Some(serde_json::Value::Array(items)) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                match item.as_str() {
                    Some(s) => parts.push(s.to_string()),
                    None => {
                        return Err(AgentError::Tool(
                            "exec.command array must contain only strings".into(),
                        ));
                    }
                }
            }
            Ok(parts.join(" "))
        }
        Some(_) => Err(AgentError::Tool(
            "exec.command must be a string or array of strings".into(),
        )),
        None => Err(AgentError::Tool("missing 'command' argument".into())),
    }
}

/// Shell metacharacters that turn the command into a chained or
/// stdin-fed expression. Any of these in the raw command string lets
/// an allowlisted lead token (`echo`, `cat`, `pwd`, ...) hand control
/// to a non-allowlisted verb downstream of the tier classifier — for
/// example `echo "rm -rf /" | bash`, `pwd && curl evil.com`, or a
/// multi-line command body fed to a shell. The presence of any of
/// these forces the action to a sentinel pattern that cannot match
/// [`wirken_gateway::permissions::TIER2_ALLOWLIST`], so the tier
/// resolver lands on Tier 3 ("always prompt").
///
/// `&&` / `||` / `>>` / `<<` are covered by their single-char prefixes
/// (`&`, `|`, `>`, `<`).
///
/// Edge case not handled here: a bare shell binary as argv (`bash`
/// alone, no metacharacters, no script argument) executes whatever
/// stdin is piped to it. argv-only inspection cannot see the stdin
/// source. In practice the producer would itself contain a
/// metacharacter and be caught by this list; pure argv-only `bash`
/// with externally-attached stdin is not a shape the agent can
/// produce through `exec`.
const SHELL_METACHARS: &[&str] = &["|", ";", "&", "$(", "`", ">", "<", "\n"];

/// Sentinel pattern returned for commands containing shell
/// metacharacters. Not a real verb, not on the allowlist, so
/// [`Action::tier`] resolves it to Tier 3 and `approve_by_key`
/// refuses to store an approval for it. The leading `:` keeps it
/// from colliding with any plausible binary name.
const PIPELINE_SENTINEL: &str = ":pipeline:";

/// The action an `exec` a command rule says to ask about is gated as:
/// Tier 3, never stored, so the operator is asked each time.
pub fn always_asked_exec() -> Action {
    Action::ShellExec {
        pattern: PIPELINE_SENTINEL.to_string(),
    }
}

/// How confidential the data a tool reads is, for the purpose of
/// deciding whether a session that has read it may still egress
/// freely.
///
/// This is a **confidentiality** axis: it marks what the session has
/// seen that should not leave. It is deliberately not a trust axis.
/// "Did this session read something untrustworthy" is a different
/// question, answered by the injection detector, and a trust
/// dimension would be a second field here rather than a reuse of
/// this one.
///
/// The variants are **unordered**. Declaration order carries no rank,
/// there is no lattice, and there is no max-level reduction: session
/// state is a set of labels, and the only question asked of it is
/// which members return `true` from [`Self::restricts_egress`].
/// `Ord` is deliberately not derived so no caller can read a
/// precedence that was never designed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadSensitivity {
    /// Content the gateway itself fetched from the public network.
    /// Not a confidentiality concern on the way out.
    AggregatedExternal,
    /// This channel's own memory entries.
    ChannelMemory,
    /// Another channel's memory entries: a different trust zone.
    CrossChannelMemory,
    /// Content out of an imported archive: another account's whole
    /// conversation history, message text, attachment text and
    /// project-document text alike. All three are conversation
    /// content, so all three carry this label rather than the file
    /// ones carrying something lesser.
    ImportedArchive,
    /// The operator's workspace files.
    Workspace,
    /// What an `exec` command printed: whatever it could read.
    ExecOutput,
    /// What an MCP server's tool returned.
    McpOutput,
    /// A response to an `http_request` that carried a credential.
    CredentialedResponse,
}

impl ReadSensitivity {
    /// Whether observing this source restricts the session's egress.
    /// Only `AggregatedExternal` does not, because it is already
    /// public by construction.
    pub fn restricts_egress(self) -> bool {
        !matches!(self, Self::AggregatedExternal)
    }

    /// Stable label for audit rows.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AggregatedExternal => "aggregated_external",
            Self::ChannelMemory => "channel_memory",
            Self::CrossChannelMemory => "cross_channel_memory",
            Self::ImportedArchive => "imported_archive",
            Self::Workspace => "workspace",
            Self::ExecOutput => "exec_output",
            Self::McpOutput => "mcp_output",
            Self::CredentialedResponse => "credentialed_response",
        }
    }

    /// The label [`Self::as_str`] wrote. An unknown label reads as
    /// `Workspace`, the most restricting, so a row this build cannot
    /// place never leaves a session looking clean.
    pub fn from_label(label: &str) -> Self {
        match label {
            "aggregated_external" => Self::AggregatedExternal,
            "channel_memory" => Self::ChannelMemory,
            "cross_channel_memory" => Self::CrossChannelMemory,
            "imported_archive" => Self::ImportedArchive,
            "exec_output" => Self::ExecOutput,
            "mcp_output" => Self::McpOutput,
            "credentialed_response" => Self::CredentialedResponse,
            _ => Self::Workspace,
        }
    }
}

/// What a tool reads, if it reads anything.
///
/// Registered in the same place tools are classified for tiering, so
/// one edit site decides both. A tool absent from this match reads
/// nothing as far as the classifier knows; the dispatch site treats an
/// *unclassifiable* tool (one `tool_to_action` also rejects) as
/// `Workspace`, the most restricting value, so an unregistered name
/// cannot produce an untainted read.
///
/// `sqlite_query` is `AggregatedExternal` because it can only reach
/// the zirkel corpus: see [`KNOWN_ZIRKEL_QUERIES`], whose closed set
/// this classification depends on.
///
/// `exec` and MCP tools are marked by what they can return, since their
/// output is not inspected. An `http_request` is marked only when it
/// names a credential: an unauthenticated fetch is public content.
/// `spawn_subagent` is not marked here; the parent takes the child's
/// labels when the child returns.
pub fn tool_to_read_sensitivity(
    tool_name: &str,
    args: &serde_json::Value,
) -> Option<ReadSensitivity> {
    match tool_name {
        "read_file" | "list_files" => Some(ReadSensitivity::Workspace),
        "sqlite_query" => Some(ReadSensitivity::AggregatedExternal),
        "memory_read" => Some(ReadSensitivity::ChannelMemory),
        "memory_read_channel" => Some(ReadSensitivity::CrossChannelMemory),
        "read_imported_chat" | "search_imported_chats" => Some(ReadSensitivity::ImportedArchive),
        "exec" => Some(ReadSensitivity::ExecOutput),
        "http_request"
            if args
                .get("credential")
                .and_then(|c| c.as_str())
                .is_some_and(|c| !c.is_empty()) =>
        {
            Some(ReadSensitivity::CredentialedResponse)
        }
        name if name.starts_with("mcp_") => Some(ReadSensitivity::McpOutput),
        // `web_search` and an unauthenticated `http_request` fetch from
        // the public network, the same confidentiality position as
        // AggregatedExternal, and need no marking.
        _ => None,
    }
}

/// Set to `1` on every command a host `exec` (`mode: off`) runs, so a
/// program can tell it was started by a model's `exec`. `wirken update`
/// refuses to run under it. A sandboxed `exec` does not need it: the
/// container holds no `wirken` binary and no path to the install, and
/// carries no `WIRKEN_*` variable at all.
pub const EXEC_MARKER_ENV: &str = "WIRKEN_EXEC";

/// Environment variables a host `exec` keeps from the gateway's
/// environment: the shared minimal set, [`wirken_sandbox::child_env::BASE`].
/// Everything else is dropped. See [`host_exec_env`].
pub const HOST_EXEC_ENV_ALLOWLIST: &[&str] = wirken_sandbox::child_env::BASE;

/// The environment a host `exec` (`mode: off`) runs its command with:
/// [`HOST_EXEC_ENV_ALLOWLIST`] from this process, plus the
/// [`EXEC_MARKER_ENV`] marker. Nothing else the gateway was started
/// with, the vault passphrase among it, is passed on.
pub fn host_exec_env(cmd: &mut tokio::process::Command) -> &mut tokio::process::Command {
    cmd.env_clear()
        .envs(wirken_sandbox::child_env::minimal())
        .env(EXEC_MARKER_ENV, "1")
}

/// The process group a host `exec` started, killed when the call
/// returns on any path: completion, timeout, or error. A command does
/// not leave work running after the call that was gated. A process
/// that calls `setsid` leaves the group and is not reached; the
/// container sandbox, where the whole PID namespace ends with the call,
/// is the boundary that covers it.
#[cfg(unix)]
struct HostGroup(Option<u32>);

#[cfg(unix)]
impl Drop for HostGroup {
    fn drop(&mut self) {
        if let Some(pgid) = self.0.and_then(|id| libc::pid_t::try_from(id).ok()) {
            // SAFETY: killpg takes no pointers. The group id is the
            // leader's pid, which the kernel does not reuse while any
            // member of the group is alive; with none alive this is
            // ESRCH and a no-op.
            unsafe {
                libc::killpg(pgid, libc::SIGKILL);
            }
        }
    }
}

/// Map a built-in tool invocation to a permission Action for tier checking.
/// Returns None for tools with no action of their own; the runtime gates
/// those at Tier 3.
pub fn tool_to_action(tool_name: &str, args: &serde_json::Value) -> Option<Action> {
    match tool_name {
        "exec" => {
            // Normalize via the same extractor the dispatcher uses so
            // tier classification never disagrees with execution about
            // the command shape. A malformed or empty payload yields an
            // empty pattern, which is not on the allowlist and resolves
            // to Tier 3.
            let cmd = extract_exec_command(args).unwrap_or_default();
            if SHELL_METACHARS.iter().any(|m| cmd.contains(m)) {
                return Some(Action::ShellExec {
                    pattern: PIPELINE_SENTINEL.to_string(),
                });
            }
            // Classify on the resolved target, not the lexical
            // basename. A path-bearing first token (`/workspace/ls`,
            // `./ls`) is canonicalized so a symlink whose basename is
            // an allowlisted verb but whose target is not lands on
            // Tier 3. A bare token (`ls`, no separator) keeps its
            // lexical basename: its real resolution is the runtime PATH
            // lookup at exec time, which this classifier cannot
            // reproduce across the sandbox boundary, and the allowlist
            // is written for bare verbs. Resolution failure (broken
            // symlink, missing path) fails closed to the Tier 3
            // sentinel.
            let first = cmd.split_whitespace().next().unwrap_or("");
            Some(Action::ShellExec {
                pattern: resolve_exec_pattern(first),
            })
        }
        "read_file" | "list_files" => Some(Action::WorkspaceFileAccess),
        "write_file" => Some(Action::WorkspaceFileAccess),
        "web_search" => Some(Action::WebSearch),
        // Tier 1: the interactive approval flow adds no prompt. The
        // authorization is the skill's permissions block (tools.allow,
        // credentials.allow, http.post_paths, egress.domains), enforced
        // as hard refusals at the gate and by EgressClient, not a prompt.
        "http_request" => Some(Action::HttpRequest),
        // Read-only query against the bound zirkel database. Tier 1,
        // the same read tier as workspace files: the tool opens the DB
        // read-only and is unavailable when no DB path is bound.
        "sqlite_query" => Some(Action::WorkspaceFileAccess),
        // Cross-channel memory. Writing, and reading this
        // channel's own entries, stay at the workspace read/write
        // tier: neither crosses a trust zone.
        "memory_write" | "memory_read" => Some(Action::WorkspaceFileAccess),
        // Reading another channel's entries is a trust-zone crossing
        // and is Tier 3, keyed by the channel being read *from* so
        // approving one channel's history approves no other. A
        // missing or empty `channel` argument yields an empty key,
        // which is not a channel any entry carries, so it denies
        // rather than widening.
        "memory_read_channel" => Some(Action::CrossChannelMemoryRead {
            from_channel: args
                .get("channel")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
        }),
        // Reading an imported archive. The tier and the approval key
        // are decided here, at the same site that classifies every
        // other tool, so the gate runs in the runtime before dispatch
        // reaches the tool body. A missing or empty `source` yields a
        // key no source carries, so it denies rather than widening to
        // every archive.
        "read_imported_chat" => Some(Action::ImportedChatRead {
            source_id: args
                .get("source")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
        }),
        // Searching imported archives. The scope is optional, and the
        // two forms take different approval keys, so an approval to
        // search one archive is never an approval to sweep them all.
        "search_imported_chats" => Some(Action::ImportedChatSearch {
            source_id: args
                .get("source")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.to_string()),
        }),
        "generate_image" => Some(Action::NetworkRequest {
            domain: "api.openai.com".to_string(),
        }),
        // MCP tools arrive as `mcp_{server}_{tool}` (the proxy applies
        // the prefix; see crates/mcp-proxy/src/mcp_client.rs). Classify
        // on the whole prefixed name so the tier gate and dispatch
        // (runtime.rs, `name.starts_with("mcp_")`) agree. Always Tier 3.
        name if name.starts_with("mcp_") => Some(Action::McpToolCall {
            tool: name.to_string(),
        }),
        // Everything else returns None: a name with no action of its
        // own, which the runtime tier gate default-denies as
        // `UnknownTool` (Tier 3).
        //
        // No built-in agent tool produces DestructiveFileOp,
        // CredentialAccess, CronCreate, ExternalFileAccess,
        // CrossConversationMessage, or ChannelConverse: destructive and
        // external-file operations are not distinct agent tools
        // (workspace writes are Tier 1, cap-std confined), credential
        // access is mediated by the vault / MCP proxy rather than an
        // agent tool, cron is created through the CLI, and the agent's
        // channel reply is the normal response path, not a gated tool.
        // Those variants stay defined for the tier model and approval
        // keys rather than as silent unreachable arms here.
        _ => None,
    }
}

/// Resolve an `exec` first token to the basename used for tier
/// classification. A token containing a path separator is canonicalized
/// to its real target (following symlinks) so the tier is decided by
/// what actually runs, not by a lexically allowlisted basename pointing
/// elsewhere. Resolution failure fails closed by returning the Tier 3
/// pipeline sentinel. A bare token (no separator) is returned unchanged
/// for lexical basename matching; resolution is host-side, so the
/// path-bearing case is the one that matters for host execution.
fn resolve_exec_pattern(first: &str) -> String {
    if first.is_empty() {
        return String::new();
    }
    let is_path = first.contains('/') || first.contains(std::path::MAIN_SEPARATOR);
    if !is_path {
        return first.to_string();
    }
    match std::fs::canonicalize(first) {
        Ok(real) => real
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_string)
            .unwrap_or_else(|| PIPELINE_SENTINEL.to_string()),
        Err(_) => PIPELINE_SENTINEL.to_string(),
    }
}

/// The `read_file` definition the model is offered.
pub fn read_file_def() -> ToolDef {
    ToolDef {
        name: "read_file".into(),
        description: format!(
            "Read a file. A file up to {} bytes comes back whole. A larger one comes back \
             one page at a time: the page opens with a line naming the lines shown, the file's \
             line count and size, and the offset of the next page. Pass that offset to read on.",
            crate::read_page::READ_PAGE_BYTES
        ),
        parameters: serde_json::json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the file to read"
                },
                "offset": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Line to start at, counting from 1"
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Most lines to return; a page also stops at its size limit"
                }
            },
            "required": ["path"]
        }),
    }
}

/// `defs` with the paged `read_file` definition put back to the path-only
/// one. Only a definition identical to [`read_file_def`] is replaced, so
/// a tool from elsewhere that shares the name is left as it is.
pub fn with_path_only_read_file(mut defs: Vec<ToolDef>) -> Vec<ToolDef> {
    let paged = read_file_def();
    for d in &mut defs {
        if d.name == paged.name
            && d.description == paged.description
            && d.parameters == paged.parameters
        {
            *d = read_file_def_path_only();
        }
    }
    defs
}

/// The `read_file` definition before it took `offset` and `limit`.
/// `sessions verify` recomputes a `tools_hash` recorded before the
/// change over this, so an older session verifies against the tool set
/// it was offered.
pub fn read_file_def_path_only() -> ToolDef {
    ToolDef {
        name: "read_file".into(),
        description: "Read the contents of a file.".into(),
        parameters: serde_json::json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the file to read"
                }
            },
            "required": ["path"]
        }),
    }
}

/// Whether a built-in tool produces deterministic output for
/// deterministic input. Used by [`crate::runtime::Agent::verify`] to
/// decide which tools may be re-executed during a
/// reproducible-replay verification.
///
/// The list is hardcoded rather than carried by a marker trait, and
/// is conservative: only tools whose output is a pure function of
/// their arguments and the workspace state belong here.
///
/// - `read_file` — bytes of a file in the workspace
/// - `list_files` — sorted directory listing
/// - `web_search` — `false` because the search index is not pinned
///   in time; results drift across runs even with stable inputs
/// - `exec` — `false` (side-effecting)
/// - `write_file`, `generate_image` — `false` (side-effecting)
pub fn is_deterministic_tool(name: &str) -> bool {
    matches!(name, "read_file" | "list_files")
}

#[cfg(test)]
mod read_capped_tests {
    use super::{MAX_TOOL_BODY_BYTES, read_capped};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Serves an HTTP/1.1 chunked response that streams past
    /// MAX_TOOL_BODY_BYTES so the cap engages.
    async fn one_shot_oversized_chunked() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{}", addr);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let header = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n";
                let _ = sock.write_all(header.as_bytes()).await;
                let chunk_data = vec![b'a'; 1024 * 1024];
                let chunk_size_hex = format!("{:x}\r\n", chunk_data.len());
                let needed_chunks = (MAX_TOOL_BODY_BYTES / chunk_data.len() as u64) + 2;
                for _ in 0..needed_chunks {
                    if sock.write_all(chunk_size_hex.as_bytes()).await.is_err() {
                        return;
                    }
                    if sock.write_all(&chunk_data).await.is_err() {
                        return;
                    }
                    if sock.write_all(b"\r\n").await.is_err() {
                        return;
                    }
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
                let _ = sock.shutdown().await;
            }
        });
        url
    }

    #[tokio::test]
    async fn read_capped_rejects_body_over_limit() {
        let url = one_shot_oversized_chunked().await;
        let resp = reqwest::Client::new().get(&url).send().await.unwrap();
        let err = read_capped(resp).await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("exceeded") && msg.contains(&MAX_TOOL_BODY_BYTES.to_string()),
            "expected cap error, got {msg}"
        );
    }

    #[tokio::test]
    async fn read_capped_returns_short_body_intact() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{}", addr);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = "hello world";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        let resp = reqwest::Client::new().get(&url).send().await.unwrap();
        let body = read_capped(resp).await.unwrap();
        assert_eq!(body, b"hello world");
    }
}

#[cfg(test)]
mod http_audit_lock_tests {
    use super::{ToolConfig, ToolRegistry};

    #[tokio::test]
    async fn a_poisoned_audit_lock_refuses_the_request() {
        let tmp = tempfile::tempdir().unwrap();
        let registry = ToolRegistry::new(tmp.path().to_path_buf(), ToolConfig::default()).unwrap();
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                let _guard = registry.http_audit.write().unwrap();
                panic!("poison the audit lock");
            })
            .join()
        });
        let result = registry
            .http_request(&serde_json::json!({"method": "GET", "url": "https://example.com/"}))
            .await
            .unwrap();
        assert!(!result.success);
        assert!(
            result.output.contains("audit context is unavailable"),
            "{}",
            result.output
        );
    }
}
