// Slicing a str off a character boundary panics. Each slice that
// stays carries an allow naming why its offsets are boundaries.
#![cfg_attr(not(test), deny(clippy::string_slice))]

use anyhow::Result;
use clap::{Parser, Subcommand};

mod build_info;
mod commands;

#[derive(Parser)]
#[command(
    name = "wirken",
    version = build_info::version_static(),
    about = "Secure personal AI agent gateway"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Interactive setup wizard — configure AI provider, channels, and start the gateway
    Setup {
        /// Install Wirken as a system service (systemd on Linux, launchd on macOS)
        #[arg(long)]
        install_service: bool,
        /// Uninstall the Wirken system service
        #[arg(long)]
        uninstall_service: bool,
        /// Organization config endpoint (pulls provider, SIEM, MCP, and policy from a central URL)
        #[arg(long)]
        org: Option<String>,
    },

    /// Start wirken
    Run {
        /// WebChat port
        #[arg(short, long)]
        port: Option<u16>,
        /// Run the default agent against this provider for this run
        /// only. provider.json is left as it is. Changing the provider
        /// needs --model too.
        #[arg(long)]
        provider: Option<String>,
        /// Run the default agent against this model for this run only
        #[arg(long)]
        model: Option<String>,
        /// API base URL for this run. Defaults to the provider's own;
        /// required for bedrock, infomaniak and custom.
        #[arg(long)]
        base_url: Option<String>,
    },

    /// Run an adapter process (called by wirken)
    #[command(hide = true)]
    Adapter {
        /// Channel to run
        channel: String,
    },

    /// Run the MCP proxy (called by wirken)
    #[command(name = "mcp-proxy", hide = true)]
    McpProxy {
        /// Start the proxy confined as this process's child and answer
        /// its connects, outliving the gateway until the proxy is gone.
        #[arg(long, hide = true)]
        supervise: bool,
    },

    /// Run the sandbox egress proxy inside a sidecar container
    /// (called by wirken). Holds no policy: every decision comes
    /// from the gateway over the bind-mounted Unix socket.
    #[command(name = "egress-sidecar", hide = true)]
    EgressSidecar {
        /// Path to the gateway decision socket, bind-mounted in.
        #[arg(long)]
        socket: std::path::PathBuf,
        /// Address to accept sandbox connections on.
        #[arg(long)]
        listen: String,
        /// Address to accept the sandbox's injected-route connections
        /// on, copied to the socket unread.
        #[arg(long)]
        inject_listen: Option<String>,
    },

    /// Run a contained MCP server under a loopback relay (called by
    /// wirken). Holds no secret and no rule: it copies connections
    /// to the sidecar and leaves the server's stdin and stdout alone.
    #[command(name = "inject-relay", hide = true)]
    InjectRelay {
        /// Loopback address to listen on inside the container.
        #[arg(long)]
        listen: String,
        /// The sidecar's injected-route listener.
        #[arg(long)]
        to: String,
        /// The server's command and arguments.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<std::ffi::OsString>,
    },

    /// Manage messaging channels
    #[command(subcommand)]
    Channel(ChannelCommands),

    /// Query and verify the audit log
    #[command(subcommand)]
    Audit(AuditCommands),

    /// Manage active sessions
    #[command(subcommand)]
    Sessions(SessionCommands),

    /// Manage permissions
    #[command(subcommand)]
    Permissions(PermissionCommands),

    /// Manage stored credentials
    #[command(subcommand)]
    Credentials(CredentialCommands),

    /// Vault maintenance
    #[command(subcommand)]
    Vault(VaultCommands),

    /// Manage MCP integrations (OAuth bootstrap, …)
    #[command(subcommand)]
    Mcp(McpCommands),

    /// Manage external hook processes (observe + veto)
    #[command(subcommand)]
    Hooks(HookCommands),

    /// Manage the inference proxy: the tokens its clients
    /// authenticate with. Issuing and revoking refuse inside a Wirken
    /// `exec`.
    #[command(subcommand)]
    Proxy(ProxyCommands),

    /// Manage the channel approver allowlist and each adapter's
    /// approval chat. Changes apply without a restart. Refuses inside
    /// a Wirken `exec`.
    #[command(subcommand)]
    Approvers(ApproverCommands),

    /// Manage the inbound sender allowlist. A channel with no entries
    /// admits nobody. Changes apply without a restart. Refuses inside
    /// a Wirken `exec`.
    #[command(subcommand)]
    Senders(SenderCommands),

    /// Log in to the webchat page. Every webchat API call takes a
    /// login; `wirken run` must be running.
    #[command(subcommand)]
    Webchat(WebchatCommands),

    /// Manage agents
    #[command(subcommand)]
    Agents(AgentCommands),

    /// Search, install, and manage skills
    #[command(subcommand)]
    Skills(SkillCommands),

    /// Install and inspect bundled presets
    #[command(subcommand)]
    Preset(PresetCommands),

    /// Manage personas (agent + preset bundles)
    ///
    /// A persona is an AgentConfig row optionally pointing at a Preset.
    /// For lower-level access:
    ///
    ///   wirken agents: raw AgentConfig CRUD
    ///   wirken preset: skill-bundle management
    ///
    /// Use `wirken persona` for the operator-facing workflow; the
    /// lower-level commands cover advanced cases.
    #[command(subcommand)]
    Persona(PersonaCommands),

    /// Run the Zirkel orchestrator (cron or manual)
    #[command(subcommand)]
    Zirkel(ZirkelCommands),

    /// Manage scheduled cron jobs
    #[command(subcommand)]
    Cron(CronCommands),

    /// Lyrik security-assessment skill commands
    #[command(subcommand)]
    Lyrik(LyrikCommands),

    /// Send a message to an agent (also called a persona)
    #[command(name = "ask")]
    Ask {
        /// The message to send
        #[arg(short, long)]
        message: String,
        /// Agent / persona name. The two flags are interchangeable;
        /// every persona is an AgentConfig row keyed by its name, so
        /// `--agent alice` and `--persona alice` both resolve the
        /// same row. (default: "default")
        #[arg(long, visible_alias = "persona", default_value = "default")]
        agent: String,
        /// An action key this one ask may use without being asked for,
        /// such as `shell:wc`. Repeat for more. Only the keys an
        /// approval can be stored for a chat are taken: the shell's
        /// inspection verbs. Refuses inside a Wirken `exec`.
        #[arg(long, value_name = "KEY")]
        allow: Vec<String>,
    },

    /// Chat with an agent in the terminal, through the running gateway
    ///
    /// Connects to `wirken run` as the `terminal` channel: messages take
    /// the gateway's path, replies stream in, and approvals are asked
    /// on a card here. Needs a terminal; from a script use `wirken ask`.
    Chat {
        /// Agent / persona to talk to. Without it the router picks, as
        /// for any channel.
        #[arg(long, visible_alias = "persona")]
        agent: Option<String>,
    },

    /// Import an assistant data-export archive into the local store
    Import {
        /// Path to the export archive.
        archive: std::path::PathBuf,
        /// Declare this account closed. A sealed source imports once
        /// and refuses afterwards, whatever archive is presented.
        /// There is no unseal.
        #[arg(long)]
        sealed: bool,
    },

    /// Copy each database and the configuration files to one zip
    /// archive. The device key is not in it.
    Backup {
        /// The archive to write. It must not exist.
        file: std::path::PathBuf,
    },

    /// Run diagnostics
    Doctor {
        /// Execute boundary probes inside the configured sandbox mode
        #[arg(long)]
        sandbox: bool,
    },

    /// Report this binary's version, commit, and build age from the
    /// commit's timestamp. Makes no network request.
    Status,

    /// Check for, install, or roll back a signed Wirken release. Runs
    /// only when asked; nothing checks in the background.
    Update {
        /// Report the installed and latest release, and whether any
        /// release since the installed one carries security fixes.
        #[arg(long, conflicts_with_all = ["rollback", "to", "allow_downgrade"])]
        check: bool,
        /// Restore the binary the last update replaced.
        #[arg(long, conflicts_with_all = ["to", "allow_downgrade", "base_url"])]
        rollback: bool,
        /// Install this version rather than the latest.
        #[arg(long)]
        to: Option<String>,
        /// Allow installing a version older than the installed one.
        #[arg(long)]
        allow_downgrade: bool,
        /// Fetch release files from this base URL instead of GitHub. It
        /// must be on a loopback address or be the mirror configured in
        /// `<data_dir>/update.json`.
        #[arg(long)]
        base_url: Option<String>,
    },
}

#[derive(Subcommand)]
enum LyrikCommands {
    /// Join standard input and output to a run's tool server socket.
    /// Started by a run's child process, not by an operator.
    #[command(name = "tool-bridge", hide = true)]
    ToolBridge { socket: std::path::PathBuf },
    /// Drive Lyrik phases against a target directory.
    Run {
        /// Path to the target directory containing `.lyrik/config.json`.
        #[arg(long)]
        target: std::path::PathBuf,
        /// Run-id; supports nested form `<sample>/run-<N>`.
        #[arg(long)]
        run: String,
        /// Reproduction mode: copy this findings.json into the run-state
        /// directory instead of dispatching the Lyrik skill via the agent
        /// runtime. Required until the agent-dispatch wiring lands.
        #[arg(long)]
        use_fixture: Option<std::path::PathBuf>,
        /// Score against this rubric, a file outside the target, in
        /// place of `.lyrik/rubric.md` or the inline rubric.
        #[arg(long)]
        rubric: Option<std::path::PathBuf>,
        /// Project context, a file outside the target, in place of
        /// `.lyrik/context.md`.
        #[arg(long)]
        context: Option<std::path::PathBuf>,
        /// Skip the operator sign-off, for a benchmark or batch
        /// target. Nothing in the target's files skips it.
        #[arg(long)]
        bench: bool,
    },
    /// Emit a Lyrik report in the requested format.
    Report {
        /// Output format. Currently only `sarif` is supported.
        #[arg(long, default_value = "sarif")]
        format: String,
        /// Path to findings.json. Mutually exclusive with `--run`.
        #[arg(long)]
        findings: Option<std::path::PathBuf>,
        /// Run-id under `<cwd>/.lyrik/state/runs/<run-id>/`. Mutually exclusive with `--findings`.
        #[arg(long)]
        run: Option<String>,
        /// Output file path. Parent directory is created if missing.
        #[arg(long)]
        output: std::path::PathBuf,
    },
    /// Decide a stored run again with this binary, from its records alone:
    /// confirmations, executed evidence, variants, functionality, arms and
    /// verdicts, one JSON line per finding or record and stage. No model is
    /// called and no command is run.
    Rejudge {
        /// The run directory, `<target>/.lyrik/state/runs/<run-id>`.
        run_dir: std::path::PathBuf,
    },
    /// Validate a `findings.json` file against the lyrik 1.1 schema.
    /// Exits non-zero with a structured error list on any conformance
    /// failure; the schema is `docs/lyrik-json-schema.json` and its
    /// prose is the "Findings schema (1.1)" section of `docs/lyrik.md`.
    Validate {
        /// Path to findings.json.
        #[arg(long)]
        path: std::path::PathBuf,
    },
}

#[derive(Subcommand)]
#[allow(
    clippy::large_enum_variant,
    reason = "parsed once per process from argv; `Add` carries one optional flag per channel field"
)]
enum ChannelCommands {
    /// Add a new channel
    Add {
        /// Channel type (telegram, discord, slack, whatsapp, etc.)
        channel: String,
        /// Access/bot token. Reads WIRKEN_<CHANNEL>_TOKEN env var if not supplied.
        #[arg(long)]
        token: Option<String>,
        /// WhatsApp: Cloud API phone number ID (15-16 digit numeric).
        /// Reads WIRKEN_WHATSAPP_PHONE_NUMBER_ID if not supplied.
        #[arg(long)]
        phone_number_id: Option<String>,
        /// WhatsApp: webhook verify token Meta calls with ?hub.verify_token=.
        /// Reads WIRKEN_WHATSAPP_VERIFY_TOKEN if not supplied.
        #[arg(long)]
        verify_token: Option<String>,
        /// WhatsApp: Meta app secret (32-char lowercase hex) for HMAC signature.
        /// Reads WIRKEN_WHATSAPP_APP_SECRET if not supplied.
        #[arg(long)]
        app_secret: Option<String>,
        /// Google Chat: Cloud project number used as the inbound webhook JWT
        /// audience. Reads WIRKEN_GOOGLE_CHAT_PROJECT_NUMBER if not supplied.
        #[arg(long)]
        project_number: Option<String>,
        /// Teams: Microsoft App ID of the Azure Bot registration; --token
        /// is its App Password. Reads WIRKEN_TEAMS_APP_ID if not supplied.
        #[arg(long)]
        app_id: Option<String>,
        /// Matrix: homeserver URL; --token is the account password.
        /// Reads WIRKEN_MATRIX_HOMESERVER if not supplied.
        #[arg(long)]
        homeserver: Option<String>,
        /// Matrix: bot account username (e.g. @wirken:matrix.org).
        /// Reads WIRKEN_MATRIX_USERNAME if not supplied.
        #[arg(long)]
        username: Option<String>,
        /// iMessage: BlueBubbles server URL (default http://localhost:1234);
        /// --token is the server password. Reads
        /// WIRKEN_IMESSAGE_BLUEBUBBLES_URL if not supplied.
        #[arg(long)]
        bluebubbles_url: Option<String>,
        /// Slack: app-level token (xapp-...) for Socket Mode; --token is the
        /// bot token. Reads WIRKEN_SLACK_APP_TOKEN if not supplied.
        #[arg(long)]
        app_token: Option<String>,
        /// Signal: phone number registered with signal-cli. Reads
        /// WIRKEN_SIGNAL_PHONE_NUMBER if not supplied.
        #[arg(long)]
        phone_number: Option<String>,
        /// Signal: signal-cli socket path (default
        /// $XDG_RUNTIME_DIR/signal-cli/socket).
        /// Reads WIRKEN_SIGNAL_ENDPOINT if not supplied.
        #[arg(long)]
        endpoint: Option<String>,
        /// Signal: comma-separated E.164 numbers and group IDs whose messages
        /// reach the agent; empty drops every inbound message. Reads
        /// WIRKEN_SIGNAL_ALLOWED_SENDERS if not supplied.
        #[arg(long)]
        allowed_senders: Option<String>,
    },
    /// List configured channels
    List,
    /// Remove a channel
    Remove {
        /// Channel to remove
        channel: String,
    },
}

#[derive(Subcommand)]
enum AuditCommands {
    /// Show recent audit events
    Log {
        /// Filter by action type
        #[arg(long)]
        action: Option<String>,
        /// Filter by channel
        #[arg(long)]
        channel: Option<String>,
        /// Filter by actor
        #[arg(long)]
        actor: Option<String>,
        /// Filter by session id (full canonical form)
        #[arg(long)]
        session: Option<String>,
        /// Filter to events at or after this timestamp (RFC 3339)
        #[arg(long)]
        since: Option<String>,
        /// Filter to events at or before this timestamp (RFC 3339)
        #[arg(long)]
        until: Option<String>,
        /// Number of events to show
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        /// Show every event the filters match, with no limit
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        /// Output format: human (default) or json
        #[arg(long, default_value = "human")]
        format: String,
    },
    /// Verify audit log hash chain integrity
    Verify {
        /// Output format: human (default) or json
        #[arg(long, default_value = "human")]
        format: String,
        /// Hard-fail on any session that has zero signed ChainHead
        /// rows. Without this flag, transition-era sessions
        /// recorded before chain-head signing was wired in are
        /// reported in counts and the verify exits zero. Always
        /// hard-fail on an invalid signature regardless of this
        /// flag.
        #[arg(long)]
        require_signed: bool,
        /// Operator-pinned audit-signing trust anchor. Repeatable, so
        /// a rotated key set can list every accepted key. Each value
        /// is a 64-character hex Ed25519 public key, or a path to a
        /// file containing one (e.g. the local
        /// `<data_dir>/audit/audit-signing.pub`). Under
        /// `--require-signed`, a chain-head signed by a key that is
        /// not in this set is rejected, so a gateway that minted a
        /// fresh key cannot pass off a fabricated chain. When no
        /// `--anchor` is given, the local `audit-signing.pub` is used
        /// as the default anchor when present. Ignored without
        /// `--require-signed`.
        #[arg(long = "anchor", value_name = "HEX_OR_PATH")]
        anchors: Vec<String>,
    },
    /// Verify session attestation signatures across every session
    VerifyAttestations {
        /// Pin every session's verification to this agent's
        /// configured identity, rather than resolving each session's
        /// own agent. Answers "is this log signed by that agent's
        /// key", which is the question when a log arrives from
        /// elsewhere.
        #[arg(long)]
        agent: Option<String>,
        /// Fail if any verified attestation carries an Ed25519
        /// signature alone, with no ML-DSA-65 signature beside it.
        #[arg(long)]
        require_pq: bool,
    },
    /// Acknowledge unacknowledged alarm records by archiving the
    /// current `audit-alarms.log` to a timestamped sibling file.
    /// Required after a prior session halted on
    /// MAX_INTEGRITY_FAILURES before the next `wirken run` will
    /// start (refuse-by-default on unrecognised alarm types).
    Acknowledge {
        /// Acknowledge every record currently in the alarm log.
        /// Only mode supported in 1.0; selective acknowledgement
        /// is YAGNI until a use case surfaces.
        #[arg(long)]
        all: bool,
    },
}

/// A format `sessions export` writes.
#[derive(Clone, Copy, clap::ValueEnum)]
enum ExportFormat {
    /// Agent Trajectory Interchange Format, version 1.8.
    Atif,
}

#[derive(Subcommand)]
enum SessionCommands {
    /// List active sessions
    List {
        /// Filter by channel
        #[arg(long)]
        channel: Option<String>,
        /// Show child sessions spawned by this parent session ID
        #[arg(long)]
        parent: Option<String>,
    },
    /// Close a session
    Close {
        /// Session ID
        id: String,
    },
    /// Redact an agent's session: rewrite every row that holds what was
    /// said or what a tool took or gave, and destroy the kept workspace
    /// content those rows name. Run by the operator at a terminal;
    /// refuses inside a Wirken `exec`.
    Redact {
        /// Session ID, as `wirken sessions list` prints it.
        id: String,
        /// Why, recorded on the chain.
        #[arg(long)]
        reason: String,
    },
    /// Reproducibly verify a session log: chain integrity, LLM
    /// input hashes, and deterministic tool re-execution.
    Verify {
        /// Session ID (format: `agent_id/channel/conversation_id`,
        /// or bare `agent_id` for legacy slice-1 sessions).
        id: String,
        /// Strict mode: exit non-zero on any unverifiable event,
        /// not just divergences.
        #[arg(long)]
        strict: bool,
        /// Also pair a sub-agent session's binding row with the
        /// `SubagentSpawned` row on its parent's chain and report
        /// where the two disagree. Opens the parent's session; the
        /// single-session checks are unchanged either way.
        #[arg(long)]
        with_parent: bool,
        /// Also pair each `SubagentSpawned` row on this session's chain
        /// with the child lane it names, and report a child that is
        /// unbound, never woke, or disagrees with its spawn row. Exits 5
        /// on a finding. One level only; the children's own children are
        /// not opened.
        #[arg(long)]
        with_children: bool,
        /// For a proxy session: do not read archived bodies back from
        /// the bucket. The chain is still verified. Without the flag,
        /// and with an archive in proxy.json, each archived body is
        /// fetched, decrypted and compared with the hash on its row,
        /// and a mismatch exits 7.
        #[arg(long)]
        skip_archive: bool,
    },
    /// Write a session as a trajectory file, for a tool that reads
    /// one. Nothing is sent anywhere.
    Export {
        /// Session id, as `sessions list` or a proxy lane
        /// (`proxy-<token id>`) gives it.
        id: String,
        /// The format to write.
        #[arg(long, value_enum)]
        format: ExportFormat,
        /// Write to this file instead of stdout.
        #[arg(long, short)]
        output: Option<std::path::PathBuf>,
        /// For a proxy session: do not read archived bodies. Each call
        /// is then a step with its metrics and no message.
        #[arg(long)]
        skip_archive: bool,
    },
    /// Show what an agent said and did, message by message: each tool
    /// call it proposed, and whether it ran, failed or was refused, and
    /// why. With several sessions, the same message is shown once with
    /// each session's answer under it. Refuses inside a Wirken `exec`.
    Calls {
        /// Session ids, or agent names for what `wirken ask` ran.
        #[arg(required = true, value_name = "ID")]
        ids: Vec<String>,
        /// Print what was said and the arguments whole.
        #[arg(long)]
        full: bool,
    },
    /// Find text across sessions: in the rows of agent-run and proxied
    /// sessions, and in archived proxied bodies when an archive is
    /// configured. Matches whatever the case. Each hit names its
    /// session, row and chain hash. Refuses inside a Wirken `exec`.
    Search {
        /// The text to find.
        text: String,
        /// Rows of this agent's sessions, or naming this agent.
        #[arg(long)]
        agent: Option<String>,
        /// Rows of this proxy token, by id or name.
        #[arg(long)]
        token: Option<String>,
        /// Rows of sessions on this channel.
        #[arg(long)]
        channel: Option<String>,
        /// Rows naming this tool.
        #[arg(long)]
        tool: Option<String>,
        /// Rows of this session only.
        #[arg(long)]
        session: Option<String>,
        /// Rows at or after this time (RFC 3339).
        #[arg(long)]
        since: Option<String>,
        /// Rows at or before this time (RFC 3339).
        #[arg(long)]
        until: Option<String>,
        /// The most hits to return.
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        /// `text` or `json`.
        #[arg(long, default_value = "text")]
        format: String,
        /// Do not read archived bodies; search the rows only.
        #[arg(long)]
        skip_archive: bool,
    },
}

#[derive(Subcommand)]
enum PermissionCommands {
    /// List granted permissions
    List {
        /// Agent ID
        #[arg(long, default_value = "default")]
        agent: String,
    },
    /// Grant an approval for an action key. Without `--session`,
    /// writes a persisted approval to `permissions.db` for the
    /// window in `permissions.json` (30 days when unset), or for
    /// `--expires-in-days` when given.
    /// With `--session <id>`, writes a session-scoped approval that
    /// lives in-memory for the named agent session only and is
    /// cleared on session end; the grant is recorded in the
    /// session's audit chain as `PermissionApproved` and replayed
    /// from the log on next wake.
    Approve {
        /// Action key to approve (e.g., shell:ls, file:/path)
        key: String,
        /// Agent ID
        #[arg(long, default_value = "default")]
        agent: String,
        /// Channel the persisted grant applies on, such as telegram,
        /// slack or terminal.
        #[arg(long)]
        channel: Option<String>,
        /// Scope the grant to a single agent session. Pass the
        /// full session id (`{agent}/{channel}/{conversation}`).
        /// Without this flag the approval is persisted.
        #[arg(long)]
        session: Option<String>,
        /// Window for this grant in days, overriding the store
        /// default. Persisted grants only; a session grant is
        /// cleared on session end and has no window.
        #[arg(long, value_name = "DAYS")]
        expires_in_days: Option<u32>,
    },
    /// Revoke a permission
    Revoke {
        /// Action key to revoke
        key: String,
        /// Agent ID
        #[arg(long, default_value = "default")]
        agent: String,
        /// Channel the grant applies on
        #[arg(long)]
        channel: String,
    },
    /// Show permission denials that have no current approval
    ListPending {
        /// Agent ID
        #[arg(long, default_value = "default")]
        agent: String,
    },

    /// Manage the live queue of in-flight `NeedsApproval` requests
    /// from running agents. Distinct from `list-pending` above
    /// which walks the audit log for historical denials without a
    /// matching approval; the `pending` subgroup operates against
    /// the gateway's in-memory queue and resumes the awaiting
    /// agent task on `approve` or `deny`.
    #[command(subcommand)]
    Pending(PendingCommands),
}

#[derive(Subcommand)]
enum PendingCommands {
    /// List in-flight approval requests waiting for an operator
    /// decision.
    List,
    /// Print full context for one pending request (tool, action,
    /// agent, trigger message).
    Show {
        /// Request id from `pending list`, or a prefix unique to one row.
        request_id: String,
    },
    /// Approve a pending request. The awaiting agent task resumes
    /// and the tool dispatches. Audit row records
    /// `approved_via: cli` with the OS username as `approved_by`.
    Approve {
        /// Request id from `pending list`, or a prefix unique to one row.
        request_id: String,
    },
    /// Deny a pending request. The awaiting agent task resumes
    /// with the tool call refused; the reason (if supplied)
    /// surfaces to the LLM as the failed result's output.
    Deny {
        /// Request id from `pending list`, or a prefix unique to one row.
        request_id: String,
        /// Operator-supplied reason. Surfaces to the LLM as the
        /// tool failure message and lands on the audit row's
        /// `denial_reason`.
        reason: Option<String>,
    },
}

#[derive(Subcommand)]
enum AgentCommands {
    /// Add a new agent with its own model, workspace, and channel bindings
    Add {
        /// Agent ID. Supplying it, --provider and --model runs the
        /// command without prompts, for scripted and headless setup.
        #[arg(long)]
        id: Option<String>,
        /// Display name (defaults to the id)
        #[arg(long)]
        name: Option<String>,
        /// openai, anthropic, gemini, bedrock, ollama, tinfoil,
        /// infomaniak, hetzner, or custom
        #[arg(long)]
        provider: Option<String>,
        /// Model id to run this agent against
        #[arg(long)]
        model: Option<String>,
        /// API base URL. Defaults to the provider's own; required for
        /// bedrock, infomaniak and custom.
        #[arg(long)]
        base_url: Option<String>,
        /// Channels to bind, comma-separated
        #[arg(long)]
        channels: Option<String>,
        /// Read the API key from this environment variable rather than
        /// prompting. The value never appears on the command line.
        #[arg(long, conflicts_with = "credential")]
        api_key_env: Option<String>,
        /// How the agent authenticates: `key` (default) or `plan`, a
        /// plan sign-in (`wirken credentials authorize`) in place of an
        /// API key, with no --base-url.
        #[arg(long)]
        auth: Option<String>,
        /// With --auth plan: the vault entry holding the sign-in
        /// (default openai-plan)
        #[arg(long)]
        credential: Option<String>,
    },
    /// List all configured agents
    List,
    /// Remove an agent
    Remove {
        /// Agent ID
        id: String,
    },
    /// Stop an agent: nothing runs under its id until it is resumed.
    /// Refuses inside a Wirken `exec`.
    Stop {
        /// Agent ID
        id: String,
        /// Also remove every persisted grant the agent holds.
        #[arg(long)]
        revoke_all: bool,
    },
    /// Resume a stopped agent. Refuses inside a Wirken `exec`.
    Resume {
        /// Agent ID
        id: String,
    },
    /// Grant a vault credential to the agent's exec, set by the gateway
    /// on the route the file describes, in the shape of an MCP entry's
    /// `inject` block. Takes effect at the next start of `wirken run`.
    GrantExecCredential {
        /// Agent ID
        id: String,
        /// The vault entry
        credential: String,
        /// A JSON file with the route: credential_env, host, header or
        /// basic or query or sigv4, base_url_env, paths, and rate.
        #[arg(long)]
        route: std::path::PathBuf,
    },
    /// Take back a credential granted to the agent's exec.
    RevokeExecCredential {
        /// Agent ID
        id: String,
        /// The vault entry
        credential: String,
    },
    /// Put back what the agent's write_file and exec changed in its
    /// workspace. Run by the operator at a terminal; refuses inside a
    /// Wirken `exec`.
    Rollback {
        /// Agent ID
        id: String,
        /// Only the changes recorded on this session.
        #[arg(long)]
        session: Option<String>,
        /// Only the changes recorded after this row of --session.
        #[arg(long, requires = "session")]
        to: Option<u64>,
        /// Say what would be put back, and change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Put back a file changed since the agent wrote it.
        #[arg(long)]
        force: bool,
    },
    /// Bind a channel to an agent
    Bind {
        /// Agent ID
        agent: String,
        /// Channel to bind
        channel: String,
    },
    /// Allow a parent agent to spawn a child agent with capability ceilings
    AllowSubagent {
        /// Parent agent ID
        parent: String,
        /// Child agent ID
        child: String,
        /// Comma-separated list of tools the child may use (empty = no tools)
        #[arg(long, default_value = "")]
        tools: String,
        /// Maximum permission tier: tier1, tier2, tier3
        #[arg(long, default_value = "tier1")]
        max_tier: String,
        /// Maximum LLM rounds for the child
        #[arg(long, default_value = "5")]
        max_rounds: usize,
        /// Wall-clock timeout in seconds
        #[arg(long, default_value = "30")]
        max_runtime: u64,
    },
    /// Remove a child agent from a parent's allowed subagents
    DenySubagent {
        /// Parent agent ID
        parent: String,
        /// Child agent ID
        child: String,
    },
    /// Update a per-agent setting
    Set {
        /// Agent ID
        id: String,
        /// Override tool calling: true, false, or auto (provider default)
        #[arg(long)]
        tools_enabled: Option<String>,
        /// Model id to run this agent against. Pass `--model list` to
        /// choose from what the provider currently offers.
        #[arg(long)]
        model: Option<String>,
        /// API base URL for this agent's provider
        #[arg(long)]
        base_url: Option<String>,
        /// Replace this agent's API key. The value is prompted for,
        /// never taken from the command line, so it does not reach the
        /// shell history or the process table.
        #[arg(long)]
        api_key: bool,
        /// true: `exec` output and MCP tool output stop counting as
        /// restricting reads, so they no longer send this agent's
        /// `http_request` to the operator. false (the default) restores
        /// it. Takes effect at the next start of `wirken run`.
        #[arg(long, value_name = "BOOL")]
        exempt_exec_mcp_output: Option<bool>,
        /// Most `spawn_subagent` calls one model round of this agent
        /// may fan out; calls past it get an error result and are not
        /// run. Default 8. Takes effect at the next start of
        /// `wirken run`.
        #[arg(long, value_name = "N")]
        max_spawns_per_round: Option<u32>,
        /// Hold this agent's http_request to PER_MINUTE requests a
        /// minute per host, BURST at once (1 if left out); `off` clears
        /// it. Takes effect at the next start of `wirken run`.
        #[arg(long, value_name = "PER_MINUTE[/BURST]|off")]
        http_rate: Option<String>,
        /// One-sentence role for the agent, shown by `agents list` and
        /// read by the gateway without starting the agent. Without one,
        /// the agent's preset description stands in. At most 200
        /// characters, one line.
        #[arg(long, value_name = "SENTENCE", conflicts_with = "clear_role")]
        role: Option<String>,
        /// Remove the agent's role.
        #[arg(long)]
        clear_role: bool,
    },
    /// Grant or revoke sandbox egress for one of an agent's channels
    SetEgress {
        /// Agent ID
        id: String,
        /// Channel to configure (must already be bound to the agent)
        #[arg(long)]
        channel: String,
        /// none (no egress, the default), allowlist, or open
        #[arg(long)]
        mode: String,
        /// Comma-separated domains for allowlist mode, e.g.
        /// "api.example.com,*.internal.example". Wildcards match the
        /// same way skill-side egress.domains does.
        #[arg(long)]
        domains: Option<String>,
    },
}

#[derive(Subcommand)]
enum SkillCommands {
    /// Search the skill registry
    Search {
        /// Search query
        query: String,
    },
    /// Install a skill from the registry
    Install {
        /// Skill name
        name: String,
    },
    /// List installed skills
    List,
    /// Sign a skill directory with Ed25519
    /// Sign an instruction file a `proxy run` client reads, delegated
    /// under the registry root, for `--require-signed-instructions`.
    /// Writes `<file>.sig`, `<file>.pub` and `<file>.deleg` beside it.
    SignInstruction {
        /// The workspace the file is in.
        workspace: String,
        /// The file's path from the workspace root, as `--instruction`
        /// names it.
        path: String,
        /// Path to the root Ed25519 private seed (hex).
        #[arg(long)]
        root_key: String,
        /// Sign with this Ed25519 private seed instead of
        /// `<data_dir>/signing-key.hex`.
        #[arg(long)]
        key: Option<String>,
    },
    Sign {
        /// Path to skill directory
        dir: String,
        /// Sign with this Ed25519 private seed (64 hex characters) instead
        /// of `<data_dir>/signing-key.hex`. The file must exist; nothing
        /// is generated or written. For a key held outside the data
        /// directory, such as the project skill-signing key.
        #[arg(long)]
        key: Option<String>,
        /// Delegate the signature under an operator registry root.
        /// Path to the root Ed25519 private seed (hex). Used only for
        /// installs that have opted into a root via `skills trust-root`;
        /// the root key stays in your offline signing environment and is
        /// never written back. Writes `SKILL.deleg` alongside the
        /// signature so the bundle verifies under the configured root.
        #[arg(long)]
        root_key: Option<String>,
    },
    /// Sign a registry index under the registry root, offline. For each
    /// entry, checks its signature against the SKILL.md in a local
    /// checkout of the registry, writes `signer_key_delegation` (the
    /// root's signature over the entry's `signer_key`) and adds
    /// `sha256` where the entry has none. Prints the signed index to
    /// stdout. See scripts/sign-skills-index.sh.
    SignIndex {
        /// Path to the registry's index.json
        index: String,
        /// Path to the registry root's Ed25519 private seed (hex)
        #[arg(long)]
        root_key: String,
        /// Local checkout of the registry that entry URLs point into
        #[arg(long)]
        skills_dir: String,
        /// Prefix stripped from each entry's `url` to find its SKILL.md
        /// under --skills-dir
        #[arg(
            long,
            default_value = "https://raw.githubusercontent.com/gebruder/wirken-skills/main/"
        )]
        url_prefix: String,
    },
    /// Install an operator registry root public key to anchor skill
    /// identity. It replaces the compiled project root: the loader then
    /// requires every skill's signer to be delegated by this root, and
    /// a skill delegated under the project root no longer loads until
    /// it is re-signed. The matching root private key never ships and
    /// signs delegations offline. Without an operator root, loading
    /// requires delegation by the compiled project root.
    ///
    /// Installed skills that load now and would not under this root are
    /// listed first, and the root is installed only once that is
    /// confirmed.
    TrustRoot {
        /// Hex-encoded 32-byte Ed25519 root public key.
        pubkey: String,
        /// Install the root even though the listed skills will stop
        /// loading, without asking. Needed when not run interactively.
        #[arg(long)]
        yes: bool,
    },
    /// Give each installed bundled skill whose SKILL.md is unmodified
    /// the SKILL.sig, SKILL.pub and SKILL.deleg shipped with it. An
    /// edited SKILL.md is left for you to re-sign. Installs nothing
    /// else and does not touch the registry root.
    RestoreBundled,
    /// Verify a skill's signature
    Verify {
        /// Path to skill directory
        dir: String,
        /// Fail on a bundle no registry root anchors. A bundle whose
        /// signer is delegated by the registry root this host loads
        /// skills under (the operator's, else the compiled one) passes
        /// in both modes; in `--strict` mode an unsigned or
        /// only-self-signed bundle exits 1.
        #[arg(long)]
        strict: bool,
    },
    /// Migrate operator skills to the current frontmatter shape.
    /// Renames the deprecated `openclaw` metadata key to `wirken` and
    /// inserts an empty `permissions:` stub when missing. Each
    /// modified file is backed up to `SKILL.md.pre-migrate-<utc>`
    /// before rewriting.
    Migrate {
        /// Path to scan. Defaults to `<data_dir>/skills/` (operator
        /// skill tree). Pass an explicit path to migrate elsewhere.
        path: Option<String>,
        /// Print what would change without writing or backing up.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum PersonaCommands {
    /// Create a new persona row in the agent config store.
    Create {
        /// Persona name (used as both the AgentConfig id and the display name).
        name: String,
        /// Optional preset bundle to attach. May reference a preset that
        /// is not yet installed; the persona keeps the reference and the
        /// persona view surfaces a dangling-reference error at lookup.
        #[arg(long)]
        preset: Option<String>,
        /// LLM provider (openai, anthropic, gemini, bedrock, ollama,
        /// tinfoil, infomaniak, hetzner, custom).
        #[arg(long, default_value = "openai")]
        provider: String,
        /// Model id.
        #[arg(long, default_value = "gpt-4o")]
        model: String,
        /// API base URL.
        #[arg(long, default_value = "https://api.openai.com/v1")]
        base_url: String,
        /// Vault credential name for the API key. Empty if the provider
        /// does not require one (e.g. local ollama).
        #[arg(long, default_value = "")]
        credential: String,
        /// Channels to bind to this persona. Repeat for multiple.
        #[arg(long)]
        channel: Vec<String>,
        /// Child personas this persona may spawn as subagents. Each entry
        /// is added with the default ceiling (no tools, tier1, 5 rounds,
        /// 30s); refine via `wirken agents allow-subagent`.
        #[arg(long)]
        allow_subagent: Vec<String>,
    },
    /// List configured personas.
    List,
    /// Show the resolved view (config + preset + skills) for one persona.
    Show {
        /// Persona name.
        name: String,
    },
    /// Edit fields on an existing persona. At least one field flag is
    /// required.
    Edit {
        /// Persona name.
        name: String,
        /// Replace the preset reference. Conflicts with --clear-preset.
        #[arg(long, conflicts_with = "clear_preset")]
        preset: Option<String>,
        /// Remove the preset reference entirely.
        #[arg(long, conflicts_with = "preset")]
        clear_preset: bool,
        /// New provider.
        #[arg(long)]
        provider: Option<String>,
        /// New model id.
        #[arg(long)]
        model: Option<String>,
        /// New API base URL.
        #[arg(long)]
        base_url: Option<String>,
        /// New vault credential name.
        #[arg(long)]
        credential: Option<String>,
        /// Replace the channel set. Repeat for multiple channels; pass
        /// the flag at least once to mark a replacement (empty channel
        /// sets are not editable via this flag; use `wirken agents` for
        /// that case).
        #[arg(long)]
        channel: Vec<String>,
        /// New display name.
        #[arg(long)]
        display_name: Option<String>,
    },
    /// Delete a persona row. Workspace and per-agent skill directories
    /// are left on disk; remove them manually if no longer needed.
    Delete {
        /// Persona name.
        name: String,
    },
}

#[derive(Subcommand)]
enum PresetCommands {
    /// List bundled presets that can be installed
    List,
    /// Install a bundled preset to ~/.wirken/presets/<name>/
    Install {
        /// Preset name (e.g. `zirkel`)
        name: String,
    },
    /// Wire a daily cron entry that runs the preset's orchestrator
    Schedule {
        /// Preset name
        name: String,
    },
    /// Remove the wirken-managed cron entry for the preset
    Unschedule {
        /// Preset name
        name: String,
    },
}

#[derive(Subcommand)]
enum ZirkelCommands {
    /// Run the Zirkel orchestrator once (cron or manual entry).
    /// In Scope B this is a stub that loads the installed preset and
    /// reports it's ready. Scope C wires the fetch pipeline.
    Run,
    /// Bind the daily digest to an outbound channel + conversation.
    /// `wirken zirkel run` reads the binding and pushes the digest
    /// after a successful run; `wirken run`'s agent for the bound
    /// agent_id picks up the keep/skip interceptor at startup.
    Bind {
        /// Channel to push digests to (e.g. `signal`, `slack`).
        /// Must match an adapter registered with `wirken channel add`.
        #[arg(long)]
        channel: String,
        /// Conversation id within that channel (Signal phone number,
        /// Slack channel id, etc.).
        #[arg(long)]
        conversation: String,
        /// Agent that owns the keep/skip interceptor for this binding.
        /// Defaults to `default`. Should match a configured agent_id.
        #[arg(long, default_value = "default")]
        agent: String,
        /// Replace an existing binding with a different target.
        /// Required when the agent is already bound elsewhere; same-
        /// target re-binds are always a no-op.
        #[arg(long)]
        force: bool,
    },
    /// Remove the digest binding for an agent.
    Unbind {
        #[arg(long, default_value = "default")]
        agent: String,
    },
    /// Print the current digest binding (or a "no binding" message).
    Status,
    /// Store an api.data.gov API key in the wirken vault for a
    /// zirkel-bound source. Prompts for the key, validates it
    /// against the source's API before storing (a typo'd key
    /// won't survive the round trip).
    AuthSet {
        /// Source name as it appears in `sources.toml` (e.g.
        /// `congress-gov`, `govinfo-gov`).
        #[arg(long)]
        source: String,
    },
    /// List zirkel-bound API keys currently in the vault (names
    /// only — values stay encrypted).
    AuthList,
    /// Compute discrimination (AUC) and reliability calibration of
    /// `candidates.llm_relevance_score` against the user
    /// keep/skip label set from `digest_items.decision`. Reads the
    /// operator's local `~/.wirken/zirkel/aggregator.db`;
    /// computation only, corpus never leaves the machine. See
    /// the module docs for the data-source rationale (SQLite over the
    /// audit chain).
    Calibrate {
        /// Optional `candidates.run_id` filter. Absent → all runs.
        #[arg(long)]
        run_id: Option<String>,
        /// Number of equal-frequency reliability buckets. Capped
        /// at the per-group labeled-set size at compute time so a
        /// small corpus never emits more buckets than rows.
        #[arg(long, default_value_t = 10)]
        buckets: u32,
        /// Stratification axis. `overall` is one report; `source`
        /// groups by `candidates.source_name`; `keyword` explodes
        /// `candidates.matched_keywords` so a multi-keyword
        /// candidate contributes to every keyword's bucket
        /// (per-keyword n's sum to more than the candidate count).
        #[arg(long, default_value = "overall")]
        by: String,
    },
}

#[derive(Subcommand)]
enum CronCommands {
    /// List scheduled cron jobs
    List {
        /// Filter by agent ID
        #[arg(long)]
        agent: Option<String>,
    },
    /// Create a new cron job
    Create {
        /// Cron schedule (e.g., "0 0 9 * * *" for 9am daily)
        schedule: String,
        /// Message to send to the agent
        message: String,
        /// Agent ID
        #[arg(long, default_value = "default")]
        agent: String,
        /// Description
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Delete a cron job
    Delete {
        /// Job ID
        id: String,
    },
    /// Pause a cron job
    Pause {
        /// Job ID
        id: String,
    },
    /// Resume a paused cron job
    Resume {
        /// Job ID
        id: String,
    },
}

#[derive(Subcommand)]
enum VaultCommands {
    /// Destroy the device key and all stored credentials, starting over.
    /// Used after a forgotten passphrase, where the vault refuses to
    /// overwrite the keychain it cannot unwrap. Requires typing `reset`.
    Reset,
    /// Re-seal a vault from before destination binding: back it up,
    /// propose where each credential may go, ask for `yes`, re-seal in
    /// one transaction and verify. Takes the passphrase at a terminal.
    Migrate {
        /// Write the proposal to this file to edit, or read it back
        /// when the file exists
        #[arg(long, value_name = "FILE")]
        edit: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand)]
enum CredentialCommands {
    /// List stored credentials (metadata only — no secrets shown)
    List,
    /// Add a new credential. Prompts for the value on stderr; the
    /// value is encrypted with the device key before being written
    /// to the vault.
    Add {
        /// Credential name (referenced by `vault:NAME` in mcp.json
        /// auth blocks and other config)
        name: String,
        /// Optional channel/category tag for `wirken credentials list`
        #[arg(long)]
        channel: Option<String>,
        /// Read the value from stdin instead of prompting. A single
        /// trailing newline is stripped. Useful for piping:
        /// `echo "$SECRET" | wirken credentials add NAME --stdin`.
        #[arg(long, conflicts_with = "value_file")]
        stdin: bool,
        /// Read the value from a file. A single trailing newline is
        /// stripped. Mutually exclusive with --stdin.
        #[arg(long, conflicts_with = "stdin")]
        value_file: Option<std::path::PathBuf>,
        /// Host `http_request` may send it to: `host` for port 443, or `host:port` (repeatable)
        #[arg(long = "host")]
        host: Vec<String>,
        /// MCP server it may be handed to, pinned to the server's signed
        /// entry (repeatable)
        #[arg(long = "mcp-server")]
        mcp_server: Vec<String>,
        /// Model provider it may authenticate to, with --base-url
        #[arg(long, requires = "base_url")]
        provider: Option<String>,
        /// Base URL of that provider; its origin is what is allowed
        #[arg(long, requires = "provider")]
        base_url: Option<String>,
        /// Channel adapter it may be handed to (repeatable)
        #[arg(long = "adapter")]
        adapter: Vec<String>,
        /// The plan sign-in endpoints
        #[arg(long)]
        plan: bool,
        /// Host of a proxy archive's bucket endpoint whose requests it
        /// signs: `host` for port 443, or `host:port` (repeatable). Not
        /// a host `http_request` may send it to.
        #[arg(long = "archive")]
        archive: Vec<String>,
        /// Host of the identity provider's token endpoint where it
        /// authenticates the proxy's token exchanges: `host` for port
        /// 443, or `host:port` (repeatable). Not a host `http_request`
        /// may send it to.
        #[arg(long = "token-exchange")]
        token_exchange: Vec<String>,
        /// Store the value as an identifier (an address, a number, a
        /// URL) rather than a secret. Leak detection refuses
        /// model-authored content that contains a stored secret; an
        /// identifier may appear in messages.
        #[arg(long)]
        identifier: bool,
    },
    /// Rotate a credential's value. Prompts for the new value on
    /// stderr unless --stdin or --value-file supplies it.
    Rotate {
        /// Credential name
        name: String,
        /// Read the new value from stdin instead of prompting. A
        /// single trailing newline is stripped.
        #[arg(long, conflicts_with = "value_file")]
        stdin: bool,
        /// Read the new value from a file. A single trailing newline
        /// is stripped. Mutually exclusive with --stdin.
        #[arg(long, conflicts_with = "stdin")]
        value_file: Option<std::path::PathBuf>,
    },
    /// Sign in to plan mode in the browser and
    /// keep the sign-in in the vault. The first sign-in registers this
    /// app with the provider; later ones reuse the registration.
    Authorize {
        /// Vault entry to keep the sign-in under
        #[arg(default_value = "openai-plan")]
        entry: String,
        /// Loopback port for the sign-in callback (default: any free
        /// port)
        #[arg(long)]
        port: Option<u16>,
        /// Print the sign-in URL instead of opening a browser
        #[arg(long)]
        no_browser: bool,
    },
    /// Sign out of a plan sign-in: revoke the session at the provider,
    /// clear the tokens, and keep the registration for the next
    /// sign-in.
    SignOut {
        /// Vault entry holding the sign-in
        #[arg(default_value = "openai-plan")]
        entry: String,
    },
    /// Write a plan sign-in to a new owner-only file for another host
    /// (a headless or self-hosted machine) and clear its tokens here.
    ExportPlan {
        /// Vault entry holding the sign-in
        #[arg(default_value = "openai-plan")]
        entry: String,
        /// File to create; it must not exist
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Store a plan sign-in exported on another host. This host keeps
    /// its own host id.
    ImportPlan {
        /// Vault entry to store the sign-in under
        #[arg(default_value = "openai-plan")]
        entry: String,
        /// The exported file
        #[arg(long)]
        from: std::path::PathBuf,
    },
    /// Remove a credential by name. The encrypted row is deleted from
    /// the vault. Errors if no credential with that name exists. A plan
    /// sign-in's session is revoked at the provider first.
    Remove {
        /// Credential name
        name: String,
    },
    /// Allow a credential a destination. Takes the vault passphrase at a
    /// terminal; refuses inside a Wirken `exec`.
    Grant {
        /// Credential name
        name: String,
        /// Host `http_request` may send it to: `host` for port 443, or `host:port` (repeatable)
        #[arg(long = "host")]
        host: Vec<String>,
        /// MCP server it may be handed to, pinned to the server's signed
        /// entry (repeatable)
        #[arg(long = "mcp-server")]
        mcp_server: Vec<String>,
        /// Model provider it may authenticate to, with --base-url
        #[arg(long, requires = "base_url")]
        provider: Option<String>,
        /// Base URL of that provider; its origin is what is allowed
        #[arg(long, requires = "provider")]
        base_url: Option<String>,
        /// Channel adapter it may be handed to (repeatable)
        #[arg(long = "adapter")]
        adapter: Vec<String>,
        /// The plan sign-in endpoints
        #[arg(long)]
        plan: bool,
        /// Host of a proxy archive's bucket endpoint whose requests it
        /// signs: `host` for port 443, or `host:port` (repeatable). Not
        /// a host `http_request` may send it to.
        #[arg(long = "archive")]
        archive: Vec<String>,
        /// Host of the identity provider's token endpoint where it
        /// authenticates the proxy's token exchanges: `host` for port
        /// 443, or `host:port` (repeatable). Not a host `http_request`
        /// may send it to.
        #[arg(long = "token-exchange")]
        token_exchange: Vec<String>,
    },
    /// Remove a destination from a credential. Takes the vault
    /// passphrase at a terminal; refuses inside a Wirken `exec`.
    Revoke {
        /// Credential name
        name: String,
        /// Host `http_request` may send it to: `host` for port 443, or `host:port` (repeatable)
        #[arg(long = "host")]
        host: Vec<String>,
        /// MCP server it may be handed to, pinned to the server's signed
        /// entry (repeatable)
        #[arg(long = "mcp-server")]
        mcp_server: Vec<String>,
        /// Model provider it may authenticate to, with --base-url
        #[arg(long, requires = "base_url")]
        provider: Option<String>,
        /// Base URL of that provider; its origin is what is allowed
        #[arg(long, requires = "provider")]
        base_url: Option<String>,
        /// Channel adapter it may be handed to (repeatable)
        #[arg(long = "adapter")]
        adapter: Vec<String>,
        /// The plan sign-in endpoints
        #[arg(long)]
        plan: bool,
        /// Host of a proxy archive's bucket endpoint whose requests it
        /// signs: `host` for port 443, or `host:port` (repeatable). Not
        /// a host `http_request` may send it to.
        #[arg(long = "archive")]
        archive: Vec<String>,
        /// Host of the identity provider's token endpoint where it
        /// authenticates the proxy's token exchanges: `host` for port
        /// 443, or `host:port` (repeatable). Not a host `http_request`
        /// may send it to.
        #[arg(long = "token-exchange")]
        token_exchange: Vec<String>,
    },
    /// Show one credential's non-secret metadata (provider, granted
    /// scopes for OAuth, timestamps). The secret value is never
    /// displayed; only metadata routes through this command.
    Show {
        /// Credential name
        name: String,
    },
    /// Re-run the OAuth authorization flow for an existing credential
    /// with a new scope selection. The current scopes seed the
    /// interactive picker so the operator can add or drop without
    /// retyping the whole set. Non-OAuth credentials cannot be
    /// rescoped.
    Rescope {
        /// Credential name
        name: String,
        /// Explicit scope selection (repeatable). The required floor
        /// is always included. Skips the interactive picker.
        #[arg(
            long,
            value_name = "ID",
            conflicts_with_all = ["no_scopes", "all_scopes"]
        )]
        scope: Vec<String>,
        /// Request only the required scope floor; skip the picker.
        #[arg(long, conflicts_with_all = ["scope", "all_scopes"])]
        no_scopes: bool,
        /// Request every scope in the provider's catalog; skip the
        /// picker.
        #[arg(long, conflicts_with_all = ["scope", "no_scopes"])]
        all_scopes: bool,
    },
}

#[derive(Subcommand)]
enum ApproverCommands {
    /// Add an allowed approver for the given channel adapter.
    /// `user_id` is the platform-side id (Telegram numeric id as a
    /// string, e.g. "12345"; future channels use whatever id their
    /// platform exposes). `--display` is an optional human label
    /// the audit row's `approved_by` field carries when the
    /// adapter does not supply one.
    Add {
        adapter_id: String,
        #[arg(allow_hyphen_values = true)]
        user_id: String,
        #[arg(long)]
        display: Option<String>,
    },
    /// List approvers, optionally filtered by adapter.
    List {
        #[arg(long)]
        adapter: Option<String>,
    },
    /// Remove an approver.
    Remove {
        adapter_id: String,
        #[arg(allow_hyphen_values = true)]
        user_id: String,
    },
    /// Configure the conversation where approval messages render
    /// for the given channel adapter. Encoding is adapter-native:
    /// Telegram takes its `i64` chat id as a decimal string (often
    /// negative for groups/supergroups); Signal takes the base64
    /// group_id (or E.164 phone / ACI UUID for 1:1 DM approval).
    /// Without this set, NeedsApproval requests on this adapter's
    /// sessions fail-closed at the gate's preflight.
    SetChat {
        adapter_id: String,
        /// A Telegram group's id is negative and is taken as it is.
        #[arg(allow_hyphen_values = true)]
        conversation_id: String,
        /// Signal only, with a number: the same account's ACI UUID. A
        /// message from that account that arrives by UUID, without its
        /// number, counts as coming from the approval chat.
        #[arg(long)]
        uuid: Option<String>,
    },
    /// Show the configured approval conversation for an adapter.
    ShowChat { adapter_id: String },
}

#[derive(Subcommand)]
enum WebchatCommands {
    /// Print a one-time webchat login URL, valid for 60 seconds.
    Open {
        /// Open the URL in the default browser as well.
        #[arg(long)]
        browser: bool,
        /// Who the login is for. Audit rows name it as
        /// `webchat:<name>`: letters, digits, `.`, `_`, `-` and `@`.
        #[arg(long)]
        name: Option<String>,
        /// A login that reads and changes nothing: it cannot send,
        /// approve, stop or revoke.
        #[arg(long, requires = "name")]
        read_only: bool,
    },
}

#[derive(Subcommand)]
enum SenderCommands {
    /// Admit a sender on a channel. `sender_id` is the platform id
    /// the adapter reports, exactly: a Telegram numeric user id, a
    /// Slack or Discord user id, an E.164 number on Signal, the
    /// number without `+` on WhatsApp, a Matrix MXID, a Teams user
    /// id, a Google Chat `users/<id>` path, an iMessage handle. `wirken senders
    /// refused` shows the ids it has dropped.
    Add {
        /// telegram, discord, slack, teams, matrix, whatsapp, signal,
        /// google-chat or imessage.
        channel: String,
        /// A Telegram group's id is negative and is taken as it is.
        #[arg(allow_hyphen_values = true)]
        sender_id: String,
        /// The id is a group, room, channel or space id instead, and
        /// admits every member of it.
        #[arg(long)]
        group: bool,
        /// A label for `list`. Not matched on.
        #[arg(long)]
        label: Option<String>,
    },
    /// Take an entry off a channel. Pass `--group` for a group entry.
    Remove {
        channel: String,
        #[arg(allow_hyphen_values = true)]
        sender_id: String,
        #[arg(long)]
        group: bool,
    },
    /// List the admitted entries, optionally for one channel.
    List { channel: Option<String> },
    /// List the most recent inbound messages the gateway refused,
    /// newest first, with the sender and conversation ids to admit.
    Refused {
        channel: Option<String>,
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum ProxyCommands {
    /// Manage client tokens
    #[command(subcommand)]
    Token(ProxyTokenCommands),
    /// Manage the write-once archive of bodies
    #[command(subcommand)]
    Archive(ProxyArchiveCommands),
    /// Manage what a JWT of the identity provider in proxy.json is
    /// given: grant sets, and the mappings that select one
    #[command(subcommand)]
    Identity(ProxyIdentityCommands),
    /// List proxy sessions: one conversation each, with its token,
    /// start, calls and model.
    Sessions {
        /// A token's id or name, to list its sessions only.
        #[arg(long)]
        token: Option<String>,
    },
    /// Start a client in a container that reaches the proxy listener
    /// and the --egress hosts, and nothing else, with a token minted
    /// for the run and revoked when it ends. Run at a terminal.
    /// Write a recorded `proxy run` to stdout as asciicast v2, read
    /// back from the run's lane. Opens the vault for the history key.
    Recording {
        /// The run's lane, `proxy-<token id>`.
        lane: String,
    },
    Run {
        /// The image the client runs in. It must be on this host: a
        /// run does not pull. Not taken under sandbox mode landlock,
        /// which runs the client on this host.
        #[arg(long)]
        image: Option<String>,
        /// A folder the client reads and writes, at /workspace.
        #[arg(long)]
        workspace: Option<std::path::PathBuf>,
        /// A folder the client may read, at /mnt/ro/<its name>. Repeat
        /// for more, up to eight.
        #[arg(long = "read-only")]
        read_only: Vec<std::path::PathBuf>,
        /// A host the client may reach through its sidecar, HTTPS on
        /// 443 or HTTP on 80: a domain name, *.<domain>, or *. Repeat
        /// for more. Without it the client reaches the listener only.
        #[arg(long = "egress")]
        egress: Vec<String>,
        /// Put a host --egress does not name to the operator, through
        /// `wirken permissions pending`. An answer holds for the run.
        #[arg(long)]
        egress_ask: bool,
        /// An instruction file the client reads, by its path from the
        /// workspace root. Its hash is recorded at start. Repeat for
        /// more; the default is AGENTS.md.
        #[arg(long = "instruction", default_value = "AGENTS.md")]
        instructions: Vec<String>,
        /// Refuse the run unless each instruction file present verifies
        /// against the skill registry root, and mount each read-only as
        /// verified.
        #[arg(long)]
        require_signed_instructions: bool,
        /// Keep what the client showed and was told, with stored
        /// secrets removed, encrypted under a key in the vault.
        #[arg(long)]
        record: bool,
        /// An upstream from proxy.json the run's token may reach.
        /// Repeat for more.
        #[arg(long = "upstream")]
        upstreams: Vec<String>,
        /// A model the run's token may ask for. Repeat for more.
        #[arg(long = "model")]
        models: Vec<String>,
        /// Spend ceiling over the window, in US dollars.
        #[arg(long)]
        ceiling_usd: Option<f64>,
        /// Call ceiling over the window.
        #[arg(long)]
        ceiling_calls: Option<u64>,
        /// The window the ceilings apply over: hour, day or week.
        #[arg(long, default_value = "day")]
        window: String,
        /// An MCP server whose tools the run may call at the MCP
        /// endpoint. Its entry must be signed. Repeat for more.
        #[arg(long = "mcp-server")]
        mcp_servers: Vec<String>,
        /// The agent whose MCP servers --mcp-server names.
        #[arg(long, default_value = "default")]
        agent: String,
        /// The client's command and arguments, after --.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

#[derive(Subcommand)]
enum ProxyArchiveCommands {
    /// Make an archived body unreadable by destroying its key. The
    /// object stays locked in the bucket. This cannot be undone. Run
    /// at a terminal.
    Redact {
        /// One body's SHA-256, as on its proxy_request or
        /// proxy_response row.
        #[arg(required_unless_present = "session", conflicts_with = "session")]
        sha256: Option<String>,
        /// Every archived body of this proxy session, as `wirken proxy
        /// sessions` lists it.
        #[arg(long)]
        session: Option<String>,
        /// Why, for the row.
        #[arg(long)]
        reason: String,
    },
}

#[derive(Subcommand)]
enum ProxyIdentityCommands {
    /// Manage grant sets: what a token carries, given to the JWTs a
    /// mapping selects
    #[command(subcommand, name = "grant-set")]
    GrantSet(ProxyGrantSetCommands),
    /// Give a grant set to the JWTs whose grant claim holds a value,
    /// or to one subject. Run at a terminal.
    Map {
        /// The grant set.
        grant_set: String,
        /// A value of the claim proxy.json names as `grant_claim`.
        #[arg(long, conflicts_with = "subject")]
        claim_value: Option<String>,
        /// A subject, as the issuer's `sub`. Used where no claim value
        /// of the JWT is mapped.
        #[arg(long)]
        subject: Option<String>,
    },
    /// Remove a mapping. Run at a terminal.
    Unmap {
        #[arg(long, conflicts_with = "subject")]
        claim_value: Option<String>,
        #[arg(long)]
        subject: Option<String>,
    },
    /// List the issuer, the grant sets and the mappings.
    List,
}

#[derive(Subcommand)]
enum ProxyGrantSetCommands {
    /// Write a grant set, in place of any of the same name. Run at a
    /// terminal.
    Set {
        /// A name for the grant set (letters, digits, - and _).
        name: String,
        /// An upstream from proxy.json its callers may reach. Repeat
        /// for more; they are tried in the order given.
        #[arg(long = "upstream")]
        upstreams: Vec<String>,
        /// A model its callers may ask for. Repeat for more. Without
        /// it they may ask for any model.
        #[arg(long = "model")]
        models: Vec<String>,
        /// Spend ceiling over the window, in US dollars, for each
        /// subject. Calls for a model with no price are refused under
        /// it.
        #[arg(long)]
        ceiling_usd: Option<f64>,
        /// Call ceiling over the window, for each subject.
        #[arg(long)]
        ceiling_calls: Option<u64>,
        /// The window the ceilings apply over: hour, day or week.
        #[arg(long, default_value = "day")]
        window: String,
        /// An MCP server whose tools its callers may list and call at
        /// the proxy's MCP endpoint. Its entry must be signed. Repeat
        /// for more.
        #[arg(long = "mcp-server")]
        mcp_servers: Vec<String>,
        /// The agent whose MCP servers --mcp-server names, and whose
        /// permission gate the tool calls run under.
        #[arg(long, default_value = "default")]
        agent: String,
    },
    /// Remove a grant set no mapping names. Run at a terminal.
    Remove {
        /// The grant set's name.
        name: String,
    },
}

#[derive(Subcommand)]
enum ProxyTokenCommands {
    /// Issue a token for a client of the proxy. The token is printed
    /// once and stored only as a digest. Run at a terminal.
    Issue {
        /// A name for the token (letters, digits, - and _).
        name: String,
        /// An upstream from proxy.json the token may reach. Repeat for
        /// more; they are tried in the order given.
        #[arg(long = "upstream")]
        upstreams: Vec<String>,
        /// A model the token may ask for. Repeat for more. Without it
        /// the token may ask for any model.
        #[arg(long = "model")]
        models: Vec<String>,
        /// Spend ceiling over the window, in US dollars. Calls for a
        /// model with no price are refused under it.
        #[arg(long)]
        ceiling_usd: Option<f64>,
        /// Call ceiling over the window.
        #[arg(long)]
        ceiling_calls: Option<u64>,
        /// The window the ceilings apply over: hour, day or week.
        #[arg(long, default_value = "day")]
        window: String,
        /// An MCP server whose tools the token may list and call at
        /// the proxy's MCP endpoint. Its entry must be signed. Repeat
        /// for more.
        #[arg(long = "mcp-server")]
        mcp_servers: Vec<String>,
        /// The agent whose MCP servers --mcp-server names, and whose
        /// permission gate the token's tool calls run under.
        #[arg(long, default_value = "default")]
        agent: String,
    },
    /// Revoke a token by its id or name. Run at a terminal.
    Revoke {
        /// The token's id or name.
        token: String,
    },
    /// List tokens: id, name and what each allows. Never a token.
    List,
}

#[derive(Subcommand)]
enum HookCommands {
    /// Register an external hook process by its Ed25519 public key.
    /// The hook process must run independently and connect to
    /// `<data_dir>/sockets/gateway-hooks.sock`. `--type observe`
    /// receives audit events via pull cursor with no return path;
    /// `--type veto` receives synchronous pre-dispatch tool calls and
    /// returns allow or deny; `--type egress` receives synchronous
    /// post-execution tool output and returns allow, replace, or
    /// refuse.
    Register {
        /// Hook identifier (printable, no whitespace).
        hook_id: String,
        /// 32-byte Ed25519 public key, hex-encoded (64 chars).
        pubkey_hex: String,
        /// `observe`, `veto`, or `egress`.
        #[arg(long, value_name = "TYPE")]
        r#type: String,
    },
    /// List registered hooks.
    List,
    /// Remove a hook from the registry. A running gateway drops its
    /// connection within seconds and no longer waits for it.
    Unregister { hook_id: String },
}

#[derive(Subcommand)]
enum McpCommands {
    /// Run the OAuth2 authorization code flow for an HTTP MCP
    /// server with `auth.type = "oauth2"`. Opens the user's browser
    /// to the provider's authorization URL, spins up a localhost
    /// callback listener, exchanges the code for tokens, and stores
    /// the tokens in the vault under the credential name from the
    /// server's auth block.
    ///
    /// Supported providers: linear, notion, github, google.
    /// Operators must register their own OAuth app at the provider
    /// and supply WIRKEN_<PROVIDER>_CLIENT_ID (and CLIENT_SECRET if
    /// the provider is confidential) before running this command.
    Authorize {
        /// MCP server name from mcp.json
        server: String,
        /// Per-agent mcp.json (default: shared ~/.wirken/mcp.json)
        #[arg(long)]
        agent: Option<String>,
        /// Explicit scope selection (repeatable). The required floor
        /// is always included regardless. Skips the interactive
        /// picker. Mutually exclusive with --no-scopes and
        /// --all-scopes.
        #[arg(
            long,
            value_name = "ID",
            conflicts_with_all = ["no_scopes", "all_scopes"]
        )]
        scope: Vec<String>,
        /// Request only the required scope floor; skip the picker.
        /// Useful for scripted bootstraps that want the minimum.
        /// Mutually exclusive with --scope and --all-scopes.
        #[arg(long, conflicts_with_all = ["scope", "all_scopes"])]
        no_scopes: bool,
        /// Request every scope in the provider's catalog; skip the
        /// picker. Mutually exclusive with --scope and --no-scopes.
        #[arg(long, conflicts_with_all = ["scope", "no_scopes"])]
        all_scopes: bool,
    },
    /// Sign an MCP server entry in `mcp.json`. Computes the
    /// canonical entry hash, signs it with the operator's
    /// signing key, and writes `signature` + `signer_key` back to
    /// the file. Reuses `~/.wirken/signing-key.hex` (the same key
    /// `wirken skills sign` uses); generates one on first use.
    Sign {
        /// MCP server name from mcp.json.
        server: String,
        /// Per-agent mcp.json (default: shared ~/.wirken/mcp.json).
        #[arg(long)]
        agent: Option<String>,
    },
    /// Verify the signature on one or every MCP server entry in
    /// `mcp.json`. Reports `valid`, `invalid`, or `unsigned` per
    /// entry. Reads the compile-time anchor and applies the
    /// delegation gate when one is configured.
    Verify {
        /// MCP server name. Omit to verify every entry.
        server: Option<String>,
        /// Per-agent mcp.json (default: shared ~/.wirken/mcp.json).
        #[arg(long)]
        agent: Option<String>,
    },
}

/// Build the tracing filter from the operator's `RUST_LOG`, falling
/// back to `wirken=warn` when there is none.
///
/// The fallback directive used to be appended to `from_default_env()`
/// unconditionally. A directive added later wins over an earlier one
/// on the same target, and `wirken` prefix-matches every workspace
/// crate, so any operator filter naming one of them was discarded,
/// `RUST_LOG=wirken=info` included: the opt-in the comment in `main`
/// recommends could not take effect.
fn build_env_filter(rust_log: Option<&str>) -> tracing_subscriber::EnvFilter {
    match rust_log {
        // Take the operator's filter exactly as written. Anything
        // they left unspecified keeps EnvFilter's own default.
        Some(v) if !v.trim().is_empty() => tracing_subscriber::EnvFilter::new(v),
        // No filter set. `EnvFilter::new("")` is what
        // `from_default_env()` yields for an unset `RUST_LOG`, so the
        // default path is unchanged.
        _ => tracing_subscriber::EnvFilter::new("").add_directive("wirken=warn".parse().unwrap()),
    }
}

/// The `(command, subcommand)` an invocation names when it changes
/// authority or configuration: grants, skills, MCP entries, credentials,
/// the vault, the audit halt, agents, channels, cron jobs, hooks,
/// personas, presets, web chat logins, Zirkel bindings, setup and
/// imported archives. `None` for a
/// read and for every other command. Each listed
/// command is matched exhaustively, so a new subcommand is classified
/// where it is added.
fn authority_change(command: &Commands) -> Option<(&'static str, &'static str)> {
    let change = match command {
        Commands::Permissions(cmd) => (
            "permissions",
            match cmd {
                PermissionCommands::Approve { .. } => "approve",
                PermissionCommands::Revoke { .. } => "revoke",
                PermissionCommands::Pending(PendingCommands::Approve { .. }) => "pending approve",
                PermissionCommands::Pending(PendingCommands::Deny { .. }) => "pending deny",
                PermissionCommands::Pending(
                    PendingCommands::List | PendingCommands::Show { .. },
                )
                | PermissionCommands::List { .. }
                | PermissionCommands::ListPending { .. } => return None,
            },
        ),
        Commands::Skills(cmd) => (
            "skills",
            match cmd {
                SkillCommands::Install { .. } => "install",
                SkillCommands::Sign { .. } => "sign",
                SkillCommands::SignInstruction { .. } => "sign-instruction",
                SkillCommands::SignIndex { .. } => "sign-index",
                SkillCommands::TrustRoot { .. } => "trust-root",
                SkillCommands::RestoreBundled => "restore-bundled",
                SkillCommands::Migrate { .. } => "migrate",
                SkillCommands::Search { .. }
                | SkillCommands::List
                | SkillCommands::Verify { .. } => return None,
            },
        ),
        Commands::Proxy(ProxyCommands::Token(cmd)) => (
            "proxy",
            match cmd {
                ProxyTokenCommands::Issue { .. } => "token issue",
                ProxyTokenCommands::Revoke { .. } => "token revoke",
                ProxyTokenCommands::List => return None,
            },
        ),
        Commands::Proxy(ProxyCommands::Run { .. }) => ("proxy", "run"),
        Commands::Proxy(ProxyCommands::Recording { .. }) => ("proxy", "recording"),
        Commands::Proxy(ProxyCommands::Archive(ProxyArchiveCommands::Redact { .. })) => {
            ("proxy", "archive redact")
        }
        Commands::Proxy(ProxyCommands::Identity(cmd)) => (
            "proxy",
            match cmd {
                ProxyIdentityCommands::GrantSet(ProxyGrantSetCommands::Set { .. }) => {
                    "identity grant-set set"
                }
                ProxyIdentityCommands::GrantSet(ProxyGrantSetCommands::Remove { .. }) => {
                    "identity grant-set remove"
                }
                ProxyIdentityCommands::Map { .. } => "identity map",
                ProxyIdentityCommands::Unmap { .. } => "identity unmap",
                ProxyIdentityCommands::List => return None,
            },
        ),
        Commands::Mcp(cmd) => (
            "mcp",
            match cmd {
                McpCommands::Authorize { .. } => "authorize",
                McpCommands::Sign { .. } => "sign",
                McpCommands::Verify { .. } => return None,
            },
        ),
        Commands::Credentials(cmd) => (
            "credentials",
            match cmd {
                CredentialCommands::Add { .. } => "add",
                CredentialCommands::Rotate { .. } => "rotate",
                CredentialCommands::Authorize { .. } => "authorize",
                CredentialCommands::SignOut { .. } => "sign-out",
                CredentialCommands::ExportPlan { .. } => "export-plan",
                CredentialCommands::ImportPlan { .. } => "import-plan",
                CredentialCommands::Remove { .. } => "remove",
                CredentialCommands::Grant { .. } => "grant",
                CredentialCommands::Revoke { .. } => "revoke",
                CredentialCommands::Rescope { .. } => "rescope",
                CredentialCommands::List | CredentialCommands::Show { .. } => return None,
            },
        ),
        Commands::Audit(cmd) => (
            "audit",
            match cmd {
                AuditCommands::Acknowledge { .. } => "acknowledge",
                AuditCommands::Log { .. }
                | AuditCommands::Verify { .. }
                | AuditCommands::VerifyAttestations { .. } => return None,
            },
        ),
        Commands::Agents(cmd) => (
            "agents",
            match cmd {
                AgentCommands::Add { .. } => "add",
                AgentCommands::Remove { .. } => "remove",
                AgentCommands::Bind { .. } => "bind",
                AgentCommands::AllowSubagent { .. } => "allow-subagent",
                AgentCommands::DenySubagent { .. } => "deny-subagent",
                AgentCommands::Set { .. } => "set",
                AgentCommands::SetEgress { .. } => "set-egress",
                AgentCommands::Stop { .. } => "stop",
                AgentCommands::Resume { .. } => "resume",
                AgentCommands::Rollback { .. } => "rollback",
                AgentCommands::GrantExecCredential { .. } => "grant-exec-credential",
                AgentCommands::RevokeExecCredential { .. } => "revoke-exec-credential",
                AgentCommands::List => return None,
            },
        ),
        Commands::Channel(cmd) => (
            "channel",
            match cmd {
                ChannelCommands::Add { .. } => "add",
                ChannelCommands::Remove { .. } => "remove",
                ChannelCommands::List => return None,
            },
        ),
        Commands::Vault(cmd) => (
            "vault",
            match cmd {
                VaultCommands::Reset => "reset",
                VaultCommands::Migrate { .. } => "migrate",
            },
        ),
        Commands::Cron(cmd) => (
            "cron",
            match cmd {
                CronCommands::Create { .. } => "create",
                CronCommands::Delete { .. } => "delete",
                CronCommands::Pause { .. } => "pause",
                CronCommands::Resume { .. } => "resume",
                CronCommands::List { .. } => return None,
            },
        ),
        Commands::Hooks(cmd) => (
            "hooks",
            match cmd {
                HookCommands::Register { .. } => "register",
                HookCommands::Unregister { .. } => "unregister",
                HookCommands::List => return None,
            },
        ),
        Commands::Persona(cmd) => (
            "persona",
            match cmd {
                PersonaCommands::Create { .. } => "create",
                PersonaCommands::Edit { .. } => "edit",
                PersonaCommands::Delete { .. } => "delete",
                PersonaCommands::List | PersonaCommands::Show { .. } => return None,
            },
        ),
        Commands::Preset(cmd) => (
            "preset",
            match cmd {
                PresetCommands::Install { .. } => "install",
                PresetCommands::Schedule { .. } => "schedule",
                PresetCommands::Unschedule { .. } => "unschedule",
                PresetCommands::List => return None,
            },
        ),
        // A login token is a web chat session that can decide approvals.
        Commands::Webchat(cmd) => (
            "webchat",
            match cmd {
                WebchatCommands::Open { .. } => "open",
            },
        ),
        // Setup writes the provider, the vault, channels, the service
        // and, with `--org`, the org policy.
        Commands::Setup { .. } => ("setup", ""),
        Commands::Import { .. } => ("import", ""),
        Commands::Zirkel(cmd) => (
            "zirkel",
            match cmd {
                ZirkelCommands::Bind { .. } => "bind",
                ZirkelCommands::Unbind { .. } => "unbind",
                ZirkelCommands::AuthSet { .. } => "auth-set",
                ZirkelCommands::Run
                | ZirkelCommands::Status
                | ZirkelCommands::AuthList
                | ZirkelCommands::Calibrate { .. } => return None,
            },
        ),
        // The grant an ask is given is its caller's to give.
        Commands::Ask { allow, .. } if !allow.is_empty() => ("ask", "--allow"),
        // Not changes of authority, and refused all the same: inside an
        // `exec` these would read sessions, and an archive's bodies, to
        // the agent that ran them, across channels.
        Commands::Backup { .. } => ("backup", ""),
        Commands::Sessions(SessionCommands::Search { .. }) => ("sessions", "search"),
        Commands::Sessions(SessionCommands::Calls { .. }) => ("sessions", "calls"),
        Commands::Sessions(SessionCommands::Export { .. }) => ("sessions", "export"),
        Commands::Sessions(SessionCommands::Verify { .. }) => ("sessions", "verify"),
        Commands::Sessions(SessionCommands::Redact { .. }) => ("sessions", "redact"),
        _ => return None,
    };
    Some(change)
}

/// A command whose output is closed early, as by `| head`, exits 141, as
/// a process the pipe signal ended would, instead of reporting a panic.
/// Main thread only: a gateway task that cannot print fails on its own,
/// as before.
fn exit_quietly_on_closed_output() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let payload = info.payload();
        let message = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or("");
        if std::thread::current().name() == Some("main")
            && message.starts_with("failed printing to std")
            && message.contains("Broken pipe")
        {
            std::process::exit(141);
        }
        previous(info);
    }));
}

/// Whether this process is a channel adapter's, which keeps its own
/// default TLS provider ([`commands::process_tls`]).
fn runs_an_adapter(cli: &Cli) -> bool {
    matches!(cli.command, Commands::Adapter { .. })
}

#[tokio::main]
async fn main() -> Result<()> {
    // Every session this process opens names the build on its opening
    // chain head.
    wirken_audit::set_build_identity(build_info::audit_identity());

    exit_quietly_on_closed_output();
    let cli = Cli::parse();
    // Before anything opens a connection.
    commands::process_tls::install(runs_an_adapter(&cli));

    // The default filter applies to every crate whose name starts
    // with `wirken` (the EnvFilter target-match is a prefix, so
    // `wirken` covers `wirken`, `wirken_vault`, `wirken_mcp_proxy`,
    // `wirken_agent`, every workspace crate). `warn` is the floor
    // for default-visible output: the boot banner is built from
    // explicit `println!` lines, and INFO from any wirken crate is
    // observability that an operator opts into with
    // `RUST_LOG=wirken=info`. Lowering this to `info` (the prior
    // default) produced ~15 timestamped lines per boot mixed in
    // with the banner; see 1.5.1's first-run regression and step 4
    // of the install-experience overhaul for the failure mode.
    //
    // It is a default, not a floor applied over the operator's
    // filter. See `build_env_filter`.
    let logs = tracing_subscriber::fmt()
        .with_env_filter(build_env_filter(std::env::var("RUST_LOG").ok().as_deref()));
    // The chat holds log output while it has the screen, so a line
    // cannot draw over it. Every other command writes each event on
    // one line of stdout, so an event cannot print a line of its own
    // beside an approval prompt.
    #[cfg(unix)]
    if matches!(cli.command, Commands::Chat { .. }) {
        logs.with_writer(commands::chat::log_writer).init();
    } else {
        logs.with_writer(commands::one_line_logs::writer).init();
    }
    #[cfg(not(unix))]
    logs.with_writer(commands::one_line_logs::writer).init();

    if let Some((command, invocation)) = authority_change(&cli.command) {
        commands::refuse_inside_exec(command, invocation)?;
    }

    match cli.command {
        Commands::Setup {
            install_service,
            uninstall_service,
            org,
        } => {
            if uninstall_service {
                return commands::service::uninstall_service();
            }
            commands::setup::run(install_service, org).await
        }
        Commands::Chat { agent } => {
            #[cfg(unix)]
            {
                commands::chat::run(agent).await
            }
            #[cfg(not(unix))]
            {
                let _ = agent;
                anyhow::bail!("wirken chat is not available on this platform")
            }
        }
        Commands::Run {
            port,
            provider,
            model,
            base_url,
        } => {
            let over = commands::run::ProviderOverride {
                provider,
                model,
                base_url,
            };
            commands::run::run(port, over).await
        }
        Commands::Adapter { channel } => commands::adapter::run(&channel).await,
        Commands::McpProxy { supervise } => {
            if supervise {
                commands::mcp_proxy::supervise().await
            } else {
                commands::mcp_proxy::run().await
            }
        }
        Commands::EgressSidecar {
            socket,
            listen,
            inject_listen,
        } => {
            let addr: std::net::SocketAddr = listen
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid --listen '{listen}': {e}"))?;
            let inject: Option<std::net::SocketAddr> = inject_listen
                .map(|a| {
                    a.parse()
                        .map_err(|e| anyhow::anyhow!("invalid --inject-listen '{a}': {e}"))
                })
                .transpose()?;
            #[cfg(unix)]
            {
                wirken_agent::sandbox_egress::run_sidecar(socket, addr, inject).await?;
                Ok(())
            }
            #[cfg(not(unix))]
            {
                let _ = (socket, addr, inject);
                anyhow::bail!("egress-sidecar is not available on this platform")
            }
        }
        Commands::InjectRelay {
            listen,
            to,
            command,
        } => {
            let listen: std::net::SocketAddr = listen
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid --listen '{listen}': {e}"))?;
            let to: std::net::SocketAddr = to
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid --to '{to}': {e}"))?;
            #[cfg(unix)]
            {
                let status =
                    wirken_agent::sandbox_egress::run_inject_relay(listen, to, command).await?;
                std::process::exit(status);
            }
            #[cfg(not(unix))]
            {
                let _ = (listen, to, command);
                anyhow::bail!("inject-relay is not available on this platform")
            }
        }
        Commands::Channel(cmd) => match cmd {
            ChannelCommands::Add {
                channel,
                token,
                phone_number_id,
                verify_token,
                app_secret,
                project_number,
                app_id,
                homeserver,
                username,
                bluebubbles_url,
                app_token,
                phone_number,
                endpoint,
                allowed_senders,
            } => {
                commands::channel::add(
                    &channel,
                    commands::channel::AddFlags {
                        token,
                        phone_number_id,
                        verify_token,
                        app_secret,
                        project_number,
                        app_id,
                        homeserver,
                        username,
                        bluebubbles_url,
                        app_token,
                        phone_number,
                        endpoint,
                        allowed_senders,
                    },
                )
                .await
            }
            ChannelCommands::List => commands::channel::list().await,
            ChannelCommands::Remove { channel } => commands::channel::remove(&channel).await,
        },
        Commands::Audit(cmd) => match cmd {
            AuditCommands::Log {
                action,
                channel,
                actor,
                session,
                since,
                until,
                limit,
                all,
                format,
            } => {
                let limit = (!all).then_some(limit);
                commands::audit::log(
                    action, channel, actor, session, since, until, limit, &format,
                )
                .await
            }
            AuditCommands::Verify {
                format,
                require_signed,
                anchors,
            } => commands::audit::verify(&format, require_signed, &anchors).await,
            AuditCommands::VerifyAttestations { agent, require_pq } => {
                commands::audit::verify_attestations(agent, require_pq).await
            }
            AuditCommands::Acknowledge { all } => commands::audit::acknowledge(all).await,
        },
        Commands::Sessions(cmd) => match cmd {
            SessionCommands::List { channel, parent } => {
                commands::session::list(channel, parent).await
            }
            SessionCommands::Close { id } => commands::session::close(&id).await,
            SessionCommands::Redact { id, reason } => commands::session::redact(&id, &reason),
            SessionCommands::Calls { ids, full } => commands::session_calls::show(&ids, full),
            SessionCommands::Verify {
                id,
                strict,
                with_parent,
                with_children,
                skip_archive,
            } => {
                commands::session::verify(&id, strict, with_parent, with_children, skip_archive)
                    .await
            }
            SessionCommands::Export {
                id,
                format: ExportFormat::Atif,
                output,
                skip_archive,
            } => commands::session::export(&id, output.as_deref(), skip_archive).await,
            SessionCommands::Search {
                text,
                agent,
                token,
                channel,
                tool,
                session,
                since,
                until,
                limit,
                format,
                skip_archive,
            } => {
                let json = match format.as_str() {
                    "text" => false,
                    "json" => true,
                    other => anyhow::bail!("--format {other:?} is not text or json"),
                };
                commands::session_search::search(commands::session_search::Args {
                    text: &text,
                    agent: agent.as_deref(),
                    token: token.as_deref(),
                    channel: channel.as_deref(),
                    tool: tool.as_deref(),
                    session: session.as_deref(),
                    since: since.as_deref(),
                    until: until.as_deref(),
                    limit,
                    json,
                    skip_archive,
                })
                .await
            }
        },
        Commands::Permissions(cmd) => match cmd {
            PermissionCommands::List { agent } => commands::permission::list(&agent).await,
            PermissionCommands::Approve {
                key,
                agent,
                channel,
                session,
                expires_in_days,
            } => {
                commands::permission::approve(
                    &key,
                    &agent,
                    channel.as_deref(),
                    session.as_deref(),
                    expires_in_days,
                )
                .await
            }
            PermissionCommands::Revoke {
                key,
                agent,
                channel,
            } => commands::permission::revoke(&key, &agent, &channel).await,
            PermissionCommands::Pending(cmd) => match cmd {
                PendingCommands::List => commands::permission::pending_list().await,
                PendingCommands::Show { request_id } => {
                    commands::permission::pending_show(&request_id).await
                }
                PendingCommands::Approve { request_id } => {
                    commands::permission::pending_approve(&request_id).await
                }
                PendingCommands::Deny { request_id, reason } => {
                    commands::permission::pending_deny(&request_id, reason).await
                }
            },
            PermissionCommands::ListPending { agent } => {
                commands::permission::list_pending(&agent).await
            }
        },
        Commands::Credentials(cmd) => match cmd {
            CredentialCommands::List => commands::credential::list().await,
            CredentialCommands::Add {
                name,
                channel,
                stdin,
                value_file,
                host,
                mcp_server,
                provider,
                base_url,
                adapter,
                plan,
                archive,
                token_exchange,
                identifier,
            } => {
                commands::credential::add(
                    &name,
                    channel.as_deref(),
                    commands::credential::ValueSource::from_flags(stdin, value_file),
                    &commands::credential_binding::Destinations {
                        hosts: host,
                        mcp_servers: mcp_server,
                        provider,
                        base_url,
                        adapters: adapter,
                        plan,
                        archives: archive,
                        token_exchanges: token_exchange,
                    },
                    if identifier {
                        wirken_vault::CredentialKind::Identifier
                    } else {
                        wirken_vault::default_kind(&name)
                    },
                )
                .await
            }
            CredentialCommands::Rotate {
                name,
                stdin,
                value_file,
            } => {
                commands::credential::rotate(
                    &name,
                    commands::credential::ValueSource::from_flags(stdin, value_file),
                )
                .await
            }
            CredentialCommands::Authorize {
                entry,
                port,
                no_browser,
            } => commands::plan_sign_in::authorize(&entry, port, !no_browser).await,
            CredentialCommands::SignOut { entry } => commands::plan_sign_in::sign_out(&entry).await,
            CredentialCommands::ExportPlan { entry, out } => {
                commands::plan_sign_in::export(&entry, &out).await
            }
            CredentialCommands::ImportPlan { entry, from } => {
                commands::plan_sign_in::import(&entry, &from).await
            }
            CredentialCommands::Remove { name } => commands::credential::remove(&name).await,
            CredentialCommands::Grant {
                name,
                host,
                mcp_server,
                provider,
                base_url,
                adapter,
                plan,
                archive,
                token_exchange,
            } => commands::credential_binding::grant(
                &name,
                &commands::credential_binding::Destinations {
                    hosts: host,
                    mcp_servers: mcp_server,
                    provider,
                    base_url,
                    adapters: adapter,
                    plan,
                    archives: archive,
                    token_exchanges: token_exchange,
                },
            ),
            CredentialCommands::Revoke {
                name,
                host,
                mcp_server,
                provider,
                base_url,
                adapter,
                plan,
                archive,
                token_exchange,
            } => commands::credential_binding::revoke(
                &name,
                &commands::credential_binding::Destinations {
                    hosts: host,
                    mcp_servers: mcp_server,
                    provider,
                    base_url,
                    adapters: adapter,
                    plan,
                    archives: archive,
                    token_exchanges: token_exchange,
                },
            ),
            CredentialCommands::Show { name } => commands::credential::show(&name).await,
            CredentialCommands::Rescope {
                name,
                scope,
                no_scopes,
                all_scopes,
            } => commands::credential::rescope(&name, scope, no_scopes, all_scopes).await,
        },
        Commands::Vault(cmd) => match cmd {
            VaultCommands::Reset => commands::vault::reset(),
            VaultCommands::Migrate { edit } => commands::vault::migrate(edit),
        },
        Commands::Approvers(cmd) => match cmd {
            ApproverCommands::Add {
                adapter_id,
                user_id,
                display,
            } => commands::approvers::add(&adapter_id, &user_id, display.as_deref()),
            ApproverCommands::List { adapter } => commands::approvers::list(adapter.as_deref()),
            ApproverCommands::Remove {
                adapter_id,
                user_id,
            } => commands::approvers::remove(&adapter_id, &user_id),
            ApproverCommands::SetChat {
                adapter_id,
                conversation_id,
                uuid,
            } => commands::approvers::set_chat(&adapter_id, &conversation_id, uuid.as_deref()),
            ApproverCommands::ShowChat { adapter_id } => {
                commands::approvers::show_chat(&adapter_id)
            }
        },
        Commands::Webchat(cmd) => match cmd {
            WebchatCommands::Open {
                browser,
                name,
                read_only,
            } => commands::webchat_auth::open(browser, name, read_only).await,
        },
        Commands::Senders(cmd) => match cmd {
            SenderCommands::Add {
                channel,
                sender_id,
                group,
                label,
            } => commands::senders::add(&channel, &sender_id, group, label.as_deref()),
            SenderCommands::Remove {
                channel,
                sender_id,
                group,
            } => commands::senders::remove(&channel, &sender_id, group),
            SenderCommands::List { channel } => commands::senders::list(channel.as_deref()),
            SenderCommands::Refused { channel, limit } => {
                commands::senders::refused(channel.as_deref(), limit)
            }
        },
        Commands::Proxy(ProxyCommands::Token(cmd)) => match cmd {
            ProxyTokenCommands::Issue {
                name,
                upstreams,
                models,
                ceiling_usd,
                ceiling_calls,
                window,
                mcp_servers,
                agent,
            } => commands::proxy::token_issue(
                &name,
                &upstreams,
                &models,
                ceiling_usd,
                ceiling_calls,
                &window,
                &mcp_servers,
                &agent,
            ),
            ProxyTokenCommands::Revoke { token } => commands::proxy::token_revoke(&token),
            ProxyTokenCommands::List => commands::proxy::token_list(),
        },
        Commands::Proxy(ProxyCommands::Archive(ProxyArchiveCommands::Redact {
            sha256,
            session,
            reason,
        })) => commands::proxy::archive_redact(sha256.as_deref(), session.as_deref(), &reason),
        #[cfg(not(unix))]
        Commands::Proxy(ProxyCommands::Run { .. }) => anyhow::bail!(
            "wirken proxy run needs a Unix host: the client's route out is a Unix socket"
        ),
        #[cfg(unix)]
        Commands::Proxy(ProxyCommands::Run {
            image,
            workspace,
            read_only,
            egress,
            egress_ask,
            instructions,
            require_signed_instructions,
            record,
            upstreams,
            models,
            ceiling_usd,
            ceiling_calls,
            window,
            mcp_servers,
            agent,
            command,
        }) => {
            let grant = commands::proxy::grant_from_flags(
                "run",
                "run",
                &upstreams,
                &models,
                ceiling_usd,
                ceiling_calls,
                &window,
                &mcp_servers,
                &agent,
            )?;
            let code = commands::proxy_run::run(commands::proxy_run::RunRequest {
                image,
                workspace,
                read_only,
                egress,
                egress_ask,
                instructions,
                require_signed_instructions,
                record,
                grant,
                command,
            })
            .await?;
            std::process::exit(code);
        }
        Commands::Proxy(ProxyCommands::Recording { lane }) => commands::proxy_record::print(&lane),
        Commands::Proxy(ProxyCommands::Sessions { token }) => {
            commands::proxy::sessions(token.as_deref())
        }
        Commands::Proxy(ProxyCommands::Identity(cmd)) => match cmd {
            ProxyIdentityCommands::GrantSet(ProxyGrantSetCommands::Set {
                name,
                upstreams,
                models,
                ceiling_usd,
                ceiling_calls,
                window,
                mcp_servers,
                agent,
            }) => commands::proxy_identity::grant_set_set(
                &name,
                &upstreams,
                &models,
                ceiling_usd,
                ceiling_calls,
                &window,
                &mcp_servers,
                &agent,
            ),
            ProxyIdentityCommands::GrantSet(ProxyGrantSetCommands::Remove { name }) => {
                commands::proxy_identity::grant_set_remove(&name)
            }
            ProxyIdentityCommands::Map {
                grant_set,
                claim_value,
                subject,
            } => commands::proxy_identity::map(
                &grant_set,
                claim_value.as_deref(),
                subject.as_deref(),
            ),
            ProxyIdentityCommands::Unmap {
                claim_value,
                subject,
            } => commands::proxy_identity::unmap(claim_value.as_deref(), subject.as_deref()),
            ProxyIdentityCommands::List => commands::proxy_identity::list(),
        },
        Commands::Hooks(cmd) => match cmd {
            HookCommands::Register {
                hook_id,
                pubkey_hex,
                r#type,
            } => commands::hooks::register(&hook_id, &pubkey_hex, &r#type),
            HookCommands::List => commands::hooks::list(),
            HookCommands::Unregister { hook_id } => commands::hooks::unregister(&hook_id),
        },
        Commands::Mcp(cmd) => match cmd {
            McpCommands::Authorize {
                server,
                agent,
                scope,
                no_scopes,
                all_scopes,
            } => {
                commands::mcp::authorize(&server, agent.as_deref(), scope, no_scopes, all_scopes)
                    .await
            }
            McpCommands::Sign { server, agent } => commands::mcp::sign(&server, agent.as_deref()),
            McpCommands::Verify { server, agent } => {
                commands::mcp::verify(server.as_deref(), agent.as_deref())
            }
        },
        Commands::Skills(cmd) => match cmd {
            SkillCommands::Search { query } => commands::skills::search(&query).await,
            SkillCommands::Install { name } => commands::skills::install(&name).await,
            SkillCommands::List => commands::skills::list().await,
            SkillCommands::SignInstruction {
                workspace,
                path,
                root_key,
                key,
            } => commands::skills::sign_instruction(&workspace, &path, &root_key, key.as_deref()),
            SkillCommands::Sign { dir, root_key, key } => {
                commands::skills::sign(&dir, root_key.as_deref(), key.as_deref()).await
            }
            SkillCommands::SignIndex {
                index,
                root_key,
                skills_dir,
                url_prefix,
            } => commands::skills::sign_index(&index, &root_key, &skills_dir, &url_prefix),
            SkillCommands::TrustRoot { pubkey, yes } => {
                commands::skills::trust_root(&pubkey, yes).await
            }
            SkillCommands::RestoreBundled => commands::skills::restore_bundled(),
            SkillCommands::Verify { dir, strict } => commands::skills::verify(&dir, strict).await,
            SkillCommands::Migrate { path, dry_run } => {
                commands::skills::migrate(path.as_deref(), dry_run).await
            }
        },
        Commands::Preset(cmd) => match cmd {
            PresetCommands::List => commands::preset::list().await,
            PresetCommands::Install { name } => commands::preset::install(&name).await,
            PresetCommands::Schedule { name } => commands::preset::schedule(&name).await,
            PresetCommands::Unschedule { name } => commands::preset::unschedule(&name).await,
        },
        Commands::Persona(cmd) => match cmd {
            PersonaCommands::Create {
                name,
                preset,
                provider,
                model,
                base_url,
                credential,
                channel,
                allow_subagent,
            } => {
                commands::persona::create(
                    &name,
                    preset.as_deref(),
                    &provider,
                    &model,
                    &base_url,
                    &credential,
                    channel,
                    allow_subagent,
                )
                .await
            }
            PersonaCommands::List => commands::persona::list().await,
            PersonaCommands::Show { name } => commands::persona::show(&name).await,
            PersonaCommands::Edit {
                name,
                preset,
                clear_preset,
                provider,
                model,
                base_url,
                credential,
                channel,
                display_name,
            } => {
                commands::persona::edit(
                    &name,
                    preset.as_deref(),
                    clear_preset,
                    provider.as_deref(),
                    model.as_deref(),
                    base_url.as_deref(),
                    credential.as_deref(),
                    channel,
                    display_name.as_deref(),
                )
                .await
            }
            PersonaCommands::Delete { name } => commands::persona::delete(&name).await,
        },
        Commands::Zirkel(cmd) => match cmd {
            ZirkelCommands::Run => commands::zirkel::run().await,
            ZirkelCommands::Bind {
                channel,
                conversation,
                agent,
                force,
            } => commands::zirkel::bind(&agent, &channel, &conversation, force).await,
            ZirkelCommands::Unbind { agent } => commands::zirkel::unbind(&agent).await,
            ZirkelCommands::Status => commands::zirkel::status().await,
            ZirkelCommands::AuthSet { source } => commands::zirkel::auth_set(&source).await,
            ZirkelCommands::AuthList => commands::zirkel::auth_list().await,
            ZirkelCommands::Calibrate {
                run_id,
                buckets,
                by,
            } => commands::zirkel::calibrate(run_id.as_deref(), buckets, &by).await,
        },
        Commands::Agents(cmd) => match cmd {
            AgentCommands::Add {
                id,
                name,
                provider,
                model,
                base_url,
                channels,
                api_key_env,
                auth,
                credential,
            } => {
                commands::agents::add(commands::agents::AddArgs {
                    id,
                    name,
                    provider,
                    model,
                    base_url,
                    channels,
                    api_key_env,
                    auth,
                    credential,
                })
                .await
            }
            AgentCommands::List => commands::agents::list().await,
            AgentCommands::Remove { id } => commands::agents::remove(&id).await,
            AgentCommands::Stop { id, revoke_all } => commands::agents::stop(&id, revoke_all).await,
            AgentCommands::GrantExecCredential {
                id,
                credential,
                route,
            } => commands::agents::grant_exec_credential(&id, &credential, &route),
            AgentCommands::RevokeExecCredential { id, credential } => {
                commands::agents::revoke_exec_credential(&id, &credential)
            }
            AgentCommands::Rollback {
                id,
                session,
                to,
                dry_run,
                force,
            } => commands::rollback::rollback(&id, session.as_deref(), to, dry_run, force),
            AgentCommands::Resume { id } => commands::agents::resume(&id).await,
            AgentCommands::Bind { agent, channel } => {
                commands::agents::bind(&agent, &channel).await
            }
            AgentCommands::AllowSubagent {
                parent,
                child,
                tools,
                max_tier,
                max_rounds,
                max_runtime,
            } => {
                commands::agents::allow_subagent(
                    &parent,
                    &child,
                    &tools,
                    &max_tier,
                    max_rounds,
                    max_runtime,
                )
                .await
            }
            AgentCommands::DenySubagent { parent, child } => {
                commands::agents::deny_subagent(&parent, &child).await
            }
            AgentCommands::Set {
                id,
                tools_enabled,
                model,
                base_url,
                api_key,
                exempt_exec_mcp_output,
                max_spawns_per_round,
                http_rate,
                role,
                clear_role,
            } => {
                commands::agents::set(
                    &id,
                    tools_enabled.as_deref(),
                    model.as_deref(),
                    base_url.as_deref(),
                    api_key,
                    exempt_exec_mcp_output,
                    max_spawns_per_round,
                    http_rate.as_deref(),
                    role.as_deref(),
                    clear_role,
                )
                .await
            }
            AgentCommands::SetEgress {
                id,
                channel,
                mode,
                domains,
            } => commands::agents::set_egress(&id, &channel, &mode, domains.as_deref()).await,
        },
        Commands::Cron(cmd) => match cmd {
            CronCommands::List { agent } => commands::cron::list(agent.as_deref()).await,
            CronCommands::Create {
                schedule,
                message,
                agent,
                description,
            } => commands::cron::create(&schedule, &message, &agent, &description).await,
            CronCommands::Delete { id } => commands::cron::delete(&id).await,
            CronCommands::Pause { id } => commands::cron::pause(&id).await,
            CronCommands::Resume { id } => commands::cron::resume(&id).await,
        },
        Commands::Ask {
            message,
            agent,
            allow,
        } => commands::agent::send(&message, &agent, &allow).await,
        Commands::Import { archive, sealed } => commands::import::run(&archive, sealed).await,
        Commands::Backup { file } => commands::backup::run(&file),
        Commands::Doctor { sandbox } => commands::doctor::run(sandbox).await,
        Commands::Status => {
            print!("{}", build_info::status_text(wirken_time::now()));
            Ok(())
        }
        Commands::Update {
            check,
            rollback,
            to,
            allow_downgrade,
            base_url,
        } => commands::update::run(check, rollback, to, allow_downgrade, base_url.as_deref()).await,
        Commands::Lyrik(cmd) => match cmd {
            LyrikCommands::Run {
                target,
                run,
                use_fixture,
                rubric,
                context,
                bench,
            } => {
                commands::lyrik::run(
                    &target,
                    &run,
                    use_fixture.as_deref(),
                    rubric.as_deref(),
                    context.as_deref(),
                    bench,
                )
                .await
            }
            LyrikCommands::Report {
                format,
                findings,
                run,
                output,
            } => {
                commands::lyrik::report(&format, findings.as_deref(), run.as_deref(), &output).await
            }
            LyrikCommands::Validate { path } => commands::lyrik_validate::run(&path),
            LyrikCommands::Rejudge { run_dir } => commands::lyrik_rejudge::run(&run_dir),
            LyrikCommands::ToolBridge { socket } => commands::lyrik::tool_bridge(&socket).await,
        },
    }
}

#[cfg(test)]
mod tests {

    /// Is an INFO event on a `wirken` target enabled under `filter`?
    ///
    /// This asks the filter the question the runtime asks. A level
    /// hint does not: it reports the most permissive directive
    /// present, so a filter carrying both `wirken=info` and a later
    /// `wirken=warn` still hints INFO while suppressing INFO.
    fn wirken_info_enabled(filter: tracing_subscriber::EnvFilter) -> bool {
        use tracing_subscriber::layer::SubscriberExt;
        let subscriber = tracing_subscriber::registry().with(filter);
        tracing::subscriber::with_default(
            subscriber,
            || tracing::enabled!(target: "wirken", tracing::Level::INFO),
        )
    }

    /// `RUST_LOG=wirken=info` is the opt-in the filter comment in
    /// `main` recommends. The default directive used to be appended
    /// after the operator's filter, and a later directive on the same
    /// target wins, so every wirken crate stayed clamped at warn and
    /// this opt-in did nothing.
    #[test]
    fn operator_filter_is_not_overridden_by_the_default() {
        assert!(wirken_info_enabled(super::build_env_filter(Some(
            "wirken=info"
        ))));
    }

    /// The shape that regressed: the operator's filter with the
    /// default appended after it. Pinned here so the difference the
    /// test above is asserting stays visible.
    #[test]
    fn appending_the_default_after_the_operator_filter_suppresses_it() {
        let clamped = tracing_subscriber::EnvFilter::new("wirken=info")
            .add_directive("wirken=warn".parse().unwrap());
        assert!(!wirken_info_enabled(clamped));
    }

    /// With no `RUST_LOG`, wirken crates stay at warn so the boot
    /// banner is not buried in timestamped lines.
    #[test]
    fn unset_rust_log_keeps_wirken_at_warn() {
        assert!(!wirken_info_enabled(super::build_env_filter(None)));
    }

    /// An empty or whitespace `RUST_LOG` is not a filter, so it takes
    /// the default rather than parsing to one that selects nothing.
    #[test]
    fn blank_rust_log_takes_the_default() {
        for blank in ["", "   "] {
            assert!(
                !wirken_info_enabled(super::build_env_filter(Some(blank))),
                "blank RUST_LOG {blank:?} did not take the default",
            );
        }
    }
    use super::*;
    use clap::Parser;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("clap parse failed")
    }

    /// Only `wirken adapter <channel>` runs an adapter, and so only it
    /// keeps the adapter's default TLS provider.
    #[test]
    fn only_the_adapter_command_runs_an_adapter() {
        for channel in ["slack", "matrix", "discord"] {
            let cli = Cli::try_parse_from(["wirken", "adapter", channel]).unwrap();
            assert!(runs_an_adapter(&cli), "{channel}");
        }
        for other in [
            vec!["wirken", "run"],
            vec!["wirken", "status"],
            vec!["wirken", "mcp-proxy"],
            vec!["wirken", "doctor"],
        ] {
            let cli = Cli::try_parse_from(other.clone()).unwrap();
            assert!(!runs_an_adapter(&cli), "{other:?}");
        }
    }

    /// Bare `wirken` still prints help and fails: the chat is a
    /// subcommand, not the default.
    #[test]
    fn bare_wirken_is_still_an_error() {
        let err = match Cli::try_parse_from(["wirken"]) {
            Err(e) => e,
            Ok(_) => panic!("bare wirken parsed"),
        };
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn chat_parses_with_and_without_an_agent() {
        match parse(&["wirken", "chat"]).command {
            Commands::Chat { agent } => assert_eq!(agent, None),
            _ => panic!("expected Chat"),
        }
        match parse(&["wirken", "chat", "--agent", "alice"]).command {
            Commands::Chat { agent } => assert_eq!(agent.as_deref(), Some("alice")),
            _ => panic!("expected Chat"),
        }
    }

    /// `credentials authorize` defaults its entry and takes a port and
    /// --no-browser; `agents add --auth plan --credential` parses, and
    /// --credential excludes --api-key-env.
    #[test]
    fn plan_sign_in_commands_parse() {
        let cli = parse(&["wirken", "credentials", "authorize"]);
        match cli.command {
            Commands::Credentials(CredentialCommands::Authorize {
                entry,
                port,
                no_browser,
            }) => {
                assert_eq!(entry, "openai-plan");
                assert_eq!(port, None);
                assert!(!no_browser);
            }
            _ => panic!("parsed into another command"),
        }
        let cli = parse(&[
            "wirken",
            "credentials",
            "authorize",
            "work",
            "--port",
            "1455",
            "--no-browser",
        ]);
        assert!(matches!(
            cli.command,
            Commands::Credentials(CredentialCommands::Authorize { ref entry, port: Some(1455), no_browser: true }) if entry == "work"
        ));
        assert!(matches!(
            parse(&["wirken", "credentials", "sign-out"]).command,
            Commands::Credentials(CredentialCommands::SignOut { ref entry }) if entry == "openai-plan"
        ));
        let cli = parse(&[
            "wirken",
            "agents",
            "add",
            "--id",
            "p",
            "--provider",
            "openai",
            "--model",
            "m",
            "--auth",
            "plan",
            "--credential",
            "openai-plan",
        ]);
        match cli.command {
            Commands::Agents(AgentCommands::Add {
                auth, credential, ..
            }) => {
                assert_eq!(auth.as_deref(), Some("plan"));
                assert_eq!(credential.as_deref(), Some("openai-plan"));
            }
            _ => panic!("parsed into another command"),
        }
        assert!(
            Cli::try_parse_from([
                "wirken",
                "agents",
                "add",
                "--id",
                "p",
                "--provider",
                "openai",
                "--model",
                "m",
                "--credential",
                "c",
                "--api-key-env",
                "K",
            ])
            .is_err()
        );
    }

    #[test]
    fn agents_set_parses_role_and_clear_role() {
        match parse(&[
            "wirken",
            "agents",
            "set",
            "ops",
            "--role",
            "Triages alerts.",
        ])
        .command
        {
            Commands::Agents(AgentCommands::Set {
                id,
                role,
                clear_role,
                ..
            }) => {
                assert_eq!(id, "ops");
                assert_eq!(role.as_deref(), Some("Triages alerts."));
                assert!(!clear_role);
            }
            _ => panic!("parsed into another command"),
        }
        match parse(&["wirken", "agents", "set", "ops", "--clear-role"]).command {
            Commands::Agents(AgentCommands::Set {
                role, clear_role, ..
            }) => {
                assert!(role.is_none());
                assert!(clear_role);
            }
            _ => panic!("parsed into another command"),
        }
        assert!(
            Cli::try_parse_from([
                "wirken",
                "agents",
                "set",
                "ops",
                "--role",
                "x",
                "--clear-role"
            ])
            .is_err()
        );
    }

    #[test]
    fn persona_create_parses_with_defaults() {
        let cli = parse(&["wirken", "persona", "create", "alice"]);
        match cli.command {
            Commands::Persona(PersonaCommands::Create {
                name,
                preset,
                provider,
                model,
                base_url,
                credential,
                channel,
                allow_subagent,
            }) => {
                assert_eq!(name, "alice");
                assert!(preset.is_none());
                assert_eq!(provider, "openai");
                assert_eq!(model, "gpt-4o");
                assert_eq!(base_url, "https://api.openai.com/v1");
                assert_eq!(credential, "");
                assert!(channel.is_empty());
                assert!(allow_subagent.is_empty());
            }
            _ => panic!("expected Persona::Create"),
        }
    }

    #[test]
    fn persona_create_parses_with_every_flag() {
        let cli = parse(&[
            "wirken",
            "persona",
            "create",
            "alice",
            "--preset",
            "researcher",
            "--provider",
            "anthropic",
            "--model",
            "model-a",
            "--base-url",
            "https://api.anthropic.com/v1",
            "--credential",
            "alice-anthropic-key",
            "--channel",
            "slack",
            "--channel",
            "teams",
            "--allow-subagent",
            "writer",
        ]);
        match cli.command {
            Commands::Persona(PersonaCommands::Create {
                name,
                preset,
                channel,
                allow_subagent,
                ..
            }) => {
                assert_eq!(name, "alice");
                assert_eq!(preset.as_deref(), Some("researcher"));
                assert_eq!(channel, vec!["slack", "teams"]);
                assert_eq!(allow_subagent, vec!["writer"]);
            }
            _ => panic!("expected Persona::Create"),
        }
    }

    #[test]
    fn persona_list_parses() {
        let cli = parse(&["wirken", "persona", "list"]);
        assert!(matches!(
            cli.command,
            Commands::Persona(PersonaCommands::List)
        ));
    }

    #[test]
    fn persona_show_parses() {
        let cli = parse(&["wirken", "persona", "show", "alice"]);
        match cli.command {
            Commands::Persona(PersonaCommands::Show { name }) => assert_eq!(name, "alice"),
            _ => panic!("expected Persona::Show"),
        }
    }

    #[test]
    fn persona_edit_with_preset_flag_parses() {
        let cli = parse(&[
            "wirken",
            "persona",
            "edit",
            "alice",
            "--preset",
            "researcher",
        ]);
        match cli.command {
            Commands::Persona(PersonaCommands::Edit {
                name,
                preset,
                clear_preset,
                ..
            }) => {
                assert_eq!(name, "alice");
                assert_eq!(preset.as_deref(), Some("researcher"));
                assert!(!clear_preset);
            }
            _ => panic!("expected Persona::Edit"),
        }
    }

    #[test]
    fn persona_edit_with_clear_preset_parses() {
        let cli = parse(&["wirken", "persona", "edit", "alice", "--clear-preset"]);
        match cli.command {
            Commands::Persona(PersonaCommands::Edit {
                preset,
                clear_preset,
                ..
            }) => {
                assert!(preset.is_none());
                assert!(clear_preset);
            }
            _ => panic!("expected Persona::Edit"),
        }
    }

    #[test]
    fn persona_edit_rejects_both_preset_and_clear_preset() {
        let result = Cli::try_parse_from([
            "wirken",
            "persona",
            "edit",
            "alice",
            "--preset",
            "researcher",
            "--clear-preset",
        ]);
        assert!(
            result.is_err(),
            "clap must reject --preset and --clear-preset together"
        );
    }

    #[test]
    fn persona_delete_parses() {
        let cli = parse(&["wirken", "persona", "delete", "alice"]);
        match cli.command {
            Commands::Persona(PersonaCommands::Delete { name }) => assert_eq!(name, "alice"),
            _ => panic!("expected Persona::Delete"),
        }
    }
}
