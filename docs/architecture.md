# Architecture

**Wirken**: German, *to work*, *to weave*, *to have effect*. Named for
[Gebruder Ottenheimer](https://gebruder.ottenheimer.app/briefs/wirken.html), a
weaving mill in Wurttemberg, 1862-1937.

A model-agnostic agent switchboard: multi-channel, skill-driven, local-first.
It runs agents of its own, and it stands in front of agents it does not run:
their model calls and MCP tool calls go through it, under its record and its
gate ([proxy.md](proxy.md)). This page is the shape and the reasoning. Each mechanism has an owning page
and is linked, not restated.

Written in Rust because the properties this architecture needs (memory safety,
no prototype pollution, no deserialization exploits, no dynamic property
access, compile-time enforcement of isolation boundaries) are ones the
compiler provides and a garbage-collected runtime cannot.

## Design principles

1. Every channel gets its own credential. Compromise of one does not leak
   another.
2. Credentials are encrypted at rest and scoped by lifetime.
3. Every agent action is logged to a tamper-evident ledger before execution.
4. Shell commands a skill has the agent run go through `exec`, which runs in a container by default, not as opt-in.
5. The user never configures security. Secure defaults are the only defaults.
6. Security boundaries are enforced by the type system where the code carries
   the type.

## 1. Channel isolation

**Threat (CWE-250):** a single static gateway token controlling all channels
means one compromised channel grants full gateway access.

Each connector runs as an isolated **adapter process** talking to the gateway
over a local duplex stream, authenticating with a per-adapter Ed25519
challenge-response.

```
[Telegram Adapter] --UDS+Cap'n Proto--> [Gateway Core] <--UDS+Cap'n Proto-- [Discord Adapter]
                                              |
                                        [Slack Adapter]
```

An adapter can deliver inbound messages for its channel, request outbound
sends for its channel, and read session state scoped to its channel. It cannot
invoke tools or read another channel's messages. It starts with its own
channel's credentials and no others, handed over by the gateway, and holds no
vault passphrase. It runs as the same OS user as the gateway, so code running
inside a compromised adapter can still reach what that user can: the encrypted
vault file, and the gateway process itself where the operating system lets one
process of a user inspect another.

`SessionHandle<C>` is generic over a zero-sized channel marker, so a
`SessionHandle<Telegram>` is a different type from a `SessionHandle<Discord>`.
The `Channel` trait in `wirken-ipc` is documented as sealed but is a public
trait with no sealing supertrait (`crates/ipc/src/channel.rs`). Within code that
carries `SessionHandle<C>`, cross-channel access is a compile error rather
than a runtime check.

**That API is not on the production message path**
([threat-model.md](threat-model.md#processes)). Production frames carry a
`String` channel discriminator on the `AuthenticatedChannel` value resolved at
handshake, and a cross-channel frame is rejected at runtime with an
`adapter.channel_mismatch` audit event. The live control is the runtime match;
the compile-time guarantee covers the type-level API and its negative-test
scaffolding. See [enforcement-model.md](enforcement-model.md#channel-isolation).

**Transport.** Local-only duplex streams behind the `wirken_ipc::Stream`
trait: Unix domain sockets on Linux and macOS, named pipes on Windows. No TCP
and no HTTP between adapter and gateway, which removes the network attack
surface entirely. Peer identity is checked at accept time on unix
(`SO_PEERCRED`, through `peer_principal` under `#[cfg(unix)]` in
`crates/cli/src/commands/run.rs`). The Windows named-pipe peer check
(`GetNamedPipeClientProcessId` plus token-SID extraction,
`crates/ipc/src/stream.rs`) exists but is not called on the accept path.

**Process management.** The gateway spawns adapters with
`tokio::process::Command`; each is the same binary invoked as
`wirken adapter <channel>`. An adapter does not dial back in once its gateway
connection is gone, so the gateway restarts the process instead. It does so
when the process exits, and when its connection ends: end of stream, a read
error, or a panic in the connection's message loop. A process still running
is killed, an `adapter_restart` audit event records the attempt, the cause and
the delay, and the process is spawned again after that delay. The delay
doubles from 1 s to 60 s and returns to 1 s once a connection has lasted
60 s. A process that connects and drops is restarted without limit. One that
never connects is not: after 8 runs in a row that end without connecting,
which takes about two minutes, an `adapter_restart_abandoned` event records the
count and the last cause and exit, the gateway logs one error, and the
adapter stays down until `wirken run` is restarted. Heartbeats are echoed, not timed: an adapter whose connection stays open
while it stops forwarding is not detected. What a restart loses, per adapter,
is in [channels.md](channels.md).

**Tradeoff.** More processes than a monolith, at roughly 3-8MB each. A
personal gateway runs three to five adapters, not five hundred.

## 2. Credential lifecycle

**Threat (CWE-256):** plaintext credentials with no rotation or expiry; any
process with filesystem read can extract them.

All secrets are encrypted at rest under a **device key**. Release binaries
derive it from an age-encrypted file with an Argon2id-derived passphrase on
every platform: the vault crate's `keychain-age` feature is its only default,
and the macOS Keychain (`security-framework`) and Linux Secret Service
(`secret-service` over D-Bus) backends sit behind the `keychain-macos` and
`keychain-linux` features, which no workspace crate and no release build
enables (`crates/vault/Cargo.toml`, `.github/workflows/release.yml`).

Decrypted secrets are wrapped in `VaultSecret` over `SecretString`, which
implements neither `Display`, `Debug`, `Serialize` nor `Clone`. Logging,
serializing, printing or cloning a secret is a compile error, not a runtime
check someone can forget. The plain-text access path returns a short-lived
`&str` that cannot outlive the wrapper; `into_inner` and `as_secret_string`
hand back the still-wrapped `SecretString`. Memory is zeroed on drop.

```rust
// CredentialStore::retrieve, crates/vault/src/store.rs
pub fn retrieve(&self, name: &str) -> Result<(VaultSecret, CredentialMetadata), VaultError>
// VaultSecret: cannot be logged, serialized, or printed
// CredentialMetadata: can be freely logged
```

**What this does not cover:** a caller who copies the `&str` into a new
`String`. That is deliberate. The API makes the safe path easy and the unsafe
path visible in review.

Adapters do not open the vault. When the gateway spawns an adapter, and on
every respawn, it reads that adapter's credentials from the vault by name (its
token, its adapter key and its channel's entries), writes them to the
adapter's stdin and closes the pipe. The adapter reads them once into a buffer
it zeroes and passes the values to its constructor. Credentials are never
written to environment variables or command lines, and the adapter's
environment carries no vault passphrase. On Linux the adapter cannot open the vault either:
the gateway puts it under Landlock rules before its program runs, which grant
the system's directories and its own program and leave out the data directory
and every key file ([threat-model.md](threat-model.md#processes)).

The MCP proxy does not open the vault either. At spawn the gateway hands it,
the same way, the credentials its `mcp.json` configs reference: stdio `vault:`
values, bearer tokens, and OAuth credentials without their refresh token. When
an OAuth access token nears expiry, the proxy asks the gateway to refresh it
over a Unix socket in the gateway's socket directory, mode 0600. The gateway
serves only the proxy's own process, checked by its pid, carrying a token it
handed that proxy at spawn, and only for the OAuth credentials the proxy was
handed. On Windows, where named pipes report no peer pid, the token alone
admits. The gateway holds the refresh token, calls the provider, writes the
refreshed credential to the vault, and answers with the access token. When an
HTTP server refuses a credential, with a 401 or an `invalid_token` challenge,
the proxy asks on the same socket, under the same checks, for that credential's
current vault value. The gateway sends it, an OAuth credential without its
refresh token, and records an `mcp_credential_refetched` row naming the
credential, never the value; the refused call fails and the next one carries
the new value.

No process Wirken starts holds the vault passphrase or the vault's device
key. The gateway is the only process that opens the vault on a running
deployment (`wirken ask` and `wirken lyrik` open it in their own process).
Every host-side child, the adapters, the MCP proxy, a stdio MCP server with
its sandbox off, the host `exec` shell, and the `git`, `semgrep`, `curl`,
`crontab` and service-manager invocations the CLI makes, starts from a
cleared environment plus one minimal set (`child_env::minimal`,
`crates/sandbox/src/child_env.rs`) and is given, by name at its spawn, only
the variables it reads (`configure_adapter_command` and
`configure_mcp_proxy_command`, `crates/cli/src/commands/adapter_handoff.rs`;
`host_exec_env`, `crates/agent/src/tool.rs`; `git_env`, `semgrep_env`,
`curl_env`, `crontab_env`, `service_env` in `crates/cli/src/commands/`;
`build_spawn_env`, `crates/mcp-proxy/src/mcp_transport.rs`). The child a
Lyrik run starts on its child-process route gets the same base, the network
client's variables and what a program finds its own sign-in through
(`child_env`, `crates/agent/src/runtime/plan_child.rs`). A credential rotated
in the vault reaches an adapter at its next spawn, an HTTP MCP server at the
first call it refuses, and a stdio MCP server at the next gateway start. See
[credentials.md](credentials.md).

**Leak detection.** A process that runs agents (`wirken run`, `wirken ask`,
`wirken lyrik`) knows the stored secrets: at start it reads every vault entry
that is a secret rather than an identifier, and it adds each value it decrypts
later, so a credential rotated since the start is known once it is read. Each
secret is matched on the parts it can appear as: an OAuth credential on its
access and refresh tokens and its id token when one is stored, a Bedrock key on
its secret access key and session
token, anything else whole. It also knows the private keys under the data
directory as their files hold them, the hex `cat` prints: each agent's
`identity.key` and `identity-mldsa65.key`, `audit/audit-signing.key` and
`operator/operator.key`, each
named by its path. Content that carries one is refused before it goes
further, and a `leak_refused` row names the credential or key file, never the
value:

- a tool's output, or a sub-agent's result, before it is recorded or enters
  the conversation; the model reads the refusal instead;
- a tool call's arguments, as the model's calls arrive and before anything
  records or runs them; the call is recorded with the refusal in place of its
  arguments and does not run;
- the request to the model, checked in full before it is sent, as a backstop
  for anything that got past the other checks; the turn fails;
- the reply, and any text the model writes beside its tool calls; the channel
  gets a notice instead, and web chat's stream holds back the last bytes, as
  many as the longest stored secret less one, so no part of a secret is sent
  before it can be checked;
- a user's message, on arrival, before it is recorded or reaches the model;
  the user is told to store credentials with `wirken credentials add`;
- a skill, as it loads; it is not loaded;
- a request a proxy client sends, before it is forwarded; the call is refused
  with `leak_refused`. A proxy client's tool call is checked as an agent's is,
  arguments and output.

The placeholder a contained MCP server holds in place of an injected
credential is known too, as `<credential> (placeholder)`.

What it does not catch: it matches exact raw bytes only, so a secret in an
encoded form (base64, URL or JSON escaping) passes, and so does one split across
two pieces of content; a secret under 8 bytes is not matched (a warning names
it at start); and there is no pattern list for secrets the vault does not hold beyond those
key files.
Identifiers (phone numbers, URLs, usernames, project numbers) are not matched;
the nine built-in adapter identifiers are marked as such, and an operator marks
others with `wirken credentials add --identifier`.

## 3. Permissions

**Threat (OWASP T3):** without a granular model, authenticated agents have
unrestricted access to all tools, and session IDs get used as routing controls
rather than authorization boundaries.

A three-tier capability model, keyed on `(action_key, agent_id, channel)`, with
first-use approval, expiry and revocation, plus capability-attenuated
sub-agents. Owned by
[permissions-and-identity.md](permissions-and-identity.md) and
[multi-agent.md](multi-agent.md#sub-agent-orchestration).

Each agent gets its own workspace directory, audit session ids, permission
set and bound channels; `sessions.db` is shared and keyed on channel and
conversation. The workspace is one directory per agent, not per channel or
session: every channel and session of an agent reads and writes the same
files, through the file tools and at `/workspace` in each `exec` container,
so a file one session writes is there for the next on any of the agent's
channels. Enforcement is runtime, not type-level: lookups key on the agent
id, audit session ids are prefixed by it, and the factory names each agent
(`set_agent_id`) right after constructing it with its permission store, before
any action is gated.

## 4. Audit

**Threat (OWASP T8):** without a persistent trail, there is no way to detect,
investigate or respond. Logging only control-plane commands misses tool
invocations, credential access and file operations.

A tamper-evident per-session hash chain in SQLite, written before each action
executes, with per-agent attestation over the chain head, signed with Ed25519
and ML-DSA-65. The audit
crate's own operations can redact a row (recorded in a signed
`RedactionRecord`), prune old rows to a checkpoint, or rewind the latest rows
behind a `Rewind` marker; any other edit, deletion or reordering breaks the
chain. Every signed head is also recorded on the `gateway-heads` lane, and
verification holds each session to the newest head recorded for it, so rows
cut from the end of a session, its heads among them, are a break; rows written
after a session's newest head are not covered until the next head. Owned by
[audit-cli.md](audit-cli.md).

**Crash recovery.** Agents are stateless between turns. The `AgentFactory`
wakes each agent by replaying its session log. An incomplete tool round, an
`AssistantToolCalls` event with no matching `ToolResult`, is detected on wake
and surfaced as a failure: the harness never silently re-executes a
non-idempotent tool.

At start the gateway also looks for turns its last run left without a reply: a
channel, WebChat, terminal or cron session whose last user message is followed
by no answer, error or cancel. It writes one `turn_interrupted` row on each and
tells the channel, once its adapter connects, that the previous turn did not
finish. Nothing is run again or continued. WebChat shows the row in the
conversation. A session whose chain does not verify gets no row; the log names
it.

**Performance.** Legacy audit writes batch through an mpsc channel. Session
events are written synchronously per turn, one insert per event, with the
chain hash computed inline.

## 5. Skill execution

**Threat (OWASP T11):** skills running in-process with full OS privileges and
no sandbox.

Two execution models, because the skill ecosystem is not one thing.

**Markdown skills** are the majority: structured natural-language instructions
the LLM reads as system-prompt context, carried out with built-in tools. Zero
compilation, zero migration cost. What confines them is the tools they drive.

**Sandboxed shell.** The `exec` tool runs in a Docker container, or gVisor
when configured, which is what actually confines a skill that shells out to
`git`, `curl` or `jq`. Owned by
[sandbox-properties.md](sandbox-properties.md).

No third-party code runs inside the gateway process: skills are text, `exec`
runs in a container, and MCP servers run in containers under the separate MCP
proxy process, or remotely over HTTP. The `off` settings move `exec` or a
server onto the host as a process of its own, not into the gateway.

### Classifier failure direction

The tool classifier fails closed in both dimensions, and this is load-bearing
rather than incidental.

A tool name it cannot place resolves to `UnknownTool`, which is Tier 3, so an
unregistered tool cannot run ungated. The same name also records
`ReadSensitivity::Workspace`, the most restricting confidentiality label, so
an unregistered tool cannot read something sensitive and leave the session
looking clean to the egress proxy.

The second half looks wrong at a glance. Marking an unknown tool as having
read the operator's workspace is deliberately pessimistic, and trimming it as
too aggressive would remove the property that keeps the egress verdict honest
when the classifier is incomplete. Both defaults exist so that forgetting to
register a tool costs friction, never silent permission.

## 6. LLM integration

**Threat (CWE-312):** API keys in plaintext config and environment variables;
one key shared across all agents means one leak exposes everything.

All API keys live in the vault, never in environment variables or config
files. The vault passphrase reaches one process through the environment: the
gateway, when the operator exports `WIRKEN_VAULT_PASSPHRASE`. No process the
gateway starts receives it.
Each agent has its own auth profile, so agent A can run `openai/gpt-4o` and
agent B `anthropic/<model-id>` with separate keys.

**Direct calls.** The agent's `LlmClient` calls providers over HTTPS with
`reqwest` and `rustls`; streaming parses the SSE body from `reqwest`'s byte
stream in `crates/agent/src/llm_stream.rs`. A key is read from the vault for
each call and sent only to the origin its vault entry allows for that
provider. No provider request follows a redirect, and a plain-HTTP endpoint
is accepted on loopback only ([credentials.md](credentials.md#where-a-credential-may-go)).

**Key exchange.** On its connections to inference providers Wirken offers
the hybrid post-quantum group X25519MLKEM768 first, then X25519, secp256r1
and secp384r1. The same holds for the plan sign-in, a model listing, the
upload of archived bodies ([proxy-archive.md](proxy-archive.md)) and, on the
accepting side, the proxy listener
([inference-proxy.md](inference-proxy.md#tls)). The list is fixed in the
source (`crates/agent/src/model_tls.rs`) and has no setting. Which group a
connection ends up on is the peer's choice: one that supports the hybrid
negotiates it, one that does not negotiates a classical group, and nothing
on the audit chain records which. The first message of the handshake carries
key shares for both the hybrid and X25519, so a peer that takes X25519
answers without an extra round trip; that message is about 1.5 KB, where it
was about 0.25 KB.

These connections are handed their TLS provider, aws-lc-rs with that list.
The same provider is the process default of every `wirken` process except a
channel adapter's (`crates/cli/src/commands/process_tls.rs`), so each of
these also offers X25519MLKEM768 first, negotiated when the peer supports
it:

- **Tinfoil.** Its SDK builds the attested, pinned connection itself, from
  the process default.
- SIEM forwarding, MCP servers over HTTP and their OAuth, the `http_request`
  tool, the proxy's identity provider fetches, organization config, the
  skill registry and Zirkel's feeds.

These offer classical groups only:

- **Channel adapters.** Each runs as its own process, which keeps the ring
  provider and offers X25519, secp256r1 and secp384r1.
- **Discord's gateway websocket**, on rustls 0.22, which has no hybrid
  group.
- **Telegram**, on native-tls and OpenSSL.

Ollama and Privatemode's local proxy are reached over plain HTTP on
loopback, so there is no handshake on Wirken's side.

**Process boundary, current state.** The agent runs as a library inside the
gateway process. `crates/cli` pulls `wirken-agent` as a path dependency and
`run.rs` constructs `Agent` values via `AgentFactory::wake` and calls
`process_message` directly. There is no UDS between agent and gateway: they
share an address space ([threat-model.md](threat-model.md#processes)). A
provider key in use is in the memory of the process that holds the vault
unwrap key, the audit writer and the session log. The vault's encryption
protects keys at rest. The proxy listener runs in the same process: a call
forwarded for a proxy client uses the client agent calls use, and a proxy
client's tool call runs as the agent its token names.

**Usage tracking.** Every call an agent makes logs an `LlmRequest` /
`LlmResponse` pair with token counts, model ID, latency and cost estimate. A
call forwarded for a proxy client is a `proxy_request` / `proxy_response`
pair with the SHA-256 of each body
([inference-proxy.md](inference-proxy.md#what-is-recorded)). Neither row carries prompt
or completion text: `LlmRequest` records hashes of the messages and tools
sent, which is what makes offline replay verifiable. Message bodies do reach
the chain, on the separate `UserMessage` and `AssistantMessage` rows.

Provider list and confidential-inference deployment:
[configuration.md](configuration.md#providerjson).

## 7. Rate limiting

**Threat (CWE-307):** exempting localhost when the gateway binds to localhost
by default leaves the primary attack surface unprotected.

No loopback exemption. `AuthRateLimiter` (5 failed attempts per 60 seconds
per source, then a 10-minute lockout) and its `auth_rate_limit_*` config
fields exist in `crates/gateway/src/rate_limit.rs` and `config.rs`, but no
production path constructs it, so no auth path is rate-limited today. The
control-plane limiter is `governor` GCRA over lock-free atomic state in one
global bucket, not per client: webchat's verify route takes
`control_plane_rate_limit` (default 10 per minute) and its chat posts a fixed
60 per minute (`crates/cli/src/commands/webchat.rs`).

There is no per-provider LLM rate limiter. Outbound model calls are bounded by
the per-turn round cap, the per-agent spend budget
([cost-monitoring.md](cost-monitoring.md)), and the provider's own limits.
Calls forwarded for a proxy client are bounded by its token's call and spend
ceilings. The proxy listener's token check is not rate-limited; a stranger's
refusals are recorded at most once a second.

The CLI runs at the operator's UID, unlocks the vault, and reaches the gateway
over local sockets whose 0o600 permissions are the boundary. Two kinds of
command use the network: `wirken webchat open` sends the session token from
`webchat.json` to WebChat on loopback, and the commands that read a proxy
archive read its bucket.

## 8. Sessions

**Threat (CWE-613):** sessions that persist indefinitely, and session IDs used
as routing controls rather than security boundaries.

Sessions expire after 24 hours of inactivity (`session_expiry_secs`, read
only from `GatewayConfig::default`; no file, flag or variable sets it). The
session store holds metadata only: id, channel, conversation id, timestamps,
message count, expiry flag. Session ids are UUIDv4; conversation ids come from
the channel. Expiry is applied lazily in `get_or_create`, and the store itself
writes no log or audit row for creation or expiry
(`crates/gateway/src/session.rs`).

Transcripts are durably logged as typed session events in `audit.db`, and the
`AgentFactory` reconstructs any session from its log on wake.

A proxy client's sessions are lanes on the chain and not rows in the session
store. `wirken proxy sessions` lists them
([inference-proxy.md](inference-proxy.md#sessions)).

## 9. IPC protocol

| Protocol | Zero-copy | Schema evolution | Traversal limits |
|----------|-----------|------------------|------------------|
| Cap'n Proto | Yes | Yes, additive fields | Yes, built-in |
| MessagePack | No | Weak, field ordering | No |
| FlatBuffers | Yes | Yes | No built-in |

**Cap'n Proto**, for four reasons. Zero-copy deserialization: readers traverse
binary data in place, which for high-frequency IPC eliminates per-message
allocation. Built-in traversal limits: a malformed message cannot cause
unbounded memory or CPU during deserialization, which matters at a boundary
where adapter processes are semi-trusted. Additive schema evolution, so
adapters and gateway upgrade independently. And lifetime-parameterized reader
types, so the compiler prevents use of deserialized data after its buffer is
freed.

The `.capnp` schema files are the canonical IPC contract, compiled at build
time, so a structure mismatch is caught by `cargo build` rather than at
runtime.

## 10. Technology stack

Versions are pinned in the workspace `Cargo.toml` and the crate manifests and are not restated here.

| Component | Crate | Why |
|-----------|-------|-----|
| Async runtime | `tokio` | De facto standard; timers, IO, process, signal |
| HTTP client | `reqwest` | Built on hyper, UDS support; SSE parsed in `llm_stream.rs` over its byte stream |
| SQLite | `rusqlite` | `bundled` compiles SQLite from source, no system dependency |
| macOS keychain | `security-framework` | Direct bindings to Security.framework |
| Linux keychain | `secret-service` | D-Bus to GNOME Keyring or KDE Wallet |
| Windows Win32 | `windows-sys` | Named pipes for IPC |
| AEAD | `chacha20poly1305` | RustCrypto XChaCha20-Poly1305, pure Rust, audited |
| Secret handling | `secrecy` + `zeroize` | Prevents accidental logging or serialization; zeroes on drop |
| Ed25519 | `ed25519-dalek` | Pure Rust, audited by Quarkslab |
| Password hashing | `argon2` | Argon2id for the age-file passphrase |
| Hashing | `sha2` | Audit hash chain |
| IPC | `capnp` | Zero-copy, traversal limits, schema evolution |
| Containers | `bollard` | Async Docker and gVisor integration |
| CLI | `clap` | Derive and builder APIs |
| Prompts | `dialoguer` | Setup wizard |
| Rate limiting | `governor` | GCRA, lock-free, zero-alloc hot path |
| HTTP server | `hyper` | Proxy listener and MCP endpoint |
| TLS server | `tokio-rustls` | Proxy listener with `tls` |
| Logging | `tracing` | Span-based, async-aware |
| Channel SDKs | `teloxide`, `serenity`, `slack-morphism` | Per-platform bot APIs |

**TLS via `rustls`.** The process default provider is aws-lc-rs with the
model-traffic key exchange groups; a channel adapter's process keeps ring
([Key exchange](#6-llm-integration)). OpenSSL is present as a transitive dependency of some
channel SDKs, configured `vendored` so it compiles from source: no system
headers at build time and no dynamic linking against the host OpenSSL.

**Single static binary.** Gateway, adapters, MCP proxy, egress sidecar and CLI
compile to one binary with subcommands; one `cargo build --release` produces everything.

## 11. Proxy listener

**Threat:** an agent Wirken does not run holds provider keys and server
credentials of its own, and what it sends and does is on nobody's record.

With a `proxy.json`, `wirken run` serves a listener to such clients. A client
holds a token the operator issued and nothing else. A model call is forwarded
with the provider key from the vault and recorded with the hash of each body.
An MCP tool call is run by one of Wirken's agents, through the gate, approval
route and containers that agent's own calls use. Bodies can be written,
encrypted, to a bucket under Object Lock. The whole mode is off without the
file. Owned by [proxy.md](proxy.md).

## Threat model summary

| Threat | CWE/OWASP | Mitigation |
|--------|-----------|------------|
| Single token controls all channels | CWE-250 | Per-adapter Ed25519 identity, per-channel credentials |
| Plaintext credentials on disk | CWE-256, CWE-312 | XChaCha20-Poly1305 vault, age-file device key |
| No per-channel isolation | CWE-653 | Separate adapter processes |
| Excessive agent privileges | OWASP T3 | Three-tier model with expiring approvals |
| Unsandboxed code execution | OWASP T11 | Docker, gVisor and Kata containers or Landlock on the host for `exec`, workspace confinement |
| No audit trail | OWASP T8 | Tamper-evident hash-chained log, SIEM forwarding |
| Localhost rate limit exemption | CWE-307 | WebChat's limits apply to loopback like any source |
| No session expiry | CWE-613 | 24h inactivity expiry |
| Runtime memory unsafety | CWE-119 | Rust |

Full mappings and the gap column: [security-properties.md](security-properties.md).
