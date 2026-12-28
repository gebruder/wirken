# Getting the chain out

Four ways an out-of-process consumer reads the audit chain: two SIEM pipes
over HTTPS, an observe hook over local IPC, and an OpenTelemetry projection.
All four read the same source events. The chain itself is owned by
[audit-cli.md](audit-cli.md).

The local hash-chained log stays primary. Every surface here is additive to
it, not a replacement: `wirken audit verify` checks the chain and the
chain-head signatures offline, and `wirken audit verify-attestations` the
attestations, independent of any consumer.

## Choosing a surface

| | Observe hook (IPC) | Webhook and SIEM targets (HTTPS) |
|---|---|---|
| Transport | Cap'n Proto over Unix domain socket, or a named pipe on Windows | HTTPS POST out from wirken |
| Authentication | Ed25519 challenge-response; the hook holds the keypair | Optional HMAC-SHA-256 over the request body |
| Direction | Pull; the consumer drives the cursor | Push; wirken polls `session_events` and posts batches |
| Replay control | Consumer-held `sinceSeq` per session | One global cursor over `session_events.id`, one indexed range query per poll across all sessions |
| Co-location | Must run at the wirken UID | Anywhere reachable from the gateway |
| Filtering | None; the hook receives every event in every session it tails | The default-forward variant set, overridable |

Pick the hook for a same-UID consumer that wants Ed25519 authentication,
pull-based backpressure and cursor-driven replay. Pick the webhook for a cloud
SIEM that cannot run a local connector at the wirken UID.

**Neither defends against a process of the same user**
([threat-model.md](threat-model.md#the-operating-system-user)): the hook's
secret key and the HMAC secret in `siem.json` are files that user can read.
Detecting mid-stream tampering means verifying the chain offline.

## The two SIEM pipes

Both share one `SiemConfig` in `<data_dir>/siem.json`. The typed pipe is
opt-in.

**Legacy pipe.** The `AuditWriter` flush loop batches `AuditEvent` rows every
50 ms or every 100 events and forwards each batch. Always on when any endpoint
is configured. Carries gateway-level events: `gateway.start`, adapter
handshake records, MCP proxy registration, permission denials,
`audit.chain_broken`, and `audit.writer_halted` closing the forward-only drain
of a write-failure halt ([audit-cli](audit-cli.md#tamper-response)). Source:
`crates/audit/src/writer.rs`,
`crates/audit/src/siem.rs:178-261`.

**Typed pipe.** A polling worker forwards new `session_events` rows. Each pass
is one indexed sweep (`get_events_after`) for rows past a global cursor across
all sessions, so poll cost does not scale with session count. Spawned only
when at least one of these is set: `typed_forwarding_enabled: true`,
`typed_include_variants`, `typed_exclude_variants`, or `sentinel_typed`.
`typed_forwarding_enabled: false` is an explicit off switch that overrides
every other typed field, so the legacy-only path can be tested against a
config that already has them populated.

Cadence is `typed_poll_interval_ms` (default 50 ms, clamped up to a 10 ms
floor against busy-spin). It is a tuning knob, not an opt-in trigger: setting
it alone does not spawn the worker. The worker never writes to
`session_events`, so the hash chain is unaffected regardless of forwarder
activity.

### Variant policy

Default forward: `AssistantToolCalls`, `ToolResult`, `HttpFetch`,
`PermissionDenied`, `PermissionGrantExpired`, `PermissionGrantPruned`,
`SkillPermissionDenied`, `SubagentSpawned`, `SubagentSessionBound`,
`SubagentResult`, `ReadSensitivityObserved`, `ReadSensitivityExempted`, `ChainHead`, `LaneHeadRecorded`, `ExecInjectRefused`, `ExecCredentialInjected`, `ProxyRunRecordingArchived`, `SandboxEgressUnasked`, `ObservationSources`, `ProxyRunTerminalChunk`, `WorkspaceChanged`, `WorkspaceUnobserved`, `WorkspaceRestored`, `McpEntryVerified`, `McpEntryRefused`,
`McpServerSandboxed`, `McpServerUnsandboxed`, `McpServerExited`,
`McpServerRestart`, `McpServerRestartAbandoned`, `McpCredentialRefetched`,
`McpCredentialInjected`, `McpInjectRefused`, `McpCallRefused`,
`ProxyRequest`, `ProxyResponse`, `ProxyRefused`, `ProxyArchiveRedacted`,
`ProxyToolsListed`, `ProxyToolCall`, `ProxyToolRepeated`, `ProxyToolRefused`, `ProxyTokenExchanged`,
`ProxyRunStarted`, `ProxyRunEnded`,
`LeakRefused`,
`EgressHookDispatched`, `ToolOutputRedacted`, `BudgetExceeded`,
`SandboxEgressVerdict`, `SandboxEgressUnsupported`, `MemoryEntryWritten`,
`CrossChannelMemoryRead`, `ImportStarted`, `ImportCompleted`,
`ImportedChatRead`, `ImportedChatSearched`, `ExecLocationDisagreement`,
`AdapterConnect`, `AdapterDisconnect`, `AdapterRestart`,
`AdapterRestartAbandoned`, `AdapterUnconfined`,
`BinaryInstalled`, `UpdateRefused`, `ExecRuntimeAtStart`,
`ExecRuntimeUnavailable`, `InboundSenderRefused`, `InboundSenderAdded`,
`InboundSenderRemoved`, `ApproverAdded`, `ApproverRemoved`,
`McpCredentialRefreshDiscarded`, `ApprovalChatSet`, `OperatorCommand`,
`AuthorityReloaded`, `OperatorCommandRefused`, `SessionLivenessUnavailable`,
`AgentStopped`, `AgentResumed`, `CredentialDestinationRefused`,
`CredentialDestinationGranted`, `CredentialDestinationRevoked`, `CredentialHandedOut`,
`VaultMigrated`.

The four adapter variants are written by the gateway to the
`gateway-adapters` lane: an adapter connecting, its connection ending with
`reason` `ended` or `panic`, a restart with its `attempt`, `cause`, `exit`,
`delay_ms` and `connected_for_ms`, and the restart loop giving up after runs
that never connected, with `attempts`, `last_cause` and `last_exit`.

`ExecLocationDisagreement` is written by `wirken sessions verify`, not by a
running turn, to the `gateway-verify` lane. It is forwarded by default
because the `PermissionApproved` rows it is drawn from are not. The
forwarder reads every session, lanes included, from its cursor, so a finding
recorded while the gateway is stopped is sent when it next starts.

Default exclude, opt-in only: `UserMessage` and `AssistantMessage` (message
bodies, PII), `LlmRequest`, `LlmResponse` and `LlmRequestFailed` (token
accounting), `SystemPromptSet`, `Compaction`, `Rewind`, `Attestation`,
`AuditLegacy` (already on the legacy pipe), `HttpRequest`, `ChildOpened`,
`ExternalToolOutput`, `PermissionApproved`, `PermissionApprovalRefused`,
`PermissionRevoked`, `PermissionRenewed`, `SessionScopedApprovalsCleared`,
`PhaseEntered`, `PhaseExited`, `DeliveryConfirmed`, `DeliveryFailed`,
`HookRegistered`, `HookDispatched`, `HookCrashed`, and the Zirkel pipeline
variants `PerspectiveSkipped`, `PerspectiveExpansion`, `CandidateScored`,
`CandidateLlmScored`, `CandidateKept`, `CandidateSkipped`, `ThemeNamed` and
`InterestsEdited`.

`typed_include_variants` is a full allowset rather than an addition: when set,
only what it lists is forwarded and the default set is ignored. It wins over
`typed_exclude_variants` when both are set. Source:
`crates/audit/src/siem_typed.rs:105-135` (`should_forward`).

### Per-target wire shape

| Target | Envelope | Endpoint |
|--------|----------|----------|
| Webhook | Mixed legacy and typed entries in one JSON array | Single POST per flush |
| Splunk HEC | NDJSON, one event per line; legacy `sourcetype: "wirken:audit"`, typed `wirken:session` with `event.level` | One HEC token for both |
| Datadog | JSON array per POST; typed entries carry `ddtags: kind:<variant>`, all carry `ddsource: "wirken"` and `status` | One endpoint |
| Sentinel | PascalCase columns matching the DCR stream; legacy carries `Action`/`Target`, typed carries `Kind`/`Level`/`AgentId`/`AdapterId`/`SenderId`/`DecidedBy`/`Event` | Two: legacy to `Custom-WirkenAudit`, typed to the configured `sentinel_typed.endpoint` |

The Sentinel split is a DCR constraint, not a design choice: the legacy
stream's DCR pins specific columns and rejects rows that do not match, so the
typed pipe needs its own stream with its own column schema. Builders:
`crates/audit/src/siem.rs:267-534`; transport selection at
`siem_typed.rs:476-520`.

Every typed entry carries a level: `status` on Datadog, `level` in the Splunk
HEC `event` object and on each webhook entry, and a `Level` column on
Sentinel rows. The adapter variants take it from the variant and its reason
or cause: `AdapterConnect` is `info`; `AdapterDisconnect` is `info`, or
`error` for `reason: "panic"`; `AdapterRestart` is `info` for
`connection_ended` and `credential_changed`, `warn` for `process_exited`, and `error` for
`connection_panicked` and `spawn_failed`; `AdapterRestartAbandoned` is
`error`. `McpServerExited` is `info` when the proxy stopped the container and
`warn` otherwise; `McpServerRestart` is `info` for `credential_changed`, `warn` after an exit and `error` after
`start_failed` or `initialize_failed`; `McpServerRestartAbandoned` is `error`.
`LeakRefused` is `error`. `LlmRequestFailed`, off the default set, is `warn`
when an include list brings it. A legacy row an include list brings onto the
typed pipe keeps its legacy level. `InboundSenderRefused`,
`McpCredentialRefreshDiscarded`, `OperatorCommandRefused`,
`SessionLivenessUnavailable` and `AgentStopped` are `warn`, and
`CredentialDestinationRefused` is `error`. Every other typed event is `info`,
the proxy's refusals included.

On the legacy pipe only Datadog carries a level, `status`. `connection.panic`
is `error`. Other legacy rows are `error` when the action names a failure,
`warn` for denials, threat flags, auth and credential actions, and `info`
otherwise.

### Adapter lifecycle on the legacy pipe (deprecated)

An adapter's connection and restarts are typed events, and the typed pipe is
the supported way to receive them. A deployment with typed forwarding off
still receives them on the legacy pipe, through a deprecated shim: while
typed forwarding is off, the gateway reads `adapter_connect`,
`adapter_disconnect`, `adapter_restart` and `adapter_restart_abandoned` off
the chain and forwards each in the legacy shape the rows had before they were
typed. The action is `adapter.connect`, `adapter.disconnect`,
`adapter.restart` or `adapter.restart_abandoned`; the target is the adapter
id, and the detail carries `adapter_id` and the same fields as before
(`reason`; `attempt`, `cause`, `exit`, `delay_ms`, `connected_ms`; `attempts`,
`last_cause`, `last_exit`). On Datadog each row carries its typed event's
level as `status`: `error` for a panic, a failed spawn and an abandoned
restart, `warn` for a process that exited, `info` for a connection that
ended and for a connect. Splunk, Sentinel and webhook legacy shapes have no
level field and are unchanged.

The shim writes nothing: the chain holds the typed events only. It forwards
the events written after the gateway starts, and once more as the gateway
stops, so the disconnects written at shutdown go out. A deployment with typed
forwarding on receives the typed events and never this shape. Source:
`crates/audit/src/siem_legacy_shim.rs`.

`Level` is a new column on the typed Sentinel stream. Operators must add
`Level` (string) to the DCR stream declaration, and to the table, to store
it. Rows sent to a stream declaration without it are accepted by the API.
What happens to the undeclared field is unverified (Tier B): Microsoft's
documentation does not say whether it is dropped or rejected. See the
[Logs Ingestion API overview](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview),
[migrating from the HTTP Data Collector API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/custom-logs-migrate),
and [monitoring DCR data collection](https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/data-collection-monitor),
whose Log Columns Dropped metric counts columns removed in processing.

Sentinel ingestion uses the Logs Ingestion API over a Data Collection Rule.
The operator configures DCE, DCR and custom table out of band; `api_key` must
be an Azure AD bearer token scoped for `https://monitor.azure.com/.default`.
Wirken does not refresh it, so it expires on Azure AD's normal cadence,
typically one hour; refresh by rewriting `siem.json` from a sidecar before
expiry.

### The identity columns

`AgentId`, `AdapterId` and `SenderId` hold the field each is named after
and nothing else. `SenderId` in particular is a platform sender id (a
Slack uid, a Telegram user id, the literal `webchat-user`, or
`webchat:<name>` for a named WebChat login),
`proxy-token:<token id>` on a row of a proxied call or a proxy client's tool
call, or null. An
operator or role label never goes there: a column that sometimes holds a
platform id and sometimes a human-readable role cannot be joined on
either. The labels this keeps out are the `caller` on a refused approval,
the `revoked_by` on a revocation, the `approved_by` on a grant and its
renewal, and the `actor` on an import row. They stay on the row inside
`Event`, which the envelope carries beside the columns; a grant's
`approved_by` and a denial's `denied_by` are also in `DecidedBy`, below.

Fourteen variants carried one of the three and were read for none of
them, so a permission denial arrived with no channel and no sender, an
`http_request` row with no agent, and every hook, redaction, grant and
delivery row with nothing at all. Every variant that carries one of the
three now hands it over. An import row's `actor` used to land in
`SenderId`; that column reads null for `import_started` and
`import_completed` now, and a query reading a platform sender out of it
was reading a role name.

A legacy row that an include list brings onto the typed pipe fills none of
the three, with one exception: an adapter's lifecycle rows in a log written
before the typed events, `adapter.connect`, `adapter.disconnect`,
`adapter.restart` and `adapter.restart_abandoned`, fill `AdapterId` from
their target, which is the adapter id.

`DecidedBy` holds who decided an approval request: `approved_by` on a
`permission_approved` row, `denied_by` on a `permission_denied` row. It is
null on every other row and on a denial no one made. Display names and other
operator labels stay inside `Event`. A Sentinel table that stores `DecidedBy`
declares it in its DCR stream and table, as it does `Level`.

### What the typed summary carries

The Datadog `message` field is a one-line summary per row. For an `exec`
result it names where the command ran, so a detection on "a command
reached the host" does not have to parse the payload:

```text
tool_result name=exec success=true agent=worker sandbox_mode=ExecOnly runtime=Docker container=4911033061e4
```

A tool that ran in the gateway's own process says nothing about a sandbox
rather than saying `host`. See
[audit](audit-cli.md#fields-added-in-1240) for the field on the row.

### HMAC

With `siem.json.hmac_secret` set, the webhook target and the typed webhook
pipe carry `X-Wirken-Signature: sha256=<hex>` over the exact serialized body
bytes. The `(body, signature)` factoring uses a single `serde_json::to_vec`
call so the signed bytes are the bytes on the wire.

Receivers recompute `HMAC-SHA-256(hmac_secret, raw_request_body)` and compare
constant-time. Verifying over a re-parsed JSON envelope is incorrect:
re-serializing through a different language's encoder reorders fields and
breaks the signature. A shared secret produces distinct signatures on the two
pipes because the body shapes differ, so verify per pipe. Source:
`crates/audit/src/siem.rs:745-752` (`compute_webhook_signature`).

### Retries

A delivery fails on a transport error or on any response whose status is not
a success. The legacy pipe does not retry: it logs a `tracing::warn!` naming
the status and drops the batch; the next flush carries new events forward.
Operators own retry at the receiver (Splunk HEC indexer acknowledgement,
Datadog backlog).

The typed pipe's global cursor advances **only** after a POST the endpoint
answered with a success status, so a failed delivery means the next pass
re-reads every row since. The cursor is not persisted: each gateway start
sends every forwardable row again. Because a pass batches across sessions, that replay
spans sessions. This gives bounded duplicate delivery during transient failure
rather than silent loss.

## Observe hook

Register the hook's public key, then connect.

```bash
wirken hooks register <hook-id> <pubkey-hex> --type observe
```

The hook id is operator-chosen and appears on every audit row the hook
produces. The pubkey is the 32-byte Ed25519 public key, hex-encoded.

**Handshake.** The hook connects to `<data_dir>/sockets/gateway-hooks.sock`,
or the equivalent named pipe on Windows. The gateway sends an `AuthChallenge`;
the hook responds with
`HookAuthResponse { publicKey, signature, hookId, hookType }`. The signature is
Ed25519 over `HOOK_HANDSHAKE_DOMAIN || hookId || 0x00 || nonce`, where
`HOOK_HANDSHAKE_DOMAIN = b"wirken-ipc-hook-handshake-v1\x00"`. The gateway
looks `hookId` up in the `hooks` table of `<data_dir>/hooks.db`, verifies with
`verify_strict`, and accepts or rejects. The domain separator means an adapter
signature can never replay against the hooks acceptor, or the reverse.

**Subscription.** A pull loop: one `SessionLogTail` frame out, one
`SessionLogTailResponse` back.

```
SessionLogTail          sessionId: Text, sinceSeq: UInt64, maxRows: UInt32
SessionLogTailResponse  events: List(SessionLogTailEvent), nextSeq: UInt64
SessionLogTailEvent     seq: UInt64, payload: Text
```

`payload` is `Text` carrying a JSON-serialized `SessionEvent`, which the hook
deserializes against its own copy of the enum. The JSON wire keeps the capnp
schema independent of audit-side variant churn: a new `SessionEvent` variant
does not change the schema.

**Cursor.** The hook owns it. On a non-empty response it persists `nextSeq`
and passes it as the next `sinceSeq`; on an empty response `nextSeq` equals
the request's `sinceSeq`. Wirken keeps no per-hook cursor state.

**Delivery is at-least-once.** A hook that receives a batch and crashes before
persisting the cursor sees the same rows on its next connection. The
per-session `seq` is the dedup key: treat `(sessionId, seq)` as a primary key
and ignore duplicates. The chain is tamper-evident and per-session monotonic, so
the dedup is unambiguous.

**Multi-session.** The hook requests each session id independently. To
discover sessions it can poll a known id (the `gateway-hooks` and
`gateway-mcp` sentinel sessions exist for cross-cutting events) or maintain a
list out of band; wirken pushes no session-list endpoint over IPC.

One hook process can register under different ids for any combination of
`observe`, `veto` and `egress` roles. The veto and egress roles are described
in [enforcement-model.md](enforcement-model.md#veto-and-egress-hooks).

**Building one.** Depend on `wirken-ipc` for the frame types and handshake
helpers, point at `gateway-hooks.sock`, drive `SessionLogTail` in a loop.
`serve_observe_loop` in `crates/cli/src/commands/run.rs` is the server side of
the same protocol and reads as a reference implementation. Non-Rust consumers
implement from `crates/ipc/schema/wirken.capnp` and the domain separator
constant.

## OpenTelemetry projection

The `wirken-audit` crate holds a projector from the chain to OpenTelemetry
GenAI semantic conventions over OTLP/HTTP+JSON, with an exporter and a
forwarder (`otel_projector.rs`, `otel_exporter.rs`, `otel_forwarder.rs`). It
is library code: no `wirken` command starts it and no configuration file
turns it on. The rest of this section describes what that code emits when a
program built on the crate runs it.

Encoding choices the exporter makes, several of which are the difference
between landing and being silently filtered:

- OTLP/HTTP+JSON, not the gRPC variant.
- Trace and span ids as hex, timestamps as string-encoded nanoseconds, `kind`
  and `status.code` as integers.
- **Every attribute value as `stringValue`, including numeric fields like
  token counts.** A naive OTel SDK exporter emits `intValue` or `doubleValue`
  and those spans are rejected at Agent 365 ingestion.
- `parentSpanId` on every non-root span.
- A single-root tree per run: one `invoke_agent` root with `chat`,
  `execute_tool` and `output_messages` parented directly to it.
- Lowercase operation-name literals: `invoke_agent`, `chat`, `execute_tool`,
  `output_messages`. Spans carrying anything else are filtered at ingestion.
- Batches split when a response indicates the 1 MB body limit is exceeded;
  a single span above 1 MB after split is dropped with a warning in the log.
- `Retry-After` honored on 429 with jittered exponential backoff.

Run-wide attributes stamped on every span: `microsoft.tenant.id`,
`gen_ai.agent.id`, `gen_ai.agent.name`, `microsoft.a365.agent.blueprint.id`,
`microsoft.channel.name`, `gen_ai.conversation.id`, `microsoft.session.id`.
Tool spans add `gen_ai.tool.name`, `gen_ai.tool.type`, `gen_ai.tool.call.id`,
`gen_ai.tool.call.arguments`, `gen_ai.tool.call.result`. Chat spans add
`gen_ai.request.model` and `gen_ai.provider.name`. Root spans add `user.id`.

An `execute_tool` span for an MCP call carries, as span events, the rows the
MCP proxy wrote while the call was under way at its server, matched by the
rows' `call_id` and `session_id`: `wirken.mcp.credential_injected`,
`wirken.mcp.inject_refused` and `wirken.sandbox.egress_verdict`, each at the
row's time, with `wirken.mcp.server`, `server.address`, `http.request.method`
and `url.path` or `server.port`, and the credential's name, the refusal or the
verdict, never a value. A row written with no call under way is on no span.
A span with no events carries no `events` key.

### Microsoft Agent 365

Wirken is not affiliated with or endorsed by Microsoft Corporation. The names
below are used for compatibility documentation only.

Endpoint:

```
https://agent365.svc.cloud.microsoft/observabilityService/tenants/{tenantId}/otlp/agents/{agentId}/traces?api-version=1
```

with `Authorization: Bearer <token>` and `Content-Type: application/json`.
Tokens come from Microsoft Entra via OAuth2 client credentials; the scope is
`9b975845-388f-4429-889e-eab1ef63949c/.default`, and the issued token must
carry `roles` containing `Agent365.Observability.OtelWrite` with `aud`
matching the resource. That needs a standard Entra app registration with the
role granted and admin-consented.

**Ingestion also requires an M365 E7 or Agent 365 license assigned to at least
one user in the tenant.** The SKU being present in the directory is not
enough: without an assignment the endpoint returns 200 OK with
`partialSuccess` null and the spans are silently dropped.

Hook roles map onto three Microsoft pillars: `egress` onto Purview DLP
(inspect, redact or block tool output before it returns to the assistant),
`veto` onto Entra Conditional Access on agent identity (allow or deny a tool
invocation before dispatch), `observe` onto Sentinel and Defender XDR (stream
the typed chain).

`gen_ai.tool.type` takes two values: MCP server tools emit `MCP Server`, and
everything else (built-ins, `exec`, `web_search`, `generate_image`) emits
`function`. Microsoft derives `ExecuteToolByGateway` and
`ExecuteToolByMCPServer` from these.

`channel.name` pivots on a canonical set. The Teams adapter emits literal
`msteams` to land in the native pivot; `outlook` is the other documented
value. The other eight adapters emit their own name (`telegram`, `discord`,
`slack`, `matrix`, `whatsapp`, `signal`, `googlechat`, `imessage`), which is
accepted but appears in raw channel data rather than the default filter.

**Identity.** The exporter takes its bearer token from a `FederatedIdentity`
implementation. Two exist: `KeycloakFederatedIdentity`
(`crates/agent/src/keycloak_identity.rs`), OIDC client credentials against a
realm, and `StaticFederatedIdentity`, a fixed token for tests. There is no
Microsoft Entra implementation.

**User identity.** `user.id` comes from a `UserResolver`. The one
implementation, `DeterministicUserResolver` (`crates/audit/src/user_resolver.rs`),
is an unkeyed SHA-256 of the adapter id and the sender id, shaped like a
UUID. Anyone who knows the adapter and the sender's phone number or handle
can recompute it. There is no `user_map.json` overlay and no salt.

**What this does not cover.** Conditional Access policy evaluation, content
classification, Defender XDR correlation across user, device and network
signals, and lifecycle workflows. Wirken does not evaluate a policy and does
not classify content. `wirken setup --org` has no Agent 365 registration
step.

This page describes the integration surface against Microsoft Learn
documentation verified on 2026-05-22. It is not evidence that emissions
currently land in any particular tenant: the Microsoft surfaces are under
active migration and the ingestion-side filter set can tighten between
releases, so a claim that emissions land is dated and tenant-bound.

## Source references

- Two-pipe topology: `crates/audit/src/writer.rs:591-704` (legacy),
  `crates/audit/src/siem_typed.rs:349` (`spawn`) and `:415` (`run_one_pass`).
- Variant policy: `crates/audit/src/siem_typed.rs:105-135`.
- Per-target builders: `crates/audit/src/siem.rs:267-534`.
- HMAC: `crates/audit/src/siem.rs:745-752`.
- Spawn guard: `crates/audit/src/siem.rs:97-110`.
- Hook handshake: `crates/ipc/src/auth.rs` (`HOOK_HANDSHAKE_DOMAIN`,
  `perform_hook_handshake`, `perform_gateway_hook_handshake`).
- Hook registry: `crates/gateway/src/hook_registry.rs`.
- OTel exporter and projector: `crates/audit/src/otel_exporter.rs`,
  `crates/audit/src/otel_projector.rs`.
