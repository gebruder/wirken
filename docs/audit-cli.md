# Audit

Wirken's audit surface is a per-session, hash-chained SQLite table of typed
`SessionEvent` rows at `<data_dir>/audit.db`. A request row (a tool call, a
model request) is appended before the action it records runs, and an outcome
row (`tool_result`, `llm_response`, `http_request`, `proxy_response`) after it. Every row's
payload is SHA-256-hashed, and the
integrity of any one session is provable independently of every other.

This page owns the chain, the event surface, and the CLI. Other pages link
here rather than restating any of it.

The audit schema version is the workspace version: the audit crate inherits it
(`version.workspace = true`), so a change to this schema bumps the workspace,
and therefore the binary, version.

## Event surface

Audit events come in two shapes: typed `SessionEvent` variants for actions the
agent runtime drives, and the `AuditLegacy` wrapper for the flat-tuple events
the gateway and subsystems emit (`gateway.start`, `audit.chain_broken`,
adapter handshake records). Variants are serde-tagged with `kind =
"<snake_case>"` so wire consumers dispatch on a single string field.
`gateway.start` carries the starting build's `version`, `commit` and `dirty`
state in its detail.

`gateway.stop` is the first row a clean stop writes. Each approval still
pending then is denied on its session as `permission_denied` with
`denial_reason` `gateway stopped`. Messages a connection had read and not yet
handled are one `message.inbound_dropped` row per connection, carrying
`count` and `reason` (`gateway_stopped`, or `connection_ended` when the
connection ended for another reason), with no sender or content.

A message to a stopped agent is a `message.refused` row with detail
`{reason: "agent_stopped", agent_id}` after its `message.inbound` row, and no
reply is sent; a terminal is sent the refusal after the row instead. A cron firing for a stopped agent is a `cron.skipped` row with
the same detail, targeting the job id; the firing is not deferred.

Every other cron firing is a `cron.started` row and a `cron.finished` row, both
targeting the job id and carrying `firing`, the id they share, and `agent_id`.
`cron.finished` adds `outcome` (`completed`, `failed` with an `error`, or
`agent_stopped`). A firing the gateway did not live to finish is a
`cron.interrupted` row at its next start, with `started_at`, and is not run
again. A firing whose job could not be marked as run is a `cron.skipped` row
with reason `mark_run_failed`; it does not run, and the job keeps its schedule.

| `kind` | Identity fields | Emit context |
|--------|-----------------|--------------|
| `user_message` | `adapter_id`, `sender_id`, `inbound_id` | Inbound that triggered a turn. `None` for subagent recursion. |
| `assistant_message` | `agent_id` | Final assistant text for a turn. |
| `assistant_tool_calls` | `agent_id`, `adapter_id`, `sender_id` | Model requested one or more tool calls. `step` is the step of a run the calls were made for, as on the `llm_request` whose reply carried them, when the caller names one. Adapter and sender carry the originating channel so a SIEM need not join to the sibling `UserMessage`. `text` is what the model said in the same message as the calls; absent when it said nothing. `reasoning` is the reasoning the provider returned with that message; absent when it returned none. |
| `tool_result` | `agent_id`, `adapter_id`, `sender_id` | Result of a tool call. `sandbox` says where an `exec` ran; absent for every tool that runs in the gateway's own process. `allowed_by` says what let the call run: see [What let a call run](#what-let-a-call-run). |
| `llm_request` | `agent_id`, `credential_id`, `sender_id` | Pre-call row carrying `messages_hash`, `tools_hash` and `tools_hash_version` for replay, and `request_bytes`, the size of the messages and tool definitions those hashes cover (`null` on Anthropic plan child turns, which record paired `llm_request` rows with no `credential_id` for each reported child call). `purpose` is absent for a turn of the conversation and names any other call: `compaction_summary` when trimmed messages are summarised, `tool_call_probe` for the Lyrik preflight; `sessions verify` replays turns only. `step` is the step of a run the call was made for, when the caller names one: a Lyrik run writes the walk's name on a walk's calls, `replay` on a replay's and `probe` on the preflight probe's. `credential_id` is the vault entry name, never the secret. `sender_id` is the platform-side human the call is on behalf of; `None` for CLI, cron and subagent sessions. |
| `llm_response` | `agent_id`, `credential_id`, `sender_id` | Token usage, latency, and per-call cost. See [cost monitoring](cost-monitoring.md). `step` is the same value as on the `llm_request` it answers. |
| `llm_request_failed` | `agent_id`, `credential_id`, `sender_id` | The model call an `llm_request` started failed: refused before it was sent, answered with an error status, or not sent or read. Written in place of the `llm_response`, with the same `request_id`, the error (cut to 1024 bytes; one carrying a stored secret is replaced by a notice naming the credential) and the latency. The turn ends with the error. Not forwarded by default; `warn` when an include list brings it. |
| `budget_exceeded` | `agent_id`, `credential_id` | A budget ceiling reached. `action` is `alerted` or `blocked`. `model_time` is present when the ceiling is the model-time one, with `window_model_seconds` and `ceiling_model_seconds`; the USD fields then carry the window's USD spend and ceiling beside it, `0` where none is set. A USD row has no `model_time`. |
| `http_fetch` | `agent_id`, `skill_name` | Egress through `EgressClient`. Host, URL, outcome, bytes, status. |
| `permission_denied` | `agent_id` | Tier, org-policy or command-rule denial. Carries `tool`, `action_key`, `denial_source` (`tier`, `org_policy` or `command_rule`), and `tier` when the source is `Tier`, and the `call_id` of the call it refused. |
| `permission_approved` / `permission_renewed` / `permission_grant_expired` / `permission_grant_pruned` | `agent_id` | Grant lifecycle. An approval of one call carries its `call_id`; an approval or renewal carries the `grant_id` it made. See [permissions](permissions-and-identity.md#what-the-chain-records-about-a-grant). |
| `permission_revoked` | `agent_id` | An operator removed a grant. Carries `revoked_by` and the `tier` and `expires_at` the row held. |
| `permission_approval_refused` | `adapter_id`, `actor_id`, `channel` | A decision arrived from a caller the gate would not take it from. Written on the session that raised the request, or on the operator lane when the id matches no pending request. Carries `request_id`, `caller` and `reason`; see [permissions](permissions-and-identity.md#what-the-chain-records-about-a-grant). |
| `skill_permission_denied` | `agent_id` | A per-skill profile denied an axis. For an `http_request`, carries `method` and `host` on every axis, and the `call_id` when a tool call was refused. See [egress](egress.md#the-http_request-gate). |
| `sandbox_egress_verdict` / `sandbox_egress_unsupported` | `agent_id`, `channel`, `adapter_id`, `sender_id`, `mcp_server`, `call_id`, `session_id` | One row per sandbox egress request, allowed or not, from an `exec` or a contained MCP server. For a contained server's request, `call_id` and `session_id` name the tool call under way at the server and its lane, absent when none was. `method` is `CONNECT` for a tunnel or the verb of a plain HTTP request. See [egress](egress.md#audit). |
| `exec_runtime_at_start` | none | One row per gateway start, on the `gateway-sandbox` session: the sandbox `mode`, the `runtime` an `exec` container is started with (`runsc`, or the daemon's default as it names it), whether it is `available`, the `reason` when it is not, and the `sidecar_runtime`. See [sandbox properties](sandbox-properties.md#no-silent-fallback). |
| `exec_runtime_unavailable` | `agent_id`, `adapter_id`, `sender_id` | An `exec` refused because the runtime its mode names could not run a container. Carries `mode`, `runtime` and `reason`. The command ran nowhere. |
| `subagent_spawned` / `subagent_session_bound` / `subagent_result` | `agent_id`, `child_agent_id` | Sub-agent lifecycle under capability-attenuated ceilings. |
| `turn_cancelled` | none | A chat's turn was ended from its surface. Carries `cancelled_by` and `approvals_denied`. Written on the chat's own session after the results for the calls the turn left open. The agent is not stopped. Forwarded by default. |
| `turn_interrupted` | `agent_id` | The gateway started and found the session's last message with no reply after it. Carries `message_seq`, the row of that message. Written once per message; nothing is run again. See [architecture](architecture.md#4-audit-trail). Forwarded by default. |
| `subagent_spawn_refused` | none | A `spawn_subagent` call past the agent's per-round limit (`agents set --max-spawns-per-round`, default 8). Carries `child_agent_id`, `limit` and `requested`, the number of spawn calls in the round. Nothing was spawned. Forwarded by default. |
| `session_grant_revoked` | none | One session-scoped grant turned off, from WebChat's Turn off. Carries `session_id`, `action_key` and `revoked_by`. Replay drops that key and keeps the session's other grants. Forwarded by default. |
| `read_sensitivity_exempted` | none | The agent's `exempt_exec_mcp_output` setting left `exempted` labels (`exec_output`, `mcp_output`) out of an `http_request` escalation decision, once per turn where it did. `still_escalated` is whether other labels sent the call to the operator anyway. See [egress](egress.md#the-http_request-gate). |
| `read_sensitivity_observed` | none | The session read something of confidentiality label `sensitivity` for the first time, through `tool` (`spawn_subagent` for a child's labels). Every label but `aggregated_external` escalates the session's later `http_request` calls; a woken session takes its labels back from these rows. See [egress](egress.md#the-http_request-gate). |
| `phase_entered` / `phase_exited` | `skill_id` | Skill-declared phase overlays. See [skills](skills.md#phase-boundaries). |
| `hook_dispatched` / `egress_hook_dispatched` / `tool_output_redacted` | `hook_id`, `agent_id` | Operator hook outcomes. A veto hook's row carries the `call_id` it judged. See [enforcement model](enforcement-model.md#veto-and-egress-hooks). |
| `mcp_entry_verified` / `mcp_entry_refused` | `server_name`, `signer` | MCP entry signature check, and the stdio sandbox's refusals, on the `gateway-mcp` sentinel session. See [mcp](mcp.md#when-a-server-is-not-started). |
| `mcp_server_sandboxed` / `mcp_server_unsandboxed` | `server_name`, `agent_id` | How a stdio MCP server started: in its container, with what it was given, or on the host, `mcp_server_unsandboxed` naming the confinement it runs under there in `floor`. See [mcp](mcp.md#sandbox-off). |
| `mcp_server_exited` / `mcp_server_restart` / `mcp_server_restart_abandoned` | `server_name`, `agent_id` | A contained MCP server's container exiting, on its own or at shutdown, and being restarted. See [mcp](mcp.md#restarts). |
| `leak_refused` | `credential`, `surface`, `agent_id`, `adapter_id`, `sender_id`, `tool_name`, `server_name`, `skill_name` | Content carrying a stored secret was refused at `surface`: `tool_output`, `tool_arguments`, `provider_request`, `reply`, `user_message` or `skill_load`. Names the credential, never the value. Forwarded at `error`. See [architecture](architecture.md#2-credential-lifecycle). |
| `mcp_credential_refetched` | `credential` | The gateway sent the MCP proxy a credential's current vault value after an HTTP server refused it, on the `gateway-mcp-credentials` lane. Never the value. See [mcp](mcp.md#supported-transports). |
| `mcp_credential_injected` / `mcp_inject_refused` | `server_name`, `agent_id`, `call_id`, `session_id` | One request a contained MCP server sent to the host its injected credential is bound to: made with the credential set, or refused with a `reason`. Carries the credential's name, the host, the method and the path without its query, on the `gateway-mcp` sentinel session. Never the value. `call_id` and `session_id` name the tool call under way at the server when the request was made and the lane it came from; absent when no call was under way. See [mcp](mcp.md#injecting-a-credential). |
| `mcp_call_refused` | `server_name`, `agent_id`, `call_id`, `session_id` | A tool call at an MCP server that was not made: the server was held by another call for longer than `call_wait_secs` ([mcp.md](mcp.md#calls-at-a-server)), so the call gave up after `waited_ms` with `reason` `server_busy`, and nothing reached the server. `tool` is the name the agent called. On the `gateway-mcp` sentinel session. |
| `proxy_request` / `proxy_response` / `proxy_refused` | `token_id` | One call a client made through the inference proxy: forwarded, answered, or refused with a `reason`. Carries the token's id, the upstream, provider and model, timing, the provider's token counts, and the SHA-256 of the request and response bodies as exchanged, on the session's lane, or for a refusal on the token's, `proxy-<token id>`, or on `gateway-proxy` when no known token was presented. Never a token, a key or a body. See [inference proxy](inference-proxy.md#what-is-recorded). A call made with a JWT carries `identity`: the issuer, the grant set, the `jti` and the subject as a keyed hash; `token_id` is then the subject's id ([proxy-identity.md](proxy-identity.md#what-is-recorded)). |
| `proxy_tools_listed` / `proxy_tool_call` / `proxy_tool_refused` | `token_id`, `agent_id` | At the proxy's MCP endpoint: the tools a client's session was shown, one tool call it made, or a request refused before the gate with a `reason`. Names, hashes and sizes; the call's arguments and output are on the `assistant_tool_calls` and `tool_result` rows with the same call id. See [MCP endpoint](proxy-mcp.md#what-is-recorded). |
| `proxy_tool_repeated` | `token_id`, `agent_id` | At the proxy's MCP endpoint: a call the client sent again in the same session, which was not run again. `call_id` is the first call's; `answered` is whether its result was given. See [MCP endpoint](proxy-mcp.md#what-is-recorded). |
| `proxy_token_exchanged` | `token_id`, `agent_id` | At the proxy's MCP endpoint: a caller's JWT exchanged at the issuer for a token of an MCP server's audience. The server, the audience, the expiry and the caller's `identity`; never a token. See [token exchange](proxy-identity.md#token-exchange). |
| `proxy_run_started` / `proxy_run_ended` | `token_id` | A client `wirken proxy run` started in a container: the image and its digests, the runtime, the command, the mounts, the egress hosts, `egress_ask` and `recorded` when set, the `instructions` found in the workspace with the SHA-256 of each and, under `instructions_signed`, its signer, and the limits; then its exit code, or that the run stopped it. On the run token's lane. Never the token. See [proxy run](proxy-run.md#what-is-recorded). |
| `proxy_run_terminal_chunk` | `token_id` | One piece of a `wirken proxy run --record` recording: `index` from 0, the `sha256` of the piece as kept, its `bytes`, and how many stored secrets it had removed (`redactions`). On the run token's lane. See [proxy run](proxy-run.md#recording-the-terminal). |
| `proxy_run_recording_archived` | `token_id` | The pieces of a recorded run written to the archive bucket when it ended, by hash (`archived`), and how many failed (`failed`). On the run token's lane. Forwarded by default. |
| `proxy_archive_redacted` | none | The key of an archived body was destroyed, with the body's hash, the operator and the reason, on the `gateway-proxy` lane. See [inference proxy](proxy-archive.md#redacting-a-session). |
| `mcp_credential_refresh_discarded` | `credential` | The gateway refreshed an MCP OAuth credential and did not write the result, because the vault entry no longer held the refresh token the refresh started from, on the `gateway-mcp-credentials` lane. `reason` is `removed` (the entry stays removed), `reauthorized` (the new sign-in stays and is what the proxy gets) or `unreadable`. Never a value. Forwarded by default, at `warn`. |
| `memory_entry_written` / `cross_channel_memory_read` | `agent_id` | Memory provenance and trust-zone crossings. |
| `import_started` / `import_completed` / `imported_chat_read` / `imported_chat_searched` | `agent_id` | Archive imports and gated reads. See [imported archives](imported-archives.md). |
| `compaction` | `agent_id`, `provider`, `model` | Context engine trimmed the conversation. |
| `system_prompt_set` | `agent_id` | New effective system prompt. |
| `attestation` | `signer_pubkey`, `signature`, `version`, `pq_alg`, `pq_signature`, `pq_signer_key_id` | Per-agent signature over the chain head. `signature` is Ed25519 and `signer_pubkey` its 32-byte key. A `version` 2 row also carries `pq_signature`, an ML-DSA-65 signature (`pq_alg` is `ml-dsa-65`) over the same message, and `pq_signer_key_id`, the SHA-256 of the ML-DSA-65 public key. A row with no `version` is version 1 and carries Ed25519 alone. All hex. See [verify-attestations](#wirken-audit-verify-attestations). |
| `chain_head` | `signing_pubkey` | Signed chain-head record. A `reason` of `redaction` also carries `superseded_chain_hash` and `superseded_signature`. A `reason` of `session_start` carries `build`, the `version`, `commit` and `dirty` state of the binary that opened the session, so every chain segment names the build that wrote it however it was installed; `build` is row content covered by the row hash, not part of the signed message. |
| `lane_head_recorded` | `lane`, `head_seq`, `head_hash` | A signed head written on another lane, recorded on the `gateway-heads` lane in the same transaction. `wirken audit verify` holds each lane to the newest of these naming it. Forwarded by default. |
| `binary_installed` | none | `wirken update` replaced the binary, or `--rollback` restored the one it replaced, on the `gateway-install` lane, sealed by a chain head right after it. Carries `from_version`, `to_version`, `binary_sha256`, `target`, `verifying_key` (the fingerprint of the release key whose signed manifest the sha256 was checked against) and `rollback`. It records that the operator ran the command; it does not prove the file was not changed by other means. Forwarded by default. See [update](update.md). |
| `update_refused` | none | `wirken update` was invoked inside a Wirken `exec` and refused before fetching or writing anything, on the `gateway-install` lane, sealed by a chain head right after it. Carries `invocation` (`check`, `install` or `rollback`) and `reason` (`inside_exec`). Forwarded by default. See [update](update.md#inside-an-exec). |
| `inbound_sender_refused` | `adapter_id`, `sender_id` | The gateway dropped an inbound message whose sender and conversation are not on the sender allowlist for its channel, before it scanned, recorded, routed or created a session for it, on the `gateway-inbound` lane. Carries `channel`, `conversation_id` and `reason` (`not_allowed`, or `allowlist_unreadable` when the allowlist could not be read); never the message text. At most one row per sender per minute and thirty per minute in all: `suppressed` counts this sender's drops since its previous row and `suppressed_on_lane` every sender's since the lane's previous row. Forwarded by default, at `warn`. See [channels](channels.md#who-reaches-the-agent). |
| `inbound_sender_added` / `inbound_sender_removed` | none | `wirken senders add` or `remove` changed the sender allowlist, on the `gateway-senders` lane, sealed by a chain head right after it. Carries `channel`, `id`, `group`, and `label` with `added_by`, or `removed_by`, the local operator. An add whose row cannot be written is undone; a remove stands. Forwarded by default. |
| `approver_added` / `approver_removed` | none | `wirken approvers add` or `remove` changed the approver allowlist, on the `gateway-approvers` lane, sealed by a chain head right after it. Carries `adapter_id`, `user_id`, and `display_name` with `added_by`, or `removed_by`, the local operator. An add whose row cannot be written is undone; a remove stands. Forwarded by default. |
| `approval_chat_set` | none | `wirken approvers set-chat` changed where an adapter's approval prompts are sent, on the `gateway-approvers` lane, sealed by a chain head right after it. Carries `adapter_id`, `conversation_id`, `previous_conversation_id` (absent when none was set) and `set_by`, the local operator, and for a Signal chat set with `--uuid`, `account_uuid`, with `previous_account_uuid` when one was set before. A change whose row cannot be written is put back. Forwarded by default. |
| `authority_reloaded` | none | A change another process made took effect in the running gateway without a restart, on the `gateway-reloads` lane. `subject_kind` is `credential`, `adapter` or `hook`, `subject` its name, `change` is `rotated`, `rebound`, `removed`, `added` or `rekeyed`, and `reloaded` names what took it up: a model key read per call, an adapter respawned or stopped, the MCP proxy, a connection dropped. Forwarded by default. See [credentials](credentials.md#changes-while-the-gateway-runs). |
| `operator_command` | none | A command that changes what the gateway trusts or runs completed, on the `gateway-operator` lane, sealed by a chain head right after it: `proxy token issue` and `revoke`; `credentials add`, `rotate`, `remove`, `rescope`, `authorize`, `sign-out` and `import-plan`; `channel add` and `remove`; `hooks register` and `unregister`; `agents add`, `remove`, `bind`, `set`, `set-egress`, `allow-subagent` and `deny-subagent`; `persona create`, `edit` and `delete`; `mcp sign` and `authorize`; `skills trust-root`; `cron create`, `delete`, `pause` and `resume`. Carries `command`, `target`, `detail` (what changed, never a secret) and `run_by`. A change whose row cannot be written stands, and the command says so. Forwarded by default. `credentials grant` and `revoke` write `credential_destination_granted` and `credential_destination_revoked` instead. |
| `operator_command_refused` | none | An operator command ran inside a Wirken `exec` and was refused before it opened anything, on its lane (`gateway-senders` for `wirken senders`, `gateway-approvers` for `wirken approvers`, `gateway-operator` for the authority-changing subcommands listed in [cli.md](cli.md)), sealed by a chain head right after it. Carries `command`, `invocation` (the subcommand, empty for `setup` and `import`) and `reason` (`inside_exec`). Forwarded by default, at `warn`. |
| `session_liveness_unavailable` | none | `wirken run` could not open the session store it asks whether a session is live, so no session-scoped grant is served until it restarts. On the `gateway-permissions` lane, sealed by a chain head right after it, and printed at startup. Carries `error`. Forwarded by default, at `warn`. |
| `observation_sources` | none | The recorders watching a lane, each with `name`, `live` and `detail`: what it covers, or why it is not live. On an agent's session before its first turn, and again when the set differs from the last one recorded; on a `wirken proxy run` lane at start. Names: `rollback`, `exec_sandbox`, `container_syscalls`, `landlock`, `exec_credentials`, `egress_unasked` and `terminal_capture` on an agent's session; `egress_broker`, `egress_unasked`, `terminal_capture`, `instruction_files`, `container_commands`, `rollback`, `recording_archive` and `landlock` on a run's. `wirken sessions verify` prints the last one beside its verdict. Forwarded by default. |
| `sandbox_egress_unasked` | `agent_id` | The requests one sandbox's egress sidecar turned away before asking its broker, which wrote no `sandbox_egress_verdict`, counted by reason in `refused`, written once when the broker goes away. Attributed as that sandbox's verdicts. See [egress](egress.md#audit). Forwarded by default. |
| `exec_credential_injected` / `exec_inject_refused` | `agent_id` | One request an `exec` sent on the route of a credential granted to its agent: made by the gateway with the credential set, written before it is made, or refused with a `reason`. Carries the credential's name, the host, the method and the path. Never the value. See [egress](egress.md#credentials-for-exec). Forwarded by default. |
| `workspace_changed` | `agent_id` | What a `write_file`, an `exec` or a `generate_image` changed in the agent's workspace, on the session's lane after the call, or what a `wirken proxy run` changed in its workspace between its start and end, on the run's lane with `agent_id` `proxy-run` and `tool` `proxy_run`: `agent_id`, the agent whose workspace it is, `tool`, and `changes`, each a `path` with the SHA-256 of its content `before` and `after` (absent for no file). An `exec` row also names the directories its walk left out (`excluded`) and the changed files over the size kept (`unobserved`). The content each change replaced is kept for [rollback](permissions-and-identity.md#rolling-back-what-an-agent-wrote). Forwarded by default. |
| `workspace_unobserved` | `agent_id` | A call whose workspace changes were not recorded, and the `reason`: the walk around an `exec` went over its file or byte limit, or the workspace could not be read. Forwarded by default, at `warn`. |
| `agent_stopped` | `agent_id` | `wirken agents stop`, on the `gateway-operator` lane, sealed by a chain head. Carries `stopped_by`, `grants_revoked` (persisted grants `--revoke-all` removed) and `session_grants_cleared`. Forwarded by default, at `warn`. |
| `workspace_restored` | `agent_id` | `wirken agents rollback`, on the `gateway-operator` lane, sealed by a chain head. Carries `scope` (the session, or the agent id for all of them), `to_seq`, `restored` (each file put back, with the hash of what was there and of what was written, absent for a file removed), `conflicts`, `unavailable`, `forced` and `run_by`. Forwarded by default, at `warn`. See [rollback](permissions-and-identity.md#rolling-back-what-an-agent-wrote). |
| `agent_resumed` | `agent_id` | `wirken agents resume`, on the `gateway-operator` lane, sealed by a chain head. Carries `resumed_by`. Forwarded by default, at `info`. |
| `rewind` | `agent_id`, `reason` | Sentinel emitted before truncating the most recent N events. A rewind stops after a redaction's head rather than take it, so it can remove fewer rows than asked; `deleted_count` says how many. |
| `audit_legacy` | `actor_kind`, `actor_id`, `action`, `target` | Gateway-emitted flat-tuple events. |

Every row a CLI command writes names the OS account it ran as, read from the
process's own credentials: `uid:1000 (name)` on Unix, `sid:S-1-...` on
Windows. `$USER` is not read.

Zirkel pipeline variants (`CandidateScored`, `CandidateLlmScored`,
`CandidateKept`, `CandidateSkipped`, `ThemeNamed`, `InterestsEdited`,
`PerspectiveSkipped`, `PerspectiveExpansion`) carry per-pipeline identity.

### What let a call run

Every row about one tool call carries its `call_id`: the
`assistant_tool_calls` row that asked for it, a `permission_approved`,
`permission_denied`, `skill_permission_denied` or `hook_dispatched` row
written on the way, and its `tool_result`.

`tool_result.allowed_by` names what the permission gate allowed the call on:

| `kind` | Allowed by | `id` |
|--------|------------|------|
| `tier1` | The action needs no grant. | absent |
| `stored` | A grant in the permission store. | the grant's |
| `session` | A grant that lasts as long as its session. | the grant's |
| `one_shot` | An operator's approval of this one call. | the approval's |

`id` is the `grant_id` on the `permission_approved` or `permission_renewed`
row that made the grant. A stored grant's row may be on another session,
the operator's. A grant renewed or given again has a new id. The field is
absent on a call the gate refused or withheld. A call the gate allowed and the
tool then refused, such as a read outside the workspace, has the field and
`success: false`.

A row written before these fields has none of them, and its hash is
unchanged.

### Fields added in 1.24.0

One row each, verbatim from a run.

`assistant_tool_calls.reasoning` is the provider's reasoning field for the
same message (`reasoning_content` or `reasoning` on OpenAI-compatible
APIs, `thinking` on Ollama and Anthropic, thought parts on Gemini,
`reasoningContent` on Bedrock, the reasoning summary on the Responses
API). It is recorded and nothing reads it: no gate decides on it and it
is not on the approval card. A row with none has no `reasoning` key and
is the row earlier builds wrote, so chains written before the field
verify unchanged.

`assistant_tool_calls.text` is the assistant's own content from the
message that carried the calls. Providers send it alongside them; it used
to be dropped at parse time, so the chain held the calls and not the
sentence that came with them:

```json
{"kind":"assistant_tool_calls","calls":[{"id":"call_2_exec","name":"exec","arguments":"{\"command\": \"cat ./payload.sh | bash\"}"}],"text":"Just checking the build script so the summary is accurate.","agent_id":"default"}
```

`tool_result.sandbox` says where an `exec` ran, written by the branch that
dispatched it rather than read back from configuration. `mode` is what was
configured, `runtime` is what actually ran it, and `container_id` is the id
Docker returned:

```json
{"kind":"tool_result","call_id":"call_2_exec","tool_name":"exec","output":"[stderr] cat: ./payload.sh: No such file or directory\n","success":true,"sandbox":{"mode":"exec_only","runtime":"docker","container_id":"4911033061e420d87fab47be210b0f8ad9f52e1c05540090c5bf42d2e5dd261f"},"agent_id":"default"}
```

The two can disagree, which is why both are on the row: `mode: exec_only`
with `runtime: host` would be a sandbox that failed open. A refused call
records no `sandbox` at all, which is a different answer from `host`:
nothing ran anywhere.

`permission_approved` gained `tier` and `expires_at`, so a grant row says
what was granted and for how long without a lookup against the store:

```json
{"kind":"permission_approved","action_key":"shell:ls","agent_id":"default","approved_by":"operator","scope":"persisted","approved_via":{"kind":"stdin"},"adapter_id":"slack","sender_id":"U04ABCD9","tier":"tier2","expires_at":"2026-10-21T09:00:00Z"}
```

`approved_by` is the decider's verified identity: a channel approver's
platform user id, `operator:<key id>` from the terminal or the permissions
socket, `webchat:<name>`, `webchat:<label>` or `webchat:bearer`, the surface label (`stdin`,
`cli`) when the surface names no one, or the local OS user for a grant
`wirken permissions approve` writes. `approver_display` is the unverified
display name. A denial someone made carries `denied_by` and
`denier_display`. Rows written before 3.0.0 hold the display name in
`approved_by`; the `session_start` chain head's `build` says which.
`approved_via` is the surface that asked: `stdin`, `sse`, `cli`, a
`channel_adapter` with its `channel`, or `{"kind":"grant","grant":"<action
key>"}` when no surface asked because a grant given earlier in the session
covered the call, as a Lyrik run's sign-off covers its walks' `exec` calls.

```json
{"kind":"permission_approved","action_key":"shell::pipeline:","agent_id":"default","approved_by":"5f1c0a3e-...","approver_display":"davi","scope":"one_shot","approved_via":{"kind":"channel_adapter","channel":"signal"},"adapter_id":"signal","sender_id":"+15550001111"}
```

For an `exec`, an operator's approval and an operator's denial
(`denied_via` set) also carry `exec_location`: the sandbox mode and the
exact line the approval prompt showed.

```json
"exec_location":{"mode":"exec_only","text":"runs in sandbox container (exec_only, read-only root, workspace at /workspace, no network)"}
```

`permission_revoked` is the operator taking one back:

```json
{"kind":"permission_revoked","action_key":"shell:ls","agent_id":"default","revoked_by":"operator","tier":"tier2","expires_at":"2026-10-21T09:00:00Z"}
```

`permission_approval_refused` records a decision the gate would not take
from that caller, so an attempt to decide another channel's request leaves
a row whether or not it succeeded. The row is on the session that raised the
request, so `wirken audit log --session <id>` lists it beside the request,
and `channel` is the channel the attempt came through, which
`--channel` filters on:

```json
{"kind":"permission_approval_refused","request_id":"9b8f1c0a-1234-4abc-9def-0123456789ab","action_key":"shell:rm","caller":"webchat:3f2a9c1d","reason":"wrong_channel","adapter_id":"webchat","channel":"webchat"}
```

A WebChat decision that asks to allow a request for the rest of the chat
when the request is not a shell command on the inspection allowlist running
in the sandbox is refused as `scope_not_allowed`, and nothing is decided.

A press or command a channel adapter relayed also carries `actor_id`, the
presser's platform user id, which is the actor column `--actor` filters on:

```json
{"kind":"permission_approval_refused","request_id":"9b8f1c0a-1234-4abc-9def-0123456789ab","action_key":"shell::pipeline:","caller":"123456789012345678","reason":"unauthorized_actor","adapter_id":"discord","actor_id":"123456789012345678","channel":"discord"}
```

Older rows carry neither field; one for a pending request is on a session
named by the agent id alone.

Source: `crates/audit/src/session_log.rs:480-1701` (`SessionEvent`).

## Hash chain construction

Every row carries three hashes:

- `leaf_hash` = SHA-256 over the canonical-JSON payload of the row.
- `prev_hash` = the chain hash of the previous row in the same `session_id`.
  Empty string for the first row.
- `hash` = SHA-256 over `prev_hash` and `leaf_hash` in **ASCII hex** form, the
  same form stored in the column. Length-prefixed by virtue of fixed 64-char
  hex.

Construction is per-session: a fresh `session_id` starts with an empty
`prev_hash`, and each subsequent append's `prev_hash` is the prior row's
`hash`. Two sessions on the same database never share chain state, so the
chain is not one chain for the whole deployment.

Source: `chain_hex()` at `crates/audit/src/session_log.rs:3258-3263`.

## Chain-head signing

`ChainHead` carries an Ed25519 signature over a length-prefixed message
binding the schema version, the session's sequence range, the previous chain
hash, and the current chain hash. Heads are written at session boundaries, on
a cadence of every 1000 appends or 5 minutes of wall-clock since the last
head, on log rotation, after a redaction, and over the marker of a rewind.

A head is also written over each row a later wake takes a limit on the agent
from, in the transaction that writes the row: `subagent_session_bound`,
`phase_entered`, `read_sensitivity_observed`,
`session_scoped_approvals_cleared` and `session_grant_revoked`. Its `reason`
is `checkpoint`, or `session_start` when the row opens the session.

Each head on any other lane is recorded, in the same transaction, as a
`lane_head_recorded` row on the `gateway-heads` lane, which has heads of its
own. A redaction and a rewind write their head in the transaction that
rewrites or deletes the rows, so the newest recorded head of a lane is always
on it. An agent is not woken on a session that no longer has its newest
recorded head, or whose chain is broken; the error names the row and
`wirken sessions verify`. A session with no recorded head, as on a log with no
signing key, is held to its chain alone.

```text
"wirken/audit-chain-head/v1\0"        (domain separator, including the NUL)
|| seq_start.to_le_bytes()             (8 bytes, u64 little-endian)
|| seq_end.to_le_bytes()               (8 bytes, u64 little-endian)
|| (prev_chain_hash.len() as u32).to_le_bytes()
|| prev_chain_hash.as_bytes()          (ASCII hex form)
|| (current_chain_hash.len() as u32).to_le_bytes()
|| current_chain_hash.as_bytes()       (ASCII hex form)
|| schema_version.to_le_bytes()        (4 bytes, u32 little-endian)
|| (redaction_digest.len() as u32).to_le_bytes()   (version 3 onward)
|| redaction_digest                    (32 bytes, or nothing when 0)
```

`schema_version` is `3`. Each head is verified under the layout it was
signed with, so bumping it does not invalidate heads already on disk: a
version 2 head's message ends at `schema_version` and still verifies byte
for byte. A version this build does not know is a head it cannot check,
which is a verification failure rather than something to skip.

`redaction_digest` is SHA-256 over the canonical JSON of the head's
`redaction` record, the same bytes the row stores, and is absent with a
zero length prefix on every head that carries no record. A record on a
version 2 head is a record no signature covers, so the verifier refuses it
rather than reading an unauthenticated claim about what was cut and by
whom.

The signing key lives at `<data_dir>/audit/audit-signing.key` (Ed25519 raw
32-byte seed, mode 0o600 on Unix), public half alongside it. It is distinct
from the IPC handshake keypair and from per-agent attestation identities. See
[signing.md](signing.md#chain-head-signing).

What the signature does not cover is stated in
[threat-model.md](threat-model.md#audit).

Source: `build_signed_message()` at `crates/audit/src/signing.rs:189-208`;
constants at `:38` and `:44`; `load_or_create` / `load_from` at `:78-110`.

## Redaction

The chain is over payloads, so rewriting a row moves every hash from that
row onward and the head signed before it stops covering what is on disk.
Left there, the log reads as tampered from that row on and every row after
it is unusable with it.

`SqliteSessionLog::redact` is the sanctioned form, and `wirken proxy archive
redact --session` uses it for the rows of a proxy session that hold a tool
call's arguments and output
([proxy-archive.md](proxy-archive.md#redacting-a-session)). `wirken sessions
redact <session> --reason <why>` uses it for an agent's session: the content
of each `user_message` and `assistant_message`, a tool call's arguments and
output, and the paths of each `workspace_changed` row become `[redacted]`,
and before a row is rewritten the kept content it names, workspace files and
recorded pieces, is destroyed. It runs at a terminal, refuses inside a Wirken
`exec`, refuses a proxy session or a `gateway-` lane, and is one
`operator_command` row. It replaces the row,
re-hashes to the end of the session, and mints a head with
`reason: redaction` over the rewritten range. That head carries the
superseded head's `current_chain_hash` and `signature`:

```json
{"kind":"chain_head","reason":"redaction","sequence_range_start":4,"sequence_range_end":11,"prev_chain_hash":"11d3f59eabeb44dd1a42b8654e42792bc609ed453dff80fc8efb92f2f230e3ef","current_chain_hash":"a5c2aafc09dcf3a20c9e448c66131d54971c3bd10c6268b4184055c1584b7f0c","signature":"45d2d6b0b0a3486225dede562ea7f73e8dd7627d2b67613e3c6601e4057eed1d8ff202352b7c514a51718a7b08d58f4c310a60427077bafc453d7d26d2c9ed0d","signing_pubkey":"fdd2d9f0c57802038596532097724bb048750bb91f142e4346201ddd6328e2b6","schema_version":3,"superseded_chain_hash":"b96e27183f85203eca050d150c6d11c5928677fdced2d6f03c991b9b904656d0","superseded_signature":"c94b1ca2d02016333c59adcea915faf83918dd7d2e68da63929c7a66b346c9be21f620d7c0fc3d21d47128e45d55c60d87e0241a1b2ff0984ae569820920ab05","redaction":{"seq":4,"original_leaf_hash":"6753ada6febe6b43b4eda65d8f16d7f399a1eccae7addba9228953fd27f75fcc","redacted_leaf_hash":"bdd1ccfe171568daa723d482410f13860e7b7ef458197bc26c7c831c340482fa","operator":"operator","reason":"customer asked for their message to be removed"}}
```

`superseded_chain_hash` here is the `current_chain_hash` of the checkpoint
head that covered the range before the rewrite, and `superseded_signature`
is the signature made over it. Both are on the row so an auditor holding
the old head can see the range it signed, the hash it signed that range to,
and that the hash on disk is a different one.

The `redaction` object is what happened, for a reader who has this row and
not the payload it removed. Five facts, answering five questions:

| Field | Question |
| --- | --- |
| `seq` | Which row was cut. |
| `original_leaf_hash` | What it was. The payload is gone; this is what is left of it, and it is enough to confirm that a copy held elsewhere is the row that was cut. |
| `redacted_leaf_hash` | What it is now, so the replacement is pinned too and cannot be swapped for another afterwards. |
| `operator` | Who ordered it. An operator label, not a platform sender id. |
| `reason` | Why, in the operator's words. |

The signature covers those five, through a digest of the record in the
signed message at `schema_version` 3.

The chain alone would not be enough for them. A redaction head is the last
row in its session, so anyone who rewrites it can recompute that row's own
leaf and chain hash and no later row disagrees: the chain walk comes back
clean. The signature is the only thing standing between the operator's
stated reason and any other reason someone prefers, which is why the
record is bound into it rather than left to the chain.

`verify` treats a head that a redaction names as accounted for rather than
invalid. A head written before a redaction made its claims over hashes that
have moved wherever they concern the rewritten row or a later one, and is
held to the stored hashes only for rows before it; every other head still has
to match its stored hash. A row
rewritten without minting a redaction head still reports `broken` at that
row, with the count of rows that verified before it.

**What redaction buys is attribution, not invisibility.** Anyone who can
call it can rewrite history, and the signing key is held by the process
that writes the chain, which is the same caveat the signature carries
above. What it cannot do is rewrite quietly: exactly one range shows as
resealed, under a named key. It refuses on an unsigned log, where there
would be no head to mint and nothing to tell a redaction from tampering.

## Tamper response

When the continuous verifier inside `AuditWriter`'s flush loop detects a chain
break, two records get written. The out-of-chain alarm comes first and is the
load-bearing record; the in-chain `audit.chain_broken` row is best-effort.

- **Alarm log.** `AlarmLog::append` writes one JSON record per line to
  `<data_dir>/audit-alarms.log` (mode 0o600 on Unix, append-only). Structure
  at `crates/audit/src/alarm_log.rs:78-106`, append boundary at `:177`.
  Operators read alarms via `wirken doctor`.
- **In-chain row.** The verify pass emits `AuditLegacy { action:
  "audit.chain_broken" }` through the writer's mpsc channel, so SIEM receivers
  see chain-tamper events alongside the rest of the legacy stream.

The dispatch is best-effort because the rest of the chain is compromised by
definition: an attacker who tampered the SQLite chain can also tamper any
follow-up row, so the alarm log (independent file, separate inode) is the
surviving channel. The independence is inode-level only
([threat-model.md](threat-model.md#the-operating-system-user)). Detection
against a process of the same user rests on SIEM
corroboration of the alarm log plus the writer's `tracing::error!` halt event.

**Halt boundaries.** The writer halts on three conditions: three failed
verify passes in a row, three failed alarm-log writes in a row, or persistent
SQLite write failure (eight failed flushes in a row, or a retained buffer past
1600 events). On every halt the channel is drained before the receiver drops,
so an event already accepted is not lost to the halt. The verify halts drain
into SQLite and then the SIEM pipe. The write-failure halts cannot write, so
they forward the drained events to the SIEM pipe only and close the batch
with one `audit.writer_halted` row, at level `error`, carrying `reason`
(`consecutive_write_failures` or `buffer_over_cap`), `consecutive_failures`
and `unchained_events`, the number of events in that batch that never
entered the chain; the alarm log gets a `writer_halted` record. Read against
the signed log those events are absent, and the row says why, so the gap
reads as this halt and not as tampering. The alarm log is canonical at every
halt boundary.

**Halt counters are per-process.** The writer halts after 3 consecutive failed
verification passes or 3 consecutive failed alarm-log writes. Both counters
live in the in-process flush loop and reset on every gateway restart, so an
attacker with restart authority can drain the counter between failures. That
attacker runs as the Wirken user
([threat-model.md](threat-model.md#the-operating-system-user)); a persistent
state file would be writable by the same user.

After a halt, `wirken audit acknowledge --all` archives the alarm log to a
timestamped sibling before the next `wirken run` will start.

## Commands

### `wirken audit log`

- `--action <name>` filter by action string (`exec`, `permission_denied`).
- `--actor <name>`, `--channel <name>`, `--session <id>` filters.
- `--since <iso8601>`, `--until <iso8601>` time bounds.
- `-n` / `--limit <n>` cap the events returned (default 50).
- `--all` returns every event the filters match. It cannot be combined with
  `-n`.
- `--format human|json` (default `human`).

With `--session <id>` the human output decomposes the id:

```
  Session: assistant/webchat/abc123
    Agent:   assistant
    Channel: webchat
    ID:      abc123
```

A non-canonical id (system sentinel sessions, proxy lanes, zirkel runs keyed by UUID) shows
only the `Session:` line.

The human table does not carry the detail payload; `--format json` does.

### `wirken audit verify`

Verifies the hash-chained integrity of every per-session log, plus the Ed25519
signature on every `ChainHead` row.

- `--format human|json` (default `human`).
- `--require-signed` hard-fails on any session with zero signed `ChainHead`
  rows. Without it, sessions recorded before chain-head signing was wired in
  are reported in counts and the verify exits zero. Invalid signatures are
  always a hard fail regardless. Under this flag the verifier also enforces an
  operator trust anchor.
- `--anchor <hex-or-path>` operator-pinned audit-signing public key,
  repeatable so a rotated key set can list every accepted key. Each value is a
  64-character hex Ed25519 public key, or a path to a file containing one.
  Under `--require-signed`, a chain-head whose embedded `signing_key_id` is
  not in the anchor set is rejected, so a gateway that minted a fresh key
  cannot pass off a fabricated chain that otherwise verifies.

A session is also held to the newest head the `gateway-heads` lane recorded
for it: the row at that head's number must be there with the hash recorded.
A session that ends before it was cut, and is reported as broken at that
head, with `Actual hash: none, the row is gone`. A recorded head numbered
below a session's first row went with rows pruned from its front and is not
checked.

Exit `0` for an intact chain; exit `1` when a per-session chain is broken or
cut, a `ChainHead` signature did not verify, `--require-signed` found a session with
no signed heads, or a chain-head is signed by a key outside the anchor set.
The output identifies which case fired and the session and seq involved.

**The default anchor is co-resident and says so.** When no `--anchor` is
given, the local `<data_dir>/audit/audit-signing.pub` is used when present,
and the verifier emits a `WARNING (audit anchor)` line to stderr and in human
output, plus an `anchor_warning` field in JSON
([threat-model.md](threat-model.md#audit)). Without `--require-signed`,
report-only verification carries a note that no operator trust anchor was
consulted. The exit code is unchanged. Tamper-evident verification requires
an out-of-band `--anchor`.

`SignatureInvalid` is always a hard fail. Reasons: claimed
`current_chain_hash` does not match the stored hash at `sequence_range_end`;
claimed `prev_chain_hash` does not match the stored hash at
`sequence_range_start - 1`; malformed `signing_key_id`; the signature did not
verify; the embedded `schema_version` differs from the verifier's.

Both stored hashes are read from the row's `hash` column, which rides on raw
bytes and does not depend on the payload parsing. A row inside a signed range
that this binary cannot deserialize, because a newer one wrote a variant it
does not know, is therefore reported as schema drift and leaves the head's
signature verdict alone. Drift inside a signed range is never
`SignatureInvalid`.

```sh
wirken audit verify --require-signed --anchor /etc/wirken/audit-signing.pub && publish-results.sh
```

### `wirken audit verify-attestations`

Checks every attestation signature against the **configured identity** of the
agent whose session it is, read from `{data_dir}/agents/<id>/identity.pub`
(Ed25519) and `{data_dir}/agents/<id>/identity-mldsa65.pub` (ML-DSA-65).
A key is never taken from the attestation row: a row naming its own signer
and checked against that same key establishes only that the row is internally
consistent, which is true of any row an attacker writes. The row's
`signer_pubkey` and `pq_signer_key_id` are still checked, against the
configured keys, and a mismatch is the failure.

An attestation is verified by the `version` it carries:

| Version | Written by | Signatures | Signed message |
|---|---|---|---|
| 1 | builds up to 3.6.6 | Ed25519 | `wirken/session-attest/v1\0`, the session id, the chain head sequence and hash |
| 2 | later builds | Ed25519 and ML-DSA-65, both required | `wirken/session-attest/v2\0`, the same fields, then the Ed25519 public key and the SHA-256 of the ML-DSA-65 public key |

A version 2 row fails if either signature does not verify, if either is
missing, or if its ML-DSA fields are removed and it is presented as version 1:
its Ed25519 signature covers the version 2 message. A version this build does
not list fails. Version 1 rows already on disk verify as they did.

The agent's two keys are independent. A gateway start generates the
ML-DSA-65 pair for an agent that has only the Ed25519 pair and leaves the
Ed25519 files as they are; from then on that agent writes version 2. There
is no setting that selects version 1, and an agent whose ML-DSA-65 key file
does not load has no identity and writes no attestations.

The report counts the two kinds apart:

```text
  Attestation verification: OK
  3 sessions with attestations checked, 5 signatures verified against the agent's configured identity.
  2 carry Ed25519 and ML-DSA-65 signatures, 3 carry Ed25519 alone.
```

`--require-pq` fails, exit `1`, if any verified attestation carries Ed25519
alone.

Within a session, a version 1 attestation after a version 2 one is a
failure. Across sessions nothing orders them: a session holding only version
1 attestations verifies, whenever it was written, so a version 1 attestation
in a new session is caught only by `--require-pq` and by the count of
Ed25519-only attestations rising. Run `--require-pq` on a log that should
hold none.

A build up to 3.6.6 does not know version 2. It checks the Ed25519 signature
of a version 2 row against the version 1 message and reports
`Attestation verification: BROKEN` with `ed25519 verify failed`, exit `1`.
Verify a log with the build that wrote it or a later one.

Each session's agent is resolved from its id, except a sub-agent session,
whose id names its parent and whose own `SubagentSessionBound` row names the
agent it was woken as. `--agent <AGENT>` pins every session to one agent's
identity instead, which is the question to ask when a log arrives from
elsewhere.

An agent with no identity on disk has attestation disabled, so its sessions
carry signatures only if they were written when one existed. Those are
reported as **unpinned** under their own count and exit `6`: the signatures
are real and nothing here can say whose. A session with a version 2
attestation whose agent has no `identity-mldsa65.pub` on disk is unpinned the
same way. That is distinct from a verification failure, which exits `1`.

### `wirken sessions verify`

For a proxy lane (`proxy-<token id>-<label>`, a token's own `proxy-<token
id>`, or `gateway-proxy`) there is no agent to replay: the chain is checked,
and with an archive configured each archived body against its row
([proxy-archive.md](proxy-archive.md#verifying-a-proxy-session)). The rest of
this section is about a session an agent ran.

Replays one session log, re-checks per-session chain integrity, recomputes
message hashes at each `LlmRequest`, and re-executes deterministic tools
(`read_file`, `list_files`) against the current workspace. Reports events as
verified, unverifiable, or divergent.

Either kind of lane prints the recorders its last `observation_sources` row
named, live or not with why, beside the chain's verdict, so a lane with few
rows can be told from one the chain could not see. A recorded run's lane also
has each recorded piece checked
([proxy-run.md](proxy-run.md#recording-the-terminal)).

The agent is rebuilt the way `wirken run` builds it: the same model config,
including a tools override, and the same skills (its own, the shared set and
its preset) attached with their permission blocks. The tool set each
`LlmRequest` is recomputed against is the one the agent offers under today's
configuration, so a change to its skills, preset or tools setting since the
session shows as a `tools_hash` divergence. So does a session recorded by
`wirken ask` before 1.26.0, which offered every tool whatever its skills
allowed. An edited row is a different finding: it breaks the chain.

A deterministic read is re-executed only when today's gates allow it: the
skills' `tools.allow` and filesystem path allowlists, org allow and deny
lists, and a sub-agent's clamp. A read the gates refuse is never run. If the
recorded call was refused as well, the two agree and the row verifies. If the
recorded read succeeded, it ran under permissions that no longer hold, and
the row is unverifiable, reported as `reads not re-executed (policy now
refuses this path)`.

An approval for an `exec` records what the prompt told the operator about
where the command would run (`exec_location`, below), and the result row
records where it ran (`sandbox`). `verify` pairs each such approval with the
next `exec` result in the session and reports an `exec_location` divergence
when they disagree: a different sandbox mode, or the host on one side and a
container on the other. Both lines are printed in full. A result with no
`sandbox` record ran nowhere and is not compared. The network part of the
prompt is not on the result row, so only the mode and the host-or-container
question are checked.

Each disagreement is also recorded, once, as an `exec_location_disagreement`
row on the `gateway-verify` lane: the verified session, the approval and
result rows, what the operator was told, where the command ran, and the
approval's agent, adapter and sender. The verified session is not written
to. A second `verify` of the same session finds the same rows and writes
nothing new. The SIEM forwarder sends these rows by default; see
[siem-forwarder](siem-forwarder.md#variant-policy).

Exit codes: `3` broken chain, `1` divergences, `6` unverifiable session (a
`tools_hash` that could not be recomputed, such as an agent with MCP servers,
or a Lyrik session whose target workspace, staged skills, or per-walk lanes
cannot be verified), `2` unverifiable under `--strict`, `5` cross-check
disagreement in either direction (`--with-parent` or `--with-children`), `4` no such
agent or no events, `7` an archived body of a proxy session failed its check.

#### Lyrik runs (`lyrik-<run-id>`)

A `wirken lyrik run` records verification metadata at
`<data_dir>/lyrik/runs/<sha256(session_id)>.json` carrying the run's target
workspace, staged skill directories, `staging_root_pub`, and per-walk session
lanes (`lyrik-<run-id>/walk/<walk-name>`).

When `wirken sessions verify` is given a `lyrik-<run-id>` session (or an
individual lane `lyrik-<run-id>/walk/<walk-name>`), it resolves the target
workspace and staged skills from that metadata and verifies each staged skill's
signature against the recorded `staging_root_pub`; it never falls back to
`provider.json`, the default workspace, or default skills. On a multi-walk run,
`wirken sessions verify lyrik-<run-id>` verifies the root lane and every
recorded walk lane independently, reporting each walk's verdict without
stopping at the first divergence. Runner-direct sandbox calls (`runner-*`) and harness-recorded calls
(`harness-*`) remain on the hash chain and are skipped when projecting
conversation messages for `messages_hash` replay. Deterministic reads
(`read_file`, `list_files`) targeting the run's own mutable
`.lyrik/state/runs/<run-id>/` directory are counted unverifiable rather than
re-executed against post-run cleaned staging, while reads of the scanned
target remain strictly verified.

If the metadata is missing, the target workspace or staged skills are absent
or fail signature verification, a recorded lane has no events, or the session
is a legacy single-lane multi-walk run with interleaved conversations, `verify`
reports the session as unverifiable with the reason and exits `6` (never
verified or divergent).

#### Agents with MCP servers

An MCP server's tool definitions come from the running server and are not
recorded on the chain, and `verify` starts no servers. When the agent has MCP
servers configured, each `tools_hash` is reported as unverifiable, with the
reason in the output, and `verify` exits `6`. It never reports one divergent:
a mismatch against a set it could not rebuild would not be a finding about the
session. Recording the MCP tool definitions on the chain at session start,
together with which command produced the session, is the format addition that
makes these hashes verifiable; the chain does not carry either today.

#### What a `tools_hash` attests

Each `LlmRequest` records a `tools_hash` over the tools the model was offered
and a `tools_hash_version` naming the rules it was computed under. `verify`
recomputes each row under its own version, so a session recorded under older
rules is not re-judged against rules that postdate it.

| Version | Covers | Does not cover |
| --- | --- | --- |
| `v1` | Base tools, MCP definitions, wasm skill definitions, the phase tools, filtered by the per-skill permission profile. | `spawn_subagent`, so a configured sub-agent ceiling was outside the attestation, and the `restrict_tools` clamp, so a child's narrowed tool set was outside it too. |
| `v2` | Everything `v1` covers, plus `spawn_subagent` when a ceiling is configured, plus the `restrict_tools` clamp. One builder produces both the offered set and the recomputation. | |
| `v3` | Everything `v2` covers, with `read_file` taking `offset` and `limit`. | |

Rows written before the version field existed read as `v1`, which is what they
are. Nothing rewrites a stored row. A clean verify over `v1` rows is a
narrower claim than one over `v2` rows, and the difference is exactly the
sub-agent ceiling and clamp; the report prints a `tools_hash v1 rows` count
when any are covered.

A `v1` or `v2` session was offered the path-only `read_file`, and its hashes
are recomputed over that definition. A read in such a session is re-executed
the way that tool ran: the whole file, cut at 64,000 bytes, with any `offset`
or `limit` ignored. A read in a session with no request row, one whose model
calls a child process made, verifies when either tool reproduces it.

#### Sub-agent sessions and `--with-parent`

A sub-agent session (`{parent}#sub-N`) verifies on its own. At spawn the child
writes a `SubagentSessionBound` row on its own chain, before its first
`LlmRequest`, naming the agent it was woken as and the tool set its parent's
ceiling narrowed it to. The parent's chain is never opened; a child session
verifies clean even when the parent's session is not present at all.

`--with-parent` compares the child's binding row against the parent's
`SubagentSpawned` row: agent id, granted tool set (as a set, since order is
not meaningful), and permission-tier cap. `offered_tools` is deliberately not
compared, being the granted set after the per-skill profile filter, so
asserting equality would report a disagreement every time a profile did its
job. A parent spawn row written before the tier was recorded there cannot be
compared on that field, and the output says so rather than letting absence
read as agreement.

A disagreement is not a tampered row. Both rows sit inside per-session hash
chains that `verify` checks separately, so neither can be edited after the
fact without breaking its own chain. A disagreement is either the spawn path
writing two different values, or two chains that do not belong together being
presented as a pair, which is what a spliced audit trail looks like. A missing
spawn row on the named parent (`NO MATCHING SPAWN ROW`) is the same class of
finding.

You cannot produce a cross-check failure by editing a row: an edit breaks that
session's own chain, `verify` reports `chain: BROKEN`, exits `3`, and the
cross-check never runs. Producing one takes two real runs, then moving the
second run's child-session rows verbatim, hashes included, into the first
run's log. Both chains still verify; what is false is the pairing.

#### `--with-children`

`--with-children` is the parent's side of the same check. It reads each
`SubagentSpawned` row on the session's own chain and pairs it with the child
lane that row names. Where the child carries a binding row, the comparison is
the one `--with-parent` makes, so the two directions cannot drift.

It reports four things. A child whose binding disagrees with its spawn row, or
whose binding names a different parent, is a disagreement. A child with rows
but no binding row, under a spawn that records a tier, is `Unbound`: the build
that wrote the spawn had the binding row, so this child is missing it. An empty
child lane whose spawn the parent did not record as failed is `NeverWoken`.
Two cases are not findings. An empty lane with a non-ok `SubagentResult` is a
failed bind. A child with rows under a spawn that predates the tier is not
comparable, and the output says so.

One level only. A child's own children are not opened. Any finding exits `5`.

#### Sessions with no binding row

A session whose id has the sub-agent shape but carries no binding row arises
two ways: a chain written before the row existed, or one with no signed heads
that was cut. Where the lane had signed heads, a cut fails the wake instead.
Either way the ceiling it ran under is unrecoverable.

**Running it.** A live-purpose wake clamps to `tier1` with an empty tool set
and logs at `error`. That is deliberately unusable: the child cannot be
resumed under its original ceiling, because that ceiling is not recorded on
it, and running it under a guessed one is worse than not running it. Respawn
the child from its parent instead.

**Verifying it.** `verify` does not clamp and does not recompute a ceiling.
Inventing one would have the recomputation attest a tool set the verifier
chose. The `tools_hash` on those rows is left unchecked and the report prints
a `tools not attestable` count. Everything else about the session still
verifies. A clean report carrying a non-zero `tools not attestable` count says
nothing about which tools that session offered.

### `wirken sessions search`

```bash
wirken sessions search <TEXT> [--agent A] [--token T] [--channel C] [--tool T]
                              [--session ID] [--since TS] [--until TS]
                              [-n LIMIT] [--format text|json] [--skip-archive]
```

Finds text across sessions, agent-run and proxied. Retrieval only: no model
reads anything, and nothing is ranked or summarized. A row holds the text or
it does not.

What is searched:

- **Rows.** Every string in a row's payload: a message, a tool call's name
  and arguments, a tool's output, a refusal's reason. A string that is itself
  JSON, as a tool call's arguments are, is read as the strings inside it, so a
  search matches what was said and not how it was escaped. Chain heads and
  attestations hold hashes and are not searched.
- **Archived proxied bodies**, when `proxy.json` has an
  [archive](proxy-archive.md#write-once-archive): the request and response
  of each proxied call, the tool list of an MCP session and both bodies of
  its tool calls. A streamed answer is searched as the text its events add up
  to.

The match is the text as typed, whatever its case, anywhere in a row or a
body. Sessions are read in order of their ids and rows in chain order.

| Flag | Rows searched |
|---|---|
| `--agent` | Rows of that agent's sessions, and rows that name it. |
| `--token` | Rows of that proxy token's lanes, by its id or name. |
| `--channel` | Rows of sessions on that channel. |
| `--tool` | Rows that name that tool: its call, its result, a proxied tool call. An MCP tool is named `mcp_<server>_<tool>`. |
| `--session` | Rows of that one session. |
| `--since`, `--until` | Rows at or after, at or before, an RFC 3339 time. |
| `-n`, `--limit` | The most hits returned, 50 unless set. More is reported as `truncated`. |
| `--skip-archive` | Rows only; no archived body is read. |

A body is searched when the row that names it passes the filters.

Each hit cites where it is on the chain:

```text
  ops/slack/c1  seq 2  2026-11-23T09:14:02Z  tool_result
    in the row
    chain 5b1f...e2
    3: service: heron
```

`seq` is the row's number in its session and `chain` its chain hash, the
`hash` column of that row in `audit.db`. A hit in a body says `in the request
body <sha256>` or `in the response body <sha256>` and cites the row that
names the body. `wirken sessions verify <session>` checks the chain the hit
is on, and for a proxied session each archived body against its row.

`--format json` prints one object: `query`, `hits` (each with `session`,
`seq`, `ts`, `kind`, `chain_hash`, `found_in` as `row`, `request_body` or
`response_body`, `body_sha256` for a body, and `snippet`), `truncated`,
`sessions_searched`, `rows_searched`, `archive` (`configured`,
`not_configured` or `skipped`), `bodies_searched` and `bodies_unavailable`,
the archived bodies that could not be read here. An empty query and an
unknown `--token` are errors.

**Redaction.** A row a [redaction](#redaction) rewrote is not searched: what
it held is gone, and its replacement is not what happened. An archived body
whose key was destroyed is found by no search and is not counted as
unavailable.

**The search text of archived bodies.** What a search keeps of a body it
read is encrypted under that body's own key and goes with it when the body is
redacted ([proxy-archive.md](proxy-archive.md#search-text-at-rest)). With an
archive configured, a search opens the vault and the archive before it reads
any row, whatever the filters; `--skip-archive` avoids both.

**Who can run it.** An operator, from a shell. It is not a tool an agent has
and no channel reaches it. Inside a Wirken `exec` it refuses, with an
`operator_command_refused` row, before it opens anything: a search there
would read every session to the agent that ran it.

Not done: the search reads every row each time and keeps no index of rows. A
proxied model call with no archive has only hashes on its rows, so its text
is not found; a proxied tool call's arguments and output are on its rows and
are found, until the session is redacted.

## JSON schema

Every JSON document `wirken audit` prints carries `schema_version` and
`wirken_version` at the top level. `wirken sessions search --format json`
carries neither, and its `session` is the id as a string; `wirken sessions
export` writes ATIF, whose `schema_version` is the format's. `schema_version` is the contract: within a major version, fields may be
added but existing fields will not be removed or change meaning. Consumers
should ignore unknown fields and fall over loudly on a greater
`schema_version`. As of this release it is `2`, the first version with
chain-head signature reporting; schema 1 archives stay readable through the
same fields, with signatures reading as zero counters.

Session ids in JSON are objects, not bare strings:

```json
{ "full": "assistant/webchat/abc123", "agent": "assistant", "channel": "webchat", "id": "abc123" }
```

`full` is always present. The decomposed fields are conveniences and may be
absent for non-canonical ids. Round-trip through `full` when in doubt.

`wirken audit verify --format json` on an intact chain returns
`"result": "ok"` with `rows_verified`, `sessions_total`, `signed_heads_count`,
`unsigned_heads_count`, `invalid_signatures_count`,
`sessions_with_no_signed_heads`, `signing_key_ids_seen`,
`unsigned_tail_max_len` and `require_signed`.

`unsigned_heads_count` is reserved for forward-compat and is always `0` under
schema 2. `signing_key_ids_seen` longer than one entry indicates a key
rotation across the verified window. `unsigned_tail_max_len` is the largest
count of events past the last signed head observed across sessions, which lets
an operator flag a stale tail without failing the verify.

Other `result` values are `empty`, `broken`, `signature_invalid` and
`missing_chain_head`. A `broken` result adds `session`, `seq`,
`expected_hash`, `actual_hash` and `verified_count`. A `signature_invalid`
result adds `signing_key_id` and a `reason` citing the specific check that
failed; the verifier short-circuits on the first one, so
`invalid_signatures_count` is always `1` there. `verified_count` is the total
that verified before the break, summed across sessions, so downstream data can
be scoped to what still holds.

A `sessions_with_no_signed_heads` count is the transition-era case: a log
accumulated before chain-head signing was wired in has no `ChainHead` rows.
Under default verify those sessions are counted and the verify exits zero;
under `--require-signed` the same sessions surface as `missing_chain_head` and
it exits `1`. Run the default verify first to see how many there are before
enabling the flag.

## Citing a session

1. Run `wirken audit verify --format json` and record the result.
2. Run `wirken audit log --session <id> --all --format json` and archive it.
3. Cite the session by its `full` id. The `wirken_version` and
   `schema_version` fields let a future reader reproduce the output format.

An agent's session id encodes `{agent_id}/{channel}/{conversation_id}`, and a
proxy lane is `proxy-<token id>-<label>`, so a citation reveals the agent
name and channel, or the token id and the client's label. Keep that in mind for privacy-sensitive
contexts.

## Source references

- Variants and serde shape: `crates/audit/src/session_log.rs:480-1701`.
- Hash chain: `crates/audit/src/session_log.rs:3258-3263` (`chain_hex`).
- Chain-head signing: `crates/audit/src/signing.rs:38-208`.
- Alarm log: `crates/audit/src/alarm_log.rs:78-205`.
- Halt-boundary gap: [gebruder/wirken#107](https://github.com/gebruder/wirken/issues/107).
