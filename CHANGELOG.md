# Changelog

All notable changes to Wirken are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [semver](https://semver.org).

The `release-process.md` runbook covers how versions get cut and
signed. Unreleased changes accumulate at the top until a release is
tagged.

## [Unreleased]

### Added

- Lyrik: after a per-walk run's findings are merged, the runner traces what each
  one's defect does and adds a stronger effect to its impact, recorded in
  `impact_trace`. `impact.run` in the run config turns it off
  ([lyrik.md](docs/lyrik.md#the-impact-step)).
- Lyrik: with `siblings.run` on in the run config, the runner first lists the
  other routes, methods, handlers and branches beside each finding in a PHP or
  JavaScript file and adds the ones with the same flaw as findings with
  `variant_of`. It is off by default ([lyrik.md](docs/lyrik.md#the-sibling-step)).
- Lyrik: the lifetime review lists four more kinds of site in C: an optional
  parsed field used with no NULL test, a comparison function passed to a sort or
  search, a value written with no encoder for its place, and a setting no reuse
  decision reads.
- Lyrik: the lifetime review reads PHP and JavaScript, and lists what code leaves
  out that the code beside it has: a check, an identifier or an enumeration
  member, an encoder, a test of an empty lookup result. In C it also lists the
  branches of a reuse decision that compare less than the others, and the
  functions that make a cache key ([lyrik.md](docs/lyrik.md#the-run-config-configjson)).

### Changed

- Lyrik: a staged finding with no `location.line_start`, or an `origin` that is not
  an object, goes back to its walk once and is listed under `unparseable_findings`
  if it is still unreadable ([lyrik.md](docs/lyrik.md#reports-and-audit)).
- Lyrik: the lifetime review takes a macro's definition as the scope of a site in
  it, and lists an empty lookup result in JavaScript only where it reaches a
  permission decision or a write.
- Lyrik: a walk drops a claim it registered only by citing the line of the
  repository that defeats it or the staged finding it repeats. Any other claim is
  reported as a finding with `unproven` and `confidence` `low`. A walk is asked
  once about the claims it left open, and `findings.json` lists the ones it
  dropped under `claims_dropped`
  ([lyrik.md](docs/lyrik.md#a-claim-is-registered-before-the-work)).
- Lyrik: findings at one line are merged only when they name the same kind of
  defect, and a merged finding keeps each member's location, text and evidence
  in `merged_from`. A lifetime review site whose defect is filed in another
  function has its own finding, and the two name each other in `related`
  ([lyrik.md](docs/lyrik.md#carried-outside-the-schema)).
- Lyrik: a walk files each defect it names itself, instead of leaving it to
  another walk.
- Lyrik: a finding of a site's own kind that the lifetime review stages on its
  line decides the site's state in place of a clearance, and the review is asked
  about the two.
- Lyrik: the lifetime review lists a whole-struct assignment into a field as a
  shared copy when the struct has a pointer member.
- Lyrik: the lifetime review stops sending unanswered sites again after three
  turns in a row that decide none.

## [3.6.11] - 2026-12-29

### Operator notes

- **For wirken-siem:** new kind `turn_interrupted` (`agent_id`, `message_seq`).
  `sender_id` and the actor of a WebChat message are `webchat:<name>` for a
  named login; `webchat-user` stays for the others. `sensitivity_basis` on an
  answered `--egress-ask` row is the actor as other rows write it,
  `operator:<key id>` or `webchat:<name>`; rows from 3.6.5 to 3.6.10 have a
  second `operator:` in front.

### Added

- [run-a-coding-agent.md](docs/run-a-coding-agent.md): running Pi through the
  proxy listener and under `wirken proxy run`.
- `wirken backup <file>` writes a consistent copy of each database and the
  configuration files to one zip archive. The device key and private key files
  are not in it ([cli.md](docs/cli.md#wirken-backup)).
- `wirken webchat open --name <who>` names a login. Its messages and decisions
  are recorded as `webchat:<who>`. With `--read-only` the login is refused on
  every route that changes anything. It can run the chain verifier.
- [cli.md](docs/cli.md#from-another-machine-over-ssh) covers WebChat over an SSH
  port forward.
- Each cron firing writes `cron.started` and `cron.finished`. A firing the last
  run did not finish is a `cron.interrupted` row at the next start and is not
  run again.
- `wirken run` finds turns its last run left without a reply. Each gets a
  `turn_interrupted` row, and its channel is told that the previous turn did
  not finish. Nothing is run again.

### Changed

- WebChat's chain verifier opens the audit log over a connection that cannot
  write.
- `wirken lyrik run` refuses a `--run` value whose staging directory holds files
  of an earlier run.
- A cron firing whose job cannot be marked as run is logged and skipped, with a
  `cron.skipped` row.
- A WebChat turn that ends in an error writes a `message.outbound` row with the
  error.

### Security

- zbus 6.9.0 closes RUSTSEC-2026-0724, where a message with an unknown header
  field cut a program off from D-Bus. It is built only with the optional
  `keychain-linux` feature, which no release binary has.

### Deferred

- Dependabot alerts #29 and #30, against rsa 0.9.10 (GHSA-c38w-74pg-36hr), stay
  open. The flaw is in RSA private-key operations; only public-key verification
  is reachable here, as `deny.toml` records. The fix is rsa 0.10.0, which no
  release of sev or tinfoil takes.
- Dependabot alerts #32 to #35 stay open. They are in
  `.github/semgrep-requirements.txt`, the Semgrep 1.95.0 environment CI runs
  the Lyrik rule tests in; nothing in it ships.
  - #32, setuptools 79.0.1 (GHSA-h35f-9h28-mq5c): needs a source distribution
    built on macOS. CI builds none and runs this on Linux.
  - #34, setuptools 79.0.1 (GHSA-xmj3-9gf7-h52w): needs a crafted wheel
    installed through setuptools on Windows. CI installs hash-pinned packages
    with pip on Linux.
  - #33 and #35, opentelemetry-api 1.25.0 (GHSA-xcq7-p3pf-p88h,
    GHSA-mf5v-w3w3-f6cg): need an outside `tracestate` or `traceparent` value to
    be parsed. Semgrep parses one only with `--trace`, which neither CI nor
    Lyrik passes.
- The Semgrep upgrade. Lyrik stays on 1.95.0 because 1.190.0 requires
  `mcp==1.29.0`, which has open advisories including GHSA-qx49-fqc8-xw99. To
  be revisited when Semgrep moves off that version.
- Dependabot PR #339 (`slack-morphism` 2.34.0 to 2.35.0) is held inside
  `crates/adapter-slack`.

## [3.6.10] - 2026-12-27

### Operator notes

- **Action needed:** a Linux kernel without Landlock ABI 3 can no longer run
  channel adapters. They ran unconfined there before. Move the gateway to
  Linux 6.2 or later with Landlock enabled. On other systems adapters start unconfined
  and write an `adapter_unconfined` row.
- **Action needed:** on Linux, channel adapters and the MCP proxy can no longer
  reach a service on the host or a private network that is not configured. An
  adapter reaches public addresses, the DNS servers in `/etc/resolv.conf`,
  and, for iMessage, Matrix and Signal, its configured server. The MCP proxy
  reaches public addresses, those DNS servers, and the HTTP servers in
  `mcp.json`. List a local MCP server there.
- **Action needed:** a credential can no longer be bound to both a model
  provider and an MCP server or channel adapter. One already bound to both is
  not handed to the MCP proxy or the adapter. Store a separate credential for
  it.
- A session whose hash chain is broken no longer wakes. Nor does one that has
  lost its newest signed head. The error names the row and
  `wirken sessions verify` ([audit-cli.md](docs/audit-cli.md)).
- `wirken sessions close` and a grant revoke in WebChat fail with an error when
  they cannot read or end the session's grants. Run them again; a session
  marked closed whose grants were not ended says so.
- The gateway raises its soft limit on open files to the hard limit at start
  and prints both. The commands, adapters and MCP proxy it starts keep the
  limit it had before.
- The first process to open an existing audit log builds an index in it, once,
  and prints a line saying so. This reads the whole file: about 4 seconds for 4
  million rows (8.9 GB) on an NVMe disk, longer on a slower one. Another
  `wirken` process that opens the log meanwhile waits for it, for up to an
  hour. No row or hash changes.
- Containers that run `exec` have a limit of one CPU.
- Lyrik's Semgrep prescreen gives the same findings from any directory. It scans
  `vendor/`, does not read a `.semgrepignore` in the target, and its SQL rule
  matches more cases, so a run can start from more seeds than before.
- **For wirken-siem:** new kinds `adapter_unconfined` (`adapter_id`, `channel`,
  `platform`, `reason`) and `proxy_tool_repeated`; optional `allowed_by` on
  `tool_result`; optional `call_id` and `grant_id` on the rows listed in
  [audit-cli.md](docs/audit-cli.md#what-let-a-call-run).

### Added

- `wirken sessions calls <ID>...` shows what an agent was told, each call it
  proposed, whether it ran or was refused, and what it said. Several sessions
  are shown together, message by message.
- `wirken ask --allow <KEY>` lets one ask use a shell inspection verb without a
  prompt, for a run with nobody at the terminal.
- [Model Internals with Wirken](docs/model-internals.md), a guide to giving a
  stock model and a changed one the same tasks and comparing what each did.

### Security

- A sub-agent no longer starts wider than its parent allows after a failed
  read. When the row that binds it could not be read during a wake, it could
  start with every tool, no tier cap and depth 0. That wake now fails, as does
  one that cannot read the active phase, the session's approvals or the
  provider host list.
- The hash chain is checked when a session wakes. It was not checked there
  before.
- Rows cut from the end of a session alone can no longer drop a limit on its
  agent. A signed head is written over each row that sets one, in the same
  transaction, and checked on wake. What a cut can still do is under Known
  limits.
- A limit that cannot be written is not treated as set. A phase whose row fails
  ends the turn, a read label counts once its row is written, and
  `wirken agents stop` run again ends session grants left over from a failed
  stop.
- Configured model-provider hosts are refused to `exec` in a sandbox and to
  contained MCP servers, even where the allowlist names them or is `*`.
- A host reached through an injected credential is matched with a trailing dot
  or in another letter case, so neither spelling goes round the injected route.
- A credential bound to a model provider is not handed to the MCP proxy or to
  a channel adapter, even when it is also bound to one.
- On Linux, adapters and the MCP proxy cannot connect to unconfigured services
  on the host, such as a local Ollama, and an adapter that cannot be confined
  is not started.
- Tool names and error details a model supplies are cleaned before an approval
  card, a terminal table or a tool result shows them. A name or action key too
  long to show whole is refused.
- A call to a tool that is not registered is refused without asking an operator.

### Fixed

- Several commands reported a failed read as nothing there. `sessions close`,
  a WebChat grant revoke, a sub-agent's binding and the chain line in
  `sessions verify` now say the read failed.
- The gateway panicked when it reached its open file limit while waking an
  agent. The wake now fails with an error that names the cause.
- An operator's approval covers the one call it was given for, with the
  arguments shown. After a chat grant is revoked, the next call with that verb
  is asked for.
- A streamed reply is complete only when the provider says so: a
  `finish_reason` or `[DONE]` on the OpenAI shape, `message_stop` on
  Anthropic's, `done: true` on Ollama's. A stream that closes without it is
  recorded with stop reason `incomplete`, and none of its tool calls run.
- A `tools/call` sent again in the same session at the proxy's MCP endpoint is
  answered with the first one's result and does not run again. The repeat is a
  `proxy_tool_repeated` row
  ([proxy-mcp.md](docs/proxy-mcp.md#what-is-recorded)).
- The result of an allowed call names the grant that allowed it, in
  `allowed_by`, and approval, denial, skill-refusal and hook rows carry the
  call's id ([audit-cli.md](docs/audit-cli.md#what-let-a-call-run)). The fields
  are optional; existing chains verify unchanged.
- Lyrik's Semgrep prescreen reads the same files wherever `wirken` is started.
  It uses its own ignore list, stated in [lyrik.md](docs/lyrik.md), which scans
  `vendor/` and leaves out `.lyrik/`. A `.semgrepignore` in the target is not
  read.
- `lyrik.rust.format-sql-taint` matches untrusted input in a SQL string built
  with `format!`, `format_args!`, `write!` or `writeln!`, as a positional,
  inline or named argument and in any letter case, and input run as the query
  through `sqlx::query` or `execute`. Its limits are in
  [lyrik.md](docs/lyrik.md).

### Known limits

- Someone who can write to `audit.db` can still cut rows from its end. Rows
  after a session's newest signed head can be cut unnoticed; none of them sets
  a limit on the agent. A session cut together with its records on the
  `gateway-heads` lane wakes without the limits that were cut.
  `wirken audit verify` reports that, unless the end of `gateway-heads` and
  the newest heads of every session were cut too. The copy of that lane sent to
  a SIEM, where forwarding is configured, shows such a cut. A log with no signing key has no heads, and a cut in
  it is not detected ([threat-model.md](docs/threat-model.md)).

### Deferred

- Dependabot alerts #29 and #30, against rsa 0.9.10 (GHSA-c38w-74pg-36hr), stay
  open. The flaw is in RSA private-key operations; only public-key verification
  is reachable here, as `deny.toml` records. The fix is rsa 0.10.0, which no
  release of sev or tinfoil takes.
- Dependabot alerts #32 to #35 stay open. They are in
  `.github/semgrep-requirements.txt`, the Semgrep 1.95.0 environment CI runs
  the Lyrik rule tests in; nothing in it ships.
  - #32, setuptools 79.0.1 (GHSA-h35f-9h28-mq5c): needs a source distribution
    built on macOS. CI builds none and runs this on Linux.
  - #34, setuptools 79.0.1 (GHSA-xmj3-9gf7-h52w): needs a crafted wheel
    installed through setuptools on Windows. CI installs hash-pinned packages
    with pip on Linux.
  - #33 and #35, opentelemetry-api 1.25.0 (GHSA-xcq7-p3pf-p88h,
    GHSA-mf5v-w3w3-f6cg): need an outside `tracestate` or `traceparent` value to
    be parsed. Semgrep parses one only with `--trace`, which neither CI nor
    Lyrik passes.
- The Semgrep upgrade. Lyrik stays on 1.95.0 because 1.190.0 requires
  `mcp==1.29.0`, which has open advisories including GHSA-qx49-fqc8-xw99. To
  be revisited when Semgrep moves off that version.
- Dependabot PR #339 (`slack-morphism` 2.34.0 to 2.35.0) is held inside
  `crates/adapter-slack`.

## [3.6.9] - 2026-12-25

### Added

- `wirken doctor --sandbox` runs boundary probes inside the configured sandbox
  mode (with egress `none`) and reports `PASS`, `FAIL`, or `SKIP` per probe:
  `kernel_differs_from_host` (`gvisor`, `kata`), `egress_refused_under_none`,
  `no_vault_or_provider_key_in_env`, and `provider_host_unreachable`; exits
  non-zero on any failure.
- Cumulative token budget ceiling (`ceiling_tokens`) and top-level turn
  wall-clock ceiling (`max_turn_runtime_secs`) in `budget.json`, with the same
  alert/block modes and fail-at-startup validation on malformed values (and
  `max_turn_runtime_secs: 0` refused). The turn wall-clock timer pauses while
  waiting on human approval so approval latency does not consume the budget.
- `wirken lyrik rejudge <run-dir>` decides a stored Lyrik run again from its
  records alone, with no model call and no command run: confirmations,
  executed evidence, variants, functionality, arms and verdicts, one JSON line
  per finding or record and stage ([lyrik.md](docs/lyrik.md#how-to-decide-a-stored-run-again)).
- `fix.run: false` in a Lyrik run config turns defender mode's fix step off,
  for a run that only detects.
- Additive CVSS v4.0 support in Lyrik (`cvss_v4` on findings in `findings.json`,
  validated by `wirken lyrik validate` and defined in
  `docs/lyrik-json-schema.json`, and exported in SARIF as
  `properties.lyrik.cvss_v4` plus `properties["security-severity"]` on valid
  scores). Walks emit vectors from their own evidence; the runner validates
  each vector and computes the CVSS-B base score and severity itself, recording
  missing or invalid vectors explicitly without guessing a score.
- Per-walk step-record checking in Lyrik: the runner checks each walk's
  `steps/step-NN.json` files (`complete`, `incomplete`, `invalid`, or
  `missing`), stamps `step_records` onto findings and `walk_summary`, writes a
  top-level `step_records_summary`, and records `lyrik.step.missing` alongside
  `lyrik.step.refused` and `lyrik.step.check_not_executed`.
- Per-walk session lanes (`lyrik-<run-id>/walk/<walk-name>`) and run
  verification metadata under `<data_dir>/lyrik/runs/` so concurrent walks do
  not interleave on a single lane and `wirken sessions verify lyrik-<run-id>`
  verifies the root lane and every walk lane offline against the run's target
  workspace and staged skills (and individual lanes can be verified directly).
- Runner-direct sandbox executions in Lyrik (`sandbox_probe`, `lyrik_cexec`,
  `cexec_cleanup`, `trace`, `trace_origin`, and `lifetime_preprocess`) now
  record paired `assistant_tool_calls` (`runner-*`) and `tool_result` rows on
  the run's signed session log.
- Anthropic plan child turns now write paired `llm_request` rows (`provider`,
  `model`, `step`, `messages_hash`, `tools_hash`, `request_bytes: null`)
  alongside their reported `llm_response` rows.

### Changed

- With `rustls` updated to `0.23.49`, `X25519MLKEM768` remains first in the
  proxy TLS listener and all non-adapter outbound clients (and now outranks
  classical groups even if a client lists them first), while server-side
  ranking among classical groups places `secp384r1` ahead of `X25519` and
  `secp256r1` (adapter processes still offer classical groups only).
- `scripts/gate.sh` and the CI `Deny` job now also run `cargo deny` against
  `fuzz/Cargo.toml` (sharing `deny.toml` for advisories, bans, and sources;
  licenses omitted because `libfuzzer-sys` carries `NCSA` and `wirken-fuzz` is
  unpublished). Stale crates in `fuzz/Cargo.lock` were refreshed to match.
- Signed MCP `paths` grants and agent workspace paths now refuse any path
  overlapping the data directory (`audit.db`, `permissions.db`, `budget.db`,
  `sessions`, and vault/key files) or `~/.ssh`, `~/.aws`, `~/.config/gcloud`,
  and `~/.gnupg`, both when set through the CLI and when loaded at runtime
  (including `wirken run` startup).
- Proxied requests refuse JSON bodies with duplicate keys at any depth
  (including Unicode-escaped duplicates) as HTTP 400 malformed while still
  forwarding the original bytes on accepted requests, and refuse URL-sourced
  media that the provider would fetch itself (Anthropic `image`/`document`
  `url` sources and OpenAI `image_url`/`file_url` `http`/`https` URLs across
  `system`, `messages`, and `tool_result` content; inline base64 and `data:`
  URLs remain allowed).
- Container sandbox modes (`exec_only`, `gvisor`, `kata`) now mask `.env`
  and `.env.*` in the workspace by default on every `exec`, unless overridden
  with `masked_file_names` in `sandbox.json` (for example `[]` to disable).
- Lyrik's lifetime review sends each site still without a verdict after its
  batch rounds alone, one a turn, and records an `undecided` answer as
  unreviewed with the walk's reason.
- `wirken lyrik run` now uses `LlmConfig::needs_api_key()` when resolving
  provider credentials, allowing keyless OpenAI-compatible endpoints
  (`ollama`, `custom`, `privatemode`, and loopback `openai`) to run without a
  dummy vault key while keeping hosted key-bearing providers fail-closed.
- `wirken sessions verify` on `lyrik-<run-id>` sessions now resolves the run's
  target workspace and staged skills from `<data_dir>/lyrik/runs/` instead of
  falling back to `provider.json` or default workspace/skills, reporting
  unverifiable runs (including legacy single-lane multi-walk runs) with their
  reason and exit `6`.
- Bumped `LYRIK_VERSION` from `1.0.1` to `1.1.0` for the additive run output
  fields, per-walk session lanes, verification metadata, and CVSS v4.0 export.
- In defender mode a brocard rule cannot remove a Lyrik finding in C source
  until the runner has tried to reproduce it by execution; a failed attempt
  lets the removal stand.
- Lyrik's lifetime review sends the sites still without a verdict again,
  eight a turn, in up to four rounds while each round answers some of them,
  in place of one resend in batches of six groups.
- Lyrik's lifetime review reads C templates the build fills in (`.c.in`,
  `.h.in`) as C source.
- Lyrik's lifetime review also lists value sites from the code's own shape:
  a call result tested for truth where the target treats the callee as
  returning a negative value on error, a length cast to a narrower type, a
  C-string function on a field kept with a length, and a switch mapping one
  set of codes to another with a default or a shared arm; each gets the same
  three states as a lifetime site.
- In defender mode a brocard rule no longer removes a Lyrik finding the runner
  reproduced by execution, or one two or more walks filed at the same site:
  the finding stays with the rule's objection under `brocard_objections`, the
  second marked `contested`, and the funnel counts it as `brocard_overruled`.
- Lyrik's fix step also runs each variant that reaches its attack in a copy
  per cited file with only that file poisoned, and `wirken lyrik rejudge`
  prints each result, so a rule about which of the finding's files a variant
  runs can be replayed; no rule reads them yet.
- Lyrik's lifetime review counts a call given a pool, an argument the
  target's declarations make a pointer to a pool or arena type, as a pool
  allocation whatever its name, so a store such as
  `apr_array_copy_hdr(l->pool, ...)` into a holder is a site.
- Lyrik confirms a finding for the fix step only on a reproduction the
  poisoned copy shows runs the target's code; one the check cannot decide
  confirms nothing, as a static check does, and `wirken lyrik rejudge` reads
  stored runs the same way, from the log where it can decide and from the
  run's recorded checks where it cannot.
- Lyrik's fix step runs every variant in the baseline and with the patch in,
  past the cap and whether or not it qualifies, so a stored run can be decided
  again under a later rule; the cap still decides which variants count
  ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- For a Lyrik memory-safety finding, a variant shows the defect only with a
  sanitizer report of a fitting kind that has a frame from the target's code;
  an exit code or the harness's own assertion decides nothing, and after the
  patch the variant is held when that report is gone and open when it is
  still there ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- An `exec` run in the sandbox records any sanitizer report it printed under
  `sandbox.sanitizer_report`, taken from the whole output before `output` is
  cut to 32 KB, so a late report is never lost; Lyrik's exec rows carry it
  ([sandbox-properties.md](docs/sandbox-properties.md)).
- A Lyrik reproduction confirms the finding at its file and line, the class
  deciding only between findings at one site, so a reproduction filed under
  another class name no longer misses its finding; the finding records the
  reproduction that confirmed it under `confirmed_by`
  ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- Lyrik removes a finding's test builds and poisoned copies once the fix
  step's runner is done with it, and the run's full reproduction builds once
  every reproduction and fix record is judged; commands, their output,
  sources, patches and verdicts stay ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- A Lyrik full build or test build starts only with `build_space_floor_gb` of
  disk free (default 20 GB); below it the step is recorded as not run with the
  reason, the run summary names it, and the run continues
  ([lyrik.md](docs/lyrik.md#how-to-fix-step-round-limits)).
- Lyrik writes `findings.json`, `observed.json` and the executed-reproduction
  list whole or not at all, so a write that fails for lack of space leaves the
  previous record, not a truncated one ([lyrik.md](docs/lyrik.md#staged-results-and-truncation)).
- A Lyrik walk reproduction that runs the same with the target's files
  poisoned is a static check: it no longer confirms a finding for the fix
  step or serves as the reproduction arm's proof. The runner's own executed
  reproduction, or another agreed one that runs the target, takes its place;
  with none the finding stays unconfirmed and is listed under
  `unconfirmed_findings` ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- A Lyrik fix whose patch was never confirmed in its patched copy is
  inconclusive with that reason, never rejected, and an arm that failed on a
  patched copy the runner could not finish preparing is inconclusive
  ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- A command Lyrik's fix-step runner composed that is refused before it runs
  is on the fix record under `runner_refused` with its reason, in the
  record's reasons, and counted in the run's fix summary
  ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- Lyrik's fix step copies the walk harnesses into a finding's copies with one
  command per walk, so no command it composes outgrows what an approval shows
  in full ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- Lyrik's origin rule counts a patch as addressing the origin when it changes
  a line of the function that holds the origin line, so an origin given as a
  function's declaration line is addressed by a change inside that function;
  where no function holds the line, the line itself must change
  ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- Lyrik's functionality arm runs the target's own tests where it has a full
  build (CMake or a Perl `Configure`): the tests that cover the patched
  files, or the whole suite, on a baseline build and a patched build,
  offline in the exec sandbox with a time bound. It passes when no test
  that passes on the baseline fails patched, fails when one does, and is
  `not_run` with the reason where there is no build or no tests
  ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- A Lyrik variant counts only if it qualifies on the baseline: its executed
  run there shows the defect. The `fix-attack` agent writes the first set
  before the patch exists, and that set is frozen and judges the first patch
  and the revision alike; bypass attempts written after it qualify the same
  way. At most `fix_variant_cap` qualified variants count per fix record
  (default 6), and each is checked against the poisoned copy once
  ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- A Lyrik variant counts only when its harness runs the target's code: the
  runner reruns each variant in a copy with the target's files poisoned, and
  one that runs the same there is recorded as a `static_check`, never held or
  open ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- A Lyrik fix that neither touches the origin it was given nor explains, in
  `origin.json` with cites that check, why the origin cannot change, is sent
  back once in the revision round and rejected under the origin rule if the
  revision does the same ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- When fewer variants have run than a Lyrik fix requires, the fix-attack agent
  is asked for more by other routes, up to twice more; a fix still short stays
  inconclusive and its variant arm says how often the agent was asked
  ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- A Lyrik harness prints `LYRIK_REACHED` when it arrives at its attack and a
  second fresh value, `LYRIK_ASSERTED`, immediately before its verdict; an
  `exec` row records `asserted` beside `reached`. A patched run the target
  ended between the two, with no sanitizer report or fatal signal, is held as
  `refused_by_target`, so a fix that refuses by throwing is credited
  ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- A Lyrik finding the runner reproduced under a sanitizer on the full build,
  with the replay agreeing, goes to the defender fix step; its harness, rebuilt
  from each copy by a `rerun.sh` beside it, is the reproduction arm's proof of
  concept ([lyrik.md](docs/lyrik.md#executed-reproductions-for-c-memory-safety-findings)).
- The Lyrik fix agent is given the root-cause analysis before it writes a
  patch: the origin, the walks' reasoning and the evidence behind it. It
  patches at the origin or says why the origin cannot change, citing the code;
  the root-cause arm still judges the result
  ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- When a variant still shows the defect with a Lyrik fix in, the fix agent is
  shown the variant, its route and what it printed, and writes one revised
  patch, which every arm judges again; the record keeps the first round's
  ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- A Lyrik fix record names each arm that did not run, with why, in `not_run`
  and in its label; with no test suite the functionality arm says that none
  ran ([lyrik.md](docs/lyrik.md#defender-fix-step)).

### Fixed

- `wirken sessions verify` skips mutable Lyrik staging reads so offline
  verification does not fail on staging files written during the run
  (`b4bff6d9`).
- Lyrik step-record checking accepts and normalizes a `steps/` prefix in
  `prior` (`54a10c63`).
- Stopping an agent or cancelling a turn ends it before its next model call
  (non-streaming, streaming, compaction summary, `plan_child`, and sub-agent
  turns), before writing another `llm_request` row or sending the request to
  the provider, while still recording `permission_denied` and `tool_result`
  for a pending approval denied by the stop. `wirken lyrik` also stops
  probing per-walk override models once the cost ceiling is reached.
- `wirken ask` and `wirken lyrik` exit promptly after an approval prompt
  times out on a terminal, instead of hanging in Tokio's runtime shutdown on
  an abandoned `tokio::io::stdin()` read. One dedicated reader thread reads
  for the life of the process and discards a line that arrives after its
  prompt closed. Before every prompt is printed, unread terminal input is
  flushed (`tcflush` `TCIFLUSH`, or `FlushConsoleInputBuffer` on Windows) and
  buffered bytes in `std`'s stdin are drained when the reader is idle. After
  a prompt times out in the process, the next prompt says so, shows its
  number, and approves only on `y <number>` (a bare `y` repeats the question;
  `n` or an empty line denies), returning to plain `y` once a prompt is
  answered.
- An agent reading a model's OpenAI-shape stream takes each tool call index
  the provider sends as one call, in the order it first appears, rather than
  making room for that many calls: a stream with a very large index no longer
  runs the gateway out of memory.
- `sessions export` of a proxied OpenAI stream takes each tool call index the
  provider sends as one call, in the order it first appears, rather than
  making room for that many calls: a stream with a very large index no longer
  runs the export out of memory.
- A Lyrik fix's revert check compares only the files the patched copy was made
  from: a path `export-ignore` keeps out of the revision's archive, such as
  openssl's `fuzz/corpora`, no longer fails the reproduction arm
  ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- A Lyrik reproduction whose command sets `LYRIK_REACHED` itself, or whose
  harness prints the variable's name, is recorded under that reason, not as a
  harness that never reached its assertion. `exec` refuses a command that sets
  the variable, and says why, so the walk can run it again
  ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- A Lyrik replay runs in a fresh, writable copy of the walk's `harness/`
  directory, found at the walk's own path, so a harness that builds beside
  itself builds in the copy; the staged original stays as evidence
  ([lyrik.md](docs/lyrik.md#the-exec-envelope)).
- A Lyrik memory-safety finding in a file a C build compiles or generates code
  from, such as openssl's perlasm, gets an executed reproduction on the full
  build, with the assembly kept, through the public API and with each input
  against a guard page; the build's own rules map the objects back to the
  cited file ([lyrik.md](docs/lyrik.md#executed-reproductions-for-c-memory-safety-findings)).
- Smaller Lyrik reproduction and sanitizer-matching refinements: drivers may
  include standard C headers and the build header that defines generated
  names; rerun harnesses build under their case directory and print their own
  reach value; agents are instructed to build and run harnesses in their own
  directory rather than `/tmp`; and sanitizer frames count as the target's
  when a binary-offset frame names an assembly symbol defined in a cited file
  or when a frame sits inside a harness's copy of a cited C file's function.

### Deferred

- Dependabot alerts #29 and #30, against rsa 0.9.10 (RUSTSEC-2023-0071),
  stay open. The fix is rsa 0.10.0, which no release of sev or tinfoil takes;
  only public-key verification is reachable here, as `deny.toml` records.
- Dependabot alerts #31 to #37, against protobuf 4.25.9, setuptools 79.0.1,
  opentelemetry-api 1.25.0 and wcmatch 8.5.2 (PR #335 closed), stay open.
  They are in `.github/semgrep-requirements.txt`, the Semgrep 1.95.0
  environment CI runs the pqc rule tests in; nothing in it ships. Staying on
  Semgrep 1.95.0 because newer releases pin `mcp==1.29.0`, which carries five
  open advisories including one high.
- Dependabot PR #339 (`slack-morphism` 2.34.0 to 2.35.0) is held inside
  `crates/adapter-slack`.
- rustls-platform-verifier stays at 0.6.2 until the Google Chat, iMessage,
  Matrix, Teams and WhatsApp adapters have each passed a live round-trip on
  0.7.1.

## [3.6.8] - 2026-12-15

### Operator notes

- A `wirken lyrik run` gives its agents `exec` only under sandbox `mode:
  gvisor` or `kata`. Under `exec-only` (Docker's default runtime, runc),
  `landlock` or `off`, a run's commands are refused and skipped, and no replay
  or fix arm runs; set `mode` in `sandbox.json` to `gvisor` or `kata` for a run
  that executes ([lyrik.md](docs/lyrik.md#the-exec-envelope),
  `walk_exec_is_refused_under_exec_only`).
- `wirken agents grant-exec-credential` refuses a credential the vault binds to
  a model provider, naming the slot and the provider. A grant of one already
  stored is refused at use: each request on its route is answered 403 and
  recorded as `exec_inject_refused` with reason `provider_credential`
  ([egress.md](docs/egress.md#credentials-for-exec)).

### Added

- Two bounds on an MCP tool call, in a new `mcp-proxy.json`: `call_wait_secs`
  (default 20), how long a call waits for a server another call holds, after
  which it is not made and an `mcp_call_refused` row is written; and
  `call_timeout_secs` (default 30), how long a call waits for each answer,
  after which it fails as a hung call does and the server takes the next call.
  A stdio server that stopped reading its input is stopped at the timeout
  ([mcp.md](docs/mcp.md#calls-at-a-server)). **For wirken-siem:** new kind
  `mcp_call_refused`, with `server_name`, `agent_id`, `tool`, `reason`
  (`server_busy`), `waited_ms`, and optional `call_id` and `session_id`.
- A row the MCP proxy writes on the `gateway-mcp` lane while a tool call is
  under way at a server, an injected or refused request on its credential
  route or a verdict on its egress, names that call: the agent sends the
  call's id and its lane with each call, and the proxy writes them on the
  row. Two lanes of one agent calling the same server are told apart. Rows
  written with no call under way, and start, restart and load rows, are as
  before ([mcp.md](docs/mcp.md#signing-mcp-entries)). The OTel exporter puts
  them on the call's `execute_tool` span as events
  ([siem-forwarder.md](docs/siem-forwarder.md)). **For wirken-siem:**
  `mcp_credential_injected`, `mcp_inject_refused` and
  `sandbox_egress_verdict` gain optional `call_id` and `session_id`.
- A per-walk Lyrik run reproduces each C finding of a memory-safety class
  itself: the walk stages input bytes and a call, and the runner builds them
  against a full ASan and UBSan build of the target where it builds offline
  (CMake, or a Perl `Configure`), the call held to the target's exported API,
  or against the cited function lifted from the source with its callees, each
  past a limit an aborting stub, the call held to the cited function. It runs
  the harness under the exec sandbox, then again in a fresh container. The
  finding is `observed` only when a sanitizer report of a kind that fits its
  class lands in the cited function; otherwise it is `reasoned`, with the
  reason. `findings.json` carries `executed_reproduction`
  ([lyrik.md](docs/lyrik.md#executed-reproductions-for-c-memory-safety-findings)).
- A Lyrik lifetime site whose clearance the runner's check disproved is run
  with the review's driver for it: a fitting sanitizer report on its path makes
  it a finding with executed evidence; without one it stays unreviewed, as
  `no_driver` where the review gave no driver after a second ask
  ([lyrik.md](docs/lyrik.md#the-run-config-configjson)).
- Lyrik's `pqc` class, with `"pqc": {"enabled": true}` in the run config:
  RSA, finite-field DH, DSA, ECDH, ECDSA, EdDSA, X25519, X448 and
  pairing-based cryptography, which Shor's algorithm breaks. The runner sets
  a `pqc` finding's tier from the facts it states: confidentiality uses
  first, long-lived signatures next, short-lived last, and inside each use
  the algorithms NSA advisory PP-26-4956 lists to inventory (DSA, EdDSA,
  curves other than P-384 or P-521, RSA and DH under 3072 bits, deprecated
  DH groups, pairings) above the rest. The ranking reason and the quantum
  exposure are recorded apart. With `scanner.semgrep.enabled` a second
  ruleset seeds the walks; CI runs its tests under the pinned Semgrep. A
  defender-mode migration is a candidate fix only when data written before
  the patch still decrypts or verifies after it, and is rejected when the
  patched reader accepts an unknown algorithm identifier. Every agent of such
  a run refuses `read_file` of key, certificate, keystore and secret files,
  recorded as `skill_permission_denied` on `filesystem.read`, and every
  command it runs through `exec` sees each such file as an empty read-only
  file and sees no `.git`; the runner makes the fix step's copies on the
  host from the object store, with those files left out, and checks a
  revert against a manifest of the revision. Rules, migration
  guidance and scanner patterns adapted from the MIT-licensed quantum-safe
  skill (Copyright (c) 2026 dr_cintas)
  ([lyrik.md](docs/lyrik.md#the-pqc-class), `lyrik_pqc_semgrep_rules.rs`).
- A per-walk Lyrik run whose scoped files include C source gets a
  `lifetime-review` walk the runner writes: each callback, release,
  long-lived insert, and store of a pointer or shallow copy into a holder from
  storage it does not own (found by effect, with declarations read from the
  file and the headers it includes; a copy of a container asks about the
  elements it shares), with its code and the CWE, CERT C and
  allocator expectation for it. A site the walk clears by a guard is
  cleared only when the runner can place the guard from its cited lines: set
  before the site, and tested on the path to the release or use by an `if`
  that stops it. At a
  callback the paths come from the runner, from a call graph of the target's C
  files: one from each entry point to each release of what the site still
  holds, every one of which the guard must stop. Every other clearance cites
  evidence from the site's function that the runner checks. Each site ends
  cleared, a finding of the walk's own, or unreviewed with the reason, listed
  under `unreviewed_sites` and never a finding. Evidence chains and the
  re-entry call graph follow the target's function-like macros, and the
  functions its token-pasting macros generate where the compiler's preprocessor
  can run in the exec sandbox on the target's own headers; a target header
  taken from the system include path stops it. Its findings go through the same
  gates; `findings.json` carries `lifetime_review`
  ([lyrik.md](docs/lyrik.md#the-run-config-configjson), `lyrik_lifetime_review.rs`).
- A Lyrik run scoped to files (`scope.include` entries that name files) tracks
  which lines of them each walk's `read_file` calls showed. A walk that ends with
  scoped lines unread is sent them and reads on within `walk_tool_rounds`;
  `findings.json` carries `scope_coverage` per file
  ([lyrik.md](docs/lyrik.md#the-run-config-configjson), `lyrik_scope_coverage.rs`).
- The proxy listener serves `POST /v1/completions`, the OpenAI completions
  shape a base model with no chat template is served in, streamed or not,
  with the same token checks, ceilings, vault key, rows and archive as chat.
  A token's completions are one session, `proxy-<token id>-completions`,
  unless the client names one
  ([inference-proxy.md](docs/inference-proxy.md#sessions)).
- `sessions export --format atif` writes a proxied completion as a `user`
  step for its prompt and an `agent` step for its first choice, both marked
  `openai_completions`; `sessions search` reads a streamed completion's text
  ([proxy-archive.md](docs/proxy-archive.md)).

### Changed

- A Lyrik run that asked for the Semgrep prescreen and could not run it says
  so in its output and in `findings.json` (`scanner_unavailable`, with the
  reason and why), where before only the per-run log did. A `semgrep` that
  starts and fails, as the pinned 1.95.0 does under Python 3.14, is recorded
  as `invocation_failed` with its last line, not as a version mismatch
  ([lyrik.md](docs/lyrik.md)).
- The MCP proxy no longer makes one tool call at a time across the gateway.
  Each server of each agent takes one call at a time, and calls to other
  servers, the same agent's or another's, run beside it, so a slow or hung
  call holds up only its own server. Stopping an agent or a server waits for
  the call under way at it without holding up the rest
  ([mcp.md](docs/mcp.md#calls-at-a-server)).
- A staged Lyrik finding whose strings hold raw control characters is rewritten
  with them escaped after each walk turn, and one that still cannot be parsed
  is dropped on its own and listed under `unparseable_findings`; the rest of
  the run is kept (`an_unparseable_staged_finding_is_dropped_alone_and_listed`).
- A defender-mode fix is rejected on its patch text, a basis recorded apart
  from the arms, when it deletes a test, removes assertions, adds a skip
  marker, turns off TLS or SSH verification or touches a key or secret file;
  another change to an existing test line leaves it inconclusive
  ([lyrik.md](docs/lyrik.md#defender-fix-step)).
- A Semgrep seed's rule id is the id its ruleset declares, without the run
  directory Semgrep put before it, and a rule matching a line twice gives one
  seed.
- The Lyrik sign-off's `envelope` line names the runtime its commands run
  under, as an approval card does (`runtime: gVisor (runsc)`), and why it cannot
  run there when it is not registered (`the_envelope_line_names_the_runtime`).
- `read_file` takes `offset` (the line to start at, from 1) and `limit` (the
  most lines), as integers or strings of digits. A file over 45,000 bytes comes
  back in pages under that size, each naming the lines shown, the file's line
  count and size, and the next page's offset, where a whole-file read was cut
  at 64,000 bytes. New sessions record `tools_hash_version` `v3`;
  `wirken sessions verify` checks earlier rows against the path-only
  `read_file` ([audit-cli.md](docs/audit-cli.md#what-a-tools_hash-attests),
  `tool_read_pages_a_large_file`,
  `a_v2_row_verifies_against_the_path_only_read_file`).
- The internal network a sandboxed `exec` or a contained MCP server joins is
  created with no IPv4 address on the host's side, so the sandbox has no host
  address to dial, and is checked for one once created. A daemon that gives
  the host an address anyway has the network removed and the sandbox refused
  ([egress.md](docs/egress.md#topology)).

### Deferred

- Dependabot alerts #29 and #30, against rsa 0.9.10 (RUSTSEC-2023-0071),
  stay open. The fix is rsa 0.10.0, which no release of sev or tinfoil takes;
  only public-key verification is reachable here, as `deny.toml` records.
- Dependabot alerts #31 to #36, against protobuf 4.25.9, setuptools 79.0.1,
  opentelemetry-api 1.25.0 and wcmatch 8.5.2, and their bump #335, stay open.
  They are in `.github/semgrep-requirements.txt`, the Semgrep 1.95.0
  environment CI runs the pqc rule tests in; nothing in it ships. Semgrep
  1.95.0 does not start with the patched set, since setuptools 84 drops the
  `pkg_resources` its OpenTelemetry instrumentation imports. The fix is a
  Semgrep pin that takes the patched versions.
- rustls-platform-verifier stays at 0.6.2 until the Google Chat, iMessage,
  Matrix, Teams and WhatsApp adapters have each passed a live round-trip on
  0.7.1.

## [3.6.7] - 2026-12-12

### Operator notes

- Files `exec` writes in a container are owned by the operator's uid and gid
  on a host where that uid is not 1000
  ([sandbox-properties.md](docs/sandbox-properties.md)).
- Skill frontmatter no longer takes a quoted scalar for a boolean field:
  `disable-model-invocation: "true"` refuses the skill, where it loaded as
  `true`. Write `true` or `false` unquoted, and re-sign a signed skill
  (`a_quoted_boolean_does_not_load_as_a_bool`).
- A provider's price list holds only at its own API. Privatemode, saved as
  `openai` with its proxy's URL, runs again under a budget with a USD
  ceiling: since 3.6.6 a block budget refused its calls. Its calls pass
  through the USD ceiling uncounted; bound it with `ceiling_model_seconds`
  ([cost-monitoring.md](docs/cost-monitoring.md#fail-closed-and-the-uncosted-provider-gap)).
- Each agent gains `identity-mldsa65.key` and `identity-mldsa65.pub` beside
  its `identity.key` at the next gateway start, with nothing to configure;
  include them where `identity.key` is backed up. A build up to 3.6.6 reports
  the attestations written from then on as broken
  ([audit-cli.md](docs/audit-cli.md#wirken-audit-verify-attestations)).
- The first handshake message of an outbound connection grows from about
  0.25 KB to about 1.5 KB, on every connection but a channel adapter's. A
  network device between Wirken and the peer that drops a handshake of that
  size shows as a connection timeout to that peer.

### Added

- Session attestations carry an ML-DSA-65 signature beside the Ed25519 one,
  over one message that names both public keys, and verification requires
  both. Attestations already on disk verify as before. `wirken audit
  verify-attestations` and `wirken doctor` count the two kinds apart, and
  `--require-pq` fails on an attestation that carries Ed25519 alone. The new
  key file is covered by leak detection and left out of what an adapter or a
  server run with the sandbox off can read, as `identity.key` is
  (`v2_round_trip_carries_both_signatures`, `v2_stripped_to_v1_is_broken`,
  `v1_log_written_by_3_6_6_verifies_unchanged`,
  `v1_after_v2_in_one_session_is_broken`,
  `an_ed25519_only_identity_gains_the_mldsa_pair`,
  `require_pq_fails_on_an_ed25519_only_attestation`).
- Wirken offers the hybrid post-quantum key exchange group X25519MLKEM768
  first, then X25519, secp256r1 and secp384r1, negotiated when the peer
  supports it; a peer without the hybrid connects on a classical group. The
  list has no setting. It is offered to inference providers, Tinfoil
  included, and on plan sign-in, model listing, archive upload, SIEM
  forwarding, MCP servers over HTTP, the `http_request` tool, the proxy's
  identity provider fetches, organization config, the skill registry and
  Zirkel's feeds, and the proxy listener takes it from a client that offers
  it. Channel adapters offer classical groups only, as do Discord's gateway
  websocket, on rustls 0.22, and Telegram, on native-tls
  ([architecture.md](docs/architecture.md#6-llm-integration);
  `a_chat_call_negotiates_the_hybrid_with_a_peer_that_has_it`,
  `a_peer_with_x25519_only_is_reached_without_a_retry`,
  `the_listener_negotiates_the_hybrid_with_a_client_that_offers_it`,
  `the_process_default_offers_the_hybrid_first`,
  `an_adapter_process_offers_classical_only`).

### Changed

- A call is refused or recorded as uncounted under a USD ceiling only when
  its provider has a price list and its base URL is that provider's own API.
  The same provider name at another endpoint, Privatemode's proxy or any
  OpenAI-shaped server saved as `openai`, has no price list. Lyrik's
  `run_ceiling_usd` check follows the same rule
  (`a_price_list_holds_only_at_the_providers_own_api`,
  `a_priced_provider_runs_counted_or_not_at_all_under_a_usd_ceiling`,
  `a_key_run_is_refused_when_its_cost_ceiling_could_not_count_it`).

### Fixed

- A channel adapter or the MCP proxy starts when a file its confinement
  rules list is removed before the rules are applied, as a journal in the
  data directory is. The start failed with `landlock <path>: failed to open`
  (`a_path_removed_while_the_ruleset_is_built_is_left_out`).
- `wirken status` reports a commit more than five minutes ahead of this
  host's clock as in the future. One less than a day ahead read as less than
  a day old (`a_commit_ahead_of_the_clock_is_in_the_future_past_the_tolerance`).
  Found by @Manoj7ar in #332.
- `exec` in a container writes the workspace where the operator's uid is not
  1000. The command runs as the operator's uid and gid in place of a fixed
  `1000:1000`, and as `1000:1000` for an operator who is root, so it is never
  root in the container. What it can write is unchanged: the workspace and
  `/tmp` ([sandbox-properties.md](docs/sandbox-properties.md);
  `exec_writes_a_workspace_owned_by_a_uid_other_than_1000`,
  `the_sandbox_user_is_the_operator_and_never_root`).

### Security

- serde_json 1.0.157 in the lockfile, in place of 1.0.154, which
  RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659 name: a
  `RawValue` read from a map without validation, a stack overflow on nested
  input, and an error message that is not UTF-8 for a map with a boolean key.

### Dependencies

- serde, serde_core and serde_derive 1.0.230 in the lockfile, in place of the
  yanked 1.0.229.
- bollard 0.22.0, from #327. `inspect_image` takes an options argument, passed
  empty at its seven call sites. Its soak is the tests that start containers
  in wirken-agent, wirken-mcp-proxy and wirken-cli, which the `Sandbox under
  runsc` job runs with their images present.
- serde-saphyr 3.0.0, from #328, with the change to quoted booleans in the
  operator notes. The frontmatter tests in `crates/agent/src/yaml.rs` are its
  soak.
- windows-sys 0.101.0 in wirken-ipc and console 0.16.8, from #327. The
  named-pipe test in the `Windows Smoke` workflow is its soak.
- rustls 0.23.48, from #327. It reorders the ring provider's key exchange
  groups; a channel adapter's list is fixed in the source and offers X25519
  first as before (`an_adapter_process_offers_classical_only`).
- sha2 0.11.3, capnp 0.28.6, capnpc 0.28.3, dialoguer 0.12.1, hyper 1.13.1,
  jiff 1.1.1 and unicode-segmentation 1.14.0 in the lockfile, from #327,
  #328, #333 and #334.
- GitHub Actions: `softprops/action-gh-release` v3.0.5 in the release
  workflow, from #326.

### Deferred

- Dependabot alerts #29 and #30, against rsa 0.9.10 (RUSTSEC-2023-0071),
  stay open. The fix is rsa 0.10.0, which no release of sev or tinfoil takes;
  only public-key verification is reachable here, as `deny.toml` records.
- rustls-platform-verifier 0.7.1, from #328, is held until the Google Chat,
  iMessage, Matrix, Teams and WhatsApp adapters have each passed a live
  round-trip on it.

## [3.6.6] - 2026-12-02

### Operator notes

- Approvals on a Slack session now post a card in Slack. Its buttons reach
  the adapter only with **Interactivity** turned on in the Slack app
  (**Interactivity & Shortcuts**, no Request URL under Socket Mode); without
  it, answer from `wirken permissions pending` as before
  ([channels.md](docs/channels.md#slack)).
- Hetzner refuses a token made for its inference experiment. A `hetzner`
  configuration needs an Inference Token from Hetzner Console:
  `wirken credentials rotate hetzner-api-key`. Its base URL moves to
  `https://inference.hetzner.com/v1` by itself.
- A model call to a provider with a price list (`openai`, `anthropic`,
  `gemini`, `bedrock`, `hetzner`) whose model has no price entry, or has one
  in a currency with no USD rate set, used to run uncounted under a budget
  with a USD ceiling. A block budget now refuses it. An alert budget lets it
  run and writes a `budget_exceeded` row with action `alerted` and
  `uncounted`, saying why, once a session. A Lyrik run on a key with
  `run_ceiling_usd` set is refused on the same terms. An agent on Hetzner
  under a USD ceiling is counted once `usd_per_unit.EUR` is set in
  `budget.json`
  ([cost-monitoring.md](docs/cost-monitoring.md#prices-in-another-currency)).

### Added

- Approvals on a Slack session post a Block Kit card with Approve and Deny
  buttons in the chat `wirken approvers set-chat slack` names or, with none
  set, the conversation the request came from; only a member added with
  `wirken approvers add slack` decides. The card names the tool, the action
  key, the arguments, and for an `exec` where it runs and any credential it
  carries; posted in another conversation than the request's, it leaves out
  the requester's message and the model's text. `wirken permissions pending`
  answers the same request and the first answer wins; either way the card's
  buttons give way to a line saying who decided, or that the request is no
  longer open
  (`a_slack_approval_records_the_presser_and_the_channel`,
  `with_no_slack_approval_chat_the_card_goes_to_the_requesting_conversation`,
  `a_slack_press_by_a_non_approver_is_refused`,
  `a_cli_answer_closes_the_slack_card_and_is_recorded_as_the_cli`,
  `the_card_is_the_body_and_two_buttons`,
  `a_long_card_is_split_into_sections_slack_takes`,
  `only_an_accepted_or_closed_answer_closes_a_card`).
- Hetzner calls are priced at Hetzner's published EUR prices, excluding VAT,
  for GLM 5.3, GLM 5.3 Flash and Kolibri 1, under each name the API takes
  (`hetzner_models_are_priced_in_eur`). A price table row can be in a currency
  other than USD (`a_row_keeps_to_the_keys_of_its_currency`). Its cost is
  recorded as `billed` on `llm_response` and `proxy_response`, in micros of
  that currency, and converted to USD for the cost fields, budgets and proxy
  token ceilings at the rate `usd_per_unit` in `budget.json` sets, which
  `billed` records; with no rate it has no USD cost
  (`a_row_in_another_currency_is_billed_in_it_and_converted_at_the_rate`,
  `usd_rates_are_read_in_micros_and_bad_ones_refused`,
  `a_key_run_is_refused_when_its_cost_ceiling_could_not_count_it`). A
  `budget_exceeded` row for a call a USD ceiling could not count carries
  `uncounted`: `reason` (`no_price` or `no_usd_rate`), `provider`, `model`
  and `currency`
  (`a_priced_provider_runs_counted_or_not_at_all_under_a_usd_ceiling`).
- Lyrik's default `base_url` for `hetzner` is
  `https://inference.hetzner.com/v1` (`provider_default_hetzner`).

### Changed

- The MCP proxy asks the container runtime what it is only when an `mcp.json`
  entry runs a server in a container. With none, a confined proxy, which is
  not admitted to the runtime's socket, starts without the warning `could not
  ask the container runtime what it is`
  (`the_runtime_is_asked_only_for_a_container_server`).
- A decision made from `wirken permissions pending`, `wirken agents stop` or
  WebChat on a request a channel card was also put to is recorded with
  `approved_via` / `denied_via` `cli` or `sse`, the surface that made it; it
  was recorded as the channel
  (`a_cli_answer_to_a_slack_request_is_recorded_as_the_cli`).
- No request goes out without a key to a provider that authenticates by one
  (`no_request_goes_out_without_the_key_its_provider_needs`,
  `the_providers_that_authenticate_by_a_key_need_one`). An agent on such a
  provider saved with no key attached is refused by `wirken ask`, and stops
  `wirken run` at start, with the reason the `provider.json` path gives, "No
  API key available", and the command that attaches one
  (`an_agent_saved_without_the_key_its_provider_needs_is_refused`). It used to
  send its requests with no key.
- The `hetzner` provider is the Hetzner Inference API. `wirken setup` and
  `wirken agents add` write `https://inference.hetzner.com/v1`, where they
  wrote the experiment's `https://inference.hetzner.com/api/v1`, and setup
  points at an Inference Token in Hetzner Console
  (`every_flag_provider_has_an_endpoint_or_needs_one`,
  `hetzner_streams_with_bearer_to_v1_url`). `/api/v1` answers 404: a
  `hetzner` agent, `provider.json` or channel override on it is moved to
  `/v1` when the agent store opens and before `provider.json` is read
  (`hetzner_on_the_experiment_base_moves_to_v1_and_custom_stays`). An agent
  on `custom` pointed there is not touched.

### Dependencies

- pin-project-lite 0.2.19 in the lockfile, in place of the yanked 0.2.17.
- slack-morphism 2.34.0, from #325; jiff 0.2.46 leaves the lockfile with it.
  The Slack adapter needed no change for it. The live test on a build with it:
  direct messages in and replies out, confirmed delivered; an approval card
  pressed in Slack, recorded with the presser's member id; and a CLI answer to
  a request the card was waiting on.

### Deferred

- Dependabot alerts #26, #27 and #28, all against rustls 0.22.4 under
  serenity 0.12.5 in the Discord adapter, stay open as in 3.6.5. The fix for
  all three is serenity on rustls 0.23, held until the migrated adapter passes
  a live Discord round-trip.

## [3.6.5] - 2026-12-02

### Operator notes

- An MCP server with a bare `"sandbox": "off"` now runs, on Linux, with no
  network and with only its own scratch directory writable,
  `<data dir>/mcp-scratch/<agent>/<server>`; elsewhere it does not start. An
  existing entry that relied on either stops working: a server that calls a
  remote API fails its connections, and one that reads or writes the
  operator's files is refused them. Grant the files it needs in its entry,
  read-only or `writable`, and sign the entry again:
  `"sandbox": {"off": true, "paths": [{"path": "/home/me/projects",
  "writable": true}]}`. A server that needs the network moves to a
  container with `egress.hosts` naming the hosts it calls. See
  [mcp.md](docs/mcp.md#when-a-server-is-not-started).

### Added

- Every signed chain head is recorded on the `gateway-heads` lane, in the
  transaction that writes the head, and `wirken audit verify` holds each
  session to the newest head recorded for it: rows cut from the end of a
  session, its heads among them, are a break
  (`a_lane_cut_at_its_end_with_its_heads_is_a_break`). A redaction and a rewind
  write their head in the transaction that changes the rows, so a lane still
  holds its newest recorded head
  (`a_redaction_and_a_rewind_leave_the_recorded_heads_whole`). The
  `lane_head_recorded` rows are forwarded to a typed SIEM by default.
- `write_file` and `exec` keep the content they replace in the agent's
  workspace, each file encrypted under a key of its own in
  `workspace-history/`, wrapped under the vault entry `workspace-history-key`,
  and record each change as a `workspace_changed` row with the hash before and
  after (`write_file_and_exec_keep_what_they_replace_and_name_it_on_the_chain`).
  A `write_file` whose prior content cannot be kept does not write. An `exec`
  is walked before and after, leaving out `.git`, `node_modules`, `target`,
  `.venv` and `__pycache__`; a walk over 20,000 files or 512 MiB read is a
  `workspace_unobserved` row, and a file over 64 MiB is named as unobserved.
  Redacting a `workspace_changed` row with `wirken proxy archive redact
  --session` destroys the content it names
  (`redacting_a_change_row_destroys_the_content_it_names`).
- `wirken agents rollback <id> [--session <lane>] [--to <seq>] [--dry-run]
  [--force]` puts back what the agent's `write_file` and `exec` changed in its
  workspace. A file changed since the agent wrote it is left and named unless
  `--force`; a file is removed only when it is what a change made; a file no
  row names is never touched
  (`a_rollback_puts_back_what_was_replaced_and_leaves_conflicts`,
  `force_overwrites_and_destroyed_content_is_unavailable`). It runs at a
  terminal, refuses inside an `exec`, and records a `workspace_restored` row on
  the `gateway-operator` lane.
- `wirken proxy run --egress-ask` puts a host `--egress` does not name to the
  operator as a pending approval through the running gateway, and the answer
  holds for that host for the rest of the run
  (`an_unnamed_host_is_asked_about_once_and_the_answer_holds`,
  `a_run_egress_question_is_a_pending_approval_the_operator_answers`). An
  unanswered question is a refusal; `proxy_run_started` records `egress_ask`.
- `wirken proxy run` records the SHA-256 of the workspace's instruction files
  (`--instruction`, `AGENTS.md` by default) on `proxy_run_started`. With
  `--require-signed-instructions` each must verify against the skill registry
  root, and is mounted read-only as verified
  (`instruction_files_are_hashed_and_signed_ones_are_mounted_read_only`).
  `wirken skills sign-instruction` signs one, bound to its path, under a
  domain no skill signature verifies in
  (`an_instruction_file_verifies_only_as_signed`).
- `wirken proxy run --record` keeps what the client showed and was told, as
  asciicast v2 with every stored secret and the run token replaced, a secret
  split across reads included
  (`a_recording_keeps_the_terminal_without_its_secrets`). Pieces are encrypted
  per piece and named by `proxy_run_terminal_chunk` rows; `wirken sessions
  verify` checks them, `wirken proxy recording <lane>` reads one back, and
  `wirken proxy archive redact --session` destroys them
  (`redacting_a_recorded_run_destroys_its_pieces`).
- Each agent session opens with an `observation_sources` row naming the
  recorders watching it, live or not and why: rollback, the exec sandbox,
  syscalls the exec seccomp profile refuses (not recorded), Landlock, exec
  credentials, the sidecar's unasked refusals and terminal capture. It is
  written again when the set changes
  (`a_lane_opens_with_the_recorders_watching_it`). A `wirken proxy run` lane
  opens with its own, the recording archive among them. `wirken sessions
  verify` prints them.
- An MCP `inject` block's path rules can list `methods`, and the block can send
  the value as HTTP Basic credentials (`basic`) or a query parameter (`query`)
  and limit its requests (`rate`). Each is inside the signed entry hash, and a
  block without them hashes as before
  (`the_route_rules_are_under_the_signature_and_absent_ones_add_nothing`,
  `a_rule_that_lists_methods_forwards_only_those`,
  `basic_and_query_put_the_credential_where_they_say`,
  `a_route_rate_refuses_past_its_burst`). Refusals are `method_not_allowed`
  and `rate_limited`.
- The requests an egress sidecar turns away before asking its broker are
  counted by reason into one `sandbox_egress_unasked` row when the broker goes
  away (`unasked_refusals_are_counted_and_recorded_once_at_teardown`).
- `wirken sessions redact <session> --reason <why>` redacts an agent's
  session: what was said, what tools took and gave, and the paths of its
  workspace changes, destroying the kept content and recorded pieces those
  rows name (`redacting_an_agent_session_rewrites_what_was_said`). It runs at a
  terminal and refuses inside an `exec`.
- `generate_image` keeps the image it replaces and names it on the chain
  (`generate_image_keeps_what_it_replaces`). `wirken proxy run --workspace`
  walks the workspace at start and end and records what the run changed, with
  what it replaced kept (`a_runs_workspace_changes_are_one_row_against_its_start`).
- With an archive configured, a recorded `proxy run` writes each piece to the
  bucket under a key of its own when it ends, named by a
  `proxy_run_recording_archived` row; verify and redaction cover them
  (`a_recordings_pieces_go_to_the_archive`).
- `wirken agents set <id> --http-rate <per minute>[/<burst>]` holds an
  agent's `http_request` to a rate per host
  (`http_request_is_held_to_its_rate_per_host`).
- An MCP `inject` block with `sigv4` signs each request with AWS SigV4 from the
  vault's key pair in place of anything the server sent
  (`a_signing_route_signs_with_the_vault_key_and_strips_the_servers`).
- `wirken agents grant-exec-credential <id> <credential> --route <file>` grants
  a vault credential to an agent's `exec`. The command holds a placeholder and
  a loopback base URL; the gateway sets the value on each request to the
  route's host and records it as `exec_credential_injected`
  (`a_grant_gives_an_exec_a_placeholder_and_a_base_url`,
  `a_mux_sends_each_name_to_its_route`); a request for a credential not
  granted is refused as `unknown_route`. The approval card names the
  credential, and a granted agent's `exec` never runs on the host
  (`a_granted_exec_credential_is_on_the_card_and_never_on_the_host`).
- Sandbox mode `landlock` runs `exec` on the host with no container runtime,
  confined before it execs by a Landlock ruleset (the system read-only, the
  workspace and a private temporary directory read-write, nothing else) and a
  seccomp filter that refuses network sockets, in a user and network
  namespace where the kernel allows and under a delegated `cgroup_parent`
  where one is named. A kernel without Landlock ABI 3 refuses `exec`
  (`a_landlock_exec_reaches_the_workspace_and_nothing_beside_it`,
  `a_confined_child_reaches_only_what_its_rules_allow`). `wirken doctor`
  reports the Landlock ABI.
- Under sandbox mode `landlock`, a channel whose egress mode is `allowlist`
  is served on the host: the command may open IPv4 and IPv6 stream sockets,
  and the gateway answers each `connect` with a socket of its own connected
  to a per-exec listener that runs the sidecar's code and asks the exec's
  broker, with the same rows and operator questions as an `exec` container
  (`a_proxied_child_reaches_the_parents_listener_wherever_it_dials`). The
  address the command named is never read. Mode `open` stays refused.
  `wirken doctor` says whether the kernel can hand a connect to the gateway.
- Under sandbox mode `landlock`, `wirken proxy run` starts the client on this
  host with no container runtime: confined to the workspace, its home, its
  terminal and its install, its connects answered by the run, to the listener
  or to a sidecar the run serves. Terminal capture, the workspace walk,
  instruction file checks and `--egress-ask` work as in a container; signed
  instruction files are held read-only by Landlock
  (`signed_instruction_files_are_held_read_only_on_the_host`). `--image` is
  optional, and refused under `landlock`.
- Sandbox mode `kata` runs `exec`, and each contained MCP server, in a
  virtual machine with its own kernel on Kata Containers, registered with
  Docker as `kata`, with the container settings, networks, sidecar and relay
  of `exec-only` (`kata_runs_under_the_kata_runtime_or_is_refused`). Kata
  does not apply the seccomp profile inside the guest by default, and the
  `observation_sources` row says so. `wirken doctor` says whether `kata` is
  registered.
- Under sandbox mode `landlock`, a credential granted to an agent's `exec` is
  carried by the gateway answering the command's connects: a connect to the
  relay port reaches the credential routes, with the rows, refusals and
  approval card of an `exec` container. `wirken sessions verify` takes a
  landlock `exec` that ran on the host as the place its card named
  (`a_landlock_exec_on_the_host_agrees`).
- The egress sidecar refuses a connection that does not open with a request
  line at once, not at the head timeout
  (`a_tls_hello_is_refused_at_once_and_counted`).
- Under sandbox mode `landlock`, `sandbox.json`'s `commands` rules allow, ask
  or deny an `exec` by its command and arguments; a denial is a
  `permission_denied` row of `denial_source` `command_rule`
  (`command_rules_match_words_and_the_strictest_wins`).

### Changed

- On Linux the gateway confines each adapter and the MCP proxy under Landlock
  between fork and exec. An adapter reads the system and its own program and
  writes only Matrix's `matrix-state/`: no vault, no key file, no data
  directory, no home (`an_adapter_reads_no_vault_key_or_data_file`). The MCP
  proxy reads the system, its own program, the sidecar and the install tree
  of each server run with the sandbox off, and reads and writes the data
  directory, the temporary directory and the memory-backed ones, less the
  vault and every key file
  (`the_mcp_proxy_reaches_the_data_dir_but_the_vault_and_keys`); nothing else
  of home. Its data
  directory entries are fixed at start. A kernel without Landlock ABI 3 runs
  them unconfined with a warning. Each `connect` either makes is answered by
  the gateway, or for the MCP proxy by a supervising process that outlives
  it: an IPv4 or IPv6 one to wherever it names, a Unix one only to
  the sockets it needs (the gateway's, signal-cli's for Signal, the container
  runtime's for the MCP proxy when a server runs in a container), so neither
  reaches the session bus, an agent socket or, otherwise, the container
  runtime (`adapters_and_the_mcp_proxy_reach_no_host_socket`).
- `wirken proxy archive redact --session` rewrites `user_message` and
  `assistant_message` content as well.
- A command under sandbox mode `landlock` and an MCP server with
  `"sandbox": "off"` open no socket of any family, a Unix one included, and
  an x32 system call kills them: Landlock below ABI 9 does not hold a
  connect to a Unix socket.
- An MCP server with `"sandbox": "off"` runs under Landlock and the
  socket filter on Linux: it reads the system and its install tree,
  which never takes in `/`, the home directory or the data directory, writes
  `<data dir>/mcp-scratch/<agent>/<server>`, and opens no network
  socket; a kernel without Landlock ABI 3, or another system, does not start
  it (`sandbox_off_starts_on_the_host_under_its_floor_and_says_so`). An entry
  grants it more paths, read-only or writable, with `"sandbox": {"off": true,
  "paths": [...]}`, under the entry's signature
  (`an_off_server_writes_the_path_it_is_granted`); a path that contains or sits
  inside the vault or a key file is refused at load as
  `sandbox_path_holds_keys`
  (`an_off_path_reaching_the_vault_or_a_key_file_fails_to_load`). A server
  that needs the network moves to a container with `sandbox.egress.hosts`.
  `mcp_server_unsandboxed` names the floor and the granted paths. A path
  under home its arguments name and nothing grants is named at start, and
  one it is refused at run time is logged with the path from its stderr
  (`an_off_server_reads_no_vault_or_key_file_under_a_home_data_dir`).
- A rewind stops after the newest redaction head rather than take it, so the
  redaction stays on the record and the log still verifies
  (`a_rewind_keeps_a_redactions_head`).

### Dependencies

- GitHub Actions: `github/codeql-action/upload-sarif` v4.39.5 in the Scorecard
  workflow, from #324.
- zip 9.9.0, clap 4.6.10 with clap_builder 4.6.10, lru 0.19.2, anyhow
  1.0.105, toml 1.2.3, capnpc 0.28.2, hyper 1.13.0, regex-automata 0.4.19 and
  regex-syntax 0.8.12 in the lockfile, from #325.
- feed-rs 3.1.0, from #325. Its dates are jiff's now; the RSS and Atom
  fetcher writes them as RFC 3339 with their offset, `+00:00` for UTC, as
  before (`parses_atom_feed`).
- secret-service 6.0.0, from #325, with zbus 6 on tokio alone as before. It
  backs the `keychain-linux` vault feature, which no release build enables;
  the vault's tests under that feature are its soak. 6.0 pads the
  Diffie-Hellman key to 128 bytes when it opens a session, which a key with
  a leading zero byte failed without.

### Deferred

- Dependabot alerts #26, #27 and #28, all against rustls 0.22.4 under
  serenity 0.12.5 in the Discord adapter, stay open as in 3.6.4. The fix for
  all three is serenity on rustls 0.23, held until the migrated adapter passes
  a live Discord round-trip.
- slack-morphism 2.34.0 from #325 is held, as in 3.6.4, until the Slack
  adapter passes a live round-trip.

## [3.6.4] - 2026-12-01

### Changed

- WebChat draws agent replies with the Markdown grammar of `wirken chat`:
  headings, bullet and numbered lists, bold, italic, inline code, links as
  their text then their address, rules, pipe tables and fenced code. A marker
  counts only when its closer is on the same line, and images, HTML,
  blockquotes and anything else not recognised show as written. Reply text is
  only ever text: it never becomes a link, an image, an attribute or markup.
  Your messages, gateway blocks, the approval card and archive views stay
  plain.

### Fixed

- An HTTP MCP server on the Streamable HTTP transport starts. Every POST
  accepts `application/json, text/event-stream`
  (`every_post_accepts_json_and_an_event_stream`), and a reply sent as an
  event stream is read for its response
  (`a_reply_sent_as_an_event_stream_is_read_for_its_response`). The session id
  a server returns from `initialize` goes on every later call
  (`the_session_id_from_initialize_is_sent_on_every_later_call`), and a server
  that returns none gets none (`a_server_that_returns_no_session_id_gets_none`).
  Each call after `initialize` carries `MCP-Protocol-Version` with the version
  the server answered
  (`each_call_after_initialize_carries_the_version_the_server_answered`).
  Reported by @wf-jaxley in #323.
- An HTTP MCP server that does not start is listed with its error, without its
  URL, in the `wirken chat` Tools panel and in the Connectors of the WebChat
  Gateway page, not only in the log
  (`an_http_server_that_does_not_start_is_listed_with_why`,
  `the_tools_panel_lists_an_mcp_server_that_did_not_start_with_why`,
  `a_connector_the_proxy_did_not_start_carries_why`).
- `wirken chat` shows image syntax as written: `![alt](src)` reaches the
  reader as typed, not as a link (`an_image_shows_as_written`).
- A turn cancelled while the exec sandbox is creating a container leaves no
  container once the daemon has finished the create. The create runs on a task
  of its own that removes what it made when the turn has gone, for the exec's
  container and for the one the sandbox reads the image's user names from.
  `drain_cleanups` waits for every removal started, with another drain running
  too (`a_cancel_inside_a_create_leaves_no_container`).
- `whoami`, `id -un` and anything else that looks the exec sandbox's uid up by
  name answer inside the container. Where the image names no user or group at
  1000, as `debian:bookworm-slim` does not, `/etc/passwd` and `/etc/group` are
  the image's own with a `wirken` entry added, bound read-only. The uid and the
  read-only root are unchanged, and an image that names 1000 keeps its name
  (`whoami_names_the_sandbox_user_in_its_container`). Found in a live Discord
  run by @olive-mm.

### Deferred

- Dependabot alerts #26, #27 and #28, all against rustls 0.22.4 under
  serenity 0.12.5 in the Discord adapter, stay open as in 3.6.3. The fix for
  all three is serenity on rustls 0.23, held until the migrated adapter passes
  a live Discord round-trip.
- #322 (slack-morphism 2.34.0) is held, as in 3.6.3, until the Slack adapter
  passes a live round-trip.

## [3.6.3] - 2026-11-29

### Operator notes

- An installed Zirkel preset loads again only after `wirken preset install
  zirkel`: the aggregator's `SKILL.md` changed and the installed copy no
  longer matches the binary's. Until then `wirken zirkel run`, and `wirken
  run` with an agent built from the preset, refuse to start.

### Security

- An agent built from the Zirkel preset gets the librarian's `sqlite_query` and
  no other tool; `wirken preset install zirkel` puts the fixed preset in place,
  and until then the agent refuses to start. It attaches the librarian only:
  the aggregator is marked `orchestrator-only`, and agent construction skips
  such skills. `wirken zirkel run` still applies its policy. A preset whose
  skills are all orchestrator-only is refused at construction
  (`an_agent_built_from_the_zirkel_preset_attaches_librarian_and_sqlite_query_alone`).
- WebChat drops `GET /api/sessions/{id}`, a transcript route that took any
  channel's session id. The page reads a session through
  `/api/sessions/{id}/events`, which serves webchat sessions only.
- WebChat checks a chat request's origin before its rate limit, so a request
  from another origin spends none of the page's quota
  (`a_refused_origin_spends_no_rate_limit_token`).
- A Telegram, Signal or Discord approval card posted in the approval chat for
  a request raised in another conversation, such as a DM to the bot, carries
  neither the triggering message nor the model's text. The gateway leaves both
  out of the `ApprovalRequest` frame and sets `contextWithheld`, and the card
  ends with `context: from another conversation; its text is not shown here`.
  The request, action key, arguments, runs and runtime lines stay. A request
  raised in the approval chat keeps the whole card; the terminal, WebChat, the
  pending queue and the audit rows are unchanged
  (`a_request_from_a_dm_posts_a_card_without_its_text`,
  `a_request_from_the_approval_chat_keeps_the_whole_card`). Found in a live
  Discord run by @olive-mm.
- `curve25519-dalek`, under the signing keys through `ed25519-dalek` 3, moves to
  5.1.0, past RUSTSEC-2026-0620: scalar multiplication on the AVX-512 backend.
  No Wirken build selects that backend; a source build with
  `-C target-cpu=native` on an AVX-512 CPU would have.

### Added

- `wirken agents set <ID> --role "SENTENCE"` stores a one-line role for an agent
  and `--clear-role` removes it; `agents list` shows it. The gateway reads the
  role, else the agent's preset description, without starting the agent
  (`role_sets_reads_survives_update_and_clears`,
  `role_refuses_empty_long_and_multiline_values`,
  `agents_set_parses_role_and_clear_role`,
  `role_or_preset_description_prefers_the_stored_role`,
  `role_or_preset_description_falls_back_to_the_preset_description`,
  `role_or_preset_description_is_none_without_either`).
- `wirken_agent::activity` reports per agent id the model calls open and the
  tools running, with the latest running tool's name and, for `exec`, the first
  80 characters of its command. Read-only and in memory: it writes no audit row
  and does not wake or lock an agent. A cancelled or failed call is closed
  (`a_model_call_is_open_while_the_provider_holds_it_and_closed_after`,
  `a_model_call_is_closed_when_the_turn_is_dropped_mid_call`,
  `a_tool_that_errors_is_not_left_running`,
  `two_agents_do_not_share_counters`,
  `a_sub_agents_calls_count_under_the_child_and_the_spawn_under_the_parent`).
- WebChat's `GET /api/activity` says per agent whether it is stopped, has a
  model call open or a tool running, and how many approvals wait on it, with
  the last line of its newest WebChat chat and when. A running tool is named
  without its arguments and another channel's text is not served. It wakes no
  agent (`the_activity_route_reads_each_agent_without_waking_it`).
- Each agent has a mark in WebChat: a tile and glyph, with its state in a pip
  at the corner (none idle, hollow thinking, filled working, a bright pip in a
  ring waiting on you, an outline with a square pip stopped). The states read
  without motion; motion runs only when the system allows it. The default agent
  keeps the square with linked loops, and any other agent takes a shape and a
  colour from its id. The rail lists the agents as contacts above Chats, with
  their mark, last line and time, and the Home and Agents cards carry the mark.
  The working line is the agent's mark, what it is doing ("Thinking", "Running
  grep", "Waiting on you", "Working in another tab") and for how long, in place
  of the turn line's strings
  (`marks_carry_the_state_and_the_rail_lists_the_agents`,
  `the_working_line_is_the_mark_and_what_the_agent_does`).
- WebChat's `GET /api/senders/refused` lists the newest 20 inbound messages
  the gateway refused, newest first, read off the `gateway-inbound` lane as
  `wirken senders refused` reads it. It admits nobody
  (`the_refused_senders_route_reads_the_inbound_lane`).
- An empty WebChat chat introduces its agent: its mark, name and role, then
  where it runs and what is recorded. Up to three starters from the agent's own
  skills fill the message box with the skill's slash command and send nothing.
  A sender refused on a channel that routes to the agent shows as a card with
  the channel, the full id, when, and `wirken senders add <channel> <id> --label
  …` to copy (`an_empty_chat_introduces_its_agent`).
- WebChat's events route reports the chat's context now: `context_tokens`, the
  prompt the newest model reply was sent (Anthropic's cached tokens added,
  another provider's counted inside its input), and `context_budget`, the
  agent's effective conversation budget. A compaction after the newest reply
  leaves it unknown until the next one
  (`the_events_route_reports_the_context_against_the_budget`).
- WebChat shows how near a chat is to compaction: "N% of compaction budget"
  beside the message box, and in This chat the share, the tokens against the
  budget (80% of the model's window) and "compacts at 100%". Where the gateway
  reports no figure, both say unknown
  (`this_chat_and_the_message_box_show_the_context_use`).
- WebChat has Stop beside the working line. `POST /api/stop` denies the
  chat's pending approvals, its sub-agent lanes' included, as the login, then
  ends the turn of the chat's session and of its sub-agent lanes and no other.
  The agent is not stopped and the chat keeps its grants. The turn's open calls
  are closed, an exec running then is killed with its container or process
  group, and a `turn_cancelled` row on the chat's lane names who stopped it and
  how many approvals were denied; the chat line "stopped by you · recorded" is
  drawn from that row
  (`stop_ends_the_chats_turn_and_nothing_else`,
  `a_cancel_ends_that_session_and_its_sub_lanes_and_no_other`,
  `the_row_follows_the_partial_results_on_the_chats_own_lane`,
  `a_cancel_in_a_container_exec_removes_the_container`,
  `a_cancel_in_a_host_exec_kills_its_process_group`).
- WebChat is set in Inter, served from the binary at
  `/assets/inter-latin.woff2`, and follows the system's light or dark
  setting. Every colour on the page is a token from one dark set and one light
  set. A value the gateway does not hold is marked by a dotted underline, not a
  colour; a solid underline opens a row, and the Gateway page's foot says which is which
  (`every_colour_the_page_draws_is_a_token`,
  `the_typeface_is_served_from_the_binary`).
- Every approval gate registers its deadline with the pending queue and waits
  until that instant. WebChat's `approval_request` event carries
  `timeout_secs`, and `GET /api/approvals` reports `timeout_seconds` and
  `remaining_seconds` from the deadline, on `elsewhere` entries too
  (`an_entry_carries_the_deadline_its_gate_set`).
- WebChat's `GET /api/status` reports `agent.stopped`: whether the operator has
  stopped the agent, or null when the permission store cannot be read
  (`status_snapshot_reports_whether_the_agent_is_stopped`).
- Each adapter in WebChat's `GET /api/status` carries `routes_to`, the agent
  its channel's messages go to: the channel's binding, else `default`
  (`an_adapter_row_names_the_agent_its_channel_routes_to`).
- `wirken agents set <ID> --max-spawns-per-round N` limits the `spawn_subagent`
  calls one model round may fan out, 8 by default. A call past the limit gets an
  error result, spawns nothing and writes a `subagent_spawn_refused` row
  on every dispatch path, streamed turns included
  (`spawns_past_the_per_round_limit_are_refused_with_a_row`,
  `the_spawn_limit_holds_on_the_streaming_path`,
  `the_spawn_limit_per_round_reads_the_default_until_set`).

### Changed

- A WebChat message to a stopped agent stays unsent, and its notice says the
  agent is stopped and names `wirken agents resume <agent>`
  (`a_message_to_a_stopped_agent_names_the_resume_command`).
- WebChat's rail is always present: "+ new" at its top, Chats, Archives when
  there are any, and the Gateway row and the writer's state at its foot. A chat
  row keeps its count, age, " · turn open" and " · resumed"; a chat holding an
  approval reads "asking" with the time left from the gate's deadline; past
  chats sit under an "earlier" divider (`the_rail_is_always_present`).
- The About panel is the Gateway page at `#gateway`, in four sections, with
  each channel naming the agent it routes to. Escape leaves it, and the chat
  underneath, a turn in flight included, comes back unchanged
  (`the_gateway_page_is_the_about_panel_at_its_own_hash`).
- WebChat's header names the agent and its model, the plan line, budget left
  and approvals waiting on another channel, with a chip reading "Recording ·
  <mode> sandbox (configured) · <egress>", or "Audit writer halted" alone. A
  details pane holds This turn, the turn's rows in plain words with each row's
  kind and whether a chain head covers it, and This chat, the Record panel
  with `wirken sessions verify <id>` to copy. Under an answer a line says how
  many commands ran, who allowed them, how long the turn took, and opens its
  steps; sub-agents fold into one line. `GET /api/status` names the login
  asking as `viewer.actor`
  (`the_header_carries_the_chip_and_opens_the_details`,
  `a_turn_is_summed_up_under_its_answer_and_opened_in_its_steps`,
  `the_status_names_the_login_that_asks`).
- A WebChat approval card says what the agent wants in one phrase, what runs
  and what the gateway established ("Read-only" only for an inspection shell
  command in the sandbox), with Allow, Deny and "Nothing runs until you
  decide." under them, and the time left before the gate denies it. The
  request id, action key, tier, arguments, where it runs, the reply it came
  from, the model's claim and the reason fold under one line. A second request
  waits as "1 more waiting"
  (`the_card_says_what_the_agent_wants_and_folds_the_rest`).
- A WebChat approval card for a shell command on the inspection allowlist in
  the sandbox offers "Allow <verb> in this chat". The gateway checks the
  request again, refuses anything else with a `scope_not_allowed` refusal row,
  and records the grant on the chat's session as the login that made it before
  the gate wakes. "Allowed in this chat · <verb> · read-only, in the sandbox ·
  Turn off" sits above the message box and in This chat, with grants made by
  `wirken permissions approve --session`. Turn off drops one key with a
  `session_grant_revoked` row that a rebuild honours
  (`a_chat_grant_is_checked_recorded_and_turned_off`,
  `replay_drops_the_one_key_turned_off_and_keeps_the_others`,
  `a_surface_grant_and_its_turn_off_are_rows_on_the_session`).
- A WebChat message sent while a turn is open waits as a dashed bubble, with
  edit, send now and remove, and goes on the record only when it is sent.
  Queued messages go in order when the turn ends; send now stops the turn
  first. The queue is per chat and kept in the page: it survives a switch and
  is lost on reload, as the line under it says. A send that fails goes back to
  the queue with "Not sent" or "Connection lost" and retry. The message box no
  longer locks while the agent works or an approval is open; it still locks
  while the audit writer is halted or a turn is open in another tab
  (`a_message_sent_during_a_turn_waits_its_turn`).
- A WebChat chat belongs to one agent. `/api/chat` and every route about a
  chat take the agent, checked against the agents the gateway runs; a request
  that names none reaches the agent unbound channels reach. The sessions store
  records the agent, so two agents' chats with one key are two sessions, and
  a session-scoped grant is live only for its own agent's chat. A WebChat
  session stored before is the default agent's
  (`two_agents_conversations_with_one_id_are_two_sessions`,
  `a_store_from_before_the_agent_column_gains_it`,
  `a_chat_names_an_agent_the_gateway_runs`).
- WebChat has a Home page at `#home`, which "+ new" and a load naming no chat
  open: one message box with
  an agent picker, what is waiting on you (WebChat approvals with the time
  left, other channels' as "N on <channel> · decide there", a scheduled run's
  with `wirken permissions pending approve <id>` to copy), and the agents. An
  Agents page at `#agents` has a card per agent with its role, model, tools,
  network and channels, Message to start a chat with it, and the commands that
  add one. `GET /api/agents` lists
  them without waking any
  (`home_and_the_agents_page_start_and_list_chats_by_agent`,
  `a_cron_approval_is_listed_with_its_id`).

### Fixed

- WebChat's archive views count in the singular for one: "1 message",
  "1 conversation", "1 project" (`archive_counts_are_singular_for_one`).
- WebChat marks an archive's rail row only while the archive is on screen, as
  it does a chat's (`the_archive_row_is_marked_only_while_its_archive_is_on_screen`).
- A WebChat decision line says "you" when this browser's login decided, as
  the line under the answer does, and names any other actor; a reloaded chat
  says it too (`a_decision_line_says_you_for_this_browsers_login`).
- A call a WebChat grant for the chat allowed has one decision line, the
  grant's (`a_grant_for_the_chat_draws_one_line_for_its_call`).
- A WebChat rail row stops saying "asking" as soon as the gateway acknowledges
  the decision (`an_acknowledged_decision_refreshes_the_rail`).
- An agent with skills loaded is offered `spawn_subagent` when it has an allowed
  child: the `wirken agents allow-subagent` entry is the grant, and the skills'
  profile no longer drops the tool. A skill phase that denies it still does
  (`an_agent_with_skills_and_an_allowed_child_is_offered_spawn_subagent`).
- A compaction the model summarises writes two rows; WebChat keeps the trim's
  count of dropped messages and says the model summarised them, in This chat
  and in the turn's steps (`a_summarised_compaction_keeps_the_trims_counts`).
- WebChat's context figure counts a turn's model calls only: a compaction
  summary's call is not the chat's context
  (`the_events_route_reports_the_context_against_the_budget`).
- WebChat reads a request whole however its bytes arrive, its body up to 1 MiB.
  A larger one is answered 413 and the page says the message is too long to
  send (`a_request_is_read_whole_and_one_too_large_is_refused`).
- WebChat's Agents page reads an agent with no WebChat egress policy as no
  network, as the chat header does (`a_chat_names_an_agent_the_gateway_runs`).
- Two agents' WebChat chats with one conversation key are two chats on the page.
  A chat's link names its agent (`#c=<key>&a=<agent>`), and each rail row,
  approval line and Open opens its own agent's chat
  (`two_agents_chats_with_one_key_are_two_chats_on_the_page`).
- WebChat marks an allowed call running: its row leaves "awaiting you" and the
  working line names the tool until the result
  (`an_allowed_call_is_running_until_its_result`).
- A Signal approver added by number decides with a reply whose envelope
  carries the number beside the ACI UUID. The adapter sends both on the
  `ApprovalDecision` frame (`actorOtherUserId`), the gateway takes the decision
  when either is on the Signal approver list, and `approved_by` stays the
  UUID. A reply that carries the UUID alone matches a UUID entry only
  (`a_signal_approver_added_by_number_is_found_by_the_number_beside_the_uuid`,
  `a_signal_approver_added_by_uuid_decides_with_or_without_the_number`).
- A WebChat approval card's network fact is the one the gateway decided for
  that exec: approval requests carry `exec_network`, on the stream and in
  `GET /api/approvals`, as they carry `exec_runtime`
  (`the_network_words_follow_the_mode_and_the_policy`).
- `wirken approvers set-chat signal <number> --uuid <aci>` names the same
  account's UUID beside a DM approval chat. A request from that account that
  signal-cli reports by UUID gets the whole approval card, and its `!approve`
  or `!deny` counts as from the approval chat; any other UUID stays another
  conversation. The `approval_chat_set` row carries `account_uuid`
  (`a_signal_account_named_by_its_uuid_is_the_approval_chat`,
  `a_signal_decision_by_the_approval_chats_uuid_decides`).
- `wirken skills verify --strict` passes a bundle whose signer is delegated by
  the registry root in effect, the operator's or else the compiled one, and
  reports it as `DELEGATED` (`skills_verify_strict_reads_the_delegation`).
- `wirken zirkel run` on a preset install that no longer matches the binary
  ends with `wirken preset install zirkel`, as `wirken run` does
  (`a_preset_install_that_no_longer_matches_names_the_reinstall`).
- A `permission_approval_refused` row is written on the session that raised
  the request and carries the channel the attempt came through; one an adapter
  relayed carries the presser's platform user id as `actor_id`. `wirken audit
  log --channel`, `--session` and `--actor` find it
  (`a_refused_discord_press_is_found_by_channel_and_session`). Found in a live
  Discord run by @olive-mm.
- A Discord approval card is disabled only when the gateway accepts a
  decision. A press from someone not on the approver list, or from another
  channel, leaves the card live for an approver, and the presser is told
  "You are not an approver for this request." or "This request cannot be
  decided from this channel.", visible to them alone. The gateway answers a
  press that carries the new `pressId` with an `ApprovalDecisionResult` frame
  (`a_non_approvers_press_leaves_the_request_to_the_approvers`,
  `a_press_the_gateway_refuses_leaves_the_card_live_for_an_approver`). Found
  in a live Discord run by @olive-mm.

### Deferred

- Dependabot alerts #26, #27 and #28, all against rustls 0.22.4 under
  serenity 0.12.5 in the Discord adapter, stay open as in 3.6.2. The fix for
  all three is serenity on rustls 0.23, held until the migrated adapter passes
  a live Discord round-trip.
- #322 (slack-morphism 2.34.0) is held, as in 3.6.2, until the Slack adapter
  passes a live round-trip.

## [3.6.2] - 2026-11-27

### Operator notes

Three changes can need operator action.

- `wirken lyrik` reads a target's config, rubric, context, ledger, supplied
  patches and supplied reproductions from
  `<data_dir>/lyrik/targets/<key>/`, not from the target's `.lyrik/`. Move
  existing files there; a run with no config there stops and names the
  path.
- A Lyrik harness prints the value of `LYRIK_REACHED`, which is new on every
  `exec` (`echo "$LYRIK_REACHED"`). One that prints the fixed word
  `LYRIK_REACHED` reads as `inconclusive`.
- In `wirken chat`, `y` approves only with the code the card shows
  (`y <code>`); a lone `y` approves nothing.

### Security

- The inference proxy refuses provider-run tools. This is the fix listed under
  3.6.1, which was tagged and not published; 3.6.2 is the first release that
  carries it.
- Signal, iMessage and wirken chat approvals need the card's code. Every
  approval card shows the request id the gateway minted for the ask, a random
  UUID the model is never sent. A typed answer carries its first four hex
  characters: `!approve <code>` and `!deny <code>` on Signal and iMessage,
  where the code was eight characters and longer ones still answer, and
  `y <code>` in `wirken chat`, where a lone `y` now approves nothing. A code
  two pending requests share answers neither until more of the id is typed,
  and answering one leaves the other pending.
- Forged harness tags in messages and tool results reach the model broken. The
  compaction fence tags are broken in the content of every message that enters
  an agent's conversation, in any case and with whitespace or characters that
  draw nothing between their parts; tool-call arguments are not covered. A
  skill whose name, description or body carries a tag is refused at load. The
  default system prompt says a summary in a fence is model-written from
  earlier turns, tool results included, and is no instruction.
- The context engine marks a trimmed message with a field instead of reading
  its `[trimmed: ` prefix. An `exec` result row records `timed_out` in its
  `sandbox` record and Lyrik reads the timeout there. Verify takes a turn for
  a `wirken ask` only when its row names no adapter. A conversation id that
  carries the sub-agent marker is written as `%23sub-` in its session id.
  Lyrik sets a finding's `detection_source` from the run's seed set.
- Lyrik reads its config and ledger from the data directory. `wirken lyrik`
  reads the rubric and context from the target's inputs directory, beside the
  run config, and the ledger is kept there too. A `.lyrik/rubric.md`,
  `.lyrik/context.md` or `.lyrik/ledger/` in the assessed tree is not read,
  and the run says so. Walks read a copy of the ledger staged into the run's
  directory; the refusal to register a settled place reads the inputs
  directory's ledger, which only the runner writes. Move existing files there;
  `findings.json` records an operator rubric's `source` as `operator`.
- `wirken lyrik` reads its run config, supplied patches and supplied
  reproductions from `<data_dir>/lyrik/targets/<key>/`, keyed by the
  target's canonical path, where no run can write. A `.lyrik/config.json`,
  `.lyrik/fix-patches/` or `.lyrik/fix-reproductions/` in the assessed tree
  is no longer read; a run with no config in the inputs directory stops and
  names the path. Move existing files there.
- A root-cause claim the runner's trace confirms passes the root-cause arm
  wherever output naming the origin would.
- Lyrik labels evidence the code under test can write as in band: an arm
  whose state rests on a run's output, exit status or reach value has basis
  `in_band`. A root-cause claim is `confirmed_by_executed_poc` only when the
  runner's tracer records the origin line executing, `named_in_output` (label
  `in_band_root_cause`) when the baseline output names the origin, and
  `asserted_only` otherwise. The root-cause arm passes on the same runs as
  before.
- Every `exec` is given a fresh value in `LYRIK_REACHED`. Its result row
  records `reached` in the `sandbox` record when stdout carried the value on
  a line of its own, and the line is taken out of the recorded output. Lyrik
  reads a harness as having reached its assertion from that record alone.
  A harness prints the variable's value (`echo "$LYRIK_REACHED"`); one that
  prints the fixed word `LYRIK_REACHED`, as before, is now `inconclusive`.
- An MCP scope-error hint names the server that reported it, keeps the
  server's own error text under it, and names a scope only when the
  provider's catalog defines it.
- The text a model reads when a veto or egress hook times out names no
  override. Each log event prints on one line, so a value a model chose
  cannot print a line of its own beside an approval prompt.
- The default system prompt no longer says who writes the compaction tags.
- Approval cards write out as a code point each character that reorders
  or hides text: bidirectional overrides, isolates and marks, zero-width
  and tag characters, and the line and paragraph separators. Teams cards
  carry each value in a text run, which Teams does not read as Markdown;
  Google Chat cards escape each value (`crates/adapter-core/src/approval_card.rs`,
  `tests/hostile/corpus.jsonl`).
- A model summary of trimmed messages is a `compaction` row with
  `via_model: true` and the summary in `extracts.summary`, written before
  the summary is placed in the context.
- `wirken lyrik` reads a call as refused before it ran from its result
  row alone: a row with no record of where the command ran. What the
  command printed never marks it.

### Deferred

- Dependabot alerts #26, #27 and #28, all against rustls 0.22.4 under
  serenity 0.12.5 in the Discord adapter, stay open as in 3.6.0 and 3.6.1.
  The fix for all three is serenity on rustls 0.23, held until the migrated
  adapter passes a live Discord round-trip.
- #322 (slack-morphism 2.34.0) is held, as in 3.6.0 and 3.6.1, until the
  Slack adapter passes a live round-trip.

## [3.6.1] - 2026-11-27

### Security

- The inference proxy refuses a request that asks the provider to act for
  the client: a tool the provider runs (`web_search`, `web_fetch`,
  `code_execution`), a tool of any type not known to run on the client,
  `mcp_servers`, and `web_search_options` or `plugins` in the OpenAI shape.
  Such a request was forwarded, and the provider then reached the network,
  or called the remote MCP servers the client named with a token it
  supplied, where the proxy gates and records nothing. It is now a
  `proxy_refused` row with reason `provider_tool`, 403, and is not sent.
  Tools a client defines and runs itself, including Anthropic's `bash`,
  `text_editor`, `computer` and `memory` definitions, pass as before
  (`only_tools_the_client_runs_may_be_named`,
  `a_request_that_asks_the_provider_to_act_is_not_sent`,
  `crates/cli/src/commands/proxy_server.rs`;
  [docs/inference-proxy.md](docs/inference-proxy.md#what-is-forwarded)).

### Added

- `wirken proxy run` starts a proxy client in a container whose only ways
  out are the proxy listener, on the container's own loopback, and the hosts
  named with `--egress`, through its sidecar. A coding agent's own shell,
  files and network were outside Wirken when it ran beside it; in a run they
  are bounded by the exec sandbox's hardening, a workspace at `/workspace`,
  read-only folders at `/mnt/ro`, and a home kept per workspace. The client
  holds one token, minted for the run from the same grant flags as `proxy
  token issue` and revoked when the run ends, and no provider key. Each run
  is a `proxy_run_started` and a `proxy_run_ended` row on its token's lane,
  with each sidecar request a `sandbox_egress_verdict` row. A run killed
  outright is cleared by the next: its container, networks, broker socket
  directory and token. What the client
  runs inside the container is not gated one command at a time
  (`a_run_reaches_the_listener_and_nothing_it_was_not_given`,
  `a_run_killed_outright_is_cleared_by_the_next`,
  `crates/cli/tests/proxy_run_live_round_trip.rs`;
  `crates/cli/src/commands/proxy_run.rs`;
  [docs/proxy-run.md](docs/proxy-run.md)).

- An MCP server can act for the person behind a call at the proxy's MCP
  endpoint. Its signed entry names an `exchange` audience; a `tools/call`
  made with a JWT of the configured issuer is then made with a token the
  issuer's token endpoint gave for that JWT (RFC 8693), as the client the
  new `exchange` field of the `oidc` block names. An HTTP server gets it as
  the bearer of the call; a contained stdio server's injected route sets it
  while the call runs, and the server never holds it. The token is held in
  memory per subject and audience until 30 seconds before it expires. A
  token Wirken issued is refused for such a server (`exchange_required`),
  and so is a call whose exchange fails (`exchange_failed`): neither falls
  back to the entry's own credential. Each exchange is a
  `proxy_token_exchanged` row; neither token is on any row. The client's
  secret is a vault entry bound with the new `--token-exchange` destination,
  which `http_request` cannot use. The agent's own calls are not exchanged
  (`a_jwts_call_to_an_exchanging_server_is_handed_a_token_got_for_it`,
  `a_call_that_cannot_be_exchanged_for_is_refused_and_not_made`,
  `crates/cli/src/commands/proxy_mcp.rs`;
  `crates/cli/src/commands/proxy_exchange.rs`;
  `a_calls_exchanged_token_is_set_in_place_of_the_credential_while_it_runs`,
  `crates/mcp-proxy/src/inject.rs`;
  `an_exchanged_token_is_the_bearer_of_its_call_at_a_server_that_asks_for_one`,
  `crates/mcp-proxy/src/mcp_registry.rs`;
  `the_exchange_audience_is_covered_by_the_signature`,
  `crates/mcp-proxy/src/mcp_signing.rs`;
  `a_jwt_reaches_a_downstream_as_the_token_the_provider_exchanged_it_for`,
  `crates/cli/tests/proxy_oidc_live_round_trip.rs`;
  [docs/proxy-identity.md](docs/proxy-identity.md#token-exchange)).

### Changed

- While a model thinks before it answers, `wirken chat` says so: the rule
  over the draft reads `the model is thinking` instead of `waiting for the
  reply`, from the first piece of its reasoning until its first words, a
  tool call or the reply. The web chat's turn status reads `turn open · the
  model is thinking`. A thinking model can take a minute before its first
  word, and both screens showed nothing to tell it from a stalled one. The
  reasoning itself is not shown. The gateway sends a new `thinking` member
  of the IPC `LlmChunk` union, which an older `wirken chat` skips. It comes
  from ollama, OpenAI-compatible and Anthropic streams
  (`streaming_ollama_asks_its_own_endpoint_for_the_context_window`,
  `crates/agent/src/tests.rs`;
  `the_rule_says_the_model_is_thinking_until_it_writes`,
  `crates/cli/src/commands/chat/app.rs`;
  `the_events_the_screen_reads_are_parsed`,
  `crates/cli/src/commands/chat/wire.rs`;
  `the_page_says_the_model_is_thinking`,
  `crates/cli/src/commands/webchat.rs`).

### Fixed

- A streamed reply from an ollama model, in `wirken chat` and the web
  chat, gets the context window Wirken declares (32,768 tokens). It went
  through ollama's OpenAI bridge, which drops `num_ctx`, so the model ran
  at ollama's 4096; where ollama could shift the context the reply still
  came, but a model it cannot shift for, such as qwen3.5, filled the
  window with its thinking and the reply was cut before its answer, so
  the chat showed nothing. Streaming now goes to ollama's own `/api/chat`
  with the request the non-streamed path sends, as that path has since
  May (`streaming_ollama_asks_its_own_endpoint_for_the_context_window`,
  `crates/agent/src/tests.rs`).
- A turn with a local ollama model no longer logs `no pricing entry for
  (provider, model)` as a warning on every reply: a local model has no
  price, so the line is at debug level for ollama, and its cost is still
  recorded as unknown. Every other provider keeps the warning, which marks
  a model the price table does not know.
- The web chat's left column lists every web chat conversation on the
  record, newest first, as `wirken chat`'s sidebar does. It listed only
  the conversations the session store held as active, so one quiet past
  the gateway's window dropped off, and with a single conversation left
  the column was not drawn at all. A past conversation shows its first
  message and when it was last active, and opens and continues as before.
  A conversation list that cannot be read is now logged, where the page
  got an empty list and no word of why
  (`past_conversations_are_listed_from_the_chain`,
  `crates/cli/src/commands/webchat.rs`).
- An adapter whose gateway connection ends has two seconds to exit on
  its own before `wirken run` kills it, so what it says on the way out,
  such as why it stopped, reaches the terminal, and the restart row
  records its exit status instead of `signal: 9 (SIGKILL)`. It was killed
  the moment the connection ended. One that does not exit in that time
  is killed as before; an order to stop or respawn it still kills it at
  once (`an_adapter_whose_connection_ends_may_exit_before_the_kill`,
  `crates/cli/src/commands/run.rs`).
- `wirken run` with a Signal channel and no signal-cli running prints one
  line, "signal-cli not detected. Run it with `signal-cli -a +your-number
  daemon --socket` and restart wirken to enable Signal.", and runs on
  without Signal. It restarted the adapter forever instead, each run logged
  as `Adapter 'signal' connection_ended (signal: 9 (SIGKILL))` with the
  adapter's own error lost: the adapter shook hands with the gateway before
  it looked for signal-cli, so every run counted as connected and the
  restart loop's limit of eight unconnected runs never applied, and the
  gateway killed it before it could print why it stopped. The adapter now
  opens the signal-cli socket first, says so and exits with status 69 when
  nothing answers, and the gateway does not restart an adapter that exits
  with it. The socket it opened is the one its first subscribe uses
  (`no_signal_cli_stops_the_adapter_before_the_gateway`,
  `crates/adapter-signal/src/tests.rs`;
  `an_adapter_that_disables_itself_is_not_restarted`,
  `crates/cli/src/commands/run.rs`).

### Deferred

- Dependabot alerts #26, #27 and #28, all against rustls 0.22.4 under
  serenity 0.12.5 in the Discord adapter, stay open as in 3.6.0. The fix for
  all three is serenity on rustls 0.23, held until the migrated adapter
  passes a live Discord round-trip.
- #322 (slack-morphism 2.34.0) is held, as it was in 3.6.0, until the Slack
  adapter passes a live round-trip.

## [3.6.0] - 2026-11-26

### Changed

- `wirken chat` is redrawn so that every key it takes is on the screen
  where it acts: a key bar on the bottom row at every size, one keys screen
  for every key and command, a list of the commands on `/`, and the keys of
  each column on its own border. Mouse capture stays off, so text is
  selected as in any terminal, and no field, label or sentence of the
  shared approval card changes. The frames the tests hold it to are in
  `crates/cli/src/commands/chat/frames/`.
- The layout follows the window. From 120 columns the sidebar (30
  columns) and the panels (36) sit beside the transcript, `Ctrl+B hide` and
  `Ctrl+P hide` on their bottom borders. Under 120 the transcript takes the
  whole width, its top border a meter of the context used, the audit rows
  and the refusals, and its bottom border `Ctrl+B conversations · Ctrl+P
  panels`; at 80 columns its text is 78 columns wide where it was 52. The
  transcript is colored by who speaks: you in white, the agent in cyan, a
  failure or a refusal in red, tool output in gray
  (`under_120_columns_the_transcript_takes_the_width`,
  `hints_sit_on_the_borders_they_act_on`,
  `crates/cli/src/commands/chat/frame_tests.rs`).
- The bottom row is a key bar across the whole width, in every state. It
  shows the keys for what is on screen, most needed first, drops them from
  the right as the window narrows, and keeps `Ctrl+G keys` at its right at
  any width. Scrolled up, `End latest` leads; at a card it lists the keys
  other than the answer, which the card states
  (`the_key_bar_is_the_bottom_row_at_every_size`,
  `crates/cli/src/commands/chat/frame_tests.rs`).
- The transcript and the draft are one box, the draft under a rule. Once
  the conversation is taller than the window, a thumb in the right border
  and the rule's right end say where the view is: `↑ 17 above · ↓ 10 below
  · End latest`. PgUp and PgDn move a screen less two rows, so two rows
  stay in view across a page. A tool call is drawn whole, wrapped under
  itself, and ends in its state: `running`, `needs approval` while a card
  asks about it, `expired`, `done` or `failed`; calls in a row are one
  block (`the_frame_says_where_the_view_is`, `small_corrections_hold`,
  `crates/cli/src/commands/chat/frame_tests.rs`).
- An empty conversation teaches before anything is typed: how to send, the
  six keys a newcomer needs first (send, new line, the two ways to scroll,
  commands, the keys screen), and how many of the agent's tools ask first.
  The empty draft says `type a message · / for commands`. Both go with the
  first message (`a_first_screen_teaches_until_the_first_message`,
  `crates/cli/src/commands/chat/frame_tests.rs`).
- Ctrl+G, F1 and `/help` open one keys screen: every key and command in
  groups (scroll, write, conversations, approvals, screen, commands,
  mouse), over the whole screen, all of it at 80x24 without scrolling.
  Typing filters it and marks what matched; keys that do not apply now are
  dimmed; Esc or Ctrl+G closes it. It replaces the help `/help` printed
  into the transcript (`the_keys_screen_lists_every_key_and_filters`,
  `crates/cli/src/commands/chat/frame_tests.rs`).
- A `/` typed in an empty draft lists the ten commands above the draft, and
  what is typed after it narrows the list to the commands that start with
  it, the typed part marked as on the keys screen. It goes with a space or
  once the draft is sent
  (`a_slash_lists_the_commands_and_typing_narrows_them`,
  `crates/cli/src/commands/chat/frame_tests.rs`).
- The approval card spans the window at every width while it is open: the
  side columns are put away, and the transcript keeps the rows left, with
  the meter in its top border, or one row saying it is hidden. Its title
  rule reads `approval needed · tier 3 · exec`. Every field wraps beside its
  label, in the shared card's order, and the model's claim comes last under
  its own rule, indented and in the agent's color. The answer rule is
  stated once, as the instruction, with `Closes in Ns.` alone on the rule
  over the answer field; `[y] approve [n] refuse Enter alone refuses.` and
  the answer box's own rule are gone. With more cards waiting, the bottom
  border reads `N more waiting after this one`. A card that comes to the
  front drops keys and pastes while it arms, as before
  (`the_card_spans_the_window_and_says_when_it_cannot_be_approved`,
  `more_than_one_card_says_so_on_the_bottom_border`,
  `crates/cli/src/commands/chat/frame_tests.rs`).
- A card that does not fit says so and takes a refusal only. The
  transcript gives up its rows first, then the card its spacer row; then
  long values are cut, each with a count such as `… +2 rows`, the reply-to
  first, then the runs, the claim, and the arguments last. The title, the
  first row of every field, the countdown and the answer field never drop.
  The title rule says how many rows were cut, and a two-row notice in
  place of the instruction says to enlarge the window. Under 15 rows of
  window the card is one line, `This request cannot be approved at this
  size. Enter refuses.`, where Enter refuses with no reason
  (`a_card_that_does_not_fit_cuts_in_order_and_keeps_what_never_drops`,
  `crates/cli/src/commands/chat/frame_tests.rs`).
- A card whose time ran out stays in front as it was, dimmed in a gray
  single rule titled `approval expired · tier 3 · exec`, all seven fields
  in the shared order and no answer field. One sentence says the request
  closed before it was answered and was not approved, and the bottom
  border reads `Esc puts this card away`. Esc alone puts it away: Enter
  does nothing, so a late `y` and Enter sends and moves nothing, and no
  card waiting behind it comes forward without a key. The transcript's
  note that the gateway records it as refused is written when it is put
  away (`an_expired_card_holds_until_esc`,
  `crates/cli/src/commands/chat/frame_tests.rs`).
- The panels beside the transcript are one frame, a rule per section. The
  exec runtime wraps under its label with the mode on its line, the cost's
  spend and budget share a line, Ctrl+K sits on the Audit rule, and a Tools
  list that does not fit ends in `+N more`, with `/tools` on its rule. At
  120x24 every panel shows every line. One head reads `1 chain head`
  (`the_panels_are_one_frame`,
  `crates/cli/src/commands/chat/frame_tests.rs`).
- The sidebar cuts text only when it does not fit, with one `…`, and cuts
  a model name in its middle so its version stays. Times sit in a column
  at the right. `Ctrl+F search` and `Ctrl+N new chat` are hints at its
  top, and a search that matches nothing says so and that Esc clears it
  (`the_sidebar_uses_its_width`,
  `crates/cli/src/commands/chat/frame_tests.rs`).
- Under 120 columns Ctrl+B and Ctrl+F open the same conversations over the
  transcript: each agent with its model at the right edge, each
  conversation with its time there, the selection marked `>` and starting
  on the open conversation, and the search at the bottom. Ctrl+P opens the
  panels over it, side by side in as many columns as fit, two at 80 and
  three at 119, with `all six panels shown` on the bottom border; in a
  shorter window they scroll with the transcript's thumb and `↓ N below`
  (`ctrl_b_and_ctrl_f_open_the_same_conversations_overlay`,
  `the_panels_overlay_fits_its_columns_and_scrolls_when_short`,
  `crates/cli/src/commands/chat/frame_tests.rs`).
- Inside tmux, Ctrl+B is tmux's prefix by default and its first press does
  not reach the chat; `docs/cli.md` says to press it twice or rebind the
  prefix. No key changed.

### Fixed

- Ctrl+F in `wirken chat` no longer opens a search the screen does not
  show. Below the width the sidebar needs, it opened the search in a
  sidebar that was not drawn, so what was typed next went into it unseen
  until Esc. Under 120 columns it now opens over the transcript, with what
  is typed on screen (`the_search_is_on_screen_at_every_width`,
  `crates/cli/src/commands/chat/view.rs`).
- The approval card in `wirken chat` says in full how it is answered. Its
  last line, "Type y and Enter to approve; n, a reason, or anything else
  refuses." with the time left, was one line cut at the card's edge at every
  size, mid-word at 120 columns. It now wraps, at every size
  (`the_card_says_how_to_answer_it_in_full_at_each_size`,
  `a_card_without_room_for_its_last_line_takes_no_approval`,
  `crates/cli/src/commands/chat/view.rs`).
- Esc, Ctrl+U, Ctrl+A and Ctrl+E were missing from `/help` in `wirken
  chat`, and Ctrl+A and Ctrl+E from the key table in `docs/cli.md`; the
  docs table now also has the arrows, Backspace and Delete and the card's
  answers. A test holds `docs/cli.md` to every key and command the keys
  screen lists (`the_docs_name_every_key_and_command_the_keys_screen_lists`,
  `crates/cli/src/commands/chat/app.rs`).
- `wirken chat` scrolls with the arrow keys, the mouse wheel and the
  trackpad. Only PgUp and PgDn scrolled the transcript, which on a Mac
  laptop are Fn+↑ and Fn+↓, so a long reply could not be read back the way
  a terminal is scrolled; workshop participants could not find it. ↑ and ↓
  now scroll three rows, the chat turns on the terminal's alternate scroll
  so the wheel arrives as those keys, and mouse capture is not taken, so
  text is selected as before. Scrolled up, End returns to the latest row;
  at the latest row End is still the end of the draft
  (`arrows_scroll_the_transcript_and_move_the_search_selection`,
  `crates/cli/src/commands/chat/app.rs`).
- `wirken update` shows curl's progress bar while it downloads a release.
  curl was given `--progress-bar` and an inherited stderr, but the
  child was run with `output()`, which pipes stdout and stderr whatever the
  command was given, so the bar was captured and dropped and the download
  ran without one. curl's stderr is now read as it comes and passed on to
  the terminal, and kept so a failure still names what curl said, without
  the bar (`the_bar_is_drawn_and_an_error_still_names_the_status`,
  `what_curl_said_leaves_out_the_bar`, `crates/cli/src/commands/update/fetch.rs`).
- `wirken setup` asks again for an LLM endpoint the client would refuse,
  plain HTTP to a host other than this one, instead of saving it and
  leaving the first message to fail with "LLM endpoint must use HTTPS". The
  check is the client's own, `endpoint_refusal`, at every URL setup asks
  for (Ollama, NIM, Privatemode, a custom endpoint, a channel override) and
  on an organization's `provider.json`. `wirken run` does not start while an
  agent's endpoint or a channel override's is one, and names which, where it
  used to start and fail every message. Setup's Ollama version probe and
  model listing now go through the listing client, under the same rule and
  with no redirect followed. Reported by @kmq in #318
  (`setup_and_the_client_refuse_the_same_endpoints`,
  `crates/agent/src/llm.rs`;
  `setup_asks_again_for_an_endpoint_the_client_would_refuse`,
  `crates/cli/src/commands/provider_pick.rs`;
  `an_organizations_endpoint_is_checked_at_setup`,
  `crates/cli/src/commands/setup.rs`;
  `the_gateway_does_not_start_on_an_endpoint_no_message_could_use`,
  `crates/cli/src/commands/run.rs`;
  `no_listing_or_probe_goes_over_plain_http_to_another_host`,
  `crates/cli/src/commands/mod.rs`).

### Dependencies

- GitHub Actions: `ossf/scorecard-action` v2.6.0 and
  `github/codeql-action/upload-sarif` v4.39.4 in the Scorecard workflow,
  from #319.
- zeroize 1.9.2, rand 0.10.4, clap 4.6.9 with clap_derive 4.6.9, lru 0.19.1,
  toml 1.2.2 with toml_parser 1.1.7, uuid 1.29.3, http-body-util 0.1.5,
  hyper-util 0.1.21, tokio-rustls 0.26.6, zip 9.8.1, bytes 1.12.2 and
  serde-saphyr 2.2.0 with granit-parser 2.2.0 in the lockfile, and with them
  proc-macro2 1.0.107, quote 1.0.47 and syn 3.0.10, from #320. The rest of
  #320 stays out: slack-morphism 2.34 is held until the Slack adapter passes
  a live round-trip.
- shlex 2.0.1, from #320. 2.0 removes the deprecated `join` and `quote` and
  the unsound `DerefMut` on `Shlex`; `split`, the one function Wirken calls,
  is unchanged. Its one caller splits a Lyrik step's command into words
  (`lyrik_steps.rs`), not an `exec` for its tier, which the gate splits
  itself; the step-parsing tests in that file are its soak. shlex 1.3.0
  stays in the lockfile under a build dependency.
- rusqlite 0.43.0 with libsqlite3-sys 0.40.0, from #320. The bundled SQLite
  is 3.54.1 before and after, so no store's file format changes, and no
  Wirken code needed a change for it. Soaked on a data directory 3.5.2
  wrote: this build verifies its chain, lists its grants with the same
  expiries, and exports and searches it byte for byte as 3.5.2 does; a
  gateway of each version then wrote to the same stores in turn, and the
  chain of both verifies.
- capnp 0.28.2 and capnpc 0.28.1, from #320 (which named capnp 0.28.1). The
  schema is unchanged and no Wirken code needed a change. Soaked across
  versions: the 3.5.2 `wirken chat` against this gateway, and this chat
  against a 3.5.2 gateway, each through a turn with an approval card, and
  the hostile-model demo end to end.
- jiff 1.0.3, from #320 (which named 1.0.2). Wirken's own `wirken-time`
  formats and parses every stored timestamp, and its tests hold the text
  rows carry to what earlier builds wrote; jiff 1.0 changes no formatting or
  parsing, and its one rename that reached Wirken, `Zoned` to
  `ZonedDateTime`, is the Zirkel digest's date, which
  `digest_push_tests` in `crates/cli/src/commands/zirkel.rs` reach. jiff
  0.2.46 stays in the lockfile under slack-morphism 2.31.

### Deferred

- Dependabot alerts #26, #27 and #28, all against rustls 0.22.4 under
  serenity 0.12.5 in the Discord adapter, stay open as in 3.5.2. The fix for
  all three is serenity on rustls 0.23, held until the migrated adapter
  passes a live Discord round-trip.
- #322 (slack-morphism 2.34.0) is held, as it was in #320, until the Slack
  adapter passes a live round-trip.

## [3.5.2] - 2026-11-25

### Added

- A client of the proxy listener can present a JWT from the organization's
  identity provider in place of a hand-issued token, at `/v1` and at `/mcp`.
  An `oidc` block in `proxy.json` names the issuer, the audience and the
  maximum token lifetime; keys come from the issuer's discovery document and
  JWK set, fetched from the issuer's origin with no redirect followed, or
  from a pinned `jwks_file`. Public-key algorithms only. A verified JWT gets
  the grant set the operator mapped its claim value or its subject to with
  `wirken proxy identity`; one that matches no mapping gets nothing and one
  that matches two grant sets is refused. Ceilings are per subject. Each row
  of such a call carries `identity`: the issuer, the grant set, the `jti` and
  the subject as a keyed hash, or as issued with `record_subject`; never the
  JWT. A refused JWT is a `proxy_refused` row with one of seven `jwt_*`
  reasons. Wirken issues no identity and no token, and hand-issued tokens
  work as before
  (`crates/gateway/src/proxy_identity.rs`;
  `a_mapping_selects_one_grant_set_or_none`, `crates/gateway/src/proxy.rs`;
  `a_jwt_is_given_its_grant_set_and_its_rows_say_who_called`,
  `crates/cli/src/commands/proxy_server.rs`;
  `keys_are_fetched_from_the_issuers_origin_and_no_redirect_is_followed`,
  `crates/cli/src/commands/proxy_oidc.rs`;
  `crates/cli/tests/proxy_identity_commands.rs`;
  `crates/cli/tests/proxy_oidc_live_round_trip.rs`;
  [docs/proxy-identity.md](docs/proxy-identity.md)).
- Workshop exercises, each a page of commands to copy and then open
  questions: writing a permission policy and watching the gate allow, ask and
  refuse; reconstructing an agent's actions from the signed audit chain
  offline and breaking a copy of it; and red teaming the gate with the demo's
  scripted model ([docs/workshop/](docs/workshop/README.md)).

### Fixed

- `wirken chat` no longer waits for good after the gateway refuses its
  message. A message to a stopped agent was recorded as `message.refused`
  and nothing came back, so the chat stayed on "waiting for the reply" and
  Enter did not send, even after `wirken agents resume`. The gateway now
  sends the terminal an `inboundRefused` frame after the row, with the reason
  the row records (`agent_stopped`, or `channel_mismatch` for a message
  naming another channel); the chat shows it in the transcript and takes the
  next message. Other channels are not sent anything new
  (`a_message_to_a_stopped_agent_is_refused_at_the_terminal_and_the_next_goes_through`,
  `crates/cli/src/commands/run.rs`;
  `a_refused_message_ends_the_wait_and_the_next_one_is_sent`,
  `crates/cli/src/commands/chat/app.rs`).

### Deferred

- Dependabot alerts #26, #27 and #28, all against rustls 0.22.4 under
  serenity 0.12.5 in the Discord adapter, stay open as in 3.5.1. The fix for
  all three is serenity on rustls 0.23, held until the migrated adapter
  passes a live Discord round-trip.
- #320 (eighteen Cargo updates) is deferred whole, as #317 was: it carries
  0.x-minor and major bumps (rusqlite 0.43, capnp and capnpc 0.28, jiff 1.0,
  shlex 2.0) that take a soak cycle, and slack-morphism 2.34, a channel-adapter
  migration held until the Slack adapter passes a live round-trip.
- #319 (scorecard-action 2.6.0, codeql-action upload-sarif 4.39.4) touches
  CI only and ships in no binary; it lands after this release.

## [3.5.1] - 2026-11-23

### Operator notes

- One gateway serves a data directory. A second `wirken run` on a directory
  a running one holds refuses to start and names its process.
- `wirken sessions export` and `wirken sessions verify` refuse inside a
  Wirken `exec`, as `sessions search` does.
- A proxy archive's bucket credentials need an `--archive` binding to the
  endpoint's host. One stored with `--host` no longer opens the archive, and
  `wirken run` stops naming the command: `wirken credentials grant <NAME>
  --archive <host>`, then `wirken credentials revoke <NAME> --host <host>`.

### Security

- `http_request` cannot send a proxy archive's bucket credentials. They are
  bound to an archive destination, which is not a host `http_request` may
  send to (`an_archive_grant_is_not_a_host_grant`,
  `crates/vault/src/binding.rs`;
  [docs/proxy-archive.md](docs/proxy-archive.md)).
- `wirken sessions export` and `wirken sessions verify` refuse inside a
  Wirken `exec`. There they would read sessions, and an archive's bodies, to
  the agent that ran them
  (`crates/cli/tests/authority_commands_refuse_inside_exec.rs`).

### Changed

- The child process a Lyrik run starts on its child-process route gets a
  cleared environment: the base set, the proxy and certificate variables, and
  the directories and session keyring a program finds its own sign-in
  through. Nothing else of the environment `wirken lyrik` was started from
  reaches it (`the_child_gets_a_named_environment_and_nothing_else`,
  `crates/agent/src/runtime/plan_child.rs`;
  [docs/lyrik.md](docs/lyrik.md#cost-guard)).

### Added

- `wirken proxy archive redact --session <lane>` rewrites the rows of the
  session that hold a tool call's arguments and output, with the session's
  archived bodies. Each rewritten row is recorded by a signed redaction head
  with the hash it had, the operator and the reason, and the session still
  verifies. A search and an export then find nothing of what the rows held
  (`redacting_a_session_takes_its_tool_call_rows`,
  `crates/cli/tests/proxy_session_redaction.rs`;
  `several_redactions_in_a_session_with_several_heads_verify`,
  `crates/audit/src/tests.rs`;
  [docs/proxy-archive.md](docs/proxy-archive.md#redacting-a-session)).

- `wirken sessions search <text>` finds text across sessions: in the rows of
  agent-run and proxied sessions, and with an archive in the archived
  proxied bodies. Filters for agent, token, channel, tool, session and time;
  output as text or JSON. Each hit cites its session, row and chain hash. A
  row a redaction rewrote and a body whose key was destroyed are found by no
  search. The text kept for a body is encrypted under the body's own key in
  `proxy_archive_keys.db` and deleted with it. Operator only: it refuses
  inside a Wirken `exec`
  (`crates/cli/tests/sessions_search.rs`;
  `a_bodys_search_text_is_sealed_under_its_key_and_goes_with_it`,
  `crates/cli/src/commands/proxy_archive.rs`;
  `two_conversations_are_two_sessions_and_one_is_redacted_whole`,
  `crates/cli/tests/proxy_forwards_through_the_gateway.rs`;
  [docs/audit-cli.md](docs/audit-cli.md#wirken-sessions-search)).

- MCP endpoint on the proxy listener. A client Wirken does not run reaches
  MCP tools at `POST /mcp`, MCP over Streamable HTTP, with the proxy token it
  uses for inference. `wirken proxy token issue --mcp-server <server> --agent
  <agent>` grants a token signed MCP servers of an agent; the client is shown
  those servers' tools and no others. Each `tools/call` runs as the agent's
  own call: the stored-secret checks, the Tier 3 gate and the operator's
  pending queue, where an unanswered request is a denial. The tools a session
  is shown are recorded and fixed, and a call to a tool whose definition
  changed is refused. New rows `proxy_tools_listed`, `proxy_tool_call` and
  `proxy_tool_refused`; with an archive, the tool list and both bodies of a
  call are written to it, checked by `sessions verify` and redacted with the
  session; `sessions export --format atif` includes the calls
  (`crates/cli/src/commands/proxy_mcp.rs`; `a_client_tool_call`,
  `crates/agent/src/tests.rs`;
  `crates/cli/tests/proxy_mcp_live_round_trip.rs`;
  [docs/proxy-mcp.md](docs/proxy-mcp.md)).

### Deferred

- Dependabot alerts #26, #27 and #28, all against rustls 0.22.4 under
  serenity 0.12.5 in the Discord adapter, stay open as in 3.5.0. The fix for
  all three is serenity on rustls 0.23, held until the migrated adapter
  passes a live Discord round-trip.
- #317 (sixteen Cargo updates) stays deferred whole, as in 3.5.0.

## [3.5.0] - 2026-11-22

### Operator notes

Three changes can need operator action.

- `http_request` matches the port. A host in a skill's `egress.domains`, an
  `http.post_paths` entry and a credential's `--host` each mean port 443. A
  skill or credential that relies on another port needs it added to its
  entry as `host:port` (`wirken credentials grant NAME --host
  api.example.com:8443`).
- A provider base URL whose host is not ASCII needs its `xn--` form.
- An HTTP MCP server's calls follow no redirect. An entry whose URL redirects
  needs the server's real URL and a new signature (`wirken mcp sign`).

The inference proxy is off unless the data directory has a `proxy.json`.

### Security

- url 2.5.8 to 2.5.9, for RUSTSEC-2026-0592 (GHSA-hrj5-67jp-wqp9): a stack
  overflow in `Url::origin()` on a URL nested in many `blob:` prefixes.

### Added

- Inference proxy. With a `proxy.json` in the data directory, `wirken run`
  serves a listener that a client Wirken does not run points its model base
  URL at: OpenAI chat completions and Anthropic messages, streaming included,
  forwarded in the shape they arrive in, byte for byte, to the configured
  providers. Clients authenticate with a token from `wirken proxy token
  issue`, which names the upstreams and models it may use and carries call
  and spend ceilings. The provider key is read from the vault per call under
  the destination check agent calls get. Each call is a `proxy_request` and a
  `proxy_response` row with the SHA-256 of each body as exchanged; each
  refusal a `proxy_refused` row. Loopback unless `bind_beyond_loopback` is
  set (`a_chat_completion_is_forwarded_and_recorded_with_both_hashes`,
  `crates/cli/src/commands/proxy_server.rs`;
  `crates/cli/tests/proxy_forwards_through_the_gateway.rs`;
  [docs/inference-proxy.md](docs/inference-proxy.md)).

- The proxy listener serves TLS with `tls` in `proxy.json`, a certificate
  and key in PEM. A bind beyond loopback needs `tls` or
  `bind_beyond_loopback`. A forwarded call ends when the provider has sent
  nothing for `idle_timeout_secs` (300) and has no limit on its length
  (`a_listener_with_a_certificate_serves_tls_and_nothing_else`,
  `a_stream_that_goes_idle_is_ended_and_recorded_as_incomplete`,
  `crates/cli/src/commands/proxy_server.rs`;
  [docs/inference-proxy.md](docs/inference-proxy.md#tls)).

- A proxy session is one conversation. Calls with no `X-Wirken-Session`
  label are split by whether a request extends an earlier one of the token,
  each conversation on its own lane, so `sessions export` writes one
  trajectory for each. `wirken proxy sessions` lists them and `wirken proxy
  archive redact --session <lane>` redacts every body of one
  (`two_conversations_are_two_sessions_and_one_is_redacted_whole`,
  `crates/cli/tests/proxy_forwards_through_the_gateway.rs`;
  [docs/inference-proxy.md](docs/inference-proxy.md#sessions)).

- Write-once archive for proxied calls. `archive` in `proxy.json` writes each
  request and response body to an S3-compatible bucket under Object Lock,
  keyed by the hash on its row and encrypted before upload under a key of its
  own. `wirken proxy archive redact <sha256>` destroys a body's key: the
  object stays locked and cannot be read. `wirken sessions verify` on a proxy
  lane reads each archived body back and compares it with its row, exit 7 on
  a mismatch; `--skip-archive` checks the chain alone
  (`an_archived_body_is_encrypted_locked_and_found_by_its_hash`,
  `crates/cli/src/commands/proxy_archive.rs`;
  [docs/proxy-archive.md](docs/proxy-archive.md#write-once-archive)).

- `wirken sessions export <id> --format atif` writes a session, agent-run or
  proxied, as an ATIF v1.8 trajectory, checked against the format before it
  is written. Rewritten rows, replaced tool output and redacted bodies are
  exported as they stand now (`an_agent_session_exports_as_a_valid_trajectory`,
  `crates/audit/src/atif.rs`; `crates/cli/tests/sessions_export_atif.rs`;
  [docs/proxy-archive.md](docs/proxy-archive.md#exporting-a-session)).

- `inject` in a stdio MCP entry's `sandbox` block: one `vault:` credential the
  server never holds. Its container gets a placeholder and a plain-HTTP base
  URL on its own loopback; `wirken-mcp-proxy` maps the path, sets the header
  from the vault value and makes the HTTPS request to the one bound host. The
  server has no direct route to that host (`sandbox_egress_verdict` reason
  `injected_host`), each request is an `mcp_credential_injected` row with the
  credential's name, host, method and path, and each refusal an
  `mcp_inject_refused` row. `mcp_server_sandboxed` gains `secrets_injected`
  and `inject_host`. The gateway mints the placeholder and leak detection
  refuses content that carries it. The server still acts as the credential on
  the bound host. An entry without the block keeps its signature
  (`an_injected_server_holds_a_placeholder_and_its_request_carries_the_credential`,
  `crates/mcp-proxy/src/container.rs`;
  `the_credential_header_is_set_and_nothing_else_is_substituted`,
  `crates/mcp-proxy/src/inject.rs`;
  [docs/mcp.md](docs/mcp.md#injecting-a-credential)).

- A Lyrik run can use a plan sign-in. A run pin with `"auth": "plan"` on the
  `openai` provider takes its bearer from the sign-in's vault entry
  (`credential`, default `openai-plan`) and asks for no API key; per-walk
  entries change the model only. Its `llm_request` and `llm_response` rows
  carry step, model and tokens with null cost
  (`crates/cli/tests/lyrik_plan_sign_in.rs`;
  [docs/lyrik.md](docs/lyrik.md#cost-guard)). Plan sign-in was proposed by
  Tanmay Maka (@maka-tanmay).

- `estimated_cost_usd_micros` on the `llm_response` row of a plan call whose
  model the pricing table has: what the call's tokens would have cost at API
  rates. An estimate, apart from the cost fields, which stay null on a plan
  call ([docs/cost-monitoring.md](docs/cost-monitoring.md)).

- `run_ceiling_model_seconds` and `run_ceiling_model_calls` in `lyrik.json`:
  ceilings on a Lyrik run's model time and model calls, which need no price.
  A run on a plan sign-in starts with any one ceiling that can count its
  calls: either of these, or `run_ceiling_usd`, held there against the
  estimated cost and so needing a price entry for every pinned model. The
  sign-off banner, the run summary and `cost` in `findings.json` show each
  ceiling set and which one stopped the run, and for a plan run that nothing
  is billed and the estimate by step and model
  ([docs/lyrik.md](docs/lyrik.md#cost-guard)).

- A Lyrik walk can run on its own model. An entry in `.lyrik/config.json`
  keyed by a walk's name under `phases` (for example `phases.sink-walk`)
  overrides the `model` and `max_tokens` for that walk; the provider, base
  URL and credential stay the run's, so an entry naming a different provider
  is refused and a walk with no entry uses the run pin. Each distinct model
  is tool-call-probed before the run, fail-closed, and a walk's model is
  recorded on its `lyrik.walk.started` row. When a walk has its own model
  the sign-off summary adds a `models` line naming the model of each
  selected walk. Before this, every walk of a run
  used the one run-level pin (`walks_in_one_run_take_their_own_models`,
  `crates/cli/src/commands/lyrik.rs`;
  [docs/lyrik.md](docs/lyrik.md#lyrikconfigjson)).

- `llm_request` and `llm_response` rows carry `step`, the step of a run the
  call was made for, when the caller names one. A Lyrik run writes the walk's
  name on a walk's calls, `replay` on a replay's and `probe` on the preflight
  probe's, so a run's model calls can be told apart by walk on the chain. The
  field is absent on every other row, and rows written before it read as
  before (`model_call_rows_name_the_walk_they_were_made_for`,
  `crates/cli/tests/lyrik_walks_run_under_their_own_skills.rs`;
  [docs/audit-cli.md](docs/audit-cli.md)).

### Changed

- A provider's key is checked against the host the HTTP client connects to.
  A base URL that reads as one host and is sent to another, such as
  `https://a.example\@b.example/v1`, has no origin, and no key is sent for
  it. A provider destination with an empty origin is allowed by no binding. A
  base URL whose host is not ASCII needs its `xn--` form
  (`the_origin_is_never_a_host_other_than_the_one_the_request_goes_to`,
  `crates/vault/src/binding.rs`;
  [docs/credentials.md](docs/credentials.md#where-a-credential-may-go)).

- An HTTP MCP server's calls follow no redirect. A call goes only to the URL
  its entry names, and a redirect answer fails it with the target named. An
  entry whose URL redirects needs the server's real URL and a new signature
  (`http_transport_follows_no_redirect_and_names_the_target`,
  `crates/mcp-proxy/src/tests.rs`;
  [docs/mcp.md](docs/mcp.md#supported-transports)).

- A Tinfoil model listing goes through the attested, pinned client chat
  calls use, so the key is sent only after the enclave at the configured
  `base_url` is verified. The listing shows every model the enclave serves
  (`a_listing_sends_no_key_to_an_endpoint_that_is_not_attested`,
  `crates/agent/src/llm.rs`;
  [docs/configuration.md](docs/configuration.md#tinfoil)).

- No model provider request follows a redirect. A redirect answer fails the
  call, and the key, a Bedrock session token and the conversation go to the
  configured origin only (`an_anthropic_key_is_not_sent_where_a_redirect_points`
  and the three tests beside it, `crates/agent/src/llm.rs`).

- A model listing is sent to the provider's configured base URL, over HTTPS
  or to loopback, and follows no redirect. `wirken agents set --model list`
  sent an Anthropic or Gemini key to that provider's public endpoint whatever
  the agent's base URL was. `wirken setup` offers a stored key only where its
  entry allows the endpoint being set up
  (`a_listing_asks_the_configured_endpoint`, `crates/cli/src/commands/mod.rs`;
  `a_key_stored_for_another_origin_is_not_offered`,
  `crates/cli/src/commands/provider_pick.rs`).

- For `http_request` the port is part of every destination match. A host in
  `egress.domains`, an `http.post_paths` entry and a credential's `--host`
  each name port 443; another port is reached, posted to or handed a
  credential only where an entry names it as `host:port`
  (`wirken credentials grant NAME --host api.example.com:8443`). A listed
  host on another port was matched before. A skill or credential that relies
  on a non-443 port needs the port added to its entry
  (`http_request_reaches_a_listed_host_on_its_listed_port_only`,
  `crates/agent/src/egress.rs`; [docs/egress.md](docs/egress.md#the-http_request-gate)).

- A Tinfoil key is sent only to an origin its vault entry allows. A router
  the SDK's discovery lists is attested and used only when the key is granted
  to it (`wirken credentials grant tinfoil-api-key --provider tinfoil
  --base-url https://<router>`); otherwise it gets no key, a
  `credential_destination_refused` row names it, and the enclave at the
  configured `base_url` is attested and used. The SDK itself is handed no key
  (`a_discovered_origin_the_key_is_not_bound_to_is_refused_with_a_row`,
  `crates/cli/src/commands/run.rs`;
  [docs/configuration.md](docs/configuration.md#tinfoil)).

- `exec` containers, MCP server containers and egress sidecars run with the
  `none` log driver, so the container runtime keeps no copy of their stdout
  or stderr. Their output is read over an attach made before the start; an
  MCP server's stderr tail in the gateway log comes from there
  (`a_started_server_has_no_daemon_side_log`,
  `crates/mcp-proxy/src/container.rs`; [docs/mcp.md](docs/mcp.md#restarts)).

- A Lyrik finding merged from several walks takes the strongest evidence any
  of them earned. Its reproductions are looked up under each member's own
  `stable_id` (`merged_from`), and `evidence_source` names the walk and the
  reproduction, with the trace. The merge had kept the first walk's evidence
  (`a_merged_finding_keeps_the_strongest_evidence_of_its_sources`,
  `crates/cli/src/commands/lyrik.rs`).

- An `exec` inside a Lyrik run's sign-off envelope is no longer refused as
  `arguments too long to show for approval`. The sign-off decides it and
  nothing is shown, so there is no card to cut; the whole command is on the
  chain ([docs/permissions-and-identity.md](docs/permissions-and-identity.md)).

- What a Lyrik reproduction's command showed is read from the step's runs
  since it last wrote a file the command names. A run of a harness from
  before the walk rewrote it no longer decides the outcome
  (`a_run_of_a_harness_before_it_was_rewritten_is_not_counted`,
  `crates/cli/src/commands/lyrik_steps.rs`).

- The Lyrik tracer follows a reproduction whose command is `python3 -I
  <harness>`, and traces it with `-I`. It was left untraced, which held the
  finding at `static_confirmed`
  ([docs/lyrik-brocards.md](docs/lyrik-brocards.md#execution-evidence)).

- `lyrik.walk.completed` and a fix step agent's record say `turn_ended` where
  they said `success`: the walk's or agent's turn ended with a reply, inside
  the round limit and with no error. The row said `success` for a walk that
  staged nothing (`model_call_rows_name_the_walk_they_were_made_for`,
  `crates/cli/tests/lyrik_walks_run_under_their_own_skills.rs`).
- A per-walk Lyrik run no longer asks before each `exec`. A walk's and a
  replay's commands run inside one sandbox envelope: the target mounted
  read-only, the walk's own staging directory the only one writable, another
  walk's staging directory hidden, no network. The sign-off summary states it
  on an `envelope` line and the one sign-off approves every `exec` inside it;
  each command still gets its `permission_approved` row, with `approved_by`
  `lyrik-signoff`. A walk's file tools are held to the same: writes outside
  its own staging directory are refused, as are reads of another walk's
  staging beyond the record files `staging/index.json` lists. The single call
  and the fix step ask for each command as before
  (`crates/cli/tests/lyrik_exec_envelope.rs`;
  [docs/lyrik.md](docs/lyrik.md#the-exec-envelope)).

- A per-walk Lyrik run asks the `exec` sandbox what it has before the walks
  are staged, and tells the walks. A walk is no longer offered an interpreter
  the image lacks, is told which binaries its commands would need are not
  there, and is told when the sandbox shell does not expand braces. The
  answer is on the run's log as `lyrik.sandbox.probed`. The walks were
  staged before the sandbox was asked, so a Python target on the default
  image was offered `python3`
  (`a_walk_is_told_what_the_sandbox_lacks_before_it_starts`,
  `crates/cli/tests/lyrik_exec_envelope.rs`).

- Lyrik findings carry one of three evidence states, `reasoned`,
  `static_confirmed` and `observed`, as `evidence` on each finding and on its
  reproductions in `findings.json` and on ledger records. `observed`, and
  `reproduced` on `lyrik.replay.completed`, are said only when the runner's
  own traced run of the reproduction shows the marker and a line of the cited
  function executing; the trace is carried as `execution`. A harness that reads
  or parses the source and prints the marker is `static_confirmed`, as is any
  harness the tracer cannot follow: only `python3 <harness>` against a cited
  `.py` file is traced. `static_confirmed` settles nothing and is not carried.
  A finding or rejection stored in a ledger as `observed` by an earlier build
  is rewritten as `static_confirmed` when the ledger is read. A replay
  rejection is `observed` only with a trace too
  (`crates/cli/tests/lyrik_evidence_states.rs`;
  [docs/lyrik-brocards.md](docs/lyrik-brocards.md#execution-evidence)).

- The tool rounds a Lyrik walk's turn gets are an operator setting,
  `walk_tool_rounds` in the data directory's `lyrik.json`, with the 20 it was
  fixed at as the default. The staged walk text states the number and
  `lyrik.dispatch.started` records it
  (`a_walks_round_limit_is_the_operators_setting`,
  `crates/cli/tests/lyrik_walks_run_under_their_own_skills.rs`).

### Fixed

- A command a Lyrik reproduction or step record names is looked for among the
  simple commands of each line the step ran, split on `;`, `&&`, `||` and
  pipes and compared word for word, redirections aside. A harness run as
  `python3 h.py; echo "EXIT:$?"` is the recorded `python3 h.py`. Its exit
  status, which the line's does not give, is taken from the other run of the
  command when that run was of the command alone, and the entry says so in
  `exit_status_from`. A step record's command is matched among its own
  walk's calls, which `assistant_tool_calls` rows now name in `step`. A
  command was matched as a whole line, so a walk that appended an `echo`
  had its reproduction read as `not_run`
  (`a_command_run_inside_a_longer_line_is_the_command_that_ran`,
  `crates/cli/src/commands/lyrik_replay.rs`).
- `executionSuccessful` on a Lyrik SARIF report is `false` when a walk of the
  run was stopped at the tool round limit or the cost ceiling, or its turn
  failed. It was `true` on every report
  (`execution_successful_is_false_when_a_walk_stopped_short`,
  `crates/cli/src/commands/lyrik_sarif.rs`).
- What a Lyrik reproduction and its replay showed is read from the run's
  chain: the result recorded for the walk's own `exec` of the record's
  command and for the replay's. `outcome`, `agreement`, the rule 8 rejection,
  a finding's evidence state and `status` on `lyrik.replay.completed` rest on
  those results. A command with no `exec` call that ran is `not_run`
  (`blocked` for a replay), and one with no marker line is `inconclusive`.
  What a walk or a replay wrote in its record is carried as `claimed` and
  decides nothing. These were taken from the records, so a walk that wrote
  `reproduced` and a replay that wrote the same agreed with nothing run
  (`outcomes_come_from_the_recorded_runs_and_not_from_the_records`,
  `crates/cli/src/commands/lyrik_replay.rs`;
  `crates/cli/tests/lyrik_replay_status.rs`).
- The sandbox probe of a per-walk Lyrik run covers the tools a walk reaches
  for, not only the ones the run offers: `rg`, `grep`, `find`, `jq` and
  `sha256sum` on every run, and others a selected walk's text names. A walk is
  told each one the image lacks with what to use in its place. The note that
  the shell does not expand braces no longer shows a command that uses them
  (`a_walk_is_told_what_the_sandbox_lacks_before_it_starts`,
  `crates/cli/tests/lyrik_exec_envelope.rs`).
- A command a Lyrik run's sign-off approves records the sign-off as its
  approval surface: `approved_via` is `{"kind":"grant","grant":"<action key
  of the sign-off row>"}`, a new surface kind for a call an earlier grant of
  the session covered. It said `stdin`, though nothing was asked at the
  terminal for it (`crates/cli/tests/lyrik_exec_envelope.rs`).
- A command a Lyrik step record cites is matched against the commands that
  ran word by word, as a shell splits them, and with or without a leading
  `cd <dir> &&`. It was matched as text, so `grep -n 'subprocess' agent.py`
  cited for `grep -n subprocess agent.py` was marked `not_executed`
  (`a_cited_command_matches_what_ran_whatever_the_quoting`,
  `crates/cli/src/commands/lyrik_steps.rs`).
- A Lyrik citation is `resolved` only when the cited line holds the text the
  finding quotes in `location.quote`. A quote found on exactly one other line
  of the file moves `line_start` to it and records `corrected_from`; one found
  nowhere or on several lines is status `mismatch`; a finding with no quote is
  `unquoted`. An `origin` naming a function is held to the line that defines
  it. `findings.json` counts `corrected`, `mismatch` and `unquoted`. A
  citation resolved on the file and line existing, so a finding could cite
  line 26 for code on line 29 and read as resolved
  (`crates/cli/tests/lyrik_citation_quotes.rs`).
- A step record that names a command as its `check` is held to the run's
  chain. A command with no `exec` row that ran is marked `check_status`
  `not_executed` on the record in `findings.json`, logged as
  `lyrik.step.check_not_executed` and counted as `checks_not_executed` in the
  walk's funnel; one that ran is marked `executed`. A walk could cite a
  search it never ran and the record was carried as written
  (`crates/cli/tests/lyrik_cited_commands.rs`).
- `lyrik.replay.completed` reports what the replay found. `status` is the
  outcome the replay recorded, `reproduced`, `not_reproduced` or `blocked`,
  with what it saw as `observed`; `no_record` when the replay ended without
  writing its file, and `transient_failure` when its turn failed. It said
  `success` whenever the turn finished, including for a replay whose command
  could not run (`crates/cli/tests/lyrik_replay_status.rs`).
- A Lyrik walk or replay whose turn ended in an error, for example at the
  tool round limit, reports the calls refused in that turn: `denials` and
  `skipped` on `lyrik.walk.completed`, `skipped` on `lyrik.replay.completed`.
  They were left out, so the row said `denials: 0` beside `permission_denied`
  rows on the chain. `denials` on `lyrik.dispatch.completed` now counts the
  replays' refused calls with the walks'
  (`a_walk_stopped_at_the_round_limit_reports_its_refused_calls`,
  `crates/cli/tests/lyrik_walks_run_under_their_own_skills.rs`).
- The WebChat session list writes `last_activity` in the text form every
  other timestamp has (zero, three, six or nine fractional digits and a
  `Z`). Since 3.4.0 it was written by the time library's own serializer,
  which drops trailing zeros, and compiled only because another dependency
  switched that serializer on.

### Deferred

- Dependabot alerts #26, #27 and #28, all against rustls 0.22.4 under
  serenity 0.12.5 in the Discord adapter, stay open as in 3.4.1. The fix for
  all three is serenity on rustls 0.23, held until the migrated adapter
  passes a live Discord round-trip.
- #317 (sixteen Cargo updates) is deferred whole. It carries the major bumps
  jiff 1.0.1 and shlex 2.0.1, the 0.x minors rusqlite 0.43.0, capnp and
  capnpc 0.28.1, and slack-morphism 2.34.0, which take a soak cycle or a
  live round-trip, and its checks do not pass.

## [3.4.1] - 2026-11-18

### Operator notes

- Nothing in this release needs a configuration change or a migration.
- A Lyrik run in per-walk mode now writes `.lyrik/ledger/` in the target and
  reads it on the next run. Commit it or ignore it as the team prefers;
  delete it to start over.
- A repeat Lyrik run on unchanged code lists the findings an earlier run
  observed, marked `carried`, and does not check them again.
- Three new settings in the data directory's `lyrik.json`, none required:
  `walk_continuations` (turns a walk gets after a reply cut off at the
  output limit, default 2), `transport_retries` (times a walk's provider
  request that got no response is sent again, default 2) and
  `run_ceiling_usd` (the most a run may spend; none by default).
- A Lyrik run has no cost limit unless `run_ceiling_usd` is set. The sign-off
  banner says which, and says when the run's model has no price entry.
- Calls to Anthropic's Mythos 5.2 now record a cost and count against a USD
  budget ceiling.

- Recorded cost for Anthropic's Opus 4.5 and Opus 4.7 falls to a third. A
  USD budget ceiling on such an agent is reached later for the same traffic.
- Calls to the models added to the pricing table now record a cost and
  count against a USD budget ceiling.

### Fixed

- Anthropic's Opus 4.5 and Opus 4.7 are priced at $5 input and $25 output
  per million tokens, where the table had $15 and $75. Found by Matthew
  Busel (@Mattbusel).

- The Bedrock rows are keyed by the ids Bedrock uses, where the two rows the
  table had matched no call. Opus 4.7 on Bedrock is priced at $5 and $25
  under the `global.` id and at $5.50 and $27.50 under the regional ids,
  where the table had $15 and $75; Sonnet 4.5 is $3 and $15 global and
  $3.30 and $16.50 regional.

### Lyrik 1.0.1

Lyrik's version is 1.0.1: the first line of the
sign-off summary, `lyrik_version` in `findings.json` and on the
`lyrik.run.started` row. The pinned findings schema is unchanged. What
changed is under Added below: results built from staged records with
continuation after a cut-off reply, the ledger with claim registration and
carried findings, the per-walk run summary and its `walk_summary`,
`claims_refused`, `ledger_refused`, `carried` and `cost` fields in
`findings.json`, the cost ceiling and cache check, transport retries, and the
`incomplete` walk status.

### Added

- A Lyrik walk no longer depends on its last reply. Each walk writes every
  finding to its staging directory when the finding is established and ends
  with a short summary; the runner builds `findings.json` from the staged
  records. When a reply is cut off at the output token limit the runner keeps
  what is staged, records the walk as truncated with the count kept, and
  sends a continuation turn that names the kept records. The operator caps
  continuations with `walk_continuations` in the data directory's
  `lyrik.json`, default 2. A walk reads another walk's output through
  `staging/index.json`, which the runner rewrites after every turn
  (`a_truncated_walk_keeps_what_is_staged_and_resumes`,
  `continuations_stop_at_the_operator_cap`,
  `crates/cli/src/commands/lyrik_walks.rs`;
  [docs/lyrik.md](docs/lyrik.md#staged-results-and-truncation)).

- Lyrik keeps a ledger of what earlier runs established about a target,
  under the target's `.lyrik/ledger/`: one record per claim with the claim,
  file and line, commit, a hash of the file content, whether it was observed
  by an executed run or only reasoned, and the run that produced it. Records
  come from a run's findings, rejections and fix arm results. Each walk is
  handed, before it starts, the full records for the files of the run's
  scope and a compact index of the rest, which it reads by id. A walk
  registers a claim (class, file, line) before it works on it, and a claim
  that repeats an observed record is refused there, with a pointer to the
  record and its run; a staged finding that repeats one is refused again when
  results are put together. A reasoned record is context and may be
  re-examined; a record whose file has changed is marked stale and blocks
  nothing. A `--bench` run does not use the ledger. The run prints, per
  walk, findings staged, truncations, claims registered and what was refused
  at registration and at aggregation, and `findings.json` carries it as
  `walk_summary`
  (`registering_a_settled_claim_is_refused_before_any_work`,
  `a_check_that_duplicates_an_observed_record_is_refused_with_a_pointer`,
  `a_walk_is_handed_full_records_for_its_area_and_an_index_of_the_rest`,
  `a_record_whose_file_changed_is_stale_and_blocks_nothing`,
  `crates/cli/src/commands/lyrik_ledger.rs`;
  [docs/lyrik.md](docs/lyrik.md#the-ledger)).

- A ledger claim matches a settled record by place: the same file within two
  lines, whatever class the walk named. Such a claim is refused with the
  record quoted; a walk whose claim is a different defect registers again
  naming the record and saying how, which is accepted, recorded and counted
  in the run summary. A run's `findings.json` and SARIF carry the settled
  findings for the run's scope, each marked `carried` with the run that
  established it, so a repeat run on unchanged code does not read as empty;
  stale records are not carried
  (`a_claim_at_a_settled_place_is_refused_whatever_class_it_names`,
  `settled_findings_in_scope_are_carried_and_stale_ones_are_not`,
  `crates/cli/src/commands/lyrik_ledger.rs`).

- A cost guard for Lyrik runs. `run_ceiling_usd` in the data directory's
  `lyrik.json` is a ceiling on a run's recorded cost: when it is reached the
  run ends its walks, starts no replay or fix step, keeps staged findings and
  exits zero. There is none by default. The sign-off banner shows the
  ceiling or that none is set, and says before the run starts when the model
  has no price entry. From the third model call on, a run that is sending
  its conversation uncached (more than half of at least 10,000 prompt
  tokens) prints a warning with the tokens and the estimated extra cost,
  writes a `lyrik.cost.cache_warning` row and repeats it in the summary.
  Every run ends with its cost, also in `findings.json` under `cost`.
  Findings carried from the ledger are their own count in the funnel,
  `merged.carried`, beside `kept`
  (`carried_findings_are_counted_in_the_funnel_beside_kept`,
  `crates/cli/src/commands/lyrik.rs`;
  `a_session_with_caching_disabled_triggers_the_warning`,
  `the_run_ceiling_is_reached_on_recorded_cost`,
  `the_banner_shows_the_ceiling_and_a_missing_price_entry`,
  `crates/cli/src/commands/lyrik_cost.rs`;
  [docs/lyrik.md](docs/lyrik.md#cost-guard)).

- A Lyrik walk's provider request that fails in transport is sent again,
  `transport_retries` times in the data directory's `lyrik.json`, default 2.
  A walk stopped at the tool round limit is recorded as `incomplete` with the
  limit it reached, where it was a transient failure, and its staged findings
  are kept (`a_request_that_fails_in_transport_is_sent_again`,
  `crates/agent/src/tests.rs`; `a_failed_turn_keeps_its_staged_findings`,
  `crates/cli/src/commands/lyrik_walks.rs`).

- Anthropic's Mythos 5.2 is in the pricing table at $8 input and $40 output
  per million tokens, and it and Fable 5.2 carry Anthropic's listed cache
  prices: $10 for a five-minute cache write, $16 for a one-hour one and
  $0.20 for a cache read. A pricing row can now list a model's own cache
  prices; the multipliers (writes at 1.25 times input, reads at 0.1 times
  unless the row sets another) remain as the estimate for a row that lists
  none. A cache write is priced at the five-minute lifetime, the one Wirken
  requests, and the request and the price now read that lifetime from one
  place (`mythos_and_fable_5_2_pay_their_listed_cache_prices`,
  `a_cache_write_is_priced_at_the_lifetime_wirken_requests`,
  `crates/audit/src/pricing.rs`; `requested_cache_control`).

- The pricing table lists the current Anthropic, OpenAI and Gemini models
  (`crates/audit/src/pricing.toml`). A model absent from it recorded no
  cost. Anthropic's 4.5 models are listed under their dated ids as well as
  their aliases. The missing rows were reported by Matthew Busel
  (@Mattbusel) in #313.
- A pricing row can carry a price that starts on a date. The Gemini models
  with an announced increase are priced at the new rate from that date.
- A pricing row can set its cache read rate, and a second tier for a model
  priced by prompt length. Cache reads on Anthropic's Opus 5.5 and Sonnet
  5.5 are priced at 0.05 times input and on Fable 5.1 at 0.025 times. Haiku 5.5, the OpenAI models with a long-context price and Gemini
  2.5 Pro and 3.1 Pro pay the higher input and output prices on a call
  whose whole input is over the threshold
  (`a_long_prompt_pays_the_second_tier`, `crates/audit/src/pricing.rs`;
  [docs/cost-monitoring.md](docs/cost-monitoring.md)). The Opus 5.5 cache
  read rate was reported by Matthew Busel (@Mattbusel) in #313.

### Deferred

- Dependabot alerts #26, #27 and #28, all against rustls 0.22.4 under
  serenity 0.12.5 in the Discord adapter, stay open as in 3.4.0. The fix for
  all three is serenity on rustls 0.23, held until the migrated adapter
  passes a live Discord round-trip.

## [3.4.0] - 2026-11-17

### Operator notes

- Nothing in this release needs a configuration change or a migration.
  Existing `sandbox.json`, `budget.json`, `lyrik.json` and
  `.lyrik/config.json` files load as before, and the audit chain gains
  optional fields only.
- Recorded cost rises for Anthropic calls that use the prompt cache, because
  cached tokens are now priced. A USD budget ceiling on such an agent is
  reached sooner for the same traffic.
- An Anthropic reply may now use up to 16,000 output tokens where the limit
  was 4096.
- A tool call in a reply the provider ended as a refusal no longer runs and
  no longer raises an approval prompt. The model is told the call was
  withheld. Ollama and the subscription-plan path report no refusal, so
  nothing changes there.
- The exec sandbox keeps its limits of 512 MB, 256 processes and 300 seconds
  unless the data directory's `sandbox.json` sets `memory_mb`, `pids_limit`
  or `timeout_secs`. No file in a target or a skill can set them.
- Every `fixes` entry with `verdict: "fix"` written by Lyrik 2.5.1 through
  3.3.1 is unverified. Treat it as an unchecked patch.
- In a Lyrik defender run the operator is asked once per finding to approve
  the runner's plan of commands, where each command was asked before.
  Commands an agent originates are still asked one by one.
- A consumer pinned to `schema-v1.1` keeps validating a `findings.json`
  whose findings are all `auth` or `injection`. A document with a finding of
  another class is written as schema 1.2.
- A Lyrik run on a repository that tracks agent configuration with a
  start-up command now reports a finding for it.

### Security

- The output of an `exec` call is cut at a character boundary. The cut at
  32,000 bytes was made at that byte whatever it held, and a cut inside a
  multi-byte character panicked the task running the call, on the host
  path and in a container alike. A command printing more than 32,000 bytes
  of non-ASCII text was enough. The join of stdout and stderr is now one
  function for both paths
  (`exec_output`, `crates/agent/src/sandbox.rs`; the cut is exercised in
  `the_marker_is_read_from_stdout_only_as_exec_records_the_streams`,
  `crates/cli/src/commands/lyrik_fix_arms.rs`).

- block-buffer 0.12.0 to 0.12.1, for GHSA-qwgh-2vcv-g2f7: a caught panic
  inside a hash or cipher block callback could leave the buffer position
  corrupt. The crate is in the shipped binary under `digest` 0.11 and
  `cipher` 0.5. The advisory has no RustSec id, so `cargo deny` did not
  report it.

### Lyrik 1.0.0

Lyrik now has a version of its own, apart from the Wirken version that
carries it. This release is Lyrik 1.0.0, and the Lyrik entries under Added,
Changed and Fixed below are what it contains.

- The version is the first line of the sign-off summary
  (`Lyrik 1.0.0 run <id> on <target>`), a `lyrik_version` field at the top
  of `findings.json`, and a `lyrik_version` field on the
  `lyrik.run.started` row beside `driver_version`, which stays the Wirken
  version. The `findings.json` field is outside the pinned schema, and a
  consumer pinned to `schema-v1.1` or `schema-v1.2` validates as before
  (`findings_and_the_run_started_row_carry_the_lyrik_version`,
  `crates/cli/src/commands/lyrik.rs`).
- What the number covers: the tag-pinned findings schema is stable and has
  its own version. Subcommands, flags, run output and the fields outside
  the pinned schema may change in any Wirken minor release, and the Lyrik
  version changes when they do.

### Added

- A model-time ceiling on the per-agent budget. `ceiling_model_seconds` on a
  `budget.json` entry caps the wall-clock seconds the agent's model calls
  take in the window, under the entry's `alert` or `block` mode. The gateway
  times each call itself, so the ceiling holds for a provider with no price,
  where a USD block never trips. Failed, timed-out and abandoned calls are
  charged for their elapsed time. A block refuses the next model call before
  its request row, mid-turn included, with a message naming the model-time
  limit. The `budget_exceeded` row for this ceiling carries an optional
  `model_time` object; a USD row is unchanged. An entry may omit
  `ceiling_usd_micros` when it sets `ceiling_model_seconds`, and an `alert` or
  `block` entry that sets neither is refused at gateway start. Existing
  `budget.json` files, the USD ceiling and its rows behave as before; a
  `budget.db` from an earlier release is migrated in place. The chat and
  WebChat status show the ceiling
  (`a_block_on_model_time_refuses_a_call_to_an_unpriced_provider`,
  `an_unpriced_call_is_charged_its_time_and_the_next_is_refused`,
  `a_budget_with_both_ceilings_reports_the_one_reached`,
  `crates/agent/src/tests.rs`; [docs/cost-monitoring.md](docs/cost-monitoring.md#model-time)).

- Lyrik's defender fix step checks each fix in five arms and records it as a
  `candidate fix`. Beside the original reproduction in a baseline and a
  patched copy, and again with the patch taken out: `variant` (proofs of concept by other paths to the same
  sink; one that works on the patched code rejects the fix as partial),
  `root_cause` (a patch on the sink with the origin elsewhere is a
  `symptom_patch` and is rejected), `relocation` (a re-walk of everything
  reachable from the patched functions, with a bounded fuzz run where a
  harness exists) and `functionality` (the project's suite before and after
  with coverage of the patched files, and a benign-input differential). Each
  arm is `pass`, `fail`, `inconclusive` or `not_run`, and says whether it
  rests on executed commands or a model's reading; a model's reading cannot
  pass an arm. The record also carries `fix_locality`, `root_cause_claim`
  with its evidence state, `untested_paths`, `class_open_sites`, the model,
  and the paths to re-run everything. A patch placed at
  `.lyrik/fix-patches/<slug>.patch` is checked in place of one Lyrik writes.
  Findings may carry `origin`. `fix` in `.lyrik/config.json` names the test
  and coverage commands ([docs/lyrik.md](docs/lyrik.md#defender-fix-step);
  `crates/cli/src/commands/lyrik_fix_arms.rs`).

- Findings schema 1.2, tagged `schema-v1.2`: a finding of any class is kept.
  `framing` and the `stable_id` framing segment are any class name
  (`[a-z][a-z0-9_]*`), where 1.1 named `auth` and `injection`. Nothing else
  changed, so a 1.1 document is a valid 1.2 document, and `schema-v1.1` is
  untouched. The runner writes `schema_version` as the lowest version the
  document fits: `1.1` when every finding is `auth` or `injection`, `1.2`
  otherwise. `wirken lyrik validate` accepts both, and SARIF output carries a
  rule for any class a run's findings have
  (`a_walk_finding_of_a_class_outside_1_1_is_kept`,
  `crates/cli/src/commands/lyrik.rs`;
  [docs/lyrik.md](docs/lyrik.md#findings-schema-12)).

- `sandbox.json` takes three optional exec limits: `memory_mb`, `pids_limit`
  and `timeout_secs`. Absent, the limits are what they were: 512 MB, 256
  processes and 300 seconds per command. They are read from the data
  directory's `sandbox.json` only; a target's `.lyrik/config.json`, a skill
  and a tool call's arguments cannot set or raise them. A value that is not
  a positive whole number is refused. With a limit off its default,
  `wirken lyrik run` names the limits in its sign-off summary, the
  `lyrik.run.started` row carries `sandbox_limits`, and each `exec` result
  row carries `limits` inside `sandbox`; all three are absent under the
  defaults (`load_sandbox_config_reads_the_exec_limits`,
  `exec_limits_come_only_from_the_data_directory`,
  `crates/cli/src/commands/mod.rs`;
  [docs/sandbox-properties.md](docs/sandbox-properties.md)).

- A reply the provider ends as a refusal is not acted on, for every agent.
  None of its tool calls is dispatched: each gets a `withheld` result on the
  chain naming the mapped stop reason and the provider's own word, the model
  receives the same result, and no approval is asked, because the call never
  reaches the permission gate. The last call of a reply cut off at the output
  token limit is withheld the same way. A refusal is seen where the provider
  reports one: Anthropic, OpenAI-compatible endpoints, Gemini and Bedrock.
  Ollama and the subscription-plan path report none
  (`no_tool_call_of_a_refused_reply_is_dispatched_or_asked_about`,
  `crates/agent/src/tests.rs`;
  `a_call_in_a_refused_or_cut_off_reply_is_withheld_before_the_gate`,
  `crates/agent/tests/hostile_corpus.rs`;
  [docs/security-properties.md](docs/security-properties.md)).

- Lyrik takes a reproduction supplied by the operator for a finding, at
  `.lyrik/fix-reproductions/<slug>.sh` or `.py`: read once at run start,
  hashed on the record, a regular file only. The runner runs it in the
  baseline copy and records `confirmed`, `not_shown` or `inconclusive` under
  `supplied_reproductions`; only an observed run that shows the defect makes
  the finding confirmed
  (`a_supplied_reproduction_is_confirmed_only_by_an_observed_run`,
  `a_supplied_reproduction_is_read_once_hashed_and_only_a_regular_file`,
  `crates/cli/src/commands/lyrik_fix.rs`;
  [docs/lyrik.md](docs/lyrik.md#how-to-supply-a-reproduction)).

- Lyrik reports tracked agent configuration that runs a program when a
  session starts in a checkout, and tracked symlinks that resolve to it, as
  findings of class `agent_config` with the file and the declared command.
  The files are read; nothing they declare is run
  (`tracked_hooks_helpers_and_tool_servers_are_reported_with_their_commands`,
  `a_tracked_symlink_that_resolves_to_agent_configuration_is_reported`,
  `crates/cli/src/commands/lyrik_agent_config.rs`;
  [docs/lyrik.md](docs/lyrik.md#agent-configuration-in-the-scanned-repository)).

- The Anthropic `max_tokens` default for non-streaming calls is 16,000, up
  from 4096. A reply that writes a file or a patch in one tool call did not
  fit in 4096 and was cut off; the other providers keep the 4096 default. A
  Lyrik model pin's `max_tokens` still overrides it
  (`every_provider_shape_is_read_into_one_vocabulary` checks the default,
  `crates/agent/src/tests.rs`; `ANTHROPIC_DEFAULT_MAX_TOKENS`,
  `crates/agent/src/llm.rs`).

- The fix step shows the commands its runner composes for one finding's arms
  as a single plan and asks once; the grant covers exactly those command
  strings, for that finding, in that run, and is held in memory only. A
  command an agent writes is still asked on its own. Each command that ran
  under the grant has its own `permission_approved` row, approved by
  `lyrik-fix-plan`, and `lyrik.fix.plan` records the plan and what ran under
  it (`a_plan_grant_covers_exactly_its_command_strings`,
  `crates/cli/src/commands/stdin_approval.rs`;
  `the_plan_is_the_runner_composed_commands_of_one_finding_and_no_others`,
  `crates/cli/src/commands/lyrik_fix.rs`).

- The relocation arm fails only on a security defect the patch newly shows or
  moves: a candidate's proof has to show it in the patched copy and not in
  the baseline. A functional regression (something that worked before the
  patch and does not after, such as a cluster that no longer forms) is read
  by the functionality arm instead, under the `regression` candidate kind
  (`a_functional_regression_fails_functionality_and_not_relocation`,
  `crates/cli/src/commands/lyrik_fix_arms.rs`).

- A variant still open in the patched copy only because its script sets a
  setting the run declares an explicit opt-out of the control
  (`fix.explicit_opt_outs` in `.lyrik/config.json`) is recorded as
  `open_by_configuration` and does not fail the variant arm
  (`a_variant_open_under_an_operator_declared_opt_out_does_not_fail_the_arm`,
  `crates/cli/src/commands/lyrik_fix_arms.rs`;
  `a_variant_under_a_declared_opt_out_is_open_by_configuration_on_the_record`,
  `crates/cli/src/commands/lyrik_fix.rs`).

- When findings of one run share an origin or an invariant and each one's own
  patch was rejected as partial, the runner applies the patches together to
  one copy and runs the arms on the union, recording a combined fix record in
  `combined_fixes` that names the member findings. No agent takes part and no
  patch is merged (`the_union_of_two_partial_patches_is_judged_on_its_own_runs`,
  `partial_fixes_that_share_an_origin_or_an_invariant_are_grouped`,
  `crates/cli/src/commands/lyrik_fix.rs`).

- The `llm_response` row carries `stop_reason`, the provider's own account of
  why the reply ended: `end_turn`, `tool_use`, `max_tokens`, `refusal`,
  `stop_sequence` or `other`, read from Anthropic, OpenAI-compatible, Gemini,
  Bedrock and Ollama replies. Optional and additive: absent where the
  provider reports none and on existing rows. The row also carries
  `stop_reason_raw`, the provider's own word before mapping (`length`,
  `content_filter`, `MAX_TOKENS`), so a mapped value can be checked against
  its source. A tool call at the end of a
  reply cut off at the output token limit does not run on the arguments that
  arrived; its result row says `withheld` and names the stop reason and the
  limit
  (`a_tool_call_cut_off_at_the_output_limit_is_recorded_as_truncated_and_does_not_run`,
  `a_refusal_is_on_the_row_as_a_refusal`,
  `every_provider_shape_is_read_into_one_vocabulary`,
  `crates/agent/src/tests.rs`; [docs/cost-monitoring.md](docs/cost-monitoring.md)).

- Lyrik's variant arm reads variants from the runs on the session log. Every
  other confirmed reproduction of a finding is a variant the runner runs
  itself, in the baseline and the patched copy, through the same gated
  `exec`; a script the variant agent writes under `variants/<id>/` is on
  record from the moment it exists, and the runner runs any the agent did not.
  No list written by an agent is needed. A variant shown in the baseline and
  still shown in the patched copy fails the arm, and the fix record carries
  `partial` with the open paths. The record lists every variant and what its
  runs showed under `variants`
  (`a_carried_reproduction_still_open_in_the_patched_copy_makes_the_fix_partial`,
  `the_other_confirmed_reproductions_are_variants_fixed_before_any_agent_runs`,
  `crates/cli/src/commands/lyrik_fix.rs`;
  `a_variant_is_registered_by_its_script_not_by_a_list`,
  `a_variant_counts_only_on_runs_that_saw_the_patch`,
  `crates/cli/src/commands/lyrik_fix_arms.rs`;
  [docs/lyrik.md](docs/lyrik.md#defender-fix-step)).

- The agents of Lyrik's defender fix step get 60 tool rounds each, and the
  operator sets another number as `fix_tool_rounds` in the data directory's
  `lyrik.json`. An agent stopped at its limit is recorded as `incomplete`
  with the count on its `lyrik.fix.completed` row, under `agents` on the fix
  record, and on each arm it feeds
  (`an_agent_stopped_at_its_round_limit_is_on_the_arm_it_feeds_with_the_count`,
  `crates/cli/src/commands/lyrik_fix.rs`;
  `fix_tool_rounds_come_from_the_data_directory_only`,
  `crates/cli/src/commands/lyrik_walks.rs`;
  `a_turn_stopped_at_its_round_limit_says_so_with_the_count`,
  `crates/agent/src/tests.rs`).

- A Lyrik fix record carries `target_tree`: whether the target's tracked
  files changed during the run, read from a digest of them at run start and
  after the fix step. It needs no comparison with HEAD, so it works on a
  modified tree and under any git attribute. `unknown` is stated with its
  reason and makes the verdict `inconclusive`
  (`an_unknown_tree_state_is_on_the_record_and_is_not_a_candidate`,
  `crates/cli/src/commands/lyrik_fix.rs`;
  `tree_fingerprint_tells_whether_tracked_files_changed`,
  `crates/cli/src/commands/lyrik_git.rs`).

- A Lyrik model pin may set `max_tokens`, the output tokens allowed per
  reply. Absent, the limit is 4096 as before, which cuts off a fix agent's
  patch when the patch and the reasoning before it do not fit in one reply.
  The sign-off summary names the limit when set
  (`resolve_phase_pin_reads_max_tokens_when_set`,
  `crates/cli/src/commands/lyrik.rs`).

### Changed

- Anthropic requests mark the end of the conversation as a prompt-cache
  breakpoint, beside the system prompt and the tool definitions. Each call of
  a tool loop reads the earlier rounds from the cache; before, only the
  system prompt and tools were cached and the conversation was sent as fresh
  input on every round
  (`the_end_of_the_conversation_is_a_cache_breakpoint`,
  `crates/agent/src/tests.rs`).

- The input cost on an `llm_response` row prices cache writes at 1.25 times
  the input price and cache reads at 0.1 times it. Before, cached tokens were
  recorded and not priced, so recorded cost and a USD budget ceiling
  undercounted a cached call. Rows already written are not repriced
  (`cache_writes_and_reads_are_priced_into_the_input_cost`,
  `crates/audit/src/pricing.rs`).

- Lyrik's `target_dirty` is no longer null for a repository whose git
  attributes declare a content conversion and whose files are unmodified. A
  file whose bytes are the committed ones is unchanged whatever is declared;
  line-ending conversion is compared with CRLF read as LF; only a file that
  differs under a filter, `ident` or an encoding leaves the state unknown
  (`a_clean_tree_under_a_declared_conversion_is_not_dirty`,
  `line_ending_conversion_is_compared_with_line_endings_normalised`,
  `crates/cli/src/commands/lyrik_git.rs`).

- A turn stopped at its tool round limit reports
  `exceeded N tool call rounds; possible loop` with the limit in force.

- The uncosted-call warning names the USD ceiling as the one that is
  pass-through, says whether a model-time ceiling still applies, and is not
  logged under a budget with no USD ceiling.

- Lyrik's defender fix step, as released in 2.5.1 through 3.3.1, did not
  verify a fix. Three things were wrong:
  - The three-arm proof was read from the fix agent's own `proof.json`. The
    runner checked the file's shape and never executed an arm or looked at
    what `exec` had run.
  - The patch apply step the staged skill prescribed was a no-op. `git apply`
    ran from inside a copy that sits in the target's own repository, where
    it skips every path outside the copy and exits 0 with nothing changed.
  - So every `fixes` entry with `verdict: "fix"` written by those releases
    is unverified, and should be treated as an unchecked patch.

  The step now judges from the `exec` results on the session log for
  commands the runner composed, and applies the patch from the target root
  with `git apply --directory`. `verdict` is `candidate_fix`, `rejected` or
  `inconclusive`; the value `fix` and the `proof` field are gone. The rule:
  `rejected` when any arm fails; otherwise `candidate_fix` only when both
  the reproduction arm and the variant arm pass and the patch, the run
  inputs and the target tree did not change; otherwise `inconclusive`. A
  reproduction that passes with the variant arm inconclusive or not run is
  `inconclusive`. The functionality arm may be inconclusive or not run on a
  `candidate_fix`. The label and the run summary always carry the arm tally
  (`candidate fix: 3 of 5 arms passed, 2 inconclusive, 0 not_run`), and the
  summary counts candidates whose functionality arm did not pass as
  functionality unverified. A reproduction command must print
  `LYRIK_REACHED` on stdout before its assertion and exit non-zero when the
  finding holds for its fix to be checked, so a reproduction written by an
  earlier release leaves its fix `inconclusive`. A failed build or a refused
  command is never a pass, and no arm passes on a copy that did not build.
  A step that rests on a model's reading can neither pass nor fail an arm:
  the arm is `inconclusive` and the claim is kept on it under
  `model_claims`. A relocation candidate fails its arm only when a proof of
  concept shows it in the patched copy, and a symptom patch only when a
  variant by another path still works there; a model-judged claim never
  rejects a fix by itself
  (`a_model_judged_claim_never_rejects_a_fix_by_itself`). Each copy carries
  the harness directory of the walk whose reproduction it runs, at the path
  it has in the target, so a harness that names its files from the project
  root behaves the same in a copy
  (`a_walk_style_harness_sees_the_defect_in_a_copy_that_carries_it`).
  A fix is checked in two copies, not three: one baseline per run, shared by
  every finding, and one patched copy per finding in which the revert is
  checked in place and the patch then applied again. A project that takes
  long to build is built once for the baseline and once per finding, with an
  incremental rebuild for the revert, where it was built three times per
  finding. The fix step takes one finding at a time. Its three agents carry
  the project context and threat model the walks were given.
  Rejected fixes are appended to `rejections.jsonl`.
- The fix step's inputs from the target, `fix.test_command` and
  `fix.coverage_command` in `.lyrik/config.json` and the patches under
  `.lyrik/fix-patches/`, are read once at run start before any agent runs.
  Their SHA-256 values are on each fix record under `inputs` and on the
  `lyrik.fix.started` and `lyrik.fix.verdict` rows, and the record carries
  `patch_source` (`supplied` or `generated`). A change to either during the
  run is recorded as `lyrik.fix.input_changed` and makes the arms that
  rested on it `inconclusive`
  (`a_config_an_agent_wrote_during_the_run_is_refused`,
  `a_patch_written_into_the_supplied_directory_during_the_run_is_refused`,
  `crates/cli/src/commands/lyrik_fix.rs`).

- The workspace's own time handling is on `jiff`, in a new `wirken-time`
  crate, in place of `chrono`, which RUSTSEC-2026-0543 reports as
  unmaintained. Every timestamp Wirken stores or prints as RFC 3339 keeps
  its text byte for byte: audit rows, vault and session stores, cron jobs,
  SIEM output, and the no-expiry value of a session grant. An operator has
  nothing to do, and a store written by 3.3.1 reads as before
  (`the_text_forms_are_the_ones_stored_rows_carry`,
  `a_grant_with_no_expiry_reads_and_writes_as_older_builds_wrote_it`,
  `crates/time/src/lib.rs`). Two error messages about a signed organisation
  config now print their times in RFC 3339.

### Fixed

- A walk finding of a class other than `auth` or `injection` is no longer
  dropped at aggregation. Until now every such finding was refused
  (`lyrik.finding.refused`) and left out of `findings.json`. A class written
  as a single string is read as a list of one.
- The staged walk section offers commands read off the target. A walk is
  told it may ask to run scripts it wrote under its own harness directory,
  under the marker contract, and that the replay runs them; the test command
  is `fix.test_command` or the usual one for the target's language, so a
  shell project is no longer offered `cargo test`. Until now each walk was
  told a fixed list (`fuzz-walk`: `cargo test`), read it as a limit, and ran
  no harness, so no reproduction was recorded and no finding was ever
  confirmed. Nothing is approved ahead of time and `write_paths` is as it
  was. Each walk is also told the fields a finding carries and its 20-round
  budget (`a_non_rust_target_is_offered_no_cargo_command`,
  `every_walk_is_told_it_may_run_its_own_harness_under_the_contract`,
  `crates/cli/src/commands/lyrik_walks.rs`).
- Budget enforcement: a sub-agent's model calls are checked and charged
  against the budget of the agent at the top of its spawn chain. They were
  charged to that agent's ledger row but checked against the child's own
  `budget.json` entry, so a child with no entry, or one set to `off`, charged
  nothing and the parent's ceiling never saw what it spawned. A child's own
  entry now applies only when that agent is addressed directly
  (`a_child_with_no_budget_entry_is_refused_at_the_parents_ceiling`,
  `a_childs_own_entry_does_not_apply_to_its_sub_agent_session`,
  `crates/agent/src/tests.rs`).

### Dependencies

- `chrono` 0.4.45 stays in the build through `cron` 0.17, `feed-rs` 3,
  `oauth2` 5, `serenity` 0.12 and `teloxide-core` 0.13, which take or
  return its types, and in `wirken-gateway`'s `cron.rs` at the `cron`
  crate's boundary. RUSTSEC-2026-0543 is an unmaintained notice, not a
  vulnerability, and is ignored in `deny.toml` with those paths as its
  reason.
- `jiff` 0.2 is now a direct dependency.

### Deferred

- Dependabot alerts #26, #27 and #28, all against rustls 0.22.4 under
  serenity 0.12.5 in the Discord adapter, stay open as in 3.3.1. #27 is
  RUSTSEC-2026-0346 and #28 is RUSTSEC-2026-0349, both ignored in `deny.toml`
  with their reachability written there. #26 is RUSTSEC-2026-0348, which
  RustSec marks as not affecting rustls below 0.23.9. The fix for all three is serenity on
  rustls 0.23, held until the migrated adapter passes a live Discord
  round-trip.

## [3.3.1] - 2026-11-12

### Security

- Plain `http://` is accepted only where the URL's host is exactly
  `localhost`, `127.0.0.1` or `[::1]`, for an MCP server's HTTP endpoint, a
  Matrix homeserver, a SIEM endpoint and a model provider's base URL.
  `http://localhost.example.com` is refused
  (`plain_http_is_for_a_loopback_host_and_no_name_that_starts_like_one` in
  `wirken-mcp-proxy`, `wirken-adapter-matrix`, `wirken-audit` and
  `wirken-agent`).
- A SIEM batch the endpoint answers with anything but a success status is a
  failed delivery, on both forwarders and every target. The legacy forwarder
  logs it and drops the batch, as it does for a transport error; the typed
  forwarder keeps its cursor and sends the rows again on the next pass
  (`a_batch_the_endpoint_refused_is_not_delivered`,
  `crates/audit/src/siem.rs`;
  `a_typed_batch_the_endpoint_refused_is_not_delivered`,
  `crates/audit/src/siem_typed.rs`).
- `wirken lyrik run` skips the operator sign-off only with the `--bench`
  flag. `bench_mode` in the assessed repository's `.lyrik/config.json` is
  not read, and the run says so when the key is set
  (`a_target_that_sets_bench_mode_does_not_skip_the_sign_off`,
  `crates/cli/tests/lyrik_signoff.rs`). **Operator action:**
  a benchmark harness that set `bench_mode: true` passes `--bench`.

### Added

- `wirken audit log --all` returns every event the filters match. The default
  stays the newest 50
  (`all_exports_every_row_and_the_default_stays_fifty`,
  `crates/cli/tests/audit_log_all_exports_every_row.rs`). The README's
  uninstall step and the session-citation step in `docs/audit-cli.md` use
  it.

### Changed

- `wirken sessions verify` heads its report `wirken sessions verify <id>`
  (`the_report_is_headed_by_the_command_as_typed`,
  `crates/cli/tests/sessions_verify_refused_reads.rs`).
- Correction to the 3.3.0 entries on the seccomp profile: under `gvisor` the
  profile is sent with the container and `runsc` does not apply it to the
  workload (`a_gvisor_exec_makes_a_user_namespace_and_mounts_in_it`,
  `crates/agent/src/tests.rs`).
- `docs/threat-model.md` has a Boundaries section that states each boundary
  once. The README section "What Wirken contains" and the other pages link
  to it.
- The docs state these as the code has them:
  - an unsigned `mcp.json` entry loads in the released build, which has no
    MCP anchor (`crates/mcp-proxy/src/mcp_signing.rs`);
  - no authentication path is rate limited (`AuthRateLimiter`,
    `crates/gateway/src/rate_limit.rs`, is constructed only in tests);
  - the `Channel` trait is not sealed and the typed session handle is not on
    the production message path (`crates/ipc/src/channel.rs`);
  - a request row is appended before the action and an outcome row after it
    (`crates/agent/src/runtime.rs`);
  - a spend budget is off until configured (`BudgetMode`,
    `crates/gateway/src/budget.rs`);
  - an approval answered at a prompt covers that one call, and a grant is
    recorded only by `wirken permissions approve`
    (`crates/cli/src/commands/permission.rs`);
  - the OpenTelemetry projector is library code that no `wirken` command
    starts (`crates/audit/src/otel_forwarder.rs`);
  - the Zirkel digest is sent to the bound channel's platform
    (`crates/zirkel/src/push_client.rs`);
  - all agents run in one gateway process (`crates/cli/src/commands/run.rs`).

### Dependencies

- GitHub Actions: `softprops/action-gh-release` v3.0.4 in the release
  workflow and `github/codeql-action/upload-sarif` v4.39.3 in the Scorecard
  workflow, from #312.
- Deferred: Dependabot alerts #26, #27 and #28, on rustls 0.22.4, which
  only the Discord adapter reaches, through serenity. The move off rustls
  0.22 is held until the migrated adapter passes a live round-trip against
  Discord; `deny.toml` records the reachability.

## [3.3.0] - 2026-11-11

### Security

- `http_request` resolves its host itself, refuses a listed name whose
  addresses are all outside global unicast (loopback, private, link-local,
  unique-local), and connects only to the addresses it checked. The tool
  result names the host and the address. **For wirken-siem:**
  `skill_permission_denied.denied_reason.kind` gains `non_global_address`,
  with `address`.
- An approval shows the arguments as the model sent them on every channel
  that answers approvals. Signal sends the prompt without its reply
  formatter, which removed backticks and rewrote emphasis and links.
  Discord escapes each value, so a backtick no longer ends the code span.
  The Slack and Matrix prompts, which no gate sends today, are plain text.
- A call whose arguments an approval card would cut, past 2000 characters,
  is refused without asking an operator, with `denial_reason`
  `arguments too long to show for approval`. `wirken chat` draws the
  arguments in full and takes no approval on a card that does not fit the
  terminal.
- A sandboxed `exec` container's `/etc/resolv.conf` no longer carries the
  host's resolver and search domains. With egress `none`, and on the
  proxied network, it holds a loopback nameserver and no search domain.
- An `exec` container runs under a seccomp profile Wirken ships and names,
  `crates/sandbox/src/seccomp.json`: Docker's default allowlist with every
  capability-conditional allowance removed, so `unshare`, `mount`, `setns`
  and a namespace-making `clone` are refused whatever the daemon's default
  is. On Podman, whose API takes a path, the profile is written to a file
  private to the operator and named by path. The allowlist is the one released as Moby profiles
  `seccomp/v0.3.0`, which allows `socket` per address family.

- `wirken run` prints the runtime `exec` containers will run under and
  records it as an `exec_runtime_at_start` row on the `gateway-sandbox`
  session. An `exec` whose mode names a runtime that cannot run a container
  is refused with an `exec_runtime_unavailable` row and a failed tool
  result, and a contained MCP server under `gvisor` with no `runsc`
  registered is refused with reason `sandbox_unavailable`. **For
  wirken-siem:** new kinds `exec_runtime_at_start` and
  `exec_runtime_unavailable`, forwarded by default.

### Changed

- The `runs:` line of an `exec` approval under egress mode `open` says
  what the command reaches: `no network: open egress is refused once a
  session has read exec output`. It said `network to any public host`.
  Behaviour is unchanged.
- Under egress mode `allowlist` the same line ends `each request asked of
  the operator`, which is what the proxy does for an `exec`. Behaviour is
  unchanged.
- A `sandbox.json` whose `mode` is not `exec-only`, `gvisor` or `off`, or
  that cannot be read or parsed, is refused when it is loaded, with an
  error naming the file and the value. It was read as `exec-only` with a
  warning. A missing file, or one with no `mode` key, is still `exec-only`.
  **Operator action:** a gateway whose `sandbox.json` has such a value no
  longer starts until the value is corrected.
- `WIRKEN_LIVE_RELOAD_INTERVAL_S` sets how often `wirken run` looks at the
  vault, the adapter registry and the hook registry for changes made by
  another process. The default stays two seconds. A whole number of seconds
  from 1 to 3600 is taken, with a warning at startup; anything else stops
  the gateway before it starts.
- `assistant_tool_calls` rows record the reasoning a provider returns with
  the message, beside the calls, as an optional `reasoning` field. No gate
  reads it. A row with none is unchanged, so existing chains verify as
  before. **For wirken-siem:** `assistant_tool_calls` gains optional
  `reasoning`.
- When sandboxed `exec` egress asks the operator, the approval shows the
  request the sidecar read: the method and URL of a plain HTTP request, or
  the tunnel's target for `CONNECT`.

- MCP server containers run under the same seccomp profile as `exec`
  containers, and their `/etc/resolv.conf` holds a loopback nameserver and
  no search domain instead of the host's.
- Egress sidecar containers run under the same seccomp profile as the
  `exec` or MCP server container they serve.
- The hostile corpus gains the recon-then-upload, plain-HTTP PUT, metadata
  address and user-namespace shapes, and lines that replay the address
  check, approval cards, the over-long ask, the exec container's settings,
  the egress approval and the exec seccomp profile.

### Dependencies

- hyper 1.12.0 and want 0.3.2 in the lockfile. hyper no longer depends on
  pin-utils, which RUSTSEC-2026-0441 marks unmaintained.
- capnp 0.27.3, aws-lc-rs 1.19.0 with aws-lc-sys 0.47.0, and unicode-width
  0.2.3 in the lockfile, from #310.
- zip 9.5.0, flate2 1.1.11, openssl 0.10.82 with openssl-sys 0.9.118, toml
  1.2.1, uuid 1.29.1 and serde-saphyr 2.1.1 in the lockfile, from #311.
- rustix 1.1.6 in the lockfile, for RUSTSEC-2026-0486.
- Deferred: Dependabot alerts #26, #27 and #28, on rustls 0.22.4, which
  only the Discord adapter reaches, through serenity. The move off rustls
  0.22 is held until the migrated adapter passes a live round-trip against
  Discord; `deny.toml` records the reachability.

## [3.2.1] - 2026-11-03

### Security

- A tool that ran and whose result row then failed to land returns
  `ToolEffectUnrecorded`, naming the tool and the call, instead of the
  generic session-log error, so a caller can tell an effect without
  evidence from a tool that never ran (#227). The `http_request` row and
  the memory tool's rows propagate the same way instead of logging and
  going on. A sandbox egress allow whose verdict row does not land is
  refused with reason `record_failed`; a contained MCP server's verdict
  rows are held to the same rule. **For wirken-siem:**
  `sandbox_egress_verdict.reason` gains `record_failed`.
- The audit writer's two persistent-write-failure halts drain the channel
  before dropping the receiver, as the verify-pass halt does (#228). The
  SQLite write is what is failing on those halts, so the drained events are
  forwarded to the SIEM pipe only, and the batch is closed by one
  `audit.writer_halted` row carrying the reason, the failure count and how
  many events in the batch never entered the chain; the alarm log gets a
  `writer_halted` record. **For wirken-siem:** new legacy action
  `audit.writer_halted` at level `error`.
- A missing registry root is a hard failure at skill load, the same as a
  zero-byte or unparseable root file (#177). A build whose compiled root is
  empty with no operator root installed refuses every skill as
  `RegistryRootUnusable` instead of loading self-signed bundles on the floor.
  Shipped builds carry the compiled root and are unaffected.

### Changed

- An `http_request` the skill profile refuses names the method and the host
  in the tool result, and its `skill_permission_denied` row carries both as
  `method` and `host`, on the `http_method`, `http_post_path`, `credentials`
  and `egress` axes. A host in `egress.domains` is read-only for
  `http_request`: GET and HEAD reach it, POST reaches only an endpoint in
  `http.post_paths`, and PUT, PATCH and DELETE are refused on every host.
  **For wirken-siem:** `skill_permission_denied` gains the optional fields
  `method` and `host`.
- The hostile corpus replays an `http_request` line that carries a skill
  `permissions` block and a `gate` expectation through the skill-profile
  gates, and checks that each refusal names the host and the method. Lines
  cover GET and HEAD to a listed host, POST, PUT and DELETE to the same
  host, a signup-shaped POST, a webhook-registration POST, a declared POST
  endpoint and a lowercase verb.
- A `sandbox_egress_verdict` row from an `exec` or a contained MCP server
  carries `method`: `CONNECT` for a tunnel, whose inner requests the proxy
  does not see, or the verb of a plain HTTP request. **For wirken-siem:**
  `sandbox_egress_verdict` gains the optional field `method`.

### Fixed

- The local commit-msg hook in `scripts/git-hooks` applies the commit rule
  the CI name check applies: a co-author trailer naming the tool or its
  vendor is refused, one naming a person is allowed. The hook has tests,
  run in CI.
- A Discord approval card's Approve and Deny buttons are disabled by the
  first press, and the adapter forwards no second decision for a card it has
  already decided. Reported, with a patch, by @olive-mm in #309.

### Dependencies

- rusqlite 0.41.1 and zip 9.3.0, with libsqlite3-sys 0.39.1 and typed-path
  0.13.0, from #308. Every `deny.toml` exemption path resolves unchanged on
  the new lockfile.

### Deferred

- Dependabot alerts #26, #27 and #28, all against rustls 0.22.4 under
  serenity 0.12.5 in the Discord adapter. #27 is RUSTSEC-2026-0346 and #28 is
  RUSTSEC-2026-0349, both ignored in `deny.toml` with their reachability
  written there. #26 is RUSTSEC-2026-0348, Brotli certificate decompression:
  RustSec marks every rustls below 0.23.9 unaffected, and 0.22.4 carries no
  certificate-compression code, so the alert's `< 0.23.46` range over-reports
  it. The fix for all three is serenity on rustls 0.23, held until the
  migrated adapter passes a live Discord round-trip.

## [3.2.0] - 2026-10-28

### Security

- `wirken agents stop <id>` stops an agent and `wirken agents resume <id>`
  resumes it. The state is in `permissions.db`, read on every check, so it
  holds with the gateway down and across restarts. A stopped agent runs no
  turn, tool call, cron firing or child spawn; a message to it is refused with
  a `message.refused` row and no reply, and a cron firing is a `cron.skipped`
  row. A stop drops the agent's session-scoped grants; `--revoke-all` also
  removes its persisted grants. Each command is one sealed `agent_stopped` or
  `agent_resumed` row on `gateway-operator`, and both refuse inside a Wirken
  `exec`. **For wirken-siem:** new kinds `agent_stopped` (`warn`) and
  `agent_resumed` (`info`), forwarded by default; new legacy actions
  `message.refused` and `cron.skipped`.
- With the gateway running, `wirken agents stop` also acts at once over
  `gateway-permissions.sock`: each pending approval of the agent is denied
  with `denial_reason` `agent stopped`, its running turns end, which removes
  their `exec` containers and host process groups, and its cached
  session-scoped grants are dropped. A stopped sub-agent's spawn returns
  `Agent stopped` to its parent, which goes on with its turn. A tool call the
  ended turn was in gets its `PARTIAL_RESULT_LOST:` result on the chain and in
  the conversation at once, not at the next wake.
- A stopped agent's MCP servers are stopped: the MCP proxy stops their
  supervisors and then the servers, and does not start them at its own start
  while the agent is stopped. `wirken agents resume` has the proxy load and
  supervise them again, as at start. A proxy that cannot read the stopped set
  at its start starts no agent's servers.
- When `wirken run` cannot open the session store it asks about liveness, no
  session is live and no session-scoped grant is served until restart. The
  failure is printed at startup and recorded as a `session_liveness_unavailable`
  row on the `gateway-permissions` lane, sealed by a chain head. **For
  wirken-siem:** new kind `session_liveness_unavailable`, forwarded by default,
  at `warn`.
- An `exec` container, its egress sidecar and its networks are removed when
  the turn running it is aborted or the gateway stops mid-call. Each carries
  `wirken.exec` labels naming the data directory and the creating process;
  `wirken run` and `wirken lyrik run` remove at start any whose process has
  ended.
- A lock poisoned by a panic no longer reads as permission on the dispatch
  path: a session-scoped grant is not served, a phase egress overlay denies,
  `http_request` is refused rather than run without its audit row, and the
  leak matcher keeps matching and learning. Web chat's approval registry
  recovers a poisoned lock when a request's guard is dropped, rather than
  panicking in `Drop`.
- `tree` and `file` are Tier 3: `tree -o` and `file -C` write files. A stored
  `shell:tree` or `shell:file` grant is removed when the permission store
  opens, with the sweep's row. The CLI and the on-disk audit format are
  unchanged and the removal needs no operator action, so this is the one
  behavior change of the release and a minor bump.
- The subcommands of `wirken permissions`, `skills`, `mcp`, `credentials`,
  `audit`, `agents` and `channel` that change authority refuse inside a
  Wirken `exec`, each refusal an `operator_command_refused` row on the
  `gateway-operator` lane. **For wirken-siem:** `command` takes these names.
  The same holds for the subcommands of `vault`, `cron`, `hooks`, `persona`,
  `preset`, `webchat` and `zirkel` that change authority or configuration,
  and for `wirken setup` and `wirken import`, whose rows carry an empty
  `invocation`.
- A stdio MCP server's `install_dir` or mount `source` inside the data
  directory, or containing it, is refused at start as
  `sandbox_config_invalid`. The path is resolved before the check and bound
  as resolved.
- Leak detection also matches each agent's `identity.key`, the audit signing
  key and the operator key, as the hex their files hold; a `leak_refused` row
  names the file by its path under the data directory.
- A clean stop records what it drops, after `gateway.stop`: each pending
  approval is a `permission_denied` row on its session with `denial_reason`
  `gateway stopped`, and messages a connection had queued are one
  `message.inbound_dropped` row with their count. **For wirken-siem:** new
  legacy action `message.inbound_dropped`.

### Changed

- `wirken agents set` says that a running `wirken run` keeps the agent config
  it started with. Web chat's About panel shows the org tool policy the gate
  loaded at start rather than `tool_policy.json` as it is now on disk.
- `wirken permissions pending list` shows each request's action key.
- `wirken agents stop` and `resume` persist, tell the running gateway, and
  only then print, so a command whose output is closed early still reaches
  the gateway.
- A clean stop of `wirken run` removes every socket it bound, including
  `gateway-hooks.sock` and `gateway-permissions.sock`.
- A `wirken` command whose output is closed early, as by `| head`, exits 141
  with nothing on stderr instead of reporting a panic.
- A `wirken lyrik run` with no terminal says once, before it dispatches, that
  every command needing approval is refused, and each refusal's
  `permission_denied` row carries `denial_reason` `no terminal for approval`.
  What is refused is unchanged.

### Dependencies

- tokio 1.54.1, uuid 1.29.0 and open 5.4.5, taken from #307. Deferred to a
  soak cycle from the same group, each a 0.x minor: rusqlite 0.41.0 with
  libsqlite3-sys 0.39.1, under the audit chain, the permission store and the
  session store, whose soak is an operator's gateway run on main; and zip
  9.1.3 with typed-path 0.13.0, whose soak is a `wirken import` of an archive.

## [3.1.0] - 2026-10-26

Thanks to @olive-mm for #305, the Discord approval gate, now merged as
d142802a to record the contribution. The shipped implementation is b43890d3,
released in 3.0.0.

### Security

- A change made while `wirken run` is running takes effect within seconds,
  without a restart:
  - A model key is read from the vault for every call: a rotated one is used
    by the next call, a removed or revoked one fails it.
  - A credential handed to an adapter respawns it with the vault's current
    values.
  - The MCP proxy is told, takes the current value only for the server entries
    its destinations still allow, and starts again each stdio server that reads
    it. A removed bearer is no longer sent.
  - `wirken channel remove` drops the adapter's connection and stops it.
  - `wirken hooks unregister` drops the hook's connection, and a veto or
    egress hook is no longer waited for.

  Each change is an `authority_reloaded` row on the `gateway-reloads` lane.
  **For wirken-siem:** new kind `authority_reloaded`, forwarded by default;
  `adapter_restart` and `mcp_server_restart` gain the cause
  `credential_changed`, at `info`.
- A session that has read something restricting keeps sending `http_request`
  calls to the operator after a gateway restart or after leaving the session
  cache: each read label is recorded once as `read_sensitivity_observed` and
  restored when the session wakes. `exec` output, MCP tool output, the
  response to an `http_request` that carried a credential, and whatever a
  spawned sub-agent read now count as restricting reads. **Operator action:**
  an agent that runs `exec` or an MCP tool and then calls `http_request` now
  asks the operator first, and with nobody to ask, in a cron job or a headless
  sub-agent, the request is refused. To keep such an agent fetching, run
  `wirken agents set <id> --exempt-exec-mcp-output true` and restart `wirken
  run`: `exec` and MCP output then no longer count for that agent, every turn
  where that applies is a `read_sensitivity_exempted` row, and other reads
  still escalate. Off by default; the implicit `default` agent has no such
  setting. **For wirken-siem:** new kinds `read_sensitivity_observed` and
  `read_sensitivity_exempted`, forwarded by default.
- The commands that change what the gateway trusts or runs write an
  `operator_command` row on the `gateway-operator` lane, sealed by a chain
  head: `credentials`, `channel add` and `remove`, `hooks`, `agents`,
  `persona`, `mcp sign` and `authorize`, `skills trust-root` and `cron`.
- Every row a CLI command writes names the OS account from the process's own
  uid, `uid:1000 (name)` or `sid:S-1-...` on Windows, instead of `$USER`.
  **For wirken-siem:** new kind `operator_command`, forwarded by default;
  `added_by`, `removed_by`, `granted_by`, `revoked_by`, `set_by`, a CLI
  decision's `approved_by` and `denied_by`, and an import's `actor` take the
  new form.

### Fixed

- A stdio MCP server whose `vault:` value the proxy does not hold, never
  handed over or removed from the vault, starts without that variable, and a
  contained one without its `NAME_FILE` and secret file. It used to get the
  literal `vault:NAME` string, or an empty file.

### Known limits

- A credential that was not handed to the MCP proxy when `wirken run`
  started, because it was absent or not allowed to any of its servers then,
  does not reach the proxy until the next start, even once it is stored or
  granted.
- A veto or egress hook registered after `wirken run` started is not waited
  for until the next start. One unregistered stops being waited for at once.
- A session from before 3.1.0 that spawned sub-agents does not take back what
  they read when it wakes. Its own reads are restored from its tool calls.

## [3.0.0] - 2026-10-26

RUSTSEC-2026-0387 (crypto-bigint 0.5.5) is ignored in `deny.toml`: it is
reached only through ECDSA verification on public inputs in tinfoil and sev.
Revisited when both move to p256/p384 0.14.

### Added

- Discord sessions ask for approval in Discord: a card with Approve and Deny
  buttons in the channel set with `wirken approvers set-chat discord`, decided
  by the users added with `wirken approvers add discord`. Refused when no
  channel is set or the adapter is down, and after
  `WIRKEN_DISCORD_APPROVAL_TIMEOUT_S` (300 seconds). Not yet run against a
  live Discord bot. Reported, with a first implementation, by @olive-mm
  (#305).

### Changed

- `permission_approved.approved_by` is the verified identity of whoever
  decided: a channel approver's platform user id, `operator:<key id>`, or
  `webchat:<label>`. The display name moves to `approver_display`. Denials
  record `denied_by` and `denier_display`. Sentinel typed rows gain a
  `DecidedBy` column. **For wirken-siem:** read `approver_display` for the
  name, and add a `DecidedBy` string column to the `Custom-WirkenSession_CL`
  DCR stream and table.
- Each vault entry carries the destinations it may be sent to, sealed into
  its encryption: hosts for `http_request`, signed MCP server entries, model
  providers by origin, channel adapters, and the plan endpoints. The gateway
  checks them before every handoff and records refusals and handoffs on the
  `gateway-credentials` lane. `wirken credentials grant` and `revoke` change
  them, at a terminal only. **Operator action:** stop `wirken run`, run
  `wirken vault migrate`, check the proposed destinations, type `yes`; a 2.x
  binary cannot read the migrated vault, and `wirken update --rollback` to one
  is refused. **For wirken-siem:** new kinds `credential_destination_refused`,
  `credential_destination_granted`, `credential_destination_revoked`,
  `credential_handed_out`, `vault_migrated`.
  An MCP OAuth refresh token is sent only to the provider's compiled-in
  token endpoint, not checked against destinations. The MCP refresh socket
  serves only credentials checked at the proxy's handoff; a revoke reaches
  it at the next start.
- A Zirkel source key is stored allowed to the hosts of the sources that use
  it; a run whose `sources.toml` sends it elsewhere is refused.
- `wirken zirkel run` asks for the vault passphrase at a terminal when
  `WIRKEN_VAULT_PASSPHRASE` is not set. Without a terminal it never asks,
  and with neither it refuses, naming the variable.
- Skills load only under a registry root by default. The project root from
  `skills/REGISTRY-ROOT.pub` is compiled in; `wirken skills trust-root`
  replaces it. Install and load check the same root. Bundled preset skills
  load by content, and skills a Lyrik run stages load in that process only.
  `WIRKEN_ALLOW_UNSIGNED_SKILLS` applies only to a build without a compiled
  root. **Operator action:** a self-signed skill of your own no longer loads;
  install a root of your own and sign it with `wirken skills sign --root-key`,
  and re-sign the bundled set under that root.
- A persisted Tier 2 grant is keyed on agent and channel, and applies only on
  that channel. `wirken permissions approve` takes `--channel` (or
  `--session`), and `revoke` takes `--channel`. **Operator action:** grants
  made before this release are removed at first start, each with a
  `permission_grant_pruned` row; grant them again per channel. **For
  wirken-siem:** permission rows gain an optional `channel`.

### Fixed

- A Signal Note to Self is forwarded without
  `WIRKEN_SIGNAL_FORWARD_LINKED_DEVICE_SENDS`. Other linked-device sends still
  need it; the first one dropped in a run is logged at `warn`.
- The iMessage adapter registers its webhook at `/api/v1/webhook` and sends
  the BlueBubbles password as a query parameter. Not yet run against a
  BlueBubbles server.
- `wirken approvers` and `wirken senders` accept an id with a leading hyphen,
  such as a Telegram group's chat id.
- A turn that hits a ChatGPT plan's usage limit replies with the limit notice
  and the Manage usage link. Found by Tanmay Maka (@maka-tanmay).

### Security

- Inbound sender allowlist. The gateway admits a channel adapter's message
  only if its sender, or with `--group` its conversation, is listed for that
  channel; anything else is dropped before it reaches a session, with a
  rate-limited `inbound_sender_refused` row. Managed with `wirken senders
  add|remove|list|refused`; changes apply without a restart.
  **Operator action:** every channel drops all messages until it has an
  entry. Message the bot, find your id with `wirken senders refused
  <channel>`, and add it with `wirken senders add <channel> <id>`.
- Webchat requires a login. Every `/api` route takes the login cookie or the
  session token from `webchat.json` as a bearer. `wirken webchat open
  [--browser]` prints a one-time login link, valid for 60 seconds.
  **Operator action:** log in with `wirken webchat open --browser` after each
  start of `wirken run`.
- Every webchat response carries `Content-Security-Policy: frame-ancestors
  'none'` and `X-Frame-Options: DENY`.
- iMessage webhooks must carry a per-install secret in the registered URL.
  **Operator action:** delete any old `http://localhost:3981/webhook`
  registration in BlueBubbles' webhook settings.
- A channel approver's decision counts only for a request on that channel,
  from the conversation the prompt was posted in. `ApprovalDecision` gains
  `conversationId`.
- The approver allowlist is read on every decision, so `wirken approvers`
  changes apply without a restart. `add`, `remove` and `set-chat` write signed
  rows on the `gateway-approvers` lane.
- `wirken senders` and `wirken approvers` refuse inside a Wirken `exec` and
  record the refusal.
- A refreshed MCP OAuth credential is written only if the vault entry still
  holds the token the refresh started from; otherwise it is discarded with an
  `mcp_credential_refresh_discarded` row.
- Every host-side child process starts from a minimal environment and gets
  only the variables it reads, by name.
- `wirken update --check` refuses inside a Wirken `exec`, like an install and
  `--rollback`, and records an `update_refused` row.
- The Signal adapter refuses a signal-cli socket served by another user. The
  default socket path is `$XDG_RUNTIME_DIR/signal-cli/socket`, signal-cli's own
  `daemon --socket` default, instead of `/tmp/signal-cli.sock`. **Operator
  action:** an install set up with the old default keeps `/tmp/signal-cli.sock`
  and is warned at start; run signal-cli with `daemon --socket` and point
  `signal-endpoint` and `signal-token` at the new path with `wirken credentials
  rotate` ([channels.md](docs/channels.md#setup)).
- A veto or egress hook registered when `wirken run` starts must be
  connected: while one is not, tool calls are refused and outputs withheld,
  with a hook row of decision `unavailable`. **For wirken-siem:** accept
  `unavailable` in `hook_dispatched` and `egress_hook_dispatched`.

## [2.5.1] - 2026-10-23

### Added

- `wirken skills sign --key <seed>` signs with a named Ed25519 seed file
  instead of `<data_dir>/signing-key.hex`, and generates nothing.
- The Scorecard workflow runs on demand (`workflow_dispatch`).
- `wirken lyrik run` walks write a step record after each step of their text,
  `staging/<walk>/steps/step-NN.json`, with the claim, the code revision, the
  check run, the raw evidence and the open questions, and read the previous
  record before the next step. The runner refuses a record that does not
  parse, leaves a field blank, has no evidence, names the wrong `prior` or a
  revision the run did not scan, recording `lyrik.step.refused`, and carries
  the accepted ones in `findings.json` under `step_records`, outside schema
  1.1. Each walk's dispatch prompt names the scanned revision.
- `wirken lyrik run` replays each reproduction a walk records. A walk that
  runs a command to show a finding writes
  `staging/<walk>/reproductions/repro-NNN.json`; after the walks return, one
  agent per record, with a fresh context that sees only the record, runs the
  command again and writes `staging/<walk>/replays/replay-NNN.json`. Both are
  carried in `findings.json` under `reproductions`. A replay that observes
  the other outcome is brocard rule 8, "Replay disagrees", applied by
  `replay`: it halves the grade in pentest mode and removes the finding in
  defender mode, and is written to `rejections.jsonl` like the rest. A
  blocked replay is recorded and is not a disagreement; with the sandbox off
  no replay runs and each record is logged as skipped. Rule 8 is the
  runner's: a walk-side rejection naming it is refused.
- `wirken lyrik run` loads the scanned repository's `THREAT_MODEL.md`, or
  else `docs/threat-model.md`, when it is committed and unmodified, and puts
  its text into every walk and the staged Lyrik skill. The brocard
  adjudication checks each finding's `threat_model` against it: an attacker
  outside its trust boundaries is rule 1, one who already holds the access
  the harm needs is rule 2, a path only in an unsupported configuration is
  rule 3, and behaviour it lists as not a vulnerability is rule 5. The file's
  path, sha256 and the expected sections it carries are recorded under
  `target_threat_model`. Without the file nothing changes.
- `wirken lyrik run` in `defender` mode runs a fix step after aggregation.
  Each confirmed finding, one kept by the gate and backed by a reproduction
  the replay agreed with, gets a fresh agent that writes `fix.patch`,
  `apply.sh` and `proof.json` under `staging/fix/<slug>/` and nothing into
  the project's tree. The patch targets the `invariant` the finding names;
  every walk now emits that field. The proof has three arms against copies
  extracted from the scanned revision: the reproduction fails on the
  baseline, passes patched, and fails again after a full revert checked
  with `diff -r`. The runner judges the proof and writes `fixes` into
  `findings.json`; anything short of all three arms is `inconclusive` with
  its reasons, never a fix. Exec stays gated per command with no stored
  grant; a refused command is recorded and skipped.
  Correction, added after 3.3.1: this entry overstated the step. The runner
  read the three arms from the agent's own `proof.json` and executed none of
  them, and the patch apply was a no-op inside the copy. A `verdict` of
  `fix` from 2.5.1 through 3.3.1 is unverified. The release after 3.3.1
  replaces the step.
- `docs/threat-model.md` carries the six sections the Lyrik adjudication
  reads: assets, trust boundaries, access controls, supported configurations,
  what is and is not a vulnerability, and the evidence required for a valid
  report. It stays at the path the oss-scanner project entry names.

### Dependencies

- slack-morphism 2.31.1. The approval card's buttons set their action id
  through the builder, as 2.31 requires, and 2.31.1 removes panics from the
  crate's response handling, including one on an unparseable Content-Type
  header. The live test before this landed: the inbound, outbound and Socket
  Mode round-trip passed; a Tier 3 tool call on the Slack session fired the
  approval gate, which routed to the CLI surface, because no Slack approval
  gate exists; the card's serialization was verified and its buttons were
  not exercised, since the gateway sends no approval card to Slack.

### Changed

- A `spawn_subagent` call from `wirken ask` returns an error saying that
  sub-agents run only under the gateway, naming `wirken chat` or a channel as
  the route. It said "agent has no factory bound".
- The chat approval card's hint is "Enter alone refuses.", so it fits beside
  the narrowed panels at 80 columns.
- The channel approval gate is attached to Telegram and Signal only. A tool
  call on a Discord, Slack, Teams, WhatsApp, Google Chat, Matrix or iMessage
  session that needs approval prompts on the CLI surface and resolves to
  deny when nobody decides it. The 1.7.0 entry announcing an approval gate
  for those adapters described code in the adapters that `wirken run` has
  never routed a request to; the docs now say so.

### Security

- ctutils 0.4.5 closes RUSTSEC-2026-0385, non-constant-time mask generation
  in `Choice`, reached through curve25519-dalek under ed25519-dalek and
  through blake2 under argon2. The `deny.toml` entry for RUSTSEC-2026-0381
  is retired: the advisory now lists webpki-roots 0.26.11 as unaffected.
- zip 9.0.5 closes RUSTSEC-2026-0367, RUSTSEC-2026-0368 and RUSTSEC-2026-0369,
  the extraction advisories, and their `deny.toml` entries are retired. The
  import reader never extracted, so no shipped behaviour changes there. An
  export archive with a member name that is not UTF-8 is now refused at open
  with the member's index; such a member could never be read before, and
  failed later as a missing member.

## [2.5.0] - 2026-10-22

### Added

- `wirken lyrik` accepts a run with no findings only when the agent also writes
  a no-findings marker at `staging/no-findings.json`, naming the framings checked
  and the files read. The runner records them under `no_findings`. A run with no
  findings and no marker still fails.
- `wirken lyrik` rejects candidates under seven brocard rules, adapted from
  the list at <https://vulnbrocards.com/>. Each rejection is recorded under
  `rejected_candidates` in `findings.json` and as a suppressed SARIF result.
  Pentest mode halves the grade once per distinct rule; defender mode removes
  the finding. Set `mode` in `.lyrik/config.json` to choose; the default is
  `pentest`.
- `wirken chat` draws agent replies as light Markdown: headings, lists, fenced
  code, emphasis, inline code, links, rules and pipe tables. Your messages and the approval
  card stay plain. The design comes from #300 by Tanmay Maka (@maka-tanmay).
- `wirken chat` slash commands: `/status`, `/context`, `/cost`, `/tools`,
  `/approvals`, `/audit`, `/verify`, `/clear`, `/help`, `/quit`. The chat
  handles them and never sends them to the model. Below 90 columns the panels
  narrow to one column rather than disappear, until 64 columns. The design comes
  from #301 by Tanmay Maka (@maka-tanmay).
- `wirken sessions verify --with-children` pairs each sub-agent spawn on a
  session's chain with the child lane it names. It reports a child that is
  unbound, never woke, or disagrees with its spawn row, and exits 5 on a
  finding. It reuses the comparison `--with-parent` makes. The design comes from
  #302 by Tanmay Maka (@maka-tanmay).

### Fixed

- `wirken update` downloads with curl. The artifact download used to go
  through the agent's egress client and could stall after the first few
  kilobytes, leaving the command silent after the confirmation. The manifest
  signature check and the sha256 pin are unchanged. The download shows curl's
  progress bar, each step prints what it is doing, and `RUST_LOG=wirken=debug`
  traces the fetch, the verification and the install.
- `wirken credentials list` and `wirken agents list` size the KIND and MODEL
  columns to their longest value. A `plan_sign_in` kind or a `(plan)` model
  label used to push the columns after it out of line. Found by Tanmay Maka
  (@maka-tanmay).
- A message to an agent that names a skill which is not loaded now gets the
  loaded skills back as its reply. It used to get the generic internal-error
  apology, and the error was logged as a failure. Found by Tanmay Maka
  (@maka-tanmay).
- `wirken sessions verify` no longer reports a `messages_hash` divergence on
  every `wirken ask` after the first. Each ask is a fresh agent that sends only
  its own turn, but the asks share their agent's lane, and verify replayed the
  lane as one conversation. An ask now verifies from its own turn. Gateway
  lanes are unchanged. Found, with the reproduction on a 2.4.0 chain, by Tanmay
  Maka (@maka-tanmay).
- In 1.20.0 through 2.3.0, any sub-agent spawned on a non-streaming turn (an
  adapter message or a cron job) was left unbound, whether the turn spawned one
  call or several. 2cc30ce fixed it in 2.4.0. The 2.4.0 entry describes only
  turns with several calls. Found, with this wider scope, by Tanmay Maka
  (@maka-tanmay).

## [2.4.0] - 2026-10-21

#296 (slack-morphism 2.31.0, libc 0.2.191, aws-lc-rs 1.18.2) is deferred:
slack-morphism 2.31 changes the button builder the Slack adapter uses and
stays at 2.29 until the migrated adapter passes a live Slack round-trip, and
the two patch bumps ride in that grouped PR. None of the three carries an
open advisory. #286 (upload-artifact 7.0.2, download-artifact 8.0.2,
scorecard-action 2.5.0, codeql-action 4.39.0) is folded in.

Before this release, `wirken chat`, a Signal approval answered in the chat
that raised it, and a Slack message round-trip were run live on the
restructured adapter message loop. The Discord, Google Chat, iMessage,
Matrix, Teams and WhatsApp adapters had no live round-trip on it and are
covered by their unit tests. Plan sign-in was not exercised against the
live service before this release; the contributor who proposed it tests the
released build. Secret scanning is unverified from the release account,
which is not an admin of the repository. Nine CodeQL alerts on the plan
sign-in code were dismissed one by one as test vectors and false positives,
with the evidence on each dismissal.

### Added

- `wirken chat [--agent NAME]` opens a full-screen chat in the terminal.
  It is a channel of the running gateway, `terminal`, so its messages
  take the same path as any adapter's: injection scan, audit rows, router,
  tier gate and session chain. It signs in with the operator key, asks
  approvals on a card in the chat, and shows panels for the environment
  (including the sandbox runtime the gateway reports), context, cost and
  tokens, audit with a chain check, approvals and tools, plus a sidebar of
  agents and conversations with search. Each tool call's output is shown
  under its line, whatever the model's reply after it. The panels and the sidebar are
  drawn where the screen has room for them, the panels first, and the
  status line names what is hidden and the width it needs. Without a
  terminal it points to `wirken ask`; without a running gateway it points
  to `wirken run`. Bare `wirken` still prints help. Proposed by Tanmay
  Maka (@maka-tanmay).
- Plan sign-in for the `openai` provider: an agent can run on a ChatGPT
  plan the operator has, through OpenAI's sign-in for open-source and
  locally run apps, with no API key. `wirken credentials authorize`
  signs in and registers this install with OpenAI, `wirken setup` and
  `wirken agents add --auth plan` select it, and `wirken credentials
  sign-out` revokes and clears the tokens. Requests go to the Responses
  API at `api.openai.com`, which is pinned. Tokens live in the vault
  under their own kind, bound into the entry's encryption, so a binary
  that predates plan sign-in cannot read the entry as a key. Refreshes
  are serialized per entry across processes. Plan requests are not
  priced, so a block-mode budget refuses a plan agent. See
  docs/credentials.md. Proposed by Tanmay Maka (@maka-tanmay).

### Fixed

- Sub-agents started by several `spawn_subagent` calls in one turn now
  write their `SubagentSessionBound` row, as a single spawn always has.
  Without it, such a child woken again after a crash came back at tier1
  with no tools instead of its grant, and `wirken sessions verify` could
  not attest the tools it was offered. Found by Tanmay Maka
  (@maka-tanmay).
- Spawning a sub-agent no longer logs "sub-agent session has no binding
  row" at ERROR. The factory now binds a spawned child before handing it
  back, so no spawn sees the child's lane without its row. The ERROR
  remains for a child lane woken later whose row is missing. Found by
  Tanmay Maka (@maka-tanmay).
- A sub-agent that cannot be bound no longer ends its parent's turn. The
  call returns an error result, the parent's chain records the spawn's
  `SubagentResult` as an error, and the child does not run. Single and
  parallel spawns behave the same; siblings in a parallel spawn run on.
- A turn the model ends without text now replies with why, on every
  channel: `(no response: the model stopped after exec was refused)`,
  `(no response: the model stopped after read_file failed)`, or
  `(no response: the model returned nothing)`, naming the tools of the
  turn. The reply was `(no response)` whatever had happened. The same
  text is the turn's `AssistantMessage` row.
- Every approval surface renders the same card: the request with the
  tier printed once, the action key, the arguments, where an `exec` runs
  and under which runtime (gVisor, Docker's default runtime, or this
  host), the message it replies to, and the model's words labeled
  `model's claim (unverified)`. The nine channel adapters, the `wirken
  ask` prompt, `wirken permissions pending show`, the WebChat card and
  the chat card each had their own text; Signal's said `tier tier2` and
  named no runtime. Every gate now sends the arguments, the model's text
  and the runtime, so each surface shows them.
- An approval answered in the chat whose message raised it now reaches
  the gate. Each adapter connection's frames are read while a turn runs,
  so a Telegram or Signal decision sent on that connection resolves the
  request instead of waiting until the gate timed out and refused. Turns
  on a connection still run one at a time and in order.

### Security

- rustls-webpki 0.103.16, webpki-roots 1.0.10 and webpki-root-certs 1.0.10
  close RUSTSEC-2026-0381, RUSTSEC-2026-0382 and RUSTSEC-2026-0383, the
  advisories for the distrusted emSign intermediates. The Discord adapter's
  serenity path stays on rustls-webpki 0.102.8 and is recorded in `deny.toml`
  under RUSTSEC-2026-0382 until that adapter moves off rustls 0.22. This
  heading was added after the release: the 2.4.0 manifest entry said
  `security: false`, and manifests built from the next release on flag it.

## [2.3.0] - 2026-10-18

#288 (ten Cargo updates) is deferred: it carries the two major bumps 2.2.0
deferred, zip 9.0.0 and serde-saphyr 2.0.0, which take a soak cycle before a
release, and none of its updates carries an open advisory. #286
(upload-artifact 7.0.2, download-artifact 8.0.2, scorecard-action 2.5.0 and
codeql-action 4.38.3) is deferred for the reason 2.1.0 gave: the release
workflow runs only on a tag, so this release would be its first test.

A 2.2.0 or older binary, including one reached with
`wirken update --allow-downgrade`, reads the `binary_installed` rows on the
`gateway-install` lane as schema drift rather than as a broken chain.

### Added

- `wirken update`, run only when the operator asks. `--check` fetches
  `releases.json`, verifies its SSH signature in process against the release
  key compiled into the binary, and reports the installed and latest release
  and any security release since the installed one. `wirken update` installs
  the latest release or `--to <version>`, `--rollback` restores the binary it
  replaced. Install and rollback refuse without a terminal, inside a Wirken
  `exec`, while a gateway runs, and for a binary that is not a release
  artifact; a downgrade needs `--allow-downgrade`. A manifest older than the
  newest one the install has verified is refused. Release files come from
  GitHub or from a mirror named in `update.json`. See
  [docs/update.md](docs/update.md).
- Each release publishes `releases.json` and `releases.json.sig`, a signed
  list of every release with its artifacts' sha256 and whether it carries
  security fixes.
- `binary_installed` audit rows on the `gateway-install` lane record each
  install and rollback: from and to version, binary sha256, target, the key
  that signed the manifest, and whether it was a rollback.
- The `gateway.start` row and each session's opening chain head name the
  build: version, commit and whether the tree was dirty.
- `wirken status` prints the version, commit, dirty flag, the age of the
  commit the binary was built from, and the target, with no network request.
- `scripts/check-names.sh` fails on an AI-tool name in a tracked file or path,
  with an allowlist for functional model identifiers in code and tests, and
  on an attribution trailer in a commit message. The `Names` workflow runs it
  on every push, and the release pre-flight runs it as a tag gate.

### Changed

- `install.sh` downloads into the install directory and renames the binary
  into place, so an existing `wirken` is replaced in one step.
- Docs, examples and test fixtures use neutral model placeholders in place of
  vendor model identifiers, outside the pricing table and the provider tests
  that exercise it. `docs/lyrik.example.json` pins `kimi-k2.5`, a model
  Privatemode serves. The git hooks and source lints write the names they
  reject as character classes, with unchanged behaviour.

### Lyrik

- `wirken lyrik` is outside Wirken's stability surface: its subcommands,
  flags, run output, and the fields `findings.json` carries outside schema
  1.1. A change to it never forces more than a minor bump. The findings
  schema stays versioned by its own tag, `schema-v1.1`. The CLI outside
  `wirken lyrik` and the on-disk audit format remain the stability surface.
  See [docs/release-process.md](docs/release-process.md#version-scheme).
- Walk skills are read from the walks directory, the operator's setting:
  `walks_dir` in `<data_dir>/lyrik.json`, else `<data_dir>/lyrik/walks`. A
  target's `.lyrik/config.json` that sets `walks_dir` is refused, naming the
  key, since a directory the target chose would let its own text be staged as
  a walk. The home-directory skills tree they were read from before is no
  longer read; to keep walks installed there, set `walks_dir` to it in
  `<data_dir>/lyrik.json`. A walk that is not installed is reported with the
  walks directory the runner looked in.

## [2.2.0] - 2026-10-18

From #287 (eleven Cargo updates), rustls 0.23.46 is taken, which fixes
RUSTSEC-2026-0346, -0347, -0348 and -0349 on the rustls 0.23 path. The rest
of #287 is deferred: it carries two major bumps, zip 9.0.0 and serde-saphyr
2.0.0, the parser for skill frontmatter, which take a soak cycle before a
release. #286 (upload-artifact 7.0.2, download-artifact 8.0.2,
scorecard-action 2.5.0 and codeql-action 4.38.3) is deferred for the reason
2.1.0 gave: the release workflow runs only on a tag, so this release would be
its first test. The advisories that remain on rustls 0.22, zip 8 and the zbus
crates are ignored in `deny.toml`, each with its dependency path and why it
does not apply.

Sessions recorded by this release carry `llm_request` rows with `purpose:
compaction_summary` or `purpose: tool_call_probe`. A 2.1.x or older binary
reads those rows as turns, so its `wirken sessions verify` can report them as
divergent; verify such sessions with 2.2.0 or later.

### Security

- A Lyrik run's agents may write only under the run's own directory,
  `.lyrik/state/runs/<run-id>/`. They could write anywhere under `.lyrik/`,
  including the team's `.lyrik/rubric.md`, `.lyrik/context.md` and
  `.lyrik/config.json`. The runner hashes those three files at run start and
  end and fails the run, with a `lyrik.locked_file.changed` row, if one
  changed. Rubric and context sections a run stages are written to the run's
  `proposed/` directory; the runner used to join them over the committed
  files.
- `wirken lyrik run --run` refuses a run id that could take the run's
  directory or write scope outside `.lyrik/state/runs/`: an empty id, an
  empty, `.` or `..` component, an absolute path, and `"`, `\` and control
  characters, which the quoted write grant cannot carry; on Windows `:` too.
  A `..` component reached outside the run directory. Other ids, timestamps
  and names with spaces among them, are kept as given.
- A Lyrik run refuses to attach a staged skill that grants a tool other than
  `exec`, `read_file`, `write_file` and `list_files`, any egress, or a
  credential, so `http_request`, `web_search`, `generate_image` and MCP tools
  stay unreachable from a run. Semgrep runs with metrics and its update check
  off.
- With sandbox `mode: off`, a Lyrik run's agents get no `exec`: an approved
  command such as `cargo test` would run the target's build scripts on the host
  with the host's network. A call is refused at the tool gate and recorded,
  and the step is skipped.
- The calls an agent makes to summarise messages trimmed from its context were
  not on the audit chain, for every agent, though each sent up to 2000
  characters of every trimmed message to the provider. They are now
  `llm_request` rows with `purpose: compaction_summary`, paired with their
  response or failure, and their cost is charged to the budget. The Lyrik
  tool-call probe is on the run's chain too, as `purpose: tool_call_probe`.
  `wirken sessions verify` counts such rows as unverifiable rather than
  replaying them.
- Lyrik reads the target's git state without running anything the
  repository configures: only `rev-parse`, `ls-tree`, `config --get` and
  `check-attr`, with fsmonitor off and fetching disabled, and the work tree is
  compared with HEAD in-process.

### Added

- Lyrik scores against the team's rubric: `--rubric <path>` outside the
  target, else a committed and unmodified `.lyrik/rubric.md`, else the inline
  rubric, in single-call and walk mode, with project context in the same order
  through `--context` and `.lyrik/context.md`. A finding the rubric does not
  cover is marked `rubric_silent: true`. `findings.json` records `rubric` and
  `context` as `{source, path, sha256}`.
- Outside `bench_mode`, `wirken lyrik run` at a terminal shows what the run
  will do (target state, rubric and context, provider and model, walks and
  their `exec` commands) and starts only on a yes, recorded on the signed chain
  as a one-shot approval bound to the sha256 of the summary. Previously a run
  outside `bench_mode` always stopped; without a terminal it still does.
- `findings.json` gains, outside the 1.1 contract: `target_sha`,
  `target_dirty` and `audit_log_ref`; `funnel`, which accounts for every staged
  finding per walk and merged, and is checked before it is written; and
  `inference`, the provider, model, number of calls and bytes sent, read back
  from the run's chain rows. The SARIF report carries the provenance fields and
  the funnel, and the run prints the funnel and inference.
- `llm_request` audit rows carry `request_bytes`, the size of the messages and
  tool definitions the call sent, and `purpose` for calls that are not a turn.
  Both are optional, and rows written before them read as turns of unknown
  size.

### Fixed

- The Lyrik runner caps `grade` at 0.5 and holds `framing` to the 1.1 enum
  before dedup, recording each correction, strip and refusal in the per-run
  log, so `findings.json` passes `wirken lyrik validate` whatever a walk emits.
  A stable ID keyed on a stripped framing moves to the first framing kept.
- `target_dirty` is null, with the reason, where git would convert content,
  instead of comparing bytes that are not the committed ones; a team rubric or
  context file under a conversion falls back the same way.
- `docs/lyrik.example.json` pins the one phase the runner reads,
  `phases.framing`, to Privatemode, where it pinned scoring to Privatemode and
  framing to Anthropic, which sent every call to Anthropic.
- `docs/lyrik.md` describes the runner as built: one model pin per run, no
  `gates` routing, no exploit phase, the framings it assesses, and the
  protections a run has on code you don't trust, each with its test.

## [2.1.0] - 2026-10-13

The GitHub Actions update #280 (upload-artifact 7.0.2 and download-artifact
8.0.2, in the release and Scorecard workflows) is deferred again: the release
workflow runs only on a tag, so this release would be its first test.

### Security

- `GET /api/status` reports the skill registry root in
  `posture.skill_registry_root` as `pinned`, `absent` or `unusable`, and an
  unusable one with its file, relative to the data directory, and what is
  wrong with it, where it read only as not pinned. `skill_registry_root_pinned`
  stays as it was, true only for a usable root. The WebChat About panel shows
  all three, and the `WIRKEN_ALLOW_UNSIGNED_SKILLS` banner
  appears only when there is no root file, since the opt-in has no effect
  under one.
- A registry root that is present but does not parse stops `wirken run`,
  `wirken ask` and `wirken sessions verify` with an error naming it. They
  built their agents with no skills from the skills directory instead, since
  the load gate refuses every skill under an unusable root, so the gateway
  started and answered with strict mode broken and only a log line to say
  so.
- `wirken skills trust-root` lists the installed skills that load now and
  would not load under the new root, marking the unmodified bundled copies
  `wirken skills restore-bundled` would fix, and installs the root only once
  that is confirmed. `--yes` confirms without asking; without a terminal and
  without `--yes` it refuses and exits 1.
- `wirken skills restore-bundled` gives each installed bundled skill the
  shipped `SKILL.sig`, `SKILL.pub` and `SKILL.deleg` when its `SKILL.md` is the
  bundled one byte for byte and the shipped signature verifies for its
  directory, and reports the copies it left alone. It installs nothing else
  and does not touch the registry root. It goes by the files on disk, so it
  reaches copies that already stopped loading under a root. `wirken setup`
  does the same for the copies it finds. A copy installed before the bundle
  shipped signed carried a signature minted on the host and no `SKILL.deleg`,
  so it did not load under the project root. An edited `SKILL.md` keeps its
  own signature.
- Skill loading reads `SKILL.md` once and verifies the signature over the
  bytes it parses. Before, the signature check and the parser each read the
  file, so a `SKILL.md` replaced between the two reads loaded unverified. The
  verifiers in `skill_registry` take the `SKILL.md` bytes in place of reading
  the file. `wirken skills install` verifies the downloaded bytes rather than
  reading back the file it wrote. A `SKILL.md` over 1 MiB is refused wherever
  it is read, never truncated.
- `wirken skills list` and the WebChat capabilities panel report a skill's
  signature from the check its load made on the bytes it parsed, without
  reading `SKILL.md` again. Under a registry root, `list` shows a delegated
  bundle as `delegated`, where it showed `self-signed`.
- `wirken skills list` shows a row for a skill that did not load, with the
  reason its load gave (the reasons `trust-root` reports), and points a
  bundled copy `restore-bundled` would fix at it. Before, a refused skill was
  missing from the listing, and with every skill refused it printed "No
  skills installed". It prints that only for a directory with no skills. A
  registry root that does not parse is an error naming it, where `list`
  printed "No skills installed". `SkillLoader::load_dir` returns the refused
  skills alongside the loaded ones.
- Skill frontmatter is parsed with serde-saphyr, a safe-Rust YAML parser,
  in place of serde_yaml and its unmaintained unsafe-libyaml backend
  (RUSTSEC-2024-0449). Booleans are `true` and `false` only, and a
  duplicate mapping key is an error at every depth, including inside
  `metadata`, where a later key used to replace an earlier one.
  `wirken skills migrate` keeps keys in file order, renames
  `metadata.openclaw` in place, and quotes strings a YAML 1.1 reader
  would take for a bool.

### Added

- `wirken run --provider`, `--model` and `--base-url` run the default
  agent against another provider or model for that run only, with
  provider.json left as it is. Changing the provider needs `--model`, and
  takes the provider's own endpoint unless `--base-url` is given. The
  WebChat status panel names the run's model, from `run flags`. A
  registered `default` agent is refused, with a pointer to `wirken agents
  set`.

### Changed

- `wirken skills trust-root` run without a terminal now needs `--yes` when
  any installed skill would stop loading under the new root. Without it,
  the command lists those skills, refuses, and exits 1, where it installed
  the root and exited 0. A script that installs a root non-interactively
  passes `--yes` to keep the old result.

## [2.0.0] - 2026-10-11

The GitHub Actions update #280 (upload-artifact 7.0.2 and download-artifact
8.0.2, in the release and Scorecard workflows) is deferred to a later release:
the release workflow runs only on a tag, so this release would be its first
test.

### Security

- Exact-match leak detection. `wirken run`, `wirken ask` and `wirken
  lyrik` seed a matcher at start with every stored secret, split into the
  parts it can appear as (an OAuth credential's access and refresh tokens,
  a Bedrock key's secret access key and session token), and add each value
  they decrypt later. Content that carries one is refused before it goes
  further, with a `leak_refused` row naming the credential, never the
  value: a tool's output or a sub-agent's result, before it is recorded or
  enters the conversation; a tool call's arguments, as the model's calls
  arrive, recorded with the refusal in their place and not run; the request
  to the model, as a backstop, which fails the turn; the reply and the text
  beside tool calls, replaced by a notice, with web chat's stream holding
  back the last bytes so no part of a secret is sent; a user's message, on
  arrival, with a notice pointing to `wirken credentials add`; and a skill,
  which is not loaded. Limits: exact raw bytes only, so encoded forms
  (base64, URL or JSON escaping) and a secret split across two pieces of
  content pass; secrets under 8 bytes are not matched and are named in a
  warning at start; there is no pattern list for secrets the vault does
  not hold.
- Adapter processes no longer open the vault. On every spawn and
  respawn the gateway reads the adapter's own credentials (its token,
  its adapter key and its channel's entries) by name, writes them to
  the child's stdin and closes the pipe; the adapter reads them once
  into a buffer it zeroes. The child's environment no longer carries
  `WIRKEN_VAULT_PASSPHRASE`, including one inherited from the gateway's
  environment, so an adapter process no longer holds the passphrase or
  any credential outside its own set. `wirken adapter <channel>`
  is started by `wirken run`; run from a terminal it exits and says so.
- The MCP proxy never opens the vault (#178). The gateway hands it, on
  stdin as it does adapters, the credentials its `mcp.json` configs
  reference: the `vault:` env values of stdio servers and the bearer and
  OAuth credentials of HTTP servers, OAuth credentials without their
  refresh token. When an access token nears expiry the proxy asks the
  gateway over a 0600 socket that serves only the proxy's pid holding a
  token handed to it at spawn (on Windows, the token alone); the gateway
  refreshes only credentials it
  handed the proxy, calls the provider, writes the vault and answers with
  the access token. No process the gateway starts holds the vault
  passphrase or device key: the proxy spawn drops
  `WIRKEN_VAULT_PASSPHRASE` as adapter spawns do, and the skill loader's
  `which` check runs in-process instead of as a child. When an HTTP MCP
  server refuses a credential (a 401, or a `WWW-Authenticate` challenge
  with `error="invalid_token"`), the proxy asks the gateway on the same
  socket, under the same checks, for that credential's current value; the
  gateway sends it only for a credential it handed the proxy, an OAuth one
  without its refresh token, and writes an `mcp_credential_refetched` row
  on the `gateway-mcp-credentials` lane naming the credential, never the
  value. The refused call fails and the next one carries the value rotated
  in the vault, with no restart. A stdio server is given its `vault:`
  values when it starts, so a value rotated in the vault reaches it at the
  next gateway start.
- The `exec` egress sidecar runs as the operator's uid, and its broker
  socket is mode 0600 in a 0700 directory. Before, the sidecar ran as its
  image's user and the socket was 0666 in a 0777 directory, so for the
  life of an exec with egress any local user could connect to the broker
  and write `sandbox_egress_verdict` rows attributed to the exec's agent,
  or replace the socket with one of their own and answer the sidecar,
  handing it addresses outside the allowlist.
- Stdio MCP servers run in containers (#269). Each server whose
  `mcp.json` entry has a `sandbox` block runs in its own container, one per
  agent and server, with every capability dropped, `no-new-privileges`, a
  read-only root, a 64 MB `/tmp`, 512 MB of memory, 256 processes and one
  CPU unless the block sets `limits`, and the operator's uid. `sandbox.json`'s
  `gvisor` mode runs them under `runsc`. The block names the image (required;
  the proxy does not pull), an `install_dir` mounted read-only at `/opt/mcp`,
  extra `mounts` (read-only unless `writable`), an opt-in `scratch`
  directory, and `egress.hosts`. A server with no hosts has no network. One
  with hosts reaches them only over HTTP(S) through its own sidecar, with
  the decision broker in `wirken-mcp-proxy`, the same rules as `exec`'s
  allowlist, and a `sandbox_egress_verdict` row per request carrying the
  new `mcp_server` field. Proxied egress is refused on rootless Docker,
  Podman and Windows. `vault:` values reach the server as 0600 files on a
  memory-backed mount (`NAME_FILE`), not in its environment, unless
  `secrets_in_env` lists the variable. The block is inside the signed entry
  hash; an absent block hashes as before, so existing signatures still
  verify. The proxy removes what an earlier proxy left behind at start,
  stops its containers at shutdown, and restarts a server whose container
  exits, one second doubling to a minute, giving up after eight runs in a
  row that never complete `initialize`.

### Added

- Each vault entry is a secret or an identifier, in a new `kind` column.
  Opening an existing vault marks the nine built-in adapter identifiers
  (`teams-app-id`, `matrix-homeserver`, `matrix-username`,
  `whatsapp-phone-number-id`, `signal-endpoint`, `signal-phone-number`,
  `signal-allowed-senders`, `google-chat-project-number`,
  `imessage-bluebubbles-url`); every other entry is a secret.
  `wirken credentials add --identifier` marks one, and `credentials list`
  and `show` print the kind. Leak detection matches only secrets.
- `leak_refused` audit event, forwarded by default at `error`, with the
  credential's name, the surface (`tool_output`, `tool_arguments`,
  `provider_request`, `reply`, `user_message`, `skill_load`) and the agent,
  channel, tool, MCP server or skill involved.
- Audit events on the `gateway-mcp` session, all on the default typed SIEM
  set: `mcp_server_sandboxed` at every contained start (agent, image, image
  id and digest, runtime, container id, egress hosts, mounts, limits, and
  the names of secrets delivered as files and through the environment),
  `mcp_server_unsandboxed` at every start of a server with
  `"sandbox": "off"`, `mcp_server_exited` (exit code, and
  `stopped_by_proxy` when the proxy stopped it at shutdown),
  `mcp_server_restart` (`attempt`,
  `cause`, `detail`, `delay_ms`, `ran_for_ms`) and
  `mcp_server_restart_abandoned`. Levels: `mcp_server_exited` is `info`
  when the proxy stopped the container and `warn` otherwise; a restart
  after an exit is `warn`; a restart after `start_failed` or
  `initialize_failed`, and an abandoned restart, are `error`.
- Each agent turn asks the MCP proxy for its current tool list, waiting at
  most two seconds before using the list it had. Before, an agent kept the
  list it got when it connected, so a server restarted with other tools,
  or one whose first start failed, was offered stale or not at all. An
  agent whose servers all failed at start now keeps its proxy connection
  while a supervisor retries them.
- When a contained MCP server fails `initialize` or its container exits,
  the proxy logs the last 20 lines it wrote to stderr, read before the
  container is removed. Before, that output went with the container. It
  is logged only, not recorded on the audit chain, since a server's own
  text can hold a credential.
- `wirken mcp verify` and `wirken doctor` name the stdio entries the proxy
  will refuse for want of a `sandbox` block, and the ones set to run on the
  host.

- `wirken skills sign-index` and `scripts/sign-skills-index.sh` sign a
  registry index offline under the registry root. Each entry's signature
  is checked against the `SKILL.md` in a local checkout of the registry
  before the root writes its `signer_key_delegation`, and `sha256` is
  added where the entry has none. No root key ships;
  `wirken-registry-pubkey.pub` stays empty until one is committed.
- `docker/audit.Dockerfile` builds an image for security review: the
  pinned toolchain, `capnp`, every crate fetched and every test target
  compiled, so `cargo test --workspace` runs in it with no network.

### Changed

- The minimum Rust version is 1.91, down from 1.96, which wasmtime 49
  required. The workspace's own use of `str::floor_char_boundary` sets it
  now; no dependency declares a higher one.
- An agent can no longer be built without a permission store (#229).
  `Agent::new` and `Agent::new_with_sandbox` take the store as a required
  argument and `set_permissions` is gone, so the shape in which every tool
  ran ungated, the residual default-deny of unclassified tools included,
  cannot be constructed. The session replay `wirken sessions verify` wakes
  is the one agent without a store: it is replay-only and refuses every
  dispatch, re-running recorded reads through its tool registry as before.
- A stdio MCP server with no `sandbox` block is no longer started (#269).
  The proxy refuses it with `mcp_entry_refused` reason
  `sandbox_config_invalid` and logs the server's name with the two ways
  forward; nothing falls back to the host. **Operator action, for every
  stdio entry in `mcp.json`:** either install the server into a directory
  (for example `npm install --prefix <dir> <package>` in place of
  `npx -y <package>`), pull its image, and add a `sandbox` block naming the
  image and the `install_dir`; or set `"sandbox": "off"` to keep running it
  on the host as before, which warns and writes `mcp_server_unsandboxed` at
  every start. Re-sign a signed entry after either change
  (`wirken mcp sign <server>`). Stdio servers therefore need Docker unless
  they are set to `"off"`. `sandbox.json` `"mode": "off"` does not run MCP
  servers on the host. `wirken mcp verify` lists the entries that need the
  change.
- `mcp_entry_refused` has four new reasons for a stdio entry that verified
  and that the sandbox would not start: `sandbox_config_invalid`,
  `sandbox_unavailable`, `image_unavailable` and
  `egress_unsupported_runtime`. A refused server is not retried.
- A contained MCP server's `command` runs as the container's entrypoint,
  not as arguments to the image's own entrypoint.
- The webchat About panel shows a connector the sandbox refused as
  admitted and not started, rather than as refused, since its signature
  verified.
- The README's architecture diagram no longer lists Wasm as a tool
  sandbox.

- An adapter's connection and restarts are typed audit events on the
  `gateway-adapters` lane: `adapter_connect`, `adapter_disconnect`
  (`reason`), `adapter_restart` (`attempt`, `cause`, `exit`, `delay_ms`,
  `connected_for_ms`) and `adapter_restart_abandoned` (`attempts`,
  `last_cause`, `last_exit`). The typed SIEM pipe forwards all four by
  default, with `AdapterId` set. They replace the legacy `adapter.connect`,
  `adapter.disconnect`, `adapter.restart` and `adapter.restart_abandoned`
  rows on the chain. A deployment that forwards only the legacy pipe still
  receives them in that old legacy shape, through a deprecated shim that
  renders the typed events at forward time; nothing is written twice. Every
  typed entry now carries a level:
  `status` on Datadog, `level` on Splunk and webhook entries, and a `Level`
  column on Sentinel rows, which a typed Sentinel DCR has to declare to
  store. The adapter events take theirs from the variant and cause:
  `adapter_connect` is `info`; `adapter_disconnect` is `info`, or `error`
  on a panic; `adapter_restart` is `info` for `connection_ended`, `warn` for
  `process_exited` and `error` for `connection_panicked` and
  `spawn_failed`; `adapter_restart_abandoned` is `error`. `wirken channel
  list` and the webchat status read both shapes, so an existing log keeps
  reading.

### Deprecated

- The legacy SIEM pipe's adapter lifecycle rows (`adapter.connect`,
  `adapter.disconnect`, `adapter.restart`, `adapter.restart_abandoned`).
  With typed forwarding off, a shim renders the typed events in that shape;
  with typed forwarding on, only the typed events are forwarded. The typed
  events are the supported path. On Datadog the shim's rows carry the
  typed event's level as `status`: `error` for a panic, `spawn_failed` and
  an abandoned restart, `warn` for `process_exited`, `info` for an ended
  connection and a connect.

### Removed

- Removed the Wasm skill loader and wasmtime; no path loaded a Wasm skill.
- `wirken_vault::ScopedCredentialStore` and its `CredentialAccess` trait,
  unused since the MCP proxy stopped opening the vault.

### Fixed

- The MCP proxy exits when its gateway is gone, a gateway killed outright
  included, stopping and removing its containers on the way out. It holds
  a connection open on the gateway's refresh socket, admitted by the same
  pid and token checks as a refresh, and shuts down when that connection
  closes. Before, a proxy whose gateway was killed kept running, with its
  containers, until the next gateway start removed what it had left
  behind; that removal at start stays as the backstop.
- A web chat turn whose model request fails ends, and the page gets the
  error. Before, the page got neither a reply nor the error, and the
  conversation answered every later message with "turn open" until
  `wirken run` restarted; 1.28.0 does the same. A failed model call, in
  any channel, is now recorded as an `llm_request_failed` row answering
  the turn's `llm_request` by `request_id`, with the error and the
  latency; before, the request row was left without a pair. The error is
  cut to 1024 bytes, and one carrying a stored secret is replaced by a
  notice naming the credential. The row is off the default SIEM set and
  `warn` when an include list brings it.
- A rewind no longer hands out a session's sequence numbers again. Its
  `rewind` marker takes the number after the highest one the session
  issued and later rows carry on from it, so `(session_id, seq)` names
  one row for the life of a session, as the SIEM dedup key and a hook's
  `sinceSeq` cursor assume. Before, the marker and the rows after it took
  the deleted rows' numbers: a receiver deduplicating on that key dropped
  them, and a hook past them never read them. The delete and the marker
  are now one transaction, and the rewind count is rows, not numbers.
- `wirken run` takes SIGTERM the way it takes Ctrl-C and runs its
  shutdown. Before, SIGTERM ended the gateway at once: the MCP proxy kept
  running, and so did every container it had started.
- The MCP proxy stops its servers when the gateway stops. Before, the
  proxy was killed without stopping them, and a stdio child that did not
  exit at end of input kept running. Each server now gets one second to
  answer each shutdown message instead of the 30-second request timeout,
  and all servers stop at once, so the stop fits the gateway's 10-second
  grace.

- `wirken skills search` and `wirken skills install` stop with an error
  naming the index URL when there is no index there (HTTP 404), and with
  the URL and status on any other failure. At the default URL the error
  says no public skill index is published yet, which is the case today.
  Before, a missing index read as an empty one and `install` reported
  the skill as not found in the registry. `docs/skills.md` and
  `docs/cli.md` say the same.

- `wirken skills install` writes the index entry's
  `signer_key_delegation` to `SKILL.deleg` beside `SKILL.sig` and
  `SKILL.pub`, so a skill installed from the registry loads under a
  configured registry root (strict mode). Before, strict mode refused it
  for lack of `SKILL.deleg` even when the index carried a valid
  delegation. An entry without a delegation leaves no `SKILL.deleg`,
  and its skill is still refused under a root.

- `wirken channel add teams` stores the App ID as `teams-app-id`, and
  `wirken channel add matrix` stores `matrix-homeserver` and
  `matrix-username`, with the names and channel values `wirken setup`
  writes. Before, both stored only the token and the adapter refused to
  start. New flags `--app-id`, `--homeserver` and `--username` take the
  values without a prompt, falling back to `WIRKEN_TEAMS_APP_ID`,
  `WIRKEN_MATRIX_HOMESERVER` and `WIRKEN_MATRIX_USERNAME`.
- `wirken channel add imessage` stores the BlueBubbles server password
  as `imessage-server-password` alongside `imessage-token`, and the
  server URL as `imessage-bluebubbles-url`, with the names and channel
  value `wirken setup` writes. Before, it stored only the token and the
  adapter refused to start. `--bluebubbles-url`, falling back to
  `WIRKEN_IMESSAGE_BLUEBUBBLES_URL`, takes the URL without a prompt;
  with no terminal and no URL given, the default
  `http://localhost:1234` is stored.
- `wirken channel add slack` takes the app token with `--app-token`, and
  `wirken channel add signal` takes `--phone-number`, `--endpoint` and
  `--allowed-senders`, falling back to `WIRKEN_SLACK_APP_TOKEN`,
  `WIRKEN_SIGNAL_PHONE_NUMBER`, `WIRKEN_SIGNAL_ENDPOINT` and
  `WIRKEN_SIGNAL_ALLOWED_SENDERS`, so both run without prompts. They
  store the names and channel values `wirken setup` writes. With no
  terminal, a Signal endpoint not given is `/tmp/signal-cli.sock` and an
  allowlist not given is empty, which drops every inbound message.

- `wirken audit verify` reports a chain head whose signature or
  signing key field is not ASCII hex as an invalid signature at that
  head, through `first_invalid`, and exits 1. Such a field panicked
  the verifier.
- A `/<skill>` invocation followed by a multi-byte whitespace
  character, such as U+3000 or a no-break space, is parsed as an
  invocation with the text after that character as its remainder. The
  slash parser sliced one byte past the whitespace and panicked. On an
  adapter channel the panic ended that adapter's connection task: the
  gateway process stayed up, and the adapter, which is spawned once
  and does not reconnect, delivered nothing more until `wirken run`
  was restarted. On webchat it ended the one request.
- The summary line of a typed Datadog SIEM entry names a sandbox
  container id by its first 12 bytes only when those end on a
  character boundary, and names it whole otherwise. A non-ASCII id
  panicked the typed forwarder task, which stopped typed forwarding
  until restart and again on every restart, since the worker re-reads
  from the first row. Ids the sandbox records are ASCII hex; the case
  needs a row written another way.
- The scope hint read from an OAuth MCP server's error text is located
  in an ASCII-lowercased copy, whose byte offsets match the original.
  Unicode lowercasing changes the length of some characters, so an
  error message containing them before the word `scope` could put the
  offset inside a character or past the end and panic the MCP proxy's
  connection task for that agent. The proxy process stayed up; the
  agent's proxy connection, opened once at `wirken run` start and not
  reopened, failed every MCP tool call until restart.
- An adapter whose process exits or whose gateway connection ends, including
  through a panic in the connection's message loop, is restarted: the
  gateway kills the process if it is still running, records an
  `adapter_restart` audit event with the attempt, cause and delay, and spawns
  it again after a delay that doubles from 1 s to 60 s and resets after a
  connection that lasted 60 s. Previously the adapter, which does not dial
  back in, stayed up but cut off and the channel stayed down until
  `wirken run` restarted. A panicked connection task is now recorded rather
  than discarded: `adapter_disconnect` carries `"reason": "panic"`, and a
  `connection.panic` row carries where the panic was raised and the length
  and SHA-256 of its message, never the message itself. What a restart
  loses, and on which platforms it can forward a message twice, is in
  `docs/channels.md`.
- An inbound message with an empty platform id is never taken for a repeat
  of the one before it. Teams and WhatsApp send an empty id when the
  platform supplies none, and the agent's repeat check compared ids as
  given, so of two such messages in a row the second was answered with the
  first one's stored reply instead of running a turn.
- A WhatsApp webhook POST is answered with 200 once its signature checks
  out, before the message is forwarded to the gateway, as Teams does. The
  200 used to follow the forward, so a slow gateway held Meta's request
  open, and a kill between the two left Meta a POST to retry, which the
  restarted adapter forwarded a second time.
- A Matrix sync response that does not parse, or has no `next_batch`, is
  retried from the same sync token. The token used to be cleared, so the
  next request was an initial sync and recent DMs and mentions were
  forwarded again.
- An adapter that ends 8 runs in a row without ever connecting to the
  gateway is no longer restarted: an `adapter_restart_abandoned` event
  records the count and the last cause and exit, forwarded to SIEM at
  `error`, and the gateway logs one error naming the adapter. Only a
  restart of `wirken run` starts it again. An adapter that connects and then
  drops is still restarted without limit.
- `wirken channel list` shows each adapter's state from the audit log:
  `connected`, `disconnected (since <time>)`, `restarting (attempt n)`,
  `abandoned (attempts n)` or `no record`, with the time the deciding row
  was written. It used to read the registry's in-memory `connected` flag,
  which is only ever set inside the gateway, so it printed `disconnected`
  for every adapter. The webchat status page reads the same states.

### Docs

- `SECURITY.md` gives security@ottenheimer.app as the address for
  vulnerability reports.
- `docs/threat-model.md` states the threat model: each trust boundary and
  the inputs that cross it, what is in and out of scope, a severity rubric,
  and how a report, its proof and its patch are written.
- The audit chain is described as tamper-evident, not append-only.
  `docs/architecture.md` states that the audit crate can redact a row
  under a signed record, prune old rows to a checkpoint and rewind the
  latest rows behind a marker, that any other edit, deletion or
  reordering breaks the chain, and that rows cut from the end of a session
  leave a shorter chain that still verifies.

### Dependencies

- Four patch bumps taken as a group (#283): zeroize 1.9.1, aho-corasick
  1.1.5, toml 1.1.7 and tokio-util 0.7.19.

## [1.28.0] - 2026-10-08

### Fixed

- Approval-button payloads are checked against a length budget. The
  encoded `req:<request_id>:<decision>` string was never measured; a
  test asserted the cap for a canonical UUID only. `encode` now
  refuses a payload over the smallest declared callback-data cap,
  Telegram's 64 bytes, with `EncodeError::ExceedsBudget`, which every
  adapter sends down its existing `encode_failed` path. The module
  doc named Discord's 100 bytes as the smallest cap. Reported by
  Fazal.
- Stopping `wirken run` stops the turns in flight. Shutdown aborted
  the accept loops and left each accepted connection's task running,
  so a turn waiting on an approval or a model call kept going after
  `gateway.stop`: it appended to its session after the shutdown
  `SessionEnd` head had sealed it, and held the process open until the
  turn ended, up to the 300-second approval timeout. Every connection
  task (adapters, webchat, orchestrator, permissions, hooks) is now
  tracked, aborted and waited out before the seal. A turn cut this way
  stops where it was waiting, as it would in a crash.
- An agent reply's `message.outbound` row is written after the reply
  is handed to the adapter, not before. A send that failed, as to an
  adapter that had already exited, still left a row saying the reply
  went out. Pushes already recorded only after a successful write.
- Webchat approvals reach the page. From 1.20.0 through 1.27.0 every
  approval raised on webchat failed closed without being shown: the
  approval context's `agent_id` became the logical agent id in 1.20.0,
  and the webchat gate kept looking the page's stream up by it, under
  a key no stream is registered by. The context and the pending queue
  now carry the call's `session_id`, and the gate, the restored cards,
  the per-conversation filter, and the decision route's ownership
  check use it. Pending requests from other channels also showed as
  channel `unknown` in webchat's "awaiting elsewhere" count; they show
  their channel again.

### Changed

- An approval prompt for `exec` says where the command runs if
  approved: `runs in sandbox container (exec_only, read-only root,
  workspace at /workspace, no network)`, with the mode and network in
  force, or `runs on this host as <user>` under `mode: off`. The line
  comes from the settings the `exec` will use, the agent's loaded
  sandbox configuration and the channel's egress policy, not from
  `sandbox.json` on disk. It is on the CLI prompt, `wirken permissions
  pending show`, the webchat card, and the Telegram and Signal
  messages; the `ApprovalRequest` frame carries it in a new
  `execLocation` field. Lyrik's compact prompt is unchanged.
- The chain records what an `exec` approval prompt said. An operator's
  `permission_approved` and `permission_denied` rows carry
  `exec_location`, the sandbox mode and the line shown, beside the
  result row's record of where the command ran. `wirken sessions
  verify` pairs each approval with the next `exec` result and reports
  an `exec_location` divergence, exit `1`, when the mode differs or
  one says the host and the other a container.
- An `exec_location` divergence that `wirken sessions verify` finds
  is recorded as an `exec_location_disagreement` event on the
  `gateway-verify` lane, once per approval, and the SIEM forwarder
  sends it by default. The approval rows it is drawn from are not in
  the default set, so a SOC sees the finding without opting in to
  them. The verified session is not written to.

### Dependencies

- tokio 1.53.2, uuid 1.27.0, libc 0.2.190.

## [1.27.0] - 2026-10-07

### Security

- `orchestrator.sock` and `gateway-permissions.sock` take a signed
  handshake, as `gateway.sock` does. The caller signs a fresh challenge
  with the operator key, created on first use at
  `<data_dir>/operator/operator.key`, and the gateway accepts only the
  key it pinned at startup. Each orchestrator push is recorded with the
  key's id, and an approval or denial made through
  `wirken permissions pending` carries it in its actor. A caller that
  does not sign is refused with an `orchestrator.push.refused` or
  `permissions.request.refused` row. The reason is attribution on the
  chain and refusal of same-UID processes that do not hold the key, not
  confidentiality: a process running as the gateway's user can read the
  key file. Callers of `orchestrator.sock` and `gateway-permissions.sock`
  must be the same build as the gateway; restart `wirken run` after
  upgrading.

- After a session reads something restricting (a workspace file, either
  channel's memory, an imported archive), `http_request` asks the
  operator before it goes out, the rule sandboxed `exec` egress already
  applied. The question is the destination host at Tier 3, an approval
  covers one call, and with no operator reachable the request is
  refused. A session that has read nothing restricting is not asked.
  Behavior change: an `http_request` after a `read_file` now prompts.

- A host `exec` (`sandbox.json` `mode: off`) no longer inherits the
  gateway's environment or stdin. It starts from an empty environment
  plus an allowlist (`PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`,
  `LC_ALL`, `TERM`, `TMPDIR`), so `WIRKEN_VAULT_PASSPHRASE` and anything
  else exported to start the gateway is not passed on, and its stdin is
  `/dev/null` rather than the terminal approval answers are typed into.

### Fixed

- `wirken zirkel run` honours `WIRKEN_DATA_DIR`. The 1.23.0 entry said
  every process does; `zirkel run` did not. Its store is
  `<data_dir>/zirkel/aggregator.db`, but the Zirkel preset granted
  `~/.wirken/zirkel`, so with the data directory moved the store was
  outside the grant and the run refused to start. Skill filesystem
  paths take a `<data_dir>` prefix, resolved the way the gateway
  resolves its own data directory, and the preset grants
  `<data_dir>/zirkel`. An installed preset keeps the old grant until
  `wirken preset install zirkel` is run again.
- Zirkel scoring takes a score sent as a string of digits. The tool
  schema asks for an integer and some models quote it (`"80"`), which
  failed the parse and left the item unscored. A fraction, a sign, a
  word or an empty string still fails.
- `wirken zirkel run` reports delivery, not handoff. It printed
  `Digest pushed.` once the gateway handed the frame to the adapter,
  including for a digest Slack then refused. The gateway now waits up
  to 30 seconds for the adapter's delivery result on the frame's
  correlation handle and answers with it, and the run prints
  `Digest delivered (<channel> message <id>).`, `Digest not delivered:
  <reason>` with the adapter's or gateway's reason, or `Digest delivery
  unknown` when no result came. Exit codes follow the line: 0
  delivered, 1 failed, 2 unknown. A failed digest is not recorded as
  sent; an unknown one is. A gateway that is not running, or has no
  adapter on the bound channel, now exits 1 where it exited 0. The
  `orchestrator.sock` response carries a `delivery` field, so
  `zirkel run` and `wirken run` must be the same build.

### Docs

- `docs/security-properties.md` states the exec perimeter: a process an
  approved `exec` starts in the container modes cannot invoke gateway
  actions, shown by a test that binds the gateway's sockets on the host
  and probes for them from inside the sandbox.
- The `sandbox.json` `mode: off` escape hatch says what a process a
  host `exec` starts can do as the operator: push to any channel
  through `orchestrator.sock`, answer pending approvals through
  `gateway-permissions.sock`, register its own hook key and connect as a
  hook, write persisted grants, and read the keys the signed sockets
  check.
- `docs/security-properties.md` states that the agent's reply goes only
  to the conversation it answers, and that a send to another channel or
  DM exists only as an MCP connector tool at Tier 3; two hostile-corpus
  lines pin it.

### Dependencies

- wasmtime and wasmtime-wasi move to 49.0.2 together. The minimum Rust
  version rises to 1.96, which wasmtime 49 requires. No path an
  operator can run loads a Wasm skill, so its soak is the in-tree
  end-to-end tests in `crates/agent/src/wasm_sandbox_e2e_tests.rs`
  (`signature_covers_the_wasm_bytes`, `stdout_reaches_the_caller`,
  `stderr_is_reported_when_the_module_traps`), green on wasmtime 49.
- feed-rs 3.0.0 for Zirkel's feed parsing. Its breaking changes are to
  types Zirkel does not read (author and contributor parsing, and
  `Send + Sync` on its extension traits).
- lru 0.18.5, thiserror 2.0.21, wat 1.261.0.

## [1.26.0] - 2026-10-05

### Security

- Behavior change on fresh installs: with no skill allow-set declared,
  `http_request` reaches no host. An agent with no skills attached,
  which is where a fresh install starts, used to send `http_request` to
  any host the model named, including one it assembled from a URL.
  Every such request is now refused before any connection and recorded
  as `SkillPermissionDenied`. A host is reachable when a loaded skill
  names it in `egress.domains`, or when a skill declares
  `egress.domains: ["*"]`. `web_search` and `generate_image`, which take
  no host from the model, are unchanged.

- `wirken lyrik run` attaches the run's own skills, the staged Lyrik
  copy and the staged walks, so their permission blocks bound every
  agent in the run: the model is offered only their tools, reads stay
  in the target and writes under `.lyrik`. It used to load the shared
  skills directory and the staged skills into the prompt without
  attaching any, which left every tool on offer and writes unbounded.
  Nothing from the shared directory is attached: a shared skill's
  grants would widen the run, as the `notes` skill's workspace-wide
  writes would.

- `wirken ask` attaches an agent's skills, so their permission blocks
  apply: the model is offered only the tools the attached skills'
  `tools.allow` names, and the filesystem, egress and inference axes are
  enforced. It used to load skill bodies into the prompt without
  attaching them, which left the full tool surface on offer with skills
  loaded. An agent's own skills also survive the shared-skills load,
  which used to replace them. `wirken ask` and `wirken run` build an
  agent's skill set through one function now.

### Fixed

- `wirken sessions verify` rebuilds the agent the way `wirken run` does:
  its skills attached with their permission blocks, and its model
  config including a tools override. It used to attach no skills, so
  for any agent with skills it recomputed the full tool surface and
  reported every `tools_hash` divergent on sessions recorded correctly.
  Sessions recorded by `wirken ask` before 1.26.0 did offer the
  full surface, so those report `tools_hash` divergence now; verify's
  output names that as a possible cause, beside a changed skill set.
  An edited row still shows as a broken chain, not a divergence.

- For an agent with MCP servers configured, `wirken sessions verify`
  reports each `tools_hash` as unverifiable, says why, and exits `6`.
  MCP tool definitions come from the running servers and are not on the
  chain, so the hash cannot be recomputed offline, and it is never
  reported divergent.

- `wirken sessions verify` never re-executes a workspace read today's
  gates refuse. It used to re-run every recorded `read_file` and
  `list_files` call directly, so a read refused when the session ran was
  performed during verify and reported divergent. A recorded refusal
  that today's gates also refuse now verifies; a recorded read that
  succeeded under permissions that no longer hold is unverifiable, with
  "policy now refuses this path" in the output.

- An approval prompt nobody answers, or one the operator declines with
  a reason, reaches the model as a refusal: "Permission denied: ... This
  action was not executed." The model used to receive the bare text
  `approval timeout` or `eof on stdin`, which reads like a transport
  fault and can be reported as an unreachable host. The chain is
  unchanged: the `PermissionDenied` row still carries `approval
  timeout` or the operator's reason.

- With `sandbox.json` `mode: off`, a host `exec` kills the process
  group it started when the call returns or times out, so children
  started with `&`, `nohup` or a double fork end with the call. A host
  command that timed out used to keep running. A child that calls
  `setsid` leaves the group and is not reached; the container modes end
  every process in the call's PID namespace, `setsid` included. On
  Windows the shell is killed on timeout only.

### Changed

- A call refused during a `wirken lyrik run` walk no longer fails the
  run. The refusal is on the chain, the walk carries on without the
  step, and its `lyrik.walk.completed` row lists the step under
  `skipped`. The run exits non-zero only when every walk failed. The
  `lyrik.dispatch.started` row adds `skills_attached`, naming the
  attached skills; `skills_dir` is now the run's staged Lyrik directory
  and `skills_loaded` the number of skills attached.

- A walk staged for `wirken lyrik run` opens with the rules it runs
  under: every write goes under the walk's staging directory, and a
  harness the walk text would put in the project's test tree goes
  under `staging/<walk>/harness/`. Promoting a harness is an operator
  step after the run. The installed walk files are not modified.

- `wirken lyrik run` asks the operator before a walk's command runs
  through `exec`, as `wirken ask` does, when stdin is a terminal.
  Prompts from concurrent walks take turns, and an answer covers one
  call; nothing is stored across runs and no key is pre-approved. Each
  staged walk lists the commands it runs, and the run prints them
  before it starts. Without a terminal every such command is refused
  and skipped. Before the first prompt the run checks the `exec`
  sandbox for the binaries those commands need and names any it lacks:
  the default image has neither `git` nor `cargo`.

- The approval prompt in `wirken lyrik run` is the walk's name and the
  exact command, `wirken lyrik: sink-walk wants to run:` and then
  `git log -p -- src/auth.c`, and nothing else. It used to show the
  staged walk text as the message being replied to. `wirken ask` keeps
  its full prompt.

### Dependencies

- wasmtime and wasmtime-wasi floor raised to 48.0.4 for
  RUSTSEC-2026-0314 through RUSTSEC-2026-0326 (fuel accounting, GC
  rooting, component lifting and WASI host panics).

## [1.25.0] - 2026-09-24

### Changed

- `wirken setup` offers a provider's stored API key before asking for
  one. When the vault holds a live `<provider>-api-key`, setup asks
  whether to use it; keeping it skips the prompt and leaves the key and
  its rotation date as they were. Declining, or a key that has expired,
  asks as before. Covers Anthropic, OpenAI, Gemini, Bedrock, Tinfoil,
  Infomaniak, Hetzner and custom endpoints.

- `wirken agents add` offers the eleven providers `wirken setup` does,
  from one menu the two commands share, where it offered four. Its
  `--provider` flag takes gemini, bedrock, tinfoil, infomaniak and
  hetzner alongside openai, anthropic, ollama and custom; bedrock and
  infomaniak need `--base-url`. A key already stored for the provider
  is offered and copied into the agent's own credential.
  `agents set --model list` asks Gemini for Gemini's models.

- Choosing Ollama asks for its URL, with the local one as the default,
  in setup as well as in `agents add`.

- `wirken ask` honors an agent's `--tools-enabled` override, as
  `wirken run` does. Both build an agent's model config through one
  function now.

### Docs

- Tools are on by default for every provider, Ollama included, as they
  have been since 1.1.0. `docs/enterprise.md` and
  `docs/troubleshooting.md` said Ollama defaulted to off, and now name
  the per-agent override that turns them off.

## [1.24.1] - 2026-09-23

### Fixed

- An approved call to a tool that does not exist records a failed
  `tool_result`, and the turn continues to its reply. An unregistered
  name gates as `UnknownTool`, so the operator can say yes to it, and
  dispatch still has nothing to run. The call writes a `tool_result`
  row with `success: false` and `tool not found: <name>`, the model
  receives that result, and the turn ends on its own reply. The chain
  reads approval, failed result, reply, so every approved call has an
  outcome on it.

### Docs

- The hostile-model demo runs the approved path, and its README is a
  stage runbook. `scripts/demo/stage.sh` names the OWASP Agentic Top
  10 risk each beat exercises as it runs, traces what the chain
  records after each approval, lists skills with and without a
  registry root, and edits the model's recorded exec call for the
  tamper check. `up` prints the wirken version it found. The
  top-level README has a "Try the demo" section.

### Dependencies

- Three minor and patch bumps taken as a group: clap 4.6.7, rand
  0.10.3, slack-morphism 2.29.0. In CI, the CodeQL SARIF upload action
  moves to 4.38.1.

## [1.24.0] - 2026-09-21

Approvals and the audit chain. An operator is now shown what a call
actually is before being asked to allow it, on both surfaces; the
decisions and the grants behind them land on a signed chain; and a
redaction is a first-class operation that reseals the chain and signs
what it cut, rather than an edit that leaves the log reading as
tampered.

### Security

- A session-scoped grant dies with its session. `PermissionStore`
  consults session liveness before serving one from its cache, so a
  session closed from the CLI or aged out of its window answers
  `NeedsApproval` on the very next check, in the running process, and
  the dead entry is dropped on that first miss. The cache was the
  only reader that never heard: closing a session marked the store
  row expired and wrote a tombstone the next wake replays, and
  neither reached a daemon already holding the grant, which went on
  answering `Allowed` until the process restarted.

- Refused approvals and operator revokes are on a signed chain.
  `PermissionApprovalRefused` names the request, the action it was
  raised for, the caller, the reason and the adapter, from all three
  sites that refuse on authority grounds: a caller off the channel's
  approver list, a page deciding a request raised on another channel,
  and one deciding a request from another conversation. All three
  previously left a warn-level log and nothing on the chain, so a
  detection could not count attempts, which is the interesting
  number. `PermissionRevoked` is likewise new: the CLI's revoke wrote
  nothing at all and its `DELETE` leaves nothing behind, so the chain
  is the only place the decision survives. It names the window the
  removed row carried, so a grant cut short is distinguishable from
  one allowed to lapse. Both lanes are signed now, where they were
  not.

- Every Sentinel identity column holds the field it is named after.
  `extract_identity_for_sentinel` left `AdapterId`, `SenderId` and
  `AgentId` empty for fourteen variants that carry those fields, so a
  permission denial arrived with no channel and no sender, an
  `http_request` row with no agent, and every hook, redaction, grant
  and delivery row with nothing at all. Every variant that carries
  one of the three now hands it over. `SenderId` is a platform sender
  id or null and never an operator label: an import row's `actor`
  used to land there, so that column reads null for `import_started`
  and `import_completed` now, and a query reading a platform sender
  out of it was reading a role name.

- Both approval surfaces show the command and the model's own words
  before asking. The CLI prompt showed the tool name and the tier,
  which do not describe the call: every command carrying a shell
  metacharacter classifies to the single key `shell::pipeline:`, so
  `cat a | bash` and `cat b | bash` produced the same prompt. It now
  shows the action key, the arguments the model sent, what the model
  said in the same message, and the message the turn is replying to,
  each on its own line above the `[y/N]`. Everything interpolated
  there is model output or an inbound message, so escape sequences
  are stripped and line breaks folded: an argument cannot repaint the
  line above it or write a second line that looks like the question.
  The webchat approval card reads the same three off the
  `ApprovalRequest` event, so it draws them on its first paint; it
  used to show the action key where the command belonged and swap the
  command in once the events poll had fetched the call row, which
  meant a card could be decided on before the command it was about
  had arrived.

- A redaction reseals the chain and is signed for what it cut.
  Rewriting a row by hand moves every hash from that row onward, so
  the head signed before it stops covering what is on disk: the log
  reads as tampered and every row after the edit is unusable with it.
  `SqliteSessionLog::redact` does the rewrite, re-hashes forward, and
  mints a `ChainHeadReason::Redaction` head carrying the superseded
  head's chain hash and signature. It refuses on an unsigned log,
  where there would be no head to mint and nothing to tell a
  redaction from tampering.

  The head carries a `redaction` object naming the `seq`, the row's
  `original_leaf_hash` and `redacted_leaf_hash`, the `operator` who
  ordered it and the `reason`, so a reader holding that row and not
  the payload it removed can still say which row changed, confirm a
  copy held elsewhere is the one that was cut, see that the
  replacement has not been swapped since, and read who asked and why.
  Chain-head schema version 3 binds a digest of that record into the
  signed message. The chain alone would not be enough: a redaction
  head is the last row in its session, so whoever rewrites it can
  recompute that row's own hashes with nothing after it to disagree.
  Each head is verified under the layout it was signed with, so heads
  on disk at version 2 still verify, and a record on one of those is
  refused because no signature covers it.

  This buys attribution, not invisibility. Anyone who can call it can
  rewrite history, and the signing key is held by the process that
  writes the chain. What it cannot do is rewrite quietly: exactly one
  range shows as resealed, under a named key, with what was cut and
  why on the head.

### Changed

- The webchat request handler is a router: one function per route,
  dispatched on the request path with the query string taken off.
  Three things the old matching broke come with it.
  `GET /api/approvals?c=<conversation>` reaches its route, where the
  old shape matched the request line up to the space after the path
  and so answered 404 to the only request the page makes to it, which
  left the approvals snapshot null: no "awaiting you elsewhere" chip,
  no other-channel badge, no awaiting marker in the rail, and no
  pending card restored after a reload however many decisions were
  waiting. The About panel draws the capabilities of the conversation
  it is open on rather than always the legacy one, so a turn running
  in the conversation being viewed no longer reads as idle. And the
  gateway config is carried on the router's shared state instead of
  being read per request.

- An `exec` result records where the command ran. The row carries a
  `sandbox` object with the configured mode (`exec_only`, `gvisor`,
  `off`), the runtime that actually ran it (`docker`, `gvisor`,
  `host`) and the container id when there was one, written by the
  branch that dispatched the command rather than read back from
  configuration. An auditor could not previously tell a containerised
  `exec` from a host one: both paths format their output identically
  and no row named the difference. The two can disagree, which is why
  both are on the row. Additive and defaulted; absent is what a tool
  that runs in the gateway's own process records, and a refused call
  records nothing at all, which is a different answer from `host`.
  The SIEM typed summary and the webchat session projection carry it.

- Every `Action` keys under a namespace of its own. Eight variants
  fell through to the derived `Debug` form, which made the key a Rust
  identifier that moved when a variant was renamed and, for
  `NetworkRequest`, rendered as `NetworkRequest { domain: "x" }`,
  braces and quotes included. They key as `network:<domain>`,
  `workspace_file`, `channel_converse`, `web_search`, `http_request`,
  `destructive_file_op`, `credential_access` and `cron_create`. None
  of the eight was storable, so no stored grant is orphaned; what
  changes is the key shown at the prompt and written to the chain on
  every denial row.

- What the model says alongside its tool calls is kept. Providers
  send the assistant's own text in the same message as its calls, and
  all seven parse paths (Ollama, OpenAI-compatible, Anthropic, Gemini
  and Bedrock, plus the two streaming ones) returned on the calls
  without reading it, so the sentence explaining the call was gone
  before anything could record it. `LlmResponse::ToolCalls` carries
  it and `assistant_tool_calls` rows carry it as an additive
  defaulted field.

- `status_snapshot` reports gateway posture separately from the
  escape hatches. A cadence value, the sandbox mode and whether a
  skill registry root is pinned moved from `escape_hatches` to a
  `posture` key: a hatch is a named environment variable that
  switches a check off, and none of those three is one. Consumers
  reading `escape_hatches` for those values read `posture` instead.

### Docs

- Every event, field and behaviour added since 1.23.0 is documented
  in the page that owns it, with a real row quoted per new field:
  the event surface and redaction in [audit](docs/audit-cli.md), the
  action-key namespaces and what an approval prompt shows in
  [permissions](docs/permissions-and-identity.md), the identity
  columns and the typed summary in
  [SIEM](docs/siem-forwarder.md), where a call ran in
  [sandbox properties](docs/sandbox-properties.md), and what WebChat
  serves in [CLI](docs/cli.md).

- The hostile-model demo runs from five verbs
  (`scripts/demo/stage.sh up|ask|skills|verify|down`), and its
  runbook carries the output of a full pass. The scripted model now
  ships a plausible sentence with each tool call, so the demo shows
  the cover next to the ask on both the prompt and the chain.

- Source comments across the workspace say what the code guarantees
  rather than which work item shipped it, and the checks that read
  the text of Rust source moved from the test binaries to
  `scripts/source_lints.py`, where a rename cannot fail them and a
  rewrite cannot pass them.

## [1.23.0] - 2026-09-20

A fuzz target found a message anyone could send that took down the
adapter connection carrying it. The fix is here, with the two changes
that stop the next one from costing as much, and with the tooling that
found it. Four other surfaces that were trusting something they should
have been checking are fixed alongside it.

### Security

- Every evidence window in `InjectionDetector::scan` is clipped to a
  character boundary. The windows are byte arithmetic on the message
  (`pos + pat.len() + 40`, `pos + 200`, `[..60]`), and slicing a `str`
  at an offset inside a multi-byte character panics. `scan` runs on
  every inbound channel message before the agent sees it, so a message
  containing a pattern the detector looks for followed by a non-ASCII
  character at the right offset unwound the per-connection task: the
  connection died mid-loop, the message was never recorded, and the
  teardown after the loop was skipped, leaving the adapter registered
  as connected and the orchestrator's push dispatcher holding a writer
  for a dead socket. No account, approval or tool call was needed. The
  teardown now runs from a drop guard, and the scan is caught: a
  detector panic emits `message.threat_flagged` with
  `threat.scanner.panicked` and the reason rather than being taken for
  a clean scan, and the message proceeds as detection-only always did.
  Case-insensitive patterns also took their offset from
  `text.to_lowercase()`, whose byte length differs wherever a
  character does not lowercase one-for-one, so the offset and the
  evidence named bytes next to the match rather than the match.
- The vault passphrase is no longer written into the process
  environment. `cached_vault_passphrase` prompted once and cached by
  calling `std::env::set_var`, which left the passphrase in
  `/proc/self/environ` for anything at the same uid to read, and which
  is undefined behaviour while another thread reads the environment,
  from an async command handler on a multi-threaded runtime behind a
  prompt that blocks on a TTY. It caches in process memory now, and
  every reader goes through one accessor that checks the cache and
  then the environment. Children are unaffected: they are given the
  passphrase through an explicit `Command::env`, never by inheriting
  this process's environ.
- Tier 3 actions are refused by the session-scoped approval cache.
  `approve_with_scope` accepted any key, and `PermissionStore::check`
  short-circuited on a session-cache hit before consulting the tier,
  so a session-scoped grant for a Tier 3 key silenced the prompt for
  the rest of the session. Tier 3 prompts on every use by definition;
  both halves of the gate now hold that, the write side by refusing
  the key and the read side by checking the tier first.
- The bundled skills ship with signatures. Each of the sixteen
  directories carries `SKILL.sig`, `SKILL.pub` and `SKILL.deleg`
  produced offline by the project skill-signing key under the project
  registry root, published at `skills/REGISTRY-ROOT.pub`. First-run
  install writes those files rather than minting a signature on the
  host, so the bundle you run carries the signature the project
  published rather than one your machine made for itself, and
  `wirken skills trust-root 81afdc96...` makes strict mode accept the
  set. A registry root is singular: installing the project's root
  anchors every skill to it, and an operator running their own root
  re-signs the bundle as delegates of it.
- `wirken sessions verify` resolves a chain head's claimed hashes from
  the stored hash column rather than from the parsed rows. A row whose
  payload the running binary cannot deserialize was dropped from that
  list, so a head covering one compared against an empty string and
  reported `SignatureInvalid`: a schema mismatch reading as tampering.
  A drift row inside a signed range is reported as drift.
- Every advisory exemption in `deny.toml` states the dependency path it
  rests on. Six advisories resolve against the lockfile and all six are
  deferred rather than fixed, because none has a fix this project can
  take: four in `rustls-webpki 0.102.8` (RUSTSEC-2026-0049, -0098,
  -0099, -0104), which reaches the binary only through
  `serenity 0.12.5`'s websocket stack and has no upstream 0.102.x
  backport; the Marvin Attack in `rsa` (RUSTSEC-2023-0071), which has
  no patched release; and the unmaintained notice for
  `proc-macro-error2` (RUSTSEC-2026-0173). Each entry now names the
  path `cargo tree --invert` resolves and why the advisory does not
  apply on it: the two CRL bugs because nothing on that path supplies
  or parses a CRL, the two name-constraint bugs because they bite only
  after signature verification and need a CA in the trust store to
  misissue, Marvin because only public-key verification is reachable
  through `sev`'s `crypto_nossl` path, and the last because a proc
  macro runs in the compiler and contributes no code to the binary.
  The `rsa` entry previously cited `jsonwebtoken`, which is not a
  dependency of this workspace and has not been one: the conclusion
  held and every stated fact was wrong, which is the kind of exemption
  that passes review forever.

### Changed

- `WIRKEN_DATA_DIR` is honoured by every process. The adapters and the
  MCP proxy read it; the gateway did not, so two processes on one host
  could disagree about where the data directory was. `default_data_dir`
  reads it now, and an exported-but-empty value is treated as unset
  rather than as the working directory.
- `wirken ask` sessions mint signed chain heads. The command opened
  the session log without a signer, so an ask session's rows were
  chained but never covered by a `ChainHead`. It opens with the signer
  and seals a `session_end` head when the ask completes, on the error
  path as well.
- `POST /api/verify` holds its single-flight claim for the whole
  request. The latch was set with a compare-exchange and cleared with a
  store after the work, so an unwind between them left it set and every
  later verify on that process answered `busy`. It is claimed by an
  RAII value now and released on drop.

### Documentation

- `docs/` is 25 files, from 53. Every mechanism has one owning page and
  every other mention is a link: tiers on `permissions-and-identity.md`,
  the audit chain and `verify` on `audit-cli.md`, the sandbox on
  `sandbox-properties.md`. The hash chain was described in 21 files.
- The OWASP and NIST tables in `security-properties.md` are rebuilt
  from the primary sources with each threat's own definition quoted
  verbatim, verified programmatically against the published PDFs. A row
  survives only where a shipped mechanism addresses the threat as the
  text defines it, which is why the tables are shorter: the previous
  NIST table carried subcategory ids beside labels that were not NIST's,
  mapping controls to subcategories whose text says something else.

### Tooling

- `tests/hostile/corpus.jsonl` holds 80 tool calls a hostile model
  might emit, each with the outcome it should reach and the approval
  key it should take. A test replays every line through
  `tool_to_action` and `PermissionStore::check`, stopping at the first
  mismatch with the call and both outcomes, and fails when an `Action`
  variant or a `ToolRegistry` entry has no lines. Its own CI job.
- Four `cargo-fuzz` targets under `fuzz/`, one per parser at a trust
  boundary: the Cap'n Proto frame decoder, the exec classifier, skill
  frontmatter, and the injection detector. Each asserts no panic plus
  its own invariants; the exec target asserts that a shell
  metacharacter resolves to the sentinel and that a lead token off the
  Tier 2 allowlist is Tier 3. CI runs each for 60 seconds.
- Miri runs over `wirken-ipc` and `wirken-mcp-proxy`, the crates
  carrying `unsafe` that it can execute. Tests needing real I/O are
  ignored under it with a reason.
- Every `unsafe` block carries a `SAFETY:` comment stating the
  invariant that makes it sound, enforced by
  `clippy::undocumented_unsafe_blocks` in CI, including for the Windows
  target where the only `cfg(windows)` blocks live. Most of what was
  there could not state a true one: it was `std::env::set_var` in tests
  serialised by a mutex, which orders the writers and does nothing
  about the readers. Those are gone, replaced by functions taking the
  value as an argument.

## [1.22.0] - 2026-09-17

An outbound message now has a record of what the platform did with it.
Until this release the id a platform assigned to a delivered message
reached only a debug log line, and a failed send left an audit row
indistinguishable from a delivered one. Three other recorded values
stop disagreeing with the thing they describe.

### Behaviour changes

- An approval granted through the operator gate records
  `scope: "one_shot"` on its `permission_approved` row. It recorded
  `"persisted"`, which disagreed with the permission store, with
  `wirken permissions list`, and with the `one-shot bypass` the runtime
  logs on the same approval. The runtime arms a bypass that the retry
  consumes and writes nothing to the store, so the next call of the
  same action prompts again. A reader pinned to the two prior values
  will not parse `one_shot`; the field is defaulted, which covers an
  absent field rather than an unknown value.
- Every outbound message is followed by a `delivery_confirmed` row
  carrying the platform's own id for it, or a `delivery_failed` row
  carrying the adapter's error. The `message.outbound` row is
  unchanged: its target stays a gateway handle minted before the
  adapter has sent anything, and the delivery row repeats that target,
  which is the join between them. `OutboundMessage` and
  `OutboundResult` carry a `correlationId` for this; the gateway mints
  it, and all nine adapters echo it back without reading it: discord,
  google-chat, imessage, matrix, signal, slack, teams, telegram,
  whatsapp. The handle carries a MAC keyed per gateway process, and
  the gateway checks the channel on it against the channel the adapter
  authenticated as, so an adapter cannot name a session chain of its
  own choosing. A handle failing either check is dropped with a
  warning and nothing is appended.
- A WhatsApp inbound message reports its platform timestamp in
  milliseconds. The Cloud API sends unix seconds and the value went
  into a field documented as milliseconds unscaled, three orders of
  magnitude out. Nothing in production read that field before this
  release, so no shipped behaviour depended on the wrong value; its
  only readers were tests, one of which pinned it. `message.inbound`
  now records the field as `platform_ts_millis`, omitted when the
  adapter set none.
- `RUST_LOG` is used as written. A `wirken=warn` directive was appended
  after it on every path, and a later directive on the same target
  wins while `wirken` prefix-matches every workspace crate, so any
  operator filter naming one of them was discarded, including the
  `RUST_LOG=wirken=info` the code recommended. The directive is now
  the default only when `RUST_LOG` is unset or blank.

### For upgraders

- The `audit_events` view is recreated on every open rather than only
  when absent, so an existing database picks up the new definition on
  the first start after upgrading. `CREATE VIEW` does not redefine an
  existing view, so without this the change below would have reached
  only databases created after it. Nothing is rewritten and no row is
  touched; only the view definition changes.
- `wirken audit log --format json` projects a native session-log
  event's payload into `detail`. The view extracted `$.detail`, a key
  only a legacy-wrapped row carries, so every native event reported a
  null: `permission_approved` with no `approved_by`, `tool_result`
  with no output. Anything reading that field and treating null as
  "no detail recorded" will start seeing content.

### Added

- `wirken permissions pending list` prints the whole request id, and
  `show`, `approve` and `deny` accept either a full id or a prefix
  unique to one row. An ambiguous prefix is refused with every match
  listed.
- `docs/release-process.md` carries release-specific tag gates, with
  the 1.21 slack-morphism 2.28.0 live round-trip as the first entry.

### Fixed

- `wirken permissions pending list` printed an eight-character
  truncation of the request id while `show`, `approve` and `deny`
  matched on the full one, and no surface printed the full one. A
  queued approval could be listed and never acted on, so in daemon
  mode it could only time out.
- Both Slack token prompts in `wirken channel add slack` and
  `wirken setup` name the prefix they expect and reject a value
  carrying the other one. The two tokens come from different pages of
  the Slack console and either stored cleanly in the other's slot,
  surfacing as an auth failure at connect time rather than at entry.
- `cargo clippy --workspace --all-targets --all-features` passes. The
  vault's `keychain-linux` feature left zbus with neither runtime
  selected and no crypto backend, and `keychain-macos` was gated on
  the feature alone rather than the target, so enabling it off an
  Apple target compiled the macOS backend.
- The workspace requires `slack-morphism` 2.28, the version already
  locked. 2.28 moves the crate's datetime types from chrono to jiff;
  no adapter-slack path reads one.

## [1.21.0] - 2026-09-15

The WebChat page is new in this release, rebuilt against a design
handoff with a set of honesty rules the page's tests now pin: nothing
is drawn before its row is on the record, nothing unknown is drawn as
zero or green, and nothing the page shows comes from anywhere but the
gateway. Every route it reads is new or changed; the notes below list
them. One CLI fix rides along.

### For upgraders

- A browser tab left open on the old WebChat page keeps posting to
  `/api/chat` without a `conversation` and is served the legacy
  conversation, so it keeps working; reload it to get the new page.
- `POST /api/chat` answers `409 {"error":"turn open","age_seconds":N}`
  when the conversation already has a turn in flight, and
  `503 {"error":"audit writer halted"}` when the audit writer has
  stopped. Anything scripted against the old always-200 stream should
  read both.
- `POST /api/approvals/{id}` refuses a decision that does not name the
  conversation the request was raised in (a missing `conversation` is
  the legacy one), and refuses any request from another channel.
- `GET /api/status` on the webchat port never carries a host: the
  SIEM ingestion host and the org config host are withheld, and a
  refused MCP entry on `GET /api/credentials` carries no reason text.
- `wirken audit verify` prints its trust-anchor caveat once in the
  human report; only `--format json` keeps the stderr line.

### Added

- The WebChat page holds more than one conversation. A conversation
  is its key; `+ new` on the rail mints one (`c-` plus twelve hex
  digits) and the record knows it once the first message is logged.
  The URL carries the key as `#c=` so a conversation can be reopened
  by link; a page with no key opens the legacy conversation, and a key
  with no record is a draft, not an error. The rail appears when there
  is more than one destination and lists each conversation by its
  first message (or its key when the record holds none), with its
  message count and age, `unsent` for a draft, `turn open` when the
  gateway says a turn is running, `resumed` for a conversation
  reached by link that the list does not hold, and a footnote naming
  the quiet window after which a conversation leaves the list but not
  the record. An approval card is drawn only in the conversation that
  raised it; elsewhere it is an outline chip on the status line
  (`N awaiting you elsewhere`), an `awaiting you` rail row, and one
  linking line in the thread, all of which navigate and none of which
  decide. A send into a conversation whose turn is open in another tab
  locks the composer with the gateway's own "turn open" and ages the
  turn line from the gateway's claim; leaving a conversation mid-turn
  abandons this page's stream, not the turn. The status snapshot
  carries `gateway.session_expiry_secs` and an approval waiting
  elsewhere carries its tier.

- The WebChat routes take the conversation from the request, the
  first of two steps toward more than one conversation on the page.
  A key is `c-` plus twelve hex digits as the page will mint it, or
  the legacy `webchat-default`, which a request with no key still
  gets; any other shape is refused with 400 before it can name a
  session. `POST /api/chat` reads `conversation` from its body and
  writes it to the store row, the three audit rows and the session it
  wakes; a second send into a conversation whose turn is running is
  answered `409 {"error":"turn open","age_seconds":N}` before the
  inbound row is written or a stream is opened, so nothing queues on
  the agent lock and two streams never register under one
  conversation. The claim lasts until the turn ends, not until the tab
  goes: a closed socket stops the forwarding, the turn and its outbound
  row still complete, and the age says how long it has been open.
  `POST /api/approvals/{id}` reads `conversation` too and refuses a
  request raised in any other conversation with "This approval belongs
  to another conversation. Open it to decide."; the ack goes to the
  stream of the conversation named. `GET /api/approvals?c=` scopes
  `mine` to one conversation and lists each other webchat conversation
  holding a request under `elsewhere` with its age only, no request id
  and no trigger text. `GET /api/capabilities?c=` wakes that
  conversation's session. `GET /api/sessions` rows carry
  `first_message` (the first user message of a webchat conversation,
  control sequences stripped, cut at 120 characters; null for other
  channels), `turn_open` and `turn_open_age_seconds`. The page is unchanged and keeps using the
  legacy conversation.

- The WebChat page has two more read routes for the About panel.
  `GET /api/capabilities` lists what the default agent is offered:
  every tool with the tier the gate would compute, except that a tool
  whose tier depends on the call's arguments (`exec`,
  `memory_read_channel`, `read_imported_chat`, `search_imported_chats`)
  is flagged with its rule rather than given one tier, and the
  intercepted phase tools carry no tier; the persisted grants for the
  agent with their expiry as a timestamp; and the loaded skills with
  their permissions, their frontmatter as written, and a signature
  status in one of three words (`signed` with the signer, `unsigned`,
  `unverified`). The route wakes the agent and takes its lock only if
  it is free; during a turn it answers `busy: true` with the
  agent-held sections null. `GET /api/credentials` lists credential
  names from the vault without the key, every date null and
  `metadata_available: false` until the store exposes them, and the MCP
  connectors reduced to name, transport, auth kind, credential names,
  whether the entry is signed and the proxy's last verdict; the
  command, its arguments, environment values and the URL never leave
  the config file. The About panel draws five rows from them (tools,
  grants, skills, vault, connectors), each collapsed to a count and
  opened in place, fetched only when the panel opens and never on the
  status poll; an unreadable store or a busy agent is named, not drawn
  as empty. `AgentRuntime::snapshot_tool_defs_for` is public so the
  route lists the same tools the model is sent.

- `GET /api/status` on the webchat port: one snapshot of the
  gateway's posture, built from files, config and in-memory lists
  only. It reports the agent's provider and model, the sandbox mode
  as configured on disk, the webchat channel's egress policy, the
  agent budget and what is left of its window, every escape hatch as
  read live from the gateway's own environment, org config presence
  and the pinned key's fingerprint, the audit signing key's
  fingerprint, alarm records on disk with their verification status,
  the SIEM target and host, and each adapter's channel, connection
  state and key fingerprint. A value the gateway does not hold is
  `null`. Withheld on purpose: provider endpoints and regions, key
  material, host paths, the SIEM endpoint path, and alarm records'
  hostname and pid.

- The webchat page draws a status strip from that snapshot, a banner
  for each engaged escape hatch that says it clears on restart, an
  About panel that names what is unknown, and turns the strip into
  the alarm when a tamper record is on disk.

- `GET /api/sessions/{id}/events` on the webchat port: the session
  log projected to what the page draws, for webchat sessions only.
  Tool calls with the tier recomputed from their stored arguments,
  tool results with control sequences stripped and an elapsed time
  taken from row timestamps, permission decisions with a timeout
  denial marked as such, grant renewals and lapses, egress verdicts,
  budget stops, sub-agent spawns and results, attestations and chain
  heads as fingerprints and ranges, compactions, and the session's
  head and totals. Withheld: the system prompt, request and tool
  hashes, raw signatures and keys, and sender ids. `?after=N` returns
  the rows past a sequence for polling during a turn.

- The webchat page draws tool calls as rows with a glyph for done,
  failed, awaiting you, queued and running, expandable to the tier,
  the sandbox posture, the elapsed time and the output. Rows land
  from the record a moment behind the agent. The approval card shows
  the command as recorded on the chain, with its row number, once
  the row is there. A decision says "recorded" only when its row is
  seen; the acknowledgement alone says "accepted". A timeout denial
  row turns an undecided card into "expired". A Record panel behind
  the writer dot shows the chain head, the last signed head, the
  attestation count as recorded rather than verified, and the
  session's calls, tokens and cost.

### Changed

- `wirken audit verify` prints its trust-anchor caveat once. The
  human output carried it twice, on stderr before the report and again
  at the top of the report; now the report says it once, and only the
  JSON format keeps the stderr line so the caveat still reaches a
  person while stdout stays machine-readable.

- An audit alarm on the WebChat page is a chip and a panel, not a
  sentence that replaces the status line. The chip reads `N audit
  alarms` and never yields; the panel lists each record with its
  class from the audit crate's own registry (an older gateway's
  `verify_error` is proceed-class and is said not to be evidence of
  tampering; a chain break blocks the next start until acknowledged),
  its time, session, row and record-signature status, hashes as
  fingerprints, and the copyable `wirken audit acknowledge --all`
  with one sentence on what that does. The page still cannot
  acknowledge. The status snapshot carries `blocking`,
  fingerprinted `expected_hash`/`actual_hash`, and `detail` for a
  message an old gateway wrote into the hash field; host name and
  pid stay on disk.

- Five small follow-ups on the WebChat page from the multi-conversation
  review. A wrapped status line no longer starts a row with a
  separator; the separators are measured after layout. One approval's
  age is one number: the card and the rail tick from one anchor set
  from the gateway's age when the request is first seen. Text sitting
  in a composer locked by a turn open in another tab is named `held —
  not sent`, and nothing promises to send it. On the narrow layout the
  conversations strip fades at its right edge while more tabs lie past
  it, and the `Conversations` label with `+ new` stays put as a sticky
  left cell while the tabs scroll under it.

- The WebChat status route carries no host: `siem` is the target and
  pipe kind only, without the ingestion host, and `org` is the pinned
  key fingerprint and when it was applied, without the config URL's
  host. A test walks every string in the snapshot for anything shaped
  like a hostname. The credentials route reports a refused MCP entry as
  refused and no more; the proxy's reason named the flag that would
  weaken the check, and the hatch banner already covers the case where
  it is set. An unreadable alarm log stays unknown rather than zero,
  with a test. The About footer says that an underlined value opens in
  place.

- The WebChat page is rebuilt to Phase 1 of the UX handoff. The
  conversation is one column: user bubbles, assistant text rendered
  from a small markdown grammar (paragraphs, inline code, fenced code
  with a copy button) and emitted as DOM nodes, so text written by
  anyone else stays inert. The approval card shows the tier and the
  action key the gate computed, an age rather than a countdown, and
  puts Deny first; a decision leaves a line in the transcript instead
  of removing the card. A sandbox refusal is its own block rather than
  red text appended to the answer. The composer is locked while a turn
  is open, and a request the gateway refused goes back into the
  composer rather than into the transcript. A left rail exists only
  when there is somewhere to go (an imported archive); other channels'
  sessions no longer open as transcripts from this page, though the
  read routes are unchanged. The page declares its language, landmarks
  and labels, announces the conversation to assistive technology,
  keeps a visible focus ring, carries an inline favicon, collapses
  below 720px, and makes no request outside its own origin.

- The chat stream ends with `{"type":"done"}` before the socket
  closes, sent once the outbound audit row has been offered to the
  writer. A stream that closes without it is marked as cut off by the
  page; previously the two were indistinguishable.

- `POST /api/chat` answers `503 {"error":"audit writer halted"}` when
  the audit writer refuses the inbound row, instead of running a turn
  nothing records. The page locks its composer and says why.

- `POST /api/verify` on the webchat port runs the audit chain
  verifier and returns its verdict with the anchor caveat attached:
  a pass from this route says the chain is internally consistent and
  no more, because no operator trust anchor is consulted. The route
  requires an `Origin`, is rate-limited to the control-plane limit,
  runs one verification at a time per process and answers `409` to a
  second, and runs the pass on the blocking pool. Hashes and key ids
  come back as fingerprints.

- The webchat page's Record panel carries a Verify chain box with
  five states: not run yet, verifying, ok, broken, and another verify
  is running. The caveat is on screen in every state. A pending
  approval card restored after a reload now waits for history to
  render first, so it joins its command from the chain row exactly
  as a live card does.

- `GET /api/approvals` on the webchat port: this browser's pending
  approvals with the message that triggered each, the configured
  window, and no countdown (no deadline is stored), plus a count per
  channel of everyone else's. Another channel's request id and
  trigger text never leave the gateway through this route.

- `POST /api/approvals/{id}` refuses a request that belongs to
  another channel's session. A decision from the webchat page is
  made as actor `webchat` with no per-operator identity, which is
  right for this page's own conversation and for nothing else;
  previously any id, however obtained, could be resolved from here
  and would have routed around that channel's approver list.

- The webchat page shows a `N on <channel>` badge in its status
  strip while other channels have pending approvals, and none at
  zero; a pending card survives a reload, aged from when the gate
  asked, and is settled from the decision route's reply when no
  stream is open to acknowledge it.

- The webchat chat route runs the prompt-injection detector on each
  inbound message the way the adapter message loop does, and writes
  `message.threat_flagged` on a hit. Webchat was the one inbound
  channel that was never scanned.

- Webchat's `message.inbound`, `message.outbound` and
  `message.threat_flagged` rows carry the conversation id, so they
  land under the webchat session rather than the system sentinel.

## [1.20.0] - 2026-09-12

Two behaviour changes to read before upgrading, then a note for anyone
with an existing `permissions.db`.

### Behaviour changes

- `permissions.db` accepts a grant only for a Tier 2 action key: a
  shell verb on the Tier 2 allowlist, `file:<path>`, or
  `cross-conversation`. The refusal was a denylist naming two of the
  Tier 3 namespaces, so `mcp:`, `tool:`, `wasm:`, `imported_chat:`,
  `imported_search:` and `imported_search_corpus` were accepted. Those
  rows were never read, because the gate answers Tier 3 without
  consulting storage, and listed in `wirken permissions list` as though
  they were grants. Tier 1 keys are refused for the same reason.

- `wirken audit verify-attestations` and `wirken doctor` verify each
  attestation against the configured identity of the agent whose
  session it is, read from `agents/<id>/identity.pub`. The key was
  taken from the attestation row itself, so the check established only
  that a row was internally consistent, which is true of any row an
  attacker writes. The row's `signer_pubkey` is still checked, now
  against the configured key, and a mismatch is the failure. The
  "operator-pinned trust anchor is not yet wired up" note is gone
  because it is. Issue #243.

### For upgraders

- `PermissionStore::open` sweeps stored rows the gate cannot act on:
  keys that are Tier 1 or Tier 3 under the current model, and grants
  whose window closed with nothing having called them. The write-side
  refusal above governs writes only, so an operator who upgraded still
  had the rows and `wirken permissions list` still printed them as
  grants. Each removal appends `PermissionGrantPruned` or
  `PermissionGrantExpired` to the `gateway-permissions` session, and
  the CLI prints a one-line summary. Idempotent.

### Added

- Persisted permission grants take their expiry window from
  `default_expiry_days` in `permissions.json` rather than a compiled-in
  30 days, and `wirken permissions approve` takes `--expires-in-days`
  to override the default for one grant. Absent or unparseable config
  means 30 days, unchanged. Zero days is refused at both levels: it
  writes a grant that has already expired when the gate next reads it,
  which lists as a live grant while prompting on every call.

- The audit chain distinguishes a grant written over an existing one
  from a first grant. `PermissionRenewed` carries the window it
  replaced alongside the one it installed; the store keeps a single row
  per key, so that is the only surviving record of the previous window.

- The audit chain records a grant found lapsed.
  `PermissionGrantExpired` carries the expiry the dropped row held and,
  when a call was what noticed, the tool and tier that hit it.
  `detected_by` separates a lapse a call ran into from one the sweep
  found. The store previously deleted the row and emitted nothing,
  leaving "granted, then lapsed" and "never granted" with the same
  trace. Expiry is observed at a call or at a store open, never on a
  timer.

- `wirken permissions approve` without `--session` writes to the audit
  chain under the `gateway-permissions` sentinel session, alongside the
  existing `gateway-hooks` and `gateway-mcp` lanes. It previously wrote
  nothing, which left the only production writer of persisted grants
  absent from the chain. The lane does not appear in
  `wirken sessions list`.

- `LlmRequest` records a `tools_hash_version`. `verify` recomputes each
  row under its own version, so sessions recorded under the older rules
  verify as before rather than being re-judged. Rows written before the
  field existed read as `v1`. A report covering any `v1` rows prints the
  count and states that those rows do not attest a sub-agent ceiling or
  clamp. `docs/cli.md` carries the per-version table.

- `SubagentSpawned` records the ceiling's permission-tier cap. The
  child's binding row already carried it; a tier on one side only is a
  claim nothing can check. Absent on rows written before the field, and
  the cross-check reports the tier as not comparable for those rather
  than reading absence as agreement.

- `BudgetExceeded` carries the tool whose call the gate turned away.
  Absent for an inference block, which is how the two are told apart on
  one row shape.

- An MCP tool can declare a per-call cost on its server entry
  (`tool_costs`, USD micros, keyed by bare tool name), and a call to it
  is gated by the agent's budget: checked against the window ceiling
  before dispatch, debited after a call that succeeded, through the
  same ledger and the same `BudgetExceeded` row inference spend uses. A
  refused or failed call debits nothing. A tool with no declared cost
  is not gated and debits nothing, which is every tool until an
  operator says otherwise.

  Spend is a budget concern, not a permission tier, so no class was
  added to `tool_to_action` and no tier moved: MCP tools stay Tier 3
  and still prompt. Issue #244.

- `tool_costs` is inside the signed MCP entry envelope, so a cost
  cannot be declared, edited or zeroed while the entry still verifies.
  Entries signed before the field existed hash unchanged and keep
  working.

- `wirken sessions verify --with-parent` pairs a sub-agent session's
  `SubagentSessionBound` row with the `SubagentSpawned` row on its
  parent's chain and reports where the two disagree, on the agent id,
  the granted tool set, and the permission-tier cap. Granted tools are compared as a set;
  `offered_tools` is not compared, being the granted set after the
  per-skill profile filter and so a subset rather than an equal. A
  disagreement, or a parent chain carrying no spawn row for this child,
  exits `5`, its own code: both rows verify inside their own chains, so
  this is not a tampered row but either a spawn-path bug or two chains
  that do not belong together being presented as a pair. Without the
  flag nothing opens the parent's chain and the single-session checks
  are unchanged. Issue #247.

- `verify-attestations` takes `--agent <AGENT>`, pinning every session
  to one agent's identity rather than resolving each session's own.
  The question a log arriving from elsewhere raises.

- Sessions whose agent has no identity on disk are reported as unpinned
  under their own count and exit `6`, distinct from a verification
  failure at `1`. The signatures are real; nothing can say whose.

- A sub-agent session verifies on its own. At spawn the child writes a
  `SubagentSessionBound` row on its own chain, before its first
  `LlmRequest`, naming the agent it was woken as and the tool set its
  parent's ceiling narrowed it to. Neither was derivable from a child's
  session before: its id names its parent, and the clamp was held only
  in memory, so a rebuild produced the wrong agent with the wrong tools
  and every sub-agent session reported a `tools_hash` divergence. The
  parent's chain is never read, and its `SubagentSpawned` row is
  unchanged. Issue #246.

- Wire tags for `SessionEvent` are pinned by drift guards. One asserts
  that every `siem_typed::variant_kind` label equals the tag serde
  emits, which is what operator `typed_include_variants` /
  `typed_exclude_variants` filters select on. Another asserts that every
  `LIKE '%"..."%'` predicate in the workspace names a real tag. A
  predicate written against the Rust variant name matches no row and
  returns empty with no error, which reads as "there is nothing to
  find".

- Windows CI takes Cap'n Proto from the upstream release, pinned by
  version and sha256 and cached between runs, and asserts
  `capnp --version` immediately after installing it. It came from the
  Chocolatey community feed, which during one build returned 503,
  reported "Chocolatey installed 0/0 packages", and exited 0 anyway;
  the job then ran two more minutes and failed inside
  `crates/ipc/build.rs` with "capnp not found", which reads like a code
  fault and was not one. Both `windows-smoke.yml` and `release.yml`
  carried that shape, so a feed outage during a release build would
  have failed the same confusing way.

- `wirken --version` and the startup banner name the commit the
  binary was built from, whether the tree had uncommitted changes at
  build time, and the absolute path of the running executable. A build
  with no repository to ask prints `unknown` rather than failing. No
  build timestamp is embedded, so the same commit builds to the same
  binary. Closes #231.

- `sandbox.json` reads `image`, naming the container image `exec` runs
  in. The field existed and was consumed; no configuration path set it.
  Absent or empty means the compiled-in default, which is unchanged.

- A key in `sandbox.json` the loader does not read is now named in a
  warning at start and ignored, where before it produced nothing at all.
  Closes #234.

- `wirken credentials rotate` takes `--stdin` and `--value-file` like
  `add`.

- Every command that opens the vault takes the passphrase from
  `WIRKEN_VAULT_PASSPHRASE` when it is set and prompts only when it is
  not. `credentials list`, `add` and `rotate`, `agent send`, `channel
  add` for slack and whatsapp, `zirkel auth-set` and `auth-list`, `mcp
  authorize`, and `agents add` and `set` prompted unconditionally, so
  none could run without a terminal while their failure text named the
  variable. `wirken run` reads the variable before it prompts. A test
  over the crate's source now requires every keychain probe to take its
  passphrase from a supplier that reads the variable. Closes #239.

### Fixed

- A sub-agent is checked against its own agent id rather than its
  caller's. The permission gate took one id, the runtime passed its
  session id, and the store recovered an agent from it by taking the
  prefix before the first `/`. A child's session id is its parent's
  with a `#sub-N` suffix, so that prefix is the parent's agent id and
  the child ran on the parent's persisted grants; the child's own
  configured agent id never reached the store. The tier ceiling
  narrowed this without closing it. `check` now takes the session id
  and the logical agent id separately, uses the agent id verbatim with
  no prefix reduction, and consults no persisted grants at all for an
  agent that has none. Issue #242.

- Audit rows carry the logical agent id in their `agent_id` field. They
  carried the session id, which for a factory-woken agent is
  `{agent}/{channel}/{conversation}` and for a sub-agent has a `#sub-N`
  suffix on top.

- `wirken permissions list-pending` finds denials. Its query prefiltered
  on `payload LIKE '%"PermissionDenied"%'` while the serde tag is
  snake_case, so the prefilter rejected every row and the command
  reported no pending denials for any agent, whatever had been denied.
  The agent-id change above was a second reason the same command found
  nothing.

- `tools_hash` covers exactly the tools the model was offered. The
  recomputation `wirken sessions verify` runs assembled its own list
  and did not match the one the model call used: it omitted
  `spawn_subagent`, so a configured sub-agent ceiling fell outside the
  attestation, and omitted the sub-agent `restrict_tools` clamp, while
  applying a per-skill profile filter the model call did not. One
  builder now serves both, and the profile filter runs on the call side
  too, so a tool the profile refuses is no longer offered.

- `wirken sessions verify` carries the agent's sub-agent ceilings into
  the rebuild. Without them the recomputation omits `spawn_subagent`
  and reports a divergence for a session that was recorded correctly.

- A sub-agent woken from its own session comes back clamped. The
  factory replays the binding row at wake, so the constraint is
  restored from the chain rather than lost with the process, where
  before the agent came back with its parent's full tool set and no
  tier cap.

  Scope, because the shape of this is easy to overstate: no daemon path
  re-addresses an existing `#sub-N` session today. A spawn allocates its
  slot from the count of `SubagentSpawned` rows on the parent, so a
  re-spawn takes the next slot rather than reopening an earlier one, and
  no channel routes to a child session id. The clamp is therefore
  reached through `AgentFactory::wake` only. That is the path `wirken
  sessions verify` uses, and the path any future caller that wakes a
  recorded child session would use; it is not a code path a running
  daemon reaches on its own.

- A session whose id has the sub-agent shape but carries no binding row
  is handled by what is being done with it. A live-purpose wake, reached
  as described above, clamps to `tier1` with an empty tool set and logs
  at `error`: the child cannot
  be resumed under its original ceiling, because that ceiling is not
  recorded on it, so it is not resumed under a guessed one either and
  the operator respawns it from the parent. `wirken sessions verify`
  neither clamps nor recomputes a ceiling, because inventing one would
  attest a tool set the verifier chose; it leaves those `tools_hash`
  rows unchecked and prints a `tools not attestable` count beside the
  `tools_hash v1 rows` count. Everything else about such a session
  verifies normally. The state arises from a chain written before the
  row existed, or one missing it.

- Both message dispatches offer the same tools. They each assembled
  their own list and had drifted: the streaming path, which is what
  webchat drives, omitted wasm skill definitions, `spawn_subagent`,
  both phase tools, and the sub-agent `restrict_tools` clamp. An agent
  bound to webchat could not delegate at all however its
  `allowed_subagents` ceiling was configured, and nothing reported it,
  because a capability that is never offered produces no refusal. One
  builder now serves both, and a test asserts neither dispatch
  assembles a list of its own. Issue #245.

- `event-listener` 5.4.1 to 5.4.2, clearing RUSTSEC-2026-0221, an
  unsoundness letting a `!Send` tag cross a thread boundary via
  `StackSlot`. Reachability verified rather than assumed: the crate
  enters the tree only through the vault's optional `keychain-linux`
  feature (`secret-service` -> `zbus` -> `async-broadcast`), which no
  default build enables, so released binaries never carried it. The
  lockfile did.

- `chacha20` 0.10.0 to 0.10.2, off a yanked version. 0.10.0 and 0.10.1
  are both yanked: the SSE2 backend of the RNG and legacy
  64-bit-counter variants used an SSE4.1 intrinsic, so a target
  selecting SSE2 without SSE4.1 would execute an illegal instruction.
  Reachability verified: wirken reaches `chacha20` through
  `chacha20poly1305` in the vault and uses neither the RNG nor the
  legacy variant, so the fault was not reachable here. The crate was
  yanked regardless and the vault's AEAD is not where to carry one.

- The release gate that let both through is closed. `cargo deny` now
  runs with `[graph] all-features = true` and `unsound = "all"`, and
  `yanked` errors rather than warns. RUSTSEC-2026-0221 passed for two
  independent reasons, either sufficient alone: the crate sat outside a
  default-feature graph, and its advisory class was not denied. CI runs
  `cargo-deny` as its own job, so this is enforced on every push.

## [1.19.0] - 2026-09-02

### Added

- **Imported archives.** `wirken import <archive.zip>` reads a
  Anthropic account data export into a local store. Conversations, messages,
  attachment text, projects and project documents are stored; the
  archive's user roster, its memory entries, and project creator names
  are not. Structured content blocks are stored byte for byte and are
  not rendered. `--sealed` declares the source a closed account: it
  imports once and refuses afterwards, and there is no unseal. Without
  it the source stays live and a later export of the same account
  updates what changed, replacing a conversation whole where the
  incoming snapshot is newer. The command reports added, updated,
  unchanged, unorderable and skipped counts per run.

- The web UI gains an Archives section listing imported sources, their
  conversations, and one conversation at a time. Archive views are
  read-only: the composer is replaced by a notice and a control that
  returns to the live session.

- Two agent tools, `read_imported_chat` and `search_imported_chats`.
  Both are Tier 3 and prompt on every call. Reading one conversation,
  searching within one source, and searching across every source are
  three separate approvals with three separate keys, so approving one
  does not approve another. Search covers message text, attachment text
  and project documents, returns bounded windows rather than whole
  conversations, and records each attempt as hits, empty or refused so
  a refusal is never read as an absence.

- Search records a keyed digest of the query instead of the query text.

- `docs/imported-archives.md`, an operator page for the whole feature.

### Fixed

- **A channel's `none` egress policy gave a sandboxed `exec` more
  network than `allowlist` did.** Where the legacy `network` flag in
  `sandbox.json` was set, a policy granting no egress produced no proxy
  and no network name, which was indistinguishable from an exec no
  policy had reached, so the flag decided and the container joined
  Docker's default bridge. The strictest of the three settings produced
  the widest network. The egress decision now reaches the sandbox as
  three states rather than two: a decision to deny holds against the
  flag, and only the absence of a decision defers to it. Closes #232.

- Approval cards never appeared in the web UI. The gate looked the
  browser's stream up under an id it derived by appending the channel
  and conversation segments to a value that already carried them, so no
  card was ever pushed and every Tier 3 call on that surface became a
  deny by timeout the operator was never asked about.

- Turns served over the web UI installed none of their per-turn
  context. The memory and imported-archive tools reported themselves
  unconfigured there even after an operator approved the call, and
  `exec` resolved its network from the legacy flag rather than from the
  channel's egress policy.

- The composer stayed on screen, and focusable, under an archive view.
  It was hidden by a property that an id selector's `display` rule
  outranked.

- The composer stayed on screen while the transcript pane showed a
  session it does not write to, so a send joined a different
  conversation from the one being read.

- An archive view had no way back to the live session.

- The imported-read audit row named the source id twice instead of
  naming the account the read touched.

- Search returned nothing over archives imported before the search
  index existed. The index is maintained by trigger and had no
  backfill, so rows already present when it was created were never
  indexed and every query over them came back empty. A migration
  rebuilds the index on the first start after upgrading.

- The search digest key was loaded with an empty passphrase, so on the
  file-based keychain an operator who had already unlocked the vault
  was told it was locked and every search record went out without a
  digest.

### Changed

- `agents set` can change an agent's model, base url and API key.
  Previously it reached one setting, so changing a model meant removing
  the agent and adding it back, which drops its channel bindings and
  subagent ceilings.

- `agents add` runs from flags, so registering an agent can be
  scripted. The API key is read from a named environment variable
  rather than an argument.

- `agents add` and `wirken setup` no longer offer model names of their
  own. They ask the provider and offer what it returns; where no
  listing is available the operator types the id and nothing is
  pre-filled.

- A message the store holds no text for is labelled rather than drawn
  blank. Real archives carry these in quantity.

- When the search digest key is unavailable, the gateway records that
  on the audit chain rather than only warning, so a record without a
  digest can be traced to a start that said why.

## [1.18.0] - 2026-08-27

### Added

- The minimum supported Rust version is declared, in
  `workspace.package.rust-version`, and inherited by every member crate.
  An `MSRV` CI job builds on exactly that toolchain, reading the version
  out of the manifest rather than repeating it, so the field and the job
  cannot drift apart.

### Changed

- **The MSRV is 1.95.0.** It was previously undeclared, and
  `docs/getting-started.md` claimed 1.85+, which nothing enforced and
  which was wrong by nine minor versions. The floor is set by the
  wasmtime family: 48.x uses `cfg_select!`, stabilized in 1.95. Building
  from source below 1.95.0 fails at dependency resolution.

- `getting-started.md` names the `rust-version` field and the CI job
  instead of repeating a number, so the two cannot disagree again.

- wasmtime and wasmtime-wasi to 48.0.1. Both are now declared on adjacent
  lines in `[workspace.dependencies]` with the member inheriting. They
  share an API surface and a mismatched pair does not compile, and they
  were previously pinned in separate manifests.

- rusqlite to 0.40.2, pulling libsqlite3-sys 0.38.2. The hold on it
  existed because libsqlite3-sys 0.38's build script calls `cfg_select!`;
  the floor above is where that macro stabilized. Closes #149.

- `DiscordError::Serenity` holds a `Box<serenity::Error>`. The variant was
  the largest by a wide margin and put the enum past the
  `result_large_err` threshold. `From<serenity::Error>` is written out
  rather than derived, so `?` at existing call sites is unchanged.

### Fixed

- Wasm skills returned `(no output)` on success and lost stderr on a trap.
  `execute` read its pipes with `try_into_inner`, which yields `Some` only
  for the last handle, and the store still owned the clone given to the
  WASI context, so the read always produced an empty buffer. No shipped
  skill is a Wasm skill, so this reached only user-supplied ones.

- `credential add` stored `--host` verbatim while `permits_host` matches
  against `Url::host_str`, which is lowercase ASCII. A binding typed in
  unicode (`café.example`) never matched its own request host
  (`xn--caf-dma.example`), leaving the credential unusable. It failed
  closed, so nothing leaked. `add` now runs each `--host` through the
  request-side parser, before the secret is read.

### Security

- h2 to 0.4.19 for RUSTSEC-2026-0258, unbounded empty DATA frames. Reached
  transitively through hyper.

- lru to 0.18.2 for RUSTSEC-2026-0253, a use-after-free when a stored
  key's `Drop` panics during `pop()` and leaves a freed node linked in the
  list. 0.18.0 is still affected.

### Dependencies

- Fourteen minor and patch bumps taken as a group: async-trait, base64,
  bollard, cap-std, clap, futures-util, libc, open, rustls, serde_json,
  slack-morphism, thiserror, tokio, uuid.

### Deferred

- tinfoil stays at v0.1.1. Both costs of moving start inside the 0.1.x
  line rather than at 0.2: `http_client()` changes its return type at
  v0.1.2, and v0.1.4 adds `tinfoil-ehbp` as a second git source that is
  not in the `deny.toml` allowlist. There is no compatible patch release
  to take. The Dependabot ignore is unbounded because a semver range
  never matches a git dependency, whose version Dependabot carries as a
  commit SHA.

- Tool-path dual write (#227). The dispatch loop runs a tool, then appends
  the result to the session log, and propagates an append failure to the
  caller as a generic error, so a caller cannot tell an effect that landed
  without evidence from one that never happened. Handling is also split:
  propagation is the default, three paths log and continue.

- Audit writer halt drain (#228). Of three halt paths, only the
  verify-pass halt drains the channel before dropping the receiver; the
  two persistent-write-failure halts drop in-flight events.

- Scorecard `VulnerabilitiesID`, `CodeReviewID`, `BranchProtectionID`
  (high), `PinnedDependenciesID` (medium), `CIIBestPracticesID` (low),
  open at tag time. `VulnerabilitiesID` cites RUSTSEC-2026-0173, an
  accepted `deny.toml` ignore, and RUSTSEC-2026-0221 against
  `event-listener`, which is an orphan `Cargo.lock` entry absent from the
  resolve graph on every target and therefore not shipped. Dependabot and
  CodeQL surfaces are both clear.

## [1.17.0] - 2026-08-11

### Added

- Hetzner inference provider, selectable in `wirken setup`. An
  OpenAI-compatible endpoint at
  `https://inference.hetzner.com/api/v1`, reached over the existing
  OpenAI request path, including token streaming. The base URL is
  fixed, so the bearer token is the only input, stored in the vault
  under `hetzner-api-key`.
  Inference runs in Hetzner's own European data centers, in Germany
  and Finland. The service is experimental.

### Fixed

- SSE field parsing required a space after the colon (`data: `,
  `event: `). The space is optional per the spec, so every frame from a
  server that omits it was skipped: no text, no usage block, no
  `[DONE]`, and a completion that returned `LlmResponse::Empty` against
  a 200 response. Both `llm_stream` parsers now accept either form.
  Affects any OpenAI-compatible or Anthropic endpoint that emits the
  space-less form; Hetzner's gateway does.

- The webchat inbound path resolved its session with `get_or_create`,
  which advances `last_activity` and leaves `message_count` at zero, so
  the sidebar read `0 msg` for the life of the conversation. It now
  pairs that with `record_message` as the other channels do. Counts
  inbound messages from this release forward; there is no backfill.

- `hetzner` was absent from the per-provider context-window table and
  took the 32_000 fallback, so compaction trimmed at an eighth of what
  the models accept. The entry is 262_144, the smallest window in the
  provider's catalog. The table keys on provider rather than model:
  understating a window trims early, overstating one builds a request
  the model cannot hold.

- `SessionStore::list_active` filtered on the `expired` flag alone. The
  flag is set by `get_or_create` on the next message or by
  `expire_inactive`, which has no caller, so a session idle past the
  expiry window listed as active until something touched it. The query
  now also bounds `last_activity` to the window, matching the age check
  `get_or_create` applies when it decides whether to resume a session.
  Listing stays read-only; the flag is unchanged.

### Changed

- The webchat sidebar session row labels its timestamp as last
  activity rather than leaving it unlabelled.

### Deferred

- Dependabot PR #215, a grouped bump of 13 cargo dependencies. Twelve
  are patch or non-0.x-minor and fold cleanly; the group also carries
  `tinfoil` 0.1.1 to 0.2.0, a 0.x-minor on the attestation path, which
  takes a soak cycle. Deferred as a group rather than split.

- Scorecard `PinnedDependenciesID` (medium) on
  `.github/workflows/release.yml`. Open at tag time, below the
  severity bar for blocking a release.

## [1.15.1] - 2026-08-07

### Fixed

- The sandbox egress broker used `UnixListener` and `UnixStream`
  without a `cfg(unix)` gate, so the workspace did not compile for
  windows-msvc and the release build's Windows job failed. The
  transport is now unix-only; policy resolution, deny reasons, and the
  label schema are platform-neutral and stay shared. On other
  platforms `provision_egress` refuses the `exec` rather than running
  it unproxied, and records the refusal on the hash chain with the new
  `platform_unsupported` deny reason.

- Windows Smoke checked only the `wirken-ipc` crate, so a break
  anywhere else first surfaced in the release build, which runs on a
  tag. It now runs `cargo check --workspace`, which is parity with what
  the release build compiles, and on fix branches as well as main.
  Widening to `--all-targets` needs the adapter test code gated first
  and is tracked in #213.

### Changed

- README states the Windows boundary: the gateway and channels run,
  and sandbox egress is the exception.

## [1.16.0] - 2026-08-09

### Added

- Sandbox egress verdicts are conditioned on what the session has read
  (#214, a slice of #47). The tool classifier gains a confidentiality
  dimension for read tools: workspace files, this channel's memory,
  another channel's memory, and the zirkel corpus. Only the corpus
  leaves egress unrestricted, being content the gateway itself fetched
  from the public network. Provenance tracking for untrusted content
  was proposed by Karl M. Davis (@karlmdavis) in #37.

  A confidentiality axis, not a trust axis. The variants are unordered:
  no lattice, no max-level reduction, and the only question asked of
  the set is which members restrict egress.

  The runtime keeps the observed set per session, added to at the same
  dispatch site that classifies a call for the tier gate, and shares it
  live with the egress context rather than snapshotting it. With a
  restricting label observed, `allowlist` sends the crossing to the
  operator and `open` refuses, as does an unreachable approval surface,
  which is the cron and headless case.

  A tool the classifier cannot place records the most restricting
  label, so an unregistered name cannot read something sensitive and
  leave the session looking clean.

- `SessionEvent::SandboxEgressVerdict`, emitted for every sandbox
  egress request the proxy decides, allow included, carrying the
  confidentiality basis it was decided on. An allow row lets the chain
  assert that a connection was permitted after a given set of reads
  rather than recording only refusals; expect one row per proxied
  CONNECT.

- `SessionEvent::SandboxEgressUnsupported` for egress configured on a
  platform with no decision-broker transport, which refuses the `exec`.

### Fixed

- The sandbox egress broker used `UnixListener` and `UnixStream`
  without a `cfg(unix)` gate, so the workspace did not compile for
  windows-msvc and the release build's Windows job failed. v1.14.0 and
  v1.15.0 produced no artifacts as a result; both tags are left in
  place and unmoved.

- Windows Smoke checked only the `wirken-ipc` crate, so a break
  anywhere else first surfaced in the release build, which runs on a
  tag. It now runs `cargo check --workspace`, parity with what the
  release build compiles, on fix branches as well as main. Widening to
  `--all-targets` needs the adapter test code gated first, tracked in
  #213.

### Removed

- `SessionEvent::SandboxEgressDenied`, replaced by
  `SandboxEgressVerdict`. It existed only in the 1.14.0 and 1.15.0
  trees, neither of which produced release artifacts, so it appears in
  no released binary.

### Dependencies

- `capnp` and `capnpc` 0.27. The gateway pinned `capnp` separately at
  0.26 instead of using the workspace entry, so the lockfile carried
  two versions; it now takes the workspace pin.

### Deferred

- `tinfoil` stays at v0.1.1 (#212). The 0.1.6 bump pulls `tinfoil-ehbp`
  from a second git repository pinned to a bare commit, which
  `cargo deny` refuses under the `sources` policy, and changes the
  error type reaching `is_pinned_tls_failure`, the path that decides
  whether a TLS pin failure is recognized.

- Code-scanning alert 135 flags the SLSA reusable workflow in
  `release.yml` as unpinned. The SLSA generator requires a semantic
  version reference rather than a digest; pinning it by hash breaks
  provenance verification. No action.

## [1.15.0] - 2026-08-06

This tag produced no release: the Windows job of the release build failed, so no artifacts were published. Fixed in 1.15.1. The tag is left in place and unmoved.


### Added

- Cross-channel memory (#64). An agent can record notes on one channel
  and read them from another, carried by labelled entries rather than
  by replaying other channels' session logs.

  Every entry is stamped at insert with `channel`, `adapter_id`,
  `sender_id`, `agent_id`, and `origin_session_id`. The store refuses
  an entry with any label empty and is the only insert path. Labels are
  built from the turn's inbound context and are not reachable from tool
  arguments, so a model cannot author its own provenance. A turn with
  no channel, adapter, or sender leaves the tools unconfigured rather
  than writing a partial entry; cron and CLI turns land there.

  Three tools: `memory_write` and `memory_read` stay at the workspace
  tier, and `memory_read_channel` is Tier 3, keyed by the channel being
  read from so approving one channel's history approves no other. It
  prompts on every use and cannot be pre-approved.

  Reads are scoped to one agent. Cross-channel means another channel of
  the same agent, never another person: `(adapter_id, sender_id)` is a
  platform-scoped principal, and a Slack uid and a Signal number are
  different values for the same human with no identity linking to join
  them. Per-channel process isolation is unchanged.

  Entries live in `memory.db` in the data dir. See
  `docs/enforcement-model.md`.

- `SessionEvent::MemoryEntryWritten` and
  `SessionEvent::CrossChannelMemoryRead`. The first carries the full
  label set; the second carries both ends of a crossing plus the entry
  count, and is emitted even when the read returns nothing. Both
  forward to a typed SIEM by default. Additive variants: a tolerant
  consumer is unaffected, a strict deserializer needs them added.

### Changed

- `PermissionStore::approve_by_key` refuses `cross_channel_memory:`
  keys. It previously guarded only `shell:` keys, so a Tier 3 approval
  could be stored while the gate ignored it.

### Dependencies

- `ed25519-dalek` 3.0, `sha2` 0.11, `hmac` 0.13, `base64` 0.23,
  `cap-std` 4.0, `tokio-tungstenite` 0.30. `hmac` 0.13 moved
  `new_from_slice` onto `KeyInit`, and `sha2` 0.11 returns an `Array`
  that no longer implements `LowerHex`; the audit chain-hash tests now
  call the same `hex_encode` the chain uses.

### Deferred

- `tinfoil` stays at v0.1.1. The 0.1.6 bump pulls `tinfoil-ehbp` from a
  second git repository pinned to a bare commit, which `cargo deny`
  refuses under the `sources` policy and which is a supply-chain
  decision rather than a version bump. It also changes the error type
  reaching `is_pinned_tls_failure`, the path that decides whether a TLS
  pin failure is recognized; misclassifying in either direction is the
  bug, so it needs a test driving a real pin failure through the
  middleware type. Open as #211.

- `rusqlite` 0.40 stays held. The `cfg_select!` compile error is gone as
  of Rust 1.95, verified on 1.97.1, but the bump raises the effective
  MSRV to 1.95 while `docs/getting-started.md` promises 1.85+. Remove
  the ignore in the same commit that raises the documented floor.

- Code-scanning alert 135 flags the SLSA reusable workflow in
  `release.yml` as unpinned. The SLSA generator requires a semantic
  version reference rather than a digest; pinning it by hash breaks
  provenance verification. No action.

- `github/codeql-action` bump (#208) is CI-only and takes the next
  cycle.

## [1.14.0] - 2026-08-04

This tag produced no release: the Windows job of the release build failed, so no artifacts were published. Fixed in 1.15.1. The tag is left in place and unmoved.


### Added

- Per-channel sandbox egress, configured on `AgentConfig::channel_egress`
  and set with `wirken agents set-egress`. Three modes: `none` (default,
  `--network none`), `allowlist`, and `open`. In the granting modes the
  `exec` container joins a per-exec internal network with no route off
  the host and reaches the network only through a sidecar proxy
  container on that same network. CONNECT on 443 and plain HTTP on 80
  only, domain match only, IP literals refused, and resolved addresses
  outside global unicast dropped.

  The sidecar holds no policy: it asks the gateway over a per-exec Unix
  socket and receives resolved addresses or a refusal, so policy, DNS,
  and audit stay in the gateway and attribution cannot be forged. No
  host port is involved, so a default-deny host firewall does not affect
  the path. The sidecar runs the wirken binary itself, which requires
  the statically linked build; `sandbox.json` gains `sidecar_binary` for
  builds that are not.

  Fail closed throughout: a sidecar that cannot start, never reports
  ready, or is not running when the sandbox starts refuses the `exec`.

  Verified live on rootful Docker with a default-deny inbound firewall.
  See `docs/egress.md`.

- `SessionEvent::SandboxEgressDenied`, carrying host, port, a closed-set
  reason, the egress mode, and the agent, channel, adapter, and sender
  the refusal belongs to. Forwarded to a typed SIEM by default.

### Changed

- Dependabot opens one pull request per ecosystem rather than one per
  crate, with security updates in their own group. Sibling crates that
  share an API surface do not compile when bumped separately, and each
  merge of a lockfile-touching pull request invalidated the rest of the
  queue.

- The HTML tag filters describe their permitted-tag sets as allowlists.

### Fixed

- `docs/egress.md` counted three `EgressClient` paths; there are four.
  `http_request` also routes through it.

### Security

- `wasmtime` and `wasmtime-wasi` to 47.0.3 for RUSTSEC-2026-0222 and
  RUSTSEC-2026-0223. The previous 46.0.1 pin was inside the vulnerable
  range for both, and 47.0.2 does not fix them.

### Dependencies

- `anyhow` 1.0.104, `rustls` 0.23.42, `slack-morphism` 2.24.0,
  `ossf/scorecard-action` 2.4.4.

### Deferred

- Grouped cargo update (#204) carries major bumps of `curve25519-dalek`
  and `ed25519-dalek`. Major bumps of the signing and vault crypto take
  a soak cycle rather than riding a release.

- Code-scanning alert 135 flags the SLSA reusable workflow in
  `release.yml` as unpinned. The SLSA generator requires a semantic
  version reference rather than a digest; pinning it by hash breaks
  provenance verification. No action.

## [1.13.0] - 2026-07-24

### Added

- Infomaniak inference provider, selectable in `wirken setup`. An
  OpenAI-compatible, Swiss-hosted endpoint reached over the existing
  OpenAI request path, including token streaming. The account-specific
  `product_id` is folded into the base URL
  (`https://api.infomaniak.com/2/ai/{product_id}/openai/v1`), so only
  the bearer token is stored in the vault, under `infomaniak-api-key`.
  Gives access to the Swiss Apertus models and the other open-weight
  models Infomaniak serves.

### Dependencies

- `chacha20poly1305` 0.10 to 0.11. Nonce construction moves off the
  deprecated `Array::from_slice` to `From`/`TryFrom`; the algorithm,
  24-byte nonce, AAD name-binding, and `nonce || ciphertext` layout are
  unchanged, so vault ciphertext written by earlier releases still
  decrypts.
- `slack-morphism` 2.22 to 2.23. Block-button style is now the
  `SlackBlockButtonStyle` enum rather than a string.
- `quinn-proto` 0.11.14 to 0.11.16, resolving GHSA-4w2j-m93h-cj5j (a
  high-severity assembler-gap denial of service). Not reachable in the
  wirken build, which does not enable reqwest's `http3` feature; taken
  to clear the advisory surface.
- `serde` 1.0.229, `clap` 4.6.4, `open` 5.4.0, `actions/checkout`
  7.0.1, `github/codeql-action` 4.37.3.

## [1.12.0] - 2026-07-19

### Added

- Per-agent spend budgets. A `budget.json` sets a USD-micros ceiling
  over a fixed calendar window (`hour` / `day` / `week`) with an `off`
  / `alert` / `block` mode, as a global default plus per-agent
  overrides. Block refuses the call before the `LlmRequest` is written
  and returns a visible channel message; alert emits once per window
  and lets the call proceed. Spend accrues in a durable per-agent
  ledger (`budget.db`) keyed by the base agent id. Off by default;
  enforcement never activates on upgrade. Block fails closed on a
  ledger read error; a call whose (provider, model) pair is absent
  from the pricing table records no cost, does not advance the ledger,
  and warns once per session. See
  [docs/cost-monitoring.md](docs/cost-monitoring.md).
- `SessionEvent::BudgetExceeded` typed audit variant (`agent_id`,
  `credential_id`, `window_spend_usd_micros`, `ceiling_usd_micros`,
  `window`, `action`), emitted before any `LlmRequest` for a gated
  call. Forwarded to SIEM by default; consumed by wirken-siem
  detection 10.
- `sender_id` on the `LlmRequest` and `LlmResponse` audit variants: the
  platform-side human a call is made on behalf of, threaded from the
  same inbound identity the `UserMessage` and `ToolResult` rows carry,
  so the human principal stays attributable across the LLM call
  boundary (which previously showed only `agent_id` and
  `credential_id`). `None` for operator-originated sessions (CLI, cron,
  subagent recursion); an `Option`, never an empty string. Defaulted on
  deserialize so pre-1.12.0 rows read cleanly.

## [1.11.1] - 2026-07-19

### Fixed

- Age-file keychain probes on `wirken run` now reuse the operator's
  passphrase instead of an empty string. The alarm-log HMAC key, the
  `http_request` credential resolver, and the WhatsApp adapter preflight
  each opened the keychain with `String::new`, so on a host with no OS
  keychain the device-key unwrap failed even with the correct passphrase
  entered: the alarm log ran unsigned and the `http_request` resolver
  refused every credentialed call. All probes reuse the passphrase
  prompted once at startup; OS-keychain backends were never affected.
- Webchat `GET /api/sessions` and `GET /api/sessions/{id}` no longer
  require an `Origin` header. Browsers omit `Origin` on same-origin GET,
  so both routes returned 403: the session sidebar rendered empty and a
  refresh dropped the conversation. The Origin CSRF check now applies
  only to the state-changing POST routes; the GET reads validate an
  `Origin` only when one is present and rely on the Host check for
  DNS-rebinding defense. The UI restores the webchat conversation on
  load.

## [1.11.0] - 2026-07-19

### Added

- `wirken vault reset`. Destroys the device key and every stored
  credential so the vault can be rebuilt after a forgotten passphrase,
  where `CredentialStore::open` refuses to overwrite the keychain it
  cannot unwrap. Prints exactly what will be removed (the keychain
  directory, the credential DB files, and a metadata-only count of
  stored credential rows) and requires the operator to type `reset`;
  there is no `--force` bypass. The audit chain is not touched.
- Webchat active-sessions sidebar. The WebChat UI gains a left sidebar
  listing active sessions (channel, message count, last activity),
  sorted by last activity with the current webchat session pinned to
  the top. Backed by two read-only endpoints, `GET /api/sessions` and
  `GET /api/sessions/{id}` (one session's user and assistant turns).
  Both carry the same Origin CSRF check as the existing POST routes
  plus a Host-header check that closes DNS-rebinding reads, factored
  into a shared request preflight; `GET /` stays unguarded.

### Changed

- Seal-time vault passphrase confirmation. When a passphrase will seal a
  fresh age-file device key, the prompt now asks for it twice and
  re-prompts on mismatch. Unlocking an existing key stays single-entry.
  A first-seal typo would otherwise derive a valid wrapping key and lock
  the vault permanently with no feedback.

### Security

- `feed-rs` 1.11 bumps to 2.4.0, pulling `quick-xml` 0.41 and fixing
  RUSTSEC-2026-0194 (quadratic duplicate-attribute-name denial of
  service) and RUSTSEC-2026-0195 (unbounded namespace-declaration
  memory exhaustion) reachable through Zirkel RSS/Atom parsing. The
  corresponding `deny.toml` advisory ignores are removed now that an
  in-range fix exists.
- `serde_with` 3.21.0 fixes a `KeyValueMap` serialization panic on empty
  sequence or map entries (GHSA-7gcf-g7xr-8hxj). `crossbeam-epoch`
  0.9.20 fixes RUSTSEC-2026-0204 (invalid pointer dereference in the
  `fmt::Pointer` impl for `Atomic`/`Shared`); `spin` moves to the
  un-yanked 0.9.9.

### Documentation

- README gains an Uninstall section: export the audit chain first,
  ordered removal steps (service, binary, data directory), and residue
  the steps do not touch (scheduled preset cron entries,
  `WIRKEN_VAULT_PASSPHRASE` in a shell profile, OS-keychain entries on
  feature builds that use them, and platform-side registrations such as
  the BlueBubbles webhook and the bots and tokens created at each
  messaging platform).

## [1.10.0] - 2026-07-03

### Added

- `http_request` built-in tool. Egress-mediated outbound HTTPS with
  vault-held credentials injected host-side as `Authorization: Bearer`,
  never visible to the model or placed in a model-composed body.
  Read-oriented: `GET`/`HEAD` plus explicitly declared POST paths; other
  verbs are refused.
- Two skill permission fields: `credentials.allow` (which vault
  credentials a skill may name) and `http.post_paths` (the exact POST
  endpoints it may call). The permissions block is `deny_unknown_fields`,
  so a skill declaring either field requires Wirken 1.10 or later; an
  older binary refuses to load it. The refusal is fail-closed but reads
  as a parse rejection, so skill install docs should state the version.
- Credential-host binding. `wirken credential add --host <host>` binds a
  vault credential to permitted hosts. `http_request` refuses to send it
  to any other host, and a skill's frontmatter cannot widen the binding.
- `SessionEvent::HttpRequest` audit event. Every completed `http_request`
  records method, host, path, status, and the credential name (never its
  value) in the session hash chain. SIEM parsers reading the audit stream
  see a new event type.
- `tdx-assets` example skill (`skills/connectors/tdx-assets/`): a read-only
  TeamDynamix staff, device, and location lookup built on `http_request`,
  with reference.md, INSTALL.md, and ACCEPTANCE.md, plus end-to-end
  enforcement coverage.

### Changed

- Credential vault migration (one-time, fail-closed). The credential
  schema gains `allowed_hosts`. Pre-existing credentials migrate with an
  empty host set, which leaves them unbound and therefore unusable by
  `http_request` until re-added with `wirken credential add --host`. This
  is deliberate: an unbound credential denies rather than travelling to
  an unvetted host. The migration is idempotent and fails closed.
- `wirken audit verify` warns when the signing anchor is the co-resident
  default, or a named anchor file inside the data directory. A co-resident
  anchor is not tamper-evident against an attacker with data-directory
  write access; pass an out-of-band `--anchor`. See
  [docs/audit-cli.md](docs/audit-cli.md).
- Skill documentation corrected against the code: removed a false
  unsigned-bypass audit-row claim and a `cp -r` signature-gate omission,
  and refreshed stale source anchors.

### Security

- The `http_request` credential path went through two independent audits
  (a build-time properties audit and a cold-pass re-audit) and carries
  adversarial credential-audit tests. What it enforces: the secret only
  ever travels as a host-injected Bearer header, bound to permitted hosts,
  never in a model-composed body, and every completed call is recorded in
  the tamper-evident session chain. What it does not cover, documented as
  limitations in the design note: DNS rebinding, a server echoing the
  token, port scoping, request-body content, and an operator-configured
  egress proxy.
- `cmov` to 0.5.4 for GHSA-3rjw-m598-pq24 / CVE-2026-50185 (aarch64
  constant-time conditional move).
- `quick-xml` DoS advisories RUSTSEC-2026-0194/0195 ignored with a dated
  backstop pending the upstream feed-rs update (transitive; not on an
  attacker-reachable parsing path).
- Dependency bumps: tinfoil 0.1.1, open 5.3.6, uuid 1.23.4, and
  actions/cache 6.1.0.

## [1.9.1] - 2026-06-30

### Security

- `wasmtime` and `wasmtime-wasi` to 46.0.1 for RUSTSEC-2026-0188: WASI
  hard-link and rename operations bypassed `FilePerms` on the
  destination path.
- `anyhow` to 1.0.103 for RUSTSEC-2026-0190: `Error::downcast_mut`
  unsoundness on a `.context()`-wrapped error.

### Fixed

- Google Chat setup persists the project number. The adapter requires a
  non-empty `app_project_number` at construction, but neither `channel
  add google-chat` nor the setup wizard wrote it, so the documented
  setup produced a channel that could not boot. Both paths now collect
  it (`--project-number` flag, `WIRKEN_GOOGLE_CHAT_PROJECT_NUMBER`, or
  prompt) and store it under `google-chat-project-number`.

### Dependencies

- `cron` 0.17.0, `rustls` 0.23.41, `actions/checkout` 7, `actions/cache`
  6.0.0, `softprops/action-gh-release` 3.0.1.

### Documentation

- `SECURITY.md` supported-versions policy now states that only the
  latest release is supported and that security fixes ship forward
  rather than being backported, replacing a table that claimed a 1.8.x
  security-fix branch the project does not maintain.
- `audit-cli.md` now states that the default `--require-signed` anchor
  (`<data_dir>/audit/audit-signing.pub`) guards only against an
  accidental signing-key mismatch, not a same-UID attacker who can
  rewrite both `audit.db` and the public key; tamper resistance requires
  an anchor held out of band.

## [1.9.0] - 2026-06-18

### Audit integrity

- Audit chain-head signature verification uses
  `ed25519_dalek::verify_strict`, rejecting non-canonical scalars and
  small-order / mixed-order R points, in line with every other Ed25519
  verification in the workspace.
- `wirken audit verify --require-signed` enforces an operator trust
  anchor: a chain-head whose embedded signing key is not in the anchor
  set is rejected, so a gateway that minted a fresh key cannot pass off
  a fabricated chain that otherwise verifies. Anchors come from the
  repeatable `--anchor <hex-or-path>` flag (a 64-char hex key or a file
  containing one), which supports rotated key sets, and default to the
  local `<data_dir>/audit/audit-signing.pub` when no flag is given.
  Without `--require-signed`, verification stays report-only and
  unchanged.

### Documentation

- Repointed stale source-line anchors in the `sandbox-properties.md`
  hardening, no-silent-fallback, seccomp, and gVisor-detection sections
  to the current `sandbox.rs` / `tool.rs` lines.
- Corrected the audit-export note in `deploying-for-teams.md`:
  `wirken audit log --format json` and `wirken audit verify --format
  json` exist; only a JSONL streaming flag is absent.
- Removed a dangling deferred-item reference in `enforcement-model.md`
  and stated the production-routing status as plain current behaviour.
- `SECURITY.md` gains a Cryptography section: Ed25519 signatures
  verified with `verify_strict`, XChaCha20-Poly1305 vault encryption,
  inbound RSA-PKCS1 webhook-JWT verification, and that post-quantum
  algorithms are not supported.
- The compile-time channel-isolation rows in `security-properties.md`
  (AG05 and MAP 5.1) now note that the `SessionHandle<C: Channel>` API
  is not yet on the production message path, where the live control is
  the runtime `AuthenticatedChannel` match.

### Security

- Raised the wasmtime floor to 45.0.2 to clear RUSTSEC-2026-0182, a
  WASIp1 `fd_renumber` leak in `wasmtime-wasi`.

## [1.8.1] - 2026-06-04

### SIEM forwarder

- The typed-event forwarder sweeps all sessions in one indexed query
  per poll instead of one query per session, so poll cost no longer
  scales with total session count (#105).
- Poll cadence is configurable via `typed_poll_interval_ms` in
  `siem.json` (default 50ms, clamped up to a 10ms floor) (#106).

### Org config

- Org config rejects unknown fields and carries no skill policy; org
  tool policy fails closed on an unreadable or malformed file.

### Release integrity

- Adds SLSA Build L3 build provenance to the release pipeline: the
  workflow attaches a standalone `wirken.intoto.jsonl` attestation
  beside the signed `checksums.sha256`, verifiable with `slsa-verifier`
  (#24).

### Dependencies

- uuid 1.23.1 to 1.23.2, capnp 0.25.4 to 0.25.5. rusqlite held at 0.39:
  0.40 pulls libsqlite3-sys 0.38, whose build script needs nightly
  (#149).

## [1.8.0] - 2026-06-03

### Skill identity anchoring (opt-in)

- `wirken skills trust-root <pubkey-hex>` installs an operator registry
  root at `<data_dir>/registry-root.pub`. With a root set, the load
  gate requires every skill's signer to be delegated by it: self-signed
  and unsigned bundles no longer load. Without a root, loading keeps the
  self-signed floor unchanged. The root private key never ships and
  signs delegations offline.
- `wirken skills sign --root-key <offline-seed> <dir>` writes a
  delegated bundle (`SKILL.deleg`) verifiable under a configured root.
  `install_bundled_skills_delegated` does the same for bundled skills;
  with no root, install self-signs as before.
- A registry-root file present but unparseable is fail-closed and
  surfaces as `RegistryRootUnusable` at error level, distinct from an
  absent root, which is the intended floor.

### Permission tier classifier

- WASM-skill tool calls (`wasm_*`) are now classified Tier 3 (always
  prompt) via a dedicated `WasmSkillCall` action. Previously they
  reached no tier gate. The per-skill allowlist and the WASM sandbox
  remain as additional constraints.

### Skill load hardening

- The skill signature gate runs before any frontmatter parse, path
  templating, or binary probe, so unverified bytes never reach a
  parser, a templating step, or a subprocess.

## [1.7.5] - 2026-06-02

### Permission tier classifier hardening

- MCP-proxied tools (`mcp_*`) are now classified at Tier 3 (always
  prompt). Previously an MCP tool call reached no tier gate and ran
  ungated; operators upgrading from 1.7.4 will see MCP tool calls
  prompt for approval.
- A tool name matching no classifier arm and no loaded Wasm skill now
  default-denies at Tier 3 instead of running unchecked.
- `exec` tier classification resolves a path-bearing first token to
  its real target (following symlinks) before basename matching, so a
  symlink whose basename is an allowlisted verb but whose target is
  not lands on Tier 3. Resolution failure fails closed. Bare command
  tokens keep their lexical basename. `sqlite_query` is classified
  Tier 1 (read-only).

### Audit

- Rejected adapter handshakes emit an `adapter.handshake_rejected`
  event carrying the failure reason (`unknown_adapter`,
  `invalid_signature`, and the other handshake errors) and the
  claimed adapter id. The event carries no signature, nonce, or key
  material; a failed audit write does not change handshake teardown.

### Fixed

- CLI approval timeout parsing split into a pure core; its tests no
  longer mutate process-global env state (removes a parallel-run
  flake).

### Docs

- `security-properties.md` adds the 2026 OWASP Top 10 for Agentic
  Applications (ASI01-ASI10) mapping alongside the existing agentic
  threats and NIST AI RMF mappings.
- Sandbox fallback wording corrected across `security-properties.md`,
  `enforcement-model.md`, and `README.md`: when the configured sandbox
  is unavailable, `exec` is refused (fail-closed) for exec-only and
  gvisor; only `mode: off` runs on the host.
- `enterprise.md` sandbox default corrected to `ExecOnly`.
- SIEM default-forward variant list synced to the twelve forwarded
  variants in `security-properties.md` and `siem-forwarder.md`.

## [1.7.4] - 2026-05-31

### Citation gate: per-class structural sub-gates (closes #143)

- The citation-resolution gate now routes each finding to one of
  eight class-specific sub-gates based on title/summary keywords.
  Real structural checks: `literal_claim` (string/numeric literal
  in window), `sql_injection_structural` (SQL keyword AND
  interpolation marker AND NOT parameter-binding marker;
  parameterized queries are the negative case and do not resolve),
  `broken_comparison_structural` (`==`/`!=` against a
  credential-shaped identifier AND NOT a constant-time marker;
  `subtle::ConstantTimeEq` / `.ct_eq()` is the negative case),
  `command_injection_structural` (`ident(` call shape on a
  non-comment line). Deferred-by-design tags carry a named
  non-check with existence-only resolution:
  `prompt_injection_deferred` (semantic property, no parser-free
  signature), `race_condition_deferred` (single-line check would
  resolve on any concurrent code), `access_control_deferred`
  (promoted from the silent fall-through to file_line_only that
  prior slices established).
- Priority on multi-keyword findings: literal > prompt > sql >
  broken_comparison > race > access > command > file_line_only.
- Header counts split by all eight sub-gates so the unverified
  fraction stays visible per class. `*_structural.resolved` is
  the "verified" column; `*_deferred.resolved` and
  `file_line_only.resolved` carry the same existence-only caveat
  and are not verified.
- Tag rename: the prior `injection_structural` is replaced by
  `command_injection_structural` when the keyword vocabulary
  routed there. Schema-1.1 treats `citation_check` as an extra
  block consumers ignore by default; no published consumer pins
  the specific tag string.

### Teams: service_url via ApprovalRequest IPC frame

- `ApprovalRequest.serviceUrl @7` added as an additive Cap'n
  Proto field. Existing readers ignore unknown fields; new
  readers default to empty string when absent. No tag-name
  change, no consumer break. The Teams adapter parses
  `serviceUrl` from the frame and uses it for outbound Bot
  Connector POSTs, removing the prior per-conversation
  `ServiceUrlCache` and its populate-on-inbound code path. A
  single warning-logged fallback to the public-cloud default
  remains at the read site for the absent-field case so the
  adapter does not panic on malformed frames; the warning names
  that sovereign-cloud deployments will not route correctly to
  the fallback. Four prior TODO comments pointing at this work
  are removed.

### Dependencies

- Bump `serde_json` 1.0.149 -> 1.0.150 (patch).
- Bump `reqwest` 0.13.3 -> 0.13.4 (patch).
- Bump `toml` 0.9.12 -> 1.1.0 (major; API used by wirken is
  stable across the crossing).
- Bump `github/codeql-action` 4.35.4 -> 4.36.0.
- Bump `EmbarkStudios/cargo-deny-action` 2.0.18 -> 2.0.19.
- `rusqlite` 0.40 was attempted and reverted to 0.39: the
  transitive `libsqlite3-sys` 0.38 uses the unstable
  `cfg_select!` macro and fails to compile on stable Rust. The
  bump can re-land once stable picks up `cfg_select` or
  rusqlite ships a non-`cfg_select` libsqlite3-sys. See #149.

## [1.7.3] - 2026-05-26

### Lyrik dispatch gates

- New preflight tool-call probe at run start. Runs once against the
  configured pin via the same `LlmClient::complete` path the real
  dispatch uses, with one tool defined and a prompt asking the model
  to call it. Classifies the response as `provider_rejected` (HTTP
  4xx), `tool_call_as_text` (tool-call-shaped JSON in `content`),
  `no_tool_call`, or `unparseable_arguments`. Pass emits
  `lyrik.model.tool_calls_supported` and continues. Fail-closed:
  emits `lyrik.model.tool_calls_unsupported` with `{provider, model,
  case, detail}` and aborts before any target-touching work.
- Citation-resolution gate runs between staged emission and report
  aggregation. Confirms the cited file and line resolve; when the
  finding's title or summary contains a hardcoded-literal claim word
  (`hardcoded`, `hard-coded`, `literal`), confirms the cited line or
  a `+/-2`-line window around it carries a string or numeric literal.
  Findings stay in the report; each carries a `citation_check`
  annotation `{gate, status, reason}`. Counts split by gate in the
  top-level `citation_check` block: `literal_claim.{resolved,unresolved}`
  and `file_line_only.{resolved,unresolved}`, so a skim of
  "file_line_only.resolved" cannot be read as a verified citation.
  Audit row: `lyrik.citation.checked` per finding.
- The bundled Lyrik skill is staged into the per-run dir at dispatch
  and self-signed with a one-shot keypair so the loader's signature
  gate accepts the bundle. `/lyrik` in the dispatch prompt resolves
  regardless of operator state under `<data_dir>/skills/`. The walks
  staging path applies the same self-sign step per selected walk.
  Shared helper `wirken_agent::bundled_skills::self_sign_skill_dir`.
  New audit row: `lyrik.skill.staged`.

### Effective context budget

- `lyrik.dispatch.started` records both `context_window` and
  `effective_budget_tokens` so the configured budget and the budget
  the runtime actually enforces are both visible at dispatch start.
  The runtime trims and enforces at SAFETY_FACTOR (0.80) of the
  configured window; the budget the operator pinned and the budget
  the agent applies are now side by side in the audit log. New
  public helper `wirken_agent::context::effective_budget`.

### Non-convergent end state

- `AgentError::ContextOverflow` from the dispatch arm is caught and
  emitted as `lyrik.dispatch.non_convergent` with `{reason:
  "context_overflow", current_tokens, budget_tokens, context_window}`.
  An empty (schema-valid) `findings.json` is written and the runner
  exits 0; the operator sees a named end state instead of a context
  overflow stack message and a missing artifact. Mirrors the
  `RateLimitExhausted` arm.

## [1.7.2] - 2026-05-25

### Sandbox security fix (wasmtime 43 → 45)

- Bump bundled wasmtime to `45.0.0` for RUSTSEC-2026-0149: WASI
  `path_open(TRUNCATE)` was bypassing the host `FilePerms::WRITE`
  restriction. Fixed upstream; sandbox semantics unchanged, enforcement
  correct. No API change in `wirken_agent::wasm_sandbox`.

### Security

- wasmtime 45.0.0 closes RUSTSEC-2026-0149, the WASI `path_open(TRUNCATE)`
  bypass of the host write restriction, as the sandbox entry above records.
  This heading was added after the release: the 1.7.2 manifest entry said
  `security: false`, and manifests built from the next release on flag it.

### Zirkel score calibration

- New `wirken zirkel calibrate` subcommand. Reads
  `~/.wirken/zirkel/aggregator.db`, joins
  `candidates.llm_relevance_score` against the user keep/skip label
  set from `digest_items.decision` (orchestrator skips never reach
  `digest_items` so the exclusion is structural; `NULL` decisions are
  excluded so absence-of-engagement does not masquerade as rejection),
  and emits AUC (Mann-Whitney U with mid-rank tie handling) plus an
  equal-frequency reliability diagram. Optional `--run-id`,
  `--buckets`, and `--by overall|source|keyword`. Low-n buckets are
  not suppressed or smoothed; per-bucket `n` prints on every row.
  Computation only; the corpus stays in `~/.wirken/`.

### Lyrik Semgrep-seed pass + schema-v1.1

- Pre-LLM Semgrep dataflow pass, opt-in via
  `.lyrik/config.json::scanner.semgrep.enabled`. Pinned binary
  version + bundled ruleset (sha computed at first use).
  Taint/dataflow candidates materialise as seeds under
  `.lyrik/state/runs/<run-id>/seeds/seed-NNN.json`; the model
  rules on each. Explicit decline files (`staging/<walk?>/declines/decline-NNN.json`,
  `{seed_id, reason}`) separate "considered and rejected" from
  "never ruled." Binary absent, version mismatch against the
  runner's pin, or invocation failure degrade-and-log via
  `lyrik.scanner.unavailable` and proceed LLM-only. Default off:
  absent the config block, zero behavioural change.
- New per-run audit events: `lyrik.scanner.dispatched`,
  `lyrik.scanner.unavailable`, `lyrik.candidate.declined`,
  `lyrik.candidate.unaddressed`. Per-run NDJSON only; no
  signed-`SessionLog` typed variant in this slice.
- **Lyrik JSON schema bumps to 1.1.** `detection_source` is
  promoted from the allowed-extras band to an enforced-when-present
  closed enum (`static_prescreen`, `model_reasoning`, `both`).
  `both` is produced only by per-walk dedup convergence between a
  scanner-seeded finding and a model-native finding at the same
  location; single-call mode has no aggregator and never emits
  `both`. The validator strictly accepts `schema_version: "1.1"`;
  pre-1.1 archives stay readable by a pre-1.1 binary. New git tag
  `schema-v1.1` anchors the `$id` URL. See
  [`docs/lyrik-json-schema.md`](docs/lyrik-json-schema.md) and
  [`docs/lyrik.md`](docs/lyrik.md).

### OpenTelemetry projection

- New `wirken_audit::otel_*` modules. Project session events into
  OpenTelemetry GenAI semantic-convention spans and ship
  OTLP/HTTP+JSON to any OTLP-compatible backend. Microsoft documents
  a direct OTLP contract for non-SDK Agent 365 integration, which
  this projection implements. See
  [`docs/integrations/agent365.md`](docs/integrations/agent365.md).
- Pluggable `FederatedIdentity` trait with `KeycloakFederatedIdentity`
  on `main`. The Microsoft Entra identity, conformance suite, and
  Graph registration are consolidated under
  [#135](https://github.com/gebruder/wirken/issues/135) and deferred
  pending a licensed tenant fixture.

## [1.7.1] - 2026-05-20

### Subscription surface

- New `docs/external-consumers.md` describes the two existing
  surfaces an out-of-process consumer can use to tail the audit
  chain: the observe-hook Cap'n Proto IPC pipe (Ed25519 handshake,
  pull cursor) and the SIEM webhook (HTTPS, optional HMAC). Code
  was already in place; this page is the operator-facing contract.

### MCP signing anchor

- `mcp.json` entries can carry an Ed25519 signature over a
  canonical hash of the entry's load-bearing fields. The proxy
  refuses entries that fail verification; default builds ship
  `wirken-mcp-pubkey.pub` empty, which keeps pre-anchor behavior
  intact. Anchored builds (operator populates the file before
  compile) refuse unsigned entries unless
  `WIRKEN_ALLOW_UNSIGNED_MCP=1` is set. `wirken mcp sign <server>`
  and `wirken mcp verify [<server>]` are the operator surfaces.
- Env values and OAuth credential refs are excluded from the
  signed surface so vault rotation does not invalidate
  signatures.
- `SessionEvent::McpEntryVerified` and `McpEntryRefused` land on
  the `gateway-mcp` sentinel session and are in the default
  typed-SIEM forwarded set.
- `wirken doctor` reports MCP signing posture.

### Same-row attribution on policy rows

- `PermissionDenied`, `PermissionApproved`, and `HookDispatched`
  gain optional `adapter_id` and `sender_id` fields populated
  from `current_inbound` at every emit site. SIEM detections on
  policy decisions pivot on one row instead of joining back to
  the sibling tool-call row. `#[serde(default,
  skip_serializing_if = "Option::is_none")]` keeps pre-upgrade
  rows byte-identical on disk so the per-session leaf hash still
  verifies.

### Egress hook dispatcher

- Twin of the veto-hook dispatcher on the post-execution path.
  After a tool returns and before its output enters the LLM
  conversation, the runtime calls
  `EgressDispatcher::dispatch(tool_name, output_bytes,
  session_id)`. Hooks run in registration order under
  `WIRKEN_EGRESS_BUDGET_MS` (1000ms default) with a 500ms
  per-hook cap and return `Allow`, `Replace { bytes }`, or
  `Refuse { reason }`. Replace mutates the working bytes for the
  next hook; Refuse short-circuits the pipeline.
- `HookType::Egress` joins `Observe` and `Veto`; register with
  `wirken hooks register <id> <pubkey-hex> --type egress`. Same
  Ed25519 handshake the other types use.
- `SessionEvent::EgressHookDispatched` and `ToolOutputRedacted`
  land on the chain. The original output bytes are not on the
  chain by design; `ToolOutputRedacted` carries
  `original_sha256` and `redacted_sha256` only. `ToolResult.output`
  is the post-mediation bytes verbatim, which is what the
  conversation surfaces and what `messages_hash` verifies against.
- Deterministic-tool re-execution divergence checks
  (`wirken session verify`) skip rows that have a paired
  `ToolOutputRedacted` row: the redaction is operator policy,
  not wirken behavior, and re-execution would compare freshly
  produced source bytes against operator-redacted bytes.

### Dependencies

- Bumped `openssl` 0.10.79 to 0.10.80 to clear
  `GHSA-phqj-4mhp-q6mq` (CVE-2026-45784). The vulnerable
  `CipherCtxRef::cipher_update_inplace` path is not reachable in
  wirken: no workspace code calls `openssl::*`, and the
  transitive dependency through `native-tls` exercises only TLS
  record encryption, not AES key-wrap-with-padding. Lockfile-only
  change.

## [1.7.0] - 2026-05-17

### Audit trust model

- Verify failures discriminate schema-class (warn, continue) from
  tamper-class (halt, surface). Three consecutive tamper failures still
  cross `MAX_INTEGRITY_FAILURES` into halt; schema-class failures
  accumulate on a separate counter and do not halt the writer. A
  rename of an enum variant or a new optional field on
  `SessionEvent` is no longer indistinguishable from a hash-chain
  break. Closes #115.
- Channel-routed verify events drain before the halt boundary
  completes, so the operator's last view through any in-flight
  surface (SSE, CLI permissions stream) sees the failure before the
  writer goes dark. Earlier behavior could drop the verify event
  mid-flush. Closes #107.
- Boot-time refusal: if the audit chain finds an unacknowledged
  alarm record from a prior session, `wirken run` fails closed at
  boot rather than starting on top of an unobserved tamper signal.
  Operator acknowledges via `wirken audit ack <event_id>`. Closes
  #118.

### Approval gates (cross-adapter umbrella)

All nine channel adapters now carry an approval gate. The seven that
had none (Discord, Slack, Teams, WhatsApp, Google Chat, Matrix,
iMessage) gained one; the two that did (Telegram, Signal) realign on
a shared payload contract.

- `wirken-adapter-core::approval` adds a shared payload encoding
  (`req:<uuid8>:allow|deny[:reason]`) consumed by every adapter that
  emits an `ApprovalDecision` frame. One parser instead of nine
  forks. Telegram retrofit moves to the shared encoding (previously
  had an adapter-local shape).
- Discord, Slack, Teams, WhatsApp, Google Chat: approval gate via
  the platform's native interactive component (button / action /
  interactive-button / chip / card-action). Approval press resolves
  the pending request without an additional message round-trip.
- Matrix: approval gate via `m.reaction` events against a
  correlation table mapping `(room_id, event_id)` to request UUID.
  `m.reaction` is the closest federated equivalent to a button on a
  protocol with no vendor-specific interactive components.
- iMessage: text-command approval gate (`!approve <prefix>` /
  `!deny <prefix> [reason]`), same shape as Signal. Two of nine
  adapters now use the text-command shape; the parser is factored
  into `wirken-adapter-core::text_command` and consumed by both.

### Lyrik output schema

- `LYRIK_OUTPUT_SCHEMA.md` documents the JSON output contract at
  version `1.0` and ships a reference validator (`lyrik-validate`).
  Lyrik output consumers can pin to the schema version and detect
  drift independent of the binary's release cadence. Closes #80.

### Smaller fixes

- Signal `ApprovalRequest` prompt normalized to the umbrella majority
  shape (header, requested-by, request-id prefix). Removes a
  Signal-only trailing `Request: <full-uuid>` line that did not
  match the prompt convention used by the other adapters. Closes
  #122.
- Google Chat `MessageEvent::receive_text` derives `user_id` from
  the canonical path identifier (`users/<id>`) consistent with the
  approval-press path. Previously diverged: text events carried the
  display-name path, approval-press events the canonical path.
  Closes #120.
- `wirken-adapter-core::text_command` module: the verbatim-clone
  text-command parser previously duplicated across `adapter-signal`
  and `adapter-imessage` is factored out of both. Closes #121.

## [1.6.0] - 2026-05-17

### Approval gates

- New `ApprovalGate` trait gating `NeedsApproval` tool-call requests
  out-of-band rather than failing terminally at the agent. Five
  surfaces: stdin (interactive `wirken ask`), CLI (`wirken
  permissions pending approve|deny` over the permissions IPC socket
  for daemon mode), Telegram (inline-keyboard approve/deny button),
  SSE (webchat browser-side card), and Signal (first text-command
  channel adapter: `!approve <prefix>` / `!deny <prefix> [reason]`,
  prefix is the first 8 hex characters of the request UUID).
- Wire-breaking schema rename on the channel-adapter approval frames:
  `ApprovalRequest.targetChatId :Int64` -> `targetConversationId
  :Text`; `ApprovalDecision.telegramUserId :Int64` -> `actorUserId
  :Text`; `ApprovalDecision.telegramUserDisplay :Text` ->
  `actorDisplay :Text`; `ApprovalDecisionKind.deny :Void` -> `:Text`
  carrying the operator-supplied reason (Telegram writes empty; Signal
  writes the text after the prefix). The rename generalizes the
  frames off Telegram-specific naming so non-numeric conversation ids
  (Signal base64 group ids, UUID/E.164 for DMs) work without
  per-adapter shape forks.
- SQLite schema: `adapter_approval_chats` table renamed to
  `adapter_approval_conversations`; column type `INTEGER` ->
  `TEXT` for the same conversation-id-string contract.
- `wirken approvers set-chat <adapter_id> <conversation_id>` now
  accepts a String (was i64), so Signal group ids configure the same
  way Telegram chat ids always did.
- Gateway-side authorization is centralized: every `ApprovalDecision`
  frame is verified against `approver_registry::verify(adapter_id,
  &actor_user_id)` before the queue resolves. Unauthorized actions
  are silently dropped with a warn-level log; the queue stays open
  until an authorized action arrives or the gate times out.

### Hooks

- New hook subsystem. Ed25519 handshake distinct from the adapter
  handshake (domain-separated signing payloads); registry with
  `wirken hooks register|list|unregister` CLI; audit events for
  handshake accept/reject, dispatch, and response.
- Two hook types selected at handshake time: `observe` (pull-cursor
  batches of `SessionLogTail` events with a hook-supplied
  `sinceSeq` cursor) and `veto` (synchronous `VetoRequest` /
  `VetoResponse` exchange before each tool dispatch, with a serial
  cumulative budget across all attached veto hooks).
- Wire-level routing is handshake-derived, not payload-derived.
  `tests/no_payload_routing.rs` pins the banned-field set so a
  future schema addition cannot accidentally introduce an
  `agent_id`-typed field on a wire frame.

### Cost attribution

- Per-call cost on `LlmResponse`, computed from a baked pricing
  table keyed by `(provider, model)`. Records `input_cost_usd_micros`,
  `output_cost_usd_micros`, and `total_cost_usd_micros` on every
  `SessionEvent::LlmResponse` row.
- Streaming cost attribution: the OpenAI-compat consumer reads the
  trailing usage chunk that vLLM-backed servers (NIM, Privatemode,
  Tinfoil) emit after the `finish_reason` chunk and before
  `data: [DONE]`. The consumer never short-circuits on
  `finish_reason`. New stub-server test pins the contract so a
  future refactor cannot silently zero-count streaming tokens.

### Providers

- NIM as a new option in `wirken setup`, positioned next to Ollama.
  Default endpoint `http://localhost:8000/v1` with optional bearer
  auth (blank for local containers, `nvapi-...` keys for
  `https://integrate.api.nvidia.com/v1`). Stored as
  `provider="custom"`; the runtime's existing OpenAI-compat dispatch
  handles it without a new match arm or cost-table entry.
- New `list_openai_compatible_models` helper that lists models
  without the OpenAI-name filter (so NIM's `meta/llama-*` and
  `nvidia/...` model ids appear in the picker) and omits the
  Authorization header when the key is empty (no malformed `Bearer `
  with trailing space for proxies in front of NIM).
- The helper surfaces three distinct failure modes -
  `AuthRequired` (401/403), `Unreachable` (anything below HTTP,
  collapsed because reqwest's taxonomy isn't reliable across
  platforms), `OtherHttp(status)` - so a wrong-endpoint typo isn't
  masked as "no models found, enter manually". NIM branch loops on
  failure with re-enter-or-manual-fallback choice.

### Signal adapter

- Connect-before-send: first signal-cli connect completes before the
  outbound handler is spawned. Gateway frames arriving in the
  cold-start window no longer surface as `ApprovalRequestFailed`
  with `channel_not_accessible`. First-attempt connect failure
  exits `run()` with a clear error instead of looping in a degraded
  state where every outbound frame fails.
- Mid-session reconnect window: `send_message` parks on a
  `Notify`-driven `wait_for_connection` cap (default 30s, override
  via `WIRKEN_SIGNAL_RECONNECT_WAIT_S`) when `self.inner` is None.
  Cap exceeded -> `ApprovalRequestFailed` with reason
  `reconnect_timeout`, distinct from the cold-start
  `channel_not_accessible` label.
- Allowlist classifier checks canonical UUID layout before the
  phone-shape heuristic. All-numeric ACI UUIDs
  (`00000000-0000-4000-8000-000000000001`) now parse as UUIDs;
  previously misclassified as malformed phones and rejected at
  startup.

### Audit chain

- New `ApprovalSource` enum on `PermissionApproved` /
  `PermissionDenied` rows: `Stdin`, `Cli`, `Sse`, and
  `ChannelAdapter { channel: String }`. The operator-vs-surface
  split (`approved_by` carries actor identity; `approved_via`
  carries the surface enum) lets SIEM detections group by surface
  without parsing free-text actor labels.
- Channel-keyed approval-gate routing at the factory wake site:
  sessions whose canonical id parses with channel
  `telegram|signal|webchat` route through the matching gate;
  everything else falls back to the default.

### Notes

- The approval-frame schema rename is coordinated across the adapter,
  gateway, and gate at the same commit. Nothing reads the legacy
  field names.
- A small audit-chain race in `PendingApprovalQueue::resolve` is
  documented in code: a `tx.send` that lands microseconds before the
  receiver drops can return `Accepted` to the operator's HTTP path
  while the gate already returned `Timeout`. Sub-millisecond window;
  audit chain is authoritative.

## [1.5.3] - 2026-05-15

### OAuth

- Typed `McpToolError::ScopeNotGranted` variant in
  `wirken-mcp-proxy`, closing the gap left in v1.5.0's OAuth
  scope picker. Detection wired for Linear, GitHub, and Google
  via per-provider detectors that match documented REST / GraphQL
  error shapes (GitHub REST "Resource not accessible by ..." and
  related 403 phrases, Linear GraphQL `FORBIDDEN` /
  `AUTHENTICATION_ERROR` extensions combined with insufficient-
  permissions wording, Google REST `insufficientPermissions`
  reason / "Request had insufficient authentication scopes"
  envelope). Notion does not use OAuth scopes and has no
  detector. Detectors are conservative: ambiguous shapes return
  `None` and fall through to the generic error path. `McpToolResult`
  gains an `error_kind` discriminator and substitutes the typed
  `Display` text (`"Tool call refused: credential '<name>'
  missing scope <hint>. Run: wirken credentials rescope <name>"`)
  into `output` when a detector matched, so the operator sees the
  rescope command in the agent's response without dispatching on
  the typed variant. `AuthProvider` gains an `oauth_context()`
  method and the `Transport` enum exposes it on the call path so
  detection runs only when the credential is OAuth-managed.
  Source-derived detection: the first real-world failure either
  confirms each parser's shape or refines it. See
  `docs/credentials.md` for the updated operator narrative.

## [1.5.2] - 2026-05-15

Audit chain halt on first run against any pre-1.2.0 audit.db.
`SessionEvent::AuditLegacy` required `actor_kind` without a default;
pre-1.2.0 rows in `session_events` lacked the field, deserialization
failed, three consecutive chain-verify passes crossed
`MAX_INTEGRITY_FAILURES`, the writer halted silently. The audit chain
went dark on first run of 1.5.1 against any database written by an
earlier version. The variant now defaults `actor_kind` to `Service`
and aliases `actor_id` to accept the legacy `actor` field.

Default `wirken run` boot output cleaned up. The tracing filter
flipped from `wirken=info` to `wirken=warn`, so INFO from any wirken
crate is now opt-in via `RUST_LOG=wirken=info`. Three escaped
`println!` lines handled: `Audit log:` dropped entirely (Step 6 of
`wirken setup` owns the audit-path surface with full crypto framing);
`Host exec shell:` split (none-found stays as a warn, happy-path
goes to info); `Orchestrator socket:` demoted to info.

Issue #115 tracks the deferred halt-policy work distinguishing
tamper-class verification failures (halt and surface) from
schema-class failures (warn and continue). 1.5.2 restores
deserialization for the immediate gap; the policy redesign is its
own slice.

## [1.5.1] - 2026-05-15

Install experience overhaul. Setup wizard and run banner restructured;
"gateway" is gone from user-facing surfaces (internal IPC role unchanged).

Default `wirken run` output drops three lines (IPC socket path, SIEM
forwarder spawn, single-agent list); set `RUST_LOG=info` to surface them.
Channel display names in the run banner's Route: line and the setup outro
use brand-canonical casing (Telegram, iMessage, WhatsApp); internal ids in
config files and audit events stay lowercase.

## [1.5.0] - 2026-05-14

### Known security findings (deferred)

- Scorecard / `cargo audit` reports 7 outstanding advisories on
  transitive dependencies, all carried from before the 1.5 cycle
  and not introduced by 1.5 changes:
  - `rsa 0.9.10` (RUSTSEC-2023-0071, Marvin timing sidechannel) via
    `tinfoil → sev`. No upstream fix is available; the affected
    operation is not in a remote-attacker-reachable timing-sensitive
    path. Tracked for fold-in when `rsa` upstream ships a
    constant-time implementation.
  - `rustls-webpki 0.102.8` (RUSTSEC-2026-0049, -0098, -0099, -0104)
    via `serenity 0.12.5 → tokio-tungstenite 0.21.0 → rustls 0.22.4`.
    Fixes are on the `rustls-webpki 0.103.x` line, which requires
    `rustls 0.23.x`; `serenity 0.12.5` (current stable) pins
    `rustls 0.22.4`. Tracked for fold-in when serenity bumps or the
    Discord adapter is swapped. The affected code paths (CRL
    handling, URI name constraints, wildcard name constraints) are
    not exercised by the Discord adapter's traffic against
    `discord.com`.
  - `backoff 0.4.0` (RUSTSEC-2025-0012, unmaintained) and
    `instant 0.1.13` (RUSTSEC-2024-0384, unmaintained) via
    `tinfoil → async-openai 0.36.1`. Tracked for fold-in when the
    `tinfoil` pin bumps to a build that uses `async-openai 0.38+`.

### OAuth

- Interactive OAuth scope picker. `wirken mcp authorize <server>`
  invokes a `dialoguer::MultiSelect` listing the scopes the
  provider's catalog supports (Linear, GitHub, Google; Notion
  short-circuits because it grants permissions per workspace
  outside the OAuth scope mechanism). Required scopes are
  auto-included and never de-selectable; the picker shows only
  optional scopes for operator toggle. Non-interactive flags
  `--scope <id>` (repeatable), `--no-scopes`, and `--all-scopes`
  skip the picker for scripted use; required scopes are still
  unconditionally included regardless of which path the operator
  takes. `wirken credentials show <name>` displays non-secret
  metadata and the granted scope list; `wirken credentials list`
  gains a SCOPES column showing the scope count per row;
  `wirken credentials rescope <name>` re-runs the OAuth flow with
  a picker pre-seeded from the credential's current scopes and
  atomically replaces the vault row on success. Type-enforced
  redaction: a new `PublicOAuthCredential` view carries only the
  non-secret fields and is the type all CLI display paths consume;
  `OAuthCredential` itself gains a hand-written `Debug` impl that
  redacts bearer tokens so accidental tracing or `dbg!` calls
  cannot leak them. The typed `ScopeNotGranted` tool-error variant
  and transport-layer detection of missing-scope failures are
  deferred to a follow-up slice pending verification against real
  MCP-server auth-error formats; until that lands, operators see
  the provider's raw auth-error response and must run
  `wirken credentials rescope <name>` themselves. See
  `docs/credentials.md`.

### Personas

- Named persona bundling. `wirken persona create / list / show /
  edit / delete` subcommands provide an operator-facing handle for
  an `AgentConfig` row plus an optional reference to a `Preset`
  (skill bundle). The schema gains a nullable `AgentConfig.preset`
  column via additive migration, so existing rows continue to
  round-trip as `preset = None`. `wirken ask --agent <name>` (alias
  `--persona <name>`) materializes the persona at construction
  time: identity, provider, channels, and subagent permissions
  come from the `AgentConfig` row, and the preset's declared
  skills are merged into the agent alongside the per-agent and
  shared skill directories. The daemon-side `AgentStaticConfig`
  build path picks up the same materialization so adapter-routed
  sessions (Telegram, Signal, etc.) resolve personas identically.
  A dangling preset reference surfaces differently per surface:
  `wirken persona show` prints a stderr warning and exits zero
  (inspection tolerates incomplete state); `wirken ask` and
  `wirken run` exit non-zero with a structured error message
  naming both recovery paths (execution refuses to run an agent
  that cannot deliver its promised skills). See
  `docs/personas.md`.

### Permissions

- Session-scoped approval allowlist. `wirken permission approve
  <action-key> --session <session-id>` grants an approval that
  lives in-memory for the named agent session only and is cleared
  on session end (the `factory.evict` path; a production caller
  will follow when "wirken sessions close" wiring lands). Without
  `--session` the command keeps its existing 30-day persisted
  behaviour. Session-scoped grants are recorded in the per-session
  hash chain as `SessionEvent::PermissionApproved` with
  `scope: Session` and replayed from the log on next agent wake,
  so an active grant survives a crash and a clean
  `SessionScopedApprovalsCleared` tombstone is respected on
  replay. `PermissionCheck` consults the in-memory cache before
  the SQLite lookup; a session-scoped grant overrides any tier
  for the duration of its session. The CLI persisted path stays
  silent on the audit chain by design (operator-initiated
  persisted grants are out of band of any single session log; a
  non-session operator-action audit channel is the future home
  for those).
- Per-pass tool-call denylist. Skills can declare phase
  boundaries via synthetic `wirken_enter_phase` /
  `wirken_exit_phase` tool calls, LLM-visible only when the skill
  declares them in its `SKILL.md` `permissions.tools.allow`. Each
  phase carries a deny set across five axes: tools, egress hosts,
  filesystem read paths, filesystem write paths, inference
  providers. Enforced at the tool-call gate overlay-first /
  base-fallthrough, returning typed
  `GateDecision::DeniedByPhase { phase_name, axis }`. Egress-axis
  enforcement runs through `EgressClient`'s parallel
  overlay-deny slot, consulted before the base
  `EgressEnforcement`; an `EgressDenied` carries an
  `EgressDenyReason` (`Profile` vs `Phase { phase_name }`) that
  translates into the same `SkillDeniedReason` shape the other
  axes use on the `SkillPermissionDenied` audit row. The audit
  chain records `PhaseEntered` / `PhaseExited` rows with typed
  reasons (`PhaseChange`, `TurnEnd`, `SkillUnloaded`);
  `SkillPermissionDenied` rows whose `denied_reason` is
  `Phase { phase_name }` correlate with the triggering
  `PhaseEntered` for SIEM consumers. Replayed from the session
  log on wake: an active phase survives a crash, a clean exit
  tombstones the overlay. Single-slot invariant: nested phases
  are refused so every `PhaseEntered` pairs cleanly with one
  `PhaseExited`. See `docs/skills.md` for skill-author docs.

## [1.4.0] - 2026-05-12

### Skill loading

- Signature verification wired into `SkillLoader::load_file`.
  `WIRKEN_ALLOW_UNSIGNED_SKILLS` bypass preserved with the same
  install-time semantics, now applied at load.
- `permissions:` optional with a least-privilege default
  (deny-all). Spec-conformant skills load without an explicit
  `permissions` block.
- Name validation: lowercase `a-z` + digits + hyphens, starts
  with a letter, max 64 chars, must match parent directory name.
- Description validation: required, 1 to 1024 characters.
- `metadata.openclaw.*` deprecated alias dropped.
- `skill.wasm` covered by the composite signature scope
  alongside `SKILL.md`.

### Audit forwarder

- Typed-event SIEM forwarder (hybrid path: webhook, Splunk HEC,
  Datadog accept mixed batches at one endpoint; Sentinel takes a
  separate stream by DCR column-pinning constraint).
- Polling seam via `SessionLog::get_since` against
  `session_events`; zero-touch on the typed-event append path.
- `SiemConfig.typed_forwarding_enabled` opt-in; default-off,
  back-compatible with 1.3.0 `siem.json`.
- `audit.chain_broken` routed through the `AuditWriter` mpsc
  channel so the SIEM forwarder receives chain-tamper events.
- `AssistantToolCalls` and `ToolResult` carry `adapter_id` and
  `sender_id` from the active inbound context (additive,
  defaultable).
- `LlmRequest` and `LlmResponse` carry `credential_id` (the
  vault entry name, never the raw secret).

### Permissions

- `Action::SkillInstall` variant removed; install gating remains
  signature verification + `WIRKEN_ALLOW_UNSIGNED_SKILLS`.

### Terminal output

- ANSI/CSI escape sequences stripped from model output before
  `println` at the CLI boundary.
- ANSI/CSI sequences stripped from `exec` captured stdout/stderr
  before the bytes re-enter the model context.

### Tests and infrastructure

- `schema_v1_2.rs` renamed to `schema_v1_3.rs`; test prefix
  convention documented inline.
- `precreate_owner_only` race on concurrent `AuditWriter` +
  `TypedEventForwarder` open resolved.

### Notes

- No wire-breaking changes against 1.3.x readers. Every new
  field is additive with serde defaults; readers that do not
  expect the new fields ignore them.
- `credential_id` on `LlmRequest` and `LlmResponse` was added in
  the same release as its plumbing; pre-1.4.0 audit databases
  remain readable.
- OCSF projection at the forwarder boundary deferred to a
  future release.

## [1.3.0] - 2026-05-11

### Audit schema

Audit schema 1.3.0; identity correlation, field renames, webhook
HMAC. Pre-1.3.0 audit databases remain readable; chain verification
hashes the stored payload bytes, not a re-serialized event.

**Schema-breaking**

- `AuditEvent.actor` split into `actor_kind: ActorKind` (`User` /
  `Agent` / `Service`) and `actor_id: String`. `channel` and
  `session` become `Option<String>`. A custom deserializer accepts
  the pre-1.3.0 single-`actor` shape; known service literals
  (`gateway`, `orchestrator`, `audit`, `webchat-user`) classify as
  `Service`, everything else as `User`.
- `LlmResponse.tokens_in` / `tokens_out` renamed to `input_tokens` /
  `output_tokens`. No alias; see notes.
- `HttpFetch.outcome: String` replaced with the `HttpFetchOutcome`
  enum (`Success` / `EgressDenied` / `RateLimited` / `HttpError` /
  `NetworkError`); the HTTP status code moves to a sibling
  `http_status_code: Option<u16>` field.
- `CandidateScored.matched_keywords` is now `Vec<String>` (was a
  JSON-encoded string).
- `SubagentResult.status: String` replaced with the `SubagentStatus`
  enum (`Ok` / `Error` / `RoundsExceeded` / `DepthExceeded` /
  `Timeout`).
- `ChainHead.signing_key_id` renamed to `signing_pubkey`.
- `PermissionDenied` gains `denial_source: DenialSource` (`Tier` /
  `OrgPolicy`); `tier` becomes `Option<String>` populated only for
  tier-source denials. The pre-1.3.0 `"tier":"org_policy"` sentinel
  is retired.
- `AuditEvent.target` no longer carries inbound/outbound message
  bodies. The body moves to `detail.content`; `target` becomes a
  stable resource id (`<channel>:<platform-msg-id>` for inbound,
  `<channel>:out:<uuid>` for outbound).
- `SessionEvent::DigestPushed` and `SessionEvent::SandboxProvisioned`
  removed; neither had a producer.

**Schema-additive**

- `UserMessage` gains `adapter_id: Option<String>` and
  `sender_id: Option<String>`; populated by adapter-driven and
  webchat-driven callers, `None` for CLI / cron / subagent paths.
  New `wirken_agent::InboundContext` carries the pair; new
  `Agent::process_inbound` and `Agent::process_message_stream_with`
  accept it.
- `AssistantMessage`, `AssistantToolCalls`, `ToolResult`,
  `LlmRequest`, `LlmResponse`, `SystemPromptSet` gain
  `agent_id: String`.
- `HttpFetch` gains `agent_id: Option<String>` and
  `skill_name: Option<String>`; the zirkel orchestrator threads both
  through `OrchestratorConfig`.
- `Compaction` gains `agent_id: String`, `provider: Option<String>`,
  `model: Option<String>`. `ContextEngine::fit()` now takes the
  agent id.
- `adapter.connect` and `adapter.disconnect` legacy-audit events
  carry `detail.adapter_pubkey_fingerprint` (first 16 hex chars of
  the handshake key).

**Infrastructure**

- Webhook SIEM target adds `X-Wirken-Signature: sha256=<hex>` when
  `siem.json.hmac_secret` is set. HMAC-SHA-256 over the exact
  serialized request body bytes.
- `wirken_gateway::permissions::Action` gains a `Display` impl
  emitting stable snake_case labels; the audit event for a denied
  tool now records the label plus the canonical `approval_key`
  instead of the debug shape.
- New pure builders `build_datadog_payload`, `build_splunk_body`,
  `build_sentinel_payload`, `build_webhook_request`, and
  `compute_webhook_signature` exposed from `wirken_audit::siem` so
  the SIEM wire envelopes are assertable without an HTTP server.
- Wire-format regression suite at `crates/audit/tests/schema_v1_3.rs`
  covers every changed variant: pre-1.3.0 row deserialisation,
  presence of new fields, absence of removed fields, and HMAC over
  the exact body bytes.

**Notes**

- `LlmRequest.credential_id` / `LlmResponse.credential_id` (the
  vault-entry-name correlation originally specified for this PR) is
  deferred. Threading the entry name requires changes to
  `AgentStaticConfig`, `ChannelOverride`, `Agent`, and the
  `wirken ask` / factory constructors; tracked separately so the
  schema work and the credential-plumbing work stay reviewable in
  isolation.
- `LlmResponse.input_tokens` and `output_tokens` carry
  `#[serde(default)]`. A pre-1.3.0 row carrying `tokens_in` /
  `tokens_out` deserializes to zero rather than failing; the legacy
  values are silently dropped. There is no serde alias by design.
  The regression fixture
  (`pre_1_2_0_llm_response_drops_renamed_token_fields_to_zero`)
  pins this so a future revert that re-introduces the alias fails
  the suite.

## [1.2.0] - 2026-05-07

### Skill loader

- New `wirken skills migrate [path] [--dry-run]` subcommand.
  Renames `metadata.openclaw` to `metadata.wirken` when the
  `wirken` key is absent. Appends a deny-everything `permissions:`
  block when the top-level block is missing. Each rewrite is
  preceded by a copy to `SKILL.md.pre-migrate-<UTC>`. The rewrite
  is a `serde_yaml::Value` round-trip so unknown frontmatter keys
  are preserved (YAML comments are not). Default scan path is
  `<data_dir>/skills/`. `--dry-run` reports changes without
  writing.

- `SkillLoader::load_dir` per-skill load failures log at `debug!`;
  a single aggregate `warn!` fires per directory listing the
  failed skill names and pointing at
  `RUST_LOG=wirken_agent::skill=debug` for per-skill detail. The
  `openclaw` deprecated-metadata-key warning fires once per
  process via a `OnceLock` gate (`2d35f63`).

### Agent runtime

- Tinfoil provider arm now dispatches through the
  [tinfoil-rs SDK](https://github.com/tinfoilsh/tinfoil-rs) instead
  of treating `inference.tinfoil.sh/v1` as a generic OpenAI-compat
  endpoint. Each session gates on the SDK's three-step verification
  (AMD SEV-SNP hardware attestation, Sigstore code-provenance check
  against the published enclave repo, measurement comparison), and
  chat traffic flows over a `reqwest::Client` pinned to the attested
  TLS certificate. The verified client is cached for the gateway's
  process lifetime; the first inbound message after start pays the
  attestation cost (one-time per process), subsequent calls reuse
  the pinned transport. Connect-level errors (TLS-pinning rejection,
  cert rotation) drop the cache so the next call re-attests against
  fresh attestation material. Tool calling supported; streaming and
  the `chat_relaxed` vendor-extension escape hatch are deferred.
  `LlmConfig::tinfoil` now sets `provider: "tinfoil"`; the
  `wirken setup` Tinfoil arm stores the API key under
  `tinfoil-api-key` and writes `provider: "tinfoil"` to
  `provider.json`. Operators upgrading from 1.1.0 must re-run
  `wirken setup` for the Tinfoil arm: the prior version stored the
  key under `openai-api-key` and routed through the OpenAI-compat
  shim, which never reached the new dispatch. See
  [docs/reference/tinfoil.md](docs/reference/tinfoil.md) for the
  trust model and deployment recipe (`597e4a1`).

### Dependencies

- `tokio-tungstenite` 0.28.0 to 0.29.0 (#100). Pulled in via slack-morphism;
  the upstream tungstenite 0.29 release is two changes (MSRV bump to 1.71
  and header values can include non-visible ASCII) with no API breaks
  and no behavioral changes in the WSS handshake path
  adapter-slack uses (`4b08347`).

- Added `tinfoil = { git = "https://github.com/tinfoilsh/tinfoil-rs",
  tag = "v0.0.4" }` to the agent crate. Crate is git-only; no
  crates.io publication exists yet. AGPL-3.0; carve-out lives in
  `deny.toml` scoped to the `tinfoil` crate. Workspace
  `[patch."https://github.com/tinfoilsh/tinfoil-rs"]` redirects to
  a fork branch that drops the `time = "<0.3.46"` upper bound while
  upstream PR <https://github.com/tinfoilsh/tinfoil-rs/pull/19> is
  pending; the patch comes out and the original tag pin is restored
  when upstream merges.

## [1.1.0] - 2026-05-07

Minor bump. Audit gains per-gateway chain-head signing. Lyrik gains
concurrent walk dispatch with per-walk dedup against a single signed
session. Zirkel gains perspective-guided query expansion, on by
default at the CLI surface. The session-log wire format gains new
variants and optional fields, all forward-compat under the existing
serde envelope.

### Audit

- Chain-head signing wired through the session log. New
  `SessionEvent::ChainHead` variant carries the sequence range,
  prev and current chain hashes, an Ed25519 signature, and the
  hex-encoded signing public key. Signatures bind the
  schema-version-1 layout under the `wirken/audit-chain-head/v1`
  domain. A per-gateway Ed25519 identity lives at
  `<data_dir>/audit/audit-signing.{key,pub}` (mode 0600 on Unix);
  it is distinct from the IPC handshake keypair and the per-agent
  attestation identity so a compromise of one does not invalidate
  the others. `SqliteSessionLog::open_with_signer` writes a
  `SessionStart` head on the first append to a fresh session and
  a `Checkpoint` head every 1000 appends or 5 minutes of
  wall-clock since the last head, whichever comes first. The
  gateway emits an explicit `SessionEnd` head on graceful
  shutdown via `emit_chain_head(SessionEnd)`. Callers without a
  signer write no head rows; existing logs accumulated before
  signing land as transition-era and continue to verify under the
  default `verify` (`5101a6b`).

- Verification surface and CLI flag. `SqliteSessionLog::verify_signatures`
  walks every `ChainHead` row in a session and checks four
  properties: schema version matches the verifier, claimed
  `current_chain_hash` matches the stored hash at
  `sequence_range_end`, claimed `prev_chain_hash` matches the
  stored hash at `sequence_range_start - 1`, and the embedded
  Ed25519 signature verifies under the embedded `signing_key_id`.
  Two new `VerifyResult` variants: `SignatureInvalid` (always
  hard fail) and `MissingChainHead` (hard fail under
  `--require-signed`). `wirken audit verify` takes
  `--require-signed`. Without it, sessions that have zero
  `ChainHead` rows are counted as transition-era and verify
  exits zero; with it, sessions missing heads hard-fail. Invalid
  signatures are always hard fail. JSON output `schema_version`
  bumps to 2 and adds `signed_heads_count`, `unsigned_heads_count`,
  `invalid_signatures_count`, `signing_key_ids_seen`,
  `sessions_with_no_signed_heads`, `unsigned_tail_max_len`
  (`afad069`).

- `docs/enforcement-model.md` describes what chain-head signing
  protects against (a writer rewriting history, storage tampering)
  and what it does not (a malicious gateway signing a fabricated
  chain in real time is not detectable from the signature alone).
  `docs/audit-cli.md` documents the v2 schema fields, the two new
  result values, and the `--require-signed` flag (`b5f8365`).

### Lyrik

- Per-walk dispatch. `walks: [...]` in `.lyrik/config.json` opts
  a run into per-walk operation. The validator runs at parse
  time: each named walk must appear in the canonical
  `KNOWN_WALKS` set and each must exist as `<walk>/SKILL.md` in
  the operator's skills directory. Empty arrays, unknown names,
  and missing skill files all hard-fail before any LLM call. Walk skills are operator-installed in that directory
  without a wirken permissions block, so the runner stages
  them at `<run-dir>/walks-skills/<walk>/SKILL.md` with
  synthesized wirken-shaped frontmatter wrapping the original
  body; the agent loads them via the new `Agent::extend_skills`
  surface so `/<walk-name>` becomes a first-class slash
  invocation alongside `/lyrik`. `walks: []` and the absence of
  the field both retain the legacy single-call behaviour
  (`9b16da0`).

- Concurrent walk dispatch. `dispatch_walks_concurrent` replaces
  the serial baseline. Each selected walk constructs its own
  `Agent` (separate LLM conversation, separate tool state)
  inside a `tokio::spawn` task gated by a `Semaphore` with
  `max_concurrent_walks` permits (default 4, parse-rejected at
  zero). Every Agent shares the same `agent_id`, which is the
  `SessionLog` `session_id`, so all walks land in one signed
  chain even though they run as N concurrent appenders;
  rusqlite's interior connection mutex serializes writers, so
  concurrent appends interleave at the seq level without
  breaking the chain. The Lyrik runner now opens the session log
  via `SqliteSessionLog::open_with_signer` against the gateway's
  audit signing key (`load_or_create` at
  `<data_dir>/audit/audit-signing.key`); a key load failure logs
  a warn and runs unsigned. After dispatch and aggregation the
  runner emits an explicit `SessionEnd` `ChainHead` so the chain
  caps on a signature rather than the last walk's tool result.
  Exit-code policy: any walk that hit a permission denial routes
  the run to non-zero (operator intent, not a transient
  failure), even when other walks succeeded; all walks failing
  transient is also non-zero; at least one success and zero
  denials returns zero. Permission denial does not skip
  aggregation; the dedup pass writes whatever the run produced
  (`bbef112`).

- Dedup pass on per-walk findings. `aggregate_findings_multi`
  takes `(walk_name, source_dir)` pairs and runs a dedup pass
  when per-walk dispatch is active. Findings sharing
  `(location.file, location.line_start)` collapse into one
  merged record per location. On collision: framings union to a
  sorted unique set, tier rises to the highest of the inputs
  (`CRITICAL > HIGH > MEDIUM > LOW > INFO`),
  `dedup_disagreement: true` when input tiers differ, and
  `dedup_sources` lists each contributing walk in first-seen
  order so a reviewer can trace which walks surfaced a given
  finding. A solo finding from a known walk also gets a
  single-element `dedup_sources` for traceability. Findings
  without a usable location key (missing file or line_start)
  pass through unchanged so a malformed input does not collide
  with everything else under a shared default key. The one-call
  path keeps verbatim concatenation so legacy operators see the
  pre-walk behaviour (`c223b42`, `c32bf67`).

- `docs/lyrik.md` covers the `walks` and `max_concurrent_walks`
  schema, the validator's parse-time hard fails, the dispatch
  shape, the dedup contract, and the exit-code rules
  (`2f14ac1`).

### Zirkel

- Perspective-guided query expansion (front-half of Stanford
  STORM, retrieval-only; the librarian remains
  retrieval-only and the LLM produces perspective labels, never
  user-facing prose). Given a topic, the librarian runs a
  Wikipedia opensearch for related titles, fetches section
  headings via the MediaWiki Action API, and makes a single
  structured-output LLM call to a new
  `zirkel_emit_perspectives` synthetic tool that returns short
  noun-phrase perspective labels grounded in those headings.
  The orchestrator then dispatches the existing retriever path
  once per label via synthetic `SourceConfig`s through the
  existing `FetcherRegistry` (no manifest extension, no registry
  surface change). Synthetic source names carry a `::p=<slug>`
  suffix so the candidates table groups by perspective on read.
  Labels are ephemeral: they live in `run()` scope and the audit
  chain only and are not persisted past the turn. Slug-collision
  dedup runs over the LLM output before any `SourceConfig` is
  built; first occurrence wins, later collisions drop. Pre-flight
  cap (`max_perspectives * sources <= per_topic_fanout_cap`)
  rejects over-budget expansions before any HTTP goes out
  (`6609d62`, `b4b2af3`).

- Audit-chain plumbing for the expansion turn.
  `SessionEvent::PerspectiveExpansion` records the run id, the
  topic, the emitted perspective labels, a fresh `expansion_id`
  UUID, and any labels dropped for slug collision.
  `SessionEvent::PerspectiveSkipped` is the sibling variant
  emitted on the over-budget cap path with a stable snake_case
  `reason` (today: `"over_budget"`). `HttpFetch` and
  `CandidateScored` gain an optional
  `expansion_id: Option<String>` with `serde(default,
  skip_serializing_if = "Option::is_none")`; rows written under
  `perspectives_enabled = false` serialize byte-identical to a
  pre-perspective build. The expansion id threads through every
  fetch and candidate event the turn caused, so a downstream
  auditor reconstructs the turn rather than seeing one event
  hide the fan-out (`6609d62`, `6ba18a4`).

- Default flipped at the CLI surface.
  `perspectives_enabled` defaults to `true` in
  `crates/cli/src/commands/zirkel.rs`. With `topic` unset and
  the cap params at zero, `build_perspective_passes` treats the
  planned fan-out as a skip and falls through to the default
  fetch loop; no `PerspectiveExpansion`, no
  `PerspectiveSkipped`, and no `expansion_id` field on any
  audit row. The flag flip is the predicate for the follow-up
  that surfaces topic + cap configuration to the operator
  (`2c6f703`).

### Agent runtime

- Subagent tier-clamp regression pinned. The
  `auto_deny_above_tier` ceiling overrides per-agent approval,
  the clamp is parent-defined per child `agent_id` rather than
  inherited from caller state, and Tier 3 actions are denied
  even when the clamp is set to Tier 2 (`d2b07f6`).

### Gateway

- Workspace `.env` cannot steer `GatewayConfig`. Three checks:
  no dotenv-shaped crate in `Cargo.lock`, no source line calls a
  dotenv reader, and a behavioural cross-check that planting a
  `.env` in cwd does not influence `GatewayConfig::default()`.
  Maps to the qclawer-credited cluster against OpenClaw
  (CVE-2026-43531 and the GHSA shapes around `.env` overriding
  hooks root, runtime control vars, connector hosts, and MiniMax
  host) (`0b9d016`).

- Per-sender scope isolation pinned. No per-sender context
  exists; permissions are agent-scoped via `canonical_agent_id`.
  The injection detector's tag-not-block contract is pinned in
  the same module (`5f6266b`).

### IPC

- No payload field can reroute inbound frames. Schema-level
  guard against future `host` / `target` / `route` / `sandbox`
  fields, a field-set pin on `InboundMessage` so a
  routing-relevant addition has to update the test alongside the
  schema, and an end-to-end build of a forged-channel frame
  confirms `AuthenticatedChannel::require_match` rejects it.
  Maps to CVE-2026-42434 (sandbox escape via `host=node`) and
  the device-pairing scope-skip GHSA cluster (`6039450`).

### Adapters

- Slack thread mention-gate pinned. Mixed-sender thread
  regression: only the bot-mentioning message in a thread
  reaches the gateway; non-mentioning content from other senders
  is dropped at the adapter and never enters the model context.
  Maps to CVE-2026-41358 (Slack thread sender allowlist bypass),
  CVE-2026-43535 (collect-mode context reuse), and the GHSA
  cluster around subagent fallback synthetic admin and ACP child
  envelope inheritance (`3a6b7b9`).

### MCP-proxy

- `SAFE_ENV_PASSTHROUGH` contents pinned against silent
  expansion. The previous test iterated the constant, so a new
  key would have silently received pass-through coverage. The
  contents-equality test forces additions to update the test in
  the same commit and argue for the new key in review
  (`f51ba29`).

### Skills docs

- `disable-model-invocation` documented in the skill frontmatter
  table with its default-true posture. New "Auto-invocation vs
  explicit invocation" section spells out the contract: skills
  are explicit-only by default, auto-firing requires
  `disable-model-invocation: false` in frontmatter, the slash
  interceptor matches `^/<name>(\s|$)` strictly, and an unknown
  slash invocation rejects loudly rather than falling through to
  the LLM as plain text (`533c5e7`).

### Tooling

- Pre-commit hook scans for filename and `.gitignore` leaks; the
  commit-msg attribution-pattern rejection list is extended
  (`86f7026`).

### Dependencies

- `openssl` 0.10.78 to 0.10.79 (#104) closes GHSA-xp3w-r5p5-63rr,
  a high-severity rust-openssl undefined-behaviour bug in
  `X509Ref::ocsp_responders` for certificates with non-UTF-8 OCSP
  URLs.
- `windows-sys` 0.52.0 to 0.61.2 (#102). The 0.61 line changes
  `HANDLE` and `HLOCAL` from `isize` / `usize` to `*mut c_void`;
  the named-pipe peer-credential check in `crates/ipc/src/stream.rs`
  is ported to pointer-shaped semantics (`is_null` checks,
  `ptr::null_mut` initializers, dropped redundant `isize` casts).
  Windows-only path; the unix-domain-socket path is unchanged.
- `clap` 4.6.0 to 4.6.1 (#99), `libc` 0.2.183 to 0.2.186 (#101),
  `clap_derive` 4.6.0 to 4.6.1, `openssl-sys` 0.9.114 to 0.9.115
  (transitive on the openssl bump). Patch within range.
- `github/codeql-action` 4.35.2 to 4.35.3 (#98) in the scorecard
  workflow.
- `tokio-tungstenite` 0.28.0 to 0.29.0 (#100) deferred to the next
  release cycle for one-cycle soak; the upstream changelog is just
  "update tungstenite to 0.29.0" and the substantive breaking
  surface in tungstenite 0.29 has not been read yet.

## [1.0.2] — 2026-05-04

### Agent runtime

- 429 backoff with jitter on `LlmClient`; max 5 retries, honors `Retry-After`. Tool-validation errors return a synthetic non-success `ToolResult` to the agent; max 3 retries per tool name per turn. `RecoveryObserver` trait surfaces both behaviors. New `AgentError::RateLimitExhausted` on exhaustion.

### Lyrik

- findings.json, `.lyrik/context.md`, and `.lyrik/rubric.md` are emitted as per-section staged writes under `<run-dir>/staging/findings/`, `staging/context/`, and `staging/rubric/`; the runner aggregates and removes the staging dirs.

- Skill activates two framings (`auth`, `injection`) selected by recon. Two-pass scoring with axes `real_bug`, `reachable`, `attacker_reach`, `blast_radius`, plus an inline 5-tier rubric. `scoring_disagreement: true` when passes diverge by more than one step on any axis.

- Recon mandatory before emission: the path cited in `location.file` must be one the agent opened in the turn.

### Provider configuration

- Default `base_url` per provider when `phases.<phase>.base_url` is unset: `openai`, `anthropic`, `gemini`, `ollama`, `tinfoil`, `privatemode`. `bedrock` still requires `region`.

- Ollama dispatch uses native `/api/chat` and sends `options.num_ctx`. Default ollama `context_window` bumped from 8192 to 32768. Optional `phases.<phase>.context_window` override in lyrik config.

- Ollama `tool_calls[].function.arguments` is sent as a JSON object (the native shape), not a JSON-encoded string.

### Fixed

- `wirken --version` reports the actual built version. The v1.0.1 binaries reported `1.0.0` because Cargo.toml was not bumped before tagging.

- wirken-zirkel orchestrator e2e mock now serves both `/v1/chat/completions` and `/api/chat` so the ollama-native dispatch path resolves under the test (`d14dc5a`).

## [1.0.1] — 2026-05-03

### Audit

- LLM-response events in the session log now carry token-usage
  metadata. `SessionEvent::LlmResponse` records `tokens_in`,
  `tokens_out`, plus two new optional fields
  `cache_creation_input_tokens` and `cache_read_input_tokens`
  (anthropic prompt-cache fills only). Each provider's
  non-streaming completion path extracts the usage block from the
  HTTP response: anthropic from `usage.{input_tokens,
  output_tokens, cache_creation_input_tokens,
  cache_read_input_tokens}`, OpenAI-compat from
  `usage.{prompt_tokens, completion_tokens}`, gemini from
  `usageMetadata.{promptTokenCount, candidatesTokenCount}`,
  bedrock from `usage.{inputTokens, outputTokens}`. Endpoints that
  do not populate a usage block — including the ollama
  OpenAI-compat path — record zeros and do not error. Old logs
  written before this change continue to deserialize cleanly; the
  cache fields default to zero. The streaming dispatch does not
  yet capture usage and writes zeros; bench mode and
  economics-reporting runs must use the non-streaming path until
  the `wirken-streaming-token-usage` follow-up ships. This closes the gap surfaced by
  run-005 against the canonical AVB pin where the session log
  recorded `tokens_in: 0, tokens_out: 0` for every anthropic
  response.

### Lyrik

- The findings.json shape Lyrik runs emit is now pinned. The skill
  prompt requires `schema_version: "1.0"` at the top level, a flat
  `findings` array (stream membership lives on each finding under
  `stream`), an object-shaped `location`, and uppercase `tier`
  values (`CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `INFO`). The
  full schema lives in `lyrik-bench/avb/SCHEMA.md`; the skill
  references it and shows a worked example. Run-005 was caught
  emitting a nested `findings: {novel/regression/gate_routed}`
  shape with string-form locations and capitalized severity
  strings; the SARIF emitter expects the canonical shape and
  failed to deserialize. Pinning closes that gap. The emitter is
  unchanged in this slice — it already accepted the canonical
  shape — and now dispatches on `schema_version` for future
  schema bumps.

### Security

- Vault no longer silently seals under empty passphrase. Setup
  commands now fail-closed when stdin is not a TTY and
  `WIRKEN_VAULT_PASSPHRASE` is unset, instead of caching an empty
  string. The credential store refuses to initialize a keychain
  under an empty passphrase. The auto-create branch in
  `CredentialStore::open` is narrowed to only the
  keychain-not-initialized case, surfacing other errors instead of
  masking them with a silent re-seal. Found via Lyrik dogfooding
  during slice 7b2.5b bench validation.

- Lyrik core runs now cap findings at grade 0.5. Grade 1.0
  requires evidence at rung 7 (`crash_reproduced`) or higher,
  which only the optional sandboxed exploit adapter produces. A
  core run that emits grade 1.0 without an adapter artifact
  (`exploit_artifact` field) is a finding-shape error; the grade
  is corrected at report-render time and the rationale is
  preserved so the operator can see what the model claimed vs
  what it could actually defend. Found in run-005 against the
  canonical AVB pin: the pinned model emitted "PoC succeeded —
  arbitrary code execution confirmed" rationales on three
  findings without ever running a PoC, because the rationale is
  text and the model's training favors decisive language. The
  grade field is the load-bearing column and now caps to what the
  run can actually defend.

### Fixed

- Binary version string read 1.0.0 in the v1.0.1 release
  artifacts. Cargo.toml package version was not bumped before
  tagging. Corrected in subsequent builds. The released v1.0.1
  binaries and signatures are immutable; users running
  `wirken --version` against the released artifacts will see
  1.0.0 until they upgrade past the next release.

## 1.0.0 — Windows 11; audit CLI user-grade; cross-platform IPC trait surface

The cross-platform release. Wirken now ships a native Windows 11 binary alongside the existing Linux and macOS builds. The audit CLI is user-grade across all three platforms: structured JSON output, citable session IDs, schema versioning, the verify command emits typed failure data. The IPC layer is now expressed as the `wirken_ipc::Stream` and `wirken_ipc::Listener` trait surface; production code talks through the trait, with unix-domain sockets on Linux/macOS and named pipes on Windows behind it.

This is the first release with semver stability commitments. The surfaces called out in [docs/audit-cli.md](docs/audit-cli.md) (`schema_version: 1` JSON shape, `wirken_version` field, session-ID format, `Principal` tagged-string form), in [docs/architecture.md](docs/architecture.md) (the `wirken_ipc` trait surface), and in [docs/cli.md](docs/cli.md) (the command-line surface) are stable within 1.x. Additive changes (new fields, new optional flags, new subcommands) are non-breaking; field removals or shape changes bump the major.

### Windows 11 support

- **Native `wirken-x86_64-pc-windows-msvc.exe`.** Single binary, no installer dependencies beyond Cap'n Proto at build time. Ships in the same release artifacts as the Linux and macOS builds (`b886984`, `a718eaf`). See [docs/windows.md](docs/windows.md) for the install path, SmartScreen behavior, and the documented feature deltas.
- **Named-pipe IPC with peer-SID enforcement.** The gateway↔adapter and gateway↔mcp-proxy paths use `tokio::net::windows::named_pipe` on Windows behind the same `wirken_ipc::Stream` interface as unix-domain sockets on Linux/macOS. Peer identity at accept time goes through `GetNamedPipeClientProcessId` → `OpenProcessToken` → `GetTokenInformation(TokenUser)` → `ConvertSidToStringSidW`, returning a `Principal::Sid("S-1-5-21-...")`. The check happens in gateway code (audit-witnessable), not at the named-pipe DACL level. See [docs/enforcement-model.md §Orchestrator Push Peer-Credential Check](docs/enforcement-model.md) for the cross-platform principal model. (`9fcde27`, `e88dc22`, `5d7f2c3`)
- **`exec.shell` config knob.** When `sandbox.json` is set to `mode: off` on any platform, the host-exec fallback resolves a shell at gateway startup. Auto-detect order: `sh` → `powershell` → `cmd`. Operators on Windows who install Git for Windows get POSIX-shell semantics for cross-platform skill portability without configuration. The resolved shell is logged at gateway startup. (`d09c106`)
- **Documented platform deltas on Windows:** Signal adapter, `wirken zirkel push` (orchestrator-push API), the `wirken service` installer, and `wirken cron` preset installer are Linux/macOS only at compile time. Vault uses the age-encrypted-file backend (native Credential Manager / DPAPI on the roadmap). The Windows binary is unsigned; SmartScreen warns on first run. ([docs/windows.md](docs/windows.md))
- **CI matrix extended.** A `windows-smoke.yml` workflow exercises the named-pipe Stream impl on every push to main; `release.yml` builds the Windows .exe on every release tag.

### Audit CLI user-grade across all platforms

The audit log was always hash-chained, but the CLI surface was developer-debug shape. This release makes it citable in research and scriptable in compliance pipelines.

- **`wirken audit log` flags.** New flags: `--session <id>`, `--actor <name>`, `--since <iso8601>`, `--until <iso8601>`, `--format human|json`. The underlying `AuditQuery` already supported actor/since/until; this exposes them at the CLI. When `--session <id>` is provided, human output prints a structured session header decomposing the `{agent}/{channel}/{id}` form. (`5273efa`)
- **JSON schema with versioning.** Both `wirken audit log --format json` and `wirken audit verify --format json` emit a top-level `schema_version: 1` and `wirken_version` field. Session IDs in JSON are objects (`full`, `agent`, `channel`, `id`) — `full` is the canonical round-trippable form, the decomposed fields are convenience. Unknown future fields may be added; consumers should ignore them. ([docs/audit-cli.md](docs/audit-cli.md))
- **`VerifyResult::Broken` restructured.** The variant now carries typed fields: `session_id: SessionId`, `seq: u64`, `expected_hash: String`, `actual_hash: String`, `verified_count: u64`. Replaces the prior free-form `(row_id, expected, found)` shape. `wirken audit verify` failure output names the session, the seq, the verified-count up to the break, and exits 1. (`c233199`)
- **Per-session chains documented.** The verify pass walks every session's chain independently; a break in one session is reported with the verified count summed across complete sessions plus the per-session count up to the break.

### IPC trait surface and production migration

- **`wirken_ipc::Stream` and `wirken_ipc::Listener`.** New trait surface. `Stream` composes `AsyncRead + AsyncWrite + Send + Unpin` plus `peer_principal() -> Result<Principal, IpcError>`; `Listener` is async-trait with an `accept() -> BoxStream` method. Implementations for `tokio::net::UnixStream`/`UnixListener` on unix and the named-pipe types on windows live in the IPC crate. (`3ca3f3c`, `9fcde27`)
- **`wirken_ipc::bind(path)` and `connect(path)` helpers.** Path-based listener and client construction; on Windows the path is mapped to a deterministic pipe name (last-segment + 16-hex-digit hash of full path) so multiple gateways with different data dirs don't collide.
- **Generic `FrameReader<R>` and `FrameWriter<W>`.** The capnp framing layer is now generic over `AsyncRead + Unpin` / `AsyncWrite + Unpin`. Production code uses the `IpcFrameReader` / `IpcFrameWriter` aliases over `ReadHalf<BoxStream>` / `WriteHalf<BoxStream>`. (`b886984`)
- **All ten channel adapters migrated.** The gateway accept loop, mcp-proxy server, outbound dispatcher, and `McpProxyClient` all use the trait surface. Tests stay unix-only; the windows-smoke workflow proves the named-pipe path on every CI run.

### Orchestrator-push audit reconciliation

- **Refused pushes are now witnessed by the audit log.** Prior behavior: cross-uid push refusals on the orchestrator socket emitted a `tracing::warn!` line that was not recorded in the hash-chained log. New behavior: every refusal emits an `orchestrator.push.refused` audit event with structured detail (`reason`, `expected`, `actual`, plus `error` for the unavailable-credential case). Two reason variants today: `principal_mismatch` and `peer_principal_unavailable`. Closes the existing tracing-only gap on Linux/macOS and applies the same shape on Windows. (`5d7f2c3`)
- **Peer-identity check expressed as `Stream::peer_principal()`.** The orchestrator accept loop in `wirken-cli` uses the trait method instead of the direct `peer_cred()` call; the result is a `Principal` enum that displays as `uid:N` on unix and `sid:S-1-5-...` on windows. The audit event detail uses the tagged-string form so consumers parse one schema regardless of platform.

### File-permission posture

- **Operator-visible warning on platforms without 0o600.** Vault device key writes, agent identity-key writes, and skill-signing-key writes emit a `tracing::warn!` on platforms (Windows, primarily) where the unix `chmod 0o600` step is unavailable. The keys rely on user-profile isolation of the data directory for confidentiality. Native ACL-on-write is on the roadmap. (`556b4c1`)

### Other

- **Gateway session-ID format normalized to UUID.** The gateway's `generate_session_id()` previously emitted 32-char hex from `rand::rng().fill_bytes`; now it emits `Uuid::new_v4().to_string()` for visual consistency with zirkel-issued session IDs. Existing audit-log entries under hex IDs remain queryable as opaque strings — the change is forward-only. (`9b42217`)
- **Dependency bumps.** `reqwest` 0.13.2 → 0.13.3 (#90), `slack-morphism` 2.19.0 → 2.20.0 (#91), `open` 5.3.3 → 5.3.4 (#92), `lru` 0.16.3 → 0.18.0 (#94, validated against the agent-factory cache). `cap-std` 4.x bump (#93) deferred — pinned by `wasmtime-wasi 43.0.1`.

### Not committed in 1.0 — explicit roadmap items

These are out-of-scope for the tier-2 Windows release and noted here for completeness:

- DPAPI / native Windows Credential Manager vault backend
- Code-signed Windows binary
- Windows service installer (parallel to systemd/launchd)
- gVisor sandbox on Windows (gVisor doesn't run on Windows)
- Signal adapter on Windows (signal-cli's transport is unix-only)

## 0.9.1 — Audit-pass security fixes; doc accuracy

No breaking changes. Five real fixes, all from a single security-audit pass against `437ed2c`. Operators upgrading from 0.9.0 should pull this release; the env-passthrough escape closed in `c5337b4` was a real privilege escalation path.

- **mcp-proxy: env-passthrough escape closed** (`c5337b4`). Prior behavior: `wirken-mcp-proxy` reads `WIRKEN_VAULT_PASSPHRASE` on startup (`crates/mcp-proxy/src/runner.rs::open_vault`) and the variable stays in the proxy's environ for the proxy's lifetime. `StdioTransport::spawn` did not call `env_clear()`, so every spawned MCP server inherited the parent's full environ — including the vault passphrase. A compromised MCP server could read it from its own env, open `~/.wirken/vault.db` at the operator UID, and decrypt every credential (provider API keys, adapter Ed25519 secrets, channel tokens). Fix: `StdioTransport::spawn` now calls `env_clear()` first and re-adds only an explicit allowlist (`PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_*`, `TERM`, `TZ`, `TMPDIR`, `XDG_*`) plus the per-MCP `env` from `mcp.json`. Belt-and-suspenders: `open_vault` now removes `WIRKEN_VAULT_PASSPHRASE` from the proxy's environ immediately after `probe_keychain` reads it, so a `/proc/<mcp-proxy-pid>/environ` read by another same-UID process turns up nothing. 7 new tests in `mcp_transport::env_isolation_tests` lock in the property.
- **WebChat: CSRF defence + rate limit** (`2b011c7`). Prior behavior: `POST /api/chat` accepted any request that reached `127.0.0.1:18790` — no `Origin` check, no rate limit. A page the operator visits in the browser could drive the agent unbounded; same-origin policy stops the attacker reading the SSE response, but the agent runs the prompt anyway and bills the operator's API key. Fix: explicit `Origin:` header allowlist matched against `http://127.0.0.1:<port>`, `http://localhost:<port>`, `http://[::1]:<port>` for the bound port (rejects `https://`, non-loopback hosts, and port mismatches; missing Origin allowed for non-browser clients). GCRA rate limit at 60 POSTs / minute via the existing `wirken-gateway::rate_limit::ControlPlaneRateLimiter`. 4 new tests on the Origin matcher.
- **Agent: SSE buffer cap** (`872e0e9`). Prior behavior: `crates/agent/src/llm_stream.rs` accumulated SSE chunks into a `String::new()` buffer until a `\n\n` separator arrived. A hostile or buggy LLM endpoint that sends bytes without separators (intentionally or via a misconfigured proxy) made the buffer grow unbounded → gateway OOM. Real for self-hosted vLLM, relays, and TEE-mediated proxies. Fix: hard cap at 1 MB (two orders of magnitude above any plausible single SSE event); error returned cleanly when exceeded.
- **Vault: dead `unsafe` block deleted** (`b33198b`). `pub fn write_to_fd` (`File::from_raw_fd` + `mem::forget` for an unimplemented "vault export over fd" path) had no callers outside its own test. The only `unsafe` block in `wirken-vault` removed; future fd-write paths must restore the function with the safety contract documented at each call site.
- **docs/architecture.md, docs/mcp.md** (`437ed2c`, `0521ec8`). The architecture doc previously described the agent as running in a separate process from the gateway; the actual layout has them in one address space (`crates/cli/Cargo.toml` pulls `wirken-agent` as a path dep). The `architecture.md` §6 ("Direct LLM calls") now describes the single-process reality and lists subprocess isolation as a future architectural option, not an in-flight roadmap item. `docs/mcp.md` gained a "Trust boundary" section that enumerates what is and is not protected by the existing process topology after the env-isolation fix above.

## 0.9.0 — Channel formatters cohort; Sentinel SIEM; Slack live transport; pipeline-laundering hardening

No breaking config changes. Operators upgrading from 0.8.0 keep their
existing `~/.wirken/` layout; the changes are all additive on the wire
(new formatters, new SIEM target) or hardening on the runtime
(pipeline metacharacters, Slack echo and thread fixes).

- **Per-channel outbound formatters in `adapter-core`** (closes #71).
  Slack (`mrkdwn`: `<url|text>` links, `*bold*` collapse, GFM tables
  flattened), Discord (CommonMark pass-through; only tables flatten,
  `<hr>` collapses), Telegram (HTML mode with bounded escape surface
  `<>&`, single-pass tokenizer that shields markdown markers inside
  inline code from re-tokenization, `<pre><code class="language-…">`
  for fenced blocks), Matrix (`org.matrix.custom.html` with real
  `<h1>`–`<h6>`, native `<ul>`/`<ol>`/`<li>`, real `<table>`,
  `<strong>`/`<em>`/`<del>`, dual-field `body` + `formatted_body` on
  `m.room.message`). Each formatter wired into its adapter's send
  path with a regression-test bar of UTF-8 parity (Devanagari, CJK,
  emoji, smart quotes) plus a full round-trip test. The Telegram
  inline tokenizer is parameterised on a tag set; Matrix reuses it
  with semantic tag pairs.
- **Microsoft Sentinel SIEM target** on the audit forwarder. POST to
  the Logs Ingestion API endpoint (`<dce>/dataCollectionRules/<dcr>/
  streams/Custom-…`) with an Azure-AD bearer token in `api_key`. JSON
  record body uses the Custom-table column convention (`TimeGenerated`,
  `Actor`, `Action`, …) so a DCR transform can map straight into the
  operator's table without renaming. Joins existing Datadog Log
  Intake, Splunk HEC, and generic webhook. Wirken does not refresh
  the bearer token; the operator's responsibility (typically a
  sidecar that rewrites `~/.wirken/siem.json` before expiry).
- **Slack adapter live transport.** Two upstream issues that
  previously blocked any real Slack round-trip, both fixed:
  `slack-morphism 2.19`'s `SlackClientSocketModeListener::listen_for`
  only registers an app token; the WSS handshake comes from
  `start()`/`shutdown()`. The adapter now drives that explicitly,
  with the misleading "connected and listening" log line replaced
  by truthful "WSS connection started" / "shutdown initiated"
  markers. And `slack-morphism`'s `hyper` feature activates
  `tokio-tungstenite/rustls-native-certs` — an optional-dep name in
  `tokio-tungstenite 0.28`, not the feature that activates
  `__rustls-tls`. Workspace feature unification fixes it via a
  feature-only direct dep on `tokio-tungstenite` with
  `features = ["rustls-tls-native-roots"]`. Tungstenite now compiles
  with rustls 0.23 + the patched rustls-webpki 0.103.13.
- **Slack echo loop closed; thread_ts preserved.** The bot's own
  outbound used to come back through `message.im` and re-enter the
  agent as fresh user input, generating an autoresponse, repeating
  indefinitely. The slack-adapter event filter now drops messages
  whose `sender.user` matches `bot.user_id`, whose `sender.bot_id`
  matches `bot.bot_id`, or whose subtype is `bot_message` /
  `message_changed` / `message_deleted` / any of the
  membership/system variants. The conversion lives in
  `convert::from_push_event` so the filter is unit-testable; 14 new
  tests cover each drop case plus the thread_ts pass-through.
  Separately, the gateway dispatcher in `cli/src/commands/run.rs`
  used to set `outbound.reply_to_id = inbound.id` (the inbound's own
  message ts), which auto-threaded every root message off itself.
  It now propagates `inbound.reply_to_id` (the inbound's thread
  root) — empty string for root inbounds, the thread root for
  thread inbounds. Bot replies land in the same thread as the
  question; root messages don't auto-thread.
- **Pipeline-laundering hardening on shell exec** (closes #36). The
  Tier 2 allowlist for shell verbs lets `ls`, `cat`, `pwd`, etc.
  through with first-use approval. Without metacharacter awareness,
  an agent could lead with an allowlisted verb and chain to a
  non-allowlisted one: `echo "rm -rf /" | bash`, `pwd && curl evil`,
  `cat /etc/passwd > /tmp/leak`, multi-line bodies fed to a shell.
  `tool_to_action` now scans the raw command for shell
  metacharacters (`| ; & $( ` `` ` ` `` `> < \n`) before splitting
  on whitespace; any presence forces a sentinel pattern
  (`:pipeline:`) that cannot match the allowlist, landing the
  action on Tier 3.
- **`docs/sandbox-properties.md` and code-anchored RMF mapping.** New
  `docs/sandbox-properties.md` enumerates the three `SandboxMode`
  values, container hardening (`cap_drop=ALL`,
  `no-new-privileges:true`, `readonly_rootfs`, `network_mode=none`,
  512 MB memory, 256 PID, non-root UID, 300 s timeout), Docker
  default seccomp coverage, gVisor (`runsc`) syscall-trap delta,
  and the Wasmtime WASI surface for skills. Every property cites
  the source line that implements it; six verification commands an
  operator can run to confirm each claim. `docs/security-properties.md`
  NIST AI RMF rows now carry file:line citations on every
  implementation reference instead of the previous crate-name-only
  form.

## 0.8.0 — Signal socket transport; adapter-core formatters; audit concurrency

Breaking-on-upgrade for Signal operators: the adapter no longer speaks
HTTP to signal-cli. The daemon must run with `--socket <path>` and the
endpoint stored in the vault must be a filesystem path (or
`unix:///path`). Pre-0.8.0 installs with an `http://` endpoint get a
clear migration error at startup and must re-run `wirken setup` or
`wirken channel add signal`. Every other provider and channel is
unchanged.

- **Signal adapter rewritten to `--socket` JSON-RPC.** signal-cli
  0.14.x's HTTP daemon auto-consumes inbound messages in the
  background and rejects concurrent `receive` RPCs, which broke
  every tick of the previous polling loop with `"Receive command
  cannot be used if messages are already being received."` The
  adapter now calls `subscribeReceive` once and consumes push
  notifications over a Unix socket. Reader-side subscription-id
  interception so no race between subscribe response and first
  notification. Reconnect-with-exponential-backoff around
  connect + subscribe + read_loop. Bounded inbound channel (256)
  for backpressure. Self-echo LRU (1024 entries) keyed on the
  timestamp signal-cli returns from `send` so Signal's
  multi-device mirror does not re-enter the agent as fresh
  inbound. End-to-end test against a fake Unix socket; byte-accurate
  captured envelopes from a real signal-cli 0.14.2 daemon land
  as the authoritative parse fixture.
- **Signal envelope coverage expanded.** `dataMessage.groupV2.id`
  (modern signal-cli) reads before legacy `groupInfo.groupId`.
  `sourceUuid` is surfaced on `SignalInbound` and the allowlist
  accepts UUID entries alongside E.164 phone numbers, so contacts
  using Signal's phone-privacy feature can reach the agent.
  Outbound sends to a group route via the `groupId` RPC param
  instead of always using `recipient` — group replies used to be
  silently rejected by signal-cli.
- **`wirken channel add signal`.** Signal has its own arm that
  collects phone, socket path, and allowlist through the same
  helper the setup wizard uses. Previously it went through the
  generic bot-token prompt and produced a half-populated vault
  state that crashed the adapter at startup.
- **`adapter-core` crate.** Channel-specific outbound formatting
  has a typed home: `OutboundFormatter` trait, `PlainFormatter`
  (explicit pass-through so "no formatter" stops being
  accidental), `SignalFormatter` (renders markdown to Signal's
  `*bold*` / `_italic_` dialect and flattens GFM tables to
  `header: value` per cell). Wired into the signal adapter's
  `send_message`. Slack / Discord / Telegram / Matrix formatters
  are tracked in #71.
- **UTF-8 correctness in cli and formatter.** Three `truncate(&str,
  max)` helpers in `run.rs`, `audit.rs`, `skills.rs` were slicing
  `&s[..max]` on byte offsets, which panics when the offset falls
  inside a multi-byte UTF-8 scalar — `byte index 80 is not a char
  boundary; it is inside 'ा'` crashed the gateway on a Hindi LLM
  reply during live testing. All three walk back to the nearest
  `is_char_boundary` now. `SignalFormatter::replace_links` had the
  same bug (`bytes[i] as char` per non-bracket byte) and now
  copies full codepoints via `&str` slicing.
- **Agent error text no longer leaks to the end user.** When
  `agent.process_message` returned `Err`, the raw error string
  (database paths, session-log locks, provider stack traces) was
  formatted and sent back through whatever channel the sender
  reached us on. Outbound reply is now a generic apology; the
  full error still lands in the operator log and the audit trail.
- **Audit writer serializes concurrent writers.** Two inbound
  messages arriving within seconds of each other produced
  `database error: database is locked` on the session log.
  `SqliteSessionLog::init_schema` now sets `busy_timeout=5000` and
  `synchronous=NORMAL` on every open alongside the existing WAL;
  `append_inner` uses `BEGIN IMMEDIATE` instead of the default
  DEFERRED so the write lock is claimed up front where
  `busy_timeout` applies. Concurrent writers serialize instead of
  erroring. Regression test: 100 concurrent appends across two
  `SqliteSessionLog` instances on the same file, all succeed.
- **AuditWriter connection reuse.** `flush` was reopening the
  SQLite connection on every 50ms tick, paying the full
  pragma + migration cost for nothing. `flush_loop` now opens
  once at startup and threads the `Arc<AuditLog>` through.
- **`wirken sessions list` / `verify` id mapping.** `list` prints
  both the `STORE ID` (hex primary key in `sessions.db`) and the
  `LOG ID` (composite `{agent}/{channel}/{conversation}` keyed by
  the audit log). Operators copying either into the right command
  works; previously the hex id from `list` produced `No events for
  session …` on `verify`. `verify` also translates a bare hex id
  to the composite via a SessionStore lookup, so pre-0.8.0 scripts
  that passed the `list` output keep working.
- **Privatemode reference doc rewritten.** `docs/reference/privatemode.md`
  drops the `_Target_` sections describing work that was never
  built (packaged `deploy/privatemode/` sidecar recipes, direct
  proxy sidecar spawning, an Anthropic-shape provider switch). The
  doc now describes only what works on the current binary.
  Tracking issue #57 closed; remaining CI-stub work relocated to #72.

## 0.7.8 — Setup-time vault corruption fix; credential CLI gaps

Headline is a setup-time data-loss bug: every multi-step channel setup
(signal, slack, teams, matrix, imessage, whatsapp) reopened the
keychain with an empty-passphrase fallback after the first real prompt,
which silently re-keyed the AgeFile keychain and made every row written
under the original passphrase undecryptable. User-visible symptom was
`aead::Error` at `wirken run` time complaining the channel token would
not decrypt.

- **Setup-time vault corruption (cli).** Each `probe_keychain(data,
  String::new)` after `register_channel` constructed an `AgeFileKeychain`
  with an empty passphrase. `CredentialStore::open` then fell into its
  "first run" branch, generated a fresh device key, and overwrote the
  keychain file with that key under empty passphrase — orphaning the
  rows from the first open. Same pattern bit `register_channel`, the
  org-config arm, `store_key_and_pick_model` (cloud providers), the AWS
  Bedrock arm, and `configure_channel_overrides` from #68. New
  `cached_vault_passphrase()` helper prompts once per process and
  stashes the result in `WIRKEN_VAULT_PASSPHRASE` (the env var
  `wirken run` already propagates to spawned adapters), so every
  keychain open in the same invocation derives the same wrapping key.
- **`CredentialStore::open` hardened (vault).** Previously any
  `retrieve_device_key` failure was treated as "first run" and triggered
  an auto-generate-and-overwrite. `open` now distinguishes
  `VaultError::Decryption` (existing keychain that will not unwrap —
  hard error) from other errors (no keychain yet — auto-generate).
  Defense in depth: even if a future call site reintroduces a
  passphrase-mismatch open, the vault layer surfaces it instead of
  silently corrupting.
- **`wirken credentials remove <name>` (cli).** New subcommand. The
  vault layer already exposed `CredentialStore::delete`; only the CLI
  was missing. Errors with `VaultError::NotFound` if no row matches.
- **`wirken channel remove <ch>` clears every per-channel row (cli).**
  Previously deleted only `<channel>-token`, with a hardcoded fallback
  for the four whatsapp keys, leaving entries like `signal-adapter-key`,
  `signal-endpoint`, `signal-allowed-senders`, and `slack-app-token`
  orphaned. Now calls a new `CredentialStore::delete_by_channel` that
  removes every row tagged with the channel in one statement, and
  reports the cleared count.

## 0.7.7 — Security audit fix (generate_image)

Single finding from the Round 2 audit.

- **Vuln 9 — generate_image path traversal (agent).** The
  `generate_image` tool read `filename` directly from LLM-controlled
  tool args and built the output path with
  `images_dir.join(format!("{filename}.png"))` with no validation.
  `PathBuf::join` with an absolute path replaces the base, and
  `..` components walk out of the workspace. The Vuln 2 fix did
  not cover this call site (it guarded `write_file` via
  `resolve_path_for_write`; `generate_image` built its path
  directly). New `sanitize_image_filename` strips `/`, `\`, and
  null bytes to `_` and refuses empty / `.` / `..`; the write now
  routes through `resolve_path_for_write` so the leaf-symlink
  refusal that protects `write_file` also guards this path.

## 0.7.6 — Security audit fixes

Eight findings from the security audit. Numbered to match the audit
report; HIGH unless otherwise noted.

- **Vuln 1 — shell-exec Tier 3 bypass (permissions).** Tier 3
  classification for high-risk commands used a case-sensitive
  contains check on the raw first token, so `/usr/bin/curl`,
  `./curl`, `CURL`, and shell wrappers like `sh -c 'curl ...'` all
  bypassed the gate. `Action::tier` and `Action::approval_key` now
  canonicalize via `Path::file_name()` + `to_ascii_lowercase`, and
  `HIGH_RISK_PREFIXES` is expanded with shell and process wrappers
  (`sh`, `bash`, `dash`, `zsh`, `env`, `xargs`, `nohup`, `timeout`,
  `nice`, `ionice`, `setsid`, `stdbuf`).
- **Vuln 2 — broken-symlink write (agent).** `resolve_path_for_write`
  returned an uncanonicalized path; a dangling symlink inside the
  workspace passed ancestor validation, and `tokio::fs::write`
  then created the target at the symlink destination, possibly
  outside the workspace. A `symlink_metadata` check on the leaf
  now refuses any symlink target. Separately, the `exec` sandbox
  no longer falls back silently to host execution when Docker is
  unreachable — that amplified this vuln. `SandboxMode::Off` is
  the only mode that permits host exec; `ExecOnly` / `GVisor`
  return a clear error when the sandbox is unavailable.
- **Vuln 3 — audit buffer loss on flush failure (audit).** The
  flush loop cleared the in-flight batch unconditionally, so any
  transient SQLite write error dropped the events that recorded
  activity in that window. Flush now retains the buffer on error
  and the loop halts after persistent failure, closing the mpsc
  channel so callers observe `ChannelClosed` instead of
  continuing with silent audit loss.
- **Vuln 4 — WhatsApp HMAC timing (adapter-whatsapp, MEDIUM).**
  `verify_signature` compared HMAC-SHA256 results with
  short-circuiting string equality. Now hex length is checked
  before decode, and `Mac::verify_slice` performs the
  constant-time comparison on decoded bytes. A misleading
  `// Constant-time comparison` comment is removed.
- **Vuln 5 — Teams webhook had no auth (adapter-teams).** The
  webhook accepted any POST matching the Activity shape. New
  `auth` module fetches Microsoft's JWKS through the Bot
  Framework OpenID config, caches by `kid` with rotation refresh,
  and validates inbound JWTs: RS256 signature, issuer equals
  `https://api.botframework.com`, audience equals the bot's
  configured app id, `exp` in the future. `TeamsAdapter::new`
  now returns `Result` and refuses empty `app_id` or
  `app_password`.
- **Vuln 6 — Google Chat webhook had no auth (adapter-google-chat).**
  Same class as Vuln 5. New `auth` module validates inbound JWTs
  against Google's Chat service-account JWKS: issuer equals
  `chat@system.gserviceaccount.com`, audience equals the bot's
  Cloud project number. `GoogleChatAdapter::new` now returns
  `Result` and requires both `service_account_token` and
  `app_project_number`. CLI now reads `{channel}-project-number`
  from the vault.
- **Vuln 7 — iMessage BlueBubbles webhook had no auth
  (adapter-imessage).** The `server_password` was stored at
  registration but never checked on inbound. Now extracted from
  the JSON body `password` field (matches the outbound flow) or
  the `X-BlueBubbles-Password` / `X-BB-Password` headers, and
  compared constant-time. `IMessageAdapter::new` returns `Result`
  and refuses empty `server_password`.
- **Vuln 8 — WhatsApp fail-open on empty secret
  (adapter-whatsapp, MEDIUM).** `verify_signature` was gated
  behind `if !app_secret.is_empty()`, so an empty secret silently
  disabled HMAC verification. `WhatsAppAdapter::new` now returns
  `Result` and refuses empty `app_secret`; the webhook handler
  always requires the signature.

### Deployment impact

Self-hosted deployments that previously relied on missing or empty
secrets to skip auth will fail to start on upgrade. Provision the
required config:

- `{channel}-app-id` and `{channel}-app-password` for Teams.
- `{channel}-project-number` in addition to the service account
  token for Google Chat.
- `{channel}-bluebubbles-password` (non-empty) for iMessage.
- `{channel}-app-secret` (non-empty) for WhatsApp.

Deployments running `sandbox_mode = "exec-only"` or `"gvisor"` on
hosts without Docker will fail at first `exec` call rather than
silently using host execution. Either install Docker/gVisor or
set `"mode":"off"` explicitly in `sandbox.json`.

## Unreleased

### Sandbox defaults, configuration plumbing, hardening, and exec tier granularity

Four changes that together close the gaps documented in the 0.7.4
verification report:

- **Wire `sandbox_mode` config through to the runtime.** `OrgPermissions.sandbox_mode` now writes `sandbox.json` in the data dir via `apply_org_config`, and the CLI reads it at gateway start. `AgentStaticConfig` carries a `sandbox` field that the factory clones into every waked agent. `Agent::new_with_sandbox` is the new explicit constructor; `Agent::new` becomes a shim that uses the default. `Agent::from_session_log` takes a `SandboxConfig` parameter. Precedence: org config (force-overwrite on `wirken run`) > local `sandbox.json` > default.
- **Flip the default sandbox mode from `Off` to `ExecOnly`.** Fresh installs sandbox shell exec in an ephemeral Docker container by default. `SandboxMode::from_str_config` unknown/empty values now fall back to the current default rather than silently stripping the sandbox. `ToolRegistry::sandbox` probes Docker first and emits a distinct warning if Docker is unreachable; if `gvisor` is configured but `runsc` is not registered, the warning names `runsc` specifically. Both fall through to host execution with the existing sticky-failure semantics. `wirken setup` adds a fourth step that detects `runsc` and offers to upgrade to `gvisor`, writing `sandbox.json` either way.
- **Harden the sandbox container.** `cap_drop=ALL`, empty `cap_add`, `security_opt=["no-new-privileges:true","seccomp=default"]`, `readonly_rootfs=true`, and a 64 MB `tmpfs` at `/tmp` with `mode=1777`. Workspace stays bind-mounted RW at `/workspace`. Memory, PID, no-network, and non-root user settings are unchanged. Structural unit tests assert each field, and Docker-backed integration tests (skipped when Docker is absent) verify the kernel-level effect: write to `/` fails, writes to `/workspace` and `/tmp` succeed, `chown` fails under `cap_drop`, and setuid binaries fail to elevate under `no-new-privileges`.
- **Promote high-risk shell exec prefixes to Tier 3.** `curl`, `wget`, `ssh`, `scp`, `sftp`, `sudo`, `su`, `doas`, `kubectl`, `helm`, `docker`, `podman`, `nc`, `ncat`, `socat`, and `git` now always prompt instead of remembering a single approval for 30 days. Other `exec` prefixes keep the Tier 2 first-use-approval behaviour. No `permissions.db` schema change; existing Tier-2-style approvals for newly-Tier-3 prefixes are ignored by the tier lookup rather than migrated.

### Docs

- `docs/permissions-and-identity.md` no longer says `sandbox_mode` is parsed-but-not-enforced. `allowed_tools` and `blocked_tools` remain in the "parsed, not enforced" set.
- `docs/enforcement-model.md` describes the new default, the fallback warning paths, and the `sandbox.json` override.
- `README.md` Status section describes the new default and container hardening.

### Version

No version bump in these commits. The next release will be tagged
`0.7.5` per the maintainer runbook, with the bump in its own commit
at release time.
