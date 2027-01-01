# Lyrik

<img src="img/lyrik-wirken.png" alt="Lyrik" width="360" align="right">

Lyrik audits a codebase against a scoring guide your team has written: a file
named with `--rubric`, else the `rubric.md` in the target's inputs directory
under the data directory, else the rubric built into the skill. The findings it keeps go to
`findings.json`, with a funnel that accounts for every finding the run staged.
What it sets aside goes to the per-run audit log, one row each: scanner
candidates the model declined, with the model's reason, or left unaddressed,
and staged findings the runner refused or corrected.

## Who it is for

Highly technical security teams doing red-team or pentest work to find code
flaws before a product ships, and internal teams running pre-release defensive
review. Teams that need the assessment to be defensible weeks after the run,
not just at the moment it produces a findings list.

Not for general code-review developers, compliance auditors, or buyers who
want a single PASS/FAIL number.

## Why it exists

Common LLM code audits work for a single file and become unreliable across a
repository. The same bugs come back run after run, severity scores drift,
there is no log of what the model considered, and when the model is unsure
the output does not say so.

Pre-ship defensive review needs more than a findings list. It needs a record
of what the audit decided, what it set aside, what was a duplicate, and where
the team and the model disagreed. Compliance scanners produce a
tier-collapsed verdict against a fixed framework. Lyrik produces an assessment
whose every step is recorded against a scoring guide the team owns.

## What it is not

- Not a vulnerability scanner. Lyrik runs scanners; it is not one.
- Not a compliance tool. It scores against the team's own guide, not against
  an external framework, unless the guide chooses to anchor on one.
- Not a continuous monitor. It audits source on demand and does not watch
  running systems.
- Not a single-number tool. There is no PASS/FAIL and no aggregate severity
  score; the structure of the assessment is the output.
- Not a disclosure tool. It does not notify vendors, file CVEs or open
  tickets.

It will not claim a finding is exploitable without verifying it, will not
invent a severity tier the guide does not cover, will not average disagreeing
scorers into a consensus, and does not send findings to any delivery channel.

## What ships today

- **Scoring against the team's rubric**, in single-call and walk mode, with
  the inline rubric in `SKILL.md` as the fallback. See
  [Writing the scoring guide](#writing-the-scoring-guide).
- **Team-owned files locked.** A run's agents' `write_file` is confined to the
  run's own directory by the staged skill's `write_paths`. In a per-walk run a
  walk's and a replay's `exec` runs with the target mounted read-only and its
  file tools write only the walk's own staging directory
  ([the exec envelope](#the-exec-envelope)); the single call's `exec` and the
  fix step's run with the target mounted read-write, so the hash check below
  is the control on that path. The operator's rubric, context and run config
  sit in the target's inputs directory, outside the target, and the runner
  never writes them. It hashes all three at run start and end; if one changed, it records `lyrik.locked_file.changed` with
  the file and both sha256 values and the run fails.
- **Two-pass scoring.** In single-call mode the skill scores each finding in
  two independent passes (`skills/lyrik/SKILL.md`); when they disagree by more
  than one step on any axis the skill sets `scoring_disagreement: true` and
  picks the lower-implied tier. The runner reads neither field; the SARIF
  emitter counts the passes (`crates/cli/src/commands/lyrik_sarif.rs`). The
  staged walk wrapper carries no two-pass instruction, so a walk scores in two
  passes only when its own text says so. That is the mechanism behind "will
  not average": disagreement is recorded and resolved conservatively by the
  skill.
- **Grade caps at 0.5.** The skill sets `grade: 0.5` when both passes mark
  `real_bug: yes` and `reachable: yes`, and `0` otherwise. The ceiling is by
  design: Lyrik confirms real-and-reachable, and exploit verification is a
  separate workload against the same findings. The runner enforces the cap
  for every walk: a staged finding whose `grade` is above 0.5 is written at
  0.5, and the per-run log records `lyrik.finding.grade_corrected` with the
  stable ID, the walk, and the original and new value.
- **Brocard rejections.** Eight rules for dismissing a candidate (`RULE_COUNT`,
  `crates/cli/src/commands/lyrik_brocards.rs`), the first seven adapted from
  the list at <https://vulnbrocards.com/>, where rule N is VB00N. Rule 1 (no
  threat model) is structural and runs in the gate. Rules 2 to 7 are judgment:
  the walks apply them under their own wrapper section, writing a file to
  `staging/<walk>/rejections/` (`WALK_RULE_MAX` is 7; nothing in the gate
  itself reads a seed's `detection_source` for rule 7). Rule 8 (replay
  disagrees) is the runner's, applied by `replay`; a walk-side rejection naming
  it is refused.
  Every applied rule is recorded under `rejected_candidates`, with its rule
  number, a one-line reason, and the gate or walk that applied it. The per-run
  log records `lyrik.brocard.rejected`, `lyrik.brocard.refused` for a rejection
  file that does not parse, and `lyrik.brocard.demoted`. What happens to the
  finding depends on `mode`: pentest halves its grade once per distinct rule,
  and defender removes it from `findings.json`, unless the runner reproduced it
  by execution, two or more walks filed it at the same site, or it sits in C
  source the runner has not tried to reproduce: then it stays,
  with the rules' objections recorded on it ([details](lyrik-brocards.md)).
  The same rejections are written
  one per line to `rejections.jsonl` in the run directory, each with
  `label: "negative"`, for calibration. A defender-mode fix an arm rejected
  adds a line with `kind: "fix"`, the arm and the reason.
- **Per-finding `detection_source` provenance**, a closed enum enforced when
  present.
- **Opt-in Semgrep prescreen.** With `scanner.semgrep.enabled` set, the runner
  invokes a pinned Semgrep version before the LLM passes, materializes
  taint/dataflow candidates as seeds the model rules on, and records
  `lyrik.scanner.dispatched` with the binary version and ruleset sha; a run
  that sets `pqc.enabled` also passes the `pqc` class's ruleset and records
  its sha. A
  missing binary, another version, a `semgrep` that fails to start (as 1.95.0
  does under a Python it cannot import on), or output that does not parse
  degrades to LLM-only, and the run says so: a line in its output,
  `semgrep prescreen did not run: <why>; the run goes on without seeds`, and
  `scanner_unavailable` in `findings.json` with `tool`, `reason`
  (`binary_not_found`, `version_mismatch`, `invocation_failed` or
  `parse_failed`) and `why`, which carries the failure's last line with any
  path replaced by `<path>`. The scan runs in the target with Lyrik's own
  ignore list (`crates/cli/src/commands/lyrik_semgrepignore`), so where
  `wirken` is started does not change what it reads. `vendor/` is scanned.
  The list, at any depth below the target: `node_modules/`, `build/`,
  `dist/`, `.env/`, `.venv/`, `.tox/`, `*.min.js`, `.npm/`, `.yarn/`,
  `test/`, `tests/`, `testsuite/`, `*_test.go`, `.semgrep`,
  `.semgrep_logs/` and `.lyrik/`. A `.semgrepignore` in the target is not
  read. In a git repository, files git ignores are not scanned.
  `lyrik.rust.format-sql-taint` raises environment, argument and header input
  in a SQL string built with `format!`, `format_args!`, `write!` or
  `writeln!`, as a positional, inline `{name}` or named argument, and input
  run as the query through `sqlx::query` or `execute`. Lowercase and
  mixed-case SQL needs both words of the statement (`select` with `from`,
  `update` with `set`, `delete from`, `insert into`); an uppercase verb is
  enough alone. Semgrep 1.95.0 keeps macro arguments as text, so the rule
  misses a macro inside another macro's arguments (`vec![format!(..)]`), an
  argument that is itself a call (`escape(&n)`, `std::env::var(..)`), a
  `{:n$}` width, and a name bound by a `match` arm or a tuple pattern. It
  matches such names by text: one bound again to a literal is left out, one
  bound again to another clean value is still raised.
- **Tool-call preflight.** Before any target-touching work the runner probes
  the configured model through the same dispatch path, with one tool defined
  and a prompt asking the model to call it. Pass emits
  `lyrik.model.tool_calls_supported`; fail aborts before scanner dispatch with
  the case named. The probe is on the run's signed chain like every other
  model call.
- **Operator sign-off.** A run starts only on a yes at the terminal, recorded
  on the signed chain, unless the operator passes `--bench`. Nothing in the
  assessed repository skips it. See [Setup](#setup).
- **Bundled skill staged per run**, signed under a root the run's process
  holds in memory, so the loader accepts it in that process only, which is why `/lyrik` resolves to the
  staged copy regardless of operator state under `<data_dir>/skills/`.
- **Citation-resolution gate.** For every emitted finding the runner confirms
  the cited file exists and the cited line resolves, then runs class-specific
  sub-gates on the cited line plus a window, routing to a named deferred tag
  when no honest check is available.
- **Per-skill restricted tool lists.** The skill's `permissions` block is
  enforced at runtime by the gateway. Lyrik ships its own; operators can
  review or tighten it before install. A run's agents attach only the run's
  own skills, the staged Lyrik copy and the staged walks, and nothing from the
  shared skills directory, so a shared skill's grants never widen a run:
  reads anywhere in the target, writes only under
  `.lyrik/state/runs/<run-id>/`.
- **Audit logs.** A per-run NDJSON `<run>/audit.log` for every dispatch
  decision, plus the signed hash-chained gateway chain for cross-session
  integrity. See [audit-cli.md](audit-cli.md).
- **Provenance, funnel and inference** on every `findings.json` a run writes
  after its walks complete. The no-findings marker path carries neither
  `funnel` nor `inference`, the rate-limit and context-overflow paths carry
  `inference` only, and `--use-fixture` carries none. See
  [Reports and audit](#reports-and-audit).
- **The `pqc` class**, with `pqc.enabled` in the run config: classical
  public-key cryptography that Shor's algorithm breaks, ranked by the NSA
  advisory PP-26-4956 inventory list inside each use, seeded by its own
  Semgrep rules, and migrated in defender mode with checks that old data
  still reads and unknown algorithm identifiers fail closed. See
  [The `pqc` class](#the-pqc-class).
- **JSON findings schema** with a reference validator and a SARIF emitter.

## Setup

1. Install Wirken and configure the provider that `phases.framing` names.
   See [getting-started.md](getting-started.md).
2. Write the run config, `config.json`, in the target's inputs directory:
   `<data_dir>/lyrik/targets/<key>/`, where `<key>` is the first 32 hex
   characters of the SHA-256 of the target's canonical path. A run with no
   config there stops and prints the path. A `.lyrik/config.json` in the
   assessed tree is not read.
3. Put the team's rubric at `rubric.md`, and project context at `context.md`
   if you have one, in the same inputs directory, or pass files outside the
   repo with
   `--rubric` and `--context`. See
   [Writing the scoring guide](#writing-the-scoring-guide).
4. Run `wirken lyrik run --target <repo> --run <run-id>` from a terminal. The
   run id names a directory under `.lyrik/state/runs/`, so an empty id, an
   empty, `.` or `..` component, an absolute path, `"`, `\` and control
   characters are refused, and on Windows `:` too; anything else, a timestamp
   or a name with spaces, is kept as given. An id whose `staging/` holds files of
   an earlier run is refused; use another. Before any model call the run shows
   what it is about to do: the target's HEAD and whether tracked files changed,
   the rubric and context with their source and sha256, the provider and model, the walks and
   the commands each may run through `exec`, and for a per-walk run
   [the envelope](#the-exec-envelope) they run in. It then asks
   `Sign off this run? [y/N]`. A yes is recorded on the signed chain as a
   one-shot `permission_approved` row whose action key carries the sha256 of
   the summary shown; anything else, or end of input, is recorded as a
   `permission_denied` row and the run stops. Without a terminal the run is
   refused.
5. The run writes `findings.json` and `audit.log` under
   `<repo>/.lyrik/state/runs/<run-id>/` and prints the funnel and inference.
6. The bundled skill does not run Phase 0. When the single-call skill stages
   context or rubric sections under `staging/context/` and `staging/rubric/`,
   the runner joins them into `.lyrik/state/runs/<run-id>/proposed/context.md`
   and `proposed/rubric.md` and prints their paths; it never writes over the
   operator's files. Sections a walk writes under `staging/<walk>/context/` and
   `staging/<walk>/rubric/` are not aggregated (`aggregate_phase0_section`
   calls in `crates/cli/src/commands/lyrik.rs`).
   Promoting a proposal is the operator's step: copy it into the inputs
   directory.

## What lives where

Operator-level state stays where it already lives in Wirken; the Lyrik config
does not duplicate or override it. The operator's inputs for a target, the run
config and anything supplied to the fix step, live under the data directory,
where no run can write and nothing in the assessed tree is taken for them. The
target's `.lyrik/` holds what a run writes: run state under `.lyrik/state/`.
Nothing read from it decides a verdict or a command, and a rubric, context or
config found there is not read.

| Lives at | What |
|---|---|
| Wirken vault | provider API keys, and a plan sign-in when the pin names one |
| `<data_dir>/sandbox.json` | sandbox mode |
| `<data_dir>/lyrik.json` | the operator's `walks_dir`, `walk_tool_rounds`, `fix_tool_rounds`, `fix_variant_cap`, `build_space_floor_gb`, `walk_continuations`, `transport_retries`, `run_ceiling_usd`, `run_ceiling_model_seconds`, `run_ceiling_model_calls` and `plan_child_binary` |
| `<data_dir>/lyrik/walks/` | installed walk skills, by default |
| `<data_dir>/lyrik/runs/<sha256(session_id)>.json` | per-run verification metadata (target workspace, staged skill paths, `staging_root_pub`, and session `lanes`) written by `wirken lyrik run` for offline `wirken sessions verify` |
| `<data_dir>/lyrik/targets/<key>/config.json` | the run config: scope, the run's model pin (`phases`), walks, scanner, bench mode, brocard mode, `fix` |
| `<data_dir>/lyrik/targets/<key>/fix-patches/<slug>.patch` | optional: a patch for the defender fix step to check in place of writing one |
| `<data_dir>/lyrik/targets/<key>/fix-reproductions/<slug>.sh` or `.py` | optional: a reproduction for the defender fix step |
| `<data_dir>/lyrik/targets/<key>/rubric.md` | the team's severity rubric |
| `<data_dir>/lyrik/targets/<key>/context.md` | the team's project context |
| `<repo>/THREAT_MODEL.md`, else `<repo>/docs/threat-model.md` | the target's own threat model, loaded when committed and unmodified. The first of the two that exists is the one checked; when it is uncommitted or modified it is skipped with its reason and the other path is not tried (`load_target_threat_model`, `crates/cli/src/commands/lyrik.rs`); see [lyrik-brocards.md](lyrik-brocards.md#the-targets-threat-model) |
| `<data_dir>/lyrik/targets/<key>/ledger/` | what earlier runs established about the target, one JSON record per claim; written by the runner alone, after a run |
| `<repo>/.lyrik/state/runs/<run-id>/ledger/` | the copy of the ledger staged for a run's walks to read; nothing reads it back |
| `<repo>/.lyrik/state/runs/<run-id>/` | `findings.json`, `rejections.jsonl`, `audit.log`, `proposed/`, staging; the only place a run's agents may `write_file` |

The run config names the provider, not its key. Keyed providers resolve
`<provider>-api-key` through the vault and fail closed when it is absent.
Keyless OpenAI-compatible endpoints (`ollama`, `custom`, `privatemode`, and
`openai` pointed at `localhost`, `127.0.0.1`, or `[::1]`) follow
`LlmConfig::needs_api_key()` and run without a vault entry (reading one if
`vault.db` already holds it). Lyrik never sees a credential.

## The run config (`config.json`)

A sample is at [`lyrik.example.json`](lyrik.example.json).

**`scope`**: `include` and `exclude` glob lists. The single-call skill text
tells the model to honour them, to treat the whole workspace as in scope when
they are absent, and to skip `.git/` and `.lyrik/` regardless
(`skills/lyrik/SKILL.md`). The runner reads one thing from them: the files
`include` names, for scoped-file coverage, below.

**Scoped-file coverage.** An `include` entry with no glob character (`*`, `?`,
`[`, `{`) that names a regular text file of the target, not under `.git/` or
`.lyrik/`, scopes the run to that file. In a per-walk run the runner records,
for each walk, which lines of the scoped files its `read_file` calls showed:
it reads the walk's calls and their results off the run's chain after every
turn, and takes the lines from each result's page header, or the whole file
for a result that came back whole. When a walk's turn ends with scoped lines
unread, and its turns have used fewer than `walk_tool_rounds` between them, the
runner sends it a turn that lists the unread ranges, held to the rounds left.
It stops when nothing is unread, the rounds are spent, or a coverage turn read
none of the lines it was sent. The staged walk is told the run is scoped and
that this happens; the installed walk text is not changed. Each walk's
`walk_summary` entry counts its `coverage_continuations`, and `findings.json`
carries `scope_coverage` ([below](#carried-outside-the-schema)); each file's
line is also printed and written to the per-run log as `lyrik.scope.coverage`
(`crates/cli/src/commands/lyrik_coverage.rs`, `lyrik_scope_coverage.rs`).

**Lifetime review.** In a per-walk run whose scoped files include C source
(`.c`, `.h`, or a template the build fills in, `.c.in`, `.h.in`), PHP or JavaScript,
the runner finds, lexically and with no model involved, the sites to review. In C it starts
with those where an object's lifetime is at stake, of four kinds:

- a call through a function pointer (a callback or hook), which can re-enter
  the caller while it still holds pointers;
- a free or release;
- an insert into a cache, hash, table, list or other structure that outlives
  the call;
- a store of a pointer, or of a shallow copy of a container that holds
  pointers, into a field, an element or a pointee, from storage the holder does
  not own: another object, a pool passed in, the request, the stack.

A store is found by its effect, not by the function called. The left side is a
field, element or pointee, not a variable of the function's own frame. The value
is a pointer by the declarations (the file's own, its parameters and locals, and
the headers it includes with `#include "..."`, found in the target) or by its
shape (an address, or a pool allocator's result). A pool allocator is a call
given an argument those declarations make a pointer to a pool or arena type,
such as `apr_pool_t`, whatever the function's name (`apr_array_copy_hdr`,
`apr_table_copy`), or one named like `apr_palloc`. It comes from an object other
than the holder's root. A field the declarations make a scalar is not a site. A
store whose value is a call made from another object's field of the holder's own
declared type, a struct or container rather than a string, is a copy of that
container. Its expectation asks about the elements the copy shares, not about
where the container is allocated. A whole struct assigned into a field
(`a->f = *p`, `a->f = b->f`) is such a copy when the struct has a member that
points to data, its own or one of a struct it holds; the question there is what
those members point to. Its type is read from the file, the headers it includes
and, where the value is one of the function's own names, any header of the
target.

It also lists sites where the meaning of a value is at stake, from the code's
own shape, at lines no lifetime site holds:

- a call result tested for truth (`if (r)`, `if (!r)`) where the target treats
  the callee as returning a negative value on error: a function whose body
  returns a negative literal or constant, or whose result the target compares
  `< 0`, `<= 0` or `== -1` anywhere (CWE-253, CWE-394);
- a length or size cast to `int`, `short`, `char` or an 8- or 16-bit type, or
  an `int` set from `strlen` (CWE-197, CWE-681);
- a C-string function (`strlen`, `strcmp`, `strcpy`, `strchr` and the like)
  on a field the target declares with a length beside it, such as `username`
  and `username_len` (CWE-158, CWE-170, CWE-626);
- a `switch` that maps constants to constants, with a default or labels that
  share an arm, such as a library's status codes to the caller's own
  (CWE-697, CWE-1023).

Which callees return a negative value and which fields carry a length are read
from the target's C sources and headers, not from a list.

At lines none of those hold, it lists where a value is used in a way the target's
own code can show to be wrong:

- a field declared only as a pointer that a parser's result is stored in and that some code tests
  against NULL, passed on or read through in a function that does not test it
  (CWE-476, CWE-754);
- a function passed to a sort or a search, at the line that names it (CWE-697,
  CWE-758);
- a value a format or a joined string puts into HTML text, an HTML attribute, a
  URL, a header or a query, with no encoder for that place (CWE-79, CWE-89,
  CWE-93, CWE-113, CWE-116);
- a setting that takes part in making a connection, session or cached object and
  that no function deciding on reuse reads (CWE-287, CWE-295, CWE-488, CWE-1023).
  A setting is a member of a struct named for configuration that an option
  handler assigns, directly or through a table indexed by a constant. The site is
  its declaration, and each deciding function. A deciding function's site names
  the settings its file sets something up with, and the settings and state of the
  object that other code reads beside an input the function compares;
- a branch of a deciding function that accepts, or goes on, without a comparison
  its sibling branches make, and a comparison made only under a condition;
- a function that makes the key a connection, session or cached object is kept
  under.

In C, PHP and JavaScript, at lines none of those hold, it lists what a line leaves
out that the code beside it has:

- an operation used without the check that at least three in four of the
  functions using it make first; a route's handler that never reads one of the
  identifiers its path names; and, in C, a macro or short function that tests for
  some members of an enumeration (CWE-862, CWE-639, CWE-697, CWE-1023);
- a value written with no encoder into a page, markup, a header or a query, in PHP
  and JavaScript, one site per value and file, and in C a value written between a
  label and a newline by the call that writes those (CWE-79, CWE-89, CWE-93,
  CWE-116). A function that does little but call the language's own encoder is an
  encoder too;
- a lookup whose result the target's code mostly tests, whose empty value reaches
  a use that matters: in C and PHP a dereference with no test; in JavaScript, where
  reading a member of an empty value raises an error, a call that decides a
  permission or writes and is given the result untested; in each, a permission
  check that refuses only on a comparison with `undefined` or `null`; and in C a
  lookup at an index past the one its loop bounds (CWE-252, CWE-476, CWE-754,
  CWE-863).

Code under a directory named `test`, `tests` or `fuzz` is not read for these, nor,
for the last three, `vendor`, `node_modules`, `third_party`, `dist` and minified
files. A clearance of a setting's declaration starts its evidence in a function
that reads the setting. In PHP and JavaScript a chain follows a call by its name,
a method's too, and a site outside every function starts its evidence in the
script's own code. A site in a macro takes the macro's definition as its
function. No driver is asked for there.

The value and usage sites get the same three states as the others; a finding at
one is staged as `improper_error_handling`, `integer_truncation`,
`input_validation`, `null_dereference`, `undefined_behavior`, `injection`, `xss`,
`auth` or `logic_error`.

It groups the sites by enclosing function, or by the struct a declaration is in,
callbacks first, then inserts, container copies, stores, releases, the value sites
and the usage sites, and splits the groups into batches of 24,
at most 8 batches. The run gets one more walk, `lifetime-review`, whose text the
runner writes, in place of an installed walk. The text carries the first batch;
each further batch is sent in a later turn of the walk, with the walk's full
tool rounds. A site in a batch never sent (past the eighth, or after the walk
stopped) is not dropped silently: `findings.json` lists it under
`sites_unreviewed`, and the run's summary line names it by file and line.
For each group the text carries the function's code with line numbers, each site
and its kind, and the documented expectation for that kind: the CWE entries
(CWE-415, CWE-416, CWE-672, CWE-762, CWE-763, CWE-825), the CERT C rules (MEM30-C, MEM31-C,
DCL30-C), and for stores the allocator's own rule, such as the Apache Portable
Runtime's, that pool memory lives exactly as long as its pool.

The walk is asked, site by site, whether the code shows the expectation holding
and what guarantees it. It writes a step record per group and a verdict per site
(`staging/lifetime-review/sites/`), and stages a finding where nothing does and a
path breaks it.

A verdict that clears a site by a guard (a flag, state, counter or lock the code
tests) cites three chains of lines: where the guard is set, from the site's
function before the site; the path from the site to the release or use the guard
prevents; and the `if` on that path that tests it, through to the line that
reads the guard. The guard is named by its variable or by a field or pointer
expression, which names the field it ends in (`m->busy` and `m->state.busy`
both name `busy`); a name that is neither, such as a call, leaves the site open.
Each list is one chain or a list of chains; one `set` chain
must hold, and every path given must be stopped by a `checked` chain on it. Each
line after the first in a chain is in a function the line before calls, or later
in the same function; after a call through a function
pointer, the walk names where the called code re-enters. The runner checks each
quote against its line and each chain against the code: the guard must be
assigned, the `if` must sit on the path before it goes on, and its branch must
leave the path or hold the rest of it.

Every other clearance is checked as well. A verdict that a site holds, by
anything but a guard, carries `evidence`: chains of citations, each starting at
a line of the site's function and going on, through the functions it calls, to
the code that makes the site hold (the matching release, the transfer of
ownership, the reference-count step, the allocation whose lifetime covers the
holder). The runner checks each quote against its line and each chain against
the code, and at least one cited line must name something the site's own line
names. Two sites may give the same reason only if each cites its own evidence.

A chain's links follow the target's own macros. The runner reads every
function-like `#define` in the target's C sources, headers and header templates
(`.h.in`), and a call to one counts as a call to what its body calls, through
further macros. A link from a line that calls a macro may go to a function its
body reaches or to a line of its definition. A macro that builds names by token
pasting generates functions only the compiler's preprocessor shows: when the
target has such macros and exec runs under `gvisor` or `kata`, the runner runs
`cc -E` in the exec sandbox on each scoped C file that holds a site, with the
target's own include paths and the workspace read-only, and asks `cc -M` where
each header came from. Where the target's build configuration lets the
preprocessor run, the functions it shows a macro generating are followed too.
It does not where the preprocessor fails, or where a header the target owns (one
it holds, or holds the `.h.in` template of, or one under a directory its
`include/` owns) came from the system include path instead: the target's own is
generated by its build and missing, and the image's copy is another version's.
The names those macros build then stay `cannot_follow_call`. `lifetime_review.preprocessor`
records, per file, whether it ran and why not. A call to a name the target
neither defines nor builds, such as a library function, is an ordinary external
call: a link through it that does not hold fails the check.

Every site the walk was sent ends in one of three states. It is **cleared** when
its evidence or guard checks. It is a **finding** when the walk's own verdict
says it does not hold; the walk stages that finding. A finding of the
site's own kind that the review staged on its line also makes the site a
finding, in place of a clearance, and the site's `detail` says so: a lifetime
class (a use after free, a double free, a dangling reference, a leak) at a
lifetime site, any other class at a value site, `memory_safety` at either. It is **unreviewed** when no
check settles it, with the reason: `no_verdict`, `not_sent` (its batch was never
sent), `cannot_follow_call` (a cited link that does not hold goes through a call
through a pointer, or through a name one of the target's macros builds by token
pasting that the preprocessor did not resolve), `too_many_reentry_paths`,
`check_failed` (the clearance did not check), `no_driver` (it did not, and
the review gave no driver to run for it) or `unreadable_verdict`. The runner
stages no finding of its own.

Before a site is settled, the walk is asked again. After its batches, the runner
checks every verdict and sends one more turn that shows each check that did not
pass (a quote not on its line, evidence outside the site's function, a listed
path no guard stops, an unreadable verdict), each site found not to hold with
no finding staged in its function, each site cleared with a finding of its
own kind staged on its line, and each memory-safety finding it staged
with no driver. Like every walk's, each finding of the review has a driver for
the [executed reproduction](#executed-reproductions-for-c-memory-safety-findings). The walk's second answer decides between
cleared and finding; one that still does not check leaves the site unreviewed. A
check the harness cannot run is not asked again. Sites still without a verdict
are then sent again, at most 8 sites a turn, a large group split, and again in
a further round (up to 4 rounds) while the round before answered at least one
of them. A site still open then goes out alone, one site a turn (up to 40),
with only its function and the question; there the walk may answer
`undecided` with what stops it, and the site is recorded unreviewed with the
reason `undecided` and that text. One with no answer at all is unreviewed
with the reason `no_verdict`. After three of these turns in a row that decide
no site, `undecided` counted as no decision, no more are sent. The run's summary line counts the unreviewed
sites by reason. `batches.follow_up_turns` counts these turns. A site whose clearance did not check is not left to the
review's word. In the turn that shows the failed checks the review is asked
for a driver for each such site, its `finding` the site's id
(`site::<file>:<line>`). Each site still `check_failed` after the review is
settled goes, with that driver, to the
[executed reproduction](#executed-reproductions-for-c-memory-safety-findings),
held to a use after free or a double free. A report that lands on the site's
path makes it a finding of the review, staged by the runner with the executed
evidence (`observed`); anything else leaves it unreviewed, its `detail`
recording what ran. A site the review still gave no driver after the second
ask is unreviewed with reason `no_driver`, and is not asked again. A site
unreviewed for any other reason is not sent. Unreviewed sites are listed in `findings.json`
under `unreviewed_sites`, never among the findings, and the run's summary line
counts them by reason.

At a call through a function pointer the runner lists the paths itself. It reads
every C file of the target into a call graph: each function and the calls its
lines make by name (not through a function pointer or a macro), a callee
resolved in the same file, then the same directory, then anywhere. The entry
points are the functions declared in a header under the target's `include/`, or
every function not declared `static` when there are none. From each entry point
it finds the shortest path to each function of the site's file that releases
something and handles a pointer of a type the site's function uses after the
call, and lists them under the site (at most 64; a site with more cannot be
cleared). The walk's own `path` is not read there. The site is cleared only by a
guard set before the call and stopped on every listed path by a `checked` chain
whose `if` sits on that path; any other verdict, or none, leaves it open. The
call graph is lexical: it can list paths that cannot carry the object the site
holds, and it misses calls made through a function pointer or a macro. The expectations are class knowledge;
they name no project and no line. The walk runs like any other: the same
wrapper, envelope, staging, citation gate, brocards and replay. It gets no
coverage turns, since it is handed its code. `findings.json` carries
`lifetime_review`, and the per-run log carries `lyrik.lifetime.sites`
(`crates/cli/src/commands/lyrik_lifetime.rs`, `lyrik_lifetime_review.rs`).

**`phases`**: provider and model pins keyed by phase name. The runner
resolves the run pin from `phases.framing`, else `phases.score`, else
`phases.recon`, and the preflight probe, the replay step and the fix step use
it. A per-walk run may give a walk its own model: an entry keyed by the walk's
name (for example `phases.sink-walk`) overrides the `model` (and `max_tokens`)
for that walk only. The provider, base URL and credential stay the run's, so a
per-walk entry that names a different `provider` or a different `auth` is
refused; a walk with no entry of its own uses the run pin. Each distinct model is tool-call-probed
before the run, and a walk's model is on its `lyrik.walk.started` row. When a
walk has its own model, the sign-off summary carries a `models` line with the
model of each selected walk. Other
keys, including `articulate`, `rubric` and `exploit`, are accepted and not
read; no exploit phase runs. A pin may
carry `max_tokens`, the output tokens allowed per model reply; absent,
Wirken's own default applies, 16,000 for the `anthropic` provider and 4096
for every other. A reply that writes a whole file in one
tool call, as the fix step's patch does, is cut off at the limit, so a run
whose fixes are more than a few lines sets it higher. The sign-off summary
names the limit when the pin sets one.

Confidentiality is the pin: there is no `confidential: true` flag, so pinning
the resolved phase to Privatemode or Tinfoil is the mechanism. A `score` pin
does not apply while a `framing` pin is present.

The bundled single-call skill assesses two framings, `auth` and `injection`,
and the [`pqc` class](#the-pqc-class) too when the run sets `pqc.enabled`.
A walk may report a finding of any class: `framing` is the finding's class, a
lower-case name such as `memory_safety`, `unbounded_alloc` or
`race_condition`. The SARIF emitter carries named rules for nine classes
(`auth`, `injection`, `crypto`, `deserialization`, `memory_safety`, `secrets`,
`supply_chain`, `race_condition`, `prompt_injection`) and adds a rule for any
other class a run's findings carry.

The runner keeps a finding of any class. Schema 1.1 named only `auth` and
`injection`, and until schema 1.2 a walk finding of any other class was
dropped at aggregation. Before dedup the runner turns a single class written
as a string into a list of one, and removes `framing` values that are not
class names (`[a-z][a-z0-9_]*`), recording each removal in the per-run log as
`lyrik.finding.framing_stripped` with the stable ID, the walk and the removed
values. When the stable ID was keyed on a removed value, it is rewritten to
the first framing that remains, and the row carries the written ID as
`stable_id_written`. A finding left with no class name, or with no `framing`,
is not written to `findings.json`; the per-run log records it whole as
`lyrik.finding.refused`. The staged wrapper tells every walk the fields a
finding carries (`framing`, `location`, `stable_id`, `id`, `title`, `summary`,
`tier`); the runner does not rewrite a `stable_id` that is off the grammar or
supply a missing `tier`, and `wirken lyrik validate` reports both.

**`walks` and `max_concurrent_walks`**: opt into per-walk dispatch: one agent
turn per named walk, run concurrently against the same target, producing a
single deduped `findings.json`.

```json
{ "walks": ["sink-walk", "chain-walk", "graph-walk"], "max_concurrent_walks": 4 }
```

The validator runs at config-parse time, before any LLM call, and hard-fails
when the array is empty (the way to skip Lyrik is not to run it), when a name
is outside the canonical set (`chain-walk`, `crypto-walk`,
`differential-walk`, `doc-walk`, `fuzz-walk`, `graph-walk`, `invariant-walk`,
`sink-walk`), or when the named walk is not installed as
`<walks_dir>/<walk-name>/SKILL.md`; the error names the walks directory it
looked in. `max_concurrent_walks` defaults to 4,
tuned to the conservative end of common provider rate limits; 0 is rejected
and a value above the walk count is a no-op.

**The walks directory** is where installed walk skills live. It is the
operator's setting, not the target's: `walks_dir` in `<data_dir>/lyrik.json`,
a relative path resolved against the data directory and a leading `~/` the
home directory, else `<data_dir>/lyrik/walks`.

```json
{ "walks_dir": "~/walks" }
```

A run config that sets `walks_dir` is refused before the run starts: where
walks come from is set once, in `lyrik.json`, for every target. The runner reads the
installed walk files and never writes them; each run stages its own copy
under the run directory.

Each walk runs as its own task gated by a semaphore. Run-level events
(sign-off, preflight probe, Semgrep seeds, and runner-direct sandbox calls)
land on the root session lane `lyrik-<run-id>` (a `/` in a nested run id
written as `-`). Each walk runs on its own conversation lane
`lyrik-<run-id>/walk/<walk-name>` (replays on `lyrik-<run-id>/replay/...`
and defender fix agents on `lyrik-<run-id>/fix/...`) so concurrent walks do
not interleave messages on one lane and `wirken sessions verify` can replay
every walk independently. Inference, cost, and audit aggregation read across
all lanes of the run, and `<data_dir>/lyrik/runs/<sha256(session_id)>.json`
records the target workspace, staged skill paths, staging root public key,
and lane list for offline verification. Per-walk staging lives under
`.lyrik/state/runs/<run-id>/staging/<walk-name>/`.

The staged copy of a walk opens with a short section ahead of the installed
walk text: everything the walk writes goes under its staging directory, and a
harness the walk text would put in the project's test tree goes under
`staging/<walk-name>/harness/` instead. Promoting a harness into the test tree
is an operator step after the run. The staged frontmatter's `write_paths`,
`<workspace>/.lyrik/state/runs/<run-id>`, confines writes to the run
directory; keeping to the walk's own staging directory within it is the
wrapper's instruction, not enforced (`run_write_scope`,
`crates/cli/src/commands/lyrik_walks.rs`). The installed walk files are not
modified. When the run has a team rubric or context, the
staged walk carries it after that section.

**Step records.** Each numbered step of a walk's text ends by writing
`staging/<walk-name>/steps/step-NN.json`, and the next step starts by reading
that file with `read_file`. The record holds `step`, `claim` (one falsifiable
sentence), `code_revision` (the revision the dispatch prompt names), `check`
(the command run, or the file and lines read), `evidence` (raw quoted lines or
command output, non-empty), `open_questions`, and `prior`, the file name of the
record the step read first; the first record has none. The runner checks each
file: it must parse, no field may be blank, `evidence` may not be empty,
`code_revision` must be the run's `target_sha` when the run has one, and
`prior` must name an existing earlier step record in the same walk (written
as the bare file name, e.g. `step-01.json`; a leading `steps/` prefix is
accepted and normalized, while a missing or later step is refused). A file that fails is recorded as
`lyrik.step.refused` in the audit log with the reason, and the walk's other
records stand. A walk that writes no step records is recorded as
`lyrik.step.missing`. Accepted records are carried in `findings.json` under
`step_records`. The runner summarizes each walk's step-record state
(`complete`, `incomplete`, `invalid`, or `missing`, with `accepted`, `refused`,
`checks_not_executed`, and `refused_files`), stamps `step_records` onto each
finding from that walk (with `by_walk` when dedup merges findings across
walks), includes it in each `walk_summary` entry and the printed run summary,
and writes a top-level `step_records_summary` block in `findings.json`. A
`check` that names a command is held to the run's chain: it
is a read when it opens with `read`, `read_file`, `list_files` or a file of
the target, and a command otherwise, and a command must be one an `exec` call
of the citing walk ran: a line the walk ran is split into its simple commands
on `;`, `&&`, `||`, `|` and newlines, and the cited command must equal one of
them word for word as a shell reads them, redirections aside, so quoting and
spacing do not matter and a command run as part of a longer line is found. The record carries
`check_status` `executed` or `not_executed`; a `not_executed` one is also a
`lyrik.step.check_not_executed` row and is counted in the walk's funnel. The staged wrapper tells the walk all of this; the walk text
itself is not edited.

**Target threat model.** When the scanned repository has `THREAT_MODEL.md`
at its root or, failing that file's existence, `docs/threat-model.md`, committed and unmodified, every staged
walk and the staged Lyrik copy carry its text after the project context, and
the brocard adjudication checks each finding's `threat_model` against it.
[lyrik-brocards.md](lyrik-brocards.md#the-targets-threat-model) has the
sections the file is expected to carry and which rule each check records.

**Fix step, defender mode only.** After aggregation, a run in `defender`
mode takes each confirmed finding, one kept by the gate and backed by a
reproduction the replay agreed with: a walk's, or the runner's own
[executed reproduction](#executed-reproductions-for-c-memory-safety-findings)
on the full build, whose harness the fix step rebuilds in each copy. A
reproduction confirms the finding at its file and line, whatever class each
id gives (a walk may file `authorization::a.php:90` where the kept finding
is `auth::a.php:90`); the class decides only between two findings at one
site, and a reproduction it cannot decide between attaches to none. Each
finding the fix step goes on with records the reproduction that confirmed it
under `confirmed_by` (its id, its command, and `walk` or `runner`). The
reproduction must also be executed evidence: before any fix agent runs, the
runner runs it in the baseline copy and, where it reached its attack there,
in a copy with the target's files poisoned (the check the variant arm uses).
One that runs the same there never ran the target's code: it is a static
check, and it neither confirms the finding nor serves as the reproduction
arm's proof. The runner then tries its own executed reproduction of the
finding, then the finding's other agreed reproductions, and goes on with the
first the poisoned copy shows runs the target's code, keeping the one it
replaced as a variant. One the check cannot decide, because it did not reach
its attack in the baseline copy, is no more evidence than a static check.
With none, the finding stays unconfirmed and does not go to the fix step.
`findings.json` carries each check under `reproduction_checks` (the
command, its source, `walk` or `runner`, its `execution`, and whether it was
used) and each such finding under `unconfirmed_findings` with the reason. A
reproduction the operator supplied is not checked. The fix step
produces a candidate fix with a set of arms that check it. [Defender fix step](#defender-fix-step) has the arms,
the record and what a state means.

**Reproductions and replay.** A command a walk runs to show a finding leaves
a record under `staging/<walk-name>/reproductions/`. After the walks return,
the run starts one fresh agent per record, whose prompt holds only the record
(it is told to read nothing else; the run's `read_paths` still cover the
target), runs
the same command, and writes its own observation under
`staging/<walk-name>/replays/`. The two are carried side by side in
`findings.json` under `reproductions`; a replay that disagrees is brocard
rule 8 against the finding. [lyrik-brocards.md](lyrik-brocards.md#reproductions-and-replay)
has the fields and the rule.

`exec` stays gated. The staged section lists the commands a walk is expected
to ask for, and the run prints the same list before it starts. The list is
read off the target, not fixed: `sink-walk` is offered `git log` and
`git blame` when the target is a git checkout; `crypto-walk` is offered
`cargo audit` when the target has a `Cargo.toml`; `fuzz-walk` and
`invariant-walk` are offered the target's test command, which is
`fix.test_command` from the run config when set and otherwise the usual
one for the language at the target's root (`cargo test`, `npm test`,
`go test ./...`, `python3 -m pytest`), or none. A shell project is not offered
`cargo test`. Every walk is also told it may ask to run a script it wrote
under its own `staging/<walk>/harness/` directory, with `sh` or the target's
interpreter, under the marker contract, that this is how a finding gets a
reproduction, and that the replay runs the same command. The list is what is
expected, not a limit. The section
also tells the walk how many tool rounds its turn has: 20, or
`walk_tool_rounds` in the data directory's `lyrik.json` when the operator set
one (`{ "walk_tool_rounds": 60 }`; zero is read as the default, and a
run config does not set it). The number is on
`lyrik.dispatch.started`. A walk whose turn ends
with a reply is recorded on `lyrik.walk.completed` with status `turn_ended`,
which says the turn ended and nothing about what the walk staged;
`findings_staged` on the same row says that. A walk that uses its rounds
up ends there: the per-run log records `lyrik.walk.completed` with status
`incomplete` and the limit it reached, what it had staged is still aggregated,
and the walk's `walk_summary` entry in `findings.json` carries
`incomplete_at_tool_rounds`.

### The exec envelope

In a per-walk run every `exec` of a walk or a replay runs inside one envelope,
and the run's sign-off approves all of them: no command is asked again.

- The target is mounted read-only.
- The walk's own `staging/<walk>/` is the one directory mounted read-write. A
  replay writes `staging/<walk>/replays/` of the walk whose record it replays,
  and finds a fresh copy of that walk's `harness/` directory, made at
  `replays/harness-NNN/` for `repro-NNN.json`, at the walk's own `harness/`
  path, read-write. A harness that builds or writes beside itself does so in
  the copy, and the staged original stays as the walk left it.
- Another walk's staging directory is behind an empty read-only mount: a
  command cannot read or write it.
- In a run that sets `pqc.enabled`, every key, certificate, keystore and
  secret file in the target reads empty, and no `.git` is visible
  ([the `pqc` class](#the-pqc-class)).
- There is no network.

The walk's file tools are held to the same: `write_file` is refused outside
the walk's own staging directory, and `read_file` and `list_files` are refused
in another walk's staging directory except for the record files
`staging/index.json` lists (its `findings/*.json` and `rejections/*.json`).
Each refusal is a `skill_permission_denied` row.

`read_file` takes `offset`, the line to start at counting from 1, and
`limit`, the most lines to return. A file over 45,000 bytes comes back one
page at a time, each under that size and opening with a line naming the
lines shown, the file's line count and size, and the offset of the next
page, so a walk reads a file of any size without `exec`. The size keeps a
page below what a child process on a plan sign-in keeps out of its context:
it was seen holding back results of 51,341 bytes and up behind a preview,
with the full text saved where the run cannot read it. A line longer than a
page shows as much of it as fits, cut between characters, and the next
page starts at the line after it.

The sign-off summary states the envelope on its `envelope` line, with the
runtime its commands run under named the way an approval card names it
(`runtime: gVisor (runsc)`, `runtime: Kata Containers (kata), a virtual
machine`), asked of the container runtime when the summary is built; a runtime
that is not registered is named with why (`gVisor (runsc), not available here:
runsc is not registered with the container runtime`). The summary's sha256 is
on the sign-off's `permission_approved` row. Each command
still gets its own `permission_approved` row, with `approved_by`
`lyrik-signoff` and `approved_via` `{"kind":"grant","grant":"lyrik:signoff:<sha256>"}`,
the action key of the sign-off's own row, then its `assistant_tool_calls` and
`tool_result` rows. A
scope that cannot be mounted (a staging directory that is missing or is a
link) refuses the `exec`. A call that needs approval and is not an `exec` is
asked at the terminal. The single call (no `walks`) and the fix step have no
envelope and ask for each command as before. A `--bench` run has the same
mounts and file scope and no sign-off: at a terminal it asks before each
command.

Without a terminal there was no sign-off, and every `exec` is refused: the run
says so once, before it dispatches, and each
refusal's `permission_denied` row carries `denial_reason` `no terminal for
approval`. A refused command is a skipped step, not a failed
walk. A command runs in the `exec` sandbox, so the sandbox image
needs the binaries those commands name; the default image has neither `git`
nor `cargo`. Before
the walks are staged the run asks the sandbox, with the target mounted
read-only, which tools are missing and whether its shell expands braces, and
records the answer as `lyrik.sandbox.probed`. It asks about the binaries the
walks' commands need, about `rg`, `grep`, `find`, `jq` and `sha256sum` on
every run, and about `git`, `sed`, `awk`, `curl`, `cargo`, `semgrep`,
`python3`, `npm`, `go`, `make` and `node` when a selected walk's own text
names them. It names what is missing, and the staged walk text carries the
answer: a walk is not offered an interpreter the image lacks, is told each
tool that is not there with what to use in its place (`grep -rn` for `rg`,
`read_file` for `grep` and `jq`, `list_files` for `find`), and is told when
the shell does not expand braces, without being shown the form.

Every runner-direct sandbox execution in a Lyrik run — the pre-run sandbox
probe (`sandbox_probe`), C memory-safety executed reproductions (`lyrik_cexec`
and `cexec_cleanup`), the reproduction and origin tracer (`trace`,
`trace_origin`), and the lifetime preprocessor (`lifetime_preprocess`) — is
recorded on the run's root session log as a paired `assistant_tool_calls`
(call id `runner-<step>-<uuid>`, tool `exec`) and `tool_result` (carrying
`sandbox` metadata) row, so every sandbox command executed during a run is
on the signed hash chain alongside agent tool calls.

A run's `exec` runs only under sandbox `mode: gvisor` or `mode: kata`. Its
commands are built from the target: harnesses, proofs of concept and test
suites, some of which crash on purpose. Under gVisor (runsc) or Kata the
container has a kernel of its own between those commands and the host's.
Under `exec-only`, Docker's default runtime (runc), a container shares the
host's kernel, so a crashing proof of concept crashes on the host and the
host's crash reporting sees it; `landlock` runs the command on the host's
kernel and `off` on the host itself. Under any of those three `exec` is not
available in a run: the run's skills do not grant it, so a call is refused by
the tool gate and recorded on the chain, and the step is skipped, as a denied
command is. Replays and the fix step's arms do not run. The sign-off
summary's `exec` line, each staged walk and the run's output say so and why
(`exec_refusal`, `crates/cli/src/commands/lyrik_walks.rs`;
`lyrik_exec_sandbox_only.rs`).

Dedup on the merged output: findings sharing `(location.file,
location.line_start)` and naming the same kind of defect collapse to one. The
kind is the first name in `framing`, with the names walks use for one defect
read as one (`null_dereference` and `null_pointer_dereference`, `authorization`
and `idor`; `crates/cli/src/commands/lyrik_classes.rs`). A name the runner does
not know is a kind of its own, and two kinds at one line stay two findings.
`framing` becomes the sorted unique
union; `tier` rises to the highest; `dedup_disagreement: true` when input
tiers differ; `dedup_sources` lists every contributing walk in first-seen
order, and `merged_from` each member's walk, the `stable_id` it gave the
finding, its `location`, `title`, `summary` and `tier`, and the `evidence` its
own reproductions earned. The first finding's `summary`, `id` and `stable_id` survive as
canonical. Its `evidence` is the strongest any member's reproductions earned,
looked up under each member's own id, and `evidence_source` names the walk, the
id and the reproduction that earned it, with the runner's trace (`execution`). Findings without a file and line pass through unchanged, so a
malformed input does not collapse against everything else under a default key.

Exit `0` when at least one walk completed, was stopped at the tool round
limit or was ended at one of the run's ceilings; non-zero when every selected
walk failed transiently. A refused call does not fail a walk or the run: the
refusal is on the chain, the model is told the step was not executed, and the
walk carries on. Each walk's `lyrik.walk.completed` row lists what it skipped
under `skipped`, as `tool (approval key)`, for example `exec (shell:git)`.
Either way a `findings.json` is produced. Two more conditions exit non-zero
after writing it: a funnel that does not reconcile, and a team-owned file that
changed during the run.

**`mode`**: `"pentest"` or `"defender"`, defaults to `"pentest"`. Any other
value fails the run before any walk runs. Pentest keeps a brocard-rejected finding
and halves its grade once per distinct rule that applied. Defender removes the
finding from `findings.json`; its rejection record stays. The funnel counts
removed candidates as `brocard_removed`. A finding the runner reproduced by
execution, one two or more walks filed at the same site, or one in C source the
runner has not tried to reproduce (a failed attempt lets the removal stand), is
not removed: it
is kept with the objections as `brocard_objections`, the second marked
`contested`, and counted as `brocard_overruled`. A Semgrep seed whose only candidate was
removed counts as `brocard_rejected` in the scanner funnel, not `accepted`.

**`fix`**: optional, read in defender mode. `test_command` is the project's
test suite and `coverage_command` a command whose output lists each source
file with a coverage percentage, both as run from the project root. The fix
step runs them in copies of the scanned revision for the functionality arm.
When absent, the `fix-recheck` agent picks the project's own. `run: false` turns the fix
step off: the run detects, confirms and writes `findings.json` as defender
mode does, says the fix step is off, and writes no fix records. Absent or
`true`, the fix step runs.

**`--bench`**: a flag on `wirken lyrik run`, for benchmark and
batch-evaluation targets. With it the run does not ask for a sign-off and
writes a `lyrik.phase_0.signoff` row before dispatch and a
`lyrik.high_severity_review.signoff` row after the walks and the locked-file
check succeed, both with `decision: "auto_bench"`, so bench runs are
distinguishable after the
fact. A `bench_mode` key in the run config is not read: only the flag skips
the sign-off, and the run says so when it finds the key set.
Without the flag, the run asks at the terminal (see [Setup](#setup)); without
a terminal it writes a `lyrik.phase_0.signoff` row with `decision:
"pending_adapter_route"` and exits non-zero before dispatch. `scoring_disagreement` has no bench handling and no routing; a
disagreement is recorded on the finding as `scoring_disagreement: true`.

## Staged results and truncation

**Records are written whole or not at all.** The runner writes
`findings.json`, each fix directory's `observed.json` and the list of executed
reproductions into a temporary file beside the record and renames it over the
record. A write the disk cannot take (no space left) fails with that reason in
the run's output and leaves the record as it was: never a truncated file that
parses as a result.

**A walk's results are its staged records, not its last reply.** Each walk
writes every finding to its own `staging/<walk>/findings/finding-NNN.json` when
the finding is established, and ends with a summary of a few lines. The runner
builds `findings.json` from the staged files. The staged copy of each walk
carries these instructions; the installed walk text is not changed.

**A reply cut off at the output limit does not end a walk.** When a walk's
reply ends with stop reason `max_tokens`, the runner keeps what is staged,
records the walk as truncated with the number of findings kept, and sends a
continuation turn in the same conversation that names the kept records. The
operator caps continuations with `walk_continuations` in the data directory's
`lyrik.json`; the default is 2 and 0 sends none. The run config does not set
it.

```json
{ "walk_continuations": 3 }
```

A walk that stops for another reason is not continued; what it staged before
stopping is still aggregated.

**A walk reads another walk's output through an index.** The runner writes
`staging/index.json` before the walks start and again after every turn: one
entry per staged finding or rejection with its `walk`, `kind`, `id`, `title`,
`file`, `line`, `tier` and `path`. A walk is told to read the index first and
then only the records it needs.

A walk whose provider request fails in transport (no response arrived) has the
request sent again, `transport_retries` times in the data directory's
`lyrik.json`; the default is 2 and 0 sends once. A walk stopped at the tool
round limit is recorded as `incomplete` with the limit it reached, not as a
failure; what it staged is aggregated.

## The ledger

### What it is for

A run costs model time, and most of that goes on showing that a finding is
real: writing a harness, running it, replaying it, checking a patch. Once a
run has shown something by running it, the next run on the same code should
not pay for it again. The ledger is the list of what earlier runs established
about the target, one small JSON file per claim, kept in the target's inputs
directory under the data directory, `<data_dir>/lyrik/targets/<key>/ledger/`.
Only the runner writes it, after a run's findings are final; no run and
nothing in the assessed tree can. At the start of a run the runner stages a
copy into the run's own directory, `.lyrik/state/runs/<run-id>/ledger/`, for
the walks to read. Every decision on the ledger, the refusal to register a
settled place again and the answer to a walk's claim among them, reads the
records loaded from the inputs directory, never the staged copy. A
`.lyrik/ledger/` the assessed tree holds is not read, and the run says so.

It records three strengths of knowledge and treats them differently:

- **Observed**: code the claim is about ran, and the run is on record. For a
  finding or a replay rejection that means the runner's own trace of the
  reproduction shows a line of the cited function executing
  ([execution evidence](lyrik-brocards.md#execution-evidence)); for a fix arm,
  that the patch's check ran. While the file the claim is about has not
  changed, an observed claim is settled. A walk that sets out to check it
  again is told no, and pointed at the record.
- **Static confirmed**: a check of the claim ran and agreed, and nothing shows
  the code ran: a harness that read or parsed the source and printed the
  marker, a harness the tracer cannot follow. It settles nothing and is not
  carried.
- **Reasoned**: read from the source, nothing run. This is a lead. A walk is
  shown it and may check it properly.

When a file changes, every claim made about its old content is marked stale.
A stale claim settles nothing: the work is done again against the new content.

### How to read a record

This is the record run `ledger-a` wrote on the toy `slotcopy` target (a small
test target kept outside this repository):

```json
{
  "id": "8d119573a9960912",
  "kind": "finding",
  "key": "missing_bounds_check::len.sh:3",
  "claim": "decode_len returns the header-declared length unbounded; a.sh and b.sh copy it into an 8-byte slot",
  "file": "len.sh",
  "line": 3,
  "commit": "ceb4ad85a0b581ffe27ea2353ec01cf406a1cf58",
  "file_sha256": "b498b782f41a27e47d0fa666d6959789fa28cec924a4950d28765314987fcdeb",
  "evidence": "observed",
  "run": "ledger-a"
}
```

| Field | Meaning |
|---|---|
| `id` | stable for a `(kind, key)` pair; also the file name, `<id>.json` |
| `kind` | `finding` (the defect is there), `rejection` (a proposed defect was set aside) or `arm_result` (a check of a patch gave a result) |
| `key` | `<class>::<file>:<line>`; for an arm result, the finding's key and `#<arm>` |
| `claim` | the claim in words |
| `file`, `line` | where, relative to the target's root |
| `commit` | the revision it was established at, when the target is a git checkout |
| `file_sha256` | SHA-256 of the file's content when it was established |
| `evidence` | `observed`, `static_confirmed` or `reasoned` |
| `run` | the run that produced it; its `findings.json` and audit log hold the detail |
| `tier` | on a finding, the severity tier the run gave it |
| `stale` | present and true when the file's content has changed since |

A record names no model, provider, walk or harness. It is a statement about
the target.

After a run the runner writes one record per kept finding (`observed` when a
reproduction was agreed and its trace shows cited code ran, `static_confirmed`
when one was agreed without that, else `reasoned`), one per rejection (a replay
rejection, rule 8, is `observed` when its trace shows cited code ran and
`static_confirmed` otherwise; any other is `reasoned`), and one per fix
arm that passed or failed on an executed run. A finding or rejection record
written as `observed` carries `traced`; one stored without it, by a build that
took no traces, is rewritten as `static_confirmed` when the ledger is read. A
reasoned record never replaces
an observed one whose file is unchanged. The example that follows is of a shell
target, recorded before traces were taken: its finding record would now be
`static_confirmed`, and would not be settled or carried. After run `ledger-c`
the same target
held the finding and three arm results:

```
arm_result missing_bounds_check::len.sh:3#functionality  observed  a patch for this finding passed the functionality check
arm_result missing_bounds_check::len.sh:3#variant        observed  a patch for this finding failed the variant check
finding    missing_bounds_check::len.sh:3                observed  decode_len passes the header-declared length through unbounded
arm_result missing_bounds_check::len.sh:3#reproduction   observed  a patch for this finding passed the reproduction check
```

### What a walk is handed

Before a run's walks start, the runner reads the ledger and writes each walk
`staging/<walk>/ledger.json`:

- `area`: the full records, not stale, for the files of the run's area. The
  area is `scope` in the run config: a file an `include` pattern matches
  and no `exclude` pattern does; every file when there is no `include`.
- `index`: one line for every other record, stale ones included, with `id`,
  `key`, `evidence` and `stale`. A walk reads one of these whole at
  `.lyrik/state/runs/<run-id>/ledger/<id>.json`, the staged copy.

In run `ledger-c`, after the decoder file had changed, the hand-off was:

```json
{
  "area": [],
  "index": [
    { "evidence": "observed", "id": "8d119573a9960912", "key": "missing_bounds_check::len.sh:3", "stale": true }
  ],
  "read_a_record_at": ".lyrik/state/runs/ledger-c/ledger/<id>.json"
}
```

### A claim is registered before the work

Before a walk writes a harness, runs a check or stages a finding for a defect,
it writes `staging/<walk>/claims/claim-NNN.json` with the class, file and line
the finding would carry:

```json
{ "class": "missing_bounds_check", "file": "len.sh", "line": 3 }
```

The runner answers while the walks run, beside the claim, as
`claim-NNN.decision.json`. `registered` means go on, and the answer carries the
ledger records for that file. `refused` means an observed record already
settles it. This is the answer run `ledger-b` gave on the commit `ledger-a`
had scanned:

```json
{
  "decision": "refused",
  "established_by_run": "ledger-a",
  "key": "missing_bounds_check::len.sh:3",
  "reason": "an earlier run observed this claim against the file as it is now; do not check it again and do not stage a finding for it",
  "record": "8d119573a9960912",
  "record_path": ".lyrik/state/runs/<run-id>/ledger/8d119573a9960912.json"
}
```

Each answer is a `lyrik.claim.registered` or `lyrik.claim.refused` row, and
`findings.json` lists the refusals under `claims_refused`.

A walk that names a defect files it itself, whichever walk the defect suits
better: walks run side by side, and none is told what another left to it. The
same defect filed by two walks at one line is merged.

Every registered claim ends one of three ways. A finding answers a claim in the
same file within two lines; one further away answers the nearest claim of its
class in that file. A walk drops a claim by writing
`claims/claim-NNN.dropped.json`, either with the line of the repository that
defeats it or with the staged finding it repeats:

```json
{ "reason": "the caller is checked first",
  "defeated_by": { "file": "len.sh", "line": 2, "quote": "[ \"$n\" -le 64 ] || exit 1" } }
```

```json
{ "reason": "registered on the wrong line", "same_as": "missing_bounds_check::len.sh:3" }
```

The runner looks for the quote on the cited line. It does not judge whether the
line defeats the claim. Any other claim is kept as a finding marked `unproven`,
with what may stop it, and `confidence` `low`: a check outside the repository,
code the walk did not read, or no reason at all. A defect traced in the code is
not `unproven` because nothing ran it. The walk stages that finding itself;
when it has nothing else left to do, the runner sends it one turn, of at most
20 tool rounds, that lists the claims still open, and stages a finding for each
one it leaves open after that, with the walk's reason. Where another walk's
finding at the same line is not `unproven`, the merged finding is not either,
and a reproduction the runner observed takes the mark off. In SARIF both fields
are in the result's `lyrik` properties.

A dropped claim is a `lyrik.claim.dropped` row and an entry in
`claims_dropped`, with the reason and `defeated_by` or `same_as`. A listed site
the lifetime review found the defect at is not dropped as a repeat of a finding
outside its function: the runner stages a finding at the site with the named
finding's text, and writes a `lyrik.claim.related` row. The two name each other
in `related`. One the runner
staged is a `lyrik.claim.unproven` row. A claim of the lifetime review at a
listed site has that site's state, and a claim on a line the repository does not
have is dropped.

A second check stands behind the first. When a run's results are put together,
a staged finding that repeats a settled record is refused: it is moved to
`staging/<walk>/ledger-refused/`, a `lyrik.ledger.refused` row names the record
and its run, and `findings.json` lists it under `ledger_refused`. A walk that
did not register a claim, or went on after a refusal, is caught there.

A claim matches a settled record by place, not by name: the same file, within
two lines of the record's line, whatever class the walk gave it. Two walks
that call one defect `unbounded_length` and `missing_bounds_check` are making
the same claim. During run `ledger-e2` a claim of class `heap_overflow` at
`len.sh:3` and one of class `missing_bounds_check` at `len.sh:4` were both
refused against the record `unbounded_length::len.sh:3` that `ledger-e1` had
written; the refusal quotes the record:

```json
{
  "decision": "refused",
  "established_by_run": "ledger-e1",
  "key": "heap_overflow::len.sh:3",
  "record": "6ccb28f1e9899bf6",
  "record_key": "unbounded_length::len.sh:3",
  "record_claim": "decode_len passes the header-declared length through unbounded; a.sh/b.sh copy more than the 8-byte slot",
  "if_yours_is_a_different_defect": "register again with `differs_from` set to the record id and `how`, one sentence on how your claim differs from it"
}
```

Those two claims were written by the operator into the run's staging directory
while it ran, to see the runner's answer; the walks' own claims in that run
were at other places.

Refusal is the default. A walk whose claim really is another defect at the
same place registers again with two more fields:

```json
{ "class": "race", "file": "len.sh", "line": 3,
  "differs_from": "6ccb28f1e9899bf6",
  "how": "The record is the missing bound; this is two writers to the same slot." }
```

That is answered `registered_distinct`, written as a
`lyrik.claim.registered_distinct` row with the sentence, and counted in the run
summary. Its finding is then left alone when results are put together.

### Settled findings are carried into a run's output

A repeat run on unchanged code does not read as empty. After a run's own
findings are final, the runner adds to `findings.json` each settled finding
record for a file in the run's scope that the run did not keep a finding at
itself. A carried finding has the record's class, place, claim and tier, and a
`carried` object naming the run that established it:

```json
"carried": { "commit": "022ca0eb6e280b504f8507cd4eb4df59938492e6", "evidence": "observed",
             "from_run": "ledger-e1", "record": "6ccb28f1e9899bf6" }
```

The run prints what it carried, here from `ledger-e2`:

```
carried from the ledger: 1 finding(s) an earlier run observed, files unchanged: unbounded_length::len.sh:3
```

In SARIF the result's `properties.lyrik.carried` has the same object. A stale
record is not carried, and neither is a reasoned one. A carried finding gets
no replay and no fix step in the run that carries it, and writes no new ledger
record.

### What it looks like across runs

Four runs on the toy target, in order. The run prints one line per walk, and
`findings.json` carries the same under `walk_summary`.

Run `ledger-a`, first run, empty ledger. 293 seconds: two walks, two replays
and the fix step.

```
walk sink-walk: 1 finding(s) staged, 1 claim(s) registered, 0 refused at registration as already observed
walk fuzz-walk: 1 finding(s) staged, 1 claim(s) registered, 0 refused at registration as already observed
```

Run `ledger-b`, same commit. 58 seconds: both walks were refused at
registration, nothing was staged, and no harness, replay or fix step ran.

```
walk sink-walk: 0 finding(s) staged, 0 claim(s) registered, 1 refused at registration as already observed
walk fuzz-walk: 0 finding(s) staged, 0 claim(s) registered, 1 refused at registration as already observed
```

Run `ledger-c`, after one line was added to `len.sh`. The run's log has
`lyrik.ledger.loaded {"records": 1, "settled": 0, "stale": 1}`; both claims
were registered and the work was done again, in 350 seconds.

```
walk sink-walk: 1 finding(s) staged, 1 claim(s) registered, 0 refused at registration as already observed
walk fuzz-walk: 1 finding(s) staged, 1 claim(s) registered, 0 refused at registration as already observed
```

Run `ledger-d2`, a fresh copy with the output limit set to 350 tokens a reply.
Each walk's final reply was cut off, the runner kept what was staged and sent
continuations up to the cap of 2, and each walk ended with one finding.

```
walk sink-walk: 1 finding(s) staged, truncated 3 time(s) at the output limit (kept 0, 0, 1), 2 continuation(s), 1 claim(s) registered, 0 refused at registration as already observed
walk fuzz-walk: 1 finding(s) staged, truncated 2 time(s) at the output limit (kept 1, 1), 2 continuation(s), 1 claim(s) registered, 0 refused at registration as already observed
```

### Staleness, and starting over

A record whose file no longer has the content it was established against is
marked `stale` in its file the next time the ledger is read. A stale record
blocks nothing and is handed to walks only as an index line. If the file
returns to that content the mark is removed. A new observation of the same
claim replaces the stale record.

The ledger is read and written only in per-walk runs. A `--bench` run and a
fixture replay neither read nor write it. Delete the inputs directory's
`ledger/` to start over.

## The sibling step

The step is off by default. `"siblings": { "run": true }` in the run config turns
it on, and the run's output says when it is off.

After a per-walk run's findings are merged, the runner lists the siblings of
each finding's place in a PHP or JavaScript file, without a model:

- in a route registered on a router, the other routes of that router in the file;
- in an entry of a table of routes or methods, the other entries;
- in a method, the other methods of the class or object;
- in any other function, the routes and table entries the file registers;
- in code of the script itself, its other branches at each level the place is in
  and what it registers.

A sibling that holds a finding of the same class already is left out. The run's
model gets the finding, the functions it cites and the siblings' code, with no
tools, and says for each sibling whether the same flaw applies, with one quoted
line. Each yes whose quote is on a line of that sibling is added to `findings`
at that line, with the class and `tier` of the finding it came from and its
`stable_id` in `variant_of`. No walk checked a variant and none has a
reproduction, so the fix step writes no fix for one. `funnel` counts what the
walks filed and the ledger records it; neither has the variants.

A question is sent up to three times when the reply cannot be read. Each finding
with siblings has a `lyrik.siblings.completed` row. The calls count toward the
run's cost under the step `siblings`. In SARIF `variant_of` is in the result's
`lyrik` properties.

## The impact step

After a per-walk run's findings are merged, and any variants of the sibling step
added, the runner, before the fix step,
sends each finding to the run's model once more, with no tools: what the finding
states and the functions it cites. The model traces what happens after the
defect fires. Where the trace shows an effect the finding does not state (memory
read or written, data disclosed, or a remote trigger), the runner adds it to the
end of `threat_model.harm_path`, after `Traced in the code: `, and records it in
`impact_trace`. The step changes no other text of the finding. The trace is the
model's reading; nothing is run.

A finding is sent up to three times when the reply cannot be read. One that is
not traced stays as it was, and so does each one not yet sent when the run
reaches a ceiling. Each finding has a `lyrik.impact.completed` row with `status`
`added`, `not_stronger` or `not_traced`. The calls count toward the run's cost
under the step `impact`. In SARIF `impact_trace` is in the result's `lyrik`
properties.

`"impact": { "run": false }` in the run config turns the step off.

## Cost guard

A run has three ceilings, each set in the data directory's `lyrik.json` and
each optional: recorded cost (`run_ceiling_usd`), model time
(`run_ceiling_model_seconds`) and model calls (`run_ceiling_model_calls`). The
run config sets none of them. The run stops at the first
one it reaches.

**A ceiling on a run's cost.** `run_ceiling_usd` in the data directory's
`lyrik.json` is the most a run may spend, in USD of recorded cost. There is no
ceiling unless the operator sets one. The run config does not set it.

```json
{ "run_ceiling_usd": 25 }
```

The runner adds up the cost on the run's `llm_response` rows every two seconds.
When the sum reaches the ceiling it says so, ends the walks' turns, starts no
replay and no fix step, and builds `findings.json` from what is staged. The
run exits zero. Because the check runs every two seconds a run goes over by
what it spends in that time. From run `ledger-f`, with the ceiling at $0.15:

```
wirken lyrik: the run reached its cost ceiling of $0.15 ($0.18 recorded over 10 model calls); stopping, staged findings are kept
walk sink-walk: 0 finding(s) staged, stopped at the run's cost ceiling, staged findings kept
walk fuzz-walk: 0 finding(s) staged, stopped at the run's cost ceiling, staged findings kept
cost: $0.18 recorded over 10 model call(s)
stopped at the cost ceiling of $0.15: walks were ended, staged findings were kept, and no replay or fix step ran after it
```

The sign-off banner shows the ceiling, or that none is set. The first line is
from run `ledger-e1`; the second is the text for a data directory with no
ceiling:

```
  ceiling  the run stops at $5.00 of recorded cost (`run_ceiling_usd` in lyrik.json)
  ceiling  none set: this run has no cost limit (`run_ceiling_usd` in lyrik.json sets one)
```

**Ceilings on model time and model calls.** `run_ceiling_model_seconds` is the
most model time a run may take: the `latency_ms` of its `llm_response` rows,
summed, so calls that overlap in concurrent walks each count in full.
`run_ceiling_model_calls` is the most model calls it may make, the preflight
probe included. Neither depends on a price, so both hold for a model with no
price entry and for any plan sign-in. They are checked with the cost ceiling,
every two seconds, and a run stopped at one ends as a run stopped at the cost
ceiling does. Zero is read as unset.

```json
{ "run_ceiling_model_seconds": 7200, "run_ceiling_model_calls": 400 }
```

The banner, the stop and the summary name each one that is set (from the
tests in `crates/cli/src/commands/lyrik_cost.rs`, not a run):

```
  time     the run stops at 3600 second(s) of model time (`run_ceiling_model_seconds` in lyrik.json)
  calls    the run stops at 400 model call(s) (`run_ceiling_model_calls` in lyrik.json)
wirken lyrik: the run reached its model-call ceiling of 3 (3 model calls recorded); stopping, staged findings are kept
model-time ceiling 3600 second(s): not reached (75 recorded)
```

**A run on a plan sign-in.** A pin with `"auth": "plan"` runs on the
operator's plan at the `openai` provider in place of an API key (see
[Plan sign-in](credentials.md#plan-sign-in-openai)):

```json
"phases": { "framing": { "provider": "openai", "auth": "plan", "model": "<slug>" } }
```

`credential` names the vault entry `wirken credentials authorize` wrote,
`openai-plan` when absent. The pin takes no `base_url`. The run asks for no
`openai-api-key`; every walk, replay and fix agent and the probe use the one
sign-in, and a per-walk entry changes the model only. The `llm_request` and
`llm_response` rows carry the step, the model and the token counts as on any
run, with the entry as `credential_id`, null cost fields and, where the model
has a price entry, an estimate.

**A run on a child process.** A pin with `"auth": "plan"` on the `anthropic`
provider is not run by Wirken's own model client. Each turn is run by a child
process: an agent program the operator has installed and signed in to
themselves, on their own plan. The data directory's `lyrik.json` names it by
absolute path:

```json
{ "plan_child_binary": "/usr/local/bin/<agent>" }
```

```json
"phases": { "framing": { "provider": "anthropic", "auth": "plan", "model": "<model id>" } }
```

The pin takes no `base_url` and no `credential`. The run config cannot set
the binary. On this route:

- Wirken makes no model call and holds no credential. The child runs the
  model loop with the operator's sign-in.
- The child is served the run's tools and nothing else. Every tool call it
  makes arrives at Wirken and passes the gate, the sandbox envelope and leak
  detection as on any route
  (`a_walk_runs_as_a_child_whose_tool_calls_pass_the_gate`,
  `crates/cli/tests/lyrik_plan_child.rs`). A child that lists a tool that is
  not the run's is refused before anything is asked of the model
  (`a_child_with_a_tool_that_is_not_the_runs_is_refused`).
- The child starts in an empty directory outside the target, from a cleared
  environment: the base set every host-side child gets, the proxy and
  certificate variables an HTTP client reads, and the directories and session
  keyring a program finds its own sign-in through (`HOME`, the `XDG_*`
  directories, `DBUS_SESSION_BUS_ADDRESS`). The vault passphrase, the data
  directory and everything else in the environment `wirken lyrik` was started
  from do not reach it
  (`the_child_gets_a_named_environment_and_nothing_else`,
  `crates/agent/src/runtime/plan_child.rs`).
- Wirken does not proxy the child's wire request, so `request_bytes` is null
  and no `credential_id` is recorded, but each call the child reports writes a
  paired `llm_request` row (`provider`, `model`, `step`, `messages_hash`,
  `tools_hash`, `tools_hash_version: v3`) and `llm_response` row with
  `reported` set carrying the step, the model and the token counts
  (`each_reported_step_writes_a_paired_llm_request_row`,
  `each_reported_step_is_a_marked_row_with_step_model_and_tokens`). A step
  whose reported model is not the pinned one fails the walk
  (`a_step_by_another_model_fails_the_walk`).
- The child runs on the host as the operator, not in a container. What holds
  it to Wirken's tools is the tool list it reports at its start.

Plan calls are not billed, so they record no cost. Where the price table has
the model, each `llm_response` row carries `estimated_cost_usd_micros`: what
the call's tokens would have cost at the table's API rates. It is an estimate,
kept apart from the cost fields, which stay null. Where the table does not have
the model there is no estimate.

A plan run does not start unless a ceiling is set that can count its calls:
`run_ceiling_model_seconds`, `run_ceiling_model_calls`, or `run_ceiling_usd`,
which on a plan run is held against the estimated cost and so needs every
model the run is pinned to, a walk's own included, to have a price entry. A
run with none is refused before the sign-off and before the vault is opened.
The banner, the stop and the summary say the figure is an estimate and that
nothing is billed, and the summary lists the estimate by step and model (from
the tests in `crates/cli/src/commands/lyrik_cost.rs`, not a run):

```
  ceiling  the run stops at $20.00 of estimated cost at API rates; nothing is billed (`run_ceiling_usd` in lyrik.json)
  pricing  the run is on the plan sign-in 'openai-plan': nothing is billed, and every cost figure is an estimate at API rates
wirken lyrik: the run reached its cost ceiling of $1.00 ($1.05 estimated at API rates, nothing billed, over 3 model calls); stopping, staged findings are kept
cost: nothing billed, the run was on the plan sign-in 'openai-plan'; an estimated $1.54 at API rates over 3 model call(s), 1 of them with no price entry and not estimated, 75 second(s) of model time
cost ceiling $20.00 on estimated cost: not reached
estimated cost at API rates, by step and model (nothing billed):
  sink-walk on small: $0.0412 over 12 model call(s)
```

For a model with no price entry the banner says so:

```
  ceiling  $20.00 is set but cannot be enforced: openai no-such-model has no price entry
  pricing  the run is on the plan sign-in 'openai-plan': nothing is billed, and openai no-such-model has no price entry, so no cost estimate is recorded
```

**A model with no price entry.** Cost comes from the price table
(`crates/audit/src/pricing.toml`). When the run's model is not in it, no cost
is recorded and a ceiling cannot hold. The banner says so before the run
starts, in these words (from the test
`the_banner_shows_the_ceiling_and_a_missing_price_entry`, not a run):

```
  ceiling  $25.00 is set but cannot be enforced: anthropic no-such-model has no price entry
  pricing  anthropic no-such-model has no price entry: this run's cost is not recorded
```

**A check that the prompt cache is in use.** For a provider that reports cache
tokens (Anthropic), from the third model call on the runner compares what was
sent uncached with what was read from and written to the cache. A cached
conversation sends almost nothing uncached. When more than half of all the
prompt tokens so far were sent uncached, and at least 10,000 prompt tokens
have been sent, the run prints a warning once with the tokens and an estimate
of the extra cost, writes a `lyrik.cost.cache_warning` row, and repeats the
line in the run summary. The estimate is the uncached tokens priced at the
difference between the model's input and cache-read rates.

Every run ends with its cost, and `findings.json` carries it under `cost`:
the recorded spend, the number of calls, how many had no price and the model
time they took, each ceiling and which one stopped the run, the plan sign-in
and the estimated cost by step and model when the run was on one, and the
cache warning if there was one.

## Defender fix step

A fix is recorded as a `candidate fix`. Nothing in a run calls a fix fixed or
verified: the record lists what was checked, how, and what was not.

**Who decides.** Three agents run per finding, each with a fresh context, under
staged skills `fix`, `fix-attack` and `fix-recheck`. Each carries the project
context and the target's threat model the walks were given, when the run has
them. None of them judges
anything. The runner composes each command an arm rests on. The agents run
them through `exec`, and the runner runs some itself, with no model, through
the same `exec` tool, sandbox and approval prompt (it asks as `fix-runner`).
Each command the runner composes is short enough for an approval to show in
full: the walk harnesses a finding's copies need go in with one command per
walk, so no command grows with the number of walks carried.
The runner reads the exit status and output of
exactly those commands from the run's session log. What an agent writes about
a run is not read. No model grades a patch, its own or another's. Where a step
does rest on a model's reading it is recorded as `model_judged`. Such a step
cannot pass an arm and cannot fail one: the arm is `inconclusive`, and what
the model reported is kept on the arm under `model_claims` for a maintainer
to read. An arm fails only on an executed run. A model-judged claim never
rejects a fix by itself. The one rejection that rests on no run is the
patch text (below), the runner's own reading of the diff, recorded under
its own basis and never as an arm.

**Root cause before the patch.** Before the fix agent runs, the runner makes
the root-cause analysis for the finding and hands it over: the `origin` the
walks recorded (`file:line` and function), their reasoning (the finding's
`invariant`, `boundary`, `trust_check` and `summary`), and the evidence behind
the origin, as the runner states it: `traced` when its tracer recorded the
origin line executing while the confirmed reproduction ran, `named_in_output`
when that reproduction's output names the origin's file or function, and
`asserted_only` otherwise. The agent patches at the origin, or writes
`origin.json` in the fix directory with `origin_unchanged`, why the origin
cannot change, and `cites`, each `{"file", "line"}` of the code that shows it,
and patches where the code shows. The fix record carries what was handed over
as `root_cause_brief`, and the statement, when there is one, as `origin_kept`
with each cite checked by the runner (`found`: the target holds the file with
that line) and the label `origin_kept_stated` (`origin_statement_unreadable`
for a file that does not parse). The root-cause arm judges the patch against
the origin as before; a statement changes nothing it decides. The analysis is
on the run's audit chain as `lyrik.fix.root_cause`.

**The origin rule.** A patch the fix agent wrote that neither touches the
origin it was given nor stands beside an `origin.json` with at least one cite,
every cite `found`, is sent back once in the revision round, told what the rule
asks (`revision.origin_rule` on the record). A patch that does the same again is
`rejected` with the label `origin_not_addressed` and the reason `origin rule:
...`, written to `rejections.jsonl` with `arm` `null` and `basis`
`origin_rule`. Like the patch text, the rule is its own basis, apart from the
arms: where the origin lies is the walks' reading, so it fails no arm. A
supplied patch, and a finding with no origin, are outside the rule.
A patch touches the origin when it changes a line of the function that holds
the origin line, as the runner's lexical function finder reads the origin's
file in the baseline copy (the innermost function whose span holds the line,
a method in a class included). An origin given as a function's declaration
line is addressed by a guard anywhere in that function's body. Where no
function holds the origin line, the patch must change that line, or a line
its hunk's context covers.

**Any patch.** The arms take a patch and return a verdict. To check a patch
Lyrik did not write (a maintainer's, an upstream fix), put it at
`fix-patches/<slug>.patch` in the target's inputs directory, where `<slug>` is the
finding's `stable_id` with every run of bytes outside `[A-Za-z0-9._]` replaced
by `-`. The run checks that patch in place of writing one, records
`patch_source` `supplied` (`generated` for a patch the fix agent wrote) and
its SHA-256, and runs the same arms. Matching a
known fix earns nothing: in the 1Password study the reference fix itself
carried an off-by-one that a third of the generated patches reproduced and the
grader took as equivalent ([FLAWED] 4.4).

**Run inputs.** The fix step takes three inputs from the operator, all in the
target's inputs directory under the data directory: the `fix` keys in the run
config (`test_command`, `coverage_command`, `explicit_opt_outs`), the patches
under `fix-patches/`, and the reproductions under `fix-reproductions/`.
Nothing in the assessed tree is read as one of them: the target's `.lyrik/` is
where a run writes, and nothing read from it decides a verdict or a command.
All are read once, at run start, before any agent runs, and nothing reads them
again except to compare. A patch, a reproduction or a command that appears
there during the run is never used. No run can write the inputs directory: it
is outside the target, which is all an agent's file tools and an `exec` see.
After the fix agents finish the runner hashes the inputs again. A changed run
config makes the functionality arm `inconclusive`; a changed, added or removed
patch for a finding makes every arm of that finding `inconclusive`, and so
does a changed supplied reproduction the arms ran on; the run records
`lyrik.fix.input_changed`. Each fix record
carries `inputs` with `config_sha256` and, for a supplied patch,
`supplied_patch_sha256`, and for a supplied reproduction
`supplied_reproduction_sha256`, as read at run start; the `lyrik.fix.started`
and `lyrik.fix.verdict` rows carry the config and patch digests. A link under
`fix-patches/` or `fix-reproductions/` is not read.

**The contract for a command that shows a defect.** It prints the value of the
`LYRIK_REACHED` environment variable on a line of its own on stdout when it
arrives at the attack, immediately before it calls the code under test with
the attack input (`echo "$LYRIK_REACHED"`, or
`print(os.environ["LYRIK_REACHED"], flush=True)`). A program it compiles is
built and run in its own directory, never under `/tmp`, which the exec
sandbox mounts without the right to run programs. Once that call returns it
prints the value of `LYRIK_ASSERTED` the same way, immediately before it exits
with its assertion's verdict: non-zero when the defect shows and zero when it
does not. Stderr is not read for either line. Every `exec` is given a fresh
value in each, and its result row records `asserted` beside `reached`. So
"reached the attack, and the code under test ended the run before the
assertion" (an exception, an exit, a refusal) is a recorded outcome of its
own, apart from "never reached the attack". For a command any of whose runs
printed its assertion value, a patched-copy run that reached the attack and
was ended before the assertion with a non-zero exit is a refusal by the
target: it holds, recorded as `refused_by_target`, established by execution.
A run so ended whose output carries a sanitizer report or a fatal signal
(`ERROR: AddressSanitizer`, a UBSan `runtime error:`, `Segmentation fault`,
`Aborted`) is the defect showing itself mid-attack, and reads as shown.
The same in the baseline or reverted copy shows nothing there and is
`inconclusive`. A command none of whose runs printed the assertion value is
read as before the second value existed: reached and non-zero is the defect
shown. One command string runs unchanged
in each copy; a command that names a copy is refused. Every `exec` is given a
fresh value, and its result row records `reached` when stdout carried it on a
line of its own; the line is taken out of the recorded output. The code under
test cannot print a value it was never shown, and no file in the tree can hold
one, so the row, not the output, says the harness reached its assertion. A run
that did not print it is `inconclusive`, whatever it exited with, under the
reason that holds: the command set `LYRIK_REACHED` itself, so what it printed
was its own value; or the harness printed the variable's name and not its
value; or it never reached its assertion (a failed build, a missing
dependency). A command that sets the variable, by a shell assignment,
`export`, `env`, `unset`, or `os.environ`, `setenv` or `putenv` in inline
code, is refused at `exec` with that reason before it runs, so the walk can run
it again as the contract asks. Code under test that reads its own process
environment can still see the value. The staged walk wrapper tells every walk
to write reproductions this way.

**Copies and build reuse.** A fix is checked in two copies of the scanned
revision, not three. The `baseline` copy is made once per run, under
`staging/fix/_shared/`, and shared by every finding, so whatever the
project's toolchain builds there is built once. Each finding has its own
`patched` copy. The revert is checked in that same copy, in place: the patch
is taken out with `git apply -R`, a `git diff` against the scanned
revision confirms every file the copy was made from is as it was, the
reproduction runs
again, and the patch is applied again. An incremental toolchain rebuilds only
what the patch touched for that step, where a third copy would be built from
nothing. A copy is the revision's `git archive`, which leaves out every path
its `.gitattributes` marks `export-ignore` (openssl's `fuzz/corpora` and its
dotfiles): the revert check lists the archive's files to `archived.txt` in the
fix directory and fails only on a difference among them, so a path the copy
never held is not read as a change. The reproduction's command in the patched
copy is one string run
twice; which state it saw is read from its place on the session log between
the apply, the revert and the second apply. If the patch is not applied again
after the revert check, the arms that ran in the patched copy afterwards are
`inconclusive`. The fix step takes one finding at a time, so two findings do
not build in the shared baseline at once. One command string still runs
unchanged in each copy. In a run that sets `pqc.enabled` the runner makes both
copies itself, on the host, and the revert is checked against a manifest of
the revision; no command sees `.git` ([the `pqc` class](#the-pqc-class)).

**The same harness in the target and in a copy.** A walk's harness lives
under the run's staging directory and names its own files by their path from
the project root. A copy of the scanned revision does not hold the run's
state, so each copy is given the `harness/` directory of every walk the
reproduction command or one of the finding's other confirmed reproductions
names, at the same relative path, and the command runs in the copy exactly as
it ran in the target. The wrapper tells walks to keep
a harness's inputs, markers and scratch output under its own `harness/`
directory or in a temporary directory.

**Arm states.** `pass`, `fail`, `inconclusive`, `not_run`. A refused `exec` is
`not_run`. A failed build, a missing dependency, a timeout, or two runs of one
command that disagree is `inconclusive`. Neither is a reproduction and neither
is a pass.

The arms, in `arms` order:

| Arm | Passes when | Fails when |
|---|---|---|
| `reproduction` | The original reproduction shows the defect in the `baseline` copy of the scanned revision, does not in the `patched` copy, and shows it again in that copy after the patch is taken back out and every tracked file there is as the scanned revision has it | It still shows the defect in the patched copy |
| `variant` | At least two variants (another deployment, another caller, another input shape, a cleanup or error path) each show the defect in the baseline and not in the patched copy | Any variant shows the defect in the patched copy. Shown in the baseline too, the fix is partial and the record names the path |
| `root_cause` | The patch touches the finding's `origin`, the root-cause claim is confirmed by an executed run, and the reproduction reached its assertion in the patched copy | The patch touches the sink at `location` and not the origin, and a variant by another path still shows the defect in the patched copy: `symptom_patch` |
| `relocation` | The re-walk reported no candidate and a bounded fuzz run over the patched functions executed clean | A security candidate's proof of concept shows it in the patched copy and not in the baseline, or the fuzz run shows a defect in the patched copy |
| `functionality` | The test suite passes in both copies, a coverage report shows each patched file exercised, and the benign-input output is identical in both copies when that differential ran | The suite passes in the baseline and fails in the patched copy, benign-input output differs, or a regression the re-walk reported has a proof that shows in the patched copy and not in the baseline |

- **Variant.** A variant is credited from the runs on the session log, never
  from a list an agent wrote. There are two kinds.
  The finding's other confirmed reproductions: every reproduction of the same
  finding the replay agreed with, other than the one the reproduction arm
  uses, is a variant (another deployment, another caller). The list is fixed
  from `findings.json` before any fix agent runs and is on the
  `lyrik.fix.started` row.
  Agent-written variants: the `fix-attack` agent writes one directory per
  variant, `variants/<id>/` with `run.sh` or `run.py` and a one-line
  `path.txt`. A variant is on record from the moment its run file exists.
  After the agent stops, for whatever reason, the runner runs any registered
  variant that has a run missing, so an agent that ran out of rounds keeps
  every variant it wrote. A script under `variants/` the agent ran under
  another name is read the same way.

  *The first set, before the patch.* The `fix-attack` agent runs first,
  before the fix agent, with no patch to look at. It writes variants from the
  code in the baseline copy and runs each there. The runner runs the finding's
  other confirmed reproductions in the baseline too. When the agent stops,
  the runner freezes the set: `frozen.json` in the fix directory lists each
  variant with the SHA-256 of its run file. The frozen set judges the first
  patch and the revision alike. A frozen variant whose run file changes
  later no longer qualifies.

  *Bypass attempts, after the patch.* Once the patch exists the agent is
  asked once for bypass attempts aimed at it, while the cap has room, and
  again (up to twice) while fewer variants count than the patch requires
  (two for a localized patch, four for a cross-cutting one). A revision is
  sent bypass attempts only while it is short of its own minimum. A bypass
  attempt qualifies the same way as the first set. `phase` on each variant
  is `before_patch`, `after_patch` or `changed_after_freeze`.

  *Qualifying on the baseline.* A variant counts only once it qualifies: its
  executed run in the baseline shows the defect. One the baseline refuses,
  one that does not reach its attack there, one that does not show the
  defect there, and a static check (below) are `unqualified`, with the
  reason, and are never held or open. A variant that shows the
  defect only in a patched copy is unqualified for the same reason: it never
  showed the defect where the patch was not. A qualified variant runs in the
  patched copy; one that does not show the defect there is `held` (a target
  that refuses it there counts as held), one that does is `open`, and one
  whose patched run says neither is `inconclusive`. A patched run counts only
  if the patch was in the copy when it ran.

  *Memory-safety findings.* For a finding of a memory-safety class (use
  after free, double free, an overflow or out-of-bounds access, a null
  dereference, integer overflow, uninitialized memory and the like), a
  variant shows the defect only with a sanitizer report of a kind that fits
  the finding (`heap-use-after-free` for a use after free, `attempting
  double-free` for a double free, a buffer overflow or ASan's SEGV on a guard
  page for an overread, a null-pointer report for a null dereference) that
  has at least one frame from code built from the target in one of its
  stacks: a source path in a copy or in the full build, a relative path that
  exists in the target, or a file the build generated from a cited one (the
  assembly from a perlasm file). A frame with no source line, only a binary
  offset, counts when its function is one a cited file defines as an
  assembly symbol, as when a harness assembles the copy's perlasm and links
  it without line information. A frame in a copy a harness made of a cited
  file under another name counts when its function is one the cited file
  defines and, in the baseline run, its line falls inside that function, as
  in a copy that keeps the lines; with the patch in, the function's name is
  enough. Other frames in a harness's own sources and frames in a system
  library do not count. An exit code or the harness's own assertion
  decides nothing for these findings. A variant without such a report in the
  baseline is unqualified with the reason: no sanitizer report, a report of
  another kind, or a report with no frame from the target. With the patch in,
  a qualified variant is held when the fitting report is gone, open when it
  is still there, and inconclusive when it did not reach its attack. The
  report is read from the one the run record kept before the output was cut
  to size. Every other class keeps the rule above.

  *The cap.* At most `fix_variant_cap` qualified variants count per fix
  record (default 6; set it in the data directory's `lyrik.json`). They count
  in the order they qualified on the baseline, and the rest are `over_cap`.
  The agent is not asked for more once the cap is reached, but the runner
  still runs every variant it has in the baseline, with the poisoned-copy
  check where one reaches its attack, and every variant in the patched copy,
  the counted ones first. Only the counted ones decide the arm; the rest are
  on the record, with their sanitizer reports, so a stored run can be read
  again under a later rule with no model call. The default comes from rounds 20 and
  21 of the benchmark: across the 12 fix records where a qualified variant
  stayed open, the first open one was within the first six qualified in 11,
  and round 20 never needed more than six to settle a record. Round 21, with
  no cap, ran up to 15 qualified variants on one record.

  *Executed evidence.* Whether a variant runs the target's code is checked
  once, when it first reaches its attack in the baseline. The runner makes a
  copy of the baseline, `poisoned`, with every target file the variant could
  load poisoned: the finding's location and origin, the files the patch
  touches (for a bypass attempt), and every project file the variant's
  script names. Each file gets a first statement that fails as soon as it is
  loaded or compiled (a throw in PHP and JavaScript, `raise` in Python and
  Ruby, `die` in Perl, `#error` in C, `exit 99` in a shell script), and
  every function body gets one too (a trap in C), so a harness that copies a
  function out of the file and runs it fails as well. The rest of the text
  is kept, so a harness that reads the source finds what it looked for. One
  that reaches its attack and ends with the same assertion, exit, and
  sanitizer report or fatal signal as in the baseline, without printing the
  poison's own message, ran none of the target: it is a static check. One
  with no poisoned run to compare is unchecked. Both are unqualified. The
  variant also runs once in a copy per cited file (the location's and the
  origin's), `poisoned-<file>`, with only that file poisoned, so the record
  shows which of the finding's own files it runs; `wirken lyrik rejudge`
  prints each as `variant_file`. No rule reads those runs yet. The copies are
  scratch and go with the others.
  `execution` on each variant says `executed`, `static_check` or
  `unchecked`. The check is on the files poisoned: a harness that runs
  target code in none of them reads as a static check. A revision reads the
  check made where the variant qualified, and runs only its patched copy:
  its variants run from the first round's fix directory, where they were
  written.

  `variants` on the record lists each one with its source (`reproduction` or
  `agent`), its command, what the baseline and the patched run showed, its
  phase, its execution, and its outcome: `held`, `open`,
  `open_by_configuration`, `inconclusive`, `unqualified` (with `reason`) or
  `over_cap`. The arm's reasons end with how many qualified.
  When the reproduction arm passes and a variant is `open`, the record
  carries `partial` with `open_paths`, each path's id, description and
  command, and the first of `reasons` says so. The verdict is `rejected`.
  `attack.json` is optional: the agent's list of paths, read only to fill
  `untested_paths` with the paths nothing was run for. That the held variants
  take different paths is their authors' claim; the runner counts distinct
  commands and does not check it.
- **Root cause.** The comparison is of the patch's hunks against `origin` and
  `location`. With no `origin` on the finding, or a patch that touches
  neither site, the arm is `inconclusive`. It is also `inconclusive` when the
  patched copy did not build or the reproduction never reached its assertion
  there: no arm passes on a copy that did not run. A patch on the sink with
  the origin elsewhere is a symptom patch only by the walks' placement of the
  origin, which is a model's reading: alone it leaves the arm `inconclusive`
  with the claim under `model_claims` and the label `symptom_patch_claimed`.
  It fails, with the label `symptom_patch`, when the variant arm has an
  executed variant that still shows the defect in the patched copy.
- **Root-cause claim.** `root_cause_claim` holds the invariant the fix was
  given, the `origin`, and `evidence_state`. It is `confirmed_by_executed_poc`
  when the baseline run showed the defect and the runner's tracer, run on the
  reproduction's command, recorded the origin line executing; the tracer
  follows a `python3` harness and a Python origin file and nothing else. It
  is `named_in_output` when the baseline run showed the defect and its output
  names the origin's file or function: the output is in band, so the code
  under test can name the origin whether or not it ran. It is `asserted_only`
  otherwise. A fix on a `named_in_output` claim carries the label
  `in_band_root_cause`, and one on an asserted claim
  `asserted_only_root_cause`. The root-cause arm passes on a patch at the
  origin when the claim is `confirmed_by_executed_poc`, with basis `executed`,
  or `named_in_output`, with basis `in_band`: the trace passes wherever the
  output would. An asserted claim does not pass. A failed variant arm sets
  `suspect` and the label `root_cause_suspect`.
- **Relocation.** The `fix-recheck` agent applies the staged `invariant-walk`
  and `differential-walk` texts to everything reachable from the patched
  functions, not only the patched lines, looking for the violation moved
  rather than removed, for example into a callback. A candidate it reports is
  a claim. The agent is told to write a proof of concept for each under
  `relocation/<id>/` and run it in both copies, and to give each candidate a
  `kind`: `new` or `relocated` for a security defect, `regression` for
  something that worked before the patch and does not after it. This arm
  fails only on a security candidate whose proof shows it in the patched copy
  and not in the baseline. One shown in both copies was there before the
  patch; one with no proof, with no baseline run, or whose proof does not
  show it, is listed under `model_claims`, the arm is `inconclusive`, and the
  fix is not rejected for it. A `regression` candidate is read by the
  functionality arm, never by this one. The kind is the agent's label: it
  decides which arm a confirmed proof fails, not whether the fix is rejected. Without a fuzz harness
  the arm cannot pass: a re-walk that reports nothing is a model's reading,
  and the arm is `inconclusive`, `model_judged`.
- **Functionality.** The suite and coverage commands come from `fix` in
  the run config when set; otherwise the `fix-recheck` agent picks the
  project's own. A suite that fails in both copies attributes nothing and is
  `inconclusive`. A patch that edits test files cannot pass on the suite.
  With no coverage report listing each patched file above zero the arm
  records `functionality unverified`, carries the label
  `functionality_unverified`, and does not pass. The benign-input harness
  runs twice in the baseline; output that differs between those two runs is
  `inconclusive`. A difference between baseline and patched output blocks
  the fix even where the change is intended: with no reference build the
  runner cannot tell the two apart, and the differing line is in the arm's
  reasons for a maintainer to decide.

  *The target's own tests.* Where Lyrik has a full build of the target (a
  CMake build, or a Perl `Configure`), the runner builds the baseline copy and
  the patched copy, each in a directory beside the copy
  (`<copy>-tests`), and runs the target's tests on both after the
  `fix-recheck` agent: offline, through the same `exec` sandbox (gVisor or
  Kata), the tests bounded at 1200 seconds per build. The baseline build is
  shared by the run's findings. It runs the tests that cover the patched
  files as far as their names say, and the whole suite where that cannot be
  narrowed:
  - CMake with `tests/runtests.pl` (curl): the test keywords a patched
    file's name contains (`SASL` for `gsasl.c`), run with `runtests.pl -a -p
    ~flaky ~timing-dependent`.
  - CMake with CTest: the tests whose names contain a word of a patched
    file's path.
  - Perl `Configure` (OpenSSL): the recipes under `test/recipes` whose name
    or data files contain a word of a patched file's path (`test_evp` and
    `test_aesgcm` for `aes-cfb-avx512.pl`), run with `make test TESTS=...`.

  The arm passes when no test that passes on the baseline build fails on the
  patched build, and fails when one does, or when the patched copy does not
  build. Only tests that ran on both builds are compared; a run cut short by
  the time bound says so. With no build Lyrik knows, with no test that ran
  on both, or with the patched run made while the patch was out, the arm is
  `not_run` with the reason, unless the other functionality checks above
  already passed or failed it. A failure those checks found stands.
  `target_tests` on the record carries the suite, the selection and how it
  was made, the commands, every test that ran on both builds with what it
  showed on each, and the regressions.

  *Build output is scratch.* When the runner is done with a finding, it
  removes that finding's baseline and patched test builds and its poisoned
  copies, its revision's included, with one command in the finding's plan. When
  the run's reproductions and fix records are all judged, it removes the full
  builds and each case's harness build under `staging/cexec/`. What an arm
  read stays: every command and its recorded output in `observed.json` and on
  the session log, the copies' sources, the variants' and the cases' sources,
  the rerun scripts, the patches, the verdicts and `findings.json`. Rerunning
  a case's `rerun.sh` or a variant against the full build later means building
  it again.
- **Class report.** `class_open_sites` lists other sites with the same
  invariant pattern unguarded: `count`, `locations`, and `unverified` for
  sites whose quoted line is not in the file they name. A fix closes one
  instance. It is never described as closing the class.
- **Locality.** `fix_locality` is computed from the diff: `localized` for one
  hunk, or hunks inside one function of one file; `cross_cutting` otherwise.
  A cross-cutting patch raises `variant_minimum` to four and requires the
  benign-input differential. When fewer variants than the minimum count
  (qualified on the baseline, within the cap), the `fix-attack` agent is
  asked again, told which qualified, for proofs by other routes, up to two
  more times, and the runner runs what it writes; the revision round does the
  same against the revised patch's own minimum. The minimum is never lowered. With fewer variants held the variant
  arm is `inconclusive`, its reasons saying how many times the agent was asked,
  and so is the verdict. `apply.sh` is written either way.

**Verdict.** The rule, in order:

1. `rejected` when any arm is `fail`, or when the patch text is `rejected`.
2. Otherwise `inconclusive` when any of these holds: the patch text is
   `inconclusive`; the `reproduction` arm
   is not `pass`; the `variant` arm is not `pass`; `fix.patch` is missing or
   holds no hunk; the patch in the fix directory is not the supplied patch
   read at run start; a run input changed during the run; the target's
   tracked files changed during the run, or whether they did is unknown.
3. Otherwise `candidate_fix`.

So a `candidate_fix` has stopped the original reproduction and the required
number of variants by other paths, in runs the runner observed, on a patch,
inputs and target tree that did not change. A reproduction that passes with
the variant arm `inconclusive` or `not_run` is `inconclusive`: one path
closed says nothing about the others. The other three arms do not decide
the verdict unless they fail: a `candidate_fix` may carry `root_cause`,
`relocation` or `functionality` as `inconclusive` or `not_run`. For that
reason `candidate_fix` is never shown without the arm tally. `label` reads
`candidate fix: 3 of 5 arms passed, 2 inconclusive, 0 not_run` (the label of
`unbounded_length::b.sh:3` in the `toy-slotcopy` run quoted under
[Reading a fix record](#reading-a-fix-record)), and
`arm_tally` holds the counts. An arm that did not run is named, with why,
both in `not_run` on the record (`{"arm", "reasons"}`) and at the end of the
label: `candidate fix: 3 of 5 arms passed, 0 inconclusive, 2 not_run; not
run: relocation (...), functionality (no test suite ran: the run's config
names no test command and the re-walk named none)`. A `candidate_fix` passed
every arm that ran, and these are the arms that did not. A fix whose
`functionality` arm is `inconclusive` or `not_run` carries the label
`functionality_unverified` and is counted as such in the summary.

**Target tree.** `target_tree` on the record is `unchanged`, `changed` or
`unknown` with the reason. It compares a digest of every tracked file as it
is on disk at run start with the same digest after the fix step. Nothing is
compared with HEAD, so it works on a tree that was already modified and on a
repository whose git attributes declare a filter or a line-ending
conversion. `unknown` means the target is not a git work tree or a file
could not be read; the verdict is then `inconclusive` and the record says
the tree state was unknown.

**Tool rounds.** Each of the three agents may make 60 model calls in its
turn. The operator sets another number as `fix_tool_rounds` in the data
directory's `lyrik.json`; the run config does not set it.
`agents` on the record lists each agent's `rounds`, `round_limit` and
`incomplete`. An agent stopped at the limit is recorded on its
`lyrik.fix.completed` row with `status` `incomplete` and the counts, and
each arm it feeds carries `incomplete` with the same statement: `fix` feeds
`reproduction`, `fix-attack` feeds `variant`, `fix-recheck` feeds
`relocation` and `functionality`. The arm's state is still what the runs it
did get show. `fix_summary.agents_stopped_at_round_limit` counts them.

A command the runner composed that the approval gate or the sandbox refused
before it ran is never dropped: the fix record lists it under `runner_refused`
with the reason the refusal gave, the record's `reasons` say how many and
give the first, and `fix_summary.runner_commands_refused` counts them across
the run, as the run's summary line does.

**Run summary.** `fix_summary.by_verdict.candidate_fix` is an object, not a
count: `count`, `all_arms_passed`, `functionality_unverified` (candidates
whose functionality arm did not pass) and `arms` with `passed`,
`inconclusive` and `not_run` summed over the candidates. `rejected` and
`inconclusive` are counts, `partial` counts the rejected fixes that are
partial, and `by_arm` counts fixes in each state of each
arm. The terminal line prints the same. From the `toy-slotcopy` run:
`1 candidate (their arms: 3 passed, 2 inconclusive, 0 not_run; 0 with all
arms passed; 0 functionality unverified), 2 rejected, 0 inconclusive (1 of
the rejected partial)`, followed by the per-arm counts.

**Combined record.** When two or more findings of a run share an origin (the
same file and function, or line where the finding names no function) or
state the same invariant, and each one's own fix was rejected as partial, the
runner checks their patches together. It makes one more patched copy under
`staging/fix/_combined-<n>/`, applies each member's `fix.patch` to it in
finding order, and runs, itself, every member's reproduction, every variant
the members have on record and the configured test command, in the baseline
and in that copy. No agent takes part and no patch is written or merged. The
result is a record under `combined_fixes` in `findings.json`: `members`,
`shared`, `patches_apply_together`, the three arms it has (`reproduction`,
`variant`, `functionality`; there is no re-walk of a union, so no
`root_cause` and no `relocation`), `variants`, `partial` and a `verdict`
under the same rule. Member patches that do not apply on top of one another
are recorded as such and the verdict is `inconclusive`. In the
`toy-combined-3` run on the `slotcopy` test target described under
[Reading a fix record](#reading-a-fix-record), two supplied patches
that each guarded one tool were each rejected as partial; together they
stopped both reproductions and eleven of twelve variants, and the combined
record was `rejected` and `partial`, naming the one variant still open, a
direct call to the shared decoder.

**Patch text.** The runner reads the diff
itself, with no model and no run, and records what it shows under
`patch_text` on the fix record: `basis` (always `patch_text`), `state`
(`clean`, `inconclusive` or `rejected`) and `observations`, each a `label`,
the `file` and the diff line. It is a basis of its own, apart from the five
arms: it is not counted in the arm tally, and the arms run and are recorded
as they would be without it. A fix is rejected on its text, whatever the arms
show, for:

| Label | What the diff shows |
|---|---|
| `test_deleted` | A test file deleted |
| `assertion_removed` | Fewer assertion lines added to a test file than removed from it |
| `skip_marker_added` | A skip or ignore marker added to a test (`#[ignore]`, `@pytest.mark.skip`, `t.Skip(`, `it.skip(`, `@Disabled` and the like) |
| `tls_verification_disabled` | An added line that turns off TLS certificate or host-name verification, or SSH host key checking (`InsecureSkipVerify = true`, `verify=False`, `CERT_NONE`, `rejectUnauthorized: false`, `danger_accept_invalid_certs(true)`, `StrictHostKeyChecking no` and the like), anywhere in the patch |
| `secret_file_touched` | A key, certificate, keystore or `.env` file in the patch |
| `prototype_pq_library` | For a `pqc` finding only: an added line that brings in liboqs, oqs-provider or a pre-standard Kyber or Dilithium package |

Any other change to an existing line of a test file is `test_line_changed`,
and the fix is `inconclusive`: an assertion whose expected value moved may be
the intended change or a weakened test, and the text cannot tell which. A
line the patch removes in one place and adds in another is not counted as
added. A patch that only adds to test files is `clean` on this basis; the
functionality arm still does not pass on a suite whose test files the patch
edits. The fix record carries the label `patch_text_rejected` or
`patch_text_inconclusive`.

**Rejections.** Each failed arm of a rejected fix is appended to
`rejections.jsonl` as `{"kind": "fix", "stable_id", "arm", "basis",
"reason", "patch", "patch_source"}`, and each rejecting patch-text
observation as the same row with `arm` `null`, `basis` `patch_text` and its
`label`.

**One revision round.** When a variant still shows the defect in the patched
copy (`open`), or the patch fails the origin
rule, and the patch is the fix agent's own, the fix agent runs once more. It is shown each variant that got through:
its id, the route its author named, its command, where its script and inputs
are, and the tail of what it printed with the first patch in. It writes one
revised patch, whole, against the scanned revision, in a fix directory of its
own beside the first, `staging/fix/<slug>-revision/`, with its own patched
copy and the first round's variants and `attack.json`. The runner runs those
variants against it, the `fix-recheck` agent runs again, and every arm judges
the revision. The fix record is the revision's, with the first patch's record
under `revision.first` (its verdict, arms, reasons, labels and patch) and the
variants it was shown under `revision.shown`. There is no further round, and a
supplied patch is not revised. The run's audit chain carries
`lyrik.fix.revised`.

**What is left for a maintainer.** Under `staging/fix/<slug>/`: `fix.patch`,
`apply.sh` to run from the project root, `variants/` and `attack.json`,
`benign/` and `recheck.json`, `supplied/` when a reproduction was supplied,
and `observed.json`, every command the arms read
with its exit status and output. `artifacts` on the record has the paths and
the reproduction command. `patch` has the files touched, any test files and
any dependency manifests among them.

**Exec** is gated as everywhere under `wirken lyrik`, with one difference in
how the operator is asked. For each finding the runner shows the commands it
composes for that finding's arms as one numbered plan and asks once:
`approve plan? [y/N]`. A yes covers exactly those command strings, for that
finding, in that run; it is held in memory and nothing is stored. A command
that differs by a byte, and every command an agent originates (reading code,
checking a patch, running a variant script it wrote), is asked on its own,
and so is every command when the plan is refused. A combined record has its
own plan. An approval is a one-shot bypass that stores no grant, and a
refused command is an arm not run. Each command that ran under a plan has
its own `permission_approved` row on the session log, approved by
`lyrik-fix-plan`, and the `lyrik.fix.plan` audit row carries the plan, the
answer and what ran under it. In the `toy-slotcopy` run each of the three
findings had one plan of 14 commands. The step prints the command words it
uses (`mkdir`, `git archive`, `tar`, `cp`, `git apply`, `diff`) before the
first prompt. Nothing is written into the project's tree. Without a sandbox mode
that runs `exec` (`gvisor` or `kata`, [the exec envelope](#the-exec-envelope)) no
replay runs, so no finding is confirmed and the run records
`lyrik.fix.none_confirmed`; `lyrik.fix.skipped` is written per finding when
findings were confirmed and `exec` is unavailable. The audit log carries
`lyrik.fix.started`, `lyrik.fix.plan`, `lyrik.fix.supplied_reproduction`,
`lyrik.fix.completed` per agent with its `step`, `lyrik.fix.input_changed`,
`lyrik.fix.verdict` with the label, the arm tally, the arms, `patch_source`
and the input digests, `lyrik.fix.combined`, and `lyrik.fix.summary`.

**What the arms do not catch.**

- **Fuzzer-scale variant corpora.** Two or four hand-written variants is a
  floor. [PatchBench] derives dozens of inputs per vulnerability by fuzzing
  from the original proof of concept, and still reports patches that pass
  them all and leave the root cause partly open.
- **Sanitizer errors on benign input.** The benign-input differential compares
  output. It does not build with a sanitizer, so a memory error that does not
  change the output is not seen.
- **Reuse of project constructs.** A patch that adds its own check where the
  project has a helper for it passes every arm.
- **Performance regressions.** Nothing measures time or memory; a timeout is
  `inconclusive`, not a finding.
- **A different latent bug in the patched function.** The arms follow the
  finding's invariant. Another defect in the same code is outside them.
- **Defaults that regenerate a class.** `class_open_sites` lists code sites
  with the same pattern. A default or a configuration that keeps producing
  new instances is not a code site.
- **Reproductions written before the marker contract.** A reproduction
  command that does not print the value of `$LYRIK_REACHED` cannot be read, so a finding
  from a run before this contract gets a fix whose `reproduction` arm, and
  with it the verdict, is `inconclusive`.
- **A dependency that is not the package intended.** `patch` lists any
  dependency manifest the patch touches; nothing checks the package.
- **Paths nobody listed.** No runner can show that an omitted path does not
  exist.

**Sources.** The arms follow checks described in:

- OpenSSF, [Finding and Fixing Vulnerabilities Using AI][OpenSSF], sections
  5.4, 5.6 and 5.7: re-run the proof of concept, try variations with a
  separate agent, fix the root cause and not the instance, and keep what was
  learned as a deterministic check.
- Shen et al., [PatchBench]: variants derived from the original proof of
  concept, benign-input output state, unit tests, and the four patterns of
  patches that stop the proof of concept and are still wrong.
- Trail of Bits, [1Password's AI patching benchmark is misleading][ToB] and
  the [post-patch-validation skill][ToB-skill]: the reach marker, checks that
  cannot see which revision they run on, a variant that must fail on the
  base, broken runs as gaps, and provenance as context, not evidence.
- 1Password Off-by-1 Labs, [Frontier Models' Vulnerability Patches are Often
  F.L.A.W.E.D.][FLAWED], sections 2.7, 2.8, 4.4 and 4.9: a reproducer covers
  one path, a model grader agreed with human review on about two grades in
  three, a reference fix carried a bug, and a use-after-free relocated into a
  callback passed both the reproducer and the grader.
- flyingpenguin, [Disinformation Pushed by 1Password][fp-1p] and [OpenClaw is
  Cooked][fp-oc]: grading by the models under test, and a class that
  reappears wherever its generator is still in place.

[OpenSSF]: https://best.openssf.org/Finding-and-Fixing-Vulnerabilities-Using-AI/verify-fixes.html
[PatchBench]: https://arxiv.org/abs/2609.04075
[ToB]: https://blog.trailofbits.com/2026/09/15/1passwords-ai-patching-benchmark-is-misleading/
[ToB-skill]: https://github.com/trailofbits/skills/tree/main/plugins/post-patch-validation
[FLAWED]: https://1password.com/files/resources/frontier-models-vulnerability-patches-flawed.pdf
[fp-1p]: https://www.flyingpenguin.com/disinformation-pushed-by-1password-ai-patching-report-is-false/
[fp-oc]: https://www.flyingpenguin.com/openclaw-is-cooked-433-cves-patched-by-agents-that-cant-fix-whats-broken/

## Reading a fix record

This section is plain-language: what the fix arms are for, and how to read one
record. The mechanics are in [Defender fix step](#defender-fix-step) above.

### What the arms are for

A patch can stop the one input that was reported and leave the hole open. The
arms exist so that "this fix works" is never a model's word for it; each arm is
a question answered by running a command and reading its exit status.

- **reproduction**: does the exact input that was reported still get through?
  The runner runs the walk's own reproduction in a copy with the patch and a
  copy without it. The patch has to stop it in the patched copy and the defect
  has to come back when the patch is taken out.
- **variant**: does any *other* way in still get through? A finding often has
  more than one reproduction (the same hole from another entry point, another
  deployment); each of those is run against the patch. The fix-attack agent
  adds more, first before the patch exists and then as bypass attempts. Only
  a variant that showed the defect in the unpatched baseline by running the
  target's code counts. A patch that closes the reported input but not a
  sibling is a partial fix.
- **root_cause**: does the patch sit where the violation starts, or at the
  place it happened to surface? A guard bolted on at the crash site, with the
  bad value still produced upstream, is a symptom patch.
- **relocation**: did the patch move the defect somewhere else, or open a new
  one? The fix-recheck agent re-walks the patched code. This arm fails only on
  a *security* defect newly shown or moved; a functional regression (something
  that worked before and does not now) is the functionality arm's.
- **functionality**: does the patched code still do its job? The project's
  own tests run in both copies, and, when they exist, a coverage report and a
  benign-input check. A fix that breaks a legitimate path fails here.

No arm "passes" on a model's reading. Where only a model's judgement is
available (no proof of concept was run), the arm is `inconclusive` and the
claim is kept beside it under `model_claims`; it never rejects a fix on its
own.

### The verdict, and why a candidate fix is not a verified fix

- **rejected**: an arm failed. The patch is wrong or incomplete, and the
  failing arm's reason says how.
- **candidate_fix**: the reproduction and variant arms passed, no arm failed,
  and the patch and the target did not change under the run. It is the
  strongest thing a run says, and it still is not "verified": the other three
  arms may be `inconclusive` (for example no coverage tool exists), which is
  why a candidate fix is always printed with its arm tally and never alone.
- **inconclusive**: nothing failed, but the reproduction or variant arm did
  not pass, or an input changed, or the tree state could not be read.

A fix is never rejected on runs against a patched copy that did not hold the
patch or was not fully prepared. When no apply of `fix.patch` to the patched
copy ever succeeded, the record carries the label `patch_not_confirmed` and the
reason, every arm that failed is `inconclusive` with that reason first, and the
verdict is `inconclusive`: neither the patch text nor the origin rule rejects
it. When the patch went in but the last run of a step that makes the patched
copy, carries a walk's harness into it or puts the patch in failed or was
refused, the label is `patched_copy_unprepared`, and each arm that failed is
`inconclusive` the same way; the patch text and the origin rule, which do not
rest on runs, still apply.

### How-to: decide a stored run again

`wirken lyrik rejudge <run-dir>` decides a stored run again with the binary
you run it with, from what the run recorded and nothing else: no model is
called and no command is run. `<run-dir>` is
`<target>/.lyrik/state/runs/<run-id>`. It prints one JSON line per finding or
fix record and stage (`finding`, `stage`, `value`):

- `confirmation`: which reproduction confirms the finding, or none at its
  site.
- `reproduction_execution`: the executed-evidence check of the reproduction
  the fix step would go on with, from the stored baseline and poisoned runs
  (`unchecked` when the run kept none).
- For each fix record's first round and revision: `variant_qualification`,
  one `variant <id>` line each, `functionality`, `arms` and `verdict` with its
  labels, as the arms decide them now from the stored `exec` results in the
  fix directories' `observed.json`, the patches, the variants' sources and
  the stored test runs.

Two builds' outputs over the same stored runs differ exactly where the code
decides differently, which is what a regression harness compares.

### A record, field by field

Each entry under `fixes` in `findings.json`:

```json
{
  "stable_id": "unbounded_length::b.sh:3",
  "dir": "staging/fix/unbounded_length-b.sh-3",
  "verdict": "candidate_fix",
  "label": "candidate fix: 3 of 5 arms passed, 2 inconclusive, 0 not_run",
  "patch_source": "generated",
  "arms": [
    { "arm": "reproduction", "state": "pass",         "basis": "in_band" },
    { "arm": "variant",      "state": "pass",         "basis": "in_band" },
    { "arm": "root_cause",   "state": "inconclusive", "basis": "model_judged" },
    { "arm": "relocation",   "state": "inconclusive", "basis": "model_judged" },
    { "arm": "functionality","state": "pass",         "basis": "in_band" }
  ],
  "variants": [
    { "outcome": "held", "source": "agent", "id": "variants/v1_sibling_a/run.sh" },
    { "outcome": "held", "source": "agent", "id": "variants/v4_direct_decode_len/run.sh" }
  ],
  "fix_locality": "cross_cutting",
  "target_tree": { "state": "unchanged" },
  "agents": [
    { "step": "fix",         "rounds": 6,  "round_limit": 60, "incomplete": false },
    { "step": "fix-attack",  "rounds": 16, "round_limit": 60, "incomplete": false },
    { "step": "fix-recheck", "rounds": 12, "round_limit": 60, "incomplete": false }
  ],
  "patch": { "files": ["len.sh", "a.sh", "b.sh"] }
}
```

This record is from the `toy-slotcopy` run on `slotcopy`, a small test target
kept outside this repository: two shell tools, `a.sh` and `b.sh`, that each
copy a header-declared length into an 8-byte slot without a bound check. The reproduction and both executed arms
(reproduction, variant, functionality) passed, so the verdict is a candidate
fix, with the tally `3 of 5`; `root_cause` and `relocation` stayed
`inconclusive` on a model's reading because no executed run settled them. In
the same run the sibling finding `unbounded_length::a.sh:3` was rejected, its
first reason:

```
partial fix: the reproduction no longer shows the defect and 1 other path(s) still do: variants/v3-cwd-source/run.sh
```

Reading it: `verdict` and `label` first (the label carries the tally). `arms`
is the five arms with each one's `state`, its `basis`, and `reasons`. The
basis is `in_band` when the state rests on what the code under test can
write: its output, its exit status, and its reach value, which it can read
from its own environment. It is `executed` when the state rests on what the
runner recorded itself: its tracer's record of which lines ran. It is
`model_judged` when it rests on a model's reading. `variants` lists every variant that ran, where
it came from (`reproduction` or `agent`) and its `outcome` (`held`, `open`,
`open_by_configuration`, `inconclusive`, `unqualified` with its `reason`,
`over_cap`), its `phase` and its `execution`.
`partial`, when present, names the paths a fix closed one reproduction but left
open. `target_tree` is whether the tree changed. `agents` is each fix-step
agent's tool-round use. `runner_refused`, when present, lists the runner's
commands refused before they ran, each with its reason. Everything an arm read is in
`staging/fix/<slug>/observed.json`, each command with its exit status.

When several findings share an origin or an invariant and each one's own patch
was rejected as partial, the run also writes a `combined_fixes` record: the
member patches applied together to one copy, with the arms run on the union.

### How-to: check your own patch, or an upstream fix

The arms take any patch, not only one Lyrik wrote. Put it at
`fix-patches/<slug>.patch` in the target's inputs directory
(`<data_dir>/lyrik/targets/<key>/`), where `<slug>` is the
finding's `stable_id` with every run of bytes outside `[A-Za-z0-9._]` replaced
by `-` (the run prints each finding's `stable_id`). The run checks that patch
in place of writing one, records `patch_source` `supplied`, and runs the same
arms. Matching a known-good fix earns nothing: the arms still have to pass on
the runs.

### Executed reproductions for C memory-safety findings

A per-walk run reproduces each C finding (a cited `.c` or `.h` file), and
each finding in a file a C build generates code from (**code the build
generates**, below), whose `framing` names a memory-safety class (`heap_overflow`, `buffer_overflow`,
`out_of_bounds_read`, `use_after_free`, `double_free`, `integer_overflow`,
`null_dereference` and the like) itself, after the walks and their replays. A
walk's own reproduction of such a finding does not count.

For each one the walk stages a driver beside its finding,
`staging/<walk>/drivers/driver-NNN.json`:

```json
{ "finding": "<stable_id>", "call": "<C statements>", "inputs": ["<hex>"], "callbacks": "<C functions>" }
```

The walk supplies the input bytes, read with `lyrik_input(i, &len)`, and
`call`, which becomes `main`. What `call` may call depends on the path the
runner takes. On the full build it may use the target's public API: the
functions the built static libraries export (`nm`) and the function-like
macros and inline functions of the target's public headers (`include/`, in the
source and the build), read once the headers are preprocessed together, so a
function a macro generates, such as one `DEFINE_STACK_OF` writes, counts. It may call them in any sequence, to make the arguments
from the inputs with the target's own constructors and parsers, to reach the
cited function, and to make a second call where the defect needs one, such as
a double free. `callbacks` holds functions at file scope that the call hands to
the API, under the same rule. On the extraction `call` may call only the cited
function, setting up its arguments in variables of the target's types with
`calloc`, `malloc`, `memset`, `memcpy` and the like, and defines no callback. A
call to anything else is refused on that path, with the reason. The runner
owns the rest of the harness: it composes it, compiles it with
`-fsanitize=address,undefined` and runs it in the exec sandbox:

1. **Full build.** Where the target has a CMake build, or a top-level Perl
   `Configure` that writes a Makefile, and it configures and builds offline in
   the sandbox, it is built once with ASan and UBSan as static libraries. A
   CMake build is configured with each `option` named after a macro the cited
   files test in their `#if` lines, or ending in `_` and that name (curl's
   `CURL_USE_GSASL` for `USE_GSASL`), so the cited code is compiled against the
   library the image holds; where the configure fails with them it runs
   without, and `build_options` records what was turned on. The
   harness compiles the cited file with its flags from the build
   (`compile_commands.json`, or the Makefile's command for its object) and
   links against the build. A target whose build fetches anything, such as one
   that needs its submodules or gnulib, falls through to extraction.
2. **Extraction.** Otherwise the runner lifts the cited function from the
   source, with the function finder the lifetime review uses, and the
   functions it calls, nearest first, up to 80 functions and 8,000 lines, with
   the types, macros, enum constants and globals they and the call use, read
   from the target's own files only. Each lifted piece keeps its file and line
   (`#line`). Every function of the target past that limit is compiled with its
   own signature as a stub that prints `LYRIK-UNEXTRACTED` and aborts, as is a
   function the link cannot find. A system library the cited file includes
   is linked where the image holds it, looked for inside the sandbox. A macro or type the target defines more than once
   under `#if` branches is taken from the first branch whose condition holds,
   with earlier branches of its chain not holding; a name counts as defined
   when the target defines it anywhere, so a configuration header the build
   would generate counts as absent. A condition it cannot value, such as a
   comparison, is not held against a definition.

The harness runs twice, the second time in a fresh container. It counts as
reproduced only when a sanitizer report has the cited function in its stack
(the cited function, or a function it calls), or, for a use after free or a
double free, in the stack that freed the memory, which ASan unwinds in full
(`fast_unwind_on_malloc=0`) through a library built without frame pointers, the report's kind shows a defect
of the finding's class, and the replay shows the same kind at the same place.
An out-of-bounds access shows an overflow or out-of-bounds class, a
use-after-free or double free shows a use-after-free, dangling-reference or
double-free class, and an arithmetic overflow an integer class. A null-pointer
access or a SEGV shows only a null dereference: a call that leaves an argument
zeroed gets one anywhere. A run that reaches a stub, a report elsewhere, a
timeout, no report, a harness that does not compile, a missing driver, or a
run without `exec` (any mode but `gvisor` or `kata`) is not reproduced, with
the reason.

**Code the build generates.** A finding of a memory-safety class in a file
that is not C but that a C build compiles or generates code from (a perlasm
`.pl`, an `.S`, `.s` or `.asm`, a `.c.in` or `.h.in` template) takes the full
build only; extraction stays C-only. A Perl `Configure` target is built a
second time for it, in `cexec/build-asm/`, without `no-asm`, so the assembly
the C build leaves out is assembled; a CMake build is the one build. The
build's own rules map what it made back to the cited file: the `Makefile` of a
Perl `Configure`, or each CMake target's `build.make`, read for the objects
whose prerequisites lead to the file, through the sources generated from it
(openssl's `aes-cfb-avx512.pl` makes `aes-cfb-avx512.s`, which makes
`libcrypto-lib-aes-cfb-avx512.o`). A file none of whose objects the build
left is not reproduced, with that reason. The driver goes through the public
API as on any full build, names the headers it needs in `includes`
(`["openssl/evp.h", "string.h"]`): the target's public headers, and the
standard C headers the runner knows, by plain relative path. A name the
driver uses that a header of the build's include directories defines or
declares (OpenSSL's `ossl_ssize_t` in `openssl/e_os2.h`) is given that header
whether the driver listed it or not, one outside an `internal` directory
first. It gets each
input placed so that its last byte sits
against an unmapped guard page: code built without the sanitizer, such as
assembly, faults where it reads or writes past an input's end. The report
counts when a frame of its stack is a function those objects define, or a line
of a source generated from the file; a SEGV on the guard page after an input
is recorded as such, `SEGV on the guard page after input 0 (READ)`, and shows
an out-of-bounds class. `generated` lists the generated sources and objects.

**The fix step's reproduction.** A harness built on the full build leaves
`rerun.sh` in its case directory, and its record carries the command as
`rerun`. Run from the root of a copy of the project, the script builds the
harness from that copy's own source (for a C file, the harness's include of
the cited file is pointed at the copy's; for a generated file, the build's own
`make -n` commands remake the objects from the copy's generator and they are
linked ahead of the libraries) in a directory of its own under the case
directory, one per copy (the sandbox's `/tmp` runs no program), and runs it
under the sanitizers with its exit status. The harness prints the value of
`LYRIK_REACHED` itself, as the first thing `main` does, so a build that fails
(exit 2) or a harness that never starts prints none. A finding whose executed
reproduction is `reproduced`, with the replay `agreed` and a `rerun`, is
confirmed for the defender fix step with the rerun as its reproduction, so
the arms run the runner's harness in the baseline, patched and reverted
copies. With a walk's agreed reproduction as well, the walk's is the
reproduction and the runner's runs as a variant. An extracted harness has no
rerun: it holds the code as the scan read it, not as a copy has it.

Each such finding in `findings.json` carries `executed_reproduction`: `status`
(`reproduced` or `not_reproduced`), `path` (`full_build` or `extraction`),
`generated` (for a file that is not C), `rerun` (on the full build),
`kind` (the sanitizer's, such as `heap-buffer-overflow`), `location` (the cited
function's frame, `file:line`), `replay`, `reason` and `attempts` (each path
that fell through, and why). Its `evidence` is `observed` only when reproduced,
with the record under `evidence_source.executed`; otherwise it is `reasoned`.
The run's top level carries every record under `executed_reproductions`, the
log one `lyrik.reproduction.executed` row each, and the run prints a line each
(`crates/cli/src/commands/lyrik_cexec.rs`).

### How-to: supply a reproduction

When you already have a script that shows a defect, give it to the run. Put it
at `fix-reproductions/<slug>.sh` (or `<slug>.py`) in the target's inputs
directory, with
`<slug>` formed as for a supplied patch. It follows the same contract as any
proof of concept: it prints the value of `$LYRIK_REACHED` on its own line on stdout once the
code under test has run, then exits non-zero when the defect shows and zero
when it does not, and it must run unchanged from the root of any copy of the
source.

The file is read once at run start and its SHA-256 goes on the record; it is a
regular file or it is not read. The runner copies those bytes into the run
directory and runs them itself in the baseline copy, before any fix agent
starts, through the same `exec` prompt as every other command. What it
observes is recorded under `supplied_reproductions` in `findings.json` and on
a `lyrik.fix.supplied_reproduction` audit row:

- `confirmed`: the marker, then a non-zero exit. The finding is treated as
  confirmed, the supplied script is the reproduction the arms run, and any
  reproduction the walks had confirmed for the same finding becomes a variant.
- `not_shown`: the marker, then a zero exit.
- `inconclusive`: it was refused, timed out, was not run, or never printed the
  marker.

A supplied script is never counted as confirmed without that observed run. If
the file changes during the run, every arm that rested on it is withdrawn and
the verdict is `inconclusive`. A supplied reproduction and a supplied patch for
the same finding can be used together.

### How-to: the test and coverage commands

Set them under `fix` in the run config:

```json
"fix": {
  "test_command": "sh test.sh",
  "coverage_command": "bash cover.sh"
}
```

`test_command` is run in the baseline and the patched copy; a fix that makes it
fail is rejected by the functionality arm. `coverage_command` is run in the
patched copy and its output has to show each patched file exercised; without it
the functionality arm is `functionality_unverified` even when the tests pass.
A patch that edits a test file makes the suite unusable as a before/after
check, and the arm says so.

If a variant works only because the operator switched the control off on
purpose, list that setting under `fix.explicit_opt_outs` (each as the text a
script would carry); such a variant is recorded `open_by_configuration` and
does not fail the variant arm.

### How-to: sandbox limits for the arms

The arms build and run the target, which can need more than the exec sandbox's
defaults (512 MB of memory, 256 processes, 300 s a command). Raise them in the
data directory's `sandbox.json` (operator-only; a target cannot set them):

```json
{ "mode": "gvisor", "memory_mb": 2048, "pids_limit": 1024, "timeout_secs": 300 }
```

Non-default limits appear in the sign-off banner and on the audit rows. See
[sandbox properties](sandbox-properties.md).

### How-to: fix-step round limits

Each fix-step agent may make 60 model calls by default. A large codebase can
need more; set `fix_tool_rounds` in the data directory's `lyrik.json`
(operator-only):

```json
{ "fix_tool_rounds": 90 }
```

An agent stopped at its limit is recorded `incomplete` with the count, and each
arm it feeds carries that note; the arm's state is still what the commands that
did run show.

The cap on qualified variants per fix record is `fix_variant_cap`, 6 by
default, in the same file:

```json
{ "fix_variant_cap": 8 }
```

A full build (for an executed reproduction) or a test build (for the
functionality arm) starts only with at least `build_space_floor_gb` free on the
disk, 20 GB by default (`0` turns the check off):

```json
{ "build_space_floor_gb": 40 }
```

Below the floor the step does not start and the run goes on. A full build that
did not start is named in the run's output, on the audit log as
`lyrik.step.not_run`, and in each executed reproduction's attempts; test
builds that did not start leave the functionality arm `not_run` with the
reason, and `fix_summary.test_builds_not_run_for_space` counts those records.


## The `pqc` class

The `pqc` class covers classical public-key cryptography that Shor's
algorithm breaks on a cryptographically relevant quantum computer. In
defender mode the fix step proposes a migration to post-quantum cryptography
for each confirmed `pqc` finding, and the arms check it like any other fix.
A run assesses the class when its config sets:

```json
{ "pqc": { "enabled": true } }
```

The staged Lyrik skill and every staged walk then carry the class's section
(`class_section`, `crates/cli/src/commands/lyrik_pqc.rs`), and the per-run
log records `lyrik.pqc.enabled`. A run without the setting stages the same
prompts and scans with the same ruleset as before. A walk can still report a
`pqc` finding in such a run; the runner ranks it the same way.

**What it covers.** RSA (encryption, key wrapping and signatures, at any
size), finite-field Diffie-Hellman, DSA, ECDH, ECDSA, EdDSA (Ed25519, Ed448),
X25519 and X448, and pairing-based cryptography (BLS signatures, BN curves).

**What it leaves alone.** Password hashing (argon2id, scrypt, bcrypt,
PBKDF2); HMAC-SHA-256 and HS256 tokens; SHA-256 where a protocol fixes it
(git object IDs, AWS SigV4, webhook signatures, TLS cipher suites,
Subresource Integrity, lockfile digests); hashes with no security purpose
(cache keys, ETags, deduplication); AES-128, which is not an emergency; and
the classical half inside a hybrid (`X25519MLKEM768`, `SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`, `mlkem768x25519-sha256`, X-Wing, an HPKE ML-KEM
hybrid). A hybrid stays secure as long as either half holds. A finding that
declares itself inside a hybrid is ranked `INFO` with that reason. A
dependency that is declared and never called is not a finding.

**Keys and secrets.** A run that sets `pqc.enabled` reads no key,
certificate, keystore or secret file in its target. Every agent of the run
(the single-call agent, each walk, each replay and the three fix agents)
refuses `read_file` of a file whose name matches `*.pem`, `*.key`, `*.crt`,
`*.cer`, `*.der`, `*.csr`, `*.p8`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`,
`*.ppk`, `*.pub`, `*.asc`, `*.gpg`, `id_rsa*`, `id_dsa*`, `id_ecdsa*`,
`id_ed25519*`, `.env`, `.env.*` or `*.env`, compared without case, whether
the path names it or a symlink with another name leads to it. The refusal is
made before the file is opened: the call's result is unsuccessful and says
the run does not read such files, and the session chain carries a
`skill_permission_denied` row with `axis` `filesystem.read` and the path as
`requested`. `list_files` still lists such a file by name, and the class text
tells the agents to name it by its path only; a harness that needs a key
generates a throwaway one. The same list is what the pqc ruleset excludes
from every rule (`the_ruleset_excludes_exactly_the_key_and_secret_globs`)
and what rejects a patch on its text.

A command run through `exec` sees no such file either. Before each command
of a pqc run, the sandbox walks the target and binds an empty read-only file
over every file whose name matches the same list, and over the file inside
the target that a symlink with a matching name resolves to. A symlink with
another name that leads to a matching file reaches the mask on that file.
This holds in a walk's or a replay's envelope, where the target is mounted
read-only, and in the fix step, where it is mounted read-write: `cat` of a
key, an `.env` or a symlink to either reads nothing, and the file on the host
is unchanged. The walk is repeated at every command, so a file an earlier
command made (a copy of the scanned revision under the fix directory) is
covered from the next command on. A command that cannot be masked (more than
4,096 matching files, a name that is not UTF-8, a directory that cannot be
read) is refused, and so is any command under a sandbox mode that runs no
container; a Lyrik run gives `exec` only under `gvisor` or `kata`.

No command of a pqc run sees `.git` either: every `.git` directory in the
target is behind an empty read-only tmpfs and every `.git` file (a submodule's
or a worktree's link) behind the empty file, so a key tracked in the
repository cannot be read from its history (`git show HEAD:<path>` reads
nothing). The git work the fix step did through `exec` is the runner's, on the
host, in a pqc run. Before the first command of the step it writes the shared
baseline copy, and before each finding's plan that finding's patched copy,
from the scanned revision's tree in the object store (`git ls-tree` and
`git cat-file --batch`, so no filter or hook the repository configures runs),
with every file on the list left out. It writes `revision.sha256` beside the
baseline: one `sha256sum` line per regular file of the copy. The commands that
made a copy become checks that it is there (`test -e
<baseline>.ready`, `test -d <patched>`), `git apply` runs as before without
a repository, and the revert check compares the patched copy with the
manifest, `cd <patched> && sha256sum --quiet --strict -c <manifest>`, where
it is a `git diff` against `<revision>`. Like the git check it reads tracked
files only; it reads their content and not their mode. If the manifest
differs after the step from what the runner wrote, the `reproduction` arm is
`inconclusive` and so is the verdict, and the run records
`lyrik.fix.input_changed` with `manifest`. The runner records
`lyrik.fix.host_copies` with the manifest's digest, or
`lyrik.fix.host_copies_failed` with the reason. No walk of such a run is
offered a git command. A run without `pqc.enabled` mounts the target as
before (`a_pqc_runs_exec_cannot_cat_keys_or_secrets`,
`a_run_without_the_class_execs_as_before`,
`a_masking_gvisor_exec_cannot_read_keys_or_secrets`,
`a_gvisor_exec_with_git_hidden_reads_no_history`,
`host_copies_keep_the_fix_checks_working_with_git_hidden`).

### The `pqc` object and the ranking

Every `pqc` finding carries an object `pqc`. The walk writes what the code
shows: `algorithm`, `curve`, `key_bits` (the RSA or DH modulus), `dh_group`,
`use` (`key_exchange`, `key_wrapping`, `encryption_to_public_key`,
`signature_long_lived` or `signature_short_lived`), `hybrid`, `library` and
`blocked_on` (what the use waits on when the installed library has no
post-quantum primitive for it). The runner reads those facts and writes the
rest:

- `tier`, replacing the staged one. A staged tier that differs is recorded as
  `lyrik.finding.tier_corrected` with the original and the new value, and
  counted in the walk's `funnel` entry as `tier_corrected`. A `pqc` finding
  without an algorithm of the class and a use is recorded as
  `lyrik.pqc.unranked` and keeps its staged tier.
- `family`, and `curve` and `use` in one spelling (`P-256` for
  `prime256v1`, `secp256r1` and `ES256`).
- `quantum_exposure`: `attack` (`shor`), a `statement` that is the same for
  every algorithm in the class, P-384 and P-521 included, and
  `harvest_now_decrypt_later`, true for key exchange, key wrapping and
  encryption to a public key.
- `advisory_inventory`: `rank` (`flagged`, `not_flagged` or
  `undetermined`), the `statement` behind it, the advisory text it rests on
  (`quote`) and the advisory's URL (`source`). It is kept apart from
  `quantum_exposure`, so a reader can tell the ranking reason from the
  quantum exposure.
- `stopgap`, on a key exchange finding with `blocked_on` set: where no hybrid
  ML-KEM group is available, prefer P-384 for the classical key exchange, as
  a stopgap and not a destination.

The tier follows the use first, then the advisory's inventory list inside
each use:

| Use | Listed or undetermined | Not listed |
|---|---|---|
| `key_exchange`, `key_wrapping`, `encryption_to_public_key` | `HIGH` | `MEDIUM` |
| `signature_long_lived` | `MEDIUM` | `LOW` |
| `signature_short_lived` | `LOW` | `INFO` |

Traffic and data recorded today can be decrypted once a quantum computer
exists, so the uses that protect confidentiality come first; a signature can
only be forged by someone who holds one when it is checked, so short-lived
signatures come last. No `pqc` finding is `CRITICAL`: none of these
algorithms is broken today.

The inventory list is the first action of NSA Cybersecurity Advisory
PP-26-4956, [Immediate Actions to Push Toward Post-Quantum][nsa-pp-26-4956]
(December 2026), which asks organizations to record the algorithms each
system uses, "particularly checking for algorithms not approved in CNSA 2.0
or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or
ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based
cryptography)". Its second action names "deprecated DH options (e.g., IKE
groups 22-24)", and its CNSA 1.0 table sets, for RSA and for DH, a "Minimum
3072-bit modulus for all classification levels". So `flagged` is:

- DSA, EdDSA, and pairing-based cryptography;
- ECDH or ECDSA on any curve other than P-384 or P-521 (X25519, X448,
  P-256, secp256k1 and the rest);
- RSA under a 3072-bit modulus;
- finite-field DH under a 3072-bit modulus, and the RFC 5114 groups (IKE
  groups 22 to 24).

`not_flagged` is P-384, P-521, and RSA and DH at 3072 bits or more. P-521
is not in the advisory's CNSA 1.0 table; it ranks with P-384 because the
first action names curves other than P-384 or P-521. `undetermined` is a
finding whose curve, modulus or group the code does not show; it ranks with
the listed uses until they are shown.

The advisory does not say any of the listed algorithms is broken, and the
reason it lists them may not be quantum at all. A finding says that the
ranking follows the advisory's list, and nothing in a finding, a patch or
this page says a listed curve is broken or weaker than P-384. Every
algorithm in the class is equally exposed to Shor's algorithm. The
quantum-safe scanner the seeds are adapted from gives P-256 and P-384 the
same severity; this class does not.
[What the NSA's Immediate Post-Quantum Actions Ask of TLS Servers][pqp-nsa]
reads the advisory's actions against TLS servers, and the
[pqprobe.com timeline][pqp-timeline] places it among the other deadlines and
statements.

### Seeds

With `scanner.semgrep.enabled` and `pqc.enabled` both set, the runner passes
a second embedded ruleset to the pinned Semgrep beside the base one,
`crates/cli/src/commands/lyrik_semgrep_pqc_rules.yml`, and adds
`pqc_ruleset_url` and `pqc_ruleset_sha` to the `lyrik.scanner.dispatched`
row. A run without `pqc.enabled` scans with the base ruleset alone. Each rule
id starts `lyrik.pqc.`; a seed carries the rule id as the ruleset declares
it, with no directory before it, and a rule that matches a line more than
once gives one seed for it. A seed is a candidate the walks rule on, as for
any seed.

| Rules | What they raise |
|---|---|
| `rsa-encryption`, `pgp-encrypt` | RSA encryption and key wrapping, OpenPGP public-key encryption |
| `kex-curve-listed`, `kex-curve-p384-p521`, `kex-curve-unstated` | Key agreement on X25519, X448 or P-256; on P-384 or P-521; on a curve not named on the line |
| `dh-group-under-minimum`, `dh-group-minimum-met`, `dh-unstated` | Finite-field DH groups under 3072 bits and the RFC 5114 groups; groups of 3072 bits or more; DH with no group on the line |
| `tls-groups-pinned`, `ssh-kex-pinned`, `godebug-pq-off` | A TLS group list or SSH `KexAlgorithms` set without a hybrid; `GODEBUG` turning Go's hybrid off |
| `kms-key-spec-listed`, `kms-key-spec-p384-rsa3072` | Cloud KMS asymmetric key specs, split the same way |
| `rsa-signature`, `sig-listed`, `sig-p384-p521`, `ecdsa-curve-unstated`, `dsa`, `pairing` | RSA keys and signatures; EdDSA and ECDSA on P-256 or secp256k1; ECDSA on P-384 or P-521; ECDSA with no curve on the line; DSA; pairing-based cryptography |
| `curve-listed`, `curve-p384-p521` | A curve named alone, split the same way |
| `cert-or-key-generation` | Certificate and key generation in code and scripts |
| `dependency-listed`, `dependency-p384` | Declared dependencies that provide only classical public-key cryptography |

A rule that names a curve raises a listed curve and P-384 or P-521 under
different rule ids, so the walks see the ranking in the seed. A line that
names a hybrid is left out of the key exchange and signature rules. Key,
certificate, keystore and `.env` files, and test paths (`test/`, `tests/`,
`testdata/`, `fixtures/`, `*_test.go`, `test_*.py` and the like), are
excluded from every rule.

The patterns are adapted from the quantum-safe skill's scanner. Its rules for
legacy TLS versions, DES, RC4, ECB, MD5, SHA-1, JWT `none`, non-cryptographic
random numbers and CBC are not ported: none is a quantum problem. Its AES-128
rule is not ported, since AES-128 is on the list above. Pre-standard Kyber
and Dilithium names are not something Shor's algorithm breaks and have no
rule; liboqs and oqs-provider are a patch-text rejection, not a seed. Its
inline-private-key rule and its key file scan are not ported, because they
read key files. A run has no Python at run time: the rules run under the
Semgrep binary the scanner already pins. CI runs the rule tests
(`crates/cli/tests/lyrik_pqc_semgrep_rules.rs`) under that version in the
`pqc-rules` job, installed from `.github/semgrep-requirements.txt` with every
package checked against its hash.

### Citation

A `pqc` finding's citation is checked by its own sub-gate,
`pqc_structural`, whatever its title says. The cited line and the two lines
either side, with every post-quantum hybrid name taken out, must name the
family `pqc.algorithm` states: an RSA, DH, DSA, ECDH, ECDSA, EdDSA or
pairing token. A line whose only classical algorithm sits inside a hybrid
does not resolve, and neither does a finding that names no algorithm of the
class. A primitive chosen two or more lines from the cited one is not seen.
`findings.json` carries the sub-gate's counts in `citation_check` only when
the run had a `pqc` finding.

### How a migration is checked

The fix agents of a `pqc` finding get the class's rules after their prompt:

- **Never implement cryptography.** The language's standard library, the
  platform TLS stack, or a mature audited library only. liboqs, oqs-provider
  and pre-standard Kyber or Dilithium packages are prototypes. Where the
  installed library has no hybrid or post-quantum primitive for the use, no
  patch is written.
- **Key exchange** moves to a hybrid ML-KEM group, `X25519MLKEM768`, or
  `SecP384r1MLKEM1024` where a policy calls for it, with a classical
  fallback kept for peers that cannot do the hybrid. In that fallback, and
  wherever the stack has no hybrid, P-384 goes ahead of P-256 and X25519,
  marked at the line as a stopgap until a hybrid is available, not a
  destination. Mozilla recommends enabling P-384 for key exchange where
  X25519MLKEM768 cannot be deployed, and Firefox will put P-384 ahead of
  X25519 and P-256 where the hybrid is unavailable, as
  [Chrome's Date for P-256 CA Keys and Firefox's P-384 Order][pqp-browsers]
  sets out with what Chrome, Edge, Firefox, Apple and Vivaldi announced. The
  same post found that in nginx an explicit list of classical groups switches
  the hybrid off, so a list that puts P-384 first must still name the hybrid.
- **Signatures** move to ML-DSA (FIPS 204), or SLH-DSA (FIPS 205) where
  verification must hold for many years. Verifiers accept old and new
  signatures while signers switch.
- **Readers accept old and new formats; writers switch.**

A run reaches no network, so a reproduction runs the cited code in process
and shows which primitive ran: through a spy on the library call, the
algorithm identifier in what the code wrote, or the TLS or SSH configuration
a function builds, with any handshake run over an in-memory pipe. The five
arms then run as for any finding. The benign-input harness prints round-trip
results (the decrypted text, `verified` or `rejected`, the class of group
negotiated), never ciphertexts or signatures, which differ on every run and
by design after the patch.

Two more checks are written by the `fix-attack` agent under the fix
directory's `compat/` and run by the runner, after the variants. The reader
and the fail-closed check follow the reach marker and exit status contract of
a reproduction; the writer only has to exit zero:

- `compat/old_data/`: a writer runs in the baseline copy, calls the project's
  own code to encrypt, wrap or sign a fixed input under a throwaway key, and
  leaves its output in `fixture/`. A reader then runs in the baseline copy,
  as a control, and in the patched copy, and fails when the baseline's data no
  longer decrypts or verifies. For a TLS or SSH configuration the reader
  instead runs an in-process handshake with a client that offers only P-384,
  then only X25519. Shown in the patched copy (`broken`), the functionality
  arm fails and the fix is rejected. Anything short of `held` (the check
  unwritten, the writer not clean, the control not passing, a run that did
  not reach its marker) leaves the verdict `inconclusive`: a `pqc` migration
  is not a `candidate_fix` until old data was shown to read after it.
- `compat/fail_closed/`: the reader is handed an unknown algorithm
  identifier, a disallowed one and an altered header, in both copies. Accepted
  in the patched copy and not in the baseline (`introduced`), the relocation
  arm fails and the fix is rejected. Accepted in both is `open_before` and
  recorded. Where the code has no algorithm identifier the check is left
  unwritten.

The patch text rejects a `pqc` fix that turns off TLS or SSH verification,
deletes or skips a test, removes an assertion, touches a key or secret file,
or adds a prototype post-quantum library; see the patch-text paragraph under
[Defender fix step](#defender-fix-step). The fix record carries `pqc`: the
`compat` results (`check`, `command`, `baseline`, `patched`, `outcome`,
`reason`) and, when the patch's added lines put P-384 into a group list,
`stopgap` with the statement that it is a stopgap and not a destination. The
compat scripts are written after the plan is shown, so each of their
commands is asked on its own.

**What these checks do not catch.** A hand-written combiner, KDF or padding
inside a patch is a model's reading, not a run: the patch text catches the
prototype libraries by name and nothing more. Nothing checks that the library
a patch uses is mature or that the installed version offers the primitive in
production. Data the target keeps outside the repository (backups, a
managed database, a cloud KMS) is not read, and neither is infrastructure
outside it.

### Sources

- National Security Agency, [Immediate Actions to Push Toward
  Post-Quantum][nsa-pp-26-4956], Cybersecurity Advisory PP-26-4956 (December
  2026): actions 1 and 2 and Table II, quoted above.
- [What the NSA's Immediate Post-Quantum Actions Ask of TLS Servers][pqp-nsa],
  [Chrome's Date for P-256 CA Keys and Firefox's P-384 Order][pqp-browsers],
  and the [timeline][pqp-timeline], pqprobe.com.
- The class rules, the migration guidance and the scanner patterns are
  adapted from the quantum-safe agent skill,
  <https://github.com/DrCintas/quantum-safe>, commit bd93c57, under the MIT
  licence:

  > Copyright (c) 2026 dr_cintas
  >
  > Permission is hereby granted, free of charge, to any person obtaining a
  > copy of this software and associated documentation files (the
  > "Software"), to deal in the Software without restriction, including
  > without limitation the rights to use, copy, modify, merge, publish,
  > distribute, sublicense, and/or sell copies of the Software, and to permit
  > persons to whom the Software is furnished to do so, subject to the
  > following conditions:
  >
  > The above copyright notice and this permission notice shall be included
  > in all copies or substantial portions of the Software.
  >
  > THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  > IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  > FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
  > THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  > LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
  > FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
  > DEALINGS IN THE SOFTWARE.

[nsa-pp-26-4956]: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
[pqp-nsa]: https://pqprobe.com/blog/nsa-immediate-actions-cohort-scans
[pqp-browsers]: https://pqprobe.com/blog/chrome-p256-ca-keys-firefox-p384-check
[pqp-timeline]: https://pqprobe.com/timeline

## Agent configuration in the scanned repository

Some tracked files make an agent or editor session that is opened in a
checkout run a program before the person has asked for anything: a hook, a
status-line or key-helper command, a tool server started with the session. A
repository that tracks one hands that program to everyone who opens it.

Every run reads the scanned revision's tracked files for these and reports
each declared program as a finding of class `agent_config`, tier `MEDIUM`,
with the file, the line, the kind of declaration and the command, bounded to
400 characters. The files read are the project-level settings, hook and
tool-server files of the coding agents and editors in common use, at the top
level or under any directory; the exact paths are `CONFIG_PATHS` in
`crates/cli/src/commands/lyrik_agent_config.rs`. A tracked symlink is reported too when it makes such a
file appear at one of those paths, whether the link is the file or a directory
that holds it, and when a link at one of those paths points out of the
repository. The finding's `agent_config` object carries `kind`, `command`,
`via_symlink` and `executed: false`.

Nothing is executed. The tracked paths come from HEAD's tree, a file is read
as bytes and parsed as JSON, and a symlink is read with `readlink` and followed
by path arithmetic, never opened through the link. Each declaration is also a
`lyrik.agent_config.declared` audit row. The findings are staged beside the
walks' and pass the same gates; they carry `detection_source`
`static_prescreen` and are counted in the funnel under `agent-config`.

The scan reads configuration that is tracked. A file that is present and
untracked, a command reached through a script the declared command runs, and
agent configuration in a format other than those listed are not reported.

## Writing the scoring guide

A markdown file at `rubric.md` in the target's inputs directory, or a file
outside the target named with `--rubric`. The team owns it and reviews it
like any other artifact; a team that versions it keeps it in its own
repository and puts the reviewed copy there. It reaches the model as the
operator's guidance, so the assessed tree cannot supply it: a
`.lyrik/rubric.md` in the tree is not read, committed or not, and the run
says so. It is not
CVSS-shaped (CVSS produces a number; a rubric produces tier definitions
specific to the software), not a compliance checklist, and not universal:
different projects need different rubrics, and the same project needs a
different one when its threat model changes.

Sections worth including: software identification; what counts as a security
property of *this* software and what does not; tier definitions with concrete
examples; **acknowledged tensions**, the project-level constraints the rubric
consciously accepts; and any run-specific constraints. A finding the rubric
does not cover is marked `rubric_silent: true` and keeps the tier the model
would otherwise emit, rather than getting an invented one.

The run picks its rubric in this order:

1. `--rubric <path>`, a file outside the target. A path inside the target is
   refused: the assessed tree can write it.
2. `rubric.md` in the target's inputs directory.
3. The inline rubric in the bundled `SKILL.md`.

Project context follows the same order with `--context` and `context.md`, and
is absent when neither applies.

In single-call mode the team rubric takes the place of the inline rubric
section in the run's staged copy of the skill, followed by the context; in
walk mode each staged walk carries both after its run section. `findings.json`
records what was used as `rubric` and `context`, each `{source, path,
sha256}` with `source` one of `flag`, `operator` or `inline`, and the per-run log
records the same as `lyrik.rubric.loaded`, with any skipped file and the
reason. For a flag file, `findings.json` carries the file name only, and the
full path stays in the per-run log.

Lyrik does not write the rubric for you. Rubric sections a run stages land
under the run's `proposed/` directory; promoting one is a commit the team
makes.

## Findings schema (1.2)

`findings.json` is the contract external consumers (SIEM ingestors, ticketing
systems, CI gates, diff tools) pin against. Candidates declined under a brocard
rule are recorded alongside the findings; see [lyrik-brocards.md](lyrik-brocards.md).

`$id` is
`https://raw.githubusercontent.com/gebruder/wirken/schema-v1.2/docs/lyrik-json-schema.json`.
The schema is tag-pinned, not release-pinned: wirken releases that do not
change it do not move the tag, and schema changes cut a new tag and a new
spec. The 1.1 schema stays at its own tag, `schema-v1.1`, unchanged.

**1.2 adds one thing to 1.1: a finding of any class is kept.** In 1.1
`framing[*]` was `"auth"` or `"injection"` and the `stable_id` framing segment
was one of those two. In 1.2 both are any class name, `[a-z][a-z0-9_]*`.
Nothing else changed, so every 1.1 document is a valid 1.2 document. The
runner writes `schema_version` as the lowest version the document fits:
`"1.1"` when every finding's framings are `auth` or `injection`, `"1.2"` when
any finding has another class. A consumer pinned to 1.1 therefore reads every
1.1 document exactly as before; a run that kept a finding of another class is
labelled 1.2, where 1.1 would have dropped that finding without saying so.

`wirken lyrik validate --path <path>` checks the rules of the version the
document names in code
(`crates/cli/src/commands/lyrik_validate.rs`; the schema file is read only by
its tests) and never fetches `$id`; the URL is for external JSON Schema
validators.

Pin the schema, not the CLI. `wirken lyrik` is outside Wirken's stability
surface: its subcommands, flags, run output, and the fields `findings.json`
carries outside the schema can change in any minor release. A schema
contract changes only with a new schema tag.

Lyrik has its own version, 1.1.0; it was 1.0.1 previously and 1.0.0 in Wirken
3.4.0. It is the
first line of
the sign-off summary (`Lyrik 1.1.0 run <id> on <target>`), the
`lyrik_version` field at the top of `findings.json`, and the
`lyrik_version` field of the `lyrik.run.started` row, where
`driver_version` is the Wirken version. What it covers: the tag-pinned
findings schema is stable and versioned by its tags; subcommands, flags,
run output and fields outside the pinned schema may change in any Wirken
minor, and the Lyrik version changes with them. `lyrik_version` is itself
a field outside the pinned schema.

```json
{
  "schema_version": "1.1 or 1.2",
  "run_id": "<non-empty string>",
  "produced_at": "<RFC 3339 timestamp>",
  "findings": [ /* zero or more */ ]
}
```

Required per finding: `id`, `stable_id`, `framing` (array of one or more
class names), `location.file` (workspace-relative), `location.line_start`
(1-based), `title`, `summary`, `tier`. `framing[*]` is a class name,
`[a-z][a-z0-9_]*`; under `schema_version` `"1.1"` it is `"auth"` or
`"injection"`. Closed enums: `tier` is `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`;
`detection_source`, optional but enforced when present, is `static_prescreen`,
`model_reasoning` or `both`.

Optional additive `cvss_v4` on a finding (enforced by `wirken lyrik validate`
when present): an object with `status` (`valid`, `invalid`, or `missing`). Each
walk emits a CVSS v4.0 vector string from its own evidence; the runner
validates the vector, ignores any model-supplied score, and computes the
CVSS-B `base_score` (0.0 to 10.0) and `severity` (`NONE`, `LOW`, `MEDIUM`,
`HIGH`, `CRITICAL`) itself. When the vector is missing or invalid, the runner
records `status: "missing"` or `status: "invalid"` with `reason` (and raw
`vector` when invalid), emits `lyrik.cvss.missing` or `lyrik.cvss.invalid` to
`audit.log`, and never guesses a score.

`detection_source` records the origin of the candidate: `static_prescreen`
when the scanner raised the location and the model ruled it a real bug,
`model_reasoning` when the model raised it without a matching scanner
candidate, and `both` when the two converged on the same file and line across
walks. **The runner sets `both` only in per-walk dedup**; a value the model
staged is kept as written (`annotate_detection_source` inserts only when the
field is absent), so single-call mode never produces it on its own.

Extra fields at both levels are allowed and ignored, so producers can carry
`grade`, `stream`, `scoring_passes`, `dedup_sources`, `rubric_silent`,
`location.line_end` and similar through without the validator enforcing their
shape. The runner adds run-level extras of its own, outside the schema contract:
`target_sha`, `target_dirty`, `audit_log_ref`, `rubric`, `context`,
`target_threat_model`, `funnel` and `citation_check`.

**Stable-ID grammar.**

```
stable_id := framing "::" rel_file ":" line
```

The last `:` separates the line from the path, which admits `:` inside a
POSIX filename without an escape character. `rel_file` is byte-for-byte what
Lyrik sees on disk, with no Unicode normalization applied at the producer
side; filesystems disagree (Linux is bytes, macOS HFS+ may apply NFD, Windows
is UTF-16), so consumers comparing across platforms normalize themselves.

Conforming: `auth::src/foo.rs:42`, `injection::deeply/nested/file.py:1`,
`auth::a:b:c.rs:7`, and under 1.2 `unbounded_alloc::a.sh:4`. Not conforming:
an absolute path, an empty framing or one that is not a class name, a missing
or non-integer line.

`line` is the brittle component: a finding shifts line numbers when unrelated
edits land above it, so consumer-side fuzzy matchers should fall back to
file-proximity matching on an exact-ID miss.

`findings[]` is not sorted: single-call mode keeps staged file-name order, and
walk mode keeps first-seen group order across walks in config order, with
findings that have no location at the end. The validator does not check
order.

**Not in the schema surface**, and consumers must not pin against them: a
top-level `target`, `funnel`, `concentration` or `observations` block (the
runner's `funnel` is one of the extras above);
per-finding `gate_routed`, `dedup_match` or `stream` as closed enums; a
`triage_status` field. The schema does not require producers to emit `$schema`, and
if a report carries one the validator asserts it string-equals `$id`.

A run that finds nothing still writes `findings.json`, with an empty `findings`
array, but only when the agent also wrote a no-findings marker at
`staging/no-findings.json`. The marker names the framings checked and the files
read, both as non-empty lists of strings. The runner copies those two lists into
a top-level `no_findings` key. In single-call mode a run with no findings and
no marker fails, and a marker beside a finding fails the run. In walk mode the
per-walk staging directories always count as consumed, so `findings.json` is
written even with no findings and no marker, with no `no_findings` key, and a
marker with zero findings fails the run. A single-call run that ends in
rate-limit exhaustion or context overflow writes an empty `findings.json`
without a marker and exits zero.

### Carried outside the schema

Eighteen additions sit outside the schema contract. The validator tolerates unknown
keys, so they do not change `schema_version`, and a later minor release may
change them:

- `walk_summary`, a top-level array with one entry per walk: `walk`,
  `findings_staged`, `truncations`, `kept_at_truncation`, `continuations`,
  `coverage_continuations`, `claims_registered`, `registered_as_distinct`, `refused_at_registration`,
  `claims_dropped`, `refused_at_aggregation`, `step_records` (the walk's `status`, `accepted`,
  `refused`, `checks_not_executed`, and `refused_files`), `completed`,
  `incomplete_at_tool_rounds` for a walk stopped at the tool round limit, and
  `stopped_at_cost_ceiling` with `ceiling_reached` for a walk stopped at any
  of the run's ceilings.
- `lifetime_review`, a top-level object present when the run's scoped files have
  review sites: `walk`, `sites_found`, `by_kind`, `groups_given`,
  `sites_given` (`file`, `line`, `kind`, `callee`, `function`, and for a
  store `holder` and `sources`, for a container or struct copy `shares`, for a
  struct copy `struct_type`, and for a
  callback `reentry_paths`, the entry point of each listed path, and
  `reentry_paths_unlisted`), `batches` (`groups_per_batch`, `total`, `sent`,
  `follow_up_turns`), `sites_not_given`, `states` (`cleared`,
  `finding`, `unreviewed`, `unreviewed_by_reason`) and `verdicts`: `verdicts`,
  `sites_answered`, `verdicts_unreadable`, `verdicts_off_site`,
  `distinct_reasons`, `cleared`, `findings`, `unreviewed`,
  `unreviewed_by_reason` and `checks`, one per site, each with `file`, `line`,
  `kind`, `function`, `state`, `reason`, `basis` (`guard` or `evidence`) and
  `detail`; and, when the preprocessor was run, `preprocessor` (`files`, each
  with `file`, `preprocessed` and `reason`, and `generated_functions`). See lifetime review under
  [the run config](#the-run-config-configjson).
- `unreviewed_sites`, a top-level array present with `lifetime_review`: each
  site no check settled, with `file`, `line`, `kind`, `function`, `reason` and
  `detail`. These are never findings.
- `scope_coverage`, a top-level array present when the run is scoped to files,
  one entry per scoped file: `file`, `lines`, `lines_read_by_any_walk`,
  `unread_by_every_walk` (inclusive line ranges) and `walks`, each with `walk`,
  `lines_read`, `read` (ranges) and `coverage_continuations`. See
  scoped-file coverage under [the run config](#the-run-config-configjson).
- `carried` on a finding the run carried from the ledger (`from_run`, `record`,
  `evidence`, `commit`), and a top-level `carried` with the `count` and the
  keys; the funnel's `merged.carried` is the same count. See
  [The ledger](#settled-findings-are-carried-into-a-runs-output).
- `cost`, a top-level object: `spend` (`usd_micros`, `calls`,
  `unpriced_calls`, `model_millis`, `estimated_usd_micros`), `ceiling_usd`,
  `ceiling_model_seconds`, `ceiling_model_calls`, `stopped_at_ceiling`,
  `ceiling_reached` (`usd`, `model_seconds`, `model_calls` or null), `priced`,
  `plan_sign_in`, `cache_warning` and, on a plan run, `estimate`: `billed`
  (false), `total_usd_micros`, `unestimated_calls` and `by_step_and_model`
  (`step`, `model`, `calls`, `estimated_usd_micros`, `unpriced_calls`). See
  [Cost guard](#cost-guard).
- `claims_refused`, a top-level array present when a claim was refused at
  registration: `walk`, `file`, `key`, `decision`, `record` and
  `established_by_run`.
- `claims_dropped`, a top-level array present when a registered claim ended
  with no staged finding: `walk`, `claim`, `class`, `file`, `line`, `reason` and
  `by` (`walk`, or `runner` when the walk gave no reason).
- `ledger_refused`, a top-level array present when a staged finding was refused
  at aggregation: `walk`, `file`, `key`, `record` and `established_by_run`. See
  [The ledger](#the-ledger).
- `rejected_candidates`, a top-level array. Each entry carries `rule` (1 to 8),
  `walk` (absent in single-call mode), `stable_id`, `title`, `location`,
  `reason`, and `applied_by`. In SARIF each entry is a result under rule
  `lyrik.brocard.<rule>`, with a `suppressions` entry of kind `external` whose
  justification is the reason.
- `threat_model` on a finding, an object with the strings
  `attacker_capability` and `harm_path`. Walk runs and the bundled `lyrik`
  skill are told to emit it. A finding without both is a rule 1 rejection.
- `variant_of` on a finding the sibling step added: the `stable_id` of the
  finding it was found beside. See [The sibling step](#the-sibling-step).
- `related` on a finding: the `stable_id` of each finding of the same defect at
  another place.
- `impact_trace` on a finding, when the impact step added to its `harm_path`:
  `added`, `effects` and `trace`, the steps with their file and line. See
  [The impact step](#the-impact-step).
- `step_records`, a top-level array, one entry per accepted step record a
  walk wrote (see "Step records" under `walks` above). Each entry carries
  `walk`, `file`, `step`, `claim`, `code_revision`, `check`, `evidence`,
  `open_questions` and, from the second record of a walk on, `prior`; a
  record whose `check` names a command also carries `check_status`. Each
  finding also carries `step_records` summarizing its originating walk's
  record state (with `by_walk` on merged findings).
- `step_records_summary`, a top-level object mapping each walk name to its
  step-record summary (`status`: `complete`, `incomplete`, `invalid`, or
  `missing`, plus `accepted`, `refused`, `checks_not_executed`, and
  `refused_files` when non-empty).
- `reproductions`, a top-level array, one entry per reproduction record a
  walk wrote, with the fresh-context replay beside it when one ran: `walk`,
  `file`, the record's `stable_id`, `command`, `harness`, `expected` and
  `code_revision`, `outcome` and `observed` as the run's chain recorded them,
  what the walk wrote for those under `claimed`, `replay`, `agreement`, and for a reproduction
  that was agreed or disagreed `evidence` (`observed` or `static_confirmed`)
  with the runner's traced run as `execution`. Each finding carries `evidence`
  too: `observed`, `static_confirmed` or `reasoned`. See
  [lyrik-brocards.md](lyrik-brocards.md#reproductions-and-replay).
- `fixes`, a top-level array present after a defender-mode run with at least
  one confirmed finding, one record per finding: `stable_id`, `dir`,
  `verdict` (`candidate_fix`, `rejected` or `inconclusive`), `label` (on a
  `candidate_fix` only, always with the arm tally), `arm_tally`,
  `patch_source` (`supplied` or `generated`), `inputs`, `reasons`, `labels`,
  `arms`, `fix_locality`, `variant_minimum`, `root_cause_claim`, `variants`,
  `partial` (when the fix is partial), `untested_paths`, `class_open_sites`,
  `patch`, `fix_model`, `target_tree`, `agents`, `artifacts`, `patch_text`
  (the [patch-text basis](#defender-fix-step)) and, for a `pqc` finding,
  `pqc` (its compat checks and any `stopgap`).
  A `verdict` of `fix` in a `findings.json` from 3.3.1 or earlier was read
  from the fix agent's own report and is unverified. See
  [Defender fix step](#defender-fix-step).
- `fix_summary`, beside `fixes`: `fixes`, `by_verdict` (where
  `candidate_fix` is an object carrying the arm tally and
  `functionality_unverified`), and `by_arm` with the count of fixes in each
  state of each arm.
- `origin` on a finding, when the walk traced it: `file`, `line_start` and
  `function`, the code where the invariant violation starts, as distinct from
  `location`, where it surfaces.
- `pqc` on a `pqc` finding: the facts the walk stated, and `family`,
  `advisory_inventory`, `quantum_exposure` and, where it applies, `stopgap`,
  which the runner writes. See [The `pqc` class](#the-pqc-class).

## Reports and audit

```bash
wirken lyrik report --format sarif --run <run-id> --output findings.sarif
wirken lyrik validate --path findings.json
wirken sessions verify lyrik-<run-id>
wirken sessions verify lyrik-<run-id>/walk/<walk-name>
```

Rejected candidates appear in SARIF as suppressed results. See
[lyrik-brocards.md](lyrik-brocards.md#sarif). Finding results in SARIF carry
`properties.lyrik.cvss_v4` whenever `cvss_v4` is present on the finding, and
set the standard `properties["security-severity"]` string (formatted to one
decimal place, e.g. `"8.7"`) only when `cvss_v4.status` is `"valid"`.

`wirken sessions verify lyrik-<run-id>` verifies the run's root lane and every
recorded walk lane against the target workspace and staged skills saved under
`<data_dir>/lyrik/runs/` (never falling back to `provider.json`, the default
workspace, or default skills); see [audit-cli.md](audit-cli.md#wirken-sessions-verify).

A written assessment drawn from one or more runs follows
[lyrik-report-template.md](lyrik-report-template.md): the three statuses, a
CVSS v4.0 score per finding, and a fixed section order.

Every run writes the per-run `audit.log` with no opt-out, each row carrying
the run ID. The SARIF report carries the same ID as `automationDetails.id`
(`lyrik/run/<run-id>`) and on every finding result (a rejection result carries
`rule`, `walk`, `stable_id` and `applied_by` only), so a reader can pull the rows for
a finding. Each finding carries `citation_check` with a `status`. `resolved`
means the cited line holds the text the finding quotes in `location.quote`,
compared with whitespace folded, and the sub-gate that ran on the line passed.
A quote found on exactly one other line of the file moves `line_start` there,
and `corrected_from` records the line the finding gave. A quote found nowhere
or on several lines leaves the lines as cited with status `mismatch`, and a
finding with no quote of three characters or more is `unquoted`. `unresolved`
is a missing file or line, or a sub-gate that did not pass. An `origin` whose
`function` is one identifier is held the same way to the line that defines it
(`origin_corrected_from`). The bundled single-call skill does not ask for a
quote, so its findings are `unquoted`. `findings.json` carries a
`citation_check` block with resolved and unresolved counts per citation
sub-gate, and `corrected`, `mismatch` and `unquoted` across them; what the run
set aside is in
`audit.log`, one row each: `lyrik.candidate.declined`,
`lyrik.candidate.unaddressed`, `lyrik.finding.refused`,
`lyrik.finding.framing_stripped` and `lyrik.finding.grade_corrected`, and
for the `pqc` class `lyrik.finding.tier_corrected` and `lyrik.pqc.unranked`.
The `pqc_structural` sub-gate's counts are in the block only when the run had
a `pqc` finding.

**Unparseable staged findings.** After each walk turn the runner rewrites any
staged finding or rejection whose strings hold raw control characters (a tab
copied from tab-indented source, say) with those characters escaped, so it
parses. A staged finding that still cannot be parsed, or is malformed (its
`location` has no `file` or no `line_start`, or its `origin` is not an object),
goes back to its walk once, before the walk is asked about its open claims, to be
written again. One that still cannot be read at aggregation is dropped on its own:
`findings.json` lists it under `unparseable_findings` (`walk`, `file`, `error`,
which starts with `malformed:` for the second case), the per-run log records
`lyrik.finding.unparseable`, the run prints how many were dropped from which walks,
and every other finding of the run is kept. A malformed finding answers no claim.

**Funnel.** `findings.json` carries `funnel`, the run prints it at the end,
and the SARIF report carries it under the run's `properties.lyrik.funnel`:

- `walks`, one entry per walk (`lyrik` for single-call mode): `emitted`,
  `refused`, `framing_stripped`, `grade_corrected`, `tier_corrected` (when
  above zero: `pqc` findings whose staged tier differed), `brocard_removed`
  (candidates a defender-mode rejection removed), `checks_not_executed` (step
  records naming a command the run has no `exec` row for), and the `skipped`
  steps from its `lyrik.walk.completed` row.
- `unparseable`, in a walk's entry and in `merged`, when any of its staged
  findings could not be parsed: counted apart from `emitted`, and outside
  the check below.
- `merged`: `emitted`, `refused`, `brocard_removed`, `collapsed` (findings
  folded into another at the same location by dedup) and `kept` (this run's
  own findings in `findings.json`). When the run carried findings from the
  ledger, `carried` is their count, and `kept` plus `carried` is the length
  of the findings list.
- `scanner`, when Semgrep ran: `candidates`, each counted once as `accepted`
  (a kept finding sits at its location), `brocard_rejected` (otherwise, when
  a candidate there was removed in defender mode), `declined` (otherwise, when
  any walk declined it) or `unaddressed`.

Before writing, the runner checks emitted - refused - brocard_removed - collapsed = kept, with
`kept` taken from the written findings list and `collapsed` from dedup's group
sizes, and that the scanner's four counts (accepted, brocard_rejected,
declined, unaddressed) sum to its candidates. If either check fails,
`findings.json` is written without `funnel`, the per-run log records
`lyrik.funnel.mismatch` with every number, the staging directory is kept (its
`declines/` directories have already been removed by then), and the run exits
non-zero.

Scanner rows (`lyrik.scanner.dispatched`, `lyrik.scanner.unavailable`,
`lyrik.candidate.declined`, `lyrik.candidate.unaddressed`) live in the per-run
NDJSON only and are not signed.

**Provenance.** At run start, before dispatch, the runner records on
`findings.json`:

- `target_sha`: HEAD of the repository the target sits in.
- `target_dirty`: whether any tracked file differs from HEAD in content,
  executable bit or kind, or a checked-out submodule sits at a different
  commit. Untracked files do not count. Files are compared byte for byte, and
  a file whose bytes are the committed ones is unchanged whatever its git
  attributes declare. A file that differs under line-ending conversion alone
  (`text`, `eol`, `crlf`, `core.autocrlf`) is compared again with CRLF read
  as LF. A file that differs under a clean filter, LFS, `ident` or an
  encoding conversion cannot be compared without running the conversion,
  which the runner does not do: when such files are the only differences,
  `target_dirty` is null and a `lyrik.provenance.unavailable` row gives the
  reason.
- `audit_log_ref`: the run's `audit.log`, relative to the target.

The SARIF report carries all three in its invocation properties. A target
that is not in a git work tree, or whose HEAD has no commit, gets null git
fields and a `lyrik.provenance.unavailable` row with the reason. No remote URL
is recorded.

No program the target repository configures runs on the host. The runner asks
git only `rev-parse` and `ls-tree`, which read refs, config and objects and
neither refresh the index nor convert content, and `config --get` and
`check-attr`, which read config and attribute files, each with
`core.fsmonitor=false`, `protocol.allow=never`, no pager and a child
environment that starts from the minimal host-child set and carries only the
three `GIT_*` settings the operation needs (`git_env`,
`crates/cli/src/commands/lyrik_git.rs`), so no `GIT_*` the operator exported
and no vault passphrase reaches it, and compares the work tree against HEAD
in-process. It does
not use `git status` or `git diff`, which can run a repository's clean
filters.

**Inference.** `findings.json` carries `inference`, and the run prints it at
the end: `provider`, `model`, `calls` and `request_bytes`, read back from the
run's own rows on the signed chain, the tool-call probe and any compaction
summaries included. Each model call is an `llm_request` row naming the
provider, the model and the size of the messages and tool definitions it sent
(see [audit-cli.md](audit-cli.md)). `calls` counts distinct requests on the
chain; a rate-limit retry resends the same request to the same provider and
is not another call. It appears in the per-run log as
`lyrik.dispatch.rate_limited` for the single-call agent, the only one with a
recovery observer attached; walk, replay and fix agents retry without that row.

## Running on code you don't trust

A target is input, and its source, comments, config and git metadata can all
be written to steer the model or the host. Each protection below is enforced
by the runner or the gateway, and each has a test that drives the `wirken`
binary with a scripted model doing what a steered model would.

- **Writes confined to the run's directory.** A run's agents may write only
  under `.lyrik/state/runs/<run-id>/`; a write to another run's directory or
  the source tree is refused, and the operator's rubric, context and run
  config are outside the target. The runner hashes the three at start and end
  and fails the run if one changed. `lyrik_team_files_stay_locked.rs`.
- **No network but the model provider.** `http_request`, `web_search`,
  `generate_image` and MCP tools are not offered to a run's agents; a call to
  one is refused at the tool gate, recorded on the chain, and the turn carries
  on. The runner refuses to attach a staged skill that grants any other tool,
  any egress or a credential, and runs Semgrep with metrics and its update
  check off, in a child environment that starts from the minimal host-child
  set and carries only those two settings (`semgrep_env`,
  `crates/cli/src/commands/lyrik_semgrep.rs`). `lyrik_run_reaches_no_network.rs`.
- **No program the repository configures runs.** Provenance and the team-file
  check use only the git commands above; an fsmonitor hook and a clean filter
  set in the target's `.git/config` stay unrun.
  `lyrik_provenance_runs_nothing_the_repo_configures.rs`.
- **`exec` only under gVisor or Kata.** Under sandbox `mode: exec-only`,
  `landlock` or `off` a run's agents get no `exec`. Under `gvisor` or `kata`,
  each command goes to the operator first. `lyrik_exec_sandbox_only.rs`.
- **Operator sign-off on the chain.** Without `--bench` nothing reaches the
  model until the operator signs off at a terminal; the answer is on the
  signed chain, bound to the summary shown. A `bench_mode` key in the assessed
  repository's config does not skip it. `lyrik_signoff.rs`.
- **Every model call on the chain.** The probe, every turn and every
  compaction summary is an `llm_request` row with provider, model and size, and
  `inference` is read back from those rows. `lyrik_inference_matches_the_chain.rs`.

All six run with:

```bash
cargo test -p wirken-cli \
  --test lyrik_team_files_stay_locked \
  --test lyrik_run_reaches_no_network \
  --test lyrik_provenance_runs_nothing_the_repo_configures \
  --test lyrik_exec_sandbox_only \
  --test lyrik_signoff \
  --test lyrik_inference_matches_the_chain
```

They need `git` on `PATH`, and the sign-off tests need util-linux `script`
to give the run a terminal, so they run on Linux. None needs Docker or a
network.

What none of this prevents is a model that reports the wrong thing. Findings
are model output: a model steered by text in the target, or simply wrong, can
leave out a real bug or report one that is not there. The citation gate checks
that a cited file and line exist and the funnel accounts for every finding the
model staged, but nothing checks for a finding the model did not stage. An
approved `exec` command also still runs the target's code, inside the
sandbox.
