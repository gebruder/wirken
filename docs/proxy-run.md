# Proxy run

A client pointed at the proxy listener from outside keeps its own shell, its
own files and its own network. For a coding agent that is most of what it
does: it acts through its own tools, not through MCP, and Wirken sees none of
it ([proxy.md](proxy.md)). `wirken proxy run` starts the client itself, in a
container whose only way out is the listener, so its shell and its files are
bounded too.

```bash
wirken proxy run --image my-agent-image \
    --workspace ~/src/project --read-only ~/src/docs \
    --egress registry.npmjs.org \
    --upstream anthropic --ceiling-usd 5 \
    -- my-agent
```

The run attaches the container to the terminal it was started at, and ends
when the client exits. Its exit status is the client's.

## What the client gets

| | |
|---|---|
| Files | The workspace read-write at `/workspace`; each `--read-only` folder at `/mnt/ro/<its name>`, up to eight; a home at `/home/wirken`; a 64 MB `/tmp`. Nothing else: the root is read-only. |
| Network | The listener at `http://127.0.0.1:18791` on the container's own loopback, and HTTPS on 443 or HTTP on 80 to the `--egress` hosts through its sidecar, and with `--egress-ask` to a host the operator allows when asked. No other host, no address, no resolver. |
| Credentials | One token, minted for the run from the grant flags, the same flags `proxy token issue` takes. No provider key and no MCP server's credential. |
| Limits | 4 GiB of memory, 1024 processes, two CPUs. Every capability dropped and none added back, `no-new-privileges`, the seccomp profile, and `runsc` or `kata` where `sandbox.json` sets `gvisor` or `kata`, as for an `exec` ([sandbox-properties.md](sandbox-properties.md#container-hardening-applies-to-execonly-gvisor-and-kata)). It runs as the operator's uid. Under `kata` the client's network stops about 42 seconds into a long model reply; `landlock` is the mode to use for a run ([Kata mode](sandbox-properties.md#kata-mode-sandboxmodekata)). |

The client finds the listener and its token in its environment:

| Variable | Value |
|---|---|
| `WIRKEN_PROXY_URL` | `http://127.0.0.1:18791` |
| `WIRKEN_PROXY_TOKEN` | the run's token |
| `ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN` | the listener, the token |
| `OPENAI_BASE_URL`, `OPENAI_API_KEY` | the listener's `/v1`, the token |
| `HTTP_PROXY`, `HTTPS_PROXY` | the sidecar |
| `HOME` | `/home/wirken` |

The MCP endpoint is at `$WIRKEN_PROXY_URL/mcp`, with the token as its bearer,
for a client given `--mcp-server` ([proxy-mcp.md](proxy-mcp.md)).

The client holds the token itself, not a placeholder for it. A client that
sends it to an `--egress` host gives away something the listener accepts
only on this host's loopback, and only until the run ends. A placeholder,
swapped for the token on the host side, would not narrow that further: the
container runs as the operator's uid, so the operator's own processes can
read the client's environment, as they could read the token from the process
that would hold it instead.

A client that signs in to a subscription in place of an API key is not
served: the run holds no provider credential to give it, and a sign-in would
need a host the run does not reach.

## How it reaches the listener

The container's first process is a relay on its loopback. It runs the
client's command and copies every connection to its address to the run's
sidecar, which hands it over a Unix socket to the `wirken proxy run` process,
which copies it to the listener. None of the three reads what it copies. The
listener checks the token and records each call as for any client
([inference-proxy.md](inference-proxy.md#what-is-recorded)). A listener with
`tls` is refused: the route carries plain HTTP.

The gateway must be running, and its `proxy.json` must allow the grants.
Docker's default runtime is needed, as for a contained MCP server with
egress: rootless Docker, Podman and Windows are refused. The image must be
on the host; a run does not pull. The relay and the sidecar run the static
`wirken` binary, `sandbox.json`'s `sidecar_binary` where it is set.

## On this host, under Landlock

With `"mode": "landlock"` in `sandbox.json`, a run starts the client on this
host as its own child, with no container runtime, and `--image` is refused
(`crates/cli/src/commands/proxy_run/host.rs`). It is confined between fork and
exec as a landlock `exec` is
([sandbox-properties.md](sandbox-properties.md#landlock-mode-sandboxmodelandlock)):

| | |
|---|---|
| Files | The workspace read-write, its own home (the same directory a container run mounts at `/home/wirken`) and a temporary directory of its own read-write, its terminal, the `--read-only` folders and the tree its command is installed in read-only, and the system's directories read-only. Nothing else of the operator's home or the data directory. Paths are the host's own: the workspace is where it is, not at `/workspace`. |
| Network | IPv4 and IPv6 stream sockets only, no Unix socket. Each `connect` it makes is answered by the run: one naming the listener is connected to the listener, every other to a sidecar the run serves, which asks the run's broker as a container's sidecar does, `--egress-ask` included. A client that dials past `HTTP_PROXY` reaches that sidecar and is refused. |
| Limits | With `cgroup_parent` in `sandbox.json`, 4 GiB of memory and 1024 processes; without one, none, and `proxy_run_started` records zero. `no_new_privs`. It runs as the operator. |

`WIRKEN_PROXY_URL`, `ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL` name the
listener's own address, and `NO_PROXY` holds `127.0.0.1,localhost`. The
client gets a terminal of its own, which the run holds and copies to and from
the operator's, so `--record` keeps what it keeps of a container.
`proxy_run_started` names the client's process as `pid:<n>` where a container
run names its container, with `image_id` the Landlock ABI and the program.

With `--require-signed-instructions`, each instruction file is held read-only
as verified: the workspace is granted entry by entry with those files left
out and granted read-only, so a directory holding one is readable but takes
no new entry and loses none, while every directory below it is writable as
usual (`signed_instruction_files_are_held_read_only_on_the_host`).

## What the run changed

With `--workspace`, the run walks the workspace before the client starts and
again after it ends, as an agent's `exec` is walked
([permissions-and-identity.md](permissions-and-identity.md#rolling-back-what-an-agent-wrote)):
the content each changed file had at the start is kept, encrypted under a key
of its own, and one `workspace_changed` row names every change. The history
key is in the vault, which is opened at the start of the run; a run whose
vault does not open runs anyway, and its `observation_sources` row says the
workspace is not kept. The same limits and left-out directories apply.

## Asking for a host

With `--egress-ask`, a request to a host `--egress` does not name is not
refused at once. The run puts it to the operator through the running
gateway, as a pending approval with agent `proxy-run`, the run's lane as its
session and `network:<host>:<port>` as its action:

```bash
wirken permissions pending list
wirken permissions pending approve <id>
```

The client's request waits for the answer, up to the approval deadline (300
seconds by default), and a question nobody answers is a refusal. An answer,
allowed or refused, holds for that host and port for the rest of the run, so a
host is asked about once. One question is open at a time; a request for
another unnamed host waits behind it. A request refused for its shape, an IP
address, a port other than 443 or 80, is refused without asking, and an
allowed host whose address is not global unicast is still refused. With no
gateway running, nothing can be asked and the request is refused.

Each answered request is a `sandbox_egress_verdict` row like any other, with
`escalated` set and `sensitivity_basis` naming who answered:
`operator:<key id>` from `wirken permissions pending`, `webchat:<name>` from
WebChat, or `operator:unanswered`. Rows from 3.6.5 to 3.6.10 have a second
`operator:` in front, as in `operator:operator:<key id>`.

## Instruction files

A coding client takes instructions from files in the workspace. At start the
run reads each file `--instruction` names, by its path from the workspace
root (`AGENTS.md` unless named), and records its SHA-256 on
`proxy_run_started`. A name that leaves the workspace, a link, or a file over
1 MiB refuses the run; a name with no file is skipped.

With `--require-signed-instructions`, each file present must verify against
the skill registry root (`wirken skills trust-root`), signed with `wirken
skills sign-instruction` ([signing.md](signing.md#instruction-file-signing)),
or the run is refused before anything starts. The row records each signer.
The bytes that verified are copied beside the run's home and mounted
read-only over the file's path, so the client reads what was checked and
cannot rewrite it during the run.

## Recording the terminal

With `--record`, the run keeps what the client showed and what was typed to
it, as asciicast v2: the terminal's size, then each piece of output and input
with its time from the start. Every secret the vault holds, and the run's
token, is replaced with `[redacted:<name>]` before a byte is kept. Each
direction holds back the bytes that could still be the start of a secret, so
one split across two reads is found whole. Values under 8 bytes and encoded
forms are not matched, as for [leak detection](architecture.md#2-credential-lifecycle).

The recording is kept in pieces of up to 1 MiB in `workspace-history/`, each
encrypted under a key of its own wrapped under the vault entry
`workspace-history-key`, and each piece is one `proxy_run_terminal_chunk` row
on the run's lane naming its hash. The vault is opened at the start of the
run, at the terminal; a run asked to record that cannot open it does not
start. If a piece cannot be kept during the run, recording stops, the run
goes on, and the run says so when it ends.

```bash
wirken proxy recording proxy-<token id> > run.cast
wirken sessions verify proxy-<token id>
```

`wirken proxy recording` writes the recording to stdout. `sessions verify`
checks each piece against its row: present, decrypting and hashing to it.
`wirken proxy archive redact --session proxy-<token id>` destroys every piece.
Both read commands refuse inside a Wirken `exec`. With an `archive` in
`proxy.json`, each piece is also written to the bucket when the run ends,
under Object Lock and encrypted under a key of its own as a body is
([proxy-archive.md](proxy-archive.md#write-once-archive)), under
`<prefix>recording/<sha256>`, and one `proxy_run_recording_archived` row names
those written and counts those that failed. `sessions verify` checks them in
the bucket, and a redaction destroys their keys as it does a body's.

## The client's home

A workspace has one home, kept between runs, under
`<data dir>/proxy-run/<workspace id>/home`, so a client's sign-in to its own
tools, its settings and its saved conversations last from one run to the
next. A run without a workspace has a home of its own. A home is the
operator's to remove.

## Running a coding agent

What a coding client needs to run here, in the order it is set up. `<client>`,
`<image>` and the file names stand for the client's own.

### 1. An image with the client in it

A run does not pull or install. Build an image on the host with the client
and what it calls: its runtime, `git`, the search tools its file tools use.
Pin the client's version.

```dockerfile
FROM <runtime image>
RUN <install git and the tools the client calls>
RUN <install the client at a pinned version>
```

Whatever the client would fetch at start, such as a newer version, a model
catalog or a helper binary, it cannot fetch in a run unless the host is named
with `--egress`. Put it in the image, or turn the fetch off (step 4).

### 2. Its configuration, through a read-only folder

A run takes no environment variables and no config files on its command line.
Put the client's config files and a start script in a folder and give it
with `--read-only`; the folder is at `/mnt/ro/<folder name>`. The script
copies the files into the client's home, which is writable and kept for the
workspace, sets what the client reads from its environment, and starts it:

```sh
#!/bin/sh
mkdir -p "$HOME/<config dir>"
cp /mnt/ro/<folder name>/<config files> "$HOME/<config dir>/"
cd /workspace
exec <client> <flags>
```

Give the script as the command, `-- sh /mnt/ro/<folder name>/start.sh`. The
command is not run through a shell, so a variable in it is not expanded: one
more reason for the script.

### 3. A model provider at the listener

Configure the client with a provider for an OpenAI chat-completions endpoint
at `http://127.0.0.1:18791/v1`, or an Anthropic messages endpoint at
`http://127.0.0.1:18791`, with its key read from `$OPENAI_API_KEY` or
`$ANTHROPIC_AUTH_TOKEN`. Both hold the run's token. The model is one the
token allows (`--model`), named as the upstream names it. A client that reads
`OPENAI_BASE_URL` or `ANTHROPIC_BASE_URL` needs no provider entry. A client
that only signs in to a subscription cannot be run.

Turn off the client's use of tools the provider runs, such as a web search,
a fetch or code execution: the listener refuses a request that names one
(`provider_tool`, [inference-proxy.md](inference-proxy.md#what-is-forwarded)).

### 4. Its own network calls, off

Clients reach out at start: an update check, a model or price catalog,
telemetry, the download of a helper tool. In a run each is refused at the
sidecar and recorded as a `sandbox_egress_verdict` row on the run's lane, and
the client carries on, or fails, as it would offline. Turn them off with the
client's offline or no-telemetry settings, or name a host with `--egress`
when the client needs it. The verdict rows show what it tried.

### 5. Tools at the MCP endpoint

For tools the operator holds, grant the run an agent's signed MCP servers
with `--mcp-server` and `--agent`, and configure the client with one
streamable-HTTP MCP server at `http://127.0.0.1:18791/mcp` that sends
`Authorization: Bearer <the value of WIRKEN_PROXY_TOKEN>`, in whatever form
the client reads a variable into a header. Where the client offers a choice,
declare the tools to the model directly: a small model calls a declared tool
more reliably than one it has to search for. The tools are named
`<server>_<tool>` ([proxy-mcp.md](proxy-mcp.md)).

Each call waits at the agent's gate until the operator answers, from another
terminal:

```bash
wirken permissions pending list
wirken permissions pending approve <id>
```

A call nobody answers is denied after 300 seconds
([proxy-mcp.md](proxy-mcp.md#the-gate)), and the client gets the refusal as
the tool's result.

### 6. A git identity

The home starts empty, so `git` in the run has no name or email, and a client
that commits uses a placeholder or fails. Write one into the workspace's home
once, from the host. The home is `<data dir>/proxy-run/<workspace id>/home`,
made by the workspace's first run, where the id is the first sixteen hex
characters of the SHA-256 of the workspace's resolved path:

```bash
id=$(printf '%s' "$(realpath <workspace>)" | sha256sum | cut -c1-16)
git config --file <data dir>/proxy-run/$id/home/.gitconfig user.name "<name>"
git config --file <data dir>/proxy-run/$id/home/.gitconfig user.email "<email>"
```

### 7. Start it at a terminal

The run attaches the client to the terminal it is started at, and refuses to
start without one. Start it from a shell of your own, not from a tool that
runs commands without a terminal. Ctrl-C goes to the client; quit the client
the way it quits, and the run ends with it.

### A first run

Try a one-shot task before an interactive session: most clients take a
prompt and exit. Then read what the run recorded:

```bash
wirken proxy sessions --token <token id>
wirken sessions verify proxy-<token id>
```

The run's lane carries what the client tried to reach; the conversation
lanes, its model calls; an MCP session's lane, its tool calls and their
approvals.

## What is recorded

On the run token's lane, `proxy-<token id>`:

| Row | When |
|---|---|
| `observation_sources` | First: what the chain can see of the run and what it cannot, each recorder live or not, with why. |
| `proxy_run_started` | The container is created, before it starts: the image and its id and registry digest, the runtime, the command, the mounts, the egress hosts, whether `--egress-ask` and `--record` are set, the instruction files with their hashes, and the limits. |
| `sandbox_egress_verdict` | Each request to the sidecar, allowed or refused, with the token as its sender and `proxy-run` as its agent. |
| `workspace_changed` | With `--workspace`, after the container ends: each file the run created, changed or removed, with its hash before and after; or `workspace_unobserved` with why it could not be walked. |
| `proxy_run_terminal_chunk` | With `--record`, each piece of the recording as it is kept: its index, hash, size and how many secrets it had removed. |
| `proxy_run_ended` | The container exited, with its exit code, or was stopped because the run was. |

The token's minting and its revocation are `operator_command` rows on the
`gateway-operator` lane, as for `proxy token issue` and `revoke`: the first
before anything starts, the last after the container is removed.

The client's model and tool calls are on the token's conversation lanes,
`proxy-<token id>-<label>`, as for any client. `wirken proxy sessions --token
<id>` lists them.

## When a run is cut short

`SIGTERM`, `SIGINT` or `SIGHUP` to the run, the last of them when its
terminal goes away, stops the container and then ends the run as above.
Ctrl-C at the terminal goes to the client, not to the run. A run killed outright (`SIGKILL`) leaves its
container running with its token live. The next `wirken proxy run` of the
data directory removes every container, network and broker socket directory
a run left whose process is gone, and revokes their tokens, before it starts
its own. A socket directory is named for its run's process, and only a
directory of the operator's under the system's temporary directory is
removed.

## What it does not do

- It does not gate what the client does inside the container, or record it
  one command at a time. A shell command there is not an `exec`: what is
  bounded is what the client can reach, not what it runs. `--record` keeps
  what its terminal showed, which is not every command it ran.
- It does not intercept TLS. The client holds no provider key, so there is
  none to swap, and it reaches the provider only through the listener.
- An allowed host is allowed for the whole run. Without `--egress-ask`,
  hosts are named at the start and none can be added while the run lasts.
  With it, an answer cannot be taken back during the run.
- An instruction file absent at start is not protected: the client can
  create it. Only the files `--instruction` names are read or checked.
- A package registry named with `--egress` serves whatever it serves. No age
  gate or allowlist applies to the packages fetched from it.
- No Docker inside the container. Under `landlock`, no Unix socket at all.
- An allowed host is checked on the name a tunnel is opened to. What the
  client sends inside the tunnel is not seen
  ([egress.md](egress.md#sandbox-egress)).
- Files the client writes to the workspace or its home are owned by the
  operator's uid on the host. Its home is not walked, and no command puts a
  run's workspace back: the rows name what changed and the history holds what
  it replaced.
