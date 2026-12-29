# Running Pi under Wirken

[Pi](https://pi.dev) is a coding agent for the terminal. This page runs it with
its model calls through Wirken, and with its shell and files confined:

| Setup | Model calls | Pi's shell and files |
|---|---|---|
| [`models.json` at the listener](#modelsjson-at-the-listener) | Recorded, limited by a token | Not confined |
| [`proxy run` with landlock](#proxy-run-with-landlock) | Recorded, limited by a token | Confined on this host |
| [`proxy run` with kata](#proxy-run-with-kata) | Recorded, limited by a token | Confined in a virtual machine; its network [stops during a long reply](#proxy-run-with-kata) |

**Wirken confines Pi's own tool calls. It does not approve them one by one.**
Pi runs its tools itself, so under `proxy run` a command runs at once, inside
the sandbox. What asks you is a request to a new host, with
[`--egress-ask`](#asking-for-a-host).

The commands were run with Pi 1.12.0, Node 22.24.0 and a local model on Linux
7.0, Docker 29.10.2 and Kata Containers 4.4.0. Any client is set up the same
way; see [proxy-run.md](proxy-run.md#running-a-coding-agent).

## Setup

Turn on the proxy listener with `proxy.json` in the data directory
(`~/.wirken`):

```json
{
    "upstreams": {
        "local": { "provider": "ollama", "base_url": "http://localhost:11434/v1" }
    }
}
```

Start `wirken run` again. It prints `Proxy: http://127.0.0.1:18791 (1 upstream)`.
For a hosted model see [inference-proxy.md](inference-proxy.md#turning-it-on).
The page uses the model `qwen3.5:9b`; put your own in its place.

Make the folders, and an image with Pi and the tools it calls:

```bash
mkdir -p ~/pi/build ~/pi/cfg ~/pi/node ~/pi/ws
cat > ~/pi/build/Dockerfile <<'EOT'
FROM node:22-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash ca-certificates curl git ripgrep fd-find && rm -rf /var/lib/apt/lists/*
RUN npm install -g --ignore-scripts @earendil-works/pi-coding-agent@1.12.0
EOT
docker build -t pi:1.12.0 ~/pi/build
```

Kata uses the image. Landlock and the first setup run on this host and need
Node and Pi here. Copy them out of the image:

```bash
c=$(docker create pi:1.12.0)
docker cp "$c":/usr/local/. ~/pi/node
docker rm "$c"
```

For `proxy run`, write the start script `~/pi/cfg/start.sh`. It writes Pi's
`models.json` from the listener address the run is given:

```sh
#!/bin/sh
MODEL=qwen3.5:9b
D=$(cd "$(dirname "$0")" && pwd)
# Under landlock, the Node install beside this folder. An image has its own.
[ -d "$D/../node/bin" ] && PATH="$D/../node/bin:$PATH"
export PATH PI_OFFLINE=1
mkdir -p "$HOME/.pi/agent"
cat > "$HOME/.pi/agent/models.json" <<JSON
{ "providers": { "wirken": {
    "baseUrl": "$WIRKEN_PROXY_URL/v1",
    "api": "openai-completions",
    "apiKey": "\$WIRKEN_PROXY_TOKEN",
    "models": [ { "id": "$MODEL" } ] } } }
JSON
exec pi --offline --provider wirken --model "$MODEL" "$@"
```

`--offline` turns off what Pi fetches at start, which a run would refuse.

## `models.json` at the listener

This moves the model calls only. Pi's shell and file tools run as you, with
everything you can reach.

Write `~/.pi/agent/models.json`:

```json
{ "providers": { "wirken": {
    "baseUrl": "http://127.0.0.1:18791/v1",
    "api": "openai-completions",
    "apiKey": "$WIRKEN_PROXY_TOKEN",
    "models": [ { "id": "qwen3.5:9b" } ] } } }
```

Issue a token, then start Pi with it:

```bash
wirken proxy token issue pi --upstream local --model qwen3.5:9b --ceiling-calls 50
export WIRKEN_PROXY_TOKEN=<the token printed>
PATH=~/pi/node/bin:$PATH pi --offline --provider wirken --model qwen3.5:9b
```

`wirken proxy sessions --token pi` lists what it called, and `wirken proxy token
revoke pi` ends the token.

## `proxy run` with landlock

Pi runs on this host as a confined child. It reads and writes the workspace, a
home of its own and a temporary directory, reads the system's directories and
the `--read-only` folders, and reaches the listener alone. It cannot read the
rest of your home or Wirken's data directory.

Set `mode` in `sandbox.json` in the data directory and keep its other keys. It
is also the mode agents' `exec` runs under:

```json
{ "mode": "landlock" }
```

Give the Node install with `--read-only`, or Pi cannot be read:

```bash
wirken proxy run --workspace ~/pi/ws --read-only ~/pi/cfg --read-only ~/pi/node \
    --upstream local --model qwen3.5:9b --ceiling-calls 50 \
    -- sh ~/pi/cfg/start.sh
```

That opens Pi's screen. For one prompt and an exit, add it at the end:

```bash
    -- sh ~/pi/cfg/start.sh -p "Use the bash tool to run: ls -la. Then say done."
```

The run mints its token and revokes it at the end.

### Limits for Node

`/proc` is not readable and no port can be opened. Pi and Node run, but:

- `process.memoryUsage()` throws `EACCES`.
- `os.cpus()` returns an empty list.
- Opening a local port is refused with `EACCES`.

A Pi extension that needs any of these fails here. All three work under kata,
which has the network limit below.

## `proxy run` with kata

**Use landlock for `proxy run`.** Under kata the client's network stops about 42
seconds into a long model reply. The rest of the reply does not arrive, Pi waits
for it, and new connections from the run fail. Wirken records the reply as
complete. Replies under 40 seconds arrived whole
([sandbox-properties.md](sandbox-properties.md#kata-mode-sandboxmodekata)).

Pi runs in a container inside a virtual machine with a kernel of its own. It
sees the workspace at `/workspace` and the folders at `/mnt/ro/<name>`.

[Register Kata with Docker](sandbox-properties.md#kata-mode-sandboxmodekata)
first; `wirken doctor` says whether it is. In `sandbox.json`:

```json
{ "mode": "kata" }
```

```bash
wirken proxy run --image pi:1.12.0 --workspace ~/pi/ws --read-only ~/pi/cfg \
    --upstream local --model qwen3.5:9b --ceiling-calls 50 \
    -- sh /mnt/ro/cfg/start.sh
```

A prompt with `-p` goes at the end, as above. The image holds Node, so the Node
folder is not given. The run needs the statically linked `wirken`, which a
release is; a development build names one as `sidecar_binary` in `sandbox.json`.

## Asking for a host

Without more flags every host but the listener is refused. `--egress <host>`
allows one from the start. `--egress-ask` asks you about each new host. Add it
to either `proxy run` command before the `--`:

```bash
wirken proxy run --egress-ask --image pi:1.12.0 --workspace ~/pi/ws \
    --read-only ~/pi/cfg --upstream local --model qwen3.5:9b --ceiling-calls 50 \
    -- sh /mnt/ro/cfg/start.sh
```

When Pi runs `curl https://example.com`, the request waits. Answer from another
terminal:

```bash
wirken permissions pending list            # network:example.com:443
wirken permissions pending approve <id>    # or: deny <id>
```

Denied, `curl` fails with `CONNECT tunnel failed, response 403`. Approved, it
gets the page. The answer holds for that host and port until the run ends. No
answer in 300 seconds is a refusal.

## What is recorded

A run prints its token's id when it ends. Its lane holds the start and end of
the run and one `sandbox_egress_verdict` row for each request to a host. On a
request you were asked about, `allowed` is your answer and `sensitivity_basis`
names you, as `operator:<key id>`; releases up to 3.6.10 write
`operator:operator:<key id>`. The model calls are on a lane of their own:

```bash
wirken sessions verify proxy-<token id>
wirken proxy sessions --token <token id>     # the model-call lanes
wirken sessions verify <lane>
```

The commands Pi ran are not rows of their own. `--record` keeps what its
terminal showed ([proxy-run.md](proxy-run.md#recording-the-terminal)).
