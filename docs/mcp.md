# MCP Setup

Wirken includes an MCP (Model Context Protocol) client. MCP servers expose tools, resources, and prompts that the agent can use alongside its built-in tools. A client Wirken does not run can be granted an agent's signed MCP servers and call their tools at the proxy's MCP endpoint, under that agent's Tier 3 gate ([proxy-mcp.md](proxy-mcp.md)); nothing about a server changes.

A stdio MCP server runs in a container of its own, under the same hardening as the `exec` sandbox. It is installed beforehand, nothing is fetched when it starts, and it has no network unless its entry lists the hosts it may reach. Stdio servers therefore need Docker, or a per-server opt-out that runs them on the host.

## Configuration

Install the server into a directory of its own, and pull the image it runs in:

```bash
mkdir -p ~/.wirken/mcp/filesystem
npm install --prefix ~/.wirken/mcp/filesystem @modelcontextprotocol/server-filesystem
docker pull node:22-slim
```

Then add it to `~/.wirken/mcp.json`:

```json
{
    "servers": {
        "filesystem": {
            "command": "/opt/mcp/node_modules/.bin/mcp-server-filesystem",
            "args": ["/projects"],
            "sandbox": {
                "image": "node:22-slim",
                "install_dir": "/home/user/.wirken/mcp/filesystem",
                "mounts": [
                    { "source": "/home/user/projects", "target": "/projects" }
                ]
            }
        }
    }
}
```

`install_dir` is mounted read-only at `/opt/mcp`, which is also the working directory. `command` and `args` run as the container's entrypoint, so the image's own entrypoint is not used. Wirken talks to the server over its stdin and stdout using JSON-RPC 2.0.

If the entry is signed, re-sign it after any change to it, the `sandbox` block included: `wirken mcp sign filesystem`.

### The `sandbox` block

| Field | Default | Meaning |
|---|---|---|
| `image` | required | Image the server runs in. Pull it first; the proxy does not. A digest-pinned reference (`node:22-slim@sha256:...`) fixes what runs. |
| `install_dir` | none | Absolute host path, mounted read-only at `/opt/mcp`. It may not be inside the data directory or contain it. |
| `mounts` | none | `{ "source", "target", "writable" }`. Read-only unless `writable` is `true`. `source` must be an absolute path that exists, and may not be inside the data directory or contain it, after symlinks are resolved. `target` must be absolute, and may not be, or sit under, `/opt/mcp`, `/scratch`, `/run/wirken-secrets`, `/tmp`, `/proc`, `/sys` or `/dev`. |
| `scratch` | `false` | A writable directory at `/scratch`, kept on the host at `~/.wirken/mcp-scratch/<agent>/<server>`. |
| `egress.hosts` | none | Domain names the server may reach over HTTP(S). Empty or absent means no network. See [Network](#network). |
| `limits` | 512 MB, 256 processes, 1 CPU | `memory_mb`, `pids`, `cpus`. Each one given replaces its default; there is no ceiling. |
| `secrets_in_env` | none | `vault:` variables to deliver in the environment instead of as files. See [Using vault secrets](#using-vault-secrets-in-mcp-config). |
| `inject` | none | One `vault:` variable the server never holds: the proxy sets its value on the requests the server sends to one host. See [Injecting a credential](#injecting-a-credential). |

Every server container also gets: all Linux capabilities dropped, `no-new-privileges`, the seccomp profile `exec` containers run under ([sandbox-properties.md](sandbox-properties.md)), an `/etc/resolv.conf` that names a loopback resolver and no search domain, a read-only root with a 64 MB tmpfs at `/tmp`, and the operator's own uid and gid (container uid 0 under a rootless runtime, which is the operator). `sandbox.json`'s `mode` chooses the runtime: `gvisor` runs servers under `runsc`, and refuses them where `runsc` is not registered; anything else runs them under Docker's default. `"mode": "off"` turns off the `exec` sandbox only. It does not run MCP servers on the host.

### Running one server on the host

`"sandbox": "off"` runs that one server as a child process of the proxy, outside any container, under the Landlock and socket floor described under [`"sandbox": "off"`](#sandbox-off) below: on Linux it reads the system and its install tree, writes its own scratch directory, opens no socket, and reaches any other path only as its entry grants. It needs no container runtime. Every start logs a warning and writes `mcp_server_unsandboxed` to the audit chain.

```json
"legacy-tool": { "command": "/usr/local/bin/legacy-mcp", "sandbox": "off" }
```

### When a server is not started

The proxy refuses a stdio server, logs why and what to change, and writes `mcp_entry_refused` with one of these reasons:

| Reason | When |
|---|---|
| `sandbox_config_invalid` | No `sandbox` block. A block with no `image`. A path that is not absolute or does not exist. An `install_dir` or mount `source` inside the data directory or containing it. A reserved or repeated mount target. A limit of zero. An `egress.hosts` entry that is not a domain name. A `secrets_in_env` name that is not a `vault:` variable. An `inject` block the proxy cannot serve ([what is refused](#what-is-refused)). |
| `sandbox_unavailable` | No container runtime answers. The mode is `gvisor` and `runsc` is not registered with the runtime. A secret has to be delivered as a file and the host has no memory-backed directory for it. The egress sidecar's binary is missing. |
| `image_unavailable` | The image is not on the host. |
| `egress_unsupported_runtime` | `egress.hosts` or `inject` is set and the runtime is rootless Docker, Podman, or Windows. |
| `sandbox_path_holds_keys` | A path granted to a server with the sandbox off contains, or sits inside, the vault (`vault.db` and its siblings) or a key file (`keychain/`, `operator/`, the audit and skill signing keys, an agent's `identity.key` or `identity-mldsa65.key`). Landlock cannot leave a file out of a directory it grants, so the grant is refused whole. |
| `exchange_invalid` | The entry has an `exchange` block and no `inject` to set the token, or an audience that is not one word of printable ASCII. HTTP entries are refused for the audience too ([token exchange](proxy-identity.md#token-exchange)). |

A refused server is not retried at load; fix the entry or the host and restart the gateway. A server that started and whose restart then meets one of these conditions is retried as a `start_failed` restart with the backoff under [Restarts](#restarts), and no `mcp_entry_refused` row is written for it (`ContainerLife::start`, `crates/mcp-proxy/src/supervise.rs`). `wirken mcp verify` and `wirken doctor` both name stdio entries that will be refused for want of a `sandbox` block, before the gateway starts.

**Upgrading to 3.6.5: `"sandbox": "off"` servers.** A bare `"sandbox": "off"` server now runs with no network and with only its own scratch directory writable, `<data dir>/mcp-scratch/<agent>/<server>` (its home, `TMPDIR` and working directory), on Linux; elsewhere it does not start. An existing entry that relied on either stops working: a server that calls a remote API fails its connections, and one that reads or writes the operator's files, a filesystem server pointed at a project, is refused them. A path under the home directory such a server names in its arguments is warned about at start, and one it is refused at run time is logged with the path. To fix an entry that needs files, grant them in its `sandbox` block, read-only or `writable`, and sign the entry again: `"sandbox": {"off": true, "paths": [{"path": "/home/me/projects", "writable": true}]}` ([`"sandbox": "off"`](#sandbox-off)). A path that holds or sits inside the vault or a key file is refused as `sandbox_path_holds_keys`. To fix one that needs the network, run it in a container with `egress.hosts` naming the hosts it calls ([The `sandbox` block](#the-sandbox-block)); an off server gets no network. Re-sign the entry after either change.

**Entries from before 2.0** have no `sandbox` block and are refused with `sandbox_config_invalid`. There is no silent fallback to the host. Either add a block naming the server's image (and an `install_dir` in place of `npx -y`), or set `"sandbox": "off"`; then re-sign the entry if it is signed.

## Using vault secrets in MCP config

Prefix an `env` value with `vault:` to resolve it from the encrypted credential vault. The vault entry must already exist. Vault entries are populated by `wirken setup` (provider API key), `wirken channel add` (per-channel tokens), and `wirken credentials add NAME`, which stores an arbitrary secret under `NAME` for reference as `vault:NAME` in `mcp.json`. The server gets the value only when its entry is signed and the credential is granted to it: `wirken mcp sign <server>`, then `wirken credentials grant NAME --mcp-server <server>` ([credentials.md](credentials.md#where-a-credential-may-go)).

By default a `vault:` value is delivered as a file, not as an environment variable. `TOKEN` becomes `TOKEN_FILE=/run/wirken-secrets/TOKEN`, pointing at a file readable only by the server's uid, in a memory-backed host directory (`$XDG_RUNTIME_DIR`, else `/dev/shm`) mounted read-only. The value is in no process environment and in no container configuration. The file is removed when the server stops.

A server that reads its credential only from its environment needs the variable listed in `secrets_in_env`. The value is then in the container's environment, where the server's own processes and anyone with access to the Docker socket (`docker inspect`) can read it. The `mcp_server_sandboxed` row names every variable delivered this way.

The official GitHub server is one such server. It reads its token only from `GITHUB_PERSONAL_ACCESS_TOKEN` and has no shell to read a file into it. Delivered as a file, the token goes unread: the server starts without one, and at its first call tries to log in through `github.com`, which its sidecar refuses because only `api.github.com` is listed. So its entry lists the variable in `secrets_in_env`:

```bash
docker pull ghcr.io/github/github-mcp-server
```

```json
{
    "servers": {
        "github": {
            "command": "/server/github-mcp-server",
            "args": ["stdio"],
            "env": {
                "GITHUB_PERSONAL_ACCESS_TOKEN": "vault:github-token"
            },
            "sandbox": {
                "image": "ghcr.io/github/github-mcp-server",
                "egress": { "hosts": ["api.github.com"] },
                "secrets_in_env": ["GITHUB_PERSONAL_ACCESS_TOKEN"]
            }
        }
    }
}
```

### Injecting a credential

A server whose `sandbox` block carries `inject` does not hold the credential the block names. Its container gets a placeholder in the credential's variable, and `wirken-mcp-proxy`, which holds the value already, sets it on the requests the server sends to one host.

The GitHub server, pinned by digest (v2.2.0):

```bash
docker pull ghcr.io/github/github-mcp-server@sha256:040c4e99810076035eb1d9beb4b4a96fcf589c43cefed6ff51a46a553eb4e174
```

```json
{
    "servers": {
        "github": {
            "command": "/server/github-mcp-server",
            "args": ["stdio"],
            "env": {
                "GITHUB_PERSONAL_ACCESS_TOKEN": "vault:github-token"
            },
            "sandbox": {
                "image": "ghcr.io/github/github-mcp-server@sha256:040c4e99810076035eb1d9beb4b4a96fcf589c43cefed6ff51a46a553eb4e174",
                "egress": { "hosts": ["*.blob.core.windows.net", "results-receiver.actions.githubusercontent.com"] },
                "inject": {
                    "credential_env": "GITHUB_PERSONAL_ACCESS_TOKEN",
                    "host": "api.github.com",
                    "header": "Authorization",
                    "scheme": "Bearer",
                    "base_url_env": "GITHUB_HOST",
                    "paths": [
                        { "from": "/api/v3/", "to": "/" },
                        { "from": "/api/graphql", "to": "/graphql" }
                    ]
                }
            }
        }
    }
}
```

```bash
wirken mcp sign github
wirken credentials add github-token --mcp-server github
```

| Field | Meaning |
|---|---|
| `credential_env` | The `env` variable whose `vault:` value is injected. The container gets a placeholder in it. The vault entry is one plain secret. |
| `host` | The host the value is sent to: one domain name, HTTPS on port 443. |
| `header`, `scheme` | The header the proxy sets, as `<scheme> <value>`, or the value alone without `scheme`. |
| `basic` | `true` sends the value, `user:password`, as HTTP Basic credentials: `header` is `Authorization`, `scheme` is not set, and the proxy sends `Basic <base64 of the value>`. |
| `query` | A query parameter name. The proxy sends the value as that parameter, in place of any the server gave it, and sets no header; `header` and `scheme` are not set. |
| `sigv4` | `{"region": R, "service": S}`: the proxy signs each request with AWS Signature Version 4 for R and S. The vault value is `access_key_id:secret_access_key`, or with `:session_token` after it; the container's placeholder stands for the whole. `header` and `scheme` are not set. The `Authorization`, `X-Amz-Date`, `X-Amz-Content-Sha256` and `X-Amz-Security-Token` the server sent are removed, its other `x-amz-` headers are kept under the signature, and a body is read whole, up to 32 MiB, to be signed. |
| `rate` | `{"per_minute": N, "burst": M}`: the route makes at most M requests at once and N a minute on average. A request past it is refused. Absent, the route is not limited. |
| `base_url_env` | The variable the server reads its API base URL from. The proxy sets it to `http://127.0.0.1:3180`. |
| `paths` | Which paths are forwarded, and to where on `host`. A `from` ending in `/` matches every path under it and `to` replaces that prefix. Any other `from` matches that path alone. The longest match wins. A rule with `methods`, such as `["GET", "HEAD"]`, forwards only those methods; one without forwards any. |

One block per entry: one credential, one host. The block, its `methods`, `basic`, `query`, `sigv4` and `rate` included, is inside the signed entry hash, and an entry without one, or a block without those, hashes as before. `egress.hosts` here lists the hosts GitHub redirects log and artifact downloads to; `api.github.com` is not among them.

**The route.** The server's command is started by a relay, the statically linked `wirken` binary mounted read-only at `/wirken-relay`, which listens on the container's loopback and runs the command as its child with stdin and stdout untouched. The relay copies each connection to the server's sidecar, which copies it to the proxy. Neither reads it or holds a secret or a rule. The proxy maps the path, checks the rule's methods and the route's rate, removes `Authorization`, `Proxy-Authorization` and the configured header, sets the value in the configured header, as Basic credentials, or as the `query` parameter, and makes the HTTPS request to `host` itself, at a global-unicast address it resolved. The response goes back as received. Nothing else is substituted: a placeholder in a body, a path, another query parameter or another header stays a placeholder. An injected server gets a sidecar whether or not it lists `egress.hosts`.

**Redirects.** The proxy follows a redirect (301, 302, 307, 308) only for a GET or HEAD with no body, to `host` itself, to a path the path map can produce, three times at most. Every other redirect is returned to the server.

**What injection gives.**

- The server and its sidecar hold a placeholder. The value is in no container environment, no secret file and nothing `docker inspect` reports.
- The method and path of every request to the bound host are on the chain: one `mcp_credential_injected` row per request, written before it is made, naming the credential, the host, the method and the path without its query. A followed redirect is one more row. A request whose row cannot be written is not made.
- There is no direct route to the bound host. The broker refuses a CONNECT or plain-HTTP request to it from an injected server, whatever `egress.hosts` lists, with a `sandbox_egress_verdict` row of reason `injected_host`.
- The gateway mints the placeholder and its leak detection knows it. A tool result, a message or a model request that carries it is refused with a `leak_refused` row naming `<credential> (placeholder)`.

**What it does not give.**

- The server still acts as the credential on the bound host. Every request it sends to a mapped path is authenticated, so it can read and write whatever the token can there. What bounds that is the token's scope and the path map.
- Hosts in `egress.hosts` are reached as before, through a tunnel the proxy does not see into.
- A response is checked for the credential's exact bytes in its head, the header names and values, and refused with `credential_in_response` if one carries them. A response body is not checked: a bound host that returns the value in a body hands it to the server. An encoded form of the value in a head passes as well.

#### What is refused

When the entry is loaded, as `sandbox_config_invalid`: a `credential_env` that is not a `vault:` value in `env` or is also in `secrets_in_env`; a `host` that is an address, a wildcard, or carries a port or a scheme; a `header` that is not a header name or is one the proxy sets itself (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `Proxy-Authorization`, `TE`, `Trailer`, `Keep-Alive`); a `scheme` that is not one word; a `base_url_env` that `env` also sets; an empty `paths`; a `from` or `to` that does not start with `/` or contains `..`, `%`, `?`, `#` or `\`; a prefix `from` whose `to` does not end in `/`; a repeated `from`; a `methods` entry that is not a method; `basic` with a `header` other than `Authorization` or with a `scheme`; `query` with a `header` or a `scheme`, or one that is not a parameter name; `query` and `basic` together; `sigv4` with `query`, `basic`, a `header` or a `scheme`, or a region or service that is not one word; a `rate` of zero. A `sigv4` value that is not `access_key_id:secret_access_key[:session_token]` is refused per request as `credential_unavailable`. A credential that is not a plain secret (an OAuth sign-in, an identifier) is not handed to the entry, with a `credential_destination_refused` row.

At request time, each with an `mcp_inject_refused` row and no credential set:

| `reason` | When | Answer |
|---|---|---|
| `unmapped_path` | No rule matches the path. | 404 |
| `method_not_allowed` | The matching rule lists methods, and this is not one. | 405 |
| `rate_limited` | The route's `rate` is spent. | 429 |
| `body_too_large` | A request to sign had a body over 32 MiB. | 413 |
| `unknown_route` | An `exec` asked for a credential no route is granted for ([egress.md](egress.md#credentials-for-exec)). | 404 |
| `path_shape` | A `.` or `..` segment, a backslash, or an encoded slash, backslash or dot. | 400 |
| `malformed` | An absolute or authority target, `CONNECT`, an `Upgrade`, both `Content-Length` and `Transfer-Encoding`, a head over 8 KiB or one that is not HTTP/1.x. | 400 |
| `resolution_failed` | The bound host resolved to no global-unicast address. | 502 |
| `credential_unavailable` | The proxy holds no value for the credential for this entry. | 502 |
| `credential_in_response` | The response head carried the credential's exact bytes. | 502 |
| `record_failed` | The `mcp_credential_injected` row could not be written. | 502 |

#### The GitHub server under a custom host

`GITHUB_HOST` makes the server treat the host as GitHub Enterprise Server. Measured on v2.2.0:

- REST requests go to `/api/v3/...` and GraphQL to `/api/graphql`, which the two rules above map to `api.github.com`.
- The tool list is the same as without the variable. `search_issues` uses lexical search instead of semantic, and the resolution-reason variant of the review-write tool is off.
- No tool uses the raw-content or upload host. File contents, directories and binary files are read through the REST API. A file of 1 MB or more comes back as a link to `raw.githubusercontent.com` that the server does not fetch.
- Log and artifact downloads answer with a redirect to a signed URL on another host, which the server fetches without the credential through its sidecar. Those hosts are the entry's `egress.hosts`.
- A renamed or transferred repository answers with a redirect on `api.github.com`, which the proxy follows.
- The server accepts a plain-HTTP host on loopback only, which the relay provides.
- A path with an encoded slash, backslash or dot is refused as `path_shape`.

## Network

A server with no `egress.hosts` and no `inject` runs with `--network none`.

A server that lists hosts gets the route `exec` gets under an allowlist ([egress.md](egress.md#sandbox-egress)): an internal network it shares only with its own egress sidecar, which is its `HTTP_PROXY` and `HTTPS_PROXY`, and a decision broker in `wirken-mcp-proxy`. For every connection the server opens through the sidecar, a CONNECT tunnel or a plain-HTTP request, the broker checks the target against the listed hosts, resolves the name itself, and drops any address outside global unicast. Each verdict, allowed or not, is a `sandbox_egress_verdict` row naming the agent and the server (`mcp_server`). Requests a server sends inside a tunnel it already holds are not decided again: a row stands for a connection, not for each HTTP request on it.

- An entry is a domain name, `*.` and a domain name (one label under it), or `*` for any domain name.
- CONNECT to port 443 and plain HTTP to port 80 are the only requests forwarded. IP-address targets are refused whatever the list says.
- A server that ignores the proxy variables and opens its own socket has no route anywhere.
- The CONNECT tunnel is not inspected after the target is decided. A client that presents a different TLS server name inside an allowed tunnel reaches whatever the allowed host's address serves for that name.

Where the daemon registers `runsc` with `--network=none`, a container it starts has no network of its own: under mode `gvisor` a server then reaches neither its sidecar nor an injected route, and its requests fail.

Proxied egress is verified on rootful Docker on Linux. It is refused with `egress_unsupported_runtime` on rootless Docker, Podman and Windows (`RuntimeFacts::egress_unsupported`, `crates/sandbox/src/lib.rs`); any other runtime, rootful Docker on macOS included, is not refused and not verified. `--network none` works on every runtime.

## How it works

On startup, `wirken-mcp-proxy`:

1. Removes any container, network and secret file an earlier proxy for the same data directory left behind (`container::sweep`, called from `crates/mcp-proxy/src/runner.rs`).
2. Verifies each entry's signature (see [Signing MCP entries](#signing-mcp-entries)). Each entry is verified and then started (steps 3 and 4) before the next is verified.
3. Starts each stdio server in its container, one container per agent and server, labelled with the data directory's instance, the agent and the server, and writes `mcp_server_sandboxed`.
4. Performs the MCP `initialize` handshake and calls `tools/list` to discover tools.
5. Adds discovered tools to the agent's tool definitions, prefixed with `mcp_{server}_`.

When the LLM calls an MCP tool, the proxy routes the call to the correct server via `tools/call` and returns the result. When the gateway stops, the proxy stops and removes every container, sidecar, network and secret file it started. A gateway killed outright is noticed too: the proxy holds a connection open on the gateway's refresh socket, and when it closes the proxy shuts down the same way and exits. The removal at startup (step 1) stays as the backstop.

### Restarts

When a contained server's container exits, the proxy writes `mcp_server_exited`, removes it, and starts the server again, running `initialize` and `tools/list` before the new run takes calls. Each agent turn asks the proxy for its current tool list, so the next turn offers the tools the restarted server has, including a server that was not up when the gateway started. Each restart is an `mcp_server_restart` row with its cause (`exited`, `start_failed`, `initialize_failed`, or `credential_changed` for a restart a vault change asked for, which has no delay) and delay. The delay starts at one second, doubles to a minute, and goes back to one second after a run that stayed up for a minute. After eight runs in a row that never complete `initialize`, the proxy writes `mcp_server_restart_abandoned`, logs an error, and stops trying until the gateway restarts. A server that initializes and later exits is restarted without limit.

When a run fails `initialize` or its container exits, the proxy logs the last 20 lines the server wrote to stderr, which it reads over the container's attach stream and keeps in memory. They go to the log only, not the audit chain: they are the server's own text and can hold anything, a credential included. The container runs with the `none` log driver, so the runtime keeps no copy of the server's stdout or stderr and `docker logs` returns nothing for it.

Servers run with `"sandbox": "off"` are not restarted.

## Per-agent MCP config

For multi-agent setups, place the config at `~/.wirken/agents/{agent-id}/mcp.json`. If a per-agent config doesn't exist, the shared `~/.wirken/mcp.json` is used.

## Trust boundary

MCP servers are an explicit trust extension by the operator. Read this section before adding a server.

### Process topology

```
wirken run                        gateway + agent (holds the vault key, provider API keys, audit handle)
  └─ wirken mcp-proxy             separate subprocess; holds the credentials the gateway hands it at spawn,
                                  never opens the vault, asks the gateway to refresh OAuth tokens
                                  and for a credential's current value after a server refuses it
       ├─ <server container>      one per agent and server, started through the container runtime
       └─ <egress sidecar>        one per server that lists egress hosts or injects a credential;
                                  that server's only route out
```

The proxy reaches each server through the container runtime's attach stream, not as a child process. Provider API keys, the agent's session log writer, and adapter Ed25519 secrets live in the gateway process and adapter subprocesses, and are not reachable from inside a server's container.

### What a contained server can reach

- **Files:** its install directory (read-only), the mounts its entry declares, its scratch directory, its own secret files, and its `/tmp`. Not the data directory (`audit.db`, `vault.db`, agent identity keys): no mount may be inside it or contain it. Not the operator's home unless a mount puts it there.
- **Network:** nothing, or HTTP(S) to its listed hosts through its sidecar, and the bound host of an `inject` block through the proxy only.
- **Credentials:** the `vault:` values in its own `env` block, and nothing else from the vault. For the one an `inject` block names, a placeholder.
- **Resources:** its memory, process and CPU limits.
- **Its declared tool surface,** which is operator-trusted like any tool.

### What containment does not cover

The boundaries are stated in [threat-model.md](threat-model.md#mcp-servers) and [threat-model.md](threat-model.md#shell). What an operator sees of them here:

- **The kernel.** Under Docker's default runtime the container shares the host kernel, bounded by namespaces, the seccomp profile and an empty capability set. `sandbox.json` `"mode": "gvisor"` puts it under `runsc` instead. The egress sidecar runs under Docker's default runtime in either mode.
- **Writable mounts.** Files a server writes there are owned by the operator's uid on the host.
- **Env-delivered secrets.** A variable in `secrets_in_env` is readable through `docker inspect` by anyone who can reach the Docker socket.
- **The image.** The signature covers the entry, not the image's contents; a digest-pinned `image` fixes them.
- **The server's own credentials.** A contained server holds its `vault:` values live, as a file or an environment variable, for as long as it runs. The egress allowlist is by host: the proxy does not see inside a CONNECT tunnel, so the server can write a value to any resource on a host it is allowed, a public one included. Leak detection on tool output matches the exact bytes of a stored secret; a value the server returns encoded, or split across two results, reaches the model. What bounds a server that misuses its credential is the scope of the token it was given, the hosts listed for it, and a digest-pinned image. A credential named by an `inject` block is the exception: the server holds a placeholder and can only use the value, on mapped paths of the bound host ([Injecting a credential](#injecting-a-credential)).

### `"sandbox": "off"`

A server with `"sandbox": "off"` runs as a child of `wirken-mcp-proxy` at the operator's UID, with no container, `cap_drop` or resource limit, and on Linux under a floor: before it execs it is confined by Landlock and the socket filter `exec` gets under sandbox mode `landlock` ([sandbox-properties.md](sandbox-properties.md#landlock-mode-sandboxmodelandlock)). It may read and execute the system's directories and the tree its `command` is installed in (the directory above the one the command resolves to on `PATH`; where that would be `/`, or would hold the home or data directory, the command's own directory, or the command alone: `install_tree`, `crates/mcp-proxy/src/host_paths.rs`), read and write a scratch directory of its own, `<data dir>/mcp-scratch/<agent>/<server>`, which is also its home, its `TMPDIR` and its working directory, and nothing else; every socket, a Unix one included, is refused. A kernel without Landlock ABI 3, or a system that is not Linux, does not start the server, with an error naming why. `StdioTransport::spawn_floored` clears its environment and adds back the minimal host-child set (`child_env::BASE`, `crates/sandbox/src/child_env.rs`), a short list of locale, time-zone and XDG directory variables (`SAFE_ENV_PASSTHROUGH`, `crates/mcp-proxy/src/mcp_transport.rs`) and its own `env` block. The `mcp_server_unsandboxed` row names the floor in `floor`. What is at risk:

An entry grants it more host paths in the block form of `"off"`:

```json
"sandbox": {"off": true, "paths": [
  {"path": "/home/me/projects", "writable": true},
  {"path": "/srv/docs"}
]}
```

Each path is read and executed beneath it, or read and written with `writable`. It must be absolute and exist when the server starts, or the entry is refused as `sandbox_config_invalid`; a path that contains or sits inside the vault or a key file is refused as `sandbox_path_holds_keys` (`check_grant`, `crates/mcp-proxy/src/host_paths.rs`). The paths are under the entry's signature. On Linux the gateway grants the MCP proxy the same paths when it starts it, so a path added later takes a restart. The bare `"off"` grants none, and `mcp_server_unsandboxed` names the install tree and each path in `floor`, with `read` or `read-write`.

A path under the home directory the server is not granted is named for the operator. One its arguments name, whole or after an `=`, is a warning at start and ends `floor` as `not granted: <path>`. One it is refused while it runs is read off its stderr, from a line saying `Permission denied`, `EACCES` or `Operation not permitted`, and logged once with the path and how to grant it; that stderr is also the tail a failed start shows. The stderr line is the server's own, so the path it names is the server's word, not the kernel's.

- **Files the floor admits.** It can read what the system's directories and its install tree hold, read and write its scratch directory, and reach the paths its entry grants. The data directory, the home directory and the rest of the filesystem are not reachable otherwise.
- **No network.** A server that calls a remote API does not work this way: run it in a container with `sandbox.egress.hosts`, or as an HTTP entry.
- **Per-MCP credentials in `env`.** Anything in its `env` block, `vault:`-resolved secrets included, is plaintext in its environment.

Treat such a server like a third-party CLI: audit the source and the package provenance before adding it, and give it only the credentials it needs.

### Signing MCP entries

`mcp.json` entries can carry an Ed25519 signature over the entry's canonical hash. The pattern mirrors signed skills: signatures are computed by an operator (or registry) key, an optional compile-time bundled root anchors trust, and the proxy refuses unsigned entries under an anchored build unless an explicit bypass is set.

**Default build.** `crates/mcp-proxy/src/wirken-mcp-pubkey.pub` ships empty. With no anchor, unsigned entries load (pre-anchor parity); signed entries verify against their inline `signer_key`; an invalid signature is always a hard fail.

**Anchored build.** Populate `wirken-mcp-pubkey.pub` with a hex-encoded 32-byte Ed25519 public key and rebuild. Under an anchor, each entry's `signer_key` must additionally carry a `signer_key_delegation` Ed25519 signature by the anchor over the raw 32-byte signer key. Unsigned entries refuse to load unless `WIRKEN_ALLOW_UNSIGNED_MCP=1` is set, in which case the bypass is logged and recorded on the audit chain as `mcp_entry_verified` with signer `<unsigned-bypass>` once per agent and entry, at load (`pre_spawn_verify`, `crates/mcp-proxy/src/mcp_registry.rs`); a supervisor restart of that server is not logged or recorded again.

**Anchor rotation requires rebuilding the binary.** An anchor file at the same UID as the gateway adds no real defense; the anchor is meaningful only when the binary itself is what an attacker cannot replace without operator action.

**Canonical hash layout.** `crates/mcp-proxy/src/mcp_signing.rs::hash_mcp_entry` is the source of truth.

- **Stdio:** `sha256("stdio\0" || name_len_le || name || command_len_le || command || arg_count_le || (per-arg arg_len_le || arg) || env_count_le || (per-env key_len_le || key) || sandbox || costs || exchange)`. Env keys, sorted ascending. Env values are not in the payload because they are `vault:NAME` references the proxy resolves at load time; the signature stays stable across vault rotations of the same logical credential.
- **Stdio `sandbox`:** absent, it adds nothing, so an entry signed before the block existed keeps its signature (and is then refused at start for having no block). Present, it is `"sandbox\0"` followed by `"off\0"` (and, when the entry grants paths, `"paths\0"` and the paths sorted, each as the path and a `writable` byte), by `"container\0"` and every field of the block, or, for a block that did not parse, by `"invalid\0"` and the length-prefixed JSON value: `image` and `install_dir` (each a presence byte, then length-prefixed), `egress.hosts` sorted and deduplicated, `mounts` sorted by target, source and `writable` (each as source, target and a `writable` byte), a `scratch` byte, `memory_mb`, `pids` and the bits of `cpus` (each a presence byte, then a little-endian `u64`), and `secrets_in_env` sorted and deduplicated. Lists are a little-endian `u32` count, then each item length-prefixed. Widening a server's hosts or mounts, raising its limits, or moving a secret into its environment changes the hash, so a signed entry no longer verifies until it is re-signed.
- **Http:** `sha256("http\0" || name_len_le || name || url_len_le || url || auth_kind_le || costs || exchange)` where `auth_kind_le` is `u8`: 0 = none, 1 = bearer, 2 = oauth2. The credential ref is not in the payload for the same reason.
- **`costs`,** on both: nothing when the entry declares no `tool_costs`, so an entry signed before the field existed hashes unchanged; otherwise `"costs\0"`, a little-endian `u32` count, then each tool name length-prefixed followed by its cost as a little-endian `u64`, sorted by name.
- **`exchange`,** on both, after `costs`: nothing when the entry has no `exchange` block; otherwise `"exchange\0"` and the audience length-prefixed. A server whose entry has one acts for the caller of a proxy client's call with a token exchanged for that caller ([proxy-identity.md](proxy-identity.md#token-exchange)).

**What the signature attests.** "This is the entry config the publisher intended," the sandbox block included: the image reference, what the server may reach, and how its secrets are delivered. It does not attest to the binary at `command` or to the contents of an image tag ([threat-model.md](threat-model.md#mcp-servers)); a digest-pinned `image` fixes the contents.

**CLI.** `wirken mcp sign <server>` signs one entry against `~/.wirken/signing-key.hex` (shared with `wirken skills sign`; generated on first use). `wirken mcp verify [<server>]` reports `valid` / `invalid` / `unsigned` per entry, applying the delegation gate when an anchor is configured.

**Audit.** Every load attempt lands on the `gateway-mcp` sentinel session as `SessionEvent::McpEntryVerified { server_name, signer }` or `SessionEvent::McpEntryRefused { server_name, reason }`. A stdio entry that verified and was then refused by the sandbox has both rows; its `reason` is one of the four in [When a server is not started](#when-a-server-is-not-started). The same session carries how each server ran:

| Kind | Written |
|---|---|
| `mcp_server_sandboxed` | At every contained start, restarts included: agent, image, image id and registry digest, runtime, container id, egress hosts, mounts, limits, and the names of secrets delivered as files and through the environment. Never a value. |
| `mcp_server_unsandboxed` | At every start of a server with `"sandbox": "off"`. |
| `mcp_server_exited` | A contained server's container exited, with its exit code: on its own, or stopped by the proxy at shutdown (`stopped_by_proxy: true`). |
| `mcp_server_restart` / `mcp_server_restart_abandoned` | See [Restarts](#restarts). |
| `sandbox_egress_verdict` | One per connection the server's sidecar hands to the broker, with `mcp_server` set. A request the sidecar turns away before asking (a head that is too large, times out or does not parse) gets no row. |

The gateway writes one more on its own `gateway-mcp-credentials` lane:

| Kind | Written |
|---|---|
| `mcp_credential_refetched` | The gateway sent the proxy a credential's current vault value after an HTTP server refused it. Names the credential, never the value. |
| `mcp_credential_refresh_discarded` | The gateway refreshed an OAuth credential and did not write the result, because the entry was removed or signed in again during the refresh (`reason`); the removal or the new sign-in stands. Names the credential, never the value. |

All of them are on the default typed-SIEM forwarded set; consumers can pivot on `kind == "mcp_entry_refused"` without an opt-in.

## Supported transports

- **stdio**: start the server in its container (or, with `"sandbox": "off"`, as a host process) and communicate via stdin/stdout. Default for local MCP servers.
- **HTTP**: connect to a remote MCP server over HTTPS. Plain `http://` is accepted for `localhost`, `127.0.0.1` and `[::1]` only; any other `http://` URL is refused (`HttpTransport::new`, `crates/mcp-proxy/src/mcp_transport.rs`). No redirect is followed: a call goes only to the URL the entry names, which the signature covers. A server that answers with a redirect fails the call, and the error names the target without its query. If that is the server's URL, set it in the entry and sign it again. The transport is MCP's Streamable HTTP: every POST accepts `application/json, text/event-stream`, and the response to a request is read from a JSON body or from an event stream. A session id the server returns from `initialize` (`Mcp-Session-Id`) is sent on every later call, and a server that returns none gets none. Each call after `initialize` carries `MCP-Protocol-Version` with the version the server answered. A stream that ends before its response fails the call; it is not resumed. An HTTP server that does not start is listed with its error, without its URL, in the `wirken chat` Tools panel (`/tools`), in the Connectors of the WebChat Gateway page, and in the gateway's start output. Supports three auth modes:
  - `NoAuth`: no authentication header.
  - `BearerAuth`: static bearer token from the vault.
  - `OAuth2Auth`: authorization code flow with PKCE via the `oauth2` crate. Token refresh is automatic. Bootstrap an OAuth credential with `wirken mcp authorize <server>`; see [`credentials.md`](credentials.md) for the interactive scope picker and the inspection / rescoping commands.

The MCP proxy runs as a separate process (`wirken-mcp-proxy`), communicating with the agent over a Unix domain socket. MCP credentials (bearer tokens, OAuth access tokens) are handed to the proxy process by the gateway at spawn and never exposed to the agent; OAuth refresh tokens and client secrets stay in the gateway, which refreshes on the proxy's request. When an HTTP server refuses a credential, with a 401 or a `WWW-Authenticate` challenge carrying `error="invalid_token"`, the call fails and the proxy asks the gateway for that credential's current vault value, so the next call carries a credential the operator rotated with `wirken credentials rotate` or authorized again with `wirken mcp authorize`, without a restart. A credential rotated, removed or revoked in the vault reaches the proxy within seconds without a refusal: the proxy takes the current value, or drops it, and starts again each stdio server that reads it ([credentials](credentials.md#changes-while-the-gateway-runs)). A 401 fetches whatever its challenge says; a challenge naming `insufficient_scope` on any other status does not fetch, since a new value of the same grant would not help (`credential_refused`, `crates/mcp-proxy/src/mcp_transport.rs`).

## Declaring what a tool costs

An MCP tool can carry a per-call cost, in USD micros, on its server entry:

```json
{
  "servers": {
    "vendor": {
      "transport": "stdio",
      "command": "/opt/mcp/vendor-mcp",
      "sandbox": { "image": "debian:bookworm-slim", "install_dir": "/opt/vendor-mcp" },
      "tool_costs": { "provision": 600000 }
    }
  }
}
```

A tool named here is gated by the agent's budget rather than by the permission tier model. Before the call, the window's spend is checked against the agent's ceiling; after a call that succeeded, the declared cost is debited. Both go through the same ledger and the same `BudgetExceeded` row that inference spend uses, so one budget covers both. A refused or failed call debits nothing.

A tool absent from `tool_costs` is not budget gated and debits nothing, which is every tool on every server until an operator declares otherwise. Spend is not a permission tier, so nothing about a declared cost changes what tier a tool sits at: MCP tools stay Tier 3 and still prompt.

The figure is what the operator declares, not what the vendor charges. Nothing reconciles the two. This is a budget set against calls known to be expensive, not metering.

`tool_costs` is inside the signed entry envelope. Declaring, editing or removing a cost changes the entry hash and requires re-signing, so a cost cannot be zeroed while the entry still verifies. Entries signed before the field existed hash unchanged and keep working.

When the gate turns a call away, the `BudgetExceeded` row names the tool:

```json
{ "kind": "budget_exceeded", "agent_id": "default",
  "window_spend_usd_micros": 600000, "ceiling_usd_micros": 500000,
  "window": "day", "action": "blocked", "tool": "mcp_vendor_provision" }
```

An inference block carries no `tool`, which is how the two are told apart.
