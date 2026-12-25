# Configuration reference

All configuration lives in the data directory: `WIRKEN_DATA_DIR` when set,
`~/.wirken` otherwise. The gateway, the CLI and the child processes the
gateway spawns all resolve it through one function, so setting the variable
moves every process at once.

## Files

| File | Purpose | Created by |
|------|---------|-----------|
| `provider.json` | LLM provider, model, base URL | `wirken setup` |
| `vault.db` | Encrypted credentials | `wirken setup` |
| `audit.db` | Session log (`session_events`, per-session hash chain) plus a legacy `audit_events` view for SIEM | `wirken run` |
| `audit/audit-signing.{key,pub}` | Chain-head signing keypair | `wirken run` |
| `audit-alarms.log` | Out-of-chain integrity alarms | `wirken run` |
| `sessions.db` | Session metadata | `wirken run` |
| `agent_config.db` | Agent configs, channel bindings, subagent ceilings | `wirken agents add` |
| `permissions.db` | Tool approval records | `wirken run` |
| `permissions.json` | Default grant window (`default_expiry_days`, 30 when absent) | Manual |
| `adapters.db` | Registered channel adapters and Ed25519 keys | `wirken channel add` |
| `webchat.json` | WebChat's port and session token, 0600, rewritten at every start; read by `wirken webchat open` | `wirken run` |
| `senders.db` | Inbound sender allowlist, read on every message | `wirken senders add` or `wirken run` |
| `hooks.db` | Registered observe, veto and egress hooks | `wirken hooks register` |
| `cron.db` | Scheduled cron jobs | `wirken cron create` |
| `memory.db` | Labelled cross-channel memory entries | `wirken run` |
| `imported.db` | Imported assistant archives | `wirken import` |
| `lyrik.json` | Lyrik settings. Keys read: `walks_dir`, the walks directory for targets that do not set their own (default `lyrik/walks/`), `walk_tool_rounds`, the model calls a walk's turn may make (default 20), `fix_tool_rounds`, the model calls each agent of the defender fix step may make (default 60), `walk_continuations`, `transport_retries`, `run_ceiling_usd`, `run_ceiling_model_seconds`, `run_ceiling_model_calls`, and `plan_child_binary`, the absolute path of the agent program a run on the child-process route starts for each turn; see [lyrik.md](lyrik.md#lyrikconfigjson) | Manual |
| `lyrik/runs/` | Per-run verification metadata (`target_workspace`, staged skill paths, `staging_root_pub`, and session `lanes`) read by `wirken sessions verify` on `lyrik-<run-id>` sessions | `wirken lyrik run` |
| `update.json` | `wirken update` settings. Key read: `mirror`, a local mirror of the release files used instead of GitHub; see [update.md](update.md#mirrors) | Manual |
| `sandbox.json` | Sandbox settings. Keys read: `mode`, `image`, `network`, `shell`, `sidecar_binary`, `memory_mb`, `pids_limit`, `timeout_secs`, `cgroup_parent`, `commands`; any other key is named in a startup warning and ignored. `mode` is `exec-only`, `gvisor`, `kata`, `landlock` or `off`; `cgroup_parent` is a delegated cgroup `landlock` limits each `exec` under, and `commands` holds the command rules `landlock` applies ([sandbox-properties.md](sandbox-properties.md#landlock-mode-sandboxmodelandlock)). With no file, or no `mode` key, the mode is `exec-only`. A `mode` that is none of the four, or a file that cannot be read or parsed, is refused with an error naming the file and the value: `wirken run`, `wirken ask`, `wirken lyrik` and the MCP proxy do not start | `wirken setup` or manual |
| `siem.json` | SIEM forwarding config | Manual or org config |
| `budget.json` | Per-agent budgets: USD and model-time ceilings | Manual |
| `budget.db` | Durable per-agent ledger of spend and model time | `wirken run` |
| `mcp.json` | MCP server config | Manual or org config |
| `mcp-proxy.json` | MCP call bounds. Keys read: `call_wait_secs`, how long a call waits for a server another call holds (default 20), and `call_timeout_secs`, how long a call waits for each answer (default 30); each 1 to 3600. Read by the MCP proxy at start; a file that does not parse, or a value out of range, stops the proxy. See [mcp.md](mcp.md#calls-at-a-server) | Manual |
| `tool_policy.json` | Org allow and deny tool lists | `wirken setup --org` |
| `org.url` | Organization config endpoint | `wirken setup --org` |
| `registry-root.pub` | Operator skill-registry root (mode 0o644) | `wirken skills trust-root` |
| `signing-key.hex` | Per-author skill and MCP signing seed | `wirken skills sign` |
| `keychain/` | age-encrypted device key when the OS keychain is unavailable | `wirken setup` |
| `skills/` | Installed skills | `wirken skills install` or setup |
| `agents/<id>/` | Per-agent `identity.{key,pub}` and `identity-mldsa65.{key,pub}`, `workspace/`, `skills/`, `mcp.json`. The `workspace/` is shared by all of that agent's channels and sessions | `wirken agents add` |
| `sockets/` | Unix domain sockets for IPC. On Windows the gateway uses named pipes derived from these path stems and the directory holds no live files | `wirken run` |
| `workspace/` | Default agent workspace, shared by all of its channels and sessions | `wirken run` |
| `proxy.json` | The proxy listener: upstreams, bind, TLS, archive, identity provider. The listener is off without it; see [inference-proxy.md](inference-proxy.md#turning-it-on) | Manual |
| `proxy_tokens.db` | Proxy client tokens, as digests, and a hash of each request's message list for thirty days | `wirken proxy token issue` |
| `proxy_archive_keys.db` | One wrapped key for each archived body, and the encrypted search text of each. Back it up with `vault.db`; see [proxy-archive.md](proxy-archive.md) | `wirken run` |
| `workspace-history/` | The content agents' `write_file` and `exec` replaced, each file encrypted under a key of its own; see [permissions-and-identity.md](permissions-and-identity.md#rolling-back-what-an-agent-wrote) | `wirken run` |
| `workspace_history_keys.db` | One wrapped key for each file in `workspace-history/`, under the vault entry `workspace-history-key`. Back it up with `vault.db` | `wirken run` |
| `approvers.db` | Channel approver allowlist and approval chats | `wirken approvers add` |
| `gateway.lock` | Held by the running gateway, with its process id. A second `wirken run` on the directory refuses to start | `wirken run` |

`wirken run` reads `provider.json`, `agent_config.db`, `tool_policy.json`,
`sandbox.json`, `budget.json`, `permissions.json`, `mcp.json`, `skills/`, and
`proxy.json` with its certificate, once at start; a change to any of them
takes effect at the next start. It
reads `permissions.db` and `senders.db` on every check, `proxy_tokens.db` on
every proxied request, `cron.db` on every
scheduler tick, and takes up changes to `vault.db`, `adapters.db` and
`hooks.db` within seconds.

The data directory is created at mode 0o700, and re-chmod'd on every start so
a loose 0o755 left by an earlier run or a permissive umask converges back.

## provider.json

```json
{
    "provider": "openai",
    "model": "gpt-4o",
    "base_url": "https://api.openai.com/v1"
}
```

Values `wirken setup` writes: `openai`, `anthropic`, `gemini`, `bedrock`,
`ollama`, `tinfoil`, `infomaniak`, `hetzner`, `custom`. Privatemode is saved
as `openai` pointed at its loopback proxy (`http://localhost:8080/v1` by
default), and NIM as `custom`, which covers any OpenAI-compatible endpoint.

`base_url` is HTTPS, or plain HTTP to `localhost`, `127.0.0.1` or `[::1]`.
`wirken setup` asks again for any other URL, and checks an organization's
`provider.json` the same way; `wirken run` does not start while an agent's
`base_url`, or a channel override's, is one, and names which. Setup's model
listing and Ollama probe go to the URL under the same rule. A
host that is not ASCII is written in its `xn--` form. No provider request
follows a redirect, and the key is sent only to the origin its vault entry
allows ([credentials.md](credentials.md#where-a-credential-may-go)).

Bedrock adds a `region` field:

```json
{
    "provider": "bedrock",
    "model": "<bedrock-model-id>",
    "base_url": "https://bedrock-runtime.us-east-1.amazonaws.com",
    "region": "us-east-1"
}
```

The `openai` provider also runs on the operator's own plan at OpenAI instead
of an API key ("Continue with ChatGPT" in `wirken setup`):

```json
{
    "provider": "openai",
    "auth": "plan",
    "credential": "openai-plan",
    "model": "<slug from the signed-in account's model list>",
    "base_url": "plan-sign-in"
}
```

`auth` is `key` (the default when absent) or `plan`. `credential` names the
vault entry `wirken credentials authorize` wrote, `openai-plan` when absent.
Plan mode has a fixed endpoint: requests go to
`https://api.openai.com/v1/responses` and sign-in to
`https://auth.openai.com`. `base_url` is absent or `plan-sign-in`, which is
not an endpoint: a Wirken release from before plan mode reads `base_url` as
the endpoint and refuses this value before making any request. Any other
`base_url` is refused at start. A plan agent row in `agent_config.db`
carries the same `base_url`. `auth: plan` on any provider other than `openai` is
refused. A `channel_overrides` entry cannot use plan mode, by `auth` or by
naming a plan entry as its `api_key_name`; register an agent on the plan and
bind the channel to it. The plan's models have no documented context window,
so Wirken assumes a fixed 128,000 tokens for all of them. Sign-in, refresh and
sign-out: [credentials.md](credentials.md#plan-sign-in-openai).

The API key is resolved from the vault entry `<provider>-api-key`. No
request goes out without a key to a provider that authenticates by one:
`openai` (except on this host, where Privatemode's proxy holds its own),
`anthropic`, `gemini`, `bedrock`, `tinfoil`, `infomaniak` and `hetzner`.
`wirken ask` refuses such a call with "No API key available for
'<provider>'", and an agent on one of them saved with no key attached is
refused that way by `wirken ask` and stops `wirken run` at start, naming
`wirken agents set <id> --api-key`. `ollama`, `custom`, `privatemode`, and
loopback `openai` (`localhost`, `127.0.0.1`, `[::1]`) take none (`wirken lyrik
run` follows the same `LlmConfig::needs_api_key()` rule, opportunistically
reading a vault key if one is stored). The model
an agent runs is operator configuration, not a chat setting: there is no
user-facing model selector and no chat command switches it. A per-agent
override in `agent_config.db` takes precedence over this file, so pinning a
model version means editing one of the two and restarting.

`hetzner` is the Hetzner Inference API at `https://inference.hetzner.com/v1`,
run in Hetzner's own data centers in Europe. Its key is an Inference Token
created in Hetzner Console under the project's Inference tab, stored as
`hetzner-api-key`; a token made for Hetzner's inference experiment is
refused. Requests take the OpenAI chat path, streaming included. A `hetzner`
agent or `provider.json` entry on the experiment's base,
`https://inference.hetzner.com/api/v1`, which answers 404, is moved to `/v1`
when Wirken next reads it; an agent on `custom` pointed there is not.
The chat models are `zai-org/GLM-5.3`, `zai-org/GLM-5.3-Flash` and
`Aleph-Alpha/Kolibri-1`; `wirken setup` lists what the token's `/models`
returns. Each of the three ran a live turn with a tool call on 2026-12-02: a
`wirken ask` whose reply needed a `read_file` call, made and answered at
`/v1`. Each returns reasoning alongside its tool call, recorded as
`reasoning` on the `assistant_tool_calls` row. Wirken assumes a 262,144-token window for every Hetzner model,
Kolibri 1's; GLM 5.3 and GLM 5.3 Flash take 1,048,576. Wirken sends no
`reasoning_effort`, so each model reasons at Hetzner's default: `max` for
the GLM models, `high` for Kolibri 1. Calls are priced at Hetzner's EUR
prices and counted against a USD ceiling at the rate `budget.json` sets
([cost-monitoring.md](cost-monitoring.md#prices-in-another-currency)).

## Confidential inference

Two providers run the model inside a hardware TEE. Both are configured through
`wirken setup`; neither changes the rest of the pipeline.

### Tinfoil

`wirken setup` picks **Tinfoil**, stores the key under `tinfoil-api-key`, and
writes `provider: "tinfoil"`. Dispatch goes through the `tinfoil-rs` SDK,
pinned in `crates/agent/Cargo.toml`, which constructs its client on the first
chat call and performs four checks:

1. **Hardware attestation.** AMD SEV-SNP report fetched from the enclave,
   ECDSA P-384 signature verified, VCEK to ASK to ARK chain validated, enclave
   measurement extracted from the verified report.
2. **Code provenance.** Latest release attestation pulled from the published
   enclave repo, DSSE signature verified against the certificate's P-256 key,
   certificate validated as issued by GitHub Actions for that repo, source
   measurement extracted from the signed in-toto statement.
3. **Measurement comparison.** Enclave measurement against source measurement.
   A mismatch is a hard verification failure.
4. **TLS binding.** The SDK connects to the enclave and compares the public
   key of the certificate it is served with the TLS key fingerprint in the
   attestation document. A mismatch is a hard verification failure.

The SDK then pins a client to that key fingerprint. All chat traffic flows
through it, so a MITM with a compromised CA cannot intercept. A failed check
fails the model call, and nothing is cached.

The verified client is cached for the life of the process and the enclave is
not attested again while it is. It is dropped in one case: a chat request
that fails at the connection, before any HTTP exchange, which is what a
rotated certificate looks like to the pinned client and also what an
unreachable network looks like. That request fails, and the next one runs all
four checks again. An HTTP error from the enclave, or a failure after the
connection is up, leaves the cached client in place.

The enclave attested is one the key may be sent to. The SDK's discovery
endpoint lists routers; one is attested and used only when the key's vault
entry allows its origin (`wirken credentials grant tinfoil-api-key --provider
tinfoil --base-url https://<router>`). A listed router the entry does not
allow is not attested and gets no key, and `wirken run` records one
`credential_destination_refused` row for it. The enclave at the configured
`base_url`, `inference.tinfoil.sh`, which `wirken setup` grants, is tried
last. The SDK is handed no key; Wirken puts it on the request to the attested
host.

A model listing carries the key too, so `wirken setup` and `wirken agents set
--model list` ask for it through the same attested, pinned client, at the
configured `base_url` only. If the enclave cannot be attested the listing
says why and the model id is typed.

Chat traffic uses the same OpenAI-compatible build and parse path as other
providers, with the pinned client substituted. Tool calling works. Streaming
and the SDK's `chat_relaxed` escape hatch for vendor extensions are not wired.
The SDK is AGPL-3.0; wirken stays MIT.

The connection to the enclave is the SDK's own, built on the process
default, and offers X25519MLKEM768 first, negotiated when the enclave
supports it ([architecture.md](architecture.md#6-llm-integration)).

### Privatemode

Privatemode runs as a local proxy. Start it on loopback, because the upstream
image binds `0.0.0.0` by default and constraining that is the deployer's job:

```bash
docker run -d --name privatemode-proxy \
  -p 127.0.0.1:8080:8080 \
  ghcr.io/edgelesssys/privatemode/privatemode-proxy:latest \
  --apiKey <YOUR_ACCESS_KEY>

curl -s http://127.0.0.1:8080/v1/models | head    # JSON, not an error
```

`wirken setup` picks **Privatemode**, accepts the default proxy URL, and
writes a `provider.json` pointing at it. The access key lives encrypted in the
vault. Wirken opens an OpenAI-shape client at
`POST http://localhost:8080/v1/chat/completions`; it speaks the documented
HTTP API directly, since Privatemode ships JS and Wasm SDKs but no Rust one.
Proxy attestation happens before wirken sends any request, and the proxy
writes manifest transitions to `log.txt` in its workspace.

Pin the proxy image to a release at or above v1.33; backends dropped support
for older clients. Anthropic-shape responses do not return
`cache_creation_input_tokens` separately, folding them into `input_tokens`, so
audit consumers must not assume the field is present.

**Gaps.** Wirken does not verify Privatemode attestation independently; it
trusts the proxy handshake. No CI integration test exercises the Privatemode
path end to end; the adapter and LLM client paths have unit coverage and the
round trip against a real proxy is verified by hand. The access-key credential
is per-agent, not per-caller, so a multi-user deployment cannot bill inference
to distinct humans.

### Verifying either round-trip

```bash
wirken sessions list              # find the session id
wirken sessions verify <id>       # exits 0 when the chain is intact and nothing diverges
```

Each turn writes one `LlmRequest` carrying the provider and model, which is
wirken's record that the turn went where you configured it.

To route one channel to a confidential provider and leave others elsewhere,
create a named agent and bind that channel to it; see
[multi-agent.md](multi-agent.md).

## siem.json

```json
{
    "target": "datadog",
    "endpoint": "https://http-intake.logs.datadoghq.com/api/v2/logs",
    "api_key": "your-dd-api-key",
    "service": "wirken",
    "environment": "production"
}
```

`target` is `datadog`, `splunk`, `sentinel` or `webhook`. HTTPS is required
for non-localhost endpoints. Per-target envelope shapes, the typed pipe's
opt-in keys, HMAC, and the Sentinel two-stream split:
[siem-forwarder.md](siem-forwarder.md).

## budget.json

```json
{
    "default": { "mode": "alert", "ceiling_usd_micros": 5000000, "window": "day" },
    "agents": {
        "work": { "mode": "block", "ceiling_usd_micros": 10000000, "window": "day" },
        "local": { "mode": "block", "ceiling_model_seconds": 3600, "window": "day" }
    }
}
```

`mode` is `off` (the default), `alert` or `block`; `window` is `hour`, `day`
or `week`; `ceiling_usd_micros` is USD micros (1 USD = 1,000,000);
`ceiling_model_seconds` is seconds of model time, the wall-clock time the
agent's model calls take, which the gateway measures itself and so holds for
a local model with no price. An entry sets either ceiling or both. An `alert`
or `block` entry that sets neither is refused at gateway start. Resolution
for an agent is its per-agent entry, else the global `default`, else off. A
per-agent entry fully replaces the default rather than merging, and an
explicit per-agent `"mode": "off"` opts that agent out even under a global
default. A sub-agent runs on the budget of the agent at the top of its spawn
chain, not on its own entry. A block-mode budget with a USD ceiling refuses
every call of an agent in plan mode, since plan requests carry no per-token
price; one that sets only `ceiling_model_seconds` does not. Enforcement
behaviour, model time, fail-closed handling and the uncosted-provider gap:
[cost-monitoring.md](cost-monitoring.md#enforcement).

`usd_per_unit` sets the USD one unit of another currency buys, `{"EUR":
1.08}`, for a provider that prices in it
([cost-monitoring.md](cost-monitoring.md#prices-in-another-currency)). A key
that is not an ISO 4217 code, `USD` itself, or a rate that is not positive is
refused at start.

## mcp.json

Install the server first, then give its entry a `sandbox` block naming the
image it runs in:

```bash
npm install --prefix ~/.wirken/mcp/filesystem @modelcontextprotocol/server-filesystem
docker pull node:22-slim
```

```json
{
    "servers": {
        "filesystem": {
            "command": "/opt/mcp/node_modules/.bin/mcp-server-filesystem",
            "args": ["/projects"],
            "sandbox": {
                "image": "node:22-slim",
                "install_dir": "/home/user/.wirken/mcp/filesystem",
                "mounts": [{ "source": "/home/user/projects", "target": "/projects" }]
            }
        }
    }
}
```

Each stdio server runs in its own container with no network unless
`sandbox.egress.hosts` lists hosts. An entry with no `sandbox` block is
refused; `"sandbox": "off"` runs that one server on the host instead. A
`vault:` value in `env` resolves from the encrypted vault and reaches the
server as a file, `NAME_FILE`, unless `sandbox.secrets_in_env` lists the
variable. With `sandbox.inject` the server gets neither: it holds a
placeholder, and the MCP proxy sets the credential on its requests to the one
bound host ([mcp.md](mcp.md#injecting-a-credential)). An HTTP server's calls
follow no redirect. See [mcp.md](mcp.md).

## Environment variables

| Variable | Purpose |
|----------|---------|
| `WIRKEN_DATA_DIR` | Override the data directory (default: `~/.wirken`) |
| `WIRKEN_VAULT_PASSPHRASE` | Passphrase for the age-file keychain; every credentials verb reads it when set and prompts only when it is not |
| `WIRKEN_SKILLS_INDEX` | Override the skill registry URL |
| `WIRKEN_CACHE_MODE` | `drop` bypasses the agent LRU cache so every inbound message wakes a fresh agent from the session log. Default: `cached` |
| `WIRKEN_AGENT_CACHE_SIZE` | LRU cache capacity in hot sessions. Default: `64` |
| `WIRKEN_ASK_APPROVAL_TIMEOUT_S` | Deadline on the `wirken ask` approval prompt. Default: `60` |
| `WIRKEN_CLI_APPROVAL_TIMEOUT_S` | Seconds a request waits in the operator's pending queue (`wirken permissions pending`) before it is denied. Default: `300` |
| `WIRKEN_VETO_BUDGET_MS` / `WIRKEN_EGRESS_BUDGET_MS` | Cumulative hook-dispatch budget. Default `1000` each, per-hook ceiling 500ms |
| `WIRKEN_AUDIT_VERIFY_EVERY_FLUSHES` | Flush cycles between continuous verification passes. Default: `100` |
| `WIRKEN_LIVE_RELOAD_INTERVAL_S` | Seconds between the gateway's looks at `vault.db`, `adapters.db` and `hooks.db` for changes made by another process. Default: `2`. A whole number from `1` to `3600`; `wirken run` does not start on anything else |
| `RUST_LOG` | Log verbosity, e.g. `RUST_LOG=wirken=debug` |

Per-adapter port and token overrides (`WIRKEN_TEAMS_PORT`,
`WIRKEN_WHATSAPP_PORT`, `WIRKEN_GOOGLE_CHAT_PORT`, `WIRKEN_IMESSAGE_PORT`,
`WIRKEN_SLACK_TOKEN` and siblings) are described with each channel in
[channels.md](channels.md). The escape-hatch variables are inventoried in
[security-properties.md](security-properties.md#documented-escape-hatches).
