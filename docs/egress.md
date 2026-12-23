# Egress

The skill-set `egress.domains` allowlist is a control on a specific set of agent built-in tools, not a network boundary ([threat-model.md](threat-model.md#network)). This page documents what `egress.domains` covers, what it does not, and where operators bound the gaps.

## What `egress.domains` covers

`EgressClient` mediates outbound HTTP for four built-in agent paths:

- `web_search`: the agent's web-search tool.
- `generate_image`: the agent's image-generation tool.
- `http_request`: the agent's general HTTP tool. See [The `http_request` gate](#the-http_request-gate) below.
- The Zirkel daily-fetch transport: `wirken zirkel run` uses an `EgressClient` constructed with an explicit `RateLimitConfig` so per-source daily budgets apply.

Each call resolves the request host against the agent's effective `egress.domains` allowset (the union of every loaded skill's `egress.domains` declaration). Hosts not in the allowset are denied pre-flight, before any TCP connection and without consuming the rate-limit budget. Wildcard `"*"` is supported on the allowset; `"*.example.com"` style suffix patterns are also supported.

A fresh install attaches the 16 bundled skills. Each declares
`egress: mode: deny`, and none lists `web_search`, `generate_image` or
`http_request` in `tools.allow`, so all three are refused there and recorded
as `SkillPermissionDenied`. A host becomes reachable only when a loaded skill
names it, or when a skill declares `egress.domains: ["*"]`.

An agent with no skills attached is a different state: nothing loads from
`<data_dir>/skills/` or the agent's own skills directory, and it has no
preset. No allow-set is declared, so `http_request` reaches no host: every
request is refused pre-flight and recorded as `SkillPermissionDenied`.
`web_search` and `generate_image` do not take a host from the model:
`web_search` posts to DuckDuckGo and `generate_image` to the configured
provider's image endpoint. With no skills attached those two are not
restricted.

Source: `EgressClient::check_egress` (host-based check) and `EgressClient::check_egress_declared` (the no-allow-set refusal for `http_request`) in `crates/agent/src/egress.rs`; `merge` in `crates/agent/src/skill_perms.rs` (allowset resolution).

## The `http_request` gate

`http_request` is Tier 1, so the interactive approval flow adds no prompt
while the session has read nothing restricting. Authorization is the skill's
own permissions block plus an operator-set credential binding, and every
failure of those is a refusal recorded as `SkillPermissionDenied`. Four checks
run before the request is built (`crates/agent/src/http_tool.rs::gate`, called
from `Agent::execute_tool` in `crates/agent/src/runtime.rs`):

- **Method.** `GET`, `HEAD`, `POST` only.
- **`tools.allow`** must contain `http_request`.
- **`http.post_paths`** must contain the exact host, port and path for a
  POST, query string ignored. Some REST APIs expose search as a POST; this
  is the only write-shaped verb the tool permits, and only to a pre-declared
  endpoint. A declared POST path is matched by host, port and path alone, so
  an endpoint that multiplexes operations in the request body (GraphQL,
  JSON-RPC, a batch API) is write-capable once declared, whatever the method
  rule says: declare one only for a credential whose own scopes are
  read-only.
- **`credentials.allow`** must contain any vault slot named in the call. The
  model names a slot by string and never supplies a secret value.

A request that clears all four still goes out through `EgressClient`, so the
host allowset above applies on top. An agent set with `wirken agents set <id>
--http-rate <per minute>[/<burst>]` is also held to that rate per host: a
request over it fails with a result that names the rate, before any check
above and before anything is sent.

The port is part of each of these matches, and it is 443 where an entry
names none. A host in `egress.domains`, an `http.post_paths` entry and a
credential's `--host` each admit that host on port 443 only. Another port
needs an entry that names it: `api.example.com:8443` in `egress.domains`,
`https://api.example.com:8443/search` in `http.post_paths`, `--host
api.example.com:8443` on the credential. Such an entry admits that port and
not 443. Under `egress.domains: ["*"]` any host is reached on any port. This
rule is `http_request`'s; `web_search`, `generate_image` and the Zirkel
fetch go to fixed endpoints and are matched by host.

A host in `egress.domains` is read-only for `http_request`: GET and HEAD
reach it, POST reaches only an endpoint listed in `http.post_paths`, and
PUT, PATCH and DELETE are refused on every host. Listing a host as a package
source does not admit publishing, account creation or webhook registration
on it. Each refusal names the method and the host in the tool result, and
the `SkillPermissionDenied` row carries them as `method` and `host` on the
`http_method`, `http_post_path`, `credentials` and `egress` axes, so a
refused publish reads as one from the row alone.

A listed name is also checked by address. `EgressClient::request` resolves the
host, drops every address outside global unicast (loopback, private,
link-local, carrier-grade NAT, unique-local), and connects only to the
addresses it kept, so a second resolution cannot move the request. A name
with no address left is refused: the tool result names the host and the
address, and the `SkillPermissionDenied` row on the `egress` axis carries
`denied_reason` `non_global_address` with the address. This is the rule
the sandbox egress broker applies to `exec`.

Once the session has read something restricting, which is every read label but
`aggregated_external` (workspace files, either channel's memory, an imported
archive, `exec` output, MCP tool output, the response to an `http_request` that
carried a credential, or anything a sub-agent it spawned read), a request whose
host clears the allowset goes to the operator first,
as sandboxed `exec` egress does. The operator is asked about the destination
at Tier 3 (`NetworkRequest`, keyed by host), the answer is recorded as
`PermissionApproved` or `PermissionDenied`, and an approval covers that one
call. With no operator reachable, cron or a headless sub-agent, the request is
refused. With no skills attached there is no
allowset, and `http_request` refuses every host; only an explicit
`egress.domains: ["*"]` admits a host no skill named.

Each label is recorded the first time the session reads it, as a
`read_sensitivity_observed` row naming the label and the tool. A session woken
after a restart or after leaving the session cache takes its labels back from
those rows and from the tool calls on its chain, so the escalation outlives the
process that saw the read.

An agent that runs `exec` or an MCP tool and then fetches, with nobody to ask,
such as a cron job, is refused. `wirken agents set <id>
--exempt-exec-mcp-output true` leaves `exec_output` and `mcp_output` out of
that agent's decision; every other label still escalates. It is off by
default, the change is an `operator_command` row, and it takes effect at the
next start of `wirken run`. Each turn where it leaves a label out is one
`read_sensitivity_exempted` row naming the labels and whether the call went
to the operator anyway. The implicit `default` agent has no setting of its
own; register an agent to use it.

### Credential-host binding

A credential is bound to permitted hosts in the vault, by the operator:

```bash
wirken credentials add records-api --host records.example.org
wirken credentials grant records-api --host api.records.example.org
```

The binding is sealed into the credential's encryption
([credentials.md](credentials.md#where-a-credential-may-go)). The resolver
checks the request host and port against it (exact, case-insensitive, port
443 unless the binding names another) before
returning the secret, so a
request to any other host is refused and the secret is never injected,
whatever the skill's `egress.domains` allows. A credential with no `--host`
is unusable by `http_request` at all. The effective destination set is the
intersection of the operator's binding and the skill's allowlist: a skill
can narrow it, never widen it.

This is the control that keeps the tool safe at Tier 1. Without it,
authorization would be the skill's own frontmatter, and a phished skill
update pairing `credentials.allow: [api-key]` with
`egress.domains: [attacker.example]` would exfiltrate the bearer token with
no prompt.

The resolved secret is injected as exactly one `Authorization: Bearer`
header and then dropped. It is never stored on a struct, formatted into a
returned string, logged, or audited; the audit row carries the slot name
only. The returned `headers` map excludes `Authorization` and
`Proxy-Authorization`. A model that puts either header in `headers` itself
gets a refusal rather than a silent strip.

Source: `crates/agent/src/http_tool.rs`, `CredentialMetadata::permits_host`
(`crates/vault/src/store.rs`), `VaultCredentialResolver`
(`crates/cli/src/commands/run.rs`).

## What `egress.domains` does not cover

Three outbound paths bypass `EgressClient` entirely and are not constrained by skill-side allowlists. The `exec` sink has its own separate control, described under [Sandbox egress](#sandbox-egress); the other two are bounded only by the operator's network config.

### `exec` shell sink

When the agent invokes the `exec` tool, the shell runs the command inside the sandbox container. Anything that command does (`curl https://attacker.example.com`, `wget`, `nc`, and so on) goes through the container's network namespace, not through `EgressClient`. The skill-side `egress.domains` allowlist is not consulted for this path; sandbox egress is a separate axis, described under [Sandbox egress](#sandbox-egress) below.

Under `mode: off` the shell runs on the host and no egress policy bounds it ([threat-model.md](threat-model.md#shell)). Constraining it takes operator firewalling (`iptables`, `nftables`, `pf`).

### MCP servers

A stdio MCP server runs in its own container with `--network none`, unless its signed `mcp.json` entry lists `sandbox.egress.hosts`; then it reaches those hosts through its own sidecar, as described under [MCP server egress](#mcp-server-egress) below. `egress.domains` is not consulted for either.

Two kinds of MCP traffic are outside that boundary:

- **HTTP MCP servers.** `wirken-mcp-proxy` connects to the entry's `url` itself, from the host.
- **`"sandbox": "off"`.** A stdio server whose entry turns the sandbox off runs as a host process at the wirken UID. On Linux it runs under a Landlock and socket floor, so it opens no socket at all, a Unix one included ([mcp.md](mcp.md#sandbox-off)); elsewhere it does not start.

**Mitigation for those two.** Same as the `exec` sink under `mode: off`: OS-level network controls. Install MCP servers only from trusted sources, and pin versions in `mcp.json`.

### LLM HTTP client

The agent's LLM client uses its own `reqwest::Client` so traffic to the configured provider always works regardless of the operator's egress posture for skill tools. The provider host is the configured `base_url` (or the bound channel override's), the key is sent only to the origin its vault entry allows, and no redirect is followed ([credentials.md](credentials.md#where-a-credential-may-go)); `egress.domains` is not consulted. The proxy listener's forwarding to its upstreams goes through the same client and the same rules.

This is deliberate: an `egress.domains` rule that accidentally excludes the provider would break the agent entirely with a vague tool-side error.

**Mitigation.** Provider choice plus network controls. For TEE-backed providers (Tinfoil, Privatemode), end-to-end encryption to the enclave gives an additional confidentiality layer that does not depend on the network path.

## Sandbox egress

Sandboxed `exec` has its own egress axis, configured per channel on the agent's `AgentConfig::channel_egress` and enforced at the container boundary rather than in `EgressClient`. It is independent of `egress.domains`: a skill-side allowlist grants nothing to the shell, and a channel egress allowlist grants nothing to `web_search` or `http_request`.

### Modes

| Mode | Container networking | Reach |
| --- | --- | --- |
| `none` | `--network none` | Nothing. No proxy is started. |
| `allowlist` | Internal network, proxy only | Domains matching the channel's `domains` list. |
| `open` | Internal network, proxy only | Any domain, still subject to the port and address rules below, and to [what the session has read](#after-a-restricting-read): an `exec` run by an agent turn is refused every request. |

`none` is the default and the posture every unresolved case lands on: a channel with no entry, a turn with no channel (cron, CLI `ask`), an unrecognized mode string, and a stored policy blob that no longer parses. `open` is reachable only by writing it explicitly.

Source: `crates/agent/src/sandbox_egress.rs` (exec's policy), `crates/sandbox/src/egress.rs` (the sidecar, the broker and the rules every request is held to), `crates/sandbox/src/egress_net.rs` (the networks and the sidecar container), `crates/gateway/src/agent_config.rs::ChannelEgress`.

### Configuring

```bash
# Grant one channel a domain allowlist.
wirken agents set-egress work --channel slack \
  --mode allowlist --domains "api.example.com,*.internal.example"

# Any domain on 443/80, no IP literals. An agent turn's exec is still refused
# every request (see After a restricting read).
wirken agents set-egress work --channel slack --mode open

# Revoke: back to no networking at all.
wirken agents set-egress work --channel slack --mode none

# Granted channels appear under their agent.
wirken agents list
```

The `exec` egress setting governs sandboxed `exec` only: `web_search` and
`generate_image` run in the gateway to fixed hosts and are not governed by it.

The channel must already be bound to the agent; egress on an unbound channel would never take effect, so that is refused rather than stored. Unknown modes, IP literals, entries carrying a scheme, port, path, or credentials, `--domains` without `allowlist`, `allowlist` without `--domains`, and mixing `*` with specific hosts are all rejected at config time. This is deliberately stricter than the runtime resolver, which fails closed silently: silence is right in the hot path and wrong at a prompt.

### Topology

In `allowlist` and `open` modes the exec runs alongside a per-exec **sidecar proxy container**. Two networks are created per exec:

- an `Internal` bridge with no route off the host, which the sandbox joins and nothing else;
- an ordinary bridge that only the sidecar joins, which is the sole path outward.

The isolation invariant on the internal network is that it is `Internal`, created per exec, and has exactly two members: the sandbox and its own sidecar. There is no third party to reach, and the network is destroyed when the exec ends. The host holds no IPv4 address on it either: it is created with `com.docker.network.bridge.inhibit_ipv4`, so it has no gateway, and once created it is checked for one, from the daemon's report and from the host's own interfaces. A daemon that gives the host an address anyway has the network removed and the exec refused (`check_no_host_address`, `crates/sandbox/src/egress_net.rs`; `the_host_holds_no_address_on_the_sandbox_network`). The IPv6 link-local address the kernel gives the host's side is out of reach: the sandbox's interface has IPv6 off. Contained MCP servers get the same network. Inter-container communication is deliberately left enabled on it, because the sandbox reaching its sidecar is the one flow the network exists to carry.

The sandbox's only reachable peer is the sidecar, and the sidecar is the only thing that can reach the internet. A process that ignores `HTTP_PROXY` and opens a raw socket does not bypass the allowlist; it has nowhere to route.

```mermaid
graph LR
    subgraph internal["per-exec internal network (exactly two members, no route off the host)"]
        Sandbox["exec sandbox<br/>operator's uid, no resolver"]
        Sidecar["egress sidecar<br/>holds no policy"]
    end

    Gateway["wirken gateway<br/>(host process)"]
    Internet["Internet"]

    Sandbox -->|"HTTP_PROXY: CONNECT :443 / plain HTTP :80"| Sidecar
    Sidecar -->|"per-exec Unix socket:<br/>policy, DNS, audit"| Gateway
    Sidecar -->|"per-exec egress network:<br/>allowed, already-resolved addresses"| Internet
    Sandbox -.->|"no route"| Internet
```

The sidecar holds no policy. For each request it asks the gateway over a per-exec Unix socket bind-mounted into it, and receives either already-resolved addresses or a refusal. The sidecar runs as the operator's uid (uid 0 under a rootless runtime, which is the operator), so the socket is mode 0600 in a 0700 directory and no other local user can reach the broker. It runs with every capability dropped, `no-new-privileges`, a read-only root and the seccomp profile the sandbox it serves runs under ([sandbox-properties.md](sandbox-properties.md)). Policy, DNS resolution, the global-unicast filter, and the audit row all stay in the gateway process, so a compromised sidecar can misreport what it wants but cannot widen what it gets, and cannot forge attribution.

**No host port is involved anywhere.** The gateway listens on a Unix socket, which is a filesystem object, so a default-deny host firewall has no bearing on the path. This is verified on a host running ufw with default-deny inbound.

The sidecar runs the wirken binary itself, bind-mounted read-only, so there is no second artifact to ship or version. That requires the gateway binary to be the statically linked build, which is how releases ship. A dynamically linked development build cannot run inside the sandbox image; `sandbox.json`'s `sidecar_binary` points at a static build for those cases.

The sandbox has no working resolver: DNS is pinned to an address with nothing behind it, and it is handed the sidecar's address directly rather than a name. In every mode but the legacy `network: true` with no channel policy, the container's `/etc/resolv.conf` holds that one loopback nameserver and no search domain, so it does not name the host's resolver or its search domains; with mode `none` this is what the file says even though the container has no network.

Under sandbox mode `landlock` there is no container and no sidecar
container. The command runs on the host, may open IPv4 and IPv6 stream
sockets and nothing else, and each `connect` it makes is answered by the
gateway with a socket the gateway connected to a per-exec listener on its own
loopback, put in place of the command's. That listener runs the sidecar's
code in the gateway process and asks the exec's broker over its socket
exactly as the container sidecar does, so the modes, rows, operator questions
and properties below hold the same. Wherever the command dials, it reaches
that listener; one that ignores `HTTP_PROXY` sends a TLS hello there and is
refused. Egress mode `open` is refused under `landlock`
([sandbox-properties.md](sandbox-properties.md#landlock-mode-sandboxmodelandlock)).

### Properties

- **HTTP(S) or nothing.** `CONNECT` on 443 and plain HTTP on 80 are the only shapes proxied. There is no generic TCP forward, so SSH, database protocols, and raw sockets are unreachable from a sandbox whatever the allowlist says. A `CONNECT` to any other port is refused.
- **Domain match only.** IP-literal targets are refused before the allowlist is consulted, so an entry can never authorize a bare address. Matching reuses the same `host_in_set` helper as skill-side `egress.domains`, so `*` and `*.example.com` behave identically on both axes.
- **Resolved addresses are filtered.** After resolution, addresses outside global unicast are dropped: loopback, private, link-local (which covers the `169.254.169.254` metadata address), unique-local, and carrier-grade NAT. An allowlisted name whose DNS answer points inside the host's own network does not get connected to.
- **Attribution is structural.** Each exec gets its own listener carrying the agent, channel, adapter, and sender it was bound to. No field on a denial row is parsed out of request content, so a sandboxed process cannot forge its own attribution.

### Platform

The decision broker listens on a Unix socket, so `allowlist` and `open` are unix-only. On other platforms `provision_egress` refuses the `exec` rather than running it unproxied, and records the refusal on the hash chain as `SessionEvent::SandboxEgressUnsupported`. Tier `none` is unaffected and works everywhere.

### Runtime requirement

Verified on rootful Docker, on a host with a default-deny inbound firewall, and under sandbox mode `landlock` on Linux 7.0 with Landlock ABI 8 and unprivileged namespaces restricted by AppArmor, where it needs no namespace. If the sidecar cannot be started, does not report ready, or is not running when the sandbox is about to start, `exec` is refused rather than run unproxied.

### Known limit

`CONNECT` allowlisting is decided on the CONNECT target and the tunnel is not inspected after that. A client that connects to an allowlisted host and then presents a different SNI reaches whatever that host's address serves for the name. Where a shared-IP CDN fronts both an allowed and a denied origin, the allowlist is only as tight as that address. Closing this would require terminating TLS in the proxy, which this design deliberately does not do.

### After a restricting read

A request that clears the channel policy is then conditioned on what the session has read, by the same labels as `http_request` above. `--exempt-exec-mcp-output` is `http_request`'s setting and leaves these verdicts as they are (`the_exemption_does_not_reach_sandbox_egress`, `crates/agent/src/tests.rs`). Under `allowlist` the operator is asked at Tier 3 (`NetworkRequest`, keyed by host), and with no operator reachable the request is refused; under `open` it is refused. Running an `exec` is itself recorded as a read of `exec_output` before the command is dispatched, so every request an agent turn's `exec` makes meets this stage: each one is asked under `allowlist` and refused under `open`, and the `runs:` line of an `exec` approval says so: under `allowlist` it names the hosts and ends `each request asked of the operator`, and under `open` it says `no network: open egress is refused once a session has read exec output`. The ask shows what the sidecar could read of the request: for plain HTTP the method and the URL with its path, for `CONNECT` the target and a note that the method and path inside the tunnel are not visible. A request line too long for the approval card is refused without asking. No rule reads the method or the path.

### Audit

Every request the sidecar hands to the broker emits `SessionEvent::SandboxEgressVerdict` on the agent's hash-chained session log, allowed or not. A request the sidecar turns away before asking, with a head over 8 KiB, a head that times out, or one its parser rejects, writes no verdict row (`sidecar_connection`, `crates/sandbox/src/egress.rs`). The sidecar tells the broker of each, and when the broker goes away one `SessionEvent::SandboxEgressUnasked` row counts them by reason (`malformed`, `head_timeout`, `ip_literal`, `port_not_allowed`, `method_not_allowed`), attributed as the sandbox's verdicts are. None, no row. A CONNECT tunnel is one request to the proxy, however many HTTP requests the client then sends inside it. The row carries the host, the port, the `method` (`CONNECT` for a tunnel, whose inner requests the proxy does not see, or the verb of a plain HTTP request), `allowed`, the mode in force, the confidentiality labels the session had observed, whether a label changed the verdict, and the structural attribution. On a refusal it also carries a closed-set `reason`: `mode_none`, `not_allowed`, `ip_literal`, `port_not_allowed`, `method_not_allowed`, `malformed`, `resolution_failed`, `sensitivity_refused`, `record_failed`, or `injected_host` (a contained MCP server asking for the host its injected credential is bound to). `record_failed` is an allow whose row did not land: the broker refuses the request rather than connect unrecorded, and offers the refusal to the log as well.

The platform refusal is a separate variant rather than a reason on this one, because nothing reached a proxy to have a verdict taken on it: `SessionEvent::SandboxEgressUnsupported` carries the mode and the attribution and no host.

Both variants are forwarded to a typed SIEM by default.

### Credentials for `exec`

The operator can grant a vault credential to an agent's `exec`:

```bash
wirken agents grant-exec-credential work github-token --route github-route.json
wirken agents revoke-exec-credential work github-token
```

The route file is an MCP entry's `inject` block ([mcp.md](mcp.md#injecting-a-credential)):
`credential_env`, `host`, the header and scheme or `basic` or `query` or
`sigv4`, `base_url_env`, `paths` with their `methods`, and `rate`. It is
checked as that block is, the grant is an `operator_command` row, and it
takes effect at the next start of `wirken run`. The vault entry must allow
the host (`wirken credentials grant <credential> --host <host>`): the value is
read through the same resolver as `http_request`'s, bound to that host. A
credential the vault binds to a model provider is refused, naming the
provider: a command that can reach a model runs a loop of its own that the
agent's gate never sees. A grant stored before this refusal is refused at
use, each request answered 403 as `provider_credential` before the value is
read (`a_provider_credential_is_never_granted_to_exec`,
`a_provider_credential_is_refused_at_the_relay`).

An `exec` of an agent with grants runs under the loopback relay, the static
`wirken` binary mounted read-only at `/wirken-relay`, whatever the channel's
egress mode. Each granted credential's variable holds a placeholder made for
that `exec`, and its `base_url_env` holds `http://127.0.0.1:3180/<credential>`.
What the command sends there is copied by the relay and the sidecar, unread,
to the gateway, which maps the path, checks the methods and the rate, sets
the value, and makes the HTTPS request to the host itself. Each request is an
`exec_credential_injected` row on the session's lane, written before it is
made, and each refusal an `exec_inject_refused` row, with the reasons of
[mcp.md](mcp.md#what-is-refused). A request under a name no credential is
granted as is answered 404 and refused as `unknown_route`, the row naming
what was asked for, with no host. The broker refuses the bound host directly
with reason `injected_host`, and with mode `none` the route is all the command
reaches. The approval card for the `exec` names each credential and its
host on its `runs` line. Under sandbox mode `landlock` there is no relay: the gateway answers each
`connect` the command makes, and one to `127.0.0.1:3180` is connected to a
per-exec listener in the gateway that serves the same routes, with the same
rows, refusals and approval card, the bound hosts refused on the direct
route as `injected_host`
([sandbox-properties.md](sandbox-properties.md#landlock-mode-sandboxmodelandlock)).
An agent with a grant whose sandbox mode is `off` has every `exec` refused:
the route needs a container or `landlock`.

### MCP server egress

A contained stdio MCP server whose entry lists `sandbox.egress.hosts` gets the same topology, sidecar, broker protocol and properties as an `exec` under `allowlist`, with these differences:

- **Policy.** The allowlist is the entry's `egress.hosts`, inside the signed entry hash, so widening it breaks the signature. `*` allows any domain name, still bounded by the port and address rules. There is no confidentiality stage: the proxy has no session whose reads could condition the verdict.
- **Broker.** It runs in `wirken-mcp-proxy`, not the gateway.
- **Lifetime.** The sidecar and both networks are created before the server's container and live as long as it; they are removed when it stops or is restarted, and swept at the next proxy start if the proxy died.
- **Audit.** Each verdict is a `SandboxEgressVerdict` on the `gateway-mcp` session with `mcp_server` set to the server's name and `agent_id` to its agent; `channel`, `adapter_id` and `sender_id` are absent. `mode` is `allowlist`, or `open` when the hosts list `*`.
- **Runtime.** Refused on rootless Docker, Podman and Windows with `McpEntryRefused` reason `egress_unsupported_runtime`; the server does not start rather than start without its proxy.
- **Injected credential.** A server whose entry carries `sandbox.inject` gets this route whether or not it lists hosts. Its sidecar has a second listener that copies the server's plain-HTTP requests for the bound host to the broker socket unread, and `wirken-mcp-proxy` makes the HTTPS request itself with the credential set. The broker refuses that server a CONNECT or plain-HTTP request to the bound host with reason `injected_host`. No TLS is terminated: the server speaks plain HTTP to its own loopback, so the proxy sees each request's method and path, and holds them to the entry's path rules, their `methods`, and the route's `rate` ([mcp.md](mcp.md#injecting-a-credential)).
- **`wirken proxy run`.** A run's client reaches the hosts named with `--egress` through the same sidecar and broker. With `--egress-ask`, a host the run does not name is put to the operator instead of refused, and the answer holds for the run ([proxy-run.md](proxy-run.md#asking-for-a-host)).

Configuration and the rest of the containment: [mcp.md](mcp.md#network).

## Cross-reference

The same gap appears in [security-properties.md](security-properties.md) under T11 (Unexpected RCE and code attacks), where it is described as a code-execution surface rather than a configuration-side scope. The two pages describe the same constraint from different angles; if you are reading this page to evaluate a deployment, the T11 row carries the threat-model context.

## Source references

- `EgressClient` scope and host check: `EgressClient`, `EgressClient::check_egress` and `EgressClient::check_egress_declared` in `crates/agent/src/egress.rs`.
- Allowset and wildcard resolution: `merge` and `union_allow` in `crates/agent/src/skill_perms.rs`, matching in `host_in_set` in the same file and `host_matches` in `crates/sandbox/src/egress.rs`.
- MCP server egress: `McpEgressPolicy` and `check_host_pattern` in `crates/mcp-proxy/src/egress.rs`, `start_route` in `crates/mcp-proxy/src/container.rs`.
- Threat-model row: [security-properties.md](security-properties.md), row `T11` (Unexpected RCE and code attacks).
