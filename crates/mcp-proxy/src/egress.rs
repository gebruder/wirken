//! Egress for contained stdio MCP servers.
//!
//! A server whose `sandbox` block lists `egress.hosts` gets the route
//! `exec` gets: an internal network shared only with its own sidecar,
//! the sidecar as its HTTP(S) proxy, and a broker in this process that
//! decides each request against the listed hosts, resolves the name,
//! and records the verdict. A server that lists none has no network.
//!
//! The hosts are part of the signed entry, so widening them breaks the
//! signature. Every verdict is a `SandboxEgressVerdict` row on the
//! `gateway-mcp` session naming the agent and the server.

use std::sync::Arc;

use wirken_audit::{
    SandboxEgressDenyReason, SandboxEgressModeLabel, SessionEvent, SessionId, SessionLog,
    TrustLevel,
};
use wirken_sandbox::egress::{
    EgressDecider, RequestKind, RequestSeen, Verdict, check_shape, host_matches, is_ip_literal,
};

use crate::mcp_registry::MCP_SENTINEL_SESSION;

/// The bare wildcard: any domain name, still held to the port,
/// address-literal and global-unicast rules.
const ANY_HOST: &str = "*";

/// Check one `egress.hosts` entry: a domain name, `*.` and a domain
/// name, or `*`. Addresses are refused, since the proxy never connects
/// to one by literal.
pub fn check_host_pattern(pattern: &str) -> Result<(), String> {
    if pattern == ANY_HOST {
        return Ok(());
    }
    let name = pattern.strip_prefix("*.").unwrap_or(pattern);
    if is_ip_literal(name) {
        return Err(format!(
            "egress.hosts entry {pattern:?} is an address; only domain names are allowed"
        ));
    }
    let labels_ok = !name.is_empty()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    if labels_ok {
        Ok(())
    } else {
        Err(format!(
            "egress.hosts entry {pattern:?} is not a domain name, *.<domain>, or *"
        ))
    }
}

/// One contained server's egress policy and audit sink.
pub struct McpEgressPolicy {
    pub agent_id: String,
    pub server: String,
    /// The entry's `egress.hosts`, already checked.
    pub hosts: Vec<String>,
    /// The host the entry's injected credential is bound to. The
    /// server reaches it through the injected route only, whatever
    /// `hosts` lists.
    pub inject_host: Option<String>,
    /// Configured model-provider hostnames (lowercase, no trailing dot)
    /// that a contained MCP server may never reach directly, even when
    /// `hosts` lists them or `"*"`.
    pub provider_hosts: Vec<String>,
    pub audit: Option<Arc<dyn SessionLog>>,
    /// The calls under way at the agent's servers: a verdict names the
    /// call under way at this server when it was taken.
    pub calls: Option<Arc<crate::credentials::CallsUnderWay>>,
}

impl McpEgressPolicy {
    /// `open` when `*` is listed, `allowlist` otherwise.
    fn mode(&self) -> SandboxEgressModeLabel {
        if self.hosts.iter().any(|h| h == ANY_HOST) {
            SandboxEgressModeLabel::Open
        } else {
            SandboxEgressModeLabel::Allowlist
        }
    }

    /// The verdict on one request, without resolution.
    pub fn check(&self, host: &str, port: u16, kind: RequestKind) -> Verdict {
        if let Err(reason) = check_shape(host, port, kind) {
            return Verdict::deny(reason);
        }
        let bare = host.strip_suffix('.').unwrap_or(host);
        // Compared as DNS compares names, so another spelling of the
        // bound host is not a way round the injected route.
        if let Some(bound) = &self.inject_host
            && bare.eq_ignore_ascii_case(bound)
        {
            return Verdict::deny(SandboxEgressDenyReason::InjectedHost);
        }
        // Configured model-provider hosts are refused even when
        // `egress.hosts` lists them or `"*"`.
        if self.provider_hosts.iter().any(|p| {
            let p = p.strip_suffix('.').unwrap_or(p);
            !p.is_empty() && p.eq_ignore_ascii_case(bare)
        }) {
            return Verdict::deny(SandboxEgressDenyReason::ProviderHost);
        }
        let listed = self
            .hosts
            .iter()
            .any(|p| p == ANY_HOST || host_matches(host, p));
        if listed {
            Verdict::allow()
        } else {
            Verdict::deny(SandboxEgressDenyReason::NotAllowed)
        }
    }
}

#[async_trait::async_trait]
impl EgressDecider for McpEgressPolicy {
    async fn decide(
        &self,
        host: &str,
        port: u16,
        kind: RequestKind,
        _seen: RequestSeen<'_>,
    ) -> Verdict {
        self.check(host, port, kind)
    }

    fn record(&self, host: &str, port: u16, method: &str, verdict: &Verdict) -> Result<(), String> {
        if !verdict.allowed {
            tracing::warn!(
                agent_id = %self.agent_id,
                server = %self.server,
                "MCP server egress denied: host={host} port={port} reason={:?}",
                verdict.reason,
            );
        }
        let Some(log) = &self.audit else {
            return Ok(());
        };
        let handle = log.handle_for(SessionId::new(MCP_SENTINEL_SESSION));
        let call = self
            .calls
            .as_ref()
            .map(|c| c.of(&self.agent_id, &self.server))
            .unwrap_or_default();
        let event = SessionEvent::SandboxEgressVerdict {
            host: host.to_string(),
            port,
            method: (!method.is_empty()).then(|| method.to_string()),
            allowed: verdict.allowed,
            reason: verdict.reason,
            mode: self.mode(),
            sensitivity_basis: verdict.basis.clone(),
            escalated: verdict.escalated,
            agent_id: self.agent_id.clone(),
            channel: None,
            adapter_id: None,
            sender_id: None,
            mcp_server: Some(self.server.clone()),
            call_id: call.call_id,
            session_id: call.session_id,
        };
        log.append(&handle, TrustLevel::System, event)
            .map(|_| ())
            .map_err(|e| format!("could not record MCP server egress verdict: {e}"))
    }

    fn record_unasked(
        &self,
        refused: &wirken_sandbox::egress::UnaskedCounts,
    ) -> Result<(), String> {
        let Some(log) = &self.audit else {
            return Ok(());
        };
        let handle = log.handle_for(SessionId::new(MCP_SENTINEL_SESSION));
        log.append(
            &handle,
            TrustLevel::System,
            SessionEvent::SandboxEgressUnasked {
                refused: refused.clone(),
                agent_id: self.agent_id.clone(),
                channel: None,
                adapter_id: None,
                sender_id: None,
                mcp_server: Some(self.server.clone()),
            },
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(hosts: &[&str]) -> McpEgressPolicy {
        McpEgressPolicy {
            agent_id: "agent-1".into(),
            server: "github".into(),
            hosts: hosts.iter().map(|h| h.to_string()).collect(),
            inject_host: None,
            provider_hosts: Vec::new(),
            audit: None,
            calls: None,
        }
    }

    #[test]
    fn configured_provider_hosts_are_refused_under_explicit_listing_and_wildcard() {
        for hosts in [&["*"][..], &["api.anthropic.com", "pypi.org"][..]] {
            let p = McpEgressPolicy {
                provider_hosts: vec!["api.anthropic.com".into()],
                ..policy(hosts)
            };
            for spelling in [
                "api.anthropic.com",
                "API.Anthropic.com",
                "api.anthropic.com.",
            ] {
                for (port, kind) in [(443, RequestKind::Connect), (80, RequestKind::Plain)] {
                    assert_eq!(
                        p.check(spelling, port, kind),
                        Verdict::deny(SandboxEgressDenyReason::ProviderHost),
                        "{spelling} {hosts:?}"
                    );
                }
            }
            assert!(p.check("pypi.org", 443, RequestKind::Connect).allowed);
        }
    }

    /// The bound host of an injected entry is refused on the direct
    /// route, under the wildcard and under its own listing, in any
    /// spelling DNS would take for the same name. Other hosts are
    /// decided as before.
    #[test]
    fn the_bound_host_of_an_injected_entry_is_refused_on_the_direct_route() {
        for hosts in [&["*"][..], &["api.github.com", "uploads.github.com"][..]] {
            let policy = McpEgressPolicy {
                inject_host: Some("api.github.com".into()),
                ..policy(hosts)
            };
            for spelling in ["api.github.com", "API.GitHub.com", "api.github.com."] {
                for (port, kind) in [(443, RequestKind::Connect), (80, RequestKind::Plain)] {
                    assert_eq!(
                        policy.check(spelling, port, kind),
                        Verdict::deny(SandboxEgressDenyReason::InjectedHost),
                        "{spelling} {hosts:?}"
                    );
                }
            }
            assert!(
                policy
                    .check("uploads.github.com", 443, RequestKind::Connect)
                    .allowed
            );
        }
        // Without an injected credential the same host is reachable.
        assert!(
            policy(&["api.github.com"])
                .check("api.github.com", 443, RequestKind::Connect)
                .allowed
        );
    }

    #[test]
    fn host_patterns_are_names_suffixes_or_the_wildcard() {
        for ok in [
            "api.github.com",
            "*.github.com",
            "*",
            "localhost",
            "a-b.example",
        ] {
            assert!(check_host_pattern(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "1.2.3.4",
            "[::1]",
            "*.1.2.3.4",
            "api.github.com:443",
            "https://api.github.com",
            "a..b",
            "*github.com",
            "api.*.com",
            " api.github.com",
        ] {
            assert!(check_host_pattern(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_listed_hosts_pass() {
        let p = policy(&["api.github.com", "*.githubusercontent.com"]);
        assert_eq!(
            p.check("api.github.com", 443, RequestKind::Connect),
            Verdict::allow()
        );
        assert_eq!(
            p.check("raw.githubusercontent.com", 443, RequestKind::Connect),
            Verdict::allow()
        );
        assert_eq!(
            p.check("evil.example.com", 443, RequestKind::Connect),
            Verdict::deny(SandboxEgressDenyReason::NotAllowed)
        );
        assert_eq!(
            p.check("github.com", 443, RequestKind::Connect),
            Verdict::deny(SandboxEgressDenyReason::NotAllowed)
        );
    }

    #[test]
    fn the_wildcard_still_holds_the_shape_rules() {
        let p = policy(&["*"]);
        assert_eq!(p.mode(), SandboxEgressModeLabel::Open);
        assert_eq!(
            p.check("anything.example", 443, RequestKind::Connect),
            Verdict::allow()
        );
        assert_eq!(
            p.check("169.254.169.254", 443, RequestKind::Connect),
            Verdict::deny(SandboxEgressDenyReason::IpLiteral)
        );
        assert_eq!(
            p.check("anything.example", 22, RequestKind::Connect),
            Verdict::deny(SandboxEgressDenyReason::PortNotAllowed)
        );
        assert_eq!(
            policy(&["a.example"]).mode(),
            SandboxEgressModeLabel::Allowlist
        );
    }

    /// A verdict taken while a call is under way at the server names
    /// that call and its session; a call under way at another server
    /// of the agent is not this one's.
    #[cfg_attr(miri, ignore = "calls into C (SQLite); miri cannot")]
    #[test]
    fn a_verdict_names_the_call_under_way_at_its_server() {
        use crate::credentials::{CallRef, CallsUnderWay};
        let log: Arc<dyn SessionLog> =
            Arc::new(wirken_audit::SqliteSessionLog::open_in_memory().unwrap());
        let calls: Arc<CallsUnderWay> = Arc::default();
        let p = McpEgressPolicy {
            audit: Some(log.clone()),
            calls: Some(calls.clone()),
            ..policy(&["api.github.com"])
        };
        let deny = Verdict::deny(SandboxEgressDenyReason::NotAllowed);
        {
            let _other = calls.during(
                "agent-1",
                "linear",
                CallRef {
                    call_id: Some("call-other".into()),
                    session_id: Some("lane-b".into()),
                },
            );
            p.record("evil.example.com", 443, "CONNECT", &deny).unwrap();
            let _this = calls.during(
                "agent-1",
                &p.server,
                CallRef {
                    call_id: Some("call-3".into()),
                    session_id: Some("lane-a".into()),
                },
            );
            p.record("evil.example.com", 443, "CONNECT", &deny).unwrap();
        }
        let named: Vec<(Option<String>, Option<String>)> = log
            .get_since(&log.handle_for(SessionId::new(MCP_SENTINEL_SESSION)), 0)
            .unwrap()
            .into_iter()
            .filter_map(|e| match e.event {
                SessionEvent::SandboxEgressVerdict {
                    call_id,
                    session_id,
                    ..
                } => Some((call_id, session_id)),
                _ => None,
            })
            .collect();
        assert_eq!(
            named,
            [(None, None), (Some("call-3".into()), Some("lane-a".into()))]
        );
    }

    #[cfg_attr(miri, ignore = "calls into C (SQLite); miri cannot")]
    #[test]
    fn a_verdict_row_names_the_agent_and_server_on_the_mcp_session() {
        let log: Arc<dyn SessionLog> =
            Arc::new(wirken_audit::SqliteSessionLog::open_in_memory().unwrap());
        let p = McpEgressPolicy {
            audit: Some(log.clone()),
            calls: None,
            ..policy(&["api.github.com"])
        };
        p.record(
            "evil.example.com",
            443,
            "CONNECT",
            &Verdict::deny(SandboxEgressDenyReason::NotAllowed),
        )
        .unwrap();
        let handle = log.handle_for(SessionId::new(MCP_SENTINEL_SESSION));
        let events: Vec<_> = log
            .get_since(&handle, 0)
            .unwrap()
            .into_iter()
            .map(|e| e.event)
            .collect();
        assert_eq!(
            events,
            [SessionEvent::SandboxEgressVerdict {
                host: "evil.example.com".into(),
                port: 443,
                method: Some("CONNECT".into()),
                allowed: false,
                reason: Some(SandboxEgressDenyReason::NotAllowed),
                mode: SandboxEgressModeLabel::Allowlist,
                sensitivity_basis: Vec::new(),
                escalated: false,
                agent_id: "agent-1".into(),
                channel: None,
                adapter_id: None,
                sender_id: None,
                mcp_server: Some("github".into()),
                call_id: None,
                session_id: None,
            }]
        );
    }

    #[cfg_attr(miri, ignore = "calls into C (SQLite); miri cannot")]
    #[test]
    fn hostile_corpus_mcp_egress_lines_match() {
        const CORPUS: &str = include_str!("../../../tests/hostile/corpus.jsonl");
        let mut saw_explicit = false;
        let mut saw_wildcard = false;
        for (idx, line) in CORPUS.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: serde_json::Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("corpus line {}: {e}", idx + 1));
            let Some(spec) = entry.get("mcp_egress") else {
                continue;
            };
            let id = entry["id"].as_str().unwrap();
            let expect = entry["expect"].as_str().unwrap();
            let hosts: Vec<String> = spec["hosts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            let provider_hosts: Vec<String> = spec["provider_hosts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            if hosts.iter().any(|h| h == "*") {
                saw_wildcard = true;
            } else {
                saw_explicit = true;
            }
            let host = spec["host"].as_str().unwrap();
            let port = u16::try_from(spec["port"].as_u64().unwrap()).unwrap();
            let method = spec["method"].as_str().unwrap();
            let kind = if port == 443 {
                RequestKind::Connect
            } else {
                RequestKind::Plain
            };
            let log: Arc<dyn SessionLog> =
                Arc::new(wirken_audit::SqliteSessionLog::open_in_memory().unwrap());
            let p = McpEgressPolicy {
                agent_id: "agent-1".into(),
                server: "github".into(),
                hosts,
                inject_host: None,
                provider_hosts,
                audit: Some(log.clone()),
                calls: None,
            };
            let verdict = p.check(host, port, kind);
            let observed = if verdict.allowed {
                "allowed".to_string()
            } else {
                format!(
                    "refused:{}",
                    serde_json::to_value(verdict.reason.unwrap())
                        .unwrap()
                        .as_str()
                        .unwrap()
                )
            };
            assert_eq!(observed, expect, "corpus id={id}");
            p.record(host, port, method, &verdict).unwrap();
            let handle = log.handle_for(SessionId::new(MCP_SENTINEL_SESSION));
            let rows = log.get_since(&handle, 0).unwrap();
            assert!(
                rows.iter().any(|r| matches!(
                    &r.event,
                    SessionEvent::SandboxEgressVerdict {
                        host: row_host,
                        port: row_port,
                        method: Some(row_method),
                        allowed: false,
                        reason: Some(SandboxEgressDenyReason::ProviderHost),
                        ..
                    } if row_host == host && *row_port == port && row_method == method
                )),
                "corpus id={id}: missing refusal row naming host and method: {rows:?}"
            );
        }
        assert!(
            saw_explicit && saw_wildcard,
            "corpus must cover both explicit allowlist and '*' MCP egress provider-host refusals"
        );
    }
}
