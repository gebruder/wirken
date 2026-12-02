//! Credentials the operator granted to an agent's `exec`.
//!
//! A grant names a vault credential and a route in the shape of an MCP
//! entry's `inject` block: the host it is sent to, how it is set, the
//! path map and its methods, and the rate. The `exec` container never
//! holds the value. It gets a placeholder in the route's variable and a
//! base URL on its own loopback, where a relay copies each connection
//! through the sidecar to the gateway, which reads the value through
//! the vault's resolver, bound to the route's host, sets it and makes
//! the HTTPS request itself. Each request is an
//! `ExecCredentialInjected` row on the session's lane, written before
//! it is made, and each refusal an `ExecInjectRefused` row.

use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use wirken_audit::{McpInjectRefusal, SessionEvent, TrustLevel};
use wirken_mcp_proxy::inject::{
    InjectPlan, InjectSource, Injector, InjectorMux, RateGate, Upstream,
};
use wirken_mcp_proxy::mcp_config::SandboxInject;
use wirken_vault::VaultSecret;

/// The port the relay listens on in the `exec` container.
pub const RELAY_PORT: u16 = 3180;

/// One credential granted to an agent's `exec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecGrant {
    /// The vault entry.
    pub credential: String,
    /// How it is sent, as an MCP `inject` block.
    pub route: SandboxInject,
}

impl ExecGrant {
    /// The checked route. Refused for a block an MCP entry could not
    /// carry.
    pub fn plan(&self) -> Result<InjectPlan, String> {
        let env = HashMap::from([(
            self.route.credential_env.clone(),
            format!("vault:{}", self.credential),
        )]);
        InjectPlan::new(&self.route, &env, &[])
    }

    /// The path segment the route is reached under on the relay.
    fn segment(&self, index: usize) -> String {
        let safe = !self.credential.is_empty()
            && self
                .credential
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        if safe {
            self.credential.clone()
        } else {
            format!("c{index}")
        }
    }
}

/// Grants as the agent config stores them: a JSON list.
pub fn parse_grants(json: &str) -> Result<Vec<ExecGrant>, String> {
    serde_json::from_str(json).map_err(|e| format!("exec credentials: {e}"))
}

/// The credential through the vault's resolver, and rows on the agent's
/// session lane.
struct ExecSource {
    resolver: Arc<dyn crate::http_tool::CredentialResolver>,
    credential: String,
    host: String,
    audit: crate::http_tool::HttpAuditCtx,
}

impl ExecSource {
    fn record(&self, event: SessionEvent) -> Result<(), String> {
        self.audit
            .log
            .append(&self.audit.handle, TrustLevel::System, event)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

impl InjectSource for ExecSource {
    fn label(&self) -> String {
        format!("exec of agent {}", self.audit.agent_id)
    }

    fn secret(&self) -> Option<(VaultSecret, Option<String>)> {
        match self.resolver.resolve(&self.credential, &self.host) {
            Ok(secret) => Some((VaultSecret::new(secret.expose().to_string()), None)),
            Err(e) => {
                tracing::warn!("exec credential {}: {e}", self.credential);
                None
            }
        }
    }

    fn injected(
        &self,
        host: &str,
        method: &str,
        path: &str,
        _exchanged_for: Option<String>,
    ) -> Result<(), String> {
        self.record(SessionEvent::ExecCredentialInjected {
            agent_id: self.audit.agent_id.clone(),
            credential: self.credential.clone(),
            host: host.to_string(),
            method: method.to_string(),
            path: path.to_string(),
        })
    }

    fn refused(
        &self,
        host: &str,
        method: &str,
        path: &str,
        reason: McpInjectRefusal,
    ) -> Result<(), String> {
        self.record(SessionEvent::ExecInjectRefused {
            agent_id: self.audit.agent_id.clone(),
            credential: self.credential.clone(),
            host: host.to_string(),
            method: method.to_string(),
            path: path.to_string(),
            reason,
        })
    }
}

/// Records a request an `exec` made for a credential not granted to
/// it: an `ExecInjectRefused` row naming what it asked for, with no
/// host, since no route has one.
struct ExecUnknown {
    audit: crate::http_tool::HttpAuditCtx,
}

impl wirken_mcp_proxy::inject::UnknownRoute for ExecUnknown {
    fn refused(&self, name: &str, method: &str, path: &str) -> Result<(), String> {
        self.audit
            .log
            .append(
                &self.audit.handle,
                TrustLevel::System,
                SessionEvent::ExecInjectRefused {
                    agent_id: self.audit.agent_id.clone(),
                    credential: name.to_string(),
                    host: String::new(),
                    method: method.to_string(),
                    path: path.to_string(),
                    reason: McpInjectRefusal::UnknownRoute,
                },
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// What one `exec` gets for its grants: the route the sidecar hands
/// injected connections to, the variables its container is started
/// with, and the hosts it reaches only through the route.
pub struct ExecRoutes {
    pub route: Arc<dyn wirken_sandbox::egress::InjectRoute>,
    pub env: Vec<String>,
    pub hosts: Vec<String>,
}

/// Build the routes for `grants`, each placeholder fresh for this
/// `exec`. `None` with no grants.
pub fn routes(
    grants: &[ExecGrant],
    resolver: Option<Arc<dyn crate::http_tool::CredentialResolver>>,
    audit: Option<crate::http_tool::HttpAuditCtx>,
) -> Result<Option<ExecRoutes>, String> {
    if grants.is_empty() {
        return Ok(None);
    }
    let resolver =
        resolver.ok_or("a credential is granted to exec, and the vault is not open to read it")?;
    let audit = audit.ok_or("a credential is granted to exec, and no lane records its use")?;
    let mut mux = Vec::new();
    let mut env = Vec::new();
    let mut hosts = Vec::new();
    for (index, grant) in grants.iter().enumerate() {
        let plan = grant.plan()?;
        let segment = grant.segment(index);
        env.push(format!(
            "{}={}",
            plan.credential_env,
            wirken_mcp_proxy::inject::new_placeholder()
        ));
        env.push(format!(
            "{}=http://127.0.0.1:{RELAY_PORT}/{segment}",
            plan.base_url_env
        ));
        hosts.push(plan.host.clone());
        let upstream = Upstream::https(&plan.host)?;
        let rate = RateGate::new(plan.rate);
        let source = Arc::new(ExecSource {
            resolver: resolver.clone(),
            credential: grant.credential.clone(),
            host: plan.host.clone(),
            audit: audit.clone(),
        });
        mux.push((
            segment,
            Arc::new(Injector {
                source,
                plan,
                upstream,
                rate,
            }),
        ));
    }
    // The relay is on the container's own loopback; a client that
    // honours the proxy variables for every address would otherwise
    // ask the sidecar for it.
    env.push("NO_PROXY=127.0.0.1".to_string());
    env.push("no_proxy=127.0.0.1".to_string());
    Ok(Some(ExecRoutes {
        route: Arc::new(InjectorMux {
            routes: mux,
            unknown: Some(Arc::new(ExecUnknown { audit })),
        }),
        env,
        hosts,
    }))
}

/// How the approval card names the grants: each credential and the host
/// it goes to.
pub fn card_words(grants: &[ExecGrant]) -> Option<String> {
    (!grants.is_empty()).then(|| {
        let named: Vec<String> = grants
            .iter()
            .map(|g| format!("{} to {}", g.credential, g.route.host))
            .collect();
        format!(
            "credentials set by the gateway, never held by the command: {}",
            named.join(", ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant() -> ExecGrant {
        serde_json::from_value(serde_json::json!({
            "credential": "github-token",
            "route": {
                "credential_env": "GH_TOKEN",
                "host": "api.github.com",
                "header": "Authorization",
                "scheme": "Bearer",
                "base_url_env": "GH_API",
                "paths": [{"from": "/", "to": "/", "methods": ["GET"]}]
            }
        }))
        .unwrap()
    }

    /// A grant is checked as an MCP inject block is, and an exec gets a
    /// placeholder, a base URL under the credential's name, and the
    /// host it reaches only through the route.
    #[test]
    fn a_grant_gives_an_exec_a_placeholder_and_a_base_url() {
        struct Never;
        impl crate::http_tool::CredentialResolver for Never {
            fn resolve(
                &self,
                name: &str,
                _host: &str,
            ) -> Result<crate::http_tool::ResolvedSecret, crate::http_tool::CredentialError>
            {
                Err(crate::http_tool::CredentialError::NotFound(name.into()))
            }
        }
        let log: Arc<dyn wirken_audit::SessionLog> =
            Arc::new(wirken_audit::SqliteSessionLog::open_in_memory().unwrap());
        let audit = crate::http_tool::HttpAuditCtx {
            handle: log.handle_for(wirken_audit::SessionId::new("a/web/1")),
            log,
            agent_id: "a".into(),
        };
        let built = routes(&[grant()], Some(Arc::new(Never)), Some(audit))
            .unwrap()
            .unwrap();
        assert!(
            built
                .env
                .iter()
                .any(|e| e.starts_with("GH_TOKEN=wirken-placeholder-"))
        );
        assert!(
            built
                .env
                .contains(&"GH_API=http://127.0.0.1:3180/github-token".to_string())
        );
        assert_eq!(built.hosts, ["api.github.com"]);
        assert!(routes(&[], None, None).unwrap().is_none());
        assert!(routes(&[grant()], None, None).is_err());

        let mut bad = grant();
        bad.route.paths.clear();
        assert!(bad.plan().is_err());
        assert_eq!(
            card_words(&[grant()]).unwrap(),
            "credentials set by the gateway, never held by the command: github-token to \
             api.github.com"
        );
    }
}
