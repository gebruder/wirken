//! The rustls provider a `wirken` process installs as its default.
//!
//! Every connection that is not handed a provider of its own takes the
//! process default: Tinfoil, SIEM forwarding, MCP servers over HTTP,
//! the `http_request` tool, the proxy's identity provider fetches,
//! organization config, the skill registry and Zirkel's feeds. For
//! every command but `adapter` that default is the model-traffic
//! provider, [`wirken_agent::model_tls::provider`]: aws-lc-rs, offering
//! X25519MLKEM768 first.
//!
//! A channel adapter runs as its own process, `wirken adapter
//! <channel>`, and keeps the ring provider and its classical groups.
//! Moving one is a change of TLS stack under that adapter, held until
//! the adapter has passed a live round-trip against its service.

use rustls::crypto::{CryptoProvider, SupportedKxGroup, ring};

/// The key exchange groups an adapter process offers, in order. Fixed
/// here, as ring's own default had them through rustls 0.23.46, so a
/// rustls release that reorders its default does not change what an
/// adapter offers.
pub static ADAPTER_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    ring::kx_group::X25519,
    ring::kx_group::SECP256R1,
    ring::kx_group::SECP384R1,
];

/// The provider a process takes as its default: the model-traffic
/// provider, or ring with [`ADAPTER_KX_GROUPS`] for an adapter process.
pub fn default_provider(adapter: bool) -> CryptoProvider {
    if adapter {
        // Removal condition: the adapter this process runs has passed
        // a live round-trip on the model-traffic provider.
        #[allow(deprecated)]
        let ring = ring::default_provider();
        return CryptoProvider {
            kx_groups: ADAPTER_KX_GROUPS.to_vec(),
            ..ring
        };
    }
    (*wirken_agent::model_tls::provider()).clone()
}

/// Install [`default_provider`] for this process.
pub fn install(adapter: bool) {
    default_provider(adapter)
        .install_default()
        .expect("failed to install rustls crypto provider");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::model_tls_test_server::Server;
    use rustls::NamedGroup;
    use std::sync::Arc;

    fn groups(provider: &CryptoProvider) -> Vec<NamedGroup> {
        provider.kx_groups.iter().map(|g| g.name()).collect()
    }

    /// A server that takes the hybrid from a client that offers it.
    fn hybrid_server() -> Server {
        Server::start(
            (*wirken_agent::model_tls::provider()).clone(),
            &[b"http/1.1"],
            "{}",
        )
    }

    /// Every process but an adapter: the default offers the hybrid
    /// first, and a client built with no provider of its own
    /// negotiates it with a peer that has it.
    #[tokio::test]
    async fn the_process_default_offers_the_hybrid_first() {
        let expected = [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ];
        assert_eq!(groups(&default_provider(false)), expected);
        // Every test in this binary that installs a default installs
        // this one, so whichever ran first, this is what is installed.
        let _ = default_provider(false).install_default();
        let installed = CryptoProvider::get_default().expect("installed above");
        assert_eq!(groups(installed), expected);

        let server = hybrid_server();
        let on_the_default = reqwest::Client::builder()
            .tls_certs_only([reqwest::Certificate::from_der(&server.root).unwrap()])
            .build()
            .unwrap();
        let response = on_the_default.get(server.url("/")).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(server.only().group, Some(NamedGroup::X25519MLKEM768));
    }

    /// An adapter process: the default offers classical groups only,
    /// X25519 first whatever order this rustls gives ring's own list,
    /// and a client on it negotiates X25519 with a peer that has the
    /// hybrid.
    #[tokio::test]
    async fn an_adapter_process_offers_classical_only() {
        let adapter = default_provider(true);
        assert_eq!(
            groups(&adapter),
            [
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1
            ]
        );

        let server = hybrid_server();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(server.root.clone()).unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(adapter))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(config)
            .build()
            .unwrap();
        let response = client.get(server.url("/")).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(server.only().group, Some(NamedGroup::X25519));
    }

    /// Live: on the process default, the Tinfoil SDK attests its
    /// enclave and reaches it over the connection it pins. With
    /// `WIRKEN_LIVE_TINFOIL_KEY` set the listing must succeed; with no
    /// key the enclave's own refusal of the request is the answer, and
    /// an attestation or connection failure is not. Prints the group a
    /// handshake on the same provider negotiates with the enclave.
    #[tokio::test]
    #[ignore = "live: needs the network and the Tinfoil enclave"]
    async fn live_tinfoil_is_attested_on_the_process_default() {
        use wirken_agent::llm::{LlmClient, LlmConfig};
        let _ = default_provider(false).install_default();
        let installed = CryptoProvider::get_default().expect("installed above");
        assert_eq!(groups(installed)[0], NamedGroup::X25519MLKEM768);

        let config = LlmConfig::tinfoil("live");
        let host = config
            .base_url
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap()
            .to_string();
        let key = std::env::var("WIRKEN_LIVE_TINFOIL_KEY").unwrap_or_default();
        let client = LlmClient::new(config).expect("the client builds");
        match client.tinfoil_models(&key).await {
            Ok(models) => println!("tinfoil: attested, listed {} models", models.len()),
            Err(wirken_agent::error::AgentError::Llm(status))
                if key.is_empty() && status.starts_with("HTTP 4") =>
            {
                println!(
                    "tinfoil: attested, the enclave answered {status} to a request with no key"
                )
            }
            Err(e) => panic!("tinfoil on the process default: {e}"),
        }

        let tls = wirken_agent::model_tls::client_config(Vec::new()).unwrap();
        let stream = tokio::net::TcpStream::connect((host.as_str(), 443))
            .await
            .unwrap();
        let name = rustls::pki_types::ServerName::try_from(host.clone()).unwrap();
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(name, stream)
            .await
            .unwrap();
        let group = stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name());
        println!("tinfoil: {host} negotiated {group:?} on this provider's groups");
    }
}
