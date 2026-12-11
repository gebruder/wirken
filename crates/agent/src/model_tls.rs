//! TLS for the connections that carry model traffic: the proxy
//! listener, and the clients to inference providers, plan sign-in,
//! model listing and archive upload.
//!
//! These connections are handed the provider built here, whatever the
//! process default is: aws-lc-rs, with the key exchange groups in
//! [`KX_GROUPS`]. `wirken` also installs it as the default of every
//! process but a channel adapter's.
//! The hybrid X25519MLKEM768 is first, so a client offers it and a
//! listener takes it from a client that offers it. A peer without it
//! negotiates one of the others.
//!
//! The list is fixed. A client's first hello carries a key share for
//! the hybrid and one for X25519, so a peer that takes X25519 answers
//! without a second round trip; one that takes only a NIST curve asks
//! for a retry.
//!
//! [`client_builder`] is the one place a client in scope gets its TLS
//! configuration: this provider, the platform's certificate verifier,
//! ALPN for HTTP/1.1, and TLS 1.2 and 1.3. The HTTP client is built
//! without HTTP/2, so HTTP/2 is not offered.

use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::CertificateDer;

/// The key exchange groups offered and accepted, in order of
/// preference.
pub static KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::X25519,
    aws_lc_rs::kx_group::SECP256R1,
    aws_lc_rs::kx_group::SECP384R1,
];

/// The provider for model-traffic connections. Each is handed it;
/// nothing here installs it as the process default.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    })
}

/// A client configuration on [`provider`], verifying the server
/// against the platform's root certificates and `extra_roots`.
pub fn client_config(
    extra_roots: Vec<CertificateDer<'static>>,
) -> Result<rustls::ClientConfig, String> {
    let provider = provider();
    let verifier =
        rustls_platform_verifier::Verifier::new_with_extra_roots(extra_roots, provider.clone())
            .map_err(|e| format!("certificate verifier: {e}"))?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// An HTTP client builder whose TLS is [`client_config`] with the
/// platform's root certificates. Settings outside TLS (redirects,
/// timeouts, `https_only`) are the caller's.
pub fn client_builder() -> Result<reqwest::ClientBuilder, String> {
    client_builder_trusting(Vec::new())
}

/// [`client_builder`], also trusting `extra_roots`.
pub fn client_builder_trusting(
    extra_roots: Vec<CertificateDer<'static>>,
) -> Result<reqwest::ClientBuilder, String> {
    Ok(reqwest::Client::builder().tls_backend_preconfigured(client_config(extra_roots)?))
}
