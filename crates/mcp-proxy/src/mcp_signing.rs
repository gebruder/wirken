//! Signature verification for `mcp.json` entries. Twin of
//! [`wirken_gateway::skill_registry`] for the MCP surface.
//!
//! Skills carry signatures as on-disk `SKILL.sig` / `SKILL.pub` files
//! that the loader checks on every agent wake. MCP entries are inline
//! in `mcp.json`: a signature is an optional field on the entry
//! struct, the public key is either inline on the same entry or
//! delegated by a compile-time-bundled root in
//! `wirken-mcp-pubkey.pub`. The proxy calls
//! [`verify_mcp_entry`] before each [`crate::mcp_transport`] spawn or
//! HTTP transport construction; an entry that fails verification
//! never reaches the spawn path.
//!
//! ## Trust model
//!
//! - **No compile-time anchor (default build, `wirken-mcp-pubkey.pub`
//!   empty).** [`bundled_mcp_pubkey`] returns `None`. An unsigned
//!   entry loads (pre-anchor parity). A signed entry verifies
//!   against its inline `signer_key`. An invalid signature is a hard
//!   fail.
//! - **Compile-time anchor present.** An unsigned entry refuses to
//!   load unless `WIRKEN_ALLOW_UNSIGNED_MCP=1` is set (the bypass is
//!   logged and recorded on the chain as
//!   [`SessionEvent::McpEntryVerified`] with signer
//!   `"<unsigned-bypass>"`; bypass for missing signatures, never for
//!   bad ones). A signed entry must additionally carry a
//!   `signer_key_delegation` Ed25519 signature by the bundled root
//!   over the raw 32-byte `signer_key`.
//!
//! Anchor rotation requires rebuilding the binary against a fresh
//! `wirken-mcp-pubkey.pub`. The bundled root is meaningful only when
//! the binary itself is what an attacker cannot replace without
//! operator action; an anchor file at the same UID as the gateway
//! would not survive a same-UID attacker.
//!
//! ## Signed payload
//!
//! [`hash_mcp_entry`] defines the canonical hash. The hash covers
//! the load-bearing surface of the entry config:
//!
//! - **Stdio:** `sha256("stdio\0" || name_len_le || name ||
//!   command_len_le || command || arg_count_le || (per-arg
//!   arg_len_le || arg) || env_count_le || (per-env key_len_le ||
//!   key))`. Env keys, not env values: values are `vault:NAME`
//!   references the proxy resolves at load time; the signature
//!   must remain stable across vault rotations of the same logical
//!   credential.
//! - **Http:** `sha256("http\0" || name_len_le || name ||
//!   url_len_le || url || auth_kind_le)` where `auth_kind_le` is
//!   `u8`: 0 = none, 1 = bearer, 2 = oauth2. The credential ref is
//!   not in the payload for the same reason as env values.
//!
//! Null separators and length prefixes prevent content-boundary
//! confusion. Env keys are sorted ascending before hashing so the
//! signature is stable across `serde_json` map orderings.
//!
//! ## What the signature attests
//!
//! "This is the entry config the publisher intended." It does not
//! attest to the binary at `command` resolving to a specific
//! artifact on disk: a signed entry whose command is
//! `/usr/local/bin/foo` verifies the same on two operator machines
//! where `foo` is built differently. Per-binary attestation is a
//! separate concern (operator's own package manager, sandboxing
//! posture, etc.).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::ProxyError;
use crate::mcp_config::{
    HttpTransportTag, McpAuth, McpServerConfig, SandboxMount, StdioSandbox, StdioTransportTag,
};

/// Compile-time-bundled hex-encoded Ed25519 public key of the wirken
/// MCP-anchor root. Empty string means "no root anchor configured
/// in this build" — the verification path then falls back to
/// trusting the entry's inline `signer_key` directly, which is the
/// pre-anchor behavior.
///
/// Rotation requires rebuilding the binary against a fresh key file.
pub const BUNDLED_MCP_PUBKEY_HEX: &str = include_str!("wirken-mcp-pubkey.pub");

/// Parse the bundled root key into a [`VerifyingKey`]. Returns `None`
/// when the file is empty (build without MCP anchor) or when the
/// content does not parse as a 32-byte hex Ed25519 key (corrupt
/// bundle; treated as no-anchor and a runtime warn).
pub fn bundled_mcp_pubkey() -> Option<VerifyingKey> {
    parse_bundled_mcp_pubkey(BUNDLED_MCP_PUBKEY_HEX)
}

/// Parse the contents of `wirken-mcp-pubkey.pub` the way the build
/// does: 64 hex characters, surrounding whitespace ignored. Split out so
/// a key generated for the file can be checked before it is committed.
pub fn parse_bundled_mcp_pubkey(contents: &str) -> Option<VerifyingKey> {
    let trimmed = contents.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() != 64 {
        tracing::warn!(
            len = trimmed.len(),
            "bundled MCP pubkey has unexpected length; ignoring \
             and falling back to per-entry signer_key trust"
        );
        return None;
    }
    let mut bytes = [0u8; 32];
    for (i, chunk) in trimmed.as_bytes().chunks(2).enumerate() {
        let s = match std::str::from_utf8(chunk) {
            Ok(s) => s,
            Err(_) => return None,
        };
        bytes[i] = match u8::from_str_radix(s, 16) {
            Ok(b) => b,
            Err(_) => return None,
        };
    }
    VerifyingKey::from_bytes(&bytes).ok()
}

/// Sentinel for the `auth_kind_le` byte in the HTTP hash payload.
/// Distinct values for None / Bearer / OAuth2 so a config that
/// silently drops the auth block does not produce the same hash as
/// one that explicitly declared no auth.
const AUTH_KIND_NONE: u8 = 0;
const AUTH_KIND_BEARER: u8 = 1;
const AUTH_KIND_OAUTH2: u8 = 2;

/// Compute the canonical signed hash for an MCP entry. Layout is
/// documented at the module level. The hash binds the entry's
/// `name` so an attacker cannot lift a signature off one entry and
/// paste it onto another with the same command but a different
/// public name.
pub fn hash_mcp_entry(name: &str, config: &McpServerConfig) -> Vec<u8> {
    let mut hasher = Sha256::new();
    // Declared tool costs are inside the signed envelope. They gate
    // spend, so an entry whose costs could be edited without breaking
    // its signature would let anyone who can write `mcp.json` zero a
    // budget control while the entry still verified.
    //
    // Absent costs contribute nothing, so every entry signed before
    // the field existed hashes exactly as it did and its signature
    // stays valid. Declaring a cost changes the hash and requires
    // re-signing, which is correct: it is new configuration.
    let cost_suffix = {
        let costs = config.tool_costs();
        if costs.is_empty() {
            Vec::new()
        } else {
            let mut names: Vec<&String> = costs.keys().collect();
            names.sort();
            let mut buf = Vec::new();
            buf.extend_from_slice(b"costs\0");
            buf.extend_from_slice(&(names.len() as u32).to_le_bytes());
            for n in names {
                buf.extend_from_slice(&(n.len() as u32).to_le_bytes());
                buf.extend_from_slice(n.as_bytes());
                buf.extend_from_slice(&costs[n].to_le_bytes());
            }
            buf
        }
    };
    match config {
        McpServerConfig::Stdio {
            command,
            args,
            env,
            sandbox,
            ..
        } => {
            hasher.update(b"stdio\0");
            write_len_prefixed(&mut hasher, name.as_bytes());
            write_len_prefixed(&mut hasher, command.as_bytes());
            hasher.update((args.len() as u32).to_le_bytes());
            for arg in args {
                write_len_prefixed(&mut hasher, arg.as_bytes());
            }
            // Sort env keys before hashing so the signature is stable
            // across HashMap iteration orders. Values are intentionally
            // not part of the payload (vault: indirection rotates them).
            let mut keys: Vec<&String> = env.keys().collect();
            keys.sort();
            hasher.update((keys.len() as u32).to_le_bytes());
            for k in keys {
                write_len_prefixed(&mut hasher, k.as_bytes());
            }
            if let Some(sandbox) = sandbox {
                hash_sandbox(&mut hasher, sandbox);
            }
        }
        McpServerConfig::Http { url, auth, .. } => {
            hasher.update(b"http\0");
            write_len_prefixed(&mut hasher, name.as_bytes());
            write_len_prefixed(&mut hasher, url.as_bytes());
            let auth_kind = match auth {
                None => AUTH_KIND_NONE,
                Some(McpAuth::Bearer { .. }) => AUTH_KIND_BEARER,
                Some(McpAuth::Oauth2 { .. }) => AUTH_KIND_OAUTH2,
            };
            hasher.update([auth_kind]);
        }
    }
    hasher.update(&cost_suffix);
    // As the costs: absent contributes nothing, so entries signed
    // before the field existed keep their signatures, and adding one,
    // or changing the audience, needs a new signature.
    if let Some(exchange) = config.exchange() {
        hasher.update(b"exchange\0");
        write_len_prefixed(&mut hasher, exchange.audience.as_bytes());
    }
    hasher.finalize().to_vec()
}

/// The sandbox block's part of the signed hash.
///
/// Absent, the block contributes nothing, so an entry signed before it
/// existed keeps its signature. Present, every field is covered: an
/// entry signed with one set of hosts, mounts, limits or env-delivered
/// secrets, or with the sandbox on, does not verify after any of them
/// change. Lists are hashed sorted, so reordering is not a change.
fn hash_sandbox(hasher: &mut Sha256, sandbox: &StdioSandbox) {
    hasher.update(b"sandbox\0");
    match sandbox {
        StdioSandbox::Off(off) => {
            hasher.update(b"off\0");
            // Written only when it grants a path, so an entry signed as
            // the bare "off" keeps its signature.
            if !off.paths.is_empty() {
                hasher.update(b"paths\0");
                let mut paths: Vec<_> = off.paths.iter().collect();
                paths.sort_by(|a, b| (&a.path, a.writable).cmp(&(&b.path, b.writable)));
                hasher.update((paths.len() as u32).to_le_bytes());
                for p in paths {
                    write_len_prefixed(hasher, p.path.as_bytes());
                    hasher.update([u8::from(p.writable)]);
                }
            }
        }
        StdioSandbox::Container(c) => {
            hasher.update(b"container\0");
            write_opt(hasher, c.image.as_deref());
            write_opt(hasher, c.install_dir.as_deref());
            let mut hosts: Vec<&str> = c
                .egress
                .iter()
                .flat_map(|e| e.hosts.iter().map(String::as_str))
                .collect();
            hosts.sort_unstable();
            hosts.dedup();
            write_list(hasher, &hosts);
            let mut mounts: Vec<&SandboxMount> = c.mounts.iter().collect();
            mounts.sort_by(|a, b| {
                (&a.target, &a.source, a.writable).cmp(&(&b.target, &b.source, b.writable))
            });
            hasher.update((mounts.len() as u32).to_le_bytes());
            for m in mounts {
                write_len_prefixed(hasher, m.source.as_bytes());
                write_len_prefixed(hasher, m.target.as_bytes());
                hasher.update([u8::from(m.writable)]);
            }
            hasher.update([u8::from(c.scratch)]);
            write_opt_u64(hasher, c.limits.memory_mb);
            write_opt_u64(hasher, c.limits.pids);
            write_opt_u64(hasher, c.limits.cpus.map(f64::to_bits));
            let mut in_env: Vec<&str> = c.secrets_in_env.iter().map(String::as_str).collect();
            in_env.sort_unstable();
            in_env.dedup();
            write_list(hasher, &in_env);
            // Written only for a block that has one, so an entry
            // without it hashes as it did before the field existed.
            if let Some(inject) = &c.inject {
                hasher.update(b"inject\0");
                write_len_prefixed(hasher, inject.credential_env.as_bytes());
                write_len_prefixed(hasher, inject.host.as_bytes());
                write_len_prefixed(hasher, inject.header.as_bytes());
                write_opt(hasher, inject.scheme.as_deref());
                write_len_prefixed(hasher, inject.base_url_env.as_bytes());
                // The longest match wins, so the order rules are
                // written in changes nothing.
                let mut paths: Vec<(&str, &str)> = inject
                    .paths
                    .iter()
                    .map(|p| (p.from.as_str(), p.to.as_str()))
                    .collect();
                paths.sort_unstable();
                hasher.update((paths.len() as u32).to_le_bytes());
                for (from, to) in paths {
                    write_len_prefixed(hasher, from.as_bytes());
                    write_len_prefixed(hasher, to.as_bytes());
                }
                // Each written only when set, so a block without them
                // hashes as it did before they existed.
                if inject.paths.iter().any(|p| !p.methods.is_empty()) {
                    hasher.update(b"methods\0");
                    let mut rules: Vec<(&str, Vec<String>)> = inject
                        .paths
                        .iter()
                        .map(|p| {
                            let mut methods: Vec<String> =
                                p.methods.iter().map(|m| m.to_ascii_uppercase()).collect();
                            methods.sort_unstable();
                            methods.dedup();
                            (p.from.as_str(), methods)
                        })
                        .collect();
                    rules.sort_unstable();
                    for (from, methods) in rules {
                        write_len_prefixed(hasher, from.as_bytes());
                        let methods: Vec<&str> = methods.iter().map(String::as_str).collect();
                        write_list(hasher, &methods);
                    }
                }
                if inject.basic {
                    hasher.update(b"basic\0");
                }
                if let Some(query) = &inject.query {
                    hasher.update(b"query\0");
                    write_len_prefixed(hasher, query.as_bytes());
                }
                if let Some(rate) = &inject.rate {
                    hasher.update(b"rate\0");
                    hasher.update(rate.per_minute.to_le_bytes());
                    hasher.update(rate.burst.to_le_bytes());
                }
                if let Some(sigv4) = &inject.sigv4 {
                    hasher.update(b"sigv4\0");
                    write_len_prefixed(hasher, sigv4.region.as_bytes());
                    write_len_prefixed(hasher, sigv4.service.as_bytes());
                }
            }
        }
        StdioSandbox::Invalid(value) => {
            hasher.update(b"invalid\0");
            write_len_prefixed(hasher, value.to_string().as_bytes());
        }
    }
}

fn write_opt(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.update([1]);
            write_len_prefixed(hasher, v.as_bytes());
        }
        None => hasher.update([0]),
    }
}

fn write_opt_u64(hasher: &mut Sha256, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.update([1]);
            hasher.update(v.to_le_bytes());
        }
        None => hasher.update([0]),
    }
}

fn write_list(hasher: &mut Sha256, items: &[&str]) {
    hasher.update((items.len() as u32).to_le_bytes());
    for item in items {
        write_len_prefixed(hasher, item.as_bytes());
    }
}

fn write_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u32).to_le_bytes());
    hasher.update(bytes);
}

/// Sign an MCP entry with `signing_key`. Returns the hex-encoded
/// 64-byte Ed25519 signature; the caller pairs it with the signer's
/// public key (hex-encoded 32-byte) on the entry's `signer_key` field
/// to produce a verifiable record.
/// The entry's identity for a credential grant: `sha256:` and the hex
/// of [`hash_mcp_entry`], the hash `wirken mcp sign` signs.
pub fn entry_digest(name: &str, config: &McpServerConfig) -> String {
    format!("sha256:{}", hex_encode(&hash_mcp_entry(name, config)))
}

/// [`entry_digest`] for an entry whose signature verifies, `None` for
/// any other. Only a verified entry can be granted a credential.
pub fn verified_entry_digest(name: &str, config: &McpServerConfig) -> Option<String> {
    let (sig, key, delegation) = match config {
        McpServerConfig::Stdio {
            signature,
            signer_key,
            signer_key_delegation,
            ..
        }
        | McpServerConfig::Http {
            signature,
            signer_key,
            signer_key_delegation,
            ..
        } => (signature, signer_key, signer_key_delegation),
    };
    match verify_mcp_entry(
        name,
        config,
        sig.as_deref(),
        key.as_deref(),
        delegation.as_deref(),
        bundled_mcp_pubkey().as_ref(),
    ) {
        McpVerifyResult::Valid { .. } => Some(entry_digest(name, config)),
        _ => None,
    }
}

pub fn sign_mcp_entry(name: &str, config: &McpServerConfig, signing_key: &SigningKey) -> String {
    let hash = hash_mcp_entry(name, config);
    let sig = signing_key.sign(&hash);
    hex_encode(&sig.to_bytes())
}

/// Result of verifying one MCP entry's signature. `Valid` carries
/// the hex-encoded signer pubkey for audit attribution. `Invalid` is
/// always a hard fail. `Unsigned` is the operator-bypass surface
/// (covers missing signature, missing signer_key, missing
/// delegation when an anchor is configured — anything that is "no
/// claim" rather than "bad claim").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpVerifyResult {
    Valid { signer: String },
    Invalid,
    Unsigned,
}

/// Verify an MCP entry against the policy:
///
/// - No signature on the entry: returns [`McpVerifyResult::Unsigned`].
/// - Signature present but `signer_key` missing or invalid: returns
///   [`McpVerifyResult::Invalid`] (an attacker could not name a key
///   they did not control).
/// - Signature + `signer_key` present, signature does not verify:
///   [`McpVerifyResult::Invalid`].
/// - Bundled root configured and delegation signature missing or
///   invalid: [`McpVerifyResult::Invalid`].
/// - All checks pass: [`McpVerifyResult::Valid { signer }`].
///
/// Uses [`VerifyingKey::verify_strict`] for every Ed25519 check, so
/// non-canonical signatures and small-order R points are rejected.
pub fn verify_mcp_entry(
    name: &str,
    config: &McpServerConfig,
    signature_hex: Option<&str>,
    signer_key_hex: Option<&str>,
    signer_key_delegation_hex: Option<&str>,
    bundled_root: Option<&VerifyingKey>,
) -> McpVerifyResult {
    let sig_hex = match signature_hex {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => return McpVerifyResult::Unsigned,
    };
    let key_hex = match signer_key_hex {
        Some(k) if !k.trim().is_empty() => k.trim(),
        _ => return McpVerifyResult::Invalid,
    };

    let sig_bytes = match hex_decode(sig_hex) {
        Ok(b) if b.len() == 64 => b,
        _ => return McpVerifyResult::Invalid,
    };
    let key_bytes = match hex_decode(key_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => return McpVerifyResult::Invalid,
    };

    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let signature = Signature::from_bytes(&sig_arr);

    let mut key_arr = [0u8; 32];
    key_arr.copy_from_slice(&key_bytes);
    let verifying_key = match VerifyingKey::from_bytes(&key_arr) {
        Ok(k) => k,
        Err(_) => return McpVerifyResult::Invalid,
    };

    // Delegation gate. With a bundled root, the entry's signer_key
    // must be delegated by that root.
    if let Some(root) = bundled_root {
        let delegation_hex = match signer_key_delegation_hex {
            Some(s) if !s.trim().is_empty() => s.trim(),
            _ => return McpVerifyResult::Invalid,
        };
        let delegation_bytes = match hex_decode(delegation_hex) {
            Ok(b) if b.len() == 64 => b,
            _ => return McpVerifyResult::Invalid,
        };
        let mut delegation_arr = [0u8; 64];
        delegation_arr.copy_from_slice(&delegation_bytes);
        let delegation_sig = Signature::from_bytes(&delegation_arr);
        if root.verify_strict(&key_bytes, &delegation_sig).is_err() {
            return McpVerifyResult::Invalid;
        }
    }

    let hash = hash_mcp_entry(name, config);
    match verifying_key.verify_strict(&hash, &signature) {
        Ok(()) => McpVerifyResult::Valid {
            signer: key_hex.to_string(),
        },
        Err(_) => McpVerifyResult::Invalid,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, ProxyError> {
    wirken_audit::hex::decode(hex).map_err(|e| ProxyError::Config(format!("hex decode: {e}")))
}

// Test helpers: keep StdioTransportTag / HttpTransportTag visible so
// tests in this module can build configs without re-deriving the
// untagged-enum machinery.
#[allow(dead_code)]
fn _force_transport_tag_visible() -> (StdioTransportTag, HttpTransportTag) {
    (StdioTransportTag::Stdio, HttpTransportTag::Http)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;
    use std::collections::HashMap;

    fn random_signing_key() -> SigningKey {
        let mut secret = [0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        SigningKey::from_bytes(&secret)
    }

    fn stdio_entry() -> McpServerConfig {
        McpServerConfig::Stdio {
            transport: None,
            command: "npx".into(),
            args: vec!["-y".into(), "@org/server".into()],
            env: HashMap::new(),
            signature: None,
            signer_key: None,
            signer_key_delegation: None,
            tool_costs: Default::default(),
            exchange: None,
            sandbox: None,
        }
    }

    fn http_entry() -> McpServerConfig {
        McpServerConfig::Http {
            transport: HttpTransportTag::Http,
            url: "https://mcp.example.com/sse".into(),
            auth: None,
            signature: None,
            signer_key: None,
            signer_key_delegation: None,
            tool_costs: Default::default(),
            exchange: None,
        }
    }

    #[test]
    fn non_ascii_signature_or_key_hex_is_invalid() {
        let cfg = stdio_entry();
        let key_hex = hex_encode(&random_signing_key().verifying_key().to_bytes());
        let sig_hex = "00".repeat(64);
        // Four bytes, with a character spanning offsets 1..3.
        let bad = "a\u{e9}a";
        assert_eq!(
            verify_mcp_entry("foo", &cfg, Some(bad), Some(&key_hex), None, None),
            McpVerifyResult::Invalid
        );
        assert_eq!(
            verify_mcp_entry("foo", &cfg, Some(&sig_hex), Some(bad), None, None),
            McpVerifyResult::Invalid
        );
    }

    #[test]
    fn unsigned_returns_unsigned() {
        let cfg = stdio_entry();
        assert_eq!(
            verify_mcp_entry("foo", &cfg, None, None, None, None),
            McpVerifyResult::Unsigned
        );
    }

    #[test]
    fn signed_matching_key_verifies() {
        let cfg = stdio_entry();
        let key = random_signing_key();
        let sig = sign_mcp_entry("foo", &cfg, &key);
        let pk = hex_encode(&key.verifying_key().to_bytes());
        match verify_mcp_entry("foo", &cfg, Some(&sig), Some(&pk), None, None) {
            McpVerifyResult::Valid { signer } => assert_eq!(signer, pk),
            other => panic!("expected Valid, got {other:?}"),
        }
    }

    #[test]
    fn signature_with_wrong_key_invalid() {
        let cfg = stdio_entry();
        let key_a = random_signing_key();
        let key_b = random_signing_key();
        let sig = sign_mcp_entry("foo", &cfg, &key_a);
        let pk_b = hex_encode(&key_b.verifying_key().to_bytes());
        assert_eq!(
            verify_mcp_entry("foo", &cfg, Some(&sig), Some(&pk_b), None, None),
            McpVerifyResult::Invalid
        );
    }

    #[test]
    fn signature_lifted_to_different_name_invalid() {
        // A signature minted against entry "foo" must not verify
        // against an entry named "bar"; the name binding lives in
        // the canonical hash.
        let cfg = stdio_entry();
        let key = random_signing_key();
        let sig = sign_mcp_entry("foo", &cfg, &key);
        let pk = hex_encode(&key.verifying_key().to_bytes());
        assert_eq!(
            verify_mcp_entry("bar", &cfg, Some(&sig), Some(&pk), None, None),
            McpVerifyResult::Invalid
        );
    }

    #[test]
    fn env_value_change_does_not_invalidate_signature() {
        // Vault rotation changes the env value but not the key.
        // Signing covers the key set; the signature stays valid.
        let mut env_a = HashMap::new();
        env_a.insert("TOKEN".to_string(), "vault:old-token".to_string());
        let mut env_b = HashMap::new();
        env_b.insert("TOKEN".to_string(), "vault:rotated-token".to_string());

        let cfg_a = McpServerConfig::Stdio {
            transport: None,
            command: "x".into(),
            args: vec![],
            env: env_a,
            signature: None,
            signer_key: None,
            signer_key_delegation: None,
            tool_costs: Default::default(),
            exchange: None,
            sandbox: None,
        };
        let cfg_b = McpServerConfig::Stdio {
            transport: None,
            command: "x".into(),
            args: vec![],
            env: env_b,
            signature: None,
            signer_key: None,
            signer_key_delegation: None,
            tool_costs: Default::default(),
            exchange: None,
            sandbox: None,
        };

        let key = random_signing_key();
        let sig = sign_mcp_entry("s", &cfg_a, &key);
        let pk = hex_encode(&key.verifying_key().to_bytes());
        match verify_mcp_entry("s", &cfg_b, Some(&sig), Some(&pk), None, None) {
            McpVerifyResult::Valid { .. } => {}
            other => panic!("expected Valid across env rotation, got {other:?}"),
        }
    }

    #[test]
    fn env_key_change_invalidates_signature() {
        // Adding or removing an env key changes the load-bearing
        // surface; the signature must reject.
        let mut env_a = HashMap::new();
        env_a.insert("A".to_string(), "vault:x".into());
        let mut env_b = env_a.clone();
        env_b.insert("B".to_string(), "vault:y".into());

        let cfg_a = McpServerConfig::Stdio {
            transport: None,
            command: "c".into(),
            args: vec![],
            env: env_a,
            signature: None,
            signer_key: None,
            signer_key_delegation: None,
            tool_costs: Default::default(),
            exchange: None,
            sandbox: None,
        };
        let cfg_b = McpServerConfig::Stdio {
            transport: None,
            command: "c".into(),
            args: vec![],
            env: env_b,
            signature: None,
            signer_key: None,
            signer_key_delegation: None,
            tool_costs: Default::default(),
            exchange: None,
            sandbox: None,
        };

        let key = random_signing_key();
        let sig = sign_mcp_entry("s", &cfg_a, &key);
        let pk = hex_encode(&key.verifying_key().to_bytes());
        assert_eq!(
            verify_mcp_entry("s", &cfg_b, Some(&sig), Some(&pk), None, None),
            McpVerifyResult::Invalid
        );
    }

    #[test]
    fn http_auth_kind_change_invalidates_signature() {
        let cfg_none = http_entry();
        let cfg_bearer = McpServerConfig::Http {
            transport: HttpTransportTag::Http,
            url: "https://mcp.example.com/sse".into(),
            auth: Some(McpAuth::Bearer {
                credential: "vault:t".into(),
            }),
            signature: None,
            signer_key: None,
            signer_key_delegation: None,
            tool_costs: Default::default(),
            exchange: None,
        };
        let key = random_signing_key();
        let sig = sign_mcp_entry("s", &cfg_none, &key);
        let pk = hex_encode(&key.verifying_key().to_bytes());
        assert_eq!(
            verify_mcp_entry("s", &cfg_bearer, Some(&sig), Some(&pk), None, None),
            McpVerifyResult::Invalid
        );
    }

    #[test]
    fn delegation_required_when_root_present() {
        let cfg = stdio_entry();
        let root = random_signing_key();
        let signer = random_signing_key();
        let sig = sign_mcp_entry("s", &cfg, &signer);
        let pk = hex_encode(&signer.verifying_key().to_bytes());
        let delegation = root.sign(&signer.verifying_key().to_bytes());
        let delegation_hex = hex_encode(&delegation.to_bytes());
        let root_pub = root.verifying_key();

        // Happy path.
        match verify_mcp_entry(
            "s",
            &cfg,
            Some(&sig),
            Some(&pk),
            Some(&delegation_hex),
            Some(&root_pub),
        ) {
            McpVerifyResult::Valid { .. } => {}
            other => panic!("expected Valid, got {other:?}"),
        }

        // Missing delegation under an anchor: Invalid.
        assert_eq!(
            verify_mcp_entry("s", &cfg, Some(&sig), Some(&pk), None, Some(&root_pub)),
            McpVerifyResult::Invalid
        );

        // Wrong root: Invalid.
        let other_root = random_signing_key().verifying_key();
        assert_eq!(
            verify_mcp_entry(
                "s",
                &cfg,
                Some(&sig),
                Some(&pk),
                Some(&delegation_hex),
                Some(&other_root),
            ),
            McpVerifyResult::Invalid
        );

        // No root configured: delegation is ignored, signature still
        // verifies (legacy path).
        match verify_mcp_entry("s", &cfg, Some(&sig), Some(&pk), None, None) {
            McpVerifyResult::Valid { .. } => {}
            other => panic!("expected Valid in legacy path, got {other:?}"),
        }
    }

    #[test]
    fn signer_key_missing_with_signature_invalid() {
        // A signature without a signer_key is structurally bogus;
        // accept it would allow an attacker to claim a signature
        // they could not check.
        let cfg = stdio_entry();
        let key = random_signing_key();
        let sig = sign_mcp_entry("s", &cfg, &key);
        assert_eq!(
            verify_mcp_entry("s", &cfg, Some(&sig), None, None, None),
            McpVerifyResult::Invalid
        );
    }

    #[test]
    fn empty_bundled_pubkey_returns_none() {
        // The committed wirken-mcp-pubkey.pub is empty by design.
        let trimmed = BUNDLED_MCP_PUBKEY_HEX.trim();
        if trimmed.is_empty() {
            assert!(bundled_mcp_pubkey().is_none());
        }
    }

    /// An entry with no declared costs hashes exactly as it did
    /// before the field existed, so signatures made before it stay
    /// valid.
    #[test]
    fn absent_tool_costs_do_not_change_the_entry_hash() {
        // The hash of the same entry, computed with the cost suffix
        // logic in place but nothing declared, must equal the hash of
        // its parts alone. Pinned by construction: the suffix is
        // empty, so this asserts the two known-good shapes agree.
        let a = McpServerConfig::Stdio {
            transport: None,
            command: "node".into(),
            args: vec!["server.js".into()],
            env: Default::default(),
            signature: None,
            signer_key: None,
            signer_key_delegation: None,
            tool_costs: Default::default(),
            exchange: None,
            sandbox: None,
        };
        let mut with_empty_map = std::collections::HashMap::new();
        with_empty_map.clear();
        let b = McpServerConfig::Stdio {
            transport: None,
            command: "node".into(),
            args: vec!["server.js".into()],
            env: Default::default(),
            signature: None,
            signer_key: None,
            signer_key_delegation: None,
            tool_costs: with_empty_map,
            exchange: None,
            sandbox: None,
        };
        assert_eq!(hash_mcp_entry("vendor", &a), hash_mcp_entry("vendor", &b));
    }

    /// Declaring a cost changes the hash, so a cost cannot be added,
    /// edited or removed while the entry's signature still verifies.
    ///
    /// This is the whole reason the field is inside the signed
    /// envelope: it gates spend, and a control anyone who can write
    /// `mcp.json` could zero is not a control.
    #[test]
    fn declared_tool_costs_are_covered_by_the_signature() {
        let base = |costs: std::collections::HashMap<String, u64>| McpServerConfig::Stdio {
            transport: None,
            command: "node".into(),
            args: vec!["server.js".into()],
            env: Default::default(),
            signature: None,
            signer_key: None,
            signer_key_delegation: None,
            tool_costs: costs,
            exchange: None,
            sandbox: None,
        };
        let none = base(Default::default());
        let one: std::collections::HashMap<String, u64> = [("provision".to_string(), 600_000u64)]
            .into_iter()
            .collect();
        let zeroed: std::collections::HashMap<String, u64> =
            [("provision".to_string(), 0u64)].into_iter().collect();
        let renamed: std::collections::HashMap<String, u64> =
            [("provision_2".to_string(), 600_000u64)]
                .into_iter()
                .collect();

        let h_none = hash_mcp_entry("vendor", &none);
        let h_one = hash_mcp_entry("vendor", &base(one));
        let h_zero = hash_mcp_entry("vendor", &base(zeroed));
        let h_rename = hash_mcp_entry("vendor", &base(renamed));

        assert_ne!(h_none, h_one, "declaring a cost must change the hash");
        assert_ne!(h_one, h_zero, "zeroing a cost must change the hash");
        assert_ne!(h_one, h_rename, "renaming the tool must change the hash");
    }

    /// The audience a token is exchanged for is inside the signed
    /// envelope: an entry signed without an exchange, or for another
    /// audience, does not verify with this one.
    #[test]
    fn the_exchange_audience_is_covered_by_the_signature() {
        let key = random_signing_key();
        for entry in [stdio_entry(), http_entry()] {
            let with = |audience: Option<&str>| {
                let mut entry = entry.clone();
                let exchange = audience.map(|a| crate::mcp_config::ExchangeConfig {
                    audience: a.to_string(),
                });
                match &mut entry {
                    McpServerConfig::Stdio { exchange: e, .. }
                    | McpServerConfig::Http { exchange: e, .. } => *e = exchange,
                }
                entry
            };
            let (none, crm, other) = (with(None), with(Some("crm-api")), with(Some("crm-apj")));
            assert_eq!(hash_mcp_entry("crm", &none), hash_mcp_entry("crm", &entry));
            assert_ne!(hash_mcp_entry("crm", &none), hash_mcp_entry("crm", &crm));
            assert_ne!(hash_mcp_entry("crm", &crm), hash_mcp_entry("crm", &other));

            let signature = sign_mcp_entry("crm", &crm, &key);
            let signer = hex_encode(&key.verifying_key().to_bytes());
            let verdict = |config: &McpServerConfig| {
                verify_mcp_entry("crm", config, Some(&signature), Some(&signer), None, None)
            };
            assert!(matches!(verdict(&crm), McpVerifyResult::Valid { .. }));
            assert_eq!(verdict(&none), McpVerifyResult::Invalid);
            assert_eq!(verdict(&other), McpVerifyResult::Invalid);
        }
    }

    /// Map iteration order does not move the hash.
    #[test]
    fn tool_cost_hashing_is_order_independent() {
        let build = |pairs: Vec<(&str, u64)>| McpServerConfig::Http {
            transport: HttpTransportTag::Http,
            url: "https://example.invalid/mcp".into(),
            auth: None,
            signature: None,
            signer_key: None,
            signer_key_delegation: None,
            tool_costs: pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
            exchange: None,
        };
        let a = build(vec![("alpha", 1), ("beta", 2), ("gamma", 3)]);
        let b = build(vec![("gamma", 3), ("alpha", 1), ("beta", 2)]);
        assert_eq!(hash_mcp_entry("vendor", &a), hash_mcp_entry("vendor", &b));
    }

    #[test]
    fn a_root_key_written_as_the_pub_file_parses_as_the_build_reads_it() {
        let root = random_signing_key();
        let contents = format!("{}\n", hex_encode(&root.verifying_key().to_bytes()));
        assert_eq!(
            parse_bundled_mcp_pubkey(&contents),
            Some(root.verifying_key())
        );
        assert_eq!(parse_bundled_mcp_pubkey(""), None);
    }

    fn parse(json: &str) -> McpServerConfig {
        serde_json::from_str(json).unwrap()
    }

    const GITHUB: &str = r#"{"command":"npx","args":["-y","@modelcontextprotocol/server-github"],"env":{"GITHUB_TOKEN":"vault:github-token","LOG":"info"}"#;

    /// An entry with no sandbox block hashes exactly as it did before the
    /// block existed, so signatures made then still verify. The value is
    /// the hash this entry had before the field was added.
    #[test]
    fn an_entry_without_a_sandbox_block_hashes_as_before() {
        let hash = hash_mcp_entry("github", &parse(&format!("{GITHUB}}}")));
        assert_eq!(
            hex_encode(&hash),
            "c0a29cc8d33889e9f487d7aa5db45496e479c7dc00416354405fc744476dfd89"
        );
    }

    fn sandboxed(block: &str) -> McpServerConfig {
        parse(&format!(r#"{GITHUB},"sandbox":{block}}}"#))
    }

    const BLOCK: &str = r#"{"image":"node:22-slim","install_dir":"/srv/mcp/github","egress":{"hosts":["api.github.com","*.githubusercontent.com"]},"mounts":[{"source":"/srv/data","target":"/data"}],"secrets_in_env":["GITHUB_TOKEN"]}"#;

    fn signed(config: McpServerConfig, key: &SigningKey) -> McpServerConfig {
        let signature = sign_mcp_entry("github", &config, key);
        let signer = hex_encode(&key.verifying_key().to_bytes());
        match config {
            McpServerConfig::Stdio {
                transport,
                command,
                args,
                env,
                signer_key_delegation,
                tool_costs,
                sandbox,
                ..
            } => McpServerConfig::Stdio {
                transport,
                command,
                args,
                env,
                signature: Some(signature),
                signer_key: Some(signer),
                signer_key_delegation,
                tool_costs,
                exchange: None,
                sandbox,
            },
            other => other,
        }
    }

    /// Verify `config` under the signature and key `signed_entry` carries.
    fn verify_with(signed_entry: &McpServerConfig, config: &McpServerConfig) -> McpVerifyResult {
        let McpServerConfig::Stdio {
            signature,
            signer_key,
            ..
        } = signed_entry
        else {
            unreachable!()
        };
        verify_mcp_entry(
            "github",
            config,
            signature.as_deref(),
            signer_key.as_deref(),
            None,
            None,
        )
    }

    #[test]
    fn changing_the_sandbox_of_a_signed_entry_fails_verification() {
        let key = random_signing_key();
        let entry = signed(sandboxed(BLOCK), &key);
        assert!(matches!(
            verify_with(&entry, &entry),
            McpVerifyResult::Valid { .. }
        ));

        let wider_egress = BLOCK.replace(
            r#""api.github.com","#,
            r#""api.github.com","attacker.example","#,
        );
        let wider_mounts = BLOCK.replace(
            r#"{"source":"/srv/data","target":"/data"}"#,
            r#"{"source":"/srv/data","target":"/data","writable":true}"#,
        );
        let extra_mount = BLOCK.replace(
            r#""mounts":["#,
            r#""mounts":[{"source":"/home","target":"/home"},"#,
        );
        for (what, block) in [
            ("an added egress host", wider_egress.as_str()),
            ("a mount made writable", wider_mounts.as_str()),
            ("an added mount", extra_mount.as_str()),
            ("the sandbox turned off", r#""off""#),
        ] {
            assert_eq!(
                verify_with(&entry, &sandboxed(block)),
                McpVerifyResult::Invalid,
                "{what} still verified"
            );
        }
        // Removing the block is a change too.
        assert_eq!(
            verify_with(&entry, &parse(&format!("{GITHUB}}}"))),
            McpVerifyResult::Invalid
        );
    }

    #[test]
    fn reordering_sandbox_lists_does_not_change_the_hash() {
        let reordered = r#"{"image":"node:22-slim","install_dir":"/srv/mcp/github","egress":{"hosts":["*.githubusercontent.com","api.github.com"]},"mounts":[{"source":"/srv/data","target":"/data"}],"secrets_in_env":["GITHUB_TOKEN"]}"#;
        assert_eq!(
            hash_mcp_entry("github", &sandboxed(BLOCK)),
            hash_mcp_entry("github", &sandboxed(reordered))
        );
    }

    #[test]
    fn off_and_an_invalid_block_hash_apart_from_each_other_and_from_none() {
        let none = hash_mcp_entry("github", &parse(&format!("{GITHUB}}}")));
        let off = hash_mcp_entry("github", &sandboxed(r#""off""#));
        let invalid = hash_mcp_entry("github", &sandboxed(r#""none""#));
        assert_ne!(none, off);
        assert_ne!(none, invalid);
        assert_ne!(off, invalid);
    }

    /// A granted path is under the signature: adding one, making one
    /// writable or naming another changes the hash; their order and an
    /// empty list do not.
    #[test]
    fn off_paths_are_signed() {
        let hash = |block: &str| hash_mcp_entry("github", &sandboxed(block));
        let bare = hash(r#""off""#);
        assert_eq!(bare, hash(r#"{"off":true}"#));
        let read = hash(r#"{"off":true,"paths":[{"path":"/srv/a"},{"path":"/srv/b"}]}"#);
        assert_ne!(bare, read);
        assert_eq!(
            read,
            hash(r#"{"off":true,"paths":[{"path":"/srv/b"},{"path":"/srv/a"}]}"#)
        );
        assert_ne!(
            read,
            hash(r#"{"off":true,"paths":[{"path":"/srv/a","writable":true},{"path":"/srv/b"}]}"#)
        );
        assert_ne!(
            read,
            hash(r#"{"off":true,"paths":[{"path":"/srv/a"},{"path":"/srv/c"}]}"#)
        );
    }

    const INJECT: &str = r#"{"credential_env":"GITHUB_PERSONAL_ACCESS_TOKEN","host":"api.github.com","header":"Authorization","scheme":"Bearer","base_url_env":"GITHUB_HOST","paths":[{"from":"/api/v3/","to":"/"},{"from":"/api/graphql","to":"/graphql"}]}"#;

    fn with_inject(inject: &str) -> McpServerConfig {
        let block = BLOCK.strip_suffix('}').unwrap();
        sandboxed(&format!(r#"{block},"inject":{inject}}}"#))
    }

    /// The digest of an entry with no `inject` block, pinned: adding
    /// the field to the format left it as it was, so signatures made
    /// before the field existed still verify.
    #[test]
    fn an_entry_without_an_inject_block_keeps_its_digest() {
        assert_eq!(
            entry_digest("github", &sandboxed(BLOCK)),
            "sha256:d9f818c96ac41a25312b4f35b1c4411ee7c5edd18d2ea0e3b77c838e733e5ff9"
        );
    }

    /// Every field of the block is under the signature, and the order
    /// its path rules are written in is not.
    #[test]
    fn each_inject_field_changes_the_hash_and_rule_order_does_not() {
        let base = hash_mcp_entry("github", &with_inject(INJECT));
        assert_ne!(base, hash_mcp_entry("github", &sandboxed(BLOCK)));
        for (from, to) in [
            ("GITHUB_PERSONAL_ACCESS_TOKEN", "OTHER_TOKEN"),
            ("api.github.com", "api.example.com"),
            ("Authorization", "X-Api-Key"),
            (r#""scheme":"Bearer","#, ""),
            ("Bearer", "token"),
            ("GITHUB_HOST", "GH_HOST"),
            (r#""to":"/graphql""#, r#""to":"/graphql2""#),
            (r#""from":"/api/v3/""#, r#""from":"/api/v4/""#),
            (r#",{"from":"/api/graphql","to":"/graphql"}"#, ""),
        ] {
            assert!(INJECT.contains(from), "{from}");
            assert_ne!(
                base,
                hash_mcp_entry("github", &with_inject(&INJECT.replace(from, to))),
                "{from} -> {to}"
            );
        }
        let reordered = INJECT.replace(
            r#"{"from":"/api/v3/","to":"/"},{"from":"/api/graphql","to":"/graphql"}"#,
            r#"{"from":"/api/graphql","to":"/graphql"},{"from":"/api/v3/","to":"/"}"#,
        );
        assert_ne!(reordered, INJECT);
        assert_eq!(base, hash_mcp_entry("github", &with_inject(&reordered)));
    }

    /// A method list, Basic, a query parameter and a rate are each under
    /// the signature, and a block without them hashes as before they
    /// existed.
    #[test]
    fn the_route_rules_are_under_the_signature_and_absent_ones_add_nothing() {
        let base = hash_mcp_entry("github", &with_inject(INJECT));
        let pinned = hash_mcp_entry(
            "github",
            &with_inject(&INJECT.replace(r#""to":"/"}"#, r#""to":"/","methods":[]}"#)),
        );
        assert_eq!(base, pinned);
        for changed in [
            INJECT.replace(r#""to":"/"}"#, r#""to":"/","methods":["GET"]}"#),
            INJECT.replace(r#""scheme":"Bearer","#, r#""basic":true,"#),
            INJECT.replace(
                r#""header":"Authorization","scheme":"Bearer","#,
                r#""query":"api_key","#,
            ),
            INJECT.replace(
                r#""base_url_env""#,
                r#""rate":{"per_minute":60,"burst":5},"base_url_env""#,
            ),
            INJECT.replace(
                r#""header":"Authorization","scheme":"Bearer","#,
                r#""sigv4":{"region":"eu-central-1","service":"s3"},"#,
            ),
        ] {
            assert_ne!(
                base,
                hash_mcp_entry("github", &with_inject(&changed)),
                "{changed}"
            );
        }
    }
}
