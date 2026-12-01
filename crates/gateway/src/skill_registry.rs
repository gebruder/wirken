use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use wirken_audit::hex::decode as hex_decode;

use crate::error::GatewayError;

/// Compiled-in registry root: the project root in
/// `skills/REGISTRY-ROOT.pub`. Used when the operator has installed no
/// root of their own. An empty file builds without one, and skills then
/// load on their own signature.
pub const BUNDLED_REGISTRY_PUBKEY_HEX: &str = include_str!("wirken-registry-pubkey.pub");

/// Parse the bundled root key into a [`VerifyingKey`]. Returns `None`
/// when the file is empty (build without registry anchor) or when the
/// content does not parse as a 32-byte hex Ed25519 key (corrupt
/// bundle; treated as no-anchor and a runtime warn).
pub fn bundled_registry_pubkey() -> Option<VerifyingKey> {
    parse_bundled_registry_pubkey(BUNDLED_REGISTRY_PUBKEY_HEX)
}

/// Parse the contents of `wirken-registry-pubkey.pub` the way the build
/// does: 64 hex characters, surrounding whitespace ignored. Split out so
/// a key generated for the file can be checked before it is committed.
pub fn parse_bundled_registry_pubkey(contents: &str) -> Option<VerifyingKey> {
    let trimmed = contents.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() != 64 {
        tracing::warn!(
            len = trimmed.len(),
            "bundled registry pubkey has unexpected length; ignoring \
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

/// File name, under the operator data dir, of the operator-set
/// registry root public key. This is runtime operator state, distinct
/// from the compile-time [`BUNDLED_REGISTRY_PUBKEY_HEX`] placeholder:
/// an administrator installs it (`wirken skills trust-root`) to opt
/// into identity anchoring. The file holds the hex-encoded 32-byte
/// Ed25519 root public key. The matching root *private* key never
/// ships with wirken and never lands on this machine; it signs
/// signer-key delegations offline (see `docs/signing.md`).
pub const REGISTRY_ROOT_FILE: &str = "registry-root.pub";

/// Path to the operator-set registry root key file under `data_dir`.
pub fn registry_root_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join(REGISTRY_ROOT_FILE)
}

/// Parse a hex-encoded 32-byte Ed25519 public key. `None` on any
/// length / hex / point-decode failure.
fn parse_pubkey_hex(hex: &str) -> Option<VerifyingKey> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let bytes = hex_decode(trimmed).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    VerifyingKey::from_bytes(&arr).ok()
}

/// Parse a registry root public key given as 64 hex characters, as
/// `wirken skills trust-root` takes it, without installing it.
pub fn parse_registry_root(pubkey_hex: &str) -> Result<VerifyingKey, GatewayError> {
    parse_pubkey_hex(pubkey_hex).ok_or_else(|| {
        GatewayError::Config(
            "registry root must be a 64-char hex (32-byte) Ed25519 public key".into(),
        )
    })
}

/// Install an operator-set registry root public key under `data_dir`.
/// `pubkey_hex` must be a 64-char hex (32-byte) Ed25519 public key;
/// anything else is rejected so a malformed anchor never lands on
/// disk.
///
/// The file is integrity-sensitive, not secret: it is written
/// owner-write / world-read (0644). The permission intent is that a
/// non-owner process cannot replace the anchor the loader trusts,
/// while any reader may verify against it. This is deliberately *not*
/// the 0600 credential model — the public key is meant to be readable.
pub fn save_registry_root(data_dir: &Path, pubkey_hex: &str) -> Result<(), GatewayError> {
    let trimmed = pubkey_hex.trim();
    if parse_pubkey_hex(trimmed).is_none() {
        return Err(GatewayError::Config(
            "registry root must be a 64-char hex (32-byte) Ed25519 public key".into(),
        ));
    }
    let path = registry_root_path(data_dir);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| GatewayError::Config(format!("create {}: {e}", parent.display())))?;
    }
    std::fs::write(&path, format!("{trimmed}\n"))
        .map_err(|e| GatewayError::Config(format!("write {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .map_err(|e| GatewayError::Config(format!("chmod {}: {e}", path.display())))?;
    }
    Ok(())
}

/// The registry root in effect for `data_dir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryRootState {
    /// No operator root and no compiled root. The loader refuses every
    /// skill: an empty anchor is not a trust set a self-signed bundle
    /// passes through.
    Absent,
    /// The operator's root file holds a usable key: skills need a signer
    /// it delegated.
    Pinned(VerifyingKey),
    /// No operator root; the compiled root applies.
    Compiled(VerifyingKey),
    /// A root file that cannot be read or does not parse. The loader
    /// refuses every skill under it. `reason` says what is wrong and
    /// does not carry the file's path, so it can be reported without
    /// naming a host path.
    Unusable { reason: String },
}

/// The registry root for `data_dir`: the operator's root file, else the
/// compiled root. Install, load and the status report all resolve it
/// here.
pub fn registry_root_state(data_dir: &Path) -> RegistryRootState {
    registry_root_state_with(data_dir, bundled_registry_pubkey())
}

/// [`registry_root_state`] with the compiled root passed in, so the
/// build with an empty `wirken-registry-pubkey.pub` can be exercised
/// without producing one.
pub fn registry_root_state_with(
    data_dir: &Path,
    compiled: Option<VerifyingKey>,
) -> RegistryRootState {
    let raw = match std::fs::read_to_string(registry_root_path(data_dir)) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return match compiled {
                Some(key) => RegistryRootState::Compiled(key),
                None => RegistryRootState::Absent,
            };
        }
        Err(e) => {
            return RegistryRootState::Unusable {
                reason: format!("unreadable: {e}"),
            };
        }
    };
    match parse_pubkey_hex(&raw) {
        Some(key) => RegistryRootState::Pinned(key),
        None => RegistryRootState::Unusable {
            reason: "does not parse as a 32-byte Ed25519 public key".into(),
        },
    }
}

/// The registry root in effect for `data_dir`, per
/// [`registry_root_state`]: the operator's root, else the compiled
/// root. `Err` when there is no usable root, and every skill is
/// refused: the operator's root file is unreadable, zero bytes or
/// does not parse, or there is no root file and the compiled root is
/// empty. No root is a hard failure at load, never an empty trust
/// set.
pub fn load_registry_root(data_dir: &Path) -> Result<VerifyingKey, GatewayError> {
    load_registry_root_with(data_dir, bundled_registry_pubkey())
}

/// [`load_registry_root`] with the compiled root passed in.
pub fn load_registry_root_with(
    data_dir: &Path,
    compiled: Option<VerifyingKey>,
) -> Result<VerifyingKey, GatewayError> {
    match registry_root_state_with(data_dir, compiled) {
        RegistryRootState::Pinned(key) | RegistryRootState::Compiled(key) => Ok(key),
        RegistryRootState::Absent => Err(GatewayError::Config(format!(
            "no registry root: the compiled root is empty and no operator root is \
             installed at {}; refusing to load skills without an anchor. Install one \
             with `wirken skills trust-root <pubkey-hex>`",
            registry_root_path(data_dir).display()
        ))),
        RegistryRootState::Unusable { reason } => Err(GatewayError::Config(format!(
            "registry root {} is present but {reason}; refusing to load skills with an \
             unusable anchor",
            registry_root_path(data_dir).display()
        ))),
    }
}

/// A skill entry in the registry index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillEntry {
    pub name: String,
    pub description: String,
    pub version: String,
    pub author: String,
    /// URL to download the SKILL.md file.
    pub url: String,
    /// Hex-encoded Ed25519 signature of the SKILL.md content hash.
    pub signature: Option<String>,
    /// Hex-encoded Ed25519 public key of the signer.
    pub signer_key: Option<String>,
    /// Hex-encoded Ed25519 signature over the raw 32-byte
    /// `signer_key`, computed by the bundled registry root key. When
    /// the bundled root key is configured, this delegation must
    /// verify before the entry's `signature` is trusted; otherwise
    /// (legacy bundles, dev installs without the root anchor) the
    /// field is `None` and the verifier falls back to the previous
    /// trust path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key_delegation: Option<String>,
    /// Hex-encoded SHA-256 of the entry's `SKILL.md`, which for a
    /// SKILL.md-only bundle is also the hash its `signature` covers.
    /// Written by [`sign_index`]; absent on indexes signed before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// The registry index — a list of published skills.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillIndex {
    pub skills: Vec<SkillEntry>,
}

impl SkillIndex {
    /// Search skills by name or description substring.
    pub fn search(&self, query: &str) -> Vec<&SkillEntry> {
        let q = query.to_lowercase();
        self.skills
            .iter()
            .filter(|s| {
                s.name.to_lowercase().contains(&q) || s.description.to_lowercase().contains(&q)
            })
            .collect()
    }

    /// Find a skill by exact name.
    pub fn find(&self, name: &str) -> Option<&SkillEntry> {
        self.skills.iter().find(|s| s.name == name)
    }
}

/// The largest `SKILL.md` that is read, verified, or installed. A
/// larger file is refused, never truncated.
pub const MAX_SKILL_MD_BYTES: u64 = 1024 * 1024;

/// Read a `SKILL.md` once, refusing one over [`MAX_SKILL_MD_BYTES`].
///
/// The signature is verified over these bytes and the loader parses
/// the same bytes, so a file replaced on disk after the read is never
/// what loads.
pub fn read_skill_md(path: &Path) -> Result<Vec<u8>, GatewayError> {
    use std::io::Read;
    let file = std::fs::File::open(path)
        .map_err(|e| GatewayError::Config(format!("read {}: {e}", path.display())))?;
    let mut bytes = Vec::new();
    file.take(MAX_SKILL_MD_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| GatewayError::Config(format!("read {}: {e}", path.display())))?;
    check_skill_md_size(bytes.len(), path.display())?;
    Ok(bytes)
}

/// Refuse a `SKILL.md` of `len` bytes when it is over
/// [`MAX_SKILL_MD_BYTES`]. `what` names it in the error.
pub fn check_skill_md_size(len: usize, what: impl std::fmt::Display) -> Result<(), GatewayError> {
    if len as u64 > MAX_SKILL_MD_BYTES {
        return Err(GatewayError::Config(format!(
            "{what} is over the {MAX_SKILL_MD_BYTES}-byte SKILL.md limit; refusing it"
        )));
    }
    Ok(())
}

/// Compute the SHA-256 hash of a file's contents.
pub fn hash_skill_file(path: &Path) -> Result<Vec<u8>, GatewayError> {
    let content = std::fs::read(path)
        .map_err(|e| GatewayError::Config(format!("read {}: {e}", path.display())))?;
    let mut hasher = Sha256::new();
    hasher.update(&content);
    Ok(hasher.finalize().to_vec())
}

/// Compute the SHA-256 hash that covers the full signable surface of
/// a skill bundle: the SKILL.md content, given as `skill_md`, and the
/// skill.wasm content in `skill_dir` when present.
///
/// **Composite layout:** `sha256(SKILL.md_bytes || 0x00 || skill.wasm_bytes)`
/// when skill.wasm exists; plain `sha256(SKILL.md_bytes)` when it does
/// not. The null byte is a separator that prevents a content boundary
/// from being confused with file content (a trailing null inside
/// SKILL.md would otherwise hash identically to a preceding empty
/// wasm). Bundles authored before wasm was in scope continue to
/// hash to the same value as long as no skill.wasm file appears at
/// verify time; this preserves their existing signatures.
///
/// Adding a skill.wasm post-sign or removing one post-sign both
/// shift the composite and produce `VerifyResult::Invalid` on
/// verification, which is the intent of the wider scope.
pub fn hash_skill_bundle(skill_dir: &Path, skill_md: &[u8]) -> Result<Vec<u8>, GatewayError> {
    let mut hasher = Sha256::new();
    hasher.update(skill_md);

    let wasm_path = skill_dir.join("skill.wasm");
    if wasm_path.exists() {
        let wasm_bytes = std::fs::read(&wasm_path)
            .map_err(|e| GatewayError::Config(format!("read {}: {e}", wasm_path.display())))?;
        hasher.update([0x00]);
        hasher.update(&wasm_bytes);
    }
    Ok(hasher.finalize().to_vec())
}

/// Sign a skill directory. Signs the composite bundle hash with
/// Ed25519: SKILL.md alone when the directory has no skill.wasm,
/// otherwise the composite over both files (see
/// [`hash_skill_bundle`] for the layout). Writes the signature to
/// SKILL.sig as hex.
pub fn sign_skill(skill_dir: &Path, signing_key: &SigningKey) -> Result<String, GatewayError> {
    let skill_md = skill_dir.join("SKILL.md");
    if !skill_md.exists() {
        return Err(GatewayError::Config(format!(
            "no SKILL.md in {}",
            skill_dir.display()
        )));
    }

    let hash = hash_skill_bundle(skill_dir, &read_skill_md(&skill_md)?)?;
    let signature = signing_key.sign(&hash);
    let sig_hex = hex_encode(&signature.to_bytes());

    // Write signature file
    let sig_path = skill_dir.join("SKILL.sig");
    std::fs::write(&sig_path, &sig_hex)
        .map_err(|e| GatewayError::Config(format!("write sig: {e}")))?;

    // Write public key file
    let pub_key_hex = hex_encode(&signing_key.verifying_key().to_bytes());
    let key_path = skill_dir.join("SKILL.pub");
    std::fs::write(&key_path, &pub_key_hex)
        .map_err(|e| GatewayError::Config(format!("write pub key: {e}")))?;

    Ok(sig_hex)
}

/// Verify a skill's signature against `SKILL.pub` bundled in the skill
/// directory itself. `skill_md` is the `SKILL.md` content to check, as
/// read once by [`read_skill_md`]; the file on disk is not read again.
///
/// **Trust model:** this is *self-signed* verification — the public key
/// comes from the same directory whose contents it is verifying. Anyone
/// with write access to the skill directory can replace `SKILL.md`,
/// `SKILL.sig`, and `SKILL.pub` together with their own keypair and
/// pass this check. Use [`verify_skill_with_expected_key`] when the
/// expected signer key is anchored out-of-band (registry index entry,
/// operator-pinned key file, etc.).
///
/// Callers presenting the result to operators should label it
/// "self-signed" rather than "valid" — `VerifyResult::Valid` here means
/// "the bundle's signature checks against the bundle's own key", not
/// "the bundle came from a trusted publisher".
pub fn verify_skill_self_signed(
    skill_dir: &Path,
    skill_md: &[u8],
) -> Result<VerifyResult, GatewayError> {
    let sig_path = skill_dir.join("SKILL.sig");
    let key_path = skill_dir.join("SKILL.pub");

    if !sig_path.exists() || !key_path.exists() {
        return Ok(VerifyResult::Unsigned);
    }

    let hash = hash_skill_bundle(skill_dir, skill_md)?;

    let sig_hex = std::fs::read_to_string(&sig_path)
        .map_err(|e| GatewayError::Config(format!("read sig: {e}")))?;
    let sig_bytes =
        hex_decode(sig_hex.trim()).map_err(|e| GatewayError::Config(format!("decode sig: {e}")))?;
    if sig_bytes.len() != 64 {
        return Err(GatewayError::Config(format!(
            "signature must be 64 bytes, got {}",
            sig_bytes.len()
        )));
    }

    let key_hex = std::fs::read_to_string(&key_path)
        .map_err(|e| GatewayError::Config(format!("read pub key: {e}")))?;
    let key_bytes = hex_decode(key_hex.trim())
        .map_err(|e| GatewayError::Config(format!("decode pub key: {e}")))?;
    if key_bytes.len() != 32 {
        return Err(GatewayError::Config(format!(
            "public key must be 32 bytes, got {}",
            key_bytes.len()
        )));
    }

    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let signature = Signature::from_bytes(&sig_arr);

    let mut key_arr = [0u8; 32];
    key_arr.copy_from_slice(&key_bytes);
    let verifying_key = VerifyingKey::from_bytes(&key_arr)
        .map_err(|e| GatewayError::Config(format!("invalid pub key: {e}")))?;

    match verifying_key.verify_strict(&hash, &signature) {
        Ok(()) => Ok(VerifyResult::Valid {
            signer: key_hex.trim().to_string(),
        }),
        Err(_) => Ok(VerifyResult::Invalid),
    }
}

/// Sign a skill bundle and delegate its signer key under a registry
/// root, for installs that have opted into identity anchoring.
///
/// Writes the same `SKILL.sig` / `SKILL.pub` as [`sign_skill`] (the
/// signer key signs the composite bundle hash), then writes
/// `SKILL.deleg`: the root's Ed25519 signature over the signer's raw
/// 32-byte public key. The bundle then verifies under
/// [`verify_skill_delegated`] against `root_key.verifying_key()`.
///
/// `root_key` is the operator's offline root private key, supplied at
/// sign time in their signing environment. It never ships with wirken
/// and is not written anywhere by this function.
pub fn delegate_sign_skill(
    skill_dir: &Path,
    signer_key: &SigningKey,
    root_key: &SigningKey,
) -> Result<(), GatewayError> {
    sign_skill(skill_dir, signer_key)?;
    let signer_pub = signer_key.verifying_key();
    let delegation = root_key.sign(&signer_pub.to_bytes());
    let deleg_hex = hex_encode(&delegation.to_bytes());
    std::fs::write(skill_dir.join("SKILL.deleg"), &deleg_hex)
        .map_err(|e| GatewayError::Config(format!("write delegation: {e}")))?;
    Ok(())
}

/// Root for skills this process stages from content it derived itself.
/// Generated once per process and never written to disk, so no other
/// process can delegate under it.
fn staging_root() -> &'static SigningKey {
    static ROOT: std::sync::OnceLock<SigningKey> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        use rand::Rng;
        let mut secret = [0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        SigningKey::from_bytes(&secret)
    })
}

/// Public key of this process's staging root.
pub fn staging_root_public() -> VerifyingKey {
    staging_root().verifying_key()
}

/// Sign `skill_dir` with a fresh key delegated by this process's staging
/// root. Such a skill loads only in this process.
pub fn stage_sign_skill(skill_dir: &Path) -> Result<(), GatewayError> {
    use rand::Rng;
    let mut secret = [0u8; 32];
    rand::rng().fill_bytes(&mut secret);
    delegate_sign_skill(skill_dir, &SigningKey::from_bytes(&secret), staging_root())
}

/// Generate a new Ed25519 keypair for skill signing.
/// Returns (secret_key_hex, public_key_hex).
pub fn generate_signing_keypair() -> (String, String) {
    use rand::Rng;
    let mut secret = [0u8; 32];
    rand::rng().fill_bytes(&mut secret);
    let signing_key = SigningKey::from_bytes(&secret);
    let secret_hex = hex_encode(signing_key.as_bytes());
    let public_hex = hex_encode(&signing_key.verifying_key().to_bytes());
    (secret_hex, public_hex)
}

/// Verify a skill's signature against an expected public key from the registry.
/// This prevents an attacker from bundling their own key with a tampered skill.
///
/// When the bundled registry root key is configured (non-empty
/// `wirken-registry-pubkey.pub`), `delegation_sig_hex` must contain a
/// valid Ed25519 signature by the bundled root over the raw 32-byte
/// `expected_key_hex`. Without that signature, the entry is treated
/// as `Invalid` even when the per-skill signature itself verifies —
/// the registry index's `signer_key` field is no longer the
/// trust-anchor on its own. When the bundled root is empty, the
/// delegation field is ignored and the legacy trust path applies.
///
/// `skill_md` is the `SKILL.md` content to check; the file on disk is
/// not read.
pub fn verify_skill_with_expected_key(
    skill_dir: &Path,
    skill_md: &[u8],
    expected_sig_hex: &str,
    expected_key_hex: &str,
) -> Result<VerifyResult, GatewayError> {
    verify_skill_with_expected_key_and_delegation(
        skill_dir,
        skill_md,
        expected_sig_hex,
        expected_key_hex,
        None,
        bundled_registry_pubkey().as_ref(),
    )
}

/// Same as [`verify_skill_with_expected_key`] but lets a caller pass
/// the delegation signature explicitly and override the bundled root
/// key. Tests use this seam to exercise the rotation matrix without
/// rebuilding the binary.
pub fn verify_skill_with_expected_key_and_delegation(
    skill_dir: &Path,
    skill_md: &[u8],
    expected_sig_hex: &str,
    expected_key_hex: &str,
    delegation_sig_hex: Option<&str>,
    bundled_root: Option<&VerifyingKey>,
) -> Result<VerifyResult, GatewayError> {
    let hash = hash_skill_bundle(skill_dir, skill_md)?;

    let sig_bytes = hex_decode(expected_sig_hex.trim())
        .map_err(|e| GatewayError::Config(format!("decode sig: {e}")))?;
    if sig_bytes.len() != 64 {
        return Err(GatewayError::Config(format!(
            "signature must be 64 bytes, got {}",
            sig_bytes.len()
        )));
    }

    let key_bytes = hex_decode(expected_key_hex.trim())
        .map_err(|e| GatewayError::Config(format!("decode pub key: {e}")))?;
    if key_bytes.len() != 32 {
        return Err(GatewayError::Config(format!(
            "public key must be 32 bytes, got {}",
            key_bytes.len()
        )));
    }

    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let signature = Signature::from_bytes(&sig_arr);

    let mut key_arr = [0u8; 32];
    key_arr.copy_from_slice(&key_bytes);
    let verifying_key = VerifyingKey::from_bytes(&key_arr)
        .map_err(|e| GatewayError::Config(format!("invalid pub key: {e}")))?;

    // Delegation gate. If the binary was built with a registry root
    // key, the entry's signer_key must be delegated by that root.
    if let Some(root) = bundled_root {
        let delegation_hex = delegation_sig_hex.unwrap_or("");
        let delegation_bytes = hex_decode(delegation_hex.trim())
            .map_err(|e| GatewayError::Config(format!("decode signer_key_delegation: {e}")))?;
        if delegation_bytes.len() != 64 {
            return Ok(VerifyResult::Invalid);
        }
        let mut delegation_arr = [0u8; 64];
        delegation_arr.copy_from_slice(&delegation_bytes);
        let delegation_sig = Signature::from_bytes(&delegation_arr);
        // The delegation signs the raw 32-byte signer_key.
        if root.verify_strict(&key_bytes, &delegation_sig).is_err() {
            return Ok(VerifyResult::Invalid);
        }
    }

    match verifying_key.verify_strict(&hash, &signature) {
        Ok(()) => Ok(VerifyResult::Valid {
            signer: expected_key_hex.trim().to_string(),
        }),
        Err(_) => Ok(VerifyResult::Invalid),
    }
}

/// Verify a skill bundle under an operator-configured registry root,
/// requiring a valid signer-key delegation by that root. Reads
/// `SKILL.sig`, `SKILL.pub`, and `SKILL.deleg` from the bundle
/// directory and defers the cryptographic checks to
/// [`verify_skill_with_expected_key_and_delegation`] with the on-disk
/// `SKILL.pub` as the expected signer key.
///
/// - `Unsigned`: `SKILL.sig` / `SKILL.pub` are absent. The strict load
///   path treats this as a refusal; there is no unsigned bypass once a
///   root is configured.
/// - `Invalid`: the signature, the signer key, or the delegation does
///   not verify under `root`. A self-signed-only bundle (no
///   `SKILL.deleg`) lands here, because a configured root requires the
///   signer key to be delegated.
/// - `Valid`: the signer is delegated by `root` and the bundle
///   signature verifies under the signer key.
///
/// `skill_md` is the `SKILL.md` content to check, as read once by
/// [`read_skill_md`]; the file on disk is not read again.
pub fn verify_skill_delegated(
    skill_dir: &Path,
    skill_md: &[u8],
    root: &VerifyingKey,
) -> Result<VerifyResult, GatewayError> {
    let sig_path = skill_dir.join("SKILL.sig");
    let key_path = skill_dir.join("SKILL.pub");
    if !sig_path.exists() || !key_path.exists() {
        return Ok(VerifyResult::Unsigned);
    }
    let sig_hex = std::fs::read_to_string(&sig_path)
        .map_err(|e| GatewayError::Config(format!("read sig: {e}")))?;
    let key_hex = std::fs::read_to_string(&key_path)
        .map_err(|e| GatewayError::Config(format!("read pub key: {e}")))?;
    let deleg_path = skill_dir.join("SKILL.deleg");
    let deleg_hex = match std::fs::read_to_string(&deleg_path) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(GatewayError::Config(format!("read delegation: {e}"))),
    };
    verify_skill_with_expected_key_and_delegation(
        skill_dir,
        skill_md,
        sig_hex.trim(),
        key_hex.trim(),
        deleg_hex.as_deref().map(str::trim),
        Some(root),
    )
}

/// Result of signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyResult {
    /// Skill has a valid signature.
    Valid { signer: String },
    /// Skill has a signature but it's invalid.
    Invalid,
    /// Skill has no signature.
    Unsigned,
}

/// Delegate every entry's `signer_key` under the registry `root` and fill
/// in `sha256` where an entry lacks it. `skill_md` returns the bytes of an
/// entry's `SKILL.md` from a local checkout of the registry, so the root
/// key never needs a network.
///
/// The root delegates a key only after the entry's own `signature` has
/// verified against that `SKILL.md`, the check `wirken skills install`
/// makes, so a delegation never vouches for an entry that would fail
/// install. An unsigned entry, a signature that does not verify, or a
/// stored `sha256` that does not match refuses the whole index.
pub fn sign_index(
    index: &mut SkillIndex,
    root: &SigningKey,
    skill_md: impl Fn(&SkillEntry) -> Result<Vec<u8>, GatewayError>,
) -> Result<(), GatewayError> {
    for entry in &mut index.skills {
        let (Some(sig_hex), Some(key_hex)) = (&entry.signature, &entry.signer_key) else {
            return Err(GatewayError::Config(format!(
                "entry '{}' has no signature or signer_key; sign it with `wirken skills sign` first",
                entry.name
            )));
        };
        let bytes = skill_md(entry)?;
        let digest = Sha256::digest(&bytes);

        let key_bytes = hex_decode(key_hex.trim())
            .map_err(|e| GatewayError::Config(format!("'{}' signer_key: {e}", entry.name)))?;
        let key_arr: [u8; 32] = key_bytes.as_slice().try_into().map_err(|_| {
            GatewayError::Config(format!("'{}' signer_key is not 32 bytes", entry.name))
        })?;
        let signer = VerifyingKey::from_bytes(&key_arr)
            .map_err(|e| GatewayError::Config(format!("'{}' signer_key: {e}", entry.name)))?;
        let sig_bytes = hex_decode(sig_hex.trim())
            .map_err(|e| GatewayError::Config(format!("'{}' signature: {e}", entry.name)))?;
        let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
            GatewayError::Config(format!("'{}' signature is not 64 bytes", entry.name))
        })?;
        if signer
            .verify_strict(&digest, &Signature::from_bytes(&sig_arr))
            .is_err()
        {
            return Err(GatewayError::Config(format!(
                "'{}' signature does not verify against its SKILL.md; not delegating",
                entry.name
            )));
        }

        let digest_hex = hex_encode(&digest);
        match &entry.sha256 {
            Some(stored) if !stored.trim().eq_ignore_ascii_case(&digest_hex) => {
                return Err(GatewayError::Config(format!(
                    "'{}' sha256 in the index does not match its SKILL.md",
                    entry.name
                )));
            }
            Some(_) => {}
            None => entry.sha256 = Some(digest_hex),
        }
        entry.signer_key_delegation = Some(hex_encode(&root.sign(&key_arr).to_bytes()));
    }
    Ok(())
}

/// Public hex encode (for CLI).
pub fn hex_encode_public(bytes: &[u8]) -> String {
    hex_encode(bytes)
}

/// Public hex decode (for CLI).
pub fn hex_decode_public(hex: &str) -> Result<Vec<u8>, GatewayError> {
    hex_decode(hex).map_err(|e| GatewayError::Config(format!("hex decode: {e}")))
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The digest an instruction file's signature is over: its path from
/// the workspace root and its content, under a domain of their own, so
/// a skill's signature never verifies as one, and a signed file moved to
/// another path does not verify there.
pub fn instruction_digest(name: &str, content: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"wirken-instruction-file/v1\0");
    hasher.update(name.as_bytes());
    hasher.update([0u8]);
    hasher.update(content);
    hasher.finalize().to_vec()
}

/// The three files beside an instruction file at `path`: its
/// signature, its signer's key, and the root's delegation of that key.
fn instruction_sidecars(path: &Path) -> [std::path::PathBuf; 3] {
    let with = |ext: &str| {
        let mut name = path.as_os_str().to_os_string();
        name.push(ext);
        std::path::PathBuf::from(name)
    };
    [with(".sig"), with(".pub"), with(".deleg")]
}

/// Sign the instruction file at `path`, named `name` from its workspace
/// root, with `signer`, delegated by `root`: writes `<file>.sig`,
/// `<file>.pub` and `<file>.deleg` beside it.
pub fn sign_instruction_file(
    path: &Path,
    name: &str,
    signer: &SigningKey,
    root: &SigningKey,
) -> Result<(), GatewayError> {
    let content = std::fs::read(path)
        .map_err(|e| GatewayError::Config(format!("read {}: {e}", path.display())))?;
    let signature = signer.sign(&instruction_digest(name, &content));
    let delegation = root.sign(&signer.verifying_key().to_bytes());
    let [sig, key, deleg] = instruction_sidecars(path);
    for (at, hex) in [
        (sig, hex_encode(&signature.to_bytes())),
        (key, hex_encode(&signer.verifying_key().to_bytes())),
        (deleg, hex_encode(&delegation.to_bytes())),
    ] {
        std::fs::write(&at, hex)
            .map_err(|e| GatewayError::Config(format!("write {}: {e}", at.display())))?;
    }
    Ok(())
}

/// Verify `content`, the instruction file at `path` named `name`,
/// against the files beside it: its signer must be delegated by `root`
/// and its signature must be over this name and this content.
pub fn verify_instruction_file(
    path: &Path,
    name: &str,
    content: &[u8],
    root: &VerifyingKey,
) -> Result<VerifyResult, GatewayError> {
    let [sig, key, deleg] = instruction_sidecars(path);
    let read = |at: &Path| match std::fs::read_to_string(at) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(GatewayError::Config(format!("read {}: {e}", at.display()))),
    };
    let (Some(sig), Some(key)) = (read(&sig)?, read(&key)?) else {
        return Ok(VerifyResult::Unsigned);
    };
    let Some(deleg) = read(&deleg)? else {
        return Ok(VerifyResult::Invalid);
    };
    let bytes = |hex: &str, len: usize| hex_decode(hex.trim()).ok().filter(|b| b.len() == len);
    let (Some(sig), Some(key_bytes), Some(deleg)) =
        (bytes(&sig, 64), bytes(&key, 32), bytes(&deleg, 64))
    else {
        return Ok(VerifyResult::Invalid);
    };
    let as_sig = |b: &[u8]| {
        let mut arr = [0u8; 64];
        arr.copy_from_slice(b);
        Signature::from_bytes(&arr)
    };
    let mut key_arr = [0u8; 32];
    key_arr.copy_from_slice(&key_bytes);
    let Ok(signer) = VerifyingKey::from_bytes(&key_arr) else {
        return Ok(VerifyResult::Invalid);
    };
    if root.verify_strict(&key_bytes, &as_sig(&deleg)).is_err()
        || signer
            .verify_strict(&instruction_digest(name, content), &as_sig(&sig))
            .is_err()
    {
        return Ok(VerifyResult::Invalid);
    }
    Ok(VerifyResult::Valid {
        signer: hex_encode(&key_bytes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;
    use tempfile::TempDir;

    /// The bundle's `SKILL.md` as the loader reads it.
    fn md(skill_dir: &Path) -> Vec<u8> {
        read_skill_md(&skill_dir.join("SKILL.md")).unwrap()
    }

    fn random_signing_key() -> SigningKey {
        let mut secret = [0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        SigningKey::from_bytes(&secret)
    }

    #[test]
    fn sign_and_verify_skill() {
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("weather");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: weather\n---\nUse curl wttr.in",
        )
        .unwrap();

        let signing_key = random_signing_key();
        sign_skill(&skill_dir, &signing_key).unwrap();

        assert!(skill_dir.join("SKILL.sig").exists());
        assert!(skill_dir.join("SKILL.pub").exists());

        match verify_skill_self_signed(&skill_dir, &md(&skill_dir)).unwrap() {
            VerifyResult::Valid { .. } => {}
            other => panic!("expected Valid, got {other:?}"),
        }
    }

    #[test]
    fn verification_covers_the_bytes_given_not_the_file_on_disk() {
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("swap");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), "---\nname: swap\n---\nsigned").unwrap();
        sign_skill(&skill_dir, &random_signing_key()).unwrap();

        // Read once, then the file is replaced: the bytes read still verify.
        let read = md(&skill_dir);
        std::fs::write(skill_dir.join("SKILL.md"), "---\nname: swap\n---\nswapped").unwrap();
        assert!(matches!(
            verify_skill_self_signed(&skill_dir, &read).unwrap(),
            VerifyResult::Valid { .. }
        ));

        // Bytes that differ from the signed content do not, whatever is on disk.
        std::fs::write(skill_dir.join("SKILL.md"), "---\nname: swap\n---\nsigned").unwrap();
        assert_eq!(
            verify_skill_self_signed(&skill_dir, b"---\nname: swap\n---\nswapped").unwrap(),
            VerifyResult::Invalid
        );
    }

    #[test]
    fn a_skill_md_over_the_limit_is_refused_and_one_at_it_is_read_whole() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("SKILL.md");
        let limit = usize::try_from(MAX_SKILL_MD_BYTES).unwrap();

        std::fs::write(&path, vec![b'a'; limit]).unwrap();
        assert_eq!(read_skill_md(&path).unwrap().len(), limit);

        std::fs::write(&path, vec![b'a'; limit + 1]).unwrap();
        let err = read_skill_md(&path).unwrap_err();
        assert!(err.to_string().contains("SKILL.md limit"), "{err}");
    }

    #[test]
    fn unsigned_skill() {
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("unsigned");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), "---\nname: test\n---\nbody").unwrap();

        match verify_skill_self_signed(&skill_dir, &md(&skill_dir)).unwrap() {
            VerifyResult::Unsigned => {}
            other => panic!("expected Unsigned, got {other:?}"),
        }
    }

    #[test]
    fn tampered_skill_detected() {
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("tampered");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), "original content").unwrap();

        let signing_key = random_signing_key();
        sign_skill(&skill_dir, &signing_key).unwrap();

        // Tamper with the content
        std::fs::write(skill_dir.join("SKILL.md"), "TAMPERED content").unwrap();

        match verify_skill_self_signed(&skill_dir, &md(&skill_dir)).unwrap() {
            VerifyResult::Invalid => {}
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn wrong_key_detected() {
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("wrongkey");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), "content").unwrap();

        let key1 = random_signing_key();
        sign_skill(&skill_dir, &key1).unwrap();

        // Replace pub key with a different key
        let key2 = random_signing_key();
        let pub_hex = hex_encode(&key2.verifying_key().to_bytes());
        std::fs::write(skill_dir.join("SKILL.pub"), &pub_hex).unwrap();

        match verify_skill_self_signed(&skill_dir, &md(&skill_dir)).unwrap() {
            VerifyResult::Invalid => {}
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn empty_bundled_pubkey_contents_parse_to_no_root() {
        assert!(parse_bundled_registry_pubkey("").is_none());
        assert!(parse_bundled_registry_pubkey("\n").is_none());
    }

    /// No root file and an empty compiled root is a refusal, not a
    /// trust set a self-signed bundle passes through.
    #[test]
    fn a_missing_root_refuses_to_load_skills() {
        let tmp = TempDir::new().unwrap();
        assert_eq!(
            registry_root_state_with(tmp.path(), None),
            RegistryRootState::Absent
        );
        let err = load_registry_root_with(tmp.path(), None).expect_err("no root refuses");
        let text = err.to_string();
        assert!(text.contains("no registry root"), "{text}");
        assert!(text.contains("refusing to load skills"), "{text}");
    }

    /// A zero-byte operator root file is a refusal too, whatever the
    /// compiled root holds: a present anchor that says nothing is
    /// corrupt, not absent.
    #[test]
    fn a_zero_byte_root_file_refuses_to_load_skills() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(registry_root_path(tmp.path()), b"").unwrap();
        let compiled = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        assert!(matches!(
            registry_root_state_with(tmp.path(), Some(compiled)),
            RegistryRootState::Unusable { .. }
        ));
        for compiled in [Some(compiled), None] {
            let err = load_registry_root_with(tmp.path(), compiled)
                .expect_err("a zero-byte root refuses");
            let text = err.to_string();
            assert!(text.contains("does not parse"), "{text}");
            assert!(text.contains("refusing to load skills"), "{text}");
        }
    }

    /// No root file: the compiled root applies.
    #[test]
    fn a_missing_root_file_uses_the_compiled_root() {
        let tmp = TempDir::new().unwrap();
        let compiled = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        assert_eq!(
            load_registry_root_with(tmp.path(), Some(compiled)).unwrap(),
            compiled
        );
    }

    #[test]
    fn delegation_required_when_root_present() {
        // Build a synthetic registry-rooted trust chain:
        //   root_key -> entry signer key -> SKILL.md signature
        // Verify the happy path, then break each delegation and assert
        // rejection.
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("delegated");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), "skill body").unwrap();

        let root = random_signing_key();
        let signer = random_signing_key();
        // Sign SKILL.md hash with the entry signer key.
        let skill_hash = hash_skill_file(&skill_dir.join("SKILL.md")).unwrap();
        let skill_sig = signer.sign(&skill_hash);
        let skill_sig_hex = hex_encode(&skill_sig.to_bytes());
        let signer_pub_hex = hex_encode(&signer.verifying_key().to_bytes());
        // Root delegates the entry signer's pubkey.
        let delegation_sig = root.sign(&signer.verifying_key().to_bytes());
        let delegation_hex = hex_encode(&delegation_sig.to_bytes());
        let root_pubkey = root.verifying_key();

        // Happy path: delegation valid, skill signature valid.
        let result = verify_skill_with_expected_key_and_delegation(
            &skill_dir,
            &md(&skill_dir),
            &skill_sig_hex,
            &signer_pub_hex,
            Some(&delegation_hex),
            Some(&root_pubkey),
        )
        .unwrap();
        assert!(matches!(result, VerifyResult::Valid { .. }));

        // Missing delegation when root is present → Invalid.
        let result = verify_skill_with_expected_key_and_delegation(
            &skill_dir,
            &md(&skill_dir),
            &skill_sig_hex,
            &signer_pub_hex,
            None,
            Some(&root_pubkey),
        )
        .unwrap();
        assert_eq!(result, VerifyResult::Invalid);

        // Wrong root key → Invalid.
        let other_root = random_signing_key().verifying_key();
        let result = verify_skill_with_expected_key_and_delegation(
            &skill_dir,
            &md(&skill_dir),
            &skill_sig_hex,
            &signer_pub_hex,
            Some(&delegation_hex),
            Some(&other_root),
        )
        .unwrap();
        assert_eq!(result, VerifyResult::Invalid);

        // No root configured → legacy path; delegation field ignored.
        let result = verify_skill_with_expected_key_and_delegation(
            &skill_dir,
            &md(&skill_dir),
            &skill_sig_hex,
            &signer_pub_hex,
            None,
            None,
        )
        .unwrap();
        assert!(matches!(result, VerifyResult::Valid { .. }));
    }

    #[test]
    fn non_canonical_s_signature_rejected() {
        // Regression: the verifier path uses `verify_strict`, which
        // rejects signatures whose `s` scalar is outside the canonical
        // range [0, L). The skill verifier must surface this as
        // `Invalid`, not bubble up a panic or accept it. Take a real
        // signature, force the high byte of `s` to 0xff so the scalar
        // is far above L, and assert rejection.
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("malleable");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), "body").unwrap();

        let signing_key = random_signing_key();
        sign_skill(&skill_dir, &signing_key).unwrap();

        let sig_path = skill_dir.join("SKILL.sig");
        let sig_hex = std::fs::read_to_string(&sig_path).unwrap();
        let mut sig_bytes = hex_decode(sig_hex.trim()).unwrap();
        // s lives in the upper 32 bytes of the 64-byte signature in
        // little-endian. The top byte at index 63 forced to 0xff
        // pushes s above L unambiguously.
        sig_bytes[63] = 0xff;
        std::fs::write(&sig_path, hex_encode(&sig_bytes)).unwrap();

        match verify_skill_self_signed(&skill_dir, &md(&skill_dir)).unwrap() {
            VerifyResult::Invalid => {}
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    /// `"a\u{e9}a"` is four bytes with a character spanning offsets
    /// 1..3: even length, so only an ASCII check keeps it from being
    /// sliced mid-character.
    const NON_ASCII_HEX: &str = "a\u{e9}a";

    #[test]
    fn non_ascii_skill_sig_is_rejected() {
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("non-ascii-sig");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), "body").unwrap();
        sign_skill(&skill_dir, &random_signing_key()).unwrap();
        std::fs::write(skill_dir.join("SKILL.sig"), NON_ASCII_HEX).unwrap();

        let err =
            verify_skill_self_signed(&skill_dir, &md(&skill_dir)).expect_err("non-ASCII SKILL.sig");
        assert!(format!("{err}").contains("non-ASCII hex string"), "{err}");
    }

    #[test]
    fn non_ascii_registry_entry_hex_is_rejected() {
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("non-ascii-entry");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), "body").unwrap();
        let signing_key = random_signing_key();
        let sig_hex = sign_skill(&skill_dir, &signing_key).unwrap();
        let key_hex = hex_encode(&signing_key.verifying_key().to_bytes());

        assert!(
            verify_skill_with_expected_key(&skill_dir, &md(&skill_dir), NON_ASCII_HEX, &key_hex)
                .is_err()
        );
        assert!(
            verify_skill_with_expected_key(&skill_dir, &md(&skill_dir), &sig_hex, NON_ASCII_HEX)
                .is_err()
        );
    }

    #[test]
    fn non_ascii_root_pubkey_of_hex_length_is_rejected() {
        // 64 bytes, the length check's expectation, with every
        // two-byte slice splitting a character.
        let hex = format!("a{}a", "\u{e9}".repeat(31));
        assert_eq!(hex.len(), 64);
        assert!(parse_pubkey_hex(&hex).is_none());
    }

    #[test]
    fn delegate_sign_round_trips_under_matching_root() {
        // delegate_sign_skill must produce SKILL.sig/SKILL.pub/SKILL.deleg
        // that verify_skill_delegated accepts under the matching root and
        // rejects under any other root. Locks the helper's message bytes
        // against the verifier (the load-gate branch tests build their own
        // delegation and would not catch a wrong-bytes regression here).
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("d");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("SKILL.md"), "---\nname: d\n---\nbody").unwrap();

        let signer = random_signing_key();
        let root = random_signing_key();
        delegate_sign_skill(&dir, &signer, &root).unwrap();
        assert!(dir.join("SKILL.deleg").exists());

        match verify_skill_delegated(&dir, &md(&dir), &root.verifying_key()).unwrap() {
            VerifyResult::Valid { .. } => {}
            other => panic!("expected Valid under matching root, got {other:?}"),
        }
        let other = random_signing_key();
        assert_eq!(
            verify_skill_delegated(&dir, &md(&dir), &other.verifying_key()).unwrap(),
            VerifyResult::Invalid,
            "a delegation by a different root must not verify"
        );
    }

    #[test]
    fn generate_keypair_returns_valid_hex() {
        let (secret, public) = generate_signing_keypair();
        assert_eq!(secret.len(), 64); // 32 bytes = 64 hex chars
        assert_eq!(public.len(), 64);

        // Can reconstruct from hex
        let secret_bytes = hex_decode(&secret).unwrap();
        assert_eq!(secret_bytes.len(), 32);
    }

    #[test]
    fn search_index() {
        let index = SkillIndex {
            skills: vec![
                SkillEntry {
                    name: "weather".into(),
                    description: "Get current weather".into(),
                    version: "1.0.0".into(),
                    author: "wirken".into(),
                    url: "https://example.com/weather".into(),
                    signature: None,
                    signer_key: None,
                    signer_key_delegation: None,
                    sha256: None,
                },
                SkillEntry {
                    name: "github".into(),
                    description: "GitHub operations via gh CLI".into(),
                    version: "1.0.0".into(),
                    author: "wirken".into(),
                    url: "https://example.com/github".into(),
                    signature: None,
                    signer_key: None,
                    signer_key_delegation: None,
                    sha256: None,
                },
                SkillEntry {
                    name: "tmux".into(),
                    description: "Control tmux sessions".into(),
                    version: "1.0.0".into(),
                    author: "wirken".into(),
                    url: "https://example.com/tmux".into(),
                    signature: None,
                    signer_key: None,
                    signer_key_delegation: None,
                    sha256: None,
                },
            ],
        };

        let results = index.search("weather");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, "weather");

        let results = index.search("git");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, "github");

        let results = index.search("CLI");
        assert_eq!(results.len(), 1); // github has "CLI" in description

        let results = index.search("nonexistent");
        assert!(results.is_empty());

        assert!(index.find("tmux").is_some());
        assert!(index.find("nope").is_none());
    }

    #[test]
    fn sign_verify_roundtrip_with_generated_keypair() {
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("roundtrip");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: test\ndescription: roundtrip test\n---\nBody content here.",
        )
        .unwrap();

        let (secret_hex, _public_hex) = generate_signing_keypair();
        let secret_bytes = hex_decode(&secret_hex).unwrap();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&secret_bytes);
        let signing_key = SigningKey::from_bytes(&arr);

        sign_skill(&skill_dir, &signing_key).unwrap();

        match verify_skill_self_signed(&skill_dir, &md(&skill_dir)).unwrap() {
            VerifyResult::Valid { signer } => {
                assert_eq!(signer.len(), 64);
            }
            other => panic!("expected Valid, got {other:?}"),
        }
    }

    #[test]
    fn verify_with_expected_key_accepts_matching_anchor() {
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("anchored");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), "---\nname: a\n---\nbody").unwrap();
        let signing = random_signing_key();
        sign_skill(&skill_dir, &signing).unwrap();
        let sig_hex = std::fs::read_to_string(skill_dir.join("SKILL.sig")).unwrap();
        let key_hex = hex_encode(&signing.verifying_key().to_bytes());
        match verify_skill_with_expected_key_and_delegation(
            &skill_dir,
            &md(&skill_dir),
            sig_hex.trim(),
            &key_hex,
            None,
            None,
        )
        .unwrap()
        {
            VerifyResult::Valid { .. } => {}
            other => panic!("expected Valid, got {other:?}"),
        }
    }

    #[test]
    fn the_compiled_root_is_the_project_root() {
        let committed = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../skills/REGISTRY-ROOT.pub"
        ))
        .unwrap();
        assert_eq!(BUNDLED_REGISTRY_PUBKEY_HEX.trim(), committed.trim());
        assert!(bundled_registry_pubkey().is_some());
    }

    #[test]
    fn with_no_operator_root_the_compiled_root_applies() {
        let tmp = TempDir::new().unwrap();
        let compiled = bundled_registry_pubkey().unwrap();
        assert_eq!(
            registry_root_state(tmp.path()),
            RegistryRootState::Compiled(compiled)
        );
        assert_eq!(load_registry_root(tmp.path()).unwrap(), compiled);

        let own = random_signing_key().verifying_key();
        save_registry_root(tmp.path(), &hex_encode(&own.to_bytes())).unwrap();
        assert_eq!(load_registry_root(tmp.path()).unwrap(), own);
    }

    #[test]
    fn a_staged_skill_verifies_under_the_staging_root_only() {
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("staged");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), "---\nname: staged\n---\nbody").unwrap();
        stage_sign_skill(&skill_dir).unwrap();
        let md = md(&skill_dir);
        assert!(matches!(
            verify_skill_delegated(&skill_dir, &md, &staging_root_public()).unwrap(),
            VerifyResult::Valid { .. }
        ));
        // Another process's staging root is any other key.
        assert_eq!(
            verify_skill_delegated(&skill_dir, &md, &random_signing_key().verifying_key()).unwrap(),
            VerifyResult::Invalid
        );
    }

    #[test]
    fn verify_with_expected_key_rejects_mismatched_anchor() {
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("anchored");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), "---\nname: a\n---\nbody").unwrap();
        let signing_a = random_signing_key();
        sign_skill(&skill_dir, &signing_a).unwrap();
        let sig_hex = std::fs::read_to_string(skill_dir.join("SKILL.sig")).unwrap();
        let signing_b = random_signing_key();
        let other_key_hex = hex_encode(&signing_b.verifying_key().to_bytes());
        match verify_skill_with_expected_key(
            &skill_dir,
            &md(&skill_dir),
            sig_hex.trim(),
            &other_key_hex,
        )
        .unwrap()
        {
            VerifyResult::Invalid => {}
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    // ---- B1: skill.wasm under composite signature scope ---------------

    /// A bundle with no `skill.wasm` hashes to the same value as it
    /// did pre-1.3.0: `sha256(SKILL.md_bytes)` alone. Pre-1.3.0
    /// signatures must continue to verify after the composite
    /// helper landed.
    #[test]
    fn c4_md_only_bundle_hashes_to_pre_wasm_value() {
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("md-only");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), b"---\nname: x\n---\nbody").unwrap();

        let composite = hash_skill_bundle(&skill_dir, &md(&skill_dir)).unwrap();
        let md_only = hash_skill_file(&skill_dir.join("SKILL.md")).unwrap();
        assert_eq!(
            composite, md_only,
            "no skill.wasm in dir must preserve pre-1.3.0 hash so old signatures still verify"
        );
    }

    /// Signing with a `skill.wasm` present and verifying with the
    /// same wasm yields `Valid`.
    #[test]
    fn c4_wasm_bundle_sign_then_verify_is_valid() {
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("wasm-skill");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), b"---\nname: x\n---\nbody").unwrap();
        std::fs::write(skill_dir.join("skill.wasm"), b"\x00asm\x01\x00\x00\x00").unwrap();

        let signing = random_signing_key();
        sign_skill(&skill_dir, &signing).unwrap();
        match verify_skill_self_signed(&skill_dir, &md(&skill_dir)).unwrap() {
            VerifyResult::Valid { .. } => {}
            other => panic!("expected Valid, got {other:?}"),
        }
    }

    /// Swap the `skill.wasm` for different bytes after sign and the
    /// composite shifts; verify reports `Invalid`. Locks in the
    /// scope expansion: the wasm is in the signature surface.
    #[test]
    fn c4_swapped_wasm_fails_verification() {
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("wasm-tamper");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), b"---\nname: x\n---\nbody").unwrap();
        std::fs::write(skill_dir.join("skill.wasm"), b"original-wasm").unwrap();

        let signing = random_signing_key();
        sign_skill(&skill_dir, &signing).unwrap();

        // Tamper: swap the wasm bytes without re-signing.
        std::fs::write(skill_dir.join("skill.wasm"), b"tampered-wasm").unwrap();

        match verify_skill_self_signed(&skill_dir, &md(&skill_dir)).unwrap() {
            VerifyResult::Invalid => {}
            other => panic!("expected Invalid after wasm swap, got {other:?}"),
        }
    }

    /// Adding a `skill.wasm` after sign changes the composite and
    /// fails verification. The opposite direction (removing wasm
    /// after sign) is also caught.
    #[test]
    fn c4_adding_wasm_post_sign_fails_verification() {
        let tmp = TempDir::new().unwrap();
        let skill_dir = tmp.path().join("wasm-injected");
        std::fs::create_dir(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), b"---\nname: x\n---\nbody").unwrap();

        let signing = random_signing_key();
        sign_skill(&skill_dir, &signing).unwrap();

        // Drop a wasm into the directory without re-signing.
        std::fs::write(skill_dir.join("skill.wasm"), b"injected").unwrap();

        match verify_skill_self_signed(&skill_dir, &md(&skill_dir)).unwrap() {
            VerifyResult::Invalid => {}
            other => panic!("expected Invalid after wasm injection, got {other:?}"),
        }
    }

    /// An index entry for a SKILL.md-only bundle signed by `signer`, as
    /// a registry publishes it before the root signs the index.
    fn published_entry(dir: &Path, signer: &SigningKey) -> SkillEntry {
        std::fs::write(dir.join("SKILL.md"), "---\nname: demo\n---\nbody\n").unwrap();
        let signature = sign_skill(dir, signer).unwrap();
        SkillEntry {
            name: "demo".into(),
            description: "demo skill".into(),
            version: "1.0.0".into(),
            author: "someone".into(),
            url: "https://example.invalid/demo/SKILL.md".into(),
            signature: Some(signature),
            signer_key: Some(hex_encode(&signer.verifying_key().to_bytes())),
            signer_key_delegation: None,
            sha256: None,
        }
    }

    fn index_skill_md(dir: &Path) -> impl Fn(&SkillEntry) -> Result<Vec<u8>, GatewayError> + '_ {
        move |_| {
            std::fs::read(dir.join("SKILL.md")).map_err(|e| GatewayError::Config(e.to_string()))
        }
    }

    #[test]
    fn a_signed_index_verifies_at_install_under_its_root_only() {
        let tmp = TempDir::new().unwrap();
        let root = random_signing_key();
        let mut index = SkillIndex {
            skills: vec![published_entry(tmp.path(), &random_signing_key())],
        };
        sign_index(&mut index, &root, index_skill_md(tmp.path())).unwrap();

        let entry = &index.skills[0];
        let digest = hex_encode(&Sha256::digest(
            std::fs::read(tmp.path().join("SKILL.md")).unwrap(),
        ));
        assert_eq!(entry.sha256.as_deref(), Some(digest.as_str()));

        // What `wirken skills install` runs, with this root bundled.
        let verify = |bundled: &VerifyingKey| {
            verify_skill_with_expected_key_and_delegation(
                tmp.path(),
                &md(tmp.path()),
                entry.signature.as_deref().unwrap(),
                entry.signer_key.as_deref().unwrap(),
                entry.signer_key_delegation.as_deref(),
                Some(bundled),
            )
            .unwrap()
        };
        assert!(matches!(
            verify(&root.verifying_key()),
            VerifyResult::Valid { .. }
        ));
        assert!(matches!(
            verify(&random_signing_key().verifying_key()),
            VerifyResult::Invalid
        ));
    }

    #[test]
    fn sign_index_refuses_what_install_would_refuse() {
        let root = random_signing_key();

        let tmp = TempDir::new().unwrap();
        let mut unsigned = published_entry(tmp.path(), &random_signing_key());
        unsigned.signature = None;
        let mut index = SkillIndex {
            skills: vec![unsigned],
        };
        assert!(sign_index(&mut index, &root, index_skill_md(tmp.path())).is_err());

        let tmp = TempDir::new().unwrap();
        let mut index = SkillIndex {
            skills: vec![published_entry(tmp.path(), &random_signing_key())],
        };
        std::fs::write(tmp.path().join("SKILL.md"), "tampered").unwrap();
        assert!(sign_index(&mut index, &root, index_skill_md(tmp.path())).is_err());
        assert!(index.skills[0].signer_key_delegation.is_none());

        let tmp = TempDir::new().unwrap();
        let mut stale = published_entry(tmp.path(), &random_signing_key());
        stale.sha256 = Some("00".repeat(32));
        let mut index = SkillIndex {
            skills: vec![stale],
        };
        assert!(sign_index(&mut index, &root, index_skill_md(tmp.path())).is_err());
    }

    #[test]
    fn a_root_key_written_as_the_pub_file_parses_as_the_build_reads_it() {
        let root = random_signing_key();
        let contents = format!("{}\n", hex_encode(&root.verifying_key().to_bytes()));
        assert_eq!(
            parse_bundled_registry_pubkey(&contents),
            Some(root.verifying_key())
        );
        assert_eq!(parse_bundled_registry_pubkey(""), None);
    }

    /// A signed instruction file verifies under its root at its own
    /// path; changed content, another path, another root, a signer the
    /// root did not delegate, and a skill signature do not.
    #[test]
    fn an_instruction_file_verifies_only_as_signed() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("AGENTS.md");
        std::fs::write(&path, "Run the tests before you push.").unwrap();
        let signer = SigningKey::from_bytes(&[1; 32]);
        let root = SigningKey::from_bytes(&[2; 32]);
        let other_root = SigningKey::from_bytes(&[3; 32]);
        sign_instruction_file(&path, "AGENTS.md", &signer, &root).unwrap();
        let content = std::fs::read(&path).unwrap();
        let verify = |name: &str, content: &[u8], root: &SigningKey| {
            verify_instruction_file(&path, name, content, &root.verifying_key()).unwrap()
        };
        assert!(matches!(
            verify("AGENTS.md", &content, &root),
            VerifyResult::Valid { .. }
        ));
        assert_eq!(verify("AGENTS.md", b"Push.", &root), VerifyResult::Invalid);
        assert_eq!(
            verify("docs/AGENTS.md", &content, &root),
            VerifyResult::Invalid
        );
        assert_eq!(
            verify("AGENTS.md", &content, &other_root),
            VerifyResult::Invalid
        );

        // A signer the root never delegated.
        let stranger = SigningKey::from_bytes(&[4; 32]);
        sign_instruction_file(&path, "AGENTS.md", &stranger, &other_root).unwrap();
        assert_eq!(verify("AGENTS.md", &content, &root), VerifyResult::Invalid);

        // A signature over the bytes alone, as a skill's is.
        let skill_sig = signer.sign(&Sha256::digest(&content));
        std::fs::write(
            tmp.path().join("AGENTS.md.sig"),
            hex_encode(&skill_sig.to_bytes()),
        )
        .unwrap();
        assert_eq!(verify("AGENTS.md", &content, &root), VerifyResult::Invalid);

        std::fs::remove_file(tmp.path().join("AGENTS.md.sig")).unwrap();
        assert_eq!(verify("AGENTS.md", &content, &root), VerifyResult::Unsigned);
    }
}
