//! Per-agent signing identity used for session attestation: an
//! Ed25519 key and an ML-DSA-65 key.
//!
//! Modeled on `wirken_ipc::AdapterIdentity` — same primitives, same
//! disk format, different purpose. Adapter identities authenticate
//! adapters to the gateway over IPC. Agent identities sign session
//! chain heads so an external auditor with the public key can prove
//! a transcript is intact and untampered.
//!
//! ## Storage
//!
//! Identities live as a pair of files in the agent's data directory:
//!
//! - `identity.key` — 32-byte Ed25519 secret key, hex-encoded, mode 0600
//! - `identity.pub` — 32-byte Ed25519 public key, hex-encoded, mode 0644
//! - `identity-mldsa65.key`: 32-byte ML-DSA-65 seed, hex-encoded, mode 0600
//! - `identity-mldsa65.pub`: 1952-byte ML-DSA-65 public key, hex-encoded
//!
//! The two keys are independent: neither is derived from the other.
//! An attestation carries a signature from each, and the identity
//! loads only with both.
//!
//! The secrets never enter the credential vault. Vault storage would
//! add a passphrase prompt to every CLI command that touches an
//! attestation; signing keys are not access tokens and the standard
//! Unix pattern (mode-0600 file in the user's data directory) is the
//! right primitive for this use case.
//!
//! ## Lazy creation
//!
//! [`AgentIdentity::load_or_create`] generates a new keypair on the
//! first call and reuses it forever after. There is no separate
//! "create identity" CLI step. The keypair appears the first time
//! the harness or a CLI command needs to sign something for that
//! agent. An identity directory that holds only the Ed25519 pair
//! gains the ML-DSA-65 pair on the next load; the Ed25519 files are
//! not rewritten.

use std::path::{Path, PathBuf};
use std::sync::Arc;

pub use ed25519_dalek::VerifyingKey;
use ed25519_dalek::{Signature, Signer, SigningKey};

use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, VerificationAlgorithm as _,
};
use sha2::{Digest, Sha256};

use crate::error::AgentError;

/// File names of the ML-DSA-65 pair inside an identity directory.
pub const PQ_SECRET_FILE: &str = "identity-mldsa65.key";
pub const PQ_PUBLIC_FILE: &str = "identity-mldsa65.pub";

/// ML-DSA-65 sizes in bytes (FIPS 204).
pub const PQ_SEED_LEN: usize = 32;
pub const PQ_PUBLIC_KEY_LEN: usize = 1952;
pub const PQ_SIGNATURE_LEN: usize = 3309;

/// The public keys an agent's attestations are verified against, as
/// read from the agent's configured identity.
///
/// `mldsa65` is `None` for an identity directory that holds no
/// ML-DSA-65 public key. Attestations that carry an ML-DSA signature
/// cannot be verified against such an identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationKeys {
    pub ed25519: VerifyingKey,
    pub mldsa65: Option<Vec<u8>>,
}

/// SHA-256 of an ML-DSA-65 public key: the id an attestation row
/// carries for it.
pub fn pq_key_id(public_key: &[u8]) -> [u8; 32] {
    Sha256::digest(public_key).into()
}

/// Verify an ML-DSA-65 signature.
pub fn verify_pq(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), AgentError> {
    ML_DSA_65
        .verify_sig(public_key, message, signature)
        .map_err(|_| AgentError::Identity("ml-dsa-65 signature verification failed".into()))
}

/// One agent's signing identity. Holds the secret key in memory; the
/// caller is responsible for not exposing it.
///
/// `Clone` is what the wake path relies on:
/// [`crate::factory::AgentFactory`] holds a canonical identity per
/// agent_id and clones it into every waked
/// Agent so the harness can sign attestation events without
/// touching disk on every wake.
#[derive(Clone)]
pub struct AgentIdentity {
    signing_key: SigningKey,
    pq_key: Arc<PqdsaKeyPair>,
    agent_id: String,
}

impl AgentIdentity {
    /// Generate a fresh identity. Does not persist anything.
    pub fn generate(agent_id: impl Into<String>) -> Self {
        use rand::Rng;
        let mut secret = [0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        let mut seed = [0u8; PQ_SEED_LEN];
        rand::rng().fill_bytes(&mut seed);
        let pq_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed)
            .expect("a 32-byte seed is a valid ML-DSA-65 seed");
        seed.fill(0);
        let signing_key = SigningKey::from_bytes(&secret);
        secret.fill(0);
        Self {
            signing_key,
            pq_key: Arc::new(pq_key),
            agent_id: agent_id.into(),
        }
    }

    /// Load an identity from disk, or generate and persist a new one
    /// if the secret key file does not exist. The directory is
    /// created on demand. The secret files are written with mode 0600
    /// on Unix; the public files are written with default permissions.
    ///
    /// Where the Ed25519 key exists and the ML-DSA-65 key does not,
    /// the ML-DSA-65 pair is generated and written beside it. An
    /// ML-DSA-65 key file that exists and does not load is an error;
    /// it is not replaced.
    pub fn load_or_create(agent_id: &str, dir: &Path) -> Result<Self, AgentError> {
        std::fs::create_dir_all(dir).map_err(|e| {
            AgentError::Identity(format!("create identity dir {}: {e}", dir.display()))
        })?;

        let secret_path = dir.join("identity.key");
        let public_path = dir.join("identity.pub");

        if secret_path.exists() {
            let signing_key = load_ed25519_secret(&secret_path)?;
            let pq_key = load_or_create_pq(dir)?;
            return Ok(Self {
                signing_key,
                pq_key,
                agent_id: agent_id.to_string(),
            });
        }

        // The ML-DSA-65 pair first, so an Ed25519 key on disk always
        // has one beside it or a load that will write one.
        let pq_key = load_or_create_pq(dir)?;
        let mut identity = Self::generate(agent_id);
        identity.pq_key = pq_key;

        let secret_hex = hex_encode(identity.signing_key.as_bytes());
        write_secret(&secret_path, secret_hex.as_bytes())?;

        let public_hex = hex_encode(&identity.public_key_bytes());
        std::fs::write(&public_path, public_hex.as_bytes()).map_err(|e| {
            AgentError::Identity(format!(
                "write identity public key {}: {e}",
                public_path.display()
            ))
        })?;

        Ok(identity)
    }

    /// Load an identity from a known Ed25519 secret key path. The
    /// file must contain exactly 64 hex characters (32 bytes), and
    /// the ML-DSA-65 key file must sit in the same directory. Creates
    /// nothing.
    pub fn load_from(agent_id: &str, secret_path: &Path) -> Result<Self, AgentError> {
        let signing_key = load_ed25519_secret(secret_path)?;
        let dir = secret_path.parent().unwrap_or_else(|| Path::new("."));
        let pq_key = load_pq_secret(&dir.join(PQ_SECRET_FILE))?;
        Ok(Self {
            signing_key,
            pq_key,
            agent_id: agent_id.to_string(),
        })
    }

    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Public key for verification.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// 1952-byte ML-DSA-65 public key.
    pub fn pq_public_key_bytes(&self) -> Vec<u8> {
        self.pq_key.public_key().as_ref().to_vec()
    }

    /// Both public keys, in the form a verifier takes them.
    pub fn attestation_keys(&self) -> AttestationKeys {
        AttestationKeys {
            ed25519: self.verifying_key(),
            mldsa65: Some(self.pq_public_key_bytes()),
        }
    }

    /// Sign an arbitrary message with the Ed25519 key. Callers must
    /// domain-separate the message themselves so the same key cannot
    /// produce signatures that collide across protocols.
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }

    /// Sign an arbitrary message with the ML-DSA-65 key. The same
    /// domain-separation rule applies. Signing is randomized: two
    /// signatures over one message differ.
    pub fn sign_pq(&self, message: &[u8]) -> Result<Vec<u8>, AgentError> {
        let mut signature = vec![0u8; PQ_SIGNATURE_LEN];
        let len = self
            .pq_key
            .sign(message, &mut signature)
            .map_err(|_| AgentError::Identity("ml-dsa-65 signing failed".into()))?;
        signature.truncate(len);
        Ok(signature)
    }
}

fn load_ed25519_secret(secret_path: &Path) -> Result<SigningKey, AgentError> {
    let hex = std::fs::read_to_string(secret_path).map_err(|e| {
        AgentError::Identity(format!("read identity key {}: {e}", secret_path.display()))
    })?;
    let bytes = wirken_audit::hex::decode(hex.trim()).map_err(|e| {
        AgentError::Identity(format!(
            "decode identity key {}: {e}",
            secret_path.display()
        ))
    })?;
    if bytes.len() != 32 {
        return Err(AgentError::Identity(format!(
            "identity key {} has {} bytes, expected 32",
            secret_path.display(),
            bytes.len()
        )));
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&bytes);
    let signing_key = SigningKey::from_bytes(&secret);
    secret.fill(0);
    Ok(signing_key)
}

fn load_pq_secret(path: &Path) -> Result<Arc<PqdsaKeyPair>, AgentError> {
    let hex = std::fs::read_to_string(path)
        .map_err(|e| AgentError::Identity(format!("read identity key {}: {e}", path.display())))?;
    let mut seed = wirken_audit::hex::decode(hex.trim()).map_err(|e| {
        AgentError::Identity(format!("decode identity key {}: {e}", path.display()))
    })?;
    if seed.len() != PQ_SEED_LEN {
        return Err(AgentError::Identity(format!(
            "identity key {} has {} bytes, expected {PQ_SEED_LEN}",
            path.display(),
            seed.len()
        )));
    }
    let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed);
    seed.fill(0);
    key.map(Arc::new)
        .map_err(|e| AgentError::Identity(format!("identity key {}: {e}", path.display())))
}

/// Load the ML-DSA-65 key in `dir`, or generate and write it if the
/// key file does not exist. The public file is written when absent.
fn load_or_create_pq(dir: &Path) -> Result<Arc<PqdsaKeyPair>, AgentError> {
    use rand::Rng;

    let secret_path = dir.join(PQ_SECRET_FILE);
    let public_path = dir.join(PQ_PUBLIC_FILE);

    if !secret_path.exists() {
        let mut seed = [0u8; PQ_SEED_LEN];
        rand::rng().fill_bytes(&mut seed);
        let seed_hex = hex_encode(&seed);
        seed.fill(0);
        // Written whole under a private name, then linked into place.
        // The link fails if another process got there first, and that
        // process's key is the one loaded below.
        let staged = dir.join(format!("{PQ_SECRET_FILE}.{}.tmp", std::process::id()));
        write_secret(&staged, seed_hex.as_bytes())?;
        let linked = std::fs::hard_link(&staged, &secret_path);
        let _ = std::fs::remove_file(&staged);
        match linked {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(AgentError::Identity(format!(
                    "write identity key {}: {e}",
                    secret_path.display()
                )));
            }
        }
    }

    let key = load_pq_secret(&secret_path)?;
    if !public_path.exists() {
        let public_hex = hex_encode(key.public_key().as_ref());
        let staged = dir.join(format!("{PQ_PUBLIC_FILE}.{}.tmp", std::process::id()));
        std::fs::write(&staged, public_hex.as_bytes())
            .and_then(|()| std::fs::rename(&staged, &public_path))
            .map_err(|e| {
                AgentError::Identity(format!(
                    "write identity public key {}: {e}",
                    public_path.display()
                ))
            })?;
    }
    Ok(key)
}

/// Default directory for an agent's identity files inside a wirken
/// data directory. Mirrors `GatewayConfig::agent_workspace` etc. so
/// callers can compute the path without depending on `wirken-gateway`.
/// Load an agent's public key, without creating anything.
///
/// The verification counterpart to [`AgentIdentity::load_or_create`].
/// Verifying an attestation needs the public half only, and a verify
/// path that could mint a key would be worse than useless: it would
/// answer "is this log from the agent's key" by generating a key and
/// finding it did not match, or worse, by writing one into a data dir
/// an operator is inspecting.
///
/// `Ok(None)` means the agent has no identity on disk, which is a
/// real state: attestation is disabled for such an agent, so its
/// sessions carry no signatures to pin. Callers report that rather
/// than treating it as verified.
pub fn load_public_key(
    data_dir: &Path,
    agent_id: &str,
) -> Result<Option<VerifyingKey>, AgentError> {
    let path = identity_dir(data_dir, agent_id).join("identity.pub");
    if !path.exists() {
        return Ok(None);
    }
    let hex = std::fs::read_to_string(&path)
        .map_err(|e| AgentError::Identity(format!("read {}: {e}", path.display())))?;
    let bytes = wirken_audit::hex::decode(hex.trim())
        .map_err(|e| AgentError::Identity(format!("{}: {e}", path.display())))?;
    if bytes.len() != 32 {
        return Err(AgentError::Identity(format!(
            "{}: public key length {} != 32",
            path.display(),
            bytes.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    VerifyingKey::from_bytes(&arr)
        .map(Some)
        .map_err(|e| AgentError::Identity(format!("{}: invalid public key: {e}", path.display())))
}

/// Load an agent's ML-DSA-65 public key, without creating anything.
///
/// `Ok(None)` means the identity directory holds no ML-DSA-65 public
/// key.
pub fn load_pq_public_key(data_dir: &Path, agent_id: &str) -> Result<Option<Vec<u8>>, AgentError> {
    let path = identity_dir(data_dir, agent_id).join(PQ_PUBLIC_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let hex = std::fs::read_to_string(&path)
        .map_err(|e| AgentError::Identity(format!("read {}: {e}", path.display())))?;
    let bytes = wirken_audit::hex::decode(hex.trim())
        .map_err(|e| AgentError::Identity(format!("{}: {e}", path.display())))?;
    if bytes.len() != PQ_PUBLIC_KEY_LEN {
        return Err(AgentError::Identity(format!(
            "{}: public key length {} != {PQ_PUBLIC_KEY_LEN}",
            path.display(),
            bytes.len()
        )));
    }
    Ok(Some(bytes))
}

/// Load both of an agent's public keys, without creating anything.
///
/// `Ok(None)` means the agent has no identity on disk. An identity
/// with an Ed25519 public key and no ML-DSA-65 one loads with
/// `mldsa65: None`.
pub fn load_attestation_keys(
    data_dir: &Path,
    agent_id: &str,
) -> Result<Option<AttestationKeys>, AgentError> {
    let Some(ed25519) = load_public_key(data_dir, agent_id)? else {
        return Ok(None);
    };
    Ok(Some(AttestationKeys {
        ed25519,
        mldsa65: load_pq_public_key(data_dir, agent_id)?,
    }))
}

pub fn identity_dir(data_dir: &Path, agent_id: &str) -> PathBuf {
    data_dir.join("agents").join(agent_id)
}

/// Verify a signature against a public key. Convenience wrapper so
/// callers do not need to import ed25519-dalek directly.
pub fn verify(
    public_key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), AgentError> {
    // SECURITY: verify_strict rejects non-canonical signatures and
    // small-order/torsion R points. Crypto-walk findings F-Y-3-1,
    // F-4-T-1, F-C2-F flagged the prior `verify` call as malleable.
    public_key
        .verify_strict(message, signature)
        .map_err(|_| AgentError::Identity("ed25519 signature verification failed".into()))
}

#[cfg(unix)]
fn write_secret(path: &Path, contents: &[u8]) -> Result<(), AgentError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| AgentError::Identity(format!("open identity key {}: {e}", path.display())))?;
    f.write_all(contents)
        .map_err(|e| AgentError::Identity(format!("write identity key {}: {e}", path.display())))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_secret(path: &Path, contents: &[u8]) -> Result<(), AgentError> {
    // Unix sets the file mode to 0o600 atomically with open(); the
    // platform we're on doesn't expose that primitive. The agent
    // identity key is therefore protected only by the user-profile
    // isolation of the data directory. Surface this once at write
    // time so the operator notices the posture difference rather
    // than discovering it during a security review.
    tracing::warn!(
        "writing agent identity key {} without 0o600-equivalent file permissions; \
         relying on user profile isolation for confidentiality",
        path.display()
    );
    std::fs::write(path, contents)
        .map_err(|e| AgentError::Identity(format!("write identity key {}: {e}", path.display())))
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(&mut s, "{b:02x}").expect("write to String");
    }
    s
}
