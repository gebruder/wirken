//! Session attestation: sign the chain head of a session log so an
//! external auditor with the agent's public key can prove the
//! transcript is intact and untampered.
//!
//! No hosted agent service can offer this, because they hold the
//! signing key inside their own infrastructure. A self-hosted
//! operator's key on the operator's hardware is qualitatively
//! different.
//!
//! ## What gets signed
//!
//! An attestation written by this build is version 2. It carries two
//! signatures over one message, an Ed25519 one and an ML-DSA-65 one,
//! and a verifier requires both. The message is a fixed domain
//! separator, the session id, the chain head sequence and hash, and
//! the two public keys:
//!
//! ```text
//! signed_msg_v2 =
//!     b"wirken/session-attest/v2\0"        // 25-byte domain separator
//!  || u32_le(session_id.len())
//!  || session_id.as_bytes()
//!  || u64_le(chain_head_seq)
//!  || chain_head_hash.as_bytes()             // 64 ASCII hex chars
//!  || ed25519_public_key                     // 32 bytes
//!  || sha256(mldsa65_public_key)             // 32 bytes
//! ```
//!
//! Version 1 is the layout earlier builds wrote: the `v1` separator,
//! no public keys in the message, and an Ed25519 signature alone.
//! Version 1 rows are verified under version 1 rules.
//!
//! The domain separator means a signature made here cannot be read as
//! one from another protocol, or as one of the other version. A row
//! names its version, and a version this build does not list is a
//! verification failure.
//!
//! Within a session, a version 1 attestation after a version 2 one is
//! a failure. Across sessions nothing in the log orders them, so a
//! verifier reports the two kinds separately and can be told to
//! refuse version 1 outright.
//!
//! ## Who calls this
//!
//! This module owns the primitives. The harness calls
//! `attest_session` from its own trigger logic
//! (`Agent::maybe_attest`), and the CLI's audit command verifies what
//! was written. Nothing here schedules anything.

use ed25519_dalek::Signature;

use wirken_audit::{
    AuditError, HashHex, HexBytes, OwnSession, SessionEvent, SessionHandle, SessionLog,
    SessionVerifyResult, TrustLevel,
};

use crate::error::AgentError;
use crate::identity::{AgentIdentity, AttestationKeys, PQ_SIGNATURE_LEN, pq_key_id, verify_pq};

const DOMAIN_V1: &[u8] = b"wirken/session-attest/v1\0";
const DOMAIN_V2: &[u8] = b"wirken/session-attest/v2\0";

/// The attestation version this build writes.
pub const ATTESTATION_VERSION: u32 = 2;

/// Every attestation version this build can verify.
pub const ATTESTATION_VERSIONS_VERIFIED: &[u32] = &[1, 2];

/// The `pq_alg` value of a version 2 attestation.
pub const PQ_ALG: &str = "ml-dsa-65";

/// Result of verifying every attestation in a session.
#[derive(Debug, PartialEq, Eq)]
pub enum AttestationVerifyResult {
    /// Every attestation in the session was verified successfully.
    /// `attestations_verified` is the count; `chain_rows_verified`
    /// is the count returned by the inner [`SessionLog::verify`]
    /// call. `0` attestations is a successful result for a session
    /// that has no attestations yet. `attestations_hybrid` is how many
    /// of the verified attestations were version 2, carrying both
    /// signatures; the rest were version 1, Ed25519 alone.
    Ok {
        attestations_verified: usize,
        attestations_hybrid: usize,
        chain_rows_verified: usize,
    },
    /// The session log itself failed verification before any
    /// attestation was checked. The chain is broken; attestations
    /// cannot be evaluated.
    ChainBroken { seq: u64, reason: String },
    /// One attestation event failed verification. Earlier
    /// attestations may have passed; the count is included.
    Broken {
        attestation_seq: u64,
        attestations_verified_before: usize,
        reason: String,
    },
}

/// Sign the current chain head of `session` and append an
/// `Attestation` event to the same session. The attestation event
/// itself becomes the new chain head, so a subsequent attestation
/// transitively covers it.
///
/// Returns the sequence number of the newly appended attestation
/// event, or `None` if the session is empty (nothing to attest).
pub fn attest_session<L: SessionLog + ?Sized>(
    log: &L,
    session: &SessionHandle<OwnSession>,
    identity: &AgentIdentity,
) -> Result<Option<u64>, AgentError> {
    let last = log.last_index(session).map_err(map_audit_err)?;
    let last_seq = match last {
        Some(s) => s,
        None => return Ok(None),
    };

    // Read the chain head row to capture its hash. We fetch a
    // 1-element range so we don't pull the whole session.
    let head_rows = log
        .get_range(session, last_seq..(last_seq + 1))
        .map_err(map_audit_err)?;
    let head = head_rows.into_iter().next().ok_or_else(|| {
        AgentError::Identity(format!(
            "session {} reports last_seq={last_seq} but row is missing",
            session.id()
        ))
    })?;
    let chain_head_hash = head.hash;

    let ed25519_public = identity.public_key_bytes();
    let pq_id = pq_key_id(&identity.pq_public_key_bytes());
    let signed_msg = build_signed_message_v2(
        session.id().as_str(),
        last_seq,
        &chain_head_hash,
        &ed25519_public,
        &pq_id,
    );
    let signature = identity.sign(&signed_msg);
    let pq_signature = identity.sign_pq(&signed_msg)?;

    let event = SessionEvent::Attestation {
        chain_head_seq: last_seq,
        chain_head_hash: chain_head_hash.clone(),
        signature: HexBytes::from_bytes(&signature.to_bytes()),
        signer_pubkey: HashHex::from_bytes(&ed25519_public),
        version: ATTESTATION_VERSION,
        pq_alg: Some(PQ_ALG.to_string()),
        pq_signature: Some(HexBytes::from_bytes(&pq_signature)),
        pq_signer_key_id: Some(HashHex::from_bytes(&pq_id)),
    };

    let new_seq = log
        .append(session, TrustLevel::System, event)
        .map_err(map_audit_err)?;
    Ok(Some(new_seq))
}

/// Append a version 1 attestation, as builds before version 2 wrote
/// it: the `v1` message, an Ed25519 signature, no ML-DSA fields. For
/// tests that need such a row carrying a real signature.
#[cfg(test)]
pub(crate) fn attest_session_v1_for_test<L: SessionLog + ?Sized>(
    log: &L,
    session: &SessionHandle<OwnSession>,
    identity: &AgentIdentity,
) -> u64 {
    let last_seq = log.last_index(session).unwrap().unwrap();
    let head = log
        .get_range(session, last_seq..(last_seq + 1))
        .unwrap()
        .remove(0);
    let msg = build_signed_message_v1(session.id().as_str(), last_seq, &head.hash);
    let event = SessionEvent::Attestation {
        chain_head_seq: last_seq,
        chain_head_hash: head.hash,
        signature: HexBytes::from_bytes(&identity.sign(&msg).to_bytes()),
        signer_pubkey: HashHex::from_bytes(&identity.public_key_bytes()),
        version: 1,
        pq_alg: None,
        pq_signature: None,
        pq_signer_key_id: None,
    };
    log.append(session, TrustLevel::System, event).unwrap()
}

/// Walk every event in `session`, find every `Attestation` event,
/// and verify each against `keys`, by the version the row carries.
///
/// The keys are the caller's, from the agent's configured identity.
/// The key and key id on a row are compared against them and never
/// used to verify.
///
/// Calls [`SessionLog::verify`] first to confirm the underlying
/// chain is intact — attestations against a tampered chain are
/// meaningless. If the chain is broken, returns
/// [`AttestationVerifyResult::ChainBroken`] without checking any
/// signatures.
pub fn verify_session_attestations<L: SessionLog + ?Sized>(
    log: &L,
    session: &SessionHandle<OwnSession>,
    keys: &AttestationKeys,
) -> Result<AttestationVerifyResult, AgentError> {
    let verifying_key = &keys.ed25519;
    // Step 1: chain integrity.
    let chain = log.verify(session).map_err(map_audit_err)?;
    let chain_rows_verified = match chain {
        SessionVerifyResult::Ok { rows_verified } => rows_verified,
        SessionVerifyResult::Empty => 0,
        SessionVerifyResult::Broken {
            seq,
            expected_hash,
            actual_hash,
            verified_count: _,
        } => {
            let reason = format!("expected hash {expected_hash}, got {actual_hash}");
            return Ok(AttestationVerifyResult::ChainBroken { seq, reason });
        }
    };

    // Step 2: walk events, verify attestations as we encounter them.
    let rows = log.get_since(session, 0).map_err(map_audit_err)?;

    // Build a seq → hash lookup so each attestation can confirm
    // its chain_head_hash matches the row at chain_head_seq.
    let mut hashes_by_seq = std::collections::HashMap::new();
    for r in &rows {
        hashes_by_seq.insert(r.seq, r.hash.clone());
    }

    let mut attestations_verified = 0usize;
    let mut attestations_hybrid = 0usize;

    for row in &rows {
        let SessionEvent::Attestation {
            chain_head_seq,
            chain_head_hash,
            signature,
            signer_pubkey,
            version,
            pq_alg,
            pq_signature,
            pq_signer_key_id,
        } = &row.event
        else {
            continue;
        };
        let broken = |reason: String| {
            Ok(AttestationVerifyResult::Broken {
                attestation_seq: row.seq,
                attestations_verified_before: attestations_verified,
                reason,
            })
        };

        // Pubkey on the event must match the verifier's key.
        let event_pubkey_hex = HashHex::from_bytes(&verifying_key.to_bytes());
        if signer_pubkey != &event_pubkey_hex {
            return Ok(AttestationVerifyResult::Broken {
                attestation_seq: row.seq,
                attestations_verified_before: attestations_verified,
                reason: format!(
                    "signer pubkey mismatch: event {} vs verifier {}",
                    signer_pubkey.0, event_pubkey_hex.0
                ),
            });
        }

        // What the row must carry for its version, checked before
        // either signature. `pq` is the ML-DSA public key, its id and
        // the signature bytes on a version 2 row.
        let pq = match *version {
            1 => {
                if pq_alg.is_some() || pq_signature.is_some() || pq_signer_key_id.is_some() {
                    return broken("version 1 attestation carries ML-DSA fields".into());
                }
                if attestations_hybrid > 0 {
                    return broken(
                        "version 1 attestation after a version 2 attestation in the same session"
                            .into(),
                    );
                }
                None
            }
            2 => {
                let (Some(alg), Some(pq_signature), Some(key_id)) =
                    (pq_alg, pq_signature, pq_signer_key_id)
                else {
                    return broken("version 2 attestation is missing its ML-DSA fields".into());
                };
                if alg != PQ_ALG {
                    return broken(format!("pq_alg {alg:?} is not {PQ_ALG:?}"));
                }
                let Some(pq_public) = keys.mldsa65.as_deref() else {
                    return broken(
                        "version 2 attestation and no ML-DSA-65 public key configured for the agent"
                            .into(),
                    );
                };
                let expected_id = pq_key_id(pq_public);
                if key_id != &HashHex::from_bytes(&expected_id) {
                    return broken(format!(
                        "ML-DSA signer key id mismatch: event {} vs verifier {}",
                        key_id.0,
                        HashHex::from_bytes(&expected_id).0
                    ));
                }
                let pq_sig_bytes = match wirken_audit::hex::decode(&pq_signature.0) {
                    Ok(b) if b.len() == PQ_SIGNATURE_LEN => b,
                    Ok(b) => {
                        return broken(format!(
                            "ML-DSA signature length {} != {PQ_SIGNATURE_LEN}",
                            b.len()
                        ));
                    }
                    Err(e) => return broken(format!("ML-DSA signature hex decode: {e}")),
                };
                Some((pq_public, expected_id, pq_sig_bytes))
            }
            other => return broken(format!("attestation version {other} is not supported")),
        };

        // chain_head_hash must match the actual hash of the row at
        // chain_head_seq in this session.
        let actual_head_hash = match hashes_by_seq.get(chain_head_seq) {
            Some(h) => h,
            None => {
                return Ok(AttestationVerifyResult::Broken {
                    attestation_seq: row.seq,
                    attestations_verified_before: attestations_verified,
                    reason: format!("chain_head_seq {chain_head_seq} not present in session"),
                });
            }
        };
        if actual_head_hash != chain_head_hash {
            return Ok(AttestationVerifyResult::Broken {
                attestation_seq: row.seq,
                attestations_verified_before: attestations_verified,
                reason: format!(
                    "chain_head_hash {} does not match actual hash {} at seq {chain_head_seq}",
                    chain_head_hash.0, actual_head_hash.0
                ),
            });
        }

        // Reconstruct the signed message and verify the signature.
        let signed_msg = match &pq {
            None => {
                build_signed_message_v1(session.id().as_str(), *chain_head_seq, chain_head_hash)
            }
            Some((_, pq_id, _)) => build_signed_message_v2(
                session.id().as_str(),
                *chain_head_seq,
                chain_head_hash,
                &verifying_key.to_bytes(),
                pq_id,
            ),
        };
        let sig_bytes = match wirken_audit::hex::decode(&signature.0) {
            Ok(b) if b.len() == 64 => b,
            Ok(b) => {
                return Ok(AttestationVerifyResult::Broken {
                    attestation_seq: row.seq,
                    attestations_verified_before: attestations_verified,
                    reason: format!("signature length {} != 64", b.len()),
                });
            }
            Err(e) => {
                return Ok(AttestationVerifyResult::Broken {
                    attestation_seq: row.seq,
                    attestations_verified_before: attestations_verified,
                    reason: format!("signature hex decode: {e}"),
                });
            }
        };
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        let sig = Signature::from_bytes(&sig_arr);

        if let Err(e) = verifying_key.verify_strict(&signed_msg, &sig) {
            return Ok(AttestationVerifyResult::Broken {
                attestation_seq: row.seq,
                attestations_verified_before: attestations_verified,
                reason: format!("ed25519 verify failed: {e}"),
            });
        }

        if let Some((pq_public, _, pq_sig_bytes)) = &pq {
            if verify_pq(pq_public, &signed_msg, pq_sig_bytes).is_err() {
                return broken("ml-dsa-65 verify failed".into());
            }
            attestations_hybrid += 1;
        }

        attestations_verified += 1;
    }

    Ok(AttestationVerifyResult::Ok {
        attestations_verified,
        attestations_hybrid,
        chain_rows_verified,
    })
}

/// Build the version 1 signed message. See module-level docs.
pub(crate) fn build_signed_message_v1(
    session_id: &str,
    chain_head_seq: u64,
    chain_head_hash: &HashHex,
) -> Vec<u8> {
    let mut out = Vec::new();
    push_head(
        &mut out,
        DOMAIN_V1,
        session_id,
        chain_head_seq,
        chain_head_hash,
    );
    out
}

/// Build the version 2 signed message. See module-level docs for the
/// exact byte layout.
pub(crate) fn build_signed_message_v2(
    session_id: &str,
    chain_head_seq: u64,
    chain_head_hash: &HashHex,
    ed25519_public: &[u8; 32],
    pq_key_id: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::new();
    push_head(
        &mut out,
        DOMAIN_V2,
        session_id,
        chain_head_seq,
        chain_head_hash,
    );
    out.extend_from_slice(ed25519_public);
    out.extend_from_slice(pq_key_id);
    out
}

fn push_head(
    out: &mut Vec<u8>,
    domain: &[u8],
    session_id: &str,
    chain_head_seq: u64,
    chain_head_hash: &HashHex,
) {
    let id_bytes = session_id.as_bytes();
    out.extend_from_slice(domain);
    out.extend_from_slice(&(id_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(id_bytes);
    out.extend_from_slice(&chain_head_seq.to_le_bytes());
    out.extend_from_slice(chain_head_hash.0.as_bytes());
}

fn map_audit_err(e: AuditError) -> AgentError {
    AgentError::Identity(format!("session log: {e}"))
}

/// Verify every attestation across `session_ids` against the key the
/// caller pins for each session.
///
/// `resolve_key` maps a session id to the configured identity of the
/// agent that session belongs to. It is the caller's job because the
/// key must come from configuration, not from the log: an attestation
/// naming its own signer and being checked against that same key
/// establishes only that the row is internally consistent, which is
/// true of any row an attacker writes. Pinning the key to the agent
/// an operator configured is what makes the signature say *who*.
///
/// `resolve_key` returning `None` means the agent has no identity on
/// disk. Those sessions are counted as unpinned rather than verified:
/// their attestations are real signatures, and nothing here can say
/// whose. Callers surface that separately from a clean result. A
/// session with a version 2 attestation whose agent has no ML-DSA-65
/// public key on disk is unpinned the same way.
///
/// The first session whose chain or attestations fail to verify
/// produces a `ChainBroken` or `Broken` result and the walk stops
/// there.
pub fn verify_recent_attestations(
    session_log: &dyn SessionLog,
    session_ids: &[String],
    resolve_key: &dyn Fn(&str) -> Option<AttestationKeys>,
) -> Result<RecentAttestationResult, AgentError> {
    let mut sessions_checked: usize = 0;
    let mut attestations_verified: usize = 0;
    let mut attestations_hybrid: usize = 0;
    let mut sessions_unpinned: usize = 0;
    let mut attestations_unpinned: usize = 0;
    for sid in session_ids {
        let handle = session_log.handle_for(wirken_audit::SessionId::new(sid.clone()));
        let (attested, attested_v2) = count_attestations(session_log, &handle)?;
        if attested == 0 {
            // Nothing to verify in this session.
            continue;
        }
        let keys = match resolve_key(sid) {
            Some(keys) if attested_v2 == 0 || keys.mldsa65.is_some() => keys,
            _ => {
                sessions_unpinned += 1;
                attestations_unpinned += attested;
                continue;
            }
        };
        sessions_checked += 1;
        match verify_session_attestations(session_log, &handle, &keys)? {
            AttestationVerifyResult::Ok {
                attestations_verified: n,
                attestations_hybrid: hybrid,
                ..
            } => {
                attestations_verified += n;
                attestations_hybrid += hybrid;
            }
            AttestationVerifyResult::ChainBroken { seq, reason } => {
                return Ok(RecentAttestationResult::ChainBroken {
                    session_id: sid.clone(),
                    seq,
                    reason,
                });
            }
            AttestationVerifyResult::Broken {
                attestation_seq,
                attestations_verified_before,
                reason,
            } => {
                return Ok(RecentAttestationResult::Broken {
                    session_id: sid.clone(),
                    attestation_seq,
                    attestations_verified_before,
                    reason,
                });
            }
        }
    }
    Ok(RecentAttestationResult::Ok {
        sessions_checked,
        attestations_verified,
        attestations_hybrid,
        attestations_classical: attestations_verified - attestations_hybrid,
        sessions_unpinned,
        attestations_unpinned,
    })
}

/// How many `Attestation` rows a session carries, and how many of
/// them name a version other than 1.
fn count_attestations(
    log: &dyn SessionLog,
    session: &SessionHandle<OwnSession>,
) -> Result<(usize, usize), AgentError> {
    let rows = log.get_since(session, 0).map_err(map_audit_err)?;
    let mut total = 0;
    let mut past_v1 = 0;
    for row in &rows {
        if let SessionEvent::Attestation { version, .. } = &row.event {
            total += 1;
            if *version != 1 {
                past_v1 += 1;
            }
        }
    }
    Ok((total, past_v1))
}

/// Aggregate result of [`verify_recent_attestations`].
#[derive(Debug, PartialEq, Eq)]
pub enum RecentAttestationResult {
    Ok {
        sessions_checked: usize,
        attestations_verified: usize,
        /// Verified attestations that carried both signatures,
        /// Ed25519 and ML-DSA-65.
        attestations_hybrid: usize,
        /// Verified attestations that carried Ed25519 alone.
        attestations_classical: usize,
        /// Sessions carrying attestations whose agent has no
        /// configured identity, or no ML-DSA-65 public key where an
        /// attestation needs one, so nothing could pin them.
        sessions_unpinned: usize,
        /// Attestations inside those sessions. Real signatures that
        /// this run cannot attribute to a configured agent.
        attestations_unpinned: usize,
    },
    ChainBroken {
        session_id: String,
        seq: u64,
        reason: String,
    },
    Broken {
        session_id: String,
        attestation_seq: u64,
        attestations_verified_before: usize,
        reason: String,
    },
}
