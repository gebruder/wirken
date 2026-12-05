//! `wirken audit verify-attestations` and `wirken doctor` count the
//! attestations that carry both signatures apart from the ones that
//! carry Ed25519 alone, and `--require-pq` fails on the second kind.

mod common;

use std::path::Path;

use common::wirken;
use wirken_agent::AgentIdentity;
use wirken_agent::attestation::attest_session;
use wirken_agent::identity::identity_dir;
use wirken_audit::{
    HashHex, HexBytes, SessionEvent, SessionId, SessionLog, SqliteSessionLog, TrustLevel,
};

const SPLIT_MIXED: &str = "1 carry Ed25519 and ML-DSA-65 signatures, 1 carry Ed25519 alone.";
const SPLIT_HYBRID: &str = "1 carry Ed25519 and ML-DSA-65 signatures, 0 carry Ed25519 alone.";

fn session_with_a_message(
    log: &SqliteSessionLog,
    id: &str,
) -> wirken_audit::SessionHandle<wirken_audit::OwnSession> {
    let handle = log.handle_for(SessionId::new(id));
    log.append(
        &handle,
        TrustLevel::User,
        SessionEvent::UserMessage {
            content: "hello".into(),
            inbound_id: None,
            adapter_id: None,
            sender_id: None,
        },
    )
    .unwrap();
    handle
}

/// A version 1 attestation over the session's head, as a build before
/// version 2 wrote it.
fn attest_v1(
    log: &SqliteSessionLog,
    handle: &wirken_audit::SessionHandle<wirken_audit::OwnSession>,
    identity: &AgentIdentity,
) {
    let seq = log.last_index(handle).unwrap().unwrap();
    let head = log.get_range(handle, seq..seq + 1).unwrap().remove(0);
    let session_id = handle.id().as_str().as_bytes();
    let mut msg = b"wirken/session-attest/v1\0".to_vec();
    msg.extend_from_slice(&(session_id.len() as u32).to_le_bytes());
    msg.extend_from_slice(session_id);
    msg.extend_from_slice(&seq.to_le_bytes());
    msg.extend_from_slice(head.hash.0.as_bytes());
    log.append(
        handle,
        TrustLevel::System,
        SessionEvent::Attestation {
            chain_head_seq: seq,
            chain_head_hash: head.hash,
            signature: HexBytes::from_bytes(&identity.sign(&msg).to_bytes()),
            signer_pubkey: HashHex::from_bytes(&identity.public_key_bytes()),
            version: 1,
            pq_alg: None,
            pq_signature: None,
            pq_signer_key_id: None,
        },
    )
    .unwrap();
}

/// A data directory whose agent `alpha` has one session attested with
/// both signatures and, with `with_v1`, one attested with Ed25519
/// alone.
fn data_dir(with_v1: bool) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path();
    let identity = AgentIdentity::load_or_create("alpha", &identity_dir(data, "alpha")).unwrap();
    let log = SqliteSessionLog::open(&data.join("audit.db")).unwrap();
    if with_v1 {
        let old = session_with_a_message(&log, "alpha/old");
        attest_v1(&log, &old, &identity);
    }
    let new = session_with_a_message(&log, "alpha/new");
    attest_session(&log, &new, &identity).unwrap();
    tmp
}

fn run(data: &Path, args: &[&str]) -> (Option<i32>, String) {
    let out = wirken(data).args(args).output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn a_mixed_log_verifies_and_reports_both_counts() {
    let data = data_dir(true);
    let (code, out) = run(data.path(), &["audit", "verify-attestations"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("Attestation verification: OK"), "{out}");
    assert!(out.contains("2 signatures verified"), "{out}");
    assert!(out.contains(SPLIT_MIXED), "{out}");
}

#[test]
fn require_pq_fails_on_an_ed25519_only_attestation() {
    let data = data_dir(true);
    let (code, out) = run(
        data.path(),
        &["audit", "verify-attestations", "--require-pq"],
    );
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("FAILED, ED25519-ONLY ATTESTATIONS"), "{out}");
    assert!(out.contains(SPLIT_MIXED), "{out}");
    assert!(!out.contains("Attestation verification: OK"), "{out}");
}

#[test]
fn require_pq_passes_where_every_attestation_carries_both() {
    let data = data_dir(false);
    let (code, out) = run(
        data.path(),
        &["audit", "verify-attestations", "--require-pq"],
    );
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("Attestation verification: OK"), "{out}");
    assert!(out.contains(SPLIT_HYBRID), "{out}");
}

/// An attestation that carries both signatures, for an agent whose
/// ML-DSA-65 public key is not on disk, is unpinned.
#[test]
fn a_missing_mldsa_public_key_leaves_the_session_unpinned() {
    let data = data_dir(false);
    std::fs::remove_file(identity_dir(data.path(), "alpha").join("identity-mldsa65.pub")).unwrap();
    let (code, out) = run(data.path(), &["audit", "verify-attestations"]);
    assert_eq!(code, Some(6), "{out}");
    assert!(
        out.contains("1 sessions (1 attestations) UNPINNED"),
        "{out}"
    );
}

#[test]
fn doctor_reports_both_counts() {
    let data = data_dir(true);
    let (_, out) = run(data.path(), &["doctor"]);
    assert!(out.contains("2 attestation signatures verified"), "{out}");
    assert!(out.contains(SPLIT_MIXED), "{out}");
}
