//! `wirken proxy run --record`: what the client showed and was told,
//! kept beside the run's lane.
//!
//! The client's output and the operator's keystrokes are written as
//! asciicast v2 lines. Before a byte is written, every stored secret the
//! vault holds and the run's token are replaced with
//! `[redacted:<name>]`. Each stream holds back the bytes that could
//! still be the start of a secret, so one split across two reads is
//! found whole. The lines are kept in pieces of up to 1 MiB, each
//! encrypted under a key of its own in the workspace history store, and
//! each piece is one `proxy_run_terminal_chunk` row on the run's lane
//! naming its hash.

#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Instant;

use anyhow::{Result, bail};
use wirken_agent::workspace_history::WorkspaceHistory;
use wirken_audit::{SessionEvent, SessionId, SessionLog};
#[cfg(unix)]
use wirken_gateway::leak::LeakMatcher;

#[cfg(unix)]
/// The size a piece is kept at.
const PIECE_BYTES: usize = 1024 * 1024;

#[cfg(unix)]
/// One direction of the terminal.
struct Stream {
    /// `o` for what the client printed, `i` for what was typed.
    kind: &'static str,
    /// Bytes not yet written: the tail that could still be the start of
    /// a secret.
    pending: Vec<u8>,
}

#[cfg(unix)]
/// Keeps a run's terminal.
pub struct Recorder {
    history: Arc<WorkspaceHistory>,
    leak: Arc<LeakMatcher>,
    log: Arc<dyn SessionLog>,
    lane: String,
    token_id: String,
    started: Instant,
    output: Stream,
    input: Stream,
    piece: Vec<u8>,
    index: u64,
    redactions: u64,
    /// The hash of each piece kept, in order.
    kept: Vec<String>,
    /// Why recording stopped, when it did.
    failed: Option<String>,
}

#[cfg(unix)]
/// Where `pending` can be cut so that no secret still arriving is
/// written and no complete one is split: `hold` bytes before the end,
/// moved back to the start of a secret that crosses that point and to
/// the start of a character.
fn cut_point(pending: &[u8], found: &[(usize, usize, String)], hold: usize, last: bool) -> usize {
    let mut cut = if last {
        pending.len()
    } else {
        pending.len().saturating_sub(hold)
    };
    for (start, end, _) in found {
        if *start < cut && cut < *end {
            cut = *start;
        }
    }
    while cut > 0 && cut < pending.len() && (pending[cut] & 0xC0) == 0x80 {
        cut -= 1;
    }
    cut
}

#[cfg(unix)]
/// `bytes` with each secret in `found` that lies wholly before `cut`
/// replaced, and how many were.
fn redact(bytes: &[u8], found: &[(usize, usize, String)], cut: usize) -> (Vec<u8>, u64) {
    let mut out = Vec::with_capacity(cut);
    let mut at = 0;
    let mut n = 0;
    for (start, end, name) in found {
        if *end > cut {
            break;
        }
        out.extend_from_slice(&bytes[at..*start]);
        out.extend_from_slice(format!("[redacted:{name}]").as_bytes());
        at = *end;
        n += 1;
    }
    out.extend_from_slice(&bytes[at..cut]);
    (out, n)
}

#[cfg(unix)]
impl Recorder {
    /// A recorder for the run on `lane`. `leak` knows the stored
    /// secrets; the caller teaches it the run token. The asciicast
    /// header goes first, with the terminal's size.
    pub fn new(
        history: Arc<WorkspaceHistory>,
        leak: Arc<LeakMatcher>,
        log: Arc<dyn SessionLog>,
        lane: &str,
        token_id: &str,
        (width, height): (u16, u16),
    ) -> Self {
        let header = serde_json::json!({
            "version": 2,
            "width": width,
            "height": height,
            "timestamp": wirken_time::Timestamp::now().as_second(),
        });
        let mut piece = header.to_string().into_bytes();
        piece.push(b'\n');
        Self {
            history,
            leak,
            log,
            lane: lane.to_string(),
            token_id: token_id.to_string(),
            started: Instant::now(),
            output: Stream {
                kind: "o",
                pending: Vec::new(),
            },
            input: Stream {
                kind: "i",
                pending: Vec::new(),
            },
            piece,
            index: 0,
            redactions: 0,
            kept: Vec::new(),
            failed: None,
        }
    }

    /// What the client printed.
    pub fn output(&mut self, bytes: &[u8]) {
        self.push(true, bytes, false);
    }

    /// What the operator typed.
    pub fn input(&mut self, bytes: &[u8]) {
        self.push(false, bytes, false);
    }

    fn push(&mut self, output: bool, bytes: &[u8], last: bool) {
        if self.failed.is_some() {
            return;
        }
        let elapsed = self.started.elapsed().as_secs_f64();
        let hold = self.leak.longest().saturating_sub(1);
        let stream = if output {
            &mut self.output
        } else {
            &mut self.input
        };
        stream.pending.extend_from_slice(bytes);
        let found = self.leak.matches(&stream.pending);
        let cut = cut_point(&stream.pending, &found, hold, last);
        if cut == 0 {
            return;
        }
        let (text, n) = redact(&stream.pending, &found, cut);
        stream.pending.drain(..cut);
        let line = serde_json::json!([elapsed, stream.kind, String::from_utf8_lossy(&text)]);
        self.redactions += n;
        self.piece.extend_from_slice(line.to_string().as_bytes());
        self.piece.push(b'\n');
        if self.piece.len() >= PIECE_BYTES {
            self.close_piece();
        }
    }

    /// Keep the piece so far and name it on the lane.
    fn close_piece(&mut self) {
        if self.piece.is_empty() || self.failed.is_some() {
            return;
        }
        let kept = self.history.keep(&self.piece).map_err(|e| e.to_string());
        let recorded = kept.and_then(|(sha256, _)| {
            self.kept.push(sha256.clone());
            self.log
                .append(
                    &self.log.handle_for(SessionId::new(self.lane.clone())),
                    wirken_audit::TrustLevel::System,
                    SessionEvent::ProxyRunTerminalChunk {
                        token_id: self.token_id.clone(),
                        index: self.index,
                        sha256: wirken_audit::HashHex(sha256),
                        bytes: self.piece.len() as u64,
                        redactions: self.redactions,
                    },
                )
                .map_err(|e| e.to_string())
        });
        match recorded {
            Ok(_) => {
                self.index += 1;
                self.redactions = 0;
                self.piece.clear();
            }
            Err(e) => self.failed = Some(e),
        }
    }

    /// Write what is held back and keep the last piece. Returns why
    /// recording stopped early, when it did, and each piece's hash.
    pub fn finish(mut self) -> (Option<String>, Vec<String>) {
        self.push(true, &[], true);
        self.push(false, &[], true);
        self.close_piece();
        (self.failed, self.kept)
    }
}

/// The recording of the run on `lane`, read back from its pieces in
/// order: asciicast v2, as kept.
pub fn read_back(
    history: &WorkspaceHistory,
    rows: &[wirken_audit::StoredSessionEvent],
) -> Result<Vec<u8>> {
    let mut pieces: Vec<(u64, &str)> = rows
        .iter()
        .filter_map(|r| match &r.event {
            SessionEvent::ProxyRunTerminalChunk { index, sha256, .. } => {
                Some((*index, sha256.0.as_str()))
            }
            _ => None,
        })
        .collect();
    pieces.sort_by_key(|(index, _)| *index);
    let mut out = Vec::new();
    for (index, sha256) in pieces {
        match history.read(sha256).map_err(|e| anyhow::anyhow!(e))? {
            Some(piece) => out.extend_from_slice(&piece),
            None => bail!("piece {index} ({sha256}) is not kept: it was redacted or never kept"),
        }
    }
    Ok(out)
}

#[cfg(unix)]
/// Write each kept piece to the archive bucket under a key of its own,
/// and the row naming those written.
pub async fn archive_pieces(
    archive: &dyn super::proxy_server::BodySink,
    history: &WorkspaceHistory,
    pieces: &[String],
    token_id: &str,
) -> SessionEvent {
    use super::proxy_server::BodyKind;
    let mut archived = Vec::new();
    let mut failed = 0;
    for sha256 in pieces {
        let put = match history.read(sha256) {
            Ok(Some(piece)) => archive.put(BodyKind::Recording, sha256, &piece).await,
            Ok(None) => Ok(false),
            Err(e) => Err(e),
        };
        match put {
            Ok(true) => archived.push(wirken_audit::HashHex(sha256.clone())),
            Ok(false) => {}
            Err(e) => {
                tracing::warn!("proxy run: piece {sha256} not archived: {e}");
                failed += 1;
            }
        }
    }
    SessionEvent::ProxyRunRecordingArchived {
        token_id: token_id.to_string(),
        archived,
        failed,
    }
}

/// `wirken proxy recording <lane>`.
pub fn print(lane: &str) -> Result<()> {
    use anyhow::Context as _;
    use std::io::Write as _;
    if !super::proxy_archive::is_proxy_session(lane) {
        bail!("{lane:?} is not a proxy session; `wirken proxy sessions` lists them");
    }
    let cfg = super::config();
    let log = wirken_audit::SqliteSessionLog::open(&cfg.audit_db_path())
        .context("Failed to open session log")?;
    let rows = log
        .get_since(&log.handle_for(SessionId::new(lane.to_string())), 0)
        .context("session log query failed")?;
    let passphrase = super::cached_vault_passphrase()?;
    let keychain = wirken_vault::probe_keychain(&cfg.data_dir, move || passphrase);
    let vault = wirken_vault::CredentialStore::open(&cfg.vault_db_path(), keychain.as_ref())
        .context("open the vault for the history key")?;
    let key = super::rollback::history_key(&vault, false).map_err(|e| anyhow::anyhow!(e))?;
    let history = WorkspaceHistory::open(&cfg.data_dir, key).map_err(|e| anyhow::anyhow!(e))?;
    let cast = read_back(&history, &rows)?;
    if cast.is_empty() {
        bail!("{lane} has no recording");
    }
    std::io::stdout().write_all(&cast)?;
    Ok(())
}

/// What a check of a recording against its rows found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordingCheck {
    pub pieces: usize,
    /// Pieces whose content was destroyed by a redaction.
    pub redacted: usize,
    /// Pieces missing, or not what their row names.
    pub broken: Vec<String>,
}

/// Check each recorded piece of `rows` against the history: present,
/// decrypting, and hashing to its row.
pub fn check(
    history: &WorkspaceHistory,
    rows: &[wirken_audit::StoredSessionEvent],
) -> RecordingCheck {
    use wirken_agent::workspace_history::Kept;
    let mut out = RecordingCheck::default();
    let mut next = 0u64;
    for row in rows {
        let SessionEvent::ProxyRunTerminalChunk { index, sha256, .. } = &row.event else {
            continue;
        };
        out.pieces += 1;
        if *index != next {
            out.broken
                .push(format!("piece {next} is missing before piece {index}"));
        }
        next = index + 1;
        match history.state(&sha256.0) {
            Ok(Kept::Destroyed) => out.redacted += 1,
            Ok(Kept::Absent) => out.broken.push(format!("piece {index}: not kept")),
            Ok(Kept::Held) => {
                if let Err(e) = history.read(&sha256.0) {
                    out.broken.push(format!("piece {index}: {e}"));
                }
            }
            Err(e) => out.broken.push(format!("piece {index}: {e}")),
        }
    }
    out
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn recorder(dir: &std::path::Path) -> (Recorder, Arc<WorkspaceHistory>, Arc<dyn SessionLog>) {
        let history =
            Arc::new(WorkspaceHistory::open(dir, zeroize::Zeroizing::new(vec![4; 32])).unwrap());
        let leak = Arc::new(LeakMatcher::new());
        leak.learn(
            "api-key",
            "sk-very-secret-value",
            wirken_gateway::leak::CredentialKind::Secret,
        );
        let log: Arc<dyn SessionLog> =
            Arc::new(wirken_audit::SqliteSessionLog::open_in_memory().unwrap());
        let r = Recorder::new(history.clone(), leak, log.clone(), "proxy-t", "t", (80, 24));
        (r, history, log)
    }

    /// A secret is replaced wherever it falls, a secret split across two
    /// reads included, and what was typed is kept beside what was shown.
    /// The recording reads back from its rows and checks against them.
    #[test]
    fn a_recording_keeps_the_terminal_without_its_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut r, history, log) = recorder(tmp.path());
        r.output(b"$ echo sk-very-se");
        r.output(b"cret-value done\r\n");
        r.input(b"ls\r");
        r.output("caf\u{e9} sk-very-secret-value".as_bytes());
        let (failed, pieces) = r.finish();
        assert_eq!(failed, None);
        assert_eq!(pieces.len(), 1);

        let rows = log
            .get_since(&log.handle_for(SessionId::new("proxy-t".to_string())), 0)
            .unwrap();
        let cast = String::from_utf8(read_back(&history, &rows).unwrap()).unwrap();
        assert!(!cast.contains("sk-very-secret-value"), "{cast}");
        assert_eq!(cast.matches("[redacted:api-key]").count(), 2, "{cast}");
        assert!(cast.contains(r#""i","ls\r""#), "{cast}");
        assert!(cast.contains("café"), "{cast}");
        assert!(cast.starts_with(r#"{"height":24,"#), "{cast}");
        let SessionEvent::ProxyRunTerminalChunk { redactions, .. } = &rows[0].event else {
            panic!("{:?}", rows[0].event);
        };
        assert_eq!(*redactions, 2);
        let checked = check(&history, &rows);
        assert_eq!((checked.pieces, checked.redacted), (1, 0));
        assert!(checked.broken.is_empty());
    }

    /// Takes every piece but the one it is told is redacted, and fails
    /// one it is told to.
    struct Bucket {
        redacted: String,
        fails: String,
        kept: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
    }

    #[async_trait::async_trait]
    impl super::super::proxy_server::BodySink for Bucket {
        async fn put(
            &self,
            kind: super::super::proxy_server::BodyKind,
            sha256: &str,
            body: &[u8],
        ) -> Result<bool, String> {
            assert_eq!(kind.as_str(), "recording");
            if sha256 == self.fails {
                return Err("the bucket is unreachable".into());
            }
            if sha256 == self.redacted {
                return Ok(false);
            }
            self.kept
                .lock()
                .unwrap()
                .push((sha256.into(), body.to_vec()));
            Ok(true)
        }
    }

    /// Each piece goes to the bucket as kept; the row names those that
    /// went and counts those that failed.
    #[tokio::test]
    async fn a_recordings_pieces_go_to_the_archive() {
        let tmp = tempfile::tempdir().unwrap();
        let history =
            WorkspaceHistory::open(tmp.path(), zeroize::Zeroizing::new(vec![4; 32])).unwrap();
        let shas: Vec<String> = [&b"one"[..], b"two", b"three"]
            .iter()
            .map(|p| history.keep(p).unwrap().0)
            .collect();
        let bucket = Bucket {
            redacted: shas[1].clone(),
            fails: shas[2].clone(),
            kept: Default::default(),
        };
        let row = archive_pieces(&bucket, &history, &shas, "t").await;
        let SessionEvent::ProxyRunRecordingArchived {
            archived, failed, ..
        } = row
        else {
            panic!("{row:?}");
        };
        assert_eq!(archived, [wirken_audit::HashHex(shas[0].clone())]);
        assert_eq!(failed, 1);
        assert_eq!(bucket.kept.lock().unwrap()[0].1, b"one");
    }

    #[test]
    fn a_cut_never_splits_a_secret_or_a_character() {
        let found = vec![(4, 10, "k".to_string())];
        assert_eq!(cut_point(b"abcdSECRETxy", &found, 4, false), 4);
        assert_eq!(cut_point("abé".as_bytes(), &[], 1, false), 2);
        assert_eq!(cut_point(b"abcdSECRETxy", &found, 4, true), 12);
    }
}
