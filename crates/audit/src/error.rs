use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("hash chain broken at row {id}: expected {expected}, found {found}")]
    HashChainBroken {
        id: i64,
        expected: String,
        found: String,
    },

    #[error("audit writer channel closed")]
    ChannelClosed,

    /// A panic poisoned a lock of the session log. Nothing is read or
    /// written through it until the process restarts.
    #[error("a session log lock was poisoned by an earlier panic; restart the gateway")]
    LockPoisoned,

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("schema drift at session {session_id} seq {seq}: {reason}")]
    SchemaDrift {
        session_id: String,
        seq: u64,
        reason: String,
    },

    #[error("SIEM configuration error: {0}")]
    SiemConfig(String),

    /// A redaction could not be carried out. Distinct from a database
    /// error: the log is intact and nothing was rewritten.
    #[error("redaction refused: {0}")]
    RedactionRefused(String),
}
