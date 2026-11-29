use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::path::Path;
use wirken_time::{Timestamp, TimestampExt};

use crate::error::GatewayError;

/// A session between a user and the gateway.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub channel: String,
    pub conversation_id: String,
    #[serde(with = "wirken_time::serde_z")]
    pub created_at: Timestamp,
    #[serde(with = "wirken_time::serde_z")]
    pub last_activity: Timestamp,
    pub message_count: i64,
    pub expired: bool,
    /// The agent the conversation belongs to, where the channel names
    /// it (WebChat). `None` on a channel whose binding decides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
}

/// Session store backed by SQLite.
pub struct SessionStore {
    conn: Connection,
    expiry_secs: u64,
}

impl SessionStore {
    /// Open or create the session store.
    pub fn open(db_path: &Path, expiry_secs: u64) -> Result<Self, GatewayError> {
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS sessions (
                 id TEXT PRIMARY KEY,
                 channel TEXT NOT NULL,
                 conversation_id TEXT NOT NULL,
                 created_at TEXT NOT NULL,
                 last_activity TEXT NOT NULL,
                 message_count INTEGER NOT NULL DEFAULT 0,
                 expired INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS idx_sessions_channel
                 ON sessions(channel);
             CREATE INDEX IF NOT EXISTS idx_sessions_conversation
                 ON sessions(channel, conversation_id);",
        )?;
        // The agent a conversation belongs to, where the channel names
        // it. A store from before the column gains it empty, which
        // reads as the channel's binding, as every row did then. A
        // WebChat row from then was the default agent's, the only one
        // WebChat reached, and is stamped so: left empty, the chat would
        // open a second row under its own agent.
        let has_agent: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('sessions') WHERE name = 'agent_id'")?
            .exists([])?;
        if !has_agent {
            conn.execute_batch(
                "BEGIN;
                 ALTER TABLE sessions ADD COLUMN agent_id TEXT;
                 UPDATE sessions SET agent_id = 'default' WHERE channel = 'webchat';
                 COMMIT;",
            )?;
        }

        Ok(Self { conn, expiry_secs })
    }

    /// Get or create a session for a channel + conversation.
    /// If a non-expired session exists, returns it (updating last_activity).
    /// If no session exists or the existing one expired, creates a new one.
    pub fn get_or_create(
        &self,
        channel: &str,
        conversation_id: &str,
    ) -> Result<Session, GatewayError> {
        self.get_or_create_for(channel, conversation_id, None)
    }

    /// [`Self::get_or_create`] for a conversation that belongs to one
    /// agent, so two agents' conversations with the same id are two
    /// sessions. `None` is a conversation the channel's binding routes.
    pub fn get_or_create_for(
        &self,
        channel: &str,
        conversation_id: &str,
        agent_id: Option<&str>,
    ) -> Result<Session, GatewayError> {
        // Try to find an existing active session
        let existing = self.conn.query_row(
            "SELECT id, created_at, last_activity, message_count, expired
             FROM sessions
             WHERE channel = ?1 AND conversation_id = ?2 AND agent_id IS ?3 AND expired = 0
             ORDER BY created_at DESC LIMIT 1",
            params![channel, conversation_id, agent_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, bool>(4)?,
                ))
            },
        );

        match existing {
            Ok((id, created_at_str, last_activity_str, message_count, _expired)) => {
                let last_activity = parse_dt(&last_activity_str);
                let now = Timestamp::now();

                // Check if session has expired by inactivity
                if now.duration_since(last_activity).as_secs() as u64 >= self.expiry_secs {
                    // Mark as expired and create new
                    self.conn
                        .execute("UPDATE sessions SET expired = 1 WHERE id = ?1", params![id])?;
                    return self.create_session(channel, conversation_id, agent_id);
                }

                // Update last_activity
                self.conn.execute(
                    "UPDATE sessions SET last_activity = ?1 WHERE id = ?2",
                    params![now.to_rfc3339(), id],
                )?;

                Ok(Session {
                    id,
                    channel: channel.to_string(),
                    conversation_id: conversation_id.to_string(),
                    created_at: parse_dt(&created_at_str),
                    last_activity: now,
                    message_count,
                    expired: false,
                    agent_id: agent_id.map(str::to_string),
                })
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                self.create_session(channel, conversation_id, agent_id)
            }
            Err(e) => Err(GatewayError::Database(e)),
        }
    }

    fn create_session(
        &self,
        channel: &str,
        conversation_id: &str,
        agent_id: Option<&str>,
    ) -> Result<Session, GatewayError> {
        let id = generate_session_id();
        let now = Timestamp::now();
        let now_str = now.to_rfc3339();

        self.conn.execute(
            "INSERT INTO sessions (id, channel, conversation_id, created_at, last_activity, message_count, expired, agent_id)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, ?6)",
            params![id, channel, conversation_id, now_str, now_str, agent_id],
        )?;

        Ok(Session {
            id,
            channel: channel.to_string(),
            conversation_id: conversation_id.to_string(),
            created_at: now,
            last_activity: now,
            message_count: 0,
            expired: false,
            agent_id: agent_id.map(str::to_string),
        })
    }

    /// Increment the message count for a session.
    pub fn record_message(&self, session_id: &str) -> Result<(), GatewayError> {
        let now = Timestamp::now().to_rfc3339();
        let changes = self.conn.execute(
            "UPDATE sessions SET message_count = message_count + 1, last_activity = ?1
             WHERE id = ?2 AND expired = 0",
            params![now, session_id],
        )?;

        if changes == 0 {
            return Err(GatewayError::SessionNotFound(session_id.to_string()));
        }
        Ok(())
    }

    /// Get a session by ID.
    pub fn get(&self, session_id: &str) -> Result<Session, GatewayError> {
        self.conn.query_row(
            "SELECT id, channel, conversation_id, created_at, last_activity, message_count, expired, agent_id
             FROM sessions WHERE id = ?1",
            params![session_id],
            |row| {
                Ok(Session {
                    id: row.get(0)?,
                    channel: row.get(1)?,
                    conversation_id: row.get(2)?,
                    created_at: parse_dt(&row.get::<_, String>(3)?),
                    last_activity: parse_dt(&row.get::<_, String>(4)?),
                    message_count: row.get(5)?,
                    expired: row.get(6)?,
                    agent_id: row.get(7)?,
                })
            },
        ).map_err(|_| GatewayError::SessionNotFound(session_id.to_string()))
    }

    /// Close (expire) a session.
    /// Whether a `(channel, conversation_id)` pair has a live
    /// session: a row not marked expired and not past the inactivity
    /// window.
    ///
    /// Read-only, unlike [`Self::get_or_create`], which marks a stale
    /// row expired and mints a replacement. A liveness question must
    /// not create the thing it is asking about, and this is asked on
    /// the permission gate's path, where minting a session as a side
    /// effect of checking a grant would be its own defect.
    ///
    /// Both halves of the test, because either alone is wrong: a row
    /// keeps `expired = 0` until something touches it, so age is what
    /// catches a conversation nobody came back to, and the flag is
    /// what catches one an operator closed.
    pub fn is_live(&self, channel: &str, conversation_id: &str) -> bool {
        self.is_live_for(channel, conversation_id, None)
    }

    /// [`Self::is_live`] for one agent's conversation: a row that names
    /// another agent is not this one. A row that names none is the
    /// channel's, as before the column.
    pub fn is_live_for(
        &self,
        channel: &str,
        conversation_id: &str,
        agent_id: Option<&str>,
    ) -> bool {
        let cutoff = (Timestamp::now()
            - wirken_time::SignedDuration::from_secs(self.expiry_secs as i64))
        .to_rfc3339();
        self.conn
            .query_row(
                "SELECT 1 FROM sessions
                 WHERE channel = ?1 AND conversation_id = ?2
                   AND expired = 0 AND last_activity > ?3
                   AND (agent_id IS NULL OR ?4 IS NULL OR agent_id = ?4)
                 LIMIT 1",
                params![channel, conversation_id, cutoff, agent_id],
                |_| Ok(()),
            )
            .is_ok()
    }

    pub fn close(&self, session_id: &str) -> Result<(), GatewayError> {
        let changes = self.conn.execute(
            "UPDATE sessions SET expired = 1 WHERE id = ?1",
            params![session_id],
        )?;

        if changes == 0 {
            return Err(GatewayError::SessionNotFound(session_id.to_string()));
        }
        Ok(())
    }

    /// List active sessions, optionally filtered by channel.
    pub fn list_active(&self, channel: Option<&str>) -> Result<Vec<Session>, GatewayError> {
        // A row keeps `expired = 0` until something touches it, so the
        // flag alone is half the liveness test and age is the other
        // half. `get_or_create` already applies both: a session past
        // the window is expired and replaced on the next message.
        // Filtering here keeps the listing from reporting sessions as
        // active that the resolver would refuse to resume. The bound is
        // `>` against `now - expiry_secs`, matching the `>=` age check
        // in `get_or_create` and the `<=` cutoff in `expire_inactive`.
        //
        // Read-only by design: the row is marked expired by
        // `get_or_create` or `expire_inactive`, never by listing it.
        let cutoff = (Timestamp::now()
            - wirken_time::SignedDuration::from_secs(self.expiry_secs as i64))
        .to_rfc3339();

        let (sql, param): (String, Vec<Box<dyn rusqlite::types::ToSql>>) = match channel {
            Some(ch) => (
                "SELECT id, channel, conversation_id, created_at, last_activity, message_count, expired, agent_id
                 FROM sessions WHERE expired = 0 AND last_activity > ?1 AND channel = ?2
                 ORDER BY last_activity DESC".to_string(),
                vec![Box::new(cutoff), Box::new(ch.to_string())],
            ),
            None => (
                "SELECT id, channel, conversation_id, created_at, last_activity, message_count, expired, agent_id
                 FROM sessions WHERE expired = 0 AND last_activity > ?1
                 ORDER BY last_activity DESC".to_string(),
                vec![Box::new(cutoff)],
            ),
        };

        let params_refs: Vec<&dyn rusqlite::types::ToSql> =
            param.iter().map(|b| b.as_ref()).collect();

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_refs.as_slice(), |row| {
            Ok(Session {
                id: row.get(0)?,
                channel: row.get(1)?,
                conversation_id: row.get(2)?,
                created_at: parse_dt(&row.get::<_, String>(3)?),
                last_activity: parse_dt(&row.get::<_, String>(4)?),
                message_count: row.get(5)?,
                expired: row.get(6)?,
                agent_id: row.get(7)?,
            })
        })?;

        let mut result = Vec::new();
        for row in rows {
            result.push(row?);
        }
        Ok(result)
    }

    /// Expire all sessions that have been inactive longer than the expiry window.
    pub fn expire_inactive(&self) -> Result<usize, GatewayError> {
        let cutoff =
            Timestamp::now() - wirken_time::SignedDuration::from_secs(self.expiry_secs as i64);
        let changes = self.conn.execute(
            "UPDATE sessions SET expired = 1
             WHERE expired = 0 AND last_activity <= ?1",
            params![cutoff.to_rfc3339()],
        )?;
        Ok(changes)
    }
}

fn generate_session_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn parse_dt(s: &str) -> Timestamp {
    wirken_time::parse_rfc3339(s).unwrap_or_else(|_| Timestamp::now())
}

#[cfg(test)]
mod agent_tests {
    use super::*;

    fn store() -> (tempfile::TempDir, SessionStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::open(&dir.path().join("sessions.db"), 3600).unwrap();
        (dir, store)
    }

    /// Two agents' conversations with the same id are two sessions, each
    /// live for its own agent; a row that names no agent is the
    /// channel's, as every row was before the column.
    #[test]
    fn two_agents_conversations_with_one_id_are_two_sessions() {
        let (_dir, store) = store();
        let a = store
            .get_or_create_for("webchat", "c-0123456789ab", Some("default"))
            .unwrap();
        let b = store
            .get_or_create_for("webchat", "c-0123456789ab", Some("zirkel"))
            .unwrap();
        assert_ne!(a.id, b.id);
        assert_eq!(
            store
                .get_or_create_for("webchat", "c-0123456789ab", Some("zirkel"))
                .unwrap()
                .id,
            b.id
        );
        assert_eq!(
            store.get(&b.id).unwrap().agent_id.as_deref(),
            Some("zirkel")
        );
        assert!(store.is_live_for("webchat", "c-0123456789ab", Some("zirkel")));
        assert!(!store.is_live_for("webchat", "c-ba9876543210", Some("zirkel")));
        store.close(&b.id).unwrap();
        assert!(
            store.is_live_for("webchat", "c-0123456789ab", Some("default")),
            "closing one agent's chat leaves the other's"
        );

        let legacy = store.get_or_create("telegram", "-1001").unwrap();
        assert_eq!(legacy.agent_id, None);
        assert!(
            store.is_live_for("telegram", "-1001", Some("work")),
            "a row with no agent is the channel's"
        );
    }

    /// A store from before the column opens and gains it.
    #[test]
    fn a_store_from_before_the_agent_column_gains_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.db");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE sessions (id TEXT PRIMARY KEY, channel TEXT NOT NULL, conversation_id TEXT NOT NULL,
             created_at TEXT NOT NULL, last_activity TEXT NOT NULL, message_count INTEGER NOT NULL DEFAULT 0,
             expired INTEGER NOT NULL DEFAULT 0);",
        )
        .unwrap();
        let now = Timestamp::now().to_rfc3339();
        for (id, channel, conversation) in [
            ("old-webchat", "webchat", "c-0123456789ab"),
            ("old-telegram", "telegram", "-1001"),
        ] {
            conn.execute(
                "INSERT INTO sessions VALUES (?1, ?2, ?3, ?4, ?4, 3, 0)",
                params![id, channel, conversation, now],
            )
            .unwrap();
        }
        drop(conn);
        let store = SessionStore::open(&path, 3600).unwrap();
        let s = store
            .get_or_create_for("webchat", "c-0123456789ab", Some("default"))
            .unwrap();
        assert_eq!(
            s.id, "old-webchat",
            "a WebChat row from before is the default agent's"
        );
        assert_eq!(s.message_count, 3);
        assert_eq!(
            store.get("old-telegram").unwrap().agent_id,
            None,
            "another channel's row stays the binding's"
        );
        drop(store);
        let again = SessionStore::open(&path, 3600).unwrap();
        assert_eq!(again.list_active(None).unwrap().len(), 2);
    }
}
