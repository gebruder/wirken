//! Reading a store without writing beside it.
//!
//! A read-only connection to a store in WAL mode still makes its `-wal`
//! and `-shm` files when no other connection holds them, which a
//! process that may create nothing in the store's directory, the
//! confined MCP proxy, cannot do. There the store is read as immutable:
//! with no other connection, SQLite has folded the WAL into the file on
//! its last close, so the file is all there is to read.

use std::path::Path;

use rusqlite::{Connection, ErrorCode, OpenFlags};

/// `path` opened read-only: as a store when SQLite can, as an immutable
/// file when it cannot make the files beside it.
pub fn open(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    match conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    }) {
        Ok(_) => Ok(conn),
        Err(rusqlite::Error::SqliteFailure(e, _))
            if matches!(e.code, ErrorCode::ReadOnly | ErrorCode::CannotOpen) =>
        {
            drop(conn);
            Connection::open_with_flags(
                format!("file:{}?immutable=1", uri_path(path)),
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
            )
        }
        Err(e) => Err(e),
    }
}

/// `path` as the path part of a `file:` URI.
fn uri_path(path: &Path) -> String {
    let mut out = String::new();
    for b in path.to_string_lossy().bytes() {
        match b {
            b'?' | b'#' | b'%' => out.push_str(&format!("%{b:02X}")),
            _ => out.push(b as char),
        }
    }
    out
}
