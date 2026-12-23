//! SQLite 表结构版本迁移：schema v7 推倒重写机器同步、v8 给 machines 加 logged_in
//! （`machines` / `aliases` / `trusted`），旧 `devices` 表直接删除、不搬数据
//! （lian 已确认资料自己全清）。账号与会话表保留。
//!
//! @author kongweiguang

use chrono::Utc;
use rusqlite::{Connection, TransactionBehavior, params};

use crate::{error::ServerError, storage::map_sqlite_err};

/// 当前服务端支持的最高 SQLite schema 版本号。
pub(super) const CURRENT_SCHEMA_VERSION: i64 = 8;

/// 原子执行数据库表结构迁移，并拒绝高于当前服务端版本的未来 schema 防止静默损坏。
pub(super) fn run_migrations(conn: &mut Connection) -> Result<(), ServerError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        );",
    )
    .map_err(map_sqlite_err)?;

    let current: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .map_err(map_sqlite_err)?;

    if current > CURRENT_SCHEMA_VERSION {
        return Err(ServerError::Storage(format!(
            "数据库 schema 版本 v{current} 高于当前服务端支持的最高版本 v{CURRENT_SCHEMA_VERSION}"
        )));
    }

    if current < 7 {
        // v7：账号/会话表幂等建（新库），旧 devices 表整表删除不迁移数据，
        // 建 machines / aliases / trusted 三张新表。
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                token_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

            DROP TABLE IF EXISTS devices;

            CREATE TABLE IF NOT EXISTS machines (
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                fingerprint TEXT NOT NULL,
                endpoint_id TEXT NOT NULL,
                name TEXT NOT NULL,
                os TEXT NOT NULL,
                favorite INTEGER NOT NULL DEFAULT 0,
                wol_mac TEXT,
                wol_broadcast TEXT,
                relay_url TEXT,
                direct_addrs_json TEXT NOT NULL DEFAULT '[]',
                latency_ms INTEGER,
                logged_in INTEGER NOT NULL DEFAULT 1,
                last_seen_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (user_id, fingerprint)
            );
            CREATE INDEX IF NOT EXISTS idx_machines_fingerprint
                ON machines(fingerprint);
            CREATE INDEX IF NOT EXISTS idx_machines_user_last_seen
                ON machines(user_id, last_seen_at DESC);

            CREATE TABLE IF NOT EXISTS aliases (
                alias_lower TEXT PRIMARY KEY,
                alias TEXT NOT NULL,
                user_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_aliases_machine
                ON aliases(user_id, fingerprint);

            CREATE TABLE IF NOT EXISTS trusted (
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                endpoint_id TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                PRIMARY KEY (user_id, endpoint_id)
            );",
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![7, Utc::now().to_rfc3339()],
        )
        .map_err(map_sqlite_err)?;
    }

    // v8：machines 加 logged_in（机器退出账号标记）。新库建表已带列，
    // 老 v7 库在此幂等 ALTER 加列（先查列是否存在，重复执行安全）；
    // 即使版本号已是 8 但列意外缺失也补上。已有行默认 1（视为登录中）。
    let has_logged_in: bool = {
        let mut stmt = tx
            .prepare("PRAGMA table_info(machines)")
            .map_err(map_sqlite_err)?;
        let columns = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(map_sqlite_err)?;
        let mut found = false;
        for column in columns {
            if column.map_err(map_sqlite_err)? == "logged_in" {
                found = true;
            }
        }
        found
    };
    if !has_logged_in {
        tx.execute_batch("ALTER TABLE machines ADD COLUMN logged_in INTEGER NOT NULL DEFAULT 1;")
            .map_err(map_sqlite_err)?;
    }
    if current < CURRENT_SCHEMA_VERSION {
        tx.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![CURRENT_SCHEMA_VERSION, Utc::now().to_rfc3339()],
        )
        .map_err(map_sqlite_err)?;
    }

    // 为定期会话回收补充幂等索引。
    tx.execute_batch("CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);")
        .map_err(map_sqlite_err)?;

    tx.commit().map_err(map_sqlite_err)?;
    Ok(())
}
