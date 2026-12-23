//! SQLite 表结构版本迁移模块：原子维护 `schema_migrations` 并保障存量库无损幂等升级。
//!
//! @author kongweiguang

use chrono::Utc;
use rusqlite::{Connection, TransactionBehavior, params};

use crate::{error::ServerError, storage::map_sqlite_err};

/// 当前服务端支持的最高 SQLite schema 版本号。
pub(super) const CURRENT_SCHEMA_VERSION: i64 = 6;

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

    if current < 1 {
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

            CREATE TABLE IF NOT EXISTS devices (
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                endpoint_id TEXT NOT NULL,
                name TEXT NOT NULL,
                os TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'host',
                favorite INTEGER NOT NULL DEFAULT 0,
                wol_mac TEXT,
                wol_broadcast TEXT,
                relay_url TEXT,
                direct_addrs_json TEXT NOT NULL DEFAULT '[]',
                last_seen_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (user_id, endpoint_id)
            );
            CREATE INDEX IF NOT EXISTS idx_devices_user_last_seen
                ON devices(user_id, last_seen_at DESC);",
        )
        .map_err(map_sqlite_err)?;

        let applied_at = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![1_i64, applied_at],
        )
        .map_err(map_sqlite_err)?;
    }

    if current < 2 {
        // v1 -> v2 平滑升级：幂等检测列存在性，为存量 v1 库无损补齐 role 列（存量记录默认 'host'）。
        if !table_has_column(&tx, "devices", "role")? {
            tx.execute_batch("ALTER TABLE devices ADD COLUMN role TEXT NOT NULL DEFAULT 'host';")
                .map_err(map_sqlite_err)?;
        }
        tx.execute(
            "UPDATE devices SET role = 'controller'
             WHERE LOWER(os) IN ('android', 'ios') AND role != 'controller'",
            [],
        )
        .map_err(map_sqlite_err)?;

        let applied_at = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![2_i64, applied_at],
        )
        .map_err(map_sqlite_err)?;
    }

    if current < 3 {
        // v2 -> v3 平滑升级：为 devices 补齐 alias（自定义 ID）列，并建全局唯一索引
        // （不区分大小写、仅约束非空值），保证同一 alias 全服只能绑定一台设备。
        if !table_has_column(&tx, "devices", "alias")? {
            tx.execute_batch("ALTER TABLE devices ADD COLUMN alias TEXT;")
                .map_err(map_sqlite_err)?;
        }
        tx.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_alias_unique
                ON devices(lower(alias)) WHERE alias IS NOT NULL;",
        )
        .map_err(map_sqlite_err)?;

        let applied_at = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![3_i64, applied_at],
        )
        .map_err(map_sqlite_err)?;
    }

    if current < 4 {
        // v3 -> v4：放宽 devices.user_id 为可空，允许「无主设备」行存在——
        // 免登录设置自定义 ID 时 endpoint 尚不存在则建无主行（user_id 为 NULL），
        // 之后登录注册同一 endpoint 会另建账号名下行，alias 仍全局唯一。
        // SQLite 无法直接改列约束，须重建表：复合主键改为 UNIQUE(user_id, endpoint_id)，
        // 无主行另加部分唯一索引保证同一 endpoint 只有一条无主记录。
        tx.execute_batch(
            "ALTER TABLE devices RENAME TO devices_v3;
             CREATE TABLE devices (
                user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
                endpoint_id TEXT NOT NULL,
                name TEXT NOT NULL,
                alias TEXT,
                os TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'host',
                favorite INTEGER NOT NULL DEFAULT 0,
                wol_mac TEXT,
                wol_broadcast TEXT,
                relay_url TEXT,
                direct_addrs_json TEXT NOT NULL DEFAULT '[]',
                last_seen_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE (user_id, endpoint_id)
             );
             INSERT INTO devices (
                user_id, endpoint_id, name, alias, os, role, favorite, wol_mac, wol_broadcast,
                relay_url, direct_addrs_json, last_seen_at, created_at, updated_at
             )
             SELECT user_id, endpoint_id, name, alias, os, role, favorite, wol_mac, wol_broadcast,
                    relay_url, direct_addrs_json, last_seen_at, created_at, updated_at
             FROM devices_v3;
             DROP TABLE devices_v3;
             CREATE INDEX idx_devices_user_last_seen
                ON devices(user_id, last_seen_at DESC);
             CREATE UNIQUE INDEX idx_devices_alias_unique
                ON devices(lower(alias)) WHERE alias IS NOT NULL;
             CREATE UNIQUE INDEX idx_devices_ownerless_endpoint_unique
                ON devices(endpoint_id) WHERE user_id IS NULL;",
        )
        .map_err(map_sqlite_err)?;

        let applied_at = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![4_i64, applied_at],
        )
        .map_err(map_sqlite_err)?;
    }

    if current < 5 {
        // v4 -> v5：为 devices 补齐 latency_ms 列，存设备自测到服务端的心跳
        // 往返延迟（毫秒），供设备列表卡片展示；旧客户端不上报保持 NULL。
        if !table_has_column(&tx, "devices", "latency_ms")? {
            tx.execute_batch("ALTER TABLE devices ADD COLUMN latency_ms INTEGER;")
                .map_err(map_sqlite_err)?;
        }
        let applied_at = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![5_i64, applied_at],
        )
        .map_err(map_sqlite_err)?;
    }

    if current < 6 {
        // v5 -> v6：为 devices 补齐 machine_fingerprint 列（主板 SMBIOS UUID
        // 的哈希，客户端只上报哈希），删配置重生成新身份后据此清理同机旧记录。
        if !table_has_column(&tx, "devices", "machine_fingerprint")? {
            tx.execute_batch("ALTER TABLE devices ADD COLUMN machine_fingerprint TEXT;")
                .map_err(map_sqlite_err)?;
        }
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_devices_machine_fingerprint
                ON devices(machine_fingerprint) WHERE machine_fingerprint IS NOT NULL;",
        )
        .map_err(map_sqlite_err)?;
        let applied_at = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![6_i64, applied_at],
        )
        .map_err(map_sqlite_err)?;
    }

    // 为定期会话回收补充幂等索引（不提升 schema 版本号以保持 v2 兼容）。
    tx.execute_batch("CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);")
        .map_err(map_sqlite_err)?;

    tx.commit().map_err(map_sqlite_err)?;
    Ok(())
}

/// 在迁移事务内通过 `pragma_table_info` 安全检测目标表是否已包含指定列，确保 `ALTER TABLE` 幂等重入。
fn table_has_column(
    tx: &rusqlite::Transaction<'_>,
    table: &str,
    column: &str,
) -> Result<bool, ServerError> {
    let exists: i64 = tx
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM pragma_table_info(?1) WHERE LOWER(name) = LOWER(?2)
             )",
            params![table, column],
            |row| row.get(0),
        )
        .map_err(map_sqlite_err)?;
    Ok(exists != 0)
}
