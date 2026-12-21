//! 存量 v4 数据库升级到 v5 后账号设备同步可用的回归测试。
//!
//! 背景：latency_ms 提交曾把列加进 upsert 的 INSERT 列清单却漏了 VALUES，
//! 导致每次设备注册/同步都报 storage_error。本测试用真实 v4 形态旧库启动
//! 新服务端，验证迁移补列且设备注册、心跳带延迟、列表全链路可用。

use std::{net::SocketAddr, time::Duration};

use nndesk_server::{
    RunningServer,
    config::{RegistrationMode, ServerConfig},
    security::PasswordHashParams,
};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;

/// 按 v4 schema 形态预建旧数据库（无 latency_ms 列，迁移表停在 4）。
fn create_v4_database(dir: &TempDir) -> Result<(), Box<dyn std::error::Error>> {
    let conn = rusqlite::Connection::open(dir.path().join("nndesk-server.db"))?;
    conn.execute_batch(
        "CREATE TABLE schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        );
        INSERT INTO schema_migrations VALUES
            (1, '2026-12-19T00:00:00Z'), (2, '2026-12-19T00:00:00Z'),
            (3, '2026-12-19T00:00:00Z'), (4, '2026-12-20T00:00:00Z');
        CREATE TABLE users (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            disabled INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE sessions (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked_at TEXT
        );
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
        );",
    )?;
    Ok(())
}

#[tokio::test]
async fn v4_database_upgrades_and_device_sync_works() -> Result<(), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = TempDir::new()?;
    create_v4_database(&dir)?;

    let config = ServerConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir: dir.path().to_path_buf(),
        relay_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        disable_embedded_relay: true,
        relay_quic_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        disable_relay_quic: true,
        registration_mode: RegistrationMode::Open,
        heartbeat_ttl: Duration::from_secs(30),
        ..ServerConfig::default()
    };
    let fast_params = PasswordHashParams {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
    };
    let server = RunningServer::start_with_password_params(config, fast_params).await?;
    let base = server.http_base_url();
    let client = Client::builder().no_proxy().build()?;

    let reg: Value = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "owner", "password": "x" }))
        .send()
        .await?
        .json()
        .await?;
    let token = reg["token"].as_str().ok_or("缺少 token")?.to_owned();

    // 设备注册（upsert）曾因 INSERT 列数与 VALUES 不符报 storage_error。
    let ep = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let resp = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token)
        .json(&json!({ "endpoint_id": ep, "name": "旧库设备", "os": "windows" }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);

    // 心跳带 latency_ms 写入迁移补出的新列，列表应返回该值。
    let resp = client
        .post(format!("{base}/api/v1/devices/heartbeat"))
        .bearer_auth(&token)
        .json(&json!({ "endpoint_id": ep, "latency_ms": 6 }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);

    let list: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token)
        .send()
        .await?
        .json()
        .await?;
    let devices = list["devices"].as_array().ok_or("缺少 devices")?;
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0]["latency_ms"], 6);
    Ok(())
}
