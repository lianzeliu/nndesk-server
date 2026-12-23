//! 机器同步新协议集成测试（schema v8）：身份 `(user, fingerprint)`、
//! alias 独立指向、免登录 endpoint 刷新、trusted 免密集合、退出账号
//! `logged_in` 标记、旧表迁移删除。
//!
//! @author kongweiguang

use std::{net::SocketAddr, time::Duration};

use nndesk_server::{
    RunningServer,
    config::{RegistrationMode, ServerConfig},
    security::PasswordHashParams,
};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;

const ACCESS_KEY: &str = "s3cret-key";

fn test_http_client() -> Result<Client, reqwest::Error> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::builder().no_proxy().build()
}

async fn start_test_server(
    data_dir: &TempDir,
    access_key: Option<&str>,
) -> Result<RunningServer, Box<dyn std::error::Error>> {
    let config = ServerConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir: data_dir.path().to_path_buf(),
        relay_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        public_relay_url: Some("https://relay.selfhosted.example".to_owned()),
        disable_embedded_relay: true,
        relay_quic_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        disable_relay_quic: true,
        registration_mode: RegistrationMode::Open,
        access_key: access_key.map(str::to_owned),
        heartbeat_ttl: Duration::from_secs(90),
        session_ttl: Duration::from_secs(3600),
        ..ServerConfig::default()
    };
    let fast_params = PasswordHashParams {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
    };
    Ok(RunningServer::start_with_password_params(config, fast_params).await?)
}

async fn register_user(
    client: &Client,
    base: &str,
    username: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let body: Value = client
        .post(format!("{base}/api/v1/auth/register"))
        .header("X-Access-Key", ACCESS_KEY)
        .json(&json!({ "username": username, "password": "StrongPassword!123" }))
        .send()
        .await?
        .json()
        .await?;
    Ok(body["token"].as_str().ok_or("缺少 token")?.to_owned())
}

async fn login_user(
    client: &Client,
    base: &str,
    username: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let body: Value = client
        .post(format!("{base}/api/v1/auth/login"))
        .header("X-Access-Key", ACCESS_KEY)
        .json(&json!({ "username": username, "password": "StrongPassword!123" }))
        .send()
        .await?
        .json()
        .await?;
    Ok(body["token"].as_str().ok_or("缺少 token")?.to_owned())
}

async fn report(
    client: &Client,
    base: &str,
    token: &str,
    fingerprint: &str,
    endpoint_id: &str,
    name: &str,
    direct_addrs: Value,
) -> Result<Value, Box<dyn std::error::Error>> {
    let resp = client
        .post(format!("{base}/api/v1/machines/report"))
        .bearer_auth(token)
        .header("X-Access-Key", ACCESS_KEY)
        .json(&json!({
            "fingerprint": fingerprint,
            "endpoint_id": endpoint_id,
            "name": name,
            "os": "windows",
            "relay_url": "https://relay.selfhosted.example",
            "direct_addrs": direct_addrs,
            "latency_ms": 12
        }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    Ok(resp.json().await?)
}

async fn put_alias(
    client: &Client,
    base: &str,
    token: &str,
    fingerprint: &str,
    body: Value,
) -> Result<reqwest::Response, reqwest::Error> {
    client
        .put(format!("{base}/api/v1/machines/{fingerprint}/alias"))
        .bearer_auth(token)
        .header("X-Access-Key", ACCESS_KEY)
        .json(&body)
        .send()
        .await
}

async fn resolve(
    client: &Client,
    base: &str,
    alias: &str,
) -> Result<reqwest::Response, reqwest::Error> {
    client
        .get(format!("{base}/api/v1/resolve/{alias}"))
        .header("X-Access-Key", ACCESS_KEY)
        .send()
        .await
}

async fn list_machines(
    client: &Client,
    base: &str,
    token: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(client
        .get(format!("{base}/api/v1/machines"))
        .bearer_auth(token)
        .header("X-Access-Key", ACCESS_KEY)
        .send()
        .await?
        .json()
        .await?)
}

/// 删配置重生成（同指纹、新 endpoint）report 后 alias 自动在；
/// 手动设相同 ID 成功；空地址不覆盖；resolve 含 direct_addrs；3 台列表全。
#[tokio::test]
async fn reidentity_keeps_alias_and_empty_addrs_do_not_overwrite()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some(ACCESS_KEY)).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let token = register_user(&client, &base, "owner_a").await?;

    let ep1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let ep2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let body = report(
        &client,
        &base,
        &token,
        "fp-home",
        ep1,
        "家里主机",
        json!(["192.168.1.10:21118"]),
    )
    .await?;
    assert_eq!(body["machine"]["alias"], Value::Null);
    assert_eq!(body["machine"]["online"], true);
    assert_eq!(body["machine"]["latency_ms"], 12);

    let resp = put_alias(
        &client,
        &base,
        &token,
        "fp-home",
        json!({ "alias": "Home-PC" }),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await?;
    assert_eq!(body["machine"]["alias"], "home-pc");

    // 删配置重生成：同指纹新 endpoint、地址还没探到（空数组 + 无 relay_url）。
    let resp = client
        .post(format!("{base}/api/v1/machines/report"))
        .bearer_auth(&token)
        .header("X-Access-Key", ACCESS_KEY)
        .json(&json!({
            "fingerprint": "fp-home",
            "endpoint_id": ep2,
            "name": "家里主机",
            "os": "windows",
            "direct_addrs": []
        }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await?;
    assert_eq!(body["machine"]["endpoint_id"], ep2);
    assert_eq!(body["machine"]["alias"], "home-pc", "alias 应自动还在");
    assert_eq!(
        body["machine"]["direct_addrs"],
        json!(["192.168.1.10:21118"]),
        "空地址不覆盖已有非空"
    );
    assert_eq!(
        body["machine"]["relay_url"], "https://relay.selfhosted.example",
        "空 relay_url 不覆盖"
    );

    // 手动设相同 ID（大小写不同）必须成功。
    let resp = put_alias(
        &client,
        &base,
        &token,
        "fp-home",
        json!({ "alias": "HOME-PC" }),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::OK);

    // resolve 含 direct_addrs 且指向新 endpoint。
    let resp = resolve(&client, &base, "home-pc").await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await?;
    assert_eq!(body["alias"], "home-pc");
    assert_eq!(body["endpoint_id"], ep2);
    assert_eq!(body["direct_addrs"], json!(["192.168.1.10:21118"]));
    assert_eq!(body["online"], true);

    // 再报两台，列表 3 台全。
    report(
        &client,
        &base,
        &token,
        "fp-factory",
        "cccccccccccccccccccccccccccccccc",
        "厂里主机",
        json!([]),
    )
    .await?;
    report(
        &client,
        &base,
        &token,
        "fp-wenzhou",
        "dddddddddddddddddddddddddddddddd",
        "温州主机",
        json!([]),
    )
    .await?;
    let list = list_machines(&client, &base, &token).await?;
    assert_eq!(list["machines"].as_array().map(Vec::len), Some(3));
    let trusted = list["trusted_endpoint_ids"]
        .as_array()
        .ok_or("缺 trusted")?;
    assert_eq!(trusted.len(), 3, "本账号 machines endpoint 进 trusted 集合");

    server.shutdown().await?;
    Ok(())
}

/// alias 被占 409、强抢验证码错 403、对了改指向、清除后 resolve 404、
/// 格式非法 400、机不存在 404。
#[tokio::test]
async fn alias_conflict_force_steal_and_clear() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some(ACCESS_KEY)).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let token_a = register_user(&client, &base, "owner_a").await?;
    let token_b = register_user(&client, &base, "owner_b").await?;

    report(
        &client,
        &base,
        &token_a,
        "fp-a",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "A机",
        json!(["192.168.1.11:21118"]),
    )
    .await?;
    report(
        &client,
        &base,
        &token_b,
        "fp-b",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "B机",
        json!(["192.168.1.12:21118"]),
    )
    .await?;
    let resp = put_alias(&client, &base, &token_a, "fp-a", json!({ "alias": "666" })).await?;
    assert_eq!(resp.status(), StatusCode::OK);

    // 被占普通设置 409。
    let resp = put_alias(&client, &base, &token_b, "fp-b", json!({ "alias": "666" })).await?;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    // 强抢验证码错误 403。
    let resp = put_alias(
        &client,
        &base,
        &token_b,
        "fp-b",
        json!({ "alias": "666", "force": true, "verification_code": "wrong" }),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // 强抢验证码正确改指向。
    let resp = put_alias(
        &client,
        &base,
        &token_b,
        "fp-b",
        json!({ "alias": "666", "force": true, "verification_code": ACCESS_KEY }),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resolve(&client, &base, "666").await?.json().await?;
    assert_eq!(body["endpoint_id"], "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    assert_eq!(body["direct_addrs"], json!(["192.168.1.12:21118"]));
    // 原占用者 alias 已消失。
    let list_a = list_machines(&client, &base, &token_a).await?;
    assert_eq!(list_a["machines"][0]["alias"], Value::Null);

    // 格式非法 400（首位 0 / 非法字符 / 超长）。
    for bad in ["0123", "bad alias", "123456789012345678901"] {
        let resp = put_alias(&client, &base, &token_b, "fp-b", json!({ "alias": bad })).await?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "alias={bad}");
    }
    // 机不存在 404（含跨账号指纹）。
    let resp = put_alias(&client, &base, &token_b, "fp-a", json!({ "alias": "777" })).await?;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 清除 alias 后 resolve 404。
    let resp = put_alias(&client, &base, &token_b, "fp-b", json!({ "alias": null })).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = resolve(&client, &base, "666").await?;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    server.shutdown().await?;
    Ok(())
}

/// 免登录 endpoint 更新不建行、已有行只刷地址；删除后 resolve 404；
/// 跨账号 patch/delete 404；patch 改名/收藏/WoL。
#[tokio::test]
async fn endpoint_update_no_create_delete_and_cross_account()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some(ACCESS_KEY)).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let token_a = register_user(&client, &base, "owner_a").await?;
    let token_b = register_user(&client, &base, "owner_b").await?;

    // 未知指纹 endpoint 更新：204 且不建行。
    let resp = client
        .post(format!("{base}/api/v1/machines/endpoint"))
        .header("X-Access-Key", ACCESS_KEY)
        .json(&json!({
            "fingerprint": "fp-ghost",
            "endpoint_id": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "direct_addrs": ["192.168.1.99:21118"]
        }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let list = list_machines(&client, &base, &token_a).await?;
    assert_eq!(list["machines"].as_array().map(Vec::len), Some(0));

    report(
        &client,
        &base,
        &token_a,
        "fp-a",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "A机",
        json!(["192.168.1.11:21118"]),
    )
    .await?;
    put_alias(&client, &base, &token_a, "fp-a", json!({ "alias": "888" })).await?;

    // 未登录刷新：新 endpoint、空地址不覆盖。
    let resp = client
        .post(format!("{base}/api/v1/machines/endpoint"))
        .header("X-Access-Key", ACCESS_KEY)
        .json(&json!({
            "fingerprint": "fp-a",
            "endpoint_id": "ffffffffffffffffffffffffffffffff",
            "direct_addrs": []
        }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let body: Value = resolve(&client, &base, "888").await?.json().await?;
    assert_eq!(body["endpoint_id"], "ffffffffffffffffffffffffffffffff");
    assert_eq!(body["direct_addrs"], json!(["192.168.1.11:21118"]));
    assert_eq!(body["online"], true);

    // 跨账号 patch/delete 404。
    let resp = client
        .patch(format!("{base}/api/v1/machines/fp-a"))
        .bearer_auth(&token_b)
        .header("X-Access-Key", ACCESS_KEY)
        .json(&json!({ "name": "被劫持" }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let resp = client
        .delete(format!("{base}/api/v1/machines/fp-a"))
        .bearer_auth(&token_b)
        .header("X-Access-Key", ACCESS_KEY)
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 本账号 patch：改名/收藏/WoL。
    let resp = client
        .patch(format!("{base}/api/v1/machines/fp-a"))
        .bearer_auth(&token_a)
        .header("X-Access-Key", ACCESS_KEY)
        .json(&json!({
            "name": "A机改名",
            "favorite": true,
            "wol_mac": "aa-bb-cc-dd-ee-ff",
            "wol_broadcast": "192.168.1.255"
        }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await?;
    assert_eq!(body["machine"]["name"], "A机改名");
    assert_eq!(body["machine"]["favorite"], true);
    assert_eq!(body["machine"]["wol_mac"], "AA:BB:CC:DD:EE:FF");
    assert_eq!(body["machine"]["alias"], "888", "patch 不动 alias");

    // 删除后 resolve 404、列表空；重复删除 404。
    let resp = client
        .delete(format!("{base}/api/v1/machines/fp-a"))
        .bearer_auth(&token_a)
        .header("X-Access-Key", ACCESS_KEY)
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = resolve(&client, &base, "888").await?;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let resp = client
        .delete(format!("{base}/api/v1/machines/fp-a"))
        .bearer_auth(&token_a)
        .header("X-Access-Key", ACCESS_KEY)
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    server.shutdown().await?;
    Ok(())
}

/// trusted 上报进集合、与机器 endpoint 去重、30 天过期剔除、删除生效；
/// 机器 last_seen 超 45 秒转离线且 latency 置空。
#[tokio::test]
async fn trusted_expiry_delete_and_online_window() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some(ACCESS_KEY)).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let token = register_user(&client, &base, "owner_a").await?;
    let machine_ep = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let phone_ep = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    report(&client, &base, &token, "fp-a", machine_ep, "A机", json!([])).await?;

    for ep in [phone_ep, machine_ep] {
        let resp = client
            .post(format!("{base}/api/v1/trust/report"))
            .bearer_auth(&token)
            .header("X-Access-Key", ACCESS_KEY)
            .json(&json!({ "endpoint_id": ep }))
            .send()
            .await?;
        assert_eq!(resp.status(), StatusCode::OK);
    }
    let list = list_machines(&client, &base, &token).await?;
    let trusted: Vec<&str> = list["trusted_endpoint_ids"]
        .as_array()
        .ok_or("缺 trusted")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        trusted.len(),
        2,
        "trusted 与机器 endpoint 去重：{trusted:?}"
    );
    assert!(trusted.contains(&phone_ep) && trusted.contains(&machine_ep));

    // 把手机 trusted 回拨 31 天、机器 last_seen 回拨 60 秒。
    let db = rusqlite::Connection::open(dir.path().join("nndesk-server.db"))?;
    db.execute(
        "UPDATE trusted SET last_seen_at = strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now', '-31 days') WHERE endpoint_id = ?1",
        [phone_ep],
    )?;
    db.execute(
        "UPDATE machines SET last_seen_at = strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now', '-60 seconds')",
        [],
    )?;
    drop(db);

    let list = list_machines(&client, &base, &token).await?;
    let trusted: Vec<&str> = list["trusted_endpoint_ids"]
        .as_array()
        .ok_or("缺 trusted")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(trusted, vec![machine_ep], "过期 trusted 剔除");
    assert_eq!(list["machines"][0]["online"], false, "超 45 秒离线");
    assert_eq!(list["machines"][0]["latency_ms"], Value::Null);

    // 删除 trusted（机器 endpoint 仍由 machines 并入集合）。
    let resp = client
        .delete(format!("{base}/api/v1/trust/{machine_ep}"))
        .bearer_auth(&token)
        .header("X-Access-Key", ACCESS_KEY)
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let db = rusqlite::Connection::open(dir.path().join("nndesk-server.db"))?;
    let count: i64 = db.query_row("SELECT COUNT(*) FROM trusted", [], |row| row.get(0))?;
    assert_eq!(count, 1, "只剩过期的手机行");

    server.shutdown().await?;
    Ok(())
}

/// access-key 仍门控全部 API（health 与 /relay 除外），新路由同理。
#[tokio::test]
async fn access_key_gates_new_routes_but_not_health() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some(ACCESS_KEY)).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    let resp = client.get(format!("{base}/api/v1/health")).send().await?;
    assert_eq!(resp.status(), StatusCode::OK);

    for (method, path) in [
        ("GET", "/api/v1/machines"),
        ("GET", "/api/v1/resolve/666"),
        ("POST", "/api/v1/machines/endpoint"),
        ("POST", "/api/v1/trust/report"),
    ] {
        let resp = match method {
            "GET" => client.get(format!("{base}{path}")).send().await?,
            _ => {
                client
                    .post(format!("{base}{path}"))
                    .json(&json!({}))
                    .send()
                    .await?
            }
        };
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }

    // 带对密钥 resolve 未绑定 alias 是 404 不是 403。
    let resp = resolve(&client, &base, "666").await?;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // /relay 网关不被 access-key 中间件拦截（中继禁用时 502/503 均可）。
    let resp = client.get(format!("{base}/relay")).send().await?;
    assert_ne!(resp.status(), StatusCode::FORBIDDEN);

    server.shutdown().await?;
    Ok(())
}

/// logout 带指纹标记退出（logged_in=false、trusted 排除、alias 仍可解析）、
/// 免登录 endpoint 刷新不恢复、重新登录 report 恢复、无 body / 空 body /
/// 非法指纹 logout 兼容不标记不报错。
#[tokio::test]
async fn logout_fingerprint_marks_machine_and_report_restores()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some(ACCESS_KEY)).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let token = register_user(&client, &base, "owner_a").await?;
    let ep1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let ep2 = "ffffffffffffffffffffffffffffffff";

    let body = report(&client, &base, &token, "fp-a", ep1, "A机", json!([])).await?;
    assert_eq!(body["machine"]["logged_in"], true);
    put_alias(&client, &base, &token, "fp-a", json!({ "alias": "666" })).await?;
    let list = list_machines(&client, &base, &token).await?;
    assert_eq!(list["machines"][0]["logged_in"], true);
    assert!(
        list["trusted_endpoint_ids"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|id| id == ep1)),
        "登录中机器 endpoint 进 trusted"
    );

    // logout 带指纹（大小写/空白经 normalize）标记退出。
    let resp = client
        .post(format!("{base}/api/v1/auth/logout"))
        .bearer_auth(&token)
        .header("X-Access-Key", ACCESS_KEY)
        .json(&json!({ "fingerprint": " FP-A " }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);

    // 重新登录查看：logged_in=false、trusted 排除、alias 仍在且可解析。
    let token = login_user(&client, &base, "owner_a").await?;
    let list = list_machines(&client, &base, &token).await?;
    assert_eq!(list["machines"][0]["logged_in"], false, "退出后标记 false");
    assert_eq!(list["machines"][0]["alias"], "666", "alias 不动");
    assert!(
        list["trusted_endpoint_ids"]
            .as_array()
            .is_some_and(|ids| !ids.iter().any(|id| id == ep1)),
        "已退出机器 endpoint 不进 trusted（不免密）"
    );
    let body: Value = resolve(&client, &base, "666").await?.json().await?;
    assert_eq!(body["endpoint_id"], ep1, "退出机器仍可凭自定义 ID 解析");

    // 免登录 endpoint 刷新：地址变新但 logged_in 不恢复、trusted 仍排除。
    let resp = client
        .post(format!("{base}/api/v1/machines/endpoint"))
        .header("X-Access-Key", ACCESS_KEY)
        .json(&json!({
            "fingerprint": "fp-a",
            "endpoint_id": ep2,
            "direct_addrs": ["192.168.1.11:21118"]
        }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let list = list_machines(&client, &base, &token).await?;
    assert_eq!(list["machines"][0]["endpoint_id"], ep2);
    assert_eq!(
        list["machines"][0]["logged_in"], false,
        "endpoint 刷新不恢复 logged_in"
    );
    assert!(
        list["trusted_endpoint_ids"]
            .as_array()
            .is_some_and(|ids| !ids.iter().any(|id| id == ep2)),
        "刷新后的 endpoint 仍不进 trusted"
    );
    let body: Value = resolve(&client, &base, "666").await?.json().await?;
    assert_eq!(body["endpoint_id"], ep2, "resolve 地址保持新鲜");

    // 重新登录态 report 恢复 logged_in=true 并回到 trusted。
    let body = report(&client, &base, &token, "fp-a", ep2, "A机", json!([])).await?;
    assert_eq!(body["machine"]["logged_in"], true, "report 恢复登录标记");
    let list = list_machines(&client, &base, &token).await?;
    assert_eq!(list["machines"][0]["logged_in"], true);
    assert!(
        list["trusted_endpoint_ids"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|id| id == ep2)),
        "恢复后 endpoint 回 trusted"
    );

    // 无 body logout（旧客户端）：成功且不标记。
    let resp = client
        .post(format!("{base}/api/v1/auth/logout"))
        .bearer_auth(&token)
        .header("X-Access-Key", ACCESS_KEY)
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let token = login_user(&client, &base, "owner_a").await?;
    let list = list_machines(&client, &base, &token).await?;
    assert_eq!(list["machines"][0]["logged_in"], true, "无 body 不标记");

    // 空 body（带 JSON content-type）logout：成功且不标记。
    let resp = client
        .post(format!("{base}/api/v1/auth/logout"))
        .bearer_auth(&token)
        .header("X-Access-Key", ACCESS_KEY)
        .header("Content-Type", "application/json")
        .body("")
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let token = login_user(&client, &base, "owner_a").await?;
    let list = list_machines(&client, &base, &token).await?;
    assert_eq!(list["machines"][0]["logged_in"], true, "空 body 不标记");

    // 非法指纹 / 无此机器行 logout：不报错、不标记。
    let mut token = token;
    for bad in ["bad fp!", "fp-nonexistent"] {
        let resp = client
            .post(format!("{base}/api/v1/auth/logout"))
            .bearer_auth(&token)
            .header("X-Access-Key", ACCESS_KEY)
            .json(&json!({ "fingerprint": bad }))
            .send()
            .await?;
        assert_eq!(resp.status(), StatusCode::OK, "fingerprint={bad}");
        token = login_user(&client, &base, "owner_a").await?;
        let list = list_machines(&client, &base, &token).await?;
        assert_eq!(
            list["machines"][0]["logged_in"], true,
            "非法/未知指纹不标记：{bad}"
        );
    }

    server.shutdown().await?;
    Ok(())
}

/// 换账号登录旧 ID 失效：A 设 666 → 退出（666 仍可解析）→ 同账号再登
/// A（666 还在）→ 退出 → B 登录同指纹（666 resolve 不到、机器无 ID）→
/// B 设 222（只有 222 能连，666 仍 404，不双 ID 并存）。
#[tokio::test]
async fn switching_account_invalidates_old_alias() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some(ACCESS_KEY)).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let ep = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let token_a = register_user(&client, &base, "owner_a").await?;
    let token_b = register_user(&client, &base, "owner_b").await?;

    // A 登录设 666。
    report(&client, &base, &token_a, "fp-a", ep, "A机", json!([])).await?;
    put_alias(&client, &base, &token_a, "fp-a", json!({ "alias": "666" })).await?;
    assert_eq!(
        resolve(&client, &base, "666").await?.status(),
        StatusCode::OK
    );

    // 退出 A：alias 不删，仍可凭 666 解析（进「其他设备」靠 ID）。
    let resp = client
        .post(format!("{base}/api/v1/auth/logout"))
        .bearer_auth(&token_a)
        .header("X-Access-Key", ACCESS_KEY)
        .json(&json!({ "fingerprint": "fp-a" }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resolve(&client, &base, "666").await?.status(),
        StatusCode::OK,
        "退出登录不删 alias"
    );

    // 同账号再登 A：666 还在。
    let token_a = login_user(&client, &base, "owner_a").await?;
    let body = report(&client, &base, &token_a, "fp-a", ep, "A机", json!([])).await?;
    assert_eq!(body["machine"]["alias"], "666", "同账号重新登录 alias 保留");
    assert_eq!(
        resolve(&client, &base, "666").await?.status(),
        StatusCode::OK
    );

    // 再退出 A，改登 B：report 同指纹后 666 立即失效、机器无 ID。
    let resp = client
        .post(format!("{base}/api/v1/auth/logout"))
        .bearer_auth(&token_a)
        .header("X-Access-Key", ACCESS_KEY)
        .json(&json!({ "fingerprint": "fp-a" }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = report(&client, &base, &token_b, "fp-a", ep, "A机", json!([])).await?;
    assert_eq!(body["machine"]["alias"], Value::Null, "换账号后机器没 ID");
    assert_eq!(
        resolve(&client, &base, "666").await?.status(),
        StatusCode::NOT_FOUND,
        "换账号登录后旧 ID 666 不能再连"
    );
    // A 列表里 alias 也已消失。
    let token_a = login_user(&client, &base, "owner_a").await?;
    let list_a = list_machines(&client, &base, &token_a).await?;
    assert_eq!(list_a["machines"][0]["alias"], Value::Null);
    assert_eq!(list_a["machines"][0]["logged_in"], false);

    // B 设 222：只有 222 能连，666 仍 404（不双 ID 并存）。
    put_alias(&client, &base, &token_b, "fp-a", json!({ "alias": "222" })).await?;
    let body: Value = resolve(&client, &base, "222").await?.json().await?;
    assert_eq!(body["endpoint_id"], ep);
    assert_eq!(
        resolve(&client, &base, "666").await?.status(),
        StatusCode::NOT_FOUND,
        "设新 ID 后旧 ID 仍失效"
    );

    server.shutdown().await?;
    Ok(())
}

/// v7 老库升级 v8：machines 幂等 ALTER 加 logged_in，已有行默认 1，数据保留。
#[tokio::test]
async fn v7_database_upgrades_to_v8_adding_logged_in() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    {
        let db = rusqlite::Connection::open(dir.path().join("nndesk-server.db"))?;
        db.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
             INSERT INTO schema_migrations VALUES (7, '2026-12-23T00:00:00+00:00');
             CREATE TABLE users (
                id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL, created_at TEXT NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0);
             INSERT INTO users VALUES ('u1', 'legacy_user', 'x', '2026-12-23T00:00:00+00:00', 0);
             CREATE TABLE sessions (
                id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT);
             CREATE TABLE machines (
                user_id TEXT NOT NULL, fingerprint TEXT NOT NULL, endpoint_id TEXT NOT NULL,
                name TEXT NOT NULL, os TEXT NOT NULL, favorite INTEGER NOT NULL DEFAULT 0,
                wol_mac TEXT, wol_broadcast TEXT, relay_url TEXT,
                direct_addrs_json TEXT NOT NULL DEFAULT '[]', latency_ms INTEGER,
                last_seen_at TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                PRIMARY KEY (user_id, fingerprint));
             INSERT INTO machines VALUES ('u1', 'fp-old', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                '旧机', 'windows', 0, NULL, NULL, NULL, '[]', NULL,
                '2026-12-23T00:00:00+00:00', '2026-12-23T00:00:00+00:00',
                '2026-12-23T00:00:00+00:00');
             CREATE TABLE aliases (
                alias_lower TEXT PRIMARY KEY, alias TEXT NOT NULL, user_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE trusted (
                user_id TEXT NOT NULL, endpoint_id TEXT NOT NULL, last_seen_at TEXT NOT NULL,
                PRIMARY KEY (user_id, endpoint_id));",
        )?;
    }

    let server = start_test_server(&dir, Some(ACCESS_KEY)).await?;
    let db = rusqlite::Connection::open(dir.path().join("nndesk-server.db"))?;
    let version: i64 = db.query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
        row.get(0)
    })?;
    assert_eq!(version, 8);
    let logged_in: i64 = db.query_row(
        "SELECT logged_in FROM machines WHERE fingerprint = 'fp-old'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(logged_in, 1, "已有行默认登录中");
    drop(db);

    server.shutdown().await?;
    Ok(())
}

/// v6 旧库升级 v8：devices 整表删除不搬数据，users 保留，新表（含 logged_in）可用。
#[tokio::test]
async fn v6_database_upgrades_to_v8_dropping_devices() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    {
        let db = rusqlite::Connection::open(dir.path().join("nndesk-server.db"))?;
        db.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
             INSERT INTO schema_migrations VALUES (6, '2026-12-23T00:00:00+00:00');
             CREATE TABLE users (
                id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL, created_at TEXT NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0);
             INSERT INTO users VALUES ('u1', 'legacy_user', 'x', '2026-12-23T00:00:00+00:00', 0);
             CREATE TABLE sessions (
                id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT);
             CREATE TABLE devices (
                user_id TEXT, endpoint_id TEXT NOT NULL, name TEXT NOT NULL, alias TEXT,
                os TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'host',
                favorite INTEGER NOT NULL DEFAULT 0, wol_mac TEXT, wol_broadcast TEXT,
                relay_url TEXT, direct_addrs_json TEXT NOT NULL DEFAULT '[]',
                last_seen_at TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                latency_ms INTEGER, machine_fingerprint TEXT);
             INSERT INTO devices VALUES ('u1', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '旧机', '666',
                'windows', 'host', 0, NULL, NULL, NULL, '[]',
                '2026-12-23T00:00:00+00:00', '2026-12-23T00:00:00+00:00',
                '2026-12-23T00:00:00+00:00', NULL, 'fp-old');",
        )?;
    }

    let server = start_test_server(&dir, Some(ACCESS_KEY)).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    let db = rusqlite::Connection::open(dir.path().join("nndesk-server.db"))?;
    let tables: Vec<String> = {
        let mut stmt =
            db.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    assert!(
        !tables.iter().any(|t| t == "devices"),
        "devices 应已删除：{tables:?}"
    );
    for table in ["machines", "aliases", "trusted", "users"] {
        assert!(
            tables.iter().any(|t| t == table),
            "缺表 {table}：{tables:?}"
        );
    }
    let users: i64 = db.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
    assert_eq!(users, 1, "账号保留");
    let version: i64 = db.query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
        row.get(0)
    })?;
    assert_eq!(version, 8);
    drop(db);

    // 旧 alias 不迁移：resolve 404；新账号机器列表为空。
    let resp = resolve(&client, &base, "666").await?;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let token = register_user(&client, &base, "owner_a").await?;
    let list = list_machines(&client, &base, &token).await?;
    assert_eq!(list["machines"].as_array().map(Vec::len), Some(0));

    server.shutdown().await?;
    Ok(())
}

/// 删配置未登录查本机 ID：仅 access-key + 指纹即可读到老 alias
/// （老 ID 还能连，界面须显示它）；无 ID 返回 null；无密钥被拒；
/// 未登录改/清 ID 仍被拒（PUT 需 Bearer，不放宽）。
#[tokio::test]
async fn get_alias_by_fingerprint_without_login() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some(ACCESS_KEY)).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let ep = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let token = register_user(&client, &base, "owner_a").await?;
    report(&client, &base, &token, "fp-a", ep, "A机", json!([])).await?;

    // 未设 ID：null。
    let body: Value = client
        .get(format!("{base}/api/v1/machines/fp-a/alias"))
        .header("X-Access-Key", ACCESS_KEY)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(body["alias"], Value::Null);

    put_alias(&client, &base, &token, "fp-a", json!({ "alias": "666" })).await?;

    // 未登录（无 Bearer）凭密钥+指纹读到 666。
    let resp = client
        .get(format!("{base}/api/v1/machines/fp-a/alias"))
        .header("X-Access-Key", ACCESS_KEY)
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await?;
    assert_eq!(body["alias"], "666");

    // 无访问密钥被拒。
    let resp = client
        .get(format!("{base}/api/v1/machines/fp-a/alias"))
        .send()
        .await?;
    assert_ne!(resp.status(), StatusCode::OK, "无密钥不能查");

    // 未登录清 ID 仍被拒，666 还在。
    let resp = client
        .put(format!("{base}/api/v1/machines/fp-a/alias"))
        .header("X-Access-Key", ACCESS_KEY)
        .json(&json!({ "alias": null }))
        .send()
        .await?;
    assert_ne!(resp.status(), StatusCode::OK, "未登录不能清 ID");
    assert_eq!(
        resolve(&client, &base, "666").await?.status(),
        StatusCode::OK
    );

    server.shutdown().await?;
    Ok(())
}
