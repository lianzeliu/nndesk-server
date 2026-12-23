//! 自定义 ID（alias）全局唯一解析与服务端访问密钥（access-key）鉴权集成测试。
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

/// 辅助函数：初始化 rustls `ring` 加密后端并构造禁用系统代理的本地测试 HTTP 客户端。
fn test_http_client() -> Result<Client, reqwest::Error> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::builder().no_proxy().build()
}

/// 辅助函数：构造隔离临时目录的本地服务端配置（禁用内置中继，仅测 HTTP 层）。
fn test_server_config(data_dir: &TempDir, access_key: Option<&str>) -> ServerConfig {
    ServerConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir: data_dir.path().to_path_buf(),
        relay_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        public_relay_url: Some("https://relay.selfhosted.example".to_owned()),
        disable_embedded_relay: true,
        relay_quic_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        disable_relay_quic: true,
        relay_tls_cert: None,
        relay_tls_key: None,
        registration_mode: RegistrationMode::Open,
        invite_code: None,
        access_key: access_key.map(str::to_owned),
        heartbeat_ttl: Duration::from_secs(90),
        session_ttl: Duration::from_secs(3600),
        ..ServerConfig::default()
    }
}

/// 辅助函数：以最小合法 Argon2id 参数启动隔离测试服务。
async fn start_test_server(
    data_dir: &TempDir,
    access_key: Option<&str>,
) -> Result<RunningServer, Box<dyn std::error::Error>> {
    start_test_server_with_ttl(data_dir, access_key, Duration::from_secs(90)).await
}

/// 辅助函数：同 `start_test_server`，但可指定在线判定 `heartbeat_ttl`。
async fn start_test_server_with_ttl(
    data_dir: &TempDir,
    access_key: Option<&str>,
    heartbeat_ttl: Duration,
) -> Result<RunningServer, Box<dyn std::error::Error>> {
    let mut config = test_server_config(data_dir, access_key);
    config.heartbeat_ttl = heartbeat_ttl;
    let fast_params = PasswordHashParams {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
    };
    Ok(RunningServer::start_with_password_params(config, fast_params).await?)
}

/// 辅助函数：注册账号并返回 Bearer Token（可携带访问密钥头）。
async fn register_user(
    client: &Client,
    base: &str,
    username: &str,
    access_key: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut req = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": username, "password": "StrongPassword!123" }));
    if let Some(key) = access_key {
        req = req.header("X-Access-Key", key);
    }
    let resp = req.send().await?;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: Value = resp.json().await?;
    Ok(body["token"]
        .as_str()
        .ok_or("注册响应缺少 token")?
        .to_owned())
}

/// 辅助函数：为账号登记一台设备。
async fn register_device(
    client: &Client,
    base: &str,
    token: &str,
    endpoint_id: &str,
    access_key: Option<&str>,
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut req = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(token)
        .json(&json!({
            "endpoint_id": endpoint_id,
            "name": "测试主机",
            "os": "windows",
            "relay_url": "https://relay.selfhosted.example",
            "direct_addrs": ["192.168.1.10:12345"]
        }));
    if let Some(key) = access_key {
        req = req.header("X-Access-Key", key);
    }
    let resp = req.send().await?;
    assert_eq!(resp.status(), StatusCode::OK);
    Ok(resp.json().await?)
}

/// 验证自定义 ID 设置、免登录解析、大小写不敏感、全局唯一冲突、非法格式与清除。
#[tokio::test]
async fn alias_set_resolve_conflict_and_clear() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, None).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    let token_a = register_user(&client, &base, "owner_a", None).await?;
    let token_b = register_user(&client, &base, "owner_b", None).await?;
    let ep_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let ep_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let dev_a = register_device(&client, &base, &token_a, ep_a, None).await?;
    assert_eq!(dev_a["alias"], Value::Null);
    register_device(&client, &base, &token_b, ep_b, None).await?;

    // 1) 设置自定义 ID（混合大小写输入，规范化为小写存储）。
    let patch_resp = client
        .patch(format!("{base}/api/v1/devices/{ep_a}"))
        .bearer_auth(&token_a)
        .json(&json!({ "alias": "My-PC_1" }))
        .send()
        .await?;
    assert_eq!(patch_resp.status(), StatusCode::OK);
    let patched: Value = patch_resp.json().await?;
    assert_eq!(patched["alias"], "my-pc_1");

    // 2) 免登录解析（大小写不敏感），且不泄露 direct_addrs。
    let resolve_resp = client
        .get(format!("{base}/api/v1/resolve/MY-pc_1"))
        .send()
        .await?;
    assert_eq!(resolve_resp.status(), StatusCode::OK);
    let resolved: Value = resolve_resp.json().await?;
    assert_eq!(resolved["endpoint_id"], ep_a);
    assert_eq!(resolved["alias"], "my-pc_1");
    assert_eq!(resolved["name"], "测试主机");
    assert_eq!(resolved["os"], "windows");
    assert_eq!(resolved["online"], true);
    assert_eq!(resolved["relay_url"], "https://relay.selfhosted.example");
    assert!(resolved.get("direct_addrs").is_none());

    // 3) 另一账号设备抢同一 alias（大小写变体）必须 409。
    let conflict_resp = client
        .patch(format!("{base}/api/v1/devices/{ep_b}"))
        .bearer_auth(&token_b)
        .json(&json!({ "alias": "MY-PC_1" }))
        .send()
        .await?;
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);

    // 4) 非法 alias：首位为 0、含非法字符、超长，一律 400。
    for bad in ["0abc", "a b", "a.b", "aaaaaaaaaaaaaaaaaaaaa"] {
        let resp = client
            .patch(format!("{base}/api/v1/devices/{ep_a}"))
            .bearer_auth(&token_a)
            .json(&json!({ "alias": bad }))
            .send()
            .await?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "alias={bad}");
    }

    // 5) 1 位 alias 合法（首位非 0）。
    let one_char = client
        .patch(format!("{base}/api/v1/devices/{ep_b}"))
        .bearer_auth(&token_b)
        .json(&json!({ "alias": "7" }))
        .send()
        .await?;
    assert_eq!(one_char.status(), StatusCode::OK);

    // 6) 不存在的 alias 解析返回 404；格式非法返回 400。
    let missing = client
        .get(format!("{base}/api/v1/resolve/no-such-id"))
        .send()
        .await?;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let invalid = client
        .get(format!("{base}/api/v1/resolve/0bad"))
        .send()
        .await?;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

    // 7) 显式 null 清除 alias 后解析 404，设备视图 alias 回到 null。
    let clear_resp = client
        .patch(format!("{base}/api/v1/devices/{ep_a}"))
        .bearer_auth(&token_a)
        .json(&json!({ "alias": null }))
        .send()
        .await?;
    assert_eq!(clear_resp.status(), StatusCode::OK);
    let cleared: Value = clear_resp.json().await?;
    assert_eq!(cleared["alias"], Value::Null);
    let after_clear = client
        .get(format!("{base}/api/v1/resolve/my-pc_1"))
        .send()
        .await?;
    assert_eq!(after_clear.status(), StatusCode::NOT_FOUND);

    server.shutdown().await?;
    Ok(())
}

/// 验证访问密钥启用后：health 放行、其余 `/api/v1/*` 无/错密钥 403、对密钥放行，
/// 且同源 `/relay` 网关不被 HTTP 层误拦。
#[tokio::test]
async fn access_key_gates_api_but_not_health_or_relay() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some("s3cret-key")).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    // 1) 健康检查无密钥放行。
    let health = client.get(format!("{base}/api/v1/health")).send().await?;
    assert_eq!(health.status(), StatusCode::OK);

    // 2) 无密钥 / 错密钥调用注册接口一律 403。
    for key in [None, Some("wrong-key")] {
        let mut req = client
            .post(format!("{base}/api/v1/auth/register"))
            .json(&json!({ "username": "owner_a", "password": "StrongPassword!123" }));
        if let Some(key) = key {
            req = req.header("X-Access-Key", key);
        }
        let resp = req.send().await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    // 3) 带对密钥可正常注册、登记设备、设 alias。
    let token = register_user(&client, &base, "owner_a", Some("s3cret-key")).await?;
    let ep = "cccccccccccccccccccccccccccccccc";
    register_device(&client, &base, &token, ep, Some("s3cret-key")).await?;
    let patch_resp = client
        .patch(format!("{base}/api/v1/devices/{ep}"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "home-pc" }))
        .send()
        .await?;
    assert_eq!(patch_resp.status(), StatusCode::OK);

    // 4) 解析接口免登录但仍须带访问密钥。
    let no_key = client
        .get(format!("{base}/api/v1/resolve/home-pc"))
        .send()
        .await?;
    assert_eq!(no_key.status(), StatusCode::FORBIDDEN);
    let with_key = client
        .get(format!("{base}/api/v1/resolve/home-pc"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(with_key.status(), StatusCode::OK);
    let resolved: Value = with_key.json().await?;
    assert_eq!(resolved["endpoint_id"], ep);

    // 5) 同源 /relay 网关不被访问密钥中间件拦截（内置中继已禁用时上游不可达，
    //    返回 502/503 等网关错误均可，但绝不能是访问密钥的 403）。
    let relay_resp = client.get(format!("{base}/relay")).send().await?;
    assert_ne!(relay_resp.status(), StatusCode::FORBIDDEN);

    server.shutdown().await?;
    Ok(())
}

/// 验证强制更改自定义 ID：占用时普通 PATCH 409、弹窗验证码错误 403、
/// 验证码正确强制夺取成功且原设备 alias 被清除、跨账号 endpoint 404、未登录 401。
#[tokio::test]
async fn force_alias_steals_occupied_id_with_server_code() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some("s3cret-key")).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let key = Some("s3cret-key");

    let token_a = register_user(&client, &base, "owner_a", key).await?;
    let token_b = register_user(&client, &base, "owner_b", key).await?;
    let ep_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let ep_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    register_device(&client, &base, &token_a, ep_a, key).await?;
    register_device(&client, &base, &token_b, ep_b, key).await?;

    // A 先占用 home-pc。
    let patch_a = client
        .patch(format!("{base}/api/v1/devices/{ep_a}"))
        .bearer_auth(&token_a)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "home-pc" }))
        .send()
        .await?;
    assert_eq!(patch_a.status(), StatusCode::OK);

    // B 普通 PATCH 抢同一 ID 必须 409。
    let conflict = client
        .patch(format!("{base}/api/v1/devices/{ep_b}"))
        .bearer_auth(&token_b)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "home-pc" }))
        .send()
        .await?;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);

    // 未登录强制更改必须 401。
    let unauth = client
        .post(format!("{base}/api/v1/devices/{ep_b}/alias/force"))
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "home-pc", "access_key": "s3cret-key" }))
        .send()
        .await?;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 弹窗验证码错误（请求头密钥正确、请求体验证码错误）必须 403，且不夺取。
    let wrong_code = client
        .post(format!("{base}/api/v1/devices/{ep_b}/alias/force"))
        .bearer_auth(&token_b)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "home-pc", "access_key": "wrong-code" }))
        .send()
        .await?;
    assert_eq!(wrong_code.status(), StatusCode::FORBIDDEN);
    let still_a = client
        .get(format!("{base}/api/v1/resolve/home-pc"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    let still_a_body: Value = still_a.json().await?;
    assert_eq!(still_a_body["endpoint_id"], ep_a);

    // 验证码正确（alias 大小写变体）强制夺取成功，返回 B 的设备视图。
    let forced = client
        .post(format!("{base}/api/v1/devices/{ep_b}/alias/force"))
        .bearer_auth(&token_b)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "HOME-PC", "access_key": "s3cret-key" }))
        .send()
        .await?;
    assert_eq!(forced.status(), StatusCode::OK);
    let forced_body: Value = forced.json().await?;
    assert_eq!(forced_body["endpoint_id"], ep_b);
    assert_eq!(forced_body["alias"], "home-pc");

    // 解析现在指向 B；A 的设备 alias 已被清除。
    let resolved = client
        .get(format!("{base}/api/v1/resolve/home-pc"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    let resolved_body: Value = resolved.json().await?;
    assert_eq!(resolved_body["endpoint_id"], ep_b);
    let list_a = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token_a)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    let list_a_body: Value = list_a.json().await?;
    assert_eq!(list_a_body["devices"][0]["alias"], Value::Null);

    // 验证码正确但 endpoint 不在自己账号名下必须 404。
    let cross_account = client
        .post(format!("{base}/api/v1/devices/{ep_a}/alias/force"))
        .bearer_auth(&token_b)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "other-id", "access_key": "s3cret-key" }))
        .send()
        .await?;
    assert_eq!(cross_account.status(), StatusCode::NOT_FOUND);

    server.shutdown().await?;
    Ok(())
}

/// 验证服务端未配置访问密钥时强制更改未启用：一律 403 并说明原因。
#[tokio::test]
async fn force_alias_disabled_without_access_key() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, None).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    let token = register_user(&client, &base, "owner_a", None).await?;
    let ep = "cccccccccccccccccccccccccccccccc";
    register_device(&client, &base, &token, ep, None).await?;

    let resp = client
        .post(format!("{base}/api/v1/devices/{ep}/alias/force"))
        .bearer_auth(&token)
        .json(&json!({ "alias": "home-pc", "access_key": "anything" }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body: Value = resp.json().await?;
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("未启用强制更改"),
        "403 应说明未启用强制更改：{body}"
    );

    server.shutdown().await?;
    Ok(())
}

/// 验证免登录设置自定义 ID：无账号直接绑定新 endpoint（建无主行）并可解析、
/// 占用冲突 409、验证码错误 403、强制转移成功、已绑账号设备可改且归属不变。
#[tokio::test]
async fn bind_alias_without_login() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some("s3cret-key")).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let ep_new = "dddddddddddddddddddddddddddddddd";
    let ep_other = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

    // 1) 不登录、不带访问密钥头：中间件 403。
    let no_key = client
        .post(format!("{base}/api/v1/devices/{ep_new}/alias/bind"))
        .json(&json!({ "alias": "office-pc", "name": "办公室", "os": "windows" }))
        .send()
        .await?;
    assert_eq!(no_key.status(), StatusCode::FORBIDDEN);

    // 2) 带访问密钥免登录绑定不存在的 endpoint：建无主行并可解析。
    let bind = client
        .post(format!("{base}/api/v1/devices/{ep_new}/alias/bind"))
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "Office-PC", "name": "办公室", "os": "windows" }))
        .send()
        .await?;
    assert_eq!(bind.status(), StatusCode::OK);
    let bound: Value = bind.json().await?;
    assert_eq!(bound["alias"], "office-pc");
    assert_eq!(bound["name"], "办公室");
    let resolved: Value = client
        .get(format!("{base}/api/v1/resolve/office-pc"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(resolved["endpoint_id"], ep_new);

    // 3) 另一 endpoint 普通绑定同一 ID 必须 409。
    let conflict = client
        .post(format!("{base}/api/v1/devices/{ep_other}/alias/bind"))
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "office-pc" }))
        .send()
        .await?;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);

    // 4) 强制验证码错误 403，且不转移。
    let wrong = client
        .post(format!("{base}/api/v1/devices/{ep_other}/alias/bind"))
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "office-pc", "force_access_key": "wrong" }))
        .send()
        .await?;
    assert_eq!(wrong.status(), StatusCode::FORBIDDEN);
    let still: Value = client
        .get(format!("{base}/api/v1/resolve/office-pc"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(still["endpoint_id"], ep_new);

    // 5) 强制验证码正确：转移到 ep_other，原行 alias 被清除。
    let forced = client
        .post(format!("{base}/api/v1/devices/{ep_other}/alias/bind"))
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "office-pc", "force_access_key": "s3cret-key" }))
        .send()
        .await?;
    assert_eq!(forced.status(), StatusCode::OK);
    let moved: Value = client
        .get(format!("{base}/api/v1/resolve/office-pc"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(moved["endpoint_id"], ep_other);

    // 6) 已绑账号的设备免登录改 ID：允许，且仍在账号设备列表中（归属不变）。
    let token = register_user(&client, &base, "owner_a", Some("s3cret-key")).await?;
    let ep_owned = "ffffffffffffffffffffffffffffffff";
    register_device(&client, &base, &token, ep_owned, Some("s3cret-key")).await?;
    let rebind = client
        .post(format!("{base}/api/v1/devices/{ep_owned}/alias/bind"))
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "home-pc" }))
        .send()
        .await?;
    assert_eq!(rebind.status(), StatusCode::OK);
    let list: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    let owned = list["devices"]
        .as_array()
        .and_then(|ds| ds.iter().find(|d| d["endpoint_id"] == ep_owned))
        .expect("账号设备列表应仍包含该设备");
    assert_eq!(owned["alias"], "home-pc");

    server.shutdown().await?;
    Ok(())
}

/// 验证服务端未配置访问密钥时免登录绑定未启用（403），与强制更改同一安全底线。
#[tokio::test]
async fn bind_alias_disabled_without_access_key() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, None).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    let resp = client
        .post(format!(
            "{base}/api/v1/devices/dddddddddddddddddddddddddddddddd/alias/bind"
        ))
        .json(&json!({ "alias": "office-pc" }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body: Value = resp.json().await?;
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("未启用免登录设置ID"),
        "403 应说明未启用免登录设置ID：{body}"
    );

    server.shutdown().await?;
    Ok(())
}

/// 验证免登录心跳：无主行离线后心跳恢复在线、无/错密钥 403、不存在则创建无主行，
/// 已绑账号设备同样可免登录心跳。
#[tokio::test]
async fn anonymous_heartbeat_restores_online() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    // ttl 压到 1 秒：绑定后稍等即可观察离线→心跳→在线的完整翻转。
    let server =
        start_test_server_with_ttl(&dir, Some("s3cret-key"), Duration::from_secs(1)).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let ep = "dddddddddddddddddddddddddddddddd";

    // 免登录绑定建无主行。
    let bind = client
        .post(format!("{base}/api/v1/devices/{ep}/alias/bind"))
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "office-pc", "name": "办公室", "os": "windows" }))
        .send()
        .await?;
    assert_eq!(bind.status(), StatusCode::OK);

    // 等 last_seen 过期，解析应显示离线。
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let offline: Value = client
        .get(format!("{base}/api/v1/resolve/office-pc"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(offline["online"], false);

    // 无密钥 / 错密钥心跳一律 403（中间件拦截）。
    for key in [None, Some("wrong-key")] {
        let mut req = client.post(format!("{base}/api/v1/devices/{ep}/heartbeat"));
        if let Some(key) = key {
            req = req.header("X-Access-Key", key);
        }
        let resp = req.send().await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    // 带密钥免登录心跳成功，返回视图 online=true，解析随之恢复在线。
    let beat = client
        .post(format!("{base}/api/v1/devices/{ep}/heartbeat"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(beat.status(), StatusCode::OK);
    let beat_body: Value = beat.json().await?;
    assert_eq!(beat_body["endpoint_id"], ep);
    assert_eq!(beat_body["online"], true);
    let online: Value = client
        .get(format!("{base}/api/v1/resolve/office-pc"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(online["online"], true);

    // 不存在的 endpoint 带密钥心跳创建无主 host 行（新配置未登录也要注册接管）。
    let missing_ep = "99999999999999999999999999999999";
    let resp = client
        .post(format!("{base}/api/v1/devices/{missing_ep}/heartbeat"))
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "name": "新主机", "os": "windows" }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);

    // 已绑账号的设备免登录心跳同样成功，账号列表里在线。
    let token = register_user(&client, &base, "owner_a", Some("s3cret-key")).await?;
    let ep_owned = "ffffffffffffffffffffffffffffffff";
    register_device(&client, &base, &token, ep_owned, Some("s3cret-key")).await?;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let beat_owned = client
        .post(format!("{base}/api/v1/devices/{ep_owned}/heartbeat"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(beat_owned.status(), StatusCode::OK);
    let list: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    let owned = list["devices"]
        .as_array()
        .and_then(|ds| ds.iter().find(|d| d["endpoint_id"] == ep_owned))
        .expect("账号设备列表应包含该设备");
    assert_eq!(owned["online"], true);

    server.shutdown().await?;
    Ok(())
}

/// 验证服务端未配置访问密钥时免登录心跳未启用（403），与免登录绑定同一安全底线。
#[tokio::test]
async fn anonymous_heartbeat_disabled_without_access_key() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, None).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    let resp = client
        .post(format!(
            "{base}/api/v1/devices/dddddddddddddddddddddddddddddddd/heartbeat"
        ))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body: Value = resp.json().await?;
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("未启用免登录心跳"),
        "403 应说明未启用免登录心跳：{body}"
    );

    server.shutdown().await?;
    Ok(())
}

/// 验证免登录 bind 设了 alias 的机器之后登录自己账号登记同一 endpoint 不出 bug：
/// alias 不丢失、解析与在线判定正常、登录态 PATCH 改 alias 不冲突、
/// 账号列表含该设备且 alias 正确、不产生重复行（旧 alias 不残留解析）。
#[tokio::test]
async fn bind_then_login_register_same_endpoint() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some("s3cret-key")).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let ep = "dddddddddddddddddddddddddddddddd";

    // 1) 未登录先 bind alias（建无主行）。
    let bind = client
        .post(format!("{base}/api/v1/devices/{ep}/alias/bind"))
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "office-pc", "name": "办公室", "os": "windows" }))
        .send()
        .await?;
    assert_eq!(bind.status(), StatusCode::OK);

    // 2) 之后注册账号并登记同一 endpoint。
    let token = register_user(&client, &base, "owner_a", Some("s3cret-key")).await?;
    let registered = register_device(&client, &base, &token, ep, Some("s3cret-key")).await?;
    assert_eq!(registered["alias"], "office-pc", "登记后 alias 不应丢失");

    // 3) resolve 仍返回该 alias，指向同一 endpoint，在线判定正常。
    let resolved: Value = client
        .get(format!("{base}/api/v1/resolve/office-pc"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(resolved["endpoint_id"], ep);
    assert_eq!(resolved["alias"], "office-pc");
    assert_eq!(resolved["online"], true);

    // 4) 账号设备列表含该设备且 alias 正确、只出现一次。
    let list: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    let matches: Vec<&Value> = list["devices"]
        .as_array()
        .map(|ds| ds.iter().filter(|d| d["endpoint_id"] == ep).collect())
        .unwrap_or_default();
    assert_eq!(matches.len(), 1, "账号列表不应出现重复行");
    assert_eq!(matches[0]["alias"], "office-pc");
    assert_eq!(matches[0]["online"], true);

    // 5) 登录态 PATCH 改 alias 成功不冲突；旧 alias 不再解析（无残留无主行）。
    let patch = client
        .patch(format!("{base}/api/v1/devices/{ep}"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "office-pc-2" }))
        .send()
        .await?;
    assert_eq!(patch.status(), StatusCode::OK);
    let patched: Value = patch.json().await?;
    assert_eq!(patched["alias"], "office-pc-2");
    let old = client
        .get(format!("{base}/api/v1/resolve/office-pc"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(old.status(), StatusCode::NOT_FOUND, "旧 alias 不应残留解析");
    let new_resolved: Value = client
        .get(format!("{base}/api/v1/resolve/office-pc-2"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(new_resolved["endpoint_id"], ep);
    assert_eq!(new_resolved["online"], true);

    // 6) 再次登记同一 endpoint（模拟每次登录心跳登记）alias 保持不变。
    let again = register_device(&client, &base, &token, ep, Some("s3cret-key")).await?;
    assert_eq!(again["alias"], "office-pc-2");

    server.shutdown().await?;
    Ok(())
}

/// 验证删除带 alias 的账号设备（模拟登出清理）后降级为无主行、ID 仍可解析；
/// 无 alias 的设备删除后真删（resolve/重复删除均 404），且降级行不出现在账号列表。
#[tokio::test]
async fn delete_device_with_alias_keeps_resolvable_ownerless_row()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some("s3cret-key")).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let token = register_user(&client, &base, "logout_owner", Some("s3cret-key")).await?;

    // 1) 带 alias 的设备：绑定后删除（登出清理），resolve 仍成功。
    let ep = "cccccccccccccccccccccccccccccccc";
    register_device(&client, &base, &token, ep, Some("s3cret-key")).await?;
    let patch = client
        .patch(format!("{base}/api/v1/devices/{ep}"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "jiali2" }))
        .send()
        .await?;
    assert_eq!(patch.status(), StatusCode::OK);
    let del = client
        .delete(format!("{base}/api/v1/devices/{ep}"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(del.status(), StatusCode::OK);
    let resolved_resp = client
        .get(format!("{base}/api/v1/resolve/jiali2"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(
        resolved_resp.status(),
        StatusCode::OK,
        "登出删除后自定义 ID 应仍可解析"
    );
    let resolved: Value = resolved_resp.json().await?;
    assert_eq!(resolved["endpoint_id"], ep);
    assert_eq!(resolved["name"], "测试主机");

    // 降级后的无主行不再出现在账号设备列表，重复删除严格 404。
    let list: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    let devices = list["devices"].as_array().ok_or("设备列表格式错误")?;
    assert!(
        devices.iter().all(|d| d["endpoint_id"] != ep),
        "降级无主行不应出现在账号列表"
    );
    let del_again = client
        .delete(format!("{base}/api/v1/devices/{ep}"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(del_again.status(), StatusCode::NOT_FOUND);

    // 2) 无 alias 的设备：删除后真删，再删 404。
    let ep_plain = "dddddddddddddddddddddddddddddddd";
    register_device(&client, &base, &token, ep_plain, Some("s3cret-key")).await?;
    let del_plain = client
        .delete(format!("{base}/api/v1/devices/{ep_plain}"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(del_plain.status(), StatusCode::OK);
    let del_plain_again = client
        .delete(format!("{base}/api/v1/devices/{ep_plain}"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(del_plain_again.status(), StatusCode::NOT_FOUND);

    server.shutdown().await?;
    Ok(())
}

/// 回归：删配置重生成新主机未登录账号，免登录心跳带指纹接管旧主机
/// （旧主机刚注册仍在线、未过离线 TTL 也立即接管），
/// 旧自定义 ID 转给新 endpoint，手机按旧 ID 解析到新机。
#[tokio::test]
async fn anonymous_heartbeat_takeover_transfers_alias() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some("s3cret-key")).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let fp = "a".repeat(64);
    let old_ep = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let new_ep = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    // 旧主机：账号注册带指纹 + 绑自定义 ID。
    let token = register_user(&client, &base, "owner_b", Some("s3cret-key")).await?;
    let resp = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({
            "endpoint_id": old_ep, "name": "A006", "os": "windows", "role": "host",
            "machine_fingerprint": fp
        }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = client
        .post(format!("{base}/api/v1/devices/{old_ep}/alias/bind"))
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "111", "name": "A006", "os": "windows" }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);

    // 新主机删配置重生成：未登录，免登录心跳带同指纹。
    let resp = client
        .post(format!("{base}/api/v1/devices/{new_ep}/heartbeat"))
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({
            "name": "A006", "os": "windows",
            "relay_url": "http://zeliu.goip.de:21116",
            "direct_addrs": ["192.168.1.238:12345"],
            "machine_fingerprint": fp
        }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);

    // 按旧 ID 解析必须拿到新 endpoint 且在线。
    let resolved: Value = client
        .get(format!("{base}/api/v1/resolve/111"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(resolved["endpoint_id"], new_ep);
    assert_eq!(resolved["online"], true);

    // 接管同事务删旧行：立刻拉列表旧机就不在（新机未登录暂为无主行，
    // 登录同步收养后进账号列表，只剩新机带旧 ID）。
    let resp = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({
            "endpoint_id": new_ep, "name": "A006", "os": "windows", "role": "host",
            "machine_fingerprint": fp
        }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let list: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    let devices = list["devices"].as_array().ok_or("设备列表格式错误")?;
    assert!(
        devices.iter().all(|d| d["endpoint_id"] != old_ep),
        "接管后立刻拉列表旧机应消失"
    );
    assert!(
        devices
            .iter()
            .any(|d| d["endpoint_id"] == new_ep && d["alias"] == "111"),
        "列表应只剩新机且带旧 ID"
    );

    server.shutdown().await?;
    Ok(())
}

/// 辅助：账号注册带指纹的 host 设备。
async fn register_host_with_fingerprint(
    client: &Client,
    base: &str,
    token: &str,
    endpoint_id: &str,
    fingerprint: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut body = json!({
        "endpoint_id": endpoint_id, "name": "A006", "os": "windows", "role": "host"
    });
    if let Some(fp) = fingerprint {
        body["machine_fingerprint"] = json!(fp);
    }
    let resp = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(token)
        .header("X-Access-Key", "s3cret-key")
        .json(&body)
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    Ok(())
}

/// 辅助：免登录给 endpoint 绑定自定义 ID。
async fn bind_alias_anonymous(
    client: &Client,
    base: &str,
    endpoint_id: &str,
    alias: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client
        .post(format!("{base}/api/v1/devices/{endpoint_id}/alias/bind"))
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": alias, "name": "A006", "os": "windows" }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    Ok(())
}

/// 辅助：免登录心跳（带指纹）。
async fn heartbeat_anonymous_with_fingerprint(
    client: &Client,
    base: &str,
    endpoint_id: &str,
    fingerprint: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client
        .post(format!("{base}/api/v1/devices/{endpoint_id}/heartbeat"))
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({
            "name": "A006", "os": "windows",
            "relay_url": "http://zeliu.goip.de:21116",
            "direct_addrs": ["192.168.1.238:12345"],
            "machine_fingerprint": fingerprint
        }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK, "免登录心跳接管不应报错");
    Ok(())
}

/// 辅助：按自定义 ID 解析并断言拿到期望 endpoint。
async fn assert_resolve_endpoint(
    client: &Client,
    base: &str,
    alias: &str,
    expected_endpoint: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let resolved: Value = client
        .get(format!("{base}/api/v1/resolve/{alias}"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(resolved["endpoint_id"], expected_endpoint);
    Ok(())
}

/// 辅助：直连测试库复制一行设备为同 endpoint 无主行（构造历史分裂状态：
/// 账号行 + 无主重复行），可指定无主行 alias 与指纹。
fn insert_ownerless_duplicate(
    dir: &TempDir,
    endpoint_id: &str,
    alias: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let conn = rusqlite::Connection::open(dir.path().join("nndesk-server.db"))?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute(
        "INSERT INTO devices (
            user_id, endpoint_id, name, alias, os, role, favorite, wol_mac,
            wol_broadcast, relay_url, direct_addrs_json, last_seen_at,
            created_at, updated_at, latency_ms, machine_fingerprint
         )
         SELECT NULL, endpoint_id, name, ?2, os, role, 0, wol_mac,
                wol_broadcast, relay_url, direct_addrs_json, last_seen_at,
                created_at, updated_at, latency_ms, NULL
         FROM devices WHERE endpoint_id = ?1 AND user_id IS NOT NULL",
        rusqlite::params![endpoint_id, alias],
    )?;
    Ok(())
}

/// 回归：旧主机刚心跳在线（离线 TTL 内）就删配置重登录，新身份同指纹
/// 登录注册应立即接管转移旧 ID、删旧记录，不等旧记录离线。
#[tokio::test]
async fn online_old_host_login_register_takeover_immediate()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some("s3cret-key")).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let fp = "b".repeat(64);
    let old_ep = "c".repeat(32);
    let new_ep = "d".repeat(32);
    let controller_ep = "e".repeat(32);

    let token = register_user(&client, &base, "owner_online", Some("s3cret-key")).await?;
    register_host_with_fingerprint(&client, &base, &token, &old_ep, Some(&fp)).await?;
    bind_alias_anonymous(&client, &base, &old_ep, "444").await?;
    // 旧主机刚心跳，仍在 30 秒离线 TTL 内显示在线。
    let resp = client
        .post(format!("{base}/api/v1/devices/heartbeat"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "endpoint_id": old_ep, "machine_fingerprint": fp }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);

    // 删配置重生成新身份后重新登录注册（同账号、同指纹、同 role）。
    register_host_with_fingerprint(&client, &base, &token, &new_ep, Some(&fp)).await?;

    // 旧 ID 立即转移，resolve 拿到新 endpoint；旧记录已删。
    assert_resolve_endpoint(&client, &base, "444", &new_ep).await?;
    let list: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    let devices = list["devices"].as_array().ok_or("设备列表格式错误")?;
    assert!(
        devices.iter().all(|d| d["endpoint_id"] != old_ep.as_str()),
        "旧身份记录应立即删除，不等离线"
    );
    assert!(
        devices
            .iter()
            .any(|d| d["endpoint_id"] == new_ep.as_str() && d["alias"] == "444"),
        "立刻拉列表应只剩新机且带旧 ID，不等心跳周期/离线 TTL"
    );

    // 同机 controller 双身份同指纹不同 role，不能误删 host 新记录。
    let resp = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({
            "endpoint_id": controller_ep, "name": "A006", "os": "windows",
            "role": "controller", "machine_fingerprint": fp
        }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_resolve_endpoint(&client, &base, "444", &new_ep).await?;

    server.shutdown().await?;
    Ok(())
}

/// 回归：旧账号行带指纹无 alias、alias 挂同 old endpoint 无主重复行
/// （历史分裂），新主机免登录心跳接管后旧 ID 应转到新 endpoint，
/// 无主残留行一并删除。
#[tokio::test]
async fn takeover_alias_on_ownerless_duplicate_row() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some("s3cret-key")).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let fp = "c".repeat(64);
    let old_ep = "a1".repeat(16);
    let new_ep = "b2".repeat(16);

    let token = register_user(&client, &base, "owner_split", Some("s3cret-key")).await?;
    register_host_with_fingerprint(&client, &base, &token, &old_ep, Some(&fp)).await?;
    bind_alias_anonymous(&client, &base, &old_ep, "222").await?;
    // 构造分裂：alias 从账号行挪到同 endpoint 无主行（无主行无指纹）。
    {
        let conn = rusqlite::Connection::open(dir.path().join("nndesk-server.db"))?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute(
            "UPDATE devices SET alias = NULL WHERE endpoint_id = ?1",
            rusqlite::params![old_ep],
        )?;
    }
    insert_ownerless_duplicate(&dir, &old_ep, Some("222"))?;

    heartbeat_anonymous_with_fingerprint(&client, &base, &new_ep, &fp).await?;
    assert_resolve_endpoint(&client, &base, "222", &new_ep).await?;

    let conn = rusqlite::Connection::open(dir.path().join("nndesk-server.db"))?;
    let old_rows: i64 = conn.query_row(
        "SELECT COUNT(*) FROM devices WHERE endpoint_id = ?1",
        rusqlite::params![old_ep],
        |row| row.get(0),
    )?;
    assert_eq!(old_rows, 0, "旧 endpoint 账号行与无主重复行应全删");

    server.shutdown().await?;
    Ok(())
}

/// 回归：新 endpoint 同时有账号行 + 无主行双行时接管转移 alias 只写
/// 一行，不撞 alias 唯一索引整事务回滚。
#[tokio::test]
async fn takeover_new_endpoint_double_rows_no_conflict() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some("s3cret-key")).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let fp = "d".repeat(64);
    let old_ep = "c3".repeat(16);
    let new_ep = "d4".repeat(16);

    let token = register_user(&client, &base, "owner_double", Some("s3cret-key")).await?;
    register_host_with_fingerprint(&client, &base, &token, &old_ep, Some(&fp)).await?;
    bind_alias_anonymous(&client, &base, &old_ep, "333").await?;
    // 新身份先登录注册（暂未上报指纹）+ 历史无主重复行，形成双行。
    register_host_with_fingerprint(&client, &base, &token, &new_ep, None).await?;
    insert_ownerless_duplicate(&dir, &new_ep, None)?;

    heartbeat_anonymous_with_fingerprint(&client, &base, &new_ep, &fp).await?;
    assert_resolve_endpoint(&client, &base, "333", &new_ep).await?;

    let conn = rusqlite::Connection::open(dir.path().join("nndesk-server.db"))?;
    let alias_rows: i64 = conn.query_row(
        "SELECT COUNT(*) FROM devices WHERE lower(alias) = '333'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(alias_rows, 1, "alias 只应写到新 endpoint 的一行");

    server.shutdown().await?;
    Ok(())
}

/// 回归：新身份 host 行是免登录心跳建的无主行，桌面登录注册的是同机
/// controller，改本机 ID 时 PATCH 查不到账号行报「未找到当前账号下的
/// 设备」。凭同机指纹证明收养无主行后 PATCH 设 666 应成功且行归账号；
/// 无指纹证明的他人账号不能抢占收养。
#[tokio::test]
async fn patch_alias_adopts_ownerless_host_with_fingerprint_proof()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some("s3cret-key")).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let fp = "e".repeat(64);
    let host_ep = "e5".repeat(16);
    let controller_ep = "f6".repeat(16);

    // host 新身份未登录：免登录心跳建无主行（带指纹）。
    heartbeat_anonymous_with_fingerprint(&client, &base, &host_ep, &fp).await?;

    // 他人账号无同指纹设备、无请求指纹：不能抢占收养，照旧 404。
    let stranger = register_user(&client, &base, "stranger", Some("s3cret-key")).await?;
    let resp = client
        .patch(format!("{base}/api/v1/devices/{host_ep}"))
        .bearer_auth(&stranger)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "666" }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND, "无指纹证明不应收养");

    // 本人登录：注册同机 controller（同指纹），host 行仍无主。
    let token = register_user(&client, &base, "owner_adopt", Some("s3cret-key")).await?;
    let resp = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({
            "endpoint_id": controller_ep, "name": "A006", "os": "windows",
            "role": "controller", "machine_fingerprint": fp
        }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);

    // 桌面改本机 ID 填 666：收养无主 host 行后设 ID 成功。
    let resp = client
        .patch(format!("{base}/api/v1/devices/{host_ep}"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "666" }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK, "收养后 PATCH 设 ID 应成功");
    assert_resolve_endpoint(&client, &base, "666", &host_ep).await?;

    // 行已归属账号：立刻拉列表有新机带 666。
    let list: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    let devices = list["devices"].as_array().ok_or("设备列表格式错误")?;
    assert!(
        devices
            .iter()
            .any(|d| d["endpoint_id"] == host_ep.as_str() && d["alias"] == "666"),
        "收养后列表应有新机带旧/新 ID"
    );

    server.shutdown().await?;
    Ok(())
}

/// 回归：请求带本机指纹与无主行一致也可收养；强制设 ID 凭服务器
/// 验证码收养无主行（手动重设兜底）。
#[tokio::test]
async fn patch_and_force_alias_adopt_ownerless_host() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some("s3cret-key")).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let fp = "f".repeat(64);
    let host_ep = "a7".repeat(16);
    let host2_ep = "b8".repeat(16);

    let token = register_user(&client, &base, "owner_adopt2", Some("s3cret-key")).await?;

    // 请求指纹证明：账号下暂无同指纹设备，PATCH 带指纹收养。
    heartbeat_anonymous_with_fingerprint(&client, &base, &host_ep, &fp).await?;
    let resp = client
        .patch(format!("{base}/api/v1/devices/{host_ep}"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "777", "machine_fingerprint": fp }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_resolve_endpoint(&client, &base, "777", &host_ep).await?;

    // 强制路径：无指纹证明，凭服务器验证码收养无主行并设 ID。
    heartbeat_anonymous_with_fingerprint(&client, &base, &host2_ep, &"1".repeat(64)).await?;
    let resp = client
        .post(format!("{base}/api/v1/devices/{host2_ep}/alias/force"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "888", "access_key": "s3cret-key" }))
        .send()
        .await?;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "验证码强制设 ID 应收养无主行"
    );
    assert_resolve_endpoint(&client, &base, "888", &host2_ep).await?;

    server.shutdown().await?;
    Ok(())
}

/// 辅助：按指定机名/OS/角色/指纹登记设备（带访问密钥头）。
#[allow(clippy::too_many_arguments)]
async fn register_named_device(
    client: &Client,
    base: &str,
    token: &str,
    endpoint_id: &str,
    name: &str,
    os: &str,
    role: &str,
    fingerprint: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut body = json!({
        "endpoint_id": endpoint_id, "name": name, "os": os, "role": role
    });
    if let Some(fp) = fingerprint {
        body["machine_fingerprint"] = json!(fp);
    }
    let resp = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(token)
        .header("X-Access-Key", "s3cret-key")
        .json(&body)
        .send()
        .await?;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "登记设备 {endpoint_id} 应成功"
    );
    Ok(())
}

/// 辅助：登录态 PATCH 设置自定义 ID。
async fn patch_alias(
    client: &Client,
    base: &str,
    token: &str,
    endpoint_id: &str,
    alias: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client
        .patch(format!("{base}/api/v1/devices/{endpoint_id}"))
        .bearer_auth(token)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": alias }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK, "PATCH alias {alias} 应成功");
    Ok(())
}

/// 辅助：拉取账号设备列表 JSON。
async fn get_device_list(
    client: &Client,
    base: &str,
    token: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    let list: Value = client
        .get(format!("{base}/api/v1/devices?include_controllers=true"))
        .bearer_auth(token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?
        .json()
        .await?;
    Ok(list)
}

/// 辅助：列表中某 endpoint 的 alias（不在列表返回 None 外层）。
fn list_alias_of<'a>(list: &'a Value, endpoint_id: &str) -> Option<&'a Value> {
    list["devices"]
        .as_array()?
        .iter()
        .find(|d| d["endpoint_id"] == endpoint_id)
        .map(|d| &d["alias"])
}

/// 辅助：按自定义 ID 解析并返回状态码。
async fn resolve_status(
    client: &Client,
    base: &str,
    alias: &str,
) -> Result<StatusCode, Box<dyn std::error::Error>> {
    let resp = client
        .get(format!("{base}/api/v1/resolve/{alias}"))
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    Ok(resp.status())
}

/// 辅助：直连测试库统计某 endpoint 的设备行数（账号行 + 无主行）。
fn count_endpoint_rows(
    dir: &TempDir,
    endpoint_id: &str,
) -> Result<i64, Box<dyn std::error::Error>> {
    let conn = rusqlite::Connection::open(dir.path().join("nndesk-server.db"))?;
    conn.busy_timeout(Duration::from_secs(5))?;
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM devices WHERE endpoint_id = ?1",
        rusqlite::params![endpoint_id],
        |row| row.get(0),
    )?)
}

/// 辅助：直连测试库把某 endpoint 的 last_seen_at 拨到过去（SQLite 时间修饰符）。
fn backdate_last_seen(
    dir: &TempDir,
    endpoint_id: &str,
    modifier: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let conn = rusqlite::Connection::open(dir.path().join("nndesk-server.db"))?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute(
        "UPDATE devices
         SET last_seen_at = strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now', ?2)
         WHERE endpoint_id = ?1",
        rusqlite::params![endpoint_id, modifier],
    )?;
    Ok(())
}

/// 辅助：直连测试库给某 endpoint 补写主板指纹（构造历史同指纹重复行，
/// 正常注册路径会同指纹接管删旧行，绕不过去只能直写）。
fn set_db_fingerprint(
    dir: &TempDir,
    endpoint_id: &str,
    fingerprint: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let conn = rusqlite::Connection::open(dir.path().join("nndesk-server.db"))?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute(
        "UPDATE devices SET machine_fingerprint = ?2 WHERE endpoint_id = ?1",
        rusqlite::params![endpoint_id, fingerprint],
    )?;
    Ok(())
}

/// 回归（审计 1）：列表 alias 继承只认同 endpoint / 同主板指纹，
/// 不得按机名 + OS 匹配——同名主控行/无主行的 ID 不能张冠李戴到同名主机；
/// 同指纹主控行的 ID 仍应继承显示到同机主机行。
#[tokio::test]
async fn list_alias_inheritance_requires_same_endpoint_or_fingerprint()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some("s3cret-key")).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let token = register_user(&client, &base, "owner_alias_list", Some("s3cret-key")).await?;

    // 同名同 OS：主机无 alias，同名主控行 alias 101、同名无主行 alias 102。
    let host_same_name = "a1".repeat(16);
    let ctrl_same_name = "a2".repeat(16);
    let orphan_same_name = "a3".repeat(16);
    register_named_device(
        &client,
        &base,
        &token,
        &host_same_name,
        "DESKTOP-ABC",
        "windows",
        "host",
        None,
    )
    .await?;
    register_named_device(
        &client,
        &base,
        &token,
        &ctrl_same_name,
        "DESKTOP-ABC",
        "windows",
        "controller",
        None,
    )
    .await?;
    patch_alias(&client, &base, &token, &ctrl_same_name, "101").await?;
    let resp = client
        .post(format!(
            "{base}/api/v1/devices/{orphan_same_name}/alias/bind"
        ))
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "102", "name": "DESKTOP-ABC", "os": "windows" }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);

    // 同指纹：主机无 alias，同机主控行（机名不同）alias 103。
    let fp = "a".repeat(64);
    let host_fp = "a4".repeat(16);
    let ctrl_fp = "a5".repeat(16);
    register_named_device(
        &client,
        &base,
        &token,
        &host_fp,
        "FP-PC",
        "windows",
        "host",
        Some(&fp),
    )
    .await?;
    register_named_device(
        &client,
        &base,
        &token,
        &ctrl_fp,
        "FP-PC-CTRL",
        "windows",
        "controller",
        Some(&fp),
    )
    .await?;
    patch_alias(&client, &base, &token, &ctrl_fp, "103").await?;

    let list = get_device_list(&client, &base, &token).await?;
    assert_eq!(
        list_alias_of(&list, &host_same_name),
        Some(&Value::Null),
        "同名同 OS 的主控/无主行 ID 不得继承到同名主机"
    );
    assert_eq!(
        list_alias_of(&list, &host_fp),
        Some(&json!("103")),
        "同主板指纹主控行的 ID 应继承显示到同机主机"
    );

    server.shutdown().await?;
    Ok(())
}

/// 回归（审计 2）：DELETE 区分登出清理与用户删除。缺省（登出清理）降级无主行、
/// ID 仍可解析；`?purge=true`（UI 主动删除）账号行 + 无主行一并真删、ID 不可解析。
/// purge 仍须账号归属证明，跨账号 404；非法 purge 值 400 且不删。
#[tokio::test]
async fn delete_purge_removes_ownerless_row_logout_delete_keeps_alias()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some("s3cret-key")).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let token = register_user(&client, &base, "owner_purge", Some("s3cret-key")).await?;
    let stranger = register_user(&client, &base, "stranger_purge", Some("s3cret-key")).await?;

    // purge：账号行 alias 201 + 无主重复行 alias 202，一并真删。
    let ep_purge = "b1".repeat(16);
    register_named_device(
        &client, &base, &token, &ep_purge, "PURGE-PC", "windows", "host", None,
    )
    .await?;
    patch_alias(&client, &base, &token, &ep_purge, "201").await?;
    insert_ownerless_duplicate(&dir, &ep_purge, Some("202"))?;

    let resp = client
        .delete(format!("{base}/api/v1/devices/{ep_purge}?purge=true"))
        .bearer_auth(&stranger)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "跨账号 purge 必须 404"
    );
    assert_eq!(resolve_status(&client, &base, "201").await?, StatusCode::OK);

    let resp = client
        .delete(format!("{base}/api/v1/devices/{ep_purge}?purge=banana"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "非法 purge 值必须 400"
    );
    assert_eq!(resolve_status(&client, &base, "201").await?, StatusCode::OK);

    let resp = client
        .delete(format!("{base}/api/v1/devices/{ep_purge}?purge=true"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resolve_status(&client, &base, "201").await?,
        StatusCode::NOT_FOUND,
        "purge 后自定义 ID 不得再解析"
    );
    assert_eq!(
        resolve_status(&client, &base, "202").await?,
        StatusCode::NOT_FOUND,
        "purge 后无主重复行 ID 不得残留解析"
    );
    assert_eq!(
        count_endpoint_rows(&dir, &ep_purge)?,
        0,
        "purge 后不得残留行"
    );
    let resp = client
        .delete(format!("{base}/api/v1/devices/{ep_purge}?purge=true"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND, "重复 purge 必须 404");

    // 登出清理（缺省）：账号行 alias 203 + 无主重复行 204，合并后降级，
    // 203 仍可解析、204 消失、只剩一行。
    let ep_logout = "b2".repeat(16);
    register_named_device(
        &client,
        &base,
        &token,
        &ep_logout,
        "LOGOUT-PC",
        "windows",
        "host",
        None,
    )
    .await?;
    patch_alias(&client, &base, &token, &ep_logout, "203").await?;
    insert_ownerless_duplicate(&dir, &ep_logout, Some("204"))?;
    let resp = client
        .delete(format!("{base}/api/v1/devices/{ep_logout}"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resolve_status(&client, &base, "203").await?,
        StatusCode::OK,
        "登出清理后自定义 ID 应仍可解析"
    );
    assert_eq!(
        resolve_status(&client, &base, "204").await?,
        StatusCode::NOT_FOUND
    );
    assert_eq!(count_endpoint_rows(&dir, &ep_logout)?, 1);

    // alias 只挂无主重复行：登出清理合并后降级保留 ID；purge 则连 ID 一并删。
    let ep_logout_dup = "b3".repeat(16);
    register_named_device(
        &client,
        &base,
        &token,
        &ep_logout_dup,
        "LOGOUT-DUP-PC",
        "windows",
        "host",
        None,
    )
    .await?;
    insert_ownerless_duplicate(&dir, &ep_logout_dup, Some("205"))?;
    let resp = client
        .delete(format!("{base}/api/v1/devices/{ep_logout_dup}"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resolve_status(&client, &base, "205").await?,
        StatusCode::OK,
        "alias 只挂无主行时登出清理也应保留解析"
    );
    assert_eq!(count_endpoint_rows(&dir, &ep_logout_dup)?, 1);

    let ep_purge_dup = "b4".repeat(16);
    register_named_device(
        &client,
        &base,
        &token,
        &ep_purge_dup,
        "PURGE-DUP-PC",
        "windows",
        "host",
        None,
    )
    .await?;
    insert_ownerless_duplicate(&dir, &ep_purge_dup, Some("206"))?;
    let resp = client
        .delete(format!("{base}/api/v1/devices/{ep_purge_dup}?purge=true"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resolve_status(&client, &base, "206").await?,
        StatusCode::NOT_FOUND,
        "alias 只挂无主行时 purge 也必须删干净"
    );
    assert_eq!(count_endpoint_rows(&dir, &ep_purge_dup)?, 0);

    server.shutdown().await?;
    Ok(())
}

/// 回归（审计 3）：免密白名单不再只增不减——离线超过 30 天的主控记录过期剔除，
/// 同主板指纹只留最近活跃一条（旧 endpoint 即使仍在线也不再免 PIN）。
#[tokio::test]
async fn controller_whitelist_expires_offline_and_keeps_latest_fingerprint()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some("s3cret-key")).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let token = register_user(&client, &base, "owner_whitelist", Some("s3cret-key")).await?;

    let host = "c1".repeat(16);
    register_named_device(
        &client, &base, &token, &host, "WL-PC", "windows", "host", None,
    )
    .await?;

    // 桌面同指纹新旧两条主控：旧条仍在在线 TTL 内（10 秒前活跃），
    // 只因同指纹非最新被剔除。
    let desktop_old = "c2".repeat(16);
    let desktop_new = "c3".repeat(16);
    let desktop_fp = "c".repeat(64);
    register_named_device(
        &client,
        &base,
        &token,
        &desktop_old,
        "WL-PC",
        "windows",
        "controller",
        None,
    )
    .await?;
    register_named_device(
        &client,
        &base,
        &token,
        &desktop_new,
        "WL-PC",
        "windows",
        "controller",
        Some(&desktop_fp),
    )
    .await?;
    set_db_fingerprint(&dir, &desktop_old, &desktop_fp)?;
    backdate_last_seen(&dir, &desktop_old, "-10 seconds")?;

    // 移动同指纹新旧两条：旧条同样只因同指纹非最新被剔除。
    let mobile_old = "c4".repeat(16);
    let mobile_new = "c5".repeat(16);
    let mobile_fp = "d".repeat(64);
    register_named_device(
        &client,
        &base,
        &token,
        &mobile_old,
        "iPhone",
        "ios",
        "controller",
        None,
    )
    .await?;
    register_named_device(
        &client,
        &base,
        &token,
        &mobile_new,
        "iPhone",
        "ios",
        "controller",
        Some(&mobile_fp),
    )
    .await?;
    set_db_fingerprint(&dir, &mobile_old, &mobile_fp)?;
    backdate_last_seen(&dir, &mobile_old, "-10 seconds")?;

    // 离线超 30 天：移动主控与配对桌面主控（全离线本会保留最近一条）都过期。
    let mobile_stale = "c6".repeat(16);
    register_named_device(
        &client,
        &base,
        &token,
        &mobile_stale,
        "Android",
        "android",
        "controller",
        None,
    )
    .await?;
    backdate_last_seen(&dir, &mobile_stale, "-31 days")?;

    let host_old = "c8".repeat(16);
    let desktop_stale = "c9".repeat(16);
    register_named_device(
        &client, &base, &token, &host_old, "OLD-PC", "windows", "host", None,
    )
    .await?;
    register_named_device(
        &client,
        &base,
        &token,
        &desktop_stale,
        "OLD-PC",
        "windows",
        "controller",
        None,
    )
    .await?;
    backdate_last_seen(&dir, &desktop_stale, "-31 days")?;

    // 近期活跃的移动主控正常保留。
    let mobile_recent = "ca".repeat(16);
    register_named_device(
        &client,
        &base,
        &token,
        &mobile_recent,
        "iPad",
        "ios",
        "controller",
        None,
    )
    .await?;

    let list = get_device_list(&client, &base, &token).await?;
    let mut ids: Vec<&str> = list["controller_endpoint_ids"]
        .as_array()
        .ok_or("缺少 controller_endpoint_ids 数组")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    ids.sort_unstable();
    let mut expected = vec![
        desktop_new.as_str(),
        mobile_new.as_str(),
        mobile_recent.as_str(),
    ];
    expected.sort_unstable();
    assert_eq!(
        ids, expected,
        "白名单只应留同指纹最新与 30 天内活跃的主控，旧 endpoint 不得永久免 PIN"
    );

    server.shutdown().await?;
    Ok(())
}

/// 回归（审计 12/31）：账号行 + 无主行双行并存时，任一入口（列表/PATCH/心跳/
/// 绑 ID/免登录心跳/解析/强制设 ID/重新登记）发现即事务内合并删无主行，
/// alias 以账号行为准、账号行为空则继承无主行，不再永不合并。
#[tokio::test]
async fn ownerless_duplicate_merged_at_every_entry_point() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, Some("s3cret-key")).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let token = register_user(&client, &base, "owner_merge", Some("s3cret-key")).await?;

    // 1) 列表入口：alias 只挂无主行，列表应显示且双行合并为一行。
    let ep_list = "d1".repeat(16);
    register_named_device(
        &client, &base, &token, &ep_list, "MERGE-PC", "windows", "host", None,
    )
    .await?;
    insert_ownerless_duplicate(&dir, &ep_list, Some("301"))?;
    let list = get_device_list(&client, &base, &token).await?;
    assert_eq!(list_alias_of(&list, &ep_list), Some(&json!("301")));
    assert_eq!(
        count_endpoint_rows(&dir, &ep_list)?,
        1,
        "列表入口应合并双行"
    );

    // 2) PATCH 入口：改 ID 为无主行上已挂的 ID 不应与自家重复行冲突。
    let ep_patch = "d2".repeat(16);
    register_named_device(
        &client, &base, &token, &ep_patch, "MERGE-PC", "windows", "host", None,
    )
    .await?;
    insert_ownerless_duplicate(&dir, &ep_patch, Some("302"))?;
    patch_alias(&client, &base, &token, &ep_patch, "302").await?;
    assert_eq!(
        count_endpoint_rows(&dir, &ep_patch)?,
        1,
        "PATCH 入口应合并双行"
    );
    assert_resolve_endpoint(&client, &base, "302", &ep_patch).await?;

    // 3) 登录心跳入口：合并后心跳响应带继承的 alias。
    let ep_heartbeat = "d3".repeat(16);
    register_named_device(
        &client,
        &base,
        &token,
        &ep_heartbeat,
        "MERGE-PC",
        "windows",
        "host",
        None,
    )
    .await?;
    insert_ownerless_duplicate(&dir, &ep_heartbeat, Some("303"))?;
    let resp = client
        .post(format!("{base}/api/v1/devices/heartbeat"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "endpoint_id": ep_heartbeat }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await?;
    assert_eq!(body["alias"], "303", "心跳合并后应继承无主行 alias");
    assert_eq!(
        count_endpoint_rows(&dir, &ep_heartbeat)?,
        1,
        "心跳入口应合并双行"
    );

    // 4) 免登录绑 ID 入口：合并后新 ID 只写一行，旧无主行 ID 消失。
    let ep_bind = "d4".repeat(16);
    register_named_device(
        &client, &base, &token, &ep_bind, "MERGE-PC", "windows", "host", None,
    )
    .await?;
    insert_ownerless_duplicate(&dir, &ep_bind, Some("304"))?;
    bind_alias_anonymous(&client, &base, &ep_bind, "305").await?;
    assert_eq!(
        count_endpoint_rows(&dir, &ep_bind)?,
        1,
        "绑 ID 入口应合并双行"
    );
    assert_resolve_endpoint(&client, &base, "305", &ep_bind).await?;
    assert_eq!(
        resolve_status(&client, &base, "304").await?,
        StatusCode::NOT_FOUND
    );

    // 5) 免登录心跳入口：合并后 alias 保留在账号行。
    let ep_anon = "d5".repeat(16);
    register_named_device(
        &client, &base, &token, &ep_anon, "MERGE-PC", "windows", "host", None,
    )
    .await?;
    insert_ownerless_duplicate(&dir, &ep_anon, Some("306"))?;
    let resp = client
        .post(format!("{base}/api/v1/devices/{ep_anon}/heartbeat"))
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "name": "MERGE-PC", "os": "windows" }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        count_endpoint_rows(&dir, &ep_anon)?,
        1,
        "免登录心跳入口应合并双行"
    );
    assert_resolve_endpoint(&client, &base, "306", &ep_anon).await?;

    // 6) 解析入口：账号行已有 alias 307、无主行挂 308，解析 308 应触发合并
    // 并以账号行为准（308 消失、307 保留）。
    let ep_resolve = "d6".repeat(16);
    register_named_device(
        &client,
        &base,
        &token,
        &ep_resolve,
        "MERGE-PC",
        "windows",
        "host",
        None,
    )
    .await?;
    patch_alias(&client, &base, &token, &ep_resolve, "307").await?;
    insert_ownerless_duplicate(&dir, &ep_resolve, Some("308"))?;
    assert_eq!(
        resolve_status(&client, &base, "308").await?,
        StatusCode::NOT_FOUND,
        "合并后以账号行 alias 为准，无主行旧 ID 应消失"
    );
    assert_eq!(
        count_endpoint_rows(&dir, &ep_resolve)?,
        1,
        "解析入口应合并双行"
    );
    assert_resolve_endpoint(&client, &base, "307", &ep_resolve).await?;

    // 7) 强制设 ID 入口：合并后设新 ID，旧无主行 ID 消失。
    let ep_force = "d7".repeat(16);
    register_named_device(
        &client, &base, &token, &ep_force, "MERGE-PC", "windows", "host", None,
    )
    .await?;
    insert_ownerless_duplicate(&dir, &ep_force, Some("309"))?;
    let resp = client
        .post(format!("{base}/api/v1/devices/{ep_force}/alias/force"))
        .bearer_auth(&token)
        .header("X-Access-Key", "s3cret-key")
        .json(&json!({ "alias": "310", "access_key": "s3cret-key" }))
        .send()
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        count_endpoint_rows(&dir, &ep_force)?,
        1,
        "强制设 ID 入口应合并双行"
    );
    assert_resolve_endpoint(&client, &base, "310", &ep_force).await?;
    assert_eq!(
        resolve_status(&client, &base, "309").await?,
        StatusCode::NOT_FOUND
    );

    // 8) 重新登记入口：合并并继承无主行 alias（既有行为回归）。
    let ep_register = "d8".repeat(16);
    register_named_device(
        &client,
        &base,
        &token,
        &ep_register,
        "MERGE-PC",
        "windows",
        "host",
        None,
    )
    .await?;
    insert_ownerless_duplicate(&dir, &ep_register, Some("311"))?;
    register_named_device(
        &client,
        &base,
        &token,
        &ep_register,
        "MERGE-PC",
        "windows",
        "host",
        None,
    )
    .await?;
    assert_eq!(
        count_endpoint_rows(&dir, &ep_register)?,
        1,
        "重新登记入口应合并双行"
    );
    let list = get_device_list(&client, &base, &token).await?;
    assert_eq!(list_alias_of(&list, &ep_register), Some(&json!("311")));

    server.shutdown().await?;
    Ok(())
}
