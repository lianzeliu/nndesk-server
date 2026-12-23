//! 设备目录与在线心跳 HTTP 处理函数：严格按登录账号 `user_id` 隔离，跨账号修改/删除一律返回 `404`。
//!
//! @author kongweiguang

use axum::{
    Json,
    extract::{Path, State},
    http::Uri,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use tracing::{info, warn};

use crate::{
    domain::{
        DeviceOs, DeviceRecord, DeviceRole, EndpointIdStr, normalize_device_alias,
        normalize_device_name, normalize_direct_addrs, normalize_mac_address,
        normalize_optional_relay_url, normalize_wol_broadcast, resolve_device_role,
    },
    error::ServerError,
    http::{AppState, AuthenticatedSession, ClientIp, auth::StatusOkResponse},
    security::constant_time_eq,
    storage::{
        AnonymousHeartbeatInput, BindAliasInput, HeartbeatDeviceInput, PatchDeviceInput,
        RegisterDeviceInput,
    },
};

/// 绑定或更新本机设备的请求载荷（`os` 与 `role` 在领域层统一解析以输出结构化 `400 invalid_input`）。
#[derive(Debug, Deserialize)]
pub struct RegisterDeviceRequest {
    pub endpoint_id: String,
    pub name: String,
    pub os: String,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub favorite: Option<bool>,
    #[serde(default)]
    pub wol_mac: Option<String>,
    #[serde(default)]
    pub wol_broadcast: Option<String>,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
    /// 主板 SMBIOS UUID 指纹哈希（十六进制 64 字符）；旧客户端不带。
    #[serde(default)]
    pub machine_fingerprint: Option<String>,
}

/// 设备在线心跳与地址刷新请求载荷。
#[derive(Debug, Deserialize)]
pub struct HeartbeatRequest {
    pub endpoint_id: String,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub direct_addrs: Option<Vec<String>>,
    /// 设备上一次心跳自测到服务端的往返延迟（毫秒）；旧客户端不带时为 `None`。
    #[serde(default)]
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub machine_fingerprint: Option<String>,
}

/// 免登录心跳可选请求体：旧客户端发的是 name/os 等字段（此前服务端不读 body），
/// 新客户端额外带上一次心跳自测的 `latency_ms`；无 body/字段缺失均兼容。
#[derive(Debug, Default, Deserialize)]
pub struct AnonymousHeartbeatRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub machine_fingerprint: Option<String>,
}

/// 规范化主板指纹哈希：只接受 64 位十六进制（客户端上报哈希不报原始 UUID），
/// 非法值按未上报处理，不阻断注册/心跳。
fn normalize_machine_fingerprint(raw: Option<&str>) -> Option<String> {
    let value = raw?.trim().to_ascii_lowercase();
    (value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())).then_some(value)
}

/// 同指纹旧记录离线判定线：last_seen 早于此才可删（至少 90 秒或 3 倍心跳 TTL，
/// 避免心跳抖动把还在线的同机旧身份误删；在线旧记录保留并记日志）。
fn fingerprint_offline_before(
    now: DateTime<Utc>,
    heartbeat_ttl: std::time::Duration,
) -> DateTime<Utc> {
    let secs = (heartbeat_ttl.as_secs() * 3).max(90) as i64;
    now - chrono::Duration::seconds(secs)
}

/// 钳制客户端上报的延迟到合理范围，防脏数据把卡片显示撑成天文数字。
fn clamp_latency_ms(raw: Option<u32>) -> Option<u32> {
    raw.map(|v| v.min(60_000))
}

/// 区分 PATCH 请求中“未提供字段”与“显式提供 `null` 清除字段”的三态反序列化辅助。
fn deserialize_double_option<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Some(Option::<String>::deserialize(deserializer)?))
}

/// `PATCH /api/v1/devices/{endpoint_id}` 局部修改请求载荷。
#[derive(Debug, Deserialize)]
pub struct PatchDeviceRequest {
    #[serde(default)]
    pub name: Option<String>,
    /// 自定义 ID 三态：不传不改、显式 `null` 清除、字符串设置（全局唯一，不区分大小写）。
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub alias: Option<Option<String>>,
    #[serde(default)]
    pub favorite: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub wol_mac: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub wol_broadcast: Option<Option<String>>,
}

/// 面向客户端的设备 JSON 视图，动态携带设备角色 `role` 与基于 `heartbeat_ttl` 计算的 `online` 字段。
#[derive(Debug, Serialize)]
pub struct DeviceView {
    pub endpoint_id: String,
    pub name: String,
    /// 全局唯一自定义 ID；未设置时为 `null`。
    pub alias: Option<String>,
    pub os: DeviceOs,
    pub role: DeviceRole,
    pub favorite: bool,
    pub wol_mac: Option<String>,
    pub wol_broadcast: Option<String>,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
    pub last_seen_at: String,
    pub online: bool,
    /// 设备自测到服务端的最近心跳往返延迟（毫秒）；离线或未上报时为 `null`。
    pub latency_ms: Option<u32>,
    /// 主板指纹哈希；供客户端识别同机旧身份并清理本地残留。
    pub machine_fingerprint: Option<String>,
}

/// `GET /api/v1/devices` 响应载荷。
///
/// 向后兼容设计：
/// - `devices` 默认仅包含 `role == Host` 的受控桌面主机，保护旧版桌面端不被移动端 OS 污染；
/// - `controller_endpoint_ids` 始终返回当前账号下已注册的所有 `Controller` 节点 `endpoint_id`，
///   旧版 JSON 客户端自动忽略未知字段，新版客户端可直接合成同账号免 PIN `trusted_peers` 白名单。
#[derive(Debug, Serialize)]
pub struct DeviceListResponse {
    pub devices: Vec<DeviceView>,
    pub controller_endpoint_ids: Vec<String>,
}

/// 将领域层 `DeviceRecord` 投影为对外 JSON 视图并实时判定在线状态。
fn to_device_view(
    record: DeviceRecord,
    now: DateTime<Utc>,
    heartbeat_ttl: std::time::Duration,
) -> DeviceView {
    let online = record.is_online(now, heartbeat_ttl);
    DeviceView {
        endpoint_id: record.endpoint_id,
        name: record.name,
        alias: record.alias,
        os: record.os,
        role: record.role,
        favorite: record.favorite,
        wol_mac: record.wol_mac,
        wol_broadcast: record.wol_broadcast,
        relay_url: record.relay_url,
        direct_addrs: record.direct_addrs,
        last_seen_at: record.last_seen_at.to_rfc3339(),
        online,
        // 离线设备的延迟是历史值，返回 null 避免卡片显示过期数字。
        latency_ms: if online { record.latency_ms } else { None },
        machine_fingerprint: record.machine_fingerprint,
    }
}

/// 解析 `GET /api/v1/devices` 的可选查询参数 `include_controllers`（默认 `false`）。
///
/// 设计原因：直接基于 `url::form_urlencoded` 解析而非依赖额外 Extractor，确保非法布尔值统一返回
/// 结构化 JSON `400 invalid_input`，而非纯文本拒绝响应。
fn parse_include_controllers(raw_query: Option<&str>) -> Result<bool, ServerError> {
    let Some(query) = raw_query else {
        return Ok(false);
    };
    let mut include_controllers = false;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key == "include_controllers" {
            include_controllers = match value.trim().to_ascii_lowercase().as_str() {
                "true" | "1" => true,
                "false" | "0" | "" => false,
                other => {
                    return Err(ServerError::invalid_input(
                        "include_controllers",
                        format!("不支持的布尔参数值 `{other}`，仅允许 true 或 false"),
                    ));
                }
            };
        }
    }
    Ok(include_controllers)
}

/// `POST /api/v1/devices/register`：绑定或刷新当前账号下的受控主机或移动端主控节点记录。
pub async fn register_device(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    Json(payload): Json<RegisterDeviceRequest>,
) -> Result<Json<DeviceView>, ServerError> {
    let endpoint_id = EndpointIdStr::parse(&payload.endpoint_id)?;
    let name = normalize_device_name(&payload.name)?;
    let os = DeviceOs::parse(&payload.os)?;
    let requested_role = payload
        .role
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(DeviceRole::parse)
        .transpose()?;
    let role = resolve_device_role(os, requested_role)?;
    let wol_mac = payload
        .wol_mac
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_mac_address)
        .transpose()?;
    let wol_broadcast = payload
        .wol_broadcast
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_wol_broadcast)
        .transpose()?;
    let relay_url = normalize_optional_relay_url(payload.relay_url.as_deref())?;
    let direct_addrs = normalize_direct_addrs(&payload.direct_addrs)?;

    let now = Utc::now();
    let record = state
        .store
        .upsert_device(RegisterDeviceInput {
            user_id: auth.user.id,
            endpoint_id: endpoint_id.as_str().to_owned(),
            name,
            os,
            role,
            favorite: payload.favorite,
            wol_mac,
            wol_broadcast,
            relay_url,
            direct_addrs,
            machine_fingerprint: normalize_machine_fingerprint(
                payload.machine_fingerprint.as_deref(),
            ),
            offline_before: fingerprint_offline_before(now, state.config.heartbeat_ttl),
            now,
        })
        .await?;

    Ok(Json(to_device_view(
        record,
        now,
        state.config.heartbeat_ttl,
    )))
}

/// `POST /api/v1/devices/heartbeat`：续期设备在线心跳并按需更新中继与直连地址列表。
pub async fn heartbeat_device(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    Json(payload): Json<HeartbeatRequest>,
) -> Result<Json<DeviceView>, ServerError> {
    let endpoint_id = EndpointIdStr::parse(&payload.endpoint_id)?;
    let relay_url = normalize_optional_relay_url(payload.relay_url.as_deref())?;
    let direct_addrs = payload
        .direct_addrs
        .as_deref()
        .map(normalize_direct_addrs)
        .transpose()?;

    let now = Utc::now();
    let record = state
        .store
        .heartbeat_device(HeartbeatDeviceInput {
            user_id: auth.user.id,
            endpoint_id: endpoint_id.as_str().to_owned(),
            relay_url,
            direct_addrs,
            latency_ms: clamp_latency_ms(payload.latency_ms),
            machine_fingerprint: normalize_machine_fingerprint(
                payload.machine_fingerprint.as_deref(),
            ),
            offline_before: fingerprint_offline_before(now, state.config.heartbeat_ttl),
            now,
        })
        .await?;

    Ok(Json(to_device_view(
        record,
        now,
        state.config.heartbeat_ttl,
    )))
}

/// `GET /api/v1/devices`：默认仅在 `devices` 返回受控主机（`role == Host`），并始终附带
/// `controller_endpoint_ids` 供被控主机合成同账号免 PIN 信任白名单；携带 `?include_controllers=true`
/// 时 `devices` 返回当前账号下的全部设备。
pub async fn list_devices(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    uri: Uri,
) -> Result<Json<DeviceListResponse>, ServerError> {
    let include_controllers = parse_include_controllers(uri.query())?;
    let now = Utc::now();
    let records = state.store.list_devices_for_user(auth.user.id).await?;
    // 桌面主控端与同机被控主机成对注册（同名同 OS、不同 endpoint）：主机被删后
    // 残留的桌面主控记录是孤儿（重装累积），不得继续进入免密白名单与计数——
    // 即使该机桌面端仍在线心跳（主机服务未跑/主机已删）也一样，删后立即不计数。
    // 同名同 OS 的重复主控记录（重装换 endpoint）只保留在线的；全离线时只保留
    // 最近活跃一条，避免旧记录把计数撑大。移动端主控无主机配对，不受影响。
    let host_keys: std::collections::HashSet<(String, &str)> = records
        .iter()
        .filter(|record| record.role == DeviceRole::Host)
        .map(|record| (record.name.to_lowercase(), record.os.as_str()))
        .collect();
    let mut controller_endpoint_ids: Vec<String> = Vec::new();
    let mut online_desktop_keys: std::collections::HashSet<(String, &str)> =
        std::collections::HashSet::new();
    let mut latest_offline_desktop: std::collections::HashMap<(String, &str), &DeviceRecord> =
        std::collections::HashMap::new();
    for record in records
        .iter()
        .filter(|record| record.role == DeviceRole::Controller)
    {
        if record.os.is_mobile() {
            controller_endpoint_ids.push(record.endpoint_id.clone());
            continue;
        }
        let key = (record.name.to_lowercase(), record.os.as_str());
        if !host_keys.contains(&key) {
            continue;
        }
        if record.is_online(now, state.config.heartbeat_ttl) {
            online_desktop_keys.insert(key);
            controller_endpoint_ids.push(record.endpoint_id.clone());
        } else {
            let entry = latest_offline_desktop.entry(key).or_insert(record);
            if record.last_seen_at > entry.last_seen_at {
                *entry = record;
            }
        }
    }
    for (key, record) in latest_offline_desktop {
        if !online_desktop_keys.contains(&key) {
            controller_endpoint_ids.push(record.endpoint_id.clone());
        }
    }
    // alias 可能绑在同名同 OS 的主控/残留行上（改 ID 时身份不一致），
    // 主机行无 alias 时继承过来，其他机同步才能看到新 ID。
    let mut alias_by_key: std::collections::HashMap<(String, String), String> = state
        .store
        .list_orphan_aliases()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(name, os, alias)| ((name.to_lowercase(), os), alias))
        .collect();
    alias_by_key.extend(
        records
            .iter()
            .filter(|r| r.role != DeviceRole::Host)
            .filter_map(|r| {
                r.alias
                    .clone()
                    .map(|a| ((r.name.to_lowercase(), r.os.as_str().to_owned()), a))
            })
            .collect::<Vec<_>>(),
    );
    let devices = records
        .into_iter()
        .map(|mut record| {
            if record.role == DeviceRole::Host && record.alias.is_none() {
                record.alias = alias_by_key
                    .get(&(record.name.to_lowercase(), record.os.as_str().to_owned()))
                    .cloned();
            }
            record
        })
        .filter(|record| include_controllers || record.role == DeviceRole::Host)
        .map(|record| to_device_view(record, now, state.config.heartbeat_ttl))
        .collect();
    Ok(Json(DeviceListResponse {
        devices,
        controller_endpoint_ids,
    }))
}

/// `PATCH /api/v1/devices/{endpoint_id}`：局部更新当前账号下设备名称、收藏或 WoL，跨账号严格 404。
pub async fn patch_device(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    auth: AuthenticatedSession,
    Path(raw_endpoint_id): Path<String>,
    Json(payload): Json<PatchDeviceRequest>,
) -> Result<Json<DeviceView>, ServerError> {
    let endpoint_id = EndpointIdStr::parse(&raw_endpoint_id)?;
    let name = payload
        .name
        .as_deref()
        .map(normalize_device_name)
        .transpose()?;
    let alias = match payload.alias {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) if raw.trim().is_empty() => Some(None),
        Some(Some(raw)) => Some(Some(normalize_device_alias(&raw)?)),
    };
    let wol_mac = match payload.wol_mac {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) if raw.trim().is_empty() => Some(None),
        Some(Some(raw)) => Some(Some(normalize_mac_address(&raw)?)),
    };
    let wol_broadcast = match payload.wol_broadcast {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) if raw.trim().is_empty() => Some(None),
        Some(Some(raw)) => Some(Some(normalize_wol_broadcast(&raw)?)),
    };

    let alias_changed = alias.is_some();
    let now = Utc::now();
    let record = state
        .store
        .patch_device(
            auth.user.id,
            endpoint_id.as_str().to_owned(),
            PatchDeviceInput {
                name,
                alias,
                favorite: payload.favorite,
                wol_mac,
                wol_broadcast,
            },
            now,
        )
        .await?;
    if alias_changed {
        info!(
            peer_ip = %client_ip,
            hostname = %record.name,
            alias = record.alias.as_deref().unwrap_or(""),
            username = %auth.user.username,
            "自定义 ID 已更改"
        );
    }

    Ok(Json(to_device_view(
        record,
        now,
        state.config.heartbeat_ttl,
    )))
}

/// `POST /api/v1/devices/{endpoint_id}/alias/force` 强制更改自定义 ID 请求载荷。
///
/// `access_key` 是用户在客户端弹窗里手输的服务器验证码，可能与客户端已保存的
/// `X-Access-Key` 头不同，故在请求体里单独携带并由服务端再次校验。
#[derive(Debug, Deserialize)]
pub struct ForceAliasRequest {
    pub alias: String,
    #[serde(default)]
    pub access_key: String,
}

/// `POST /api/v1/devices/{endpoint_id}/alias/force`：自定义 ID 被占用时，
/// 凭服务器验证码（服务端 `--access-key`）强制把该 ID 夺取到本账号名下设备。
///
/// 校验顺序：必须登录；服务端未配置访问密钥时未启用本功能（403）；
/// 请求体验证码与配置不一致 403；endpoint 不在当前账号名下 404。
/// 成功后原占用设备的 alias 被清除，返回更新后的本设备视图。
pub async fn force_set_alias(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    auth: AuthenticatedSession,
    Path(raw_endpoint_id): Path<String>,
    Json(payload): Json<ForceAliasRequest>,
) -> Result<Json<DeviceView>, ServerError> {
    let endpoint_id = EndpointIdStr::parse(&raw_endpoint_id)?;
    let alias = normalize_device_alias(&payload.alias)?;
    let Some(expected) = state.config.access_key.as_deref() else {
        return Err(ServerError::Forbidden(
            "服务端未配置访问密钥，未启用强制更改自定义 ID".to_owned(),
        ));
    };
    if !constant_time_eq(payload.access_key.trim().as_bytes(), expected.as_bytes()) {
        warn!(
            peer_ip = %client_ip,
            alias = %alias,
            username = %auth.user.username,
            "强制更改自定义 ID 被拒（服务器验证码错误）"
        );
        return Err(ServerError::Forbidden("服务器验证码错误".to_owned()));
    }

    let now = Utc::now();
    let record = state
        .store
        .force_set_device_alias(auth.user.id, endpoint_id.as_str().to_owned(), alias, now)
        .await?;
    warn!(
        peer_ip = %client_ip,
        hostname = %record.name,
        alias = record.alias.as_deref().unwrap_or(""),
        username = %auth.user.username,
        "自定义 ID 已强制夺取"
    );

    Ok(Json(to_device_view(
        record,
        now,
        state.config.heartbeat_ttl,
    )))
}

/// `POST /api/v1/devices/{endpoint_id}/alias/bind` 免登录设置自定义 ID 请求载荷。
#[derive(Debug, Deserialize)]
pub struct BindAliasRequest {
    pub alias: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub os: Option<String>,
    /// 强制夺取时手输的服务器验证码；不带则普通绑定（占用时 409）。
    #[serde(default)]
    pub force_access_key: Option<String>,
    #[serde(default)]
    pub machine_fingerprint: Option<String>,
}

/// `POST /api/v1/devices/{endpoint_id}/alias/bind`：免账号登录设置自定义 ID。
///
/// 安全底线与强制更改一致：服务端未配置 `--access-key` 时未启用（403）；
/// 已配置时请求先经 `X-Access-Key` 中间件鉴权，访问密钥即凭证。
/// endpoint 不存在则创建无主设备行；已绑账号的设备允许改 alias 但不改变归属。
/// 带 `force_access_key` 且与服务端访问密钥一致时强制夺取被占用的 ID，
/// 验证码错误 403；不带时占用返回 409。
pub async fn bind_alias(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    Path(raw_endpoint_id): Path<String>,
    Json(payload): Json<BindAliasRequest>,
) -> Result<Json<DeviceView>, ServerError> {
    let endpoint_id = EndpointIdStr::parse(&raw_endpoint_id)?;
    let alias = normalize_device_alias(&payload.alias)?;
    let name = payload
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_device_name)
        .transpose()?;
    let os = payload
        .os
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(DeviceOs::parse)
        .transpose()?;
    let Some(expected) = state.config.access_key.as_deref() else {
        return Err(ServerError::Forbidden(
            "服务端未配置访问密钥，未启用免登录设置ID".to_owned(),
        ));
    };
    let force = match payload
        .force_access_key
        .as_deref()
        .map(str::trim)
        .filter(|code| !code.is_empty())
    {
        None => false,
        Some(code) => {
            if !constant_time_eq(code.trim().as_bytes(), expected.as_bytes()) {
                warn!(
                    peer_ip = %client_ip,
                    alias = %alias,
                    "免登录强制设置自定义 ID 被拒（服务器验证码错误）"
                );
                return Err(ServerError::Forbidden("服务器验证码错误".to_owned()));
            }
            true
        }
    };

    let now = Utc::now();
    let record = state
        .store
        .bind_device_alias(BindAliasInput {
            endpoint_id: endpoint_id.as_str().to_owned(),
            alias,
            name,
            os,
            force,
            machine_fingerprint: normalize_machine_fingerprint(
                payload.machine_fingerprint.as_deref(),
            ),
            offline_before: fingerprint_offline_before(now, state.config.heartbeat_ttl),
            now,
        })
        .await?;
    info!(
        peer_ip = %client_ip,
        hostname = %record.name,
        alias = record.alias.as_deref().unwrap_or(""),
        force,
        "自定义 ID 已设置（免登录）"
    );

    Ok(Json(to_device_view(
        record,
        now,
        state.config.heartbeat_ttl,
    )))
}

/// `POST /api/v1/devices/{endpoint_id}/heartbeat`：免账号登录续期在线心跳，
/// 供未登录机器（免登录绑定 alias 的无主行或已绑账号行）保持解析在线状态。
///
/// 安全底线与免登录绑定一致：服务端未配置 `--access-key` 时未启用（403）；
/// 已配置时请求先经 `X-Access-Key` 中间件鉴权。endpoint 无任何设备行返回
/// 404 且不创建（须先绑定 alias 或登录注册）。请求体可选（可带 `latency_ms`），
/// 返回更新后的设备视图。
pub async fn heartbeat_device_anonymous(
    State(state): State<AppState>,
    Path(raw_endpoint_id): Path<String>,
    payload: Option<Json<AnonymousHeartbeatRequest>>,
) -> Result<Json<DeviceView>, ServerError> {
    let endpoint_id = EndpointIdStr::parse(&raw_endpoint_id)?;
    if state.config.access_key.is_none() {
        return Err(ServerError::Forbidden(
            "服务端未配置访问密钥，未启用免登录心跳".to_owned(),
        ));
    }

    let now = Utc::now();
    let body = payload.map(|Json(body)| body).unwrap_or_default();
    let record = state
        .store
        .heartbeat_device_anonymous(AnonymousHeartbeatInput {
            endpoint_id: endpoint_id.as_str().to_owned(),
            name: body
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(normalize_device_name)
                .transpose()?,
            os: body
                .os
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(DeviceOs::parse)
                .transpose()?,
            relay_url: normalize_optional_relay_url(body.relay_url.as_deref())?,
            direct_addrs: normalize_direct_addrs(&body.direct_addrs)?,
            latency_ms: clamp_latency_ms(body.latency_ms),
            machine_fingerprint: normalize_machine_fingerprint(
                body.machine_fingerprint.as_deref(),
            ),
            offline_before: fingerprint_offline_before(now, state.config.heartbeat_ttl),
            now,
        })
        .await?;

    Ok(Json(to_device_view(
        record,
        now,
        state.config.heartbeat_ttl,
    )))
}

/// `DELETE /api/v1/devices/{endpoint_id}`：仅允许解绑/删除当前账号名下设备，跨账号严格 404。
/// 带自定义 ID 的设备降级为无主行保留 alias（登出后 ID 仍可解析），无 alias 才真删。
pub async fn delete_device(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    auth: AuthenticatedSession,
    Path(raw_endpoint_id): Path<String>,
) -> Result<Json<StatusOkResponse>, ServerError> {
    let endpoint_id = EndpointIdStr::parse(&raw_endpoint_id)?;
    let identity = state
        .store
        .find_device_identity_by_endpoint(endpoint_id.as_str().to_owned())
        .await
        .ok()
        .flatten();
    state
        .store
        .delete_device(auth.user.id.clone(), endpoint_id.as_str().to_owned())
        .await?;
    let (hostname, alias) = identity.unwrap_or_else(|| ("未注册".to_owned(), None));
    info!(
        peer_ip = %client_ip,
        hostname = %hostname,
        alias = alias.as_deref().unwrap_or(""),
        username = %auth.user.username,
        "设备已删除/解绑"
    );
    Ok(Json(StatusOkResponse { status: "ok" }))
}

/// `GET /api/v1/resolve/{alias}` 响应载荷：仅暴露连接所需的最小信息，
/// 刻意不返回 `direct_addrs`，避免知道自定义 ID 即可拿到设备直连 IP。
#[derive(Debug, Serialize)]
pub struct ResolveAliasResponse {
    pub endpoint_id: String,
    pub name: String,
    pub alias: String,
    pub os: DeviceOs,
    pub online: bool,
    pub relay_url: Option<String>,
    /// 设备自测到服务端的最近心跳往返延迟（毫秒）；离线或未上报时为 `null`。
    pub latency_ms: Option<u32>,
}

/// `GET /api/v1/resolve/{alias}`：按自定义 ID 解析目标设备（免账号登录；
/// 若服务端配置了访问密钥，仍须通过 `X-Access-Key` 中间件校验）。
/// alias 格式非法返回 400，未绑定任何设备返回 404。
pub async fn resolve_alias(
    State(state): State<AppState>,
    Path(raw_alias): Path<String>,
) -> Result<Json<ResolveAliasResponse>, ServerError> {
    let alias = normalize_device_alias(&raw_alias)?;
    let now = Utc::now();
    let record = state
        .store
        .find_device_by_alias(alias.clone())
        .await?
        .ok_or_else(|| ServerError::NotFound(format!("自定义 ID `{alias}` 未绑定任何设备")))?;
    // 回显库中实际存储的规范化 alias（与入参仅大小写可能不同）。
    let stored_alias = record.alias.clone().unwrap_or(alias);
    let online = record.is_online(now, state.config.heartbeat_ttl);
    Ok(Json(ResolveAliasResponse {
        endpoint_id: record.endpoint_id,
        name: record.name,
        alias: stored_alias,
        os: record.os,
        online,
        relay_url: record.relay_url,
        latency_ms: if online { record.latency_ms } else { None },
    }))
}
