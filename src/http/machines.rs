//! 机器同步 HTTP 处理函数（新协议，与旧 devices 协议不兼容）：
//! 身份是 `(user_id, fingerprint)`，endpoint 只是当前寻址，
//! 自定义 ID（alias）独立成表指向机器。跨账号一律 404。
//!
//! @author kongweiguang

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use tracing::{info, warn};

use crate::{
    domain::{
        DeviceOs, EndpointIdStr, MachineRecord, normalize_device_alias, normalize_device_name,
        normalize_direct_addrs, normalize_fingerprint, normalize_mac_address,
        normalize_optional_relay_url, normalize_wol_broadcast,
    },
    error::ServerError,
    http::{AppState, AuthenticatedSession, ClientIp, auth::StatusOkResponse},
    security::constant_time_eq,
    storage::{EndpointUpdateInput, PatchMachineInput, ReportMachineInput},
};

/// `POST /api/v1/machines/report` 请求载荷（登录态上报/心跳合一）。
#[derive(Debug, Deserialize)]
pub struct ReportMachineRequest {
    pub fingerprint: String,
    pub endpoint_id: String,
    pub name: String,
    pub os: String,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
    #[serde(default)]
    pub latency_ms: Option<u32>,
}

/// `POST /api/v1/machines/endpoint` 请求载荷（免登录地址刷新）。
#[derive(Debug, Deserialize)]
pub struct EndpointUpdateRequest {
    pub fingerprint: String,
    pub endpoint_id: String,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
}

/// 区分 PATCH 中“未提供字段”与“显式 `null` 清除字段”的三态反序列化辅助。
fn deserialize_double_option<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Some(Option::<String>::deserialize(deserializer)?))
}

/// `PATCH /api/v1/machines/{fingerprint}` 请求载荷。
#[derive(Debug, Deserialize)]
pub struct PatchMachineRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub favorite: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub wol_mac: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub wol_broadcast: Option<Option<String>>,
}

/// `PUT /api/v1/machines/{fingerprint}/alias` 请求载荷。
/// `alias: null` 清除；被占时 `force: true` 且 `verification_code`
/// 等于服务端 access key 才改指向。
#[derive(Debug, Deserialize)]
pub struct SetAliasRequest {
    pub alias: Option<String>,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub verification_code: Option<String>,
}

/// `POST /api/v1/trust/report` 请求载荷。
#[derive(Debug, Deserialize)]
pub struct TrustReportRequest {
    pub endpoint_id: String,
}

/// 面向客户端的机器 JSON 视图；`online` 按 last_seen 45 秒窗口实时判定，
/// 离线时 `latency_ms` 返回 null 避免显示过期数字。
#[derive(Debug, Serialize)]
pub struct MachineView {
    pub fingerprint: String,
    pub endpoint_id: String,
    pub name: String,
    pub os: DeviceOs,
    pub alias: Option<String>,
    pub favorite: bool,
    pub wol_mac: Option<String>,
    pub wol_broadcast: Option<String>,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
    pub latency_ms: Option<u32>,
    /// 该机器当前是否登录本账号；`false` 时客户端把它放「其他设备」
    /// （凭自定义 ID+密码连，不免密）。
    pub logged_in: bool,
    pub last_seen_at: String,
    pub online: bool,
}

fn to_machine_view(record: MachineRecord, now: DateTime<Utc>) -> MachineView {
    let online = record.is_online(now);
    MachineView {
        fingerprint: record.fingerprint,
        endpoint_id: record.endpoint_id,
        name: record.name,
        os: record.os,
        alias: record.alias,
        favorite: record.favorite,
        wol_mac: record.wol_mac,
        wol_broadcast: record.wol_broadcast,
        relay_url: record.relay_url,
        direct_addrs: record.direct_addrs,
        latency_ms: if online { record.latency_ms } else { None },
        logged_in: record.logged_in,
        last_seen_at: record.last_seen_at.to_rfc3339(),
        online,
    }
}

/// 单机响应信封 `{ machine: {...} }`。
#[derive(Debug, Serialize)]
pub struct MachineResponse {
    pub machine: MachineView,
}

/// `GET /api/v1/machines` 响应信封。
#[derive(Debug, Serialize)]
pub struct MachineListResponse {
    pub machines: Vec<MachineView>,
    pub trusted_endpoint_ids: Vec<String>,
}

/// `GET /api/v1/resolve/{alias}` 响应：连接所需的全部寻址信息（含 direct_addrs）。
#[derive(Debug, Serialize)]
pub struct ResolveResponse {
    pub alias: String,
    pub endpoint_id: String,
    pub name: String,
    pub os: DeviceOs,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
    pub online: bool,
    pub last_seen_at: String,
}

/// 钳制客户端上报的延迟到合理范围，防脏数据把卡片显示撑成天文数字。
fn clamp_latency_ms(raw: Option<u32>) -> Option<u32> {
    raw.map(|v| v.min(60_000))
}

/// `POST /api/v1/machines/report`（Bearer）：按 `(user, fingerprint)` 覆盖
/// upsert 本机行；删配置重生成新 endpoint 后同指纹 report，alias 自动还在。
pub async fn report_machine(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    Json(payload): Json<ReportMachineRequest>,
) -> Result<Json<MachineResponse>, ServerError> {
    let now = Utc::now();
    let record = state
        .store
        .report_machine(ReportMachineInput {
            user_id: auth.user.id,
            fingerprint: normalize_fingerprint(&payload.fingerprint)?,
            endpoint_id: EndpointIdStr::parse(&payload.endpoint_id)?
                .as_str()
                .to_owned(),
            name: normalize_device_name(&payload.name)?,
            os: DeviceOs::parse(&payload.os)?,
            relay_url: normalize_optional_relay_url(payload.relay_url.as_deref())?,
            direct_addrs: normalize_direct_addrs(&payload.direct_addrs)?,
            latency_ms: clamp_latency_ms(payload.latency_ms),
            now,
        })
        .await?;
    Ok(Json(MachineResponse {
        machine: to_machine_view(record, now),
    }))
}

/// `POST /api/v1/machines/endpoint`（仅 access-key，无账号）：只更新已有
/// 同指纹行的地址/last_seen，绝不改 `logged_in`，无行 no-op 不建行。
/// 未登录/已退出机器靠自定义 ID 被连时保持地址新鲜。恒返回 204。
pub async fn update_endpoint(
    State(state): State<AppState>,
    Json(payload): Json<EndpointUpdateRequest>,
) -> Result<StatusCode, ServerError> {
    state
        .store
        .update_machine_endpoint(EndpointUpdateInput {
            fingerprint: normalize_fingerprint(&payload.fingerprint)?,
            endpoint_id: EndpointIdStr::parse(&payload.endpoint_id)?
                .as_str()
                .to_owned(),
            relay_url: normalize_optional_relay_url(payload.relay_url.as_deref())?,
            direct_addrs: normalize_direct_addrs(&payload.direct_addrs)?,
            now: Utc::now(),
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/machines`（Bearer）：名下全部机器（含 `logged_in`）+
/// trusted endpoint 集合（trusted 未过期 30 天 ∪ 本账号 `logged_in=1`
/// 机器 endpoint，去重；已退出机器不免密）。
pub async fn list_machines(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
) -> Result<Json<MachineListResponse>, ServerError> {
    let now = Utc::now();
    let (machines, trusted_endpoint_ids) = state
        .store
        .list_machines_for_user(auth.user.id, now)
        .await?;
    Ok(Json(MachineListResponse {
        machines: machines
            .into_iter()
            .map(|record| to_machine_view(record, now))
            .collect(),
        trusted_endpoint_ids,
    }))
}

/// `PATCH /api/v1/machines/{fingerprint}`（Bearer）：只改自己名下行，跨账号 404。
pub async fn patch_machine(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    Path(raw_fingerprint): Path<String>,
    Json(payload): Json<PatchMachineRequest>,
) -> Result<Json<MachineResponse>, ServerError> {
    let fingerprint = normalize_fingerprint(&raw_fingerprint)?;
    let name = payload
        .name
        .as_deref()
        .map(normalize_device_name)
        .transpose()?;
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
    let now = Utc::now();
    let record = state
        .store
        .patch_machine(
            auth.user.id,
            fingerprint,
            PatchMachineInput {
                name,
                favorite: payload.favorite,
                wol_mac,
                wol_broadcast,
            },
            now,
        )
        .await?;
    Ok(Json(MachineResponse {
        machine: to_machine_view(record, now),
    }))
}

/// `DELETE /api/v1/machines/{fingerprint}`（Bearer）：删机 + 指向它的 alias，
/// 跨账号 404。删除后该自定义 ID 立即不可解析。
pub async fn delete_machine(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    auth: AuthenticatedSession,
    Path(raw_fingerprint): Path<String>,
) -> Result<Json<StatusOkResponse>, ServerError> {
    let fingerprint = normalize_fingerprint(&raw_fingerprint)?;
    let record = state
        .store
        .delete_machine(auth.user.id, fingerprint)
        .await?;
    info!(
        peer_ip = %client_ip,
        hostname = %record.name,
        alias = record.alias.as_deref().unwrap_or(""),
        username = %auth.user.username,
        "机器已删除（自定义 ID 不再解析）"
    );
    Ok(Json(StatusOkResponse { status: "ok" }))
}

/// `PUT /api/v1/machines/{fingerprint}/alias`（Bearer）：设置/清除自定义 ID。
///
/// - `alias: null` 清自己 alias；
/// - 已指向本机直接成功（手动设相同 ID 必须成功）；
/// - 被别人占 409；`force` 且 `verification_code` 等于服务端 access key
///   时改指向（验证码错误 403，未配置 access key 时强抢未启用 403）；
/// - 机不存在（含跨账号）404。
pub async fn set_alias(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    auth: AuthenticatedSession,
    Path(raw_fingerprint): Path<String>,
    Json(payload): Json<SetAliasRequest>,
) -> Result<Json<MachineResponse>, ServerError> {
    let fingerprint = normalize_fingerprint(&raw_fingerprint)?;
    let alias = payload
        .alias
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_device_alias)
        .transpose()?;
    if payload.force && alias.is_some() {
        let Some(expected) = state.config.access_key.as_deref() else {
            return Err(ServerError::Forbidden(
                "服务端未配置访问密钥，未启用强制更改自定义 ID".to_owned(),
            ));
        };
        let provided = payload.verification_code.as_deref().unwrap_or("").trim();
        if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
            warn!(
                peer_ip = %client_ip,
                alias = alias.as_deref().unwrap_or(""),
                username = %auth.user.username,
                "强制更改自定义 ID 被拒（服务器验证码错误）"
            );
            return Err(ServerError::Forbidden("服务器验证码错误".to_owned()));
        }
    }
    let now = Utc::now();
    let record = state
        .store
        .set_machine_alias(auth.user.id, fingerprint, alias, payload.force, now)
        .await?;
    if payload.force {
        warn!(
            peer_ip = %client_ip,
            hostname = %record.name,
            alias = record.alias.as_deref().unwrap_or(""),
            username = %auth.user.username,
            "自定义 ID 已强制夺取"
        );
    } else {
        info!(
            peer_ip = %client_ip,
            hostname = %record.name,
            alias = record.alias.as_deref().unwrap_or(""),
            username = %auth.user.username,
            "自定义 ID 已更改"
        );
    }
    Ok(Json(MachineResponse {
        machine: to_machine_view(record, now),
    }))
}

/// `GET /api/v1/machines/{fingerprint}/alias` 响应：本机当前自定义 ID。
#[derive(Debug, Serialize)]
pub struct MachineAliasResponse {
    pub alias: Option<String>,
}

/// `GET /api/v1/machines/{fingerprint}/alias`（仅 access-key，只读）：
/// 按主板指纹查指向本机的自定义 ID。删配置重开未登录时桌面据此显示
/// 老 ID（老 ID 实际还能连），与实际一致；无 ID 返回 `alias: null`。
/// 改/清 ID 仍走 PUT + Bearer 登录鉴权，本接口不放宽。
pub async fn get_alias(
    State(state): State<AppState>,
    Path(raw_fingerprint): Path<String>,
) -> Result<Json<MachineAliasResponse>, ServerError> {
    let fingerprint = normalize_fingerprint(&raw_fingerprint)?;
    let alias = state.store.alias_for_fingerprint(fingerprint).await?;
    Ok(Json(MachineAliasResponse { alias }))
}

/// `GET /api/v1/resolve/{alias}`（access-key）：按自定义 ID 解析机器寻址，
/// 含 direct_addrs；不存在 404，格式非法 400。
pub async fn resolve_alias(
    State(state): State<AppState>,
    Path(raw_alias): Path<String>,
) -> Result<Json<ResolveResponse>, ServerError> {
    let alias = normalize_device_alias(&raw_alias)?;
    let now = Utc::now();
    let record = state
        .store
        .resolve_alias(alias.clone())
        .await?
        .ok_or_else(|| ServerError::NotFound(format!("自定义 ID `{alias}` 未绑定任何机器")))?;
    Ok(Json(ResolveResponse {
        alias: record.alias.clone().unwrap_or(alias),
        endpoint_id: record.endpoint_id.clone(),
        name: record.name.clone(),
        os: record.os,
        relay_url: record.relay_url.clone(),
        direct_addrs: record.direct_addrs.clone(),
        online: record.is_online(now),
        last_seen_at: record.last_seen_at.to_rfc3339(),
    }))
}

/// `POST /api/v1/trust/report`（Bearer）：上报免密主控端 endpoint（upsert）。
pub async fn report_trust(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    Json(payload): Json<TrustReportRequest>,
) -> Result<Json<StatusOkResponse>, ServerError> {
    let endpoint_id = EndpointIdStr::parse(&payload.endpoint_id)?;
    state
        .store
        .report_trusted(auth.user.id, endpoint_id.as_str().to_owned(), Utc::now())
        .await?;
    Ok(Json(StatusOkResponse { status: "ok" }))
}

/// `DELETE /api/v1/trust/{endpoint_id}`（Bearer）：删除一条 trusted（幂等）。
pub async fn delete_trust(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    Path(raw_endpoint_id): Path<String>,
) -> Result<Json<StatusOkResponse>, ServerError> {
    let endpoint_id = EndpointIdStr::parse(&raw_endpoint_id)?;
    state
        .store
        .delete_trusted(auth.user.id, endpoint_id.as_str().to_owned())
        .await?;
    Ok(Json(StatusOkResponse { status: "ok" }))
}
