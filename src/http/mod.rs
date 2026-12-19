//! HTTP/JSON API 路由组装、共享应用状态、受控 CORS、同源 `/relay` 与 `/web/` 静态托管入口（`axum 0.8`）。
//!
//! @author kongweiguang

pub mod access_key;
pub mod auth;
pub mod client_ip;
pub mod cors;
pub mod devices;
pub mod relay_proxy;
pub mod web_static;

pub use client_ip::ClientIp;

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, FromRequestParts, State},
    http::{HeaderMap, header::AUTHORIZATION, request::Parts},
    middleware,
    routing::{any, get, patch, post},
};
use chrono::Utc;
use serde::Serialize;
use tracing::warn;
use url::Url;

use crate::{
    config::{RegistrationMode, ServerConfig},
    domain::{LoginRateLimiter, RegisterRateLimiter, SessionRecord, UserRecord},
    error::ServerError,
    http::client_ip::{PeerIp, derive_same_origin_relay_url, is_loopback_url_or_authority},
    relay_tls::QadHealthCert,
    security::{PasswordHashParams, hash_bearer_token},
    storage::SqliteStore,
};

/// 单个 JSON 请求体最大允许字节数（64 KiB），防止超大请求体耗尽内存。
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
/// QAD 证书 SAN 未覆盖推导主机时的告警限频窗口（5 分钟），避免健康检查高频轮询或恶意 Host 刷屏。
const QAD_SAN_WARN_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// QAD 证书 SAN 不匹配告警的低噪声限频器：同一时间窗内最多输出一次可操作配置提示。
#[derive(Debug, Default)]
pub struct QadSanWarningGate {
    last_warned: Mutex<Option<Instant>>,
}

impl QadSanWarningGate {
    /// 判断当前时刻是否允许输出告警；首次调用或超过限频窗口时返回 `true` 并记录时间。
    pub fn should_warn(&self) -> bool {
        self.should_warn_at(Instant::now())
    }

    /// 以显式时间点判断是否告警，便于单元测试验证限频边界。
    fn should_warn_at(&self, now: Instant) -> bool {
        let mut guard = self
            .last_warned
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match *guard {
            Some(last) if now.saturating_duration_since(last) < QAD_SAN_WARN_INTERVAL => false,
            _ => {
                *guard = Some(now);
                true
            }
        }
    }
}

/// 跨 HTTP 处理函数共享的服务上下文。
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub store: SqliteStore,
    pub rate_limiter: Arc<LoginRateLimiter>,
    pub register_limiter: Arc<RegisterRateLimiter>,
    pub password_params: PasswordHashParams,
    pub dummy_password_hash: Arc<String>,
    pub advertised_relay_url: Option<String>,
    pub embedded_relay_enabled: bool,
    pub embedded_relay_bound_addr: Option<SocketAddr>,
    pub embedded_relay_proxy_addr: Option<SocketAddr>,
    pub relay_quic_port: Option<u16>,
    pub relay_stun_ports: Option<[u16; 2]>,
    pub qad_cert_health: Arc<RwLock<QadHealthCert>>,
    pub qad_san_warning_gate: Arc<QadSanWarningGate>,
    pub web_dir: Option<Arc<PathBuf>>,
}

/// 经 `Authorization: Bearer <token>` 认证通过后的当前请求上下文。
#[derive(Clone, Debug)]
pub struct AuthenticatedSession {
    pub user: UserRecord,
    pub session: SessionRecord,
}

impl FromRequestParts<AppState> for AuthenticatedSession {
    type Rejection = ServerError;

    /// 从请求头提取 Bearer Token，计算 BLAKE3 摘要并核验会话有效性与账号状态。
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header_value = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|val| val.to_str().ok())
            .ok_or_else(|| {
                ServerError::Unauthorized("缺少 Authorization Bearer 令牌".to_owned())
            })?;

        let token = header_value
            .strip_prefix("Bearer ")
            .or_else(|| header_value.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                ServerError::Unauthorized("Authorization 头格式必须为 Bearer <token>".to_owned())
            })?;

        let token_hash = hash_bearer_token(token);
        let Some((session, user)) = state
            .store
            .authenticate_session(token_hash, Utc::now())
            .await?
        else {
            return Err(ServerError::Unauthorized(
                "登录令牌无效、已过期或已注销".to_owned(),
            ));
        };

        Ok(Self { user, session })
    }
}

/// NAT 发现契约 v2：在保留旧健康字段的前提下，显式区分 STUN 观测点与逐中继 QAD 端点。
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NatDiscovery {
    pub version: u8,
    pub stun_sites: Vec<StunSite>,
    pub qad: Vec<QadEndpoint>,
}

/// 单个 STUN 观测站点；显式声明能力避免客户端把基础 RFC 5389 误当作 RFC 5780 过滤行为探测。
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StunSite {
    pub id: String,
    pub host: String,
    pub ports: [u16; 2],
    pub supports_rfc5780: bool,
}

/// 与具体中继 URL 绑定的 QAD（QUIC 地址发现）端点，避免多中继时主机/端口歧义。
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct QadEndpoint {
    pub relay_url: String,
    pub host: String,
    pub port: u16,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    relay_url: Option<String>,
    embedded_relay_enabled: bool,
    relay_quic_port: Option<u16>,
    pub relay_stun_ports: Option<[u16; 2]>,
    relay_quic_cert_pem: Option<String>,
    registration_mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    nat_discovery: Option<NatDiscovery>,
}

/// `GET /api/v1/health`：返回服务健康状态、版本、自发现中继地址、QAD UDP 端口/最新固定证书、注册策略
/// 以及向后兼容的 `nat_discovery` v2 扩展。
///
/// 双端口 STUN 仅发布已成功绑定的一对端口，缺失时保持其他发现字段可用；旧字段值语义不变。
/// 同源中继推导规则：
/// - 显式配置了 `--public-relay-url` 或禁用了内置中继时，始终原样返回 `advertised_relay_url`；
/// - 未显式配置 `--public-relay-url` 且内置中继监听通配地址（`0.0.0.0` / `::`），或内置中继监听环回
///   但客户端通过非环回 `Host` / 可信反代域名访问时，结合请求 `Host` 与可信 `X-Forwarded-Proto` 推导
///   同源 `http(s)://<host>/relay`，避免对跨机客户端错误返回 `http://127.0.0.1:3340`。
async fn health_handler(
    State(state): State<AppState>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
) -> Json<HealthResponse> {
    let mode: RegistrationMode = state.config.registration_mode;
    let cert_state = state
        .qad_cert_health
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let relay_url = resolve_health_relay_url(&state, peer_ip, &headers);
    let qad = resolve_qad_advertisement(&state, relay_url.as_deref(), &cert_state);
    let nat_discovery = build_nat_discovery(
        &state,
        relay_url.as_deref(),
        peer_ip,
        &headers,
        qad.as_ref(),
    );
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        relay_url,
        embedded_relay_enabled: state.embedded_relay_enabled,
        relay_quic_port: qad.as_ref().map(|advert| advert.bound_port),
        relay_stun_ports: state.relay_stun_ports,
        relay_quic_cert_pem: qad.as_ref().map(|advert| advert.cert_pem.clone()),
        registration_mode: mode.as_str(),
        nat_discovery,
    })
}

/// 一次健康检查中最终可对外下发的 QAD 通告材料；旧字段与 `nat_discovery.qad` 共用同一把关结果。
struct QadAdvertisement {
    bound_port: u16,
    endpoint: QadEndpoint,
    cert_pem: String,
}

/// 解析并校验最终推导出的 QAD 主机是否被当前生效证书 SAN 覆盖。
///
/// 未覆盖时绝不返回必然 TLS 校验失败的通告（同时省略旧版 `relay_quic_port` / `relay_quic_cert_pem`），
/// 并以限频告警提示运维显式配置 `--public-relay-url` 或 `--public-relay-quic-host`，
/// 避免根据外部请求 `Host` 动态重签证书造成证书抖动或被恶意 Host 触发重签。
fn resolve_qad_advertisement(
    state: &AppState,
    relay_url: Option<&str>,
    cert_state: &QadHealthCert,
) -> Option<QadAdvertisement> {
    let bound_port = state.relay_quic_port?;
    let url = relay_url?;
    let cert_pem = cert_state.cert_pem.as_ref()?;
    let relay_host = url_host(url);
    let host = state
        .config
        .public_relay_quic_host
        .clone()
        .or_else(|| relay_host.or_else(|| url_host(url)))?;

    if !cert_state.covers_host(&host) {
        if state.qad_san_warning_gate.should_warn() {
            warn!(
                advertised_host = %host,
                public_relay_url = ?state.config.public_relay_url,
                public_relay_quic_host = ?state.config.public_relay_quic_host,
                "当前 QAD 证书 SAN 未覆盖健康检查推导出的对外主机，已省略不可用的 QAD 通告；\
                 请显式配置 --public-relay-url 或 --public-relay-quic-host 使其与证书 SAN 一致"
            );
        }
        return None;
    }

    Some(QadAdvertisement {
        bound_port,
        endpoint: QadEndpoint {
            relay_url: url.to_owned(),
            host,
            port: state.config.public_relay_quic_port.unwrap_or(bound_port),
        },
        cert_pem: cert_pem.clone(),
    })
}

/// 构建 NAT 发现 v2 扩展：旧字段始终按实际绑定值保留，本结构仅承载外部可达地址与能力声明。
///
/// 回退规则：未显式配置对外主机时优先取本次解析出的中继 URL 主机，再退到请求 Host 推导的同源主机名；
/// 未显式配置对外端口时回退为实际绑定端口。只有存在可用 STUN 站点或已通过 SAN 校验的 QAD 端点时才输出对象。
fn build_nat_discovery(
    state: &AppState,
    relay_url: Option<&str>,
    peer_ip: Option<std::net::IpAddr>,
    headers: &HeaderMap,
    qad_advertisement: Option<&QadAdvertisement>,
) -> Option<NatDiscovery> {
    let relay_host = relay_url.and_then(url_host);
    let fallback_host = relay_host.clone().or_else(|| {
        derive_same_origin_relay_url(peer_ip, headers, &state.config.trusted_proxies)
            .as_deref()
            .and_then(url_host)
    });

    let mut stun_sites = Vec::new();
    if let Some(bound_ports) = state.relay_stun_ports {
        let host = state
            .config
            .public_stun_host
            .clone()
            .or_else(|| fallback_host.clone())
            .or_else(|| advertiseable_bind_ip(state.config.stun_bind));
        if let Some(host) = host {
            stun_sites.push(StunSite {
                id: "embedded".to_owned(),
                host,
                ports: state.config.public_stun_ports.unwrap_or(bound_ports),
                supports_rfc5780: false,
            });
        }
    }
    for site in &state.config.extra_stun_sites {
        stun_sites.push(StunSite {
            id: site.id.trim().to_owned(),
            host: site.host.trim().to_owned(),
            ports: site.ports,
            supports_rfc5780: site.supports_rfc5780,
        });
    }

    let qad: Vec<QadEndpoint> = qad_advertisement
        .map(|advert| vec![advert.endpoint.clone()])
        .unwrap_or_default();

    (!stun_sites.is_empty() || !qad.is_empty()).then_some(NatDiscovery {
        version: 2,
        stun_sites,
        qad,
    })
}

/// 提取合法 URL 的主机名（IPv6 返回裸地址），用于关联对外主机与中继地址。
fn url_host(url: &str) -> Option<String> {
    match Url::parse(url).ok()?.host()? {
        url::Host::Domain(domain) => Some(domain.to_owned()),
        url::Host::Ipv4(ip) => Some(ip.to_string()),
        url::Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

/// 监听地址仅在非通配时作为最后的对外 STUN 主机回退，避免通告不可达的 0.0.0.0/::。
fn advertiseable_bind_ip(bind: SocketAddr) -> Option<String> {
    let ip = bind.ip().to_canonical();
    (!ip.is_unspecified()).then(|| ip.to_string())
}

/// 根据显式配置、内置中继绑定形态及当前请求头决定 `/api/v1/health` 返回的 `relay_url`。
fn resolve_health_relay_url(
    state: &AppState,
    peer_ip: Option<std::net::IpAddr>,
    headers: &HeaderMap,
) -> Option<String> {
    if state.config.public_relay_url.is_some() || !state.embedded_relay_enabled {
        return state.advertised_relay_url.clone();
    }

    let bound_ip = state
        .embedded_relay_bound_addr
        .map(|addr| addr.ip().to_canonical());
    let derived = derive_same_origin_relay_url(peer_ip, headers, &state.config.trusted_proxies);

    match (bound_ip, derived) {
        (Some(ip), Some(url)) if ip.is_unspecified() => Some(url),
        (Some(ip), Some(url)) if ip.is_loopback() && !is_loopback_url_or_authority(&url) => {
            Some(url)
        }
        _ => state.advertised_relay_url.clone(),
    }
}

/// 组装全部 `/api/v1/*`、`/web/*`、同源 `/relay` 路由，并附加受控 CORS 与安全请求体上限。
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/health", get(health_handler))
        .route("/api/v1/auth/register", post(auth::register))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/me", get(auth::me))
        .route("/api/v1/devices/register", post(devices::register_device))
        .route("/api/v1/devices/heartbeat", post(devices::heartbeat_device))
        .route("/api/v1/devices", get(devices::list_devices))
        .route("/api/v1/resolve/{alias}", get(devices::resolve_alias))
        .route(
            "/api/v1/devices/{endpoint_id}",
            patch(devices::patch_device).delete(devices::delete_device),
        )
        .route(
            "/api/v1/devices/{endpoint_id}/alias/force",
            post(devices::force_set_alias),
        )
        .route(
            "/api/v1/devices/{endpoint_id}/alias/bind",
            post(devices::bind_alias),
        )
        .route(
            "/api/v1/devices/{endpoint_id}/heartbeat",
            post(devices::heartbeat_device_anonymous),
        )
        .route("/web", get(web_static::redirect_web_root))
        .route(
            "/web/",
            get(web_static::serve_web_index).head(web_static::serve_web_index),
        )
        .route(
            "/web/{*path}",
            get(web_static::serve_web_asset).head(web_static::serve_web_asset),
        )
        .route("/relay", any(relay_proxy::proxy_relay_request))
        .route("/relay/", any(relay_proxy::proxy_relay_request))
        .route("/relay/{*rest}", any(relay_proxy::proxy_relay_request))
        .route("/ping", get(relay_proxy::proxy_relay_request))
        .route("/generate_204", get(relay_proxy::proxy_relay_request))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            access_key::access_key_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            cors::cors_middleware,
        ))
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// QAD SAN 告警限频器必须在窗口内只放行一次，避免高频健康检查或恶意 Host 刷屏。
    #[test]
    fn qad_san_warning_gate_rate_limits_repeated_warnings() {
        let gate = QadSanWarningGate::default();
        let start = Instant::now();
        assert!(gate.should_warn_at(start));
        assert!(!gate.should_warn_at(start + Duration::from_secs(1)));
        assert!(!gate.should_warn_at(start + QAD_SAN_WARN_INTERVAL - Duration::from_millis(1)));
        assert!(gate.should_warn_at(start + QAD_SAN_WARN_INTERVAL));
        assert!(!gate.should_warn_at(start + QAD_SAN_WARN_INTERVAL + Duration::from_secs(1)));
    }
}
