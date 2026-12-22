//! 内置真实 `iroh-relay 1.5` 中继与 QUIC 地址发现（QAD）服务封装。
//!
//! - HTTP/WebSocket `/relay` 与客户端 `iroh 1.5.0` 协议完全兼容，端到端加密透传；
//! - 默认同时启用 UDP QUIC 地址发现（QAD，默认 `0.0.0.0:7842`），并支持自签证书有效期巡检与原子热轮换；
//! - 支持 `--disable-embedded-relay` 关闭内置中继并仅对外通告 `--public-relay-url`，或 `--disable-relay-quic` 单独关闭 QAD。
//!
//! @author kongweiguang

use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use chrono::{DateTime, Utc};
use iroh_base::EndpointId;
use iroh_relay::server::{
    Access, AccessControl, ClientRequest, ConnectionId, QuicConfig as IrohQuicConfig,
    RelayConfig as IrohRelayConfig, Server as IrohRelayServer,
    ServerConfig as IrohRelayServerConfig,
};
use tracing::{info, warn};

use crate::{
    config::{ServerConfig, validate_relay_url_str},
    error::ServerError,
    relay_tls::{QadCertRotator, QadHealthCert, load_or_generate_qad_tls},
    security::constant_time_eq,
    storage::SqliteStore,
};

const RELAY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// 运行期内置中继句柄，支持观测 HTTP/QUIC QAD 实际监听套接字、热轮换 QAD 证书与有界优雅关闭。
pub struct EmbeddedRelay {
    server: Option<IrohRelayServer>,
    bound_addr: Option<SocketAddr>,
    quic_bound_addr: Option<SocketAddr>,
    qad_cert_rotator: Option<QadCertRotator>,
    health_cert: Arc<RwLock<QadHealthCert>>,
    advertised_url: Option<String>,
}

impl EmbeddedRelay {
    /// 根据服务端配置启动内置 `iroh-relay`（及可选 QUIC QAD）服务，或在禁用模式下仅保留外部通告地址。
    pub async fn start(config: &ServerConfig, store: SqliteStore) -> Result<Self, ServerError> {
        let health_cert = Arc::new(RwLock::new(QadHealthCert::default()));
        Self::start_with_shared_cert_state(config, health_cert, store).await
    }

    /// 使用与 `AppState` 共享的证书状态启动内置中继，使 PEM 与 SAN 覆盖集合热轮换时原子同步至健康检查。
    /// `store` 仅用于中继鉴权被拒日志按 endpoint 反查来源机主机名。
    pub async fn start_with_shared_cert_state(
        config: &ServerConfig,
        health_cert: Arc<RwLock<QadHealthCert>>,
        store: SqliteStore,
    ) -> Result<Self, ServerError> {
        let normalized_public_url = config
            .public_relay_url
            .as_deref()
            .map(validate_relay_url_str)
            .transpose()?;

        if config.disable_embedded_relay {
            info!(
                public_relay_url = ?normalized_public_url,
                "已禁用内置 Iroh Relay，仅对外通告配置的外部中继地址"
            );
            return Ok(Self {
                server: None,
                bound_addr: None,
                quic_bound_addr: None,
                qad_cert_rotator: None,
                health_cert,
                advertised_url: normalized_public_url,
            });
        }

        let mut relay_cfg = IrohRelayConfig::new(config.relay_bind);
        // 始终挂接入控制：配置访问密钥时校验 auth_token 防止陌生人白嫖中继；
        // 未配置时放行全部，仅记录连接来源供断开日志带客户端信息。
        relay_cfg.access = Arc::new(AccessKeyControl {
            access_key: config.access_key.clone(),
            store,
            peers: Mutex::new(HashMap::new()),
        });
        if config.access_key.is_some() {
            info!("内置 Iroh Relay 已启用访问密钥鉴权（auth_token）");
        }
        let mut server_cfg = IrohRelayServerConfig::default();
        server_cfg.relay = Some(relay_cfg);

        let mut qad_cert_rotator = None;
        if !config.disable_relay_quic {
            let tls_material = load_or_generate_qad_tls(
                config,
                normalized_public_url.as_deref(),
                Arc::clone(&health_cert),
            )?;
            let mut quic_cfg = IrohQuicConfig::new(config.relay_quic_bind);
            quic_cfg.server_config = Some(tls_material.server_config);
            server_cfg.quic = Some(quic_cfg);
            qad_cert_rotator = Some(tls_material.rotator);
        }

        let server = IrohRelayServer::spawn(server_cfg)
            .await
            .map_err(|err| ServerError::Relay(format!("启动内置 Iroh Relay 失败：{err}")))?;

        let bound_addr = server
            .http_addr()
            .ok_or_else(|| ServerError::Relay("内置 Iroh Relay 未返回有效监听地址".to_owned()))?;
        let quic_bound_addr = server.quic_addr();

        let advertised_url = match normalized_public_url {
            Some(url) => Some(url),
            None => {
                let derived = derive_local_relay_url(bound_addr);
                if bound_addr.ip().is_unspecified() {
                    warn!(
                        relay_bind = %bound_addr,
                        derived_url = %derived,
                        "未指定 --public-relay-url，健康检查将临时通告本机推导地址；跨网部署请显式配置公网 HTTPS 地址"
                    );
                }
                Some(derived)
            }
        };

        info!(
            relay_bind = %bound_addr,
            relay_quic_bind = ?quic_bound_addr,
            advertised_url = ?advertised_url,
            "内置 Iroh Relay 中继服务已启动"
        );

        Ok(Self {
            server: Some(server),
            bound_addr: Some(bound_addr),
            quic_bound_addr,
            qad_cert_rotator,
            health_cert,
            advertised_url,
        })
    }

    /// 返回内置中继是否处于启用运行状态。
    pub fn is_embedded_enabled(&self) -> bool {
        self.server.is_some()
    }

    /// 返回内置中继 HTTP/WebSocket 实际绑定的本地 TCP 套接字地址（禁用时返回 `None`）。
    pub fn bound_addr(&self) -> Option<SocketAddr> {
        self.bound_addr
    }

    /// 返回同进程反代可直连的回环上游地址（将 `0.0.0.0` / `::` 规范化为 `127.0.0.1` / `::1`）。
    pub fn local_proxy_target(&self) -> Option<SocketAddr> {
        self.bound_addr.map(normalize_local_connect_addr)
    }

    /// 返回内置 QUIC 地址发现（QAD）实际绑定的 UDP 套接字地址（禁用时返回 `None`）。
    pub fn quic_bound_addr(&self) -> Option<SocketAddr> {
        self.quic_bound_addr
    }

    /// 返回当前生效的 QUIC QAD 公钥证书 PEM 副本，供 `/api/v1/health` 与测试读取。
    pub fn quic_cert_pem(&self) -> Option<String> {
        self.qad_cert_rotator
            .as_ref()
            .map(QadCertRotator::current_cert_pem)
    }

    /// 显式暴露当前自动签发 QAD 证书覆盖的规范化 SAN 主机集合；外部自管证书返回 `None`。
    pub fn quic_cert_covered_san_hosts(&self) -> Option<BTreeSet<String>> {
        self.qad_cert_rotator
            .as_ref()
            .and_then(QadCertRotator::current_covered_san_hosts)
    }

    /// 返回与 `/api/v1/health` 共享的 QAD 证书状态（PEM 与 SAN 覆盖集合原子成对）。
    pub fn shared_qad_cert_state(&self) -> Arc<RwLock<QadHealthCert>> {
        Arc::clone(&self.health_cert)
    }

    /// 返回当前自动签发 QAD 证书的到期 Unix 时间戳（未启用 QAD 或外部自定义证书返回 `None`）。
    pub fn quic_cert_not_after_unix(&self) -> Option<i64> {
        self.qad_cert_rotator
            .as_ref()
            .and_then(QadCertRotator::not_after_unix)
    }

    /// 返回内部 QAD 证书热轮换器克隆句柄，供后台周期巡检任务调用。
    pub(crate) fn qad_cert_rotator(&self) -> Option<QadCertRotator> {
        self.qad_cert_rotator.clone()
    }

    /// 在指定时刻触发一次 QAD 证书有效期检查与必要的原子热轮换。
    pub fn check_and_rotate_qad_cert_at(&self, now: DateTime<Utc>) -> Result<bool, ServerError> {
        let Some(rotator) = &self.qad_cert_rotator else {
            return Ok(false);
        };
        rotator.check_and_rotate_at(now)
    }

    /// 返回面向 `/api/v1/health` 与客户端自发现的对外中继 URL。
    pub fn advertised_url(&self) -> Option<&str> {
        self.advertised_url.as_deref()
    }

    /// 在有界超时预算内优雅关闭内置 `iroh-relay` 与 QUIC QAD，释放监听端口与后台任务。
    pub async fn shutdown(self) {
        let Some(server) = self.server else {
            return;
        };
        match tokio::time::timeout(RELAY_SHUTDOWN_TIMEOUT, server.shutdown()).await {
            Ok(Ok(())) => info!("内置 Iroh Relay 已优雅关闭"),
            Ok(Err(err)) => warn!(error = %err, "内置 Iroh Relay 关闭返回异常"),
            Err(_) => warn!("内置 Iroh Relay 关闭超过 5 秒上限，已放弃等待"),
        }
    }
}

/// 当未配置 `--public-relay-url` 时，基于监听地址推导可直连的 `http://` 中继地址。
fn derive_local_relay_url(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            format!("http://{}:{}", Ipv4Addr::LOCALHOST, addr.port())
        }
        IpAddr::V4(ip) => format!("http://{ip}:{}", addr.port()),
        IpAddr::V6(ip) if ip.is_unspecified() => {
            format!("http://[{}]:{}", Ipv6Addr::LOCALHOST, addr.port())
        }
        IpAddr::V6(ip) => format!("http://[{ip}]:{}", addr.port()),
    }
}

/// 将通配监听地址转换为同机可连接的环回地址，供主 HTTP 端口同源代理至内置中继使用。
fn normalize_local_connect_addr(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::from((Ipv4Addr::LOCALHOST, addr.port()))
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::from((Ipv6Addr::LOCALHOST, addr.port()))
        }
        _ => addr,
    }
}

/// 基于服务端访问密钥的中继接入控制：配置密钥时仅放行 `auth_token` 一致的客户端；
/// 同时记录每条连接的来源 IP，断开日志带 IP+主机名+ID 便于定位是哪台机。
struct AccessKeyControl {
    access_key: Option<String>,
    /// 仅用于日志按 endpoint 反查来源机主机名，不参与鉴权判定。
    store: SqliteStore,
    /// 已放行连接的来源 IP（连接 ID -> IP），断开时取出打日志。
    peers: Mutex<HashMap<ConnectionId, String>>,
}

impl std::fmt::Debug for AccessKeyControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessKeyControl").finish_non_exhaustive()
    }
}

/// 来源 IP：经主端口反代时代理已剥离伪造头并写入真实客户端 IP 的
/// x-forwarded-for；直连中继端口无此头，记 unknown。
fn peer_ip_of(request: &ClientRequest) -> String {
    request
        .headers()
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("unknown")
        .to_owned()
}

impl AccessKeyControl {
    /// 按 endpoint 反查已注册设备的主机名与自定义 ID，未注册返回占位。
    async fn identity_of(&self, endpoint_id: &str) -> (String, String) {
        self.store
            .find_device_identity_by_endpoint(endpoint_id.to_owned())
            .await
            .ok()
            .flatten()
            .map(|(name, alias)| (name, alias.unwrap_or_default()))
            .unwrap_or_else(|| ("未注册".to_owned(), String::new()))
    }
}

impl AccessControl for AccessKeyControl {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let peer_ip = peer_ip_of(request);
        let allowed = match self.access_key.as_deref() {
            None => true,
            Some(access_key) => {
                let provided = request.auth_token().unwrap_or_default();
                let provided = provided.trim();
                !provided.is_empty() && constant_time_eq(provided.as_bytes(), access_key.as_bytes())
            }
        };
        if allowed {
            if let Ok(mut peers) = self.peers.lock() {
                peers.insert(request.connection_id(), peer_ip);
            }
            Access::Allow
        } else {
            let provided_len = request.auth_token().unwrap_or_default().trim().len();
            let endpoint_id = request.endpoint_id().to_string();
            let (hostname, alias) = self.identity_of(&endpoint_id).await;
            warn!(
                peer_ip,
                hostname,
                alias,
                endpoint_id,
                token_len = provided_len,
                "中继连接鉴权被拒（token_len 0=未带密钥）"
            );
            Access::Deny {
                reason: Some("missing or invalid access key".to_owned()),
            }
        }
    }

    fn on_disconnect(&self, endpoint_id: EndpointId, connection_id: ConnectionId) {
        let peer_ip = self
            .peers
            .lock()
            .ok()
            .and_then(|mut peers| peers.remove(&connection_id))
            .unwrap_or_else(|| "unknown".to_owned());
        let store = self.store.clone();
        // 同步回调不能阻塞运行时，反查主机名放后台任务。
        tokio::spawn(async move {
            let endpoint_id = endpoint_id.to_string();
            let (hostname, alias) = store
                .find_device_identity_by_endpoint(endpoint_id.clone())
                .await
                .ok()
                .flatten()
                .map(|(name, alias)| (name, alias.unwrap_or_default()))
                .unwrap_or_else(|| ("未注册".to_owned(), String::new()));
            info!(peer_ip, hostname, alias, endpoint_id, "中继客户端断开");
        });
    }
}
