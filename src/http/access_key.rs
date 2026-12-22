//! 服务端访问密钥中间件：配置 `--access-key` 后，除健康检查外全部 `/api/v1/*`
//! 接口必须携带一致的 `X-Access-Key` 请求头，防止陌生人使用自建服务器的
//! 账号/设备目录与自定义 ID 解析能力。
//!
//! 安全边界：
//! - 未配置访问密钥时完全放行，保持旧版开放行为（向后兼容）；
//! - `GET /api/v1/health` 始终放行（容器探针与客户端自发现依赖它）；
//! - 同源 `/relay` 网关与 `/web/` 静态托管不在本中间件拦截范围——
//!   中继连接的鉴权由内置中继的 `AccessControl` 按 auth_token 校验；
//! - 密钥比较走常量时间比较，避免时序侧信道逐字猜测。
//!
//! @author kongweiguang

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};

use std::net::SocketAddr;

use axum::extract::ConnectInfo;
use tracing::warn;

use crate::{
    error::ServerError,
    http::{AppState, client_ip::resolve_client_ip},
    security::constant_time_eq,
};

/// 访问密钥请求头名称。
pub const ACCESS_KEY_HEADER: &str = "x-access-key";

/// Axum 中间件：依据 `config.access_key` 校验 `/api/v1/*`（健康检查除外）的访问密钥。
pub async fn access_key_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(expected) = state.config.access_key.as_deref() else {
        return next.run(req).await;
    };
    let path = req.uri().path();
    if !path.starts_with("/api/v1/") || path == "/api/v1/health" {
        return next.run(req).await;
    }
    // CORS 预检不携带自定义头，交给 CORS 中间件处理，避免浏览器端预检被误拦。
    if req.method() == axum::http::Method::OPTIONS {
        return next.run(req).await;
    }
    let provided = req
        .headers()
        .get(ACCESS_KEY_HEADER)
        .and_then(|val| val.to_str().ok())
        .map(str::trim)
        .unwrap_or_default();
    if provided.is_empty() || !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        let peer_ip = resolve_client_ip(
            req.extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(addr)| addr.ip()),
            req.headers(),
            &state.config.trusted_proxies,
        );
        warn!(
            peer_ip,
            path,
            method = %req.method(),
            token_len = provided.len(),
            "API 访问密钥被拒（token_len 0=未带密钥）"
        );
        return ServerError::Forbidden("缺少或错误的 X-Access-Key 访问密钥".to_owned())
            .into_response();
    }
    next.run(req).await
}
