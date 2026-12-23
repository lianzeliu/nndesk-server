//! 服务端核心领域模型、输入规范化校验、网络地址清洗与登录防爆破限流器。
//!
//! 严禁包含任何 SQLite、HTTP 或 Iroh 运行期耦合，保证所有业务不变量集中校验、可独立测试。
//!
//! @author kongweiguang

mod net;
mod rate_limiter;

pub use net::{IpCidr, is_filtered_direct_ip, normalize_direct_addrs};
pub use rate_limiter::{
    DEFAULT_REGISTER_MAX_PER_WINDOW, DEFAULT_REGISTER_WINDOW_SECS, LoginRateLimiter,
    MAX_BRUTE_FORCE_TRACKED_KEYS, MAX_REGISTER_TRACKED_IPS, RegisterRateLimiter,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::ServerError;

/// 用户名最小长度。
pub const MIN_USERNAME_LEN: usize = 3;
/// 用户名最大长度。
pub const MAX_USERNAME_LEN: usize = 32;
/// 密码最小长度。
pub const MIN_PASSWORD_LEN: usize = 1;
/// 密码最大长度（字节）。
pub const MAX_PASSWORD_BYTES: usize = 128;
/// 单台设备最多保存的直连候选地址条数，防止恶意超大 JSON 膨胀数据库。
pub const MAX_DIRECT_ADDRS: usize = 32;
/// 自定义 ID（alias）最小长度（1 位起）。
pub const MIN_DEVICE_ALIAS_LEN: usize = 1;
/// 自定义 ID（alias）最大长度。
pub const MAX_DEVICE_ALIAS_LEN: usize = 20;
/// 机器在线判定窗口（秒）：`last_seen_at` 在此窗口内即 `online = true`（新协议固定 45 秒）。
pub const ONLINE_WINDOW_SECS: i64 = 45;
/// 免密信任（trusted）有效期（天）：超过未活跃的 trusted endpoint 不再下发。
pub const TRUSTED_TTL_DAYS: i64 = 30;

/// 规范化后的唯一用户名值对象（3–32 字符，小写 ASCII 字母/数字/`_`/`-`/`.`）。
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct Username(String);

impl Username {
    /// 校验并规范化用户名：去除首尾空白并统一转为小写，防止大小写绕过唯一约束。
    pub fn parse(raw: &str) -> Result<Self, ServerError> {
        let trimmed = raw.trim();
        if trimmed.len() < MIN_USERNAME_LEN || trimmed.len() > MAX_USERNAME_LEN {
            return Err(ServerError::invalid_input(
                "username",
                format!("用户名长度必须在 {MIN_USERNAME_LEN} 到 {MAX_USERNAME_LEN} 个字符之间"),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        let valid_chars = lower
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
        if !valid_chars || !lower.as_bytes()[0].is_ascii_alphanumeric() {
            return Err(ServerError::invalid_input(
                "username",
                "用户名必须以字母或数字开头，仅允许 ASCII 字母、数字、'_'、'-' 与 '.'",
            ));
        }
        Ok(Self(lower))
    }

    /// 返回规范化后的用户名切片。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 校验账号密码长度边界，拒绝空密码、弱短密码与超长 DoS 输入。
pub fn validate_password(password: &str) -> Result<(), ServerError> {
    let char_count = password.chars().count();
    if char_count < MIN_PASSWORD_LEN {
        return Err(ServerError::invalid_input(
            "password",
            format!("密码长度不能少于 {MIN_PASSWORD_LEN} 个字符"),
        ));
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(ServerError::invalid_input(
            "password",
            format!("密码不能超过 {MAX_PASSWORD_BYTES} 字节"),
        ));
    }
    Ok(())
}

/// 规范化后的 Iroh `EndpointId` 文本标识（与桌面端 `EndpointIdentity` 规则严格对齐）。
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct EndpointIdStr(String);

impl EndpointIdStr {
    /// 校验并规范化 `endpoint_id`：去除首尾空白、统一小写、校验长度与安全字符集。
    pub fn parse(raw: &str) -> Result<Self, ServerError> {
        let trimmed = raw.trim();
        if trimmed.len() < 8 || trimmed.len() > 128 {
            return Err(ServerError::invalid_input(
                "endpoint_id",
                "endpoint_id 长度必须在 8 到 128 个字符之间",
            ));
        }
        if !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(ServerError::invalid_input(
                "endpoint_id",
                "endpoint_id 仅允许 ASCII 字母、数字、'-' 与 '_'",
            ));
        }
        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    /// 返回规范化后的字符串切片。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 机器操作系统枚举，序列化采用全小写契约（`windows` / `macos` / `linux` / `android` / `ios`）。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceOs {
    Windows,
    Macos,
    Linux,
    Android,
    Ios,
}

impl DeviceOs {
    /// 返回用于数据库持久化与 API 返回的小写标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Macos => "macos",
            Self::Linux => "linux",
            Self::Android => "android",
            Self::Ios => "ios",
        }
    }

    /// 从数据库或文本解析操作系统类型，忽略大小写并拒绝未知值。
    pub fn parse(raw: &str) -> Result<Self, ServerError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "windows" => Ok(Self::Windows),
            "macos" => Ok(Self::Macos),
            "linux" => Ok(Self::Linux),
            "android" => Ok(Self::Android),
            "ios" => Ok(Self::Ios),
            other => Err(ServerError::invalid_input(
                "os",
                format!(
                    "不支持的操作系统 `{other}`，仅支持 windows / macos / linux / android / ios"
                ),
            )),
        }
    }
}

/// 校验并规范化设备自定义 ID（alias）：1–20 位，仅允许 ASCII 字母、数字、`-` 与 `_`，
/// 首位不能为 `0`；统一转为小写存储，使全局唯一约束与解析均不区分大小写。
pub fn normalize_device_alias(raw: &str) -> Result<String, ServerError> {
    let trimmed = raw.trim();
    if trimmed.len() < MIN_DEVICE_ALIAS_LEN || trimmed.len() > MAX_DEVICE_ALIAS_LEN {
        return Err(ServerError::invalid_input(
            "alias",
            format!(
                "自定义 ID 长度必须在 {MIN_DEVICE_ALIAS_LEN} 到 {MAX_DEVICE_ALIAS_LEN} 个字符之间"
            ),
        ));
    }
    if trimmed.starts_with('0') {
        return Err(ServerError::invalid_input(
            "alias",
            "自定义 ID 首位不能为 0",
        ));
    }
    if !trimmed
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(ServerError::invalid_input(
            "alias",
            "自定义 ID 仅允许 ASCII 字母、数字、'-' 与 '_'",
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// 校验并裁剪设备显示名称（1–64 字符）。
pub fn normalize_device_name(raw: &str) -> Result<String, ServerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 {
        return Err(ServerError::invalid_input(
            "name",
            "设备名称长度必须在 1 到 64 个字符之间",
        ));
    }
    Ok(trimmed.to_owned())
}

/// 校验并规范化标准 6 字节以太网 MAC 地址为 `AA:BB:CC:DD:EE:FF` 格式。
pub fn normalize_mac_address(raw: &str) -> Result<String, ServerError> {
    let trimmed = raw.trim();
    let sep = if trimmed.contains(':') {
        ':'
    } else if trimmed.contains('-') {
        '-'
    } else {
        return Err(ServerError::invalid_input(
            "wol_mac",
            "MAC 地址必须使用 ':' 或 '-' 分隔 6 组十六进制字节",
        ));
    };
    let parts: Vec<&str> = trimmed.split(sep).collect();
    if parts.len() != 6 {
        return Err(ServerError::invalid_input(
            "wol_mac",
            "MAC 地址必须包含恰好 6 组字节",
        ));
    }
    let mut normalized = Vec::with_capacity(6);
    for part in parts {
        if part.len() != 2 {
            return Err(ServerError::invalid_input(
                "wol_mac",
                "MAC 地址每组必须为两位十六进制字符",
            ));
        }
        let value = u8::from_str_radix(part, 16)
            .map_err(|_| ServerError::invalid_input("wol_mac", "MAC 地址包含非法十六进制字符"))?;
        normalized.push(format!("{value:02X}"));
    }
    Ok(normalized.join(":"))
}

/// 校验可选 WoL 广播地址字符串（长度 1–64 且不含控制字符）。
pub fn normalize_wol_broadcast(raw: &str) -> Result<String, ServerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
        return Err(ServerError::invalid_input(
            "wol_broadcast",
            "WoL 广播地址格式无效",
        ));
    }
    Ok(trimmed.to_owned())
}

/// 校验可选单条中继 URL 格式，允许 `http://` 或 `https://`。
pub fn normalize_optional_relay_url(raw: Option<&str>) -> Result<Option<String>, ServerError> {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed = Url::parse(value)
        .map_err(|err| ServerError::invalid_input("relay_url", format!("非法中继地址：{err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(ServerError::invalid_input(
            "relay_url",
            "relay_url 必须为合法的 http:// 或 https:// 地址",
        ));
    }
    Ok(Some(value.to_owned()))
}

/// 数据库持久化的账号记录视图。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub created_at: DateTime<Utc>,
    pub disabled: bool,
}

/// 数据库持久化的会话记录视图（仅持有 Token 的 BLAKE3 十六进制摘要）。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionRecord {
    pub id: String,
    pub user_id: String,
    pub token_hash: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// 数据库持久化的机器记录视图：身份是 `(user_id, fingerprint)`，
/// `endpoint_id` 只是当前寻址（删配置重生成后变化，行与 alias 不变）。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineRecord {
    pub user_id: String,
    pub fingerprint: String,
    pub endpoint_id: String,
    pub name: String,
    pub os: DeviceOs,
    /// 全局唯一自定义 ID（小写规范化存储，存于 `aliases` 表）；未设置时为 `None`。
    pub alias: Option<String>,
    pub favorite: bool,
    pub wol_mac: Option<String>,
    pub wol_broadcast: Option<String>,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
    /// 机器自测到服务端的最近一次往返延迟（毫秒）；未上报时为 `None`。
    pub latency_ms: Option<u32>,
    /// 该机器当前是否登录本账号：logout 带指纹置 `false`（其他端列表移入
    /// 「其他设备」、不免密），登录态 report 恢复 `true`；免登录 endpoint
    /// 地址刷新不动此标记。
    pub logged_in: bool,
    pub last_seen_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl MachineRecord {
    /// `last_seen_at` 在 45 秒窗口内即在线（时钟略超前也视为在线）。
    pub fn is_online(&self, now: DateTime<Utc>) -> bool {
        now.signed_duration_since(self.last_seen_at).num_seconds() <= ONLINE_WINDOW_SECS
    }
}

/// 校验并规范化机器指纹（主板 SMBIOS UUID 哈希等稳定标识）：去空白、转小写，
/// 1–128 字符，仅允许 ASCII 字母、数字、`-` 与 `_`。指纹是机器身份主键，
/// 非法值直接拒绝，避免脏身份建行。
pub fn normalize_fingerprint(raw: &str) -> Result<String, ServerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(ServerError::invalid_input(
            "fingerprint",
            "fingerprint 长度必须在 1 到 128 个字符之间",
        ));
    }
    if !trimmed
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(ServerError::invalid_input(
            "fingerprint",
            "fingerprint 仅允许 ASCII 字母、数字、'-' 与 '_'",
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}
