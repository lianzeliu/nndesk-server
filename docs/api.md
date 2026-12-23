<!-- @author kongweiguang -->
# NNDesk Server HTTP/JSON API 对接文档（机器同步新协议，schema v8）

本文档面向 `nndesk-desktop` / `nndesk-host` / `nndesk-mobile` 客户端开发与联调，自包含全部接口路径、认证规范、机器同步模型（身份 `(user, fingerprint)`、alias 独立指向、trusted 免密集合）、请求/响应字段语义、错误码与联调步骤，无需阅读服务端源码即可直接对接。

## 1. 职责与前置约定

- **职责边界**：`nndesk-server` 仅提供账号认证、当前账号名下机器同步、自定义 ID 解析与可选内置 Iroh Relay 加密中继转发；**所有远程桌面音视频、键鼠控制与文件传输均在客户端之间通过 Iroh QUIC（TLS 1.3）端到端加密传输，服务端无法解密任何远程桌面负载**。
- **基础地址**：默认监听 `http://0.0.0.0:21116`（生产建议前置 Caddy/Nginx 终止 HTTPS）。
- **数据编码**：全部请求与响应均为 `Content-Type: application/json; charset=utf-8`，单请求体上限 `64 KiB`。
- **时间格式**：所有时间戳均为 UTC RFC 3339 字符串（如 `"2026-12-02T11:30:00Z"`）。
- **认证头**：需鉴权的接口必须在 HTTP 头携带 `Authorization: Bearer <token>`；令牌由注册或登录接口返回（前缀 `nnds_`），服务端仅保存其 BLAKE3 哈希。

## 2. 客户端标准接入流程

机器身份是 `(user_id, fingerprint)`（主板 SMBIOS UUID 哈希等稳定标识），`endpoint_id` 只是当前寻址：删配置重生成新 endpoint 后同指纹 report 覆盖同一行，自定义 ID（alias）自动还在。没有无主行/接管/合并。`online` = `last_seen_at` 在 45 秒内。

### 2.1 桌面端

1. `GET /api/v1/health` 探测连通性，读取 `relay_url`、`relay_quic_port`、`relay_quic_cert_pem`、`registration_mode`（及可选 `nat_discovery` v2）。
2. 登录后周期调用 `POST /api/v1/machines/report`（如每 15s）上报本机指纹/endpoint/名称/地址；空 `direct_addrs`、空 `relay_url` 不覆盖已有非空值。
3. 未登录时周期调用 `POST /api/v1/machines/endpoint`（仅 access-key）刷新已有行的地址，无行 no-op 不建行，保持自定义 ID 解析新鲜。
4. `GET /api/v1/machines` 拉取名下机器与 `trusted_endpoint_ids`（trusted 未过期 30 天 ∪ 本账号 `logged_in=true` 机器 endpoint，去重）合成免密白名单；`logged_in=false` 的机器（已退出账号）放「其他设备」，凭自定义 ID+密码连、不免密。
5. 自定义 ID 用 `PUT /api/v1/machines/{fingerprint}/alias` 设置/清除；被占 409，凭服务器验证码强抢。
6. 主控端登录后 `POST /api/v1/trust/report` 上报自身 endpoint 进免密集合；退出登录前先 `DELETE /api/v1/trust/{endpoint_id}` 再 logout。

### 2.2 移动端

1. 探测 health 并登录；`GET /api/v1/machines` 拉取「我的电脑」列表（只读，不写回）。
2. 连接前按自定义 ID `GET /api/v1/resolve/{alias}`（access-key）重新解析 endpoint 与 direct_addrs。
3. 登录后 `POST /api/v1/trust/report` 上报手机 endpoint；退出登录前先删 trust 再 logout。

## 3. 统一错误格式与状态码

所有非 2xx 响应均返回如下结构（5xx 已做脱敏，不暴露内部 SQL 或堆栈）：

```json
{
  "error": {
    "code": "unauthorized",
    "message": "认证失败：登录令牌无效、已过期或已注销"
  }
}
```

当触发登录防爆破限流（HTTP `429`）时，响应头附带 `Retry-After: <seconds>`，响应体额外包含 `retry_after_secs`：

```json
{
  "error": {
    "code": "too_many_requests",
    "message": "请求过于频繁，请在 15 秒后重试",
    "retry_after_secs": 15
  }
}
```

| HTTP 状态码 | `error.code` | 业务语义 |
| --- | --- | --- |
| `400` | `invalid_input` | 字段缺失、格式非法（用户名/密码/MAC/URL/SocketAddr/OS/Role/查询布尔参数）或移动端伪报 `role = "host"` |
| `401` | `unauthorized` | 未带 Bearer 令牌、令牌无效/过期/已注销、用户名或密码错误、账号已禁用 |
| `403` | `forbidden` | 注册已关闭（`closed`）或邀请码错误/缺失（`invite`） |
| `404` | `not_found` | 设备不存在或**不属于当前登录账号**（跨账号统一 404 防存在性泄露） |
| `409` | `conflict` | 用户名已被占用（不区分大小写） |
| `429` | `too_many_requests` | 触发 `(username, client_ip)` 登录防爆破退避锁定 |
| `500` | `storage_error` / `internal_error` | 服务端内部故障 |

## 4. 接口明细

### 4.1 `GET /api/v1/health`（无需鉴权）

健康检查与中继地址自发现。

**响应（`200 OK`）**：

```json
{
  "status": "ok",
  "version": "0.1.5",
  "relay_url": "https://relay.example.com",
  "embedded_relay_enabled": true,
  "relay_quic_port": 7842,
  "relay_stun_ports": [3478, 3479],
  "relay_quic_cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "registration_mode": "open",
  "nat_discovery": {
    "version": 2,
    "stun_sites": [
      {
        "id": "embedded",
        "host": "relay.example.com",
        "ports": [3478, 3479],
        "supports_rfc5780": false
      },
      {
        "id": "cn-b",
        "host": "stun-b.example.com",
        "ports": [3478, 3479],
        "supports_rfc5780": true
      }
    ],
    "qad": [
      {
        "relay_url": "https://relay.example.com",
        "host": "relay.example.com",
        "port": 7842
      }
    ]
  }
}
```

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `status` | `string` | 固定 `"ok"` |
| `version` | `string` | 服务端语义版本号 |
| `relay_url` | `string \| null` | 客户端应连接的自定义 Iroh Relay 地址；若禁用内置中继且未配置 `--public-relay-url` 则为 `null` |
| `embedded_relay_enabled` | `bool` | 是否启用了内置 `iroh-relay` |
| `relay_quic_port` | `u16 \| null` | 内置 QUIC 地址发现（QAD）实际监听的 UDP 端口（默认 `7842`）；禁用内置中继或 `--disable-relay-quic` 时为 `null` |
| `relay_stun_ports` | `[u16, u16] \| null` | RFC 5389 STUN 实际绑定的 `[主端口, 备用端口]`，独立于内置中继。显式关闭 STUN、或任一端口绑定失败时为 `null`。客户端应兼容旧版服务端缺少此字段。 |
| `relay_quic_cert_pem` | `string \| null` | 内置 QUIC QAD 服务公钥证书 PEM，供客户端通过 `CaTlsConfig::embedded().with_extra_roots(...)` 执行精确证书固定校验，支持裸 IP 自建部署安全完成 UDP 打洞探测 |
| `registration_mode` | `string` | `"open"` \| `"closed"` \| `"invite"` |
| `nat_discovery` | `object`（可选，缺省不输出） | NAT 发现协议 v2 扩展；存在可用 STUN 站点或 QAD 端点时返回，旧客户端可安全忽略 |

`nat_discovery` 字段：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `version` | `number` | 固定 `2` |
| `stun_sites` | `array` | STUN 观测站点列表，每项含 `id`（`string`，内置站点固定 `"embedded"`）、`host`（`string`）、`ports`（`[u16, u16]` 双观测端口）、`supports_rfc5780`（`bool`，内置基础服务为 `false`）。 |
| `qad` | `array` | 逐中继关联的 QAD 端点列表，每项含 `relay_url`（`string`）、`host`（`string`）、`port`（`u16`）；禁用内置中继或无 QAD 时为 `[]`。 |

> `nat_discovery` 中 `ports` / `host` 可显式配置为外部可达地址，以适配反向代理或 NAT 端口映射；未配置时 `ports` 回退为实际绑定端口，`host` 回退为中继 URL 主机名（再退到请求同源主机名或非通配监听 IP）。旧字段 `relay_quic_port` 与 `relay_stun_ports` 始终保留实际绑定端口语义，确保旧客户端兼容。`nat_discovery` 整体缺省时不输出该键。

> **防火墙提示**：云服务器安全组/防火墙**必须放行 UDP 7842**（或自定义 `--relay-quic-bind` 端口），否则客户端无法通过自建服完成 QUIC 地址发现（QAD）与跨网 P2P UDP 打洞，只能退化为纯中继转发。

双端口 STUN 默认监听 `0.0.0.0:3478` 和 `0.0.0.0:3479`，与内置中继生命周期解耦：即使配置 `--disable-embedded-relay`，只要未显式关闭 STUN 仍会独立启动并通告。防火墙和安全组需放行 **UDP 3478、3479**；如使用 NAT 转发或不同外部端口，请通过 `--public-stun-host` / `--public-stun-ports` 配置 `nat_discovery` 中的外部可达值。客户端可从同一 UDP 套接字向服务端同一 IP 的两个端口发送 Binding 请求，比较观察到的映射端口差值。两次观测本身不足以确认 NAT 类型或预测下次分配。

| CLI 参数 | 环境变量 | TOML 字段 |
| --- | --- | --- |
| `--stun-bind` | `NNDESK_SERVER_STUN_BIND` | `stun_bind` |
| `--stun-alt-bind` | `NNDESK_SERVER_STUN_ALT_BIND` | `stun_alt_bind` |
| `--disable-embedded-stun` | `NNDESK_SERVER_DISABLE_EMBEDDED_STUN` | `disable_embedded_stun`（默认 `false`） |
| `--public-stun-host` | `NNDESK_SERVER_PUBLIC_STUN_HOST` | `public_stun_host` |
| `--public-stun-ports` | `NNDESK_SERVER_PUBLIC_STUN_PORTS` | `public_stun_ports`（两端口数组，如 `[3478, 3479]`） |
| `--public-relay-quic-host` | `NNDESK_SERVER_PUBLIC_RELAY_QUIC_HOST` | `public_relay_quic_host` |
| `--public-relay-quic-port` | `NNDESK_SERVER_PUBLIC_RELAY_QUIC_PORT` | `public_relay_quic_port` |
| `--extra-stun-site` | `NNDESK_SERVER_EXTRA_STUN_SITES` | `extra_stun_sites`（`id` / `host` / `ports` / `supports_rfc5780` 对象数组） |

`--extra-stun-site` 取值为 `id=host:port1,port2`（可重复传参或分号分隔），用于在拥有多个不同公网 IP 的部署中同时通告外部 STUN 观测点；TOML 使用 `[[extra_stun_sites]]` 表数组并可显式设置 `supports_rfc5780`。`id` 不能重复，且不能占用内置保留值 `embedded`。

> **通告主机约束**：`public_stun_host`、`public_relay_quic_host` 与 `extra_stun_sites[].host` 只接受裸主机名或 IP（`2001:db8::1` 与 `[2001:db8::1]` 均可，落盘/输出统一为不带方括号的形式）；端口必须写在 `public_stun_ports`、`public_relay_quic_port` 或站点 `ports` 中。含 `:port` 的值、未指定地址（`0.0.0.0` / `::`）与非法方括号会在启动前直接拒绝，避免健康检查通告客户端无法建连的地址。

> **双端口绑定约束**：内置 STUN 的两个监听需能被单个 `host` 同时通告，因此不能使用相同的固定端口，也不能绑定到两个不同的具体 IP（二者要么为同一 IP，要么至少一方为通配地址）。不满足时启动即失败，而不是先占用端口再静默丢弃 STUN，使健康检查与实际监听分叉；`--disable-embedded-stun` 时该项不再校验。

> **QAD 证书 SAN**：自动签发的 QAD 证书覆盖 `--public-relay-quic-host`（若配置）、中继 URL 主机、QAD/Relay 监听 IP 与回环地址；变更 `--public-relay-quic-host` 后重启会按新 SAN 列表自动重签，无需手工删除 `data_dir` 中的旧证书。

每个有效请求最多收到一个响应，包含 `XOR-MAPPED-ADDRESS` 和 `MAPPED-ADDRESS`。IPv4 响应固定为 44 字节，IPv6 为 68 字节，均大于最短的 20 字节请求。两个端口共用每个源 IP 每秒 80 次、突发 160 次的限额（适配多客户端共享 CGNAT 出口与双端口观测，同时保持固定响应尺寸和有限来源表上限）。

---

### 4.2 `POST /api/v1/auth/register`（无需鉴权）

注册新账号并自动签发会话令牌。

**请求体**：

```json
{
  "username": "alice",
  "password": "StrongPassword!123",
  "invite_code": "OPTIONAL-WHEN-INVITE-MODE"
}
```

- `username`：3–32 字符，必须以 ASCII 字母或数字开头，仅允许字母、数字、`_`、`-`、`.`；服务端规范化为小写并强制唯一。
- `password`：至少 8 个字符，不超过 128 字节。
- `invite_code`：仅在 `registration_mode == "invite"` 时必填。

**响应（`201 Created`）**：

```json
{
  "token": "nnds_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
  "expires_at": "2027-01-01T11:30:00+00:00",
  "user": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "username": "alice"
  }
}
```

---

### 4.3 `POST /api/v1/auth/login`（无需鉴权）

使用账号密码登录并签发新会话令牌。同一 `(username, client_ip)` 连续失败 5 次后触发指数退避锁定（15s → 30s → 60s … 上限 900s）。

**请求体**：

```json
{
  "username": "alice",
  "password": "StrongPassword!123"
}
```

**响应（`200 OK`）**：与 `register` 响应结构完全一致。

---

### 4.4 `POST /api/v1/auth/logout`（需要 Bearer 鉴权）

吊销当前请求使用的会话令牌。可选 body `{"fingerprint": "..."}`：带本机指纹时把该机器标记为已退出账号（`logged_in=false`，其他端移入「其他设备」、不免密，alias 与地址刷新不受影响）；无 body / 空 body / `{}` 兼容旧客户端，不标记。指纹非法或无此机器不报错，登出照常成功。重新登录后 `machines/report` 恢复 `logged_in=true`。

**响应（`200 OK`）**：

```json
{
  "status": "ok"
}
```

---

### 4.5 `GET /api/v1/auth/me`（需要 Bearer 鉴权）

获取当前登录账号概要与名下机器数、trusted 主控端数。

**响应（`200 OK`）**：

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "username": "alice",
  "device_count": 2,
  "controller_count": 1
}
```

- `device_count`：当前账号名下机器数量，与 `GET /api/v1/machines` 返回的 `machines` 数组长度一致。
- `controller_count`：当前账号名下 trusted 免密主控端数量。

---

### 4.6 `POST /api/v1/machines/report`（Bearer）

按 `(user, fingerprint)` 覆盖 upsert 本机行。请求：`{fingerprint, endpoint_id, name, os, relay_url?, direct_addrs[], latency_ms?}`；空 `direct_addrs`/空 `relay_url` 不覆盖已有非空。登录态上报同时恢复 `logged_in=true`。响应 `{machine: {fingerprint, endpoint_id, name, os, alias, favorite, wol_mac, wol_broadcast, relay_url, direct_addrs, latency_ms, logged_in, last_seen_at, online}}`。

### 4.7 `POST /api/v1/machines/endpoint`（仅 access-key，无账号）

请求 `{fingerprint, endpoint_id, relay_url?, direct_addrs[]}`：只更新已有同指纹行的地址/`last_seen_at`，绝不改 `logged_in`，无行 no-op 不建行；空地址不覆盖。恒 `204`。

### 4.8 `GET /api/v1/machines`（Bearer）

响应 `{machines: [同上 machine], trusted_endpoint_ids: [...]}`；trusted 为 30 天未过期 trusted 行 ∪ 本账号 `logged_in=true` 机器 endpoint，去重（已退出机器不免密，trusted 表本身不动）。`online` = last_seen 45 秒内。

### 4.9 `PATCH /api/v1/machines/{fingerprint}`（Bearer）

请求 `{name?, favorite?, wol_mac?, wol_broadcast?}`（`wol_*` 传 `null` 清除），只改自己行，跨账号 `404`。响应 `{machine}`。

### 4.10 `DELETE /api/v1/machines/{fingerprint}`（Bearer）

删机 + 指向它的 alias，跨账号 `404`；删除后该自定义 ID 立即不可解析。

### 4.11 `PUT /api/v1/machines/{fingerprint}/alias`（Bearer）

请求 `{alias: string|null, force?: bool, verification_code?: string}`。alias 校验 1–20 位字母数字 `-_`、首位非 `0`、不区分大小写；`null` 清自己 alias；已指向本机直接成功（手动设相同 ID 必须成功）；被别人占 `409`，`force` 且验证码等于服务端 access key 时改指向（验证码错 `403`）；机不存在 `404`。响应 `{machine}`。

### 4.12 `GET /api/v1/resolve/{alias}`（access-key）

响应 `{alias, endpoint_id, name, os, relay_url, direct_addrs, online, last_seen_at}`（含 direct_addrs）；不存在 `404`，格式非法 `400`。

### 4.13 `POST /api/v1/trust/report` / `DELETE /api/v1/trust/{endpoint_id}`（Bearer）

上报/删除免密主控端 endpoint；trusted 30 天未活跃过期、不再下发。

---

## 5. 零安装 Web 托管、同源 `/relay` 路由与反代/CORS 配置

- **零安装 Web 主控端（`/web/`）**：通过 `--web-dir <PATH>` / `NNDESK_SERVER_WEB_DIR` / TOML `web_dir` 挂载静态产物（未显式配置时自动按序探测 `./web` 与 `../nndesk-web/dist`）。`GET /web` 永久重定向至 `/web/`；静态服务精确返回 `.wasm` (`application/wasm`)、`.js` (`text/javascript; charset=utf-8`)、`.webmanifest` (`application/manifest+json; charset=utf-8`)、`ETag`（支持 `If-None-Match` 304 协商）、`X-Content-Type-Options: nosniff` 与 `Referrer-Policy: no-referrer`，对 HTML 页面额外下发 `X-Frame-Options: DENY` 与兼容 `'wasm-unsafe-eval'` 的同源 CSP，并严防目录穿越。
- **主 HTTP 端口同源 `/relay` 代理**：当内置 `iroh-relay` 启用时，主 HTTP 端口自动挂载 `/relay`、`/relay/*`（含 WebSocket Upgrade 与 `/relay/ping`、`/relay/generate_204`）及 `/ping`、`/generate_204`，转发前剥离未授权客户端伪造的反代头并写入经 `trusted_proxies` 核验的真实客户端 IP；未显式配置 `--public-relay-url` 且中继监听通配地址时，`/api/v1/health` 自动结合请求 `Host` 与可信 `X-Forwarded-Proto` 推导同源 `http(s)://<host>/relay`，同时保留独立 `--relay-bind :3340` 100% 兼容桌面/移动端。
- **注册与登录限流及可信反代**：`POST /api/v1/auth/register` 与 `/login` 统一经 `--trusted-proxy` 校验真实 `ClientIp`；`invite` 模式对错误邀请码施加指数退避防爆破，`open` 模式按单 IP 滑动窗口限流（默认每 15 分钟最多 10 次）防 Argon2id CPU 洪泛。
- **受控 CORS**：通过 `--cors-allow-origin <ORIGIN|*>` / `NNDESK_SERVER_CORS_ALLOW_ORIGINS` / TOML `cors_allow_origins` 为独立静态 CDN 部署的 `nndesk-web` 放行 `/api/v1/*` 跨域与 `OPTIONS` 预检请求（默认关闭）。
- **后台自维**：服务端启动及后台周期任务自动回收过期/已吊销 `sessions` 记录（每 15 分钟），并巡检自签名 QAD 证书剩余有效期（`< 7 天` 或已过期时自动重签并原子同步至 QUIC 服务端与 `/api/v1/health`）。

## 6. 本地联调验证步骤

```powershell
# 1. 启动本地服务端（开放注册 + 内置 Iroh Relay）
cargo run -- --bind 127.0.0.1:21116 --relay-bind 127.0.0.1:3340 --data-dir ./tmp-data

# 2. 探测健康检查与自发现中继地址
curl.exe -s http://127.0.0.1:21116/api/v1/health

# 3. 注册账号并换取 Bearer Token
curl.exe -s -X POST http://127.0.0.1:21116/api/v1/auth/register `
  -H "Content-Type: application/json" `
  -d '{"username":"demo","password":"DemoPassword!123"}'
```

> 本接口文档中全部接口、SQLite `v1 -> v2` 平滑迁移、防爆破容量淘汰保护、时序侧信道防护、可信反代 IP 提取、Fake-IP 清洗、过期会话回收、QAD 证书热轮换、`/web/` WASM MIME 托管、同端口 `/relay` 代理与受控 CORS 均已由 `tests/` 全套集成测试实测覆盖。
