//! SQLite 设备目录持久化实现：按 `(user_id, endpoint_id)` 复合主键严格隔离账号归属。
//!
//! @author kongweiguang

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::{
    domain::{DeviceOs, DeviceRecord, DeviceRole, resolve_device_role},
    error::ServerError,
    storage::{SqliteStore, map_sqlite_err, parse_rfc3339},
};

/// 设备行统一列序（与 `row_to_device` 下标一一对应），避免各查询手抄列名漂移。
const DEVICE_COLUMNS: &str = "user_id, endpoint_id, name, alias, os, role, favorite, wol_mac, \
    wol_broadcast, relay_url, direct_addrs_json, last_seen_at, created_at, updated_at, latency_ms, \
    machine_fingerprint";

/// 账号名下按设备角色分类的统计视图。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UserDeviceCounts {
    /// 可被远控的桌面主机（`role == 'host'`）数量。
    pub host_count: u64,
    /// 纯主控端节点（`role == 'controller'`）数量。
    pub controller_count: u64,
}

/// 注册或刷新设备归属记录所需的输入参数。
#[derive(Clone, Debug)]
pub struct RegisterDeviceInput {
    pub user_id: String,
    pub endpoint_id: String,
    pub name: String,
    pub os: DeviceOs,
    pub role: DeviceRole,
    pub favorite: Option<bool>,
    pub wol_mac: Option<String>,
    pub wol_broadcast: Option<String>,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
    /// 主板指纹哈希（十六进制）；上报后立即接管同指纹旧身份记录（不等离线）。
    pub machine_fingerprint: Option<String>,
    pub now: DateTime<Utc>,
}

/// 心跳续期更新设备在线态与寻址信息所需的输入参数。
#[derive(Clone, Debug)]
pub struct HeartbeatDeviceInput {
    pub user_id: String,
    pub endpoint_id: String,
    pub relay_url: Option<String>,
    pub direct_addrs: Option<Vec<String>>,
    /// 设备上一次心跳自测的往返延迟（毫秒）；`None`（旧客户端/首次）保持库中旧值。
    pub latency_ms: Option<u32>,
    pub machine_fingerprint: Option<String>,
    pub now: DateTime<Utc>,
}

/// 免登录绑定自定义 ID 的输入参数（访问密钥已由 HTTP 层校验）。
#[derive(Clone, Debug)]
pub struct BindAliasInput {
    pub endpoint_id: String,
    /// 已规范化为小写的自定义 ID。
    pub alias: String,
    pub name: Option<String>,
    pub os: Option<DeviceOs>,
    /// 强制夺取：事务内先清除其他设备上的同名 alias。
    pub force: bool,
    pub machine_fingerprint: Option<String>,
    pub now: DateTime<Utc>,
}

/// 免登录心跳输入（访问密钥已由 HTTP 层校验）：新主机未登录账号时也要能
/// 注册/接管，否则删配置重生成后服务端无新行、旧 ID 转不过来、手机连不上。
#[derive(Clone, Debug)]
pub struct AnonymousHeartbeatInput {
    pub endpoint_id: String,
    pub name: Option<String>,
    pub os: Option<DeviceOs>,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
    pub latency_ms: Option<u32>,
    pub machine_fingerprint: Option<String>,
    pub now: DateTime<Utc>,
}

/// 设备局部修改参数（仅修改显式传入的字段，未传入保持原值）。
#[derive(Clone, Debug, Default)]
pub struct PatchDeviceInput {
    pub name: Option<String>,
    /// 自定义 ID 三态：`None` 不改、`Some(None)` 清除、`Some(Some(alias))` 设置（须已规范化为小写）。
    pub alias: Option<Option<String>>,
    pub favorite: Option<bool>,
    pub wol_mac: Option<Option<String>>,
    pub wol_broadcast: Option<Option<String>>,
    /// 本机主板指纹哈希：账号行缺失、无主行存在时作收养证明
    /// （与无主行指纹一致，或账号下已有同指纹设备，见 `merge_ownerless_row`）。
    pub machine_fingerprint: Option<String>,
}

impl SqliteStore {
    /// 绑定或更新当前账号下的设备记录（Upsert），并同步刷新最后在线时间、角色与寻址地址。
    ///
    /// 设计约束：在持久化入口再次执行 `resolve_device_role` 领域不变量核验，
    /// 确保任何调用路径都无法将移动端 OS 伪造写入为 `role = 'host'`。
    pub async fn upsert_device(
        &self,
        input: RegisterDeviceInput,
    ) -> Result<DeviceRecord, ServerError> {
        let checked_role = resolve_device_role(input.os, Some(input.role))?;
        let addrs_json = serde_json::to_string(&input.direct_addrs)
            .map_err(|err| ServerError::Internal(format!("序列化直连地址列表失败：{err}")))?;
        let now_str = input.now.to_rfc3339();
        let os_str = input.os.as_str().to_owned();
        let role_str = checked_role.as_str().to_owned();
        let fav_int = input.favorite.map(i64::from);

        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            // 免登录 bind 先建的无主行（user_id 为 NULL）在登录登记同一 endpoint 时
            // 必须合并进账号行，否则会出现账号行 alias 为空 + 无主行残留 alias 的
            // 重复行：列表看不到 ID、PATCH 改 ID 与无主行冲突、旧 ID 残留解析。
            // 登录登记本身即归属证明，账号行不存在时直接收养无主行。
            merge_ownerless_row(
                &tx,
                Some(&input.user_id),
                &input.endpoint_id,
                OwnerlessAdopt::Trusted,
            )?;
            let effective_name = match query_device_in_tx(&tx, &input.user_id, &input.endpoint_id)?
            {
                Some(existing)
                    if is_placeholder_device_name(&input.name)
                        && !is_placeholder_device_name(&existing.name) =>
                {
                    existing.name
                }
                _ => input.name.clone(),
            };
            tx.execute(
                "INSERT INTO devices (
                    user_id, endpoint_id, name, os, role, favorite, wol_mac, wol_broadcast,
                    relay_url, direct_addrs_json, last_seen_at, created_at, updated_at,
                    machine_fingerprint
                 ) VALUES (?1, ?2, ?3, ?4, ?5, COALESCE(?6, 0), ?7, ?8, ?9, ?10, ?11, ?11, ?11, ?12)
                 ON CONFLICT(user_id, endpoint_id) DO UPDATE SET
                    name = excluded.name,
                    os = excluded.os,
                    role = excluded.role,
                    favorite = COALESCE(?6, devices.favorite),
                    wol_mac = COALESCE(excluded.wol_mac, devices.wol_mac),
                    wol_broadcast = COALESCE(excluded.wol_broadcast, devices.wol_broadcast),
                    relay_url = excluded.relay_url,
                    direct_addrs_json = excluded.direct_addrs_json,
                    last_seen_at = excluded.last_seen_at,
                    updated_at = excluded.updated_at,
                    machine_fingerprint = COALESCE(excluded.machine_fingerprint, devices.machine_fingerprint)",
                params![
                    input.user_id,
                    input.endpoint_id,
                    effective_name,
                    os_str,
                    role_str,
                    fav_int,
                    input.wol_mac,
                    input.wol_broadcast,
                    input.relay_url,
                    addrs_json,
                    now_str,
                    input.machine_fingerprint,
                ],
            )
            .map_err(map_sqlite_err)?;
            // 删配置重生成新身份后：同主板指纹旧身份立即接管真删（不等离线
            // TTL，一个 UUID 只一台主机，旧身份已不可能回来），只剩新本机。
            if let Some(fp) = input.machine_fingerprint.as_deref() {
                takeover_same_fingerprint(
                    &tx,
                    fp,
                    &input.endpoint_id,
                    Some(&input.user_id),
                    false,
                )?;
            }

            let device = query_device_in_tx(&tx, &input.user_id, &input.endpoint_id)?
                .ok_or_else(|| ServerError::Storage("写入设备后回读记录缺失".to_owned()))?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(device)
        })
        .await
    }

    /// 续期指定设备的在线心跳并按需刷新中继与直连地址；跨账号或未注册设备返回 `NotFound`。
    pub async fn heartbeat_device(
        &self,
        input: HeartbeatDeviceInput,
    ) -> Result<DeviceRecord, ServerError> {
        let now_str = input.now.to_rfc3339();
        let addrs_json = input
            .direct_addrs
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|err| ServerError::Internal(format!("序列化直连地址列表失败：{err}")))?;

        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            // 服务带 session 心跳但本机行是免登录建的无主行时，凭指纹
            // 证明收养到当前账号，否则心跳永远 404、归属一直断着；
            // 账号行与无主行双行并存时同一入口事务内合并删无主行。
            merge_ownerless_row(
                &tx,
                Some(&input.user_id),
                &input.endpoint_id,
                OwnerlessAdopt::FingerprintProof(input.machine_fingerprint.as_deref()),
            )?;
            let Some(mut device) = query_device_in_tx(&tx, &input.user_id, &input.endpoint_id)?
            else {
                return Err(ServerError::NotFound(format!(
                    "未找到当前账号下的设备 {}",
                    input.endpoint_id
                )));
            };
            if let Some(relay_url) = input.relay_url {
                device.relay_url = Some(relay_url);
            }
            if let Some(addrs) = input.direct_addrs {
                device.direct_addrs = addrs;
            }
            let effective_json = addrs_json.unwrap_or_else(|| {
                serde_json::to_string(&device.direct_addrs).unwrap_or_else(|_| "[]".to_owned())
            });
            tx.execute(
                "UPDATE devices
                 SET relay_url = ?1, direct_addrs_json = ?2, last_seen_at = ?3, updated_at = ?3,
                     latency_ms = COALESCE(?6, latency_ms)
                 WHERE user_id = ?4 AND endpoint_id = ?5",
                params![
                    device.relay_url,
                    effective_json,
                    now_str,
                    input.user_id,
                    input.endpoint_id,
                    input.latency_ms.map(i64::from),
                ],
            )
            .map_err(map_sqlite_err)?;
            // 同 endpoint 无主重复行已在入口合并删除（alias 转到账号行），
            // 心跳只刷账号行即可，解析看到的也是同一行。
            if let Some(fp) = input.machine_fingerprint.as_deref() {
                tx.execute(
                    "UPDATE devices SET machine_fingerprint = ?1
                     WHERE user_id = ?2 AND endpoint_id = ?3",
                    params![fp, input.user_id, input.endpoint_id],
                )
                .map_err(map_sqlite_err)?;
                takeover_same_fingerprint(
                    &tx,
                    fp,
                    &input.endpoint_id,
                    Some(&input.user_id),
                    false,
                )?;
            }
            let updated = query_device_in_tx(&tx, &input.user_id, &input.endpoint_id)?
                .ok_or_else(|| ServerError::Storage("心跳更新后回读设备失败".to_owned()))?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(updated)
        })
        .await
    }

    /// 列出指定账号名下的全部设备（含 `Host` 与 `Controller`），按收藏优先、最近活跃倒序、名称与 ID 稳定排序。
    pub async fn list_devices_for_user(
        &self,
        user_id: String,
    ) -> Result<Vec<DeviceRecord>, ServerError> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            // 列表也是合并入口：本账号任一 endpoint 发现账号行 + 无主重复行，
            // 事务内先合并删无主行再返回，避免 alias 挂无主行时列表看不到 ID、
            // 双行永不合并。只合并、不收养（列表无归属证明）。
            let duplicate_endpoints: Vec<String> = {
                let mut stmt = tx
                    .prepare(
                        "SELECT d.endpoint_id FROM devices d
                         JOIN devices o
                           ON o.endpoint_id = d.endpoint_id AND o.user_id IS NULL
                         WHERE d.user_id = ?1",
                    )
                    .map_err(map_sqlite_err)?;
                let rows = stmt
                    .query_map(params![user_id], |row| row.get::<_, String>(0))
                    .map_err(map_sqlite_err)?;
                let mut endpoints = Vec::new();
                for row in rows {
                    endpoints.push(row.map_err(map_sqlite_err)?);
                }
                endpoints
            };
            for endpoint_id in &duplicate_endpoints {
                merge_ownerless_row(&tx, Some(&user_id), endpoint_id, OwnerlessAdopt::Never)?;
            }
            let devices = {
                let mut stmt = tx
                    .prepare(&format!(
                        "SELECT {DEVICE_COLUMNS}
                         FROM devices
                         WHERE user_id = ?1
                         ORDER BY favorite DESC, last_seen_at DESC, LOWER(name) ASC, endpoint_id ASC"
                    ))
                    .map_err(map_sqlite_err)?;
                let rows = stmt
                    .query_map(params![user_id], row_to_device)
                    .map_err(map_sqlite_err)?;
                let mut devices = Vec::new();
                for row in rows {
                    devices.push(row.map_err(map_sqlite_err)??);
                }
                devices
            };
            tx.commit().map_err(map_sqlite_err)?;
            Ok(devices)
        })
        .await
    }

    /// 局部更新当前账号下指定设备的名称、收藏态或 WoL 配置；跨账号严格返回 `NotFound`。
    pub async fn patch_device(
        &self,
        user_id: String,
        endpoint_id: String,
        patch: PatchDeviceInput,
        now: DateTime<Utc>,
    ) -> Result<DeviceRecord, ServerError> {
        let now_str = now.to_rfc3339();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            // 桌面改本机 ID 时 host 行可能是免登录心跳建的无主行（登录注册
            // 的是同机 controller 身份）：凭指纹证明收养无主行到当前账号
            // 再改，否则 PATCH 永远报「未找到当前账号下的设备」；
            // 双行并存时先合并，否则改 ID 会与自家无主重复行 alias 冲突。
            merge_ownerless_row(
                &tx,
                Some(&user_id),
                &endpoint_id,
                OwnerlessAdopt::FingerprintProof(patch.machine_fingerprint.as_deref()),
            )?;
            let Some(mut device) = query_device_in_tx(&tx, &user_id, &endpoint_id)? else {
                return Err(ServerError::NotFound(format!(
                    "未找到当前账号下的设备 {endpoint_id}"
                )));
            };
            if let Some(name) = patch.name
                && !(is_placeholder_device_name(&name) && !is_placeholder_device_name(&device.name))
            {
                device.name = name;
            }
            if let Some(alias) = patch.alias {
                // alias 全局唯一（不区分大小写）：事务内先查重，命中其他设备直接 409，
                // 唯一索引兜底并发竞态（见下方 ConstraintViolation 映射）。
                if let Some(candidate) = &alias {
                    let occupied: i64 = tx
                        .query_row(
                            "SELECT EXISTS(
                                SELECT 1 FROM devices
                                WHERE lower(alias) = lower(?1)
                                  AND NOT (user_id = ?2 AND endpoint_id = ?3)
                             )",
                            params![candidate, user_id, endpoint_id],
                            |row| row.get(0),
                        )
                        .map_err(map_sqlite_err)?;
                    if occupied != 0 {
                        return Err(ServerError::Conflict(format!(
                            "自定义 ID `{candidate}` 已被其他设备占用"
                        )));
                    }
                }
                device.alias = alias;
            }
            if let Some(favorite) = patch.favorite {
                device.favorite = favorite;
            }
            if let Some(wol_mac) = patch.wol_mac {
                device.wol_mac = wol_mac;
            }
            if let Some(wol_broadcast) = patch.wol_broadcast {
                device.wol_broadcast = wol_broadcast;
            }
            let update_res = tx.execute(
                "UPDATE devices
                 SET name = ?1, alias = ?2, favorite = ?3, wol_mac = ?4, wol_broadcast = ?5,
                     updated_at = ?6
                 WHERE user_id = ?7 AND endpoint_id = ?8",
                params![
                    device.name,
                    device.alias,
                    i64::from(device.favorite),
                    device.wol_mac,
                    device.wol_broadcast,
                    now_str,
                    user_id,
                    endpoint_id
                ],
            );
            match update_res {
                Ok(_) => {}
                Err(rusqlite::Error::SqliteFailure(err, _))
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    return Err(ServerError::Conflict(
                        "自定义 ID 已被其他设备占用".to_owned(),
                    ));
                }
                Err(err) => return Err(map_sqlite_err(err)),
            }
            let updated = query_device_in_tx(&tx, &user_id, &endpoint_id)?
                .ok_or_else(|| ServerError::Storage("更新设备后回读失败".to_owned()))?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(updated)
        })
        .await
    }

    /// 强制把自定义 ID 夺取到当前账号名下指定设备：事务内先清除其他设备
    /// （含其他账号）上的同名 alias（不区分大小写），再设置到本设备。
    ///
    /// 调用方（HTTP 层）须已校验登录态与服务器验证码；本方法只负责归属核验
    /// （endpoint 必须在当前账号名下，否则 `NotFound`）与原子夺取。
    /// alias 须已用 `normalize_device_alias` 规范化为小写。
    pub async fn force_set_device_alias(
        &self,
        user_id: String,
        endpoint_id: String,
        alias: String,
        now: DateTime<Utc>,
    ) -> Result<DeviceRecord, ServerError> {
        let now_str = now.to_rfc3339();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            // 服务器验证码已由 HTTP 层校验：无主行可直接收养到当前账号
            // （手动重设 ID 的兜底路），双行并存时先合并删无主行；
            // 他人账号行仍不碰、照旧 404。
            merge_ownerless_row(&tx, Some(&user_id), &endpoint_id, OwnerlessAdopt::Trusted)?;
            if query_device_in_tx(&tx, &user_id, &endpoint_id)?.is_none() {
                return Err(ServerError::NotFound(format!(
                    "未找到当前账号下的设备 {endpoint_id}"
                )));
            }
            // 先清掉其他设备上的同名 alias，避免唯一索引冲突；被清设备 updated_at 同步刷新。
            tx.execute(
                "UPDATE devices
                 SET alias = NULL, updated_at = ?1
                 WHERE lower(alias) = lower(?2)
                   AND NOT (user_id = ?3 AND endpoint_id = ?4)",
                params![now_str, alias, user_id, endpoint_id],
            )
            .map_err(map_sqlite_err)?;
            let update_res = tx.execute(
                "UPDATE devices
                 SET alias = ?1, updated_at = ?2
                 WHERE user_id = ?3 AND endpoint_id = ?4",
                params![alias, now_str, user_id, endpoint_id],
            );
            match update_res {
                Ok(_) => {}
                Err(rusqlite::Error::SqliteFailure(err, _))
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    return Err(ServerError::Conflict(
                        "自定义 ID 已被其他设备占用".to_owned(),
                    ));
                }
                Err(err) => return Err(map_sqlite_err(err)),
            }
            let updated = query_device_in_tx(&tx, &user_id, &endpoint_id)?
                .ok_or_else(|| ServerError::Storage("强制设置自定义 ID 后回读失败".to_owned()))?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(updated)
        })
        .await
    }

    /// 免登录把自定义 ID 绑定到指定 endpoint：endpoint 不存在则创建无主设备行
    /// （`user_id` 为 NULL）；已存在（含已绑账号）则更新其 alias 与可选 name/os，
    /// 不改变账号归属。alias 被其他设备占用时非强制返回 `Conflict`，
    /// 强制时事务内先清除占用方的 alias 再绑定（与强制更改同一语义）。
    /// 调用方（HTTP 层）须已校验服务端配置了访问密钥且请求通过鉴权。
    pub async fn bind_device_alias(
        &self,
        input: BindAliasInput,
    ) -> Result<DeviceRecord, ServerError> {
        let now_str = input.now.to_rfc3339();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            // 双行并存（账号行 + 无主行）先事务内合并删无主行，alias 只留一行；
            // 免登录入口不知账号归属，只合并、不收养（多账号同 endpoint 时不猜）。
            merge_ownerless_row(&tx, None, &input.endpoint_id, OwnerlessAdopt::Never)?;
            // 目标行：优先账号行（归属更明确），其次最近活跃的一行。
            let target_rowid: Option<i64> = tx
                .query_row(
                    "SELECT rowid FROM devices
                     WHERE endpoint_id = ?1
                     ORDER BY (user_id IS NULL) ASC, last_seen_at DESC
                     LIMIT 1",
                    params![input.endpoint_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_sqlite_err)?;
            // alias 占用检查：占用方不是目标行即冲突（强制时先清除）。
            let occupied: i64 = tx
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM devices
                        WHERE lower(alias) = lower(?1)
                          AND (?2 IS NULL OR rowid != ?2)
                     )",
                    params![input.alias, target_rowid],
                    |row| row.get(0),
                )
                .map_err(map_sqlite_err)?;
            if occupied != 0 {
                if !input.force {
                    return Err(ServerError::Conflict(format!(
                        "自定义 ID `{}` 已被其他设备占用",
                        input.alias
                    )));
                }
                tx.execute(
                    "UPDATE devices
                     SET alias = NULL, updated_at = ?1
                     WHERE lower(alias) = lower(?2)
                       AND (?3 IS NULL OR rowid != ?3)",
                    params![now_str, input.alias, target_rowid],
                )
                .map_err(map_sqlite_err)?;
            }
            let rowid = match target_rowid {
                Some(rowid) => {
                    tx.execute(
                        "UPDATE devices
                         SET alias = ?1,
                             name = COALESCE(?2, name),
                             os = COALESCE(?3, os),
                             updated_at = ?4
                         WHERE rowid = ?5",
                        params![
                            input.alias,
                            input.name,
                            input.os.map(|os| os.as_str().to_owned()),
                            now_str,
                            rowid
                        ],
                    )
                    .map_err(map_sqlite_err)?;
                    rowid
                }
                None => {
                    let os = input.os.unwrap_or(DeviceOs::Windows);
                    let role = resolve_device_role(os, None)?;
                    tx.execute(
                        "INSERT INTO devices (
                            user_id, endpoint_id, name, alias, os, role, favorite,
                            direct_addrs_json, last_seen_at, created_at, updated_at
                         ) VALUES (NULL, ?1, ?2, ?3, ?4, ?5, 0, '[]', ?6, ?6, ?6)",
                        params![
                            input.endpoint_id,
                            input
                                .name
                                .clone()
                                .unwrap_or_else(|| "未命名设备".to_owned()),
                            input.alias,
                            os.as_str(),
                            role.as_str(),
                            now_str,
                        ],
                    )
                    .map_err(map_sqlite_err)?;
                    tx.last_insert_rowid()
                }
            };
            if let Some(fp) = input.machine_fingerprint.as_deref() {
                // 同 endpoint 全部重复行（账号行 + 无主行）一并写指纹防分裂。
                tx.execute(
                    "UPDATE devices SET machine_fingerprint = ?1 WHERE endpoint_id = ?2",
                    params![fp, input.endpoint_id],
                )
                .map_err(map_sqlite_err)?;
                // 免登录凭访问密钥 + 指纹精确匹配可接管账号行旧记录，
                // 不等旧记录离线（一个 UUID 只一台主机）。
                takeover_same_fingerprint(&tx, fp, &input.endpoint_id, None, true)?;
            }
            let record = tx
                .query_row(
                    &format!(
                        "SELECT {DEVICE_COLUMNS}
                     FROM devices WHERE rowid = ?1"
                    ),
                    params![rowid],
                    row_to_device,
                )
                .map_err(map_sqlite_err)??;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(record)
        })
        .await
    }

    /// 免登录续期指定 endpoint 的在线心跳：全部设备行一并刷新寻址与在线态；
    /// 无行时创建无主 host 行（新配置未登录也要注册），带指纹时接管同机旧记录
    /// 并转移旧自定义 ID。调用方须已校验访问密钥。
    pub async fn heartbeat_device_anonymous(
        &self,
        input: AnonymousHeartbeatInput,
    ) -> Result<DeviceRecord, ServerError> {
        let now_str = input.now.to_rfc3339();
        let addrs_json = serde_json::to_string(&input.direct_addrs)
            .map_err(|err| ServerError::Internal(format!("序列化直连地址列表失败：{err}")))?;
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            // 双行并存先合并删无主行（只合并、不收养），心跳只刷合并后的一行。
            merge_ownerless_row(&tx, None, &input.endpoint_id, OwnerlessAdopt::Never)?;
            let exists: i64 = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM devices WHERE endpoint_id = ?1)",
                    params![input.endpoint_id],
                    |row| row.get(0),
                )
                .map_err(map_sqlite_err)?;
            if exists == 0 {
                let os = input.os.unwrap_or(DeviceOs::Windows);
                let role = resolve_device_role(os, None)?;
                tx.execute(
                    "INSERT INTO devices (
                        user_id, endpoint_id, name, os, role, favorite,
                        relay_url, direct_addrs_json, last_seen_at, created_at, updated_at,
                        latency_ms, machine_fingerprint
                     ) VALUES (NULL, ?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?7, ?7, ?8, ?9)",
                    params![
                        input.endpoint_id,
                        input
                            .name
                            .clone()
                            .unwrap_or_else(|| "未命名设备".to_owned()),
                        os.as_str(),
                        role.as_str(),
                        input.relay_url,
                        addrs_json,
                        now_str,
                        input.latency_ms.map(i64::from),
                        input.machine_fingerprint,
                    ],
                )
                .map_err(map_sqlite_err)?;
            } else {
                tx.execute(
                    "UPDATE devices
                     SET name = COALESCE(?4, name),
                         relay_url = COALESCE(?5, relay_url),
                         direct_addrs_json = CASE WHEN ?6 = '[]' THEN direct_addrs_json ELSE ?6 END,
                         last_seen_at = ?1, updated_at = ?1,
                         latency_ms = COALESCE(?3, latency_ms),
                         machine_fingerprint = COALESCE(?7, machine_fingerprint)
                     WHERE endpoint_id = ?2",
                    params![
                        now_str,
                        input.endpoint_id,
                        input.latency_ms.map(i64::from),
                        input.name,
                        input.relay_url,
                        addrs_json,
                        input.machine_fingerprint,
                    ],
                )
                .map_err(map_sqlite_err)?;
            }
            if let Some(fp) = input.machine_fingerprint.as_deref() {
                takeover_same_fingerprint(&tx, fp, &input.endpoint_id, None, true)?;
            }
            let record = tx
                .query_row(
                    &format!(
                        "SELECT {DEVICE_COLUMNS}
                     FROM devices WHERE endpoint_id = ?1
                     ORDER BY (user_id IS NULL) ASC, last_seen_at DESC LIMIT 1"
                    ),
                    params![input.endpoint_id],
                    row_to_device,
                )
                .map_err(map_sqlite_err)??;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(record)
        })
        .await
    }

    /// 按自定义 ID（alias，不区分大小写）全局查找设备，供免登录解析接口使用；
    /// 未命中返回 `None`。调用方须已用 `normalize_device_alias` 规范化入参。
    pub async fn find_device_by_alias(
        &self,
        alias: String,
    ) -> Result<Option<DeviceRecord>, ServerError> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            // 解析也是合并入口：命中行所在 endpoint 若账号行 + 无主行双行并存，
            // 先事务内合并（账号行 alias 为空则继承无主行 alias 后删无主行；
            // 账号行已有别的 alias 则以账号行为准、无主行 alias 一并消失），
            // 再按 alias 回读，避免双行永不合并、旧 ID 残留解析。
            let endpoint_id: Option<String> = tx
                .query_row(
                    "SELECT endpoint_id FROM devices WHERE lower(alias) = lower(?1)",
                    params![alias],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_sqlite_err)?;
            if let Some(endpoint_id) = endpoint_id {
                merge_ownerless_row(&tx, None, &endpoint_id, OwnerlessAdopt::Never)?;
            }
            let record = tx
                .query_row(
                    &format!(
                        "SELECT {DEVICE_COLUMNS}
                     FROM devices
                     WHERE lower(alias) = lower(?1)"
                    ),
                    params![alias],
                    row_to_device,
                )
                .optional()
                .map_err(map_sqlite_err)?
                .transpose()?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(record)
        })
        .await
    }

    /// 按 endpoint_id 反查已注册设备的 (主机名, 自定义 ID)，供中继鉴权被拒日志定位来源机；
    /// 同 endpoint 多行时优先带 alias、最近在线的一行。未注册返回 `None`。
    pub async fn find_device_identity_by_endpoint(
        &self,
        endpoint_id: String,
    ) -> Result<Option<(String, Option<String>)>, ServerError> {
        self.with_conn(move |conn| {
            conn.query_row(
                "SELECT name, alias FROM devices
                 WHERE lower(endpoint_id) = lower(?1)
                 ORDER BY (alias IS NULL) ASC, last_seen_at DESC
                 LIMIT 1",
                params![endpoint_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            .optional()
            .map_err(map_sqlite_err)
        })
        .await
    }

    /// 无主行 alias 来源（endpoint_id, 主板指纹, alias）：供列表按同 endpoint /
    /// 同指纹继承显示，绝不按机名 + OS 匹配（同名机张冠李戴）。
    pub async fn list_ownerless_aliases(
        &self,
    ) -> Result<Vec<(String, Option<String>, String)>, ServerError> {
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT endpoint_id, machine_fingerprint, alias FROM devices
                     WHERE user_id IS NULL AND alias IS NOT NULL AND alias != ''",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .map_err(map_sqlite_err)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(map_sqlite_err)?);
            }
            Ok(out)
        })
        .await
    }

    /// 删除当前账号下指定设备；跨账号或不存在严格返回 `NotFound`。
    ///
    /// 两种语义必须区分（同一 DELETE 入口，靠 `purge` 区分）：
    /// - `purge == false`（登出清理，旧客户端默认）：带自定义 ID（alias）的设备
    ///   不真删，而是降级为无主行（`user_id` 置空，保留 alias 等解析字段）：
    ///   客户端登出时会调本接口清理账号设备，若连 alias 绑定一起删，登出后
    ///   自定义 ID 解析即报「不存在」、无法再凭 ID + 无人值守密码连接。
    ///   无 alias 的设备直接真删。
    /// - `purge == true`（用户在 UI 主动删除）：账号行与同 endpoint 无主行
    ///   一并真删，自定义 ID 立即不可解析，凭旧无人值守密码也连不上。
    ///   仍须账号行存在作归属证明，纯无主行不许任意账号 purge。
    pub async fn delete_device(
        &self,
        user_id: String,
        endpoint_id: String,
        purge: bool,
    ) -> Result<(), ServerError> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            // 双行并存先合并（只合并、不收养）：alias 只挂无主行时登出降级
            // 也能保留 ID；purge 时合并后一并真删，不残留可解析的无主行。
            merge_ownerless_row(&tx, Some(&user_id), &endpoint_id, OwnerlessAdopt::Never)?;
            let target: Option<(Option<String>, String, String, String)> = tx
                .query_row(
                    "SELECT alias, name, os, role FROM devices WHERE user_id = ?1 AND endpoint_id = ?2",
                    params![user_id, endpoint_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()
                .map_err(map_sqlite_err)?;
            let Some((alias, name, os, role)) = target else {
                return Err(ServerError::NotFound(format!(
                    "未找到当前账号下的设备 {endpoint_id}"
                )));
            };
            let has_alias = alias.as_deref().is_some_and(|a| !a.is_empty());
            if purge {
                // 用户主动删除：账号行 + 同 endpoint 无主行一并真删
                // （合并后本无无主行，此处兜底），ID 不再可解析。
                tx.execute(
                    "DELETE FROM devices
                     WHERE endpoint_id = ?2 AND (user_id = ?1 OR user_id IS NULL)",
                    params![user_id, endpoint_id],
                )
                .map_err(map_sqlite_err)?;
            } else if has_alias {
                tx.execute(
                    "UPDATE devices SET user_id = NULL, favorite = 0
                     WHERE user_id = ?1 AND endpoint_id = ?2",
                    params![user_id, endpoint_id],
                )
                .map_err(map_sqlite_err)?;
            } else {
                tx.execute(
                    "DELETE FROM devices WHERE user_id = ?1 AND endpoint_id = ?2",
                    params![user_id, endpoint_id],
                )
                .map_err(map_sqlite_err)?;
            }
            if role == "host" {
                // 桌面主控端与同机被控主机成对注册（同名同 OS、不同 endpoint）：
                // 删主机时连带真删同名同 OS 的主控记录，否则残留记录继续进入
                // 免密白名单与「含 N 台免密主控端」计数；机器仍登录时下轮同步
                // 会自动重新注册，不受影响。
                tx.execute(
                    "DELETE FROM devices WHERE user_id = ?1 AND role = 'controller'
                     AND LOWER(name) = LOWER(?2) AND os = ?3",
                    params![user_id, name, os],
                )
                .map_err(map_sqlite_err)?;
            }
            tx.commit().map_err(map_sqlite_err)?;
            Ok(())
        })
        .await
    }
}

/// 无主行收养模式：账号行不存在时是否、以及凭什么把无主行改归属到当前账号。
enum OwnerlessAdopt<'a> {
    /// 只合并双行、不收养（列表/解析/删除/免登录入口：无归属证明或不知账号）。
    Never,
    /// 已有强证明（登录登记同一 endpoint、服务器验证码强制设 ID），直接收养。
    Trusted,
    /// 须指纹证明防任意抢占：无主行指纹非空，且（请求上报指纹与之相同，
    /// 或当前账号下已有同指纹设备——同机 controller 已登录注册、host 行
    /// 还是无主行的典型形态）。无证明不收养，调用方照旧 404。
    FingerprintProof(Option<&'a str>),
}

/// 无主行单入口合并：所有入口发现同 endpoint 账号行 + 无主行双行并存时，
/// 事务内合并为一行并删无主行，杜绝双行永不合并（alias 挂无主行列表看不到、
/// 改 ID 与自家重复行冲突、旧 ID 残留解析、删除删不干净）。
///
/// - 账号行存在（`user_id` 指定时取该账号行；`None` 时仅当同 endpoint
///   恰有一条账号行才合并，多账号同 endpoint 不猜归属）：账号行字段优先，
///   alias/指纹/WoL 账号行为空时继承无主行，寻址与在线态取较新一行，
///   随后删无主行。
/// - 账号行不存在且给了 `user_id`：按 `adopt` 模式决定是否收养无主行
///   （改归属，alias 原样保留）。
///
/// 返回是否发生了合并或收养。
fn merge_ownerless_row(
    tx: &Transaction<'_>,
    user_id: Option<&str>,
    endpoint_id: &str,
    adopt: OwnerlessAdopt<'_>,
) -> Result<bool, ServerError> {
    let Some(ownerless) = query_ownerless_in_tx(tx, endpoint_id)? else {
        return Ok(false);
    };
    let account = match user_id {
        Some(uid) => query_device_in_tx(tx, uid, endpoint_id)?,
        None => {
            let owners: Vec<String> = {
                let mut stmt = tx
                    .prepare(
                        "SELECT user_id FROM devices
                         WHERE endpoint_id = ?1 AND user_id IS NOT NULL",
                    )
                    .map_err(map_sqlite_err)?;
                let rows = stmt
                    .query_map(params![endpoint_id], |row| row.get::<_, String>(0))
                    .map_err(map_sqlite_err)?;
                let mut owners = Vec::new();
                for row in rows {
                    owners.push(row.map_err(map_sqlite_err)?);
                }
                owners
            };
            match owners.as_slice() {
                [only] => query_device_in_tx(tx, only, endpoint_id)?,
                _ => None,
            }
        }
    };

    if let Some(account) = account {
        let nonempty = |value: Option<String>| value.filter(|v| !v.is_empty());
        let alias = nonempty(account.alias.clone()).or_else(|| nonempty(ownerless.alias.clone()));
        let fingerprint = nonempty(account.machine_fingerprint.clone())
            .or_else(|| nonempty(ownerless.machine_fingerprint.clone()));
        let wol_mac = account
            .wol_mac
            .clone()
            .or_else(|| ownerless.wol_mac.clone());
        let wol_broadcast = account
            .wol_broadcast
            .clone()
            .or_else(|| ownerless.wol_broadcast.clone());
        let name = if is_placeholder_device_name(&account.name)
            && !is_placeholder_device_name(&ownerless.name)
        {
            ownerless.name.clone()
        } else {
            account.name.clone()
        };
        // 寻址与在线态取较新一行，避免合并把刚心跳的地址/在线态倒退。
        let fresher = if ownerless.last_seen_at > account.last_seen_at {
            &ownerless
        } else {
            &account
        };
        let direct_addrs_json = serde_json::to_string(&fresher.direct_addrs)
            .map_err(|err| ServerError::Internal(format!("序列化直连地址列表失败：{err}")))?;
        // 先删无主行再写账号行：alias 唯一索引下反序会与无主行同 alias 冲突。
        tx.execute(
            "DELETE FROM devices WHERE user_id IS NULL AND endpoint_id = ?1",
            params![endpoint_id],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE devices
             SET name = ?1, alias = ?2, favorite = ?3, wol_mac = ?4, wol_broadcast = ?5,
                 relay_url = ?6, direct_addrs_json = ?7, last_seen_at = ?8,
                 latency_ms = ?9, machine_fingerprint = ?10
             WHERE user_id = ?11 AND endpoint_id = ?12",
            params![
                name,
                alias,
                i64::from(account.favorite || ownerless.favorite),
                wol_mac,
                wol_broadcast,
                fresher.relay_url,
                direct_addrs_json,
                fresher.last_seen_at.to_rfc3339(),
                fresher.latency_ms.map(i64::from),
                fingerprint,
                account.user_id,
                endpoint_id,
            ],
        )
        .map_err(map_sqlite_err)?;
        tracing::info!(
            endpoint_id = %endpoint_id,
            "账号行与无主重复行已合并，无主行已删除"
        );
        return Ok(true);
    }

    let Some(uid) = user_id else {
        return Ok(false);
    };
    let proven = match adopt {
        OwnerlessAdopt::Never => false,
        OwnerlessAdopt::Trusted => true,
        OwnerlessAdopt::FingerprintProof(request_fingerprint) => {
            let Some(row_fingerprint) = ownerless
                .machine_fingerprint
                .as_deref()
                .filter(|fp| !fp.is_empty())
            else {
                return Ok(false);
            };
            if request_fingerprint == Some(row_fingerprint) {
                true
            } else {
                let exists: i64 = tx
                    .query_row(
                        "SELECT EXISTS(
                            SELECT 1 FROM devices
                            WHERE user_id = ?1 AND machine_fingerprint = ?2
                         )",
                        params![uid, row_fingerprint],
                        |row| row.get(0),
                    )
                    .map_err(map_sqlite_err)?;
                exists != 0
            }
        }
    };
    if !proven {
        return Ok(false);
    }
    let adopted = tx
        .execute(
            "UPDATE devices SET user_id = ?1
             WHERE user_id IS NULL AND endpoint_id = ?2",
            params![uid, endpoint_id],
        )
        .map_err(map_sqlite_err)?;
    if adopted > 0 {
        tracing::info!(
            endpoint_id = %endpoint_id,
            "无主设备行已收养到当前账号"
        );
    }
    Ok(adopted > 0)
}

/// 在事务内读取同 endpoint 的无主行（部分唯一索引保证至多一条）。
fn query_ownerless_in_tx(
    tx: &Transaction<'_>,
    endpoint_id: &str,
) -> Result<Option<DeviceRecord>, ServerError> {
    tx.query_row(
        &format!(
            "SELECT {DEVICE_COLUMNS}
         FROM devices
         WHERE user_id IS NULL AND endpoint_id = ?1"
        ),
        params![endpoint_id],
        row_to_device,
    )
    .optional()
    .map_err(map_sqlite_err)?
    .transpose()
}

/// 同主板指纹旧身份立即接管：不等旧记录离线 TTL（一个 UUID 只一台主机，
/// 删配置重生成后旧身份已不可能回来；克隆 UUID 两台真机同 role 在线时
/// 后到者接管，代价已接受）。只比对同 role，避免同机桌面 controller 与
/// 服务 host 双身份同指纹互相误删。账号归属范围：`fingerprint_takeover`
/// 为 true（免登录心跳/绑 ID，访问密钥已鉴权）可接管账号行；为 false
/// （登录注册/心跳）只接管同账号与无主记录。
fn takeover_same_fingerprint(
    tx: &Transaction<'_>,
    fingerprint: &str,
    current_endpoint_id: &str,
    user_id: Option<&str>,
    fingerprint_takeover: bool,
) -> Result<(), ServerError> {
    // 当前记录的 role：优先本账号行，其次账号行，最后无主行（同 endpoint
    // 历史重复行时 LIMIT 1 无序可能取错 role 挡住接管）。
    let current_role: Option<String> = tx
        .query_row(
            "SELECT role FROM devices WHERE endpoint_id = ?1
             ORDER BY CASE
                 WHEN ?2 IS NOT NULL AND user_id = ?2 THEN 0
                 WHEN user_id IS NOT NULL THEN 1
                 ELSE 2
             END ASC, last_seen_at DESC
             LIMIT 1",
            params![current_endpoint_id, user_id],
            |row| row.get(0),
        )
        .ok();
    let in_scope = |owner: Option<&str>| -> bool {
        if fingerprint_takeover {
            true
        } else {
            match (user_id, owner) {
                (Some(uid), Some(owner)) => uid == owner,
                (_, None) => true,
                (None, Some(_)) => false,
            }
        }
    };
    // 同指纹、不同 endpoint 的旧身份候选（在线与否一律接管）。
    let mut stmt = tx
        .prepare(
            "SELECT rowid, user_id, endpoint_id, name, role, alias
             FROM devices
             WHERE endpoint_id != ?2
               AND machine_fingerprint = ?1",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params![fingerprint, current_endpoint_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<String>>(5)?,
            ))
        })
        .map_err(map_sqlite_err)?;
    let mut candidates = Vec::new();
    for row in rows {
        candidates.push(row.map_err(map_sqlite_err)?);
    }
    drop(stmt);

    // 按旧 endpoint 分组处理：同一旧 endpoint 的账号行 + 无主重复行可能
    // 分裂（指纹在账号行、alias 挂无主行），只删带指纹行会残留无主行、
    // alias 转不过来。故连带同 old endpoint 全部重复行一起删，alias
    // 从任一行取（优先带指纹的同 role 行，其次账号行，最后无主行）。
    let mut handled_endpoints: Vec<String> = Vec::new();
    for (rowid, owner, endpoint_id, name, role, row_alias) in candidates {
        if handled_endpoints.contains(&endpoint_id) {
            continue;
        }
        if !in_scope(owner.as_deref()) {
            continue;
        }
        if current_role.as_deref() != Some(role.as_str()) {
            continue;
        }
        handled_endpoints.push(endpoint_id.clone());

        let mut stmt = tx
            .prepare(
                "SELECT rowid, user_id, alias FROM devices
                 WHERE endpoint_id = ?1
                 ORDER BY (rowid = ?2) DESC, (user_id IS NULL) ASC, rowid ASC",
            )
            .map_err(map_sqlite_err)?;
        let dup_rows = stmt
            .query_map(params![endpoint_id, rowid], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            })
            .map_err(map_sqlite_err)?;
        let mut duplicates = Vec::new();
        for row in dup_rows {
            duplicates.push(row.map_err(map_sqlite_err)?);
        }
        drop(stmt);

        // alias 只从将被删的行取：范围外（如他人账号）重复行不删，
        // 其 alias 也不夺。候选行本身 alias 优先（排序已保证）。
        let mut alias_to_transfer: Option<String> = row_alias
            .as_deref()
            .filter(|a| !a.is_empty())
            .map(str::to_owned);
        for (dup_rowid, dup_owner, dup_alias) in &duplicates {
            if !in_scope(dup_owner.as_deref()) {
                continue;
            }
            if alias_to_transfer.is_none()
                && let Some(alias) = dup_alias.as_deref().filter(|a| !a.is_empty())
            {
                alias_to_transfer = Some(alias.to_owned());
            }
            tx.execute("DELETE FROM devices WHERE rowid = ?1", params![dup_rowid])
                .map_err(map_sqlite_err)?;
        }

        // 旧自定义 ID 转给新主机（新主机尚无 ID 才转）：只写一行
        // （优先账号行，其次无主行），新 endpoint 有双行时全写会撞
        // alias 唯一索引整事务回滚。删配置重生成后 ID 不丢，
        // 手机端按旧 ID resolve 直接拿到新 endpoint，不用手动重设。
        if let Some(alias) = alias_to_transfer {
            let target_rowid: Option<i64> = tx
                .query_row(
                    "SELECT rowid FROM devices
                     WHERE endpoint_id = ?1 AND (alias IS NULL OR alias = '')
                     ORDER BY (user_id IS NULL) ASC, last_seen_at DESC
                     LIMIT 1",
                    params![current_endpoint_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_sqlite_err)?;
            if let Some(target_rowid) = target_rowid {
                tx.execute(
                    "UPDATE devices SET alias = ?1 WHERE rowid = ?2",
                    params![alias, target_rowid],
                )
                .map_err(map_sqlite_err)?;
                tracing::info!(
                    alias = %alias,
                    endpoint_id = %current_endpoint_id,
                    "旧主机自定义 ID 已转给同机新主机"
                );
            }
        }
        tracing::info!(
            endpoint_id = %endpoint_id,
            name = %name,
            role = %role,
            "已接管删除同主板指纹的旧身份记录（删配置重生成，不等离线）"
        );
    }
    Ok(())
}

/// 统计指定账号名下 `host` 与 `controller` 两类设备的数量（单条聚合查询避免多次往返）。
pub(super) fn query_user_device_counts(
    conn: &Connection,
    user_id: &str,
) -> Result<UserDeviceCounts, ServerError> {
    let (hosts, controllers): (i64, i64) = conn
        .query_row(
            "SELECT
                COALESCE(SUM(CASE WHEN role = 'host' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN role = 'controller' THEN 1 ELSE 0 END), 0)
             FROM devices
             WHERE user_id = ?1",
            params![user_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(map_sqlite_err)?;
    Ok(UserDeviceCounts {
        host_count: hosts.max(0) as u64,
        controller_count: controllers.max(0) as u64,
    })
}

/// 在事务内按 `(user_id, endpoint_id)` 复合主键读取单条设备记录。
fn query_device_in_tx(
    tx: &Transaction<'_>,
    user_id: &str,
    endpoint_id: &str,
) -> Result<Option<DeviceRecord>, ServerError> {
    tx.query_row(
        &format!(
            "SELECT {DEVICE_COLUMNS}
         FROM devices
         WHERE user_id = ?1 AND endpoint_id = ?2"
        ),
        params![user_id, endpoint_id],
        row_to_device,
    )
    .optional()
    .map_err(map_sqlite_err)?
    .transpose()
}

/// 将 SQLite 行映射为 `DeviceRecord`。
fn row_to_device(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<DeviceRecord, ServerError>> {
    // 无主设备（免登录绑定 alias 时创建）user_id 为 NULL，领域层以空串表示无归属。
    let user_id: String = row.get::<_, Option<String>>(0)?.unwrap_or_default();
    let endpoint_id: String = row.get(1)?;
    let name: String = row.get(2)?;
    let alias: Option<String> = row.get(3)?;
    let os_raw: String = row.get(4)?;
    let role_raw: String = row.get(5)?;
    let favorite: i64 = row.get(6)?;
    let wol_mac: Option<String> = row.get(7)?;
    let wol_broadcast: Option<String> = row.get(8)?;
    let relay_url: Option<String> = row.get(9)?;
    let direct_addrs_json: String = row.get(10)?;
    let last_seen_raw: String = row.get(11)?;
    let created_raw: String = row.get(12)?;
    let updated_raw: String = row.get(13)?;
    let latency_ms: Option<i64> = row.get(14)?;
    let machine_fingerprint: Option<String> = row.get(15)?;

    let parsed = (|| -> Result<DeviceRecord, ServerError> {
        let os = DeviceOs::parse(&os_raw)?;
        let role = DeviceRole::parse(&role_raw)?;
        let direct_addrs: Vec<String> = serde_json::from_str(&direct_addrs_json)
            .map_err(|err| ServerError::Storage(format!("解析设备直连地址 JSON 失败：{err}")))?;
        Ok(DeviceRecord {
            user_id,
            endpoint_id,
            name,
            alias,
            os,
            role,
            favorite: favorite != 0,
            wol_mac,
            wol_broadcast,
            relay_url,
            direct_addrs,
            latency_ms: latency_ms.and_then(|v| u32::try_from(v).ok()),
            machine_fingerprint,
            last_seen_at: parse_rfc3339(&last_seen_raw)?,
            created_at: parse_rfc3339(&created_raw)?,
            updated_at: parse_rfc3339(&updated_raw)?,
        })
    })();
    Ok(parsed)
}

/// 判断服务端收到的设备名是否为默认占位名、截断哈希短码或裸 UUID/长 hex ID，
/// 用于保护云端已有的真实设备名不被旧客户端或裸 ID 收藏的占位名倒退覆盖。
fn is_placeholder_device_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("NNDesk-Host")
        || trimmed.eq_ignore_ascii_case("nnDesk")
        || matches!(
            trimmed,
            "Windows 设备" | "macOS 设备" | "Linux 设备" | "未命名设备"
        )
    {
        return true;
    }
    let split_short = trimmed
        .split_once('…')
        .or_else(|| trimmed.split_once("..."));
    if let Some((head, tail)) = split_short
        && !head.is_empty()
        && !tail.is_empty()
        && head.chars().count() <= 16
        && tail.chars().count() <= 8
        && head.chars().all(|c| c.is_ascii_alphanumeric())
        && tail.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return true;
    }
    if trimmed.len() >= 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    if trimmed.len() == 36 {
        let bytes = trimmed.as_bytes();
        if bytes[8] == b'-'
            && bytes[13] == b'-'
            && bytes[18] == b'-'
            && bytes[23] == b'-'
            && bytes
                .iter()
                .enumerate()
                .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
        {
            return true;
        }
    }
    false
}
