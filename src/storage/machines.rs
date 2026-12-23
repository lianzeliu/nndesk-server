//! SQLite 机器同步持久化（schema v7 推倒重写、v8 加 logged_in 退出标记）：
//! - `machines` 以 `(user_id, fingerprint)` 为身份主键，`endpoint_id` 只是当前寻址；
//! - `aliases` 以小写自定义 ID 为主键指向 `(user_id, fingerprint)`，全局唯一；
//! - `trusted` 以 `(user_id, endpoint_id)` 记录免密主控端，30 天未活跃过期。
//!
//! 没有无主行、接管、合并、双身份：删配置重生成新 endpoint 后同指纹 report
//! 覆盖同一行，alias 自动还在。
//!
//! @author kongweiguang

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::{
    domain::{DeviceOs, MachineRecord, TRUSTED_TTL_DAYS},
    error::ServerError,
    storage::{SqliteStore, map_sqlite_err, parse_rfc3339},
};

/// 机器行统一列序（与 `row_to_machine` 下标一一对应），alias 左连接带出。
const MACHINE_SELECT: &str = "SELECT m.user_id, m.fingerprint, m.endpoint_id, m.name, m.os, \
    a.alias, m.favorite, m.wol_mac, m.wol_broadcast, m.relay_url, m.direct_addrs_json, \
    m.latency_ms, m.last_seen_at, m.created_at, m.updated_at, m.logged_in \
    FROM machines m LEFT JOIN aliases a \
      ON a.user_id = m.user_id AND a.fingerprint = m.fingerprint";

/// `POST /api/v1/machines/report` 输入（已规范化）。
#[derive(Clone, Debug)]
pub struct ReportMachineInput {
    pub user_id: String,
    pub fingerprint: String,
    pub endpoint_id: String,
    pub name: String,
    pub os: DeviceOs,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
    pub latency_ms: Option<u32>,
    pub now: DateTime<Utc>,
}

/// `POST /api/v1/machines/endpoint` 输入（免登录地址刷新，已规范化）。
#[derive(Clone, Debug)]
pub struct EndpointUpdateInput {
    pub fingerprint: String,
    pub endpoint_id: String,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
    pub now: DateTime<Utc>,
}

/// `PATCH /api/v1/machines/{fingerprint}` 输入：`None` 不改，
/// `wol_*` 的 `Some(None)` 为显式清除。
#[derive(Clone, Debug, Default)]
pub struct PatchMachineInput {
    pub name: Option<String>,
    pub favorite: Option<bool>,
    pub wol_mac: Option<Option<String>>,
    pub wol_broadcast: Option<Option<String>>,
}

/// `/auth/me` 计数：名下机器数与 trusted 主控端数。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UserMachineCounts {
    pub machine_count: u64,
    pub trusted_count: u64,
}

impl SqliteStore {
    /// 按 `(user_id, fingerprint)` 覆盖 upsert 机器行并返回带 alias 的完整记录。
    ///
    /// 覆盖语义：endpoint/name/os/last_seen/latency（上报时）以本次为准，
    /// 登录态上报同时把 `logged_in` 恢复为 1（退出账号后重新登录回「我的设备」）；
    /// `relay_url` 为空、`direct_addrs` 为空数组时不覆盖已有非空值
    /// （客户端刚启动还没探到地址时不能把好地址冲掉）；favorite/wol 不动。
    ///
    /// 换账号登录（同指纹在别的账号下有 alias）：旧 alias 立即失效删除、
    /// 旧账号机器行标记已退出——一台机器同时只属于一个账号、只有一个 ID，
    /// 旧 ID 不能再解析连上。同账号重新登录不动 alias（删配置重生成
    /// ID 自动回来）；单纯退出登录也不动 alias（靠 ID 进「其他设备」）。
    pub async fn report_machine(
        &self,
        input: ReportMachineInput,
    ) -> Result<MachineRecord, ServerError> {
        self.with_conn(move |conn| {
            let now_str = input.now.to_rfc3339();
            let direct_json = serde_json::to_string(&input.direct_addrs)
                .map_err(|err| ServerError::Storage(format!("序列化 direct_addrs 失败：{err}")))?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            tx.execute(
                "DELETE FROM aliases WHERE fingerprint = ?1 AND user_id <> ?2",
                params![input.fingerprint, input.user_id],
            )
            .map_err(map_sqlite_err)?;
            tx.execute(
                "UPDATE machines SET logged_in = 0
                 WHERE fingerprint = ?1 AND user_id <> ?2",
                params![input.fingerprint, input.user_id],
            )
            .map_err(map_sqlite_err)?;
            tx.execute(
                "INSERT INTO machines (
                    user_id, fingerprint, endpoint_id, name, os, favorite, wol_mac,
                    wol_broadcast, relay_url, direct_addrs_json, latency_ms,
                    logged_in, last_seen_at, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 0, NULL, NULL, ?6, ?7, ?8, 1, ?9, ?9, ?9)
                 ON CONFLICT(user_id, fingerprint) DO UPDATE SET
                    endpoint_id = excluded.endpoint_id,
                    name = excluded.name,
                    os = excluded.os,
                    relay_url = COALESCE(excluded.relay_url, machines.relay_url),
                    direct_addrs_json = CASE
                        WHEN excluded.direct_addrs_json = '[]' THEN machines.direct_addrs_json
                        ELSE excluded.direct_addrs_json END,
                    latency_ms = COALESCE(excluded.latency_ms, machines.latency_ms),
                    logged_in = 1,
                    last_seen_at = excluded.last_seen_at,
                    updated_at = excluded.updated_at",
                params![
                    input.user_id,
                    input.fingerprint,
                    input.endpoint_id,
                    input.name,
                    input.os.as_str(),
                    input.relay_url,
                    direct_json,
                    input.latency_ms.map(i64::from),
                    now_str,
                ],
            )
            .map_err(map_sqlite_err)?;
            let record = query_machine(&tx, &input.user_id, &input.fingerprint)?
                .ok_or_else(|| ServerError::Storage("report 后机器行不存在".to_owned()))?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(record)
        })
        .await
    }

    /// 免登录地址刷新：只更新已有同指纹行的 endpoint/地址/last_seen，
    /// 绝不改 `logged_in`（已退出机器靠自定义 ID+密码连、地址保持新鲜，
    /// 但不因此回到「我的设备」/免密）。无行 no-op（不建行），返回是否命中。
    /// 空地址不覆盖已有非空。
    /// 同指纹多账号各有一行时全部更新（同一台物理机只会有一个当前 endpoint）。
    pub async fn update_machine_endpoint(
        &self,
        input: EndpointUpdateInput,
    ) -> Result<bool, ServerError> {
        self.with_conn(move |conn| {
            let direct_json = serde_json::to_string(&input.direct_addrs)
                .map_err(|err| ServerError::Storage(format!("序列化 direct_addrs 失败：{err}")))?;
            let affected = conn
                .execute(
                    "UPDATE machines SET
                        endpoint_id = ?2,
                        relay_url = COALESCE(?3, relay_url),
                        direct_addrs_json = CASE
                            WHEN ?4 = '[]' THEN direct_addrs_json ELSE ?4 END,
                        last_seen_at = ?5,
                        updated_at = ?5
                     WHERE fingerprint = ?1",
                    params![
                        input.fingerprint,
                        input.endpoint_id,
                        input.relay_url,
                        direct_json,
                        input.now.to_rfc3339(),
                    ],
                )
                .map_err(map_sqlite_err)?;
            Ok(affected > 0)
        })
        .await
    }

    /// 列出账号名下全部机器（最近活跃在前）与 trusted endpoint 集合：
    /// trusted 表未过期（30 天）行 ∪ 本账号 `logged_in=1` 机器的 endpoint，
    /// 去重。已退出机器的 endpoint 不并入（不免密）；trusted 表本身不动。
    pub async fn list_machines_for_user(
        &self,
        user_id: String,
        now: DateTime<Utc>,
    ) -> Result<(Vec<MachineRecord>, Vec<String>), ServerError> {
        self.with_conn(move |conn| {
            let machines = {
                let mut stmt = conn
                    .prepare(&format!(
                        "{MACHINE_SELECT} WHERE m.user_id = ?1 \
                         ORDER BY m.last_seen_at DESC, m.fingerprint ASC"
                    ))
                    .map_err(map_sqlite_err)?;
                let rows = stmt
                    .query_map(params![user_id], row_to_machine)
                    .map_err(map_sqlite_err)?;
                rows.collect::<Result<Vec<_>, _>>()
                    .map_err(map_sqlite_err)?
                    .into_iter()
                    .collect::<Result<Vec<_>, _>>()?
            };
            let cutoff = (now - chrono::Duration::days(TRUSTED_TTL_DAYS)).to_rfc3339();
            let mut trusted: Vec<String> = {
                let mut stmt = conn
                    .prepare(
                        "SELECT endpoint_id FROM trusted
                         WHERE user_id = ?1 AND last_seen_at >= ?2
                         ORDER BY last_seen_at DESC",
                    )
                    .map_err(map_sqlite_err)?;
                let rows = stmt
                    .query_map(params![user_id, cutoff], |row| row.get::<_, String>(0))
                    .map_err(map_sqlite_err)?;
                rows.collect::<Result<Vec<_>, _>>()
                    .map_err(map_sqlite_err)?
            };
            for machine in &machines {
                if machine.logged_in && !trusted.contains(&machine.endpoint_id) {
                    trusted.push(machine.endpoint_id.clone());
                }
            }
            Ok((machines, trusted))
        })
        .await
    }

    /// 局部修改自己名下机器；不存在（含跨账号）返回 404。
    pub async fn patch_machine(
        &self,
        user_id: String,
        fingerprint: String,
        patch: PatchMachineInput,
        now: DateTime<Utc>,
    ) -> Result<MachineRecord, ServerError> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            let Some(mut record) = query_machine(&tx, &user_id, &fingerprint)? else {
                return Err(ServerError::NotFound("机器不存在".to_owned()));
            };
            if let Some(name) = patch.name {
                record.name = name;
            }
            if let Some(favorite) = patch.favorite {
                record.favorite = favorite;
            }
            if let Some(wol_mac) = patch.wol_mac {
                record.wol_mac = wol_mac;
            }
            if let Some(wol_broadcast) = patch.wol_broadcast {
                record.wol_broadcast = wol_broadcast;
            }
            tx.execute(
                "UPDATE machines SET name = ?3, favorite = ?4, wol_mac = ?5,
                    wol_broadcast = ?6, updated_at = ?7
                 WHERE user_id = ?1 AND fingerprint = ?2",
                params![
                    user_id,
                    fingerprint,
                    record.name,
                    i64::from(record.favorite),
                    record.wol_mac,
                    record.wol_broadcast,
                    now.to_rfc3339(),
                ],
            )
            .map_err(map_sqlite_err)?;
            record.updated_at = now;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(record)
        })
        .await
    }

    /// 删除自己名下机器及指向它的 alias；不存在（含跨账号）返回 404。
    /// 返回被删机器记录供日志（主机名/alias）。
    pub async fn delete_machine(
        &self,
        user_id: String,
        fingerprint: String,
    ) -> Result<MachineRecord, ServerError> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            let Some(record) = query_machine(&tx, &user_id, &fingerprint)? else {
                return Err(ServerError::NotFound("机器不存在".to_owned()));
            };
            tx.execute(
                "DELETE FROM aliases WHERE user_id = ?1 AND fingerprint = ?2",
                params![user_id, fingerprint],
            )
            .map_err(map_sqlite_err)?;
            tx.execute(
                "DELETE FROM machines WHERE user_id = ?1 AND fingerprint = ?2",
                params![user_id, fingerprint],
            )
            .map_err(map_sqlite_err)?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(record)
        })
        .await
    }

    /// 设置/清除自己名下机器的自定义 ID，返回更新后的机器记录。
    ///
    /// - `alias = None`：清掉指向本机的 alias（没有也成功）；
    /// - alias 已指向本机：直接成功（手动设相同 ID 必须成功，含大小写差异）；
    /// - alias 被别人占：`force` 为真时改指向本机，否则 409
    ///   （force 的验证码校验在 HTTP 层完成）；
    /// - 本机原来有别的 alias：换成新 alias，旧 alias 释放。
    ///
    /// 一台机器同时只能有一个 ID：释放旧 alias 按指纹删（不限账号），
    /// 防换账号后旧账号名下 alias 与新 ID 双存、旧 ID 还能连。
    ///
    /// 机器不存在（含跨账号）404。
    pub async fn set_machine_alias(
        &self,
        user_id: String,
        fingerprint: String,
        alias: Option<String>,
        force: bool,
        now: DateTime<Utc>,
    ) -> Result<MachineRecord, ServerError> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            if query_machine(&tx, &user_id, &fingerprint)?.is_none() {
                return Err(ServerError::NotFound("机器不存在".to_owned()));
            }
            let Some(alias) = alias else {
                tx.execute(
                    "DELETE FROM aliases WHERE fingerprint = ?1",
                    params![fingerprint],
                )
                .map_err(map_sqlite_err)?;
                let record = query_machine(&tx, &user_id, &fingerprint)?
                    .ok_or_else(|| ServerError::Storage("清 alias 后机器行不存在".to_owned()))?;
                tx.commit().map_err(map_sqlite_err)?;
                return Ok(record);
            };
            let owner: Option<(String, String)> = tx
                .query_row(
                    "SELECT user_id, fingerprint FROM aliases WHERE alias_lower = ?1",
                    params![alias],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(map_sqlite_err)?;
            match owner {
                Some((_, owner_fp)) if owner_fp == fingerprint => {
                    // 已指向本机（不限账号）：幂等成功，顺带把指向归到
                    // 当前账号并清掉本机其它 alias，保证只有一个 ID。
                    tx.execute(
                        "DELETE FROM aliases WHERE fingerprint = ?1",
                        params![fingerprint],
                    )
                    .map_err(map_sqlite_err)?;
                    tx.execute(
                        "INSERT INTO aliases
                            (alias_lower, alias, user_id, fingerprint, updated_at)
                         VALUES (?1, ?1, ?2, ?3, ?4)",
                        params![alias, user_id, fingerprint, now.to_rfc3339()],
                    )
                    .map_err(map_sqlite_err)?;
                }
                Some(_) if !force => {
                    return Err(ServerError::Conflict(format!(
                        "自定义 ID `{alias}` 已被占用"
                    )));
                }
                _ => {
                    // 空闲或强制夺取：先释放本机旧 alias（按指纹不限账号），
                    // 再写入新指向（INSERT OR REPLACE 在 force 时覆盖原占用者）。
                    tx.execute(
                        "DELETE FROM aliases WHERE fingerprint = ?1",
                        params![fingerprint],
                    )
                    .map_err(map_sqlite_err)?;
                    tx.execute(
                        "INSERT OR REPLACE INTO aliases
                            (alias_lower, alias, user_id, fingerprint, updated_at)
                         VALUES (?1, ?1, ?2, ?3, ?4)",
                        params![alias, user_id, fingerprint, now.to_rfc3339()],
                    )
                    .map_err(map_sqlite_err)?;
                }
            }
            let record = query_machine(&tx, &user_id, &fingerprint)?
                .ok_or_else(|| ServerError::Storage("设 alias 后机器行不存在".to_owned()))?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(record)
        })
        .await
    }

    /// 按自定义 ID 解析机器（alias → 指向的机器行）；未绑定返回 `None`。
    pub async fn resolve_alias(
        &self,
        alias_lower: String,
    ) -> Result<Option<MachineRecord>, ServerError> {
        self.with_conn(move |conn| {
            conn.query_row(
                &format!("{MACHINE_SELECT} WHERE a.alias_lower = ?1"),
                params![alias_lower],
                row_to_machine,
            )
            .optional()
            .map_err(map_sqlite_err)?
            .transpose()
        })
        .await
    }

    /// 按主板指纹查指向本机的自定义 ID（不限账号）：删配置未登录时
    /// 界面显示服务端实际 ID，避免显示未设置却老 ID 还能连。无则 `None`。
    pub async fn alias_for_fingerprint(
        &self,
        fingerprint: String,
    ) -> Result<Option<String>, ServerError> {
        self.with_conn(move |conn| {
            conn.query_row(
                "SELECT alias FROM aliases WHERE fingerprint = ?1 LIMIT 1",
                params![fingerprint],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)
        })
        .await
    }

    /// 按 endpoint 反查机器主机名与自定义 ID（供中继日志带 IP/主机名/ID）。
    pub async fn find_machine_identity_by_endpoint(
        &self,
        endpoint_id: String,
    ) -> Result<Option<(String, Option<String>)>, ServerError> {
        self.with_conn(move |conn| {
            conn.query_row(
                "SELECT m.name, a.alias FROM machines m
                 LEFT JOIN aliases a
                   ON a.user_id = m.user_id AND a.fingerprint = m.fingerprint
                 WHERE m.endpoint_id = ?1
                 ORDER BY m.last_seen_at DESC LIMIT 1",
                params![endpoint_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite_err)
        })
        .await
    }

    /// 把 `(user_id, fingerprint)` 机器标记为已退出账号（`logged_in=0`）：
    /// 其他端列表里它移入「其他设备」、endpoint 不再进免密集合，alias 与
    /// 地址刷新不受影响（仍可凭自定义 ID+密码连）。无此行返回 `false`
    /// 不报错（logout 兼容路径）。不动 last_seen/updated_at，不伪造活跃。
    pub async fn mark_machine_logged_out(
        &self,
        user_id: String,
        fingerprint: String,
    ) -> Result<bool, ServerError> {
        self.with_conn(move |conn| {
            let affected = conn
                .execute(
                    "UPDATE machines SET logged_in = 0
                     WHERE user_id = ?1 AND fingerprint = ?2",
                    params![user_id, fingerprint],
                )
                .map_err(map_sqlite_err)?;
            Ok(affected > 0)
        })
        .await
    }

    /// 上报免密主控端 endpoint（upsert 刷新 last_seen）。
    pub async fn report_trusted(
        &self,
        user_id: String,
        endpoint_id: String,
        now: DateTime<Utc>,
    ) -> Result<(), ServerError> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO trusted (user_id, endpoint_id, last_seen_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(user_id, endpoint_id) DO UPDATE SET
                    last_seen_at = excluded.last_seen_at",
                params![user_id, endpoint_id, now.to_rfc3339()],
            )
            .map_err(map_sqlite_err)?;
            Ok(())
        })
        .await
    }

    /// 删除一条 trusted 记录；不存在也成功（幂等）。
    pub async fn delete_trusted(
        &self,
        user_id: String,
        endpoint_id: String,
    ) -> Result<(), ServerError> {
        self.with_conn(move |conn| {
            conn.execute(
                "DELETE FROM trusted WHERE user_id = ?1 AND endpoint_id = ?2",
                params![user_id, endpoint_id],
            )
            .map_err(map_sqlite_err)?;
            Ok(())
        })
        .await
    }
}

/// 在连接/事务内按 `(user_id, fingerprint)` 查单台机器（带 alias）。
fn query_machine(
    conn: &Connection,
    user_id: &str,
    fingerprint: &str,
) -> Result<Option<MachineRecord>, ServerError> {
    conn.query_row(
        &format!("{MACHINE_SELECT} WHERE m.user_id = ?1 AND m.fingerprint = ?2"),
        params![user_id, fingerprint],
        row_to_machine,
    )
    .optional()
    .map_err(map_sqlite_err)?
    .transpose()
}

/// `/auth/me` 计数查询（供 `storage::mod` 在同一连接内调用）。
pub(super) fn query_user_machine_counts(
    conn: &Connection,
    user_id: &str,
) -> Result<UserMachineCounts, ServerError> {
    let machine_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM machines WHERE user_id = ?1",
            params![user_id],
            |row| row.get(0),
        )
        .map_err(map_sqlite_err)?;
    let trusted_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM trusted WHERE user_id = ?1",
            params![user_id],
            |row| row.get(0),
        )
        .map_err(map_sqlite_err)?;
    Ok(UserMachineCounts {
        machine_count: machine_count.max(0) as u64,
        trusted_count: trusted_count.max(0) as u64,
    })
}

/// 将 `MACHINE_SELECT` 列序的一行映射为 `MachineRecord`。
fn row_to_machine(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<MachineRecord, ServerError>> {
    let direct_json: String = row.get(10)?;
    let os_raw: String = row.get(4)?;
    let last_seen_raw: String = row.get(12)?;
    let created_raw: String = row.get(13)?;
    let updated_raw: String = row.get(14)?;
    let record = (|| -> Result<MachineRecord, ServerError> {
        Ok(MachineRecord {
            user_id: row.get(0).map_err(map_sqlite_err)?,
            fingerprint: row.get(1).map_err(map_sqlite_err)?,
            endpoint_id: row.get(2).map_err(map_sqlite_err)?,
            name: row.get(3).map_err(map_sqlite_err)?,
            os: DeviceOs::parse(&os_raw)
                .map_err(|_| ServerError::Storage(format!("机器 os 值非法：`{os_raw}`")))?,
            alias: row.get(5).map_err(map_sqlite_err)?,
            favorite: row.get::<_, i64>(6).map_err(map_sqlite_err)? != 0,
            wol_mac: row.get(7).map_err(map_sqlite_err)?,
            wol_broadcast: row.get(8).map_err(map_sqlite_err)?,
            relay_url: row.get(9).map_err(map_sqlite_err)?,
            direct_addrs: serde_json::from_str(&direct_json).map_err(|err| {
                ServerError::Storage(format!("解析 direct_addrs_json 失败：{err}"))
            })?,
            latency_ms: row
                .get::<_, Option<i64>>(11)
                .map_err(map_sqlite_err)?
                .map(|v| v.clamp(0, i64::from(u32::MAX)) as u32),
            logged_in: row.get::<_, i64>(15).map_err(map_sqlite_err)? != 0,
            last_seen_at: parse_rfc3339(&last_seen_raw)?,
            created_at: parse_rfc3339(&created_raw)?,
            updated_at: parse_rfc3339(&updated_raw)?,
        })
    })();
    Ok(record)
}
