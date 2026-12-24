# sing-box-manager 未来路线图

> 2026-12-24 · 基线 `v0.9.0`（已落地账户显示名与数据面主体 `u.<account_id>` 分离、`sbm.db v3` 纯 3 表凭据库与 `v1 → v2 → v3` 线性迁移器、维护窗口 `deploy --migrate` 与独占硬链接回滚、`sbm serve` 常态只读 `sbm.db` 与独占写入纯增式 `telemetry.db`、单一 `TelemetryWriter` / `ConnectionTracker` / `LiveTracker`、`sbm traffic sources` 近 7 天来源 IP/网段、`sbm traffic domains --user`、`sbm live` 来源 IP/`--redact`、默认 `sing-box 1.14.10`，以及 `v0.8.x` 桌面免密默认开启桌面代理与 `ai-only` 绕过模型/数据集站点）。本文是未来版本的统一规划文档，不是已发布功能清单。每个小版本只聚焦一个用户可见主题，按顺序推进。

## 1. 版本总览与依赖顺序

| 优先级 | 版本      | 单一主题                                             | TL;DR                                                                                                                                                                                                                                                                                                            | 排期依据                                                                                                                     |
| ------ | --------- | ---------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| P0     | `v0.10.0` | 门户节点共享流量保护、单账户月配额与特权账户优先保障 | 管理员可标记特权账户、按需配置单账户月流量上限（`sbm account quota`）与门户节点预留余量（`traffic_stats.privileged_reserve`），在个人超额或节点共享流量不足（含本周期手动保护）时通过期望态收敛自动暂停受限账户并保障特权账户通道、于新账单日恢复，并在 `sbm traffic summary`、门户与 `sbc` 展示状态与恢复时间。 | 生产保底最刚需：以统一期望态收敛消除通知竞态，一次 `sbm.db v4` 迁移同时落齐节点池保护与单账户配额。                          |
| P1     | `v0.11.0` | 全端每机设备与版本可观测                             | 管理员可通过 `sbm devices`（总览/`--all`/`<user>`）只读查看各账户每台 `sbc` 机器的派生短 ID、平台、客户端/内核版本与移动端线索，并同步关联门户节点近 7 天来源 IP/网段；客户端在 `sbc status` 只读展示派生短 ID，维持 `0.7.0` 默认兼容下限零破坏上线。                                                            | 复用 `v0.9.0` 的 `telemetry.db` 与单一 `TelemetryWriter`（无 `sbm.db` 维护迁库窗口、仅常规服务重启、可随时回滚 `v0.10.0`）。 |
| P2     | `v0.12.0` | `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏     | `sbc` TUI 升级为细线语义风格与 `ipcheck.ing` 风格诊断，支持保密联系方式与隐私遮罩。                                                                                                                                                                                                                              | 先沉淀共享 `sbm-ui` 设计系统与隐私遮罩，避免 `v0.13.0` `sbm` TUI 返工。                                                      |
| P3     | `v0.13.0` | `sbm` 共享运维层、运维 TUI 与运维端安装/自升级       | 管理员可在现代 `sbm` TUI 中安全管理账户、查看设备分布与配额状态并执行门户部署与回滚，且可在管理机通过独立脚本一键安装并用 `sbm upgrade` 原位自升级。                                                                                                                                                             | 直接复用 `v0.8.0` 账户主体、`v0.9.0`–`v0.11.0` 只读契约与 `v0.12.0` `sbm-ui`，一次成形。                                     |

## 2. 敏感配置与凭据分层边界

项目严格区分三类敏感资产，不再将含真实节点拓扑的 `inventory` 称为“零秘密”：

| 资产层级             | 特征                           | 典型字段                                                                                                                                              | 存储与权限                                                                                                                                            | 变更方式                                                          |
| -------------------- | ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| 声明式敏感配置       | 人类编写、低频、需版本化       | 节点 IP/域名、协议端口、`portal.host`、`portal.https.email`、`portal.contact`、路由、`traffic_stats.plan_total`/`privileged_reserve`                  | 本地推荐 `inventory.sops.yaml`（SOPS + Age 加密）→ VPS `runtime.yaml`（`0640 root:sbm`）                                                              | `sops` 编辑 + `sbm deploy`（随 `dep-<seq>` 回滚）                 |
| 服务端动态凭据与状态 | 机器生成、高熵、按写入职责分库 | 账户、`privileged`、`monthly_quota_bytes`、凭据、`node_secrets`、`node_quota_overrides`（`sbm.db`）；流量、域名、来源 IP 与设备观测（`telemetry.db`） | 均存 VPS `/var/lib/sing-box-manager/`（SQLite WAL，`0600 sbm:sbm`），永不进 YAML 或 Git；`sbm serve` 常态只读 `sbm.db`、独占写入纯增式 `telemetry.db` | 凭据经 SSH CLI 或 `v0.13.0` 运维 TUI；遥测由 `sbm serve` 自动聚合 |
| 离线根信任私钥       | 供应链与解密根信任             | Ed25519 manifest 签名种子、Age 私钥                                                                                                                   | 仅存本地 `~/.config/sbm/signing.key(.sops)`（`0600`），永不上 VPS                                                                                     | 本地离线管理（`sbm key init`）                                    |

展示与日志层遵守最小暴露：敏感字段用 `Secret<T>` 包装，不入日志与默认 JSON 导出；CLI 摘要与 TUI 隐私遮罩解耦“运行需要”与“屏幕展示”。

---

## 3. v0.10.0 · 门户节点共享流量保护、单账户月配额与特权账户优先保障

**TL;DR：** 管理员可标记特权账户、按需配置单账户月流量上限（`sbm account quota`）与门户节点预留余量（`traffic_stats.privileged_reserve`），在个人超额或节点共享流量不足（含本周期手动保护）时通过期望态收敛自动暂停受限账户并保障特权账户通道、于新账单日自动恢复，同时在 `sbm traffic summary`、Web 门户与 `sbc` 展示清晰状态与恢复时间（`sbm.db` 升至 `v4` 需维护窗口 `deploy --migrate`，订阅协议零破坏性变更）。

### 架构边界

围绕 **3 个解耦核心概念**（消除多处独立计量、多处独立判保护与“以通知历史代替应用确认”的耦合）：**`CycleUsage`**（单一饱和计量口径）、**`AccessPolicy`**（纯函数判定每个账户 `Allowed | Suspended(NodeQuotaProtection | AccountQuotaExceeded, resume_date)`）、**`EffectiveRoster` + 期望态收敛**（root 同步端落盘已确认应用回执并通过 `sbm-reconcile.timer` 自愈，**彻底不引入 `telemetry.db` 通知状态表**）。

- **`sbm.db v4` 迁移契约、正交账户策略与稳定周期覆盖**：
  - 冻结独立 `SCHEMA_V3_SQL`，经线性迁移器升至 **`sbm.db v4`**（复用通用 candidate 驱动的三态 `deploy --migrate` 维护窗口与 `v3-to-v4` 热备）：`accounts` 新增正交两列 **`privileged INTEGER NOT NULL DEFAULT 0`**（仅豁免节点共享池保护，绑定不可复用 `account_id`，改名不丢权限、删后重建不串权）与 **`monthly_quota_bytes INTEGER`**（可空，`NULL` 为不限，独立于 `privileged`）；新增 **`node_quota_overrides (node_id TEXT PRIMARY KEY, cycle_start TEXT NOT NULL, cycle_end TEXT NOT NULL, mode TEXT NOT NULL, updated_at TEXT NOT NULL)`**（`mode IN ('protect', 'allow')`，以明确起止日 `(cycle_start, cycle_end)` 绑定账单周期与当前账单规则，在 `BEGIN IMMEDIATE` 事务内写入/按周期条件清除，修改 `billing_day` 或 `timezone` 后旧覆盖自动失效，避免裸 `YYYY-MM` 歧义）。
  - **关键迁移修复**：将 [store.rs](../crates/sbm/src/store.rs) `Store::migrate_file()` 中拒绝既有 `telemetry.db` 的目标冲突检查严格限定在 `version < 3`（需要执行 `v2 → v3` 遥测分库）；**`v3 → v4` 必须原样保留既有 `telemetry.db`**（同时保留文件别名与锁保护），验收强制覆盖“带真实非空 `telemetry.db` 的 `v3 → v4`”与跨文件 `v2 → v3 → v4` 故障注入测试；`v4` 提交后明确拒绝自动降级回滚至 `v0.9.0`（保留同 schema 代次回滚）。
  - 严守双库单写者与事务原子性：`sbm serve` 仍保持常态 **0 次读写打开 `sbm.db`** 且独占写入 `telemetry.db`；`sbm account add --privileged --quota` 在同一事务提交账户、特权、配额与凭据（同步更新全部读取路径与 `cmd/account.rs` 手工 JSON）；所有新旧 YAML/CLI 兼容边界明确定义（因 `TrafficStatsSettings` 含 `deny_unknown_fields`，旧版运维端读含 `privileged_reserve` 的新 YAML 显式提示升级运维端）。
- **单一饱和计量、`privileged_reserve` 定点换算与一致报表**：
  - 统一 `CycleUsage`（含 `NodeCycleUsage` 与每账户周期用量）：严格复用 [time.rs](../crates/sbm/src/time.rs) 计算闭区间 `[cycle.start, cycle.end]` 与 `resume_date = cycle.end + 1 个本地日历日`；门户节点总量汇总 `node_id = portal.node` 的**全部账户（含特权与已删账户）**，在 **Rust 层使用饱和累加**（避免已删账户历史极端值触发 SQLite `SUM()` 溢出）并乘以 `billing_multiplier` 估算计费字节；明示该计量为基于已持久化可归属代理流量的**软配额近似估算**（非运营商账单级硬配额）。
  - [config.rs](../crates/sbm/src/config.rs) 的 `traffic_stats` 新增可选 `privileged_reserve`（支持人类可读字节或百分比），百分比采用**定点 `u128` 换算**（明确小数位、舍入方向、换算为 0 或 `>= plan_total` 拒绝与 runtime YAML 往返语义），校验必须同时开启 `traffic_stats.enabled = true` 与 `plan_total`；`sbm check` 展示解析后的保留字节与触发阈值；触发条件为 `plan_total.saturating_sub(node_billed_bytes) <= reserve_bytes`（个人配额触发为 `account_billed_bytes >= monthly_quota_bytes`）。
  - 复用既有 `forward_or_load_local_settings()` SSH 透传：`sbm account add [--privileged] [--quota <size>]`、`sbm account privilege <user> on|off`、`sbm account quota <user> <size|unlimited>`（改配额即时生效，无需单用户覆盖表）；`sbm quota status [--json]`（只读，`schema_version: 1`，诚实区分 `desired_mode` 与基于应用回执的 `applied_mode` / `sync_status: confirmed | pending | unknown`、周期用量、余量、恢复日、有效特权数及当前受限账户数）；`sbm quota protect|allow|auto`（写/清本周期覆盖并即时写 `node-sync.trigger`；未配置 `privileged_reserve` 或 `traffic_stats.enabled = false` 时仍可作手动保护开关）。
  - 增强只读 `sbm traffic summary`：顶部展示合计 `Upload`/`Download`/`Raw`/`Billed`（调用 `NodeCycleUsage`，当期已删账户在 `portal.node` 上计费非零时附注 `(incl. <X> deleted)`）与 `plan_total` 占比/剩余额度（当前周期附带保护状态，历史 `--cycle` 标注按当前规则重算且不叠加实时态）；用户明细表补充 `Billed` 与 `Share %`（统一分母与舍入确保不超 100%）；`--json` 保持既有 `users` 字段语义不变，以明确命名的顶层字段追加门户节点计费汇总与配额信息。
- **期望态收敛引擎（`sbm sync --if-changed`）、同周期保底降级与 4 协议内核门禁**：
  - **绝不改写 `accounts.enabled`**；所有名单入口（`sync`、`_export-roster`、`_apply-node`、`--dry-run`、零特权统计）共用唯一 `EffectiveRoster` 投影：`account.enabled && cred.enabled && allows_node(portal) && node_supports_protocol && access_decision.is_allowed()`；在**单个 `sbm.db` `read_snapshot` 与单次 `now_utc`** 内一次读出覆盖态、账户、特权、个人配额、凭据与 secrets 后释放连接，再读取 `telemetry.db`。零特权告警直接由 `EffectiveRoster` 计数并通过结构化 JSON 从 `_export-roster` 传回 root 进程（避免 `runuser` 吞掉 stderr），0 有效特权时照常保护以保账单并强告警。
  - **彻底移除 `quota_sync_state` 与 `sbm serve` 同步耦合**：保留 `sbm-sync.path` → `sbm-sync.service`（`sbm sync` 强制重载）服务 CLI 秒级生效与 [tls.rs](../crates/sbm/src/tls.rs) ACME 证书续期；新增轻量 `sbm-reconcile.timer`（60s）→ `sbm-reconcile.service`（`sbm sync --if-changed`），**完全独立于 `sbm serve`、`collector` 与 `traffic_stats.enabled`**。root `sbm sync` 仅在 `sing-box check` + 原子替换 + `SIGHUP` 重载成功后写入无秘密应用回执 `.sync-state.json`（`0640 root:sbm`，含 `config_sha256`、`cycle_start`、`cycle_end`、`node_protected`、`suspended_account_ids`、`applied_at`；`--no-reload` 绝不更新回执）；`--if-changed` 在 `sing-box` 活跃且磁盘配置与回执 `config_sha256` 均匹配期望值时 0ms 空返（零多余 `SIGHUP`），否则自动收敛重试（自然覆盖阈值跨越、单用户超额、跨账单日恢复、停机跨月与失败重试；自动软配额检测延迟诚实标注为 ~1–2 分钟）。
  - **遥测故障降级策略**：`telemetry.db` 缺失按 `0` 字节处理；`telemetry.db` 暂时不可读/损坏时，`sbm.db` 手动覆盖（`protect`/`allow`）最高优先；若应用回执属于**同一账单周期**，保留已确认的节点保护（除非 `allow`）与已确认的个人超额暂停（仅针对仍配置非空 `monthly_quota_bytes` 的账户，确保 `unlimited` 立即放行）并标 `degraded`（防止 ACME 续期意外解封）；若已进入**新账单周期**或无同周期回执，一律 fail-open 恢复。
  - **真实内核行为门禁**：不预设未经证明的“亚秒级重连”；将默认 `sing-box 1.14.10` 下 4 协议（Trojan 含 multiplex、Hysteria2 QUIC、Naive、Snell 含空名单删 inbound 防 PSK-only 回退）的存量连接终止、新连接拒绝、特权重连、零用户/部分协议零用户、特权降级断连、恢复后手工禁用账户保持禁用及同期 ACME 换证验证设为硬性合并门禁；文案如实描述为“保护切换可能短暂中断连接，受限账户无法重连，特权与未受限账户可重新接入”。
- **稳定 `Envelope`、独立门户横幅与 `sbc` 新鲜度边界**：
  - `/sub/{token}`（`Envelope` 与手机配置）**保持完全不变**（不返 `404`、不删 `portal.node`）；维持 `DEFAULT_MINIMUM_SBC_VERSION = "0.7.0"` 零破坏兼容。
  - [sbm-model](../crates/sbm-model/src/lib.rs) 的 `Usage` 向后兼容扩展可选 `account_quota_bytes: Option<u64>` 与 `quota_protected_nodes: Vec<QuotaProtectedNode>`（含 `node_id`、`reason: node_quota_protection | account_quota_exceeded`、`paused_for_account`、`resume_date`；常态为空省略，严格按 `account.node_policy.allows_node(node_id)` 过滤）。
  - Web 门户（[sbm-web](../crates/sbm-web/src/lib.rs)）通过独立视图字段渲染保护/配额横幅（不耦合 `traffic_stats.enabled` 或 `Usage` 渲染），有个人配额时进度条优先展示个人配额，无个人配额时沿用共享套餐参考；文案客观准确：节点保护期对普通用户显示“该节点当前处于流量保护期，预计于 `YYYY-MM-DD` 恢复”（特权用户显示“节点处于流量保护期，当前账户不受此次限制”），个人超额显示“当前账户本月流量配额已达上限，预计于 `YYYY-MM-DD` 恢复”。
  - `/usage` 保持 `traffic_stats.enabled = false` 返回 `404`、遥测读错返回 `503` 的既有契约（明示统计关闭时 Web 门户仍展示手动保护横幅，但 `sbc` 不保证获取新保护提示）；`sbc status` 与 `sbc` TUI 记录独立获取时间并区分 `fresh / cached`（不误用 `Usage.updated_at`），超过 `resume_date` 不再渲染为“确定暂停”，换链即清且防失序响应覆盖，304 `Envelope` 仍正常刷新 `Usage`。

### 纵向 3-PR 切分

- **PR 1 · `sbm.db v4` 迁移、正交配额模型、统一计量与增强 `sbm traffic summary`（零数据面行为变更）**：冻结 `SCHEMA_V3_SQL`、修正 `Store::migrate_file()` 使 `v3 → v4` 原样保留既有 `telemetry.db`（补带真实非空 `telemetry.db` 的 `v3 → v4` 与跨文件故障注入测试）；落地 `accounts.{privileged, monthly_quota_bytes}` 与 `node_quota_overrides(cycle_start, cycle_end)`；落地 `traffic_stats.privileged_reserve` 定点 `u128` 换算与 `sbm check` 摘要；落地 `sbm account add --privileged/--quota`（同事务原子提交）、`privilege`、`quota` 及全部读取/JSON 路径；落地统一饱和 `CycleUsage`、纯函数 `AccessPolicy` 与增强 `sbm traffic summary`（不破坏旧 `users` 语义）。
- **PR 2 · 期望态收敛引擎、`sbm quota` CLI 与 4 协议真实 `sing-box` 内核验证**：落地唯一 `EffectiveRoster` 投影（含零特权精准计数与 `_export-roster` 结构化告警回传）、root 侧无秘密应用回执 `.sync-state.json`、`sbm sync --if-changed`、同周期保底/跨周期 fail-open 遥测降级与 `sbm-reconcile.timer` / `sbm-reconcile.service`（保留 `sbm-sync.path` / `sbm sync` 强制重载及 ACME 续期语义）；落地 `sbm quota status|protect|allow|auto`（区分 `desired` 与 `applied` / `sync_status` 及 SSH 透传边界测试）；补全默认 `sing-box 1.14.10` 4 协议存量断连/重连/零用户/特权降级/ACME 换证硬门禁回归。
- **PR 3 · 门户独立横幅、兼容 `Usage` 扩展与 `sbc` 状态/TUI 新鲜度语义**：在 [sbm-model](../crates/sbm-model/src/lib.rs) 扩展 `Usage.{account_quota_bytes, quota_protected_nodes}`（常态省略、严格授权过滤、新旧端双向兼容）；在 [server.rs](../crates/sbm/src/server.rs) 与 [sbm-web](../crates/sbm-web/src/lib.rs) 落地独立保护/配额横幅与个人配额进度条（保持 `Envelope` 不变与 `/usage` 404/503 契约）；在 `sbc` 落地 `sbc status`（文本与 `--json`）及 `sbc` TUI 双语提示、个人配额展示与 `fresh/cached`/过期裁剪/换链清理/失序保护回归。

---

## 4. v0.11.0 · 全端每机设备与版本可观测（草案）

**TL;DR：** 管理员可通过 `sbm devices`（总览 / `--all` / `<user>`）只读查看各账户每台 `sbc` 机器的派生短 ID、平台、客户端/内核版本与移动端客户端线索，并在总览与单用户视图同步关联门户节点近 7 天来源 IP/网段；客户端零新增配置与主机名采集，在 `sbc status` 只读展示 8 位派生短 ID，并维持代码默认 `DEFAULT_MINIMUM_SBC_VERSION = "0.7.0"` 零破坏兼容（无 `sbm.db` 维护迁库窗口，仅常规服务重启，可随时回滚 `v0.10.0`；运维可按需通过 `inventory.yaml` 主动抬高 `minimum_sbc_version`）。

### 架构边界

- **零 `sbm.db` 迁移的 `account_devices` 表、UTC 滑窗 TTL、刷盘期 32 台 LRU 与零配置常开**：
  - 直接在 `telemetry.db` 以纯增式 DDL 自动创建 `account_devices (account_id, device_key)` 及 `(last_seen_at)`、`(account_id, kind, last_seen_at)` 索引（不触碰 `sbm.db` schema、不进 `deploy --migrate` 门禁、不阻塞回滚；若回滚至 `v0.10.0`，期间暂停设备表物理清理，重升 `v0.11.0` 首次查询即按 UTC 30 天滑窗过滤过期行），**不持久化控制面 `PeerIp`**（避免 7 天 IP 留存被 30 天设备表悄悄拉长）。
  - **零新增配置开关、始终开启**：独立于 `traffic_stats.enabled` 与 `--no-collector`，仅存储极简非 IP 控制面设备元数据；当收到控制面观测事件时，单一 `TelemetryWriter` 按需创建、60s 刷盘并定期清理 `telemetry.db`（零新增后台线程与锁）。
  - 采集入口严格收口在 [server.rs](../crates/sbm/src/server.rs) 最终返回成功（`200`/`304`）且方法严格为 `Method::GET`（显式排除 `HEAD`）的已鉴权元数据路由（`/sub/{token}`、`/sub/{token}/usage`、`/sub/{token}/files/manifest.json`，排除 HTML 门户页 `/sub/{token}/`、`.sig` 与二进制/规则下载），非阻塞写入 `WriterMailbox` 有界控制面缓冲（先限原始头字节长度再解析；全局键上限 + 每账户每轮新键上限，已知键就地合流 `first_seen_at = min` / `last_seen_at = max` / `last_subscription_at = max`、缺失字段不清空已有非空字段，超额拒新不驱逐旧设备）。
  - 时间戳与清理：所有时间戳统一使用定长 UTC RFC3339（`YYYY-MM-DDTHH:MM:SSZ`）；单账户自报 `sbc` 实例上限 **32 台 LRU（线索槽单列不占 32 台配额）在 60s 刷盘期针对本轮触及的 `account_id` 即时裁切**（防止单小时内高频伪造头膨胀磁盘表）；每小时及启动后采用标准 SQLite `rowid` 子查询 `LIMIT 5000` 分批清理 `last_seen_at < now_utc - 30d` 的过期行；所有查询先取 `sbm.db` 活跃 `account_id` 并在聚合与排序前施加 `last_seen_at >= now_utc - 30d` 过滤。
- **极简每机身份、`sbc status` 只读短 ID 与零误报 UA/头分类**：
  - 在 [sbm-model](../crates/sbm-model/src/lib.rs) 与 [sbm-crypto](../crates/sbm-crypto/src/lib.rs) 沉淀请求头常量（`X-SBC-Device-Id`、`X-SBC-Core-Version`）、规范化 `canonical_origin`（含 scheme/大小写/尾点/默认端口/IPv6，独立于 `link_id`）、`derive_device_id`（`HMAC-SHA256` 加 `sbm-device-v1\n` 域分离，取前 16 字节编码为 32 位小写 hex，展示为前 8 位短 ID）及严格锚定 UA/头分类器（不复用 `PortalOs` 网页回退）。
  - `sbc` 零新增子命令、零新增 `config.toml` 字段、**不采集 OS hostname**：
    - `<config>/device-id`（`0600`）仅在目录已存在且无卸载哨兵时无覆盖独占创建（并发撞车重读赢家）：`sbc install` 提交落盘时顺带创建；老端升级至 `0.11.0` 后在首次已提交 `sbc refresh`/`sbc upgrade` 懒创建；**`sbc status` 仅只读已有种子、绝不创建文件**，在种子与已提交链接均存在时于文本与 `--json` 展示 8 位派生短 ID（不暴露原始种子），便于用户与运维人工对账排障。
    - 请求头发送边界：已提交链接且持有一致 `(creds, state)` 快照绑定 `link_id` 的 `Subscription | Usage | Manifest` 白名单请求发送 `User-Agent: sbc/<build_version> (<platform>)`（如 `linux-arm64`、`darwin-arm64`、`windows-amd64`）、`X-SBC-Device-Id` 与 `X-SBC-Core-Version`（无本地内核版本时省略；种子读取/派生失败静默降级为仅发 `User-Agent`，不影响原请求）；未提交试探（`sbc install`、显式换链）的元数据请求**仅发无追踪性的 `User-Agent: sbc/<build_version> (<platform>)`**，绝不发 `X-SBC-Device-Id` 或 `X-SBC-Core-Version`；`.sig`、所有二进制/规则下载及 `_verify-candidate` 一律完全无头。
    - 服务端归并矩阵：`sbc` 端点（`format=sbc`、`/usage`、`/files/manifest.json`）同时带合法 `User-Agent: sbc/<ver> (<platform>)` 与合法 32 位 hex `X-SBC-Device-Id` 记为独立实例 `sbc:<id>`；带合法 `sbc/` UA 但无合法 `X-SBC-Device-Id` **直接跳过记账**（彻底消除 `0.11+` 新装/换链试探或降级读造成的 30 天 `sbc-legacy` 误报）；不带 `sbc/` UA 的 `sbc` 端点请求归单条 `clue:sbc-legacy:unknown`（严格对应真正旧客户端）；移动端默认 `/sub/{token}` 的官方 UA 按 `clue:<family>:<os>` 锚定识别（`SFA`/Android、`SFI`/iOS、`SFM`/macOS、`SFT`/tvOS，提取括号内 `sing-box` 内核版本）；移动端端点其他未知 UA 归单条 `clue:unknown:unknown`。
- **统一只读视图、双口径融合与零破坏兼容**：
  - 门户网页 `/sub/{token}/` 零暴露设备与来源 IP；`sbm account show` 保持单职责不变。
  - 新增统一入口（统一走 `forward_over_ssh`、版本化 `--json` `schema_version: 1` 与 `--redact`）：
    - `sbm devices`（总览）：顶部呈现活跃账户覆盖率与版本分布（`sbc` 版本、`sing-box` 内核版本与移动端线索分布），每账户行覆盖“30 天内有设备/线索 **或** 7 天内有来源 IP”的活跃账户（分别计数 `sbc` 实例与线索，绝不相加为误导性“总设备数”），并同步融合门户节点近 7 天来源 IP/网段数（显式标注双口径：`Devices: portal-wide 30d` vs `Sources: <scope_node> 7d dataplane`；`traffic_stats.enabled = false` 时来源列优雅降级）。
    - `sbm devices --all`（与 `<user>` 互斥）：平铺展示全部活跃账户的 `sbc` 实例与线索明细。
    - `sbm devices <user>`：单账户设备与线索明细（含 `last_subscription_at`）+ 复用 `build_sources_report` 的近 7 天来源 IP 与 `/24`·`/48` 网段明细。
    - `--redact` 保持与 `v0.9.0`（`traffic sources` / `live`）完全同口径：前置脱敏所有 7 天 `source_ip` 与 `/24`·`/48` `prefix`（涵盖总览 JSON 的 `prefixes` 与 `<user>` 表格/JSON，置 `redacted: true`），保留用户名与无 PII 的 8 位 HMAC 短 ID。
  - **代码默认兼容下限不变**：维持 `DEFAULT_MINIMUM_SBC_VERSION = "0.7.0"`，不把破坏性 Clean Break 绑死在 `v0.11.0` 发版门禁中；运维可先借助 `sbm devices` 观察 `clue:sbc-legacy:unknown` 自然收敛，需要清场时自行在 `inventory.yaml` 设置 `minimum_sbc_version: "0.11.0"`。

### 纵向 2-PR 切分

- **PR 1 · 共享观测原语、门户控制面采集、`account_devices` 与 `sbm devices` 只读视图**：在 [sbm-model](../crates/sbm-model/src/lib.rs) 与 [sbm-crypto](../crates/sbm-crypto/src/lib.rs) 落地共享头常量、`canonical_origin`、`derive_device_id`（`sbm-device-v1` 域分离）、8 位短 ID 格式与严格 UA/头分类器（跳过无 ID 的 `sbc/` 试探请求）；在 `telemetry.db` 以纯增式 DDL 落地 `account_devices` 表（含 `last_subscription_at`）、刷盘期单账户 32 台 `sbc` LRU 即时裁切与每小时 UTC 30 天滑窗分批清理；在 [server.rs](../crates/sbm/src/server.rs) 将严格 `Method::GET` 的已鉴权成功元数据请求接入 `WriterMailbox` 有界控制面缓冲并挂入单一 `TelemetryWriter` 60s 刷盘（独立于 `traffic_stats.enabled` 与 `--no-collector`）；落地统一 `forward_over_ssh` 下的 `sbm devices` / `--all` / `<user>`（总览与 `<user>` 均融合 7d `daily_source_ips` 并显式标注双口径，版本化 `--json` `schema_version: 1` 与同口径 `--redact`）。
- **PR 2 · `sbc` 自动每机身份上报、`sbc status` 只读短 ID 与全离线端到端验收**：在 `sbc-core` / `sbc` 落地 `<config>/device-id` 无覆盖独占创建（`sbc install` 提交创建、老端升级在首次 `refresh`/`upgrade` 懒创建、卸载哨兵保护）、`sbc status` 只读展示 8 位派生短 ID（文本与 `--json`）及请求头分层发送策略（已提交白名单完整头 / 未提交试探仅发 `sbc/` UA / `.sig` 与制品下载及 `_verify-candidate` 零头）；补全并发建种子、卸载竞态、新装/换链无误报录制、完整 `sbm serve → telemetry.db → sbm devices` 离线闭环，以及通过配置显式设置 `minimum_sbc_version: "0.11.0"` 的 `e2e_lifecycle.rs` 跨 floor 升级回归（代码默认下限保持 `"0.7.0"`）。

---

## 5. v0.12.0 · `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏（草案）

**TL;DR：** `sbc` TUI 升级为对齐 dotfiles 的细线语义风格与 `ipcheck.ing` 风格诊断仪表盘，并补齐共享隐私遮罩、默认输出脱敏与按需展示的管理员联系方式。

- **共享 `sbm-ui` 视觉系统**：重写 [sbm-ui/src/tui.rs](../crates/sbm-ui/src/tui.rs) 视觉原语，对齐 dotfiles 风格：4 级对比度字体层次（`fg_bright > fg > fg_muted > rule`）、完整语义色板（`primary / accent / ok / warn / error / surface`，真正接通 `ThemeSetting` 深浅色与透明画布）、1 格细线（`─`/`│`）、顶栏高亮下划线导航、底栏 toast、右侧分区 inspector 卡片与鼠标点击区域。内建**一键隐私遮罩模式**（遮罩 IP、域名、端口、订阅链接与联系方式），供 `sbc` 与 `v0.13.0` `sbm` TUI 共用。
- **`sbc` 现代 TUI 与 `ipcheck.ing` 风格诊断**：基于 [diagnostic.rs](../crates/sbc-core/src/diagnostic.rs) 已有探测数据重构诊断界面，以结构化卡片呈现出口 IPv4/IPv6、国家/城市、ISP/ASN、多站点延迟色阶矩阵与下载吞吐可视化，同时统一换肤 `v0.7.0` 的首页更新提示条与进度展示。
- **展示层脱敏与管理员联系方式**：在 [config.rs](../crates/sbm/src/config.rs) 的 `portal.contact` 新增可选极简纯文本字段（1–2 行，受益于 `v0.8.0` 的原始 YAML 回滚补丁并配合 `Option` + `skip_serializing_if`），遵循声明式敏感配置边界（存 `inventory.sops.yaml` → `runtime.yaml` → `Envelope` 可选字段，不进 `sbm.db`）；Rust 层以 `Secret<String>` 脱敏，变更不影响 `sing-box` 合成配置与客户端运行指纹。仅向已鉴权订阅者展示（Web 门户 [sbm-web](../crates/sbm-web/src/lib.rs) 默认折叠/点开查看，`sbc` TUI 在帮助与异常区按需展示）；`sbm check` 及常规配置类 CLI 输出默认收口服务器真实 IP/端口/域名（排障时通过显式 `--reveal` 展开），`v0.9.0`/`v0.11.0` 观测查询命令继续默认明文来源 IP 并提供 `--redact`（[README.md](../README.md) 的 SOPS 优先引导作为配套文档一并同步，不单列发版门禁）。

---

## 6. v0.13.0 · `sbm` 共享运维层、运维 TUI 与运维端安装/自升级（草案）

**TL;DR：** 管理员可以在现代 `sbm` TUI 中管理账户、查看设备分布与配额保护状态并执行门户部署与回滚（分清哪些变更已保存、哪些节点已确认生效），并可通过独立安装脚本与 `sbm upgrade` 在运维机上安全安装和自升级 `sbm`。

> 交互原型见[原型走查](tui-preview.md)。直接复用 `v0.8.0` 的稳定 `account_id` 与拆薄后的 `cmd/` 结构、`v0.9.0`–`v0.11.0` 的统一只读契约（配额保护状态、每机自报短 ID/平台/版本、移动端线索、近 7 天来源 IP/网段与域名/流量统计），以及 `v0.12.0` 的共享 `sbm-ui`（含隐私遮罩）。CLI 和 TUI 调用同一运维层，允许向后兼容地扩展 SSH JSON，不引入常驻集群控制器或节点 agent，部署与回滚仍只针对 `portal.node`。

### PR 1 · 共享运维层与向后兼容的 SSH JSON

从 [main.rs](../crates/sbm/src/main.rs) / `cmd/` 抽离 CLI / TUI 共用的查询、变更和核实操作，复用 [ssh.rs](../crates/sbm/src/ssh.rs)、[store.rs](../crates/sbm/src/store.rs) 和 [sync.rs](../crates/sbm/src/sync.rs)。UI 负责交互，不直接拼接远端命令或解析人类可读输出。

- **条件写入**：编辑开始时记录稳定账户身份和原策略。提交时在同一个 SQLite `IMMEDIATE` 事务内核对身份、原策略和目标约束，再写入。账户被删后同名重建或策略已变时拒绝覆盖，保留草稿供重新比较。保存前单独读取不能代替事务检查。
- **可核实的生效状态**：分别报告门户保存结果、各节点同步结果和最后确认生效的策略。节点只有在应用并验证服务后才能确认对应版本。超时是未知，不是停服或成功。撤权未确认时明确提示访问可能仍有效；重开 TUI 后仍能通过持久化记录或重新比对发现差异，并可主动核实、补同步。
- **兼容与保密**：保留旧调用和 CLI 输出；新调用先确认能力。旧端不支持条件写入时禁用依赖该保证的保存，不静默退化为覆盖；无法证明生效时显示未知。核实标识不得暴露凭据。秘密不进入列表、历史、错误、快照或日志。
- **运维端工具一键安装与自升级**：提供独立于 Web Portal 的 POSIX 安装脚本 `install-sbm.sh`（随 GitHub Release 与 `SHA256SUMS` 一并发布，Web 门户继续坚持零 `/admin/`、零管理员角色）及 `sbm upgrade` 原位原子自升级。保持 `linux-amd64` 单目标，仅管理纯二进制并严格校验 `SHA256SUMS`，不触碰凭据与配置（继续由 `sbm config use` 与 `chezmoi`/`sops` 管理）；`sbm upgrade` 内建安全红线，检测到 VPS 托管路径（如 `/usr/local/bin/sbm` 或服务态运行环境）时明确拒绝执行，避免绕过 `sbm deploy`/`rollback` 代次管理。

**验收**：隔离测试并发编辑、删除重建、旧端能力不足、保存成功但部分节点离线、撤权后重开 TUI、失序响应、恢复后补同步、脱敏，以及 `install-sbm.sh` 校验失败拒绝安装与 `sbm upgrade` 拒绝在 VPS 托管路径执行。不要用真实 VPS 验证。

### PR 2 · 节点与账户 TUI

基于 `v0.12.0` 升级后的 [sbm-ui](../crates/sbm-ui/src/tui.rs) 与[运维原型](../crates/sbm-ui/examples/tui-preview/operator.rs) 落地交互界面。绘制不做 I/O；异步结果绑定目标和请求代次，不接受旧任务覆盖新结果。

- 总览默认只标异常与未知，`v` 展开健康、版本和同步列。预览节点角色、状态、版本、同步与授权账户数。限制并发 SSH，慢节点不阻塞全表；保留最后成功观测及时间，标明过期和当前错误。
- `→`/`l`、`Space` 或 `Enter` 从节点进入授权账户列表，再进入账户全局详情；`a` 直接查看全部账户。账户详情直接集成 `v0.9.0`–`v0.11.0` 的特权状态、每机自报实例/客户端线索与数据面近 7 天来源 IP/网段统计，明确标注全局用量、来源覆盖节点与策略确认范围。
- `e` 原地编辑授权，优先定位来路节点，`Space` 切换、`Enter` 一次保存。至少保留一个有效授权节点，禁止把空勾选序列化为“授权全部”。未保存返回默认继续编辑。
- 按稳定账户身份保存。撤销来路节点授权后返回列表选下一行，无下一行选上一行，空列表不自动打开其他账户。支持创建、启停、选线策略、订阅链接和二维码按需展示、用量与连接查看、同步排查及一键隐私遮罩。

**验收**：中英文、宽窄屏、无色、隐私遮罩、键盘回退、草稿冲突、空列表、过期观测、秘密按需展示与脱敏。

### PR 3 · 门户部署与回滚 TUI

为 [deploy.rs](../crates/sbm/src/deploy.rs) 和 [rollback.rs](../crates/sbm/src/rollback.rs) 提供结构化步骤进度，保持 CLI 输出兼容。普通节点保留菜单项并注明限制，执行层同样拒绝非 `portal.node` 目标，不做批量部署。

- 展示目标节点、当前和目标代次及版本，默认取消。明确确认后进入进度详情；`Esc` 返回总览不取消任务，可再次查看。
- SSH 断线后先用 `list_remote_generations` 只读核实目标代次及当前指向，再核实服务健康和实际运行版本。代次存在不等于部署成功。证据不足或已被其他部署替代时如实显示，不盲目重放写操作。

**验收**：覆盖误选普通节点、默认取消、离开后重进、切换前后断线、指针已切但服务不健康，以及并发部署改变当前代次。

---

## 7. 延后与后续议题

- **macOS `.app` bundle、原生通知中心、轻量系统托盘与商业签名扩展**：在需要 macOS 原生桌面通知（`UNUserNotificationCenter`）、菜单栏/系统托盘（如独立 `tray-icon` crate）或具备 Apple Developer ID / Notarization 与 Windows Authenticode 证书时，再引入 macOS `.app` bundle、跨端托盘快捷控制与预留的 CI 商业签名挂钩，并按需扩展 `windows-arm64` 原生构建。
- **客户端不可变对象安全 GC**：为 `store/<sha256>/sing-box` 与 `rules/<sha256>.srs` 设计不误删已提交状态、运行实例或 Linux TUN 特权快照引用对象的安全回收策略。
- **本机离线 GeoIP（MMDB）丰富、路径持久化与可选在线查询**：若后续高频排查来源 IP 归属地与 ASN，可在本机渲染层叠加纯 Rust `maxminddb`（`Reader::open_readfile`，保持 `unsafe_code = "deny"`、零外部请求），按需将 `OperatorConfig` 升级为原子读-改-写以持久化默认 `.mmdb` 路径；如需在线查询另立专题评估隐私与缓存边界。
- **非 `portal.node` 远端部署与批量编排**：如有实际多节点发布或远端配额熔断需求，另立专题评估，不纳入 `v0.10.0` 或 `v0.13.0` 门禁。
