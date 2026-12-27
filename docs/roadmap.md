# sing-box-manager 未来路线图

> 2026-12-27 · 基线 `v0.15.0`（已完成订阅者 Web 门户纯中性 OKLCH 极简排版重构、轻巧明暗图标切换、折叠式参考/节点/用量区、仅 Web 可见且默认脱敏的 `portal.contact`、机器可读 `_runtime-capabilities` 兼容探针，以及按可选节点收敛用量授权并移除跨端误导性 `unlimited`/共享套餐配额比率；更早基线含 `v0.14.0` 手机版官方 `sing-box` 两层手动多节点切换、`v0.13.x` 纯 Unicode 与透明 ANSI 16 色语义、`nodes.<id>.note`、`sbc` 极简节点卡片、当前路径诊断仪表盘与 `M` 键白名单隐私遮罩、`v0.12.0` 统一 HTTP 重试/鉴权提示、`sbm version --check`、本地只读多节点账单 `sbm billing`、发布模块拆分与 HTTP 传输收敛、`v0.11.x` 多节点无状态边缘、`nodes.<id>.access: explicit`、`nodes.<id>.name`、`sbm check` 默认脱敏、`v0.10.0` 共享流量保护与个人配额、`v0.9.0` 来源 IP/域名/实时连接与默认 `sing-box 1.14.10`、`v0.8.x` 桌面代理与 `ai-only` 路由）。本文是未来版本的统一规划文档，不是已发布功能清单。每个小版本只聚焦一个用户可见主题，按顺序推进。

## 1. 版本总览与依赖顺序

| 优先级 | 版本      | 单一主题                                                   | TL;DR                                                                                                                                                                                                    | 排期依据                                                                                            |
| ------ | --------- | ---------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| P0     | `v0.16.0` | 多节点 KiwiVM 权威防爆保护闭环                             | 通过可信机定时轮询 KiwiVM 权威账单统一驱动门户与全部边缘节点的流量保护（特权豁免、普通用户暂停、Edge 保持无状态、密钥永不上 VPS），并向 Web 门户与 `sbc` 准确展示各可选节点的保护状态与恢复时间。        | 优先解决多节点防爆刚需，同步清理 `nodes.<id>` 节点配置债并夯实单权威防撤权复活与双时钟策略底座。    |
| P1     | `v0.17.0` | Edge 被动本地采集、按节点个人月配额与多节点 CLI / 用量观测 | 为边缘节点引入零跨 VPS 通信的被动本地流量采集与按节点独立个人月配额，并统一 `sbm` 多节点流量/实时连接查询、CLI 默认脱敏与显式 per-node `/usage` 和客户端多节点用量视图。                                 | 在 `v0.16.0` 保护底座上完整交付边缘计量、按节点个人限额与运维/客户端多节点观测，避免半程割裂。      |
| P2     | `v0.18.0` | 轻量全端客户端版本与端型观测                               | 管理员可通过 `sbm clients`（总览/`--all`/`<user>`）只读查看各账户近期 `sbc` 版本、内核版本、移动端客户端类型并关联门户近 7 天来源 IP/网段，零客户端持久化追踪种子、零 `sbm.db` 迁移、维持 `0.7.0` 下限。 | 复用 `telemetry.db` 单一 `TelemetryWriter`，砍掉每机种子与 LRU 复杂度，以极小维护面观测客户端版本。 |

## 2. 架构护栏与敏感资产分层

### 核心架构不变量

1. **`node_id` 是不可变机器身份，不是人类展示名**：`node_id` 参与协议凭据派生与历史代次校验，一旦建站保持不变；人类展示名、节点简介与代理域名通过 `nodes.<id>.name`、`nodes.<id>.note`、`nodes.<id>.host` 及独立的 `portal.host` 解耦。
2. **严守 Portal 单一权威 + 无状态可信机 SSH 编排 + 零跨 VPS 控制面**：门户 `sbm.db` 独占账户、凭据、策略意图与观测状态；`v0.16.0` 边缘节点保持完全无状态数据面执行器，`v0.17.0` 仅扩展为纯被动本地 `telemetry.db`（只存 `account_id`、零 `sbm.db`、零本地决策循环、零跨 VPS SSH/HTTPS）。
3. **单写入路径**：每个节点的数据面配置只有一个受锁写入与应用路径，观测失败绝不隐式触发全网授权变更。
4. **历史恢复是产品契约**：已部署远端 `runtime.yaml` 与历史 `dep-*` 代次的只读解析与回滚能力不得被新配置 Schema 破坏；数据库 schema 升级走显式 `sbm deploy --migrate`（自动 WAL 热备、明确单向维护边界）。

### 敏感配置与凭据分层边界

项目严格区分三类敏感资产，不再将含真实节点拓扑的 `inventory` 称为“零秘密”：

| 资产层级             | 特征                             | 典型字段                                                                                                                                                                                                                                  | 存储与权限                                                                                                                                                                                                                                                                       | 变更方式                                                                |
| -------------------- | -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| 声明式敏感配置       | 人类编写、低频、需版本化         | 节点 IP/域名、展示名 `name`、节点说明 `note`、协议端口、节点准入策略 `access`、`portal.host`、`portal.https.email`、`portal.contact`、路由、`traffic_stats`、本地只读 `nodes.<id>.provider` 标识（如 `veid`）                             | 本地推荐 `inventory.sops.yaml`（SOPS + Age 加密）→ 门户 VPS `runtime.yaml`（`0640 root:sbm`，严格剥离 `ssh_target` 与 `provider`）；边缘 VPS 仅落盘白名单投影的隔离 `EdgeRuntimeConfig`                                                                                          | `sops` 编辑 + `sbm deploy <node>`（随 `dep-<seq>` 回滚）                |
| 服务端动态凭据与状态 | 机器生成、高熵、按写入职责分库   | 门户：`accounts`/`privileged`/`monthly_quota_bytes`/凭据/`node_secrets`/`node_quota_overrides`（`sbm.db`）、流量/域名/来源 IP/采集心跳/客户端观测（`telemetry.db`）；门户与边缘共用无秘密执行回执（`/var/lib/sbm-reconcile/status.json`） | 门户 `sbm.db`/`telemetry.db` 存 `/var/lib/sing-box-manager/`（`0600 sbm:sbm`），`sbm serve` 常态只读 `sbm.db`、独占写 `telemetry.db`；边缘节点零 `sbm.db`/`telemetry.db`；`/var/lib/sbm-reconcile/` 为 `0750 root:sbm`（`status.json` `0640 root:sbm`），root 独占写、`sbm` 只读 | 凭据经运维机 SSH CLI；遥测由门户 `sbm serve` 聚合；执行回执由 root 写入 |
| 离线根信任与高危密钥 | 供应链根信任或云厂商控制面板高权 | Ed25519 manifest 签名种子、Age 解密私钥、云厂商面板 API Key（如 KiwiVM `api_key`）                                                                                                                                                        | **永不上任何 VPS**；推荐由外部密码管理器经环境变量按需内存注入（`SBM_CLIENT_SIGNING_KEY` / `api_key_env`），或仅留本地 `0600` 离线存储                                                                                                                                           | 离线管理（`sbm key init` / 环境变量注入）                               |

展示与日志层遵守最小暴露：敏感字段用 `Secret<T>` 包装，不入日志与默认 JSON 导出；CLI 摘要与 TUI 隐私遮罩解耦“运行需要”与“屏幕展示”。

---

## 3. v0.16.0 · 多节点 KiwiVM 权威防爆保护闭环

**TL;DR：** 让管理员通过无状态可信机定时轮询 KiwiVM 权威账单统一驱动门户与全部边缘节点的流量保护（特权豁免、普通用户暂停、Edge 保持零新守护进程、API Key 永不上 VPS），并在 Web 门户与 `sbc` 中按可选节点准确展示保护状态与预计恢复时间。

### 架构边界与不变量

- **精简 `inventory` Schema（本地硬切净化 + 历史 `RemoteRuntime` 只读兼容）**：
  - `traffic_stats` 只保留全局行为开关：`enabled`、`timezone`、`record_domains`、`show_user_domains`、`domain_top_n`。
  - 节点级字段统一平铺迁入 `nodes.<id>`（与 `billing_multiplier` / `provider` 并列）：`billing_day`（可选 `1..=31`，默认 `1`）、`privileged_reserve`（字节或百分比）、`plan_total`（可选，KiwiVM 节点无需填写）。
  - 本地 operator `inventory` 拒绝旧 `traffic_stats.{billing_day, plan_total, plan_total_bytes, privileged_reserve}` 并给出迁移提示；仅 `InventorySource::RemoteRuntime` 保留旧字段只读解析（仅映射至历史门户节点）以守住升级预检与 `dep-*` 回滚。
  - [config.rs](../crates/sbm/src/config.rs) 的 `to_remote_runtime_yaml_for_root` 剥离 `provider` 后自动派生无秘密标记（`protection_source: provider | local_meter`），确保门户严格执行每节点单一真相源（配了 `provider` 的节点绝不回退本地估算自触发保护）；同步对 `connection_api_listen` 强制校验 literal loopback（`127.0.0.1` / `::1`）并扩展 `_runtime-capabilities` 与 [rollback.rs](../crates/sbm/src/rollback.rs) 守卫。
- **双时钟正交策略内核与统一准入引擎**：
  - 将 [quota.rs](../crates/sbm/src/quota.rs) 拆分为正交的**节点共享保护**与**门户个人月配额**两套纯评估器：`privileged` 维持账户级全局豁免（与 `access` / `allowed_nodes` 正交）；个人月配额仍按 `nodes.<id>.billing_day` 日历周期生效且对特权用户与 `allow` 覆盖照常生效；多原因封停的 `resume_date` 取各生效原因恢复时间的最大值。
  - Provider 节点观测仅在 `now < next_reset_unix` 内有效（过重置时刻自动失效 fail-open，周期内超时失联按 `last_known` 降级保留）；手动 `protect` / `allow` 覆盖按 **`expires_at_unix` 截止时间**生效（免疫 KiwiVM 重置时间戳微抖动），且人工覆盖优先级始终高于自动判定；KiwiVM 计费值一律按标准化整数 bytes 判定，绝不二次乘 `billing_multiplier` 或用四舍五入百分比。
  - 抽取单一纯准入函数供门户 [reconcile.rs](../crates/sbm/src/reconcile.rs)、边缘 [wire.rs](../crates/sbm/src/edge/wire.rs)（`_export-node`）与 [server.rs](../crates/sbm/src/server.rs) 共用；可信机绝不在内存自行裁剪边缘名单。
- **显式 `sbm.db` `v4→v5` 迁移、单调代次防撤权复活与 Edge 执行回执**：
  - 通过 `sbm deploy main --migrate`（自动 WAL 热备、明确单向维护边界）升级 `sbm.db` 至 `v5`，新增单调递增 `authorization_generation`、`node_provider_observations`、`node_enforcement_receipts` 及 `node_quota_overrides.expires_at_unix`。
  - 门户所有鉴权/策略/特权/配额变更均递增 `authorization_generation`；Edge 在 `.sync.lock` 内持久化最高已接受代次并拒绝旧代次推送（同配置仅推进代次元数据、不重启 `sing-box`），彻底堵住 `VerifiedUnchanged` 撤权复活竞态。
  - 每次边缘同步与 fanout 完成后，可信机将无秘密执行回执 `(node_id, applied_generation, roster_digest, verified_at)` 回写门户 `sbm.db`，用于诚实呈现 `Verified` / `Pending` / `Unknown`。
- **无状态可信机编排 `sbm quota sync` 与多节点运维**：
  - 提供幂等 `sbm quota sync [--node <id>] [--dry-run] [--json]`：本机 flock 防重入；严格绕过通用 Portal SSH 转发；拉起子进程 `ssh` 前剔除 `api_key_env` / `SBM_CLIENT_SIGNING_KEY` 等高危环境变量并全链路强制 `BatchMode=yes`、`ForwardAgent=no`、`RequestTTY=no`；按每节点查询 KiwiVM → 通过类型化受限命令以 `sbm` 身份写入门户观测（绝不覆盖人工 `protect`/`allow`）→ 仅在有效名单变化或存在可恢复漂移时触发门户/推送 Edge；单节点失败安全隔离。
  - 补齐 `sbm quota status|protect|allow|auto --node <id>`（多节点写操作须显式 `--node`）与 `account privilege` / `quota` Edge fanout。
  - 提供文档化本机 `systemd --user` 服务与 15 分钟定时器模板（推荐 SOPS 加密 `inventory.sops.yaml` 内联 `api_key` + `loginctl enable-linger` 与显式工具路径；暂不内置 timer 安装子命令）。
- **多节点订阅者通知（保持 `DEFAULT_MINIMUM_SBC_VERSION = "0.7.0"` 零破坏兼容）**：
  - Web 门户（[sbm-web](../crates/sbm-web/src/lib.rs)）将 `quota_banner` 升级为 `quota_banners: Vec<PortalQuotaBanner>`，按节点展示名覆盖全部 `effective_node_ids`（修正纯 Edge 与 `Auto`/`Pinned` 选 Edge 用户无提示及硬编码“门户节点”问题），与门户流量图表独立渲染。
  - 新增可选鉴权端点 `GET /sub/{token}/quota`（与 `/usage` 解耦，绝不向纯 Edge 用户伪造 `0 B` 用量），同步保留门户既有 `Usage.quota_protected_nodes` 兼容投影并适配 `sbc` 展示。

### 拆分实施路线

1. **PR 1（配置底座与守卫）**：`nodes.<id>` 节点配置下沉、本地旧字段拒绝与 `RemoteRuntime` 只读兼容、`protection_source` 派生、`connection_api_listen` loopback 校验、`_runtime-capabilities` 与 `rollback.rs` 守卫。
2. **PR 2（策略内核与 `v4→v5` 迁移）**：双时钟纯策略评估器、统一准入函数与 `sbm.db` `v4→v5` 显式迁移（含观测/回执/代次与截止时间覆盖表）。
3. **PR 3（防撤权复活与回执）**：单调 `authorization_generation` 门禁、Edge 代次持久化、`privilege`/`quota` fanout 补齐与 Edge 执行回执回写。
4. **PR 4（可信机编排 `sbm quota sync`）**：受限门户观测入库接口、`sbm quota sync`（flock、SSH 环境变量净化与 `BatchMode` 硬化、漂移修复、`--dry-run`/`--json`）。
5. **PR 5（多节点运维 CLI 与调度文档）**：`sbm quota status|protect|allow|auto --node <id>` 与文档化 `systemd --user` 定时模板。
6. **PR 6（订阅者通知与全链路验收）**：Web 多节点 `quota_banners`、`GET /sub/{token}/quota` 与 `sbc` 适配、跨版本回滚及对抗性边界测试。

---

## 4. v0.17.0 · Edge 被动本地采集、按节点个人月配额与多节点 CLI / 用量观测（草案）

**TL;DR：** 为边缘节点引入零跨 VPS 通信的被动本地流量采集与按节点独立个人月配额，并统一 `sbm` 多节点流量/实时连接查询、CLI 默认脱敏与显式 per-node `/usage` 和客户端多节点用量视图。

- **Edge 被动本地采集（零 `sbm.db`、零跨 VPS 通信、保持 `WireNodeRoster` v1 不变）**：
  - 边缘启用回环 `sing-box` gRPC API（沿用既有 `u.<account_id>` principal）与轻量 `sbm-collect.service`（复用 `run_telemetry_service`，禁用统计时保留 TTL 清理以防 7 天来源 IP / 90 天域名滞留），写入本机 `/var/lib/sing-box-manager/telemetry.db`（只存 `account_id`，绝不落盘用户名）。
  - Edge 本地生成并维护 `0640 root:sbm` 的 `/var/lib/sbm-reconcile/connection-api.secret`，避免扩展订阅名单线协议；`telemetry.db` 绑定 `EdgeStatus.database_identity`（门户重初始化时自动挪开旧库防止 `account_id` 串号）；`EdgeCutover` 备份/恢复与回滚 `v0.16` 代次时安全停用/移除 `sbm-collect.service` 并保持 v1 `node_spec_digest` 兼容。
- **按节点独立个人月配额与可信机汇总**：
  - 门户 `sbm.db` 显式迁移新增 `account_node_quotas(account_id, node_id, monthly_quota_bytes)`（`sbm db migrate` 显式传入 `--portal-node` 将历史 `accounts.monthly_quota_bytes` 迁入门户节点，不跨节点求和），新增 `sbm account quota <user> --node <id> <size|none>`。
  - `sbm quota sync` 经 `sudo -n -u sbm` 只读拉取 Edge 当期按账户原始字节（raw bytes），在门户统一应用 `billing_multiplier` 并由同一准入引擎评估 Edge 个人配额封停与名单推送。
- **多节点运维 CLI 正交化与客户端 per-node 用量视图**：
  - 补齐 `sbm traffic summary|user|domains|sources --node <id|all>`、`sbm live --node <id>`（运维机侧从门户拉取最小 `account_id → username` 映射并与 Edge 只读遥测关联）与 `sbm gc --node`；统一配置命令默认脱敏/`--reveal`、观测命令 `--redact` 及 [README.md](../README.md) SOPS 优先指引。
  - 升级 `/usage`（保持 `0.7.0` 向后兼容）及 Web 门户 / `sbc` TUI，按节点展示独立周期用量、个人配额进度条与重置日。

---

## 5. v0.18.0 · 轻量全端客户端版本与端型观测（草案）

**TL;DR：** 管理员可通过 `sbm clients`（总览 / `--all` / `<user>`）只读查看各账户近期 `sbc` 版本、内核版本与移动端客户端类型，并同步关联门户节点近 7 天来源 IP/网段；零客户端持久化追踪种子、零 `sbm.db` 迁移，维持 `DEFAULT_MINIMUM_SBC_VERSION = "0.7.0"` 零破坏上线。

### 架构边界

- **极简 `account_clients` 表、无追踪种子、零 `sbm.db` 迁移**：
  - 在 `telemetry.db` 以纯增式 DDL 自动创建 `account_clients (account_id, client_key)` 及 `(last_seen_at)` 索引（不触碰 `sbm.db` schema、不进 `deploy --migrate` 门禁、可随时无损回滚），不持久化控制面 `PeerIp`。
  - **砍掉每机 `device-id` 持久化种子、HMAC 派生与 32 台 LRU**：客户端零新增磁盘文件、零配置字段、零卸载哨兵竞态；`sbc` 在已鉴权元数据白名单请求（`/sub/{token}`、`?format=sbc`、`/usage`、`/files/manifest.json`）发送无追踪性的 `User-Agent: sbc/<build_version> (<platform>)` 与 `X-SBC-Core-Version`（`.sig` 与制品/规则下载一律无头）。
  - 采集入口严格收口在 [server.rs](../crates/sbm/src/server.rs) 返回成功（`200`/`304`）且为 `Method::GET` 的已鉴权元数据路由，非阻塞写入 `WriterMailbox` 有界控制面缓冲并由单一 `TelemetryWriter` 60s 刷盘（独立于 `traffic_stats.enabled` 与 `--no-collector`）；统一 UTC RFC3339 时间戳与 30 天滑窗分批清理。
  - 严格锚定 UA 分类器：`sbc/<ver> (<platform>)` 按 `sbc:<platform>` 聚合记录最新 `sbc` 版本、`sing-box` 内核版本与 `last_subscription_at`；无 `sbc/` UA 的 `sbc` 端点请求归 `sbc-legacy`；移动端默认 `/sub/{token}` 官方 UA 识别 `SFA`/Android、`SFI`/iOS、`SFM`/macOS、`SFT`/tvOS 与内核版本，其他未知归 `mobile-unknown`。
- **诚实双口径只读视图 `sbm clients`**：
  - 统一走 `forward_over_ssh`、版本化 `--json`（`schema_version: 1`）与 `--redact`（与 `traffic sources`/`live` 同口径脱敏 7 天来源 IP 与网段）：
    - `sbm clients`（总览）：顶部呈现活跃账户版本分布（`sbc` 版本、内核版本、移动端类型），每账户行展示 30 天内观测到的客户端端型/版本并融合门户近 7 天来源 IP/网段数（显式标注双口径：`Clients: portal-wide 30d` vs `Sources: <scope_node> 7d dataplane`）。
    - `sbm clients --all`（与 `<user>` 互斥）：平铺全部活跃账户的客户端版本明细。
    - `sbm clients <user>`：单账户客户端版本明细 + 复用 `build_sources_report` 的近 7 天来源 IP 与 `/24`·`/48` 网段明细。
  - 维持代码默认 `DEFAULT_MINIMUM_SBC_VERSION = "0.7.0"`，运维可根据 `sbm clients` 观测到的 `sbc-legacy` 收敛情况自行按需在 `inventory.sops.yaml` 中抬高 `minimum_sbc_version`。

---

## 6. 延后与后续议题

- **`sbm` 运维端与 `sbmd` 受管服务端双入口拆分（独立架构专题）**：当前 `sbm` 单一制品同时承载工作站运维 CLI（`config`/`key`/`release`/`deploy`/`rollback`）与 VPS 受管运行时（`serve`/`reconcile`/`_apply-*`），导致安装生命周期与部署代次生命周期耦合（也是 `v0.12.0` 主动放弃二进制原位自替换的根因）。后续如确需原位自升级或更彻底的职责隔离，优先按同 crate 双 `[[bin]]` 入口共享领域库的方向单独立项，并一并设计旧版 VPS、SSH 转发、systemd 单元与历史 `dep-*` 回滚的平滑迁移方案。
- **HTTP 传输层收敛（已完成 B2：两端各自在 crate 内复用）**：`sbm` 的发布下载与 ACME 只共享单跳 HTTP/1 I/O，代理、重定向、鉴权与重试策略各自维护；`sbc-core` 的门户与诊断共享 TLS 根证书缓存，诊断 CONNECT 与 Clash WebSocket 共享有界响应头读取（Clash 仅使用明文回环连接，不走 TLS）；根 `Cargo.toml` 将 `hyper` 服务端与 HTTP/2 功能限定在 `sbm`，`sbc` 与 `sbc-core` 已不含 `h2`。仅当跨 crate 重复实现继续增长时再考虑独立的 `sbm-http`。
- **`sbm` 共享运维层与交互式运维 TUI**：原型归档于 [tui-preview.md](tui-preview.md) 与 [operator.rs](../crates/sbm-ui/examples/tui-preview/operator.rs)。现有 CLI 已充分覆盖日常运维；待多节点与账户规模确实超出 CLI 舒适区时再评估重启（届时可直接复用 `v0.13.0` 共享 `sbm-ui`）。
- **macOS `.app` bundle、原生通知中心、轻量系统托盘与商业签名扩展**：在需要 macOS 原生桌面通知（`UNUserNotificationCenter`）、菜单栏/系统托盘或具备 Apple Developer ID / Notarization 与 Windows Authenticode 证书时再另立专题，并按需扩展 `windows-arm64` 原生构建。
- **客户端不可变对象安全 GC**：为 `store/<sha256>/sing-box` 与 `rules/<sha256>.srs` 设计不误删已提交状态、运行实例或 Linux TUN 特权快照引用对象的安全回收策略。
- **本机内置 `sbm quota timer` 定时任务安装器**：`v0.16.0` 先提供文档化 `systemd --user` 单元模板；若长期运维中手工维护模板确有摩擦，再补齐内置 `install` / `status` / `uninstall` 子命令（仅限 SOPS 内联密钥与 `Linger` 检查）。
- **本机离线 GeoIP（MMDB）丰富、路径持久化与可选在线查询**：若后续高频排查来源 IP 归属地与 ASN，可在本机渲染层叠加纯 Rust `maxminddb`（保持 `unsafe_code = "deny"`、零外部请求），按需将 `OperatorConfig` 升级为原子读-改-写以持久化默认 `.mmdb` 路径。
