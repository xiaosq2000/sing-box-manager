# sing-box-manager 未来路线图

> 2026-12-28 · 基线 `v0.17.0`（已完成多节点**共享用量 / 个人用量**跨端展示：增式扩展 `GET /sub/{token}/quota` 与 `PortalNodeSummary` 下发按方案 A 扣除 `privileged_reserve` 并封顶的共享可用额度、覆盖授权的 KiwiVM Portal/Edge 与本地计量 Portal 节点、Web 门户默认展开「可用节点」并以绿/黄/红 4px 进度条与无分割线留白展示剩余容量与右对齐 `重置日 YYYY/MM/DD`、`sbc` TUI 采用克制纯文字两行 `key-value` 并仅对百分比分档着色、同步支持跨期失效与 `M` 键隐私遮罩；更早基线含 `v0.16.0` 多节点 KiwiVM 权威防爆保护闭环、`nodes.<id>` 下沉、`sbm.db` `v4→v5` 迁移、防 Edge 撤权复活门禁与 `sbm quota sync`、`v0.15.0` 订阅者 Web 门户 OKLCH 极简重构、`portal.contact` 与用量授权收敛、`v0.14.0` 手机版两层手动多节点切换、`v0.13.x` 纯 Unicode 与透明 ANSI 16 色语义、`nodes.<id>.note`、`sbc` 极简节点卡片与 `M` 键隐私遮罩、`v0.12.0` `sbm billing` 与 HTTP 收敛、`v0.11.x` 多节点无状态边缘、`v0.10.0` 共享流量保护与个人配额、`v0.9.0` 来源 IP/域名/实时连接与默认 `sing-box 1.14.10`、`v0.8.x` 桌面代理与 `ai-only` 路由）。本文是未来版本的统一规划文档，不是已发布功能清单。每个小版本只聚焦一个用户可见主题，按顺序推进。

## 1. 版本总览与依赖顺序

| 优先级 | 版本      | 单一主题                                                   | TL;DR                                                                                                                                                                                                    | 排期依据                                                                                            |
| ------ | --------- | ---------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| P0     | `v0.18.0` | 内置 `sbm quota timer` 自动同步与邮件失败告警              | 在 24×7 Linux 运维机提供内置 `sbm quota timer` 托管 `systemd --user` 定时同步，支持自定义轮询间隔（如 `30m`）并与服务端鲜度预算联动、安装前体检及带防抖与恢复通知的邮件失败告警。                        | 消除手工维护 systemd 单元文件的运维摩擦，将 `v0.16.0` 多节点防爆闭环真正做到开箱即用的无人值守。    |
| P1     | `v0.19.0` | Edge 被动本地采集、按节点个人月配额与多节点 CLI / 用量观测 | 为边缘节点引入零跨 VPS 通信的被动本地流量采集与按节点独立个人月配额，并统一 `sbm` 多节点流量/实时连接查询、CLI 默认脱敏与显式 per-node `/usage` 和客户端多节点用量视图。                                 | 在 `v0.16.0–v0.18.0` 防爆、透明展示与自动化稳态运行后，再交付边缘计量与按节点个人配额。             |
| P2     | `v0.20.0` | 轻量全端客户端版本与端型观测                               | 管理员可通过 `sbm clients`（总览/`--all`/`<user>`）只读查看各账户近期 `sbc` 版本、内核版本、移动端客户端类型并关联门户近 7 天来源 IP/网段，零客户端持久化追踪种子、零 `sbm.db` 迁移、维持 `0.7.0` 下限。 | 复用 `telemetry.db` 单一 `TelemetryWriter`，砍掉每机种子与 LRU 复杂度，以极小维护面观测客户端版本。 |
| P3     | `v0.21.0` | 全员凭据轮换、强制客户端升级与历史兼容大清理               | 在 `v0.20.0` 摸清全端版本分布后，通过一次全员凭据/订阅轮换并抬高 `minimum_sbc_version` 强制客户端统一升级，系统性清理早期各版本残留的向后兼容架构、降级分支与历史 Schema 壳。                            | 依托 `sbm clients` 提供的数据确定性收口技术债，避免长期背负 `0.7.0` 起的兼容包袱拖慢后续迭代。      |

## 2. 架构护栏与敏感资产分层

### 核心架构不变量

1. **`node_id` 是不可变机器身份，不是人类展示名**：`node_id` 参与协议凭据派生与历史代次校验，一旦建站保持不变；人类展示名、节点简介与代理域名通过 `nodes.<id>.name`、`nodes.<id>.note`、`nodes.<id>.host` 及独立的 `portal.host` 解耦。
2. **严守 Portal 单一权威 + 无状态可信机 SSH 编排 + 零跨 VPS 控制面**：门户 `sbm.db` 独占账户、凭据、策略意图与观测状态；当前边缘节点保持完全无状态数据面执行器，`v0.19.0` 仅扩展为纯被动本地 `telemetry.db`（只存 `account_id`、零 `sbm.db`、零本地决策循环、零跨 VPS SSH/HTTPS）。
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

## 3. v0.18.0 · 内置 `sbm quota timer` 自动同步与邮件失败告警

**TL;DR：** 在 24×7 Linux 运维机提供内置 `sbm quota timer`（`install`/`status`/`run`/`uninstall`）托管 `systemd --user` 定时同步与独立 `sbm notify test`，支持自定义轮询间隔（`{5,6,10,12,15,20,30,60}m`）并与服务端 `3 × interval` 鲜度预算联动、安装前无交互体检及基于 `lettre` 的防抖/恢复邮件失败告警（一并包含 PR #173 订阅端同步延迟文案优化）。

- **正交配置与服务端鲜度预算联动（零 `sbm.db` 迁移）**：
  - 顶层 `notifications.email`（纯工作站传输层，仅允许 SOPS 加密内联 `password`，严格剥离出 VPS `runtime.yaml` 与 `EdgeRuntimeConfig`）与 `quota_sync.{interval,alerts}` 解耦；配置了 `notifications.email` 即默认启用 `quota_sync` 失败告警。
  - `quota_sync.interval` 为唯一事实来源（允许 `{5,6,10,12,15,20,30,60}m`，默认 `15m`），解除原 [quota.rs](../crates/sbm/src/quota.rs) 硬编码 `45m` 鲜度窗口限制，使门户/Edge 观测与回执鲜度预算自动对齐为 `3 × interval`（默认 `15m` 时完全省略 `runtime.yaml` 顶层 `quota_sync` 键，非默认走 `_runtime-capabilities` `"quota_sync.interval"` 门禁；`PortalInfo` 增式暴露 `freshness_secs`）。
- **托管 `systemd --user` 调度器（替代手工维护 [quota-sync-systemd.md](quota-sync-systemd.md)）**：
  - `sbm quota timer install` 读取 `quota_sync.interval` 并生成启用 `sbm-quota-sync.{service,timer}`（统一 `OnCalendar`、`60m` 渲染为 `*:00`、`Persistent=true` + `AccuracySec` + 随机抖动；`ExecStart` 显式绑定绝对路径并调用 `quota sync --notify`）；手工 `sbm quota sync` 保持完全纯净，`sbm quota timer run` 负责在真实 systemd 洁净环境下即时验收修复。
  - 安装前强制体检（Preflight）：校验 Linux 与 `systemctl --user`、`inventory` 为 SOPS 加密、Age 私钥 `0600`、凡配置了 `provider` 的节点必含内联 `api_key`（不强求集群必配 `provider` 以兼容 `v0.19.0`）、若启用告警则必含内联 `password` 并通过 `lettre` `test_connection()` 校验 TLS+AUTH、剥离 `SSH_AUTH_SOCK` 的洁净环境 `dry-run`（含门户鲜度预算对齐）、检查 `loginctl` `Linger` 状态（非阻断强警告），并拒绝静默覆盖已有非受管同名 unit。
  - `sbm quota timer status` / `uninstall [--purge-state]` 结合 `systemctl --user show` 与本地状态文件呈现健康度与配置漂移（默认不吐原始 journal 文本）；`sbm check` 保持纯静态检查并纳入邮箱凭据与本机 timer 摘要，`sbm quota status` 与 `sbm deploy` 在本机 timer 异常或周期滞后时输出提醒。
- **基于 `lettre` 的邮件失败告警与顺序双锁状态机**：
  - 独立纯工作站模块 `notify.rs`、`quota_alert.rs`、`quota_timer.rs`；采用 `lettre`（`default-features = false`、`smtp-transport`、`builder`、`tokio1-rustls`、`ring`、`webpki-roots`，严守零 OpenSSL / 零 `aws-lc-rs` / 零 `security-framework-sys`），强制 SMTPS（`465`）或 STARTTLS（`587`），配置 `sbm notify test` 一键验收投递。
  - 引入类型化 `SyncOutcome`（覆盖 Portal 不可达等全局故障、单节点故障与锁忙 `Busy`），采用不嵌套的顺序双锁（`quota-sync.lock` → `quota-sync-alert.lock`），收敛 unattended SSH 预连接重试预算以防触发 systemd 强杀；单文件 `quota-sync-alert.json`（`schema_version: 1`）实现连续失败阈值（默认 `2`）、冷却期（默认 `6h`）、连续 `Busy` 锁饥饿告警、恢复通知与 `pending_recovery` 补发以及 SMTP 投递失败独立退避。

---

## 4. v0.19.0 · Edge 被动本地采集、按节点个人月配额与多节点 CLI / 用量观测（草案）

**TL;DR：** 为边缘节点引入零跨 VPS 通信的被动本地流量采集与按节点独立个人月配额，并统一 `sbm` 多节点流量/实时连接查询、CLI 默认脱敏与显式 per-node `/usage` 和客户端多节点用量视图。

- **Edge 被动本地采集（零 `sbm.db`、零跨 VPS 通信、保持 `WireNodeRoster` v1 不变）**：
  - 边缘启用回环 `sing-box` gRPC API（沿用既有 `u.<account_id>` principal）与轻量 `sbm-collect.service`（复用 `run_telemetry_service`，禁用统计时保留 TTL 清理以防 7 天来源 IP / 90 天域名滞留），写入本机 `/var/lib/sing-box-manager/telemetry.db`（只存 `account_id`，绝不落盘用户名）。
  - Edge 本地生成并维护 `0640 root:sbm` 的 `/var/lib/sbm-reconcile/connection-api.secret`，避免扩展订阅名单线协议；`telemetry.db` 绑定 `EdgeStatus.database_identity`（门户重初始化时自动挪开旧库防止 `account_id` 串号）；`EdgeCutover` 备份/恢复与回滚旧代次时安全停用/移除 `sbm-collect.service` 并保持 v1 `node_spec_digest` 兼容。
- **按节点独立个人月配额与可信机汇总**：
  - 门户 `sbm.db` 显式迁移新增 `account_node_quotas(account_id, node_id, monthly_quota_bytes)`（`sbm db migrate` 显式传入 `--portal-node` 将历史 `accounts.monthly_quota_bytes` 迁入门户节点，不跨节点求和），新增 `sbm account quota <user> --node <id> <size|none>`。
  - `sbm quota sync` 经 `sudo -n -u sbm` 只读拉取 Edge 当期按账户原始字节（raw bytes），在门户统一应用 `billing_multiplier` 并由同一准入引擎评估 Edge 个人配额封停与名单推送。
- **多节点运维 CLI 正交化与客户端 per-node 用量视图**：
  - 补齐 `sbm traffic summary|user|domains|sources --node <id|all>`、`sbm live --node <id>`（运维机侧从门户拉取最小 `account_id → username` 映射并与 Edge 只读遥测关联）与 `sbm gc --node`；统一配置命令默认脱敏/`--reveal`、观测命令 `--redact` 及 [README.md](../README.md) SOPS 优先指引。
  - 升级 `/usage`（保持 `0.7.0` 向后兼容）及 Web 门户 / `sbc` TUI，按节点展示独立周期个人用量、个人配额进度条与重置日。

---

## 5. v0.20.0 · 轻量全端客户端版本与端型观测（草案）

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

## 6. v0.21.0 · 全员凭据轮换、强制客户端升级与历史兼容大清理（草案）

**TL;DR：** 在 `v0.20.0` 通过 `sbm clients` 确认全端版本分布后，通过一次有计划的全员凭据/订阅轮换并抬高 `minimum_sbc_version` 强制所有用户升级至现代客户端，借此系统性清理早期版本遗留的向后兼容架构与冗余代码路径。

- **执行前提与全员硬升级**：
  - 待 `v0.20.0`（`sbm clients`）运行一个观测周期、看清存量 `sbc-legacy` 与移动端版本分布后，由管理员提前通知并执行一次全员协议凭据与订阅链接轮换。
  - 将代码默认 `DEFAULT_MINIMUM_SBC_VERSION` 从 `0.7.0` 抬升至现代基线（如 `v0.20.0+`），让所有旧版客户端在刷新或重导入时明确触发升级，不再无限期兼容早期线协议。
- **系统性历史兼容债务清理（开工前先列清 Clean-Slate Cut List 并逐项确认）**：
  - **客户端与线协议层**：移除面向 `0.7.0–v0.16.x` 的历史缓存自动迁移、旧格式降级兜底、无节点/单节点历史特判与冗余兼容字段。
  - **配置与服务端运行层**：清理 `InventorySource::RemoteRuntime` 对旧顶层 `traffic_stats.{billing_day, plan_total, plan_total_bytes, privileged_reserve}` 的只读映射，以及已完成使命的早期数据库迁移分支、旧版回执/探针兼容壳与重复适配层。
  - **新基线回滚契约**：本次为显式规划的基线重置版本（上线前强制 WAL 热备并确认全员轮换窗口）；完成硬切并清理旧代次后，从新基线起继续严守 `dep-*` 回滚与配置兼容性契约。

---

## 7. 延后与后续议题

- **`sbm` 运维端与 `sbmd` 受管服务端双入口拆分（独立架构专题）**：当前 `sbm` 单一制品同时承载工作站运维 CLI（`config`/`key`/`release`/`deploy`/`rollback`）与 VPS 受管运行时（`serve`/`reconcile`/`_apply-*`），导致安装生命周期与部署代次生命周期耦合（也是 `v0.12.0` 主动放弃二进制原位自替换的根因）。后续如确需原位自升级或更彻底的职责隔离，优先按同 crate 双 `[[bin]]` 入口共享领域库的方向单独立项，并一并设计旧版 VPS、SSH 转发、systemd 单元与历史 `dep-*` 回滚的平滑迁移方案。
- **HTTP 客户端与 ACMEv2 第三方库精简重构**：当前 `sbm` 内自研了较重的 HTTP/1 客户端（[http_client.rs](../crates/sbm/src/http_client.rs)）与 ACMEv2 客户端（[acme.rs](../crates/sbm/src/acme.rs)），`sbc-core` 与 `sbm` 目前仅各自在 crate 内复用 TLS 根证书缓存与单跳 I/O（根 `Cargo.toml` 已将 `h2` 限定在 `sbm`）。后续规划在满足 [workspace_policy.rs](../xtask/tests/workspace_policy.rs) 零 OpenSSL / 零 `aws-lc-rs` 护栏（纯 `rustls + ring + webpki-roots`）的前提下，将自研 HTTP 客户端替换为 `reqwest` 并评估用成熟纯 Rust ACME 库替代自研实现，大幅压缩传输层维护面。
- **`sbm` 共享运维层与交互式运维 TUI**：原型归档于 [tui-preview.md](tui-preview.md) 与 [operator.rs](../crates/sbm-ui/examples/tui-preview/operator.rs)。现有 CLI 已充分覆盖日常运维；待多节点与账户规模确实超出 CLI 舒适区时再评估重启（届时可直接复用 `v0.13.0` 共享 `sbm-ui`）。
- **macOS `.app` bundle、原生通知中心、轻量系统托盘与商业签名扩展**：在需要 macOS 原生桌面通知（`UNUserNotificationCenter`）、菜单栏/系统托盘或具备 Apple Developer ID / Notarization 与 Windows Authenticode 证书时再另立专题，并按需扩展 `windows-arm64` 原生构建。
- **客户端不可变对象安全 GC**：为 `store/<sha256>/sing-box` 与 `rules/<sha256>.srs` 设计不误删已提交状态、运行实例或 Linux TUN 特权快照引用对象的安全回收策略。
- **本机离线 GeoIP（MMDB）丰富、路径持久化与可选在线查询**：若后续高频排查来源 IP 归属地与 ASN，可在本机渲染层叠加纯 Rust `maxminddb`（保持 `unsafe_code = "deny"`、零外部请求），按需将 `OperatorConfig` 升级为原子读-改-写以持久化默认 `.mmdb` 路径。
