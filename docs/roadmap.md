# sing-box-manager 未来路线图

> 2026-12-30 · 基线 `v0.18.0`（已完成 24×7 Linux 工作站内置 `sbm quota timer` 无人值守自动同步与邮件失败告警：正交顶层 `notifications.email` 仅允许 SOPS 加密内联密码与强制 465/587 TLS、纯 Rust `lettre` SMTP 传输与 `sbm notify test`、`quota_sync.{interval,alerts}` 动态联动门户与 Edge `3 × interval` 新鲜度预算及 `_runtime-capabilities` 回滚门禁、顺序双锁确定性告警状态机与 `sbm quota sync --notify`、`sbm quota timer install|status|run|uninstall` 托管 `systemd --user` 单元与隔离 Age key/洁净环境预检、`sbm check`/`quota status`/`deploy` 本地诊断以及 Web 门户/`sbc` 温和同步延迟提示；更早基线含 `v0.17.0` 多节点共享用量/个人用量跨端展示、`v0.16.0` 多节点 KiwiVM 权威防爆保护闭环、`nodes.<id>` 下沉、`sbm.db` `v4→v5` 迁移、防 Edge 撤权复活门禁与 `sbm quota sync`、`v0.15.0` 订阅者 Web 门户 OKLCH 极简重构、`portal.contact` 与用量授权收敛、`v0.14.0` 手机版两层手动多节点切换、`v0.13.x` 纯 Unicode 与透明 ANSI 16 色语义、`nodes.<id>.note`、`sbc` 极简节点卡片与 `M` 键隐私遮罩、`v0.12.0` `sbm billing` 与 HTTP 收敛、`v0.11.x` 多节点无状态边缘、`v0.10.0` 共享流量保护与个人配额、`v0.9.0` 来源 IP/域名/实时连接与默认 `sing-box 1.14.10`、`v0.8.x` 桌面代理与 `ai-only` 路由）。本文是未来版本的统一规划文档，不是已发布功能清单。每个小版本只聚焦一个单一主题，按依赖顺序推进。

## 1. 版本总览与依赖顺序

| 优先级 | 版本      | 单一主题                                                                 | TL;DR                                                                                                                                                                                                                       | 排期依据                                                                                        |
| ------ | --------- | ------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| P0     | `v0.19.0` | `quota_timer` / `quota_alert` 减法重构与子进程封装收敛                   | 去除 `v0.18.0` 运维机本地模块中超出单管理员信任边界的过度防御与重复代码，拆分 [quota_timer/mod.rs](../crates/sbm/src/quota_timer/mod.rs) 并收敛带超时子进程封装，在不改变用户 CLI/YAML/systemd 契约的前提下大幅压减维护面。 | 趁 `v0.18.0` 刚落地立即偿还本轮膨胀债，实战落地 `≤ 500` 生产行/PR 护栏。                        |
| P1     | `v0.20.0` | `sbm` HTTP 客户端与 ACMEv2 纯 Rust 第三方库替换                          | 在严守纯 `rustls + ring + webpki-roots` 护栏下，用 `reqwest` 与 `instant-acme` 替换自研 [http_client.rs](../crates/sbm/src/http_client.rs) 与 [acme.rs](../crates/sbm/src/acme.rs)，消除 2,600+ 行自研传输与协议代码。      | 先在服务端/运维侧拿下最大减法收益，控制单版变更与回归半径。                                     |
| P2     | `v0.21.0` | `sbc-core` 传输层全栈纯 Rust 第三方库瘦身                                | 在严守 `rustls + ring` 且不引入 `core-foundation-sys` 的前提下，将 `sbc-core` 的门户传输、Clash REST/WebSocket 及诊断代理层迁至 `reqwest` 与纯 Rust WebSocket 库，移除手写 HTTP/1、RFC 6455 帧解析与 SHA-1。                | 紧接 `v0.20.0` 完成全仓传输栈收敛，让 `sbm` 与 `sbc` 同步进入最精简可靠的代码状态。             |
| P3     | `v0.22.0` | `crates/sbm` 巨型文件模块化拆分与工作站/服务端边界解耦                   | 按“公共领域 / 工作站运维 / VPS 服务端”拆解 `crates/sbm` 内 7 个巨型单文件，同时保持 VPS 单二进制名与历史 `dep-<seq>` 回滚 100% 零破坏，为后续独立 crate 拆分铺平跑道。                                                      | 先完成零破坏的代码分层，再在观测期后一次切换 `sbmd`，避免双名兼容壳与重复搬家。                 |
| P4     | `v0.23.0` | 轻量全端客户端版本与端型观测（`sbm clients`）                            | 管理员可通过 `sbm clients`（总览/`--all`/`<user>`）只读查看各账户近期 `sbc` 版本、内核版本、移动端客户端类型并关联门户近 7 天来源 IP/网段，零客户端持久化追踪种子、零 `sbm.db` 迁移、维持 `0.7.0` 下限。                    | 零依赖 Edge 采集，在完成全套内部重构后上线现网开启观测窗口，为 `v0.24.0` 硬切提供真实数据依据。 |
| P5     | `v0.24.0` | 基线重置维护窗口：`sbm`/`sbmd` 独立 Crate 拆分、强制升级与历史兼容大清仓 | 借唯一一次计划维护窗口完成 `sbm`（纯工作站 CLI）与 `sbmd`（VPS 受管服务端）独立 crate 切换、保留现网数据的原地全员凭据轮换、抬高 `minimum_sbc_version` 强制升级，并按清单清仓 `0.7.0–v0.16.x` 历史兼容层与旧迁移链。        | 将所有破坏性架构收口与兼容清仓集中在同一次维护窗口，新基线起恢复严格 `dep-<seq>` 回滚。         |
| P6     | `v0.25.0` | Edge 被动本地采集、按节点个人月配额与多节点 CLI / 用量观测               | 为边缘节点引入零跨 VPS 通信的被动本地流量采集与按节点独立个人月配额，并统一 `sbm` 多节点流量/实时连接查询、CLI 默认脱敏与显式 per-node `/usage` 和客户端多节点用量视图。                                                    | 在干净的 `sbm` / `sbmd` 模块化新基线上交付多节点计量与精细配额主线功能。                        |

## 2. 架构护栏与敏感资产分层

### 核心架构不变量

1. **`node_id` 是不可变机器身份，不是人类展示名**：`node_id` 参与协议凭据派生与历史代次校验，一旦建站保持不变；人类展示名、节点简介与代理域名通过 `nodes.<id>.name`、`nodes.<id>.note`、`nodes.<id>.host` 及独立的 `portal.host` 解耦。
2. **严守 Portal 单一权威 + 无状态可信机 SSH 编排 + 零跨 VPS 控制面**：门户 `sbm.db` 独占账户、凭据、策略意图与观测状态；当前边缘节点保持完全无状态数据面执行器，`v0.25.0` 仅扩展为纯被动本地 `telemetry.db`（只存 `account_id`、零 `sbm.db`、零本地决策循环、零跨 VPS SSH/HTTPS）。
3. **单写入路径**：每个节点的数据面配置只有一个受锁写入与应用路径，观测失败绝不隐式触发全网授权变更。
4. **历史恢复是产品契约**：常规版本中已部署远端 `runtime.yaml` 与历史 `dep-*` 代次的只读解析与回滚能力不得被新配置 Schema 破坏；数据库 schema 升级走显式 `sbm deploy --migrate`（自动 WAL 热备、明确单向维护边界）；`v0.24.0` 为显式规划的一次性基线重置窗口，重置后继续严守该契约。
5. **纯 Rust 单加密后端供应链护栏**：[workspace_policy.rs](../xtask/tests/workspace_policy.rs) 全工作区禁用 `openssl-sys`、`aws-lc-rs`、`aws-lc-sys`、`native-tls`、`security-framework-sys`（`sbc*` 同时禁用 `core-foundation-sys`），统一 `rustls + ring + webpki-roots`，保障 `cargo-zigbuild` 静态 `musl` 交叉编译与字节级可复现构建。

### 敏感配置与凭据分层边界

项目严格区分三类敏感资产，不再将含真实节点拓扑的 `inventory` 称为“零秘密”：

| 资产层级             | 特征                             | 典型字段                                                                                                                                                                                                                                  | 存储与权限                                                                                                                                                                                                                                                                                                                            | 变更方式                                                            |
| -------------------- | -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| 声明式敏感配置       | 人类编写、低频、需版本化         | 节点 IP/域名、展示名 `name`、节点说明 `note`、协议端口、节点准入策略 `access`、`portal.host`、`portal.https.email`、`portal.contact`、路由、`traffic_stats`、本地只读 `nodes.<id>.provider` 标识（如 `veid`）                             | 本地推荐 `inventory.sops.yaml`（SOPS + Age 加密）→ 门户 VPS `runtime.yaml`（`0640 root:sbm`，严格剥离 `ssh_target`、`provider` 与 `notifications`）；边缘 VPS 仅落盘白名单投影的隔离 `EdgeRuntimeConfig`                                                                                                                              | `sops` 编辑 + `sbm deploy <node>`（随 `dep-<seq>` 回滚）            |
| 服务端动态凭据与状态 | 机器生成、高熵、按写入职责分库   | 门户：`accounts`/`privileged`/`monthly_quota_bytes`/凭据/`node_secrets`/`node_quota_overrides`（`sbm.db`）、流量/域名/来源 IP/采集心跳/客户端观测（`telemetry.db`）；门户与边缘共用无秘密执行回执（`/var/lib/sbm-reconcile/status.json`） | 门户 `sbm.db`/`telemetry.db` 存 `/var/lib/sing-box-manager/`（`0600 sbm:sbm`），`serve` 常态只读 `sbm.db`、独占写 `telemetry.db`；边缘节点零 `sbm.db`/`telemetry.db`（`v0.25.0` 仅增本地只存 `account_id` 的 `telemetry.db`）；`/var/lib/sbm-reconcile/` 为 `0750 root:sbm`（`status.json` `0640 root:sbm`），root 独占写、`sbm` 只读 | 凭据经运维机 SSH CLI；遥测由门户 `serve` 聚合；执行回执由 root 写入 |
| 离线根信任与高危密钥 | 供应链根信任或云厂商控制面板高权 | Ed25519 manifest 签名种子、Age 解密私钥、云厂商面板 API Key（如 KiwiVM `api_key`）、工作站 SMTP 密码                                                                                                                                      | **永不上任何 VPS**；推荐由外部密码管理器经环境变量按需内存注入（`SBM_CLIENT_SIGNING_KEY` / `api_key_env`），或仅留本地 SOPS 加密/`0600` 离线存储                                                                                                                                                                                      | 离线管理（`sbm key init` / `sops` / 环境变量注入）                  |

展示与日志层遵守最小暴露：敏感字段用 `Secret<T>` 包装，不入日志与默认 JSON 导出；CLI 摘要与 TUI 隐私遮罩解耦“运行需要”与“屏幕展示”。

---

## 3. v0.19.0 · `quota_timer` / `quota_alert` 减法重构与子进程封装收敛（草案）

**TL;DR：** 在完全保持 `v0.18.0` 用户侧 CLI、YAML Schema 与已安装 `systemd --user` 单元契约不变的前提下，砍掉 `quota_timer` 与 `quota_alert` 中超出单管理员工作站信任边界的过度防御，拆分巨型单文件并合并重复的带超时子进程封装，经实机 UAT 复验后发布。

- **瘦身并拆分 [quota_timer/mod.rs](../crates/sbm/src/quota_timer/mod.rs)（目标生产代码从 ~2,465 行压缩至 ~1,100–1,300 行）**：
  - 按单一职责拆分为小型子模块（`units` 渲染与读写、`systemd` 状态查询、`ops` 生命周期编排），避免 3,500+ 行单文件与 300+ 行流程函数。
  - 按 [AGENTS.md](../AGENTS.md) 明确的单管理员工作站信任边界，移除假设“同 UID 本地恶意进程”的防御代码（如 `PATH` 同名遮蔽身份比对 `same_executable_identity` / `verify_unit_path_resolution`、过度复杂的权限保留回滚壳与冗余多行 `TimersCalendar` 解析），保留核心安全与运维不变量（SOPS-only、Age key `0600`、隔离环境、`SSH_AUTH_SOCK` 剥离 dry-run、Portal 鲜度预算对齐、拒绝静默覆盖非受管 unit、`Linger` 提醒）。
- **简化 [quota_alert.rs](../crates/sbm/src/quota_alert.rs)（目标生产代码从 ~824 行收敛至 ~500 行内）**：
  - 精简过重的并发水位编码与跨 inventory 乱序保护，保留核心清晰契约：顺序双锁、连续失败阈值、冷却期、恢复通知、原子 `0600` 状态落盘与允许列表脱敏。
- **收敛重复的带超时子进程封装**：
  - 合并 [quota_timer/mod.rs](../crates/sbm/src/quota_timer/mod.rs) 与 [ssh.rs](../crates/sbm/src/ssh.rs) 中重复实现的 bounded `Command` 超时、管道排空与进程清理逻辑为单一内部 helper。
- **小步 PR 与零回归验收**：
  - 严格按单 PR ≤ 500 生产代码行切分；与现有 [quota-sync-systemd.md](quota-sync-systemd.md) 及已安装 `sbm-quota-sync.{service,timer}` 保持 100% 兼容，发版前在运维工作站完整复跑 UAT。

---

## 4. v0.20.0 · `sbm` HTTP 客户端与 ACMEv2 纯 Rust 第三方库替换（草案）

**TL;DR：** 在零行为回归且严格守住 `rustls + ring + webpki-roots`（零 OpenSSL / 零 `aws-lc-rs`）护栏的前提下，用 `reqwest` 与 `instant-acme` 替换 `sbm` 中 2,600+ 行自研 HTTP/1 与 RFC 8555 ACMEv2 客户端代码，大幅压减服务端与发布链路的传输维护面。

- **用 `reqwest` 替换 [http_client.rs](../crates/sbm/src/http_client.rs)（1,639 行 → 薄策略封装）**：
  - 严格使用 `default-features = false` + `rustls` `ring` + `webpki-roots` + `stream` + `json`（不启用 `system-proxy` 等拉入 OS TLS/Framework 的特性），通过 `xtask/tests/workspace_policy.rs` 与 `pixi run check-cross-rust` 验证。
  - 完整保留既有安全与运行不变量：非回环拒绝明文 `http://`、`Authorization: Bearer` 严格白名单（仅 `api.github.com` / `github.com`）且跨重定向自动剥离、不向 `raw.githubusercontent.com` 泄露令牌、显式 `HTTPS_PROXY`/`ALL_PROXY` 与 `NO_PROXY`（回环永不走代理）、`max_redirects = 0`（KiwiVM）、仅对 `502..=504` 与瞬时传输错误做有界退避重试（绝不重试 `rustls::Error` 或 4xx/500）、错误消息 URL 脱敏以及 `O_NOFOLLOW` + `0600` 流式 SHA-256 落盘；保留 `collector.rs` 所需的最小 `ConnDriver` 辅助。
- **用 `instant-acme` 替换 [acme.rs](../crates/sbm/src/acme.rs)（981 行 → 薄适配层）**：
  - 选用 `instant-acme` 的 `ring` 后端（零 `aws-lc-rs` / 零 OpenSSL），移除手写 ES256 JWS 签名、JWK thumbprint、nonce 跟踪与订单状态轮询代码。
  - 保留全部既有行为：`ChallengeResponder` 双挑战接口（`TLS-ALPN-01` 优先，失败且 80 端口可用时自动以新订单回退 `HTTP-01`）、`ActiveChallengeGuard` RAII 清理、面向 Boulder 兼容的空 `DistinguishedName` ECDSA P-256 CSR、按目录 URL 隔离的 `0600` 原子持久化 `acme-account.json`（处理旧账户文件格式平滑迁移或自动重建）以及注入 `custom_ca_roots` 的离线模拟 CA 集成测试。

---

## 5. v0.21.0 · `sbc-core` 传输层全栈纯 Rust 第三方库瘦身（草案）

**TL;DR：** 将 `sbc-core` 的门户下载、Clash 本地控制与诊断探针统一迁往成熟纯 Rust 第三方库（`reqwest` 与纯 Rust WebSocket 库），消除客户端手写 HTTP/1、RFC 6455 WebSocket 帧解析、RFC 3174 SHA-1 与代理隧道代码，在可接受客户端体积小幅增长的前提下换取最精简可靠的客户端代码基。

- **严格守住客户端依赖护栏**：
  - `reqwest` 在 `sbc-core` 中必须关闭默认特性与 `system-proxy` / `macos-system-configuration`，严格守住 [workspace_policy.rs](../xtask/tests/workspace_policy.rs) 禁令（零 OpenSSL、零 `aws-lc-rs`、零 `native-tls`、零 `core-foundation-sys`、零 `security-framework-sys`），同时通过 Linux musl / macOS / Windows 跨平台 CI 实测。
- **精简 [portal/transport.rs](../crates/sbc-core/src/portal/transport.rs)**：
  - 以 `reqwest` 替换手工 `hyper` HTTP/1 建连与 Happy Eyeballs 竞速循环，保留零重定向、`If-None-Match` / `304`、不吃环境代理（`no_proxy`）、自定义 `RootCertStore`（含 `e2e-test-hooks` 动态 CA PEM 注入）、逐帧 `stall_timeout` 与字节进度事件以及严格的 `Failure::Transport` / `Failure::Rejected` 分类。
- **精简 [clash.rs](../crates/sbc-core/src/clash.rs)**：
  - 回环 REST 调用迁至 `reqwest`；`/connections` 与 `/logs` WebSocket 订阅替换为纯 Rust WebSocket 库（如 `tokio-tungstenite`，禁用 OS TLS），彻底删除手写 RFC 6455 帧解析与手写 `sha1_rfc3174`，保留 Bearer 鉴权与 4 MiB 帧上限。
- **精简 [diagnostic.rs](../crates/sbc-core/src/diagnostic.rs)**：
  - 尽量将出口 IP 探测、站点连通性与限额测速的 HTTP/本地代理隧道（`http_connect_tunnel`）迁至 `reqwest`（借助 `Proxy` 与 `use_preconfigured_tls` 禁用 TLS 会话复用、禁连接池、禁自动跟随 `3xx`），接受对 TTFB 计时口径做合理微调，仅在 `BeforeDial` TUN 保护钩子等无法绕开的底层边界保留最小 connector 代码。

---

## 6. v0.22.0 · `crates/sbm` 巨型文件模块化拆分与工作站/服务端边界解耦（草案）

**TL;DR：** 在完全不改变 VPS 二进制路径名、systemd 单元与历史 `dep-<seq>` 回滚契约的前提下，按“公共领域 / 工作站运维 / VPS 服务端”拆解 `crates/sbm` 内的 7 个巨型单文件，消除内部职责混杂并为 `v0.24.0` 的独立 `sbm` / `sbmd` crate 拆分铺平跑道。

- **聚焦 `sbm` 侧高内聚拆解（暂不动 `sbc` 侧大文件，控制单版战线）**：
  - [config.rs](../crates/sbm/src/config.rs)（4,139 行）→ 拆分为 `schema`、`sops`、校验与远端 `runtime.yaml` 投影子模块，将工作站专属字段加载与 VPS 运行时配置边界分离。
  - [collector.rs](../crates/sbm/src/collector.rs)（3,688 行）→ 拆分为 `live`、`tracker`、`grpc` 与 `writer`（同时方便 `v0.23.0` 接入 `WriterMailbox` 控制面缓冲）。
  - [store.rs](../crates/sbm/src/store.rs)（3,606 行）→ 拆分为 `schema`、`migrate`、`accounts`、`quota`、`backup`。
  - [telemetry.rs](../crates/sbm/src/telemetry.rs)（2,983 行）→ 拆分为 `files`、`ip`、`writer`、`queries`、`sources`。
  - [deploy.rs](../crates/sbm/src/deploy.rs)（2,584 行）与 [rollback.rs](../crates/sbm/src/rollback.rs)（1,645 行）→ 拆清发布校验、迁移、切换与兼容探针子模块，共享代次解析逻辑。
  - [server.rs](../crates/sbm/src/server.rs)（1,668 行）→ 拆分为 `pool`、`envelope`、`quota_view`、`routes`、`files`。
- **零破坏准备期与小步 PR**：
  - 不改 `/usr/local/bin/sbm` 部署名、不改发布物清单、不破坏任何历史 `dep-<seq>` 回滚；严格遵守单 PR ≤ 500 生产代码行（纯代码搬迁按子模块分批合入并保持全量测试绿灯）。

---

## 7. v0.23.0 · 轻量全端客户端版本与端型观测（草案）

**TL;DR：** 管理员可通过 `sbm clients`（总览 / `--all` / `<user>`）只读查看各账户近期 `sbc` 版本、内核版本与移动端客户端类型，并同步关联门户节点近 7 天来源 IP/网段；零客户端持久化追踪种子、零 `sbm.db` 迁移，维持 `DEFAULT_MINIMUM_SBC_VERSION = "0.7.0"` 零破坏上线，开启 `v0.24.0` 大清仓前的现网观测窗口。

### 架构边界

- **极简 `account_clients` 表、无追踪种子、零 `sbm.db` 迁移**：
  - 在 `telemetry.db` 以纯增式 DDL 自动创建 `account_clients (account_id, client_key)` 及 `(last_seen_at)` 索引（不触碰 `sbm.db` schema、不进 `deploy --migrate` 门禁、可随时无损回滚），不持久化控制面 `PeerIp`。
  - **零每机追踪种子**：无客户端新增磁盘文件、无配置字段、无卸载哨兵竞态；`sbc` 在已鉴权元数据白名单请求（`/sub/{token}`、`?format=sbc`、`/usage`、`/files/manifest.json`）发送无追踪性的 `User-Agent: sbc/<build_version> (<platform>)` 与 `X-SBC-Core-Version`（`.sig` 与制品/规则下载一律无头）。
  - 采集入口严格收口在门户路由返回成功（`200`/`304`）且为 `Method::GET` 的已鉴权元数据路由，非阻塞写入 `WriterMailbox` 有界控制面缓冲并由单一 `TelemetryWriter` 60s 刷盘（独立于 `traffic_stats.enabled` 与 `--no-collector`）；统一 UTC RFC3339 时间戳与 30 天滑窗分批清理。
  - 严格锚定 UA 分类器：`sbc/<ver> (<platform>)` 按 `sbc:<platform>` 聚合记录最新 `sbc` 版本、`sing-box` 内核版本与 `last_subscription_at`；无 `sbc/` UA 的 `sbc` 端点请求归 `sbc-legacy`；移动端默认 `/sub/{token}` 官方 UA 识别 `SFA`/Android、`SFI`/iOS、`SFM`/macOS、`SFT`/tvOS 与内核版本，其他未知归 `mobile-unknown`。
- **诚实双口径只读视图 `sbm clients`**：
  - 统一走 `forward_over_ssh`、版本化 `--json`（`schema_version: 1`）与 `--redact`（与 `traffic sources`/`live` 同口径脱敏 7 天来源 IP 与网段）：
    - `sbm clients`（总览）：顶部呈现活跃账户版本分布（`sbc` 版本、内核版本、移动端类型），每账户行展示 30 天内观测到的客户端端型/版本并融合门户近 7 天来源 IP/网段数（显式标注双口径：`Clients: portal-wide 30d` vs `Sources: <scope_node> 7d dataplane`）。
    - `sbm clients --all`（与 `<user>` 互斥）：平铺全部活跃账户的客户端版本明细。
    - `sbm clients <user>`：单账户客户端版本明细 + 复用 `build_sources_report` 的近 7 天来源 IP 与 `/24`·`/48` 网段明细。
  - 维持代码默认 `DEFAULT_MINIMUM_SBC_VERSION = "0.7.0"`，待现网运行一个观测周期、看清旧端分布后再择机启动 `v0.24.0` 维护窗口。

---

## 8. v0.24.0 · 基线重置维护窗口：`sbm` / `sbmd` 独立 Crate 拆分、强制升级与历史兼容大清仓（草案）

**TL;DR：** 待 `v0.23.0`（`sbm clients`）摸清全端版本分布后，通过**唯一一次有计划的基线重置维护窗口**，同步完成 `sbm`（工作站 CLI）与 `sbmd`（VPS 受管服务端）独立 crate 切换、保留现网数据的原地全员凭据轮换、抬高 `minimum_sbc_version` 强制升级，并系统性清仓早期版本的历史兼容架构与冗余代码路径。

- **`sbm` / `sbmd` 独立工作区 Crate 拆分与编译期硬隔离**：
  - **`sbm`（纯工作站运维 CLI）**：承载 `config`、`key`、`version`、`check`、`billing`、`notify`、`release`、`deploy`、`rollback`、`gc`、`provision`、`quota sync|timer|status` 及经 SSH 转发至 VPS `sbmd` 的远程命令；移除工作站 `--local` 服务端模式，暂不纳入工作站原位自升级（继续 `sbm version --check` + SHA256SUMS 安装）。
  - **`sbmd`（VPS 受管服务端与本机排障二进制）**：承载 `serve`、`reconcile`、内部 `_*` RPC，并**保留 `account` / `secret` / `db` / `traffic` / `live` / `quota` / `tls` / `gc` / `check` 本机运维命令**，既承接工作站 SSH 转发，也方便应急直连 VPS 排障。
  - **编译期依赖硬隔离**：共享领域库（`sbm-model`、`sbm-crypto`、`sbm-config`、`sbm-ui` 及必要的精简公共协议/配置库），由 [workspace_policy.rs](../xtask/tests/workspace_policy.rs) 强制校验——`sbmd` 严禁依赖 SMTP（`lettre`）、云厂商 `provider`、`quota_timer`、`quota_alert`；`sbm` 严禁依赖 `axum`、`rusqlite`、`sbm-web`、`instant-acme`、`prost`。
  - **一次性 VPS 切换**：借本轮基线重置窗口同步更新发布资产（`sbm` + `sbmd`）、systemd 单元、部署路径（`/usr/local/bin/sbmd`）与 SSH 转发目标，不长期背负双二进制名兼容壳；完成硬切后从 `v0.24.0` 新基线起恢复严格 `dep-<seq>` 回滚契约。
- **保留现网数据的全员凭据轮换与强制客户端升级**：
  - 维护窗口前强制执行 `sbm.db` WAL 热备；**完整保留现网 `sbm.db` 账户记录与 `telemetry.db` 历史数据**，提供自动化原地全员协议凭据与订阅令牌轮换流程。
  - 将代码默认 `DEFAULT_MINIMUM_SBC_VERSION` 从 `0.7.0` 抬升至现代基线（如 `v0.23.0+`），确保所有旧端在刷新或重导入时明确触发升级。
- **系统性历史兼容债务清理（开工前先列清 Clean-Slate Cut List 并逐项确认）**：
  - **数据库与迁移层**：固化现代 `sbm.db` 基线 Schema，移除历史 `v1→v4` 串联迁移代码（含 `SCHEMA_V2_SQL`、v2→v3 拆库校验与 `sbm-v1.sql`/`sbm-v2.sql` 历史夹具），同时保留 `Store::migrate_file` 与 `deploy --migrate` 引擎以承接 `v0.25.0` 等未来显式迁移；清理早期 `telemetry.db` 缺表探测兜底。
  - **服务端与部署兼容层**：移除 `InventorySource::RemoteRuntime` 对旧顶层 `traffic_stats.{billing_day, plan_total, plan_total_bytes, privileged_reserve}` 的只读映射及 pre-`0.8.0` 校验豁免；移除 `rollback` / `provision` 中的 `--help` 文本探测壳、`LEGACY_PORTAL` 兜底、Edge pre-fence 兼容分支（`edge-fence.json` 拆分与 `authorization_generation` 剥离）及 `PortalInfo.freshness_secs` 默认回退。
  - **客户端与线协议层**：移除 `0.7.0–v0.16.x` 的历史缓存自动迁移（`ENVELOPE_CACHE_REVISION` 绕过 ETag）、单节点空 `NodeSpec.id` 特判、旧 `/usage` 降级兼容壳与 Windows pre-`v0.8` 计划任务 XML 清理等历史负担。

---

## 9. v0.25.0 · Edge 被动本地采集、按节点个人月配额与多节点 CLI / 用量观测（草案）

**TL;DR：** 在 `v0.24.0` 干净的 `sbm` / `sbmd` 新基线上，为边缘节点引入零跨 VPS 通信的被动本地流量采集与按节点独立个人月配额，并统一 `sbm` 多节点流量/实时连接查询、CLI 默认脱敏与显式 per-node `/usage` 和客户端多节点用量视图。

- **Edge 被动本地采集（零 `sbm.db`、零跨 VPS 通信、保持 `WireNodeRoster` v1 不变）**：
  - 边缘启用回环 `sing-box` gRPC API（沿用既有 `u.<account_id>` principal）与轻量 `sbm-collect.service`（由 `sbmd` 复用 `run_telemetry_service`，禁用统计时保留 TTL 清理以防 7 天来源 IP / 90 天域名滞留），写入本机 `/var/lib/sing-box-manager/telemetry.db`（只存 `account_id`，绝不落盘用户名）。
  - Edge 本地生成并维护 `0640 root:sbm` 的 `/var/lib/sbm-reconcile/connection-api.secret`，避免扩展订阅名单线协议；`telemetry.db` 绑定 `EdgeStatus.database_identity`（门户重初始化时自动挪开旧库防止 `account_id` 串号）；`EdgeCutover` 备份/恢复与回滚旧代次时安全停用/移除 `sbm-collect.service` 并保持 `node_spec_digest` 兼容。
- **按节点独立个人月配额与可信机汇总**：
  - 门户 `sbm.db` 显式迁移新增 `account_node_quotas(account_id, node_id, monthly_quota_bytes)`（`sbmd db migrate` 显式传入 `--portal-node` 将历史 `accounts.monthly_quota_bytes` 迁入门户节点，不跨节点求和），新增 `sbm account quota <user> --node <id> <size|none>`。
  - `sbm quota sync` 经 `sudo -n -u sbm` 只读拉取 Edge 当期按账户原始字节（raw bytes），在门户统一应用 `billing_multiplier` 并由同一准入引擎评估 Edge 个人配额封停与名单推送。
- **多节点运维 CLI 正交化与客户端 per-node 用量视图**：
  - 补齐 `sbm traffic summary|user|domains|sources --node <id|all>`、`sbm live --node <id>`（运维机侧从门户拉取最小 `account_id → username` 映射并与 Edge 只读遥测关联）与 `sbm gc --node`；统一配置命令默认脱敏/`--reveal`、观测命令 `--redact` 及 [README.md](../README.md) SOPS 优先指引。
  - 升级 `/usage` 及 Web 门户 / `sbc` TUI，按节点展示独立周期个人用量、个人配额进度条与重置日。

---

## 10. 延后与后续议题

- **工作站 `sbm` CLI 原位自升级（`sbm upgrade`）**：`v0.24.0` 拆分 `sbm` 与 `sbmd` 后，工作站 CLI 生命周期已与 VPS `dep-<seq>` 解耦；待拆分稳态运行后，可按需单独立项支持经 GitHub Release + `SHA256SUMS` 校验的原位更新。
- **`sbm` 共享运维层与交互式运维 TUI**：原型归档于 [tui-preview.md](tui-preview.md) 与 [operator.rs](../crates/sbm-ui/examples/tui-preview/operator.rs)。现有 CLI 已充分覆盖日常运维；待多节点与账户规模确实超出 CLI 舒适区时再评估重启（届时可直接复用 `sbm-ui`）。
- **macOS `.app` bundle、原生通知中心、轻量系统托盘与商业签名扩展**：在需要 macOS 原生桌面通知（`UNUserNotificationCenter`）、菜单栏/系统托盘或具备 Apple Developer ID / Notarization 与 Windows Authenticode 证书时再另立专题，并按需扩展 `windows-arm64` 原生构建。
- **客户端不可变对象安全 GC**：为 `store/<sha256>/sing-box` 与 `rules/<sha256>.srs` 设计不误删已提交状态、运行实例或 Linux TUN 特权快照引用对象的安全回收策略。
- **本机离线 GeoIP（MMDB）丰富、路径持久化与可选在线查询**：若后续高频排查来源 IP 归属地与 ASN，可在本机渲染层叠加纯 Rust `maxminddb`（保持 `unsafe_code = "deny"`、零外部请求），按需将 `OperatorConfig` 升级为原子读-改-写以持久化默认 `.mmdb` 路径。
