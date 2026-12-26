# sing-box-manager 未来路线图

> 2026-12-26 · 基线 `v0.12.0`（已落地统一 `ReleaseHttpClient` 重试/默认查询串脱敏/总 deadline、全链路 `GITHUB_TOKEN`/`GH_TOKEN` 与 `403`/`401` 鉴权提示、只读 `sbm version --check`，以及本地运维端只读多节点厂商账单 `sbm billing` 首版 BandwagonHost KiwiVM；其后已在 `main` 完成 `sbm` 发布模块拆分与两端 HTTP 传输层收敛、将 `h2` 移出 `sbc`/`sbc-core`；更早基线含 `v0.11.x` 多节点无状态边缘、`nodes.<id>.access: explicit`、`nodes.<id>.name` 展示名、`sbm check` 默认脱敏、`sbm-tls` 自愈与 HTTP CONNECT 代理构建、`v0.10.0` 共享流量保护与个人配额、`v0.9.0` 来源 IP/域名/实时连接与默认 `sing-box 1.14.10`、`v0.8.x` 桌面代理与 `ai-only` 路由）。本文是未来版本的统一规划文档，不是已发布功能清单。每个小版本只聚焦一个用户可见主题，按顺序推进。

## 1. 版本总览与依赖顺序

| 优先级 | 版本      | 单一主题                                                              | TL;DR                                                                                                                                                                                                    | 排期依据                                                                                                    |
| ------ | --------- | --------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| P0     | `v0.13.0` | 终端原生 `sbm-ui`、`sbc` 现代 TUI（节点卡片 / 诊断仪表盘 / 隐私遮罩） | 彻底移除内建配色主题，改用尊重用户终端配色的标准 ANSI 语义视觉系统，升级 `sbc` 节点介绍卡片（支持可选 `nodes.<id>.note` 与诚实用量）、`ipcheck.ing` 风格当前路径诊断仪表盘及 `M` 键白名单式隐私遮罩。    | 每日高频打开的客户端核心体验；先做主题减法与终端原生视觉统一，提升节点与诊断信息密度。                      |
| P1     | `v0.14.0` | Web 门户全面体验升级与可选管理员联系方式                              | 重构订阅者 Web 门户（[sbm-web](../crates/sbm-web/src/lib.rs)）的节点介绍卡片、信息密度与视觉交互，并新增可选纯文本 `portal.contact` 管理员联系方式（默认折叠、仅对已鉴权订阅者可见）。                   | 复用 `v0.13.0` 落地的 `nodes.<id>.note`，将面向订阅者的 Web 视觉体验与联系方式收口到单一门户主题版本。      |
| P2     | `v0.15.0` | 轻量全端客户端版本与端型观测                                          | 管理员可通过 `sbm clients`（总览/`--all`/`<user>`）只读查看各账户近期 `sbc` 版本、内核版本、移动端客户端类型并关联门户近 7 天来源 IP/网段，零客户端持久化追踪种子、零 `sbm.db` 迁移、维持 `0.7.0` 下限。 | 复用 `telemetry.db` 单一 `TelemetryWriter`，砍掉每机种子与 LRU 复杂度，以极小维护面提供客户端版本收敛观测。 |

## 2. 架构护栏与敏感资产分层

### 核心架构不变量

1. **`node_id` 是不可变机器身份，不是人类展示名**：`node_id` 参与协议凭据派生与历史代次校验，一旦建站保持不变；人类展示名、节点简介与代理域名通过 `nodes.<id>.name`、`nodes.<id>.note`、`nodes.<id>.host` 及独立的 `portal.host` 解耦。
2. **严守 Portal 单一权威 + 运维机 SSH 编排 + Stateless Edge**：门户独占账户、凭据与基础授权；边缘节点仅作无状态数据面执行器（零跨 VPS SSH、零边缘常驻业务库、零跨机 HTTPS 反向控制面）。
3. **单写入路径**：每个节点的数据面配置只有一个受锁写入与应用路径，观测失败绝不隐式触发全网授权变更。
4. **历史恢复是产品契约**：已部署远端 `runtime.yaml` 与历史 `dep-*` 代次的只读解析与回滚能力不得被新配置 Schema 破坏。

### 敏感配置与凭据分层边界

项目严格区分三类敏感资产，不再将含真实节点拓扑的 `inventory` 称为“零秘密”：

| 资产层级             | 特征                             | 典型字段                                                                                                                                                                                                                                  | 存储与权限                                                                                                                                                                                                                                                                       | 变更方式                                                                |
| -------------------- | -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| 声明式敏感配置       | 人类编写、低频、需版本化         | 节点 IP/域名、展示名 `name`、节点说明 `note`、协议端口、节点准入策略 `access`、`portal.host`、`portal.https.email`、`portal.contact`、路由、`traffic_stats`、本地只读 `nodes.<id>.provider` 标识（如 `veid`）                             | 本地推荐 `inventory.sops.yaml`（SOPS + Age 加密）→ 门户 VPS `runtime.yaml`（`0640 root:sbm`，严格剥离 `ssh_target` 与 `provider`）；边缘 VPS 仅落盘白名单投影的隔离 `EdgeRuntimeConfig`                                                                                          | `sops` 编辑 + `sbm deploy <node>`（随 `dep-<seq>` 回滚）                |
| 服务端动态凭据与状态 | 机器生成、高熵、按写入职责分库   | 门户：`accounts`/`privileged`/`monthly_quota_bytes`/凭据/`node_secrets`/`node_quota_overrides`（`sbm.db`）、流量/域名/来源 IP/采集心跳/客户端观测（`telemetry.db`）；门户与边缘共用无秘密执行回执（`/var/lib/sbm-reconcile/status.json`） | 门户 `sbm.db`/`telemetry.db` 存 `/var/lib/sing-box-manager/`（`0600 sbm:sbm`），`sbm serve` 常态只读 `sbm.db`、独占写 `telemetry.db`；边缘节点零 `sbm.db`/`telemetry.db`；`/var/lib/sbm-reconcile/` 为 `0750 root:sbm`（`status.json` `0640 root:sbm`），root 独占写、`sbm` 只读 | 凭据经运维机 SSH CLI；遥测由门户 `sbm serve` 聚合；执行回执由 root 写入 |
| 离线根信任与高危密钥 | 供应链根信任或云厂商控制面板高权 | Ed25519 manifest 签名种子、Age 解密私钥、云厂商面板 API Key（如 KiwiVM `api_key`）                                                                                                                                                        | **永不上任何 VPS**；推荐由外部密码管理器经环境变量按需内存注入（`SBM_CLIENT_SIGNING_KEY` / `api_key_env`），或仅留本地 `0600` 离线存储                                                                                                                                           | 离线管理（`sbm key init` / 环境变量注入）                               |

展示与日志层遵守最小暴露：敏感字段用 `Secret<T>` 包装，不入日志与默认 JSON 导出；CLI 摘要与 TUI 隐私遮罩解耦“运行需要”与“屏幕展示”。

---

## 3. v0.13.0 · 终端原生 `sbm-ui`、`sbc` 现代 TUI（节点卡片 / 诊断仪表盘 / 隐私遮罩）

**TL;DR：** 彻底移除内建配色主题，改用尊重用户终端配色的标准 ANSI 语义视觉系统，升级 `sbc` 节点介绍卡片（支持可选 `nodes.<id>.note` 与诚实用量）、`ipcheck.ing` 风格当前路径诊断仪表盘及 `M` 键白名单式隐私遮罩。

- **PR 1 · 彻底移除内建主题与终端原生 `sbm-ui` 视觉系统**：
  - **主题减法**：删除 [sbm-ui/src/lib.rs](../crates/sbm-ui/src/lib.rs) 的 `RgbColor`、`ThemeChoice`、`TuiTheme`（含 Rosé Pine 硬编码 24-bit RGB）以及 [sbc](../crates/sbc/src/cli.rs) 的 `sbc config theme` 子命令与 4 套 shell 补全（注明 `sbc config theme` 移除为有意 CLI 破坏变更，不改动其余 JSON schema）；[storage.rs](../crates/sbc-core/src/storage.rs) 的 `ClientConfig` 移除 `theme` 字段并静默忽略旧 `config.toml` 中遗留的 `theme` 键，删除 `ui_for(storage)` 对磁盘的无效读取。
  - **终端原生 ANSI 16 色语义**：统一 CLI（[sbm-ui/src/lib.rs](../crates/sbm-ui/src/lib.rs)）与 TUI（[sbm-ui/src/tui.rs](../crates/sbm-ui/src/tui.rs)）为纯标准 ANSI 16 色语义（`bold` / `dim` / `green` / `yellow` / `red` / `cyan` / `blue` / `magenta` + 终端透明默认画布），完全尊重用户终端配色、`NO_COLOR`、`TERM=dumb` 与既有 `HERDR_ENV=1`/Nerd Font 自动探测；共享 `ColorPolicy` 与 `Glyphs`、统一 1 格状态符号（`✓`/`▲`/`✗`/`●`/`○`/`·`）与电源图标、补齐版本差异语义着色（共同前缀 dim、变动尾部按语义着色），保持 `32×10` 窄屏降级与 `ListArea` 鼠标点击契约并同步更新 `tui-preview` 示例与测试。
- **PR 2 · 纯展示态 `nodes.<id>.note` 与全链路兼容性**：
  - **声明式 Schema 与脱敏**：在 [config.rs](../crates/sbm/src/config.rs) 的 `nodes.<id>` 新增 1 个可选单行纯文本字段 `note`（`Option<String>`，trim 后空串归 `None`、上限 120 Unicode 字符与有界 UTF-8 字节，拒绝多行、控制符、ANSI/OSC、BiDi 与含订阅链接/token 的内容，结构体 `Debug` 不泄明文，`skip_serializing_if = "Option::is_none"`）；在 `sbm check` 人类与 `--json` 输出中默认完整脱敏，`--reveal` 时显示。
  - **零数据面污染与降级护栏**：随门户 `runtime.yaml` 透传至 [sbm-model](../crates/sbm-model/src/lib.rs) 的 `Envelope.nodes`（不进 `EdgeRuntimeConfig`、不进 `node_spec_digest`、不影响 `sing-box` 合成，Edge 节点零部署）；部署与回滚护栏禁止将含 `note` 的 `runtime.yaml` 配给不支持该字段的旧版 `sbm` 二进制。
  - **运行时指纹剥离与老缓存 `304` 迁移**：在 `SubscriptionSnapshot::from_envelope` 生成 `runtime_fingerprint_fields` 时剥离 `note`（无 `note` 时指纹与现有安装字节级一致），确保改 `note` 绝不触发客户端重载或 TUN 重装；所有历史 `sbc`（`0.7.0–0.12.0`）均安全忽略未知字段无需抬高最低版本，本地信封缓存增加轻量格式版本号，升级 `v0.13.0` 读到旧缓存时自动执行一次无条件拉取以破除旧 `ETag/304`，随后恢复正常 `304`。
- **PR 3 · `sbc` 现代 TUI（节点卡片 / 当前路径诊断仪表盘 / 白名单隐私遮罩）**：
  - **极简节点卡片与诚实用量**：重构 [sbc/src/tui/render.rs](../crates/sbc/src/tui/render.rs) 右侧预览区，选中节点时展示名称、`note`、最佳实测延迟、支持协议与 TLS 一览，以及按 `node_id` 精确匹配的诚实用量（**不展示倍率**；无遥测记录的边缘节点诚实标为“未采集用量”，并将现有“全节点参考 / All nodes”文案修正为“已记录用量 / Recorded usage”）；重复的协议百科仅在选中具体协议行时展示；单节点订阅在协议根视图顶部同样展示精简节点摘要；纯 `note` 刷新不清空当前探测与诊断状态。
  - **`ipcheck.ing` 风格当前路径诊断仪表盘**：零新增外部 API，完全基于 [diagnostic.rs](../crates/sbc-core/src/diagnostic.rs) 已有探测数据重构，明确标注为 **“当前路径出口（Observed exit · 当前路由）”**，绝不冒充节点固有属性（防止 `ai-only`/`gfw-proxy`/`direct` 下把本机出口误标为远端节点）；展示 IPv4/IPv6、IPv4 归属国家/城市与网络/ASN（不虚标 IPv6 地理位置）、多站点延迟色阶矩阵（清晰区分未测/不可用/失败与 TTFB）、测速中展示 spinner 完成后以数值 Mbps 为主（不伪造流式百分比进度条），并统一首页更新提示条与版本差异展示。
  - **正向白名单 Fail-Closed 全局隐私遮罩（`M` 键）**：除连接页 `/` 筛选输入模式（输入字面量 `M`）外全局生效（含弹窗与繁忙态，且 `32×10` 弹窗不得遮挡顶栏隐私徽标）；开启后节点展示名统一替换为稳定会话占位符 `Node 1`/`Node 2`、遮罩 `note`、全部出口 IP/位置/网络/ASN/URL/错误文本、连接页筛选词与远端地址/端口/链路/规则载荷、订阅弹窗账号/用量/配额/时间戳、升级进度原始资源/重试文本与任意 `Feedback::Text`；**日志页整页替换为隐私占位提示**（并明确声明外部 TUN/sudo 切屏不受 TUI 遮罩覆盖）。

---

## 4. v0.14.0 · Web 门户全面体验升级与可选管理员联系方式（草案）

**TL;DR：** 重构订阅者 Web 门户的节点介绍卡片、信息密度与视觉交互，并新增可选纯文本 `portal.contact` 管理员联系方式（默认折叠、仅对已鉴权订阅者可见）。

- **Web 门户体验重构**：在 [sbm-web](../crates/sbm-web/src/lib.rs) 中全面升级订阅者门户的视觉层次、移动端/桌面端导入引导、用量与配额状态呈现，并直接复用 `v0.13.0` 落地的 `nodes.<id>.note` 渲染各节点介绍卡片（具体页面方案在 `v0.13.0` 发版后通过 `/grill-me` 细化）。
- **可选管理员联系方式 `portal.contact`**：在 [config.rs](../crates/sbm/src/config.rs) 的 `portal.contact` 新增可选极简纯文本字段（1–2 行，配合 `Option` + `skip_serializing_if` 保历史兼容），走声明式配置边界（`inventory.sops.yaml` → `runtime.yaml` → `Envelope` 可选字段，不进 `sbm.db`）；Rust 层以 `Secret<String>` 脱敏，不影响 `sing-box` 合成配置与客户端指纹。仅向已鉴权订阅者展示（Web 门户默认折叠/点开查看，按需同步在 `sbc` TUI 帮助与异常区展示）。

---

## 5. v0.15.0 · 轻量全端客户端版本与端型观测（草案）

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

- **`sbm` CLI API 正交解耦与统一脱敏**：统筹梳理 `sbm` 各子命令的参数正交性（例如配置类命令 `tls status`/`config show`/`check` 的默认脱敏与 `--reveal`、账户类命令的 `--show-link` 与 `account link` 职责边界、观测类命令 `--redact`、JSON schema 版本化与 [README.md](../README.md) SOPS 优先引导），避免零散修补导致命令面割裂。
- **`sbm` 运维端与 `sbmd` 受管服务端双入口拆分（独立架构专题）**：当前 `sbm` 单一制品同时承载工作站运维 CLI（`config`/`key`/`release`/`deploy`/`rollback`）与 VPS 受管运行时（`serve`/`reconcile`/`_apply-*`），导致安装生命周期与部署代次生命周期耦合（也是 `v0.12.0` 主动放弃二进制原位自替换的根因）。后续如确需原位自升级或更彻底的职责隔离，优先按同 crate 双 `[[bin]]` 入口共享领域库的方向单独立项，并一并设计旧版 VPS、SSH 转发、systemd 单元与历史 `dep-*` 回滚的平滑迁移方案。
- **HTTP 传输层收敛（已完成 B2：两端各自在 crate 内复用）**：`sbm` 的发布下载与 ACME 只共享单跳 HTTP/1 I/O，代理、重定向、鉴权与重试策略各自维护；`sbc-core` 的门户与诊断共享 TLS 根证书缓存，诊断 CONNECT 与 Clash WebSocket 共享有界响应头读取（Clash 仅使用明文回环连接，不走 TLS）；根 `Cargo.toml` 将 `hyper` 服务端与 HTTP/2 功能限定在 `sbm`，`sbc` 与 `sbc-core` 已不含 `h2`。仅当跨 crate 重复实现继续增长时再考虑独立的 `sbm-http`。
- **`sbm` 共享运维层与交互式运维 TUI**：原型归档于 [tui-preview.md](tui-preview.md) 与 [operator.rs](../crates/sbm-ui/examples/tui-preview/operator.rs)。现有 CLI 已充分覆盖日常运维；待多节点与账户规模确实超出 CLI 舒适区时再评估重启（届时可直接复用 `v0.13.0` 共享 `sbm-ui`）。
- **`nodes.<id>.plan` Schema 收口与单机边缘自治保护**：在通过 `v0.12.0` 厂商权威账单跑满完整账期并证实存在“单台 Edge 必须对全员开放且人工介入来不及”的真实需求之前，不给边缘增加常驻计量数据库或自治保护状态机；明确**不做跨机 HTTPS 反向控制面与全网 60s 个人配额自动停权**，未来若将 `billing_day`/`plan_total`/`privileged_reserve` 迁入 `nodes.<id>.plan` 时必须保留历史 `runtime.yaml` 只读解析兼容。
- **macOS `.app` bundle、原生通知中心、轻量系统托盘与商业签名扩展**：在需要 macOS 原生桌面通知（`UNUserNotificationCenter`）、菜单栏/系统托盘或具备 Apple Developer ID / Notarization 与 Windows Authenticode 证书时再另立专题，并按需扩展 `windows-arm64` 原生构建。
- **客户端不可变对象安全 GC**：为 `store/<sha256>/sing-box` 与 `rules/<sha256>.srs` 设计不误删已提交状态、运行实例或 Linux TUN 特权快照引用对象的安全回收策略。
- **本机离线 GeoIP（MMDB）丰富、路径持久化与可选在线查询**：若后续高频排查来源 IP 归属地与 ASN，可在本机渲染层叠加纯 Rust `maxminddb`（保持 `unsafe_code = "deny"`、零外部请求），按需将 `OperatorConfig` 升级为原子读-改-写以持久化默认 `.mmdb` 路径。
