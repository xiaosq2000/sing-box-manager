# sing-box-manager 未来路线图

> 2026-12-26 · 基线 `v0.13.1`（已移除内建 RGB 配色主题、`sbc config theme` 与 Nerd Font 依赖，统一 `sbm-ui` CLI/TUI 为纯 Unicode 与透明终端原生 ANSI 16 色层次，落地纯展示态 `nodes.<id>.note` 与全链路兼容/降级护栏，并升级 `sbc` 极简节点卡片、自然语言用量/重置日与跨太平洋延迟着色、`ipcheck.ing` 风格当前路径诊断仪表盘、旧缓存首次启动自动静默刷新及 `M` 键白名单式隐私遮罩；更早基线含 `v0.12.0` 统一 HTTP 重试/鉴权提示、`sbm version --check`、本地只读多节点账单 `sbm billing`、发布模块拆分与 HTTP 传输收敛、`v0.11.x` 多节点无状态边缘、`nodes.<id>.access: explicit`、`nodes.<id>.name`、`sbm check` 默认脱敏、`v0.10.0` 共享流量保护与个人配额、`v0.9.0` 来源 IP/域名/实时连接与默认 `sing-box 1.14.10`、`v0.8.x` 桌面代理与 `ai-only` 路由）。本文是未来版本的统一规划文档，不是已发布功能清单。每个小版本只聚焦一个用户可见主题，按顺序推进。

## 1. 版本总览与依赖顺序

| 优先级 | 版本      | 单一主题                                         | TL;DR                                                                                                                                                                                                    | 排期依据                                                                                            |
| ------ | --------- | ------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| P0     | `v0.14.0` | 手机版 `sing-box` 两层多节点切换                 | 多节点授权用户在手机版官方 `sing-box`（iOS/Android）中可通过两层分组（`proxy` 选节点展示名 → 节点组选协议）手动切换节点，单节点账户保持单层零退化。                                                      | 解除 `MobileTun` 单节点硬编码，零 DB 迁移、零 Edge 变更，最快让手机端用上多节点。                   |
| P1     | `v0.15.0` | Web 门户极简排版重构与可选管理员联系方式         | 将订阅者 Web 门户（[sbm-web](../crates/sbm-web/src/lib.rs)）重构为纯中性现代极简排版（含多节点卡片、两步极简导入、默认折叠参考区、轻巧图标主题切换与清冷晓畅中文文案），并新增 `portal.contact`。        | 复用 `v0.13.x` 的 `nodes.<id>.note` 并承接 `v0.14.0` 手机两层切换引导，与极简 TUI 气质统一。        |
| P2     | `v0.16.0` | 多节点流量统计、KiwiVM 权威保护与 Quota 架构重构 | 将“节点套餐防爆（特权保留）”与“用户级归因/个人配额”解耦，引入云厂商权威账单（KiwiVM）驱动节点保护，并明确边缘节点流量观测与限额边界。                                                                    | 解决多节点统计与配额单节点化历史债；开工前经 `/grill-me` 敲定零密钥校准/可信机轮询与 Edge 边界。    |
| P3     | `v0.17.0` | 多节点配置模型下沉与 `sbm` CLI / API 正交重整    | 将节点级套餐/保护配置下沉至 `nodes.<id>`（保历史只读兼容），统一 `sbm` 运维命令的目标节点语义、默认脱敏与显式 per-node `/usage` 和 `--json` 契约。                                                       | 与 `v0.16.0` 模型对齐，消除多节点运维命令割裂与单节点假设残留。                                     |
| P4     | `v0.18.0` | 轻量全端客户端版本与端型观测                     | 管理员可通过 `sbm clients`（总览/`--all`/`<user>`）只读查看各账户近期 `sbc` 版本、内核版本、移动端客户端类型并关联门户近 7 天来源 IP/网段，零客户端持久化追踪种子、零 `sbm.db` 迁移、维持 `0.7.0` 下限。 | 复用 `telemetry.db` 单一 `TelemetryWriter`，砍掉每机种子与 LRU 复杂度，以极小维护面观测客户端版本。 |

## 2. 架构护栏与敏感资产分层

### 核心架构不变量

1. **`node_id` 是不可变机器身份，不是人类展示名**：`node_id` 参与协议凭据派生与历史代次校验，一旦建站保持不变；人类展示名、节点简介与代理域名通过 `nodes.<id>.name`、`nodes.<id>.note`、`nodes.<id>.host` 及独立的 `portal.host` 解耦。
2. **严守 Portal 单一权威 + 运维机 SSH 编排 + Stateless Edge**：门户独占账户、凭据与基础授权；边缘节点默认作无状态数据面执行器（零跨 VPS SSH、零边缘常驻业务库、零跨机 HTTPS 反向控制面；若 `v0.16.0` 评估扩展边缘观测，须显式论证并经单独决策确认）。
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

## 3. v0.14.0 · 手机版 `sing-box` 两层多节点切换

**TL;DR：** 多节点授权用户在手机版官方 `sing-box`（iOS / Android）中可直接通过两层分组（`proxy` 选节点展示名 → 节点组选协议）手动切换节点，单节点账户保持单层零退化。

- **解除 `MobileTun` 单节点限制**：修改 [sbm-config](../crates/sbm-config/src/lib.rs) 中 `ClientProfile::MobileTun` 强制 `manual = false` 的实现，改为与桌面端一致尊重 `NodeSelectionMode`（`Manual` 输出全部已授权且有可用协议的节点；`Pinned` 仅输出锁定节点）。
- **单节点扁平、多节点两层**：
  - 仅 1 个有效节点时，保持现有单层结构（`proxy → snell / hysteria2 / trojan / naive`），对既有单节点手机客户端 `cache_file` 零兼容破坏、零多余点击。
  - `≥ 2` 个有效节点时，生成两层手动 `selector`（均设 `interrupt_exist_connections: true`）：外层 `proxy` 选择节点组（默认指向 `default_node`），每个节点各自一个内层 `selector` 选择协议（默认指向该节点支持的 `default_protocol` 或首个可用协议）。
- **人类展示名与全局唯一 tag**：
  - 外层节点组 tag 优先使用人类展示名 `node.name`（缺省回退 `node.id`），内层协议 outbound tag 采用 `<节点组名> · <protocol>`（如 `lax-a · snell`），不在手机界面暴露机器 ID（如 `main:snell`）。
  - 若多节点展示名重名或与保留 tag（`proxy`、`direct`、`direct-system`、裸协议名等）冲突，按确定性规则追加 `(<node_id>)` 消歧，保证全配置 tag 全局唯一并通过真实 `sing-box check` 校验。
- **纯手动切换与诚实响应头**：
  - 不生成自动测速 `urltest`，避免跨节点自动漂移出口 IP 触发 AI 服务风控。
  - 在 [server.rs](../crates/sbm/src/server.rs) 中，对未授权门户节点的纯 Edge 账户不再发送全 0 的 `Subscription-Userinfo` HTTP 头。
- **部署影响**：仅更新门户与 `sbm-config`，零 `sbm.db` 迁移、零 Edge 变更。

---

## 4. v0.15.0 · Web 门户极简排版重构与可选管理员联系方式

**TL;DR：** 将订阅者 Web 门户重构为对齐 `sbc` TUI 气质的纯中性现代极简排版页面（含多节点卡片、两步极简导入、默认折叠参考区、轻巧图标主题切换与清冷晓畅中文文案），并新增默认折叠、仅对已鉴权订阅者可见的 `portal.contact` 管理员联系方式。

- **视觉与排版重构（零 CDN / 零外链字体）**：
  - 移除旧版 Rosé Pine 暖紫米色、`box-shadow` 阴影卡片套娃与满屏药丸 badge；改用纯中性 OKLCH 灰度层级（带 sRGB 兜底）+ 1px 细分割线，仅主按钮与语义状态色（正常/告警/危险）用色，对齐 `v0.13.1` `sbc` TUI 极简气质。
  - 参考 `cuvii.dev/notes/typography/` 的排版原则：收窄阅读测度（`~720px`）、`code`/`.mono` 光学字号缩比（`~0.875em`）与 `tabular-nums`、靠字号/字重/透明度与留白建立清晰阅读节奏；右上角改用轻巧的图标按钮切换主题；QR 码与 30 天柱图同步切换为中性极简 SVG 风格。
- **信息架构瘦身与文案基调（简洁中文、去技术黑话、清冷晓畅、面向大众）**：
  - **首屏只留三大高频区**：
    1. **订阅与节点**：紧凑订阅链接条（默认掩码 / 复制 / 显隐）+ **多节点卡片列表**（展示名、`默认` 轻标、暗色单行 `nodes.<id>.note`、支持协议）。
    2. **快速导入**：自动识别设备的无盒下划线 Tab，桌面端瘦身为「复制安装命令 → 粘贴链接」两步（删除三端重复说明）；移动端提供一键导入 / 复制 / 点击去模糊 QR 及一句两层切节点引导（承接 `v0.14.0`）。
    3. **诚实用量区**：仅对门户节点有计量记录的账户展示紧凑横排指标与 30 天柱图（修正纯 Edge 账户误显全 0 及“全节点”误导文案）。
  - **底部默认折叠参考区（`<details>`）**：将精简重写后的分流模式速查、协议简介、常用命令与常见问题默认收起，保持首屏克制通透。
- **可选管理员联系方式 `portal.contact`**：
  - 在 [config.rs](../crates/sbm/src/config.rs) 新增可选纯文本字段（`Option<String>` + `skip_serializing_if` + 严格长度/控制字符校验与 `Secret` 脱敏），不进 `sbm.db`、不进入 Edge `EdgeRuntimeConfig`、不影响 `sing-box` 合成指纹，并配部署/回滚旧版本兼容守卫。
  - 仅在配置时于 Web 门户底部以默认折叠项「联系管理员」呈现，仅对已鉴权订阅者可见。

---

## 5. v0.16.0 · 多节点流量统计、KiwiVM 权威保护与 Quota 架构重构（草案）

**TL;DR：** 将“节点级 VPS 套餐防爆（特权保留）”与“用户级流量归因/个人配额”彻底解耦，引入云厂商权威账单（KiwiVM）驱动节点保护，并明确边缘节点的流量统计与限额边界。

开工前通过 `/grill-me` 敲定以下两项核心架构决策：

- **决策 B1 · KiwiVM 权威保护与“高危密钥不上 VPS”的解耦方案**：
  - KiwiVM API Key 具备全权面板控制能力（无只读权限），必须严守“永不上公网 VPS”护栏。
  - 待定方案：**权威校准锚点（Zero-Key-on-VPS）**（本机/可信机同步无秘密快照 `(used, plan_total, next_reset, captured_at)` 到节点，节点以 `权威基线 + 本地 sing-box 增量` 自动触发保护） vs **纯可信机定时轮询 + SSH 触发**（Edge 零状态、所有节点口径一致，依赖可信机在线）。
- **决策 B2 · 边缘节点（Edge）的按用户统计与个人配额档位**：
  - **档位 1（轻）**：Edge 保持无状态，仅支持节点级保护（KiwiVM）与按需实时连接查看（`sbm live --node`），不记历史用户流量与个人配额。
  - **档位 2（中）**：Edge 运行本地轻量采集写本机 `telemetry.db`（仍无 `sbm.db`、零跨 VPS 通信），按节点独立执行保护与配额，运维机经 SSH 汇总查询。
  - **档位 3（重）**：Edge 单向认证上报 Portal 合并全网用户账本，实现跨节点合并个人月配额与全节点实时展示（需单独评估跨机控制面复杂度）。

---

## 6. v0.17.0 · 多节点配置模型下沉与 `sbm` CLI / API 正交重整（草案）

**TL;DR：** 将节点级套餐与保护配置下沉至 `nodes.<id>`（保留历史 `runtime.yaml` 只读兼容），并统一 `sbm` 运维命令的目标节点语义、默认脱敏与显式 per-node JSON/HTTP 契约。

- **配置模型规整**：将目前误挂在全局 `traffic_stats` 下的节点维度字段（`plan_total`、`billing_day`、`privileged_reserve`）下沉至 `nodes.<id>`（与已有的 `billing_multiplier`、`provider` 对齐），严格保持历史单节点 `runtime.yaml` 与旧 `dep-*` 代次的只读兼容与回滚能力。
- **`sbm` CLI 参数与脱敏正交化**：统一集群级与节点级命令的目标节点语义（如补齐 `sbm live`/`quota`/`traffic`/`gc` 的 `--node <id|all>` 行为）；统筹规范配置类命令（`tls status`/`config`/`check`）默认脱敏与 `--reveal`、观测类命令 `--redact`、账户命令 `--show-link` 与 `account link` 边界及 [README.md](../README.md) SOPS 优先指引。
- **控制面与机器接口显式 per-node 化**：升级 `/usage` 与关键 `--json` 输出为显式携带 `node_id` 的版本化 schema（消除客户端隐式猜测“仅门户节点有数据”的脆弱耦合）。

---

## 7. v0.18.0 · 轻量全端客户端版本与端型观测（草案）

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

## 8. 延后与后续议题

- **`sbm` 运维端与 `sbmd` 受管服务端双入口拆分（独立架构专题）**：当前 `sbm` 单一制品同时承载工作站运维 CLI（`config`/`key`/`release`/`deploy`/`rollback`）与 VPS 受管运行时（`serve`/`reconcile`/`_apply-*`），导致安装生命周期与部署代次生命周期耦合（也是 `v0.12.0` 主动放弃二进制原位自替换的根因）。后续如确需原位自升级或更彻底的职责隔离，优先按同 crate 双 `[[bin]]` 入口共享领域库的方向单独立项，并一并设计旧版 VPS、SSH 转发、systemd 单元与历史 `dep-*` 回滚的平滑迁移方案。
- **HTTP 传输层收敛（已完成 B2：两端各自在 crate 内复用）**：`sbm` 的发布下载与 ACME 只共享单跳 HTTP/1 I/O，代理、重定向、鉴权与重试策略各自维护；`sbc-core` 的门户与诊断共享 TLS 根证书缓存，诊断 CONNECT 与 Clash WebSocket 共享有界响应头读取（Clash 仅使用明文回环连接，不走 TLS）；根 `Cargo.toml` 将 `hyper` 服务端与 HTTP/2 功能限定在 `sbm`，`sbc` 与 `sbc-core` 已不含 `h2`。仅当跨 crate 重复实现继续增长时再考虑独立的 `sbm-http`。
- **`sbm` 共享运维层与交互式运维 TUI**：原型归档于 [tui-preview.md](tui-preview.md) 与 [operator.rs](../crates/sbm-ui/examples/tui-preview/operator.rs)。现有 CLI 已充分覆盖日常运维；待多节点与账户规模确实超出 CLI 舒适区时再评估重启（届时可直接复用 `v0.13.0` 共享 `sbm-ui`）。
- **macOS `.app` bundle、原生通知中心、轻量系统托盘与商业签名扩展**：在需要 macOS 原生桌面通知（`UNUserNotificationCenter`）、菜单栏/系统托盘或具备 Apple Developer ID / Notarization 与 Windows Authenticode 证书时再另立专题，并按需扩展 `windows-arm64` 原生构建。
- **客户端不可变对象安全 GC**：为 `store/<sha256>/sing-box` 与 `rules/<sha256>.srs` 设计不误删已提交状态、运行实例或 Linux TUN 特权快照引用对象的安全回收策略。
- **本机离线 GeoIP（MMDB）丰富、路径持久化与可选在线查询**：若后续高频排查来源 IP 归属地与 ASN，可在本机渲染层叠加纯 Rust `maxminddb`（保持 `unsafe_code = "deny"`、零外部请求），按需将 `OperatorConfig` 升级为原子读-改-写以持久化默认 `.mmdb` 路径。
