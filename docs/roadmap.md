# sing-box-manager 未来路线图

> 2026-12-25 · 基线 `v0.11.1`（已落地多节点无状态边缘上线与 `nodes.<id>.access: explicit` 增量授权、远端角色锁与隔离 `EdgeRuntimeConfig`、最小化 `WireNodeRoster` + 三正交指纹 + Edge `revision` CAS、权限分离指纹自愈 `sbm-tls.timer|service`、运维机自动顺推与 `sync --status` 全网巡检、纯 Rust `HTTPS_PROXY`/`NO_PROXY` HTTP CONNECT 代理构建、跨 `sbc`/`sbm` 统一可改展示名 `nodes.<id>.name`、`sbm check` / `sync --status` 默认端点脱敏与 `sbm config` SOPS 加密态提示、`sbm account privilege` 正交引导；以及 `v0.10.0` 门户节点共享流量保护与个人月配额、`v0.9.0` 来源 IP/域名/实时连接与默认 `sing-box 1.14.10`、`v0.8.x` 桌面代理与 `ai-only` 路由）。本文是未来版本的统一规划文档，不是已发布功能清单。每个小版本只聚焦一个用户可见主题，按顺序推进。

## 1. 版本总览与依赖顺序

| 优先级 | 版本      | 单一主题                                         | TL;DR                                                                                                                                                                                                            | 排期依据                                                                                                                      |
| ------ | --------- | ------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| P0     | `v0.12.0` | 运维端原位自升级与稳健发布构建                   | 管理员可通过 `sbm upgrade` 在 `linux-amd64` 运维机安全校验并原位自升级 `sbm`（内建 VPS 托管路径红线），`sbm release` 对瞬态 `502`/`503`/`504` 与网络抖动自动退避重试并统一给出 GitHub API `403`/`401` 鉴权引导。 | 每次发版与日常构建的最高频手动摩擦，改动边界纯粹（纯 Rust 运维端与 HTTP 客户端，不改 CI 构建矩阵），零 VPS 协议或数据库变更。 |
| P1     | `v0.13.0` | 多节点厂商权威账单只读观测（首版 KiwiVM）        | 管理员可在本地运维机通过可选 `nodes.<id>.provider` 直接查询各 VPS 厂商官方精确流量、套餐总额、倍率与重置日期（首版内置 BandwagonHost KiwiVM），密钥永不上传任何 VPS。                                            | 直击多节点真实账单防超流刚需；纯本地只读特性，零 VPS `runtime.yaml` 变动、零边缘 Agent、零回滚兼容风险。                      |
| P2     | `v0.14.0` | `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏 | `sbc` TUI 升级为细线语义风格与 `ipcheck.ing` 风格诊断仪表盘，支持一键隐私遮罩、可选纯文本管理员联系方式 `portal.contact` 与其余配置类 CLI 默认脱敏。                                                             | 每日高频打开的客户端核心体验；沉淀共享 `sbm-ui` 设计系统与隐私遮罩，不污染服务端核心架构。                                    |
| P3     | `v0.15.0` | 轻量全端客户端版本与端型观测                     | 管理员可通过 `sbm clients`（总览/`--all`/`<user>`）只读查看各账户近期 `sbc` 版本、内核版本、移动端客户端类型并关联门户近 7 天来源 IP/网段，零客户端持久化追踪种子、零 `sbm.db` 迁移、维持 `0.7.0` 下限。         | 复用 `telemetry.db` 单一 `TelemetryWriter`，砍掉每机种子与 LRU 复杂度，以极小维护面提供客户端版本收敛观测。                   |

## 2. 架构护栏与敏感资产分层

### 核心架构不变量

1. **`node_id` 是不可变机器身份，不是人类展示名**：`node_id` 参与协议凭据派生与历史代次校验，一旦建站保持不变；人类展示名与代理域名通过 `nodes.<id>.name`、`nodes.<id>.host` 及独立的 `portal.host` 解耦。
2. **严守 Portal 单一权威 + 运维机 SSH 编排 + Stateless Edge**：门户独占账户、凭据与基础授权；边缘节点仅作无状态数据面执行器（零跨 VPS SSH、零边缘常驻业务库、零跨机 HTTPS 反向控制面）。
3. **单写入路径**：每个节点的数据面配置只有一个受锁写入与应用路径，观测失败绝不隐式触发全网授权变更。
4. **历史恢复是产品契约**：已部署远端 `runtime.yaml` 与历史 `dep-*` 代次的只读解析与回滚能力不得被新配置 Schema 破坏。

### 敏感配置与凭据分层边界

项目严格区分三类敏感资产，不再将含真实节点拓扑的 `inventory` 称为“零秘密”：

| 资产层级             | 特征                             | 典型字段                                                                                                                                                                                                                                  | 存储与权限                                                                                                                                                                                                                                                                       | 变更方式                                                                |
| -------------------- | -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| 声明式敏感配置       | 人类编写、低频、需版本化         | 节点 IP/域名、展示名 `name`、协议端口、节点准入策略 `access`、`portal.host`、`portal.https.email`、`portal.contact`、路由、`traffic_stats`、本地只读 `nodes.<id>.provider` 标识（如 `veid`）                                              | 本地推荐 `inventory.sops.yaml`（SOPS + Age 加密）→ 门户 VPS `runtime.yaml`（`0640 root:sbm`，严格剥离 `ssh_target` 与 `provider`）；边缘 VPS 仅落盘白名单投影的隔离 `EdgeRuntimeConfig`                                                                                          | `sops` 编辑 + `sbm deploy <node>`（随 `dep-<seq>` 回滚）                |
| 服务端动态凭据与状态 | 机器生成、高熵、按写入职责分库   | 门户：`accounts`/`privileged`/`monthly_quota_bytes`/凭据/`node_secrets`/`node_quota_overrides`（`sbm.db`）、流量/域名/来源 IP/采集心跳/客户端观测（`telemetry.db`）；门户与边缘共用无秘密执行回执（`/var/lib/sbm-reconcile/status.json`） | 门户 `sbm.db`/`telemetry.db` 存 `/var/lib/sing-box-manager/`（`0600 sbm:sbm`），`sbm serve` 常态只读 `sbm.db`、独占写 `telemetry.db`；边缘节点零 `sbm.db`/`telemetry.db`；`/var/lib/sbm-reconcile/` 为 `0750 root:sbm`（`status.json` `0640 root:sbm`），root 独占写、`sbm` 只读 | 凭据经运维机 SSH CLI；遥测由门户 `sbm serve` 聚合；执行回执由 root 写入 |
| 离线根信任与高危密钥 | 供应链根信任或云厂商控制面板高权 | Ed25519 manifest 签名种子、Age 解密私钥、云厂商面板 API Key（如 KiwiVM `api_key`）                                                                                                                                                        | **永不上任何 VPS**；推荐由外部密码管理器经环境变量按需内存注入（`SBM_CLIENT_SIGNING_KEY` / `api_key_env`），或仅留本地 `0600` 离线存储                                                                                                                                           | 离线管理（`sbm key init` / 环境变量注入）                               |

展示与日志层遵守最小暴露：敏感字段用 `Secret<T>` 包装，不入日志与默认 JSON 导出；CLI 摘要与 TUI 隐私遮罩解耦“运行需要”与“屏幕展示”。

---

## 3. v0.12.0 · 运维端原位自升级与稳健发布构建

**TL;DR：** 管理员可通过 `sbm upgrade` 在 `linux-amd64` 运维机原位校验并原子自升级（内建一刀切 VPS 托管路径安全红线），同时 `ReleaseHttpClient` 对幂等 `GET` 瞬态 `502`/`503`/`504` 与传输抖动自动有界退避重试，全链路统一支持 `GITHUB_TOKEN`/`GH_TOKEN` 并在遇到 GitHub API `403`/`401` 时给出清晰鉴权提示。

### 架构边界

- **原位安全自升级 `sbm upgrade`（仅 `linux-amd64` 运维机）**：
  - 子命令契约：`sbm upgrade [--check] [--version <vX.Y.Z>] [--repo <owner/repo>] [--json]`；`--check` / 无更新 / 升级成功均返回 exit 0，版本化 JSON 含 `schema_version: 1` 与状态枚举（`up_to_date` / `update_available` / `upgraded`）。
  - **强校验与防降级**：复用 [http_client.rs](../crates/sbm/src/http_client.rs) 与 [release.rs](../crates/sbm/src/release.rs) 共享的 GitHub Release 查询与 `SHA256SUMS` 解析；校验目标 SemVer 严格大于当前运行版本（严禁降级，相同版本返回 `up_to_date`），同目录创建私有临时文件流式校验 SHA-256（并交叉核对 GitHub Asset `digest`），经干净环境超时受控的 `<tmp> version` 自检通过后再原子 `rename` 替换当前二进制并保留原有可执行权限。
  - **严格一刀切 VPS 托管路径红线（含 `--check` 与 `--remote`，前置在任何网络请求前）**：命中任一条件立即拒绝并提示从运维机执行 `sbm deploy --from-release <tag>`：
    1. 传入 `--remote`；
    2. 当前可执行文件或调用路径（含 `canonicalize` 后路径）位于 `/usr/local/bin/` 或 `/opt/sing-box-manager/`；
    3. 存在 `/var/lib/sbm-reconcile`（含 `identity.json`）、`/var/lib/sing-box-manager/sbm.db` 或 `/etc/systemd/system/sbm*.service`（含 `sbm.service`、`sbm-sync.service`、`sbm-tls.service`）；
    4. 运行于系统级 `systemd` 服务态（`INVOCATION_ID` 且 `/proc/self/cgroup` 位于 `/system.slice/` 或 `sbm*.service`，放行桌面终端 `/user.slice/`）、`SBM_FORWARDED=1`、`SBM_LOCAL=1` 或 `euid == 0`；
    5. 写模式下当前二进制或调用入口为符号链接或非常规文件时拒绝覆盖。
- **`sbm release` 与共享 HTTP 客户端健壮性**：
  - 在 [http_client.rs](../crates/sbm/src/http_client.rs) 为幂等 `GET`（`get_bytes` 与 `download_to_file`）对 HTTP `502`/`503`/`504` 及瞬态连接/超时/EOF 故障执行最多 3 次指数退避重试（`1s → 2s → 4s`，尊重 `<= 10s` 的数字型 `Retry-After`；对 `4xx`、超限与配置/代理 `407` 零重试）。
  - 统一 `GITHUB_TOKEN` 优先、未设回退 `GH_TOKEN` 解析（`sbm upgrade` 仅读进程环境，不加载随机工作目录 `.env`）；在所有 `api.github.com` 调用点（上游 `sing-box`、规则集 commit、`--from-release`、`sbm upgrade`）遇到 HTTP `403`/`401` 时返回包含 `export GITHUB_TOKEN="$(gh auth token)"` 指引的错误消息；严格保持仅向 `api.github.com`/`github.com` 发送 `Authorization`，绝不跨重定向或向 `raw.githubusercontent.com` 泄露。
- **精简分发说明**：不维护额外的 `install-sbm.sh` 脚本与 CI 附件门禁，在 [README.md](../README.md) 提供简洁的 `curl + sha256sum` 校验下载命令与 `sbm upgrade` 指引。

### 纵向 PR 切分与验收

- **PR 1 · `ReleaseHttpClient` 退避重试、共享 GitHub Release 鉴权提示与 `sbm upgrade` 闭环**：在 [http_client.rs](../crates/sbm/src/http_client.rs) 落地幂等 `GET` 有界退避重试；在 [release.rs](../crates/sbm/src/release.rs) 抽离共享 GitHub Release / `SHA256SUMS` / `403`/`401` 提示 helper；新增 [upgrade.rs](../crates/sbm/src/upgrade.rs) 与 `sbm upgrade` CLI；同步 [README.md](../README.md) 与路线图。
- **离线验收**：覆盖 `503`/`502`/瞬态 EOF 退避恢复、`Retry-After` 尊重与 10s 封顶、`403`/`404`/`429` 零重试且含 `gh auth token` 指引、跨重定向零 token 泄露、篡改 `SHA256SUMS`/二进制/伪造版本自检拒绝替换、降级/同版处理、VPS 路径/root/env/marker/symlink/`--remote` 护栏全覆盖。

---

## 4. v0.13.0 · 多节点厂商权威账单只读观测（首版 KiwiVM）

**TL;DR：** 管理员可在本地运维机通过可选 `nodes.<id>.provider` 直接查询各节点 VPS 厂商的官方精确月流量、总套餐、倍率与重置日期（首版内置 BandwagonHost KiwiVM），高危厂商 API Key 仅支持本地环境变量注入或本地 SOPS 密文且严格禁止上传任何 VPS（零 VPS `runtime.yaml` 变动、零边缘 Agent、零回滚风险）。

### 架构边界

- **纯本地只读配置与严格防泄露边界**：
  - 在 [config.rs](../crates/sbm/src/config.rs) 的 `NodeSettings` 新增可选字段 `provider`（如 `type: kiwivm`、`veid`、`api_key_env`、可选内联 `api_key: Secret<String>`）；**不支持任意 shell `api_key_cmd`**（消除配置注入面）。
  - `to_remote_runtime_yaml_for_root` 与 `EdgeRuntimeConfig` **强制剥离 `provider`**，任何云厂商密钥与标识绝不上门户或边缘 VPS；`sbm check` 默认脱敏并仅核验配置结构（`api_key` 与 `api_key_env` 至少一处可用时通过或提示未配置环境变量，绝不把密钥写入日志、错误或 JSON）。
  - **零 VPS 侧变更**：不修改远端 `runtime.yaml` Schema、不改 `sbm.db` / `telemetry.db`、不给边缘加采集器或控制面，维持 `v0.11.x` 全部部署与回滚兼容契约。
- **可扩展只读 Provider 抽象与首版 KiwiVM 适配器**：
  - 定义最小只读 trait（仅输出统一权威账单快照：`used_bytes`、`plan_total_bytes`、`billing_multiplier`、`next_reset_at`、`provider_name`、`observed_at`），严禁暴露任何重启/重装/执行类写接口。
  - 首版实现 `kiwivm` 适配器，复用 [http_client.rs](../crates/sbm/src/http_client.rs) 仅调用只读 `GET https://api.64clouds.com/v1/getServiceInfo`（敏感查询参数 `api_key` 用 `Secret<String>` 包装，超时/错误消息严格脱敏绝不回显 URL 查询串）。
- **清晰分层的运维视图**：
  - 提供独立只读查询入口（如 `sbm provider status` 或 `sbm quota status --providers`，支持 `--node <id>` 与版本化 `--json`），按节点展示 `Node | Name | Provider | Used | Plan | Usage% | Multiplier | Next Reset | Status`；未配置 `provider` 或请求失败的节点显式标为 `unconfigured` / `unknown`（绝不阻断其余节点展示，也不冒充精确值）。
  - 明确与门户 `sbm traffic summary` 的职责分工：厂商 API 是**整机权威账单来源**，门户 `sing-box` 遥测继续负责**门户每用户归因与无人值守自动熔断**。

### 离线验收

- 覆盖 `provider` 从远端 `runtime.yaml` 与 `EdgeRuntimeConfig` 彻底剥离测试、`api_key_env` 与 SOPS 内联 `api_key` 优先级、错误日志/超时/JSON 零 `api_key` 泄露、本地 mock HTTP 服务解析 KiwiVM `getServiceInfo` 正常/限流/超时/畸形 JSON 与部分节点失败降级。

---

## 5. v0.14.0 · `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏（草案）

**TL;DR：** `sbc` TUI 升级为细线语义风格与 `ipcheck.ing` 风格诊断仪表盘，并补齐共享隐私遮罩、其余配置类 CLI 默认脱敏与按需展示的管理员联系方式。

- **共享 `sbm-ui` 视觉系统**：重写 [sbm-ui/src/tui.rs](../crates/sbm-ui/src/tui.rs) 视觉原语：4 级对比度字体层次（`fg_bright > fg > fg_muted > rule`）、完整语义色板（`primary / accent / ok / warn / error / surface`，真正接通 `ThemeSetting` 深浅色与透明画布）、1 格细线（`─`/`│`）、顶栏高亮下划线导航、底栏 toast、右侧分区 inspector 卡片与鼠标点击区域。内建**一键隐私遮罩模式**（遮罩 IP、域名、端口、订阅链接与联系方式）。
- **`sbc` 现代 TUI 与 `ipcheck.ing` 风格诊断**：基于 [diagnostic.rs](../crates/sbc-core/src/diagnostic.rs) 已有探测数据重构诊断界面，以结构化卡片呈现出口 IPv4/IPv6、国家/城市、ISP/ASN、多站点延迟色阶矩阵与下载吞吐可视化，同时统一换肤首页更新提示条与进度展示。
- **展示层脱敏与管理员联系方式**：在 [config.rs](../crates/sbm/src/config.rs) 的 `portal.contact` 新增可选极简纯文本字段（1–2 行，配合 `Option` + `skip_serializing_if` 保历史兼容），走声明式配置边界（`inventory.sops.yaml` → `runtime.yaml` → `Envelope` 可选字段，不进 `sbm.db`）；Rust 层以 `Secret<String>` 脱敏，不影响 `sing-box` 合成配置与客户端指纹。仅向已鉴权订阅者展示（Web 门户 [sbm-web](../crates/sbm-web/src/lib.rs) 默认折叠/点开查看，`sbc` TUI 在帮助与异常区按需展示）；统一其余配置类 CLI 的默认脱敏与 `--reveal`（`sbm check` 与 `sbm sync --status` 已于 `v0.11.1` 先行落地），观测查询命令继续默认明文来源 IP 并提供 `--redact`（同步更新 [README.md](../README.md) 的 SOPS 优先引导）。

---

## 6. v0.15.0 · 轻量全端客户端版本与端型观测（草案）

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

## 7. 延后与后续议题

- **`sbm` 共享运维层与交互式运维 TUI**：原型归档于 [tui-preview.md](tui-preview.md) 与 [operator.rs](../crates/sbm-ui/examples/tui-preview/operator.rs)。随着 `sbm upgrade` 独立提前至 `v0.12.0`，现有 CLI 已充分覆盖日常运维；待多节点与账户规模确实超出 CLI 舒适区时再评估重启（届时可直接复用 `v0.14.0` 共享 `sbm-ui`）。
- **`nodes.<id>.plan` Schema 收口与单机边缘自治保护**：在通过 `v0.13.0` 厂商权威账单跑满完整账期并证实存在“单台 Edge 必须对全员开放且人工介入来不及”的真实需求之前，不给边缘增加常驻计量数据库或自治保护状态机；明确**不做跨机 HTTPS 反向控制面与全网 60s 个人配额自动停权**，未来若将 `billing_day`/`plan_total`/`privileged_reserve` 迁入 `nodes.<id>.plan` 时必须保留历史 `runtime.yaml` 只读解析兼容。
- **macOS `.app` bundle、原生通知中心、轻量系统托盘与商业签名扩展**：在需要 macOS 原生桌面通知（`UNUserNotificationCenter`）、菜单栏/系统托盘或具备 Apple Developer ID / Notarization 与 Windows Authenticode 证书时再另立专题，并按需扩展 `windows-arm64` 原生构建。
- **客户端不可变对象安全 GC**：为 `store/<sha256>/sing-box` 与 `rules/<sha256>.srs` 设计不误删已提交状态、运行实例或 Linux TUN 特权快照引用对象的安全回收策略。
- **本机离线 GeoIP（MMDB）丰富、路径持久化与可选在线查询**：若后续高频排查来源 IP 归属地与 ASN，可在本机渲染层叠加纯 Rust `maxminddb`（保持 `unsafe_code = "deny"`、零外部请求），按需将 `OperatorConfig` 升级为原子读-改-写以持久化默认 `.mmdb` 路径。
