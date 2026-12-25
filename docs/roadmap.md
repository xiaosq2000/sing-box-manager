# sing-box-manager 未来路线图

> 2026-12-25 · 基线 `v0.11.1`（已落地多节点无状态边缘上线与 `nodes.<id>.access: explicit` 增量授权、远端角色锁与隔离 `EdgeRuntimeConfig`、最小化 `WireNodeRoster` + 三正交指纹 + Edge `revision` CAS、权限分离指纹自愈 `sbm-tls.timer|service`、运维机自动顺推与 `sync --status` 全网巡检、纯 Rust `HTTPS_PROXY`/`NO_PROXY` HTTP CONNECT 代理构建、跨 `sbc`/`sbm` 统一可改展示名 `nodes.<id>.name`、`sbm check` / `sync --status` 默认端点脱敏与 `sbm config` SOPS 加密态提示、`sbm account privilege` 正交引导；以及 `v0.10.0` 门户节点共享流量保护与个人月配额、`v0.9.0` 来源 IP/域名/实时连接与默认 `sing-box 1.14.10`、`v0.8.x` 桌面代理与 `ai-only` 路由）。本文是未来版本的统一规划文档，不是已发布功能清单。每个小版本只聚焦一个用户可见主题，按顺序推进。

## 1. 版本总览与依赖顺序

| 优先级 | 版本      | 单一主题                                         | TL;DR                                                                                                                                                                                                                          | 排期依据                                                                                                             |
| ------ | --------- | ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------- |
| P0     | `v0.12.0` | 稳健发布构建、安全 HTTP 底座与只读版本检查       | `sbm release` 对瞬态 `502`/`503`/`504` 与传输抖动自动有界退避重试、全链路支持 `GITHUB_TOKEN`/`GH_TOKEN` 与统一 `403`/`401` 鉴权提示，`ReleaseHttpClient` 默认脱敏 URL 查询串与统一超时预算，并新增只读 `sbm version --check`。 | 消除每次发版最高频的网络/鉴权摩擦，同时为 `v0.13.0` KiwiVM 夯实默认脱敏 HTTP 底座；零原位自替换复杂度、零 VPS 变更。 |
| P1     | `v0.13.0` | 多节点厂商权威账单只读观测（首版 KiwiVM）        | 管理员可在本地运维机通过可选 `nodes.<id>.provider` 直接查询各 VPS 厂商官方精确流量、套餐总额、倍率与重置日期（首版内置 BandwagonHost KiwiVM），密钥永不上传任何 VPS。                                                          | 直击多节点真实账单防超流刚需；纯本地只读特性，零 VPS `runtime.yaml` 变动、零边缘 Agent、零回滚兼容风险。             |
| P2     | `v0.14.0` | `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏 | `sbc` TUI 升级为细线语义风格与 `ipcheck.ing` 风格诊断仪表盘，支持一键隐私遮罩、可选纯文本管理员联系方式 `portal.contact` 与其余配置类 CLI 默认脱敏。                                                                           | 每日高频打开的客户端核心体验；沉淀共享 `sbm-ui` 设计系统与隐私遮罩，不污染服务端核心架构。                           |
| P3     | `v0.15.0` | 轻量全端客户端版本与端型观测                     | 管理员可通过 `sbm clients`（总览/`--all`/`<user>`）只读查看各账户近期 `sbc` 版本、内核版本、移动端客户端类型并关联门户近 7 天来源 IP/网段，零客户端持久化追踪种子、零 `sbm.db` 迁移、维持 `0.7.0` 下限。                       | 复用 `telemetry.db` 单一 `TelemetryWriter`，砍掉每机种子与 LRU 复杂度，以极小维护面提供客户端版本收敛观测。          |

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

## 3. v0.12.0 · 稳健发布构建、安全 HTTP 底座与只读版本检查

**TL;DR：** `ReleaseHttpClient` 收口为单一幂等 `GET` 状态机（有界退避重试、状态头前置分类、默认剥离 URL 查询串与统一超时预算），全链路统一支持 `GITHUB_TOKEN`/`GH_TOKEN` 与 GitHub API `403`/`401` 鉴权引导，并新增零写入的只读 `sbm version --check`；工作站安装与升级交由标准外部工具（`curl + sha256sum` / `gh`），不为单二进制角色耦合引入环境猜测型自替换子系统。

### 架构边界

- **单一状态机、安全默认值的 `ReleaseHttpClient`**（[http_client.rs](../crates/sbm/src/http_client.rs)）：
  - `get_bytes` 与 `download_to_file` 共享同一套 `execute_get` 重试与重定向引擎：对 HTTP `502..=504` 与瞬态传输故障执行最多 3 次指数退避（`1s → 2s → 4s`，尊重数字型 `Retry-After` 且封顶 `10s`），并受单次尝试与总请求统一 deadline 约束；连接任务采用 RAII `ConnDriver` 防止超时泄漏。
  - **状态头前置分类**：确定性拒绝（`4xx`/`500`）即使错误页中途断流也绝不被重分类为可重试错误；对代理 `407`/配置错误、响应超限、TLS 协议/证书错误与本地写错误零重试。
  - **默认 URL 脱敏与下载防护**：所有错误消息默认剥离 `?query`、`#fragment` 与嵌入式 userinfo（直接保护后续 `v0.13.0` KiwiVM 查询串密钥）；支持按请求配置 `max_redirects`（如 `0` 禁用跳转）；Unix 下载文件以 `O_NOFOLLOW` + `0o600` 打开并截断。
- **共享 GitHub Release 查询与统一鉴权引导**（[release.rs](../crates/sbm/src/release.rs)）：
  - 统一 `GITHUB_TOKEN` 优先、未设回退 `GH_TOKEN` 解析（`sbm release` 进程环境严格优先于 `.env`；只读版本检查仅读进程环境）；在全部 `api.github.com` 调用点遇到 `403`/`401` 时给出 `export GITHUB_TOKEN="$(gh auth token)"` 提示；严格保持 `Authorization` 仅发往 `api.github.com`/`github.com` 且绝不跨重定向泄露。
- **只读版本检查 `sbm version --check`**（[cmd/mod.rs](../crates/sbm/src/cmd/mod.rs)、[cmd/operator.rs](../crates/sbm/src/cmd/operator.rs)）：
  - `sbm version` 保持 `sbm <ver>` 零变化兼容；新增只读 `sbm version --check [--repo <owner/repo>] [--json]`（`schema_version: 1`，按 SemVer 2.0.0 §10 `cmp_precedence` 区分 `up_to_date` / `update_available` / `ahead_of_latest`，拒绝 `--remote`），发现新版本时给出标准下载命令。
  - **不做原位二进制自替换**：在 `sbm` 运维端与 VPS 受管端完成独立架构拆分前（见第 7 节），不在二进制内部通过 cgroup/PATH/文件黑名单猜测运行角色；[README.md](../README.md) 提供简洁的 `curl + sha256sum` 校验安装指引。

### 纵向 PR 切分与验收

- **PR 1 · 安全 HTTP 重试底座、统一 GitHub 鉴权提示与 `sbm version --check`**：收敛 [http_client.rs](../crates/sbm/src/http_client.rs) 为单一 GET 执行器并补齐默认 URL 脱敏与总 deadline；在 [release.rs](../crates/sbm/src/release.rs) 统一 GitHub Release / `SHA256SUMS` / `403`/`401` 提示与只读版本检查；接入 `sbm version --check` 并更新 [README.md](../README.md) 与路线图。
- **离线验收**：覆盖 `503`/`502` 退避恢复、持续 `503` 精确耗尽重试预算、`Retry-After` 封顶、确定性 `403` 错误页断流零重试、代理 `407` 与 `max_bytes` 零重试、`download_to_file` 中途 EOF 截断恢复、`max_redirects = 0` 与超时/非 HTTPS 错误零 `?api_key=` 泄露、跨重定向零 Bearer 泄露、shell `GH_TOKEN` 覆盖 `.env` `GITHUB_TOKEN`、SemVer precedence 与 `--remote` 拒绝。

---

## 4. v0.13.0 · 多节点厂商权威账单只读观测（首版 KiwiVM）

**TL;DR：** 管理员可在本地运维机通过可选 `nodes.<id>.provider` 直接查询各节点 VPS 厂商的官方精确月流量、总套餐、倍率与重置日期（首版内置 BandwagonHost KiwiVM），高危厂商 API Key 仅支持本地环境变量注入或本地 SOPS 密文且严格禁止上传任何 VPS（零 VPS `runtime.yaml` 变动、零边缘 Agent、零回滚风险）。

### 架构边界

- **纯本地只读配置与严格防泄露边界**：
  - 在 [config.rs](../crates/sbm/src/config.rs) 的 `NodeSettings` 新增可选封闭枚举 `provider`（首版 `type: kiwivm`、`veid`、`api_key_env`、可选内联 `api_key: Secret<String>`）；**不支持任意 shell `api_key_cmd`**（消除配置注入面）；内联 `api_key` 受 SOPS 硬门禁限制仅允许写入 `.sops.yaml`/`.sops.yml`，`api_key_env` 仅读进程环境变量绝不回退 `.env`。
  - `to_remote_runtime_yaml_for_root` 与 `EdgeRuntimeConfig` **强制剥离 `provider`**，任何云厂商密钥与标识绝不上门户或边缘 VPS；`sbm check` 纯离线核验 Schema 与 SOPS 门禁（`api_key_env` 未导出时仍放行并标注 `env_unset`，默认脱敏 `veid`，`api_key` 永不入日志、错误或 JSON）。
  - **零 VPS 侧变更**：不修改远端 `runtime.yaml` Schema、不改 `sbm.db` / `telemetry.db`、不给边缘加采集器或控制面，维持 `v0.11.x` 全部部署与回滚兼容契约。
- **极简只读 Provider 实现与首版 KiwiVM 适配器**：
  - 直接复用 [http_client.rs](../crates/sbm/src/http_client.rs)（`max_redirects = 0`、短超时与默认 URL 查询串脱敏）仅调用只读 `GET https://api.64clouds.com/v1/getServiceInfo`（严禁暴露任何重启/重装/执行类写接口），按官方口径对 `data_counter` 与 `plan_monthly_data` 同步乘以 `monthly_data_multiplier`，并二次擦除错误消息中的 `api_key` 与 `veid`。
- **清晰分层的运维视图**：
  - 提供纯本地顶层只读命令 `sbm billing [--node <id>] [--json]`（拒绝 `--remote`，永不 SSH 转发，并发查询全部已配置节点），按节点展示 `Node | Name | Provider | Used | Plan | Usage | Mult | Next Reset | Status`（含 `ok` / `suspended` / `unconfigured` / `error`，`Next Reset` 按 `traffic_stats.timezone` 渲染并附剩余天数，JSON 字段命名 `provider_multiplier` 以与 `nodes.<id>.billing_multiplier` 正交区分）；局部失败不阻断完整输出，并在存在已配置节点失败或 `--node` 指向未配置节点时返回非零退出码。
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

- **`sbm` 运维端与 `sbmd` 受管服务端双入口拆分（独立架构专题）**：当前 `sbm` 单一制品同时承载工作站运维 CLI（`config`/`key`/`release`/`deploy`/`rollback`）与 VPS 受管运行时（`serve`/`reconcile`/`_apply-*`），导致安装生命周期与部署代次生命周期耦合（也是 `v0.12.0` 主动放弃二进制原位自替换的根因）。后续如确需原位自升级或更彻底的职责隔离，优先按同 crate 双 `[[bin]]` 入口共享领域库的方向单独立项，并一并设计旧版 VPS、SSH 转发、systemd 单元与历史 `dep-*` 回滚的平滑迁移方案。
- **全仓 HTTP 传输层收敛评估（`v0.13.0` 前后基于实测裁决）**：目前全仓存在 5 处手写 `hyper::http1` + `TlsConnector`（[http_client.rs](../crates/sbm/src/http_client.rs)、[acme.rs](../crates/sbm/src/acme.rs)、[portal/transport.rs](../crates/sbc-core/src/portal/transport.rs)、[diagnostic.rs](../crates/sbc-core/src/diagnostic.rs)、[clash.rs](../crates/sbc-core/src/clash.rs)），且 [workspace_policy.rs](../xtask/tests/workspace_policy.rs) 并未对 `sbm` / `sbc-core` 禁止受控 `reqwest`。待 `v0.13.0` KiwiVM 落地前后，基于真实实测数据（Linux musl 静态体积、传递依赖图禁用项检查、代理与重定向鉴权隔离、默认 URL 脱敏）对比“精简共享 Hyper transport”与“受控 feature 的 `reqwest`（`rustls` + `ring` + `webpki-roots`）”，避免继续手写维护通用 HTTP 库。
- **`sbm` 共享运维层与交互式运维 TUI**：原型归档于 [tui-preview.md](tui-preview.md) 与 [operator.rs](../crates/sbm-ui/examples/tui-preview/operator.rs)。现有 CLI 已充分覆盖日常运维；待多节点与账户规模确实超出 CLI 舒适区时再评估重启（届时可直接复用 `v0.14.0` 共享 `sbm-ui`）。
- **`nodes.<id>.plan` Schema 收口与单机边缘自治保护**：在通过 `v0.13.0` 厂商权威账单跑满完整账期并证实存在“单台 Edge 必须对全员开放且人工介入来不及”的真实需求之前，不给边缘增加常驻计量数据库或自治保护状态机；明确**不做跨机 HTTPS 反向控制面与全网 60s 个人配额自动停权**，未来若将 `billing_day`/`plan_total`/`privileged_reserve` 迁入 `nodes.<id>.plan` 时必须保留历史 `runtime.yaml` 只读解析兼容。
- **macOS `.app` bundle、原生通知中心、轻量系统托盘与商业签名扩展**：在需要 macOS 原生桌面通知（`UNUserNotificationCenter`）、菜单栏/系统托盘或具备 Apple Developer ID / Notarization 与 Windows Authenticode 证书时再另立专题，并按需扩展 `windows-arm64` 原生构建。
- **客户端不可变对象安全 GC**：为 `store/<sha256>/sing-box` 与 `rules/<sha256>.srs` 设计不误删已提交状态、运行实例或 Linux TUN 特权快照引用对象的安全回收策略。
- **本机离线 GeoIP（MMDB）丰富、路径持久化与可选在线查询**：若后续高频排查来源 IP 归属地与 ASN，可在本机渲染层叠加纯 Rust `maxminddb`（保持 `unsafe_code = "deny"`、零外部请求），按需将 `OperatorConfig` 升级为原子读-改-写以持久化默认 `.mmdb` 路径。
