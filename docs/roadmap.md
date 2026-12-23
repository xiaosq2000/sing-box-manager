# sing-box-manager 未来路线图

> 2026-12-23 · 基线 `v0.8.2`（已落地账户显示名与数据面主体 `u.<account_id>` 分离、`sbm.db v2` 线性迁移器与维护窗口 `deploy --migrate`、跨 schema 禁止自动降级与独占硬链接回滚、`sbm serve` WAL 读写隔离、`main.rs` 按域拆薄至 `cmd/` 与只读 CLI 严格 `open_read_only`，以及 `v0.8.1`/`v0.8.2` 远端预升配置兼容、桌面免密安装默认开启桌面代理与 `ai-only` 绕过模型/数据集站点）。本文是未来版本的统一规划文档，不是已发布功能清单。每个小版本只聚焦一个用户可见主题，按顺序推进。

## 1. 版本总览与依赖顺序

| 优先级 | 版本      | 单一主题                                           | TL;DR                                                                                                                                                                                                                                    | 排期依据                                                                                              |
| ------ | --------- | -------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| P0     | `v0.9.0`  | 凭据与遥测分库、采集简化与数据面可观测             | 将流量/域名从 `sbm.db` 剥离至 `sbm serve` 独占写入的 `telemetry.db`（简化 `sbm.db` 为纯凭据库），交付 `sbm traffic sources` 近 7 天来源 IP/网段、`sbm traffic domains --user`、`sbm live` 来源 IP/`--redact` 与默认 `sing-box 1.14.10`。 | 一次完成 `sbm.db` 瘦身与唯一写者分库，彻底消除写锁竞争，并为后续观测免去停服迁库与回滚锁死。          |
| P1     | `v0.10.0` | 全端每机设备/版本可观测与 `sbc 0.10.0` Clean Break | 管理员可通过 `sbm devices`（总览/`--all`/`<user>`）只读查看各账户每台 `sbc` 机器的派生短 ID、平台、客户端/内核版本与移动端线索并聚合近 7 天来源 IP/网段；发版时同步抬高客户端最低兼容版本至 `0.10.0`。                                   | 复用 `v0.9.0` 的 `telemetry.db`（零 `sbm.db` 迁移、零停服窗口、可秒级回滚），专注客户端与控制面闭环。 |
| P2     | `v0.11.0` | `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏   | `sbc` TUI 升级为细线语义风格与 `ipcheck.ing` 风格诊断，支持保密联系方式与隐私遮罩。                                                                                                                                                      | 先沉淀共享 `sbm-ui` 设计系统与隐私遮罩，避免 `v0.12.0` `sbm` TUI 返工。                               |
| P3     | `v0.12.0` | `sbm` 共享运维层、运维 TUI 与运维端安装/自升级     | 管理员可在现代 `sbm` TUI 中安全管理账户、查看设备分布并执行门户部署与回滚，且可在管理机通过独立脚本一键安装并用 `sbm upgrade` 原位自升级。                                                                                               | 直接复用 `v0.8.0` 账户主体、`v0.9.0`/`v0.10.0` 只读观测契约与 `v0.11.0` `sbm-ui`，一次成形。          |

## 2. 敏感配置与凭据分层边界

项目严格区分三类敏感资产，不再将含真实节点拓扑的 `inventory` 称为“零秘密”：

| 资产层级             | 特征                           | 典型字段                                                                                                           | 存储与权限                                                                                                                                                        | 变更方式                                                          |
| -------------------- | ------------------------------ | ------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| 声明式敏感配置       | 人类编写、低频、需版本化       | 节点 IP/域名、协议端口、`portal.host`、`portal.https.email`、`portal.contact`、路由                                | 本地推荐 `inventory.sops.yaml`（SOPS + Age 加密）→ VPS `runtime.yaml`（`0640 root:sbm`）                                                                          | `sops` 编辑 + `sbm deploy`（随 `dep-<seq>` 回滚）                 |
| 服务端动态凭据与状态 | 机器生成、高熵、按写入职责分库 | 账户、`subscription_token`、协议密码、`node_secrets`（`sbm.db`）；流量、域名、来源 IP 与设备观测（`telemetry.db`） | 均存 VPS `/var/lib/sing-box-manager/`（SQLite WAL，`0600 sbm:sbm`），永不进 YAML 或 Git；`v0.9.0` 起 `sbm serve` 常态只读 `sbm.db`、独占写入纯增式 `telemetry.db` | 凭据经 SSH CLI 或 `v0.12.0` 运维 TUI；遥测由 `sbm serve` 自动聚合 |
| 离线根信任私钥       | 供应链与解密根信任             | Ed25519 manifest 签名种子、Age 私钥                                                                                | 仅存本地 `~/.config/sbm/signing.key(.sops)`（`0600`），永不上 VPS                                                                                                 | 本地离线管理（`sbm key init`）                                    |

展示与日志层遵守最小暴露：敏感字段用 `Secret<T>` 包装，不入日志与默认 JSON 导出；CLI 摘要与 TUI 隐私遮罩解耦“运行需要”与“屏幕展示”。

---

## 3. v0.9.0 · 凭据与遥测分库、采集简化与数据面可观测

**TL;DR：** 将流量与域名统计从 `sbm.db` 剥离至 `sbm serve` 独占写入的 `telemetry.db`（把 `sbm.db` 简化为纯静态凭据库并消除写锁竞争），简化连接采集并交付 `sbm traffic sources` 近 7 天来源 IP/网段查询、`sbm traffic domains --user`、`sbm live` 来源 IP/`--redact` 与默认 `sing-box 1.14.10`（纯服务端版本，零客户端协议变更）。

### 架构边界

- **双库职责与演进契约彻底隔离（`sbm.db v3` + `telemetry.db`）**：`sbm.db` 经最后一次线性迁移升至 **`v3`**，仅保留 `accounts`、`credentials`、`node_secrets` 3 张核心表；冻结独立 `SCHEMA_V2_SQL` 保证 `v1 -> v2 -> v3` 链式迁移完整。`migrate_v2_to_v3` 采用崩溃一致的双文件提交：先写入同目录临时库（含 `daily_usage` 与按 `(node_id, usage_date, account_id, domain)` 聚合去除死列 `protocol` 后的 `daily_domains`），校验行/字节守恒后 `fsync` 并原子 `rename` 到目标 `telemetry.db`（测试环境若主库非 `sbm.db` 则派生为 `{stem}-telemetry.db`），最后删除 `sbm.db` 旧表与 `connection_checkpoints` 并提交 `user_version = 3`（丢弃的 checkpoint 不计入 `migrated_rows`）。`telemetry.db`（`0600 sbm:sbm`，SQLite WAL）定位为 `sbm serve` 独占写入的**纯增式幂等 DDL 库（`CREATE TABLE IF NOT EXISTS`）**，永不进入 `deploy --migrate` 门禁、不阻塞未来版本回滚，缺失时视为空观测并由 `sbm serve` 自动建库。[deploy.rs](../crates/sbm/src/deploy.rs) 维护窗口通用化为三态机（首次迁库 `0 < db < target` / 已提交断点续切 / 禁止降级），备份名动态化为 `v{from}-to-v{target}`，且 `deploy`/`rollback` 仅热备 `sbm.db`、完全不耦合 `telemetry.db`；[rollback.rs](../crates/sbm/src/rollback.rs) 坚持等版本校验不前迁。
- **门户零拖累与 `sbm serve` 常态只读 `sbm.db`**：`sbm serve` 常态启动对 `sbm.db` **0 次读写打开**（先只读核验 `node_secrets`，仅首次冷启动缺节点密钥时短暂打开读写补齐并立即关闭写句柄）。门户与订阅通过泛型 `ReadOnlyPool<T>` 分别访问 `Store`（鉴权必填）与 `TelemetryStore`（用量可选）：`telemetry.db` 缺失视为空用量，读取异常时 `/sub/{token}` 与门户页自动降级跳过用量而不返回 `503`，彻底隔离门户可用性与遥测健康。
- **单一 `TelemetryWriter`、`ConnectionTracker` 与纯日期 TTL**：删除 `connection_checkpoints` 表、`StopOnExit` 以及旧 [collector.rs](../crates/sbm/src/collector.rs) 中 `TrafficWriter` / `batch_id` / ACK / `TrafficCommitError` 三态与 50ms 锁轮询。改为 `sbm serve` 独占的单一 `TelemetryWriter`：启动时对 `telemetry.db.lock` 执行一次非阻塞 `try_lock()`（竞争失败仅降级停采、绝不阻塞或退出门户）；每 60s（及优雅退出限时尾刷）按表执行独立短事务提交（`daily_usage` 遇瞬时错误设内存上限合并续尝，`daily_domains`/`daily_source_ips` 独立刷盘且仅限频告警，绝不影响门户）；每小时（及启动后）执行独立分批 `LIMIT 5000` 纯日期 TTL 清理（域名 90 天、来源 IP 7 天、`daily_usage` 长期保留），**`TelemetryWriter` 零反向读取 `sbm.db`**（账户 ID 为 `AUTOINCREMENT` 永不复用，所有查询在内存关联 `sbm.db` 活跃账户，删号后立即对外不可见，避免跨库孤儿扫描耦合与误删风险）。`ConnectionTracker` 按明确内存状态表处理 `sing-box` `SubscribeConnections`：进程首次有效 `reset = true` 时记活跃连接双向高水位与首帧已关闭环（`closed_at > 0`，最多 1,000 条）的有界 `seen_closed` 去重态，**均不回填历史字节与连接数**；同进程重连 `reset = true` 保留水位与去重态，已知连接仅补正差；内存拆为 `usage` / `domains` / `sources` 3 张独立 rollup 表，消除 `domain × source_ip` 笛卡尔积。
- **数据面来源 IP、域名排查、实时流与统一 `forward_over_ssh`**：`daily_source_ips (node_id, usage_date, account_id, source_ip)` 与去掉死列 `protocol` 后的 `daily_domains (node_id, usage_date, account_id, domain)` 结构对称，配日期前导索引与查询侧时间窗；严格解析 `Connection.source`（`SocketAddr` 或裸 `IpAddr`，不复用域名 `strip_port`）并经 `IpAddr::to_canonical()` 折叠 IPv4-mapped IPv6，按 `traffic_stats.timezone` 归日；近 7 天定义为含今天的 `[today - 6, today]`，全窗聚合后再去重 `/24`·`/48` 网段并标注为原始字节（区别于倍率 `billed_bytes`）。全部运维查询统一走 [cmd/mod.rs](../crates/sbm/src/cmd/mod.rs) 既有 `forward_over_ssh`（同步修复 [operator.rs](../crates/sbm/src/operator.rs) `filter_forwarded_args` 在 `--` 后停止过滤，安全透传前导 `-` 合法用户名），由目标端直接执行排序、`--redact`（原始 IP 不跨 SSH）与表格/版本化 `--json`（`schema_version: 1`）输出，不引入重复 SSH RPC 层且契约天然复用于 `v0.12.0` TUI。新增 `sbm traffic sources [<user>]`（显式标注 `scope_node`、窗口与采集状态，不把无数据渲染成“0 流量”）与 `sbm traffic domains --user <username>`（超出 90 天留存窗在 stderr 提示截断，收敛 `--limit` 上界）；`sbm live` 改用独立 `LiveTracker`（不累积持久化增量），补齐 `source_ip` 列与 `--redact`（同时脱敏来源 IP 与裸 IP 目的地址，保持逐行数组 `--json` 兼容）。

### 纵向 2-PR 切分

- **PR 1 · `sbm.db`/`telemetry.db` 原子分库、通用三态迁移与单一 `TelemetryWriter`**：冻结 `SCHEMA_V2_SQL` 并实现崩溃一致的 `sbm.db v2 -> v3` 迁移（先 `fsync` + 原子 `rename` 产出含 `daily_usage` 与去 `protocol` 合并后 `daily_domains` 的 `telemetry.db`，再删 `sbm.db` 旧表与 `connection_checkpoints`，附 `sbm-v2.sql` 与 `v1 -> v2 -> v3` 链式迁移测试）；落地 [deploy.rs](../crates/sbm/src/deploy.rs) 通用三态维护窗口与脚本化 SSH 回归（`deploy`/`rollback` 仅热备 `sbm.db`）；新增 `TelemetryStore`（纯增式 DDL）、泛型 `ReadOnlyPool<T>`（门户/订阅遥测降级与 `sbm serve` 常态 0 次 RW 打开 `sbm.db`）；重写 [collector.rs](../crates/sbm/src/collector.rs) 与 [cmd/serve.rs](../crates/sbm/src/cmd/serve.rs) 为单一 `TelemetryWriter` + `ConnectionTracker`（冷启动/重连去重、非阻塞 `try_lock()`、独立短事务与纯日期 TTL 分批清理）；同步将默认 `sing_box_version`（[config.rs](../crates/sbm/src/config.rs) 与 [example.yaml](../config/inventory/example.yaml)）更新至 `1.14.10`。
- **PR 2 · `daily_source_ips`、`sbm traffic sources` / `domains --user` 与独立 `LiveTracker`**：在 `TelemetryStore` 与 `ConnectionTracker` 接入 `daily_source_ips` 独立 rollup 与 7 天纯日期 TTL 分批清理；修复 `filter_forwarded_args` `--` 透传边界；落地统一 `forward_over_ssh` 下的 `sbm traffic sources [<user>]`（版本化 `--json` `schema_version: 1`、排序与 `--redact`）与 `sbm traffic domains --user <username>`（含超窗提示与 `--limit` 上界）；重写 `sbm live` 为独立 `LiveTracker` 并补齐 `source_ip` 与 `--redact`（含裸 IP 目的地址脱敏）。

---

## 4. v0.10.0 · 全端每机设备/版本可观测与 `sbc 0.10.0` Clean Break（草案）

**TL;DR：** 管理员可通过 `sbm devices`（总览 / `--all` / `<user>`）只读查看各账户每台 `sbc` 机器的派生短 ID、平台、客户端/内核版本与移动端客户端线索并聚合近 7 天来源 IP/网段；客户端零新增配置与主机名采集，发版就绪时统一抬高 `DEFAULT_MINIMUM_SBC_VERSION` 至 `0.10.0` 完成 Clean Break（零 `sbm.db` 迁移、零停服窗口、随时可回滚）。

### 架构边界

- **零 `sbm.db` 迁移的 `account_devices` 表与防放大**：直接在 `telemetry.db` 以纯增式 DDL 自动创建 `account_devices (account_id, device_key)`（不触碰 `sbm.db` schema、不阻塞回滚），**不持久化控制面 `PeerIp`**（避免 7 天 IP 留存被 30 天设备表悄悄拉长）。仅在 [server.rs](../crates/sbm/src/server.rs) 最终返回成功（`200`/`304`）的已鉴权元数据 `GET`（`/sub/{token}`、`/sub/{token}/usage`、`/sub/{token}/files/manifest.json`，排除 `HEAD`、HTML 门户页 `/sub/{token}/`、`.sig` 与二进制/规则下载）非阻塞写入有界内存缓冲（先限原始头字节长度再解析；全局键上限 + 每账户每轮新键上限，已知键就地合流 `first_seen = min` / `last_seen = max` / `last_subscription_at = max`、缺失字段不清空，超额拒新不驱逐旧设备），直接挂入 `v0.9.0` 单一 `TelemetryWriter` 的 60s 刷盘与每小时纯日期 TTL 清理周期（即使 `traffic_stats.enabled = false` 也照常运行，零新增后台线程与锁）。固定留存 30 天，且单账户自报 `sbc` 实例上限 32 台 LRU（线索槽单列不占 32 台配额）。
- **极简每机身份与精准 UA 分类（不采集 OS hostname）**：在 [sbm-model](../crates/sbm-model/src/lib.rs) 与 [sbm-crypto](../crates/sbm-crypto/src/lib.rs) 沉淀请求头常量、规范化 `canonical_origin`（含 scheme/大小写/尾点/默认端口/IPv6，独立于 `link_id`）、`derive_device_id`（`HMAC-SHA256` 取前 16 字节编码为 32 位小写 hex）及锚定 UA 解析（不复用 `PortalOs` 网页回退）。`sbc` 零新增子命令、零新增 `config.toml` 字段、**不采集 OS hostname**（省去跨平台主机名适配与内网机器名泄露风险），仅区分每台机器并上报基本平台与版本：
  - 默认无设备头；仅由持有一致 `(creds, state)` 快照的调用方构造绑定 `link_id` 的可选观测上下文，按 `Subscription | Usage | Manifest` 白名单发送 `User-Agent: sbc/<build_version> (<platform>)`（如 `linux-arm64`、`darwin-arm64`、`windows-amd64`）、`X-SBC-Device-Id` 与 `X-SBC-Core-Version`（显式换链、安装试探、`.sig`、所有制品下载及 `_verify-candidate` 一律无头）。
  - `<config>/device-id`（`0600`）仅在目录已存在且无卸载哨兵时无覆盖独占创建（并发撞车重读赢家）；`sbc status` 仅只读已有种子、绝不创建；种子读取/派生失败静默降级无头，不影响原请求。
  - 服务端归并：合法 `X-SBC-Device-Id` 记为独立实例 `sbc:<id>`（展示派生短 ID + 平台 + 客户端/内核版本）；无头 `format=sbc`/`/usage`/`manifest.json` 归单条 `clue:sbc-legacy:unknown`（新安装试探也会命中，仅作无标识请求线索）；移动端官方 UA 按 `clue:<family>:<os>` 锚定识别（`SFA`/Android、`SFI`/iOS、`SFM`/macOS、`SFT`/tvOS，提取括号内 `sing-box` 内核版本）；其他未知 UA 归单条 `clue:unknown:unknown`。
- **统一只读视图与安全 Clean Break 发布顺序**：门户网页 `/sub/{token}/` 零暴露设备与来源 IP。新增统一入口 `sbm devices`（全账户聚合 + 顶部版本分布）、`sbm devices --all`（全设备明细）与 `sbm devices <user>`（设备 + 复用 `daily_source_ips` 近 7 天来源 IP/网段），统一走 `forward_over_ssh` 与版本化 `--json`（`schema_version: 1`）并支持 `--redact`。**PR 1/PR 2 开发期不提前抬高 floor**；待客户端代码与签名制品齐备、发版条件满足时，再将 `DEFAULT_MINIMUM_SBC_VERSION` 升至 `"0.10.0"`（发布指引明确区分：`v0.4.x` 因仅认 `manifest v1` 需用新版安装脚本重装；`v0.7`/`v0.8`/`v0.9` 可先 `sbc upgrade` 再 `sbc refresh`，若同时轮换链接则用新链接重装；提醒移除本地 `inventory.yaml` 显式旧 `minimum_sbc_version`）。

### 纵向 2-PR 切分

- **PR 1 · 门户控制面采集、`account_devices` 与 `sbm devices` 只读视图**：在 [sbm-model](../crates/sbm-model/src/lib.rs) 与 [sbm-crypto](../crates/sbm-crypto/src/lib.rs) 落地共享头常量、`canonical_origin`、`derive_device_id` 与严格 UA/头清洗归并；在 `telemetry.db` 以纯增式 DDL 落地 `account_devices` 表与 30 天 / 32 台 LRU 分批清理；在 [server.rs](../crates/sbm/src/server.rs) 将已鉴权成功元数据 `GET` 接入有界控制面缓冲并挂入单一 `TelemetryWriter` 60s 刷盘（覆盖 `traffic_stats = false`）；落地统一 `forward_over_ssh` 下的 `sbm devices` / `--all` / `<user>`（含版本化 `--json` `schema_version: 1` 与 `--redact`）。
- **PR 2 · `sbc` 自动每机身份上报与跨版本升级验收**：在 `sbc-core` / `sbc` 落地 `<config>/device-id` 无覆盖独占创建、卸载哨兵保护、`sbc status` 只读边界与已提交链接白名单头上报；补全并发建种子、卸载竞态、换链/安装无头录制、`e2e_lifecycle.rs` 跨 floor 升级与全离线端到端回归；发版前就绪检查满足后再统一切换 `DEFAULT_MINIMUM_SBC_VERSION = "0.10.0"`。

---

## 5. v0.11.0 · `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏（草案）

**TL;DR：** `sbc` TUI 升级为对齐 dotfiles 的细线语义风格与 `ipcheck.ing` 风格诊断仪表盘，并补齐共享隐私遮罩、默认输出脱敏与按需展示的管理员联系方式。

- **共享 `sbm-ui` 视觉系统**：重写 [sbm-ui/src/tui.rs](../crates/sbm-ui/src/tui.rs) 视觉原语，对齐 dotfiles 风格：4 级对比度字体层次（`fg_bright > fg > fg_muted > rule`）、完整语义色板（`primary / accent / ok / warn / error / surface`，真正接通 `ThemeSetting` 深浅色与透明画布）、1 格细线（`─`/`│`）、顶栏高亮下划线导航、底栏 toast、右侧分区 inspector 卡片与鼠标点击区域。内建**一键隐私遮罩模式**（遮罩 IP、域名、端口、订阅链接与联系方式），供 `sbc` 与 `v0.12.0` `sbm` TUI 共用。
- **`sbc` 现代 TUI 与 `ipcheck.ing` 风格诊断**：基于 [diagnostic.rs](../crates/sbc-core/src/diagnostic.rs) 已有探测数据重构诊断界面，以结构化卡片呈现出口 IPv4/IPv6、国家/城市、ISP/ASN、多站点延迟色阶矩阵与下载吞吐可视化，同时统一换肤 `v0.7.0` 的首页更新提示条与进度展示。
- **展示层脱敏与管理员联系方式**：在 [config.rs](../crates/sbm/src/config.rs) 的 `portal.contact` 新增可选极简纯文本字段（1–2 行，受益于 `v0.8.0` 的原始 YAML 回滚补丁并配合 `Option` + `skip_serializing_if`），遵循声明式敏感配置边界（存 `inventory.sops.yaml` → `runtime.yaml` → `Envelope` 可选字段，不进 `sbm.db`）；Rust 层以 `Secret<String>` 脱敏，变更不影响 `sing-box` 合成配置与客户端运行指纹。仅向已鉴权订阅者展示（Web 门户 [sbm-web](../crates/sbm-web/src/lib.rs) 默认折叠/点开查看，`sbc` TUI 在帮助与异常区按需展示）；`sbm check` 及常规配置类 CLI 输出默认收口服务器真实 IP/端口/域名（排障时通过显式 `--reveal` 展开），`v0.9.0`/`v0.10.0` 观测查询命令继续默认明文来源 IP 并提供 `--redact`（[README.md](../README.md) 的 SOPS 优先引导作为配套文档一并同步，不单列发版门禁）。

---

## 6. v0.12.0 · `sbm` 共享运维层、运维 TUI 与运维端安装/自升级（草案）

**TL;DR：** 管理员可以在现代 `sbm` TUI 中管理账户、查看设备分布和门户部署（分清哪些变更已保存、哪些节点已确认生效），并可通过独立安装脚本与 `sbm upgrade` 在运维机上安全安装和自升级 `sbm`。

> 交互原型见[原型走查](tui-preview.md)。直接复用 `v0.8.0` 的稳定 `account_id` 与拆薄后的 `cmd/` 结构、`v0.9.0`/`v0.10.0` 的统一只读观测契约（每机自报短 ID/平台/版本、移动端线索、近 7 天来源 IP/网段与域名/流量统计），以及 `v0.11.0` 的共享 `sbm-ui`（含隐私遮罩）。CLI 和 TUI 调用同一运维层，允许向后兼容地扩展 SSH JSON，不引入常驻集群控制器或节点 agent，部署与回滚仍只针对 `portal.node`。

### PR 1 · 共享运维层与向后兼容的 SSH JSON

从 [main.rs](../crates/sbm/src/main.rs) / `cmd/` 抽离 CLI / TUI 共用的查询、变更和核实操作，复用 [ssh.rs](../crates/sbm/src/ssh.rs)、[store.rs](../crates/sbm/src/store.rs) 和 [sync.rs](../crates/sbm/src/sync.rs)。UI 负责交互，不直接拼接远端命令或解析人类可读输出。

- **条件写入**：编辑开始时记录稳定账户身份和原策略。提交时在同一个 SQLite `IMMEDIATE` 事务内核对身份、原策略和目标约束，再写入。账户被删后同名重建或策略已变时拒绝覆盖，保留草稿供重新比较。保存前单独读取不能代替事务检查。
- **可核实的生效状态**：分别报告门户保存结果、各节点同步结果和最后确认生效的策略。节点只有在应用并验证服务后才能确认对应版本。超时是未知，不是停服或成功。撤权未确认时明确提示访问可能仍有效；重开 TUI 后仍能通过持久化记录或重新比对发现差异，并可主动核实、补同步。
- **兼容与保密**：保留旧调用和 CLI 输出；新调用先确认能力。旧端不支持条件写入时禁用依赖该保证的保存，不静默退化为覆盖；无法证明生效时显示未知。核实标识不得暴露凭据。秘密不进入列表、历史、错误、快照或日志。
- **运维端工具一键安装与自升级**：提供独立于 Web Portal 的 POSIX 安装脚本 `install-sbm.sh`（随 GitHub Release 与 `SHA256SUMS` 一并发布，Web 门户继续坚持零 `/admin/`、零管理员角色）及 `sbm upgrade` 原位原子自升级。保持 `linux-amd64` 单目标，仅管理纯二进制并严格校验 `SHA256SUMS`，不触碰凭据与配置（继续由 `sbm config use` 与 `chezmoi`/`sops` 管理）；`sbm upgrade` 内建安全红线，检测到 VPS 托管路径（如 `/usr/local/bin/sbm` 或服务态运行环境）时明确拒绝执行，避免绕过 `sbm deploy`/`rollback` 代次管理。

**验收**：隔离测试并发编辑、删除重建、旧端能力不足、保存成功但部分节点离线、撤权后重开 TUI、失序响应、恢复后补同步、脱敏，以及 `install-sbm.sh` 校验失败拒绝安装与 `sbm upgrade` 拒绝在 VPS 托管路径执行。不要用真实 VPS 验证。

### PR 2 · 节点与账户 TUI

基于 `v0.11.0` 升级后的 [sbm-ui](../crates/sbm-ui/src/tui.rs) 与[运维原型](../crates/sbm-ui/examples/tui-preview/operator.rs) 落地交互界面。绘制不做 I/O；异步结果绑定目标和请求代次，不接受旧任务覆盖新结果。

- 总览默认只标异常与未知，`v` 展开健康、版本和同步列。预览节点角色、状态、版本、同步与授权账户数。限制并发 SSH，慢节点不阻塞全表；保留最后成功观测及时间，标明过期和当前错误。
- `→`/`l`、`Space` 或 `Enter` 从节点进入授权账户列表，再进入账户全局详情；`a` 直接查看全部账户。账户详情直接集成 `v0.9.0`/`v0.10.0` 的每机自报实例/客户端线索与数据面近 7 天来源 IP/网段统计，明确标注全局用量、来源覆盖节点与策略确认范围。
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
- **非 `portal.node` 远端部署与批量编排**：如有实际多节点发布需求，另立专题评估，不纳入 `v0.12.0` 门禁。
