# sing-box-manager 未来路线图

> 2026-12-21 · 基线 `v0.8.1`（已落地账户显示名与数据面主体 `u.<account_id>` 分离、`sbm.db v2` 线性迁移器与维护窗口 `deploy --migrate`、跨 schema 禁止自动降级与独占硬链接回滚、`sbm serve` WAL 读写隔离与单写线程、`main.rs` 按域拆薄至 `cmd/` 与只读 CLI 严格 `open_read_only`，以及客户端 `0.7.0` 硬下限 Clean Break 与 `v0.8.1` 预 `0.8.0` 远端配置升级修复）。本文是未来版本的统一规划文档，不是已发布功能清单。每个小版本只聚焦一个用户可见主题，按顺序推进。

## 1. 版本总览与依赖顺序

| 优先级 | 版本      | 单一主题                                         | TL;DR                                                                                                                                              | 排期依据                                                                     |
| ------ | --------- | ------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| P0     | `v0.9.0`  | 全端设备、版本与来源 IP 可观测                   | 管理员可只读查询各账户自报的 `sbc` 安装实例、移动端客户端线索，以及门户节点上的代理来源 IP、网段与 15 分钟单桶多样性，并支持本机离线解析地区/ASN。 | 直接建立在 `v0.8.0` 主体标识、线性迁移器与 WAL 单写者之上，实现极简。        |
| P1     | `v0.10.0` | `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏 | `sbc` TUI 升级为细线语义风格与 `ipcheck.ing` 风格诊断，支持保密联系方式与隐私遮罩。                                                                | 先沉淀共享 `sbm-ui` 设计系统与隐私遮罩，避免 `v0.11.0` `sbm` TUI 返工。      |
| P2     | `v0.11.0` | `sbm` 共享运维层、运维 TUI 与运维端安装/自升级   | 管理员可在现代 `sbm` TUI 中安全管理账户、查看设备分布并执行门户部署与回滚，且可在管理机通过独立脚本一键安装并用 `sbm upgrade` 原位自升级。         | 直接复用 `v0.8.0` 账户主体、`v0.9.0` 可观测与 `v0.10.0` `sbm-ui`，一次成形。 |

## 2. 敏感配置与凭据分层边界

项目严格区分三类敏感资产，不再将含真实节点拓扑的 `inventory` 称为“零秘密”：

| 资产层级             | 特征                     | 典型字段                                                                            | 存储与权限                                                                               | 变更方式                                          |
| -------------------- | ------------------------ | ----------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------- |
| 声明式敏感配置       | 人类编写、低频、需版本化 | 节点 IP/域名、协议端口、`portal.host`、`portal.https.email`、`portal.contact`、路由 | 本地推荐 `inventory.sops.yaml`（SOPS + Age 加密）→ VPS `runtime.yaml`（`0640 root:sbm`） | `sops` 编辑 + `sbm deploy`（随 `dep-<seq>` 回滚） |
| 服务端动态凭据与状态 | 机器生成、高熵、高频变动 | 账户、`subscription_token`、协议密码、`node_secrets`、流量统计、设备与来源 IP 观测  | 仅存 VPS `sbm.db`（SQLite WAL，`0600 sbm:sbm`），永不进 YAML 或 Git                      | SSH CLI 或 `v0.11.0` 运维 TUI                     |
| 离线根信任私钥       | 供应链与解密根信任       | Ed25519 manifest 签名种子、Age 私钥                                                 | 仅存本地 `~/.config/sbm/signing.key(.sops)`（`0600`），永不上 VPS                        | 本地离线管理（`sbm key init`）                    |

展示与日志层遵守最小暴露：敏感字段用 `Secret<T>` 包装，不入日志与默认 JSON 导出；CLI 摘要与 TUI 隐私遮罩解耦“运行需要”与“屏幕展示”。

---

## 3. v0.9.0 · 全端设备、版本与来源 IP 可观测（草案）

**TL;DR：** 管理员可通过 `sbm devices`、`sbm account devices` 与 `sbm live` 只读查看各账户自报的 `sbc` 安装实例、移动端客户端线索，以及门户节点上的代理来源 IP、网段与每 15 分钟单桶最多独立来源数，并可按需在本机离线解析地区与 ASN（零外部网络请求、门户网页不暴露）。

> 直接建立在 `v0.8.0` 的 `principal`、`sbm.db` 线性迁移器与 `sbm serve` WAL 单写者之上：不再需要 `user_version = 1` 探表旁路、不再靠时间戳猜测防串户，也无需重建锁隔离。

### 架构边界

- **控制面与数据面独立建模**：控制面（`account_devices`，仅 `method == Method::GET` 的已鉴权订阅 `200`/`304`、`manifest.json` `200`、`/usage` `200`，排除 `HEAD`、HTML `/sub/{token}/`、`.sig` 与二进制下载）区分**自报 `sbc` 安装实例**与**客户端线索**（`SFA` / `SFI` / `SFM` / `SFT` / `sbc-legacy`），分列 `client_version` / `core_version` 与 `last_subscription_at` / `last_seen_at`；数据面（`account_source_ips`，`traffic_stats.enabled` 时由 `collector.rs` 从 `Connection.source` 经 `principal` 精准绑定 `account_id` 按 15 分钟 UTC 固定切片聚合）输出**“15 分钟单桶最多独立来源 IP / 网段（`/24`、`/48`）”**，不冒充同时并发数、不靠 IP 强行关联设备。
- **可丢低优投影与防放大**：通过 `v0.8.0` 线性迁移器升 `sbm.db` 至 **`v3`**，两张新表均挂 `account_id REFERENCES accounts(id) ON DELETE CASCADE`；观测批次作为低优可丢消息接入 `v0.8.0` `serve` 专属写线程，失败/忙丢弃绝不回滚账务或阻塞 HTTP。控制面有界内存合流队列同时约束全局容量、每账户新增键预算与每键最短 60s 节流。
- **客户端身份与纯离线 GeoIP**：`sbc` 在 `<config>/device-id` 原子发布本地随机种子（卸载哨兵存在时不复活目录），按规范化门户 origin 派生 `HMAC-SHA256(local_seed, origin)`，并在 `config.toml` 支持可选自定义别名 `device_name`（未设时始终上报清洗后的本机 OS hostname，不提供匿名开关，仅对已提交链接的元数据 `GET` 发头）。汇总观测严格仅管理员可见，门户网页 `/sub/{token}/` 不动；查询 CLI 严格只读（固定默认留存：设备 30 天且单账户上限 32 台 LRU、数据面来源 IP 切片 7 天），不做黑盒“异常”标签或自动封禁。远程查询经类型化白名单构造固定远端 JSON 命令，在**管理员本机**完成排序、脱敏（默认明文 + `--redact`）与纯离线 `--mmdb <path>`（支持多文件叠加 City + ASN，安全 `open_readfile` 保持 `unsafe_code = "deny"`，零在线 GeoIP 与本地缓存）。

### 纵向 3-PR 切分

- **PR 1 · 数据面来源历史、`sbm live` 来源 IP 与只读观测契约**：`sbm.db v2 → v3` 建 `account_source_ips`（独立定时 7 天分批滚存）；严格解析 `Connection.source` 并经 `IpAddr::to_canonical()` 折叠 IPv4-mapped IPv6，在 `collector.rs` 并行提取 15 分钟切片挂接专属写线程低优通道；`sbm live` 补齐 `source_ip` 列与 `--redact`（保持流式 `--json` 兼容）；落地版本化观测 JSON 契约、类型化 SSH 读查询、`sbm devices`（按账户聚合主表）与 `sbm account devices <user>`。
- **PR 2 · 门户控制面设备采集、`sbc` 身份上报与全端查询**：在 [tls.rs](../crates/sbm/src/tls.rs) HTTP/1.1、HTTP/2 与回环路径注入规范化 `PeerIp(IpAddr)`（忽略 `X-Forwarded-For` / `Forwarded` / `X-Real-IP`）；建 `account_devices` 并接入有界合流队列与低优写通道；在 [sbm-model](../crates/sbm-model/src/lib.rs) 沉淀 UA/请求头严格清洗与归并（`SFA`/`SFI`/`SFM`/`SFT` 按 `(client_family, os)` 归并就地刷新 `core_version`，无 ID 订阅归 `sbc-legacy`，不复用 `PortalOs` 网页 tab 回退）；在 `sbc-core` / `sbc-platform` / `sbc` 落地 `device-id` 派生、`sbc config device-name`、`sbc status` 展示与已提交链接头上报；补齐 `sbm devices` 顶部版本分布与 `--all` 全设备明细表。
- **PR 3 · 本机离线 MMDB 丰富与回归门禁**：引入纯 Rust 无 C 依赖 `maxminddb`（`Reader::open_readfile`，验证静态 musl 与 `--repro-check`），落地 `--geoip off|mmdb` 与可重复 `--mmdb <path>`；补充离线零外发断言、合成 MMDB fixture 及真实 `v0.8.0` 客户端识别 `sbc-legacy` → 升级 `v0.9.0` 转自报实例的跨版本回归。

---

## 4. v0.10.0 · `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏（草案）

**TL;DR：** `sbc` TUI 升级为对齐 dotfiles 的细线语义风格与 `ipcheck.ing` 风格诊断仪表盘，并补齐共享隐私遮罩、默认输出脱敏与按需展示的管理员联系方式。

- **共享 `sbm-ui` 视觉系统**：重写 [sbm-ui/src/tui.rs](../crates/sbm-ui/src/tui.rs) 视觉原语，对齐 dotfiles 风格：4 级对比度字体层次（`fg_bright > fg > fg_muted > rule`）、完整语义色板（`primary / accent / ok / warn / error / surface`，真正接通 `ThemeSetting` 深浅色与透明画布）、1 格细线（`─`/`│`）、顶栏高亮下划线导航、底栏 toast、右侧分区 inspector 卡片与鼠标点击区域。内建**一键隐私遮罩模式**（遮罩 IP、域名、端口、订阅链接与联系方式），供 `sbc` 与 `v0.11.0` `sbm` TUI 共用。
- **`sbc` 现代 TUI 与 `ipcheck.ing` 风格诊断**：基于 [diagnostic.rs](../crates/sbc-core/src/diagnostic.rs) 已有探测数据重构诊断界面，以结构化卡片呈现出口 IPv4/IPv6、国家/城市、ISP/ASN、多站点延迟色阶矩阵与下载吞吐可视化，同时统一换肤 `v0.7.0` 的首页更新提示条与进度展示。
- **展示层脱敏与管理员联系方式**：在 [config.rs](../crates/sbm/src/config.rs) 的 `portal.contact` 新增可选极简纯文本字段（1–2 行，受益于 `v0.8.0` 的原始 YAML 回滚补丁并配合 `Option` + `skip_serializing_if`），遵循声明式敏感配置边界（存 `inventory.sops.yaml` → `runtime.yaml` → `Envelope` 可选字段，不进 `sbm.db`）；Rust 层以 `Secret<String>` 脱敏，变更不影响 `sing-box` 合成配置与客户端运行指纹。仅向已鉴权订阅者展示（Web 门户 [sbm-web](../crates/sbm-web/src/lib.rs) 默认折叠/点开查看，`sbc` TUI 在帮助与异常区按需展示）；`sbm check` 及常规配置类 CLI 输出默认收口服务器真实 IP/端口/域名（排障时通过显式 `--reveal` 展开），`v0.9.0` 观测查询命令继续默认明文来源 IP 并提供 `--redact`（[README.md](../README.md) 的 SOPS 优先引导作为配套文档一并同步，不单列发版门禁）。

---

## 5. v0.11.0 · `sbm` 共享运维层、运维 TUI 与运维端安装/自升级（草案）

**TL;DR：** 管理员可以在现代 `sbm` TUI 中管理账户、查看设备分布和门户部署（分清哪些变更已保存、哪些节点已确认生效），并可通过独立安装脚本与 `sbm upgrade` 在运维机上安全安装和自升级 `sbm`。

> 交互原型见[原型走查](tui-preview.md)。直接复用 `v0.8.0` 的稳定 `account_id` 与拆薄后的 `cmd/` 结构、`v0.9.0` 的自报安装实例/客户端线索、代理来源 IP 客观统计与本机离线 GeoIP 丰富，以及 `v0.10.0` 的共享 `sbm-ui`（含隐私遮罩）。CLI 和 TUI 调用同一运维层，允许向后兼容地扩展 SSH JSON，不引入常驻集群控制器或节点 agent，部署与回滚仍只针对 `portal.node`。

### PR 1 · 共享运维层与向后兼容的 SSH JSON

从 [main.rs](../crates/sbm/src/main.rs) / `cmd/` 抽离 CLI / TUI 共用的查询、变更和核实操作，复用 [ssh.rs](../crates/sbm/src/ssh.rs)、[store.rs](../crates/sbm/src/store.rs) 和 [sync.rs](../crates/sbm/src/sync.rs)。UI 负责交互，不直接拼接远端命令或解析人类可读输出。

- **条件写入**：编辑开始时记录稳定账户身份和原策略。提交时在同一个 SQLite `IMMEDIATE` 事务内核对身份、原策略和目标约束，再写入。账户被删后同名重建或策略已变时拒绝覆盖，保留草稿供重新比较。保存前单独读取不能代替事务检查。
- **可核实的生效状态**：分别报告门户保存结果、各节点同步结果和最后确认生效的策略。节点只有在应用并验证服务后才能确认对应版本。超时是未知，不是停服或成功。撤权未确认时明确提示访问可能仍有效；重开 TUI 后仍能通过持久化记录或重新比对发现差异，并可主动核实、补同步。
- **兼容与保密**：保留旧调用和 CLI 输出；新调用先确认能力。旧端不支持条件写入时禁用依赖该保证的保存，不静默退化为覆盖；无法证明生效时显示未知。核实标识不得暴露凭据。秘密不进入列表、历史、错误、快照或日志。
- **运维端工具一键安装与自升级**：提供独立于 Web Portal 的 POSIX 安装脚本 `install-sbm.sh`（随 GitHub Release 与 `SHA256SUMS` 一并发布，Web 门户继续坚持零 `/admin/`、零管理员角色）及 `sbm upgrade` 原位原子自升级。保持 `linux-amd64` 单目标，仅管理纯二进制并严格校验 `SHA256SUMS`，不触碰凭据与配置（继续由 `sbm config use` 与 `chezmoi`/`sops` 管理）；`sbm upgrade` 内建安全红线，检测到 VPS 托管路径（如 `/usr/local/bin/sbm` 或服务态运行环境）时明确拒绝执行，避免绕过 `sbm deploy`/`rollback` 代次管理。

**验收**：隔离测试并发编辑、删除重建、旧端能力不足、保存成功但部分节点离线、撤权后重开 TUI、失序响应、恢复后补同步、脱敏，以及 `install-sbm.sh` 校验失败拒绝安装与 `sbm upgrade` 拒绝在 VPS 托管路径执行。不要用真实 VPS 验证。

### PR 2 · 节点与账户 TUI

基于 `v0.10.0` 升级后的 [sbm-ui](../crates/sbm-ui/src/tui.rs) 与[运维原型](../crates/sbm-ui/examples/tui-preview/operator.rs) 落地交互界面。绘制不做 I/O；异步结果绑定目标和请求代次，不接受旧任务覆盖新结果。

- 总览默认只标异常与未知，`v` 展开健康、版本和同步列。预览节点角色、状态、版本、同步与授权账户数。限制并发 SSH，慢节点不阻塞全表；保留最后成功观测及时间，标明过期和当前错误。
- `→`/`l`、`Space` 或 `Enter` 从节点进入授权账户列表，再进入账户全局详情；`a` 直接查看全部账户。账户详情直接集成 `v0.9.0` 的自报安装实例/客户端线索、数据面来源 IP/15 分钟单桶多样性与本机离线 GeoIP 地区，明确标注全局用量、来源覆盖节点与策略确认范围。
- `e` 原地编辑授权，优先定位来路节点，`Space` 切换、`Enter` 一次保存。至少保留一个有效授权节点，禁止把空勾选序列化为“授权全部”。未保存返回默认继续编辑。
- 按稳定账户身份保存。撤销来路节点授权后返回列表选下一行，无下一行选上一行，空列表不自动打开其他账户。支持创建、启停、选线策略、订阅链接和二维码按需展示、用量与连接查看、同步排查及一键隐私遮罩。

**验收**：中英文、宽窄屏、无色、隐私遮罩、键盘回退、草稿冲突、空列表、过期观测、秘密按需展示与脱敏。

### PR 3 · 门户部署与回滚 TUI

为 [deploy.rs](../crates/sbm/src/deploy.rs) 和 [rollback.rs](../crates/sbm/src/rollback.rs) 提供结构化步骤进度，保持 CLI 输出兼容。普通节点保留菜单项并注明限制，执行层同样拒绝非 `portal.node` 目标，不做批量部署。

- 展示目标节点、当前和目标代次及版本，默认取消。明确确认后进入进度详情；`Esc` 返回总览不取消任务，可再次查看。
- SSH 断线后先用 `list_remote_generations` 只读核实目标代次及当前指向，再核实服务健康和实际运行版本。代次存在不等于部署成功。证据不足或已被其他部署替代时如实显示，不盲目重放写操作。

**验收**：覆盖误选普通节点、默认取消、离开后重进、切换前后断线、指针已切但服务不健康，以及并发部署改变当前代次。

---

## 6. 延后与后续议题

- **macOS `.app` bundle、原生通知中心、轻量系统托盘与商业签名扩展**：在需要 macOS 原生桌面通知（`UNUserNotificationCenter`）、菜单栏/系统托盘（如独立 `tray-icon` crate）或具备 Apple Developer ID / Notarization 与 Windows Authenticode 证书时，再引入 macOS `.app` bundle、跨端托盘快捷控制与预留的 CI 商业签名挂钩，并按需扩展 `windows-arm64` 原生构建。
- **客户端不可变对象安全 GC**：为 `store/<sha256>/sing-box` 与 `rules/<sha256>.srs` 设计不误删已提交状态、运行实例或 Linux TUN 特权快照引用对象的安全回收策略。
- **本机 GeoIP 路径持久化与可选在线查询**：若高频使用离线 MMDB，再于 `v0.9.0` 之后将 `OperatorConfig` 升级为原子读-改-写以持久化默认 `.mmdb` 路径；如需在线查询另立专题评估隐私与缓存边界。
- **非 `portal.node` 远端部署与批量编排**：如有实际多节点发布需求，另立专题评估，不纳入 `v0.11.0` 门禁。
