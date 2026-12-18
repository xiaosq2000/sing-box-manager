# sing-box-manager 未来路线图

> 2026-12-18 · 基线 `v0.5.1`。本文是未来版本的统一规划文档，不是已发布功能清单。每个小版本只聚焦一个用户可见主题，按顺序推进。

## 1. 版本总览与依赖顺序

| 优先级 | 版本     | 单一主题                                         | TL;DR                                                                                 | 排期依据                                                                      |
| ------ | -------- | ------------------------------------------------ | ------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| P0     | `v0.6.0` | 现代更新提醒与安全自动更新                       | `sbc` 后台静默预检并在空闲时自动升级；持续活跃时以桌面、终端和 TUI 现代提醒一键秒切。 | 存量用户停在 `<= v0.5.1`，此版先行后全员只需最后手动升一次，后续自动收敛。    |
| P1     | `v0.7.0` | 全端设备、版本与来源 IP 可观测                   | 管理员可按账户或全局查询设备类型/名、安装版本、运行模式及来源 IP/地区。               | 借 `v0.6.0` 自动更新迅速收齐精准版本与共享排查数据，为 `sbm` TUI 备好数据源。 |
| P2     | `v0.8.0` | `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏 | `sbc` TUI 升级为细线语义风格与 `ipcheck.ing` 风格诊断，支持保密联系方式与隐私遮罩。   | 先沉淀共享 `sbm-ui` 设计系统与隐私遮罩，避免 `v0.9.0` `sbm` TUI 返工。        |
| P3     | `v0.9.0` | `sbm` 共享运维层与运维 TUI                       | 管理员可在现代 `sbm` TUI 中安全管理账户、查看设备分布，并执行门户部署与回滚。         | 直接复用 `v0.8.0` `sbm-ui` 与 `v0.7.0` 设备可观测数据，一次成形。             |

## 2. 敏感配置与凭据分层边界

项目严格区分三类敏感资产，不再将含真实节点拓扑的 `inventory` 称为“零秘密”：

| 资产层级             | 特征                     | 典型字段                                                                            | 存储与权限                                                                               | 变更方式                                          |
| -------------------- | ------------------------ | ----------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------- |
| 声明式敏感配置       | 人类编写、低频、需版本化 | 节点 IP/域名、协议端口、`portal.host`、`portal.https.email`、`portal.contact`、路由 | 本地推荐 `inventory.sops.yaml`（SOPS + Age 加密）→ VPS `runtime.yaml`（`0640 root:sbm`） | `sops` 编辑 + `sbm deploy`（随 `dep-<seq>` 回滚） |
| 服务端动态凭据与状态 | 机器生成、高熵、高频变动 | 账户、`subscription_token`、协议密码、`node_secrets`、流量统计、设备观测表          | 仅存 VPS `sbm.db`（SQLite WAL，`0600 sbm:sbm`），永不进 YAML 或 Git                      | SSH CLI 或 `v0.9.0` 运维 TUI                      |
| 离线根信任私钥       | 供应链与解密根信任       | Ed25519 manifest 签名种子、Age 私钥                                                 | 仅存本地 `~/.config/sbm/signing.key(.sops)`（`0600`），永不上 VPS                        | 本地离线管理（`sbm key init`）                    |

展示与日志层遵守最小暴露：敏感字段用 `Secret<T>` 包装，不入日志与默认 JSON 导出；CLI 摘要与 TUI 隐私遮罩解耦“运行需要”与“屏幕展示”。

---

## 3. v0.6.0 · 现代更新提醒与安全自动更新（当前推进）

**TL;DR：** `sbc` 在后台完成验签预检并在空闲时自动升级；若设备持续活跃，则通过桌面、终端和 TUI 现代提醒让用户一键秒切。

### 目标与边界

- 复用 `v0.5.0` 已落地的 Ed25519 签名清单、不可变 `store/<sha256>/sing-box`、`rules/<sha256>.srs` 与候选子进程离线 `sing-box check`，不引入独立启动器或外部自动更新守护进程。
- **永不强断活跃连接**：自动切换只发生在低活跃空闲窗口或下次服务启动；连续 24h 未等到空闲时转为高可见度提醒，由用户一键立刻应用已预检的快照。
- Linux TUN 保持特权隔离：后台自动更新只更新用户态 `sbc` 与内核并标记 `tun_update_available`，绝不静默调用 `sudo`。Windows 沿用既有自替换边界，不为此新增启动器。

### PR 1 · 清单摘要与两阶段自动更新引擎

在 [sbm-model](../crates/sbm-model/src/lib.rs)、[release.rs](../crates/sbm/src/release.rs)、[storage.rs](../crates/sbc-core/src/storage.rs)、[update/plan.rs](../crates/sbc-core/src/update/plan.rs)、[update/executor.rs](../crates/sbc-core/src/update/executor.rs) 和 [supervisor.rs](../crates/sbc-core/src/supervisor.rs) 中完成协议微扩展、预检落盘与空闲切换决策。

- **清单摘要**：`ClientManifest` 新增可选向后兼容字段 `release_summary`（限单行短文本，`#[serde(default, skip_serializing_if = "Option::is_none")]`），由 `sbm release` 可选注入。旧客户端自动忽略；摘要不参与信任或版本比较，展示前经 `safe_text` 清洗。
- **调度模式**：`UpgradeMode` 扩展为 `off | check | auto`（CLI `sbc config schedule upgrade <off|check|auto>`）。新安装默认 `auto`；从 `v0.5.x` 迁移时，显式 `off` 保持 `off`，未显式关闭的默认 `check` 一次迁移至 `auto`（用户再次设置 `check` 时持久化锁定，不再重复迁移）。
- **第一阶段（后台静默预检）**：`sbc run` 在 `auto` 模式下检测到新版后，获取签名清单与缺失制品，完成 Ed25519 验签、归档/可执行文件 SHA-256 校验，以及候选 `sbc` 只读离线配置合成与 `sing-box check`。预检通过后将 `staged_upgrade`（目标版本、摘要、候选摘要、预检时间与失败退避状态）原子写入 `state.json`，不触碰运行中服务。
- **第二阶段（空闲安全切换）**：`supervisor` 结合 [clash.rs](../crates/sbc-core/src/clash.rs) 的活跃连接与吞吐采样判断空闲窗口（零活跃连接或持续低于阈值若干分钟），或在下次服务启动/`sbc on` 时持 `sbc.lock` 提交并切换。切换成功后清除 `staged_upgrade` 并记录待展示的“已完成更新”通知标记；若连续 24h 始终未等到空闲，则标记 `escalated_at` 升级为高可见度提醒。
- **失败隔离与退避**：下载、验签、候选检查或切换失败均保留当前运行快照，按版本记录指数退避避免热循环，并退回提醒状态供手动 `sbc upgrade` 排查。

**验收**：计划表驱动测试 + [refresh_tests.rs](../crates/sbc/src/commands/refresh_tests.rs) + [e2e_lifecycle.rs](../crates/sbc/tests/e2e_lifecycle.rs)，覆盖 `off`/`check`/`auto` 迁移、后台预检零中断、空闲自动切换、持续活跃 24h 转提醒（零强断）、损坏候选回退、重复启动幂等、Linux TUN 仅更用户态及旧客户端解析含 `release_summary` 清单。

### PR 2 · 三端现代更新提醒与一键秒升

在 [storage.rs](../crates/sbc-core/src/storage.rs)、[shell.rs](../crates/sbc-core/src/shell.rs)、[fast_path.rs](../crates/sbc/src/fast_path.rs)、[commands.rs](../crates/sbc/src/commands.rs) 与 [tui/render.rs](../crates/sbc/src/tui/render.rs)、[tui/app.rs](../crates/sbc/src/tui/app.rs) 中落地统一提醒状态与三端触达。

- **统一频控与去重**：在 `state.json` 记录提醒游标（已通知版本、上次终端提示时间、已完成自动更新提示标记），确保同版本系统通知只弹一次、终端卡片 24h 内最多展示一次，不刷屏。
- **TUI 首页醒目提示 + 一键升级**：当存在 `staged_upgrade` 或 `pending_upgrade` 时，在 `sbc` TUI 首页显眼位置展示版本变化（如 `v0.5.1 → v0.6.0`）、可选 `release_summary` 与就绪状态，提供一键快捷键直接触发升级并复用 [progress.rs](../crates/sbm-ui/src/progress.rs) 显示平滑进度（已预检时秒级提交切换）。
- **终端 CLI 美化卡片**：在 bash、zsh 和 Windows PowerShell 的交互式终端调用（含 `sbc init` 与常用交互命令）输出紧凑美化提示卡片（含版本对比、摘要与 `sbc upgrade` 指令）。非 TTY、`--json`、管道输出和 `sbc init` 的 stdout 保持纯净，遵守 `NO_COLOR`。
- **系统原生桌面通知**：三端原生尽力投递（macOS 通知中心、Windows Toast、Linux D-Bus/`notify-send`），覆盖三种场景：自动更新完成通知、24h 未空闲的就绪一键升级提醒、`check` 模式新版本提醒。无桌面会话、SSH 或通知服务不可用时静默降级，绝不阻断或拖慢代理主路径。

**验收**：覆盖中英文、宽窄屏、无色、`--json`/非 TTY 静默、24h 终端限频、单版本桌面通知去重、已预检一键秒升与未预检完整下载进度、以及无头 Linux 静默降级。

### 合并与发版门禁

- 每个 PR 通过 `SBM_REQUIRE_SING_BOX=1 pixi run check`、`ci.yml` 与三端 `sbc.yml`；涉及发布二进制时加跑 `pixi run check-cross-rust`。
- 两个 PR 合并后触发 `sbc.yml` 的 `e2e-tun` Linux TUN QEMU VM 验收，隔离验证 `v0.5.1 → v0.6.0-rc.1` 升级、空闲自动切换与 Linux TUN `tun_update_available` 行为。RC 不推生产门户。
- 正式发版与生产部署需单独授权；先对门户执行 `--dry-run`，保留 `v0.5.1` 代次供 `sbm rollback`。

---

## 4. v0.7.0 · 全端设备、版本与来源 IP 可观测（草案）

**TL;DR：** 管理员可按账户或全局查询每台设备的类型、名称、安装版本、运行模式及最近来源 IP/地区，及时掌握版本收敛与异常共享。

- **客户端上报（保持严格 `GET`-only）**：[transport.rs](../crates/sbc-core/src/portal/transport.rs) 在现有 `GET /sub/{token}?format=sbc` 和 `GET /sub/{token}/files/manifest.json` 请求头中附带持久化随机 `device_id`、可读 `device_name`（默认 hostname，支持 `sbc config` 改名或匿名）、OS/arch、`sbc_version`、`sing_box_version` 与 `capture_mode`。移动端从 `GET /sub/{token}` 的 `User-Agent` 解析客户端类型（SFI / SFA / SFM 等）与版本；未升级老版 `sbc` 记为 `sbc-legacy` 占位，升级后自动补齐。
- **服务端采集与安全边界**：[server.rs](../crates/sbm/src/server.rs) 维持零 `POST` 写路由；仅在已鉴权的 `GET /sub/{token}*` 上限流写入 [store.rs](../crates/sbm/src/store.rs) 新增的 `account_devices` 表（单账户设备数封顶 + 过期清理，防滥用撑爆 SQLite）。真实来源 IP 从 TLS 连接对端 `ConnectInfo<SocketAddr>` 获取，不信任可伪造的 `X-Forwarded-For`。
- **地区解析与查询入口**：门户热路径不发起任何外部 GeoIP 请求；地区/ASN 在管理员查询侧按需解析并缓存（支持可选本地离线库）。新增 `sbm devices` 与 `sbm account devices <user>`（含 `--json`），标注多 IP/多地区异常共享线索，供 `v0.9.0` 运维 TUI 直接复用。

---

## 5. v0.8.0 · `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏（草案）

**TL;DR：** `sbc` TUI 升级为对齐 dotfiles 的细线语义风格与 `ipcheck.ing` 风格诊断仪表盘，并补齐保密联系方式、TUI 一键隐私遮罩与 SOPS 优先的敏感配置规范。

- **共享 `sbm-ui` 视觉系统**：重写 [sbm-ui/src/tui.rs](../crates/sbm-ui/src/tui.rs) 视觉原语，对齐 dotfiles 风格：4 级对比度字体层次（`fg_bright > fg > fg_muted > rule`）、完整语义色板（`primary / accent / ok / warn / error / surface`，真正接通 `ThemeSetting` 深浅色与透明画布）、1 格细线（`─`/`│`）、顶栏高亮下划线导航、底栏 toast、右侧分区 inspector 卡片与鼠标点击区域。内建**一键隐私遮罩模式**（遮罩 IP、域名、端口、订阅链接与联系方式），供 `sbc` 与 `v0.9.0` `sbm` TUI 共用。
- **`sbc` 现代 TUI 与 `ipcheck.ing` 风格诊断**：基于 [diagnostic.rs](../crates/sbc-core/src/diagnostic.rs) 已有探测数据重构诊断界面，以结构化卡片呈现出口 IPv4/IPv6、国家/城市、ISP/ASN、多站点延迟色阶矩阵与下载吞吐可视化，同时统一换肤 `v0.6.0` 的首页更新提示条与进度展示。
- **管理员联系方式**：在 [config.rs](../crates/sbm/src/config.rs) 的 `portal.contact` 新增可选极简纯文本字段（1–2 行），遵循声明式敏感配置边界（存 `inventory.sops.yaml` → `runtime.yaml` → `Envelope` 可选字段，不进 `sbm.db`）；Rust 层以 `Secret<String>` 脱敏，变更不触发 `sing-box` 重启。仅向已鉴权订阅者展示：Web 门户（[sbm-web](../crates/sbm-web/src/lib.rs)）默认折叠/点开查看防截屏泄露，`sbc` TUI 在帮助/关于与连接或升级异常区按需展示。
- **SOPS 优先与 CLI 输出脱敏**：更新 [README.md](../README.md) 与引导文案，明确推荐 `inventory.sops.yaml`；`sbm check` 及常规 CLI 输出默认收口真实 IP/端口/域名，需排查时通过显式 `--reveal` 展开。

---

## 6. v0.9.0 · `sbm` 共享运维层与运维 TUI（草案）

**TL;DR：** 管理员可以在现代 `sbm` TUI 中管理账户、查看设备分布和门户部署，并分清哪些变更已经保存、哪些节点已确认生效。

> 交互原型见[原型走查](tui-preview.md)。复用 `v0.8.0` 的共享 `sbm-ui`（含隐私遮罩）与 `v0.7.0` 的设备/版本/IP 数据。CLI 和 TUI 调用同一运维层，允许向后兼容地扩展 SSH JSON，不引入常驻集群控制器或节点 agent，部署与回滚仍只针对 `portal.node`。

### PR 1 · 共享运维层与向后兼容的 SSH JSON

从 [main.rs](../crates/sbm/src/main.rs) 抽离 CLI / TUI 共用的查询、变更和核实操作，复用 [ssh.rs](../crates/sbm/src/ssh.rs)、[store.rs](../crates/sbm/src/store.rs) 和 [sync.rs](../crates/sbm/src/sync.rs)。UI 负责交互，不直接拼接远端命令或解析人类可读输出。

- **条件写入**：编辑开始时记录稳定账户身份和原策略。提交时在同一个 SQLite `IMMEDIATE` 事务内核对身份、原策略和目标约束，再写入。账户被删后同名重建或策略已变时拒绝覆盖，保留草稿供重新比较。保存前单独读取不能代替事务检查。
- **可核实的生效状态**：分别报告门户保存结果、各节点同步结果和最后确认生效的策略。节点只有在应用并验证服务后才能确认对应版本。超时是未知，不是停服或成功。撤权未确认时明确提示访问可能仍有效；重开 TUI 后仍能通过持久化记录或重新比对发现差异，并可主动核实、补同步。
- **兼容与保密**：保留旧调用和 CLI 输出；新调用先确认能力。旧端不支持条件写入时禁用依赖该保证的保存，不静默退化为覆盖；无法证明生效时显示未知。核实标识不得暴露凭据。秘密不进入列表、历史、错误、快照或日志。

**验收**：隔离测试并发编辑、删除重建、旧端能力不足、保存成功但部分节点离线、撤权后重开 TUI、失序响应、恢复后补同步及脱敏。不要用真实 VPS 验证。

### PR 2 · 节点与账户 TUI

基于 `v0.8.0` 升级后的 [sbm-ui](../crates/sbm-ui/src/tui.rs) 与[运维原型](../crates/sbm-ui/examples/tui-preview/operator.rs) 落地交互界面。绘制不做 I/O；异步结果绑定目标和请求代次，不接受旧任务覆盖新结果。

- 总览默认只标异常与未知，`v` 展开健康、版本和同步列。预览节点角色、状态、版本、同步与授权账户数。限制并发 SSH，慢节点不阻塞全表；保留最后成功观测及时间，标明过期和当前错误。
- `→`/`l`、`Space` 或 `Enter` 从节点进入授权账户列表，再进入账户全局详情；`a` 直接查看全部账户。账户详情直接集成 `v0.7.0` 的设备类型/名、安装版本与来源 IP/地区，明确标注全局用量、连接与变更范围。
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

- **客户端不可变对象安全 GC**：为 `store/<sha256>/sing-box` 与 `rules/<sha256>.srs` 设计不误删已提交状态、运行实例或 Linux TUN 特权快照引用对象的安全回收策略。
- **协议 v1 兼容字段退役**：待 `v0.7.0` 全端版本观测确认 `v0.4.x` 等旧客户端兼容窗口彻底归零后，再清理门户响应与本地状态中的历史兼容字段。
- **非 `portal.node` 远端部署与批量编排**：如有实际多节点发布需求，另立专题评估，不纳入 `v0.9.0` 门禁。
