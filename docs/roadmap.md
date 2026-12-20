# sing-box-manager 未来路线图

> 2026-12-19 · 基线 `v0.6.0`（已落地三端原生工具链构建、签名归档分发、`crates/sbc-platform` 宿主层与 Windows 无窗交互会话宿主；生产门户可待 `v0.7.0` 就绪后统一通知 `v0.5.x` 用户一次性迁移）。本文是未来版本的统一规划文档，不是已发布功能清单。每个小版本只聚焦一个用户可见主题，按顺序推进。

## 1. 版本总览与依赖顺序

| 优先级 | 版本      | 单一主题                                         | TL;DR                                                                                                                               | 排期依据                                                                |
| ------ | --------- | ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| P0     | `v0.7.0`  | 原生新版提醒与手动升级                           | Linux 与 Windows 不打开终端即可收到原生桌面提醒，确认后才下载升级，三端补齐终端与 TUI 入口，并清除 Windows 运行态 PowerShell 依赖。 | 直接建立在 `v0.6.0` 宿主层之上；就绪后可通知 `v0.5.x` 旧用户一次迁移。  |
| P1     | `v0.8.0`  | 全端设备、版本与来源 IP 可观测                   | 管理员可按账户或全局查询设备类型/名、安装版本、运行模式及来源 IP/地区。                                                             | 兼容仍在使用的旧客户端，为 `sbm` TUI 提供设备与版本观测数据。           |
| P2     | `v0.9.0`  | `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏 | `sbc` TUI 升级为细线语义风格与 `ipcheck.ing` 风格诊断，支持保密联系方式与隐私遮罩。                                                 | 先沉淀共享 `sbm-ui` 设计系统与隐私遮罩，避免 `v0.10.0` `sbm` TUI 返工。 |
| P3     | `v0.10.0` | `sbm` 共享运维层与运维 TUI                       | 管理员可在现代 `sbm` TUI 中安全管理账户、查看设备分布，并执行门户部署与回滚。                                                       | 直接复用 `v0.9.0` `sbm-ui` 与 `v0.8.0` 设备可观测数据，一次成形。       |

## 2. 敏感配置与凭据分层边界

项目严格区分三类敏感资产，不再将含真实节点拓扑的 `inventory` 称为“零秘密”：

| 资产层级             | 特征                     | 典型字段                                                                            | 存储与权限                                                                               | 变更方式                                          |
| -------------------- | ------------------------ | ----------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------- |
| 声明式敏感配置       | 人类编写、低频、需版本化 | 节点 IP/域名、协议端口、`portal.host`、`portal.https.email`、`portal.contact`、路由 | 本地推荐 `inventory.sops.yaml`（SOPS + Age 加密）→ VPS `runtime.yaml`（`0640 root:sbm`） | `sops` 编辑 + `sbm deploy`（随 `dep-<seq>` 回滚） |
| 服务端动态凭据与状态 | 机器生成、高熵、高频变动 | 账户、`subscription_token`、协议密码、`node_secrets`、流量统计、设备观测表          | 仅存 VPS `sbm.db`（SQLite WAL，`0600 sbm:sbm`），永不进 YAML 或 Git                      | SSH CLI 或 `v0.10.0` 运维 TUI                     |
| 离线根信任私钥       | 供应链与解密根信任       | Ed25519 manifest 签名种子、Age 私钥                                                 | 仅存本地 `~/.config/sbm/signing.key(.sops)`（`0600`），永不上 VPS                        | 本地离线管理（`sbm key init`）                    |

展示与日志层遵守最小暴露：敏感字段用 `Secret<T>` 包装，不入日志与默认 JSON 导出；CLI 摘要与 TUI 隐私遮罩解耦“运行需要”与“屏幕展示”。

---

## 3. v0.7.0 · 原生新版提醒与手动升级（当前推进）

**TL;DR：** Linux 与 Windows 的交互式桌面无需打开终端即可收到原生新版提醒，三端终端和 TUI 提供轻量更新提示与一键升级入口；只有执行 `sbc upgrade` 或在 TUI 确认后才下载软件并尝试切换，升级时连接可能短暂中断。

### 架构原则与用户契约

- **严格分离四件事**：把「发现更新（`state.pending_upgrade`）」「提醒过用户（独立轻量回执）」「用户同意升级（显式重新检查并安装）」与「升级已生效（磁盘/服务/TUN/进程版本）」拆开，**绝不把可丢失的提醒时间戳写回 `state.json`**，消除后台提醒与前台持 `sbc.lock` 停服/升级之间的死锁环路。
- **平台能力与依赖边界**：保持 `sbc-core` 零平台依赖回边（在 [workspace_policy.rs](../xtask/tests/workspace_policy.rs) 补充显式禁止 `sbc-core` 依赖 `windows` 与 `zbus`）。仅在 `crates/sbc-platform` 内引入 Linux-only `zbus` 与 Windows-only `windows` crate；`windows-sys` 继续负责既有 Win32（注册表、WinInet、Job Object、WTS、Token SID），`windows` 负责 COM 与 WinRT，不重写已稳定的 [win32.rs](../crates/sbc-platform/src/windows/win32.rs)。**macOS 本版不做桌面弹窗**（不走体验粗糙且不可查权限的 `osascript`），平台层返回静默跳过，待未来签名 `.app` bundle 再接入 `UNUserNotificationCenter`；macOS 本版完整提供终端 24h 提示与 TUI 首页升级入口。
- **定时检查与手动升级行为**：沿用 `sbc config schedule upgrade off|check`（默认 `check`，24h ±10% 抖动）。`off` 关闭定时检查、桌面推送、终端被动提示与 TUI 首页主动宣传，不禁止手动 `sbc upgrade`、`sbc status` 或 TUI 按 `u`/菜单手动检查升级。`sbc off` 期间不做后台检查，恢复时补做已到期检查。后台检查只拉取并验签清单，零下载、零预检、零切换。用户确认后经统一入口复用 `v0.6.0` 归档升级流程，重新验签后下载、校验、离线预检并切换；Linux TUN 仍保留 `tun_update_available`，不静默提权。
- **语言策略**：桌面通知与终端主动提示自动跟随系统 Locale（Unix 按非空优先级读 `LC_ALL`/`LC_MESSAGES`/`LANGUAGE`/`LANG`，Windows 读 `GetUserDefaultUILanguage` 主语言 ID；`zh*` 用中文，其余英文，不新增 `config.toml` 配置项）。常规 CLI 输出保持英文，TUI 保持默认中文与 `L` 键切换。

### PR 1 · 检查结果结构化、独立提醒回执与生产组装

- **结构化检查结果**：将 [executor.rs](../crates/sbc-core/src/update/executor.rs) 的 `scheduled()` 返回类型从模糊的 `Tick` 改为显式枚举（区分 `Busy`、`Skipped`、`Refreshed { rules_not_updated }`、`Checked(Option<UpgradeNotice>)`），直接复用现有 `UpgradeNotice`（不另造重复目标类型，不依赖 `checked_at` 或 `CommitState` 是否发生推断成功，且历史 `pending_activation_retry` 不得把本次签名升级检查误判为失败）。
- **独立提醒回执与并发去重**：在安装私有目录为桌面（7 × 24h）和终端（24h）建立独立于 `state.json` 的轻量回执（`0600`，不存 URL/账户/正文）与各自稳定的 `.lock` 文件（非阻塞 `try_acquire`，绝不与 `sbc.lock` 嵌套，未安装或卸载期间不复活目录）：
  - **桌面回执**：键为当前链接作用域与完整 `(sbc_version, sing_box_version)` 组合，按连续待升级期间去重（撤回后同版再现视作新发现）；首次发现或组合变化立即尝试，同组合自上次 `Accepted` 满 `604800s` 后的下一次成功检查再试；检查失败、无更新或 `UpgradeMode::Off` 均静默；跨重启保留，记录损坏或时钟异常不可导致永久失效或重复轰炸。
  - **终端回执**：单安装共享 `86400s` 窗口，跨 shell 与交互 CLI，不因换目标穿透，不影响桌面、`sbc status` 或 TUI。
- **生产组装与统一升级入口**：将 [supervisor.rs](../crates/sbc-core/src/supervisor.rs) 中的 `UpdateMaintenance` 生产装配移至 [sbc-platform/src/runtime.rs](../crates/sbc-platform/src/runtime.rs)，在 `sbc.lock` 释放后按策略调用平台通知适配器（通知忙、超时、禁用或写回执失败均不触发 15s `Busy` 重拉清单）。统一 [commands.rs](../crates/sbc/src/commands.rs) 与 [tui/mod.rs](../crates/sbc/src/tui/mod.rs) 的单一 `perform_upgrade(storage, progress)` 入口，移除 CLI 专属 `register_toast()?` 导致已提交升级报错的隐患，将 Windows 身份注册/清理收拢回 `sbc-platform`。更新 [workspace_policy.rs](../xtask/tests/workspace_policy.rs) 禁止 `sbc-core` 依赖 `windows` 与 `zbus`。

**验收**：在 `sbc-core` 与 [refresh_tests.rs](../crates/sbc/src/commands/refresh_tests.rs) 用假时钟和模拟投递覆盖单/双组件、同目标 `NoOp`、历史 `pending_activation_retry`、首次/重启/`604799s`/`604800s`、时钟回拨、`A → B → A` 撤回再现、验签失败、关闭检查、忙锁、并发升级与双 TUN timer 不双发，确保检查零制品下载与零激活。

### PR 2 · 原生后台桌面提醒（Linux `zbus` + Windows WinRT Toast，macOS 静默跳过）

统一纯文本通知文案（仅列有更新组件，版本文本清洗限长，无按钮/回调、无账户/节点/订阅信息），例如：

> sbc 有新版：sbc 0.7.1、sing-box 1.14.4。请在终端运行 `sbc upgrade`，升级时网络可能短暂中断。

- **Linux**：在 `crates/sbc-platform` 引入 Linux-only 纯 Rust `zbus`（`default-features = false, features = ["tokio"]`），通过会话总线调用 `org.freedesktop.Notifications.Notify`（覆盖连接/鉴权/调用/回复总超时，非零 `u32` 返回计 `Accepted`）。会话探测结合环境与标准 `$XDG_RUNTIME_DIR/bus`（无桌面会话或无通知守护进程时静默跳过），验证静态 musl、`cargo tree` 与 `--repro-check` 字节一致。
- **Windows**：通过微软官方 `windows` crate 调用原生 WinRT `ToastNotificationManager`（复用 `v0.6.0` 注册的 HKCU AUMID `io.sbc.client`，使用 `XmlDocument` DOM 文本节点零拼串），严格门控在当前进程 `DesktopSession::Interactive`（`WSF_VISIBLE`，不扩大到 `task_session()`，S4U 静默跳过）。遵循 24H2 实测规则：已知禁用直接跳过，仅首查精确 `0x80070490`（`ERROR_NOT_FOUND`）允许试发，`Show()` 成功且后查 `Setting == Enabled` 才记 `Accepted`。通过独立单在途 OS 线程 + `oneshot` 通道实现真超时隔离（线程内平衡 `RoInitialize`/`RoUninitialize`，超时即放弃，迟到线程不碰锁不写盘，未退出前不再派生新线程，不卡住停服）。`sbc uninstall` 停服后独立清理 `Software\Classes\AppUserModelId\io.sbc.client` 与 `Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\io.sbc.client` 两个叶键（仅卸载时删除、保护兄弟键、缺失幂等、权限错误可诊断）。
- **macOS**：编译期空实现直接返回 `Skipped`，不调用 `launchctl` 或 `osascript`。

**验收**：隔离测试阻塞/超时/禁用/失败/迟到线程不阻塞主锁与停服；Linux 隔离 session bus 假服务测试 + 真机隔离 `systemd --user` 实测（覆盖早启动与登录后启动、Wayland/D-Bus 实送达与无头降级）；`windows-latest` 交互会话 CI 验证 WinRT `Show()`、后查 `Setting == Enabled`、`ToastNotificationManager.History.GetHistory`、S4U/禁用跳过、归档升级后二次投递与卸载注册表双键清理。

### PR 3 · Windows Task Scheduler 全迁 COM 与原生 Token SID

将 [windows/service.rs](../crates/sbc-platform/src/windows/service.rs) 彻底迁出 `powershell.exe` 与 `schtasks.exe` 混合路径（独立可回滚 PR，卸载后的独立延迟自删除脚本 [install_ops.rs](../crates/sbc/src/install_ops.rs) 维持原样）：

- **Task Scheduler 全生命周期 COM 化**：使用 `windows` crate 的 `ITaskService` / `ITaskFolder` / `IRegisteredTask` 统一实现任务查询、XML 内存注册（`RegisterTask`，无需临时 UTF-16LE XML 文件与 BOM）、启停与删除；依据标准 `HRESULT`（而非英文文本匹配）执行 `InteractiveToken → S4U` 降级，根除中文 Windows 报错文本解析失效问题。
- **原生 Token SID 与严格所有权**：使用 Win32 `OpenProcessToken` + `GetTokenInformation(TokenUser)` + `ConvertSidToStringSidW` 替换 `detect_windows_user_id`（移除环境变量兜底）；保留任务 principal 账户名到 SID 解析、外来 SID 拒绝、`TASK_CREATE`/`TASK_UPDATE` 区分、`Queued`/`Running` 停服 + `proxy.lock` 释放 15s 双等语义，以及升级/卸载时清理历史 `tasks/sbc.xml`。
- **可测试边界**：以轻量 Windows 私有后端 trait 替代测试中的 PowerShell 字符串 mock，完整保留跨平台行为单测；COM 对象仅在调用线程内创建、使用与释放，不跨 `.await`。

**验收**：三端单测保留全部任务所有权、禁用状态、双释放等待与降级测试；`windows-latest` CI 完整跑通新装、升级、启停、重启、换链与卸载 E2E，运行态零 `powershell.exe` 与 `schtasks.exe` 调用。

### PR 4 · 终端 24h 主动提示与 TUI 首页升级入口

- **终端提示**：沿用 [shell.rs](../crates/sbc-core/src/shell.rs) 与 [fast_path.rs](../crates/sbc/src/fast_path.rs)，替换现有无节流 `printf`：`sbc init <bash|zsh>` 的 stdout 只输出纯脚本、零写入且不消耗次数；仅当已启用检查、存在 `pending_upgrade` 且只读预判 24h 回执已到期时，才在脚本交互分支（`case $- in *i*) [ -t 2 ] && ... ;; esac`）条件生成隐藏预 Tokio `_upgrade-hint` 调用（无更新或未到期零额外进程，失败不影响 `set -e`/`set -a` 与退出码）。全平台普通交互式 CLI 命令在 [main.rs](../crates/sbc/src/main.rs) 通过显式允许列表触发同一份 24h 限频提示（要求 `stdin`/`stdout`/`stderr` 均交互、非 `--json`、命令成功且进度行清理后输出 `stderr`），严格排除 `upgrade`/`status`/`tui`/`run`/`install`/`uninstall`/`version`/`init`/`env`/`completion`/`__complete`/内部命令与管道；遵守 `NO_COLOR`，不隐藏 `sbc status` 结果。
- **TUI 首页与进度**：在 [sbm-ui/src/tui.rs](../crates/sbm-ui/src/tui.rs) `Screen` 增加可选 1 行 `banner: Option<Row>`（同步更新 `sbm-ui/examples/tui-preview`），宽窄屏均显示在顶栏下方且不与 `warning`/`notice` 冲突（不提前做 `v0.9.0` 视觉重写）。`StatusSnapshot` 保持 `sbc_version` 为运行进程 `build_version()`，新增可空 `installed_sbc_version`（兼容既有 JSON）。首页持续展示可更新横幅（`UpgradeMode::Off` 或状态不可用时不宣传旧缓存）、底栏有更新时露出 `u 升级`；首页按 `u` 随时直达与菜单共用的[确认框](../crates/sbc/src/tui/app.rs)（默认取消，明确“上次检查：A → B；确认后重新检查并安装可用更新，连接可能短暂中断”，后台刷新若换链或状态变化重置为取消，兼容 `32×10` 窄屏）。升级期间通过 `watch` 槽位节流合并 `TransferEvent` 字节进度（终态沿可靠通道送达），按「磁盘提交 × 服务激活 × TUN 重应用 × 需重开 `sbc`」结构化展示结果；仅当 `sbc` 实际更新或磁盘版本高于运行版本时保留“请重新打开 `sbc`”横幅并隐藏过时更新横幅。

**验收**：PTY 下覆盖 Bash/Zsh、并发多窗格 + CLI、`86399s`/`86400s`、重定向/管道/`--json`/无色、`init` 与真实 shell 冷启动子进程数校验；TUI 覆盖中英文、无色、`32×10` 与 `76×15`、警告与横幅共存、鼠标坐标、取消零联网、刷新变链/变目标、下载重试、激活失败重试与升级后重开提示。

### 合并与发版门禁

- 每个实现 PR 通过 `SBM_REQUIRE_SING_BOX=1 pixi run check`、`ci.yml` 与 `sbc.yml`（Linux 补跑 `pixi run check-cross-rust` 验证静态 musl 与 `--repro-check`，涉及 macOS 或共用 CLI/TUI 路径按需加 `ci:macos`）。
- **跨版本回归**：保留真实 `v0.5.1` 迁移 E2E，并补充真实 `v0.6.0`（`aeac512`）→ `v0.7.0` 状态兼容与「首次投递 → 归档自升级 → 新宿主二次投递」链路测试。
- **三端验证**：Linux 完成隔离 session bus 单测、真实用户 `systemd --user` 桌面实测与手动 `e2e-tun` QEMU VM；Windows 由具备交互桌面会话能力的 `windows-latest` CI 完成 COM 任务生命周期 + WinRT Toast API/History + 升级续发 + 卸载清理全链路门禁（真机肉眼抽检视觉弹窗不阻塞发版，不将 History 等同于可见弹窗证明）；macOS 由 `macos-latest` 原生 CI 覆盖终端提示、TUI、`LaunchAgent`、`codesign --verify --strict` 与 `otool -L`。
- 正式 `v0.7.0` 仅发布 GitHub Release；生产门户 `sbm release`/`deploy`/`install`/`gc` 保持不动，需单独授权（就绪后可一并通知 `v0.5.x` 用户一次性重跑安装脚本迁移）。

---

## 4. v0.8.0 · 全端设备、版本与来源 IP 可观测（草案）

**TL;DR：** 管理员可按账户或全局查询每台设备的类型、名称、安装版本、运行模式及最近来源 IP/地区，及时掌握版本收敛与异常共享。

- **客户端上报（保持严格 `GET`-only）**：[transport.rs](../crates/sbc-core/src/portal/transport.rs) 在现有 `GET /sub/{token}?format=sbc` 和 `GET /sub/{token}/files/manifest.json` 请求头中附带持久化随机 `device_id`、可读 `device_name`（默认 hostname，支持 `sbc config` 改名或匿名）、OS/arch、`sbc_version`、`sing_box_version` 与 `capture_mode`。移动端从 `GET /sub/{token}` 的 `User-Agent` 解析客户端类型（SFI / SFA / SFM 等）与版本；未升级老版 `sbc` 记为 `sbc-legacy` 占位，升级后自动补齐。
- **服务端采集与安全边界**：[server.rs](../crates/sbm/src/server.rs) 维持零 `POST` 写路由；仅在已鉴权的 `GET /sub/{token}*` 上限流写入 [store.rs](../crates/sbm/src/store.rs) 新增的 `account_devices` 表（单账户设备数封顶 + 过期清理，防滥用撑爆 SQLite）。真实来源 IP 由 [tls.rs](../crates/sbm/src/tls.rs) 在自建 Hyper HTTP/1、HTTP/2 服务中注入 TLS 连接对端 `SocketAddr` 获取，不信任可伪造的 `X-Forwarded-For`。
- **地区解析与查询入口**：门户热路径不发起任何外部 GeoIP 请求；地区/ASN 在管理员查询侧按需解析并缓存（支持可选本地离线库）。新增 `sbm devices` 与 `sbm account devices <user>`（含 `--json`），标注多 IP/多地区异常共享线索，供 `v0.10.0` 运维 TUI 直接复用。

---

## 5. v0.9.0 · `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏（草案）

**TL;DR：** `sbc` TUI 升级为对齐 dotfiles 的细线语义风格与 `ipcheck.ing` 风格诊断仪表盘，并补齐共享隐私遮罩、默认输出脱敏与按需展示的管理员联系方式。

- **共享 `sbm-ui` 视觉系统**：重写 [sbm-ui/src/tui.rs](../crates/sbm-ui/src/tui.rs) 视觉原语，对齐 dotfiles 风格：4 级对比度字体层次（`fg_bright > fg > fg_muted > rule`）、完整语义色板（`primary / accent / ok / warn / error / surface`，真正接通 `ThemeSetting` 深浅色与透明画布）、1 格细线（`─`/`│`）、顶栏高亮下划线导航、底栏 toast、右侧分区 inspector 卡片与鼠标点击区域。内建**一键隐私遮罩模式**（遮罩 IP、域名、端口、订阅链接与联系方式），供 `sbc` 与 `v0.10.0` `sbm` TUI 共用。
- **`sbc` 现代 TUI 与 `ipcheck.ing` 风格诊断**：基于 [diagnostic.rs](../crates/sbc-core/src/diagnostic.rs) 已有探测数据重构诊断界面，以结构化卡片呈现出口 IPv4/IPv6、国家/城市、ISP/ASN、多站点延迟色阶矩阵与下载吞吐可视化，同时统一换肤 `v0.7.0` 的首页更新提示条与进度展示。
- **展示层脱敏与管理员联系方式**：在 [config.rs](../crates/sbm/src/config.rs) 的 `portal.contact` 新增可选极简纯文本字段（1–2 行），遵循声明式敏感配置边界（存 `inventory.sops.yaml` → `runtime.yaml` → `Envelope` 可选字段，不进 `sbm.db`）；Rust 层以 `Secret<String>` 脱敏，变更不触发 `sing-box` 重启。仅向已鉴权订阅者按需展示（Web 门户 [sbm-web](../crates/sbm-web/src/lib.rs) 默认折叠/点开查看，`sbc` TUI 在帮助与异常区按需展示）；`sbm check` 及常规 CLI 输出默认收口真实 IP/端口/域名，排障时通过显式 `--reveal` 展开（[README.md](../README.md) 的 SOPS 优先引导作为配套文档一并同步，不单列发版门禁）。

---

## 6. v0.10.0 · `sbm` 共享运维层与运维 TUI（草案）

**TL;DR：** 管理员可以在现代 `sbm` TUI 中管理账户、查看设备分布和门户部署，并分清哪些变更已经保存、哪些节点已确认生效。

> 交互原型见[原型走查](tui-preview.md)。复用 `v0.9.0` 的共享 `sbm-ui`（含隐私遮罩）与 `v0.8.0` 的设备/版本/IP 数据。CLI 和 TUI 调用同一运维层，允许向后兼容地扩展 SSH JSON，不引入常驻集群控制器或节点 agent，部署与回滚仍只针对 `portal.node`。

### PR 1 · 共享运维层与向后兼容的 SSH JSON

从 [main.rs](../crates/sbm/src/main.rs) 抽离 CLI / TUI 共用的查询、变更和核实操作，复用 [ssh.rs](../crates/sbm/src/ssh.rs)、[store.rs](../crates/sbm/src/store.rs) 和 [sync.rs](../crates/sbm/src/sync.rs)。UI 负责交互，不直接拼接远端命令或解析人类可读输出。

- **条件写入**：编辑开始时记录稳定账户身份和原策略。提交时在同一个 SQLite `IMMEDIATE` 事务内核对身份、原策略和目标约束，再写入。账户被删后同名重建或策略已变时拒绝覆盖，保留草稿供重新比较。保存前单独读取不能代替事务检查。
- **可核实的生效状态**：分别报告门户保存结果、各节点同步结果和最后确认生效的策略。节点只有在应用并验证服务后才能确认对应版本。超时是未知，不是停服或成功。撤权未确认时明确提示访问可能仍有效；重开 TUI 后仍能通过持久化记录或重新比对发现差异，并可主动核实、补同步。
- **兼容与保密**：保留旧调用和 CLI 输出；新调用先确认能力。旧端不支持条件写入时禁用依赖该保证的保存，不静默退化为覆盖；无法证明生效时显示未知。核实标识不得暴露凭据。秘密不进入列表、历史、错误、快照或日志。

**验收**：隔离测试并发编辑、删除重建、旧端能力不足、保存成功但部分节点离线、撤权后重开 TUI、失序响应、恢复后补同步及脱敏。不要用真实 VPS 验证。

### PR 2 · 节点与账户 TUI

基于 `v0.9.0` 升级后的 [sbm-ui](../crates/sbm-ui/src/tui.rs) 与[运维原型](../crates/sbm-ui/examples/tui-preview/operator.rs) 落地交互界面。绘制不做 I/O；异步结果绑定目标和请求代次，不接受旧任务覆盖新结果。

- 总览默认只标异常与未知，`v` 展开健康、版本和同步列。预览节点角色、状态、版本、同步与授权账户数。限制并发 SSH，慢节点不阻塞全表；保留最后成功观测及时间，标明过期和当前错误。
- `→`/`l`、`Space` 或 `Enter` 从节点进入授权账户列表，再进入账户全局详情；`a` 直接查看全部账户。账户详情直接集成 `v0.8.0` 的设备类型/名、安装版本与来源 IP/地区，明确标注全局用量、连接与变更范围。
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
- **历史协议兼容字段退役**：分别评估 `Envelope`、`ClientManifest` 与 `ReleaseManifest` 的兼容窗口；待全端真实流量与账户观测确认 `v0.4.x` / `v0.5.x` 兼容窗口彻底归零后（不单凭 `sbc-legacy` 占位判断），再清理门户响应与本地状态中的历史兼容字段。
- **非 `portal.node` 远端部署与批量编排**：如有实际多节点发布需求，另立专题评估，不纳入 `v0.10.0` 门禁。
