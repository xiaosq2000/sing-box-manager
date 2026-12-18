# sing-box-manager 未来路线图

> 2026-12-18 · 基线 `v0.5.1`。本文是未来版本的统一规划文档，不是已发布功能清单。每个小版本只聚焦一个用户可见主题，按顺序推进。

## 1. 版本总览与依赖顺序

| 优先级 | 版本      | 单一主题                                         | TL;DR                                                                                   | 排期依据                                                                  |
| ------ | --------- | ------------------------------------------------ | --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| P0     | `v0.6.0`  | 原生多平台构建、归档分发与正交平台宿主层         | 三端切换原生工具链构建、签名归档分发与高正交平台宿主层，Windows 切入无窗桌面会话宿主。  | 先解决跨平台编译、平台层耦合与 Windows 会话问题，为后续原生能力扫清地基。 |
| P1     | `v0.7.0`  | 原生新版提醒与手动升级                           | 不打开终端也能收到原生桌面提醒，用户确认后才下载并升级，终端与 TUI 补齐轻量提示与入口。 | 直接建立在 `v0.6.0` 宿主层之上；管理员可等本版就绪后通知旧用户一次迁移。  |
| P2     | `v0.8.0`  | 全端设备、版本与来源 IP 可观测                   | 管理员可按账户或全局查询设备类型/名、安装版本、运行模式及来源 IP/地区。                 | 兼容仍在使用的旧客户端，为 `sbm` TUI 提供设备与版本观测数据。             |
| P3     | `v0.9.0`  | `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏 | `sbc` TUI 升级为细线语义风格与 `ipcheck.ing` 风格诊断，支持保密联系方式与隐私遮罩。     | 先沉淀共享 `sbm-ui` 设计系统与隐私遮罩，避免 `v0.10.0` `sbm` TUI 返工。   |
| P4     | `v0.10.0` | `sbm` 共享运维层与运维 TUI                       | 管理员可在现代 `sbm` TUI 中安全管理账户、查看设备分布，并执行门户部署与回滚。           | 直接复用 `v0.9.0` `sbm-ui` 与 `v0.8.0` 设备可观测数据，一次成形。         |

## 2. 敏感配置与凭据分层边界

项目严格区分三类敏感资产，不再将含真实节点拓扑的 `inventory` 称为“零秘密”：

| 资产层级             | 特征                     | 典型字段                                                                            | 存储与权限                                                                               | 变更方式                                          |
| -------------------- | ------------------------ | ----------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------- |
| 声明式敏感配置       | 人类编写、低频、需版本化 | 节点 IP/域名、协议端口、`portal.host`、`portal.https.email`、`portal.contact`、路由 | 本地推荐 `inventory.sops.yaml`（SOPS + Age 加密）→ VPS `runtime.yaml`（`0640 root:sbm`） | `sops` 编辑 + `sbm deploy`（随 `dep-<seq>` 回滚） |
| 服务端动态凭据与状态 | 机器生成、高熵、高频变动 | 账户、`subscription_token`、协议密码、`node_secrets`、流量统计、设备观测表          | 仅存 VPS `sbm.db`（SQLite WAL，`0600 sbm:sbm`），永不进 YAML 或 Git                      | SSH CLI 或 `v0.10.0` 运维 TUI                     |
| 离线根信任私钥       | 供应链与解密根信任       | Ed25519 manifest 签名种子、Age 私钥                                                 | 仅存本地 `~/.config/sbm/signing.key(.sops)`（`0600`），永不上 VPS                        | 本地离线管理（`sbm key init`）                    |

展示与日志层遵守最小暴露：敏感字段用 `Secret<T>` 包装，不入日志与默认 JSON 导出；CLI 摘要与 TUI 隐私遮罩解耦“运行需要”与“屏幕展示”。

---

## 3. v0.6.0 · 原生多平台构建、归档分发与正交平台宿主层（当前推进）

**TL;DR：** Linux、macOS 和 Windows 的 `sbc` 切换为目标 OS 原生工具链构建、签名归档分发与高正交平台宿主层，Windows 落地无窗桌面交互会话宿主，保留现有 CLI/TUI 体验与配置兼容。

### 架构原则与边界

- **产品与打包克制**：坚持「桌面原生后台宿主 + 稳定 CLI/TUI 入口」分层，不做 Electron/Tauri 重型 GUI。为避免无付费 Apple Developer ID 证书下的权限漂移与目录替换复杂度，**本版不做 macOS `.app` bundle**——Linux 与 macOS 保持原生单二进制归档，Windows 采用 `sbc.exe`（CLI/TUI）+ 极薄无窗 GUI 宿主 `sbc-host.exe`（约 15 行入口，零逻辑重复）双成员归档。本版也不包含更新提醒、系统托盘界面、KDE 桌面代理扩展或 macOS 代理提权重写；保留现有 GNOME `gsettings`、macOS `networksetup`、Windows WinInet 代理语义。
- **消除的重复与编译期正交**：将散落在 [service.rs](../crates/sbc-core/src/service.rs)、[scopes.rs](../crates/sbc-core/src/scopes.rs)、[win32.rs](../crates/sbc-platform/src/windows/win32.rs)、[paths.rs](../crates/sbc-core/src/paths.rs) 与 600+ 行手工 enum 分发的 [platform.rs](../crates/sbc/src/platform.rs) 一次物理抽离为独立 `crates/sbc-platform`（按正交能力 Trait + `linux`/`macos`/`windows` 子模块 + 编译期 `#[cfg]` 绑定组织），并在 [workspace_policy.rs](../xtask/tests/workspace_policy.rs) 的 workspace DAG 测试中由编译器强制约束 `sbc-core` 零平台依赖回边；同时移除 [xtask](../xtask/src/main.rs) 中约 300 行手写 Mach-O 签名补丁与非 Linux 跨系统 zigbuild 逻辑。`v0.6.0` 在 `crates/sbc-platform` 内继续沿用已实测的 `windows-sys`，避免在大改构建与分发时重写 941 行既有 Win32 逻辑；等 `v0.7.0` 落地原生通知时，再仅在 `crates/sbc-platform` 内引入 `zbus` 与微软官方 `windows` crate（并顺手清掉剩余 PowerShell 状态探测调用），做到零改动 `sbc-core`。
- **免费版 GitHub Actions 分层构建与信任边界**：仓库为 Public，三端均改用目标 OS 原生工具链构建（区分构建覆盖与目标架构运行验收），且按**日常 PR 轻量 + Tag 全量发布**控制耗时与队列：日常 PR 在 `ubuntu-latest` / `windows-latest` 跑非 LTO 检查与测试（2–3 分钟级反馈），`macos-latest` 继续按 [ci-macos-scope.py](../scripts/dev/ci-macos-scope.py) / `ci:macos` 按需触发单架构 `arm64`；仅在 `main` push 与 `release.yml` 打 tag 时跑完整 5 目标 fat-LTO 归档打包，并把 `darwin-arm64` 与 `darwin-amd64` 合并在同一个 `macos-latest` job 内（只排一次队），配合 `rust-cache`、可选 `sccache` 及 Windows `target/` 排除扫描。不依赖付费商业证书：明确区分**首次引导**（依赖 HTTPS 门户与安装脚本，安装器保留原始归档交由 `sbc install` 验签后再落盘）与**后续自升级**（已安装可信客户端先经离线 Ed25519 `ClientManifest` 与 `SHA256SUMS` 验签再解包执行）。Linux 保留静态 musl 与 `--repro-check`；macOS 用原生 ad-hoc `codesign`，Windows 用 `x86_64-pc-windows-msvc`；同一正式版本不得重打包替换已发布归档。
- **协议演进与命名优雅性**：代码与文档一律使用语义命名，保持单一类型 `ClientManifest`、`ArtifactKind::Sbc`、`ManifestArtifact` 与 `HostSnapshot`（对齐 `CoreSnapshot`），**绝不在 Rust 类型、模块、函数或测试中引入 `V1`/`V2` 后缀**。仅在协议线格式将 `MANIFEST_VERSION` 常量值递增为 `2` 以承载三端签名归档（对齐 `sing-box` 现有归档模式），使 `v0.5.x` 精确命中「清单版本不受支持，请升级 `sbc`」提示而绝不把归档误当裸二进制覆盖；在本地核心与规则完整兼容时，`v0.5.x` 普通 `sbc refresh` 保持降级可用。`v0.5.x` 通过一次性重跑 `install.sh` / `install.ps1` 迁移（保留用户配置与已提交凭据，重建运行态状态）；`v0.6.0+` 起 `sbc upgrade` 原生支持归档升级。门户 `sbm rollback` 仅回退服务端代次、不降级客户端；已升级的 `v0.6.x` 面对回滚后的旧清单门户时继续运行、拒绝旧清单升级，普通 `refresh` 按同样前提保留本地可信规则。

### PR 1 · 物理抽离 `crates/sbc-platform` 与共用运行态（不切换 live 入口）

新增独立 `crates/sbc-platform`，按正交能力 Trait（用户服务、桌面代理、Shell 环境、系统 TUN、桌面会话）与 OS 子模块（`linux` / `macos` / `windows`）组织可跨平台单测模拟的宿主实现，以编译期 `#[cfg]` 绑定消除 [platform.rs](../crates/sbc/src/platform.rs) 的 600+ 行手工 enum 转发样板，并同步更新 [workspace_policy.rs](../xtask/tests/workspace_policy.rs)（强制 `sbc-core` 仅保留平台无关领域核心与 trait 端口）及 [ci-macos-scope.py](../scripts/dev/ci-macos-scope.py)。本 PR **不改变当前清单版本与实际已安装服务入口**，保证 `main` 全端 CI 与 E2E 持续绿灯。

- **共用生产 supervisor 入口**：从 [commands.rs](../crates/sbc/src/commands.rs) 抽出统一的生产级 `run_supervisor` 启动函数（接入 `UpdateMaintenance` 而非 `NoopMaintenance`），供 CLI `sbc run` 与后续 Windows `sbc-host.exe` 共用，保留 Windows Job Object 与 `proxy.lock` + 任务状态双重停止等待语义。
- **Windows 无窗子进程与桌面身份接口**：统一在 `sing-box`、[scopes.rs](../crates/sbc-core/src/scopes.rs)、规则/候选检查与服务命令调用路径应用 `CREATE_NO_WINDOW`，并补齐每用户 `HKCU` 桌面通知身份注册与卸载清理接口。
- **三端宿主布局与会话探测**：在平台层定义三端归档落地布局与桌面会话探测接口，保留现有服务定义直至 PR 3 端到端切换。

**验收**：`SBM_REQUIRE_SING_BOX=1 pixi run check`、策略测试、三端单测及现有 `sbc.yml` E2E 全部零回归通过。

### PR 2 · 三端原生分层 CI、归档打包与发行契约

- **原生分层构建与归档打包**：新增极薄 Windows GUI 子系统入口 `sbc-host.exe`（`#![windows_subsystem = "windows"]`，约 15 行直接调用 PR 1 抽出的共用生产 supervisor 入口）。改造 [ci.yml](../.github/workflows/ci.yml)、[release.yml](../.github/workflows/release.yml)、[xtask](../xtask/src/main.rs)、[pixi.toml](../pixi.toml)、[AGENTS.md](../AGENTS.md) 与 [scripts_and_policy.rs](../crates/sbm/tests/scripts_and_policy.rs)：
  - `ubuntu-latest` 构建静态 musl `sbc-linux-amd64.tar.gz`、`sbc-linux-arm64.tar.gz` 与 `sbm-linux-amd64`（保留 `--repro-check`）。
  - `macos-latest` 在单个 job 内以原生工具链构建 `darwin-arm64` 与 `darwin-amd64`（日常 PR 按需仅编 `arm64`），原生 `codesign --force --sign -` 签名并打包为 `sbc-darwin-<arch>.tar.gz`（校验阶段执行 `codesign --verify --strict`）。
  - `windows-latest` 以 `x86_64-pc-windows-msvc` 原生编译并打包 `sbc.exe` + `sbc-host.exe` 为 `sbc-windows-amd64.zip`（PR 阶段跑非 LTO 快速构建与测试，排除 `target/` 实时杀毒扫描）。
  - 删除手写 Mach-O 签名补丁与非 Linux 跨平台 zigbuild 路径；在 PR 3 正式切换前保持现行单文件分发路径不断裂。
- **新的 `sbm release` 发行契约**：明确全五端完整发行消费原生 CI 产出的归档与 `SHA256SUMS`（`sbm release --from-release <tag>` 或本地预构建归档输入），不再假定单台 Linux 主机本地交叉编译全部五端；本地无参数构建收敛为明确支持的宿主/Linux 目标并同步调整 `pixi` 任务与验证规则。

**验收**：三端原生 CI 覆盖归档结构、macOS 原生 `codesign --verify --strict` 与 `otool -L`（零非系统动态库依赖，无需 Xcode CLT）、Windows MSVC 签名清单下双成员摘要校验与启动、Linux `--repro-check`，以及更新后的 `scripts_and_policy.rs` 与发行集成测试。

### PR 3 · 归档分发清单、安装升级与 Windows 无窗宿主端到端切换

将清单 schema 递增、门户分发、双安装器、客户端归档消费、宿主快照模型与 Windows 服务入口切换在同一 PR 内原子生效，避免出现不可用的中间版本。

- **清单与门户**：在 [sbm-model](../crates/sbm-model/src/lib.rs) 保持单一 `ClientManifest` 与 `ArtifactKind::Sbc` 命名不变，仅递增线协议常量 `MANIFEST_VERSION` 至 `2`；更新 [release.rs](../crates/sbm/src/release.rs) 与 [server.rs](../crates/sbm/src/server.rs) 签发与分发三端签名归档制品。
- **宿主快照与摘要分离**：复用 [store.rs](../crates/sbc-core/src/store.rs) `CoreSnapshot` 的分离语义，新增 `HostSnapshot` 分别记录**归档 SHA-256**（签名制品身份与同版本冲突判断）与**解包成员摘要**（Linux/macOS 单二进制及 Windows `sbc.exe` + `sbc-host.exe` 的本地完整性校验），保留历史 `installed_sbc_sha256` 裸二进制字段语义不混用。
- **安装器与归档升级**：更新 [install.sh](../scripts/client/install.sh) 与 [install.ps1](../scripts/client/install.ps1)（保持纯 ASCII、PowerShell 5.1 兼容、凭据不入命令行与历史、`install.ps1` 遵守 `pending_link + state.link_id` 恢复语义）拉取对应归档并保留原归档路径交由解包出的 `sbc install` 完成验签与落盘。扩展 [update/plan.rs](../crates/sbc-core/src/update/plan.rs)、[update/executor.rs](../crates/sbc-core/src/update/executor.rs)、[update/candidate.rs](../crates/sbc-core/src/update/candidate.rs) 与 [install_ops.rs](../crates/sbc/src/install_ops.rs) 完成防路径穿越/符号链接逃逸的安全解包、成员摘要校验、离线候选预检（`_verify-candidate`）与平台替换：
  - **Linux / macOS**：单二进制原子替换 `cli/sbc`，沿用 `systemd --user`（含 TUN）与 `LaunchAgent`（`gui/<uid>`）。
  - **Windows**：将 `(sbc.exe, sbc-host.exe)` 作为单个宿主提交单元；停服并等待 Task Ready 与 `proxy.lock` 双释放后成对替换，保留旧 `.old-*` 备份直至 `state.json` 提交成功以便半途失败时成对恢复；Scheduled Task 切换为优先 `InteractiveToken` 启动 `sbc-host.exe` 并落地已验证的 Windows Toast 身份注册（HKCU 注册项或用户级开始菜单快捷方式，并在 `sbc uninstall` 同步清理）。
- **`v0.5.x` 迁移与服务定义更新**：重跑安装脚本时保留 `config.toml` 与已提交凭据（重建运行态状态），无论当前处于 `Off`、`Proxy` 还是 Linux `Tun` 均同步迁移服务定义（清理旧 `S4U` Windows 任务），且不自动启动 `Off`、不隐式重建特权 TUN 快照，同时重启 Linux TUN 下的用户态维护进程。

**验收**：覆盖三端归档安装、恶意归档拒绝、离线预检失败不提交、Windows 成对替换失败恢复、真实 `v0.5.1` 源码构建的旧客户端跨版本迁移与门户回滚测试、`v0.6.0` 归档自升级及完整卸载零残留。

### 合并与发版门禁

- 每个实现 PR 通过 `SBM_REQUIRE_SING_BOX=1 pixi run check`、`ci.yml`（三端原生分层 CI）和三端 `sbc.yml`（按需加 `ci:macos`）。Windows E2E 需先确认任务账户是否存在交互式桌面会话，无会话时单独验证降级行为，不把回退 `S4U` 记作桌面宿主验收通过。
- **真实旧版迁移与双向兼容验收**：使用真实 `v0.5.1` 源码（配合 `e2e-test-hooks`）构建旧客户端，在隔离环境验证 `v0.5.1 → v0.6.0-rc.1` 重跑安装脚本迁移（含 `Off`/换链场景）、`v0.6.0-rc.1 → 更高签名测试版` 归档自升级，以及门户回滚至旧清单时新旧客户端的预期行为。不向生产门户发布测试版本。
- **三端原生宿主演收**：
  - **Linux 与 Windows 真机桌面验收**：在真实已登录的 Linux 与 Windows（干净用户账户）桌面上验证后台服务运行在桌面交互会话、Windows 无控制台闪窗、CLI/TUI 与卸载零残留；同时在 Windows 上完成一次最小真机链路验证（「注册身份 → 发送原生测试 Toast → 宿主升级为新归档 → 再次发送」），确认 Windows 桌面通知身份底座成立。无头 CI 不能替代该项。
  - **macOS 原生 CI 强化验收**：鉴于本版不含 `.app` bundle 与桌面弹窗，macOS 门禁由 `macos-latest` 原生 CI 覆盖 `codesign --verify --strict`、`otool -L` 系统动态库校验、`LaunchAgent` 生命周期、归档安装自升级与真实 `v0.5.1` 迁移测试；实体 Mac 桌面留作有条件时抽检（待 `v0.7.0` 落地 macOS 通知中心时再纳入强实机门禁）。
- 合并后手动触发 `sbc.yml` 的 `e2e-tun`，在更新后的 Linux TUN QEMU VM 验证归档升级与 `tun_update_available`（并明确区分其与安装器 E2E 的覆盖范围）。正式发版与生产部署需单独授权；先执行门户 `--dry-run`，保留 `v0.5.1` 代次供 `sbm rollback`（生产门户可待 `v0.7.0` 就绪后再统一通知 `v0.5.x` 用户一次性迁移）。

---

## 4. v0.7.0 · 原生新版提醒与手动升级（草案）

**TL;DR：** 即使从不打开终端，桌面用户也能通过原生系统通知收到新版提醒；只有执行 `sbc upgrade` 或在 TUI 确认后才下载并安装，升级可能短暂断网。

> 直接建立在 `v0.6.0` 抽离的 `crates/sbc-platform` 之上（本版仅在该平台 crate 内增量引入 `zbus` 与微软官方 `windows` crate，并可选清掉剩余 Windows PowerShell 子进程调用，不反向污染 `sbc-core`）。管理员可选择等本版就绪后再通知 `v0.5.x` 用户一次性重跑安装脚本完成迁移，此后由客户端持续提醒后续版本。

### 用户可依赖的行为

- 沿用 `sbc config schedule upgrade off|check`，默认 `check`，保留已有设置和检查间隔（默认 24h）。`off` 关闭定时版本检查和主动提醒，不禁止手动升级。`sbc off` 期间不做后台检查，恢复时补做已到期的检查。订阅与规则刷新策略不变。
- 后台版本检查只获取并验证签名清单，沿用 `pending_upgrade` 记录待升级组件和目标版本。不扩展清单、不下载二进制、不预检候选、不切换服务。提醒不授权安装，也不保证该版本仍可用。
- 用户确认后复用 `v0.6.0` 归档升级流程：重新获取并验证清单，按需下载、校验、离线预检，通过后直接切换，不等空闲。已有连接可能需要重连。Linux TUN 仍需用户显式应用特权快照，保留 `tun_update_available`，不静默提权。

### PR 1 · 原生后台桌面提醒

复用 [supervisor.rs](../crates/sbc-core/src/supervisor.rs) 的检查任务与 [update/plan.rs](../crates/sbc-core/src/update/plan.rs) 的版本判断，不另设轮询任务；将定时升级检查的返回值从模糊的 `Tick::Done` 细化为明确的检查成功结果与当前签名目标组合（不依赖 `pending_upgrade.checked_at` 推断检查是否刚成功）。通知示例：

> sbc 有新版：sbc 0.7.1、sing-box 1.14.4。请在终端运行 `sbc upgrade`，升级时网络可能短暂中断。

- **原生投递**：只列有更新的组件，纯文本，不设按钮或点击回调；版本文本清洗、限长，不拼接进可执行脚本，不显示账户、节点或订阅信息。三端经统一平台层投递：Linux 经纯 Rust `zbus` 调用会话总线 `org.freedesktop.Notifications`（无会话总线时静默跳过）；Windows 经 `InteractiveToken` 下的 `sbc-host.exe` 调用微软官方 `windows` crate 原生 WinRT `ToastNotificationManager`（复用 `v0.6.0` 已验证的 HKCU `AppUserModelId` 身份注册，结合 `ToastNotifier.Setting` 判断是否记录投递成功；首条发送前若 `Setting` 返回 `0x80070490`（`ERROR_NOT_FOUND`）不视为禁用，须在 `Show` 后复核并在卸载时同步清理 `Notifications\Settings` 键，零 PowerShell、零闪窗）；macOS 在单二进制形态下经固定安全参数传递投递至通知中心（不将不可信文本拼入可执行脚本，若未来引入签名 `.app` bundle 再无缝切换 `UNUserNotificationCenter`）。
- **频率**：每次检查成功后，按待升级的 `(sbc_version, sing_box_version)` 组合判断。首次发现或目标组合变化立即提醒；同一组合自上次成功投递满 7 × 24h 后，在下一次仍有该更新的成功检查时再提醒。检查失败不使用旧缓存弹窗，已无更新则停止提醒。
- **失败与并发**：系统通知接口接受请求且未处于禁用状态才记录投递时间，不推断用户已读。无桌面会话、权限不足或超时均静默跳过，下次正常检查再试。投递有超时，在释放 `sbc.lock` 后执行，不阻塞代理。提醒记录跨重启保留、兼容旧状态；写回前核对最新状态，不能用旧快照覆盖并发升级或配置变更。

**验收**：在 [refresh_tests.rs](../crates/sbc/src/commands/refresh_tests.rs) 等隔离测试中使用可控时钟和模拟投递，覆盖单组件与双组件、首次通知、重启、未满及刚满 7 天、目标变化、撤回、升级完成、失败重试、验签失败、关闭检查与并发升级；并在真实 Linux、macOS、Windows 桌面上从实际用户服务验证原生送达、升级后持续送达与无头环境静默降级。

### PR 2 · 终端提示与 TUI 首页升级入口

- **终端**：沿用 [shell.rs](../crates/sbc-core/src/shell.rs) 和 [fast_path.rs](../crates/sbc/src/fast_path.rs) 的 bash/zsh 初始化路径，生成的脚本只在交互式会话执行时提示；PowerShell 通过普通交互式 CLI 命令提示。主动提示走 `stderr`，共用独立于桌面的 24h 限频（独立落盘，不与 `sbc.lock` 竞争）。只读本地更新信息，不联网，不在每次绘制提示符时检查。
- **脚本兼容**：`sbc init` 的 stdout 只输出脚本，生成脚本不消耗提示次数。非交互、管道、`--json`、补全和 `sbc env` 不附加提示。遵守 `NO_COLOR`。主动提示限频不隐藏用户主动查询的 `sbc status` 结果。
- **TUI**：在 [首页](../crates/sbc/src/tui/render.rs) 持续显示可更新组件和版本变化，快捷键直达[现有确认框](../crates/sbc/src/tui/app.rs)，默认取消并提示可能短暂断网。确认后展示下载与校验进度，区分已生效、待应用和失败；明确区分已安装版本与当前运行进程版本（`build_version()`），升级完成后保留重新打开 `sbc` 提示并隐藏过时更新横幅。桌面或终端已提醒不隐藏首页入口。

**验收**：覆盖中英文、窄屏、无色、并发打开多个终端、24h 边界、脚本与管道输出不变，以及 TUI 取消零下载、确认后升级、失败重试和升级后提示消失。

---

## 5. v0.8.0 · 全端设备、版本与来源 IP 可观测（草案）

**TL;DR：** 管理员可按账户或全局查询每台设备的类型、名称、安装版本、运行模式及最近来源 IP/地区，及时掌握版本收敛与异常共享。

- **客户端上报（保持严格 `GET`-only）**：[transport.rs](../crates/sbc-core/src/portal/transport.rs) 在现有 `GET /sub/{token}?format=sbc` 和 `GET /sub/{token}/files/manifest.json` 请求头中附带持久化随机 `device_id`、可读 `device_name`（默认 hostname，支持 `sbc config` 改名或匿名）、OS/arch、`sbc_version`、`sing_box_version` 与 `capture_mode`。移动端从 `GET /sub/{token}` 的 `User-Agent` 解析客户端类型（SFI / SFA / SFM 等）与版本；未升级老版 `sbc` 记为 `sbc-legacy` 占位，升级后自动补齐。
- **服务端采集与安全边界**：[server.rs](../crates/sbm/src/server.rs) 维持零 `POST` 写路由；仅在已鉴权的 `GET /sub/{token}*` 上限流写入 [store.rs](../crates/sbm/src/store.rs) 新增的 `account_devices` 表（单账户设备数封顶 + 过期清理，防滥用撑爆 SQLite）。真实来源 IP 由 [tls.rs](../crates/sbm/src/tls.rs) 在自建 Hyper HTTP/1、HTTP/2 服务中注入 TLS 连接对端 `SocketAddr` 获取，不信任可伪造的 `X-Forwarded-For`。
- **地区解析与查询入口**：门户热路径不发起任何外部 GeoIP 请求；地区/ASN 在管理员查询侧按需解析并缓存（支持可选本地离线库）。新增 `sbm devices` 与 `sbm account devices <user>`（含 `--json`），标注多 IP/多地区异常共享线索，供 `v0.10.0` 运维 TUI 直接复用。

---

## 6. v0.9.0 · `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏（草案）

**TL;DR：** `sbc` TUI 升级为对齐 dotfiles 的细线语义风格与 `ipcheck.ing` 风格诊断仪表盘，并补齐共享隐私遮罩、默认输出脱敏与按需展示的管理员联系方式。

- **共享 `sbm-ui` 视觉系统**：重写 [sbm-ui/src/tui.rs](../crates/sbm-ui/src/tui.rs) 视觉原语，对齐 dotfiles 风格：4 级对比度字体层次（`fg_bright > fg > fg_muted > rule`）、完整语义色板（`primary / accent / ok / warn / error / surface`，真正接通 `ThemeSetting` 深浅色与透明画布）、1 格细线（`─`/`│`）、顶栏高亮下划线导航、底栏 toast、右侧分区 inspector 卡片与鼠标点击区域。内建**一键隐私遮罩模式**（遮罩 IP、域名、端口、订阅链接与联系方式），供 `sbc` 与 `v0.10.0` `sbm` TUI 共用。
- **`sbc` 现代 TUI 与 `ipcheck.ing` 风格诊断**：基于 [diagnostic.rs](../crates/sbc-core/src/diagnostic.rs) 已有探测数据重构诊断界面，以结构化卡片呈现出口 IPv4/IPv6、国家/城市、ISP/ASN、多站点延迟色阶矩阵与下载吞吐可视化，同时统一换肤 `v0.7.0` 的首页更新提示条与进度展示。
- **展示层脱敏与管理员联系方式**：在 [config.rs](../crates/sbm/src/config.rs) 的 `portal.contact` 新增可选极简纯文本字段（1–2 行），遵循声明式敏感配置边界（存 `inventory.sops.yaml` → `runtime.yaml` → `Envelope` 可选字段，不进 `sbm.db`）；Rust 层以 `Secret<String>` 脱敏，变更不触发 `sing-box` 重启。仅向已鉴权订阅者按需展示（Web 门户 [sbm-web](../crates/sbm-web/src/lib.rs) 默认折叠/点开查看，`sbc` TUI 在帮助与异常区按需展示）；`sbm check` 及常规 CLI 输出默认收口真实 IP/端口/域名，排障时通过显式 `--reveal` 展开（[README.md](../README.md) 的 SOPS 优先引导作为配套文档一并同步，不单列发版门禁）。

---

## 7. v0.10.0 · `sbm` 共享运维层与运维 TUI（草案）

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

## 8. 延后与后续议题

- **macOS `.app` bundle、轻量系统托盘 / 菜单栏与商业签名扩展**：在需要菜单栏/系统托盘（如独立 `tray-icon` crate）或具备 Apple Developer ID / Notarization 与 Windows Authenticode 证书时，再引入 macOS `.app` bundle、跨端托盘快捷控制与预留的 CI 商业签名挂钩，并按需扩展 `windows-arm64` 原生构建。
- **客户端不可变对象安全 GC**：为 `store/<sha256>/sing-box` 与 `rules/<sha256>.srs` 设计不误删已提交状态、运行实例或 Linux TUN 特权快照引用对象的安全回收策略。
- **历史协议兼容字段退役**：分别评估 `Envelope`、`ClientManifest` 与 `ReleaseManifest` 的兼容窗口；待全端真实流量与账户观测确认 `v0.4.x` / `v0.5.x` 兼容窗口彻底归零后（不单凭 `sbc-legacy` 占位判断），再清理门户响应与本地状态中的历史兼容字段。
- **非 `portal.node` 远端部署与批量编排**：如有实际多节点发布需求，另立专题评估，不纳入 `v0.10.0` 门禁。
