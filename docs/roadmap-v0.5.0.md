# v0.5.0 架构路线图与规格

> 日期：2026-12-17（基准版本：`v0.4.0`）。本文描述 `v0.5.0` 目标架构、分阶段 PR 规划与 `sbm` 运维端 TUI 规格，不是已发布功能清单。交互原型见[原型走查](tui-preview.md)。

## 1. 目标与核心架构决策

`v0.5.0` 分两条顺序主线推进：**Track 1（同步与发布架构瘦身）** → **Track 2（`sbm` 管理机运维 TUI）**。

| 维度                   | 目标方案                                                                               | 边界                                                                                                                                                            |
| ---------------------- | -------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 二进制分发             | 保留 VPS 门户中转 + 离线 Ed25519 签名 `ClientManifest`                                 | 保障国内无代理新机一键安装，同时维持防 VPS 篡改边界                                                                                                             |
| 规则集与协议边界       | 保留桌面端本地签名规则快照与 `sing-box check`，彻底松绑 `ClientManifest` 与 `Envelope` | `ClientManifest` 独占二进制与 7 个 `.srs` 规则制品；`Envelope` 回归纯用户订阅（账户、节点/凭据、默认路由/选线策略、`direct_exceptions`、`minimum_sbc_version`） |
| 升级与刷新模型         | 极简纯进程内单遍同步引擎（`crates/sbc/src/sync.rs`）                                   | `refresh` 与 `upgrade` 共享同一条单锁、单次 `sing-box check`、单次 `state.json` 原子提交管道；不做子进程自举、不引入 `refresh_error` 半成功态                   |
| `v0.4.0 → v0.5.0` 兼容 | 渐进零中断兼容                                                                         | `v0.5.0` 服务端继续输出兼容 `v1` 字段；`v0.5.0` 客户端率先解耦、不再依赖 `release.manifest_sha256` 与 `routing.rule_sets`；`v0.6.0` 再清理冗余兼容字段          |
| `sbm` 运维端 TUI       | 复用现有 SSH JSON 远端调用与 `deploy` / `rollback` / `sync` 模块                       | 不改 VPS 服务端协议；部署与回滚严格限定 `portal.node`                                                                                                           |

---

## 2. 分阶段 PR 路线图

### Track 1：同步与发布架构瘦身

#### PR 1：协议松绑与客户端状态模型清理

- [sbm-model](../crates/sbm-model/src/lib.rs)：保持 `Envelope` `v1` 线格式向后兼容（`release` 与 `routing.rule_sets` 允许缺省/忽略）。
- [storage.rs](../crates/sbc-core/src/storage.rs)：
  - `ClientState::proxy_revision()` 仅覆盖影响 `sing-box.json` 的订阅与规则字段（排除 `Envelope.release` 元数据，发新版 `sbc` 不再误触发 `sing-box` 重启）。
  - `synthesize_config()` 使用当前进程编译期版本校验 `minimum_sbc_version`，不再读取磁盘 `state.installed_sbc_version`。
- [portal.rs](../crates/sbc-core/src/portal.rs)：支持客户端独立拉取并验签 `ClientManifest` 与 `Envelope`，不再强制校验 `sha256(manifest.json) == envelope.release.manifest_sha256`。
- 桌面端规则快照清单以签名 `ClientManifest` 中的规则制品为真相源，不再依赖 `Envelope.routing.rule_sets`。

#### PR 2：单遍进程内统一同步引擎（`crates/sbc/src/sync.rs`）

- 将 [snapshots.rs](../crates/sbc/src/snapshots.rs)、[install_ops.rs](../crates/sbc/src/install_ops.rs) 中的制品下载/提交函数，以及 [commands.rs](../crates/sbc/src/commands.rs) 中的 `refresh` / `upgrade` / `link set` / `CliMaintenanceRunner` 收敛至 `crates/sbc/src/sync.rs`。
- 暴露统一进程内事务：`SyncMode::Subscription`（`sbc refresh`、`sbc config link set`、定时维护）与 `SyncMode::WithBinaries`（`sbc upgrade`）：
  - 单把 `sbc.lock` 内拉取 `Envelope`（支持 `ETag`/`304`）+ 签名 `ClientManifest` + `usage` → `reconcile_selection` → 合成配置 → 隔离目录单次 `sing-box check` → 落盘二进制与新增 `rules/<sha256>.srs` → 单次原子替换 `state.json`。
  - 仅当二进制实际变更（`sbc` 变于 Proxy/Tun，或 `sing-box` 变于 Proxy）且用户服务活跃时重启一次 OS 服务；纯订阅或规则变更交由 `supervisor` 热切换；Linux TUN 仅标记 `tun_update_available`。
- 删除死参数 `restart_service: bool`（全局恒为 `true`）；保持 `UpgradeSummary` 为干净的 all-or-nothing 结果。
- [install_ops.rs](../crates/sbc/src/install_ops.rs) 专注首次安装流程（端口、认证、shell 集成、服务注册），复用 `sync.rs` 制品与校验原语。
- 复用 [refresh_tests.rs](../crates/sbc/src/commands/refresh_tests.rs) 既有 `serve()` fixture 参数化测试 `refresh` 与 `upgrade`，同步更新 [e2e_lifecycle.rs](../crates/sbc/tests/e2e_lifecycle.rs)。

### Track 2：`sbm` 管理机运维 TUI

遵循 [sbm-ui](../crates/sbm-ui/src/lib.rs) 与 [共享布局](../crates/sbm-ui/src/tui.rs) 的共同交互规范（透明背景、无外框、仅焦点指针强调色、左栏列表焦点/右栏预览、窄屏两行摘要、绘制不做 I/O、显式任务结果按代次绑定、秘密不进入列表/历史/错误/快照/日志）。

#### PR 3：运维数据层抽离与节点/账户管理 TUI

- 从 [crates/sbm/src/main.rs](../crates/sbm/src/main.rs) 抽离 CLI 与 TUI 共享的 SSH JSON 运维编排层（复用现有远端命令转发与 [operator.rs](../crates/sbm/src/operator.rs) / [sync.rs](../crates/sbm/src/sync.rs)）。
- 落地节点与账户交互（基准见 [operator.rs 原型](../crates/sbm-ui/examples/tui-preview/operator.rs)）：
  - 总览默认只标异常与未知，`v` 展开健康、版本和同步列；预览所选节点的角色、状态、版本、同步与授权账户数；区分 SSH 超时与远端停服。
  - `→`/`l`、`Space` 或 `Enter` 从节点进入授权账户列表，再进入所选账户全局详情；`a` 从总览直接查看全部账户；明确标注全局用量、连接与变更范围。
  - `e` 原地编辑授权，优先定位来路节点，`Space` 切换、`Enter` 一次保存；至少保留一个有效授权节点（禁止将清空勾选序列化为“授权全部”）；未保存返回默认继续编辑。
  - 按稳定账户标识保存，撤销来路节点授权后返回列表选中下一行（无下一行选上一行），空列表不自动打开其他账户；分开报告“保存成功”与“每台节点同步结果”。
  - 支持账户创建、启停、选线策略、订阅链接与二维码按需展示、用量/连接查看与同步排查。

#### PR 4：门户发布、部署与回滚交互流

- 为 [deploy.rs](../crates/sbm/src/deploy.rs) 和 [rollback.rs](../crates/sbm/src/rollback.rs) 提供结构化步骤进度回调（保持 CLI 输出兼容）。
- 仅允许对 `portal.node` 部署和回滚；普通节点保留菜单项并注明限制，不做批量部署。
- 先展示目标节点、当前和目标版本，默认选择取消；明确确认后进入独立进度详情，按 `Esc` 返回总览不取消任务并可再次查看。
- SSH 断线后先通过 `list_remote_generations` 只读核实远端代次与状态，不盲目重放写操作。

依据：[账户存储](../crates/sbm/src/store.rs) · [订阅生成](../crates/sbm/src/server.rs) · [SSH](../crates/sbm/src/ssh.rs) · [管理命令](../crates/sbm/src/main.rs) · [部署](../crates/sbm/src/deploy.rs) · [回滚](../crates/sbm/src/rollback.rs)

---

## 3. 验收与发版门禁

- 每个 PR 均须通过 `SBM_REQUIRE_SING_BOX=1 pixi run check`、`ci.yml` 与三端 `sbc.yml`（涉及发布二进制改动时加跑 `pixi run check-cross-rust`）。
- PR 1–4 合并后：
  1. 手动触发 `sbc.yml` 的 `e2e-tun` Linux TUN QEMU VM 验收。
  2. 发布 `v0.5.0-rc.1`（不推生产门户），隔离实测 `v0.4.0 → v0.5.0-rc.1` 原地升级/回退，并验证 `v0.4.0` 客户端访问 `v0.5.0` 门户时 `refresh` 与 `upgrade` 零中断。
  3. 切 `v0.5.0` 正式 Release 并执行生产门户 `--dry-run` → `sbm deploy --from-release v0.5.0`（保留 `v0.4.0` 代次随时可 `sbm rollback`）。

## 4. Open Tensions & 后续规划

- `sbm` TUI 的 SSH 刷新频率及断线后只读核对细节需在 PR 3 / PR 4 结合后端验证。
- `v0.6.0`：在客户端全量升至 `v0.5.0+` 后，从 `Envelope` 与 `sbm/server.rs` 正式移除已废弃的 `release.manifest_sha256` / `routing.rule_sets` 兼容字段，并评估安全回收不再被任何运行实例引用的旧 `rules/<sha256>.srs` 对象。
