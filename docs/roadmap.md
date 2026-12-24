# sing-box-manager 未来路线图

> 2026-12-24 · 基线 `v0.10.0`（已落地门户节点共享流量保护与特权账户豁免、门户节点单账户月配额 `sbm account quota`、`sbm.db v4` 与线性迁移器、全链路饱和计量与 `collector_health` 心跳、增强只读 `sbm traffic summary`、独立只读执行回执 `/var/lib/sbm-reconcile/status.json`、统一 `sbm-sync.path`/`sbm-sync.timer` → 单一 `sbm-sync.service` 期望态收敛器、Web 门户与 `sbc` 三正交状态及缓存新鲜度契约、`v0.9.0` 来源 IP/域名/实时连接与默认 `sing-box 1.14.10`，以及 `v0.8.x` 桌面免密默认开启桌面代理与 `ai-only` 绕过模型/数据集站点）。本文是未来版本的统一规划文档，不是已发布功能清单。每个小版本只聚焦一个用户可见主题，按顺序推进。

## 1. 版本总览与依赖顺序

| 优先级 | 版本      | 单一主题                                         | TL;DR                                                                                                                                                                                                                                                 | 排期依据                                                                                                                         |
| ------ | --------- | ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| P0     | `v0.11.0` | 多节点边缘上线与增量授权                         | 管理员可将第二台及后续 VPS 部署为独立纯代理边缘节点，通过节点级 `access: explicit` 仅向指定账户开放；用户无需升级 `sbc` 即可刷新订阅并手动切换线路，管理员可核实各边缘节点授权、规格与证书是否已生效。                                                | 生产扩容最刚需：基于 Portal 单一权威状态源 + 运维机 SSH 编排 + 无状态边缘，零 `sbm.db` 迁移、零 `sbc` 升级、零新增门户公网接口。 |
| P1     | `v0.12.0` | 全端每机设备与版本可观测                         | 管理员可通过 `sbm devices`（总览/`--all`/`<user>`）只读查看各账户每台 `sbc` 机器的派生短 ID、平台、客户端/内核版本与移动端线索，并同步关联门户节点近 7 天来源 IP/网段；客户端在 `sbc status` 只读展示派生短 ID，维持 `0.7.0` 默认兼容下限零破坏上线。 | 复用 `v0.9.0` 的 `telemetry.db` 与单一 `TelemetryWriter`（无 `sbm.db` 维护迁库窗口、仅常规服务重启、可随时回滚 `v0.11.0`）。     |
| P2     | `v0.13.0` | `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏 | `sbc` TUI 升级为细线语义风格与 `ipcheck.ing` 风格诊断，支持保密联系方式与隐私遮罩。                                                                                                                                                                   | 先沉淀共享 `sbm-ui` 设计系统与隐私遮罩，避免 `v0.14.0` `sbm` TUI 返工。                                                          |
| P3     | `v0.14.0` | `sbm` 共享运维层、运维 TUI 与运维端安装/自升级   | 管理员可在现代 `sbm` TUI 中安全管理账户、查看多节点同步与设备/配额状态并执行门户与边缘节点部署及回滚，且可在管理机通过独立脚本一键安装并用 `sbm upgrade` 原位自升级。                                                                                 | 直接复用 `v0.8.0` 账户主体、`v0.9.0`–`v0.12.0` 只读与边缘同步契约以及 `v0.13.0` `sbm-ui`，一次成形。                             |

## 2. 敏感配置与凭据分层边界

项目严格区分三类敏感资产，不再将含真实节点拓扑的 `inventory` 称为“零秘密”：

| 资产层级             | 特征                           | 典型字段                                                                                                                                                                                                                                | 存储与权限                                                                                                                                                                                                                                                                       | 变更方式                                                                                      |
| -------------------- | ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| 声明式敏感配置       | 人类编写、低频、需版本化       | 节点 IP/域名、协议端口、节点准入策略 `access`、`portal.host`、`portal.https.email`、`portal.contact`、路由、`traffic_stats.plan_total`/`privileged_reserve`                                                                             | 本地推荐 `inventory.sops.yaml`（SOPS + Age 加密）→ 门户 VPS `runtime.yaml`（`0640 root:sbm`）；边缘 VPS 仅落盘白名单投影的本节点隔离 `runtime.yaml`（`EdgeRuntimeConfig`，不暴露其他节点与门户配置）                                                                             | `sops` 编辑 + `sbm deploy <node>`（随 `dep-<seq>` 回滚）                                      |
| 服务端动态凭据与状态 | 机器生成、高熵、按写入职责分库 | 门户：`accounts`/`privileged`/`monthly_quota_bytes`/凭据/`node_secrets`/`node_quota_overrides`（`sbm.db`）、流量/域名/来源 IP/采集心跳/设备观测（`telemetry.db`）；门户与边缘共用无秘密执行回执（`/var/lib/sbm-reconcile/status.json`） | 门户 `sbm.db`/`telemetry.db` 存 `/var/lib/sing-box-manager/`（`0600 sbm:sbm`），`sbm serve` 常态只读 `sbm.db`、独占写 `telemetry.db`；边缘节点零 `sbm.db`/`telemetry.db`；`/var/lib/sbm-reconcile/` 为 `0750 root:sbm`（`status.json` `0640 root:sbm`），root 独占写、`sbm` 只读 | 凭据经运维机 SSH CLI 或 `v0.14.0` 运维 TUI；遥测由门户 `sbm serve` 聚合；执行回执由 root 写入 |
| 离线根信任私钥       | 供应链与解密根信任             | Ed25519 manifest 签名种子、Age 私钥                                                                                                                                                                                                     | 仅存本地 `~/.config/sbm/signing.key(.sops)`（`0600`），永不上 VPS                                                                                                                                                                                                                | 本地离线管理（`sbm key init`）                                                                |

展示与日志层遵守最小暴露：敏感字段用 `Secret<T>` 包装，不入日志与默认 JSON 导出；CLI 摘要与 TUI 隐私遮罩解耦“运行需要”与“屏幕展示”。

---

## 3. v0.11.0 · 多节点边缘上线与增量授权

**TL;DR：** 管理员可将第二台及后续 VPS 部署为独立纯代理边缘节点，并通过节点级 `access: explicit` 策略仅向指定账户增量开放；现有 `sbc` 用户无需升级客户端即可刷新订阅并手动切换线路，管理员可通过只读巡检核实各边缘节点的授权、端口规格与证书是否已实际生效（零 `sbm.db` 迁移、零 `sbc` 升级、边缘零常驻控制面）。

### 架构边界

遵循 **Portal 单一权威状态源 + Workstation SSH 编排 + 无状态边缘执行器（Stateless Edge）**：不引入分布式数据库、跨 VPS SSH 密钥、边缘常驻控制面或新的门户公网管理接口。Edge 是独立数据面执行器，不是缩小版 Portal，不依赖门户的 `EffectiveRoster`、账单周期、遥测库或配额覆盖。

- **严格角色隔离、远端身份锁与统一代次布局**：
  - **零跨 VPS 信任**：门户 VPS（`portal.node`）独占 `sbm.db`、`telemetry.db` 与 `sbm.service`，绝不持有边缘 VPS 的 SSH 密钥或写凭据；边缘 VPS 仅运行 `sing-box.service` 与每 12 小时触发的 `sbm-tls.timer`/`sbm-tls.service`（无 `sbm.service`、`sbm.db`、`telemetry.db`、`sbm-sync.path`/`sbm-sync.timer`）。
  - **显式目标解析与远端角色锁**：修复 [operator.rs](../crates/sbm/src/operator.rs) 中未知 positional 参数默认回退为 `portal.node` 的隔离隐患——多节点写操作（`provision`/`deploy`/`rollback`/`sync`）以显式 `node_id` 为主（仅唯一反向匹配 `ssh_target`/`host` 才兼容，歧义即拒）；首次 `provision`/`deploy` 写入 root 拥有的远端节点身份标记（`role: portal | edge` + `node_id`），所有后续写操作与名单推送前均核验远端角色与 `node_id`，彻底拒绝跨角色覆盖。
  - **隔离配置 + 统一 `dep-<seq>` 文件布局**：边缘 VPS 仅存白名单投影的 `EdgeRuntimeConfig`（仅含 `node_id`、`sing_box_version`、本节点协议/端口/TLS 配置、ACME 参数与路径，剔除 `ssh_target`、`connection_api_listen`、`billing_multiplier`、其他节点与门户配置）；继续保持统一的 `deployments/dep-<seq>/{meta.json, runtime.yaml}` 布局，通过 `meta.json` 新增的 `role` 与 `node_id` 字段区分角色（旧代次缺省视为 `portal`），使 `rollback --list`、`gc` 与 `verify_generation` 统一理解角色而不割裂文件约定。
- **节点级 Fail-Closed 准入与无陷阱策略编辑**：
  - [config.rs](../crates/sbm/src/config.rs) 的 `NodeSettings` 新增可选字段 **`access: default | explicit`**（序列化时缺省不写以兼容单节点旧配置；`portal.node` 默认 `default`）。为避免漏写字段意外全员放行，**非门户节点在 `provision`/`deploy`/`sync` 门禁强制要求显式声明 `access`**（`explicit` 或 `default`），`sbm check` 展示每个节点的授权范围并校验 `default_node` 必须为 `access: default`。
  - **编译器强制全库统一判定**：移除单参数 `AccountNodePolicy::allows_node(node_id)`，统一改为显式接收节点准入属性的 **`allows_node(node_id, node.access)`**，覆盖 [store.rs](../crates/sbm/src/store.rs)、[server.rs](../crates/sbm/src/server.rs) 与 [reconcile.rs](../crates/sbm/src/reconcile.rs) 全部 7 处调用点：`allowed_nodes: []` 仅动态授权 `access: default` 节点，`explicit` 节点必须显式列入 `allowed_nodes`（或合法 `Pinned`）；`/sub/{token}` 保持按已过滤节点生成 `direct_exceptions`（绝不向未授权账户泄露边缘域名）。
  - **封堵 6 个策略编辑语义陷阱**：
    1. `[]` 对外展示改为 `default`（不再误标为 `all`），新增 `--nodes default`（保留 `--nodes all` 兼容别名并明示其真实语义）；`sbm account policy` 新增 `--add-node` / `--remove-node`，在 `BEGIN IMMEDIATE` 事务内将 `[]` 展开为“当前全部 `default` 节点 + 新增节点”并在输出中明示已由动态授权转为固定列表。
    2. 拒绝将非授权的 `explicit` 节点设为 `preferred_node`（`preferred_node` 绝不构成隐式授权）。
    3. `Pinned` 账户拒绝直接 `--add-node`/`--remove-node`（须显式切换 `--mode manual` 或重新 pin）；移除当前 `preferred_node` 时显式拒绝或清除，禁止静默回落。
    4. 校验编辑后至少存在一个**当前 inventory 有效且具可用协议凭据**的授权节点（防 Snell-only 账户落到无 `snell_port` 节点导致订阅 `404`）。
    5. `sbm account add --nodes` 在创建账户的同一 SQLite 事务内原子写入 `node_policy`（消除临时获得默认节点访问权的窗口）。
    6. 对原为 `auto`/`pinned` 模式的账户新增节点授权时输出清晰提示（桌面多节点选择器仅在 `manual` 模式下展示，绝不悄悄修改原模式）；保持现有 `sbc`（`>= 0.7.0`）零改动。
- **最小化 `WireNodeRoster`、三正交指纹、Edge `revision` CAS 与共用数据面执行**：
  - **最小化跨机传输 DTO 与加固 SSH 通道**：门户只读内部命令 `_export-node --node <edge>` 导出 **`WireNodeRoster`**（带 `format_version`、`node_id`、`database_identity`、`node_spec_digest`、`roster_digest`），**导出前即过滤全部禁用账户与禁用凭据**，仅携带该节点必需共享密钥（不传 `connection_api`、未配 Snell 不传 `snell_psk`）与以 `u.<account_id>` 为主体的有效派生凭据（不传真实 `username`、主种子或订阅 token）。SSH 秘钥通道强制 `ssh -T -o ForwardAgent=no`、`sudo -n`、受限 stdin 体积、传输前做 wire 能力握手，且 `CmdOutput` 与错误日志绝不打印明文凭据；运维机全程在受限内存中转，绝不落本地磁盘。
  - **三正交指纹防假健康**：区分 **`node_spec_digest`**（门户声明的节点协议、端口、TLS 身份）、**`roster_digest`**（显式覆盖有效明文派生凭据与共享密钥，绝不对脱敏占位 `Secret<T>` 求摘要）与 **`execution_digest`**（边缘实际 `config_sha256` + 公开 TLS `cert_pem_sha256`）。`sbm sync --status` 使用门户 `--digest-only`（零秘密离机）逐项核对 `database_identity`、`node_spec_digest`、`roster_digest`、当前代次一致性、`sing-box` 存活及 `InvocationID` 匹配与 TLS 剩余天数（SSH 不可达标 `unknown`，绝不误报 `stopped`）。
  - **Edge 单调 `revision` CAS 杜绝失序复活**：在边缘 `/var/lib/sbm-reconcile/status.json`（`0640 root:sbm`）维护单调 `revision`。任何写入（`sync`/`deploy`/`rollback`）先读边缘当前 `revision` → 再从门户导出最新 `WireNodeRoster` → 边缘持 `.sync.lock` 后验证 `current_revision == expected_revision` 方可应用并递增（冲突则自动重读再导重试，彻底杜绝延迟到达的旧推送覆盖较新 `disable`/`delete` 复活已撤权账户）。
  - **抽取共用数据面执行机制**：从 [sync.rs](../crates/sbm/src/sync.rs) 拆分 `build_server_input(node, secrets, roster, optional_api)` 与锁内 `sing-box check` → 原子 `0600` 替换 → 受控重启验证 → `status.json` 提交原语，由 Portal 与 Edge 共用（Edge 强制 `api_service: None`）；若撤权/轮换同步因重启失败回退旧配置，必须明确告警**旧访问可能仍然有效**。
- **统一 `AcmeListenPlan`、指纹自愈续期、对称部署/回滚与诚实运维顺推**：
  - **唯一 `AcmeListenPlan` 与最小权限自愈续期**：统一 [config.rs](../crates/sbm/src/config.rs) / `sbm check`、UFW 规则（[provision.rs](../crates/sbm/src/provision.rs)）与 [cmd/tls.rs](../crates/sbm/src/cmd/tls.rs) 监听绑定使用同一份 `AcmeListenPlan`（检查 Trojan/Naive/Snell TCP 冲突，允许 Hysteria2 `443/udp` 与 `443/tcp` 共存，ACME 边缘强制要求 DNS hostname 而非 IP；首版支持标准端口 ACME 与 `manual` 证书路径，明确拒绝未支持组合，边缘 TLS 目录不耦合 `database_path`）。`sbm-tls.service` 采用权限分离（`ExecStart` 降权 `User=sbm` + `AmbientCapabilities=CAP_NET_BIND_SERVICE` 签发，`ExecStartPost=+` 以 root 持 `.sync.lock` 比对磁盘实际 `cert_pem_sha256` 与 `status.json` 上次已验证指纹，并核对 `config_sha256` 未漂移且 `sing-box` 处于运行态后才重启并更新 `status.json` 与 `revision`），彻底消除“换证成功但重启失败后永不自愈”的漏洞；部署与回滚前先暂停/排空 `sbm-tls.timer`/`sbm-tls.service`。
  - **复用同一已验证 Release 与对称部署/回滚**：Portal 与 Edge 复用同一份 verified release（边缘仅传输 server 所需制品及对应 content-addressed payload，绝不以无签名密钥构建覆盖本地默认 `latest`）。`sbm deploy <edge>` 前置校验门户已先部署含 `<edge>` 的配置与 `node_secrets`、先做首签 TLS（不提前启动 `sing-box`）、再经 CAS 拉取实时名单调用共用数据面安装并切代次、启用 `sbm-tls.timer`，失败自动回滚。`sbm rollback <edge>` 恢复目标 `dep-<seq>` 二进制与 `EdgeRuntimeConfig` 后，**强制从门户重拉当前最新 `WireNodeRoster`**（目标节点已从门户 inventory 移除时拒绝启动，绝不从历史 `config.json` 恢复授权）。
  - **明确四层 `v0.10.0` 降级契约**：`sbm.db v4` 可被 `v0.10.0` 读取，但旧版 `NodeSettings` 启用 `deny_unknown_fields` 且将 `[]` 视为全节点授权。因此不承诺“保留 Edge 在线时无条件降级 Portal”——明确降级规程为**先停用并确认 Edge 数据面停止，再将 Portal 回滚至不含 Edge 的兼容代次**；在 [rollback.rs](../crates/sbm/src/rollback.rs) 复用既有能力门禁，拒绝回滚至会重新暴露 `explicit` 边缘节点或与当前活跃边缘不兼容的旧 Portal 代次。
  - **运维机默认全量幂等顺推与作用域清晰化**：保持无参数本地 `sbm sync` 与 systemd `sbm sync --reconcile` 语义不变；新增 `sbm sync --node <edge>` / `--all-edges` / `--status`。运维机执行影响数据面凭据/授权的变更（`account add/enable/disable/delete/policy/rotate`）后，区分门户 `not_committed / committed / commit_unknown`（SSH 断线未知态绝不自动重放 `delete`/`rotate`，仅核实并执行幂等同步），默认对全部已部署边缘顺序执行幂等同步（`execution_digest` 未变则跳过重启），提供 `--no-edge-sync` 供批量编辑后统一同步；所有边缘 fan-out 进度统一写入 **`stderr`**，严格保持既有 `--json` 的 `stdout` 单一合法 JSON 契约，任一边缘失败返回非零退出码并给出重试命令。放通 `sbm secret rotate <hysteria2_obfs|snell_psk|all> --node <edge>`（明确拒绝 `connection_api`）。门户配额与遥测维持门户节点作用域，[sbm-web](../crates/sbm-web/src/lib.rs) 横幅文案明确标注“门户节点”，Edge-only 账户不展示门户个人配额与保护横幅。

### 纵向 2-PR 切分（每个 PR 均形成完整闭环、无半成品入口）

- **PR 1 · 节点准入控制、隔离边缘部署与手动同步闭环**：落地 `nodes.<id>.access`、编译器强制迁移的 `allows_node(node_id, access)`、`sbm check` 校验（含 `AcmeListenPlan` 与逐节点合成检查）、原子 `account add --nodes` 与 `account policy --add-node/--remove-node`（封堵全部 6 个策略陷阱）；落地显式目标解析与远端角色身份锁、最小化 `WireNodeRoster` 与门户 `_export-node`、三正交指纹、`EdgeRuntimeConfig`、统一 `dep-<seq>` 角色布局、共用数据面执行事务与 Edge `revision` CAS 防失序复活；落地 `sbm provision <edge>`、`sbm deploy <edge> [--bootstrap]`（含首签 TLS 与权限分离指纹自愈 `sbm-tls.timer|service`）、`sbm sync --node <edge>`、基础 `sbm sync --status`、Portal 降级安全门禁，以及单 Edge 离线端到端验收（覆盖默认账户零泄露、失序推送不复活、换证重启失败自愈、角色误指向拒绝与零库/零门户 unit 隔离）。
- **PR 2 · 运维自动顺推、安全回滚、密钥轮换与全故障注入门禁**：落地运维机变更默认全量幂等顺推（三态提交语义、`stderr` 进度保 `--json` `stdout` 洁净、`--no-edge-sync`、`--all-edges`）；放通 `sbm secret rotate --node <edge>`（拒绝 `connection_api`）；落地 `sbm rollback <edge> [--list] [--to ...]`（强制重拉实时名单、节点移出 inventory 拒绝启动）、完整漂移巡检、撤权回退诚实告警与 [sbm-web](../crates/sbm-web/src/lib.rs) “门户节点”文案澄清；补齐双机 SSH mock 故障注入、SSH 断线未知态恢复、凭据轮换指纹变化、端口漂移检测、零用户/Snell 空名单回退与混合版本能力握手回归。

---

## 4. v0.12.0 · 全端每机设备与版本可观测（草案）

**TL;DR：** 管理员可通过 `sbm devices`（总览 / `--all` / `<user>`）只读查看各账户每台 `sbc` 机器的派生短 ID、平台、客户端/内核版本与移动端客户端线索，并在总览与单用户视图同步关联门户节点近 7 天来源 IP/网段；客户端零新增配置与主机名采集，在 `sbc status` 只读展示 8 位派生短 ID，并维持代码默认 `DEFAULT_MINIMUM_SBC_VERSION = "0.7.0"` 零破坏兼容（无 `sbm.db` 维护迁库窗口，仅常规服务重启，可随时回滚 `v0.11.0`；运维可按需通过 `inventory.yaml` 主动抬高 `minimum_sbc_version`）。

### 架构边界

- **零 `sbm.db` 迁移的 `account_devices` 表、UTC 滑窗 TTL、刷盘期 32 台 LRU 与零配置常开**：
  - 直接在 `telemetry.db` 以纯增式 DDL 自动创建 `account_devices (account_id, device_key)` 及 `(last_seen_at)`、`(account_id, kind, last_seen_at)` 索引（不触碰 `sbm.db` schema、不进 `deploy --migrate` 门禁、不阻塞回滚；若回滚至 `v0.11.0`，期间暂停设备表物理清理，重升 `v0.12.0` 首次查询即按 UTC 30 天滑窗过滤过期行），**不持久化控制面 `PeerIp`**（避免 7 天 IP 留存被 30 天设备表悄悄拉长）。
  - **零新增配置开关、始终开启**：独立于 `traffic_stats.enabled` 与 `--no-collector`，仅存储极简非 IP 控制面设备元数据；当收到控制面观测事件时，单一 `TelemetryWriter` 按需创建、60s 刷盘并定期清理 `telemetry.db`（零新增后台线程与锁）。
  - 采集入口严格收口在 [server.rs](../crates/sbm/src/server.rs) 最终返回成功（`200`/`304`）且方法严格为 `Method::GET`（显式排除 `HEAD`）的已鉴权元数据路由（`/sub/{token}`、`/sub/{token}/usage`、`/sub/{token}/files/manifest.json`，排除 HTML 门户页 `/sub/{token}/`、`.sig` 与二进制/规则下载），非阻塞写入 `WriterMailbox` 有界控制面缓冲（先限原始头字节长度再解析；全局键上限 + 每账户每轮新键上限，已知键就地合流 `first_seen_at = min` / `last_seen_at = max` / `last_subscription_at = max`、缺失字段不清空已有非空字段，超额拒新不驱逐旧设备）。
  - 时间戳与清理：所有时间戳统一使用定长 UTC RFC3339（`YYYY-MM-DDTHH:MM:SSZ`）；单账户自报 `sbc` 实例上限 **32 台 LRU（线索槽单列不占 32 台配额）在 60s 刷盘期针对本轮触及的 `account_id` 即时裁切**（防止单小时内高频伪造头膨胀磁盘表）；每小时及启动后采用标准 SQLite `rowid` 子查询 `LIMIT 5000` 分批清理 `last_seen_at < now_utc - 30d` 的过期行；所有查询先取 `sbm.db` 活跃 `account_id` 并在聚合与排序前施加 `last_seen_at >= now_utc - 30d` 过滤。
- **极简每机身份、`sbc status` 只读短 ID 与零误报 UA/头分类**：
  - 在 [sbm-model](../crates/sbm-model/src/lib.rs) 与 [sbm-crypto](../crates/sbm-crypto/src/lib.rs) 沉淀请求头常量（`X-SBC-Device-Id`、`X-SBC-Core-Version`）、规范化 `canonical_origin`（含 scheme/大小写/尾点/默认端口/IPv6，独立于 `link_id`）、`derive_device_id`（`HMAC-SHA256` 加 `sbm-device-v1\n` 域分离，取前 16 字节编码为 32 位小写 hex，展示为前 8 位短 ID）及严格锚定 UA/头分类器（不复用 `PortalOs` 网页回退）。
  - `sbc` 零新增子命令、零新增 `config.toml` 字段、**不采集 OS hostname**：
    - `<config>/device-id`（`0600`）仅在目录已存在且无卸载哨兵时无覆盖独占创建（并发撞车重读赢家）：`sbc install` 提交落盘时顺带创建；老端升级至 `0.12.0` 后在首次已提交 `sbc refresh`/`sbc upgrade` 懒创建；**`sbc status` 仅只读已有种子、绝不创建文件**，在种子与已提交链接均存在时于文本与 `--json` 展示 8 位派生短 ID（不暴露原始种子），便于用户与运维人工对账排障。
    - 请求头发送边界：已提交链接且持有一致 `(creds, state)` 快照绑定 `link_id` 的 `Subscription | Usage | Manifest` 白名单请求发送 `User-Agent: sbc/<build_version> (<platform>)`（如 `linux-arm64`、`darwin-arm64`、`windows-amd64`）、`X-SBC-Device-Id` 与 `X-SBC-Core-Version`（无本地内核版本时省略；种子读取/派生失败静默降级为仅发 `User-Agent`，不影响原请求）；未提交试探（`sbc install`、显式换链）的元数据请求**仅发无追踪性的 `User-Agent: sbc/<build_version> (<platform>)`**，绝不发 `X-SBC-Device-Id` 或 `X-SBC-Core-Version`；`.sig`、所有二进制/规则下载及 `_verify-candidate` 一律完全无头。
    - 服务端归并矩阵：`sbc` 端点（`format=sbc`、`/usage`、`/files/manifest.json`）同时带合法 `User-Agent: sbc/<ver> (<platform>)` 与合法 32 位 hex `X-SBC-Device-Id` 记为独立实例 `sbc:<id>`；带合法 `sbc/` UA 但无合法 `X-SBC-Device-Id` **直接跳过记账**（彻底消除 `0.12+` 新装/换链试探或降级读造成的 30 天 `sbc-legacy` 误报）；不带 `sbc/` UA 的 `sbc` 端点请求归单条 `clue:sbc-legacy:unknown`（严格对应真正旧客户端）；移动端默认 `/sub/{token}` 的官方 UA 按 `clue:<family>:<os>` 锚定识别（`SFA`/Android、`SFI`/iOS、`SFM`/macOS、`SFT`/tvOS，提取括号内 `sing-box` 内核版本）；移动端端点其他未知 UA 归单条 `clue:unknown:unknown`。
- **统一只读视图、双口径融合与零破坏兼容**：
  - 门户网页 `/sub/{token}/` 零暴露设备与来源 IP；`sbm account show` 保持单职责不变。
  - 新增统一入口（统一走 `forward_over_ssh`、版本化 `--json` `schema_version: 1` 与 `--redact`）：
    - `sbm devices`（总览）：顶部呈现活跃账户覆盖率与版本分布（`sbc` 版本、`sing-box` 内核版本与移动端线索分布），每账户行覆盖“30 天内有设备/线索 **或** 7 天内有来源 IP”的活跃账户（分别计数 `sbc` 实例与线索，绝不相加为误导性“总设备数”），并同步融合门户节点近 7 天来源 IP/网段数（显式标注双口径：`Devices: portal-wide 30d` vs `Sources: <scope_node> 7d dataplane`；`traffic_stats.enabled = false` 时来源列优雅降级）。
    - `sbm devices --all`（与 `<user>` 互斥）：平铺展示全部活跃账户的 `sbc` 实例与线索明细。
    - `sbm devices <user>`：单账户设备与线索明细（含 `last_subscription_at`）+ 复用 `build_sources_report` 的近 7 天来源 IP 与 `/24`·`/48` 网段明细。
    - `--redact` 保持与 `v0.9.0`（`traffic sources` / `live`）完全同口径：前置脱敏所有 7 天 `source_ip` 与 `/24`·`/48` `prefix`（涵盖总览 JSON 的 `prefixes` 与 `<user>` 表格/JSON，置 `redacted: true`），保留用户名与无 PII 的 8 位 HMAC 短 ID。
  - **代码默认兼容下限不变**：维持 `DEFAULT_MINIMUM_SBC_VERSION = "0.7.0"`，不把破坏性 Clean Break 绑死在 `v0.12.0` 发版门禁中；运维可先借助 `sbm devices` 观察 `clue:sbc-legacy:unknown` 自然收敛，需要清场时自行在 `inventory.yaml` 设置 `minimum_sbc_version: "0.12.0"`。

### 纵向 2-PR 切分

- **PR 1 · 共享观测原语、门户控制面采集、`account_devices` 与 `sbm devices` 只读视图**：在 [sbm-model](../crates/sbm-model/src/lib.rs) 与 [sbm-crypto](../crates/sbm-crypto/src/lib.rs) 落地共享头常量、`canonical_origin`、`derive_device_id`（`sbm-device-v1` 域分离）、8 位短 ID 格式与严格 UA/头分类器（跳过无 ID 的 `sbc/` 试探请求）；在 `telemetry.db` 以纯增式 DDL 落地 `account_devices` 表（含 `last_subscription_at`）、刷盘期单账户 32 台 `sbc` LRU 即时裁切与每小时 UTC 30 天滑窗分批清理；在 [server.rs](../crates/sbm/src/server.rs) 将严格 `Method::GET` 的已鉴权成功元数据请求接入 `WriterMailbox` 有界控制面缓冲并挂入单一 `TelemetryWriter` 60s 刷盘（独立于 `traffic_stats.enabled` 与 `--no-collector`）；落地统一 `forward_over_ssh` 下的 `sbm devices` / `--all` / `<user>`（总览与 `<user>` 均融合 7d `daily_source_ips` 并显式标注双口径，版本化 `--json` `schema_version: 1` 与同口径 `--redact`）。
- **PR 2 · `sbc` 自动每机身份上报、`sbc status` 只读短 ID 与全离线端到端验收**：在 `sbc-core` / `sbc` 落地 `<config>/device-id` 无覆盖独占创建（`sbc install` 提交创建、老端升级在首次 `refresh`/`upgrade` 懒创建、卸载哨兵保护）、`sbc status` 只读展示 8 位派生短 ID（文本与 `--json`）及请求头分层发送策略（已提交白名单完整头 / 未提交试探仅发 `sbc/` UA / `.sig` 与制品下载及 `_verify-candidate` 零头）；补全并发建种子、卸载竞态、新装/换链无误报录制、完整 `sbm serve → telemetry.db → sbm devices` 离线闭环，以及通过配置显式设置 `minimum_sbc_version: "0.12.0"` 的 `e2e_lifecycle.rs` 跨 floor 升级回归（代码默认下限保持 `"0.7.0"`）。

---

## 5. v0.13.0 · `sbm-ui` 视觉系统、`sbc` 现代 TUI/诊断与隐私脱敏（草案）

**TL;DR：** `sbc` TUI 升级为对齐 dotfiles 的细线语义风格与 `ipcheck.ing` 风格诊断仪表盘，并补齐共享隐私遮罩、默认输出脱敏与按需展示的管理员联系方式。

- **共享 `sbm-ui` 视觉系统**：重写 [sbm-ui/src/tui.rs](../crates/sbm-ui/src/tui.rs) 视觉原语，对齐 dotfiles 风格：4 级对比度字体层次（`fg_bright > fg > fg_muted > rule`）、完整语义色板（`primary / accent / ok / warn / error / surface`，真正接通 `ThemeSetting` 深浅色与透明画布）、1 格细线（`─`/`│`）、顶栏高亮下划线导航、底栏 toast、右侧分区 inspector 卡片与鼠标点击区域。内建**一键隐私遮罩模式**（遮罩 IP、域名、端口、订阅链接与联系方式），供 `sbc` 与 `v0.14.0` `sbm` TUI 共用。
- **`sbc` 现代 TUI 与 `ipcheck.ing` 风格诊断**：基于 [diagnostic.rs](../crates/sbc-core/src/diagnostic.rs) 已有探测数据重构诊断界面，以结构化卡片呈现出口 IPv4/IPv6、国家/城市、ISP/ASN、多站点延迟色阶矩阵与下载吞吐可视化，同时统一换肤 `v0.7.0` 的首页更新提示条与进度展示。
- **展示层脱敏与管理员联系方式**：在 [config.rs](../crates/sbm/src/config.rs) 的 `portal.contact` 新增可选极简纯文本字段（1–2 行，受益于 `v0.8.0` 的原始 YAML 回滚补丁并配合 `Option` + `skip_serializing_if`），遵循声明式敏感配置边界（存 `inventory.sops.yaml` → `runtime.yaml` → `Envelope` 可选字段，不进 `sbm.db`）；Rust 层以 `Secret<String>` 脱敏，变更不影响 `sing-box` 合成配置与客户端运行指纹。仅向已鉴权订阅者展示（Web 门户 [sbm-web](../crates/sbm-web/src/lib.rs) 默认折叠/点开查看，`sbc` TUI 在帮助与异常区按需展示）；`sbm check` 及常规配置类 CLI 输出默认收口服务器真实 IP/端口/域名（排障时通过显式 `--reveal` 展开），`v0.9.0`/`v0.12.0` 观测查询命令继续默认明文来源 IP 并提供 `--redact`（[README.md](../README.md) 的 SOPS 优先引导作为配套文档一并同步，不单列发版门禁）。

---

## 6. v0.14.0 · `sbm` 共享运维层、运维 TUI 与运维端安装/自升级（草案）

**TL;DR：** 管理员可以在现代 `sbm` TUI 中管理账户、查看多节点同步、设备分布与配额保护状态并执行门户与边缘节点的单节点部署与回滚（分清哪些变更已保存、哪些节点已确认生效），并可通过独立安装脚本与 `sbm upgrade` 在运维机上安全安装和自升级 `sbm`。

> 交互原型见[原型走查](tui-preview.md)。直接复用 `v0.8.0` 的稳定 `account_id` 与拆薄后的 `cmd/` 结构、`v0.9.0`–`v0.12.0` 的统一只读与边缘同步契约（配额保护状态、三指纹边缘漂移巡检、每机自报短 ID/平台/版本、移动端线索、近 7 天来源 IP/网段与域名/流量统计），以及 `v0.13.0` 的共享 `sbm-ui`（含隐私遮罩）。CLI 和 TUI 调用同一运维层，允许向后兼容地扩展 SSH JSON，不引入常驻集群控制器或节点 agent，单节点部署与回滚直接复用 `v0.11.0` 的门户与边缘部署原语（不做批量并发部署）。

### PR 1 · 共享运维层与向后兼容的 SSH JSON

从 [main.rs](../crates/sbm/src/main.rs) / `cmd/` 抽离 CLI / TUI 共用的查询、变更和核实操作，复用 [ssh.rs](../crates/sbm/src/ssh.rs)、[store.rs](../crates/sbm/src/store.rs) 和 [sync.rs](../crates/sbm/src/sync.rs)。UI 负责交互，不直接拼接远端命令或解析人类可读输出。

- **条件写入**：编辑开始时记录稳定账户身份和原策略。提交时在同一个 SQLite `IMMEDIATE` 事务内核对身份、原策略和目标约束，再写入。账户被删后同名重建或策略已变时拒绝覆盖，保留草稿供重新比较。保存前单独读取不能代替事务检查。
- **可核实的生效状态**：分别报告门户保存结果、各节点同步结果和最后确认生效的策略。节点只有在应用并验证服务后才能确认对应版本。超时是未知，不是停服或成功。撤权未确认时明确提示访问可能仍有效；重开 TUI 后仍能通过持久化记录或重新比对发现差异，并可主动核实、补同步。
- **兼容与保密**：保留旧调用和 CLI 输出；新调用先确认能力。旧端不支持条件写入时禁用依赖该保证的保存，不静默退化为覆盖；无法证明生效时显示未知。核实标识不得暴露凭据。秘密不进入列表、历史、错误、快照或日志。
- **运维端工具一键安装与自升级**：提供独立于 Web Portal 的 POSIX 安装脚本 `install-sbm.sh`（随 GitHub Release 与 `SHA256SUMS` 一并发布，Web 门户继续坚持零 `/admin/`、零管理员角色）及 `sbm upgrade` 原位原子自升级。保持 `linux-amd64` 单目标，仅管理纯二进制并严格校验 `SHA256SUMS`，不触碰凭据与配置（继续由 `sbm config use` 与 `chezmoi`/`sops` 管理）；`sbm upgrade` 内建安全红线，检测到 VPS 托管路径（如 `/usr/local/bin/sbm` 或服务态运行环境）时明确拒绝执行，避免绕过 `sbm deploy`/`rollback` 代次管理。

**验收**：隔离测试并发编辑、删除重建、旧端能力不足、保存成功但部分节点离线、撤权后重开 TUI、失序响应、恢复后补同步、脱敏，以及 `install-sbm.sh` 校验失败拒绝安装与 `sbm upgrade` 拒绝在 VPS 托管路径执行。不要用真实 VPS 验证。

### PR 2 · 节点与账户 TUI

基于 `v0.13.0` 升级后的 [sbm-ui](../crates/sbm-ui/src/tui.rs) 与[运维原型](../crates/sbm-ui/examples/tui-preview/operator.rs) 落地交互界面。绘制不做 I/O；异步结果绑定目标和请求代次，不接受旧任务覆盖新结果。

- 总览默认只标异常与未知，`v` 展开健康、版本和同步列。预览节点角色（Portal / Edge）、状态、版本、三指纹同步状态、TLS 剩余天数与授权账户数。限制并发 SSH，慢节点不阻塞全表；保留最后成功观测及时间，标明过期和当前错误。
- `→`/`l`、`Space` 或 `Enter` 从节点进入授权账户列表，再进入账户全局详情；`a` 直接查看全部账户。账户详情直接集成 `v0.9.0`–`v0.12.0` 的特权状态、节点准入策略、每机自报实例/客户端线索与数据面近 7 天来源 IP/网段统计，明确标注全局用量、来源覆盖节点与策略确认范围。
- `e` 原地编辑授权，优先定位来路节点，`Space` 切换、`Enter` 一次保存。至少保留一个有效授权节点，禁止把空勾选序列化为“授权全部”。未保存返回默认继续编辑。
- 按稳定账户身份保存。撤销来路节点授权后返回列表选下一行，无下一行选上一行，空列表不自动打开其他账户。支持创建、启停、选线策略、订阅链接和二维码按需展示、用量与连接查看、边缘补同步排查及一键隐私遮罩。

**验收**：中英文、宽窄屏、无色、隐私遮罩、键盘回退、草稿冲突、空列表、过期观测、秘密按需展示与脱敏。

### PR 3 · 节点部署与回滚 TUI

为 [deploy.rs](../crates/sbm/src/deploy.rs) 和 [rollback.rs](../crates/sbm/src/rollback.rs) 提供结构化步骤进度，保持 CLI 输出兼容。复用 `v0.11.0` 的门户与边缘单节点部署/回滚原语，明确标示目标节点角色（Portal / Edge），坚持显式单节点确认，不做批量并发部署。

- 展示目标节点、角色、当前和目标代次及版本，默认取消。明确确认后进入进度详情；`Esc` 返回总览不取消任务，可再次查看。
- SSH 断线后先用 `list_remote_generations` 只读核实目标代次及当前指向，再核实服务健康、实际运行版本与边缘 `status.json` 指纹。代次存在不等于部署成功。证据不足或已被其他部署替代时如实显示，不盲目重放写操作。

**验收**：覆盖门户与边缘角色核验、默认取消、离开后重进、切换前后断线、指针已切但服务不健康，以及并发部署改变当前代次。

---

## 7. 延后与后续议题

- **边缘节点流量统计与独立配额保护（含多节点批量编排）**：每节点独立 `billing_day` / `plan_total` / `privileged_reserve`、边缘流量采集与独立自动熔断，以及跨多节点的并发编排优化，待边缘节点实际运行后另立专题评估，不纳入 `v0.11.0` 或 `v0.14.0` 门禁。
- **macOS `.app` bundle、原生通知中心、轻量系统托盘与商业签名扩展**：在需要 macOS 原生桌面通知（`UNUserNotificationCenter`）、菜单栏/系统托盘（如独立 `tray-icon` crate）或具备 Apple Developer ID / Notarization 与 Windows Authenticode 证书时，再引入 macOS `.app` bundle、跨端托盘快捷控制与预留的 CI 商业签名挂钩，并按需扩展 `windows-arm64` 原生构建。
- **客户端不可变对象安全 GC**：为 `store/<sha256>/sing-box` 与 `rules/<sha256>.srs` 设计不误删已提交状态、运行实例或 Linux TUN 特权快照引用对象的安全回收策略。
- **本机离线 GeoIP（MMDB）丰富、路径持久化与可选在线查询**：若后续高频排查来源 IP 归属地与 ASN，可在本机渲染层叠加纯 Rust `maxminddb`（`Reader::open_readfile`，保持 `unsafe_code = "deny"`、零外部请求），按需将 `OperatorConfig` 升级为原子读-改-写以持久化默认 `.mmdb` 路径；如需在线查询另立专题评估隐私与缓存边界。
