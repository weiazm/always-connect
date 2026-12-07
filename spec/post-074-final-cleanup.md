# 0.7.4 后收口清理与功能覆盖归零方案

本文档把 `v0.7.4` 之后的剩余历史豁免清零与功能登记缺口拆成三个互不冲突的 Codex 执行工作包（`CLN-1`、`CLN-2`、`CLN-3`），供执行线程严格按契约实施，不自行扩大范围或重新设计。

执行顺序与并发边界：
- **第一波（可与网络可观测性第 3/4 批并行，零文件交集、不启虚拟机）**：`CLN-1` 与 `CLN-2`。
- **第二波（待网络可观测性第 3 批 PR #134 合入 `main` 后启动，不与第 4 批虚拟机用例冲突）**：`CLN-3`。
- **第三波（待 `CLN-1`、`CLN-2`、`CLN-3` 与可观测性第 4 批全部合入 `main` 后由协调线程统一发版）**：同步 `HANDOVER.md`、升级版本至 `0.7.5`（构建 45）、验证主线全套 CI（含 `macos-intel`）全绿后发布 `v0.7.5`（不自动安装到「应用程序」）。

---

## CLN-1：清零未用 FFI 豁免并拆分 `ffi.rs`、`cisco.rs`、`egress_control.rs`

### 目标
1. 删除最后 4 个无 Swift `@_silgen_name` 调用的旧 C FFI 导出，将 `scripts/arch-guard-check.py` 中的 `LEGACY_FFI` 清零。
2. 拆分 `core/src/ffi.rs`（2,359 行）、`core/src/cisco.rs`（1,523 行）、`core/src/egress_control.rs`（1,403 行），使拆分后每个生产源文件均不超过 1,400 行，并从 `LEGACY_LINE_LIMITS` 移除这 3 个文件。
3. 让 `scripts/arch-guard-check-test.py` 不再硬编码绑定具体历史文件名，避免后续清零 `LEGACY_LINE_LIMITS` / `LEGACY_FFI` 时单测失效。

### 具体改动
1. **删除 4 个旧 C FFI 导出**：
   - `ac_engine_resolve`：删除该导出函数；将 `core/src/ffi` 单测中原先调用 `ac_engine_resolve` 的 3 处改为测试 `ac_engine_resolve_detail`（或直接测内部 `Engine::resolve`）。
   - `ac_hysteria_parse_uri`：删除该导出函数（已被 `ac_proxy_link_parse` 替代；`core/src/split_proxy/hysteria.rs` 中的旧注释由 `CLN-2` 清理，本包不碰 `hysteria.rs`）。
   - `ac_proxy_only_start`：删除该导出函数（已被 `ac_proxy_only_start_with_egress` 替代）。
   - `ac_proxy_only_stop`：删除该导出函数（已被 `ac_proxy_only_stop_handover` 替代）。
2. **拆分 `core/src/ffi.rs`（保持 Rust 2018 模块根结构）**：
   - 保留 `core/src/ffi.rs` 作为模块根与公共 FFI 辅助函数，按职责拆出子模块至 `core/src/ffi/`（例如 `engine.rs`、`network.rs`、`cisco.rs`、`oc.rs`、`proxy.rs`、`diagnostics.rs`、`tests.rs`）。
   - 所有保留的 C 导出必须继续保持 `#[no_mangle] pub extern "C" fn` 与完全一致的函数名、参数类型（遵守 `ffi-abi-check.py`，不使用 `Bool` 或 8/16 位整数）和返回契约。
   - 在 `scripts/ci-scope-test.py` 补一条子模块路径用例（如 `core/src/ffi/proxy.rs` 触发 `code=True, intel=True`），验证 `ci-scope.py` 的 `"core/src/ffi"` 前缀覆盖拆分后的目录。
3. **拆分 `core/src/cisco.rs`**：
   - 保留 `core/src/cisco.rs` 作为模块根，利用已有的 `core/src/cisco/` 目录按职责拆出子模块（如解析/进程交互模块与 `tests.rs`），非测试文件均 ≤ 1,400 行；不改变状态机、退避、审批判定和回调行为。
4. **拆分 `core/src/egress_control.rs`**：
   - 保留 `core/src/egress_control.rs` 作为模块根，将内联测试迁至 `core/src/egress_control/tests.rs`（若生产代码仍超 1,400 行则按职责再拆一个清晰子模块），非测试文件均 ≤ 1,400 行；不改变出口保护判定与放行行为。
5. **更新架构门禁与测试**：
   - `scripts/arch-guard-check.py`：`LEGACY_FFI = set()`；从 `LEGACY_LINE_LIMITS` 移除 `core/src/ffi.rs`、`core/src/cisco.rs`、`core/src/egress_control.rs`。
   - `scripts/arch-guard-check-test.py`：对历史大文件棘轮与 `LEGACY_FFI` 豁免测试改为在用例内通过临时覆盖 `guard.LEGACY_LINE_LIMITS` / `guard.LEGACY_FFI` 注入虚拟路径与符号，确保后续完全清空两个豁免表后测试仍完整覆盖棘轮逻辑。
   - 更新 `DESIGN.md` 中已登记的 **§97.2**（记录 `LEGACY_FFI` 已清零及三份核心文件迁出历史大文件名单），不新增未登记的小节号，也不修改 `docs/features.toml`。

### 文件边界与禁区
- 允许修改：`core/src/ffi.rs`、`core/src/ffi/*`、`core/src/cisco.rs`、`core/src/cisco/*`、`core/src/egress_control.rs`、`core/src/egress_control/*`、`scripts/arch-guard-check.py`、`scripts/arch-guard-check-test.py`、`scripts/ci-scope-test.py`、`DESIGN.md`（仅 §97.2）。
- 禁止修改：`core/src/split_proxy/hysteria.rs`、`core/src/config_share.rs`、`Sources/`、`docs/features.toml`、`scripts/vm-tests/`、`spec/vm-tests/`；不启动虚拟机。

### 验证要求
- `cd core && cargo test`
- `python3 scripts/ffi-abi-check.py`
- `python3 scripts/arch-guard-check.py` 与 `python3 scripts/arch-guard-check-test.py`
- `python3 scripts/ci-scope-test.py`
- `scripts/build-local.sh --tests`（全通过）
- PR 所选 CI（含 `macos-intel`）全绿、敏感词扫描通过后合入 `main`。

---

## CLN-2：拆分 `core/src/split_proxy/hysteria.rs` 与 `core/src/config_share.rs`

### 目标
将剩余两份超过 1,400 行的 Rust 生产文件拆分为清晰的 Rust 2018 子模块结构，使拆分后所有非测试文件均 ≤ 1,400 行，并从 `LEGACY_LINE_LIMITS` 移除这两项。

### 具体改动
1. **拆分 `core/src/split_proxy/hysteria.rs`（当前 2,008 行）**：
   - 保留 `core/src/split_proxy/hysteria.rs` 作为模块根，按职责拆出子模块到 `core/src/split_proxy/hysteria/`（例如 `uri.rs`、`process.rs`、`probe.rs`、`tests.rs`），每份生产文件均 ≤ 1,400 行。
   - 同步修正文件头部提到旧符号 `ac_hysteria_parse_uri` 的过时注释，改为 `ac_proxy_link_parse`。
   - 不改变 Hysteria2 进程生命周期、配置生成、停服探测与 URI 解析行为。
2. **拆分 `core/src/config_share.rs`（当前 1,999 行）**：
   - 保留 `core/src/config_share.rs` 作为模块根（保证 `docs/features.toml` 中对 `core/src/config_share.rs` 的引用持续有效），按职责拆出子模块到 `core/src/config_share/`（例如 `schema.rs`、`merge.rs`、`tests.rs`），每份生产文件均 ≤ 1,400 行。
   - 不改变配置导出、导入预览、合并策略、`--replace-dns` 和快照回滚行为。
3. **更新架构门禁**：
   - 在 `scripts/arch-guard-check.py` 的 `LEGACY_LINE_LIMITS` 中移除 `core/src/split_proxy/hysteria.rs` 与 `core/src/config_share.rs`（若 `CLN-1` 已先合入则基于最新 `main` 变基后提交）。
   - 在 `DESIGN.md` 的 **§97.2** 中同步记录两份文件迁出历史大文件名单，不修改 `docs/features.toml`。

### 文件边界与禁区
- 允许修改：`core/src/split_proxy/hysteria.rs`、`core/src/split_proxy/hysteria/*`、`core/src/config_share.rs`、`core/src/config_share/*`、`scripts/arch-guard-check.py`、`DESIGN.md`（仅 §97.2）。
- 禁止修改：`core/src/ffi*`、`core/src/cisco*`、`core/src/egress_control*`、`Sources/`、`docs/features.toml`、`scripts/vm-tests/`、`spec/vm-tests/`；不启动虚拟机。

### 验证要求
- `cd core && cargo test`
- `scripts/config-share-test.sh`
- `python3 scripts/arch-guard-check.py` 与 `python3 scripts/arch-guard-check-test.py`
- `scripts/build-local.sh --tests`（全通过）
- PR 所选 CI 全绿、敏感词扫描通过后合入 `main`。

---

## CLN-3（第二波，待 PR #134 合入 `main` 后启动）：功能覆盖 `todo:` 归零、清空 `LEGACY_LINE_LIMITS` 与登录重试状态迁移

### 目标
1. 补齐 `docs/features.toml` 剩余的 5 条历史 `todo:`（完成后 `scripts/feature-coverage-check.py` 报告 **0 pending entries**）。
2. 拆分 `Sources/App/SettingsPages.swift`（并核对 `Sources/Helper/HelperDaemon.swift`），使 `scripts/arch-guard-check.py` 的 `LEGACY_LINE_LIMITS` 清空为 `{}`。
3. 迁完 `DESIGN §32.5` 清单中最后一项 Swift 常驻重试状态（§69.10 受保护登录无响应时重试两次的判定逻辑）。

### 具体改动
1. **`route-ownership` 诊断包脱敏汇总（消去 `docs/features.toml` 中 `route-ownership.diagnostics_bundle` 的 `todo:`）**：
   - 在 `core/src/route_owner.rs` 新增只读脱敏摘要结构与函数（读取当前 `route-ledger` 与 `proxy` 路由台账，仅输出状态与计数：开机标识是否匹配、隧道默认路由是否存在、直连路由条数、代理路由条数、待清理记录条数；**严禁出现任何 IP、域名、网关地址或网卡之外的用户标识**）。
   - 经后台服务现有诊断采集路径（或只读 FFI / 状态 JSON）传入 `core/src/diagnostics.rs`，在脱敏诊断包新增固定条目（例如 `id: "route.ledger"`），由 `scripts/diagnostics-redaction-test.sh` 覆盖零敏感信息断言。
   - 更新 `docs/features.toml` 中 `route-ownership.diagnostics_bundle = ["checkup", "route.ledger"]`。
2. **`offline-pause` 命令行状态区分（消去 `offline-pause.cli` 的 `todo:`）**：
   - 在 `Sources/App/ControlStatus.swift` 的 `snapshot()` 中保持 `connection.state == "reconnecting"` 向下兼容，同时在 `connection` 对象补充 `"pause_reason"`：当 `manager.panelConnectionState == .reconnecting && manager.detail == "等待网络恢复"` 时返回 `"no_network"`，否则返回 `null`。
   - 在 `core/src/control/mod.rs` 的人类可读格式化中，当 `state == "reconnecting"` 且 `pause_reason == "no_network"` 时展示 `"等待网络恢复（暂停重连）"`（区分于普通 `"正在重连"`）。
   - 在 `scripts/control-test.sh` 与 `core/src/control/mod.rs` 单测中覆盖 JSON 与文本两种输出。
   - 遵守 `docs/cli-actions.txt` 单一归属约束，更新 `docs/features.toml` 中 `offline-pause.cli = "none: 使用 status 和 watch 查看，无物理网络暂停时通过 connection.pause_reason 区分"`。
3. **`traffic` 命令行逐连接流量查询（消去 `traffic.cli` 的 `todo:`）**：
   - 在 `docs/cli-actions.txt`、`core/src/control/read_actions.rs` 与 `Sources/App/ControlStatus.swift` 新增只读命令 `traffic`：`alwaysconnect traffic [--via <all|vpn|proxy|direct|local>] [--query <关键字>] [--json]`（`read`、`none`、`traffic`）。
   - App 侧复用 `HelperClient.shared.fetchConnections` 与 `ConnectionsPage.group`（单次按需读取；若采样瞬时速率，须确保调用方结束后立即释放 `ac_traffic_stop()`，不留后台轮询或常驻内存），支持 `--via` 过滤与 `--query` 大小写不敏感匹配进程/地址/主机/协议/原因，并输出结构化数组（含 `process`、`address`、`protocol`、`via`、`reason`、`count`、`down_bps`、`up_bps`）及简洁文本表格。
   - 在 `scripts/control-test.sh` 覆盖 `traffic` 命令的参数校验、过滤与 JSON/文本输出。
   - 更新 `docs/features.toml` 中 `traffic.cli = "traffic"`。
4. **`notificationAggregation` 分享去向收口（消去 2 处 `todo:`）**：
   - 掉线通知合并开关在命令行中已归入本机偏好键 `local.notification_aggregation`，与菜单栏网速、全局热键同属个人展示偏好；按维护者 2026-12-07 授权按建议收口，将 `docs/features.toml` 中两处 `todo:` 更新为 `none: 掉线通知合并属于本机展示偏好（同菜单栏网速与全局热键），不随配置分享（维护者 2026-12-07 确认）`。
5. **拆分 `Sources/App/SettingsPages.swift` 并清空 `LEGACY_LINE_LIMITS`**：
   - 按设置页职责将 `Sources/App/SettingsPages.swift` 拆分为 `SettingsPages.swift`（壳与通用辅助视图）及独立页面文件（如 `GeneralSettingsPage.swift`、`CredentialsSettingsPage.swift`、`SplitSettingsPage.swift`、`DiagnosticsSettingsPage.swift`），每份文件均 ≤ 1,400 行。
   - 更新 `scripts/feature-coverage-check.py` 中对 `LeakCheckItem(id:` 的扫描，改为扫描 `Sources/App/*.swift`（不再写死单文件 `SettingsPages.swift`），并同步更新 `scripts/feature-coverage-check-test.sh`。
   - 核对 `Sources/Helper/HelperDaemon.swift` 行数：若已 ≤ 1,400 行则直接从 `LEGACY_LINE_LIMITS` 移除；若因 PR #134 略超 1,400 行则抽出一组内聚扩展文件使其 ≤ 1,400 行后再移除。
   - 在 `CLN-1` 与 `CLN-2` 均已合入后，将 `scripts/arch-guard-check.py` 中的 `LEGACY_LINE_LIMITS` 清空为 `{}`。
6. **迁完 `DESIGN §32.5` 最后一项受保护登录重试状态（§69.10）**：
   - 在 Rust 侧新增小型纯状态机（如 `core/src/protected_login.rs` + 极薄 C ABI，遵守 32 位整数约定），管理"后台服务无响应时最多重试 2 次、每次间隔 1500 ms；收到应答/手动断开/停止时清零"的决策与计数，覆盖全部分支单测。
   - `Sources/App/HelperClient+Connection.swift` 改为调用该 Rust 状态机，仅保留 `DispatchQueue.main.asyncAfter` 壳与界面提示文案，不改变 §69.10 行为与 `scripts/on-demand-test.sh` 接线断言。
   - 同步更新 `DESIGN.md`：在 `§32.5` 标注迁移清单已清空，并新增 **§一百（100.1 / 100.2）** 记录本次功能覆盖收口、设置页拆分与状态机迁移，同时将 `100.1` / `100.2` 登记进 `docs/features.toml`。

### 文件边界与禁区
- 启动前提：PR #134、`CLN-1`、`CLN-2` 均已合入 `main`（或本包最后变基到包含三者的最新 `main`）。
- 禁止修改：`scripts/vm-tests/`、`spec/vm-tests/`、`docs/mac-proof-checklist.md` 中可观测性第 4 批负责的内容；不启动虚拟机；不安装到 `/Applications`。

### 验证要求
- `cd core && cargo test`
- `python3 scripts/ffi-abi-check.py`
- `python3 scripts/arch-guard-check.py` 与 `python3 scripts/arch-guard-check-test.py`（确认 `LEGACY_FFI == set()` 且 `LEGACY_LINE_LIMITS == {}`）
- `python3 scripts/feature-coverage-check.py` 与 `scripts/feature-coverage-check-test.sh`（确认 `0 pending entries`）
- `scripts/control-test.sh`、`scripts/diagnostics-redaction-test.sh`、`scripts/on-demand-test.sh`
- `scripts/build-local.sh --tests`（全通过）
- PR 所选 CI（含 `macos-intel`）全绿、敏感词扫描通过后合入 `main`。
