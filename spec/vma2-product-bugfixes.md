# VMA-2 签名来宾实测暴露的三类产品 Bug 修复方案

**状态** · 待执行（由独立 Codex 线程 `BUG-VMA2` 离线实现、通过单测与 CI 后合入 `main`；合入且 `VMA-3` 释放虚拟机后，由 `VMA-2` 变基复跑 10 条高危 P1 用例验收并合入 PR #147，最终统一发布 `v0.7.7`）。

背景：[PR #147](https://github.com/weiazm/always-connect/pull/147)（`VMA-2`）在签名 macOS 26.6.2 来宾实跑 10 条高危 P1 用例后，直接暴露出三类真实产品缺陷（已在源码中逐行核实根因）：
1. **`DROP-10`**：自建连接首连封网（`holding`，尚无 `oc_engine` 实例）期间修改放行网段（如增加 `203.0.113.0/24`），设置已保存，但 5 秒后仍未写入当前生效的 PF 防火墙锚点，违反「规则和开关改了就立即生效」硬规则。
2. **`DIAG-06`**：自建连接首连封网（`holding`，`self.engine == nil && self.proxyOnly == nil`）期间运行一键体检，`HelperDaemon.runLeakCheck` 落入 `ac_cisco_network_check()`，而该函数只读取 Cisco `kill_switch` 状态，导致体检漏报全部正在生效的断线保护规则（`protection_rows: []`）。
3. **`DROP-11` / `OWN-01` / `OWN-03` / `OFF-01`（及既有 `cases_observability.rb` 绕路）**：断线保护关闭时向不可达端点发起自建连接（或连接中 `openconnect` 被杀、无物理网暂停重连），随后执行 `disconnect` 时，迟迟无法在 12–15 秒内回到 `disconnected` / `direct` 状态，且 `OWN-01` 首次连接失败后 `status.last_error` 的可见性与快速断开收敛存在缺陷。

---

## 修复包 `BUG-VMA2` 详细规格

### 1. 首连封网态（`holding`）支持实时更新放行网段到当前 PF 锚点（修复 `DROP-10`）

**根因定位**：
- `Sources/Helper/HelperDaemon.swift` 的 `setDirectDomains` / `setDirectRuleText` 在 `self.engine == nil` 时仅更新内存字符串 `self.directRuleText`，未同步更新正在生效的 `NetworkGuard` 拦截规则。
- `core/src/network_guard.rs` 的 `Inputs::login(...)` 仅采集当前物理接口附着的局域网（LAN），未合并用户配置的静态直连 CIDR 网段；且 `NetworkGuard` 缺少在不换 `holder`、不重连引擎的前提下原地刷新当前持有规则 `allow_networks` 的能力。

**具体改动**：
1. **Rust 侧（`core/src/network_guard.rs` + `core/src/ffi/network.rs`）**：
   - 在 `NetworkGuard` 新增只读安全边界的原地更新方法（如 `update_held_allow_networks(&self, allow_networks: Vec<String>) -> Option<String>`，及对应 32-bit 安全 C ABI `ac_guard_update_allow_networks`）：
     - 仅当当前存在生效的 `record`、且 `!record.connected`、且 `record.holder != CISCO_HOLDER`（即自建连接封网态；绝不影响 Cisco 严格模式或未封网状态）时执行；
     - 保留原 `holder`、`login_generation`、`gateway_ips`、`physical_if`、`login_port`、`login_udp`、`strict_dns` 等全部字段不变，仅把 `allow_networks` 更新为传入的合法 IPv4 CIDR 列表（与当前物理接口 LAN 合并去重，拒绝非法格式，确保只收不放宽非声明网段）；
     - 仅当计算出的 `allow_networks` 与当前 `record.inputs.allow_networks` 不同时，调用 `apply_locked` 原地重载 PF 锚点并触发 `crate::reroute::request(crate::reroute::RULES)`；相同时直接返回成功不做多余写盘。
   - **同时在首连建立登录拦截（`install_login`）时**，允许把当前已启用的静态直连网段一起传入 `allow_networks`（与 LAN 合并），避免首连刚进入 `holding` 时已有放行网段缺失。
   - 辅助解析函数复用既有 Rust `SplitRules`（从 `directRuleText` 提取合法直连 IPv4 CIDR，且不把被例外排除的网段放行；注意直连开关关闭时传空列表，仅保留本机 LAN）。
2. **Swift 侧（`Sources/Helper/HelperDaemon.swift`、`Sources/Helper/NetworkGuard.swift`）**：
   - 在 `HelperDaemon.setDirectDomains` 与 `setDirectRuleText` 中，当 `self.engine == nil` 且 `NetworkGuard.shared.isHolding`（非 Cisco holder）时，立即调用新 FFI 将 `directRuleText` 中的直连网段同步刷新到当前 `NetworkGuard` 锚点，**不重启或新建引擎、不触发重新连接**。
   - 核对 `Sources/App/ActionConfiguration.swift` / `HelperClient+SplitProxy.swift`：确认命令行 `config set split.direct.rules` 或界面保存直连规则时，即使当前处于 `holding`（`state == .disconnected && networkHeld` 或 `reconnecting`），也一定会把更新后的直连规则推送到后台服务（若存在因 `state == .disconnected` 而跳过推送的条件，一并修正）。
3. **单测**：
   - Rust 单测覆盖：`holding` 态下新增 `203.0.113.0/24` 后预期 PF 规则立即包含该网段放行、删除后规则立即撤回、原 `holder` 与 `login_generation` 不变、Cisco holder 不受影响、非法网段被拒绝、重复相同列表不触发冗余加载。
   - 检查 `scripts/ffi-abi-check.py` 与 `scripts/arch-guard-check.py`（若新增 FFI 须遵守 32-bit 参数规范且有对应 Swift `@_silgen_name` 调用，并在 PR 触发 `macos-intel` CI）。

---

### 2. 无引擎自建封网态一键体检准确核验当前拦截规则（修复 `DIAG-06`）

**根因定位**：
- `Sources/Helper/HelperDaemon.swift` 的 `runLeakCheck` 仅判断 `self.engine` 与 `self.proxyOnly`，当自建连接在无引擎 `holding` 态时落入 `ac_cisco_network_check()`。
- `ac_cisco_network_check()` 只读 `kill_switch`（Cisco holder），因此对自建连接的 `NetworkGuard` 封网一无所知，体检完全缺失 `protection.rules`、`protection.pf`、`protection.anchor`、`protection.ipv6` 等核心检查项。

**具体改动**：
1. **Rust 侧（`core/src/network_check.rs` + `core/src/ffi/diagnostics.rs`）**：
   - 检查 `ac_cisco_network_check()`（或新增由 `HelperDaemon.runLeakCheck` 调用的只读体检入口，不新增不必要 XPC）：
     - 当既没有 `oc_engine` 也没有 `proxyOnly`，且 `kill_switch` 未持有、但 `network_guard::held()` 正持有非 Cisco 的封网记录（`!connected && holder != CISCO_HOLDER`）时，基于该 `record.inputs` 构造 `Expected`：
       - `tunnel: None`
       - `physical: inputs.physical_if`
       - `vpn_gateways: inputs.gateway_ips`
       - `rules: crate::network_guard::text(false, &inputs)`
       - `protection: true`
       - `epoch: inputs.login_generation`
       - `direct_table: inputs.direct_table`（以及必要字段）
     - 执行纯只读 `network_check::run_with(&expected, ...)`，完整核验当前已加载 PF 锚点规则、pf 启用状态、调用链与 IPv6 防护，**绝不修改 PF 规则、路由或任何设置**。
2. **Swift 侧（`Sources/Helper/HelperDaemon.swift`）**：
   - 确保 `runLeakCheck` 在 `self.engine == nil && self.proxyOnly == nil` 时经由上述路径返回包含 `protection.rules` / `protection.pf` / `protection.anchor` / `protection.ipv6` 的完整体检结果（仍在后台 utility 队列执行，不阻塞 `queue`）。
3. **单测**：
   - Rust 单测覆盖：无引擎 + `NetworkGuard` 自建封网态下执行体检，验证返回 `protection.rules`、`protection.pf`、`protection.anchor`、`protection.ipv6` 均通过，且 PF 锚点与任何设置未被改动；未封网空闲态行为保持不变。

---

### 3. 预建连/失败/断网态下 `disconnect` 快速收敛到 `direct` 并暴露失败原因（修复 `DROP-11` / `OWN-01` / `OWN-03` / `OFF-01`）

**根因定位**：
- **预建连态断开过慢**：`Sources/App/HelperClient+Connection.swift` 的 `disconnect()` 无条件调用 `retire(relay)` 把 `CertificateRelay` 继续保活 6 秒；同时 `core/src/oc_engine/lifecycle.rs` 的 `stop()` 对尚未建起隧道（`!c.hook_fired && c.tunnel_if.is_none()`）的 `openconnect` 仍发 `SIGTERM` 后等满 8.0 秒才 `SIGKILL`。当端点不可达或 `openconnect` 阻塞在握手/重试时，手动 `disconnect` 很容易拖过 12–15 秒导致 `wait --until direct` 超时。
- **断开收敛与状态同步**：核对 `HelperClient+Connection.swift`、`HelperDaemon.swift` 与 `core/src/oc_engine/lifecycle.rs` 在以下场景调用 `disconnect` 时的完整时序：
  1. `drop-protection off` 且端点不可达（`DROP-11`、`OWN-01`）；
  2. `openconnect` 正在连接或刚被 `kill -9`（`OWN-03`）；
  3. 无物理网络 `link-down` 暂停重试期间（`OFF-01`）；
  4. 排查并修复任何导致 `HelperClient` 停留在 `connecting`/`reconnecting`、`preparingEngine` 未清、或 `oc_engine` 等待子进程/管道/路由核验超过几秒才发出 `Terminal::StoppedManual` 的卡点。
- **首次失败原因可见性（`OWN-01`）**：核对当自建连接（断线保护关）连向不可达测试端点首次退出（`child exited without connect hook`）时，`oc_engine` 推送的 `detail` 与 `HelperClient.lastError` 是否及时填充到 `alwaysconnect status --json` 的 `last_error`（非 `null`、非 `"状态未知"`），避免用户和 `OWN-01` 看到空错误。

**具体改动**：
1. **Rust 侧（`core/src/oc_engine/lifecycle.rs`）**：
   - 在 `stop()` 中区分「已有隧道会话（`c.hook_fired || c.tunnel_if.is_some()`）」与「尚未建连（`!c.hook_fired && c.tunnel_if.is_none()`）」：
     - 已有隧道会话时仍发 `SIGTERM` 并保留 8.0 秒宽限让 `openconnect` 完成服务端登出；
     - **尚未建连时**无会话可登出：发 `SIGTERM` 后仅等待 **1.0 秒**即发 `Event::StopKill`（`SIGKILL`），确保手动断开在 ~1 秒内完成退出并进入 `finish_manual_stop` → `Terminal::StoppedManual`；
     - 核对 `finish_manual_stop`：若本次从未运行过 `connect` hook 且 `tunnel_if` 为 `None`、也未写入过隧道/直连路由，避免不必要的慢外部探测阻塞状态发布，确保迅速推送 `disconnected` 且无 `openconnect` 残留与 `direct-routes` 残留。
   - 核对首次建连失败（无 connect hook 退出）的错误原因传递路径，确保向 App 推送清晰脱敏错误文案。
2. **Swift 侧（`Sources/App/HelperClient+Connection.swift`、`Sources/App/HelperClient.swift`、`Sources/Helper/HelperDaemon.swift`）**：
   - 在 `HelperClient.disconnect()` 的自建连接分支：若断开前 `!showsConnected`（未建起隧道，无需等 openconnect 登出），**立即调用 `relay?.stop()`**（不再 `retire(relay)` 拖 6 秒），立即打断任何阻塞在 `CertificateRelay` 上的握手连接！
   - 确保 `disconnect()` 与 `startOwnConnection` 之间若存在并发竞态（如 `connect` 仍在准备或 `proxy.connect` 迟到），凭 `protection.isSessionCurrent(session)` 与 `HelperDaemon.startGeneration` 彻底取消，绝不在用户断开后又起新引擎。
   - 确认当自建连接在重试期间收到失败 `detail` 时，App 将清晰脱敏的失败原因反映到 `ControlStatus.snapshot()["last_error"]`（断开成功回到 `disconnected` 后的行为保持既有契约）。
3. **单测**：
   - Rust 单测覆盖：预建连态（`!hook_fired`）`stop()` 调度 1 秒 `StopKill` 并在退出后迅速触发 `Terminal::StoppedManual`；已建连态（`hook_fired`）仍保留 8 秒登出宽限。
   - Swift / 集成脚本测试覆盖：`disconnect()` 在未建连态立即停止 relay 且迅速收敛到 `disconnected` + `holding = false`；首次建连失败 `status.last_error` 非空。

---

### 文档与登记要求
- 在 `DESIGN.md` 新增 **§一百零二**（`102.1` 首连封网态放行网段即时生效、`102.2` 无引擎封网态体检核验保护规则、`102.3` 预建连断开快速收敛与失败原因呈现），写明验证级别（离线单测/脚本级 + 待 VMA-2 签名来宾复测闭环）。
- 在 `docs/features.toml` 登记 `102` / `102.1` / `102.2` / `102.3`（对应 `drop-protection`、`diagnostics`、`own-connection` 或 `[non_features]`），确保 `python3 scripts/feature-coverage-check.py` 报告 **0 pending entries**。
- 不修改任何虚拟机脚本（`scripts/vm-tests/` 由 `VMA-2` / `VMA-3` 各自维护），**不启动宿主机虚拟机**（避免与 `VMA-3` 争抢 Tart 槽位），不修改 `/Applications`。

### 验证要求
- `cd core && cargo test`
- `python3 scripts/ffi-abi-check.py`
- `python3 scripts/arch-guard-check.py` 与 `python3 scripts/arch-guard-check-test.py`
- `python3 scripts/feature-coverage-check.py` 与 `python3 scripts/feature-coverage-check-test.sh`
- `scripts/control-test.sh`、`scripts/session-test.sh`、`scripts/on-demand-test.sh`
- `scripts/build-local.sh --tests`（全通过）
- PR 所选 CI（含 `macos-intel`，因涉及 FFI）全绿、敏感词扫描通过后合入 `main`。
