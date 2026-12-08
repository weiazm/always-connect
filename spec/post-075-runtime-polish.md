# 0.7.5 本机复检与遗留问题收口方案

**状态** · 已全部合入 `main`（`POL-2` PR #142、`POL-1` PR #143），纳入 `0.7.6`（构建 46），验证记录见 [DESIGN §一百零一](../DESIGN.md#一百零一075-本机复检与遗留问题收口)。

背景：在 `v0.7.5`（构建 45）真机复检并逐项复核上一轮巡检清单后，确认上一轮 12 项建议中绝大部分均已落地并生效（包括旧版 `198.19.128/17 -> lo0` 路由与用户态 `alwaysconnect-vpnc.sh` 自动清理、架构门禁历史豁免归零、`docs/features.toml` 0 缺口、分流代理单线程 `poll` 与 `/tmp` 零残留），仅遗留 1 处诊断包占位段漏判，同时新发现 3 个高 ROI 的运行时问题。

本文档定义两个互不冲突的 Codex 执行工作包，供执行线程严格按契约实施，不自行扩大范围或过度设计。

执行顺序与并发边界：
- **并行波次（零源码文件重叠、不启虚拟机）**：`POL-1`（Swift App 侧）与 `POL-2`（Rust 核心侧）。
  - 两者分别登记 `DESIGN.md` 的 **§101.1** 与 **§101.2** 及 `docs/features.toml` 对应小节号；后合入的一方合并前按常规变基到最新 `main` 即可。
- **收尾发版（待 `POL-1`、`POL-2` 均合入 `main` 后由协调线程统一执行）**：更新 `Sources/App/Info.plist` 至 `0.7.6`（构建 46）、同步 `HANDOVER.md`、主线全套 CI（含 `macos-intel`）全绿且敏感词扫描通过后发布 `v0.7.6`（**严禁自动安装或替换 `/Applications/AlwaysConnect.app`**）。

---

## 刻意不纳入范围的事项（防过度设计）

- **建连期 `reroute` 合并窗口**：真机复检中 1 分钟内的 7 次 `reroute` 分布在 37 秒内，依次对应断开、升级重启、规则同步、登录、代理就绪、隧道就绪与 DNS 恢复等独立阶段；不盲目拉长 `SETTLE` 窗口，避免破坏「规则和开关立即生效」硬规则与相关延迟测试。
- **后台服务线程数**：WP3 后已由 74–83 降至 49–55，实测物理内存 14 MB、CPU 0.1–0.3%，属按需池（DNS 30 秒空闲回收）与活跃代理连接正常占用，暂不做高风险重构。
- **`alwaysconnect run` 遗留快照**：`core/src/control/run.rs` 在回滚失败时刻意保留 `alwaysconnect-run-*/snapshot.json` 供人工恢复，代码侧不增加自动删除逻辑，避免破坏断网兜底。
- **纯命名类低 ROI 改动**：如 `core/src/split_proxy/redirect.rs`、`scripts/vm-tests/host.py` 拆分等，当前不影响运行与门禁，不纳入本批。

---

## POL-1：消除主线程 4 秒重复验签与设置进程 `xpc-disconnected` 误报（Swift App 侧）

### 目标
1. 消除出口保护开启时 App 主线程每 4 秒同步做 5 次完整代码验签（真机实测约 139 次/分钟 `SecKeyVerifySignature` 与 macOS 主线程性能诊断告警）的问题，使稳态查询走轻量文件指纹缓存、零签名验算。
2. 消除打开「设置」窗口查询状态时，设置子进程正常关闭只读 XPC 连接向 `~/Library/Logs/AlwaysConnect/app.log` 刷 `xpc-disconnected` 误报的问题。

### 具体改动
1. **为 `HelperInstaller` 增加基于文件 `stat()` 指纹的轻量缓存（`Sources/App/HelperInstaller.swift`）**：
   - 保持安全边界不变：App 侧的 `installedHelperMatchesBundle` / `installedHelperOutdated` 仅用于 UI 展示与 XPC 兼容判断，真正提权边界仍由后台服务逐条审计令牌校验与 `PrivilegedBundle` root 验签保证。
   - `isTeamSigned`：运行中主程序自身的团队签名属性在进程生命周期内不变，改为只计算一次并缓存（`static let` 或锁保护惰性缓存），避免每次调用对 `Bundle.main` 重跑 `SecStaticCodeCreateWithPath` / `SecCodeCopySigningInformation`。
   - `installedHelperMatch`：
     - 定义轻量文件指纹结构（如 `FileStamp: Equatable`），通过 `stat()`（`lstat` / `stat` 遵循现有读取语义）记录 `(dev, ino, size, mtimeSec, mtimeNsec)`；文件不存在或不可 `stat` 时返回 `nil`。
     - 定义三元键 `(bundled: FileStamp?, installed: FileStamp?, receipt: FileStamp?)`，对应：
       1. App 包内 helper 路径（`Contents/Library/LaunchDaemons/AlwaysConnectHelper`）
       2. 已安装 helper 路径（`/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper`）
       3. 启动项清单路径（`/Library/LaunchDaemons/com.alwaysconnect.app.helper.plist`）
     - 用 `NSLock` 保护内存缓存（`(key: MatchKey, value: Bool?)`）：若三元键与上次完全相同，直接返回缓存结果，**不调用** `SecStaticCodeCreateWithPath`、`SecCodeCopySigningInformation` 或读取 plist；一旦任一文件被替换、删除、重写或元数据变化，指纹立即变化并重新计算。
     - 同时暴露 `static func invalidateMatchCache()`，供安装/更新完成及 `HelperClient.helperTransportLost` 调用作为双保险（例如 `installWithAdminPassword` 回调、`waitForUpdatedService` 轮询或收到结果后、`helperTransportLost` 中调用）。
     - 为便于单元测试直接验证缓存命中/失效逻辑，可将缓存判定内核抽成一个极小的无副作用类型（如 `HelperMatchCache`），接受可注入的 `stamp` 与 `compute` 闭包，生产环境用真实 `stat` 与原有 `codeHash` / `installedHelperReceipt` 实现。
2. **去除两处冗余双检（`Sources/App/HelperClient.swift`、`Sources/App/HelperClient+Connection.swift`）**：
   - `Sources/App/HelperClient.swift` 的 `egressRPC` 与 `Sources/App/HelperClient+Connection.swift` 中的 `guard !HelperInstaller.installedHelperOutdated, HelperInstaller.installedHelperMatchesBundle` 简化为 `guard HelperInstaller.installedHelperMatchesBundle`（`installedHelperMatchesBundle` 为 `true` 时必有 `installedHelperMatch == true`，天然满足 `!installedHelperOutdated`）。
3. **修复设置子进程只读 XPC 正常关闭误记 `xpc-disconnected`（`Sources/App/HelperClient.swift`）**：
   - 修改 `endReadOnlyConnection()`：先摘除本地引用与回调，再执行 `invalidate()`：
     ```swift
     func endReadOnlyConnection() {
         guard AppRole.isSettings else { return }
         let closing = connection
         connection = nil
         closing?.interruptionHandler = nil
         closing?.invalidationHandler = nil
         closing?.invalidate()
     }
     ```
   - 在 `ensureConnection` 的 `interruptionHandler` 与 `invalidationHandler` 中，仅在 `!AppRole.isSettings` 时调用 `Observability.record(.xpcDisconnected)`（与 `helperTransportLost` 保持一致），确保只有主菜单栏 App 真正与后台服务断连时才记录该事件。
   - 在 `helperTransportLost` 中顺手调用 `HelperInstaller.invalidateMatchCache()`，避免后台服务替换瞬间残留旧缓存。
4. **新增单测与接线检查，并接入本地与 CI**：
   - 新增 `scripts/helper-installer-test.sh`（使用 `mktemp -d` + `EXIT` trap 清理临时目录，严禁硬编码 `/tmp` 路径）：
     - 编译并运行 Swift 测试，验证 `HelperMatchCache`：① 同指纹连续读取只执行 1 次签名计算；② 替换或修改目标文件后指纹变化立即触发重算；③ 文件删除切换回 receipt 路径并更新缓存；④ `invalidate()` 强制重算；⑤ 多线程并发读取无竞争崩溃。
     - 对 `Sources/App/HelperClient.swift` 与 `Sources/App/HelperClient+Connection.swift` 做静态接线断言：确认已无 `!HelperInstaller.installedHelperOutdated, HelperInstaller.installedHelperMatchesBundle` 冗余双检，`endReadOnlyConnection` 在 `invalidate()` 前置空 `connection` 与回调，且 `xpcDisconnected` 仅对 `!AppRole.isSettings` 记录。
   - 将 `scripts/helper-installer-test.sh` 接入 `scripts/local-checks.sh`（放并行名单）与 `.github/workflows/ci.yml`（`macos` job），确保通过 `scripts/arch-guard-check.py` 的测试接线门禁。
5. **同步文档与登记**：
   - 在 `DESIGN.md` 新增 **§一百零一** 与 **§101.1**（记录本次主线程重复验签缓存与设置进程 XPC 断连误报修复、验证级别及改前/改后对比口径，明确真机稳态 `SecKeyVerifySignature` 归零待装版后复测）。
   - 在 `docs/features.toml` 的 `[non_features]` 登记 `"101.1"`（说明属于内部开销与观测质量优化），并确认 `scripts/feature-coverage-check.py` 通过（0 pending entries）。

### 文件边界与禁区
- 允许修改：`Sources/App/HelperInstaller.swift`、`Sources/App/HelperClient.swift`、`Sources/App/HelperClient+Connection.swift`、`scripts/helper-installer-test.sh`（新增）、`scripts/local-checks.sh`、`.github/workflows/ci.yml`、`DESIGN.md`（仅 §101.1）、`docs/features.toml`（仅登记 `101.1`）。
- 禁止修改：`core/`、`Sources/Helper/`、`Sources/Shared/`、`scripts/vm-tests/`、`spec/vm-tests/`；不启动虚拟机；不修改 `/Applications`。

### 验证要求
- `scripts/helper-installer-test.sh`
- `python3 scripts/arch-guard-check.py` 与 `python3 scripts/arch-guard-check-test.py`
- `python3 scripts/feature-coverage-check.py` 与 `scripts/feature-coverage-check-test.sh`
- `scripts/on-demand-test.sh`、`scripts/gateway-resolution-test.sh`
- `scripts/build-local.sh --tests`（全通过）
- PR 所选 CI 全绿、敏感词扫描通过后合入 `main`。

---

## POL-2：流量页过滤内部代理连接与诊断包两项收口（Rust 核心侧）

### 目标
1. 过滤「流量」页与命令行 `alwaysconnect traffic` 中夹杂的后台服务内部代理网卡转发 socket（`com.alwaysconnect.app.helper -> 198.19.255.250` 临时端口），只展示真实应用连接。
2. 补齐上一轮巡检遗留的诊断包占位段漏判（自建连接不再输出「Cisco 引擎时间线：时间线不可用或格式未知（已省略）」），并消除诊断包 `[events]` 合并 App 与后台服务事件时产生的跨源重复行（如同一 `attempt` 的两条 `login-start`）。

### 具体改动
1. **过滤代理网卡内部传输端点 socket（`core/src/connections.rs`）**：
   - 代理虚拟网卡通过 `TcpRewrite` 将入站连接源地址改写为 `crate::route_owner::proxy::PEER`（`198.19.255.250`）后交给后台服务监听端 `crate::route_owner::proxy::LOCAL`（`198.19.255.249`）。这两个保留地址永远不是用户真实访问目标。
   - 在 `rows_with_routes` 中，解析 `remote` 为 `Ipv4Addr` 后，若命中 `addr == crate::route_owner::proxy::LOCAL || addr == crate::route_owner::proxy::PEER`，直接跳过不生成 `Row`。
   - 新增单元测试覆盖：
     - 真实应用连往代理虚拟地址（如 `198.19.128.3:443`）仍归类为 `via="proxy", reason="分流代理"`；
     - 后台服务连往 `198.19.255.250` 或 `198.19.255.249` 的内部转发 socket 被过滤；
     - 其他 `127.0.0.1` 本机连接与普通直连/VPN 连接不受影响。
2. **修复自建连接诊断包误输出 Cisco 时间线占位段（`core/src/diagnostics.rs`）**：
   - `Sources/App/CiscoEngine.swift` 在 Cisco 引擎未启动时返回 `"Cisco 引擎尚未启动\n"`。
   - 在 `core/src/diagnostics.rs` 的 `drops()` 中，将 `"Cisco 引擎尚未启动"` 加入 `has_timeline` 占位文案过滤列表（与 `""`、`"Cisco 引擎不可用"`、`"未收到菜单栏 App 的时间线回复"` 并列）。
   - 更新并补充单元测试 `only_cisco_or_a_supplied_timeline_has_a_timeline_section`，验证自建连接携带 `"Cisco 引擎尚未启动\n"` 时不再输出 `Cisco 引擎时间线：`；而 `connection.engine == "cisco"` 或提供真实脱敏时间线时行为不变。
3. **诊断包 `[events]` 跨源重复事件去重（`core/src/diagnostics.rs`）**：
   - 当前 `events()` 将 `data["events"]["helper"]` 与 `data["events"]["app"]` 直接拼接排序，导致 App 与后台服务对同一次登录各自记下的 `login-start`（同 `code`、`detail`、`attempt`、`index`，时间戳相同或相差 1–2 秒）在诊断包中重复打印两行。
   - 改进 `events()` 的合并策略：
     - 分别解码 `helper` 与 `app` 两条已脱敏事件流，各自保留来源标记；
     - 合并排序后，若相邻/邻近两条记录来自**不同来源**（一条 `helper`、一条 `app`），且 `code`、`detail`、`index` 相同、`attempt` 为 `Some(_)` 且相等、且时间戳差值 `<= 2` 秒，则合并为一条（保留较早 `at`、取两者中较大的 `count`）；
     - **同源**记录不做跨条吞并，`attempt == None` 的独立事件也不做跨源吞并，确保真实重复告警或故障事件不丢信息；
     - 保持 14 天窗口、最多输出最近 200 条、时间升序与既有行格式不变。
   - 新增单元测试覆盖：
     - App 与 Helper 同 `attempt` 在 0–2 秒内的重复 `login-start` 合并为 1 行；
     - 不同 `attempt` 或相隔超过 2 秒的事件均保留；
     - 同源多条事件与 `attempt == None` 的事件不被误合并。
4. **同步文档与登记**：
   - 在 `DESIGN.md` 新增 **§101.2**（若 `POL-1` 尚未合入则补齐 `## 一百零一、0.7.5 本机复检与遗留问题收口` 标题；若 `POL-1` 已合入则变基后追加 `### 101.2`），写明修改内容与验证级别（`cargo test` + 脱敏脚本断言）。
   - 在 `docs/features.toml` 登记 `101.2`（例如归入 `traffic` 与 `network-incidents` 或 `[non_features]`，确保 `scripts/feature-coverage-check.py` 报告 0 pending entries）。

### 文件边界与禁区
- 允许修改：`core/src/connections.rs`、`core/src/diagnostics.rs`、`DESIGN.md`（仅 §101.2）、`docs/features.toml`（仅登记 `101.2`）。
- 禁止修改：`Sources/`、`core/src/ffi*`、`scripts/vm-tests/`、`spec/vm-tests/`；不启动虚拟机；不修改 `/Applications`。

### 验证要求
- `cd core && cargo test`
- `scripts/diagnostics-redaction-test.sh`
- `scripts/control-test.sh`
- `python3 scripts/arch-guard-check.py` 与 `python3 scripts/feature-coverage-check.py`
- `scripts/build-local.sh --tests`（全通过）
- PR 所选 CI 全绿、敏感词扫描通过后合入 `main`。
