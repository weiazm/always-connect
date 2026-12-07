# 0.7.2 后清理、加固与结构拆分方案

状态：维护者 2026-12-07 巡检后确认执行（"全都做吧，你设计好方案，然后让codex去落地推进，可以启动多个codex的thread并行加速推进""尽量让codex仅做执行"）。本文面向执行侧（Codex），每个工作包均给出明确的文件范围、实现步骤、禁区和验收标准，**执行侧按方案直接落地，不自行扩展范围或重做架构选型**。

背景：本机 0.7.1 巡检发现的 `proxy.tun` 每 60 秒自毁重建问题已在 0.7.2（PR #115，DESIGN §95.10）修复。本方案基于 `v0.7.2`（`9c562ca`）之后的剩余问题、升级残留自动清理、自检稳定性、常驻开销、死代码与大文件拆分。

## 一、并行波次与硬边界

所有工作包必须遵守 `AGENTS.md` 硬规则（常驻逻辑写 Rust、Swift 只做外壳、零敏感信息、不破坏 Phase-1 XPC、开销不劣化、合并前敏感词扫描与 CI 全绿）。

- **Wave 1（4 个 Codex 线程并行，源码文件零重叠）**：
  - **WP1**：自检稳定性 + 升级后自动清理旧版残留（最高优）
  - **WP2**：命令行 `dns_health` 准确度 + 诊断包格式 + 计时器容差 + reroute 注释
  - **WP3**：分流代理 TCP 转发改单线程 `poll`（压降后台服务线程数）
  - **WP4**：CI 补齐 3 个漏跑 Ruby 测试 + `/tmp` 脚本泄露修复 + 历史死代码清理
- **Wave 2（等 Wave 1 全部合入 `main` 后，3 个 Codex 线程并行）**：
  - **WP5A**：Rust 大文件模块化拆分（`oc_engine/`、`dns_forwarder/`）+ `ProxyLink.parse` 迁 Rust
  - **WP5B**：Swift `HelperClient.swift` 按职责拆分为 5 个 extension 文件
  - **WP6**：文档瘦身同步（`HANDOVER.md`、`README.md`、`spec/` 状态）+ `docs/features.toml` 缺口收口

**合并与发版约定**：
- Wave 1 合并顺序建议：`WP1 → WP2 → WP3 → WP4`；每个 PR 合并前先 rebase 最新 `main`，CI 选中 job 全绿且通过敏感词扫描后按维护者 2026-12-03 授权自行合并。
- **DESIGN 预分配小节号与实测号**（避免并行冲突）：WP1 用 §96.1 / L71，WP2 用 §96.2，WP3 用 §96.3 / L72，WP4 用 §96.4，WP5 用 §96.5，WP6 用 §96.6。
- **何时发版**：Wave 1 全部合入后发 `0.7.3`（双架构 Apple Silicon + Intel）；Wave 2 全部合入后按需发 `0.7.4`。**严禁往 `/Applications` 安装或替换本机 App**（须等维护者明确说「装」）。

---

## 二、Wave 1 详细执行规格

### WP1：自检稳定性与升级残留自动清理

**目标**：解决一键自检条目忽多忽少（29→6）、2 秒串行超时导致连片假红、6 秒超时误报版本问题；新版安装启动后自动清理旧版系统/用户目录残留。

**独占文件范围**：
- `core/src/oc_engine.rs`（仅 `check_expected`、`run_network_check`、`run_network_check_with` 及对应单测）
- `core/src/split_proxy/redirect.rs`（仅将 `tunnel` 句柄改为可锁外读取 `Arc<tunnel::Supervisor>`）
- `core/src/network_check.rs`
- `core/src/route_owner/proxy.rs`（仅旧版 `198.19.128/17 -> lo0` 自动清理与单测）
- `Sources/App/AlwaysConnectApp.swift`（仅主进程启动清理用户目录旧 `alwaysconnect-vpnc.sh`）
- `Sources/App/HelperClient.swift`（仅 `runLeakCheck` 超时值与超时结果区分）
- `Sources/App/SettingsPages.swift`（仅 `DiagnosticsPage.checkSummary` 与 `DiagnosticCheckup.run` 超时提示）
- `scripts/vm-tests/host.py`、`scripts/vm-tests/cases_tun_transitions.rb`（仅 TUN-09 断言更新）

**具体改动**：
1. **体检前后快照只比对核心会话状态（`core/src/oc_engine.rs`）**：
   - 新增私有 `CheckSessionKey { tunnel, dns_interface, physical, gateway, vpn_gateways, dns, split, protection, epoch }`。
   - `run_network_check_with` 在执行前后只比较 `CheckSessionKey`，不再比对动态增长的 `direct`、`routes`、`rules`、`route_error`。任何后台域名新解析直连 IP 都不再导致整份 24 项结果被作废成 1 条「检查期间连接状态已变化」。
   - `RedirectSession` 内部用 `Option<Arc<tunnel::Supervisor>>` 持有监督器；`oc_engine::run_network_check` 在 `core` 锁内 `clone` 该 `Arc`，释放 `core` 锁后再调用 `supervisor.check_status()`，避免持大锁同步跑 `netstat` 或卡等周期自检锁。
2. **并行化系统读取并消除假红与误导提示**：
   - `core/src/network_check.rs`：`run()` 总 deadline 从 `2s` 改为 `3.5s`，单次子进程上限从 `400ms` 改为 `600ms`；将 `scutil --dns`、`pfctl -s info`、`pfctl -a <ANCHOR> -s rules`、`pfctl -a <ANCHOR> -t <DIRECT_TABLE> -T show` 在 `std::thread::scope` 内与 `netstat` / `leak_probe` 并行读取，互不挤占预算。
   - `Sources/App/HelperClient.swift`：`runLeakCheck` 区分超时与解析失败（建议回调返回枚举或专用 sentinel `checkup.timeout`），超时阈值从 `6s` 提高到 `8s`（覆盖 4s DoH 主备 + 2s 探针余量）。
   - `Sources/App/SettingsPages.swift`：超时时显示 `checkup.timeout`（「线路体检超时，请稍后重试」），仅当后台服务返回旧版无 `id` 格式时才提示检查后台服务版本；`checkSummary` 改为明确区分「通过 / 有问题 / 留意 / 仅供参考」四类计数（0 项的不必硬凑，至少不把红叉和橙色留意混成同一数字）。
3. **升级后自动清理旧版残留**：
   - **旧版回环路由 `198.19.128/17 -> 127.0.0.1 (lo0)`**（`core/src/route_owner/proxy.rs`）：
     - 在 `sync()` 中检测到 `legacy_loopback_cover(&current)` 为真时，先尝试执行 `kernel.route(&["-n", "delete", "-net", FAKE_NETWORK, "127.0.0.1"])`，再读回路由表确认 `legacy_loopback_cover` 已消失。
     - 若删除成功，按干净环境直接安装单条 `198.19.128.0/17 -> utun`；若删除失败（降级兜底），保持原有 `with_legacy_cover(true)` 下发两条 `/18` 覆盖，确保不断网。
     - 同步更新 TUN-09（`scripts/vm-tests/host.py:585` 与 `cases_tun_transitions.rb`）：注入旧版 `198.19.128/17 -> lo0` 后启动新版，断言旧路由已被自动删除、仅存指向 `utun` 的 `/17` 路由且 HTTPS 与体检通过。
   - **用户目录旧 `alwaysconnect-vpnc.sh`**（`Sources/App/AlwaysConnectApp.swift`）：
     - 主菜单栏进程启动后（在后台 utility 队列），检查 `~/Library/Application Support/AlwaysConnect/alwaysconnect-vpnc.sh`：仅当其为普通文件（非符号链接）时删除。

**验收**：`cd core && cargo test`、`scripts/build-local.sh --tests` 全绿；新增单测覆盖「体检期间新增直连 IP 不再作废结果」「旧版 `198.19.128/17 -> lo0` 自动清除与删除失败降级」「超时提示区分」。不触碰本机网络或 `/Applications`。

---

### WP2：命令行 `dns_health` 准确度、诊断包格式与计时器容差

**目标**：消除 `alwaysconnect status --json` 长期误报 `"dns_health": "failing"`；修齐 3 处缺容差的 `Timer.publish`；清理诊断包格式化瑕疵与过时注释。

**独占文件范围**：
- `Sources/App/ControlStatus.swift`
- `Sources/App/ConnectionsPage.swift`
- `Sources/App/SettingsViews.swift`（顺带删除第 16 行未读 `@State private var mode`）
- `Sources/App/PanelAndSettings.swift`
- `core/src/diagnostics.rs`
- `core/src/reroute.rs`

**具体改动**：
1. **`status --json` 的 `dns_health` 改为查真实 DNS 健康状态（`Sources/App/ControlStatus.swift`）**：
   - `ControlStatus.perform("status")` 在自建连接已连或只开代理运行且 `HelperInstaller.installedHelperMatchesBundle` 时，异步调用 `manager.fetchSplitStatusForDiagnostics`，解码 `dnsHealth: [DNSHealth]`：仅当 `dnsHealth.contains(where: \.allFailing)` 时报 `"failing"`，否则报 `"no_alert"`（若未获取到则回落 `DNSHealth.notice` 而非混入代理报错的 `manager.dnsNotice`）。
   - 同步刷新/缓存最近一次读取的 `dnsAllFailing` 供 `snapshot()`（`watch` 推送）使用，断开时清零。
2. **补齐 3 处 `Timer.publish` 容差**（AGENTS.md 硬规则）：
   - `Sources/App/ConnectionsPage.swift:103`：`tolerance: 1`
   - `Sources/App/SettingsViews.swift:101`：`tolerance: 0.4`（并删第 16 行未读的 `mode` 状态）
   - `Sources/App/PanelAndSettings.swift:39`：`tolerance: 0.4`
3. **诊断包格式化修正（`core/src/diagnostics.rs`）**：
   - 掉线时长改为 `format!("；实际掉线 {n:.1} 秒")`（不输出 16 位原始小数）；
   - `睡眠记录 true/false` 改为 `；睡眠期间：是` / `；睡眠期间：否`；
   - 仅当 `data["engine"] == "cisco"` 或 `data["timeline"]` 非空时才输出 `Cisco 引擎时间线` 段落，自建连接不再输出「时间线不可用或格式未知」。同步更新 `diagnostics.rs` 内对应单测。
4. **`core/src/reroute.rs` 清理**：
   - 删除第 242 行过时的 pf 跳过回环（§94.8）注释；确认建连期多事件合并逻辑和单测覆盖连续多原因合并为一次刷新的行为。

**验收**：`cd core && cargo test`、`scripts/control-test.sh`、`scripts/build-local.sh --tests` 全绿。

---

### WP3：分流代理 TCP 转发改为单线程 `poll`

**目标**：将每条活跃代理 TCP 连接的线程数从 2 条（`ac-proxy-conn` + `ac-proxy-up`）降至 1 条，消除一半常驻代理线程及对应栈/缓冲开销。

**独占文件范围**：
- `core/src/split_proxy/relay.rs`（仅 `splice` 及新增辅助函数与单测）

**具体改动**：
1. 保持 `serve()` 中连接接入、规则匹配、出口门禁、代理握手、`ManagedPeer::check_reply` 首包逻辑不变。
2. 重写 `splice()`：
   - 先完成现有的 `managed` 首包发送 + `peer.check_reply(upstream, &mut grace)`（确保 Hysteria2 停服/鉴权报错与 `HYSTERIA_REPLY_GRACE` 行为 100% 保持）；若 `upload_finished` 为真则标记 `c2u_eof = true` 并已半关闭上行写端。
   - 将 `client` 与 `upstream` 设为 `set_nonblocking(true)`，不再 `spawn("ac-proxy-up")` 线程。
   - 在当前线程运行单循环 `libc::poll` 双向泵：
     - 两个方向各用一个 16 KiB 缓冲（`Vec<u8>` 或按需分配，含 `len` / `pos` 游标），分别维护 `read_eof` 与 `write_closed` 状态；
     - 某方向缓冲为空且对端未 `read_eof` 时监听源端 `POLLIN`；缓冲非空时监听目的端 `POLLOUT`；
     - 某方向 `read == 0` 置 `read_eof = true`，待该方向剩余缓冲写空后调用目的端 `shutdown(Shutdown::Write)` 并置 `write_closed = true`；
     - 处理 `ErrorKind::WouldBlock` / `Interrupted`；遇到非预期读写错误（含 `POLLERR`/`POLLNVAL`）时妥善关闭对应方向并退出循环；
     - 保持 `routing.count(leg, is_down, n)` 字节计数与首次下行回包 `awaiting_reply.take()` 记录语义不变。
3. 退出前将连接正常收尾；无任何外部接口变化。

**验收**：
- `cd core && cargo test` 全绿；新增单测覆盖：双向并发大块传输（>256 KiB，验证无死锁）、客户端先半关闭、服务端先半关闭、对端 RST 退出、Hysteria2 首包失败路径；
- `scripts/proxy-redirect-test.sh` / `scripts/build-local.sh --tests` 全绿；
- 按 AGENTS.md 开销规则记录改前/改后并发 20 条连接时的线程数与物理内存对照。

---

### WP4：CI 测试补齐、脚本 `/tmp` 卫生与死代码清理

**目标**：补齐已登记未跑的 3 个 Ruby 测试；彻底止住本地构建/检查脚本向 `/tmp/ac-*` 泄露文件；删除已确认零调用的历史死代码与未用 FFI。

**独占文件范围**：
- `.github/workflows/ci.yml`
- `scripts/local-checks.sh`、`scripts/build-local.sh`、`scripts/cisco-engine-test.sh`、`scripts/uninstall-test.sh`、`scripts/uninstall.sh`
- `scripts/vm-tests/proxy_checks.rb`、`scripts/tun-checkup-id-test.rb`
- `core/src/dns_routes.rs`（删除）、`core/src/lib.rs`、`core/src/ffi.rs`
- `Sources/Helper/PfController.swift`（删除）、`Sources/Helper/RuleEvaluator.swift`（仅修正过时注释）
- `Sources/Shared/Models.swift`、`Sources/App/AlwaysConnect.entitlements`

**具体改动**：
1. **接入 3 个漏跑的 Ruby 单测**：
   - 在 `.github/workflows/ci.yml`（`vm-regression` 步骤）和 `scripts/local-checks.sh`（`check_vm-regression`）中补跑：
     - `ruby scripts/tun-crash-measurement-test.rb`
     - `ruby scripts/tun-checkup-id-test.rb`
     - `ruby scripts/proxy-perf-samples-test.rb`
   - 同步清理 `scripts/vm-tests/proxy_checks.rb:38-42` 中失效的 `proxy.anchor` 回退分支及 `scripts/tun-checkup-id-test.rb` 对应旧分支（产品已只输出 `proxy.tun`）。
2. **修复测试/构建脚本 `/tmp` 泄露**：
   - `scripts/local-checks.sh`：为整次运行建立唯一临时根 `WORK=$(mktemp -d /tmp/ac-local-checks.XXXXXX)` 并设 `trap 'rm -rf "$WORK"' EXIT`，把原先写死在 `/tmp/ac-engine-test`、`/tmp/ac-mock`、`/tmp/ac-drop`、`/tmp/ac-irc`、`/tmp/ac-pf.conf`、`/tmp/ac-vpnc-script.sh` 和 24 个 `/tmp/ac-*.log` 全部改放到 `$WORK/` 下，脚本正常结束或异常中断均自动清空。
   - `scripts/build-local.sh`：用 `mktemp` + `EXIT` trap 放 `bundle-openconnect`/`bundle-hysteria` 日志，成功时删除、失败时先打印尾部再删。
   - `scripts/cisco-engine-test.sh` 与 `scripts/uninstall-test.sh`：补 `trap ... EXIT` 清理临时目录。
3. **卸载脚本兜底分支补齐（`scripts/uninstall.sh`）**：
   - 在 `reset-network.sh` 缺失的兜底分支（第 188–195 行）中，补上读取并释放遗留 `proxy-pf-token`（`pfctl -X`）。
4. **安全清理零调用死代码（不碰任何 XPC 协议方法签名）**：
   - 删除 `core/src/dns_routes.rs` 及 `core/src/lib.rs` 中 `pub mod dns_routes;`；
   - 删除 `Sources/Helper/PfController.swift`；
   - 删除 `Sources/Shared/Models.swift` 中零引用的 `struct SessionState`；
   - 删除 `Sources/App/AlwaysConnect.entitlements` 中 Phase 0 `TODO` 注释，修正 `Sources/Helper/RuleEvaluator.swift` 过时注释；
   - 删除 `core/src/ffi.rs` 中 16 个零调用 C 导出及其仅测 FFI 的包装测试（保留 `core/src/session.rs` 内部模块与单测）：
     - `ac_session_{new,free,state,start,authenticated,drop,reconnected,auth_outcome,approved,approval_timeout,manual_disconnect}`
     - `ac_version`、`ac_relay_stream_in_tunnel`、`ac_connections_json`、`ac_cisco_free`、`ac_oc_certificate_rejected`
   - **禁区**：不删 `Sources/Shared/HelperXPC.swift` 里的任何方法，不删 `evaluateRule` / `ac_engine_*`（保持跨版本 XPC 兼容），不删 `Sources/Helper/IPv4.swift` 与 `Connections.swift`（测试 harness 在用）。

**验收**：`cd core && cargo test`、`scripts/build-local.sh --tests`、`scripts/uninstall-test.sh`、`scripts/ffi-abi-check.py` 全绿，且运行一次 `local-checks.sh` 后 `/tmp` 不新增残留 `ac-*` 文件。

---

## 三、Wave 2 详细执行规格（Wave 1 全合入后并行启动）

### WP5A：Rust 核心大文件拆分 + `ProxyLink.parse` 迁 Rust

**目标**：纯结构拆分与收口，零行为变化，提高可维护性并落实 DESIGN §32.8。

**独占文件范围**：
- `core/src/oc_engine.rs` → `core/src/oc_engine/{mod.rs,lifecycle.rs,split.rs,check.rs,tests.rs}`
- `core/src/dns_forwarder.rs` → `core/src/dns_forwarder/{mod.rs,packet.rs,rules.rs,upstream.rs,tests.rs}`
- `core/src/split_proxy/link.rs`（新增）+ `core/src/ffi.rs`（新增 1 个 `ac_proxy_link_parse` 导出，遵循 32-bit ABI）+ `Sources/App/ProxyRoutes.swift`（改为调用 Rust 薄壳）

**约束**：
- 对外 `pub` 类型、函数名、JSON 字段名与错误文案 100% 保持原样；
- 拆分后每个单文件不超过 ~1,200 行；
- `ProxyLink.parse` 迁移必须 100% 通过现有 `ProxyRoutes` / `ConfigShare` 相关全部 Swift 与 Rust 断言，支持 `socks5://`、`http://`、无前缀默认 SOCKS5、IPv6 `[::1]:1080`、逗号写法与 Hysteria2 链接。

### WP5B：Swift `HelperClient.swift` 按职责拆分

**目标**：将 3,267 行的 `Sources/App/HelperClient.swift` 拆分为职责清晰的 5 个同目标文件，零逻辑变更。

**独占文件范围**：
- `Sources/App/HelperClient.swift`（属性、`init`、XPC 连接与状态推送）
- `Sources/App/HelperClient+Connection.swift`（连接、登录保护、证书转接协调、重连、断开、退出）
- `Sources/App/HelperClient+SplitProxy.swift`（分流直连、分流代理、只开代理、状态轮询）
- `Sources/App/HelperClient+OnDemand.swift`（按需连接）
- `Sources/App/HelperClient+ServiceAdmin.swift`（后台服务安装/更新、体检、诊断、网络恢复、掉线记录）

**约束**：仅调整需要跨文件访问的 `private` → `internal`（或文件内保持 `fileprivate`），不改任何运行时逻辑；`project.yml` 与 `scripts/build-local.sh` 均自动收录 `Sources/App/*.swift`，无需改工程配置；验证 XcodeGen 与 `build-local.sh --tests` 均编译全绿。

### WP6：文档瘦身同步与 `docs/features.toml` 缺口收口

**独占文件范围**：`HANDOVER.md`、`README.md`、`spec/split-proxy-tun.md`、`spec/vm-regression-automation.md`、`docs/features.toml`（以及对应只读核验）

**具体改动**：
1. 精简 `HANDOVER.md`：移除「后续方向」中已落地的 §71、移除已删的 `PumpTest` 和过时 3-job CI 描述、修正末尾孤立段落、折叠/归档 0.6.x 之前流水账，只留 0.7.x 当前状态与真实未结事项。
2. 修正 `README.md`：第 104 行改为四步向导、第 144/231 行更新为 utun 分流代理与 Hysteria2。
3. 在 `spec/split-proxy-tun.md` 与 `spec/vm-regression-automation.md` 顶部补充「状态：已落地（见 DESIGN §95 / `scripts/vm-tests/`）」。
4. 逐项核对并收口 `docs/features.toml` 的 5 处 `todo:`（第 154、187、260、397、417 行）：
   - 凡已在当前代码覆盖的直接填真实实现标识；
   - 涉及用户可见行为取舍（如通知开关是否进配置分享、是否改 CLI `status` 增加新字段）且本轮未实现的，在合并前向维护者一次性确认 `none:` 理由或单开跟进项，确保 `scripts/feature-coverage-check-test.sh` 全绿。
