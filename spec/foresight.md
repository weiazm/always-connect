# 提前排查：代码默认了哪些前提，现实里什么会打破它

状态 · 已合入 0.7.34（2026-12-29，35 项全部完成实现与本机单测/脚本/整环验证；签名来宾全量回归 240/241 通过、仅 `DROP-01` 因宿主机拦公网 UDP 53 未验证，随机演练 `CHAOS-01` 6 个种子中 `20261229`/`2026` 首轮通过、其余 4 个种子修正测试脚本后通过，详见 `DESIGN.md` §141.3；真实网关、真机合盖与系统设置项待真机验证见 `docs/mac-proof-checklist.md`）。维护者：「这种问题不能提前梳理预判到然后解决吗？能不能拿不要拖到实际发生后才知道啊」。

以前的用例大多是出过事再补。2026-12-29 插上网线后整机断网，正是因为代码默认「同时只有一块网卡在用」，没人列过这类前提。这次反过来做：先列出代码对环境的默认前提，再逐条问现实里什么会打破它。五块分头只读审查，每条都追到「事件 → 状态 → 后果」。

## 清单

「证据」一栏：已追踪 = 代码路径从头走到尾；推断 = 有一步依赖没有验证的系统或网关行为。

| 编号 | 现实里会发生什么 | 用户看到什么 | 证据 | 负责 |
|---|---|---|---|---|
| F-01 | 登录没完成时插上另一台路由器的网线 | 登录一直失败，网络被拦 | 已追踪 | §135 |
| F-02 | 只开代理时插上另一个网络的网线 | 域名还问旧网络，旧网络不通就全打不开 | 已追踪 | §135 |
| F-03 | 会话所在的 Wi-Fi 连着但没外网，另有好的网络 | 一直重连，不换过去 | 已追踪 | §135 |
| F-04 | 只开代理时插拔网线；代理服务器域名一次解析失败；服务器换地址 | 托管代理一直不可用 | 已追踪 | §135 |
| F-05 | 同时约 55 条代理连接 | 整机域名解析、防火墙命令一起停 | 已追踪 | §135 |
| F-06 | 系统设置里留着失效的代理 | 探测绕过系统代理（连着 Cisco 时主服务切到 utun 原网卡代理不再生效，未重现误断）；未连接／只开分流代理时体检与面板说明代理没在运行 | 防御性修改，未重现 | §135 |
| F-07 | 等手机确认或重试等待时合盖 | 一直停在等确认，或误报密码错 | 已追踪 | §136.1 |
| F-08 | 网关换地址，或两个地址里停掉一个 | 最长 30 天连不上 | 已追踪 | §137 |
| F-09 | 连着时改密码、证书或 Group 并保存 | 掉线后仍用旧的登录 | 已追踪 | §137 |
| F-10 | 登录成功后配置网络失败一次 | 一直停在「正在配置」 | 已追踪 | §136.2 |
| F-11 | 证书过期，新证书还没到 | 不说证书，只报 Group 或反复重试 | 已追踪 | §137 |
| F-12 | 网关换一种说法拒绝登录；被拒后按需连接又触发 | 反复重发密码和手机确认，可能锁账号 | 已追踪 | §136.3 |
| F-13 | 被网关踢下线（第二台电脑、管理员、时长上限） | 几秒一次互相顶，不说原因 | 部分推断 | §136.4 |
| F-14 | 网关在 App 查跳转时直接挂断 | 每次连接多等 10 秒，或一直找不到网关 | 已追踪 | §137 |
| F-15 | 钥匙串里多了一张到期更晚的公司证书 | 选错证书，连不上也不说 | 部分推断 | §137 |
| F-16 | 系统在问是否允许用证书私钥，10 秒内没人点 | 登录断掉，当成网关没回应 | 部分推断 | §137 |
| F-17 | 网关证书由公司私有 CA 签发，又不用客户端证书 | 报网关证书校验失败 | 已追踪 | §137 |
| F-18 | 别的程序关掉系统防火墙 | 掉线时漏，之后一直停在「防火墙未确认」 | 已追踪 | §138 |
| F-19 | 第一台 DNS 答 SERVFAIL 或 REFUSED | 不问第二台，网站打不开 | 已追踪 | §138 |
| F-20 | 只开代理，而本机 DNS 只有 IPv6、是本机程序，或别的 VPN 正接管网络 | 全机域名失效，或内网域名解析不到 | 已追踪 | §138 |
| F-21 | 系统不来问我们（加密 DNS 描述文件、别的 VPN 占了解析） | 代理规则悄悄不生效 | 部分推断 | §138 |
| F-22 | 酒店、机场要先网页登录 | 登录页弹不出，只说连不上网关 | 已追踪 | §138 |
| F-23 | Cisco 连着时访问本机虚拟机、容器 | 不通，没有提示 | 已追踪 | §138 |
| F-24 | 所在局域网和公司内网网段重合 | 部分内网站点打不开，没有解释 | 已追踪 | §138 |
| F-25 | 路由器不在网卡自己的网段（/32） | 手机确认后仍连不上，反复要确认 | 部分推断 | §138 |
| F-26 | 网站清单自动更新，或改一条无关规则 | 经代理的通话、SSH 被切断 | 已追踪 | §139 |
| F-27 | 换网或停用代理后，旧的「出口不对」记录还在 | 出口已正常仍被拦 | 已追踪 | §139 |
| F-28 | 只开代理时插网线，Wi-Fi 还在 | Wi-Fi 上的连接全被切断 | 部分推断 | §139 |
| F-29 | 设置里有一处旧版读不懂 | 全部设置被默认值覆盖 | 已追踪 | §139 |
| F-30 | 经代理的空闲连接被中途丢弃 | 程序以为还连着，收不到消息 | 部分推断 | §139 |
| F-31 | 系统设置里关掉后台项目 | 断网，装也装不上，退出也不恢复 | 部分推断 | §140 |
| F-32 | `alwaysconnect run` 期间合盖 | 醒来 App 被结束、VPN 断开 | 已追踪 | §140 |
| F-33 | 磁盘满 | 登录不了，恢复网络也失败 | 已追踪 | §140 |
| F-34 | 第二个用户也开着 App | 被引导重装，装了会断掉第一个用户 | 已追踪 | §140 |
| F-35 | 运行中移动或改名 App | 设置打不开，恢复按钮失效 | 部分推断 | §140 |

待维护者决定，先不改：只开代理时，没有 IPv4 地址的网站会解析不到（§69.20 有意清空 IPv6 应答）。

## 规则

- 能追踪到代码的直接修；依赖真实网关行为的，只做不猜网关也成立的部分，其余写进 `docs/mac-proof-checklist.md`。
- 不放松断线保护、出口保护；不新增会自动断开 VPN 的功能；不动别人的防火墙规则、路由和 DNS 设置。
- 每条都有能复现原故障的测试，去掉修复会失败。虚拟机里造得出的，再加来宾用例。
- 修完一条，把这里的「负责」换成 DESIGN 小节；决定不修的写明理由。

## 随机组合演练

单条用例只测想得到的场景。另做一套演练：来宾里随机排列插拔网卡、换路由器、DNS 变化、重启或停住后台服务、开关代理和保护、连接与断开，每一步之后检查同一组不变量：状态 1 秒内有回答；该通的通、该拦的拦；没有路由反复改写；随时能断开并恢复直连。种子固定可复现，失败时给出最短的事件序列。

## 内部时序：操作做到一半时，另一个操作或故障插进来（2026-12-30 新增）

前面 F-01～F-35 全是外部环境变化，没有覆盖「自己的一个操作正在等外部命令或网络，另一个用户操作、系统事件或进程崩溃插进来」。0.7.34 引入的断线保护空窗与并发漏流量/断网（DESIGN §143、§144）正是这一类。以下按模块列出所有会改防火墙、路由、DNS 或引擎状态的入口，以及每个入口中会阻塞等待外部命令或网络的位置（具体覆盖方案与验收见 [test-coverage.md](test-coverage.md) 甲批 C-01～C-03、DESIGN §145）。

### 1. 防火墙（`NetworkGuard`、`HelperSession`、`oc_engine`）

| 编号 | 状态变更入口 | 涉及的锁/队列 | 等待外部命令或网络的位置 |
|---|---|---|---|
| T-01 | `beginProtectedLogin` / `installProtectedLogin` | `HelperSession.queue` → `NetworkGuard::state` | `pfctl -E`、`-o none -f -`（两次：空网关与实网关）、`-s info`、`-s rules`、`-vv -s states`（及回退 `-F states`） |
| T-02 | `requestProtectedLogin` / `armLoginDeadline` / `finishProtectedLogin` | `HelperSession.queue` → `NetworkGuard::state` + `ac-login-deadline` 线程 | `pfctl -s rules`/`-s Anchors` 审计、超时线程与 `finish` 竞争 `pfctl -E`/`-f -`/验证/清状态 |
| T-03 | `connect` / `startEngine`（首次、换服务器、改凭据、出口重启） | `HelperSession.queue` → `NetworkGuard::state` + `oc_engine` 线程 | 等 `stoppingEngine.stop()`（最慢 5 s 兜底）、新引擎 `take_over_held_set` / `load_pf` 调 `pfctl -E`/`-f -`/`-T replace` |
| T-04 | `disconnect` / `releaseEverythingLocked` / `onGraceExpired` | `HelperSession.queue` → `NetworkGuard::state` | `engine.stop()`、`pfctl -F rules`/`-F Tables`/`-X <token>`、`restore_tunnel`（`route`/`scutil`） |
| T-05 | `setDropProtection(on/off)` | `HelperSession.queue` → `NetworkGuard::state` → `oc_engine` 队列 | `pfctl -F rules`/`-F Tables`/`-X`、`restore_tunnel`、`restartForEgressChange`、`engine` 异步 `load_pf` |
| T-06 | `setEgressProtection` / `applyEgressConfiguration` | `HelperSession.queue` → `oc_engine` 队列 | 开关切换触发同登录重启交接；规则更新触发 `sync_split_routes` + `sync_proxy` + `reroute` |
| T-07 | `updateAllowNetworks` / `setDirectRuleText` | `HelperSession.queue` → `NetworkGuard::state` / `oc_engine` 队列 | `update_login_networks` / `update_held_allow_networks` 调 `pfctl -f -`、`-vv -s states`；引擎内 `load_pf`、`add_direct`/`remove_direct`、改直连路由 |
| T-08 | `ownerGone`（正常退出 vs App 崩溃） | `HelperSession.queue` → `NetworkGuard::state` + `ac-guard-grace` 线程 | `owner_lost` 撤 `negotiated_flow`（`pfctl -f -`）、2 分钟宽限到期后释放 PF 与路由、`relauncher` 拉起 App |
| T-09 | `HelperDaemon.start` → `adoptAtStart` / `undoJournalAtStart` | 启动路径 → `NetworkGuard::state` + `route-ledger` `flock` | 清旧代理锚点 `pfctl -F nat/rules/-X`、装载接管封网 `pfctl -f -`、`-T add`、回放或丢弃路由台账 |
| T-10 | `HelperSession.shutdown(releaseNetwork:)`（升级 vs 停服） | `HelperSession.queue` → `NetworkGuard::state` | 等 `engine`/`stoppingEngine` 退出（最多 10 s）、`pfctl -F rules`/`-F Tables`/`-X`、`restore_tunnel` |
| T-11 | 引擎内部 PF 变更（`handle_hook`、`child_exited`、`suspend_offline`、`reject_certificate`、`recover_lost_gate`、`audit_pf`、`allow_login_flow`/`expire_login_flow`、`try_sync_split_routes`） | `oc_engine::Core` → `NetworkGuard::state` | 两段式 `apply_locked`（base 规则 → `-T replace/flush` → full 规则 → `-s info`/`-s rules` → `-T replace/flush`）、`set_direct_blocked`、`add_direct`/`remove_direct` |

### 2. 路由与隧道网卡（`route_owner`、`direct_routes`、`VpncScript`、`split_proxy::tunnel`）

| 编号 | 状态变更入口 | 涉及的锁/文件 | 等待外部命令或网络的位置 |
|---|---|---|---|
| T-12 | `vpnc-script connect` / `attempt-reconnect` / `disconnect` / `restore` | `route-ledger` `flock` | `ifconfig <utun> up`、`Helper routes connect/follow/restore`（`netstat`/路由表读 + `/sbin/route add/change/delete` + 写 `route-ledger`）、`scutil` 写/删 `<utun>` DNS 与 IPv4 |
| T-13 | `oc_engine` `refresh_network` / `repoint_routes` / `route_networks_direct` / `try_sync_split_routes` / `check_paths` | `oc_engine::Core` + `direct-routes` / `route-ledger` `flock` | `/sbin/route -n add/change/delete -host/-net`（2 s 上限）、`follow_gateway`、写盘 `direct-routes` 意图与确认行 |
| T-14 | `split_proxy::tunnel::Supervisor`（启停、重建、换网、规则变更） | `Supervisor` 状态锁 + 代理路由台账 | 创建并 `ifconfig utunN up`、`/sbin/route` 装/删代理网段与防环路直连路由、回环自检探测 |

### 3. DNS 与地址解析（`dns_forwarder`、`proxy_only`、`resolveGatewayIPv4`）

| 编号 | 状态变更入口 | 涉及的锁/队列 | 等待外部命令或网络的位置 |
|---|---|---|---|
| T-15 | `setProxyOnly` / `ProxyOnly::start/update/network_changed/stop` | `HelperSession.queue` + `ProxyOnly` 互斥锁 | `/usr/sbin/scutil` 写/删 `State:/Network/Service/AlwaysConnect-Proxy/DNS`（2 s 上限）、绑定本地 53 端口、同步代理网卡 |
| T-16 | `Forwarder` 上游/规则更新与 `ac-dns-self-probe` 自检 | `Forwarder::inner.settings` 与 `self_probe.state`（§141 禁止嵌套） | 向本地/隧道 DNS 发 UDP/TCP 查询、触发 `reroute` 刷新系统 DNS 缓存 |
| T-17 | `HelperSession.resolveGatewayIPv4` | `GatewayLookupLease` + `NetworkGuard::state` | 持租约检查登录拦截后向上游 DNS 发网络查询（并发 `install_login` 必须作废在途租约） |

### 4. 托管代理、出口保护与登录进程（`split_proxy::managed`、`egress_control`、`oc_engine`）

| 编号 | 状态变更入口 | 涉及的锁/线程 | 等待外部命令或网络的位置 |
|---|---|---|---|
| T-18 | `ManagedManager::sync_on_path` / `ensure_ready` / `begin_handover` / `stop_all` / 空闲回收 | `ManagedManager.inner` + `ready_cv` / `idle_cv` | 验签并启动 `alwaysconnect-proxy`（写 stdin 配置）、等本地 SOCKS5 监听就绪、代理域名解析、排空旧代连接 |
| T-19 | `egress_control::Controller` / `recheckEgressFailures` / `allowEgressCountry` | `Controller` 锁 + 探测线程 | 启停 `alwaysconnect-gate`、经 Unix socket 握手、向探测站发 TLS/HTTPS 请求 |
| T-20 | `oc_engine` 登录与重连（`spawn_next`、`stop`、`Woke`、`NetworkChanged`、`Availability`） | `oc_engine::Core` + `ac-stop-kill` + `ac-path-probe` | 验签启动 `openconnect`、等网关 TLS/表单/手机确认/二次验证码、等 `AC_HOOK connect`、`SIGTERM`/`SIGHUP` 后 1–3 s 杀进程组、网关与门户探测 |
