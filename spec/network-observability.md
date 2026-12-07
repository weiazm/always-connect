# 网络现场留证与可观测性方案

状态：维护者 2026-12-07 要求（"那就加一些可观测性建设吧，包括日志之类的，你去设计一下，然后交给codex落地"）。本文是设计，执行侧按此落地；落地后的契约和实测结论写入 DESIGN §九十八（本文预分配节号，执行时 `grep` 确认未被占用）。

## 一、起因：一次查不到触发点的事故

2026-12-07，维护者在办公网升级到 0.7.4 后，自建连接反复登录失败、手机收不到审批，断开后只开代理也连不上代理服务器。事后只能从系统日志拼出结论：

| 时间（相对） | 现象 | 证据来源 |
| --- | --- | --- |
| T0 | 升级程序结束旧 App，后台服务撤销拦截，旧隧道和代理网卡消失 | helper.log |
| T0+4 s | Wi-Fi 上的 DNS 服务器开始无应答 | 系统日志（symptomsd） |
| T0+14 s | 新版后台服务启动，装上登录拦截 | helper.log |
| T0+22 s 起 | 系统连续报"路由器 ARP 失败"，持续约 7 分钟；期间 App 连网关、Hysteria2 连代理服务器、其他程序连外网都报 `No route to host` | 系统日志（configd）、App 网络日志 |
| T0+3 min | 系统 DHCP 重新探测路由器后短暂恢复约 1 分钟，随后再坏 | 系统日志（IPConfiguration） |
| T0+7 min | Wi-Fi 断开重连后恢复，此后再未出现 | 系统日志 |

过去 3 天内"路由器 ARP 失败"只出现在这 7 分钟里；同一天下午同样的升级流程没有出事。排查排除了网关地址变化、登录放行规则、旧代理锚点、虚拟机遗留的"跳过回环"，也在一次性虚拟机里排除了"旧连接带失效地址外发"（macOS 会直接作废这类连接）。**卡住的地方是缺现场**：出事那一刻的路由表、路由器的 ARP 表项、本机地址、防火墙实际装载的规则、我们自己刚做过的路由和防火墙写操作，都没有记录；读后台服务日志还要管理员密码。

本方案的目标：同类事故下一次发生时，不需要维护者配合、不需要管理员密码，就能从日志和诊断包直接看出是哪一层坏了、我们刚做过什么。

## 二、设计原则

- **事件驱动，不轮询。** 监听内核网络事件和本项目已有的失败信号；空闲时零额外唤醒（AGENTS.md "开销不劣化"）。
- **常驻逻辑在 Rust。** 事件解析、触发判定、限频、快照采集与格式化都在 `core/`，由 `cargo test` 覆盖；Swift 只做 XPC 与界面薄壳。
- **本机日志可以有地址，出机器的东西不行。** `helper.log`（root 私有）和本方案新增的现场文件可以记录 IP，便于本机排查；`relay.log` 维持"只记原因与计数、不记地址"；诊断包与命令行输出给外人看的部分只给角色和状态（"VPN 网关""路由器""代理服务器 1"），不给地址。
- **有上限。** 每类日志和现场文件都有条数、大小和频率上限，写满就轮换。
- **先留证，不自愈。** 本期只观测和记录，不新增任何自动改网络的动作；是否自愈等拿到证据后另议。

## 三、组成

### 1. 网络事件监听（Rust，常驻）

在后台服务里打开一个内核事件套接字（`PF_SYSTEM` / `SYSPROTO_EVENT`，过滤 `KEV_NETWORK_CLASS`），并入已有的路由监听线程用同一个 `poll` 等待，不另起轮询线程。记录这些事件（常量以 SDK 头文件 `net/kev`、`netinet/in_var.h` 为准，不凭记忆）：

- IPv4：路由器 ARP 失败（`KEV_INET_ARPRTRFAILURE`）、地址冲突（`KEV_INET_ARPCOLLISION`）、地址新增/变更/删除。
- 数据链路：物理网卡链路通断、网卡增删。

每条事件写一行 `helper.log`：`[net] router-arp-failure if=en0`、`[net] addr-deleted if=utun7` 等。同类事件 10 秒内合并为一行并带计数，避免刷屏。路由器 ARP 失败、地址冲突、本项目网卡以外的地址删除，同时作为下面"现场快照"的触发源。

### 2. 现场快照（Rust，按需）

新模块（建议 `core/src/net_snapshot.rs`）一次采集与本项目相关的网络现场。只读，不改任何状态：

- **关键目的地的实际路径**：VPN 网关（当前和缓存的地址）、物理路由器、本地 DNS 服务器、代理服务器。逐个走与 `route -n get` 相同的路由套接字查询，记录选中的路由、网卡、下一跳、标志位（含 `REJECT`/`BLACKHOLE`），并标出这条路由是不是本项目台账里的。
- **路由器的 ARP 表项**：经 `sysctl NET_RT_FLAGS + RTF_LLINFO` 读取，记录有无、是否解析完成、剩余有效期、是否处于拒绝状态。
- **默认路由**：不带作用域的和各网卡带作用域的。
- **本机地址**：`en*`、`utun*`、`bridge*` 的 IPv4 地址，标出哪个 `utun` 是本项目的隧道或代理网卡。
- **防火墙**：本项目锚点当前规则的集合类型（登录/拦截/已连接/空）、规则数、放行的网关条数与端口、规则文本摘要（SHA-256 前 12 位）；`pfctl -s Interfaces -v` 中被跳过的接口；顶层锚点列表；pf 是否启用。
- **系统参数**：`net.inet.ip.forwarding`、`net.inet.ip.check_interface`。
- **本项目状态**：引擎状态、拦截持有者与集合类型、代理网卡是否在、路由台账条数、最近一次连接清理（reroute）的结果。
- **最近动作**：取第 3 节"写操作日志"里最近 60 秒的路由和防火墙写操作。

输出格式：一行一个 `key=value` 的纯文本块，首行 `[snapshot] id=<随机 8 位> reason=<触发原因>`，末行 `[snapshot] end id=<同上>`。单份不超过 32 KB，超出就截断并注明。

**触发源**（全部经同一个限频器）：
- 第 1 节的路由器 ARP 失败、地址冲突。
- 已有的网关探测失败（`path check (网关探测不通)`）。
- 本项目自己的出站连接收到 `EHOSTUNREACH`/`ENETUNREACH`：引擎的网关探测、Hysteria2 报"UDP 出不去"、DNS 转发器上游发送失败、App 证书转接连网关失败（App 经 XPC 通知后台服务，见第 5 节）。
- 后台服务撤销拦截后 60 秒内仍出现上述失败（这类失败最可疑，因为已经不能归因到我们的拦截）。
- 后台服务被更新替换：替换前由旧服务、启动后由新服务各采一份（`service update started`、启动完成两处）。
- 命令行或诊断页主动要求（第 4 节）。

**限频**：同一触发原因 5 分钟内最多 1 份，所有原因合计每小时最多 6 份、每天最多 30 份。被限频跳过的次数计入下一份快照。

**落盘**：写进 `helper.log`；同时以单独文件保存在 `/Library/Application Support/AlwaysConnect/incidents/`（root 私有，`0700`），只保留最近 20 份，按时间命名，`O_NOFOLLOW`、先写临时文件再改名。卸载时一并删除（同批改 `uninstall.sh` 与 `scripts/uninstall-test.sh`）。

### 3. 写操作日志（Rust）

现在路由和防火墙的写操作大多不留痕，事后无法还原"我们刚做了什么"。补齐：

- **防火墙**：`NetworkGuard` 每次装载或清空锚点，记一行 `[guard] load kind=login rules=12 gateways=1 port=ok digest=…` 或 `[guard] flush reason=user`。已有的 `guard: released (…)` 保留。
- **路由**：`direct_routes`、`route_owner`、`route_owner::proxy` 每次执行 `route add/change/delete`，记目的地的角色（VPN 网关、直连网段、直连地址、代理网卡、默认路由）、动作、结果（确认/失败/冲突类型）。同一批操作合并为一行，例如 `[route] add direct-host ×18 ok=18`；单个失败另记一行。地址只出现在 `helper.log`。
- **连接清理**：reroute 已有一行汇总，补上"跳过"的计数和原因，尤其是"本地地址已不在任何网卡上"的连接数。
- **进程与生命周期**：后台服务更新时被强制结束的遗留进程，记进程名和信号；引擎开始和结束时记物理网卡、路由器、隧道网卡名。

### 4. 读取通道：不再需要管理员密码

- **命令行**（DESIGN §八十九 的控制通道，经 App 转给后台服务的新 XPC 方法；新方法照例 3 秒超时回落，旧版后台服务不认识时先用 `installedHelperMatchesBundle` 判断）：
  - `alwaysconnect diag snapshot`：立即采一份现场并输出。
  - `alwaysconnect diag incidents [--last N]`：列出最近的现场文件，可按编号输出全文。
  - `alwaysconnect logs [--since 10m] [--source helper|relay|app]`：输出指定时间窗内的日志行，单次上限 2000 行。
  - 命令行对本机用户输出完整内容（含地址），默认人类可读，`--json` 给结构化结果；`--redact` 输出与诊断包同样的脱敏版本，供贴给别人看。
- **XPC 授权**：沿用"只服务同一张证书签名的 App、按审计令牌逐条校验"（DESIGN §36.3）。后台服务只返回自己的日志和现场文件，不接受路径参数。
- **诊断包**：新增 `network.incidents`，内容是最近 5 份现场的脱敏摘要（触发原因、时间、角色化的路径与 ARP 状态、防火墙集合类型与规则数、是否刚撤销拦截），不含地址和日志原文。
- **体检**：新增"路由器可达"一项：读取路由器 ARP 表项和最近 10 分钟的路由器 ARP 失败计数。失败时提示"这台 Mac 暂时找不到路由器，不是断线保护在拦；可关开一次 Wi-Fi"。

### 5. 关联与 App 侧

- **一次连接尝试一个编号。** App 发起登录时生成 8 位编号，经 XPC 传给后台服务；`relay.log` 与 `helper.log` 中该次尝试的行都带 `attempt=<编号>`，现场快照也记录当时的编号，排查时可以按编号把两份日志对齐。
- **证书转接失败带上原因码。** `relay.log` 的"handshake timeout"补上网关一侧连接最后的系统错误名（如 `EHOSTUNREACH`）和所用网卡名（不记地址）。同一次尝试连续 3 次以 `EHOSTUNREACH`/`ENETUNREACH` 失败时，App 经 XPC 请后台服务采一份现场。
- **用户动作。** 断开（面板、命令行、按需规则、退出、升级）、点「恢复网络」及其结果（完成、取消密码框、失败）、开关断线保护/出口保护/分流代理，各记一行到 App 日志（沿用 `relay.log` 的写入与上限，或新开同规格的 `app.log`，由执行侧选一种并写进 DESIGN）。这次事故里"恢复网络被取消"就是事后从系统授权日志才查到的。

## 四、开销与隐私约束

- 空闲时：多一个事件套接字的文件描述符，没有新增计时器和轮询；`top -stats cpu,idlew` 每秒唤醒不变。
- 出事时：一次快照约十几次路由套接字查询、一次 `sysctl`、两次 `pfctl` 读取，限频后每小时最多 6 次。
- 内存：快照生成后立即写盘并释放，不在常驻进程里缓存历史。
- 改动涉及常驻路径，PR 必须附改前改后的 `footprint`、CPU 和每秒唤醒（基线见 DESIGN §三十二）。
- 公开仓库零敏感信息：测试夹具一律用文档地址段（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`）；诊断包脱敏由 `scripts/diagnostics-redaction-test.sh` 覆盖新增字段。

## 五、功能登记

在 `docs/features.toml` 新增一项（建议 id `network-incidents`），或并入已有的 `diagnostics`，由执行侧选择并在 PR 里说明：

- 设置：`none: 留证常开，没有开关`（这是用户可见行为相关的 `none:`，按 AGENTS.md 需要维护者确认；本方案的建议是常开不设开关）。
- 面板：`none: 只在体检和诊断包里呈现`。
- 体检：`router.reachable`。
- 诊断包：`network.incidents`。
- 配置分享：`none: 本机运行数据`。
- 卸载：删除 `incidents/` 目录。
- 命令行：`diag.snapshot`、`diag.incidents`、`logs`。

## 六、分批落地与验收

每批单独一个 PR，CI 全绿、敏感词扫描通过后合入；DESIGN §98.x 每批同步。

| 批次 | 内容 | 验证 |
| --- | --- | --- |
| 1 | 第 3 节写操作日志；第 1 节事件监听与 `helper.log` 记录 | Rust 单测：用合成内核事件缓冲区解析各事件、合并计数；写操作日志的格式与合并 |
| 2 | 第 2 节现场快照、触发源、限频、落盘与轮换；卸载清理 | Rust 单测：快照格式、截断、限频（含跳过计数）、轮换上限；`scripts/uninstall-test.sh` |
| 3 | 第 4 节命令行、XPC、诊断包摘要、体检项；第 5 节关联编号与 App 侧日志 | `scripts/control-test.sh`、`scripts/diagnostics-redaction-test.sh`、`scripts/feature-coverage-check-test.sh` |
| 4 | 虚拟机用例与真机清单 | 见下 |

**虚拟机用例**（登记到 `spec/vm-tests/cases.toml`，分组 `diagnostics`，整批包在 `alwaysconnect run --require-host-network-restore` 里）：

- `OBS-01` 路由器不可达：来宾里在自动撤销保护下把默认路由改到同网段一个不存在的地址，30 秒内出现 `[net] router-arp-failure` 与一份 `reason=router-arp-failure` 的现场；`diag incidents` 能列出，诊断包 `network.incidents` 只有角色不含地址；撤销后体检"路由器可达"恢复通过。
- `OBS-02` 登录时网关不通：自建连接指向不可达的文档地址网关并处于登录拦截，现场里有登录集合类型、放行网关条数和端口、网关路径。
- `OBS-03` 后台服务被替换：会话中替换后台服务，前后各有一份现场，`helper.log` 记下被强制结束的遗留进程名。
- `OBS-04` 限频与上限：持续 6 分钟的故障只产生限频内的份数，`incidents/` 不超过 20 份，单份不超过 32 KB。
- `OBS-05` 读取授权：同一用户、同证书的命令行无需管理员密码即可读取；未签名的调用方和其他用户被拒绝。

**真机清单**：在 `docs/mac-proof-checklist.md` 新增 L73（编号以提交前 `grep` 为准）：在公司网络下升级 App 一次，然后按"开分流代理、断开、再连接"的顺序操作；若再出现登录失败，执行 `alwaysconnect diag incidents` 拿到现场，不需要管理员密码。

## 七、执行侧边界

- 文件范围：`core/`（新模块、`network_guard`、`direct_routes`、`route_owner`、`reroute`、`split_proxy/hysteria`、`dns_forwarder` 的日志点）、`Sources/Helper/`（XPC 方法与快照入口）、`Sources/App/`（转接日志、用户动作日志、控制通道转发）、`Sources/Shared/`（XPC 协议）、`scripts/`（卸载、测试）、`docs/features.toml`、`DESIGN.md`、`spec/vm-tests/`。
- 不改任何拦截、路由、DNS 的行为逻辑，只加观测；发现行为缺陷单独开 PR 并先报告。
- 不往 `/Applications` 安装；需要本机实测时交回维护者。
- 新增的 FFI 参数不用 `Bool` 或 8/16 位整数（DESIGN §79.5）；新增计时器给容差；新增测试接入本机检查和 CI（DESIGN §97.2 门禁会检查）。
