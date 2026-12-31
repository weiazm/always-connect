# AlwaysConnect 详细设计

版本：v0.4（2026-10-30）
目标：Mac VPN 客户端，替代 Cisco Secure Client（AnyConnect），个人自用。
一句话：打开就自动连上，断线绝不漏网，分流规则自己说了算。
本版改动：核心技术栈定为 Rust（Swift 只做 NE 壳与 UI）；分流规则引擎改按业界成熟机制复用（不再自研）；应用规则机制纠正为透明代理（上一版的 NEAppProxyProvider 有误）；交互按 macOS 原生菜单栏应用重做；新增第五节功能取舍判断。

## 一、目标与非目标

### 目标
- 连公司现有 Cisco 网关（当前配置：服务器条目 VPN-A，Group Staff）。
- 打开 app 自动登录：账号密码 Keychain 保存，免手动输入。
- 断线无限自动重连；断线期间故障关闭，流量不回落本地网络。
- VPN 开启时家里局域网（192.168.0.0/16）直通，可开路由器管理页。
- 应用 / 域名 / 网段三级分流规则：哪些走公司 VPN、哪些走直连，用户说了算；实现机制复用业界成熟方案（见第四节），不自研。
- 交互不照搬 AnyConnect：按 macOS 原生菜单栏应用的形态做（见第三节），高级、美观、低开销。

### 非目标（本期不做）
- 企业管理侧：策略下发、集中管理、多用户管理。
- Posture 合规检查、Umbrella DNS 防护、AMP 终端防护联动（Cisco 的 NAC/AMP/Web Security 模块，后续扩展池）。
- 标准协议扩展（WireGuard / OpenVPN / IKEv2），后续再议。
- iOS 版本。

## 二、总体架构

```
┌─────────────────────────────────────────────────────────────┐
│ App 进程（Swift + SwiftUI/AppKit，LSUIElement 菜单栏应用）     │
│  菜单栏面板（第一界面）/ 主窗口（第二入口）/ 首次向导 / 规则编辑 │
│  Keychain 凭据管理 / 规则配置 / 诊断打包                       │
└──────────────┬──────────────────────────────────────────────┘
               │ C ABI（FFI）
               ▼
┌─────────────────────────────────────────────────────────────┐
│ Rust 核心（alwaysconnect-core，可移植，无 Apple 框架依赖）      │
│  规则引擎 / DNS 动态路由 / 重连状态机 / 退避 / libopenconnect 绑定│
│  Linux 上 cargo test 全量验证；macOS 上由 Swift 壳调用          │
└──────────────┬──────────────────────────────────────────────┘
               │ App Groups 共享状态 + XPC（NETunnelProviderManager）
               ▼
┌─────────────────────────────────────────────────────────────┐
│ PacketTunnelProvider（NetworkExtension，系统扩展进程，Swift 壳） │
│  调用 Rust 核心驱动 libopenconnect（AnyConnect SSL VPN 协议）   │
│  认证 / 会话恢复 / 隧道数据面 / 路由安装 / 重连状态机           │
│  DNS 代理（域名规则解析 + 动态路由，Cisco 动态分流机制）         │
└──────────────┬──────────────────────────────────────────────┘
               │ 需要时
               ▼
┌─────────────────────────────────────────────────────────────┐
│ Transparent Proxy Provider（NetworkExtension，应用级规则）     │
│  IVPN / PIA / GlobalProtect 同款透明代理机制：                  │
│  按应用身份逐连接决定走隧道还是直连                            │
└──────────────┬──────────────────────────────────────────────┘
               │ 需要时
               ▼
┌─────────────────────────────────────────────────────────────┐
│ 特权 Helper（LaunchDaemon，管理员授权安装一次）                  │
│  pf 规则兜底：故障关闭第二道防线                                │
└─────────────────────────────────────────────────────────────┘
```

关键设计决策：
- 核心用 Rust，Swift 只做壳。Rust 核心不依赖任何 Apple 框架，因此同一份代码在 Linux 上 cargo test 全量验证，macOS 上由 Swift 壳经 C ABI 调用；NE 生命周期、Keychain、UI 仍是 Swift 的。
- 隧道与重连逻辑放在 PacketTunnelProvider 里，而不是 App 里。Provider 是系统管理的常驻进程，App 退出、界面关闭都不影响隧道与重连；故障关闭也因此天然成立（Provider 活着，路由就一直在）。
- OpenConnect 以 libopenconnect 形式由 Rust 核心绑定，不走命令行子进程。命令行子进程在系统扩展沙箱里受限多，且状态同步难。
- App 只做三件事：给 Provider 递凭据与配置、把 Provider 的状态展示出来、管理分流规则。
- 分流规则分层复用成熟机制（见第四节）：网段规则 = WireGuard AllowedIPs 式 CIDR 路由；域名规则 = Cisco 动态分流 + Cloudflare WARP 分流隧道；应用规则 = 透明代理（IVPN / PIA / GlobalProtect 同款）。

## 三、交互设计（macOS 原生菜单栏应用）

借鉴对象：Cloudflare WARP（菜单栏一键开关、状态一目了然）、WireGuard macOS（菜单栏隧道列表开关）、Tailscale（菜单栏状态与出口选择）、IVPN macOS（菜单栏与设置分离）、TripMode（菜单栏里按应用开关，与我们的规则卡片同构）。不借鉴 AnyConnect 的多 Tile、多弹窗。

- **形态**：LSUIElement 菜单栏应用，无 Dock 图标；状态栏图标 + Popover 是第一界面，主窗口保留为第二入口（Apple HIG 要求菜单栏附加项不能是功能的唯一入口，设置与规则编辑放主窗口）。
- **状态栏内容**：图标为主，不堆文字。图标用颜色 + 形状双重区分（绿实心=已连接、黄三角=等批准/连接中、红空心=已断开且拦截中），不只靠颜色。点击弹出面板：大开关、一句话状态（"已连接 · 公司网络"、"重连中 · 网络已拦截（第 3 次）"、"等你在手机上确认登录"）、当前分流模式、最近一次断线、规则与统计快捷入口。面板内容定高、不滚动，Liquid Glass regular 材质，跟随系统外观与"减透明度"设置。
- **首次向导三步，之后不再打扰**：① 保存凭据（Group Staff 预填、服务器 VPN-A 预填，只输账号密码一次）→ ② 选分流模式（安全模式/分流模式，见第四节）→ ③ 完成并自动连接。以后打开即连，不再问。
- **等批准与断线都不弹模态框**：等批准时只发一条通知 + 菜单栏变黄 + 面板里一句话"去手机上确认登录"；断线时菜单栏变红 + 通知聚合（多次断线合并为一条，不刷屏），不弹窗轰炸。
- **规则编辑用卡片，不用手写配置**：应用规则从本机应用列表里勾选（不用手输 Bundle ID）；域名规则支持通配符；网段规则带格式校验；另附规则模板一键套用（见第五节）。命中冲突时当场红字提示，不让用户配出一套自相矛盾的规则。
- **规则测试器**：输入一个域名或选一个应用，立刻显示它会走哪条路、命中了哪条规则、当前生效与否。分流配错时先查这里，不用猜。
- **泄漏自检**：一键检查当前出口 IP 与 DNS 是否符合预期（VPN 应为公司出口、直连应为本地出口），结果一句话，不贴原始报文。
- **统计是二级页面**：在线时长、流量、路由表、重连记录只放在统计页，不进主路径。
- **资源开销控制**：App 本体不轮询，状态由 Provider 经 XPC 推送；Popover 懒加载，关闭即释放；隧道、规则、重连逻辑全在系统扩展进程，App 退出也不影响；无后台定时器，全部用系统事件驱动（NWPathMonitor、系统通知）；界面用 SwiftUI 轻量视图，不做常驻动画与重型图表；日志限速限量。

## 四、分流规则引擎（复用业界成熟机制）

你说得对，分流是成熟机制，不自研。下面每种规则都对到业界已落地的实现，机制、边界、取舍都按公开资料写。

### 4.1 网段规则：WireGuard AllowedIPs 式 CIDR 路由
- 机制：路由表即策略。WireGuard 的 AllowedIPs 同时是路由决策与访问控制：填 0.0.0.0/0 就是全隧道，填具体网段就是分流——"路由表就是配置"。
- 复用点：我们的网段规则直接映射为 includedRoutes / excludedRoutes（NEIPv4Settings），与 AllowedIPs 同款语义：192.168.0.0/16 直连、公司网段走隧道，写进路由表即生效。
- 边界：这是最底层、最稳定的规则，不受 DNS 与应用变化影响。

### 4.2 域名规则：Cisco 动态分流 + Cloudflare WARP 分流隧道
- 机制：Cisco AnyConnect 4.5+ 的 Dynamic Split Tunneling——按 DNS 域名动态下发分流排除，客户端解析出域名对应的 IPv4/IPv6 地址后动态改路由表与过滤器，让该域名的流量走隧道外；Cloudflare WARP 的 Split Tunnels 同款：Exclude 模式（默认全走网关，列出的 IP/域名除外）与 Include 模式（仅列出的 IP/域名走网关）。
- 复用点：我们的域名规则就是这套机制的客户端本地版——Provider 内 DNS 代理 + 动态路由：规则域名解析时记录结果 IP，动态装路由；按 TTL 刷新；IP 失效删路由。
- 业界已知的边界（照单全收，不回避）：
  - 域名比 IP 慢：需要实时查 IP、改路由表与防火墙，生效有延迟（Cloudflare 原话）。
  - CDN 共用 IP 会误伤：一个 IP 上多个域名时，排除/纳入一个域名可能连带影响同 IP 的其他域名（Cloudflare 原话）。处理：冲突时一律按走 VPN 处理并提示用户。
  - 通配符：Cisco 的动态分流 Values 字段不支持通配符；我们的客户端实现可支持 *.example.com，但要注明这是超出 Cisco 原版的扩展，行为以实测为准。
  - 刷新时机：Cloudflare 是隧道建立时按当时解析结果建规则、每次建隧道时刷新；我们的实现按 TTL 刷新，比它更勤快，代价是路由表 churn 更大，需控制刷新频率。

### 4.3 应用规则：透明代理（IVPN / PIA / GlobalProtect 同款）
- 机制：NETransparentProxyProvider。系统把每个新建的出站 TCP/UDP 连接交给扩展，扩展按源应用身份决定：被排除的应用走物理网卡，其余连接拒绝后按正常路由走（即 VPN 隧道）。IVPN 2026-10-20 刚在 macOS 上线了这套机制（此前 Windows/Linux/Android 早有，macOS 是最后一块拼图），PIA 与 Palo Alto GlobalProtect 在 macOS 上也是同款路线。
- 复用点：我们的应用规则直接用透明代理实现，不再用上一版写错的 NEAppProxyProvider。注意：包隧道的源应用模式（appRules）只对 MDM 纳管设备开放，个人设备不可用，透明代理是个人设备上唯一成熟的应用级分流路径。
- 业界已知的边界（照单全收）：
  - 仅新连接生效：已建立的连接保持原路，直到应用重建连接；改规则会短暂中断被排除应用的连接。
  - 仅 TCP/UDP：系统服务代查的 DNS 仍走 VPN；ping 这类 raw socket 恒走 VPN。
  - 子进程继承：被排除应用拉起的子进程同样被排除，但经 Finder、登录项或 open 命令拉起的不算。
  - 逆向模式在 macOS 上不成熟：IVPN 明确说明"仅选定应用走 VPN、其余直连"的逆向模式在 macOS 上暂不可用（Windows/Linux 有）。影响：我们的分流模式下，应用级"纳入 VPN"规则能否实现需 Phase 0 验证；若不可行，分流模式的应用规则降级为"排除制 + 提示"，不硬上。
  - Safari 排除受限：多数厂商无法把 Safari 排除出隧道（系统限制），PIA 需用特殊的 WebKit 规则且连带影响 Mail 与地图。我们的应用规则对 Safari 做同样提示，不承诺。
- 接线进展：Proxy 已链接 Rust staticlib（Bridge 目录复用 Tunnel 的 RustCore.swift），handleNewFlow 已能按 metaData.sourceAppSigningIdentifier + remoteHostname + TCP 端点主机名做直接放行判定（directEgress，引擎未配置时一律走 VPN）；数据泵（NWConnection 转发）仍是 Phase 2，在此之前直接命中的流也先走 VPN（安全方向，不漏网）。

### 4.4 分离 DNS：Tailscale Split DNS
- 机制：按域名选解析器。Tailscale 的 Split DNS 把特定域名的解析指到特定 DNS 服务器，其余走正常 DNS。
- 复用点：规则域名与公司域名走隧道 DNS（或网关下发 DNS），其余域名走本地 DNS；内网域名误配直连时本地解析不到，只会连不上，不会泄漏（fail-safe 方向）。

### 4.5 默认模式：Cloudflare 的 Exclude / Include
- 安全模式（默认）= Exclude 模式：全走 VPN，列出的除外。好处：没配规则的公司流量不漏网；代价：大流量下载也走 VPN。
- 分流模式 = Include 模式：仅列出的走 VPN，其余直连。好处：不需要 VPN 的流量不挤隧道；代价：没配进 VPN 规则的公司流量会走直连——切到分流模式时 App 强制提醒"需要走 VPN 的应用必须配一条应用规则"。
- 断线期间两档都一样：故障关闭接管，未命中的流量一律拦截（放行表内除外），不按默认模式放行。

### 4.6 优先级与冲突
应用规则 > 域名规则 > 网段规则 > 默认模式；局域网硬规则高于一切（192.168.0.0/16 永远直连，即使被误配进 VPN 规则也以直连为准并告警）。同目标出现在 VPN 与直连两侧 → 按走 VPN 处理并红字提示。

### 4.7 规则热更新
改规则不重连：App 把新规则推给 Provider，Provider 增量更新路由与 DNS 配置，隧道不断。正在进行的连接按旧规则走完，新连接按新规则走（与 IVPN 的"仅新连接生效"一致）。

## 五、功能优化判断（本轮新增：加 / 暂缓 / 不加）

| 功能 | 判断 | 理由 |
|---|---|---|
| 规则模板一键套用（指定应用走 VPN、指定网站直连、局域网直连） | 加 | 规则引擎再成熟，配起来也费事；模板把你的实际场景一次配好，之后只改例外 |
| 断线历史与质量看板（轻量，面板一行 + 统计页） | 加 | 你的核心痛点是频繁断线；看得到断线时间、次数与恢复时长，才分得清是网络问题还是网关问题 |
| 通知聚合（断线重连通知合并） | 加 | 无限重连会产生大量事件，不聚合就是刷屏；断线只提醒一次，恢复再提醒一次 |
| 规则导入导出（JSON） | 加 | 成本极低，换机、备份、回滚都有用 |
| 全局快捷键开关（默认关闭，可自定义） | 加 | 菜单栏应用的标配；默认关闭避免与系统快捷键冲突 |
| 泄漏自检与规则测试器 | 加 | 已在第三节，分流配错时唯一的自查手段 |
| 按端口分流、按时间段分流 | 暂缓 | 规则引擎复杂度上升明显，个人场景收益低；留在扩展池 |
| 流量图表、测速 | 暂缓 | 违背低开销原则；计数器够用，图表以后再说 |
| 多账号 / 多网关快速切换 | 暂缓 | 个人自用单网关，优先级低；Phase 3 再做 |
| 按网络位置自动切默认模式 | 不加 | 静默改路由策略有安全风险；安全模式与分流模式必须由用户显式决定 |
| iOS 伴生 App | 不加 | 超出本期范围；macOS 先跑通再说 |

## 六、模块划分

### 1. UI 层（App）
菜单栏面板、主窗口、首次向导、规则编辑（卡片 + 模板）、规则测试器、泄漏自检、统计页、通知。见第三节。
- App 侧接线已落地：KeychainStore 真实现（generic password，AfterFirstUnlock）、ProfileStore（App Groups 非敏感持久化）、TunnelManager（NETunnelProviderManager 建/存/启/停 + 状态观察 + lastError）、菜单栏面板开关接线与启动自动连接；凭据收集 UI（Settings）仍是 Phase 2。

### 2. 凭据与会话层
- 存储：账号、密码、服务器、Group 只存 macOS Keychain（generic password），不写明文文件、不进日志。Touch ID 仅用于"查看/修改凭据"，不 gate 自动登录（否则自动登录会被打断）。
- 启动自动登录：App 启动 → 读 Keychain → 起 Provider → Provider 用保存的凭据认证，全程无弹窗。
- 会话恢复：断线重连优先用原会话恢复（网关会话保持窗口内免 2FA），这是用户实测确认的行为。
- 等批准态：网关要求重新批准时，Provider 上报 awaiting-approval 状态，App 通知 + 菜单栏变黄并持续等待；网关超时关闭尝试后，Provider 自动再发起一次（会再推一条批准消息），直到连上或用户手动断开。
- 实现：Rust 核 `core/src/session.rs`（SessionDriver + SessionRecord + AuthOutcome + DriverAction），决策逻辑与退避、状态机复用；认证结果到 AuthOutcome 的映射已落地（`core/src/openconnect.rs` 的 map_auth_error：Obtain(-1)→Rejected，为回调拒填约定；其他 Obtain 码与 NoCookie→Transient；ParseUrl/CaFile→Rejected）。
- NeedsApproval 在阻塞等待中的上报仍是缺口：obtain_cookie 在等 push 时是阻塞的，驱动要实时知道"在等批准"，需表单回调在看到无凭据字段的 push 形表单时通知驱动，并用 openconnect_set_cancel_fd 实现批准超时中断——两者都需真实网关的表单形状验证，挂起到有 Mac + 真实网关。
- 会话恢复的边界（2026-10-30 更正：此前“库路径无 Cookie 注入公开函数”的说法是错的，错在信了二手 API 总结；本地 9.12 头文件原文为准）：`openconnect_set_cookie()` 存在（openconnect.h:669，另有 clear_cookie :670），因此新进程走库路径也能用已存 Cookie 恢复（set_cookie 后建连接），SessionRecord 两条路线都能用。进程内存活的 vpninfo 掉线后靠 mainloop 原地重连仍是最快路径；Cookie 被拒或过期则回落完整认证（可能需批准）。驱动不猜 Cookie 过期：有效性只由服务器对重连尝试的响应证明，不用计时器。
- 状态机扩展：原机没有\"认证被拒\"的终态路径和连接中/认证中的手动断开路径，驱动需要，`state_machine` 增加 AuthRejected（认证中 → 已断开）与 ManualDisconnect（连接中/认证中 → 已断开）。

### 3. 隧道层（Provider + libopenconnect）
- 协议：AnyConnect SSL VPN（CSTP over TLS，DTLS 数据面按网关协商）。
- 认证：Group（Staff）+ 用户名 + 密码 + 手机推送确认等待。
- 路由：默认路由走 utun；排除路由 192.168.0.0/16 走物理网卡（NEIPv4Settings.excludedRoutes）。
- DNS：隧道 DNS 按网关下发；规则域名走 Provider 的 DNS 代理；局域网域名解析走本地。
- 睡眠/唤醒、网络切换（Wi-Fi 漫游、网络变化）：NWPathMonitor 触发立即重连尝试，并刷新域名规则的解析结果。

### 4. 重连与故障关闭（核心）
状态机：
```
已断开 → 连接中 → 认证中 → 等批准 → 已连接
已连接 →（掉线）→ 重连中（会话恢复）
重连中 →（会话失效）→ 认证中 → 等批准 → 已连接
重连中 / 等批准 →（用户手动断开）→ 已断开（恢复本地网络）
```

- 退避策略：1s、2s、5s、10s、30s封顶，带抖动，永不放弃；成功后重置。
- 故障关闭第一道（主防线）：掉线后 Provider 不拆除 utun、不撤销路由，数据面停止转发，流量黑洞丢弃。系统路由仍指向隧道，物理网卡收不到外发流量，因此不可能"回落本地"。
- 故障关闭第二道（pf 兜底，需特权 Helper）：pf 锚点规则——物理网卡出方向默认拒绝，仅放行 192.168.0.0/16、DHCP（获取局域网地址必需）与本地回环。Provider 异常退出时规则仍在，不漏网。
- 实现：`core/src/pf.rs` 生成锚点文本（纯文本生成，加载/卸载归 Helper 的 pfctl 调用）。关键约束：网关 IP 必填——没有它 pf 会把重连自身的路也挡住，客户端断线后永远连不回来；所以 Helper 只在隧道起来后（网关 IP 已知）才装规则，装之前没有隧道、没有可漏的流量。另放行 mDNS 与 fe80::/10；pfctl 是最终校验，加载失败必须上报用户、不得静默跳过。
- Helper 已接 pf 生成：`AlwaysConnectHelper generate-pf`（经 C ABI 调 Rust 核）在 stdout 输出锚点文本；CI 在 macOS runner 上实跑并校验输出（含无网关时失败）。pfctl 加载/卸载随 LaunchDaemon 安装来（Phase 2，需 root 与 Mac）。
- 手动断开 vs 意外掉线严格区分：只有手动断开才恢复本地网络、清除 pf 规则；意外掉线一律保持拦截，直到连上或用户手动断开。
- 拦截期间的用户可见状态：菜单栏变红，面板显示"已断开，网络已拦截，正在重连（第 N 次）"，而不是假装在线。

### 5. 诊断层
- 日志：分级（错误/信息/调试），默认信息级；调试级记录协议关键步骤，密码、Cookie、2FA 相关内容一律脱敏。
- 诊断包：导出脱敏状态、体检结果与有界的事件记录（§九十）。

## 七、关键流程

### 启动自动登录
1. 用户打开 App。
2. App 读 Keychain，拿到服务器、Group、账号、密码。
3. App 起 Provider 并递交配置。
4. Provider 认证 → 网关放行（会话保持期内无 2FA，或 手机批准后放行）→ 建隧道、装路由 → 状态"已连接"。

### 断线重连（会话恢复路径）
1. 隧道丢包/保活超时 → Provider 判定掉线，状态"重连中"，路由保持、流量黑洞。
2. 按退避间隔用原会话恢复；成功 → 状态"已连接"，退避重置。
3. 会话已失效 → 转完整认证；网关要求批准 → 状态"等批准"，App 通知用户；批准后建隧道。

### 断线重连（需批准路径）
1. 同上进入"等批准"，App 通知用户。
2. 用户点批准 → 连上；网关超时 → Provider 自动再发起（再推一条批准），循环直到连上或手动断开。
3. 全程 Kill Switch 生效，工作流量不会换 IP 出去。

### 局域网访问（VPN 连通时）
1. 访问 192.168.x.x → 匹配排除路由 → 走物理网卡直连 → 路由器管理页打开。
2. 访问其他地址 → 按规则引擎判定：命中规则按规则走，未命中按默认模式走。

### 手动断开
1. 用户点 Disconnect → Provider 拆隧道、撤路由 → Helper 清除 pf 规则 → 恢复本地网络 → 状态"已断开"。

## 八、数据模型

- Profile：{ 服务器（VPN-A）、Group（Staff）、自动连接开关、默认模式（安全/分流） }。
- Credential：Keychain 条目 { 服务器、账号、密码 }，按服务器+账号区分。
- Rule：{ 类型（应用/域名/网段）、目标（签名身份/域名通配符/网段）、方向（走 VPN/直连）、启用开关 }。
- NetworkPolicy：{ 分流排除网段[]（默认 192.168.0.0/16）、断线放行表[]（默认同左）、pf 兜底开关 }。
- SessionState：{ 状态、网关、隧道 IP、连接开始时间、重连次数、上次断线时间、等批准标志 }。
- Statistics：{ 上行/下行字节、在线时长、历史断线记录 }。

## 九、安全设计

- 密码只进 Keychain，不进偏好文件、日志、诊断包、崩溃报告。
- Provider 与 App 之间只传配置与状态，不回传密码明文到界面进程日志。
- pf 规则最小化：默认拒绝 + 明确放行，不做"允许全部再补洞"。
- 日志与诊断包强制脱敏：密码、会话 Cookie、Authorization 相关字段。
- 代码与素材全部自研自绘，不复制 Cisco 二进制、界面资源与品牌。

## 十、权限、分发与签名

- 必需权限：NetworkExtension（Packet Tunnel + Transparent Proxy），需 Apple Developer Program 会员。
- 特权 Helper：SMAppService / LaunchDaemon，安装时一次管理员授权。
- 分发：Developer ID + 公证，不走 Mac App Store。原因：App Store 对 NetworkExtension + 特权 Helper + GPL 组件的组合限制多，个人自用没必要过审。
- 系统要求：macOS 13+（NetworkExtension 现代 API）。架构：同一版本分别发布 Apple Silicon（arm64）与 Intel（x86_64）两份包，不做通用二进制（§七十九）。

## 十一、开发排期（估计，非承诺）

- Phase 0 原型验证（1–2 周）：① libopenconnect 在 PacketTunnelProvider 内跑通一次完整连接（手动账号密码 + 手机批准），验证会话恢复与路由安装；② 透明代理与包隧道共存验证（应用规则流量能否按排除制出站、逆向模式能否实现）；③ DNS 代理 + 动态路由验证（域名规则生效、TTL 刷新、CDN 共用 IP 冲突）；④ macOS 下隧道数据面接法二选一：NE 包泵（packetFlow ↔ libopenconnect 对接）或特权 Helper 直接跑 openconnect CLI（Tunnelblick 式）。任一受阻则改走兜底方案（见第十二节）。
- Phase 1 MVP（3–4 周）：App + Provider + Keychain 自动登录 + 连接/断开 + 192.168 分流 + 网段规则 + 无限重连 + 故障关闭主防线（路由不撤）。
- Phase 2 加固（2–3 周）：pf 兜底 Helper、菜单栏、统计、通知、等批准态 UI、诊断打包、应用规则、域名规则、规则测试器、泄漏自检、规则模板、通知聚合。
- Phase 3 完善（2 周）：偏好设置完整、放行表编辑、开机自启、多服务器/多账号、日志脱敏、公证分发。

## 十二、风险与未知

- 网关会话保持窗口未知：快速重连免批准的窗口多长，需实测；窗口外重连必然触发批准。
- 手机批准超时未知：超时后 Provider 自动再发起的行为需实测。
- OpenConnect 与公司网关版本兼容性需实测（协议细节、Group 选择、DTLS 协商）。
- PacketTunnelProvider 沙箱对 libopenconnect 的限制需 Phase 0 验证。
- 透明代理与包隧道共存、逆向模式（仅选定应用走 VPN）能否实现，需 Phase 0 验证；若不可行，分流模式的应用规则降级为排除制 + 提示，不硬上。
- Safari 排除受限：系统级限制，应用规则对 Safari 不承诺排除效果。
- pf 规则与 macOS 大版本升级的兼容性需持续跟进。
- 本设计不改动公司网关配置；若网关侧策略（如禁止保存密码、强制每次 2FA）与自动登录冲突，以网关策略为准，App 侧只能做到"少输密码 + 等批准"。

## 十三、查漏清单（逐项已覆盖）

- **IPv6 泄漏**：系统有 IPv6 时，未经隧道的 IPv6 出口会绕过全部规则。处理：VPN 激活时物理网卡出方向 IPv6 默认拦截（pf 兜底包含 IPv6 规则），除非网关下发 IPv6 隧道；局域网 IPv6（fe80::/10 链路本地）放行。
- **DNS 泄漏**：规则外域名的解析必须走隧道 DNS；Provider 的 DNS 配置只覆盖规则域名与隧道域名，其余域名解析仍走系统 DNS 时需确认不经过本地明文通道外泄内网域名。处理：默认模式为安全模式时，全部 DNS 走隧道；分流模式时仅规则域名与公司域名走隧道，其余走本地（用户已知情）。
- **DoH/DoT 绕过**：浏览器或应用自带加密 DNS 会绕过 Provider 的 DNS 代理，域名规则对它失效。处理：应用规则是后盾——给浏览器配一条应用规则即可全量覆盖；规则测试器里对 DoH 应用做提示。
- **QUIC（UDP 443）**：HTTP/3 走 UDP，域名规则靠 DNS 解析结果的 IP 路由，同样生效；应用规则走透明代理的 UDP 流，同样生效。无额外缺口。
- **Captive Portal（酒店/机场 Wi-Fi 登录页）**：断线保护拦网时，Portal 登录页打不开。旧版此处曾误写为已实现「临时放行 Portal 域名/IP」，实则未做单域临时放行；2026-12-29 起（§一百三十八，F-22）在网关连不上或证书校验失败且路由器正常时，用绑定物理网卡的一次探测判断是否被门户拦截，若命中则提示「这个 Wi-Fi 要先在网页上登录：点「恢复直连」，登录后再连接」，不自动放行。
- **mDNS / Bonjour / AirDrop / 打印机发现**：链路本地组播（224.0.0.0/4、ff02::/16）与局域网发现流量放行，不进隧道。
- **网关自身直连**：到网关的流量必须走物理网卡（隧道还没建起来时），网关地址自动加入直连排除，不依赖用户配置。
- **DHCP 与链路本地**：DHCP（67/68）、ARP、本地回环一律放行，否则局域网地址都拿不到。
- **睡眠唤醒与网络切换**：唤醒与 Wi-Fi 切换时立即重连并刷新域名解析，不用等退避周期跑完。
- **规则热更新**：改规则不重连，增量更新路由与 DNS；进行中连接按旧规则走完。
- **规则冲突**：同目标出现在 VPN 与直连两侧 → 按走 VPN 处理并红字提示；局域网网段被配进 VPN → 以直连为准并告警。
- **内网域名误配直连**：公司内网域名若被配进直连，因本地 DNS 解析不到，只会连不上，不会泄漏到外网（fail-safe 方向），规则测试器会提示"该域名本地解析不到"。

## 十四、后续扩展池（本期不做）

- 标准协议：WireGuard / OpenVPN / IKEv2。
- Cisco 对齐：Posture 合规、Umbrella 式 DNS 防护、AMP 联动、Web Security。
- 通用附加：分流可视化编辑器、连接质量看板、断网保护可视化、DNS 泄漏检测、Shortcuts、多账号快速切换、配置加密分享。
- 高级规则：按端口分流（如仅 443 走 VPN）、按时间段分流（如工作时间自动切安全模式）。

## 十五、Phase 0 分叉决议（v0.5，2026-10-31，用户授权助手定）

### 决议：走特权 Helper + openconnect CLI 路线，放弃 NE 包泵路线

新架构：App（菜单栏）+ Helper（LaunchDaemon，root：跑 openconnect CLI、管 pf、管路由与 DNS）+ Proxy（透明代理，只做应用规则）+ pf 兜底。PacketTunnelProvider 目标移出构建，不再承担隧道；其源码保留在 Sources/Tunnel（不编译）作参考，CLI 路线跑通后删除。2026-11-02：CLI 路线已跑通（Phase 1 闭环 + CI 全绿），Sources/Tunnel 与 App 侧已废弃的 TunnelManager 一并删除。

### 定性理由（按权重排序）

1. **最少未验证机制**：CLI 路线复用久经实战的 openconnect 二进制——认证、CSTP、DTLS、重连、MTU、DPD 全是现成的。NE 包泵路线要把 packetFlow 的包喂给 libopenconnect，依赖的喂包机制（socketpair + tun fd 注入或等效 API）未经本项目验证，NE 沙箱对库的网络、文件、Keychain 访问也未经验证。没 Mac 的情况下，每多一个未验证机制，风险就翻一倍。
2. **没 Mac 也能验得更多**：CLI + ocserv 在 Linux 上就能跑通编排逻辑（拉起、传参、Cookie 恢复、退出码、脚本钩子），只剩 tun 与路由表被沙箱挡住；NE 包泵离开 NE 运行时一步都验不了。
3. **Helper 本来就要有**：pf 兜底无论如何都需要一个特权 Helper，CLI 路线不新增特权组件，只给已有组件加活。一次管理员授权装 Helper，同时解决 pf 与隧道。
4. **Tunnelblick 同款，有维护先例**：同一模型在 macOS 大版本间有人持续维护，不是孤例。
5. **沉没成本可控**：被放弃的只是 Tunnel 目标的接线代码（Provider 壳 + 会话驱动适配），Rust 核的规则、会话驱动、pf、认证映射全部复用；Proxy 不受影响。

### 付出的代价（明说，不藏）

- App 与隧道的关系从 NETunnelProviderManager 改为 XPC：App 读 Keychain，启动时经 XPC 把凭据发给 Helper（Helper 只放内存，不落盘）；Helper 用 --passwd-on-stdin（新认证）或 --cookie-on-stdin（会话恢复）起 openconnect，--authgroup 传 Group。
- 失败关闭的第一道改由自定义 vpnc-script 承担：脚本的断开路径一律不拆路由、不清 pf（只记日志），只在 Helper 确认"用户手动断开"后才由 Helper 显式恢复本地网络；意外掉线时路由与 pf 原地保留，openconnect 自身重连 + Helper 的退避双保险。
- 等批准态的感知从"库回调通知"变为"CLI 输出启发式"：Helper 从 openconnect 的 --dump-http-traffic 输出里识别 push 等待标记，真实网关的实际输出形状是 Phase 1 待验证项，验出来之前不承诺精确的等批准文案。
- 分发仍需付费开发者账号（Proxy 的 NE entitlement + Helper 的 SMAppService + 公证），包隧道 entitlement 省掉了，但 binding 约束没变。
- openconnect 是 GPL：个人自用无碍，对外分发需处理源码义务。

### 随决议的改动清单（Phase 1 重做项）

- project.yml：Tunnel 目标移出构建，App 目标去掉对 Tunnel 的依赖；Proxy、Helper 不变。
- App 侧：TunnelManager（NETunnelProviderManager）替换为 HelperClient（XPC：启动、停止、状态订阅、lastError）；面板状态源从 NEVPNStatus 改为 Helper 上报的状态。
- Helper 侧：除 generate-pf 外，增加 CLI 编排（拉起、停止、退出码与重连决策、Cookie 持久化复用 SessionRecord、pf 加载/卸载、vpnc-script）。
- Rust 核：会话驱动复用为编排决策逻辑；认证结果映射从 obtain_cookie 码改为 CLI 退出码 + 脚本钩子信号（Phase 1 落实）。
- 本决议之前的 Tunnel 相关设计段落（第二节架构、第六节第 3 条隧道层）以本节为准，不再单独改旧文。

## 十六、Phase 1：Helper XPC + CLI 编排契约

Phase 1 的第一步，先定接口再写码。本节是 App、Helper、openconnect CLI、vpnc-script 之间的契约，后续代码按本节实现；与实测不符处以实测为准并回改本节，不静默偏离。

### 16.1 XPC 协议（App ↔ Helper）

Helper 以 LaunchDaemon 常驻，App 经 NSXPCConnection 连 Helper 的 Mach service。Helper 只把凭据放内存，绝不落盘；Helper 重启后 App 在启动自动连接时重新发送。

App → Helper：

| 消息 | 参数 | 说明 |
| --- | --- | --- |
| connect | server、group、username、password | 启动一次连接；Helper 决定走 Cookie 恢复还是全新认证 |
| disconnect | 无 | 用户手动断开；Helper 停 CLI 并显式恢复本地网络 |
| getStatus | 无 | 拉取当前状态与 lastError |

Helper → App（状态订阅回调）：

| 回调 | 参数 | 说明 |
| --- | --- | --- |
| statusChanged | state（六态之一）、detail | 状态变化即推，面板只认 Helper 上报，不再认 NEVPNStatus |
| errorChanged | lastError（原因 + 下一步，不贴码） | 错误行文案来源 |

六态与 UI-DESIGN.md 第三节一一对应：Disconnected / Connecting / Authenticating / AwaitingApproval / Connected / Reconnecting；凭据被拒不是第七态，是 Connected 失败后的错误行 + 驱动停住。

### 16.2 CLI 拉起参数

Helper 用 Foundation Process 拉起 openconnect，参数只给必需项，不堆 flags：

- 全新认证：`openconnect --server=<server> --authgroup=<group> --user=<user> --passwd-on-stdin --script=<vpnc-script> --dump-http-traffic`
- 会话恢复：把 `--passwd-on-stdin` 换成 `--cookie-on-stdin`，其余相同。
- 凭据经子进程 stdin 一次性写入，写入后立即关闭（已写数据仍会送达；第二次读取见 EOF，子进程自行退出，永不因等输入挂住——2026-10-31 实测：macOS openconnect 9.21 在 CSTP 401 后若 stdin 保持打开会永久阻塞）；Helper 不把凭据写进命令行参数（ps 可见）或日志。
- `--dump-http-traffic` 有两个目的：等批准态的输出启发式（16.5）与隧道 Cookie 捕获（16.3.2）；它的输出是 verbose 进度的超集。除此之外不依赖输出文案做决策。

### 16.3 退出码与重连决策：先定分类，码值以实测为准

openconnect 的精确退出码表不在本节写死——以 ocserv 实测与真实网关观测为准，Phase 1 落实阶段填表。决策只认四类，分类依据是退出状态 + 子进程 stderr 尾行 + 脚本钩子信号三者合议，任一信号不足时按 Transient 处理（宁可多重试一次，不把可恢复的掉线判成死局；但 Rejected 例外，见下）：

| 类别 | 含义 | 驱动动作 |
| --- | --- | --- |
| CleanStop | 手动断开或 Helper 主动停止 | 停住，恢复本地网络，面板灰圆环 |
| AuthFailure | 认证被拒（坏密码、坏 Cookie 且密码兜底亦拒） | 停住不重试（防账号锁定），面板红字 + 直达凭据页 |
| Transient | 网络中断、DPD 超时、网关不可达等可恢复失败 | 按退避（1/2/5/10/30s 封顶 + ±20% 抖动）无限重连，pf 与路由原地保留 |
| ApprovalTimeout | 等批准启发式命中后 120s 内无进展 | 自动再发起一次认证并再推一条批准通知（面板显示次数） |

Cookie 恢复失败不直接判 AuthFailure：先回落到密码全新认证一次，密码亦拒才判 AuthFailure。SessionRecord 的 usable_for 规则不变（只判网关匹配与 Cookie 非空），不猜过期。

### 16.3.1 实测依据（2026-10-31，ocserv 1.2.4 + openconnect 9.12，沙箱）

分类器只认 Helper 观测到的事实，不认退出码数值本身——实测证明退出码会骗人：

| 场景 | 客户端所见 | 服务端实情（debug 日志） | 分类 |
| --- | --- | --- | --- |
| 错密码 | exit 1，stderr 含 "Login failed."，脚本零调用 | 表单认证失败 | AuthFailure（停住不重试） |
| 假 Cookie（--cookie-on-stdin） | exit 1，stderr "VPN service unavailable"，脚本零调用 | Cookie 校验失败 | Cookie 失效 → 丢弃记录、密码兜底一次 |
| 正确密码 | exit 2，stderr "Cookie was rejected by server; exiting."，脚本零调用 | 会话已建立、已分配 IP 10.77.0.121，随后 `TUNSETIFF: Operation not permitted`（沙箱禁 tun 设备） | Transient（认证后失败），绝不是 AuthFailure |

教训：exit 2 + "Cookie was rejected" 在沙箱里是 tun 失败的表象，不是认证被拒；把退出码或该文案直接映射成"密码错"会在 Mac 上误杀正常会话。分类的第一信号永远是脚本钩子（connect 到达与否）与喂入的凭据种类，stderr 文案只作辅助；"Login failed." 是表单阶段的实测信号，真实网关的文案可能不同，届时以实测补表。

### 16.3.2 隧道 Cookie 的捕获方式（已更正：Set-Cookie 抓不到）

CLI 进程不向调用方返回 Cookie；2026-10-31 实测证明，openconnect 自身会在所有输出模式里把 Set-Cookie 的值写成字面量 `<elided>`（verbose 与 --dump-http-traffic 均如此，哈希核对确认），所以解析 Set-Cookie 只能抓到 "<elided>"——早期设计稿里写的那条路是错的，现已废弃。

唯一真实的捕获通道是 --dump-http-traffic 输出里 CSTP CONNECT 请求头：`Cookie: webvpn=<真值>`（同法哈希核对：mock 网关发出的 mockcookie123 在该行原样出现）。引擎只解析该行，前缀必须精确匹配（`webvpncontext=` 不算），值为 "<elided>" 或空时丢弃，后出现的行覆盖先前的行，存下的永远是最新值；捕获后立即写入 CookieStore（0600）。

代价：dump 输出同时印出认证请求的 XML（含 <password> 明文），因此引擎的 redact 规则除掩码 `webvpn=` / `webvpncontext=` 外，还掩码 <password>…</password> 内容；子进程输出绝不原样进日志或诊断包。

### 16.4 vpnc-script：失败关闭第一道

Helper 自带自定义 vpnc-script（sh），openconnect 以 `$reason` 区分调用点：

- `connect`：按 Helper 写入的配置设路由与 DNS；成功后向 stdout 写钩子行 `AC_HOOK connect tun=<if> gateway=<ip>`，Helper 据此把状态推为 Connected 并装载 pf。路由/DNS 命令失败时脚本以非零退出且不发钩子，引擎永不把"路由没立起来"报成已连接。
- `disconnect`：一律只记日志，不拆路由、不清 pf；唯一的例外是 Helper 在手动断开前先落一个标志文件，脚本见标志才执行恢复路径。标志的传递方式必须是文件路径而非环境变量值：子进程环境在拉起时冻结，停机时再设值永远到不了脚本——2026-10-31 发现的 Phase 1 遗留 bug 正是这处错位（引擎落标志文件，脚本却查一个拉起时已被显式删掉的环境变量，手动断开永远走 held 分支、脚本的路由/DNS 恢复分支永不执行）。修法（2026-10-31）：拉起时引擎把标志文件路径以 `ALWAYSCONNECT_MANUAL_FLAG_PATH` 传给子进程，`stop()` 在终止子进程前先落文件，脚本判文件存在才走恢复；`finishManualStop` 删文件，拉起时先清上一次崩溃残留的旧文件，防止意外掉线误读旧标志而放行。意外掉线时路由与 pf 原地保留，openconnect 自身重连 + Helper 退避双保险。
- 脚本与 openconnect 共享 stdout/stderr：钩子行与 `--dump-http-traffic` 输出走同一流，Helper 按行解析；钩子行格式固定为 `AC_HOOK <事件>`，事件名只增不改名。

脚本分支逻辑已在 Linux 上验过（取 Swift 内嵌文本、按 Swift 多行字符串缩进规则还原后逐分支执行）：disconnect 无标志 → `disconnect-held` 且不跑路由命令；disconnect 有手动标志 → `disconnect-manual`；connect（NO_ROUTES 测试模式）→ `connect tun=… gateway=…`；attempt-reconnect / pre-init / 未知 reason → exit 0。注意旧版验证设的是环境变量值，修法后验证口径改为标志路径 + 文件存在与否，并已固化为 CI 的 vpnc-script 分支步骤：Helper 的 `dump-script` 子命令输出引擎实际安装的原文，步骤对 disconnect 的无路径/路径无文件/文件存在三种状态、connect 测试模式、其余 reason 逐一断言。Mac 专属的 `route`/`scutil` 命令本身未在 Mac 上跑过，仍是 Mac proof 待验证项。2026-11-03 起 connect/restore 的路由、接口与 DNS 段已按 openconnect 官方 vpnc-script 的 Darwin 分支重写，见 §20.4。

### 16.5 等批准态启发式（待验证项，不承诺精确文案）

Helper 从 `--dump-http-traffic` 输出里识别 push 等待标记，命中后状态推为 AwaitingApproval 并推通知；120s 内无进展按 ApprovalTimeout 再发起。真实网关的实际输出形状是 Phase 1 待验证项：ocserv 只能验"启发式框架能跑"，验不出真实网关的标记文本；在拿到真实网关输出之前，文档与面板文案不承诺"识别到某某字样"，只承诺"等批准时面板与通知如实显示等待态"。

### 16.6 pf 生命周期

- 装载时机：`AC_HOOK connect` 到达且隧道接口已存在时，Helper 用 `pfctl -a com.apple/300.AlwaysConnect -f <锚点文件>` 装载 ac_pf_generate 的输出（锚点路径与开启方式见 §20.5，旧名 com.alwaysconnect.killswitch 不被主规则集求值）；锚点文件由 Helper 生成，不复用 App 侧。
- 卸载时机：只在手动断开（CleanStop）时卸载并恢复本地网络；Transient、ApprovalTimeout、AuthFailure 一律不卸载。
- 网关 IP 变化时 Helper 重新生成锚点并重装（pf.rs 已定约束：网关 IP 必填，否则 pf 会挡住重连自身）。

### 16.7 Cookie 持久化

Helper 以 root 身份把 SessionRecord 存于 Helper 专属文件（0600，仅 root 可读），内容只有 gateway、server_fingerprint、cookie、saved_at_unix。App 侧 Keychain 仍是密码的唯一长期存放处；Helper 的 Cookie 文件是会话恢复缓存，不是凭据库。Cookie 恢复路径与密码路径共用同一套退出码分类与退避。

### 16.8 验证矩阵（Linux 能验什么、什么只能 Mac 验）

| 项 | Linux CI（ocserv）可验 | 只能 Mac 验 |
| --- | --- | --- |
| 拉起 / 停止 / 退出码分类框架 | 是（错密码 → AuthFailure；杀网关 → Transient） | 否 |
| Cookie 恢复（拿 Cookie、复用、坏 Cookie 回落密码） | 是 | 否 |
| vpnc-script 钩子行与 disconnect 不拆路由 | 是（脚本逻辑本身） | 路由表真实生效否 |
| 退避决策、会话驱动、pf 文本生成 | 是（单测 + Helper 实跑） | 否 |
| tun 设备、真实路由/DNS 切换 | 否（沙箱禁 tun 与改路由表） | 是 |
| 真实网关输出形状、手机批准流 | 否 | 是 |
| Helper 安装（SMAppService）、pfctl 真实装载、签名/公证 | 否 | 是 |
| Proxy 数据泵运行时 | 否 | 是 |

Phase 1 的完成标准是左列全绿；右列仍挂起，不假装已验。

2026-10-31 收口实证（CI run 全绿，commit 9db2dd9）：macOS runner 上又多验了引擎整环——mock AnyConnect 网关（重放 ocserv 真实认证表单 XML）下，密码认证 → Cookie 捕获 → Cookie 复用 → 密码兜底 → 次数耗尽 TERMINAL 全通；Linux CI 的行为契约（错密码 exit 1、假 Cookie exit 1）同趟绿。左列至此全部兑现，Phase 1 闭环；右列不动。

### 16.9 XPC 落实（Phase 1 step 3）

共享契约在 Sources/Shared/HelperXPC.swift（App 与 Helper 双目标编译，防漂移）：

- Mach service：`com.alwaysconnect.app.helper`。
- App → Helper：`connect(server:group:username:password:reply:)`、`disconnect(reply:)`、`getStatus(reply:) -> (stateCode, detail)`。凭据每次连接时经 XPC 发送一次，Helper 只放内存。
- Helper → App：`statusChanged(state:detail:)` 单向推送，App 不轮询。
- 状态码与 Rust 驱动一致（0–5）；凭据被拒不设第七态，以 terminal 回调的 error detail 呈现。

Helper 侧（Sources/Helper/HelperDaemon.swift）：`daemon` 子命令起 NSXPCListener，accept 时校验客户端团队标识——取客户端 pid 对应的可执行文件静态码签名信息中的团队标识，须与 Helper 自身的团队标识一致；未签名的开发构建两侧均为 nil，放行并记日志；签名后只有同团队客户端能连，任意本地进程无法驱动 root 守护进程的 pf 与隧道。Helper 重启后 App 下一次用户操作或启动自动连接时重新发送凭据，不做静默无限重连。

App 侧（Sources/App/HelperClient.swift）：懒建连接，中断/失效时面板显示 Helper 未运行；面板（PanelAndSettings.swift）状态源已切到 HelperClient，开关 off 时先出内联确认行，确认后才断开；快捷入口四格待 Settings 页落地时再接（Phase 2）。

Mac-proof 待验证项（不在 runner 上假装）：launchd plist 与 SMAppService 安装、签名后的团队标识校验、菜单栏图标四态、XPC 端到端（App ↔ Helper ↔ openconnect）实跑。

### 16.10 子进程看门狗（待定，不做假证明）

已观测的挂起类：子进程活着、既不退出也不再产生事件。2026-10-31 的实例曾先后归因于 mock 的 keep-alive 401（已修 mock，401 后关连接，无害但非主因）与 stdin 保持打开（已改喂完即关，无害但非主因）；最终实证根因是引擎的 redact() 无限循环：掩码替换后键仍留在串里，while 循环原地重匹配同一处，引擎串行队列冻在第一条 Set-Cookie 行，子进程独自跑完而引擎再无事件。定位靠 run-once --debug-child-output 的流式输出，修法为掩码后搜索起点移到掩码值之后（commit 6ed87d6）。

引擎侧目前没有单次子进程运行的超时看门狗。补一个的约束：超时必须长于 120 秒等批准超时（等批准先触发），且 hook 到达后立即解除（隧道建立后子进程跑几小时是正常态）。在真实网关能验证 push 行为之前不加——一个未经验证的看门狗可能在等批准时误杀子进程。

## 十七、Phase 2：Proxy 数据泵契约

范围：Phase 2 在此定义为数据泵落地（本节 17.1–17.7）。旧 §十二列表中的菜单栏、统计、Settings 页、规则测试器、泄漏自检等顺延，不在本节；与实测不符处以实测为准并回改本节，不静默偏离。

### 17.1 语义：只泵直连流

handleNewFlow 的决策表（引擎是唯一判据）：

| 引擎判定 | handleNewFlow 返回 | 流向 |
| --- | --- | --- |
| 直连，且泵建成 | true | 泵出物理口（17.2） |
| 直连，但泵建成失败（无物理口、绑定失败、解析失败、建 socket 失败） | false | 按系统路由走隧道（安全方向：只错路，不漏网） |
| 走 VPN | false | 按系统路由走隧道 |
| 引擎未配置（startProxy 未完成规则加载） | false | 走 VPN（故障关闭，与 Phase 1 一致） |

绝不出现“判直连但无泵”的悬空态：泵建失败不返回 true，流不会悬在 provider 里。

区分两种失败：同步建泵失败（无物理口、端点不可用）返回 false，走 VPN；返回 true 之后的异步失败（flow open 失败、connect 超时）无法把流交回系统，只能断流。不断流回 VPN 是有意的：直连规则静默变成 VPN 路由会违背用户写规则的本意，且失败可见、用户可改规则。

### 17.2 绕隧道机制：IP_BOUND_IF

出向 socket 在 connect 之前绑定物理口：IPv4 用 `IP_BOUND_IF`、IPv6 用 `IPV6_BOUND_IF`，值为物理口索引（if_nametoindex）。只绑接口不绑源地址：源地址绑定改不了目的路由，绑接口才强制出物理口。绑定失败 → 泵建失败 → 按 17.1 走 VPN。

已知限制（与 §4.3 一致，面板不承诺反向）：系统 DNS 仍走 VPN。直连流的目的地若是主机名，先经系统解析（getaddrinfo）得 IP，再对该 IP 建绑定连接；解析查询本身走 VPN，不产生业务流量旁路。TCP/UDP 之外（ping 等原始 socket）恒走 VPN。

### 17.3 物理口发现：逐流 getifaddrs

provider 进程内自行发现，不依赖 Helper 传入（两者进程不同，App Groups 不传运行时口状态）。每次建泵时重新枚举，接口变化（Wi-Fi 漫游、插拔网线）即时生效：

1. 过滤：flags 含 IFF_UP 且 IFF_RUNNING、非 IFF_LOOPBACK、名不以 utun/stf/gif/pdp_ip/ipsec/ppp 开头、有 IPv4 地址。
2. 唯一幸存 → 它；多个 → en0 优先，其次最小 enN，其次字典序首个；零个 → 泵建失败 → 走 VPN。
3. 名字转索引用 if_nametoindex；返回 0 → 泵建失败。

Helper 的 physicalIf（默认 en0）与 provider 的发现结果在单物理口 Mac 上一致；多宿主下两者可能错位（泵口与 pf 网关口不一致）是已知限制，见 17.6，不静默处理。

### 17.4 中继核（PumpCore）：端点抽象 + 双向中继

中继核与 NetworkExtension 解耦，可在 runner 上实测（17.6）：

- 端点协议：异步 read（Data? + Error?，nil 数据 + nil 错误 = EOF）、write、closeRead、closeWrite。
- 双向各一循环，读→写串行（读下一块只在上一块写完后，天然背压；个人客户端流量下足够，不做多读并发）。
- 半关闭：一方 EOF → 关另一方写侧，另一方向继续排空直至自身 EOF；任一侧写错 → 双向关闭；两方向都终结 → onDone 回调，provider 释放泵。
- NE 适配：TCP 用 open/readData/writeData/closeReadWithError/closeWriteWithError；UDP 按远端端点分 socket（一个 flow 内多远端各一个绑定 socket），datagram 中继，120 秒空闲关闭。
- fd 适配（DispatchIO + shutdown 语义：closeWrite = shutdown(SHUT_WR) 而非关 fd，保证另一方向能排空）供 PumpTest harness 用同一中继核，不另写一套。
- fd 端点 teardown 实证（CI 四轮 SIGTRAP 定位）：DispatchSource 被 cancel 后若仍处于 suspended 态、未 resume 就释放，会在释放时以静默 SIGTRAP（exit 133，无运行时报错）死掉，且死点随队列时序在不同检查间移动。修法：close() 块里 cancel 后，对所有仍 suspended 的 source 调 resume（以标志位为准，只 resume 确实 suspended 的），让 cancel 完成后再关 fd、再释放。PumpTest 的 ALWAYSCONNECT_PUMP_TRACE=1 追踪（同步 stderr 写）是定位它的手段，CI 默认开启。
- SIGPIPE 实证（2026-11-03，本机 macOS 26.5 实跑 PumpTest）："relay error teardown" 一项每次都以 exit 141（SIGPIPE）死掉——对端 RST 后中继往该 socket 写，默认信号动作杀整个进程；放到 Provider 里即一条直连流被远端重置就带崩全部流。修法：FDEndpoint 构造时对 fd 设 SO_NOSIGPIPE（非 socket 拒收无害），FlowPump 建绑定 socket 时同设（UDP 发送路径直写 fd，不经 FDEndpoint），写失败改以 EPIPE 返回、走既有写错双向关闭。同类风险在 Helper：喂凭据时子进程若已退出，写管道同样 SIGPIPE 杀 root 守护进程，故 Helper 入口 `signal(SIGPIPE, SIG_IGN)`，喂凭据改用会抛错的 write(contentsOf:)（旧 write(_:) 遇 EPIPE 抛不可捕获的 ObjC 异常）。验证级别：本机 PumpTest 10/10 通过（修前 6/6 失败）。

### 17.5 pf 两态协同：泵生效的前提

泵不改 pf 就等于没泵：连接态若仍用封堵集，泵出的直连流会被物理口末尾 block 规则挡掉，应用/域名直连规则全部失效。因此 pf 分两态，锚点与加载路径不变：

| 态 | 物理口末尾规则 | 装载点 |
| --- | --- | --- |
| 连接态 | `pass out quick on {phys} all`（其余规则与顺序不变，特定放行行保留） | connect 钩子，且仅当透明代理在泵直连流时（2026-11-03 起默认不装，见 §20.7） |
| 封堵态 | `block drop out quick on {phys} all`（现行文本，不变） | 钩子后掉线（childExited 的 hookFired 分支），重连前保持封堵 |
| 手动断开 | 卸载（不变） | finishManualStop（不变） |

pf-state 持久化：每次装载写 supportDir/pf-state.json（0600，含 tunnelIf/gatewayIps/physicalIf/allowNetworks），手动卸载时删除。daemon 启动时若文件存在则重装封堵态：Helper 崩溃重启默认故障关闭；隧道若仍存活（孤儿 openconnect），直连流降级走 VPN 直至下次重连——安全方向。

边界（明说，不藏）：连接态放行物理口出向，意味着本地应用若主动绑定物理口可绕隧道。本客户端的威胁模型是“掉线意外泄漏”而非“本地恶意应用主动绕过”，该窗口不在防范范围；掉线检测到封堵重装之间，vpnc-script 的路由持有（不拆路由）仍是第一道黑洞。

### 17.6 验证矩阵（Phase 2）

| 项 | runner 可验 | 只能 Mac 验 |
| --- | --- | --- |
| 编译 + 链接（新 Proxy 文件、PumpCore、PumpTest 靶） | 是（xcodebuild 既有步骤 + PumpTest 靶显式构建） | 否 |
| 中继核：字节双向、半关闭排空、写错双向关闭 | 是（PumpTest harness，真实 loopback socket） | 否 |
| 物理口选择纯函数（过滤、en0 优先、多口/零口） | 是（PumpTest  canned 列表） | 否 |
| IP_BOUND_IF/IPV6_BOUND_IF 实测（setsockopt 成功） | 是（PumpTest，lo0 索引） | 否 |
| pf 两态文本（连接态末尾 pass、封堵态末尾 block、默认仍为封堵） | 是（Rust 单测 + generate-pf CI 既有断言） | 否 |
| 隧道 up 时直连流真实走物理口、掉线时封堵重装时序 | 否 | 是 |
| Provider 与 Helper 的口一致性（多宿主）、IPv6/UDP 直连流实跑、手机确认登录不受影响 | 否 | 是 |
| Safari 排除受限、系统 DNS 走 VPN、仅新连接生效 | 否（既有限制，见 §4.3） | 是（行为与 Phase 1 结论一致） |

Phase 2 的完成标准是左列全绿；右列仍挂起，不假装已验。

### 17.7 文件清单

- Sources/PumpCore/RelayCore.swift（端点协议 + 双向中继 + fd 适配）、InterfaceSelect.swift（纯选择函数 + getifaddrs 枚举）。
- Sources/Proxy/FlowPump.swift（NE TCP/UDP 适配 + 绑定 socket 创建）、TransparentProxyProvider.swift（handleNewFlow 按 17.1、startProxy 从 App Groups 读 profile/rules、stopProxy 取消全部泵）。
- core/src/pf.rs（PfInput 加 allow_direct_egress）、core/src/ffi.rs（ac_pf_generate 加参）、Sources/Helper/PfAnchor.swift（透传）、HelperMain.swift（generate-pf 加 --connected）、CLIOrchestrator.swift（连接态/封堵态切换 + pf-state 持久化）。
- Sources/PumpTest/main.swift（工具靶）+ project.yml（AlwaysConnectPumpTest 靶）+ CI macOS 步骤（构建并运行 harness）。

## 十八、Phase 3 App 层（2026-11-02，不依赖 Mac 实机的收口）

本节记录 Phase 3 的 App 层实现：菜单栏打磨、六页设置窗口、首次向导、规则测试器、诊断与统计。所有内容均以 CI 编译为证；运行时行为（安装、通知、快捷键、泄漏自检的真实命令输出）仍需 Mac 实测，见 §17.6 右列与下文。

### 18.1 菜单栏面板（UI-DESIGN.md §三/§四）

- 状态图标：颜色 + 形状双编码（绿实心已连接、黄三角连接中/认证中/等批准、红空心重连中、灰圆环手动断开），由 HelperClient.state 驱动；悬停文案与面板状态行一致。
- 状态行文案按 UI-DESIGN.md §三；无凭据时开关置灰、状态行写"未设置凭据"，入口第一位换成"去设置凭据"。
- 掉线历史行：HelperClient 记录 connected → reconnecting → connected 的完整掉线（时间 + 时长），持久化于 App Groups（原为最近 50 条；§21.21 改为 20 条，§21.22 改为 10 条并记录结果、重新登录次数、手机批准次数与失败原因，失败的掉线也记），面板与诊断页共用。
- 快捷入口：规则 / 统计 / 设置走 SettingsLink 打开设置窗口；导出诊断包保存脱敏状态、体检结果与事件记录（§九十）。
- Helper 未运行时红字 + [安装 Helper] 按钮（SMAppService，幂等：已注册即成功）。

### 18.2 设置窗口六页（UI-DESIGN.md §五；2026-11-26 起为七页，见 §69.14）

- 通用：启动自动连接（profile）、开机自启（SMAppService.mainApp）、通知聚合（见 18.5）、全局快捷键（默认关，录制式，须带修饰键，须辅助功能权限）。
- 凭据：服务器 / Group / 用户名（ProfileStore）+ 密码（Keychain，只改不显，无显示开关）+ [测试连接]（走 connectWithStoredCredentials，结果即状态机本身）。
- 网络：默认模式（profile，Proxy 实时读取，见 18.4）。其余为信息行：局域网 192.168.0.0/16 恒直连（引擎硬规则）、pf 兜底已启用（放行网段即 Helper 当前值）、DNS 说明。
- 规则：卡片 CRUD（ProfileStore，Proxy 实时读取）、三个模板（家里局域网直连 192.168.0.0/16、公司内网走 VPN 10.0.0.0/8 占位、常用直连 *.example.com 占位，均可再改）、冲突红字（同目标双向）与局域网进 VPN 告警（CIDR 重叠判定，展示用，权威判定在 Rust 引擎）。
- 诊断：状态、掉线历史表、泄漏自检（见 18.6）、诊断包导出。日志级别控件未做：没有日志管线可供它控制，存一个死开关是假控件。
- 统计：本次连接时长（TimelineView 秒级刷新）、隧道口上下行流量（Helper getStats）、累计掉线次数。不做流量图表（已定）。

### 18.3 首次向导（UI-DESIGN.md §六）

四步：欢迎 → 装 Helper → 填凭据 → 选模式 → [完成并连接]。无用户名时首次启动弹出；凭据与 Helper 两步不可跳过（无有效输入时 [下一步] 置灰）；关闭窗口则下次启动重现。凭据页与模式页复用 CredentialForm / ModePicker，不另写一套表单。

### 18.4 规则实时生效（修掉的假承诺）

此前 Provider 只在 startProxy 建一次引擎，改规则要重连才生效，与 UI-DESIGN.md §七"改规则不重连，增量生效"矛盾。本轮修真：handleNewFlow 每次先比对 App Groups 的 profile/rules 字节，变化才重建引擎；进行中连接按旧规则走完（决策已做出）；解码失败不覆盖可用引擎。

Fail-closed 边界：profile 缺失或解码失败 → 保持原引擎（首启则为 nil，全部走 VPN）；split 模式且从未存过规则 → 保持 fail-closed（全部走 VPN），直到第一次保存规则；secure 模式且无规则 → 空规则集，与 fail-closed 等价。

App Groups 键（suite、profile、rules、username、appSettings、dropHistory）收进 Shared 的 AppGroups 单一源，App 与 Proxy 不再手工同步字符串。

### 18.5 通知（UI-DESIGN.md §一.5/§二）

HelperClient 的状态迁移驱动：首次掉线推一条、恢复推一条、等批准每次都推。聚合开关开 = 掉线/恢复也推；关 = 只推等批准与终态（动作必需类）。被拒通知已补（§十九）：终态原因码经 getSessionInfo 回传，App 按码通知；面板错误行仍是被拒的主界面。

### 18.6 诊断 XPC（新增方法与升级安全）

HelperXPC 新增三个 App → Helper 方法，全部由 HelperClient 包 3 秒超时回落（见下）：

- evaluateRule：App 把规则 JSON 与默认模式发给 Helper，Helper 建一次性引擎调 ac_engine_resolve_detail，回方向（0 走 VPN / 1 直连 / -1 输入无效）+ 原因码。App 不直连 Rust（App 目标不链 staticlib）；Helper 不读用户 App Groups（root 守护进程解析用户容器不可靠），规则由 App 显式传入。
- getStats：Helper 对隧道口做 getifaddrs，取 ifi_ibytes / ifi_obytes；无隧道回零与空接口名。
- runLeakCheck：默认路由经隧道口（route -n get default）、pf 锚点已装载（pfctl -s rules 非空）、网关经物理口直连（逐网关 route -n get）；DNS 只出解析器列表作信息行，不伪造方向结论。

升级安全：Helper 随 App 包安装但独立更新，新 App 可能面对旧 Helper。新增方法一律加超时：3 秒无回包即按"Helper 版本过旧或未运行"回落，不挂起。Phase 1 的 connect / disconnect / getStatus 签名未动，无此问题。

### 18.7 Helper 嵌入

project.yml 的 App 目标依赖 AlwaysConnectHelper，并以构建后脚本把 Helper 二进制与 AlwaysConnectHelper.plist 拷进 App 包 Contents/Library/LaunchDaemons/，供 SMAppService.daemon 注册。plist 以 BundleProgram 指向包内 Helper，ProgramArguments 首项为工具名、次项为 daemon 子命令，并以 MachServices 声明 XPC 服务名（2026-11-03 补，见 §20.2）；SMAppService 的实际解析与安装效果需签名构建 + Mac 实测（与付费开发者账号同一门槛）。

### 18.8 有意 defer 的项（不是忘了，是有原因）

- pf 关闭开关：UI-DESIGN.md §五有此开关，但亲手关掉故障关闭第二道是安全关键操作，需单独的安全设计（关后警告、状态明示、重开路径），不能顺手加一个持久化开关了事。本轮网络页只展示"已启用"事实。
- 自定义放行网段：Helper 的 allowNetworks 目前硬编码 192.168.0.0/16（已覆盖用户家里内网的实际需求）。接通自定义值需要 Config 由 let 改 var + 引擎队列内的实时 pf 重装设计（当前 pf 集由驱动状态决定），属于引擎改动，不宜塞进 App 层收口批。
- DNS 方向判定：泄漏自检的 DNS 项需 VPN 的 DNS 集合，需 vpnc-script 把 INTERNAL_IP4_DNS 回传给引擎（connect 钩子输出扩展 + mock 网关配合），是后续的引擎 + 脚本工作。
- 被拒通知与重连次数显示：两者都需要 Helper 推送带更多信息（终态原因码、单次掉线内的重试次数）。Helper 与 App 独立更新，推协议改动需升级安全设计（老 Helper 调新方法、新 App 收老推送），不在本批做。
- 菜单栏图标关闭开关：菜单栏是 LSUIElement 应用的唯一入口，关掉图标即无处再打开应用，故不做此开关。
- §16.10 子进程看门狗、approvalPatterns、库路径 NeedsApproval：仍挂起，原因不变（需真实网关行为/输出形状，不编造）。

### 18.9 §18.8 收口状态（2026-11-03）
以下三项已在 §十九做完，不再是 defer：自定义放行网段、DNS 方向判定（钩子回传 + 自检 verdict）、被拒通知与重连次数显示。仍 defer 的只有：pf 关闭开关（安全设计未做）、菜单栏图标关闭开关（唯一入口，不做）、§16.10 看门狗、approvalPatterns、库路径 NeedsApproval（均需真实网关）。

## 十九、Phase 4：defer 项收口（2026-11-03，不依赖 Mac 实机的第二批）

### 19.1 自定义放行网段
Profile 新增 allowNetworks（默认 ["192.168.0.0/16"]；老 profile 解码时合成 Codable 回落默认值）。App 在 connect 接受后与网络页保存时调新增 XPC 方法 updateAllowNetworks；Helper 在引擎队列内改 config.allowNetworks（Config 由 let 改 var，改动只发生在引擎队列），并按当前 pf 形态（lastAllowDirectEgress）重装已加载的 pf 集，无需重连；未加载 pf 时新值在下次加载与 pf-state 持久化中自动生效。校验两层：App 侧 isValidCIDR（Shared，App 与 Helper 共用）拦截非法输入，Helper 侧再过滤。空列表语义：掉线封堵期连局域网也不放行（故障关闭优先，见 pf.rs 两态）。已知限制：App 侧校验只接受 IPv4 CIDR；Rust 的 valid_cidr 也接受 IPv6，但 UI 不发送 IPv6，故无不一致。验证级别：CI 编译；运行时重装需 Mac 实测。

### 19.2 DNS 回传与自检 verdict
vpnc-script connect 钩子追加 dns=<逗号连接>（INTERNAL_IP4_DNS 为空白分隔；网关未下发时无此字段）。引擎 handleHook 解析并存 tunnelDnsServers（每次 spawn 清零）。泄漏自检 DNS 项由纯信息行改为 verdict：隧道 DNS 非空且至少一条在系统解析器中 → 通过；非空但无一在列 → 失败；空 → informational（网关未下发，不判）。验证级别：CI 脚本级断言（dump-script + 伪造 env 断言钩子行）；hook→引擎→自检链路编译验证，运行时需 Mac 实测。假设待 Mac 验证：INTERNAL_IP4_DNS 的空白分隔形态（脚本按此解析）。

### 19.3 规则 JSON 导入导出
规则页新增导出/导入按钮。导出为 [Rule] JSON（pretty + sorted keys，与测试器、evaluateRule 同一形状）。导入严格解码 [Rule]：整文件不可解析则拒绝并明示；空目标跳过、type+target+direction 重复跳过（与模板同一去重规则），计数汇报；导入经规则页 onChange 自动保存，新连接即生效。

### 19.4 终态原因码与重连次数
引擎新增 episodeRetries（driver 为 Reconnecting 时每次 spawn +1，connect 钩子清零）与 lastTerminalReason；HelperSession 跟踪并经新增 XPC 方法 getSessionInfo 返回（原因码 0 = 无/进行中、1 = 手动、2 = 凭据被拒、3 = 次数耗尽）。App 在重连推送时刷新次数、终态断开时取原因并通知：被拒与耗尽为动作必需类，不受聚合开关影响；手动不通知；老 Helper 超时则无通知，与旧行为一致。面板重连行显示"第 N 次"。协议安全：Phase 1 三方法签名未动；新增方法一律 3 秒超时回落（§18.6 模式）。验证级别：CI 编译；通知与次数的运行时表现需 Mac 实测。

## 二十、本机实测收口（2026-11-03，本机 macOS 26.5，无 Xcode、无签名证书）

本节记录在用户本机上实际跑出来的问题与修法。本机条件：只有 Command Line Tools（无 Xcode，xcodebuild 不可用）、无开发者证书、已装 Homebrew openconnect 9.21；构建改用 swiftc 直接编四个目标（scripts/build-local.sh）。验证级别逐条写明，不把本机实测说成真实网关实测。

### 20.1 会话归守护进程，不归 XPC 连接（修掉的故障开放）
旧实现每条 XPC 连接各建一个 HelperSession，连接失效时 shutdown() 调 engine.stop()——而 stop() 就是手动断开路径（落手动标志、脚本恢复路由、卸 pf）。后果：App 退出、崩溃或被系统杀掉，隧道即被拆、本地网络即被恢复，直接违反"只有手动断开才恢复本地网络"，也与 AppDelegate.applicationWillTerminate 的注释（退出不拆隧道）矛盾。修法：守护进程只持有一个 HelperSession；XPC 连接只是状态订阅者（addClient / removeClient），连接失效只退订、不碰引擎；状态推送广播给所有已连客户端；会话状态全部收进一条串行队列（XPC 回调与引擎回调线程不定，旧实现无同步）。重复 connect 且参数（server、group、username、password）完全相同时视为加入正在运行的会话、直接回 true（App 重启后的自动连接不再拆掉正在跑的隧道）；参数不同（凭据页测试连接）仍按旧语义替换引擎。被替换引擎的迟到回调按引擎身份过滤，不再串进新会话的状态。
团队标识校验改走 Security 框架按 pid 取客户端代码（SecCodeCopyGuestWithAttributes），不再经 NSRunningApplication：后者走 LaunchServices，root 守护进程不在用户会话里，取不到时客户端团队为 nil，签名构建下会把所有 App 都拒掉。Helper 因此不再链接 AppKit。
验证级别：本机 XPC 实测——Helper 以用户域 launchd 服务（launchctl bootstrap gui/<uid>，带 MachServices）拉起，独立 XPC 客户端实连：接入即收到状态推送；evaluateRule 往返（经 Rust 引擎，域名规则命中直连）；connect 后客户端退出，引擎继续重试，新客户端接入看到进行中状态；同参 connect 不重启引擎；disconnect 后 getSessionInfo 原因码 1。同一实测换旧版 HelperDaemon 复现了缺陷：客户端退出后新客户端只看到 state 0、引擎已停。root 域（SMAppService 安装的真守护进程）与团队标识校验的签名分支仍需签名构建 + Mac 实测。

### 20.2 Helper 安装链：四处会让 App 连不上 Helper 的缺陷
- launchd plist 缺 MachServices：守护进程里的 NSXPCListener(machServiceName:) 只能接管 plist 声明过的服务名，未声明则 App 永远查不到 com.alwaysconnect.app.helper。已补。
- launchd plist 缺 BundleProgram：SMAppService 注册的守护进程以 BundleProgram（相对 App 包的路径 Contents/Library/LaunchDaemons/AlwaysConnectHelper）定位可执行文件；ProgramArguments 只给 argv（首项工具名、次项 daemon 子命令）。已补。
- SMAppService.daemon(plistName:) 取的是 Contents/Library/LaunchDaemons 下的文件名、含扩展名；旧值缺 .plist。已改为 com.alwaysconnect.app.helper.plist（与 project.yml 构建后脚本拷入的文件名一致）。
- App 连系统域（LaunchDaemon）的 Mach 服务须带 NSXPCConnectionOptions.privileged；旧值为空选项，只会在用户域查找。已改。
另：守护进程首次 register() 成功后处于 requiresApproval，需用户在"系统设置 → 通用 → 登录项"里允许才真正运行。旧实现把它报成"已安装"；现在安装器在该态打开登录项设置页并提示去允许，向导在 App 回到前台时重读状态。
验证级别：plist 经 plutil 校验；MachServices 与 XPC 链路由 §20.1 的用户域实测覆盖（用的是同样的 MachServices 声明）；SMAppService 真实注册、BundleProgram 解析、privileged 查找与登录项批准流程需签名构建 + Mac 实测（见 §20.4）。

### 20.3 无 Xcode 的本机构建与启动
本机只有 Command Line Tools 时，`scripts/build-local.sh` 用 swiftc 直接编 Helper、PumpTest、App、Proxy 四个目标（Proxy 只编不嵌：要 NE entitlement），按 project.yml 的"Embed Helper daemon"组装 `.local-build/AlwaysConnect.app`（Helper 与 launchd plist 进 Contents/Library/LaunchDaemons），默认 ad-hoc 签名，设 SIGN_IDENTITY 可换真证书；`--tests` 接着跑 `scripts/local-checks.sh`，即 CI macOS 任务的运行时断言（引擎冒烟、mock 网关整环、pf 文本、vpnc-script 分支、PumpTest），不碰路由与 pf。Homebrew Rust 的 std 按宿主 macOS 构建，链接时有"built for newer macOS"告警，本机运行无碍，发布构建仍以 CI 工具链为准。
启动实测：App 起来后除首次向导外还多出一个 900×450 的空白窗口——SwiftUI 的 WindowGroup 在启动时总会开一个窗口，菜单栏应用不该有。改为空的 Settings 场景占位（它不在启动时开窗）后只剩向导窗口。验证级别：本机启动 + CGWindowList 枚举窗口（无屏幕录制权限，未截图；菜单栏图标在 macOS 26 上由控制中心托管，枚举不到，需人眼确认）。

### 20.4 vpnc-script 的 Mac 路由段重写（旧版在真实 Mac 上建不起隧道）
对照 openconnect 自带 vpnc-script（Homebrew /opt/homebrew/etc/vpnc/vpnc-script）的 Darwin 分支审旧脚本，四处在真实 Mac 上必坏：① 没给 utun 配地址（openconnect 自己不配，靠脚本 ifconfig），隧道起来也走不了包；② `route add default -interface utun` 在已有默认路由时报 File exists，脚本 exit 1、钩子不发，永远连不上；③ 没有"VPN 网关经物理网关"的主机路由，默认路由一旦指进隧道，openconnect 自己到网关的包也会进隧道成环；④ DNS 写在 Setup: 键（配置库），运行时不生效，官方用 State: 键并以 OverridePrimary 让隧道成为主服务。
重写（复用官方做法，不自研）：connect = ifconfig 配 utun 地址与 MTU → 取物理默认网关（默认路由不在 utun/ipsec/ppp 上才算）→ 加 VPN 网关主机路由（已存在则 change）→ 删默认路由、加经 utun 的默认路由 → scutil 写 State:/Network/Service/<utun>/DNS 与 IPv4（Router、OverridePrimary；有 CISCO_DEF_DOMAIN 时加搜索域）→ 发钩子；任一步失败 exit 1 不发钩子。全隧道：网关下发的 CISCO_SPLIT_INC/EXC 只记日志不执行（设计目标是出口 IP 恒为公司出口），真实网关若只放行分流网段会在实测中暴露。
物理网关存于 Helper 专属的 route-state 文件（supportDir，引擎以 ALWAYSCONNECT_ROUTE_STATE_PATH 传入，拉起前建目录，不随每次拉起清除）：掉线时默认路由随旧 utun 一起消失（第一道黑洞），重连时已取不到物理网关，故复用存档；重连换了 utun 时清掉旧 utun 的服务键。
restore（新增 reason，幂等，以状态文件为"有东西要撤"的标记）：清隧道服务键 → 当前没有非隧道默认路由时才按存档恢复默认路由（掉线期间若 configd 已为新网络装了默认路由，不去覆盖）→ 删网关主机路由 → 删状态文件。手动断开分支调用它；引擎 finishManualStop 再调一次（`<脚本> restore`）：子进程若停在两次重试之间，openconnect 从未走 disconnect，旧实现此时路由永不恢复。另补无引擎的断开：守护进程重启后按 pf-state 重装了封堵集但没有引擎，旧实现的 disconnect 无事可做、本地网络一直被挡；现在 disconnect 在无引擎时直接跑 restore + 卸 pf + 删 pf-state。
已知限制（明说）：掉线期间 configd 遇网络变化可能自行装回物理默认路由，此时第一道被绕过、只剩 pf 封堵集（第二道）；VPN 网关 IP 在重连间变化时，旧主机路由残留到下次 restore 前（只删最后一个）。
验证级别：脚本级断言——`core/scripts/vpnc-route-plan-test.sh` 以 PATH 桩替换 route/ifconfig/scutil（只记参数、按 FAKE_DEFAULT 应答 `route -n get default`），跑真实脚本的路由开启分支：首连、掉线保持、无默认路由下换 utun 重连、手动恢复、二次 restore 无动作、保留 configd 已装默认、无网关时失败且不发钩子，已进 CI 与 scripts/local-checks.sh。它证明计划不证明效果：真实路由/DNS 生效与断线不漏网仍是 Mac proof B1/B2。

### 20.5 pf 兜底此前从未生效：锚点不被求值、pf 未开启
pf 只求值主规则集引用到的锚点。本机 /etc/pf.conf 只引用 `com.apple/*`（另有 Cisco 的 cisco.anyconnect.vpn），旧锚点名 com.alwaysconnect.killswitch 是顶层新锚点：pfctl 照样装载成功、`pfctl -a … -s rules` 照样列得出规则（泄漏自检因此会报"已装载"），但任何包都不经过它——故障关闭的第二道是空的。另外 macOS 默认 pf 关闭，旧代码从不开启。
修法：锚点改为 `com.apple/300.AlwaysConnect`（主规则集的 `anchor "com.apple/*"` 会逐个求值 com.apple 下的子锚点；系统自带的是 200.AirDrop、250.ApplicationFirewall，300 排在其后）；装载前以 `pfctl -E` 取一个引用计数的开启令牌（stderr 的 "Token : <n>"），卸载后以 `pfctl -X <令牌>` 归还——只增减自己的引用，不替别的软件（Cisco 等）关 pf。守护进程带着令牌死掉即泄漏一个引用：pf 保持开启、锚点保持封堵或空，属故障关闭一侧。Rust 的 ANCHOR 常量、泄漏自检的查询锚点同步改名。
验证级别：本机 `pfctl -n -a com.apple/300.AlwaysConnect -f <文件>` 解析封堵态与连接态两套生成文本均通过（pfctl 首次作为最终校验器实跑；连接态里被 `pass out quick on en0 all` 覆盖的特定放行行由优化器合并，语义不变），已进 CI pf 步骤与 local-checks。真实装载、`com.apple/*` 对运行时子锚点的求值、-E/-X 令牌往返需 root，属 Mac proof C2。

### 20.6 服务器条目名 → 真实地址
预填的 "VPN-A" 是 Cisco Secure Client 配置文件里服务器条目的显示名（HostName），不是主机名；旧实现把它原样作为 `--server` 交给 openconnect，DNS 解析必然失败，永远连不上。Cisco 在本机 /opt/cisco/secureclient/vpn/profile（旧版 /opt/cisco/anyconnect/profile）的 XML 里存着 HostName → HostAddress 的映射。修法：App 连接时经 CiscoProfiles.resolve 查表（XMLParser 解析各 profile 的 HostEntry；含点或冒号的输入视为地址原样放行；查不到也原样放行），只把解析结果发给 Helper；Keychain 仍以用户填的条目名为键，改动不影响已存密码。凭据页在条目名可解析时显示实际连接地址。公司网关域名因此不进公开仓库。验证级别：本机解析实测（本机 profile 中 VPN-A 可解析为带端口的地址、地址与未知名原样放行）；连真实网关属 Mac proof A1。

### 20.7 已连接时也保持封堵态；pf 封的是网关实际走的物理口
连接态（物理口出向全放行）只为透明代理泵出的直连流而设（§17.5）。而 App 从未启用透明代理，旧引擎却在每次 connect 钩子都装连接态：没有任何流需要它，第二道防线在"已连接"期间白白失效——连接中网络切换、configd 为新网络装回物理口默认路由时，流量直接从物理口出去。现在引擎配置 allowDirectEgressWhenConnected 默认 false，connect 钩子装封堵态（隧道口、lo0、DHCP、网关、放行网段、mDNS、fe80 照常放行，隧道流量不受影响）；等透明代理真正启用且处于分流模式时再由它置 true。pf.rs 的两态生成与 `generate-pf --connected` 保留不动。
物理口旧为硬编码 en0：Wi-Fi 不是 en0 的机器、USB/雷雳网卡上，pf 封错了口，封堵形同虚设。vpnc-script 现在从物理默认路由同时取网关与接口，存入 route-state（AC_PHYS_IF，掉线后重连沿用），connect 钩子行末尾追加 `phys=<接口>`（测试模式不带）；引擎以它覆盖配置的 physicalIf，pf 生成、pf-state 持久化与泄漏自检随之用实际接口。多物理口同时在线时只封网关所走的那个，仍是 §17.3 已述限制。
验证级别：脚本级断言（路由计划测试断言首连钩子带 phys=en0、无默认路由的重连沿用存档接口）+ 本机 local-checks 全绿；pf 实装属 Mac proof C2，连接期间网络切换不漏属 B1。

### 20.8 掉线期间对外报 Reconnecting
Rust 驱动的 on_drop(cookie 已随子进程死亡) 在同一次调用里先进 Reconnecting、再直接进 Authenticating，引擎随后 reportState 读到的永远是 Authenticating。后果是真实掉线时 App 从来收不到 Reconnecting：菜单栏不变红空心、掉线/恢复通知不发、掉线历史不记、"第 N 次重连"恒为 0（引擎只在驱动处于 Reconnecting 时给 episodeRetries 计数）。驱动的状态机本身没错（重连确实要重新认证），错在对外报告。修法：引擎自记 inDropEpisode（已建立的隧道掉线时置位，connect 钩子或终态时清除）；期间驱动处于 Connecting/Authenticating 一律对外报 Reconnecting，AwaitingApproval 照报（要用户拿手机）；episodeRetries 按 inDropEpisode 计数。
验证级别：CI harness——新增 `core/scripts/fake-openconnect.sh` 冒充 openconnect（读 stdin 凭据、印 CSTP CONNECT 的 Cookie 头、以测试模式跑引擎自己的 vpnc-script connect、1 秒后 disconnect 并以非零退出），run-once 实跑断言 connected → reconnecting → 第 2 次以 Cookie 重连 → 次数耗尽，Cookie 落盘；已进 CI 与 local-checks。真实掉线的状态与通知属 Mac proof B1。

### 20.9 App 与 Helper 状态对齐：启动即接入、"网络仍拦截"、Helper 重启后重连
走查 App 层发现四处与"故障关闭 + 无限重连"不对齐：
- App 只在用户操作或自动连接时才建 XPC 连接、从不主动取状态（refreshStatus 无人调用）。§20.1 之后 Helper 的会话不随 App 退出，App 重开时若未开自动连接，面板显示"已断开"+"Helper 未运行"，而 VPN 实际在跑。现在启动时与每次打开面板都 getStatus（顺带登记为推送订阅者）；helperAvailable 只在 Helper 真正回包或推送后才置真（旧实现在 resume 时就乐观置真），lastError（连接类错误）在 Helper 回话后清除（旧实现一旦置上永不清除）。
- 凭据在掉线重连中被拒（防锁号，驱动停住）时，pf 封堵集与路由仍原地保持（故障关闭），但状态是 Disconnected：面板写"已断开（本地网络）"、开关为关，用户既被挡在网外、又找不到恢复入口。Helper 重启后按 pf-state 重装封堵集、却没有引擎时同理（§20.4 的无引擎恢复因此无 UI 入口）。新增 XPC 方法 getNetworkHeld（磁盘上存在 pf-state 或 route-state 即为真；App 侧 3 秒超时回落为假，老 Helper 维持旧表现）。App 在 Disconnected 时查询：为真则图标红空心、状态行"未连接，网络仍处拦截（断开即恢复本地网络）"、开关保持开，关掉走同一内联确认 → disconnect → 恢复。disconnect 回包后 App 重新取状态（无引擎恢复不推送）。
- Helper 崩溃被 launchd 拉起（XPC interruption）后，新守护进程重装封堵集但没有引擎，旧实现不重连，用户一直被挡。现在 interruption 2 秒后 App 重新接入；若中断前会话在进行（非手动断开）且 Helper 报 Disconnected，App 重发一次 Keychain 凭据。每次中断只一次，Helper 缺失（invalidation）不重试，不会形成静默循环。
- 通知授权改在启动时请求：旧实现在第一条通知要发时才请求，授权弹框与那条（掉线或等批准）通知赛跑。
验证级别：本机编译；getNetworkHeld 经 §20.1 的用户域 XPC 实测往返（无磁盘状态时为假）；App 侧行为（启动接入、红空心、Helper 重启重连）需签名构建 + Mac 实测（C1/C3、B1）。

### 20.10 分流模式现状：整条链未通，界面如实说明
走查结论：分流（"仅名单走 VPN"、应用/域名直连规则）在运行时从未生效，断点不止一处——① App 从未创建 NETransparentProxyManager 配置，代理扩展不会被系统加载；② 代理 startProxy 没调用 setTunnelNetworkSettings 声明 includedNetworkRules，透明代理只收它声明的流，即便被加载也一条流都收不到；③ 域名规则的另一条机制 dns_routes.rs（DNS 驱动的动态路由）没有任何调用方；④ 分发上，macOS 的 NE 提供者需付费开发者团队的 entitlement（Developer ID 分发须做成系统扩展），本机无开发者证书，无法装载验证。网段规则同理只在代理里判定，没有走 §4.1 设想的路由表。
本轮处理：②补上（声明全部出向 TCP、UDP，handleNewFlow 照旧只接直连流、其余返回 false 走系统路由）；活动泵表在 handleNewFlow 与各泵 onDone 两个队列上并发读写，加锁；规则引擎域名匹配改为大小写不敏感并忽略末尾点。①④属方向性取舍（要不要上付费账号 + 系统扩展），未擅自做；在此之前界面不再默认它生效：默认模式选择处与规则页显示"分流需要透明代理扩展，当前版本未启用：所有流量仍走 VPN"，规则仍可编辑保存、规则测试器照常可用（它只经 Helper 调 Rust 引擎判定，不依赖代理）。引擎已连接时保持封堵态（§20.7），与"所有流量走 VPN"一致。
验证级别：本机编译（Proxy 目标 swiftc 编过）；代理的加载、收流、泵出物理口全部需付费账号签名 + Mac 实测（D1）。

### 20.11 无开发者团队时的本机安装与救急恢复
SMAppService 只为正式签名的 App 注册守护进程，ad-hoc 构建用不了；而本机实测（Mac proof A/B/C）不能等付费账号。`scripts/dev-helper.sh`（root）以传统方式装同一个守护进程：Helper 拷为 root 所有的 /Library/PrivilegedHelperTools/com.alwaysconnect.app.helper，LaunchDaemon plist 声明同一 Mach 服务名（App 侧代码无需改动），日志写 /Library/Logs/AlwaysConnect/helper.log（目录 0700）。子命令：install、uninstall（先恢复网络再卸）、recover（只恢复本地网络：按 route-state 跑脚本 restore、清空 pf 锚点、删持有状态文件——真实实测出岔子时的退路）、status、log。
配套改动：守护进程把每次状态迁移与终态写入 stderr（带时间戳；只有引擎文案，无凭据、无子进程原文）；plist 设 ALWAYSCONNECT_DEBUG_CHILD_OUTPUT=1 时再把脱敏后的子进程输出写入日志——用来记录真实网关的等批准与拒绝文案（§16.5、Mac proof A3/F3 等的就是它），只在 dev 安装中打开。首次向导的"装 Helper"一步：Helper 已能经 XPC 回话即视为已装（不论经 SMAppService 还是 dev 安装）。
安全边界（明说）：未签名的 Helper 无团队标识，会接受同样无团队标识的任意本地客户端（§16.9 的开发态放行）；dev 安装只用于自己的机器，用完 uninstall，不与 SMAppService 安装并存（同一 label）。
验证级别：脚本语法检查 + 非 root 拒绝路径本机实跑；守护进程日志经用户域 XPC 实测可见；root 安装与恢复属 Mac proof（需用户 sudo）。

### 20.12 真实网关的首批观测（本机，2026-11-03，未登录）
以无凭据的 `openconnect --authenticate --non-inter` 只取登录表单（不提交任何凭据），并读本机 Cisco Secure Client 自己的界面历史（只取字段，不记地址），得到三条一手事实，按"不猜真实网关行为"的规矩记下、未据此改行为：
- 网关在 TLS 握手中请求客户端证书；不出示证书时，登录表单附带 "Certificate Validation Failure"，随后仍给出用户名/密码表单与 Group 选择（Staff 在列）。本机钥匙串里有公司 CA 签发、EKU 为 TLS 客户端认证的用户证书身份（Cisco 设置为 CertificateStoreMac All，自动从钥匙串取）。openconnect（GnuTLS）不能直接用 macOS 钥匙串里的身份，只能用证书文件或 PKCS#11。证书是否为必需、私钥能否导出，需用户带凭据实测一次才能定——这决定 CLI 路线在本机能否通过认证，是当前最大的未知。
- Cisco 客户端连接时的隧道模式：IPv4 为 Split Exclude（全隧道 + 网关下发的排除网段），IPv6 为 Drop All Traffic。本项目的全隧道、IPv6 只放行链路本地与之方向一致；网关下发的排除网段（CISCO_SPLIT_EXC）目前只记日志不执行，若实测发现被排除的目的地经隧道不通，再决定是否按网关策略放行（需同时改路由与 pf 放行，见 §20.4）。
- 数据通道协议为 DTLS 1.2（openconnect 同样支持）。

### 20.13 实测结论：网关强制客户端证书，钥匙串私钥不可导出（2026-11-03）
用户带账号跑 `scripts/probe-gateway.sh`（不建隧道）：网关在 TLS 握手与聚合认证 XML（`<client-cert-request>`）里两次要证书；openconnect 无证书回 `<client-cert-fail/>` 后，网关返回 error id 86 "Certificate Validation Failure"，表单里只剩 Group 下拉，**没有用户名/密码字段**——密码从未提交，手机未收到推送。即：没有证书，连密码这一步都到不了。隧道组配置回显 auth-method single-sign-on-v2。
本机钥匙串里公司 CA签发的用户证书身份共 4 个，经 Security 框架读私钥属性：全部 extractable=false、sensitive=true（MDM 下发，不可导出）。openconnect（GnuTLS）只能用证书文件或 PKCS#11，用不了钥匙串里不可导出的私钥，所以现行"Helper 以 root 直接跑 openconnect"的认证路径在本机走不通。可行方向（待用户定）：① 以 Cisco 自带 CLI（/opt/cisco/secureclient/bin/vpn，支持 `-s` 非交互）为隧道引擎，证书与协议交给 Cisco，本项目负责自动填凭据、断线重连、pf 封堵、局域网放行与界面；② 保留 openconnect，新增用户会话内常驻的证书代理（用钥匙串身份替 openconnect 做 TLS 客户端认证，openconnect 以 --resolve 指向本地代理、关 DTLS），并相应改造网关 IP 来源、路由与 pf 放行；③ 暂停。


## 二十一、Cisco 引擎（2026-11-03，用户选定方案 A）

> 2026-12-22 起整条原生链路已删除（[§一百二十四](#一百二十四删除原生-cisco-链路只留一种连接方式2026-12-22)），本章与后文提到的「经 Cisco」「Cisco 引擎」「按网站分流总开关」是当时的设计与实测记录。

§20.13 实测：公司网关强制出示钥匙串里不可导出私钥的用户证书，openconnect 过不了认证。用户在"借用 Cisco 连接 / 自建证书转接 / 暂停"三条路里选了 A：隧道交给本机已装的 Cisco Secure Client，AlwaysConnect 负责自动登录、断线重连、故障关闭、局域网放行与界面。openconnect 引擎（§十六–§二十）原样保留，用于不要求客户端证书的网关；Cisco CLI 存在时自动选 Cisco 引擎，无界面开关。

### 21.1 一手事实（2026-11-03 本机实测，不猜）
- CLI：/opt/cisco/secureclient/bin/vpn（5.0.03072），子命令 state / stats / connect / disconnect / hosts，`-s` 从 stdin 读应答。
- 同一时刻只能有一个 Cisco 客户端持有"连接能力"：GUI 程序开着时 CLI 报 "Connect capability is unavailable. Another Cisco Secure Client application acquired it."。GUI 随登录自启。
- 连接提示序列：`connect VPN-A` → "Please enter your username and password." → `Group: Staff` → `Username: [<预填账号>]` → 密码（`-s` 下从 stdin 取；CLI 同时向终端打印 "Password:"，那一行不用回答）→ 手机推送等待（无输出）→ `>> state: Connecting` 与若干 "Establishing VPN" 通知 → `>> state: Connected`。错密码：`>> Login error.`。证书由 Cisco 自动出示，CLI 路径无需任何证书配置。
- 连接后：默认路由经 utunN；`vpn stats` 给 Server Address、隧道模式（IPv4 Split Exclude，IPv6 Drop All Traffic）、Non-Secured Routes（本次 75 条，含 192.168.0.0/16——家里局域网本就由 Cisco 放行直连）；网关有经物理口的主机路由；协议 DTLS 1.2。
- `vpn disconnect` 由普通用户执行即可断开。

### 21.2 分工
- App（CiscoEngine，用户会话内，因为钥匙串证书只在用户会话可用）：以 Keychain 密码经 `vpn -s` 登录；每 4 秒 `vpn state` 监视；Connected → 报已连接并让 Helper 装连接态；Cisco 自己 Reconnecting → 报重连中并让 Helper 封网，不另起登录；会话丢失（Disconnected 且未手动断开）→ 封网、报重连中、按 1/2/5/10/30 秒（±20%）退避无限重新登录（每次重新登录都会触发一次手机推送）；`Login error` → 停住不重试（防锁号），掉线期间被拒则网络保持拦截（§20.9 的"网络仍处拦截"）；手动断开 → 立即终止进行中的登录、`vpn disconnect`、经 Helper 卸 pf。登录前若 Cisco GUI 在运行，礼貌请求其退出（terminate，不强杀）。App 重开或打开面板时若 Cisco 已连着，直接接管。
- Helper（root）：新增 XPC 方法 setKillSwitch(mode, tunnelIf, gatewayIps)（App 侧 3 秒超时回落为面板红字"Helper 未响应：断线封网未生效"）。mode 1 连接态：物理口出向放行（Cisco 按公司策略让 75 个排除网段走物理口，连着时封它们就坏了），并起看门狗——每 2 秒查隧道口，消失即自行转封堵态，App 不在也生效；mode 2 封堵态：隧道口、lo0、DHCP、网关（stats 的 Server Address + 网关主机名解析出的全部 IP）、放行网段、mDNS、fe80 之外一律挡，另放行 DNS（端口 53：重新登录要解析网关主机名，办公网的解析器不在放行网段里；只漏查询、不漏流量）；mode 0 卸载。物理口取路由表里通往网关的接口。与 openconnect 引擎共用锚点、pf-state 文件（新增 allowDNS 字段）、守护进程启动重装与 getNetworkHeld，因此 Helper 重启后照样故障关闭，App 重连后重新下发。
- Helper 引擎状态在 Cisco 模式下被忽略（它的推送只用来证明 Helper 在线）；重连次数与终态原因来自 CiscoEngine。

### 21.3 已知限制与待验证
- 依赖本机 Cisco Secure Client（vpnagentd 后台服务 + CLI）一直安装；Cisco GUI 不能同时开着。
- 会话丢失后的每次重新登录都需要在手机上批准；用户不在时批准会超时，网关表现已实测为 `Login failed`（区别于错密码的 `Login error`），引擎按 §21.19 自动重新发起。
- 连接态期间不封物理口（与 Cisco 自身行为一致）；断线的封堵延迟上限约 2 秒（Helper 看门狗）或 4 秒（App 监视）。
- 分流（透明代理）仍按 §20.10 未启用；Cisco 自身的 Split Exclude 照常生效。

### 21.4 验证级别
- 引擎逻辑：`scripts/cisco-engine-test.sh` 把 CiscoEngine.swift 与 `core/scripts/fake-cisco-vpn.sh`（按 21.1 的真实输出形状仿写）一起编译运行，断言 6 个场景：登录 → 等批准 → 连上 → 下发连接态；断线 → 封网 → 自动重新登录 → 恢复；手动断开；被拒不重试；暂时性失败按退避重试；接管已连会话。已进 CI 与 local-checks。
- Helper：setKillSwitch 经用户域 XPC 实测往返（非 root 时 pf 装载失败并如实回报，mode 0 成功）；`generate-pf --allow-dns` 输出经 `pfctl -n` 解析通过（CI 与 local-checks）。
- 真实 Cisco 连接、断线封网、手动断开恢复、Helper 看门狗：需 dev Helper（sudo）+ 用户在场实测（mac-proof 清单 H 节）。

### 21.5 退出 = 不开 VPN、直连网络、进程全回收（用户定，2026-11-03）
用户从实际使用出发纠正了"退出只关菜单、VPN 留在后台"的旧语义（§18.1/§20.1 的"App 退出不影响隧道"）：没有界面却仍在跑的 VPN 不符合直觉，断线时还会把人困在"突然没网"里。现在：任何退出路径（面板 [退出 AlwaysConnect]、设置窗口 ⌘Q、注销）都经 applicationShouldTerminate 先断开 VPN（Cisco `vpn disconnect` / openconnect 引擎手动停）并经 Helper 恢复直连网络，再断开 XPC 连接后退出；连着时面板先内联确认"退出会断开 VPN，网络恢复直连"；Helper 15 秒不回包也照样退出。Helper 守护进程在"无 App 连接、无会话、杀开关关闭、无持有状态"连续两次检查（15 秒一次）后自行 exit(0)；launchd plist 的 KeepAlive 改为 {SuccessfulExit: false}——只在崩溃后重启，空闲退出后由 MachServices 按需拉起；RunAtLoad 保留，用于开机时按 pf-state 重装封堵集（有持有状态就不会空闲退出）。Cisco 自己的 vpnagentd 不归本项目管。
只有非本意的崩溃保持故障关闭：App 崩溃时 Helper 维持当时的杀开关（Cisco 引擎下看门狗照常），重开 App 即接管并给出恢复入口。§20.1 的"会话归守护进程、不随 XPC 连接消亡"仍成立（它防的是崩溃与重连），只是用户主动退出时由 App 显式断开。

### 21.6 断线保护开关与批准推送限频（用户定）
- 用户要求在界面上给"断线保护"（掉线不漏网）一个开关。设置 → 通用，默认开；仅在 Cisco 引擎下显示（openconnect 引擎的路由持有与 pf 不受它控制，显示一个不起作用的开关是假控件）。关：App 给 Helper 的杀开关请求一律映射为 0（pf 不装），断线后流量走本地网络，面板写"已断开，正在重连（断线保护已关，流量走本地网络）"；切换即时生效（rearm 或卸载）。这取代了 §18.8 里"pf 关闭开关需单独安全设计、不做"的决定：用户明确要这个开关，说明文字讲清开与关的后果。
- 面板在重连中、等批准、网络仍拦截时给 [恢复正常网络（断开 VPN）]：任何时候一键回到直连，不会被断线保护困住。
- 批准推送限频：一次登录若已走到提交密码（手机被推送过）仍失败，下次重试按 30/60/120/300 秒（±20%）退避，封顶 5 分钟；未到密码就失败（网关不可达等）仍按 1/2/5/10/30 秒。连上后两条退避都清零。Login error 仍是停住不重试。

### 21.7 设置与向导按用户视角精简（用户定）
- 开机自动打开 App 默认关（用户定，从不自动注册登录项）；"打开 App 时自动连接 VPN"保留默认开——打开即连、退出即断，对称。
- 设置窗口四页：通用（自动连接、断线保护、开机打开、通知、快捷键）/ 账号（服务器为下拉：本机 Cisco 配置里的条目 + "其他…"手填地址）/ 网络（家里局域网状态与开启引导、断线保护期间仍可访问的网段）/ 诊断（含原统计）。规则页在分流未生效期间不显示（§20.10），代码保留；分流模式不再提供选择，向导完成时固定为全部走 VPN。
- 家里局域网：Cisco 引擎下连着 VPN 时能否访问 192.168 取决于 Cisco 的"Allow local (LAN) access"用户偏好（公司配置 LocalLanAccess UserControllable=true、默认关；用户反馈此前在家访问不了 192.168）。App 读取 Cisco 写在 ~/.anyconnect 的偏好显示已开/未开，未开时给一次性开启步骤与 [打开 Cisco]；不替用户改 Cisco 的偏好文件（格式非我方所有，不猜）。向导第四步由"选模式"改为这一步，可跳过。
- 验证级别：本机编译与启动；引擎 harness 7 个场景（新增"已推送后失败按长退避"）；Helper 空闲退出与 KeepAlive 语义、退出断开、偏好检测需 dev Helper + 用户实测（mac-proof H 节）。

### 21.8 后台服务的安装集成进 App（用户反馈："为啥每次都要我执行命令"）
没有开发者团队签名的构建用不了 SMAppService（§20.11），此前只能让用户在终端跑 `sudo scripts/dev-helper.sh install`，而且装好后向导不会自己发现（它只查 SMAppService 状态），看起来像"没反应"。现在：
- 构建把 scripts/dev-helper.sh 放进 App 包的 Contents/Resources；无团队签名时，[安装后台服务] 经 NSAppleScript `do shell script … with administrator privileges` 以 root 运行包内脚本、安装包内的 Helper，用户看到的是 macOS 标准的管理员密码框（取消即"已取消：需要输入电脑密码才能安装"）。有团队签名时仍走 SMAppService。
- 向导"安装后台服务"一步每 2 秒向 Helper 取一次状态，并在 App 回到前台时也取，后台服务一旦在跑就显示"✓ 后台服务已在运行，可以点「下一步」"，无论它是怎么装上的。
- 本机自建版本重新构建后，若已装的 Helper 与包内的不一致，面板显示"后台服务有新版本" [更新]（同一密码框）。
- 验证级别：本机编译；AppleScript 拼装经非 root 子命令（status）实跑通过；管理员密码框安装与更新需用户实测。终端脚本保留，作为 recover/uninstall 的救急入口。

### 21.9 真实连接跑通后的第一轮用户反馈（2026-11-03）
用户经 App 完成首次真实连接（Cisco 引擎，面板"已连接 · VPN-A（经 Cisco）"；Helper 报 getNetworkHeld = true，即杀开关已以连接态装上）。随后的反馈与处理：
- "家里局域网"误报未开启：Cisco Secure Client 5 把用户偏好存在机器级的 /opt/cisco/secureclient/vpn/.anyconnect_global（实测其中 LocalLanAccess = true），§21.7 只读了旧版的 ~/.anyconnect。现在依次读 .anyconnect_global、~/.anyconnect、旧版 /opt/cisco/anyconnect/.anyconnect_global。由此也排除了"开关没开"这一原因：用户此前在家访问 192.168 失败另有原因。诊断页新增"测试访问本地路由器"（App 内、无需 root）：对每个物理口的 DHCP 路由器，报告路由表把它交给哪个接口、ping 或 80/443/53 端口能否连通，供下次在家复现时取证，不猜原因。
- 面板看不出 VPN 开没开：弹出面板里 macOS 小开关开与关几乎同色。面板顶部改为大号彩色状态（图标 + 标题 + 一行说明），下方一个写明动作的按钮："连接 VPN"/"断开 VPN"（连着时内联确认）/"取消连接"/红色态"断开 VPN，恢复直连网络"（不确认，一键回直连）。原小开关与单独的恢复按钮取消。
- 图标难看：圆点换成盾牌一族（StatusLook，菜单栏与面板共用）：已连接 checkmark.shield.fill 绿；连接中 shield.lefthalf.fill 黄；等批准 iphone.radiowaves.left.and.right 黄（提示去看手机）；断线拦截/网络仍暂停 exclamationmark.shield.fill 红；未连接 shield.slash 灰。形状与颜色双编码。
- 切屏后图标消失：本机为带刘海的内建屏 + 外接屏；刘海屏上状态栏图标只能放在刘海右侧，与前台程序溢出的菜单共用空间，最新加入（最靠左）的状态项最先被系统隐藏，切到另一块屏常伴随前台程序切换。处理：状态项改为方形定宽；首次启动时把它的首选位置设在靠右（与电池、Wi-Fi 相邻，NSStatusItem Preferred Position），用户 ⌘ 拖动后以用户位置为准。是否根治需用户在双屏下复看（若其他图标也一起消失，则是系统菜单栏行为，非本 App 可控）。
- 验证级别：本机编译与启动；本地局域网检测与路由器测试本机实跑（办公网路由器 ping 不回、80/443/53 之一可连）；图标与面板外观、切屏表现需用户目测。

### 21.10 首次真实断线测试：重连被自家封网挡住、断开迟迟无反应（已修）
用户以 `vpn disconnect` 模拟断线：面板正确转红（断线保护生效），但自动重连卡在"第 1 次"，点"断开 VPN，恢复直连网络"也迟迟没反应。原因与修法：
- 网关域名解析出不止一个地址（本机实测两个），而封堵集只放行了连接时 `vpn stats` 的 Server Address 与当时（经隧道 DNS）解析到的地址；Cisco 重新登录时选了另一个地址（或备用网关），被我们自己的 pf 挡住。现在放行"当前会话的 Server Address + 本机 Cisco 配置里所有网关主机名解析出的全部地址 + 之前放行过的地址"，并在掉线期每次重新登录前经封堵集放行的 DNS 重新解析、重下发封堵集。
- 断开要等引擎队列里那次被挡住的登录结束（CLI 可能等上很久），用户看到的就是"没反应"。现在点断开立即：界面先显示"正在断开…"、经 Helper 先卸 pf 恢复直连，再在后台终止登录与 `vpn disconnect`，结束后再卸一次以防中途重装。
- App 新增统一日志（subsystem com.alwaysconnect.app，category cisco）：状态迁移、杀开关下发、Cisco 的 state/notice/error 行（不含密码，Cisco 本就不回显），以后实测失败可直接取证：`log show --last 30m --predicate 'subsystem == "com.alwaysconnect.app"'`。
- 图标改为代码绘制的 GlobeIcon（地球 + 状态角标，造型见 §34.4 与 UI-DESIGN §App 图标）：已连接 = 地球 + 绿锁；连接中/等批准 = 地球 + 黄色省略号；掉线拦截/网络仍暂停 = 地球 + 红色感叹号；未连接 = 半透明地球无角标。菜单栏与面板头部共用，随浅色/深色菜单栏自动适配（预览图本机渲染核对）。
- 验证级别：本机编译、引擎 harness、local-checks 全绿；重连放行与即时断开需用户再做一次断线实测（mac-proof H2/H3）。

### 21.11 设置窗口与面板的视觉重做（用户："太挫了，比例都不对"）
第一版设置页把控件直接堆在窗口中部（上下大片留白）、标签与输入框不对齐、说明文字又长又散。重做为 macOS「系统设置」式的分组表单（Form + .formStyle(.grouped)）：每组一张圆角卡片，标签在左、开关/输入在右，卡片下一行简短脚注；窗口固定 620×560，四页（通用/账号/网络/诊断）带图标标签。账号页：服务器下拉 + 实际地址 + Group 一组，用户名/密码一组，[保存]（默认按钮）与 [保存并连接] 一组并显示当前状态；网络页：家里局域网状态卡（绿勾/橙色提醒 + 一次性开启步骤）与"断线时仍可访问的网段"列表（行尾红色删除、末行添加）；诊断页合并原统计：当前连接（状态、时长、流量 + 刷新）、掉线记录（原为最近 8 次，§21.21 起列出全部已存记录并可删除）、自检（泄漏自检、访问本地路由器）、诊断包导出。面板：头部不变，下方一行图标化信息（服务器、断线保护开/关、上次掉线），底部一行安静的工具按钮（设置 / 诊断包 / 退出），去掉长提示文字。首次向导：欢迎页（大图标 + 三条要点）、后台服务卡片、账号表单、家里局域网卡片，底部统一的步骤圆点 + 上一步/下一步。
验证级别：离屏渲染（NSHostingView 置于离屏窗口、CALayer 渲染成 PNG，无需屏幕录制权限）逐页核对布局；离屏渲染下窗口非活跃，强调色按钮显示为灰色，实际窗口中为蓝色。

### 21.12 反复弹出的钥匙串密码框
用户反馈授权/密码框弹了好几次。来源有二：① App 读钥匙串里的 VPN 密码——面板每次打开都调用 hasCredentials，它用 SecItemCopyMatching 取了密码数据；本机自建版本为 ad-hoc 签名，每次重新编译代码身份都变，系统按"新程序"再次要求授权。② Cisco 命令行使用登录钥匙串里的公司证书私钥——钥匙串会问"vpn 想使用密钥"，需用户选"始终允许"一次（Cisco 的 CLI 签名稳定，选一次即长期有效）。修法（针对①）：新增 KeychainStore.exists（只取属性、不取数据，不触发授权），所有"有没有存密码"的判断改用它；真正读密码只在连接时，经 HelperClient.storedPassword 每次运行每个账号最多读一次并缓存在内存（掉线期的重登录不再读钥匙串），编辑账号即清缓存。仍会出现的情形：每次重新编译后的首次连接一次（选"始终允许"后本次构建不再问），本地构建的这一次已由 §21.15 消除；带团队签名的正式构建身份稳定，不会因更新反复询问。

### 21.13 面板放常用开关、服务器可增删改、设置窗口到最前（用户反馈）
- 点"设置"后设置窗口出现在其他程序后面：菜单栏（LSUIElement）程序被点状态项时并不处于活跃状态，单纯 makeKeyAndOrderFront 不会越过前台程序。现在打开设置（及首次向导）前先 NSApp.activate，再 makeKeyAndOrderFront + orderFrontRegardless，并先收起面板；设置窗口带标题"AlwaysConnect 设置"，可指定打开的页签（"管理服务器…"直达账号页）。
- 常用功能进面板：状态与主按钮下方一张小卡片——"服务器"下拉（列出全部服务器，选中即切换；连着时先断开再连新服务器）+ 管理服务器…；"断线保护"开关（仅 Cisco 引擎显示，即时生效）。
- 服务器增删改：Profile 新增 servers（ServerEntry：名称、地址、来自 Cisco 配置时的条目名）。首次使用时从本机 Cisco 配置导入（VPN-A、VPN-B、VPN-C、VPN-D），且总包含当前所选服务器（老配置原样带过来）。账号页"服务器"卡：圆圈选用、铅笔就地编辑名称/地址、红色减号删除（至少保留一台）、末行"添加服务器"。来自 Cisco 的条目按 Cisco 条目名连接（Cisco 套用自己的按主机设置与证书）并带"Cisco"小标；手改地址后变为普通条目、按地址连接。手加服务器的地址也纳入断线封网的网关放行。
- 密码改为按账号存（钥匙串 server 键固定为 "account"），所有服务器共用，切换服务器不用重输；旧版按服务器存的条目在首次读取时迁移过来。
- Profile 解码改为逐字段 decodeIfPresent：此前文档称"合成 Codable 对缺失键回落默认值"不成立（合成实现会抛错，整个配置会被静默重置成默认），新增字段时老配置因此不会丢。
- 验证级别：本机编译、local-checks 全绿、离屏渲染核对面板与账号页；切换服务器重连、窗口置前需用户目测/实测。

### 21.14 开关"开着却是灰的"：统一的开关样式 + 面板激活
用户两次反馈开关打开了颜色却不对。原因：系统开关（及强调色按钮、菜单）在非活跃窗口中一律画成灰色；菜单栏程序点开状态项时并不处于活跃状态，面板窗口不是 key，于是"断线保护"开着也显示为灰。修法两层：① 全 App 只用一个自绘开关样式 AlwaysSwitchStyle（开 = 强调色轨道、关 = 灰色轨道，不随窗口活跃与否变化；带无障碍值与动作），在面板、设置窗口、首次向导的根视图统一应用，不再逐个修；② 弹出面板前 NSApp.activate、弹出后让面板窗口成为 key，使其余原生控件（主按钮等）也以活跃颜色绘制。验证级别：离屏渲染（非活跃窗口）下开关已呈强调色；面板实际颜色需用户目测。

### 21.15 本地构建换成固定签名身份："始终允许"不再因重新编译失效
用户反馈点了多次"始终允许"仍弹"AlwaysConnect 想使用钥匙串中的 com.alwaysconnect.app"。原因：build-local.sh 默认 ad-hoc 签名，其指定要求（designated requirement）就是二进制的 cdhash；钥匙串条目的访问控制按这条要求记住"始终允许"的程序，重新编译后 cdhash 变了，系统当作新程序再问一次，开发期一天多次重编就一天多次弹窗。修法：`scripts/dev-signing-identity.sh` 一次性生成自签代码签名证书"AlwaysConnect Local Dev"（私钥进 login 钥匙串，仅授权 /usr/bin/codesign 使用），build-local.sh 发现该身份即用它签名（显式 SIGN_IDENTITY 优先，没有身份仍回到 ad-hoc）。指定要求变为 identifier + certificate leaf，跨构建不变：换签名后的第一次连接再选一次"始终允许"，此后重编不再询问。证书没有团队标识，Helper 的同团队校验与 HelperInstaller 的走向与 ad-hoc 构建完全相同。
验证级别：临时钥匙串 + 禁止交互读取的探针程序实测——ad-hoc 签名的探针重编后读取被拒（errSecAuthFailed，交互模式下即弹窗），自签身份签名的探针重编后仍直接读到；build-local.sh 实测产物的指定要求为 identifier + certificate leaf。

### 21.16 清理钥匙串里的"脏"签名记录（用户问"脏的签名要不要清理"）
（0.3.7 起去掉：所有密码改存在当前版本创建的一个条目里，见 §69.19。）
实查登录钥匙串（只读属性、不取密码）：AlwaysConnect 有两条密码记录——旧的按服务器存（用户名@VPN-A，§21.13 后已不用）与现用的按账号存；每条的访问列表里堆着历次 ad-hoc 构建的"始终允许"条目，分区列表里是对应的一串 cdhash，换成固定签名（§21.15）后全部失效。另有一个重复的本地签名证书（本 Thread 中途建过，已删），现只留在用的"AlwaysConnect Local Dev"。
清理交给 App 自动完成：固定签名下第一次成功读到密码时（即用户最后一次点"始终允许"那次），先把密码写入临时账号的新条目（新条目的访问列表只有当前签名），再删旧条目、把新条目改名为正式账号；改名失败则直接重写正式条目再删临时条目——任何一步失败，密码都仍存在能被找到的位置。随后删除服务器列表里各服务器的旧按服务器条目。按签名证书哈希记一次标记，同一签名不重复做；ad-hoc 构建没有稳定签名，不做。验证级别：本机编译；实际清理在用户下次连接时发生，可用 `security dump-keychain -a` 查看访问列表只剩一个条目。

### 21.17 断线保护到底验证到哪一步（用户问"验证过了吗"）
如实分级：
- 已在本机真实验证：连上后杀开关以连接态装上（Helper getNetworkHeld = 真）；首次真实断线时面板转红，且 pf 封堵确实生效——证据是它挡住了 Cisco 重连要用的另一个网关地址（§21.10 的问题正由此暴露）。
- 尝试过但测不出：VPN 连着时把杀开关临时切到封堵态、从 en0 绑定发包探测——连接态与封堵态结果相同（物理口出向都被挡、DNS 与网关放行）。原因是 Cisco 连接期间自己的过滤器就挡住所有不走隧道的流量，探测分不出是谁挡的；只有 Cisco 会话真正断开后，挡流量的才是我们的 pf。
- 尚未验证：会话丢失后普通上网被挡住（逐秒实测）、修复后的自动重连、App 不在时 Helper 看门狗自行封网。
为此：泄漏自检在 Cisco 引擎下改用杀开关记录的隧道口与网关（此前没有引擎即一律"未连接"），并新增"pf 已开启"一项、锚点项注明当前是连接态还是封堵态；App 日志改为 notice 级（info 级不落盘，上次失败时无日志可查）；新增 `scripts/drop-test.sh`：在已连接、App 运行时丢弃 Cisco 会话，每 3 秒测一次默认路由上网（应失败）、系统 DNS（应可用）、本地路由器（应可达），直到用户批准后重新连上或 150 秒超时（超时则让 App 正常退出以恢复直连），最后给出"有无泄漏、封了多久、多久重连"。需用户在场批准一次推送。
- 2026-11-03 真实断线实测（`scripts/drop-test.sh`，用户在场）：基线 已连接、上网 200、DNS 正常、本地路由器可达；丢弃 Cisco 会话后两次探测均为 Cisco 已断开、默认路由上网失败（000）、DNS 正常、本地路由器可达；用户批准推送后第 25 秒重新连上、上网恢复 200。结论：会话丢失期间无一次网页请求经本地网络出去（NO LEAK），DNS 与局域网按设计放行，§21.10 修复后的自动重新登录成功。泄漏自检同时实跑：默认路由经隧道 ✓、锚点 6 条规则（连接态）✓、pf 已开启 ✓。泄漏自检的"网关经物理口直连"此前把放行表里所有备用网关都算进去而误报 ✗，现只判当前会话的服务器。未验证：App 不在时 Helper 看门狗自行封网（mac-proof H4）；App 统一日志在本机 `log show` 中查不到条目（原因待查），断线排查暂以 drop-test 输出与泄漏自检为证。


### 21.18 Cisco 会话流量与自检误报修复

Cisco 模式的流量不再调用 Helper 的 getStats：该方法只认识 Helper 自己的
openconnect 引擎，因此 Cisco 已连接时也回空接口。App 在后台线程执行只读
`vpn stats`（8 秒超时；本机正常执行约 3 秒），严格读取 `Connection State: Connected`、
`Bytes Received`（下行）与 `Bytes Sent`（上行），使用非负 Int64；字段缺失、
格式错误或已断开均不显示旧计数。隧道口仍按 Cisco 引擎既有的默认路由探测确认。
这是 Cisco 报告的本次会话累计字节，不含直连流量，也不受断线保护开关或 Helper
版本影响。OpenConnect 仍走原 getStats XPC 与 3 秒回落，协议签名不变。

诊断页打开时和连接状态变化时采样，手动刷新再次采样，无后台流量轮询。
读取中、未连接、读取失败均显示具体状态；连接状态变化时清除旧流量与旧自检，
用请求标识忽略迟到的流量结果。泄漏自检沿用 §21.17 的当前会话服务器判定；
安装的旧 Helper 仍可能检查全部备用网关，须更新后台服务才能生效。

验证：`scripts/cisco-traffic-test.sh` 覆盖上下行对应、超过 32 位、零流量、
断开后残留计数、缺失/非法/负数/溢出；纳入 macOS CI 与 local-checks。
本机 swiftc 四目标构建、41 项 Rust 测试及 local-checks 全通过。真实会话中已确认
诊断页流量显示、手动刷新后计数更新；用户更新后台服务后核对安装产物一致，
重新自检的默认路由、pf 锚点、pf 开启、当前网关物理口四项均绿，原红项消失。
DNS 仍为灰色信息项，不判通过。截图保留在本地构建目录，不提交实际网络信息；
远端 CI 以 GitHub Actions 对应提交的两路结果为准。以上不替代真实断线验证。

### 21.19 审批超时：实测文案与重试策略
用户在场实测（`scripts/probe-cisco.sh`，故意不点手机批准）：推送过期后 Cisco CLI 打印 `>> Login failed.`；此前密码错误的实测打印 `>> Login error.`。两者可区分。旧逻辑把两者都当"凭据被拒"而停住，意味着用户不在手机旁时，一次没点的批准就让"无限重连"终止（断线期间还会一直封网等人回来）。
现在：`Login error` 照旧立即停住（防锁号）；`Login failed` 且距提交密码已超过 20 秒（过期的批准不可能在提交后瞬间返回，瞬间的 `Login failed` 仍按被拒处理）视为"批准已超时"，按 30/60/120/300 秒（±20%）重新发起，状态行写"手机上的批准已超时，N 后重新发起批准"，每次重新发起都会再推一条"请在手机上批准"的通知；自第一次未批准起满 1 小时，间隔放慢为 15 分钟一次，避免整夜推送。连上、手动断开或重新连接即清零。验证级别：超时与错密码的文案为真实网关实测；重试与限频逻辑由 Cisco 引擎 harness 断言（新增"批准过期 → 重新发起、不终止"与"瞬间 Login failed → 按被拒停住"两个场景）；长时间无人批准下的真实表现属 mac-proof H5。

### 21.20 启动时不再弹出设置窗口（用户："启动时不要默认打开设置页"）
现象：App 一启动设置窗口就在屏幕上。代码里启动路径本身不开设置窗口（首次使用、还没存用户名时才弹向导），唯一的入口是"App 已在运行时再次打开它 → 弹设置窗口"这条兜底（菜单栏图标被挤掉时的入口，UI-DESIGN §一.10）。
本机日志实测（2026-11-04）：那次启动在 90 毫秒内有三次 `open`，系统只启动一个 App，把后两次当成"再次打开"事件送进来，于是设置窗口在启动瞬间弹出；用最小探针 App 复现了同样的"一次启动 + 两次再次打开"。连点、登录项启动时又点一下、脚本重复启动都会这样。
现在：启动后 5 秒内收到的"再次打开"视为同一次启动的一部分，直接忽略；5 秒之后再打开 App 仍弹设置窗口（兜底入口不变）。首次使用的向导保留（没存凭据时没有别的途径完成配置）。
验证级别：根因为本机日志 + 探针实测；修复后用同结构探针重复"三次 open"确认不再弹窗；真实 App 上的启动表现需实测（mac-proof）。

### 21.21 掉线记录：写明最多存几次，支持删除（用户："最多保存几个啊？我都看不懂"）
原来有三个对不上的数：存最近 50 次、诊断页只列最近 8 次、标题"共 N 次"是本次运行内存里的条数（可超过 50，重启后又变回最多 50）。用户看不出到底存了多少、上限是多少。
现在统一为一个数 `ProfileStore.dropHistoryLimit = 20`：存储、内存列表与诊断页都按它截取（新掉线追加时就截，不再等重启），诊断页列出全部已存记录。标题写"掉线记录（已存 N 次，最多存 20 次）"，脚注说明"超过 20 次时自动删掉最早的一条"。每行行尾红色删除按钮删单条，标题右侧"清空"经确认框删全部；删除后面板"上次掉线"跟着变成剩下的最新一条（全删则不显示）。旧版存的超过 20 条的历史在首次读取时只留最近 20 条。诊断包里的掉线历史即已存记录。
验证级别：本机 build-local 编译与断言全过（App 层无单元测试）；诊断页离屏渲染核对了标题、行尾删除按钮、"清空"与脚注的布局。2026-11-04 在用户 Mac 上不启动 App（当时 App 设为自建连接 + 启动自动连接，启动会与正在使用的 Cisco 连接抢路由），用临时小程序链接真实 App 代码、读写真实 App Groups 存储（先备份、测完原样写回并核对一致）：存 25 条读回 20 条且为最新 20 条；HelperClient 载入 20 条、"上次掉线"为最新一条；删最新一条后内存与存储均为 19 条、"上次掉线"变为次新；删中间一条正确；清空后内存与存储均为空、"上次掉线"为空；三种状态离屏渲染正确（空时"清空"置灰）。尚未实测：真实运行的 App 里点按钮、确认框弹出与面板实际刷新（mac-proof D6）。

### 21.22 掉线记录写清"怎么断的、怎么好的"，只存 10 条（用户："保存最多 10 个就够了……现在这里任何关键信息都没有"）
§21.21 之后每条记录仍只有"几点掉线、几秒后恢复"，而且只记最后连回来的掉线：重连中被拒、用户中途断开、退出 App 的掉线根本不进记录。用户要看的是这次断了多久、重试了几次、最后好了没有。
现在（`Sources/App/DropHistory.swift`，只依赖 Foundation）：
- 一次掉线 = 从已连接进入重连开始，到下面四种结局之一结束：连回来（已恢复）、引擎停止重试（没恢复）、用户在重连中点了断开（你断开了）、重连中退出 App（退出了 App）。`DropEpisodeTracker` 跟随 HelperClient 的状态流判定开始与结束；重复推送同一状态不会重复计数。顺带修了旧逻辑的漏记：重连途中经过"等手机批准"再连上时，旧代码要求上一状态必须是 reconnecting，这类掉线不记。
- 每条记下：断了多久、重新登录次数（Cisco 引擎与后台服务 openconnect 引擎各自的 episodeRetries，自建连接的次数经 getSessionInfo 异步到达，取过程中的最大值；0 表示连接自己续上了）、等手机批准的次数、走 Cisco 还是自建连接、没恢复时的原因（引擎在"已断开"之后报的终止原因：2 = 账号或密码被拒绝，3 = 重试次数用完；1 = 手动停止，归为"你断开了"）。
- 新字段都是可选，旧记录照常解码，显示"断了 N 秒后恢复（旧记录，没有重试详情）"。
- 上限改为 `ProfileStore.dropHistoryLimit = 10`。诊断页每条两行：时间 + 连接方式，下面一句话（如"断了 37 秒，重新登录 2 次后恢复；其中 1 次等你在手机上批准"），行尾彩色结果（已恢复绿、没恢复红、你断开了 / 退出了 App 灰）+ 删除按钮。面板"上次掉线"一行同样写结果与次数，诊断包每条带结果与这句话。
验证级别：`scripts/drop-history-test.sh`（CI 与 local-checks）断言过程判定、四种结局、终止原因、旧记录解码与显示文案；本机 build-local 全过；诊断页用 5 条样例记录离屏渲染核对（临时小程序，真实 App Groups 存储先备份、测完逐字节还原）。真实掉线时 App 实际记下的次数与结局需实测（mac-proof D6）。

### 21.23 首次登录和掉线重登使用严格断线保护（2026-11-21）

开启断线保护时，连接入口先让后台服务装好规则。Cisco 引擎在每次提交登录之前也等待后台服务确认。等待手机批准、证书错误、无法解析网关或登录被拒时，规则继续拦截。账号或密码被拒仍停止自动重试。用户可取消连接、恢复直连、退出或关闭断线保护。

严格规则让所选物理网卡上的直连局域网、网关载体端口（TCP 和 UDP）以及 DHCP、mDNS 和链路本地通信通过，拦截外部 DNS，隧道接口没有放行例外。网关地址和端口归后台服务管理。Cisco 重试和旧回调无法加入地址。发现网卡消失时，后台服务也会回到严格规则。同次开机重启后台服务会读取此前的持有记录并先恢复严格规则。

Cisco 登录输出结束后，Rust 还会查询守护进程的当前状态和服务器地址。只有当前 `vpn state` 报 `Connected`、当前网关在本次放行名单中且隧道接口仍存在时，才将拦截规则交接给已连接规则，然后报告已连接。成功连接的网关地址保留给下次掉线。后台服务按持有者和登录代次核对规则写入，Swift 在后台服务的会话队列同步提交。超时或取消后送达的确认已失效。

Cisco 命令行报告证书拒绝时，立即将「VPN 证书校验失败」与当前登录或重连状态一起发送给 App。该次登录中的 `Connected` 和通用 `Login error` 均不能覆盖证书拒绝。后续状态轮询、重试及后台服务重启继续保留拒绝状态和拦截。用户主动断开，或新的 CLI 登录实际进入建立隧道阶段并成功且复核通过后，才清除拒绝状态。模拟用例包括带有旧 `Connected` 的重登、后台服务重启和恢复成功。真实 Cisco 网关的错误文案仍以实测为准。

证书提示改动的三轮模拟已连对照各采样 10 秒。两侧物理占用范围均为 2448–2480 KiB，CPU 为 0.0013–0.0014% → 0.0011–0.0013%，中断唤醒为 1.399–1.699 → 1.699–1.999 次/秒。首轮 `top` CPU 峰值均为 0.1%，`idlew` 峰值为 1 → 0。短窗口的唤醒计数受模拟 CLI 进程调度影响，真实 App 与服务的稳态开销仍需实测。

这一行为取代 §21.10 的物理 DNS 和全部配置网关放行。物理网卡上的载体放行按地址和端口匹配，任何本机进程都可访问获准的网关端口（§61.1）。如果 Cisco 无法使用已有缓存完成解析或选择了未放行的其他地址，保护保持，连接会按原有节奏重试。Cisco 继续校验证书并管理隧道路由。

验证级别：Rust 使用替身防火墙核对连接态后的严格规则、同次开机重启、相同网关的新代次拒绝旧交接、手动释放。假 Cisco CLI 经 Swift 接线复现证书错误、过期确认、拦截未确认不登录和过期的 `Connected` 输出。真实 Cisco、内核防火墙及主机出口效果需按 H8 实测。

模拟已连状态下与 main 对照采样 10 秒，`footprint` 为 2464 → 2448 KiB，窗口 CPU 为 0.0014% → 0.0013%，中断唤醒为 1.699 → 1.499 次/秒，`top` 的 CPU 与 `idlew` 峰值均相同（0.1% 和 1）。仅采集假 Cisco CLI 外壳进程，真实 App 与后台服务的开销仍需实测。

## 二十二、后续方向：自定义"哪些域名不走 VPN"（方案 B，待做）

### 22.1 问题
用户希望自己配置一份域名名单（例如 `*.example.com`），名单内流量不走公司 VPN。当前做不到，原因是 Cisco 引擎的结构性限制（§二十一）：本机公司网关强制出示钥匙串中不可导出私钥的公司证书（§20.13），现有已跑通的真实认证路径是 Cisco Secure Client，所以隧道由 Cisco 承担；Cisco 连接期间由它自己的过滤器执行公司下发的 Split Exclude 名单，名单外凡是不走隧道的流量都被挡掉（2026-11-03 实测：连接态下从物理口直出的 HTTPS 一律失败，与我们 pf 的放行与否无关），并会检测、还原路由表改动。在 Cisco 引擎下实现自定义域名直连，只能靠破坏这道公司装的管控，本项目不做。
现有的合规途径：请公司 IT 在网关上配置 Cisco 原生的按域名排除（Dynamic Tunnel Exclusion，连接信息里该项目前为 None），配好后无需改动本 App 即生效。

### 22.2 方案 B：自建连接，由 AlwaysConnect 掌握路由
不经 Cisco，回到 openconnect 引擎（§十六–§二十，已实现并在 CI 与本机 harness 验证），补上两块：
1. **证书转接**：用户会话内常驻一个小服务（LaunchAgent，因钥匙串身份只在用户会话可用），用钥匙串里的公司证书身份（SecIdentity，私钥不出钥匙串、只做签名）与网关完成 TLS 双向认证；openconnect 以 `--resolve <网关主机>:127.0.0.1` 连到这个本地服务、以 `--servercert` 钉住本地服务的自签证书，由它把字节转发到真实网关。数据通道走 TLS（`--no-dtls`）。连带改动：网关真实 IP 由转接服务回报给引擎，用于 vpnc-script 的主机路由与 pf 放行（不能再用 openconnect 看到的 127.0.0.1）。
2. **按域名分流**：引擎接收用户名单，走 DNS 触发的动态路由——名单域名解析出的地址加经物理网关的主机路由、并加入 pf 放行（core/src/dns_routes.rs 已有骨架，当前无调用方，§20.10）；或在付费开发者账号到位后用透明代理（§十七）。名单与规则页 UI（RulesPage，当前隐藏）复用。
风险与前提：网关是否接受经转接的会话、聚合认证里的证书二次请求能否由转接层应答、单点登录类表单（隧道组回显 single-sign-on-v2）是否出现，均需实测；不使用公司官方客户端连接公司 VPN 可能不符合公司 IT 规定，动手前需用户确认（2026-11-04 用户确认：已向公司 IT 核实，允许）。工作量明显大于此前各批，属独立里程碑。

### 22.3–22.14 可行性验证摘要（2026-11-03 至 11-04；验证用的一次性 PoC 脚本与报告未进公开仓库）

方案 B 先用独立于 App 的一次性 PoC 验证，结论如下，产品实现见 §二十三、§二十六：
- 证书转接可行：OpenConnect 经本机转接、以钥匙串身份（SecIdentity，私钥不可导出、只做签名）与真实网关完成双向 TLS；
  本地一段也要双向 TLS（OpenConnect 出示临时客户端证书），否则网关的二次证书请求会让 OpenConnect 回 `client-cert-fail`。
  真实账号认证成功，手机确认登录照常出现（真实 Mac + 真实网关）。
- 两段 TLS 与 STRAP 不兼容：OpenConnect 9.21 的 `append_strap_verify` 用当前 TLS 的通道绑定数据签名，两段 TLS 下网关回 401；
  改用 `--no-external-auth`（原生认证）后真实隧道建立成功。依据：
  [gnutls.c:3189](https://gitlab.com/openconnect/openconnect/-/blob/v9.21/gnutls.c#L3189)、
  [cstp.c:257](https://gitlab.com/openconnect/openconnect/-/blob/v9.21/cstp.c#L257)、
  [auth.c:1499](https://gitlab.com/openconnect/openconnect/-/blob/v9.21/auth.c#L1499)。
- 网关域名解析出两个轮换的 IPv4 地址：一次会话要固定一个地址并保留原主机名校验（§30.0）。
- CSTP 包边界：OpenConnect 按 TLS 记录检查完整 CSTP 包，两段 TLS 会改变记录边界；转接在 CONNECT 成功后必须按包重组、
  每包完整发送（本机回环对照：关闭重组时双向错位）。修正后真实隧道内 HTTPS 正常。
- Cookie 只从 CSTP 请求头取、留在内存；强制结束 OpenConnect 后用它重建隧道成功，期间绑定隧道的请求失败、不回落物理口。
- DNS：隧道下发的第一台 DNS 的 UDP 查询会超时，TCP 与第二台正常；解析必须支持换服务器与 TCP 回退（§26.5 的转发器已做）。
- 按应用、按单条连接分流在没有 Apple 开发者签名时只能借第三方用户态分流核心实现，复杂、要全机接管路由；
  架构审查后放弃（docs/architecture-review-2026-11-05.md），只保留按域名分流（§二十六）。

## 二十三、自建连接：App 内证书转接（分流接入第 1 批，2026-11-04）

按用户确认的分批计划（后由方案二取代，见 docs/split-plan-v2.md），本批只做"自建连接"本身：
不经 Cisco，由 AlwaysConnect 自己连公司网关，全部流量走 VPN，**还没有分流**；App 不宣称支持分流。
"经 Cisco 连接"仍是默认方式，行为不变。用户已向公司 IT 核实允许这种连接（§22.2）。

### 23.1 结构
- **证书转接在 App 进程里**（`Sources/App/CertificateRelay.swift`）。钥匙串身份只在用户会话可用，App 本来就在用户会话；
  退出 App 等于断开 VPN（§21.5），转接随 App 结束，不需要另装常驻服务。App 崩溃时转接消失，
  openconnect 连不上网关，后台服务保持封网——符合"只有崩溃才保持封网"。
- 转接直接监听 **127.0.0.1:<网关端口>**（通常 443）：macOS 10.14 起普通用户可绑定 1024 以下端口，本机实测
  NWListener 以用户身份绑定 127.0.0.1:443 成功，因此不需要 PoC 里的 root 端口转发。端口被占用时面板显示具体原因。
- openconnect 由后台服务以 root 运行，参数在 `RelaySettings.arguments`：`--resolve=<主机>:127.0.0.1`、
  `--servercert=<转接监听证书的 pin-sha256>`、`--certificate/--sslkey`（后台服务生成的本地客户端证书）、
  `--no-external-auth`（STRAP 绑定当前 TLS 通道，过两段 TLS 必失败，§22.6）、`--no-dtls`、`--base-mtu=1500 --mtu=1300`
  （与真实网关验证时一致，§22.14）。网关 URL、SNI、端口都不变。
- **本地双向 TLS**：转接的监听身份是每次连接用系统 `/usr/bin/openssl` 现做的一次性自签证书，只导入内存
  （`kSecImportToMemoryOnly`，需 macOS 15），文件立即删除；openconnect 钉住它的公钥。openconnect 出示的客户端证书由
  后台服务生成在 root 专属目录（私钥 0600，不出后台服务，30 天有效、到期前一天换新），证书经新 XPC 方法交给 App，
  转接只接受这一张（逐字节比对，握手本身证明对方持有私钥）。本机实测：RSA 2048 + PBE-SHA1-3DES 的 PKCS#12 可内存导入；
  EC 私钥或 LibreSSL 默认编码会让内存导入直接崩溃，所以固定用前者。
- **上游**：转接用钥匙串身份（`SecIdentity`，私钥只签名不导出）与网关做 TLS，系统信任 + 网关主机名校验照常；
  每次连接只解析并固定一个网关 IPv4，回报给后台服务。
- **网关真实地址**：openconnect 只看到 127.0.0.1，主机路由与 pf 放行需要真实地址。后台服务给 openconnect 子进程设
  `ALWAYSCONNECT_GATEWAY_IP`，vpnc-script 开头用它覆盖 `VPNGATEWAY`；connect 钩子里的 `gateway=` 随之是真实地址，
  pf 放行、诊断自检都用它。
- **CSTP 包边界**：CONNECT 得到 200 之后，两个方向都先重组完整 CSTP 包，再一包一次 TLS 写入（§22.13）。
  CONNECT 之前原样转发，只看请求头（带密码的请求体跳过、不留存）。
- **新 XPC 方法** `prepareRelay(gatewayIp:serverPin:)`：后台服务记下转接参数并回复客户端证书 PEM；空地址=直连网关。
  App 侧 3 秒超时回落为"后台服务需要更新"。Phase 1 的 connect/disconnect/getStatus 签名不变；connect 比较参数时
  把转接的地址与 pin 算进去，App 重启后换了新转接会让引擎重启。
- **App 流程**：连接 = 选证书 → Cisco 若已连接先 `vpn disconnect`（同一时间只能一个 VPN，否则 Cisco 的过滤器会挡掉）
  → 做转接（证书、解析网关）→ prepareRelay → 转接开始监听 → connect。断开、退出时在后台服务放手之后停掉转接，
  下一次连接前换掉旧转接；会话自己结束（被拒等）时转接闲置、只接受后台服务的证书，不跟着"已断开"推送停掉——
  切换服务器时上一会话迟到的推送会误停刚起的新转接。准备过程中用户断开则放弃这次准备。
  后台服务重启后 App 照 §20.9 重发连接，会重新做转接。
- **设置**：通用页"连接方式"（经 Cisco / 自建连接）与"证书"（自动 / 指定 / 不使用证书）；见 UI-DESIGN §五。
  不使用证书时后台服务直连网关（原 openconnect 引擎路径，适用于不要求客户端证书的网关）。
- **断线保护**：沿用 openconnect 引擎的全机 pf（§16、§20），始终开启；自建连接下不显示开关。

### 23.2 与 PoC 不同、需要说明的取舍
- Cookie：仍按 §16 由后台服务存在 root 专属文件（0600），后台服务重启后可不经手机批准用 Cookie 重连；
  PoC 为了隔离只放内存。Cookie 来源不变：只取 CSTP CONNECT 的 `Cookie: webvpn=` 请求头。
- 转接不再有 PoC 的连接寿命上限，只保留 20 秒握手超时；会话期间一直保持。
- 没有 PoC 的 root 端口转发（见上）。

### 23.3 验证级别
- CI harness（`scripts/relay-test.sh`，本机与 CI macOS 路都跑）：CSTP 重组与 CONNECT 识别单测；转接端到端——
  分段的 CONNECT、两个方向一包一个 TLS 记录、测试网关确实收到"公司"客户端证书；本地双向 TLS——
  后台服务的证书能过（对照），无证书、陌生证书、甚至公司证书本身都被拒；后台服务的 openconnect 引擎经转接登录
  要求客户端证书的模拟网关，取得并复用 Cookie，输出里没有密码；不经转接直连同一网关被拒。
- 脚本级断言：vpnc-script 用 `ALWAYSCONNECT_GATEWAY_IP` 覆盖网关（钩子与主机路由计划）。
- 本机实测：**需实测**（mac-proof I 节）——真实网关经 App 转接登录与手机批准、真实隧道、断线不漏、Cookie 重连、
  断开/退出恢复直连、Cisco 与自建连接来回切换。PoC 的真实网关结论（§22.5–§22.14）证明路线可行，不等于 App 已验证。

### 23.4 已知限制与待观察
- 需要 macOS 15（内存导入）与 Homebrew 的 openconnect；设置页缺条件时红字提示。
- openconnect 原生认证下等待手机批准时没有可识别的输出（`approvalPatterns` 仍为空，§16.5），状态停在"登录中"，
  文案提示去手机批准。批准超时在原生认证下是否也是 `Login failed`（PoC 见过错误 15 / Login failed，原因未确认，§22.6）
  需实测；在此之前引擎按被拒处理、立即停下（防锁号），不自动重试。
- 网关只固定 IPv4；网关只有 IPv6 时连接失败并提示。

### 23.5 首次真实运行：vpnc-script 从未被真实 openconnect 正确调用（已修）
2026-11-04 用户在场的第一次自建连接：经转接认证、手机批准都成功，CSTP 已建立（转接上每 15–30 秒有 30 字节的
保活包往返），但面板一直"正在连接"，utun 没有地址、默认路由仍在 en0、pf 未装。原因两处，都在本批之前就存在：
- openconnect 把 `--script` 当作一行 shell 命令交给 `/bin/sh -c`（`--help`："Shell command line for using a
  vpnc-compatible config script"），而安装路径 `/Library/Application Support/...` 带空格，命令被拆断，脚本根本没运行；
- openconnect 用环境变量 `$reason` 传 connect/disconnect（库里可见 `reason` 与 `/bin/sh`），脚本却按 `$1` 分支。
两处都被测试替身掩盖：假 openconnect 用 `"$script" connect` 直接执行。修正：引擎把脚本路径按 shell 单词加引号；
脚本读 `${1:-$reason}`（测试仍可传参）；假 openconnect 改为与真实一致的 `reason=connect /bin/sh -c "$script"`，
且 run-once 默认安装路径 `~/Library/Application Support/...` 本身带空格，掉线整环测试因此覆盖这两点。
此前 openconnect 引擎的真实隧道从未在本机端到端跑通过（mac-proof B1 未勾），本节是第一次。
验证级别：问题为本机实测；修正由 CI harness（忠实的假 openconnect）覆盖；真实重跑见 mac-proof I1。
期间网络始终直连可用：钩子没有触发，pf 没有装载。

### 23.6 第二次真实运行："连上就断网"——pf 掐断了装规则前建立的连接（已修）
2026-11-04 修完 §23.5 后，自建连接能连上（面板"已连接"），但用户随即断网。用户在场、断网期间由本机脚本离线采集
（采集完自动退出 App 恢复直连），三轮结果：
- 隧道建立后的第一条转接连接：55 秒内 openconnect 发出 1292 个包、只收到 6 个，最后以
  `receive from gateway: Operation timed out`（TCP 超时）结束；openconnect 日志里先是自己发 DPD（30 秒没收到任何数据），
  再收到网关两次 DPD 请求（网关也 30 秒没收到客户端数据），随后读到 EOF 并自行用 Cookie 重连。
- 重连后新建的转接连接一切正常：82 秒往返约 1.2 万个包、12 MB，按 IP / 按域名访问 0.3 / 1–2 秒。
- 原因：pf 的 pass 规则隐含 `flags S/SA keep state`，只有 TCP 的首个 SYN 能匹配。转接到网关的连接在隧道建立
  （装载 pf 锚点）之前就已建好，之后它的每个包都落到最后的 `block drop out quick on en0 all`。新连接从 SYN 开始，
  所以重连那条能过。PoC 不写 pf，因此没遇到。
- 修正：网关、放行网段、DNS 三类 pass 规则改为 `no state`（逐包按规则判断，不依赖状态表），装载前已建立的连接
  不再被掐断；pfctl 解析三套规则通过，Rust 测试固定了新文本。这一点同样适用于连接中途重新装载规则的情况。
顺带的修正与加强：
- 转接连向网关的连接禁止走任何隧道（`prohibitedInterfaceTypes = [.other]`），避免默认路由变成隧道后被系统改走隧道；
  采集中这条连接始终 `viable=true`，单靠它不能解释断网，作为防御保留。
- 转接把每条连接的开启、可用性变化、结束原因与包数写入 `~/Library/Logs/AlwaysConnect/relay.log`（不记地址与内容），
  普通用户可读；后台服务日志只有管理员可读，这次定位靠用户输一次密码复制出来。
- vpnc-script 识别 openconnect 9 的 `reconnect` 原因（内部重连后隧道复用同一 utun，路由与 DNS 保持）。
- 本机采集里转接链路吞吐正常；本地压测 3000 个包一包一记录、0.11 秒，排除了转接分包问题。
验证级别：问题与根因为本机实测；修正由 Rust 测试、pfctl 解析与本机全套检查覆盖；真实重跑见 mac-proof I1。

### 23.7 第三次真实运行：连通确认；退出与更新时 openconnect 收尾不干净（已修）
修完 §23.6 并更新后台服务后，用户在场的第三次运行：隧道持续 92 秒（采集结束时由脚本退出 App），
期间往返约 1.3 万个包、6 MB 多，每 5 秒探测一次，按 IP 0.26–0.94 秒、按域名 0.8–3.2 秒，全部成功，没有再断。
"连上就断网"确认修好。验证级别：本机实测（mac-proof I1 的连接部分）。
同时发现收尾问题：采集结束时 openconnect 有两个进程，其中一个父进程是 launchd，是更新后台服务时被遗留的
旧会话子进程——launchd 用 SIGTERM 停后台服务，不会连带结束 openconnect；它带着旧转接的 pin 每 10–30 秒
连一次新转接（转接日志里的 `-9816`），最多重试 5 分钟才自己退出。另外两处同类隐患：
- 后台服务替换引擎时先 `stop()` 再丢弃引用，而 `stop()` 弱引用自身，引擎一释放就跳过了结束子进程；
- 手动断开时 App 收到回复就停转接，openconnect 在 SIGTERM 后要经转接向网关注销，转接没了就可能卡住。
修正：`stop()` 强引用自身，SIGTERM 后 8 秒仍在就 SIGKILL；后台服务收到 SIGTERM 先结束 openconnect 再退出
（路由与 pf 保持，下次启动按 §17.5 恢复封网集）；`dev-helper.sh install` 替换前清掉遗留的本项目 openconnect；
App 断开后把转接再保留 6 秒供注销，期间新的连接会立即停掉它（同一端口）。
验证级别：本机全套检查；真实收尾见 mac-proof I3。

### 23.8 "点退出没反应"（用户反馈，2026-11-04，已修）
切回"经 Cisco"后 App 自动连接、停在等手机批准时，用户点面板"退出"，看起来没有反应。原因：退出要先让 Cisco 收尾
（退出 = 不开 VPN，§21.5），而 Cisco 引擎的队列正被等待批准的 `vpn -s` 登录占着，`vpn disconnect` 也要等它，
于是一直拖到 15 秒的强制退出上限；这期间菜单栏图标和面板都不变，用户以为没生效（App 最终按上限退出，网络直连、
Cisco 已断开，无残留）。修正：点退出立刻隐藏菜单栏图标与窗口；Cisco 模式下先请后台服务恢复直连，再等 Cisco 收尾
（与断开按钮一致，§21.10），15 秒上限保留。验证级别：本机构建与全套检查；真实点击需用户复测。
另：本地测试版位于工作目录的 `.local-build/AlwaysConnect.app`，不在"应用程序"里，用户退出后找不到入口。
同批：面板"后台服务有新版本"改为比较代码目录哈希（CDHash）而不是整个文件——每次重新构建都会以新的签名时间
重签，代码相同也会被判为新版本，平白要一次管理员密码。
后续（用户反馈，2026-11-05，已修）：退出时隐藏图标用的是 `isVisible = false`，而状态项设了 autosaveName，AppKit 把
"已隐藏"存进了偏好（`NSStatusItem VisibleCC AlwaysConnectStatusItem = 0`），下次启动 App 在跑、菜单栏却没有图标。
修正：启动时总把状态项设为可见（图标是 App 唯一入口）。验证级别：本机重装后偏好已回到 1；菜单栏是否显示需用户看一眼。

### 23.9 第 1 批真实验收结果（2026-11-04，用户在场）
- 连接（mac-proof I1）：§23.6/§23.7 修正后，自建连接两次分别持续 92 秒、95 秒（约 15 MB），期间按 IP 访问 0.3–0.9 秒、
  按域名 0.8–3 秒，浏览器正常；网关下发 MTU 1159、DPD 30、Keepalive 20。
- 断线不漏（I2，`sudo scripts/own-drop-test.sh`）：SIGKILL openconnect 后，掉线期间网页请求被拦（000），默认路由回到
  本地网卡但流量出不去，局域网可达；8 秒后后台服务用 Cookie 重连成功，不需要手机批准。零泄漏。
  当时装载的规则即 §23.6 修正后的 `no state` 放行集。
- 退出（I3）：App 1 秒内退出，openconnect 2 秒内退出，127.0.0.1 上不再监听，默认路由回到本地网卡、网页正常，无残留进程。
- 切回 Cisco（I4 部分）：改设置项切回"经 Cisco"后重新打开，Cisco 连接与批准正常。界面点选切换未单独测。
- 尚未实测：面板"断开"按钮、诊断页自检、批准超时在原生认证下的表现（I5）、睡眠唤醒/换网络（第 4 批）。
验证级别：以上均为真实 Mac + 真实网关本机实测，由脚本离线采集（断网期间本机代理无法联网对话）。

### 23.10 证书改为自动选择（用户："这个证书功能是干嘛的，看不懂"）
原来的"证书"下拉把钥匙串里所有能做客户端认证的身份都列出来：本机有 4 张同名续期的公司证书和 4 张设备管理（MDM）
自签身份，用户看不懂。改为：只把非自签的证书当登录候选（自签的是设备自己的身份，不会是 VPN 登录证书），
默认自动选到期最晚、同到期再看签发最晚的一张；设置里只显示一行"自动：名称（到期 …）"，"更改"菜单才列出候选、
"自动选择"与"不使用证书"。本机核对：8 张身份中 4 张被识别为自签排除，自动选中的正是 PoC 与 §23.9 实测用过的那张。
验证级别：本机运行识别逻辑；界面为编译验证，未截图复核。

### 23.11 退出 = 本项目的进程一个不留（用户："退出时把后台残留的相关进程全杀掉，彻底干净"，2026-11-04）
§21.5 的退出已经断开 VPN、恢复直连，但还有三处会让进程比 App 活得久：macOS 上子进程不随父进程结束，
15 秒强制退出上限截断的 Cisco 命令行调用（等批准的 `vpn -s`、卡住的 `vpn disconnect`）会被 launchd 收养继续跑；
后台服务要空闲 30–45 秒才自退；更早版本的后台服务被替换时留下的 openconnect 只在重装时清。用户定的取舍：
本项目的全部清掉，Cisco 的窗口程序也请它退出；Cisco 的系统组件（vpnagentd、网络扩展）和别的软件（如 Clash Verge
的 mihomo）不动——前者一停 Cisco 自己就连不上，后者不归本项目。
- App（applicationShouldTerminate，正常收尾或 15 秒上限之后、真正退出之前）：请 Cisco Secure Client 窗口程序与其
  登录浏览器（com.cisco.anyconnect.gui、com.cisco.anyconnect.acwebhelper）退出（只请求、不强杀）；对自己的全部
  子孙进程（`proc_listchildpids` 逐层收集）先 SIGTERM，2 秒内不退的 SIGKILL。证书转接在 App 进程内，随 App 结束。
- 后台服务：最后一个 App 连接断开（退出会使 XPC 连接失效）即启动每秒一次的空闲检查，连续两次空闲（无 App、无会话、
  断线保护关、无持有状态）就退出——openconnect 还在注销时会话不算空闲，等它结束（最长 8 秒后 SIGKILL，§23.7）。
  原 15 秒一次的检查保留作兜底（开机拉起、没有 App 连上的情形）。服务不卸载，下次打开 App 由 launchd 按需拉起，
  不需要管理员密码。App 崩溃时断线保护仍在装着，不算空闲，照旧故障关闭。
- 后台服务每次退出前（空闲自退、launchd 的 SIGTERM）结束自己的子孙进程，并按命令行里本项目安装的 vpnc-script
  完整路径找出前任后台服务遗留的 openconnect 一并结束（只在 root 下匹配该路径，测试与 CLI 子命令不会误伤）。
- 验证级别：脚本级断言 scripts/process-sweep-test.sh（真实子进程：列出子孙、按命令行查找、SIGTERM 不理的被 SIGKILL、
  受宽限期约束、清完无残留；本机与 CI macOS 跑）；本机编译与全套检查。真实退出后 `ps` 无本项目进程、后台服务
  几秒内退出、Cisco 窗口程序被关，需实测（mac-proof I6）。

### 23.12 重启后整机断网：开机时按上次残留状态封网（用户实际受害，2026-11-04，已修）
现象：用户连着 VPN（经 Cisco）时重启电脑，开机后只有 DNS 能通，所有 80/443 超时，手机同一 Wi-Fi 正常；
`sudo pfctl -d` 一关立即恢复。用户自查了很久（`pfctl -sr` 顶层看不到 block、pf 在网卡前丢包 tcpdump 抓不到），
其间被其他排查方向误导。原因在我们：关机时 launchd 先 SIGTERM 后台服务，它按 §23.7 的设计"路由与 pf 保持、
下次启动恢复封网集"留下 pf-state；开机 RunAtLoad 拉起后台服务，§17.5 的启动恢复把它当成"后台服务崩溃后重启"，
装上封网集（只放 DNS）并 `pfctl -E` 开启 pf。可此时 App 没开、也没有任何隧道，用户手里没有一键恢复的入口——
违反"不能把用户困住"的硬规则。后台服务因持有状态也不会空闲退出，下次重启还会再断。
修正：启动恢复只认"本次开机内"写下的状态。pf-state 与 route-state 的修改时间早于 kern.boottime（读不到开机时间
也按过期算）即删除、清空本项目锚点，不封网；路由不动（重启已重置）。关机等同退出（§21.5）：网络直连。
同一次开机里后台服务崩溃或被更新替换，仍按 §17.5 故障关闭。
验证级别：脚本级断言 scripts/boot-session-test.sh（开机时间可读、早于/晚于开机的判定、读不到按过期、
真实文件的修改时间判定；本机与 CI macOS 跑）；本机编译与全套检查。真实"连着 VPN 重启后网络直连、后台服务自退"
需实测（mac-proof I7）。
教训：故障关闭的状态要说清楚"对谁、在什么时间范围内"有效；任何封网都必须同时有一个用户够得着的恢复入口。

## 二十四、全机接管（分流接入第 2 批，设计，2026-11-04 用户确认开工；2026-11-05 已撤销，见 §二十六）

目标：自建连接下，全机流量先进分流核心 mihomo，再由它决定出口；本批规则只有一条"全部走 VPN"，用户可见行为
与第 1 批相同，验收的是"经核心不漏、各种崩溃下不漏、恢复干净"。第 3 批在此之上加三类规则与界面。
"经 Cisco"模式不启用核心，不改 Cisco 的路由与过滤器（§22.1）。

### 24.1 结构与生命周期（后台服务，root）
- 核心：Homebrew 的 `mihomo`（用户安装，不打包，§22.14 与计划一致），后台服务以 root 启动，配置与工作目录在
  `/Library/Application Support/AlwaysConnect/core/`（0700），日志级别 warning，不记录地址以外的内容。
- 启动：openconnect 的 connect 钩子之后（已知 utun 名与物理口）。配置：普通 TUN（stack gvisor，与 PoC 一致）、
  自选一个空闲 utun 名、`auto-route: false`、`auto-detect-interface: false`、核心 DNS 关闭、`find-process-mode: off`
  （本批无应用规则）；两个出口：A=直连并绑定物理口（本批不用），B=直连并绑定 openconnect 的 utun；规则 `MATCH,B`。
- 路由由后台服务自己加：`0.0.0.0/1`、`128.0.0.0/1` 指向核心 TUN（比 openconnect 的默认路由更具体），网关主机路由
  与局域网路由保持原样（更具体）。核心 TUN 消失时这两条路由随接口一起消失，流量自然回落到 openconnect 的默认路由，
  仍走 VPN——核心挂掉不会漏。
- 重连：openconnect 内部重连复用同一 utun，无需动作；后台服务重启 openconnect 换了新 utun 时，用新 utun 名重写配置
  并重启核心。手动断开、退出、终态、后台服务退出：先停核心、删两条路由，再走原来的恢复。
- 核心异常退出：后台服务看门狗发现即重启（有限次数），失败则保持回落到 openconnect 路由并在面板提示。

### 24.2 故障关闭
- pf：放行集增加核心 TUN（`pass out quick on <核心 utun> all`）；物理口仍只放行网关、放行网段、DHCP 等（§23.6 的
  `no state`）。隧道断、核心被杀、App 被强退、后台服务被重启四种情况都必须不漏：前两种由路由回落 + pf 保证，
  App 被强退时转接消失、openconnect 连不上，pf 保持封网（§23.1），后台服务重启按 §17.5 恢复封网集。
- 一键恢复直连：面板现有"断开/恢复正常网络"走同一条停核心 → 删路由 → 原恢复流程。

### 24.3 DNS
- 系统 DNS 仍由 vpnc-script 设成隧道 DNS（§20.4），查询经核心 → B → 隧道。第一服务器 UDP 超时时的服务器切换与
  TCP 回退（PoC §22.9 实测需要）由系统解析器完成：两台隧道 DNS 都写入，系统按顺序换服务器；TCP 回退待实测，
  不行再在核心里开 DNS 模块做回退。

### 24.4 验收项（本批）
- CI：配置生成断言、`mihomo -t` 语法检查（CI 安装 mihomo）、路由计划桩命令断言。
- 本机实测（用户在场）：全机流量经核心再进隧道（核心统计与接口计数可见）；结束 openconnect、结束核心、强退 App、
  重启后台服务四种情况零泄漏；断开/退出后核心、两条路由、pf 都清干净，无残留进程。

### 24.5 实现（2026-11-04）
- `Sources/Helper/RoutingCore.swift`：生成配置（上文 24.1，`core-config` 子命令可打印）、选空闲 utun（230–249）、
  以 root 启动 mihomo、等其 TUN 出现后加 `0.0.0.0/1`、`128.0.0.0/1` 两条路由；意外退出时路由随之删除并最多重启 3 次，
  仍失败就停在 openconnect 路由上（仍走 VPN）并在面板提示；停止时先删路由，SIGTERM，3 秒后 SIGKILL。
- 接线：openconnect 的 connect 钩子（`onTunnelUp`）启动或换绑；终态、断开、后台服务 SIGTERM 都先停核心。
  只在经转接的自建连接里启用；没装 mihomo 时跳过并提示，连接照常全部走 VPN。
- pf 不需要新规则：锚点只封物理口，核心 TUN 不在其中；核心发往 VPN 的流量走 openconnect 的 utun（已放行）。
- 验证级别：配置由 `mihomo -t` 校验（本机检查与 CI）；实际全机接管与四种崩溃下不漏，需本机实测（24.4）。

## 二十五、生命周期审查与网络闸门（用户："彻底避免再被困在断网里"，2026-11-05）
§23.12 的整机断网之后，用户要求起一个不带上下文的审查员通读代码，逐个推演启动、连接、掉线重连、手动断开、退出、
App 崩溃、后台服务崩溃/更新、openconnect 或 mihomo 死掉、注销/关机/重启、睡眠唤醒、换网络、关断线保护、
密码被拒、Cisco 界面干扰、同时开两个 App 时，进程、pf 规则、pf 开启引用、路由、DNS、状态文件各归谁收拾。
用户要的效果：掉线自动重连且不漏；主动退出收尾干净无遗留；异常退出自动拉起或重试几次、期间不漏，但要有兜底规则；
真断网时给出提示和出路，不能陷入没有头绪的死胡同；架构从简。审查发现 18 条（F1–F18，致命 2 条），本章按批修。

### 25.1 切换过连接方式后"断开"失效（F1，致命，已修）
后台服务同一次运行里先用过自建连接、再切经 Cisco 连上，点断开或退出：停掉的旧引擎对象从不清空，断开走"有引擎"
分支调用它只生效一次的 `stop()`，Cisco 的断线保护没撤、pf 没清；`vpn disconnect` 后看门狗反而装上封网集（只放 DNS）。
红色按钮无效，退出后网一直封着、后台服务也不空闲退出——与 §23.12 同样的症状。修正：断开总是撤 Cisco 断线保护；
只有引擎还在跑时才交给它收尾，否则按"无引擎"恢复直连；引擎终止即清空引用。
测试缝：`ALWAYSCONNECT_TEST_ROOT`（只在非 root 时生效）把后台服务的状态目录、pfctl、openconnect 换成测试替身并关掉
路由/DNS 改动；scripts/session-test.sh 直接驱动后台服务的会话对象，用记录参数的 pfctl 桩断言"最后一次装载之后锚点
被清空、pf 开启引用全部归还、断线保护关闭、磁盘上无持有状态、之后不再装载"。场景：Cisco 断开、关断线保护、
自建断开、自建再 Cisco（修前失败、修后通过）。验证级别：CI harness 级（本机与 CI macOS）；真机"切换后断开"需实测。

### 25.2 网络闸门：后台服务里唯一写 pf 的地方（F2、F4、F5、F11、F15，已实现）
原来 Cisco 断线保护（KillSwitch）与自建引擎（CLIOrchestrator）各自装载/清空同一个锚点、写同一个 pf-state.json、
共用一个只在内存里的 pf 开启引用，没有谁统一决定"封还是不封"，封网也没有时限。现在 Sources/Helper/NetworkGuard.swift
是唯一的写入者：
- 持有者只请求：`apply`（连接集或封网集）与 `release`。自建引擎每个实例有自己的持有者名"own:<代次>"，新引擎一建好，
  旧引擎的名字就作废——它收尾时的装载与放开都被忽略，不会再撤掉接替它的引擎的规则（F4）；旧引擎先于新引擎建好前被停的
  空窗也去掉了（新引擎建好后才停旧的，且以"替换"方式停：不装手动断开标志、不恢复路由，交给新隧道）。
- 磁盘上只有一个记录 guard.json：本次开机的 `kern.bootsessionuuid`、pf 开启 token、持有者、规则输入。同一次开机里
  后台服务重启（崩溃、更新）就认领它：装封网集（连接集也改成封网集，隧道是否还在未知）、接管 token，不再漏引用（F11）；
  别的开机留下的直接作废、不封网（取代 §23.12 的文件修改时间比对，F15）。旧版本的 pf-state.json 视同作废并清锚点。
- 封网要有主人：有 App 连着。最后一个 App 断开而闸门仍在封（主动退出会先放开，所以这只会是崩溃或强制退出），
  就启动 120 秒宽限并尝试把 App 拉起来；宽限内有 App 回来就继续，否则按退出处理全部放开（停核心、撤断线保护、
  停引擎、恢复路由），把原因记在 last-release.json，App 下次启动时告诉用户（F2）。没有活着的 App，封网最多 120 秒，
  永不跨重启。
- 拉起 App（AppRelauncher）：从连上来的 App 进程取 .app 路径与用户，以该用户身份在其会话里 `open -g`；
  10 分钟内最多 3 次，防止启动即崩溃的 App 反复拉起。
- 关断线保护或手动断开：Cisco 断线保护撤销时总会放开 cisco 持有的规则，包括重启后被认领、本对象从没装过的那份（F5）。
- 断开/宽限到期统一走 `releaseEverything`：先放开 pf（返回时网络已直连），再撤断线保护、停核心、停引擎或按 route-state
  恢复路由（Cisco 模式没有 route-state 就不跑恢复，避免把过期的物理默认路由塞回去，F17）。
- 后台服务启动时先清前一次运行遗留的 openconnect 与 mihomo（命令行里带本项目 vpnc-script 路径或核心目录的进程，F6）。
- 新 XPC 方法 getLastRelease（App 侧 3 秒超时回落）。`scripts/dev-helper.sh recover` 同时归还 guard.json 里的 pf 开启引用。
- 验证级别：CI harness 级（scripts/session-test.sh 共 12 个场景：Cisco 断开、关断线保护、自建断开、自建再 Cisco、
  宽限到期（拉起一次、放开、原因 app-gone）、宽限内 App 回来、退出后不拉起、同次开机重启认领（归还被认领的 token）、
  别次开机作废、旧版 pf-state、换引擎不误放、启动清遗留进程）；以 root 运行的真实 pf、`open` 拉起 App 需实测。
- 测试替身：fake-openconnect 收到 SIGTERM 时连同 sleep 一起退出（孤儿 sleep 会占住调用方的输出管道，曾让测试挂 10 分钟）。

### 25.3 封网覆盖所有网卡（F3，已实现）
封网集原来只在连接时记下的物理网卡上放行/拦截。掉线期间换到网线、扩展坞、手机热点时，默认路由落到另一块网卡上，
完全不受限。现在放行项（网关、白名单网段、DHCP、mDNS、fe80、DNS）与最后的 `block drop out quick all` 都不再绑定网卡；
隧道与 lo0 照旧放行；自建连接的路由核心（mihomo）TUN 在 utun230–utun249 里取名，封网集对这一段整体放行（Rust flags 第 2 位），
否则核心接管后流量在核心 TUN 上就被拦。连接集不变（物理网卡出向全放）。代价：掉线期间虚拟机网桥、AirDrop 等其他网卡
也被拦——这正是"不漏"。验证级别：Rust 单测锁定规则文本（新增"封网集不绑网卡""核心 TUN 只在要求时放行且在拦截之前"）；
`pfctl -n` 在本机与 CI 解析四种组合（含核心 TUN 段）；真机换网卡不漏需实测。

### 25.4 退出先放开、只管自己的东西（F7、F8、F10、F13、F16，已实现）
- 退出总是先经后台服务放开网络，不再看 App 缓存的状态（它可能滞后：刚点断开就点退出时，旧版会跳过放开，F10）。
- 自建连接退出时，转接留到后台服务报告引擎已停、最多 6 秒，openconnect 能经它注销，不再被 8 秒后强杀（F16）。
- Cisco 会话归属（F8）：只有 App 自己发起（`vpn -s` 登录）的 Cisco 会话才由 App 管——记一个持久标志，App 崩溃后被拉起时
  据此接回；用户在 Cisco 自己窗口里连的会话，App 不接管、不装断线保护、不当掉线处理、退出时也不替它断开。退出时关
  Cisco 窗口程序与登录浏览器（§23.11 用户定）也只在 App 正管着 Cisco 会话时做。
- 单实例（F13）：第二个 App 启动即把前一个调到前台并直接退出——不走退出流程，否则会断开第一个的 VPN。
- 路由核心的 0/1、128/1 路由（F7）：添加检查结果，失败（前缀已被别的 TUN 占用，例如 Clash Verge 的 TUN 模式）就停核心、
  留在 openconnect 路由上并提示；删除只删 `route -n get` 显示确实指向我们 TUN 的那条，不误删别人的。
- 验证级别：Cisco 引擎 harness 新增"不接管别人连的会话"；session harness 新增路由归属解析；退出放开与转接保留、
  单实例为编译验证，真机需实测（mac-proof I8）。

### 25.5 封网时的提示与出路（F9、F12、F14，已实现）
- 通知（Notifier 成为通知中心代理，注册"network-held"类别与"恢复直连"动作，点了等同面板红色按钮）：
  掉线即推"网络已暂停"（说明原因与出路；属需要用户知道的事，不受聚合开关限制；Cisco 关了断线保护时只说走本地网络）；
  仍暂停（重连中或断开后仍持有）每 10 分钟提醒；被拒（2）与多次失败（3）的通知改说"可能是密码错误或没在手机上点批准，
  网络如仍暂停点恢复直连"——不改判定（不猜网关行为），只把出路说清（F14）。
- 恢复无回应（F9）：点恢复后 5 秒内后台服务没回包，面板给"强制恢复网络（需电脑密码）"，经管理员密码框以 root 跑包内
  dev-helper.sh recover（恢复路由/DNS、清锚点、归还 pf 开启引用、删持有状态），不依赖后台服务。
- App 被拉起后接回自建连接（F12）：后台服务仍在重试而 App 没有转接（旧转接随崩溃的 App 消失），
  新启动的 App 可在初始连接轮次内接管一次。主动发起连接、断开或切换后结束该轮次（§102.4）。
- 上次自动放开（§25.2 的 app-gone）：App 启动时经 getLastRelease 读一次，较上次已提示的更新就推一条说明。
- 验证级别：编译验证；通知与按钮、管理员密码框、拉起后接回需真机实测（mac-proof I8）。

### 25.6 后台服务不再开机自启（F15，已实现）与本章小结
- launchd：KeepAlive 由 {SuccessfulExit: false} 改为 {Crashed: true}，去掉 RunAtLoad。前者隐含开机运行（`man launchd.plist`），
  而 §25.2 之后开机没有任何要恢复的东西；现在只在崩溃后重启，平时由 App 经 MachServices 按需拉起。`dev-helper.sh install`
  装好后立即 kickstart：被替换的旧服务若留下封网，新服务马上认领，没有 App 时宽限期满即放开，不必等下次打开 App。
- AGENTS 硬规则同步改为"崩溃后最多封 2 分钟、绝不跨重启、封网必有一键出路"。§21.5 里"RunAtLoad 保留、开机按 pf-state
  重装封堵集"一句已被本章取代。
- 本章之后的生命周期（谁负责什么）：pf、pf 开启引用与持有记录只归网络闸门；Cisco 隧道归 Cisco（App 只管自己发起的会话）；
  openconnect、vpnc-script 路由、路由核心归自建引擎会话，统一经 releaseEverything 收尾；转接与 Cisco CLI 子进程归 App，
  退出时清干净。验证级别：脚本/harness 级全部通过（本机）；真机需整体复测（mac-proof I6–I8、H4）。

### 25.7 第二轮无上下文审查后的修正（2026-11-05）
改完后又起一个不带上下文的审查员只读审了 §25.2–25.6 的全部改动：没有找到会困住用户或掉线漏网的路径；指出 1 个中等、
9 个低级问题与 2 条加固，均已处理：
- 自建连接换服务器"保存并连接"连不上（中）：§25.2 的"新引擎建好再以替换方式停旧的"会留下旧网关的封网集和缺失的默认路由，
  新网关既无路由又被 pf 拦。改为：替换时先把旧引擎完整停掉（恢复路由、由它自己仍然有效的持有者放开 pf），停完（或 10 秒兜底）
  再启动新引擎；期间再来的连接或断开会让这次等待中的启动作废。`stop(replacing:)` 删除。
- 宽限期放开时 pf 清除失败：保留记录且没有 App 时重新计时重试，不再永久卡住。
- 没有 pf 记录但引擎仍在跑（例如登录中 App 崩溃）：同样计入宽限与拉起，否则会经已死的转接无限重试。
- 主动退出后误拉起：用户放开后记一个标志，下一次连接或装断线保护前，App 离开都不算崩溃、不拉起。
- 宽限到期与 App 回来的竞态：放开前在会话队列上再确认一次没有 App 连着。
- 退出时转接的保留（F16 未生效）：引擎一停就推送"已断开"，不能当信号；改为等 getSessionInfo 报告终态 1（openconnect 已退出），最多 6 秒。
- 强制恢复后仍在运行的后台服务以为自己还持有 pf 开启引用：recover 归还引用后 `launchctl kickstart -k` 重启它。
- Cisco 归属标志在登录被拒后未清：被拒时、以及 Cisco 已断开且 App 不再追连时清掉，用户随后在 Cisco 窗口连的会话不会被接管。
- 启动清扫可能误杀：改为同时匹配程序名与确切参数（openconnect + `--script='<我们的脚本>'`，mihomo + `-d <核心目录>`），
  `tail -f` 日志、正在跑的 recover 等不再被当成遗留。
- 掉线时 Cisco 换了 utun 编号：封网集原只放行已知隧道接口，新 utun 要等 App 重新下发才通。现在放行 utun0–utun63（进入 utun 的流量
  最终只能经物理网卡出去，而物理网卡除网关外都被拦，所以不漏），与 §25.3 前只拦物理网卡时对隧道的效果一致。
- 加固：启动时没有记录也清一次本项目锚点（加载与写记录之间崩溃不会留下看不见的封网）。未做：被 SIGKILL 的后台服务
  launchd 不按 Crashed 重启，宽限期内被杀则封网持续到 App 打开或重启——App 一打开即接管，面板有出路。
- 测试：清扫场景改用单进程替身并验证"无关进程不误杀"；旧的 bash + sleep 替身会留下孤儿 sleep 占住输出管道。
- 验证级别：session harness 13 个场景、Cisco 引擎 harness、Rust 测试与 `pfctl -n` 解析在本机全部通过；真机见 mac-proof I8。

### 25.8 方案二的 pf 部分：本地 DNS 放行与直连地址表（2026-11-05，接口供 §二十六 B3 接线）
方案二的断线保护只拦"本该走 VPN"的流量，连上与掉线用同一套规则（`apply(connected: false)`）。网络闸门新增：
- `Inputs.localDNSServers`：53 端口（UDP/TCP）只放行到这些地址（本地网络的 DNS，转发器向它们查名单域名），取代分流模式下
  "任何地址的 53 端口"（`allowDNS`）；本地网络换了 DNS 时用新输入再 `apply` 一次。
- `Inputs.directTable`：锚点里声明 `table <ac_direct> persist`（在规则之前）并放行 `pass out quick to <ac_direct> no state`。
- `addDirect(_:) -> Bool`、`removeDirect(_:)`、`flushDirect()`、`directAddresses`：同步调用，`addDirect` 返回 true 时
  pf 已放行这些地址（`pfctl -a <锚点> -t ac_direct -T add …`，不重载规则），转发器可在交回 DNS 答案前调用；任一条不是
  IPv4/IPv6 地址则整次失败、什么也不加；已有地址不重复调用 pfctl。没有持有规则集时先记下，下一次声明了表的 `apply` 一并装入；
  每次重载规则后精确核对整表；persist 通常保留内容，也覆盖表被清空的情况（§52.6）。内容写进 guard.json，同一次开机重启认领时重新灌回。
- 放开时除了清规则，还清本锚点的表（`-F Tables`，只限本锚点；不用 `-F all`，它会波及全局连接状态），并忘掉地址表。
- 兼容：旧版 guard.json 缺新字段时按默认值解码（自写 `init(from:)`，AGENTS 已知坑）。
- 职责边界：闸门只管 pf；直连地址的主机路由、系统 DNS 条目、隧道路由归改动台账（§26.3）。台账撤销时先调闸门 `release`
  （pf 放开即直连），再撤路由与 DNS；地址何时过期由转发器决定。
- 验证级别：Rust 单测（表声明在规则前、DNS 放行去重、无表时不出现、坏地址被拒）；`pfctl -n` 在本机与 CI 解析带表与 DNS 的封网集；
  session harness 新增 4 个场景（增删表与 pfctl 调用、无持有时先记下、重启认领后重新灌回、旧记录兼容），本机全部通过；
  真机见方案二 B 批实测。

### 24.6 第 2 批首次真实运行把整机网断了（2026-11-05，用户在场；核心已默认关闭）
现象：自建连接连上、分流核心启动后整机断网；mihomo CPU 约 183%；路由为 `0/1`、`128.0/1` → 核心的 utun230，
openconnect 的默认路由 → utun4；用户按自己的步骤（结束 mihomo/openconnect/后台服务、删两条路由、恢复 en0 默认路由、
清 DNS 缓存）恢复。事后检查：进程与路由已清，但 vpnc-script 写的 `State:/Network/Service/utun4/{IPv4,DNS}` 还在，
系统仍以已不存在的 utun4 为主服务、DNS 指向隧道里的服务器（在公司内网碰巧可达）。
判断（待验证，不当结论）：核心的 B 出口用 `interface-name` 绑定 utun4（IP_BOUND_IF），而 utun4 只有全局默认路由、
没有限定该接口的默认路由（PoC 运行时自己加过 `-ifscope`，产品没有）；绑定接口的查路失败后落回全局表，命中 `0/1`
回到核心自己的 TUN，形成环路。另一个缺口：openconnect 被强杀（SIGKILL）时 vpnc-script 的 disconnect 不会运行，
上述 scutil 条目会残留。
处理：
- 分流核心默认关闭：只有 `/Library/Application Support/AlwaysConnect/core-enabled` 存在时才启动（开发者显式打开），
  自建连接恢复为第 1 批行为（已实测可用）。
- 应急恢复工具 `scripts/reset-network.sh`（App 包内 `Contents/Resources/` 也有一份；用户桌面放了可双击的
  "AlwaysConnect 恢复网络.command"）：不依赖 App、后台服务与网络，结束本项目进程（App、后台服务、我们的 openconnect 与核心，
  不碰 Cisco/Clash 等），清掉保持封网的状态，删核心路由，删已不存在的 utun 留下的 scutil 条目，缺默认路由时经物理口恢复，
  清 DNS 缓存，清空我们的 pf 锚点并释放我们的 pf 引用，验证网页；原有探测失败全局关闭PF的兜底已在§55.7移除。`--dry-run` 只列动作。
  独立恢复还核对后台服务与 App 实际退出，确认顺序见 §30.3。
- 规则（写入 AGENTS）：任何会动网络的实测之前，先确认恢复工具就位、并有自动回退（脚本或核心自身的连通性探测，
  失败即退回）；不再让用户在没有退路的情况下测。
重新启用核心之前必须完成：B 出口所需的 `-ifscope` 默认路由；核心启动后的连通性探测，不通立即删路由、停核心、
退回纯 VPN；运行中定时探测；强杀路径的 scutil 清理（后台服务启动时与 reset 工具都做）。
验证级别：故障现象为本机实测（用户报告 + 事后检查）；恢复工具 dry-run 在本机核对过将删除的残留条目；
实际恢复需用户运行一次确认。
同日用户要求把恢复集成进 App、并把 App 放进"应用程序"：面板常驻一行"上不了网、被 AlwaysConnect 卡住时 [恢复网络]"，
确认后 App 先断开自己的会话（Cisco 或自建），再经系统管理员密码框以 root 运行包内的 `reset-network.sh --from-app`
（不杀 App 自己），期间后台服务被停不触发 App 的自动重连，结果显示在面板。`scripts/install-app.sh` 把本地构建装到
`/Applications/AlwaysConnect.app`（先正常退出正在运行的那份）。用户反馈"每次断网后都没法跟你沟通"：恢复手段必须全在本机、
不依赖网络与助手，会动网络的测试必须自带自动回退。

## 二十六、方案二：一条隧道 + 按域名的系统路由分流（2026-11-05 用户选定）

架构审查（[docs/architecture-review-2026-11-05.md](docs/architecture-review-2026-11-05.md)）后用户选定方案二，
计划见 [docs/split-plan-v2.md](docs/split-plan-v2.md)：只保留 openconnect 一条隧道，按域名分流用"本机 DNS 转发 +
主机路由"实现，不再叠用户态分流核心；断线保护只拦本该走 VPN 的流量；所有系统网络改动记入改动台账、统一撤销。
分工（Coordinator 协调）：pf 由网络闸门（NetworkGuard）负责并提供直连地址表等接口；路由、系统 DNS、进程与 DNS 转发器在本方案。

### 26.1 A1：删掉 mihomo 分流核心（2026-11-05）
`RoutingCore.swift`、`core-config` 子命令与检查、CI 的 mihomo 步骤、`scripts/core-test.sh`、pf 的核心 TUN 段
（`pass_core_tuns` / `CORE_TUNS` / `Inputs.passCoreTuns`）、进程清扫里的 mihomo 标记、会话 harness 的相关场景全部删除。
恢复工具仍会结束旧版本可能遗留的我们的 mihomo（只认我们的配置路径）。验证级别：Rust 测试与本机全套检查。

### 26.2 A2：删掉从未启用的透明代理扩展与数据泵（2026-11-05）
`Sources/Proxy`（NETransparentProxyProvider 与 FlowPump）、`Sources/PumpCore`、`Sources/Bridge`、`Sources/PumpTest`
及其 Xcode 目标、本地构建与 CI 步骤删除。它们需要付费开发者账号才能运行，从未在产品里启用（§20.10）；
方案二不需要它们。§十七（Phase 2 数据泵契约）保留为历史记录。验证级别：本机构建与全套检查，CI 待推送后确认。

### 26.3 A3：改动台账——路由与系统 DNS 先记账、统一撤销（2026-11-05）
vpnc-script 的 route-state 文件改成真正的台账：
- **先记账再动手**：连上时先写入本次开机标识（`AC_BOOT`）、要恢复的物理默认路由、网关主机路由、隧道网卡，
  以及本次会话写过系统 DNS 条目的**所有**隧道网卡（`AC_TUNS`，重连换了 utun 也都记着），然后才改路由与 DNS。
  会话在任何一步被打断，台账都已在，撤销不会漏。
- **统一撤销**：`restore` 按台账删网关主机路由、删每个隧道网卡的 DNS/IPv4 条目、缺物理默认路由时补回，然后删台账。
  手动断开、无引擎时的放开、恢复工具（先调脚本的 restore 再清状态）都走它。
- **后台服务启动时**：台账若来自本次开机，说明上一个会话随旧后台服务死掉了，立即按台账撤销（今天这种
  "隧道已不在、系统仍以它为主服务、DNS 指向隧道"的残留由此消失）；来自别的开机则只删台账（路由与 DNS 条目不跨重启）。
  断线保护仍由网络闸门负责，这里只撤路由与 DNS，不放开封网。
- pf 的台账与撤销由网络闸门实现（guard.json，§25.2），撤销顺序：先闸门 release，再撤路由与 DNS。
验证级别：脚本级断言（路由计划桩测试：台账先于首个改动写入、每个隧道的 DNS 条目都被撤销、开机标识写入）；
会话 harness（启动时本次开机的台账被撤销、别的开机的只删不放）；真实效果需本机实测（A4）。

### 26.4 B1：本机 DNS 转发器（2026-11-05）
`Sources/Helper/DNSForwarder.swift`：在 127.0.0.1:53 收 UDP 与 TCP 查询。名单域名（后缀匹配，大小写与末尾点无关）
经物理网卡（IP_BOUND_IF）问本地网络的 DNS，**在把答案交回之前**用回调让其中所有 IPv4 地址走直连（主机路由进台账、
网络闸门的直连地址表）；名单域名的 AAAA 与 HTTPS(SVCB) 查询给空的 NOERROR 答复，只留 IPv4，避免从 IPv6 或地址提示绕出去
（2026-11-09 起 HTTPS/SVCB 改为照转、只删地址提示，见 §42）。
其他域名问隧道 DNS：逐台尝试，UDP 不通或被截断就对同一台改用 TCP（PoC §22.9 实测公司第一台 DNS 的 UDP 会超时）。
名单可在运行中更新。系统 DNS 最初写成"127.0.0.1 + 隧道 DNS"；2026-11-16 起由 §48.1 收紧为仅转发器，避免系统备用查询绕过接口绑定。
验证级别：回环 harness（`scripts/dns-forwarder-test.sh`，本机检查与 CI；假的上游 DNS，覆盖直连先于答复、只给 IPv4、
换服务器、TCP 回退、TCP 客户端、名单即时生效）；接入会话与真实网络效果见后续小节与本机实测。

### 26.5 B2：转发器与直连路由接入自建连接（2026-11-05）
- 自建连接的每个会话（经不经证书转接都一样，§一百三十三）：引擎在第一次启动 openconnect 之前起转发器（占 127.0.0.1:53；被占用时不分流、
  面板说明，全部走 VPN）。起来了才让 vpnc-script 把系统 DNS 写成"127.0.0.1 + 隧道 DNS"（`ALWAYSCONNECT_DNS_FIRST`）。
- connect 钩子多报物理默认网关（`physgw=`）；引擎据此把转发器的上游设好：隧道 DNS、物理网卡上 configd 记录的本地 DNS
  （取不到时用 DHCP 的），名单查询绑定物理网卡。
- 直连路由（`DirectRoutes`）：名单答复里的地址经物理网关加主机路由，**先写台账 `direct-routes`（首行开机标识）再加路由**；
  手动断开时先停转发器、按台账删直连路由，再走 §26.3 的撤销；后台服务启动时撤销本次开机的遗留、丢弃别的开机的；
  恢复工具按同一台账删除。
- 名单：新 XPC 方法 `setDirectDomains`（App 侧 3 秒超时回落），运行中改动立即生效。
- **尚未生效的一环**：连接期间网络闸门只放行网关与局域网，直连地址在物理网卡上仍被拦，要等闸门的直连地址表接口（B3，
  另一个 Thread 实现）接上后，按域名分流才真正可用。在那之前转发器只多了"换服务器、TCP 回退"这一点作用。
验证级别：路由计划桩测试（钩子带物理网关、DNS 首选 127.0.0.1）；会话 harness（直连路由台账：先记后加、去重、停止/启动/别的开机）；
转发器回环 harness；真实效果需本机实测（B5）。

### 26.6 B4：设置里的"不走 VPN 的网站"（2026-11-05）
`AppSettings.directGroups`（早期的两个预置网站组，见 `Sources/App/DirectSites.swift`）+ `directCustom`（用户自加），
合成去重后的名单；每次自建连接前、每次改动后经 `setDirectDomains` 发给后台服务（3 秒无回复提示"后台服务版本过旧"）。
界面见 UI-DESIGN §五"网络页：不走 VPN 的网站"。验证级别：本机构建与离屏渲染核对布局；真实分流效果待 B3 接上后实测。

### 26.7 B3：防火墙接入网络闸门的直连表（2026-11-05）
网络闸门的新接口（§25.8，另一个 Thread 实现）接上：自建连接开了转发器时，连上与掉线都以 `connected: false` 装同一套规则，
`localDNSServers` 为连接时物理网卡上的本地 DNS，`directTable: true`。于是在隧道之外只放行网关、局域网、DHCP/mDNS、
本地 DNS 的 53 端口和直连表 `<ac_direct>`：名单网站在 VPN 掉线时照常可用，其余流量连上时走隧道、掉线时被拦。
转发器的直连回调先加主机路由（台账），再同步 `addDirect`，两者都在答复交回之前生效；断开时闸门 release 清表，
直连路由按台账删除。验证级别：`generate-pf --dns --direct-table` 核对规则文本、本机全套检查；真实效果需本机实测（B5）。

### 26.8 B5 第一次实测：连上即断网——分流规则掐断了本机回环连接（2026-11-05，已修）
现象：用户切到自建连接、打开分流后连接，面板显示已连接，但整机立刻上不了网；用户用面板"恢复网络"恢复。
证据（后台服务日志 + 转接日志）：隧道 10 秒内建好、钩子正常（默认路由进 utun、DNS 指向转发器），紧接着 openconnect
报 "Read error on SSL session"；转接那一侧这条连接一直开着，整整 62 秒上行 0 个包；之后 openconnect 重连
连本机转接直接 "Invalid argument" 失败。
原因：分流模式下网络闸门装的是"连着与掉线同一套"规则（§26.7），末尾是 `block drop out quick all`；而回环口与隧道口
的放行写的是带状态的 `pass out quick on lo0 all`。pf 隐含 `flags S/SA keep state`，只有 SYN 能匹配，规则装上之前
就建好的连接——openconnect 到 127.0.0.1 证书转接那条 TLS 正是如此——后续包落到末尾的封锁上，隧道的载体被自己
掐断。第 1 批没出事是因为非分流模式连着时末尾是"物理口全放行"、没有封锁行。与 §23.6 网关放行是同一个坑。
修正：隧道口（含 utun0–63）与 lo0 的放行改为 `no state`；单测要求末尾封锁之前的每条按接口/按地址放行都不带状态。
验证级别：单测；CI macOS 上用真实 pf 装载生成的规则（末尾封锁收窄到 lo0，不影响 runner 网络）——先建好的回环
连接在装载后仍能收发、新连接可建，且旧规则作为反证必须掐断（scripts/pf-loopback-test.sh）。CI 首跑即复现了现场：
旧规则下不仅已建好的回环连接被掐断，新建的回环连接也超时——正是现场 openconnect 重连转接失败的那一步；新规则两者都通。
真实网关需用户复测。

### 26.9 B5 第二次实测：隧道能走数据，但转接到网关的 TCP 链路堵死（2026-11-05，待定方向）
§26.8 修正并更新后台服务后，用户在公司网络再连：隧道 68 秒内上行约 2.4 MB、下行约 1.3 MB（§26.8 的"0 包"已消失），
但用户仍感觉断网，约 1 分钟后手动断开。证据（均为本机普通权限可读的系统日志与转接日志）：
- 转接连向网关的那条 TCP（Network 框架连接摘要）：平滑 RTT 15.9 秒、重传 114 KB、乱序 97 KB；
- 系统解析器：发往转发器与两台隧道 DNS 的查询仅约两成得到答复，其中约 30 秒（15:24:50–15:25:20）全部无答复，
  之后一批迟到的答复同时到达——隧道整体停顿，不是转发器单独的问题；
- 同一时段、同一网络的对照（断开后测）：到网关 ping 60 ms 无丢包，加 4 MB 上传压力时延迟仍在 135 ms 以内，
  上行约 20 Mbps——物理网络本身正常。
判断（未完全坐实）：自建连接为了经转接出示证书而关闭了 DTLS（§22.2，`--no-dtls`），全部流量走一条 CSTP over TLS
的 TCP 连接；TCP 套 TCP 在抖动下两层重传互相放大（TCP meltdown）。11-04 在家里的验收流量小未暴露；用户此前
"连上后网速变慢"也与此相符。Cisco 平时用 DTLS（§20 采集）。可区分的对照：自建连接不开分流在同一网络跑同样负载。
可选方向（待用户定）：① 转接增加 UDP 转发，让 openconnect 的 DTLS 经本机转发到网关（DTLS 走主密钥会话恢复、不需要
客户端证书；须把 CONNECT 里依赖 TLS 导出密钥的 PSK-NEGOTIATE 去掉，网关是否接受需实测）；② 先做对照测试；③ 暂停分流。
无论哪条，自建连接都应加"连上后自检，不通即自动断开并恢复直连"的保险，不再依赖用户手动救网。
验证级别：现象与数据为本机实测；原因判断为推断。

### 26.10 自建连接打开 DTLS：转接加一条 UDP 通道（2026-11-05，用户选定"补 UDP 通道"）
§26.9 的堵塞来自"全部流量一条 TCP"。AnyConnect 的数据通道 DTLS 不需要客户端证书：openconnect 在 CSTP CONNECT 里带
`X-DTLS-Master-Secret`，网关在答复里给 `X-DTLS-Session-ID` 与 `X-DTLS-Port`，双方用这把主密钥做会话恢复。所以 DTLS
可以端到端地跑在 openconnect 与网关之间，转接只需原样搬运数据报：
- 答复 200 时，转接在本机 127.0.0.1 开一个 UDP 端口（临时端口，不占特权端口），把答复里的 `X-DTLS-Port` 改成它，
  再交给 openconnect；openconnect 的 DTLS 目标是它连 CSTP 的地址（127.0.0.1，`--resolve`）加这个端口。
  转接把收到的数据报原样发往"网关 IP:原 DTLS 端口"，回来的原样还给 openconnect；只收 127.0.0.1 来的数据报。
  这条 UDP 与 TLS 那条一样禁止走任何隧道（`prohibitedInterfaceTypes = [.other]`）；pf 的网关放行不分协议、不带状态。
- CONNECT 请求里 `X-DTLS-CipherSuite` 去掉 `PSK-NEGOTIATE`：它从 TLS 会话导出密钥，而 openconnect 的 TLS 会话是和转接的，
  不是网关的，选中就必然失败；其余套件、`X-DTLS12-CipherSuite`、主密钥原样。请求头改为"整段收齐再转发"，
  请求体（含密码）仍即到即转、不留存；答复头按字节改单个值，其他字节（含非 UTF-8 的横幅）原样。
- openconnect 去掉 `--no-dtls`。DTLS 不通时 openconnect 自己退回 TLS 通道（行为与改动前相同）。
- 转接日志记"udp channel: local port -> gateway port"与关闭时的 UDP 包数/字节数，便于判断 DTLS 是否真的在用。
验证级别：脚本级与 harness——RelayHarness 单元检查（请求改写、答复按字节改值）；relay-test 端到端：经真实转接，
网关收到的 CONNECT 无 PSK-NEGOTIATE 而其他套件与主密钥完好、答复端口被改成转接本地端口、小包与整包数据报双向原样到达。
真实网关是否接受经转接的 DTLS、公司网络是否放行这条 UDP：需实测。

### 26.11 自建连接连上后自检：30 秒不通就自动断开、恢复直连（2026-11-05，用户选定）
两次"面板写已连接、实际上不了网、要用户手动救网"（§26.8、§26.9）之后加的保险。自建连接每次连上后的头两分钟，
App 每轮同时向 4 个 HTTPS 地址发 HEAD（任何一个有 HTTP 答复即算通，含域名解析，走的是隧道/分流后的真实路径）；
连续至少 3 轮、且 30 秒内没有任何答复，就按"断开"处理（关 VPN、恢复直连），面板显示橙色说明、发一条通知，
建议改用"经 Cisco"。两分钟后不再检查，之后的掉线仍按断线保护处理。这是"只有用户手动断开才恢复直连"之外
唯一的例外：它只在会话刚建立、从未证明可用时生效，由用户明确要求（不再被困）。Cisco 方式不做此检查。
验证级别：规则为脚本级（scripts/connection-check-test.sh）；App 内的探测与自动断开由来宾用例 `OWN-TUN-06` 覆盖，真实网关需实测。
2026-12-29 起规则在 Rust 里，并成为「能不能上网」判断的一部分（§134.5）。自动断开的条件不变；两分钟后也会在换网、唤醒或名字没有应答时检查，但不再断开。

### 26.12 一个开关"按网站分流"；名单完全自定义；面板看得到分流在做什么（2026-11-05，用户反馈）
B5 第三次实测（§26.10 之后）用户反馈：用起来正常、没再断网（转接日志：44 秒 UDP 收发约 1.7 万包、10 MB，TLS 通道只 3 个控制包），
但①不知道分流有没有起作用；②"连接方式"应与分流绑定；③分流开关应在面板上；④不该固定预置的网站组，应让用户自定义。
- 开关与连接方式合一：存储仍是 `connectionMode`（own/cisco），界面只叫"按网站分流"。`HelperClient.setSplit(on:)`：未连接时直接切；
  连接中先断开，每 0.5 秒看一次，等状态回到"已断开"且网络不再暂停（最多 30 秒）再换方式并用已存凭据重新连接。本机没有 Cisco 时
  开关只决定名单是否生效（推给后台服务的名单为空）。
- 名单：新字段 `directSites`（名称 + 域名列表，按用户顺序）。第一次读取时把旧的 `directGroups`（开着的预置组）与 `directCustom`
  转成条目并清掉旧字段；预置组只用于迁移（"添加常用网站"菜单试了一版，用户认为没必要，已删）。合成 Codable 的可选字段缺失即 nil，旧设置可读。
- 分流可见：转发器的 onDirect 带上命中的名单条目；引擎记录本次会话命中的条目（最新在前、最多 20 个）与直连地址数，断开清零。
  新 XPC 方法 `getSplitActivity`（条目、地址数、是否有自建引擎），App 侧 3 秒超时回落（旧后台服务不答 = 不显示）。面板打开期间每 3 秒取一次。
- 通用页的"断线保护"在分流开启时写明"始终开启"而不是消失。
- 截图用离屏渲染时，渲染进程必须用独立的偏好域：一次渲染直接写进了用户真实的 App Group 偏好（`CFFIXED_USER_HOME` 对
  `UserDefaults(suiteName:)` 无效），当场已按用户截图时的状态还原（自建连接、旧预置组），之后改用改了 suite 名的副本编译渲染器。
验证级别：本机构建与全套检查（含转发器 harness 新签名）；离屏渲染截图核对布局；真实切换（连接中拨动开关自动重连）、面板实时命中显示需实测。

### 26.14 更新后台服务不用先断开（2026-11-05，用户反馈）
用户在连着时看到面板红黄闪烁：新 App 每 3 秒调用旧后台服务没有的 `getSplitActivity`，NSXPC 对未知方法会断掉整条连接，
App 立即重连，于是"后台服务未运行 / 有新版本"来回切换。修正一：只对与 App 包内同一份代码（CDHash 相同）的后台服务调用
该方法（§21.8 的比较）。我让用户"先断开再更新"，用户指出程序应能兼容各种状态。修正二：`HelperClient.installHelper`——
自建连接正在运行时（隧道在后台服务里，替换服务会把它粗暴带走），先断开、等收尾，再装，装完（成功或取消都）自动重连；
经 Cisco 时 Cisco 的隧道不受影响，装完只重发断线保护（`rearm`）。面板"更新"按钮走这条路，文案注明"更新时自动断开再重连"。
验证级别：本机构建；连着时点"更新"的真实效果需实测（重连时手机可能要再批准一次）。

### 26.13 名单支持 geosite / geoip / 网段；网络页并入分流页；本地局域网自动识别（2026-11-05，用户选定）
用户问"一个网站请求很多域名怎么管"、"能不能写「除了某地以外」这类规则"、"网络页跟分流很像"，选定做 geosite/geoip 写法与合并网络页
（不做"最近访问"），并补充"局域网直连默认开启、不要写死 192.168"。
- 名单每行一种写法：网址（含子域名）、`geosite:名字[@属性]`（v2fly domain-list-community）、`geoip:cn`、
  网段（单个地址记为 /32）。数据随 App 打包（Sources/App/GeoData，`scripts/make-geo-data.py` 生成：清单的 include/属性过滤/
  &归属全部展开成平面规则，共 1555 个清单、约 11.9 万条；geoip:cn 取 APNIC 公开分配数据合并成 5498 段）。
- App 侧（ListRules.swift）解析与展开：网址与清单变成后台服务的规则（`domain:`/`full:`/`keyword:`/`regexp:`），geoip:cn 变成
  `ipcidr:` 段；网段不交给 DNS 转发器，而是进断线保护放行名单（两种连接方式都生效），分流模式下另由后台服务经物理网关加路由
  （跳过 Mac 自己所在的网段，那段本来就直连，加网关路由反而会坏局域网），写进直连路由台账，恢复工具也能撤。
- 后台服务（SplitRules）：后缀按标签逐级查集合、精确名查集合、关键字与正则逐条；名字没命中时照常问隧道 DNS，若是 A 记录且答案
  落在 `ipcidr:` 段内（二分查找），先把这些地址加直连再回答——"解析到国内 IP 的网站直连"。旧 App 发来的纯域名名单照常工作。
  注意：公司放在国内公网 IP 上的服务也会被判直连；公司内网（10.x 等私网）不受影响。
- 本地局域网直连：默认开，自动取各个 en 网卡当前所在网段（最宽到 /16，跳过 169.254），不写死 192.168；网络切换时（NWPathMonitor）
  若正连着或断网暂停中，重新推送放行名单。网络页删除，Cisco 的"允许访问局域网"检查卡移到分流页（经 Cisco 时显示）。
  迁移：旧网络页的网段并入名单，当初默认的 192.168.0.0/16 去掉（由自动识别代替）。
验证级别：脚本级与 harness——list-rules（写法解析、清单展开与属性过滤、geoip 展开、本地网段）、dns-forwarder（各规则类型、
geoip 路径：答案落段即先直连再回答、段外留隧道）、session（台账含网段、移除）；本机构建与全套检查；离屏截图核对界面。
真实网关下 geoip:cn 的效果与网段直连路由需实测。

### 26.15 名单不再带预置网站组；写法示例与参考地址；泄漏自检的 DNS 项；不写死 192（2026-11-05，用户反馈）
- 旧版预置组不再迁移进名单；已迁移成条目的（名称与域名和预置组完全一致）启动时删除一次（`presetsDropped`）。
  输入框提示也不再举预置组的例子。
- 分流页加"写法示例"卡：github.com、geosite:google、geosite:cn、geosite:geolocation-!cn、geosite:apple@cn、
  geoip:cn、网段/单个地址，各配一句说明，点一下填进输入框；两条参考链接：domain-list-community 的 data 目录（全部清单名）与其
  README（属性与写法）。脚注注明清单是随 App 带的 2026-11-05 版本。
- 诊断"泄漏自检"的"隧道 DNS 已生效"一直红（"系统解析器：未读到"）：解析把 `nameserver[0] : x` 剩成了 `[0] : x`，永远对不上；
  输出里有非 UTF-8 字节时整段读成空。改为取冒号后的地址、按字节宽松解码、先读完管道再等进程；分流时系统先问 127.0.0.1 的
  转发器、隧道 DNS 排在后面，这算通过，并写明"名单外的域名交给隧道 DNS"。
- 补记（同日实测仍红）：真正的原因是自检调用 `/usr/bin/scutil`，而 scutil 在 `/usr/sbin`——进程根本没起来，输出为空，
  所以永远"未读到"。路径改正，并把源码里所有写死的工具路径逐个核对过存在（openconnect、pfctl 的多候选路径除外）。
- 诊断页"访问本地路由器"的脚注不再写"192.168 设备"。
验证级别：list-rules 覆盖示例全部可解析、@cn 有结果、预置条目识别与不迁移；本机构建与全套检查；自检项的真实结果需用户更新后台服务后再跑一次。

### 26.16 写法示例收进问号（2026-11-05，用户反馈）
用户觉得示例卡占地方，要折叠到问号里、悬停才出现、示例多一些或给官网。改为输入框旁一个问号：悬停是系统提示框，列 13 条写法与
说明；点击用浏览器打开 domain-list-community 的 data 目录。示例卡删除。验证级别：list-rules 覆盖全部示例可解析；本机构建。

### 26.17 更新后台服务不再多要一次手机批准（2026-11-05，用户反馈"弹了两次 手机审批"）
系统日志还原的时间线：用户点"连接"（转接 L1 启动，第一次批准推送），等批准时又点了"更新"；§26.14 的做法是先断开（openconnect 收到
SIGTERM 会向网关注销会话）、装、再自动重连，于是第一次批准作废、重连要第二次批准；服务重启后 App 原有的"后台服务重启后恢复"
（recoverAfterInterruption）又连了一次（用的是第二次批准得到的 Cookie，没再弹）。修正：
- 后台服务被停（更新、卸载）时用 SIGHUP 结束 openconnect：openconnect 断开但不注销会话，保存的 Cookie 仍有效；
- `installHelper` 不再自己断开、自己重连：直接替换服务，由既有的恢复逻辑用 Cookie 重连，不需要手机批准；
- 正在登录（连接中/认证中/等批准）时点"更新"，先等这次登录结束（最多 2 分钟）再更新，面板写"等这次登录完成后再更新…"；
- 经 Cisco 时不受影响，装完重发断线保护。
验证级别：本机构建与全套检查；openconnect 收到 SIGHUP 不注销、连着时更新无需批准，需实测（下次有后台服务更新时）。

### 26.18 问号提示悬停即显示（2026-11-05，用户反馈）
§26.16 的问号用的是系统提示框（`.help`），鼠标要停一秒左右才出来。用户要放上去就显示。改为通用的 `HoverHelp`：鼠标进入问号
立刻弹出小浮窗（popover，箭头指向问号、开在右侧，不压在鼠标下，不会因遮住鼠标而闪烁），移开即收起；点问号照旧在浏览器打开
清单名目录。浮窗内容排成两列（左边写法用等宽字、右边说明），底部一行说明 geosite 清单来源。分流页只有这一个问号，其余页面的
悬停说明是按钮的普通提示，不在此列。
验证级别：本机构建与全套检查；浮窗内容离屏渲染截图核对排版；鼠标悬停即弹、移开即收的实际手感需实测（装到"应用程序"后）。

### 26.19 断线保护两种连接方式都能关，默认开（2026-11-05，用户要求）
用户问"断线保护能加个开关吗？默认开"。查现状：经 Cisco 时开关一直在（面板与通用页，§21.6，关 = 不装 pf，掉线后 Cisco 自己重连、
流量走本地网络）；分流开启（自建连接）时通用页写死"始终开启"、面板不显示开关（§26.12），掉线时既有网络闸门的封网规则，
又有 vpnc-script 保留的路由（物理默认路由已被拿掉）把网卡住。补齐自建连接一侧，存储仍是同一个 `dropProtection`（缺省 = 开）：
- 新 XPC 方法 `setDropProtection(on)`：App 在每次自建连接前（与名单一起，XPC 保序）和每次拨开关时发；后台服务记住它，交给引擎，
  运行中的会话立即生效。只发给与 App 同一份代码的后台服务（§26.14，未知方法会断掉整条 XPC 连接）；不认或 3 秒不答的旧服务
  照旧始终保护，此时 App 照实显示"网络已拦截"，不谎称走本地网络。
- 引擎（只在调用侧加开关，NetworkGuard 接口不变）：关时 `loadPf` 只记下隧道与网关、不装任何规则集（连着与掉线都不装，与 Cisco
  一侧"关 = 不装 pf"一致）；掉线时不重装封网集，改为"交还本地网络"：按自己的 holder 释放闸门（没有就是空操作），route-state
  存在时跑一次脚本 `restore`（物理默认路由、去掉网关主机路由与隧道 DNS），然后照常重连；下次连上由 connect 脚本重新接管路由与 DNS。
  重连途中某次尝试没连上就结束时（`handlePostAuthFailure`）也再交还一次，覆盖"重试进行中才关开关"的情况。
- 连接中拨开关：关 → 立刻释放本引擎的规则集；若正处在两次重试之间（无子进程）同时交还路由。有子进程在跑时不动路由：它的 connect
  脚本可能正在改路由，此时恢复可能让连上的隧道没有默认路由；等它连上（关着就不装规则）或结束（上一条交还）。开 → 按当时形状装回：
  连着装原来的集，掉线中装封网集（路由已交还，由 pf 兜住）。释放会清空闸门的直连表，所以装回时先把本次会话转发器放行过的地址
  （splitAddresses）补回直连表，程序缓存的解析结果仍可直连。
- openconnect 在同一隧道内的短暂自重连（attempt-reconnect，隧道接口不消失）不算掉线，期间仍走隧道，开关不影响。（2026-12-23 改：关着时最多等 15 秒，见 §125.1。）
- 界面：面板与通用页的"断线保护"开关两种方式都显示；脚注按开/关与连接方式写后果；重连中的状态行、"网络已暂停"提醒与
  通知按开关走（`protectsDrops`）。
验证级别：本机构建与全套检查；会话 harness 新增两个场景（假 openconnect、记日志的 pfctl 桩）：关着连接—掉线—重连全程不装 pf、
不留"已拦截"状态；连着时关 → 释放、再开 → 重新装上，断开后全部归还。真实 Mac 上关着掉线后网络是否立即恢复、重连后路由/DNS
是否正确接管，需实测（下次掉线或用 drop-test 时）。

## 二十七、通用化：自包含、不绑公司、与其他 VPN 共存（2026-11-05，用户要求）
用户希望 App 在别人的 Mac 上也能跑、尽量自包含、极少依赖用户设备上的软件包，且不和公司特有的东西绑死；担心与 Clash、sing-box 冲突。

### 27.1 去掉写死的公司内容
- `Profile` 默认服务器、用户组改为空（原为公司的 Cisco 条目名与组名）；服务器列表照旧从本机 Cisco 配置读取，未选时取第一条；
  用户组为空即用网关默认组（openconnect 不带 `--authgroup`）。已保存的设置不受影响。
- 界面与通知里的"在手机聊天 App 上点批准"统一为"在手机上确认登录"；后台服务的状态文字同理。
- 后台服务与 Profile 里写死的 192.168.0.0/16 默认放行网段去掉：放行名单一律由 App 推送（名单网段 + 自动识别的本地网段，§26.13），
  连接前就推。开发用命令行 `run-once` 的 `--allow` 也不再有默认值。
验证级别：本机构建与全套检查（测试夹具里的网段与组名仍作示例值使用）。

### 27.2 识别其他 VPN 与代理（Clash、sing-box 等），只提示不干预
两个都要接管全部流量的 VPN（Clash/sing-box 的 TUN、增强模式，Surge 增强模式，WireGuard 等）会抢默认路由与系统 DNS，Cisco 与它们同开
也一样；只开系统代理时可以共存。App 不去改别人的设置，只把看到的情况说清楚（NetworkNeighbors）：
- 默认路由在 utun 上、却不是我们的会话也不是 Cisco 的 → 警告"××（或另一个 VPN）正在接管全部流量（utunN）……请先关掉它的 TUN/增强模式"；
- 认得的客户端在运行（按 bundle id：ClashX、Clash Verge、Mihomo Party、FlClash、sing-box、Surge、Stash、V2rayU、Quantumult X、
  Shadowrocket、Tunnelblick、WireGuard；按进程名：clash、mihomo、sing-box、xray、v2ray、hysteria、tun2socks）但没接管 → 提示可共存的条件；
- 分流开着、我们没连时 127.0.0.1:53 已有人答 DNS（常见于 Clash 的 DNS）→ 警告"连上后按网站分流会暂停"（§26.5 的退化）；
  检测用一次 DNS 查询而不是试绑端口（普通用户绑 53 一律 EACCES，试绑看不出来，本机实测）；
- 只有系统代理 → 提示一般可共存。
面板打开时检查一次（警告常显，提示只在未连接时显示），诊断页有"其他 VPN 与代理"一栏。
验证级别：分类规则为脚本级（neighbors-test）；本机探测实测（我们的转发器在 53 端口时被识别为"有人答"）；真实 Clash/sing-box 共存需实测。

### 27.3 openconnect 随 App 打包，用户机器不需要 Homebrew
- `scripts/bundle-openconnect.sh`：从构建机的 Homebrew openconnect 出发，按 `otool -L` 广度遍历收集全部非系统库（本机 13 个：
  libopenconnect、GnuTLS、Nettle/Hogweed、GMP、p11-kit、libtasn1、libidn2、libunistring、libintl、stoken、libtomcrypt、libtommath），
  用 `install_name_tool` 改成彼此就近加载（@loader_path），残留任何 /opt/homebrew、/usr/local、@rpath 即失败；逐个签名；附 VERSIONS
  与各组件许可证原文。build-local 把它放进 `Contents/Resources/openconnect`（App 约 17 MB）。
- 安全：后台服务以 root 运行 openconnect，而 App 包归用户、可写，所以 root 绝不从 App 包里执行。安装后台服务时（dev-helper install）
  把这份拷到 `/Library/PrivilegedHelperTools/AlwaysConnect-openconnect`（root:wheel、去掉组与其他人的写权限）；后台服务只在该路径
  逐级为 root 所有且他人不可写时才用它，否则退回 Homebrew 的（开发机）。卸载时一并删除。注意：后台服务"有新版本"的判断只比后台服务
  本体，单换 openconnect 时需手动"更新"一次。
- 运行时差异：打包的 GnuTLS 在别的 Mac 上没有自带的信任库（编译时指向 Homebrew 的 cert.pem），p11-kit 也找不到 Homebrew 的模块
  （无害）。经证书转接时 openconnect 用 `--servercert` 钉住转接的公钥，不依赖信任库；直连网关（不用证书）时，后台服务把 macOS 的
  根证书（系统钥匙串 SystemRootCertificates）导出成 PEM、每天刷新一次，以 `--cafile` 交给 openconnect。
- 顺带：安装脚本结束旧 openconnect 改用 SIGHUP（与 §26.17 一致，不注销会话）。
验证级别：本机——打包产物不再引用构建机路径（DYLD_PRINT_LIBRARIES 核对只从包内加载，p11-kit 的可选模块除外），
用打包的 openconnect 跑证书转接 harness 的引擎场景（经转接登录、取 Cookie、Cookie 重连）通过；CI 新增同样一步。
真实网关下用打包版连接：已实测（2026-11-05，经证书转接，见 mac-proof）；直连网关时的 --cafile、在没有 Homebrew 的 Mac 上安装：需实测。

### 27.4 打包与开销：不和本机已装的冲突，不变慢
用户追问打包后会不会和本机已装的冲突、会不会增加 CPU/内存。
- 不冲突：打包的 openconnect 只从自己的 lib 目录按精确路径加载（@loader_path），不进 PATH、不装系统级库、不碰 Homebrew 的那份；
  macOS 的两级命名空间也让同名库各用各的。唯一的交集是 p11-kit 若在本机找到 Homebrew 的 PKCS#11 模块配置会加载它（只读，不影响连接）。
- 开销：连接时仍是同一个 openconnect 进程（本机实测常驻约 10 MB，空闲几乎不占 CPU），和用 Homebrew 版时一样；App 包多 9 MB 磁盘。
- 名单数据：原先把 2.1 MB 的 geosite 文件整份解析成内存表并常驻，测得 App 多占约 20 MB。改为内存映射文件 + 只建"清单名 → 位置"的索引，
  用到哪个清单才临时展开、用完即释放：geosite:cn + geoip:cn 展开一次测得 +4 MB、12 ms（原 42 ms）。
验证级别：本机测量（mach task_info 的常驻内存、ps 的 RSS/CPU）；list-rules harness 覆盖新的读取方式。

### 27.5 后台服务重启被记成"断了 2 秒，停止重试，没恢复"（用户反馈）
重连策略本身没变：自建连接掉线后无限重试，间隔 1、2、5、10 秒，之后每 30 秒，带抖动，从不放弃（core/src/backoff.rs）。
用户看到的那条记录发生在他点"更新"后台服务的那一刻：旧服务退出时连接随之结束，App 随后的"服务重启后恢复"把服务报告的"已断开"
直接套用，掉线记录当场以"停止重试"收尾，而 App 紧接着就重新连上了（那次会话又跑了约 30 分钟）。修正：服务重启时若之前在连接，
按"重连中"处理并发起重连，记录等重连结果再定（恢复 / 失败）。另：证书转接 harness 的日志改写到临时目录，不再混进用户的 relay.log。
验证级别：本机构建与全套检查；真实更新时的记录需实测。

## 二十八、日常稳定性（方案二 C 批：换网络、睡眠唤醒、IPv6、长跑）

### 28.1 换网络：网关的路、直连路由、本地 DNS 跟着走；内部重连如实显示（2026-11-05，用户实测出问题）
现象：用户在公司连着自建连接合盖下班，到家连上 Wi-Fi 后断网约 3 分钟，面板一直显示"已连接"，最后一次全新的连接才恢复。
转接日志还原：离开公司时转接到网关的连接"另一条路更好 / 不可用"，但转接没有关它，openconnect 到转接的本机连接一直健康，
于是 openconnect 没察觉（睡眠期间计时器也停了）；醒来后 openconnect 的内部重连每次都卡在"连不上网关"——去网关的主机路由还指向
公司路由器；内部重连期间引擎不向 App 报状态，面板仍是"已连接"。修正：
- vpnc-script 的 `attempt-reconnect`（openconnect 每次内部重连前调用）：用"按网卡限定的默认路由"找当前物理网络（先看原网卡，
  再看其他 en* 网卡，覆盖 Wi-Fi 换有线、手机热点），变了就先记台账、再把网关主机路由改过去，并通过钩子报给引擎；`reconnect` 也报。
- 引擎：收到 `attempt-reconnect` 即视为"重连中"（面板变红、掉线记录开始），网络变了时把名单直连路由改到新网关（DirectRoutes.repoint）、
  重取本地 DNS、更新转发器、重新计算名单网段路由（避开新所在网段）、按新本地 DNS 重载防火墙；收到 `reconnect` 回到"已连接"。
- 证书转接：网关连接不可用持续 8 秒、或系统报告另一条网络接管 3 秒后，主动结束这对连接，让 openconnect 立刻重连（而不是等 DPD）。

补充（同日，用户要求"回家路上和到家后不漏网、名单里的照样直连"）：上面的跟随只在 openconnect 内部重连时发生；若它已放弃、
后台服务在反复新起连接而隧道迟迟连不上，名单直连会一直指向旧路由器。现在分流开着时后台服务自己每 5 秒从 configd 读一次
物理网络（有线/Wi-Fi 服务的 Router，隧道占着默认路由时也读得到），一变就执行同样的跟随（直连路由、本地 DNS、名单网段、防火墙），
不等隧道；新起的连接在 connect 钩子里发现网络变了也会把本会话的直连路由改过去。期间名单外的流量仍被拦（不漏），名单里的网站与
本地局域网照常可用。验证级别：本机构建与全套检查；configd 读取在本机试过；真实回家路上的表现需实测（mac-proof I13）。
另：用户到家后打不开 192.168.100.1（光猫管理页，在家用路由器外一层）——它不在自动识别的本地网段里，按规则进了隧道；
需要时在名单里加 `192.168.100.0/24`（或整段 `192.168.0.0/16`），立即生效。这是"不写死 192"的取舍，界面不默认放行整段。

### 28.2 睡眠唤醒
合盖时网关连接随之失效；醒来后系统把这条连接标为不可用或换了网络，按 §28.1 由转接在几秒内结束它，openconnect 立即走内部重连，
attempt-reconnect 先把路改对。没有另加"唤醒通知"的通道：触发点在网络本身，同一条路径覆盖睡眠与换网络。

### 28.3 IPv6：分流时所有域名只给 IPv4 答案
隧道只配 IPv4，分流模式下 pf 也拦掉从 Mac 出去的 IPv6；若照常把隧道 DNS 的 AAAA 答案交出去，双栈网络（家里常见）上的程序会先试
IPv6、卡到超时才退回 IPv4。转发器对名单外的域名也直接回空的 AAAA（名单内本就如此，§26.4）。
验证级别：dns-forwarder harness（名单外 AAAA 为空且不问隧道 DNS）；双栈网络下的体感需实测。

§28.1–28.2 验证级别：脚本级（vpnc-route-plan：换网络改网关路由并更新台账、同网络不动、换到另一块网卡、暂无网络时不动、
reconnect 上报）；引擎整环（假 openconnect 模拟一次内部重连：状态先"重连中"再"已连接"，local-checks 与 CI）；本机构建与全套检查。
真实换网络、合盖再打开需实测（mac-proof I13）。

### 28.4 长时间运行的记录脚本
`scripts/soak-check.sh`：只读、无需管理员，每分钟一行——经隧道打开一个网页的结果与耗时、默认路由、App/后台服务/openconnect 的
常驻内存与 CPU，写到 /tmp/ac-soak.log。用于连续几小时观察是否有泄漏、变慢或悄悄断掉。验证级别：脚本可运行（本机试跑）；长跑结果需实测。

### 28.5 局域网默认放行：公司网关自己声明不走 VPN 的私网段
用户问能否默认放行局域网网段（到家后打不开光猫管理页 192.168.100.1）。一刀切放行全部私网段不行：公司内网本身就在 10.x 等私网段
（隧道地址与隧道 DNS 都在里面），放行会把公司流量送去本地网络。折中：网关下发的分流排除名单（CISCO_SPLIT_EXC_*）里属于私网段的
（10/8、172.16/12、192.168/16、169.254/16 之内）——也就是公司自己声明不走 VPN 的那些——自动当作直连网段：断线保护放行，分流模式下
经物理网关加路由（跳过 Mac 所在网段）。这台网关的排除名单里有 192.168.0.0/16，所以家里所有 192.168 开头的设备（含光猫）默认直连，
与经 Cisco 时一致；公司没排除的私网段不受影响。vpnc-script 的 connect 钩子带 `lanex=`，引擎与用户名单里的网段合并使用。
验证级别：vpnc-route-plan（公网段被滤掉、私网段上报）；本机构建与全套检查；真实效果需实测（装新版后打开 192.168.100.1）。
实测后修正（2026-11-06）：装上后 192.168.100.1 仍进隧道。原因是"跳过 Mac 所在网段"写成了"跳过任何与之重叠的网段"，
192.168.0.0/16 包含家里的 192.168.50.0/24 就被整段跳过。改为只跳过落在所在网段之内的（它本身及其子网），包含它的大网段照常
经物理网关加路由（直连的 /24 更具体，局域网不受影响）。session harness 固定了这条规则。

### 28.6 App 内存（用户要求优化）
本机测量（连着自建连接、开过设置窗口）：App 实际内存占用（footprint，活动监视器显示的那个数）约 74 MB，RSS 约 130 MB（含与系统共享的部分）；
其中堆约 44 MB，大头是 SwiftUI 的视图树。两处改动：
- 设置窗口关闭后连同四个页面一起释放（原先第一次打开后常驻到退出），下次打开再建；
- 证书转接的 UDP 转发每收一个数据报都新分配 64 KB 缓冲，改为每对连接一块复用（有流量时每秒上千次分配，也省 CPU）。
此前已改：网站清单数据按需读取（§27.4，省约 16 MB）。后台服务约 15 MB、openconnect 约 10 MB，不在此列。
验证级别：本机构建与全套检查；改后的实际占用需装上新版后复测（`footprint <pid>` 或 soak-check）。

### 28.7 设置里的"连接"页：哪些走 VPN、哪些直连，哪个程序、访问什么
用户想在设置里看到本机所有网络情况。新增"连接"页（通用 / 账号 / 分流 / 连接 / 诊断）：
- 后台服务（root，看得到所有程序）用 `lsof -nP -iTCP -sTCP:ESTABLISHED -iUDP +c 0 -F pcPn` 列出已建立的连接（只取 IPv4，§28.3），
  每个远端地址问内核走哪块网卡——经路由套接字（RTM_GET + RTA_IFP），不起进程，500 次约 4 ms（`route -n get` 每次起进程，
  一页 40 多个地址要 1–2 秒）。原因按本会话的设置判断：隧道口 = VPN；网关 = VPN 隧道本身；直连表里的地址 = 名单直连；
  名单网段与网关声明的私网段（§28.5）= 局域网；其余本地网卡 = 直连；lo0 = 本机。
- 地址名：分流开着时转发器记下最近答复过的"地址 → 域名"（上限 4096，满了清空），连接页显示域名；否则显示 IP。
- 新 XPC 方法 `getConnections`（JSON），App 侧 3 秒超时；旧后台服务不调用（§26.14 的教训）。整页一次约 0.15 秒（本机实测）。
- 界面：全部 / 走 VPN / 直连 筛选、搜索、汇总（走 VPN N 条 · 直连 N 条 · 本机内部 N 条），同一程序 + 地址 + 走向合并成一行带 ×次数，
  直连的排在前面；打开时每 5 秒刷新，关掉设置窗口即停（§28.6 释放窗口）。
验证级别：connections-test（分类、内核路由查询与耗时）；本机以普通用户身份列出连接并离屏截图核对；root 下全量列表需装新版后实测。
补充（同日，用户问能否看到协议）：连接页加"协议"列，由传输层（TCP/UDP）与远端端口推断常见应用协议（HTTPS、QUIC、DNS、SSH、
邮件、Apple 推送、NTP、STUN、远程桌面等，网关的 TLS/DTLS 端口标为 VPN），并照写"TCP/UDP 端口"；只按端口判断，不看包内容。

## 二十九、等手机批准时的提醒

### 29.1 菜单栏图标下的提醒气泡（2026-11-06，用户要求）
原先等批准只有一条系统通知（不带声音、几秒就收起的横幅）加菜单栏变黄，用户在电脑前也常错过手机上的批准。
用户定的方向：不要声音；人一般就在电脑前；要的是"提醒"，不是挡住操作的强弹窗；从菜单栏图标处弹出。
现在：
- 进入等批准时，从菜单栏 AlwaysConnect 图标下方弹出一个小气泡（箭头指着图标，像面板那样），写"请在手机上批准 VPN 登录"、
  "登录请求已发到手机 · 已等 0:23"（批准超时后重新发起时写"第 N 次请求"）；手机图标外有一圈慢慢扩散的波纹。
  批准后变"已批准，正在连接…"，连上变绿色"已连接"，停 1.6 秒自己收回。被拒、断开、批准超时（等下次重新发起）时直接收起。
- 不抢键盘焦点（不激活 App 的面板窗口），所有桌面与全屏 App 上都在；图标不在屏幕上（全屏时菜单栏藏起、刘海挤掉图标）时改在屏幕顶部正中、不带箭头。
- 点气泡打开菜单栏面板；× 只隐藏这一次等待，下一次请求再出现；从图标打开面板时气泡让开。
- 计时只显示"已等多久"，不做倒计时：网关批准过期的时长没有实测（§21.19 只测了过期后的文案），不猜。
- 自建连接：§30.9 起引擎按"密码发出 3 秒仍无答复"识别等批准（掉线后的重新登录也算），气泡与 Cisco 一样显示"请在手机上批准 VPN 登录"；
  在那之前的"登录中"持续 3 秒以上时先显示"正在登录 VPN / 手机收到批准请求时请点批准"（§一百一十六起改为"正在连 VPN 网关"，不再提手机），随后转成等批准仍算第 1 次请求，
  登录中被隐藏的，这次登录的等批准也不再弹出（tracker 断言覆盖）。
- 气泡开着时，等批准的系统通知不再重复发；屏幕锁定时（看不到气泡）照发。设置 → 通用"等手机批准时在菜单栏下提醒"（默认开）可关掉，关掉即回到只发通知。
- 外观：装机后用户实看（深色菜单栏）反馈毛玻璃底与背景混在一起、不醒目；试过实心色块、彩色边缘光，用户都否定（花哨）。
  定为黑白、不画边框：系统毛玻璃底，从边缘向外的一圈柔和光晕（模糊的同形状挖掉气泡本身，只在外面；深色模式白色、浅色模式淡淡的暗色；
  窗口向上多留 10 pt，箭头周围的光晕不被截平），等批准时缓慢呼吸
  （"减少动态效果"打开时不动）；只有左侧图标带颜色（用户要求）：等批准橙色手机、连接中蓝色省略号、已连接绿色对勾。（中途试过黑白描边，用户认为边框颜色不自然，去掉。）
- 弹出逻辑（什么状态弹、更新、收起、第几次请求、隐藏只管一次）单独成 ApprovalPromptTracker（只依赖 Foundation）。
验证级别：脚本级断言 `scripts/approval-prompt-test.sh`（已进 local-checks 与 CI）；外观为离屏渲染核对；
真实菜单栏下的位置、不抢焦点、全屏上的显示、真实等批准时弹出与收起：**需实测**（mac-proof D7）。
本机实测（2026-11-06，用户截图）：自建连接登录 → 批准后气泡在菜单栏图标下显示"已连接"并收回，位置正确；醒目程度不够，已按上条改为毛玻璃 + 边缘光晕，改后待用户再看。
同日装上最终版后实测：开着"按网站分流"连接，转接日志记下密码提交后 15.6 秒网关才答复（等手机批准），App 状态 awaitingApproval → 已连接；
用户反馈光晕连气泡内侧也亮、看着怪，改为只向外。

### 29.2 自建连接收到登录回应后的进度

一次日常版真机回连中，包含凭据的请求在 30.5 秒后收到网关的认证成功答复。约一秒后中转器收到了成功的 CSTP CONNECT 响应。再过约 15 秒，后台服务报告隧道就绪，App 在同一秒显示已连接。手机点按的时刻没有记录，原版也没有分别记录隧道脚本、路由与防火墙在这段时间内各用了多久。

原版收到凭据请求的 HTTP 回应后回到认证状态，气泡可能再次提示手机批准。现在气泡和面板显示「网关已回应」，沿用原等待计时。普通 HTTP 回应也可能是拒绝。已有 CSTP 解析器确认 CONNECT 成功且客户端收完协商选项时，可再显示「正在配置 VPN 网络」。正常就绪回调才显示「已连接」。后台服务在连接钩子里记录准备工作、防火墙与分流同步各自的毫秒耗时，供下次真机定位。日志只含两项时长，每次连接钩子记录一次。

状态序列、卡片和面板文案经隔离验证。用签名后台服务模拟已连接状态，各启动两次，每次取四个一秒样本。基线与修正后的物理内存中位数分别为 2352 和 2384 KiB，CPU 中位数均为 0.0%。两次基线的空闲唤醒中位数都为 0，修正版两次分别为每秒 0 和 1。实际等待时长来自旧版真机，修正后的提示和分段耗时仍需用签名候选现场核对。

### 29.3 重连轮次与登录确认次数

重连面板的「连接重试」来自当前掉线期间自建连接或 Cisco 引擎的重试计数。自建连接每次开始新一轮连接准备时计数，握手失败的轮次也在内。掉线记录里的「等待登录确认」统计 App 进入等待批准状态的次数。两项都沿用已有数据。手机通知的送达情况只能由手机端确认。

一次日常版现场记录显示连接重试 29 轮、等待登录确认 2 次。在首次提交登录凭据之前，中转器记录了 72 次网关侧握手超时，每次 10 秒。一轮连接可以有多次握手。最后两次凭据提交中，第二次取得认证成功答复并恢复连接。该记录无法区分网络链路与网关本身造成的握手超时。面板、掉线历史及诊断导出的表述经隔离回归，修订版仍待真机验证。

## 三十、核心流程边界场景梳理（2026-11-06，用户："点了后台更新后卡住断网……把核心流程梳理一下边界场景都整一整"）

### 30.0 起因：更新后台服务后卡在"正在连接"，整机断网
用户连着自建连接点"更新"后台服务：面板停在"正在连接…（spawning openconnect, attempt 1）"，电脑断网，点"恢复网络"才好。
转接日志：更新后约 80 秒里每次转接连网关都是 20 秒握手超时，网关一侧始终没有回应（openconnect 一侧是好的）。
原因：网关的域名背后有两个地址，DNS 轮流给（本机连查 6 次，两个地址各 3 次）。后台服务重启时网络闸门接管旧的封网（§25.2，正确：
更新那一刻不漏），但那套规则只放行旧会话用的那一个网关地址；App 随后重连、重新解析网关，一半概率拿到另一个地址——被自己的封网挡住，
登录永远进不去，封网又一直有效。上一次更新没出事是碰巧拿到了同一个地址。
同时发现"断了 2 秒，没恢复"那条掉线记录又出现：新服务在 App 接上时先推送"已断开"，比 §27.5 的恢复逻辑早到，记录当场收尾。
之后用两路独立走查（生命周期、网络状态）把核心流程逐个状态过了一遍，下面按主题记录改动；30.7 是总表。
验证级别：根因来自转接日志 + 本机 DNS 实查 + 代码路径；修复由 session harness 复现（修前失败、修后通过）；真实更新需实测（mac-proof I15）。

### 30.1 断线保护交接：新引擎启动时接管已在封网的规则
任何时候自建连接的新引擎启动，若闸门里已经有一套封网（来源三种：后台服务重启后接管的、被替换的旧引擎留下的、登录被拒后留下的），
新引擎立即以自己的名义接管：仍是封网规则，但放行的网关地址换成这次转接用的地址，局域网用 App 刚推送的列表；面板按"掉线恢复中"显示
（红色"重连中"，不是黄色"正在连接"——那时整机确实是封着的）。断线保护关着时，新引擎启动即放开这套规则。
替换引擎（App 重开、换网关地址、"保存并连接"）以前是"旧的先完全停下、放开封网、恢复路由，新的再登录"——新登录期间整机走本地网络，
若要手机批准就一直漏着（F12 说过"期间不漏"）。现在：替换开始时先让旧引擎的名义失效（它下线时的放开被忽略），新引擎启动即接管；
同一服务器 + 账号的替换用 SIGHUP 让旧 openconnect 不注销会话离开，新引擎沿用 Cookie，不再要手机批准。
另外：没有引擎时关掉断线保护，会放开留下的封网；没有引擎时 App 推送的新局域网列表也写进留下的封网（以前被丢掉，换了网络局域网仍被封）；
没有引擎时的放开会一并撤掉分流的直连路由。后台服务记住 App 最后推送的局域网列表，新引擎从第一秒就放行局域网。
验证级别：session harness `takeover-adopted`、`takeover-replace`、`protection-off-adopted`、`held-allow-update`（假 openconnect + 记录 pf 规则文本的 pfctl 桩）。

### 30.2 换网络：去网关的路由、直连网段、局域网路由
- 去网关的主机路由以前只在 openconnect 自己内部重连（attempt-reconnect）时跟着走。openconnect 进程退出、引擎在两次尝试之间时换了网络，
  每次新尝试都经旧路由器去网关，永远连不上；新尝试的 connect 脚本又只看默认路由（掉线后已没有），回落到台账里的旧路由器。
  现在：每 5 秒的网络检查不再只在分流时运行，发现变化就让脚本 `follow-network` 把网关主机路由与台账一起挪到新路由器；
  connect 在没有物理默认路由时先查各 en* 接口的作用域默认路由（`physical_now`），最后才用台账。
- 直连网段路由：以前 `route add` 失败就 `route change`，并照样记进台账——会把别的接口的子网路由（Wi-Fi 与有线同时在用）
  或系统自己的局域网路由改走另一个路由器，断开时又按目的地删掉，局域网直到接口重连前都不通。现在网段只 add、加不上就不记；
  所有在用的 en* 子网都不加路由；换网络后已变成本机所在网段的那条由我们删掉，并补回该网段的接口路由（我们的路由先占了位置，系统没能加上）。
  紧急恢复脚本删直连网段后同样补回各 en* 的接口路由。
- 名单答复里若有 VPN 网关自己的地址或本机局域网里的主机，不再给它们加直连路由（网关的主机路由属于会话，删直连路由时会把它一起删掉）。
验证级别：路由计划桩测试 3 个新步骤；session harness 的网段筛选；真实换网络需实测（mac-proof I13）。

### 30.3 停止、清扫与紧急恢复
- 用户断开后、openconnect 注销的几秒里，迟到的连上通知 / 网络跟随 / 名单更新不再重新加载封网；在途的名单 DNS 答复不再在清理之后补加直连路由。
- 后台服务启动时清扫上一次崩溃留下的 openconnect 改用 SIGHUP（SIGTERM 会注销会话，App 恢复时要重新手机批准）。
- 引擎替换的兜底等待由 10 秒改为 20 秒：旧引擎的路由恢复不应落在新会话的路由上。
- 紧急恢复脚本（含桌面双击版）先移除后台服务的 launchd 注册，确认后台服务进程退出后再结束 App。签名来宾 RCV-02 复现了网页恢复后 App 被重新拉起。旧脚本在 `bootout` 返回后就结束 App，后台服务仍可能在退出途中收到 XPC 断开并尝试恢复会话。现在脚本有界等待，超时只强制结束匹配的 root 后台服务进程，再核对注册与进程。清理网络后，在重新注册空闲服务前扫掉迟到的 App 启动。后台服务未确认退出时继续清理网络，并以失败回执提示停止未确认。面板发起的恢复保留 App，但恢复期间同样先 `bootout` 卸下后台服务注册、确认退出并完成清理与最终复核后再重新登记空闲服务（见 §153.1）。
- 默认路由修复遍历所有 en* 接口。
验证级别：脚本桩覆盖后台服务延迟退出、强制结束、仍无法退出、迟到启动、面板恢复和只读预览。修复后的签名来宾进程、路由、DNS 与 HTTPS 状态待 RCV-02 复验。

### 30.4 App 侧的状态
- 后台服务重启：App 记下"正在等服务恢复"，期间服务推送的"已断开"不作数；恢复失败（服务 2 秒后还没起来）每 7 秒重试一次，最多半分钟；
  "更新"完成时若 App 没收到中断，由安装完成本身启动恢复。掉线记录按一次掉线收尾为"已恢复"。
- "强制恢复网络"（后台服务不响应时）：期间同样不触发"服务重启后自动重连"，用户刚要回网络，VPN 不再自己连回去。
- 自建连接的 30 秒自检（§26.11，唯一的故障开放例外）只用于一次会话的第一次连上；掉线后重连、唤醒、服务重启后的恢复不再触发
  （以前每次回到"已连接"都重新开始两分钟窗口，用了几小时的会话也可能因为一次慢恢复被关掉、走本地网络）。
- "更新"等登录完成最多 2 分钟，只等一次（以前等完会重新开始等）。
验证级别：本机构建与全套检查；真实更新与重启需实测（mac-proof I15）。

### 30.5 App 与后台服务一起更新
后台服务以 root 运行、装在系统目录，替换它必须管理员授权，这是 macOS 的规则；让后台服务自己从 App 包里拷新版本可以免密码，
但 App 包普通程序就能写，等于给任何程序一条拿 root 的路，不做。能做到的是合成一步：App 启动时发现后台服务比自己旧、且没有会话在跑，
先弹管理员密码框更新，再自动连接；取消则照旧连接，面板仍提供"更新"。这样也避开了"连着的时候换后台服务"。
完全免密码需要苹果开发者账号签名（SMAppService 随 App 一起更新），属于另一个决定。
验证级别：本机构建；真实安装后的首次启动需实测（mac-proof I15）。

### 30.6 网关地址：沿用与换址
App 记住每个网关名解析到的全部地址和上次用的那个（本机 UserDefaults，不进仓库）：重连时上次的地址只要还在解析结果里就沿用；
DNS 暂时解析不了（掉线时系统 DNS 指向已断的隧道）就用记住的地址。转接连续 3 次（约 1 分钟）openconnect 在、网关不回应，
就换同一网关的另一个地址重连（经 30.1 的交接，封网不断、会话不注销）；只有一个地址时不换。
验证级别：relay harness 的地址选择断言；真实换址需实测。

### 30.7 边界场景总表（自建连接，分流开）
| 场景 | 期望 | 机制 | 验证 |
|---|---|---|---|
| 连接中/已连接时更新或后台服务崩溃重启 | 封网不断，新服务接管后放行新网关地址，面板"重连中"，恢复后记"已恢复"，不重新批准 | 30.1 接管 + 30.4 恢复 + SIGHUP | harness；I15 |
| App 崩溃后被拉起 / 用户重开 | 同上（不漏、不重新批准） | 30.1 替换交接 | harness；需实测 |
| openconnect 内部重连时换网络 | 网关路由、直连路由、本地 DNS、封网跟着走 | §28.1 | 桩测试；I13 |
| openconnect 退出后、两次尝试之间换网络 | 同上 | 30.2 follow-network + physical_now | 桩测试；需实测 |
| Wi-Fi 与有线同时在用 | 两个局域网都直连可达，断开后系统路由完好 | 30.2 网段筛选与只 add | harness；需实测 |
| 换到名单里某网段所在的网络 | 局域网可达；断开后接口路由仍在 | 30.2 删除后补接口路由 | 需实测 |
| 网关某个地址不通 | 约 1 分钟后换另一个地址 | 30.6 | harness；需实测 |
| 登录被拒后留下封网，再换网络 | 新局域网放行；关断线保护可放开 | 30.1 | harness |
| 断开过程中的迟到事件 | 不重新封网、不补路由 | 30.3 | 代码路径 |
| 强制恢复 / 桌面恢复脚本 | 恢复后不自动连回去 | 30.3、30.4 | dry-run；需实测 |
| 已连几小时后一次慢恢复 | 不被自检关掉 | 30.4 | 需实测 |
| 新版 App 首次启动 | 一次密码更新后台服务，然后连接 | 30.5 | I15 |

### 30.8 已知未做
- 名单里删掉一个网站后，本次会话已为它加的直连路由与直连表条目要到断开才撤（新的查询已不再直连）。
- 掉线期间先放开再重新打开断线保护：系统 DNS 已恢复为本地 DNS，名单网站在下次连上前不会直连。
- 交接期间（新引擎登录前）系统 DNS 是本地 DNS，查询的域名对本地网络可见（流量仍被封）；与后台服务重启时相同。
- 只有 IPv6（NAT64）的网络上自建连接无法重连（封网只按 IPv4 放行网关）。
- （已补，见 30.9）自建连接重新登录时的等批准识别。

### 30.9 自建连接的等手机批准：按"密码提交后网关不回"识别（2026-11-06，用户："把缺口补上，你自己去验证"）
网关等手机批准时什么也不输出（§16.5、§23.4 的"没有可识别的文字"），但有固定的形状：openconnect 把带 `<password>` 的认证回复发出去后，
网关一直不回，直到手机点了批准（或请求过期）才回。证据：
- openconnect 9.21（App 打包的同一版）对本地模拟网关的真实输出：密码请求体是一行 `> <config-auth …><password>…`，
  回复以 `Got HTTP response: HTTP/1.1 200 OK` 开头；
- 真实网关的转接日志：每次需要批准的登录里，同一对连接从打开到隧道建立隔 12–17 秒（就是用户点批准的时间），不用批准的 Cookie 重连约 1 秒。
做法（后台服务）：看到密码请求后 3 秒内网关没回 → 状态切到"等手机批准"（掉线重连时也如此，所以 §29.1 的提醒气泡会弹）；网关一回就退出等待，
后面照常判（连上 / 被拒 / 退出）。密码提交到"Login failed"超过 20 秒 → 是批准过期（没人点），不是密码错：按 30/60/120/300 秒（±20%）
重新发起，没人理满 1 小时后每 15 分钟一次（与 Cisco 引擎 §21.19 同一规则）；瞬间的"Login failed"仍按密码错立即停下（防锁号）。
引擎自带的 120 秒批准超时在 openconnect 还在等网关时不再另起第二个登录（以前会两份并行）。
自证手段（不需要管理员权限）：转接把登录过程的"形状"写进 ~/Library/Logs/AlwaysConnect/relay.log——哪种请求、是否带密码、网关多久回、
状态码、表单的 auth id 与提示文字；不记请求头、路径、Cookie 或任何输入的值。App 的状态变化也写进同一个日志（"app state: A -> B"）。
验证级别：`scripts/approval-wait-test.sh`（真 openconnect + 模拟网关挂起/过期/拒绝四种情况，旧引擎下 6 项失败、现在全过；已进 local-checks 与 CI）；
转接日志的登录记录与不泄密由 relay harness 断言。
真实网关实测（2026-11-06 14:16，用户按要求隔十几秒才点批准）：转接日志依次为 06:16:23 "POST with the password sent"、
06:16:26 "app state: authenticating -> awaitingApproval"（3 秒后识别为等批准）、06:16:39 "POST (password) answered after 16.4s: 200 auth=success"
与 "awaitingApproval -> authenticating"、06:16:41 "-> connected"；前两次请求（账号表单）都在 0.1 秒内回。即：网关确实扣住密码的回复直到批准，识别与退出都对。
批准过期也已实测（同日 14:21，用户故意不点）：06:21:41 密码发出，3 秒后等批准；**100.6 秒**后网关回 200，内容是重新给出账号密码表单
（auth=main，"Please enter your username and password."），没有单独的"过期"字样；引擎按"提交 20 秒后才失败 = 批准过期"处理，
29 秒后（30 秒 ±20%）重新发起，手机收到第二次请求，用户点了，6.4 秒后网关回 auth=success，06:24:00 连上。即：网关的批准有效期约 100 秒，
过期不会被当成密码错而停下。

### 30.10 切换 Wi-Fi：换了出口地址要重新批准；切回时白等 20 秒（2026-11-06 实测）
用户连着自建连接，先切到手机热点，再切回公司 Wi-Fi（转接日志与每 5 秒的网络探测，含从 en0 强制直连的漏网探针）：
- 两次切换后都自动重新连上，去网关的路由跟到新路由器，漏网探针全程被挡（000）。
- 两次都要手机重新批准：openconnect 先用原会话重连，网关立刻断开连接（两次，各约 1 秒），引擎随后用密码登录。
  对照第一轮"关 Wi-Fi 再开"（回到同一网络、出口地址不变）原会话直接续上、无需批准，判断为网关按出口地址认会话——网关的规则，客户端改不了。
- 切到热点 3 秒内就发出了批准请求；切回 Wi-Fi 却用了 27 秒：切换那一刻转接新开的网关连接绑在热点的地址上，换网后这个地址已失效，
  握手永远等不到回应，白等满 20 秒超时，之后两次原会话重连被拒，才走密码登录。
修正（App 的证书转接）：监视物理网络（不含自己的隧道），一有变化就放弃所有还在握手的网关连接，openconnect 立即在新网络上重来；
另外 openconnect 已连上而网关 10 秒仍未应答就放弃（原来 20 秒，真实网关正常 1–2 秒内应答）。预计切回时也是几秒内发出批准请求。
验证级别：本机构建与全套检查；切网效果用户说小改动不必再测（需实测时看转接日志"network changed during the handshake"）。

### 30.11 批准过期后的气泡与「现在重发」（2026-11-24）

维护者觉得"没及时审批时没有一直重试"。转接日志显示重试一直在做：每次手机请求在网关等约 100 秒后过期（实测 100.5–104.2 秒），之后按 §21.19 隔 30、60、120 秒再发起，之后每次隔 300 秒，满 1 小时改为 15 分钟。误会来自气泡：过期时网关把登录表单再发一次，这个回应把气泡切到"网关已回应 / 等待连接结果"，此后整段退避等待都停在这句上，计时还在走。维护者选择保持重试节奏不变，只把气泡改清楚并加立即重发。

- 两种引擎过期时都报"手机上的批准已超时，N 秒/分钟后…"。气泡据此切成橙色时钟「手机批准已超时」，副标题倒数下一次请求（"m:ss 后自动重发"，第二次起写"第 N 次 · m:ss 后重发"），到点显示"正在重新发起…"。过期前隐藏的卡片在过期时重新出现。气泡宽 290 → 320。
- 「现在重发」：自建连接经新的 XPC 方法 `retryLoginNow`（App 侧 3 秒超时回落）让后台引擎马上发起下一次登录；Cisco 引擎在 App 内直接把计划中的重试提前。两个引擎都只在"没有登录在进行、正在等下一次重试"时接受，不会在登录进行中或已连接时再起第二个登录。自建连接用一个代次让被提前的退避计时器到点后失效，之后的退避节奏不变。

验证级别：气泡状态由 `scripts/approval-prompt-test.sh` 断言（解析两种文案、倒数、重复推送不变、下一次请求计数、隐藏后重现）；Rust 单测覆盖"只有计划中的重试可提前、手动停止和会话结束后拒绝"；离屏渲染核对气泡排版。真实网关下按钮触发的推送需实测。

## 三十一、干净卸载（2026-11-06，用户："程序里提供一个干净卸载能力，无残留"）

### 31.1 入口与选项
设置 → 通用最下面一张"卸载"卡片：[卸载…] 展开行内确认，说明会断开 VPN、恢复直连、删掉什么、要一次开机密码、不动 Cisco；
两个开关"保留账号密码（钥匙串里）""保留设置（服务器、分流名单等）"，**默认都关 = 什么都不留**（用户要求无残留；保留是给"卸了再装"的人）。
App 打不开时同样的事在终端做：`sudo bash /Applications/AlwaysConnect.app/Contents/Resources/uninstall.sh [--keep-settings] [--keep-password]`；
`--dry-run` 只列出会删什么（不需要管理员权限）。

### 31.2 留在系统里的东西（盘点）与谁来删
| 东西 | 位置 | 删法 |
|---|---|---|
| 封网、路由、DNS、直连路由、pf 锚点与我们的 pf 开启引用 | 内核 / scutil State: | reset-network.sh（与"恢复网络"同一份，§24.6），加 `--keep-unloaded` 不再把后台服务装回 |
| 后台服务 | /Library/LaunchDaemons/com.alwaysconnect.app.helper.plist、/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper | launchctl bootout 后删除 |
| 随附 openconnect（root 份） | /Library/PrivilegedHelperTools/AlwaysConnect-openconnect | 删除 |
| 台账与会话：guard.json、pf-state、route-state、direct-routes、manual-disconnect、session.json（Cookie）、relay/（转接客户端私钥）、system-roots.pem、vpnc 脚本 | /Library/Application Support/AlwaysConnect | 整个目录删除（台账先由 reset 撤销） |
| 后台服务日志 | /Library/Logs/AlwaysConnect | 删除 |
| 转接日志、用户域 vpnc 脚本（测试时的回落位置） | ~/Library/Logs/AlwaysConnect、~/Library/Application Support/AlwaysConnect | 删除 |
| 缓存、HTTP 存储、窗口恢复状态 | ~/Library/Caches、HTTPStorages、WebKit、Saved Application State 下的 com.alwaysconnect.app | 有则删除 |
| 设置：服务器、分流名单、用户名（App Group 域）；窗口位置、网关地址缓存、掉线记录等（App 域） | ~/Library/Preferences/group.com.alwaysconnect.app.plist、com.alwaysconnect.app.plist | 未选保留时先 `defaults delete`（经 cfprefsd，不会被缓存写回）再删文件 |
| 离屏渲染留下的偏好（开发构建） | ~/Library/Preferences/group.com.alwaysconnect.render.plist | 删除 |
| 钥匙串密码 | 登录钥匙串，服务名 com.alwaysconnect.app（所有账号） | 未选保留时：App 里由 App 自己删（KeychainStore.deleteAll，不弹授权）；终端里用 `security delete-generic-password` |
| 开机自动打开 | SMAppService 登录项 | App 里 unregister；终端卸载做不到，App 删掉后系统登录项失效 |
| 隐私授权（快捷键用的辅助功能） | TCC | `tccutil reset All com.alwaysconnect.app` |
| 桌面"AlwaysConnect 恢复网络.command" | ~/Desktop | 内容带我们的标记行时删除，同名的别人文件不动 |
| App 本身 | 正在运行的那份 + /Applications/AlwaysConnect.app | 只删 CFBundleIdentifier 为 com.alwaysconnect.app 的包 |

不碰：Cisco Secure Client 的一切（程序、后台服务、配置、它自己的 VPN 会话）、钥匙串里公司发的证书、构建机上的开发签名身份
"AlwaysConnect Local Dev"（scripts/dev-signing-identity.sh 造的，属于构建工具不属于 App；要删在钥匙串访问里删）。
删除函数只删名字里带 AlwaysConnect 的路径，防止参数出错误删。

### 31.3 顺序（取消密码框什么都不变）
1. App 以管理员身份运行包里的 uninstall.sh `--from-app`：它只把自己和 reset-network.sh 复制到 root 专用的 /private/tmp 临时目录，
   后台起一个脱离的收尾进程就返回（App 包随后会被删，脚本不能从包里跑）。
2. 密码框通过后 App 才删钥匙串（未选保留）和登录项，然后**正常退出**：退出照常断开 VPN、放开网络、结束子进程（§21.5、§23.11）。
3. 收尾进程等 App 进程消失（最多 60 秒，超时强制结束），然后 reset-network.sh：先卸下后台服务（防它看到 App 消失又把 App 拉起来，§30.3），
   结束残留进程，撤销路由台账与直连路由、清 DNS 残留、清 pf 锚点、释放 pf 引用，验证网页能开；后台服务保持卸下。
4. 删系统文件、用户文件、设置（未选保留），最后删 App 包，发一条系统通知"AlwaysConnect 已卸载，网络已恢复直连"（网页仍打不开时换成检查 Wi-Fi 的提示），
   临时目录自删。
reset-network.sh 同批改动：默认路由走着一条**仍然活着的** utun 时不再改（我们的 openconnect 此时已结束，活着的隧道是别的 VPN，
比如用户自己开的 Cisco），只在默认路由缺失或指向已死的隧道时改回物理网卡。"恢复网络"按钮同样受益。

### 31.4 验证级别
- 脚本级断言：`scripts/uninstall-test.sh`（假文件系统，改动 Mac 的命令只记录不执行）5 个场景 80 项：终端全删、两项保留、
  从 App 启动时立即返回且等 App 退出后才动手、别人的同名 App 包与桌面文件不动、dry-run 不改任何东西；Cisco 的文件每个场景都在。
  已进 local-checks 与 CI。
- 本机只读：`uninstall.sh --dry-run` 在真实 Mac 上列出的清单与 31.2 一致。
- **需实测**（mac-proof I17）：真实卸载后上述位置全部不存在、网页直连、钥匙串无 com.alwaysconnect.app 条目、pf 锚点为空、
  `launchctl print system/com.alwaysconnect.app.helper` 不存在；收尾进程在 `do shell script` 返回后存活；通知送达；重新安装后从向导开始。
  系统设置"通知"列表里的 AlwaysConnect 条目与登录项后台记录（BTM）是否随 App 删除消失：需实测，不能用脚本删。

### 31.5 本机实测（2026-11-06 14:32）与随之修的进程匹配
用户在 App 里点卸载（选了"保留设置"）：App 退出约 1 分钟后收尾进程跑完，检查结果：App、LaunchDaemon、后台服务、随附 openconnect、
/Library/Application Support 与 /Library/Logs 下的目录、用户日志与用户域目录、渲染偏好、桌面恢复脚本全部不存在；后台服务未加载；
临时副本已自删；默认路由走 en0，网页 200。保留设置时两份偏好照留（符合选择）。钥匙串条目仍在：用户确认当时也开了"保留账号密码"，符合选择（不保留时 App 删钥匙串的效果仍**需实测**）。完成通知用户记不清是否看到：**需实测**。
实测中发现：reset-network.sh 按 `pgrep -f "<后台服务标签>"` 找进程，命令行里只要**提到**这个名字的进程（如终端里的
`launchctl print system/<标签>`）都会被 kill -9（实测把检查用的终端命令杀了）。改为只匹配真正的程序：App 按可执行文件名
`pgrep -x AlwaysConnect`，后台服务、openconnect、旧分流核心按"命令行以该程序路径开头"（`^/Library/PrivilegedHelperTools/<标签>( |$)`、
`^[^ ]*/openconnect .*alwaysconnect-vpnc\.sh`）；dev-helper.sh 的 pkill 同改。验证：用同名的真实二进制与"只提到名字"的命令行分别试，
前者命中、后者不中（脚本级）。

### 31.6 活动卸载用例核对本次开机的兜底登记

签名来宾 UNI-02 在卸载前读取已退役的 `host-network.json` 返回退出码 1，UNI-03 因此也停在卸载前置步骤。§108.5 起新的兜底登记只写生效的期限文件。活动卸载前核对本次开机的登记至少还剩 110 秒，并核对代理、出口保护和 Hysteria2 正在运行。卸载后核对兜底目录、旧版指纹、代理资源和防火墙锚点。旧版指纹的删除另有 UNI-04 的合成文件覆盖。

验证级别为签名来宾。修正前两个克隆均在旧指纹检查处中止。修正后 UNI-02 在新克隆通过活动卸载，核对了目录、进程、锚点和 HTTPS。UNI-03 在另一个克隆完成卸载和重装，SVC-01 通过。

## 三十二、开销审查：用完即还（2026-11-06，用户："开销尽量低，不要占用太多内存；用某个功能时可以有开销，用完要自动回收"）

本机测量（装在"应用程序"的版本，连着自建连接、运行约 2 小时、正有约 350 KB/s 的隧道流量；只读，`footprint`、`heap`、`top`、`sample`、`nettop`）：

| 进程 | 内存实际占用 | CPU | 每秒唤醒 |
|---|---|---|---|
| App | 44 MB（峰值 153 MB；其中在用的堆只有 16 MB，其余是释放后留下的碎片页） | 12–20 % | 约 4000 |
| 后台服务 | 约 10 MB | ≈0 | 约 18 |
| openconnect | 约 5 MB | 2–4 % | ≈0 |

App 的 CPU 来自两处（`sample` 5 秒）：
- **看不见的界面在一直重画**（主线程约 7 %）：等批准提醒气泡收起时只是把窗口移出屏幕，卡片还在，波纹与呼吸光晕是无限循环动画，
  于是整天在后台重画（窗口列表里它与面板都还在，只是不在屏幕上）。菜单栏面板同理：关上后视图仍活着，每 3 秒问一次后台服务
  "分流做了什么"，状态一变就重画一次没人看的面板。
- **证书转接逐包转发**（约 10 %，随流量增减）：UDP（DTLS）每个数据报经 Network.framework 回调、再转线程、再 `sendto` 回环；
  采样里 `sendto` 系统调用本身占了大半。这是"App 内转接"这一结构的固有成本，见 32.5。

### 32.1 界面：关上即释放
- 提醒气泡：收起（自己收、点 ×、点开面板、设置里关掉）时窗口连同 SwiftUI 视图一起释放、卡片清空；下次请求重新建。
- 菜单栏面板：关闭后释放（NSPopoverDelegate.popoverDidClose），3 秒轮询随之停止；每次打开本来就新建一份。
- 首次向导：关闭后释放（原先保留到退出，连同它每 2 秒的检查）。
- 设置窗口关闭即释放已在 §28.6 完成。

### 32.2 转接的 CSTP 分包改为线性
每读到一块（最多 64 KB）后按包切分，原先每切一包就把剩余字节整体前移一次（`removeFirst`），一块里几十个包就是几十次大拷贝；
改为用偏移量走完、最后丢一次。行为不变，relay harness 的分包用例覆盖。

### 32.3 后台服务的日志有上限
helper.log 原先只增不减（本机安装会记下每次登录的 openconnect 输出，已脱敏）。后台服务启动与每次连接时检查：超过 4 MB 只留最后
1 MB（从整行开始）。launchd 以只写追加方式打开这个文件，所以经文件路径另开只读句柄取尾部，再截断原文件写回。转接日志 relay.log
已有 1 MB 上限。卸载时整个日志目录照旧删除。

### 32.4 其他
- `geoip:cn` 不再常驻内存（约 5500 条），与网站清单一样用时读、用完丢（§27.4）。
- 后台服务的空闲检查计时器给了 3 秒容差，让系统可以合并唤醒。
- 试过但不采用：关窗后调用 `malloc_zone_pressure_relief` 归还空闲页。本机测试（分配 75 MB 小对象、留 2 % 不放）它一页也还不回来，
  系统分配器本来就会归还整页空闲的内存；剩下的是被零星存活对象钉住的碎片，只能靠"不在常驻进程里建大对象"避免——即 32.1 的做法。

### 32.5 常驻的转发逻辑迁到 Rust（用户 2026-11-06 决定：能迁的都迁）
用户补充（2026-11-06）：之前的约定是常驻逻辑用 Rust、界面用 Swift（本文开头"核心用 Rust，Swift 只做壳"）。现状不符：
证书转接（App 内，含 UDP 数据报转发）、DNS 转发器、openconnect 编排、网络闸门都是 Swift。开销最大的正是转接的逐包转发。
建议分批：① UDP（DTLS）数据报转发移进 Rust（纯字节转发，不涉证书，一个线程用 kqueue 批量收发，预期唤醒与 CPU 明显下降），
App 首次链接 Rust 静态库；② DNS 转发器移进 Rust（后台服务已链接 Rust 核）；③ TLS 一侧因要用钥匙串里不可导出的私钥签名，
仍需 Swift/Security.framework 完成握手，评估后再定。每批都要真实网关实测（需用户在场），改动涉及其他 Thread 负责的模块时先协调。
App 侧受保护登录"后台服务不回答时重试两次"的计数与延时（HelperClient，§69.10）已迁入 Rust（`core/src/protected_login.rs`，§100.2）。

待迁：App 侧查服务器地址的状态（`prepareGatewayWhileDirect` 一组：空闲、检查、准备、暂未确认可直连之间的转换与重查条件，§68.5）仍在 Swift，2026-12-13 登记，迁入 Rust 的登录编排。
Cisco 的体检判定和局域网检查已移入 Rust，Swift 只保留按需采集和结果展示（§九十二）。

验证级别：32.1–32.4 本机构建与全套检查（local-checks 全部 PASS）；日志截断用临时程序在追加方式打开的文件上验证（超限后只留尾部、
后续写入接在其后）。改后的实际占用与 CPU 需装上新版后复测（`footprint <pid>`、`top -stats cpu,idlew`）：需实测。

### 32.6 迁移：DNS 转发器改用 Rust（2026-11-06，用户："把能迁移的都迁移到 rust……后续不要再犯，不要劣化"）
原 Sources/Helper/DNSForwarder.swift 的全部逻辑（监听 127.0.0.1:53 的 UDP/TCP、名单匹配含 domain/full/keyword/regexp/ipcidr、
本地 DNS 经物理网卡绑定发问、隧道 DNS 逐个 UDP 后 TCP、截断改 TCP、AAAA/HTTPS 置空、"地址 → 域名"记忆上限 4096）移到
`core/src/dns_forwarder.rs`，经 C ABI（`ac_dns_*`）由后台服务调用；Swift 只剩同名的薄壳，接口不变，编排（CLIOrchestrator）不用改。
行为保持：直连名单的地址先交给 onDirect（加主机路由、写网络闸门的直连表，同步返回）再把答复交给系统——harness 用事件顺序断言。
Swift 侧的 onDirect 闭包交给 Rust 时被保留，直到最后一个在途查询结束才释放（壳先走也不会悬空）。
线程：一个线程用 poll 同时等 UDP、TCP 与停止管道，醒来一次处理完所有就绪的查询；查询交给常驻 30 秒的小栈工作线程，同时最多 64 个
（原来 GCD 并发队列不设上限）。依赖：socket2（绑网卡、连接超时、SO_NOSIGPIPE）、libc、regex-lite（无 Unicode 表的小正则）。
对比（同一台 Mac，回环假上游，3000 次查询含名单内外各半、3000 条名单）：每次查询整进程 CPU 97 → 96 µs、耗时 157 → 156 µs；
压测后多占内存 1.6 → 1.5 MB；空闲时 1 个等待线程、无定时唤醒。
验证级别：Rust 单测（名单规则、报文、整环：先路由后答复、AAAA/HTTPS 置空、换上游、截断转 TCP、TCP 客户端、geoip、停止即释放端口）；
dns-forwarder harness 经 Swift 壳全过；session harness 与 local-checks 全过。真实网关下的分流需装新版后实测。

### 32.7 迁移：证书转接的明文处理与 DTLS 通道改用 Rust
App 里的证书转接只留下必须用苹果框架的部分：钥匙串身份、两段 TLS（Network.framework）、本机监听与换网络监视、20 秒握手超时与
"网关不应答换地址"（onGatewayUnreachable，按连接结果计数）。每对连接的明文处理交给 `core/src/relay.rs` 的 Stream（`ac_relay_*`）：
请求透传与 CONNECT 识别（去掉 PSK-NEGOTIATE）、CONNECT 应答 200 后改写 X-DTLS-Port 并开 UDP 通道、之后两个方向按整包切分
（App 仍是一包一次 TLS 写入）、登录形状记录（§30.9 的 relay.log 行原样保留）、关闭时的计数；网关地址选择（§30.6 pick）也在 Rust。
DTLS 数据报转发（原 Network.framework 的 NWConnection 每包一次回调 + 线程切换）改为 Rust 一个线程 poll 本机口、网关口与停止管道，
醒来一次收发完所有就绪的数据报。网关口绑定到 TLS 那条连接所用的网卡（由它的本机地址查出，查不到就用它报告的网卡名；都没有则
不开 UDP 通道、openconnect 留在 TLS 上，并在 relay.log 写明），所以与原来一样绝不经隧道（§23.6）。relay.log 的
"udp channel to gateway ready" 行保留（accept-check 依赖），现在附带网卡名。App 首次链接 Rust 静态库（project.yml、build-local.sh）。
对比（回环，10 万个 1200 字节数据报经转接往返，窗口 32，整进程 CPU 含收发两端）：每个往返 88–93 → 69–70 µs，转接自身的内存
增量 1.6 MB → 0.16 MB，吞吐持平（约 32 MB/s 每向）。
验证级别：Rust 单测（CSTP 分包、请求透传与 CONNECT、头部逐字节改写、登录记录、地址选择、CONNECT→UDP 通道整环收发）；
relay harness 全过（逐包 TLS 记录、DTLS 端口改写与两向数据报、本机双向认证、引擎经转接登录与 Cookie 复用、登录记录不泄密）；
local-checks 全过。真实网关下的 DTLS、换网络与实际 CPU 需装新版后实测（mac-proof I18）。

### 32.8 迁移清单（还在 Swift 的常驻逻辑，按批迁）
已迁：DNS 转发器（32.6）、转接明文与 DTLS（32.7）、连接页与转接日志（32.9）、路由台账（32.10）、Cisco 引擎（32.11）、网络闸门与 Cisco 断线保护（32.12）、openconnect 编排（32.13）。
第二轮（32.15）：设置窗口独立进程、轮询改事件。仍在 Swift、可再评估的：后台服务的会话管理（HelperSession：XPC 接口背后的引擎替换与整体释放决策）、App 的 HelperClient
（状态映射、掉线记录、网络变化推送），它们与 XPC/界面交织，迁移前先拆出纯逻辑。界面、XPC、钥匙串、Security/Network.framework 外壳按 AGENTS.md 留在 Swift。
代理编辑与配置导入共用的 `ProxyLink.parse` 已迁入 Rust（§96.5）。解析只在用户输入或导入时运行，Swift 负责显示。

### 32.9 迁移：连接页的列举与分类、转接日志的写入改用 Rust
- 连接页（§28.7）：lsof 输出解析、每个远端地址的内核路由查询（路由套接字 RTM_GET，原样移植）、走向与原因分类、所在网段判断、
  输出 App 读的 ConnectionRow JSON，都在 `core/src/connections.rs`（`ac_connections_json`）；域名直接读 Rust 转发器的记忆。
  Swift 的 Connections 只剩调用壳。只在连接页打开时运行，调用之间不留任何东西。
- 转接日志（relay.log）：写文件、1 MB 上限、时间戳、harness 改写路径（ALWAYSCONNECT_RELAY_LOG）在 `core/src/relay_log.rs`；
  转接的 Rust 部分直接写，App 其余地方经 `ac_relay_log`。
验证级别：Rust 单测（分类七种情形、lsof 字段解析含 IPv6 跳过、JSON 转义、内核路由查询 lo0 与 500 次耗时、时间戳）；
connections harness（本机真实列举能按 ConnectionRow 解码、全部有走向、500 次路由查询 6 ms）；relay harness 的登录记录检查经新写入器通过；
local-checks 全过。root 下的全量列举需装新版后实测。

### 32.10 迁移：路由台账改用 Rust
直连路由的台账与操作（先记账再加路由、主机路由已存在则 change、已存在的网段路由不是我们的就不碰也不记、换网络时全部改指新网关、
中途删除、断开时全部撤销、后台服务启动时只撤销本次开机的台账、删网段路由后若 Mac 已在该网段则把系统的网卡路由补回）、
哪些网段需要经物理网关（§28.5、§30.2）、Mac 所在的 en* 网段，都在 `core/src/direct_routes.rs`（`ac_routes_*`），
仍经 /sbin/route 执行，命令与原来逐条一致。Swift 的 DirectRoutes 只剩同名薄壳；读 configd 的物理网关与本地 DNS
（SystemConfiguration）留在 Swift。
验证级别：Rust 单测（台账先写、去重、无效网关不加、删除与全部撤销、本次开机才撤销与未知开机作废、网段选择两组用例）；
session harness（台账撤销与网段选择，经 Swift 壳）与 local-checks 全过。真实路由的增删需装新版后实测（mac-proof I18 的分流部分）。

### 32.11 迁移：Cisco 引擎改用 Rust
Cisco 引擎（§二十一）的全部逻辑移到 `core/src/cisco.rs`：执行 Cisco 命令行（stdout/stderr 合流、逐行回调含不带换行的提示、
超时 SIGTERM、命令行退出即结束而不等它留下的子进程）、解析 state/stats/error、登录、两套退避（1/2/5/10/30 秒；推送过手机后
30 秒/1/2/5 分钟，一小时无人批准后每 15 分钟）、"Login failed" 且距密码提交足够久 = 批准过期并重新发起，否则与 "Login error"
一样按被拒处理、不自动重试（防锁号）、每 4 秒看 Cisco 状态（掉线拦截再重登，Cisco 自己重连时只拦截）、拦截指令与网关地址集合、
只管理 App 自己发起的会话。一个引擎线程按"下一次检查或重试"的时刻等通道，空闲不唤醒。
Swift 的 CiscoEngine 只剩外壳：钥匙串取密码、读 Cisco 配置文件里的网关、让 Cisco 窗口程序退出（AppKit）、"由 App 管理"标记写入
UserDefaults、回调转到主线程。顺带省开销：查默认路由所在网卡改为路由套接字精确查询默认路由（与 `route -n get default` 同答案，
单测对照），经 Cisco 连着时每 4 秒少起一个进程。
验证级别：Rust 单测（解析、逐行与提示、超时）；Cisco 引擎 harness 9 个场景经 Swift 外壳全过（连接、掉线重登、手动断开、被拒不重试、
暂时失败重试、批准过期重发、接管已连接会话与不接管别人的会话）；local-checks 全过。真实 Cisco 会话需实测（mac-proof H 节复测）。

### 32.12 迁移：网络闸门与断线保护（Cisco 用）改用 Rust
网络闸门（§25.2、§25.8、§30.1）整体移到 `core/src/network_guard.rs`：持有者与"被替换的引擎失效"、guard.json（字段与 Swift 版逐字相同，
新旧版本在同一次开机里互相接得上，旧记录缺字段照样能读）、pf 开启引用（`pfctl -E` 的 token，`-X` 归还）、同一次开机重启后接管
（一律先换成封网集）、别的开机留下的记录作废且绝不封网、没有 App 时最多保持宽限期（默认 120 秒）后整体释放并记下原因、
直连地址表 `<ac_direct>`（加入后才返回，重载规则后补回），以及全部 pfctl 调用（命令行与原来逐字一致）。pf 仍只有这一个写入点。

首连查找的截止由闸门独立执行（§六十八）。只有当前没有会话或待执行截止、持有记录不存在，且读回本项目锚点及子锚点均为空，
才接受连接入口提交的单调时钟截止，预算最多 3 秒。每次许可使用独立的随机编号，后台服务重启后，先前的回执无法提交为新请求的结果。超时和在途完成共用闸门的锁，两条路径都先装空地址拦截，再核对规则、
调用链及旧连接状态。只有有效凭证在截止前完成并通过核验，才可替换为含已验证网关地址的规则。恢复直连撤销截止和规则，
取消凭证或切换持有代次则使旧凭证失效。装载或核验失败时，后台最多再尝试两次空地址规则，并报告保护未确认。
夹具覆盖规则顺序、旧状态、超时、重试和取消，真实 PF 的生效时延仍需现场验证。
同一套模拟后台服务在规则已核验、没有待执行截止时，改前和改后物理内存为 2016 和 1952 KiB，CPU 均为 0.0%，每秒空闲唤醒为 1 和 0，
各取四个一秒稳态样本。此对照测量后台服务的空闲开销，截止期间及真实 Mac 开销待现场核对。

Cisco 的断线保护（KillSwitch）移到 `core/src/kill_switch.rs`：连上 = 放行物理出口，断线 = 封网加放行 DNS，连上期间每 2 秒看隧道网卡
还在不在、不在就自己封网；查往网关的物理网卡改用路由套接字（原来每次起一个 route 进程）。Swift 侧只剩同名外壳，
KillSwitch 的请求仍按到达顺序串行执行（断开前排队的设置不会落在断开之后）。依赖增加 serde/serde_json（读写 guard.json）。
验证级别：Rust 单测（Swift 写的旧记录可读、序列化字段名、token 解析）；session harness 24 个场景全过（用记录 pfctl 调用的替身：
封网/放行顺序、引用归还、宽限到期与取消、同次开机接管、别次开机作废、旧版 pf-state、直连表、被替换引擎失效、断线保护开关等）；
local-checks 全过。真实 pf 需装新版后实测。

### 32.13 迁移：openconnect 编排改用 Rust
自建连接的引擎（原 CLIOrchestrator 的全部逻辑）移到 `core/src/oc_engine.rs`，会话驱动（core/src/session.rs）在引擎里直接调用，
不再经 C ABI 绕一圈：启动 openconnect（参数、环境变量、手动断开标记文件、先 Cookie 后密码、Cookie 被拒只回落密码一次）、
读两路输出（逐行、脱敏后进 40 行尾巴、调试时写 stderr）、取 Cookie（只认 CSTP CONNECT 请求头）、vpnc-script 钩子
（connect / attempt-reconnect / reconnect）、等批准（密码发出后 3 秒没回音 = 等手机；"Login failed" 在 20 秒以上 = 批准过期，
30 秒/1/2/5 分钟后重新发起，一小时后每 15 分钟；否则 = 被拒，停、不重试）、子进程退出分类、掉线后先重载封网集再重连、
断线保护关时把本地网络还回去、接管已持有的封网集并放行自己的网关、手动停止（SIGTERM 注销会话，替换引擎用 SIGHUP 不注销，
8 秒不退就 SIGKILL）、分流的转发器与直连路由（直接用 Rust 的转发器、路由台账与网络闸门）、每 5 秒跟随物理网络。
Swift 的 CLIOrchestrator 只剩同名外壳：把配置交给 Rust，提供要用苹果框架的三样（configd 读物理网关与本地 DNS、系统根证书），
把状态、终止与"停止完成"回调转给后台服务。回调期间服务读引擎状态读的是事先发布的快照，不等引擎的锁（第一次接线时这里死锁过，
session harness 抓到）。子进程一律以默认信号处置、不屏蔽任何信号启动（Foundation 的 Process 原本如此；后台服务自己忽略 SIGTERM，
不重置的话 openconnect 会无视用户的断开，脚本也无法捕获 SIGHUP——session harness 的"换中继不注销"场景抓到）。
对比（run-once 驱动假 openconnect 保持隧道，10 秒）：后台服务内存占用 2400 → 2432 KB，CPU 0.0 → 0.0，每秒唤醒 0 → 0；
线程 4 → 7（多出的是引擎线程与两条输出读取线程、一个等待退出的线程，都在阻塞等待，不唤醒）。
验证级别：Rust 单测（脱敏与取 Cookie）；session harness 24 个场景、local-checks 25 项（含 mock 网关真 openconnect 登录、掉线重连、
隧道内重连、等批准与批准过期、密码不进输出）、证书转接 harness（真 openconnect 经转接登录与 Cookie 复用）、Cisco 引擎 9 个场景全过。
真实网关、真实 pf 与路由需装新版后实测（mac-proof I18）。

### 32.14 装机实测（2026-11-06 19:37–19:45，公司 Wi-Fi，自建连接 + 分流）
新版装到"应用程序"，启动时一次管理员密码更新后台服务；第一次登录即识别"等手机批准"（批准用了 32 秒），DTLS 通道由 Rust 转发、
绑在 en0；分流按名单生效（名单里的网站经 en0 直连，其余进隧道），系统首选 DNS 是 Rust 转发器。
开销（同一台 Mac，旧版为当天早上与装机前测得）：

| | 旧版 | 新版 |
|---|---|---|
| App 内存占用 | 44 MB / 72 MB | 25 MB（几轮操作后 40 MB） |
| App 空闲每秒唤醒 | 约 4000–5000 | 约 27 |
| App 转发 1 MB 的 CPU | 约 150–230 ms | 约 38 ms |
| 带流量时 App CPU | 12–20%（约 0.7 MB/s） | 4.6%（约 1.3 MB/s） |
| 后台服务 | 约 10 MB | 15 MB，CPU 0，每 5 秒唤醒 1 次 |

行为：手动断开即直连，再连需要手机批准（断开以 SIGTERM 注销会话，§26.17 设计如此）。关开 Wi-Fi 两次，每次约 15 秒自动恢复，
但都走了全新登录、需要批准：openconnect 的原地重连被网关在 TLS 之后直接断开（relay.log "end of stream from gateway"），
随后 Cookie 也不再有效。旧版当天 16:42 在同一网络留下的日志与此逐行同形，所以这不是迁移引起的；同一测试里另一次网络切换在
4 秒内原地恢复、无需批准。网关为何拒绝原地重连（换了源地址？会话随 TCP 关闭失效？）待查，记为后续。
验证级别：本机实测（真实网关、真实 pf 与路由）。未测：Cisco 模式（用户跳过）、断线期间零泄漏（需 root 看 pf）。

### 32.15 第二轮：用完即还、少唤醒（2026-11-06，用户："尽量降低，尤其是用完后不再用的，及时回收；cpu 也优化掉；通通优化"）
实测出发点（§32.14 之后）：App 刚启动 25 MB，开过面板与设置后 40 MB，其中在用的堆只有约 14 MB——其余是界面用完留下、系统收不回的碎片；
后台服务每秒约 4 次唤醒；Cisco 模式每 4 秒起一个 `vpn` 进程。
- **设置窗口独立进程**：设置窗口改由同一程序以 `--settings` 启动的子进程显示（`SettingsProcess.swift`），关窗即 `exit`，所用内存全部归还。
  只有菜单栏 App 执行动作：设置进程把用户的操作（连接、按网站分流、断线保护、名单与网段、快捷键、提醒气泡、掉线记录、卸载后退出）
  经分布式通知交给 App（带 App 启动它时给的一次性口令，别的进程发的不认），App 把状态推回来（只在设置进程开着时推，150 ms 合并）。
  只读查询（连接页、诊断、流量）设置进程直接问后台服务，答完立即断开——否则 App 崩溃后，后台服务会因为"还有客户端"而不开始
  2 分钟宽限，违反"崩溃最多封网 2 分钟"。设置进程监视父进程，App 一退出（含崩溃）它即退出；它的 ⌘Q 只退出自己，绝不走"退出即断开"；
  在设置里录快捷键时，App 的全局快捷键不响应（设置进程在前台时），免得录到当前组合时把 VPN 断开或连上。
- **Cisco 引擎按需创建**：自建连接模式下不再有空等的 Cisco 线程（只在连接、刷新、断开时创建）。
- **轮询改为等内核通知**：后台服务跟随物理网络（原每 5 秒）、Cisco 断线保护的隧道网卡看门狗（原每 2 秒）都改为阻塞在路由套接字上，
  路由/地址/网卡一变就醒（`core/src/route_watch.rs`），兜底各 60 秒、30 秒；Cisco 状态检查在路由变化时立即做，否则每 15 秒（原 4 秒，
  每次一个 `vpn` 进程）。断线时隧道网卡消失必有路由消息，所以封网不比原来慢。
- **DTLS 转发只读就绪的套接字**：保留，但实测几乎无收益——拆分测量后每个数据报约 15 µs，几乎全在内核的回环 UDP 上，现有结构下已到底；
  再降只能让 openconnect 的 UDP 绕过转接直达网关（需要 pf 改写回环流量），风险大，不做。
验证级别：Rust 单测、Cisco 引擎 harness（9 个场景；harness 把兜底间隔设为 4 秒，假 CLI 不改路由）、session harness 24 个场景、
证书转接 harness、local-checks 25 项全过。设置进程的实际内存回收、动作转交、路由事件触发需装新版后实测。

### 32.16 装机实测第二轮与两处新发现（2026-11-06 20:25–20:33）
装上 §32.15 的版本后：设置窗口独立进程按预期工作（开着时该进程约 34 MB，关窗即连同内存一起消失）；App 空闲每秒唤醒从约 63 次降到约 1 次
（VPN 连着、流量很少时）；但主 App 仍从约 25 MB 涨到 46–55 MB。连续采样找到两个来源：
- **菜单栏面板（NSPopover）**：每次打开主 App 冲到约 160–172 MB，其中约 107 MB 是"图形"类（显存），关掉回落，每次多留几 MB 碎片。
  单独做的对照（同一份 SwiftUI 内容）：NSPopover 打开期间约 +130 MB，关掉动画也一样；无边框面板加同样的毛玻璃背景 +7 MB。
  所以面板改为自绘的无边框面板（MenuPanel：毛玻璃、圆角，图标正下方，点外面/Esc 关闭，成为关键窗口，内容变化时顶边不动），关上即释放。
  早上看到的"峰值 153 MB"即来自此处。
- **管理员 AppleScript**：更新后台服务、强制恢复、恢复网络时在 App 里执行 `NSAppleScript`，AppleScript 运行时一经载入就常驻约 15 MB（实测）。
  改为在一次性的子进程里执行（同一个 App 程序加 `--admin-script`，密码框仍显示 AlwaysConnect；脚本从标准输入读、结果一行 JSON 写回、随即退出）。
  卸载本就在设置进程里执行，随它退出。
验证级别：对照实验为本机测量；子进程模式本机试跑（成功与报错两种返回）；local-checks 全过。面板换窗后的实际内存与交互需装新版后实测。
修正（同日，用户截图）：设置进程打开"诊断"页时偶尔把我们自己的隧道（utun6）和 DNS 转发器（53 端口）报成"另一个 VPN / Clash"。原因是设置进程
刚启动时状态还是默认的"未连接"，页面在 App 推来状态之前就做了检查。现在设置窗口等 App 的状态到了再打开（最多等 1.5 秒），诊断页在状态变化时
重新检查。验证级别：本机构建与 local-checks；真实表现需装新版后看。

### 32.17 修正：从 Cisco 切回自建连接时的竞态（2026-11-06，用户报告"开关分流后有一次没连上"，面板留红字"pf 兜底未生效"）
日志还原：Cisco 已连上；用户打开"按网站分流"→ App 要求 Cisco 断开，随即起自建连接，自建连接先把 Cisco 断掉（路由变化）。
Cisco 引擎此刻正在做状态检查（§32.15 起路由一变就立即查），排在它后面的"断开"还没处理，于是把"Cisco 已断开"当成掉线：
请求封网（Cisco 已断，没有隧道网卡，后台服务拒绝并回"pf 兜底未生效：缺少隧道接口或网关 IP"），几秒后处理到"断开"，
其收尾又让后台服务整体断开——把刚起来、正等手机批准的自建连接一并结束。这个竞态原来就有（4 秒一查也会撞上，概率小），路由事件让它必现。
修正：Cisco 引擎在用户已要求断开后不再把"断开"当掉线（检查前后都看断开标记）；切到自建连接后，Cisco 引擎迟到的状态、终止、封网请求一律不理，
封网请求迟到的回复不再留下红字；Cisco 断开收尾若发现已切到自建连接，只撤 Cisco 自己的封网，不再整体断开。
验证级别：Cisco 引擎 harness 9 个场景、local-checks 25 项；真实切换需装新版后复测（关、开"按网站分流"各一次）。
实测（同日 21:47–21:50，装上修正版后）：用户先关分流（经 Cisco 连上），再开分流两次；两次都是 Cisco 正常断开（没有当成掉线、没有封网请求、没有红字），
自建连接几秒内连上。此时 App 30 MB、峰值 31 MB。另：连接页在经 Cisco 时只显示 IP 是设计如此（域名来自自建连接的 DNS 转发器；经 Cisco 时
DNS 归 Cisco，我们不插手，§二十二）。


## 三十三、检查更新（2026-11-06，用户："检测更新能力，联动到 github 的 release 版本上，如果有新版就提示用户更新，手动即可"）

### 33.1 用户选定
- 预发布版本也提示（GitHub 上标成 Pre-release 的照样算；草稿永远不算）。
- 自动检查一直开着，不给开关。
- 有新版只在菜单栏面板里提示，不发系统通知。
- 只提示，不下载、不安装：点"查看"用浏览器打开那个版本的 Release 页面，下载与替换由用户手动完成。
  （2026-11-06 改：用户要求"尽量方便安装与使用"后，提示里加了需要用户点击并确认的 [更新]，见 §35.4；自动检查本身仍然不下载任何东西。）

### 33.2 何时检查、开销
- 没有计时器。App 启动 30 秒后、每次打开菜单栏面板时问一次"到时间了吗"：上次成功后满 24 小时、上次失败（网络不通、
  拿到的不是发布列表）后满 1 小时才真的发请求。所以一天最多一次请求，App 常驻期间不唤醒、不轮询。
- 设置 → 通用 → 版本 里的"检查更新"立即查一次（这一次在设置进程里执行，§32.15）。结果写进 App 自己的偏好
  （updateLastAttempt / updateLastSuccess / updateLastFailed / updateFound / updateSkippedVersion），菜单栏 App 下次开面板时读到，
  两个进程之间不需要新的消息。
- 请求：`GET https://api.github.com/repos/weiazm/always-connect/releases?per_page=20`（地址在 Info.plist 的 `AlwaysConnectReleasesAPI`，
  fork 改这一处即可；`ALWAYSCONNECT_UPDATE_URL` 环境变量只给 harness 用）。临时会话（ephemeral，无缓存、无 cookie），
  一次回答后即作废，不留连接池；只保存找到的那一个版本的标签、页面地址、是否预发布三项，不缓存发布列表与说明。
- 未登录访问 GitHub API 每个 IP 每小时 60 次，远够用。断线保护封网期间请求失败，按失败处理，一小时后再试。
- 仓库为私有时 API 回 404（JSON 对象而不是列表），按"拿到的不是发布列表"处理：自动检查静默，手动检查显示"暂时无法检查"。
  所以本功能在仓库公开之后才真正起作用。

### 33.3 判断逻辑在 Rust（core/src/update_check.rs，`ac_update_decide`）
- 输入：本 App 版本（CFBundleShortVersionString）、发布列表原文、用户跳过的版本。输出 JSON：
  `newer`（版本、标签、页面、是否预发布）/ `skipped` / `current` / `unreadable`。
- 版本：去掉开头的 v/V，`+` 之后的构建信息不参与比较；主体按点分数字逐段比较（`1.2` 等于 `1.2.0`，`0.10.0` 大于 `0.9.0`）；
  带 `-` 后缀的预发布低于同号正式版，后缀按 SemVer §11 比较（数字段按数值，数字段低于字母段，段少的低）。解析不了的标签忽略。
- 从未标为草稿的发布里取版本最高的一个；不高于本 App 即 `current`；正是用户跳过的那个即 `skipped`（更高的新版出来照常提示）。
- 页面地址必须以 `https://github.com/` 开头，否则当作没有这个发布（App 只往浏览器里开 GitHub 的页面）。
- 面板每次显示前，把保存的那个版本连同当前版本、跳过记录再交给核心判断一次：装上新版后或在另一个进程里点了"跳过"，提示自然消失。
- Swift 侧（Sources/App/UpdateChecker.swift）只发请求、调核心、存结果、开浏览器；界面在 Sources/App/UpdateViews.swift。

### 33.4 提示与更新步骤（UI-DESIGN §四、§五；更新方式已由 §35.4 取代，下面是最初的手动步骤）
- 面板底部工具行上方：一行"有新版本 x.y.z（预发布）[跳过] [查看]"，下面一行灰字简述步骤 + "复制命令"。
- 设置 → 通用 → 版本：当前版本 + [检查更新] 与结果；有新版时显示"跳过这个版本 / 打开发布页"、完整步骤与可复制的命令。
- 步骤：下载 zip 解压 → 面板里"退出" → 把新 App 拖进"应用程序"替换 → 第一次打开前执行
  `xattr -dr com.apple.quarantine /Applications/AlwaysConnect.app`（没有开发者签名与公证，不执行会被 Gatekeeper 拦下；
  也可以被拦后到"系统设置 → 隐私与安全性"点"仍要打开"，新版 macOS 已不能用右键打开绕过）。
  新版第一次打开若后台服务也旧了，照常弹一次管理员密码框一起更新（§30.5）。

### 33.5 发布约定
- Release 的标签必须是 `v` + Info.plist 的 CFBundleShortVersionString，否则新版装上后仍会提示"有新版"。
  `scripts/package-release.sh v<版本>` 先核对两者，再以固定的自签名身份（§35.5，原为 ad-hoc）构建并打出 `AlwaysConnect-<版本>-macos-<arch>.zip` 与 `.sha256`；
  创建 Release 自 §47 起由版本标签触发 CI；普通 push 不发版。是否发布仍由维护者选择推送标签。

### 33.6 卸载
- 新增的只是 App 自己偏好域里的几个键，`uninstall.sh` 删除该偏好域时一并清掉（勾"保留设置"时随设置保留）；
  临时会话不在磁盘上留下 HTTPStorages。无需改 uninstall.sh。

### 33.7 验证级别
- Rust 单测（版本解析与排序、预发布、草稿、跳过、私有仓库的 404 对象、非 GitHub 页面）。
- CI harness `scripts/update-check-test.sh`（已加入 local-checks 与 CI macOS）：App 的 UpdateChecker 对本机假服务器，
  覆盖新预发布、一天内不重复请求、404 与连不上时保留上次结果、失败一小时后重试、跳过、更高版本重新提示、装上新版后提示消失。
- 需实测：仓库公开后真实 GitHub 的回答、面板提示条与设置页的实际外观、点"查看"打开浏览器。
## 三十四、许可证、商标与使用定位（2026-11-06，用户："风险我们解决下，尽量规避"）

背景：用户问开源有没有法规风险，随后决定暂不开源，并要求把能用代码和文档规避的风险都处理掉。
本节只管代码与文档能解决的部分；单位政策是否允许、代码归属（职务作品）由用户自己向单位确认，不在仓库里下结论。

### 34.1 随包第三方组件（验证级别：脚本级断言 + 本机构建产物检查）

- 清单：`THIRD_PARTY_NOTICES.md`。随 App 分发的有三类：OpenConnect 与它加载的 12 个库（LGPL-2.1 / LGPL-3.0 或 GPL-2.0
  双许可 / BSD-3 / 公有领域）、静态链接进 `libalwaysconnect_core.a` 的 9 个 Rust crate（均取 MIT 选项）、分流数据
  （v2fly/domain-list-community，MIT；APNIC 公开分配统计）。没有第三方 Swift 包；系统库与 Cisco 不随包分发。
- App 的 Resources 里放 `THIRD_PARTY_NOTICES.md`、`RESPONSIBLE-USE.md`、`LICENSE.txt`、`third_party/`（Rust crate 声明、
  Apache-2.0 / LGPL / GPL 全文、v2fly 的 MIT 声明），由 build-local.sh 复制；local-checks 的 `app-notices` 检查它们在产物里。
- `third_party/rust-crates.txt` 由 `scripts/make-rust-notices.sh` 从 Cargo.lock 的运行时依赖生成（过程宏及其依赖只在编译期运行，
  不进产物，不列）；`--check` 进了 local-checks 与 CI，改依赖忘了重新生成会失败。
  为此 `core/Cargo.lock` 改为进仓库（原先被 .gitignore 忽略，CI 每次重新解析版本，随包 crate 的版本与声明就对不上）。
- 修正：`core/Cargo.toml` 的 license 原写 GPL-3.0-or-later，与仓库 LICENSE（MIT）矛盾，改为 MIT。

### 34.2 LGPL：对应源码与可替换（脚本级；下载与校验本机实跑过 openconnect、libunistring 两个包）

- `bundle-openconnect.sh` 额外写出 `openconnect/SOURCES`：每个库的上游源码包地址、SHA-256，以及 Homebrew 打的补丁地址。
  地址取自 `brew info --json=v2`；若构建机装的版本落后于当前 formula（实际遇到 libunistring 1.4.2 vs 1.5），地址换成已装版本、
  校验值记 `-` 并在构建日志里警告，提示构建机 `brew upgrade`。
- `scripts/fetch-third-party-sources.sh <目录>` 按 SOURCES 下载并校验；GNU 的镜像跳转偶尔给出不通的镜像（实测卡住），
  失败时回落到 ftp.gnu.org，单个下载有超时。把 App 交给别人的人附上这些源码包或在同一位置提供下载。
- 补齐许可证正文：Homebrew 对 gnutls、nettle、gettext、libtasn1 只装了 GPL 正文或缺 LGPL 正文，现在 `openconnect/licenses/`
  另放 LGPL-2.1、LGPL-3.0、GPL-2.0、GPL-3.0 全文（仓库 `third_party/licenses/`）。
- 可替换：App 独立运行 `bin/openconnect`，它经 `@loader_path` 加载 `lib/`。从源码构建时可用自有证书签名，替换同名兼容组件，再用该证书重签组件和 App。后台服务及其启动的组件需要使用同一张证书（§104）。随包的 `openconnect/README-LGPL.txt` 给出构建、签名和终端安装步骤。替换后的实际连接需实测。
- 更正 README 旧说法："OpenConnect CLI 是 GPL"不对，openconnect 整个项目是 LGPL-2.1。

### 34.3 定位与示例（界面改动，见 UI-DESIGN；验证级别：编译 + ListRulesTest）

- README 开头加"定位"：只是客户端，连接所在单位授权的企业 VPN；不运营、不提供、不内置任何服务器、代理或线路，不提供跨境访问。
- 分流示例改为中性、与工作相关的写法（example.com、geosite:apple/microsoft/github、apple@cn、网段）；不再举地区、视频站、流媒体
  的例子，不再拿其他代理工具作比较。`geoip:cn` 功能不变（用户已有的名单照常生效），只是不作示例、不进输入框提示。
- README 对比表的表头不再写"用 Cisco 客户端时"，避免像在贬低或冒充某个产品。

### 34.4 商标与使用责任

- `RESPONSIBLE-USE.md`：它做什么、不做什么；用户须确认单位允许、遵守单位 IT 规定与所在地法律；免责；商标声明。
- 商标声明进 README、THIRD_PARTY_NOTICES、RESPONSIBLE-USE 与设置 → 通用 → 关于 的脚注；向导欢迎页加一行"请只连接你所在单位
  授权你使用的 VPN……与 Cisco 没有关联"，副标题不再写"替代 Cisco 客户端"。
- 设置 → 通用 新增"关于"（版本号在 §33 的"版本"卡里）：[使用须知]、[许可证与第三方声明]（用默认程序打开 Resources 里的文件，App 不常驻任何内容）。
- 图标（验证级别：离屏渲染核对）：菜单栏与 App 图标的地球改为原创造型。给用户看了四版全新设计后，用户要求保持整体风格：
  外圈、配色、玻璃底、锁与状态角标不变，圈里是普通地球仪的倾斜经纬线（赤道 + 经线两个椭圆，斜 24°，已连接时经线变绿）。用户指出第一版绿线在外圈处被硬切、
  边缘不自然，改为先画经纬线再画外圈，两端收进外圈底下。AppIcon.icns 用 make-app-icon 重新生成；README 截图用示例数据离屏重渲。
  装到本机需等用户说"装"并先问 Coordinator（共享 Mac）。

## 三十五、没有开发者账号时的安装与更新（2026-11-06，用户："不买开发者账号，你尽量优化下方便安装与使用"）

### 35.1 问题
- 发布包没有苹果开发者签名、没有公证。浏览器、聊天工具下载的文件带隔离标记（com.apple.quarantine），
  Gatekeeper 对带标记且未公证的 App 一律拦下（"无法验证开发者" / "Apple 无法检查其是否包含恶意软件"）。
- macOS 15 起"右键 → 打开"不再能绕过，只能被拦一次后到"系统设置 → 隐私与安全性"点"仍要打开"，或在终端去掉标记。
- 没有隔离标记的 App 不经 Gatekeeper 评估，只要签名完整（ad-hoc 或自签都可以）就能运行。curl 下载不加隔离标记。

### 35.2 一行命令安装（install.sh，仓库根目录）
- `curl -fsSL https://raw.githubusercontent.com/weiazm/always-connect/main/install.sh | bash`；首次安装与更新是同一条命令。
  地址按仓库公开后设计，私有期间 raw 与 API 都回 404，脚本报"没有返回发布列表"后停止，不动已装的 App。
- 选版本：GitHub 发布列表（新的在前）里第一个不是草稿、且带本机架构 zip 与其 .sha256 的发布；预发布也算，与检查更新一致。
  `--version v<版本>` 指定。架构按硬件判断（Rosetta 下的 shell 也装 arm64）。只用每台 Mac 都有的工具：
  发布列表用 JavaScript for Automation（osascript）解析，不依赖 python3 / jq。
- 校验：下载地址必须以 `https://github.com/` 开头；sha256 与 .sha256 文件一致；解出的包必须是 com.alwaysconnect.app、
  `codesign --verify --strict` 通过、LSMinimumSystemVersion 不高于本机。任一不符即停止，已装的 App 不动。
- 已在运行的那份：先告诉用户"会断开 VPN，新版打开后自动重连"，从终端（/dev/tty）问一次（`--yes` 跳过；没有终端且没给 `--yes` 时拒绝）；
  再用正常退出（`tell application id … to quit`，等同面板里点"退出"：断开 VPN、恢复直连，§21.5）。设置窗口是同一 App 的第二个进程，
  可能先接到退出请求，所以每 2 秒再请求一次，最多一分钟。绝不强杀：被杀的 App 会让网络闸门按崩溃处理、封网最多两分钟（§25.2）。
  一分钟内没退出就停下，请用户在面板里点"退出"后重跑。
- 替换：旧版先移到临时目录，新版用 ditto 放进去，去掉隔离标记，再验一次签名，通过后才删旧版；中途任何失败（含 Ctrl-C）
  都把旧版放回，并在它原本在运行时重新打开它。"应用程序"不可写（非管理员）时说明原因后用 sudo。最后打开 App。
- 整个脚本包在一个 `{ … }` 里：`curl | bash` 时脚本从标准输入来，bash 必须先读完全部再执行，免得某条命令吃掉后面的脚本。
  bash 3.2 在"变量未定义"中止时 EXIT 陷阱里的 `$?` 是 0，所以只有走到末尾才算成功。
- 不写系统里的任何其他东西（临时目录用完即删），uninstall.sh 不需改。

### 35.3 验证级别
- CI harness `scripts/install-test.sh`（已加入 local-checks 与 CI macOS）：本机假发布服务器 + 自签的最小 App 包，
  覆盖最新版选择（跳过草稿、含预发布）、指定版本、覆盖旧版且不留残余、坏校验值、系统版本过低、不是本 App、
  下载地址不在 GitHub、版本不存在、私有仓库 404、没有发布、没有本机架构的包、列表下载失败、分两步的暂存与安装（等进程退出、
  去隔离标记、清暂存目录）、坏包、从管道读脚本、目标位置有正在运行的副本而无终端时拒绝、临时目录不残留。
- 需实测：仓库公开后真实 GitHub 下载；正在运行的 App 被正常退出（含设置窗口开着时）、替换后自动打开与重连；非管理员账户走 sudo。

### 35.4 App 里一键更新（面板 [更新]、设置 → 通用 → 版本 [立即更新]）
- 用同一个 install.sh（打进 App 的 Resources），分两半：
  ① App 照常运行，后台跑 `install.sh --version <标签> --app <本 App 路径> --stage <暂存目录>`：下载、校验（同 §35.2）并解到
  `~/Library/Caches/com.alwaysconnect.app/update-<随机>`，输出 `STAGED <路径>`。失败时什么都没动，面板橙字显示脚本的"错误："那一行，删掉暂存目录。
  ② 成功后启动 `install.sh --from <暂存的 App> --app <本 App 路径> --wait-pid <本进程> --yes`，经一层立即退出的 shell 放到后台
  （`nohup … &`），使它的父进程变成 launchd：App 退出时会结束自己的全部子进程（§23.11），更新脚本不能是其中之一。
  然后 App 正常退出（等同点"退出"：断开 VPN、恢复直连）。脚本等本进程结束（最多一分钟）、替换、去隔离标记、删暂存目录、打开新版；
  任何一步失败都放回旧版并重新打开它。输出写 `~/Library/Logs/AlwaysConnect/update.log`（每次覆盖，大小有限；卸载时随目录删除）。
- 要更新的位置：本 App 所在路径；若 App 是从"下载"文件夹直接打开、被系统挪到只读的 AppTranslocation 路径运行，则装到 /Applications。
- 版本由 Rust 的判断（§33.3）选定后以 `--version` 传给脚本；脚本用 App 的发布列表地址（Info.plist，fork 自然更新自己的）。
- 设置窗口是另一个进程（§32.15）：[立即更新] 经 SettingsLink 把 `installUpdate` 交给菜单栏 App 去做，失败显示在面板上。
- 确认一次再开始：更新必然断开 VPN（退出即断开），新版打开后自动连接；openconnect 的退出会注销会话，所以可能需要再在手机上确认一次。
  新版若带新的后台服务，启动时照常弹一次管理员密码框（§30.5）。
- 不是常驻逻辑：只在用户点击后运行一次，结束即退出；不增加计时器与常驻内存（§32）。
- 验证级别：CI harness（`scripts/install-test.sh` 第 8 项）：编译 App 的 UpdateChecker 与 Rust 核心，对本机假服务器找到新版并点更新——
  坏校验值时显示原因、不退出、旧版不动、暂存目录已删；正常时调用退出，测试进程结束后脱离的另一半把版本换成新版、写日志、清暂存目录。
  需实测：真实菜单栏 App 点 [更新] 后正常退出、换版、自动打开与重连，及设置窗口里的 [立即更新]（mac-proof I20 ⑤）。

### 35.5 发布包用固定的自签名身份（不再 ad-hoc）
- ad-hoc 签名的指定要求是二进制的 cdhash，每个版本都不同：钥匙串把每个新版本当作新程序，用户每次更新后第一次连接都要再点
  "始终允许"（VPN 密码与证书私钥各一次，§21.15 是同一问题在本机重编时的表现）。
- `scripts/package-release.sh` 改用 §21.15 的自签名身份"AlwaysConnect Local Dev"签名（`RELEASE_SIGN_IDENTITY` 可换，`-` 即 ad-hoc）；
  钥匙串里没有该身份时停下并说明，打包后核对指定要求为 identifier + certificate leaf。不需要开发者账号，证书也不需要被信任：
  没有隔离标记的 App 不经 Gatekeeper，系统只校验签名完整（§35.1）。证书只有 CN，不含个人信息。
- 效果：各版本的指定要求相同，"始终允许"跨版本有效；本机自编版本与发布版本也是同一身份，来回切换不再询问。
  （2026-11-26 更正：实际不成立。没有团队标识时，钥匙串的分区按每一版的代码哈希记，每个新版本每个条目仍问一次；对策是把所有密码并成一个条目，见 §69.19。）
  所有发布必须一直用这一个身份：换身份（例如换了打包的电脑而没带走证书）会让每个用户再被问一次。
- 没有团队标识，后台服务的同团队校验与安装路径（§21.8）与 ad-hoc 时完全相同；浏览器下载 + "仍要打开"的路径也不受影响。
- 验证级别：本机打包 0.1.0，指定要求为 `identifier "com.alwaysconnect.app" and certificate leaf = H"…"`；该 zip 经本机假服务器用 install.sh
  装到临时目录，校验全部通过。钥匙串条目在两个不同版本之间不再询问，§21.15 已用探针程序实测同一机制；跨发布版本的真机确认需实测（mac-proof I20 ⑥）。

## 三十六、公开前的安全与隐私审查（2026-11-07，用户："继续推进开源事项……注意信息安全、合规、隐私、安全"；"都做吧""做干净，该删的就删"）

完整报告只留本地（含用于扫描的关键词与真实配置，不进仓库）；这里只记行为结论与仓库内的改动。

### 36.1 历史与文件（验证级别：脚本扫描 + 逐张目视）
- 按本地关键词清单（单位名与域名、网关主机与地址、内部 CA、Cisco 配置条目名、用户名、本机名）扫全部提交的补丁与提交信息：
  只有 `geosite.txt`（v2fly 公开清单）里有公开域名，其余为零；邮箱、私钥与常见令牌格式为零。历史上的全部截图与图标版本逐张看过，
  只有示例数据，PNG 元数据只有尺寸与分辨率。
- 删掉：连接页把某个具体网关端口标成"VPN"的协议标签；DESIGN 末尾残留的合并冲突标记。
- 删掉或改写（不是泄露，但不该公开）：对 Cisco 闭源安装包的研究记录（docs/research-report.md）；无开发者签名分流的一次性 PoC
  脚本、报告与交接材料（结论摘要留在 §22.3–22.14）；文档里旧图标沿革的说法（§34.4 只写现在的造型）；
  视频站、流媒体的示例与实测记录（换成示例网站）；规则测试与界面草图里的具体 AI 应用示例（换成 com.example.workapp / "工作应用"）；
  早期预置网站组的迁移代码（只用户本机用过，已迁移完）。测试夹具一律用 example 域名。

### 36.2 仓库与历史（2026-11-07，用户选定"新建干净仓库"）
- GitHub 会长期保留改写前的提交（按提交号仍能打开，短提交号也能试出来），PR 引用也会留住旧对象；只有删库或换库才彻底清掉。
  做法：新建仓库，只放一个干净的初始提交；旧仓库（含全部历史）随后删除（用户 2026-11-07："之前的都删掉"）。
  仓库名改为小写中划线 `weiazm/always-connect`（用户同日要求），安装、更新、发布列表地址随之改为新名字；
  GitHub 会把旧名字 weiazm/AlwaysConnect 重定向到新仓库（已装的旧版 App 查更新仍能找到），但新版只写新名字。
- 2026-11-07 用户要求公开并发布：仓库改为公开，首个公开版本 v0.2.0（预发布：多项本机实测仍待做，见 mac-proof）。
- 换库后其他分支迁移：`git rebase --onto <新根提交> <旧 main 尖端> <分支>`；旧历史的任何引用都不能推到新仓库。
- CI 显式 `permissions: contents: read`，同分支旧运行自动取消；只用 push 与 pull_request 触发（不用 pull_request_target），fork 的 PR
  拿不到写权限与 secrets。新增 `SECURITY.md`（私下报告）、Issue 模板（先脱敏）、`.github/dependabot.yml`（cargo 与 Actions，每月，最多 3 个）。
- 仓库设置（2026-11-07 公开后已开）：私下漏洞报告、Secret scanning 与 push protection、Dependabot alerts 与安全更新、
  main 规则集（禁止强推与删除）、外部贡献者的 fork PR 工作流需批准、Actions 只允许 GitHub 官方与已验证作者的 action、令牌默认只读。

### 36.3 加固（代码改动）
- **后台服务只认同一证书签名的 App**：原来比较双方团队标识，自签名与 ad-hoc 构建都没有团队标识，两边都空就放行，本机任何进程都能
  驱动 root 后台服务（改连别的网关、封网解封、列出全部连接）。现在 `ClientRequirement` 从后台服务自己的签名推出要求：
  有团队 = 同团队且 Apple 签发；只有证书 = `identifier "com.alwaysconnect.app" and certificate leaf = H"<自己证书的 SHA-1>"`；
  没有证书（ad-hoc）= 谁都不接受（build-local.sh 会警告，先跑 dev-signing-identity.sh）。监听时按 pid 先拒一次，
  再用 `NSXPCConnection.setCodeSigningRequirement` 让系统按审计令牌校验每条消息。
  验证级别：harness `scripts/helper-client-test.sh`（真证书签的小程序：同证书 App 通过，别的证书、别的标识、ad-hoc 都拒；
  CI 用临时钥匙串里的一次性身份）；真实 XPC 拒绝路径需实测（mac-proof I21，等用户说"装"）。
- **更新包固定签名者**：install.sh 除了签名完整，还要求 `certificate leaf` 等于已装那份的证书（更新；fork 的用户留在 fork），
  没装过时等于内置的发布证书 `RELEASE_SIGNER`。curl 限定 https（含跳转）。`package-release.sh` 核对发布证书与 RELEASE_SIGNER 一致。
  验证级别：install-test 新增 ad-hoc 发布被拒、首次安装证书不符被拒、更新以已装证书为准、http 列表被拒（CI harness）。
- **诊断包可公开**：旧版仅对已知配置做字面替换，不能覆盖未知服务器、账号或 IP；现按 §64.5 将导出文本重建为 Rust 固定分类，服务器/Group/名单只保留数量或是否设置，原始说明不导出。
  验证级别：`scripts/diagnostics-redaction-test.sh`。
- **后台服务日志默认不记 openconnect 输出**：原来所有安装都写（已遮密码，但有服务器名与用户名）；现在只有
  `sudo ALWAYSCONNECT_DEBUG_CHILD_OUTPUT=1 scripts/dev-helper.sh install` 时才写。

### 36.4 许可证
- 每次发布由 `package-release.sh` 一并生成 `AlwaysConnect-<版本>-third-party-sources.tar.gz`（按 SOURCES 下载并校验），
  与安装包放在同一个 Release 里，满足 LGPL"在同一位置提供对应源码"。
- 复核：THIRD_PARTY_NOTICES 与实际打包的 13 个库一一对应；自带的 vpnc-script 是独立实现（与 GPL 版只有两行普通判断相同）。
- 组件替换按 §34.2 的主动终端安装流程；§39.4 的 App 内管理按钮不接受修改后或 ad-hoc 重签的 App，防止用户可写包变成 root 执行入口。

### 36.5 发布包里不能有构建机的路径（2026-11-07，发布前扫描发现）
- Rust 的 panic 位置字符串带源码路径，crate 缓存在构建者家目录下（`~/.cargo/registry`），于是二进制里出现了构建机的用户名。
  build-local.sh 给 cargo 加 `--remap-path-prefix`（家目录 → `/build`，crate 缓存 → `/cargo/registry/src`）；
  package-release.sh 打包前扫描 App 里所有文件的字符串，出现家目录或 `/Users/<当前用户>` 就拒绝打包。
- 验证级别：本机打包 v0.2.0 后解包扫描：关键词清单与用户路径零命中。

### 36.6 发布构建清理 Mach-O 调试路径

从公开的 v0.2.8 ZIP 中解包后，直接扫描二进制字节，在 App 和后台服务中各发现 7 处通用 CI 工作目录路径。macOS 的 `strings -a` 没有读到这些路径。Rust 的路径重映射作用于源码位置，链接器的调试映射仍可能记录对象文件路径。

发布构建在签名前对 App、后台服务和出口保护组件运行 `strip -S`。打包脚本逐文件读取包内原始字节，发现构建目录、构建者家目录或 CI 工作路径就中止。失败时只打印包内文件名。普通本机构建保留调试符号。

第三方源码包使用固定的归档所有者，省略构建机的 macOS 文件元数据，避免在 tar 文件头写入打包账号。

验证级别为本机脚本与产物检查。v0.2.8 的两个二进制副本各从 7 处降为 0。扫描器会拒绝未处理的 v0.2.8 和嵌有当前工作目录的测试文件，两例均未输出命中的路径。

## 三十七、修正：从设置里卸载时 App 退不掉（2026-11-07，用户："我在程序里点了卸载了，为什么还会在 apps 里面出现，没有删干净吗？"）

### 37.1 现象与证据
- 用户在设置 → 通用 → 卸载… 输完密码后，"应用程序"里仍有 AlwaysConnect。卸载脚本（§31）先等 App 正常退出再删文件，
  App 一直没退，脚本等满 60 秒后强制结束它，随后照常删完（事后核对：App、后台服务、随附 openconnect、日志、设置、钥匙串密码都已删除，网络直连）。
  用户看的时候正好在这 60 秒里。
- 系统日志：设置进程把"退出"转给菜单栏 App 的同一秒，App 隐藏了菜单栏图标、停掉了证书转接（退出流程已开始），之后再无任何输出；
  设置进程（App 的子进程，退出收尾会结束它）一直活着，说明 App 停在退出中途，收尾从未执行。

### 37.2 原因
- App 对退出答 `.terminateLater`，断开 VPN 的各步回调和 15 秒兜底都是主队列上的块；AppKit 在 `terminate` 里开一个嵌套 run loop 等答复。
  嵌套 run loop 在"正在执行的主队列块"里不会再执行别的主队列块。设置进程发来的"退出"由 DistributedNotificationCenter 的
  `.main` 观察者处理（OperationQueue.main，也走主队列），于是回调、兜底都排不上，退出永远等下去。
- 一键更新（§35.4）在 `DispatchQueue.main.async` 里调用退出，App 内卸载在 `asyncAfter` 里调用，同样会卡住。面板"退出"按钮从事件处理里调用，不受影响，
  所以平时退出正常。
- 最小 App 实测：在 `DispatchQueue.main.async` 或 `OperationQueue.main` 里调用 `terminate` → 卡住；在计时器或 run loop 块里调用 → 正常退出。

### 37.3 修正
- 新增 `AppQuit`（Sources/App/AppQuit.swift）：退出一律经 `CFRunLoopPerformBlock`（全部模式）从 run loop 本身发起，不在任何主队列块里。
  设置转来的退出、App 内卸载、一键更新、面板两个退出按钮都改用它。
- 双保险：退出收尾的最终答复同样经 run loop 送达；15 秒兜底改成加在全部模式上的 run loop 计时器，即使以后又有人在主队列块里调用退出，
  最多 15 秒也会退出（不再等卸载脚本的 60 秒强杀，也不跳过正常退出的断开 VPN 步骤）。
- 顺带：两个 harness（update-check-test、install-test）用的临时偏好域，结束时连同空的 plist 文件一起删除（之前会在 ~/Library/Preferences 留下空文件）。

### 37.4 验证级别
- CI harness `scripts/quit-test.sh`（已进 local-checks 与 CI macOS）：最小 App 按 `.terminateLater` + 主队列收尾，从主队列块、OperationQueue.main、
  后台线程、直接调用四种来源经 AppQuit 退出都在 5 秒内结束；旧写法（主队列块里直接 `terminate`）仍然卡住，证明 harness 测得出这个问题。
- 需实测：真机上从设置卸载时 App 几秒内退出、通知送达（mac-proof I17）；一键更新时 App 正常退出并换版（I20）。

## 三十八、从本机 Cisco 自动导入服务器（2026-11-07，用户："希望 app 在安装时能够自动读出来 anyconnect 上已经保存的 vpn 链接地址与描述信息，然后使用时走钥匙串保存的密码或者提示用户输入"）

### 38.1 现状与缺口
- §21.13 起服务器列表在"列表为空"时从 Cisco 配置导入一次（Swift XMLParser，只取 HostName → HostAddress），之后再不看 Cisco：
  Cisco 里新增、改地址、删掉的条目都不跟；默认选按名称排第一的，而不是 Cisco 上次连的那台；Cisco 记的用户名、组不预填；
  同一条目出现在两个 profile 文件里时靠"按名称去重"碰巧没重复，手加过同一地址的服务器会和导入的并列两条。
- 本机实测（只读，结论只写形状）：Secure Client 5 的 profile 目录有 4 个 XML，HostEntry 共 5 条、去重后 4 台（一条在两个文件里重复）；
  HostAddress 都是"主机:端口"，没有 UserGroup；另有 `mgmttun/` 子目录（管理隧道，不是用户可选的服务器）。
  偏好文件 `/opt/cisco/secureclient/vpn/.anyconnect_global` 的 `DefaultHostName` 是其中一条的主机名（不带端口、不是条目名），
  `DefaultHostAddress` 是另一个主机（与任何条目都对不上），`DefaultUser`、`DefaultGroup` 为空；没有 `~/.anyconnect`。

### 38.2 做法
- 解析与合并移到 Rust（core/src/cisco_import.rs，经 `ac_cisco_sync` / `ac_cisco_snapshot` 交换 JSON）；Swift 的 CiscoProfiles 只剩路径与薄壳，
  原 XMLParser 删除，连接时的条目名 → 地址（§20.6）、Cisco 引擎的网关放行表也改用同一份解析。Cisco 的文件只读不写。
- 来源：profile 目录（`/opt/cisco/secureclient/vpn/profile`、旧版 `/opt/cisco/anyconnect/profile`）顶层的 `*.xml`，文件按名排序，同名条目先到先得；
  子目录不读。只取 HostEntry 自己的 HostName / HostAddress / UserGroup（备用服务器、负载均衡列表里的 HostAddress 是别的网关，不取）；
  没有 HostAddress 时 HostName 本身就是地址（Cisco 的 schema 如此）；有 UserGroup 且地址没有路径时拼成"地址/组"（Cisco 的组 URL，§23 的地址解析认这种写法）。
  偏好文件：Secure Client 5 的全机文件、旧 AnyConnect 的 `~/.anyconnect` 与全机文件；记着服务器的、最新写入的优先，其余字段从别的文件补。
- 合并规则（每条都有 cargo test）：
  1. 新条目加到列表末尾，带"Cisco"小标、按条目名连接（§21.13 不变）。
  2. 已导入的条目 Cisco 里改了地址就跟着改；用户改过的显示名保留。
  3. Cisco 里没了的条目不删：转成普通条目、保留最后的地址；正选着它时，选择跟着变成这个地址。Cisco 读不到或一条都没有时（没装、权限、文件损坏）一律不动。
  4. Cisco 改名（地址不变）：原条目换成新名字，位置、选择都保留，不出现一新一旧两条。
  5. 手加过同一地址的服务器（主机名大小写、`https://`、默认端口 443、末尾斜杠都视为相同）直接挂到 Cisco 条目上，不重复列出。
  6. 用户删掉的条目（或手改地址、从 Cisco 条目变成普通条目的）记进 Profile.dismissedCisco，自动同步不再加回；账号页"从 Cisco 重新导入"清掉这份记录、全部重新取。
  7. 还没选服务器（首次运行）或选的那台没了：选 Cisco 上次连的那台——按条目名、显示名或主机（偏好里带端口时连端口）匹配 `DefaultHostName`，
     它为空时用 `DefaultHostAddress`；上次连的是直接敲进 Cisco 的地址（不是任何条目）时，把它作为普通条目加进来并选上；都没有就选第一台。
  8. 老版本只存了一个服务器的配置：那台照旧放在列表最前（§21.13 不变）。
- 什么时候同步（无计时器、不监视文件，开销不变）：App 每次启动时一次（在自动连接之前）；账号页（含首次向导的账号一步）每次显示时一次，
  有变化就在列表下面一行灰字说明"已从 Cisco 同步：新增…；更新…；…已不在 Cisco 里，保留为普通服务器"；点"从 Cisco 重新导入"总会给一句结果
  （含"已和 Cisco 一致（N 台）""本机 Cisco 里没有找到保存的服务器"）。Cisco 在连接时会从网关下载更新的 profile，所以下次启动就能跟上。
- 读不到时的回退：没装 Cisco 或没有条目时列表为空，脚注提示"点「添加服务器」填网关地址"，与以前手填一致；不显示"重新导入"按钮（没有 Cisco 目录时）。
- 账号与密码：用户名、Group 在第一次保存前用 Cisco 记的 `DefaultUser`、`DefaultGroup` 预填（只填表单，不自动保存，所以首次向导照常出现）。
  密码照旧：有钥匙串密码就用（§21.12，每次运行最多读一次），没有时面板按钮写"填写账号与密码"（列表还空时仍是"填写服务器与账号"），直达账号页。

### 38.3 验证级别
- Rust 单元测试（cargo test，CI 两路）：profile 与偏好的解析（备用服务器不混入、命名空间前缀、CDATA、实体、残缺 XML）、读目录（子目录与非 XML 跳过、
  重复去重、偏好文件取舍）与上面 8 条合并规则、再同步一次无变化。夹具只用 VPN-A… 与 example.com。
- 脚本级：scripts/list-rules-test.sh 现在连同 Rust 库一起编 CiscoProfiles.swift。
- 本机只读实测：用 App 的 CiscoProfiles 与 Rust 库读本机真实 Cisco 文件：得到 4 台（5 条去重），默认选中的正是偏好里上次连接的那台，局域网偏好照常读出。
- 需实测：账号页与首次向导的实际外观（"从 Cisco 重新导入"按钮、同步说明行）、删条目后重启不回来、重新导入后回来；Cisco 下发新 profile 后重启 App 跟上（mac-proof I22）。

### 38.4 本机实测（2026-11-07，用户在场）
- 装了一份标成 0.1.99 的 main 构建（只在本机改版本号、不提交），以便测"有新版本 → 一键更新"。首次启动即从 Cisco 导入 4 台、全带 Cisco 小标，
  选中的是 Cisco 上次连的那台（读 App 自己存的设置核对，只看形状）；用户走完向导、填用户名密码后连上（自建连接 + 分流）。
- 检查更新：面板出现"有新版本 0.2.0（预发布）"；点更新后成功换成 v0.2.0。时间线（系统日志）：12:05:27 开始下载，
  8.7 MB 安装包下到 12:07:40（约 2 分 13 秒），12:07:42 校验完、App 退出，12:07:43 新版打开——退出与换版只用了 1 秒（§37 的修正在真机上生效）。
  事后在同一网络上重跑同一下载只用了 6 秒，所以慢的是那一次的下载链路，不是脚本。
- 用户反馈两点：更新时"看不到进展、等了好久"（→ §38.5）；Group 没填也能连上，不知道干嘛的（→ §38.6）。
- 发布 v0.2.1 后用户在 v0.2.0 的设置页点"立即更新"：App 开始退出（菜单栏图标消失）后卡住，更新脚本等满一分钟放弃
  （update.log："AlwaysConnect 一分钟内没有退出，未更新"），旧版未被替换、新版未打开。这正是 §37 修掉的退出卡死，v0.2.0 里还没有那个修正；
  从 0.2.1 起的版本自带修正。处理：结束卡住的进程，用 install.sh 装上 0.2.1。结论：从 v0.2.0 升级不能用一键更新，要先退出再用终端一行命令。

### 38.5 一键更新显示进度
- install.sh 在 App 的暂存模式下先报一行 `DOWNLOAD <文件> <字节数>`（字节数取 GitHub 发布列表里安装包的 size），下载完报"正在校验…"；
  App 边读脚本输出边更新状态：查找安装包 → 下载（进度条 + "3.1 / 8.7 MB（VPN 照常可用）"）→ 校验 → "校验通过，正在退出并换上新版，几秒后自动打开…"。
  下载进度每 0.5 秒看一次文件大小，只在下载进行时运行，下完即停（开销规则）。
- 终端里的一行命令安装：下载安装包时显示 curl 的进度条（只在有终端时；App 调用与管道输出不变）。
- 验证级别：CI harness——scripts/install-test.sh 断言暂存输出带正确的大小与"正在校验"，UpdateInstallTest 断言 App 依次经过
  查找 → 下载（大小已知）→ 校验 → 退出换版。真机上的进度条外观需实测（mac-proof I20 ⑤）。

### 38.6 Group 说明
- Group 是网关上的登录组（Cisco 窗口里的 "Group" 下拉）。留空 = 网关默认的组，自建连接时不带 `--authgroup`；经 Cisco 连接时 AlwaysConnect 不传组，用 Cisco 自己的设置。
  只有单位让你选非默认的组时才需要填。账号页的 Group 框加了"一般留空"提示，脚注一句话说明。验证级别：本机编译；用户实测留空可以连上。

## 三十九、公开后安全加固（2026-11-07）

### 39.1 F2：pf 规则不再落临时文件
旧实现用可预测文件名写入 root 的规则，可能跟随其他用户预先创建的链接。现在 NetworkGuard 通过匿名管道把规则交给 `pfctl -a … -f -`；写入与输出读取并行，子进程退出后回收，不留下规则文件。session harness 的桩也只接受 stdin。检查其余 Rust 临时文件使用点：另外两处只在单元测试内；持久化状态仍在后台服务专属目录。
验证级别：Rust 单测、CI harness（session-test）；真实 pf 装载需实测（I23）。未运行 App，改前/改后 footprint、CPU、每秒唤醒均需实测；只增加装规则时短暂的管道写入线程，没有新增轮询。

### 39.2 F3：root 不回落到用户的 openconnect
后台服务只运行安装在固定目录的内置组件。校验包含文件和直到根目录的所有祖先：root 属主、没有组/他人写权限、没有符号链接。普通用户的 `run-once` 仍支持显式路径、Homebrew/PATH 和测试夹具。组件缺失时停止重试并进入组件错误终态（session reason 4），面板提示重新安装后台服务，保留已生效的断线保护和手动恢复入口。运行时签名校验与验收范围见 §104。

### 39.3 F5：管理员脚本子进程校验父进程
`--admin-script` 在读取 stdin 前通过 Security.framework 校验父进程的运行代码、同一叶子证书和可执行文件真实路径，校验前后确认 ppid 没变；动态代码校验和路径校验一起限制 PID 复用与替换路径。ad-hoc 开发构建要求相同 designated requirement（代码哈希）及相同路径。外部进程启动此入口会立即以 77 退出，不执行脚本。校验仍是系统 API 薄壳，没有新增常驻计时器。
验证级别：本机编译；`admin-parent-test.sh --adhoc-only` 验证同一父程序成功、外部父进程拒绝（仅执行返回字符串的 AppleScript，无提权）。完整证书 harness 已尝试，本机临时证书不受信任，codesign 报找不到身份，证书分支未验证；需 CI harness 和 I25 实测。

### 39.4 F1：提权后只执行验签的私有副本
安装/更新后台服务、强制恢复、恢复网络、卸载全部经 `PrivilegedBundle`：运行中的 App 取得自己的叶子证书哈希并核对运行代码；固定的 root shell 以 umask 077 创建 root 专用临时目录，复制整个 App，拒绝绝对或跨父目录的符号链接，改为 root 所有且不可由组/他人写，再以 `codesign --verify --strict --deep -R` 固定 App 标识和叶子证书校验副本。校验失败给中文错误并退出，成功才运行副本内脚本及后台服务；用完清理副本。卸载脚本的异步后半程仍使用其自己的 root 私有副本。shell 和 AppleScript 分别转义。
无证书的 ad-hoc 构建可以继续构建和测试，但管理按钮明确拒绝提权并说明使用已有开发证书；终端手动 `sudo …/dev-helper.sh install`、`sudo …/reset-network.sh` 保留，属于用户知情执行，后台服务原有拒绝 ad-hoc 客户端的规则不变。不自动建立长期身份。
LGPL 组件替换也使用 §34.2、§36.4 和随包 README-LGPL.txt 的主动终端流程，不能再通过 App 管理按钮安装修改后的包（R1 文档修正）。验证级别：说明生成和脚本级断言；实际替换安装需实测。
验证级别：本机编译；`privileged-bundle-test.sh` 为脚本级断言（执行顺序、两层转义、AppleScript 编译、bash 语法），并用真实 codesign 验证 ad-hoc 不满足证书 pin、改过的资源验签失败；未执行 root bootstrap。管理员安装/恢复/卸载及有效签名通过路径需实测（I26）。无新增常驻逻辑；改前/后 footprint、CPU、唤醒需实测。

### 39.5 F4：设置进程使用匿名私有通道
删除 DistributedNotificationCenter 的状态、动作、请求与回复广播和环境 token。父进程创建匿名 socketpair，只将子端继承为设置进程的 stdin/stdout；子进程先校验同签名、同路径的父 App。状态镜像、动作、回复和打开指定页均经过该通道，原动作及三秒超时不变。同会话的其他进程没有可监听或连接的名字，也不再能从广播取到权限凭据。
`SettingsTransport` 只做系统 IPC 薄壳：非阻塞描述符、DispatchSource 读写就绪、JSON 行的边界与一 MB 缓冲上限；不增加轮询，空闲不注册写就绪，错误/EOF 关闭并回收描述符。设置窗口退出释放通道；父进程退出触发 EOF，设置子进程随之退出。连接业务决策仍在原 Rust 核心与 App 外壳中。
验证级别：本机编译、CI harness（`settings-transport-test.sh`：双向请求/回复、换行转义、非法消息关闭、缓冲上限、EOF；检查无广播入口）。窗口交互与资源回收、改前/后 footprint/CPU/每秒唤醒需实测（I27）；未运行真实 App。

### 39.6 F6：安装包版本与发布绑定，默认拒绝降级
下载模式要求 CFBundleShortVersionString 与所选 tag 去掉 v 后完全一致；`--from` 必须传 `--expected-version`，App 的两阶段更新会传入所选版本。新包低于已安装版本时拒绝，只有终端显式 `--allow-downgrade` 可放行；即使放行降级，版本匹配和签名检查仍必须通过。版本比较分别处理数字段、预发布标识和构建元数据，稳定版高于相同核心版本的预发布版，数字比较不发生整数溢出；无效版本拒绝。App 沿用安装脚本的中文错误展示。
验证级别：`install-policy-test.sh` 脚本级断言（签名桩：拒绝降级、显式放行、版本不符、缺少期望版本、预发布数字排序、稳定版排序、无效版本）；`install-test.sh` 增加真实签名的降级、tag/包版本不符与放行用例，已尝试但本机测试证书不受信任，真实签名整环未验证，交后续 CI harness。真实更新及错误文案需实测（I28）。

### 39.7 F8：复制后仍固定同一签名者
`check_app` 首次确定的叶子证书 requirement 保留到整个安装结束。等待旧进程退出后再检查源包，复制到最终目标后使用同一 `-R` 复检，同时确认最终副本仍是期望版本，防止复制期间换入同证书旧包；不会因为旧 App 已移走而退回其他签名者。最终检查失败会删除新副本并由清理流程恢复旧版，ad-hoc 的完整签名不再能代替发布证书。
验证级别：`install-policy-test.sh` 脚本级断言模拟最终签名者不符，验证固定 requirement 和回滚；`install-test.sh` 增加 ditto 复制时替换为 ad-hoc 包的真实签名用例，但本机测试签名环境不可用，需 CI harness；真实换版/回滚需实测（I29）。

### 39.8 F10：后台服务限定一个 uid
采用首个通过签名校验的 XPC 客户端 uid 归属方案；uid 来自 NSXPCConnection 的系统凭据，不能由消息参数指定。NSLock 原子地登记归属，设置子进程、同用户重连与崩溃后的 App 可继续连接；其他 uid 在导出对象、订阅状态或读取全机连接列表前拒绝。归属保留到本次后台服务进程退出，包含两分钟崩溃宽限期，不会因临时 XPC 断开被其他用户抢走。
取舍：快速用户切换不会让新用户接管旧用户的 VPN，也不主动拆旧会话；新用户需等旧用户正常退出 App、后台服务按现有空闲机制退出后再连。已有 App 仍附着时不把“VPN 暂未连接”当作可以换主人的时机。此策略不引入控制台用户观察器或轮询，保留现有 App 拉起与宽限期生命周期；后台服务重启后由首个通过认证的 uid 重新建立归属。
验证级别：本机编译；`helper-uid-test.sh` 脚本级断言覆盖同 uid、不同 uid、并发竞争和新服务实例；session CI harness 覆盖退出、宽限期、恢复生命周期。真实多用户 XPC 与快速切换需实测（I30）；改前/后 footprint、CPU、唤醒需实测。

## 四十、局域网直连不依赖分流（2026-11-08）

### 40.1 直连网段的路由与分流 DNS 脱钩
本机只读排查（用户在场，未断开 VPN）：自建连接连着时打不开上一级路由器（光猫）的管理页 192.168.100.1。Mac 在 192.168.50.0/24，
光猫在第二跳（经 192.168.50.1），不在本机网段内；绑定物理网卡访问它返回 200，说明光猫与断线保护都没问题，但路由表把它交给隧道。
原因：这次会话的分流 DNS 没有启动（本机 53 端口无监听、系统 DNS 不含 127.0.0.1、名单网站也走隧道），而 `route_networks_direct`
在分流没在跑时直接跳过，于是网关声明的私网段（§28.5，含 192.168.0.0/16）、用户名单里的网段、自动识别的局域网都没有经物理路由器加路由；
pf 照常放行这些网段，只是没有路由。分流为什么没起来需要后台服务日志才能确定，另案处理。
改动（Rust 核心）：直连网段只要会话知道物理路由器就加路由，不再要求分流在跑；换网络时（`physgw` 变化、`follow_network`）不论分流在否，
本会话的直连路由都改指新路由器并重算网段。路由仍写同一份台账（`direct-routes`），断开、后台服务启动和恢复工具照旧撤销，清理路径不变。
分流在跑时行为与之前相同；没有分流时（含不经证书转接的 openconnect 连接）现在也会给这些网段加直连路由，与"局域网直连默认开"一致。
测试：fake-openconnect 支持 `FAKE_CONNECT_HOOK` 模拟真实网络才有的 `phys=/physgw=/lanex=`；session harness 新场景 `own-lan-direct`：
无分流的自建连接，网关声明的私网段写入台账并经 pf 放行，断开后台账清空。恢复旧判断时该场景失败，确认测试能抓到这个问题。
验证级别：CI harness（session-test）；真实效果需实测（I31）。常驻开销：只去掉一个判断，没有新增线程、计时器或轮询。

## 四十一、睡眠中的断线合成一条记录（2026-11-09，用户："睡眠这种断线场景是不是可以聚合一下啊，而不是每个都一条，也不要不记录"）

### 41.1 现象与原因（本机只读排查，未断开 VPN）
掉线记录里一晚上有 9 条"断了 1 秒，连接自己续上了"。电源日志（`pmset -g log`）显示当时合着盖子在睡（Clamshell Sleep），
系统每隔 15–18 分钟做一次暗唤醒（DarkWake，收邮件、同步等，屏幕不亮），每条掉线的开始时间与一次暗唤醒精确到秒地对上；
relay.log 里这些连接"开了 1000 秒左右、隧道计时只有 46 秒"，因为 Rust 的 `Instant` 在 macOS 上睡眠时不走。睡眠期间网关那头认定会话
断了，暗唤醒时 openconnect 发现连接已死，在同一个进程里用 Cookie 重连，1 秒内回来、不需要手机批准。开盖后整个白天一次没断。
这一秒里不漏网：openconnect 内部重连不退出、utun 与默认路由都在；分流在跑时 pf 只有一套（连着与断着相同），`attempt-reconnect`
不动 pf；断线保护开着。验证级别：代码 + 本机日志（relay.log、电源日志、路由与 DNS 现状）；pf 规则现状与 helper.log 需管理员密码，未看。

### 41.2 做法（`Sources/App/DropHistory.swift`，只依赖 Foundation）
- 睡眠窗口：App 收到 `NSWorkspace.willSleepNotification` 时打开，`screensDidWakeNotification`（屏幕亮起，即开盖或按键的完全唤醒）
  时关上；暗唤醒不点亮屏幕，所以一晚就是一个窗口。重复的"将要睡眠"不重置窗口起点。开盖后 60 秒内开始的掉线（开盖时才发现的断线）
  仍算这次睡眠的。
- 在窗口里开始的掉线照常走 `DropEpisodeTracker` 判定开始与结局，记录上带 `sleepSince`（窗口起点）；`DropRecord.appending` 遇到
  最新一条记录是同一窗口的就合进去：次数相加（`sleepDrops`）、实际断开时间相加（`downSeconds`，不是第一次断到最后一次恢复的跨度）、
  重新登录与手机批准次数相加、结局取最后一次、记下最后一次的开始时间（`lastDroppedAt`）。不在睡眠里的掉线照旧一条一条记。一条都不丢。
- 文案：诊断页这一行时间写"首次 – 最后一次"并标"睡眠中"，下面一句如"电脑睡眠时断了 9 次，合计 7 秒，每次都自己续上了（没有重新登录）"；
  面板"上次掉线"取最后一次的时间，如"睡眠中断了 9 次（合计 7 秒），都已恢复"。只合一次时写"电脑睡眠时断了 5 秒，……"。
- 合并后记录 id 不变，设置进程（§32.15）原来只比较条数与最新 id，看不到变化；快照里加了最新一条的签名（结束时间、合并次数、结局、
  重新登录次数），变了就重读。引擎在"已断开"之后报的终止原因照旧补到这一条上，自建连接补来的重新登录次数只加这次掉线新增的部分。
- 新字段都是可选，旧记录照常解码。逻辑仍在 Swift：属于 §32.8 已登记的"App 的 HelperClient（掉线记录）"，事件驱动、一晚几次，
  没有新增线程、计时器或轮询，只多两个系统通知的观察者。

### 41.3 验证级别
脚本级断言：`scripts/drop-history-test.sh`（CI 与 local-checks）新增睡眠窗口：醒着的掉线单独一条、三次睡眠掉线合成一条（次数、合计时间、
跨度）、重复的睡眠通知不重置、开盖 60 秒内的掉线合入（含重新登录与批准）、超过 60 秒单独一条、下一晚另起一条、最后一次没恢复的文案、
编解码往返。需实测：真实睡眠一晚后诊断页只出现一条合并记录，以及暗唤醒确实不发 `screensDidWakeNotification`（mac-proof D8）。

## 四十二、HTTPS 记录照转，只删地址提示（2026-11-09，用户："HTTPS记录那个问题，可以按你建议改"）

### 42.1 起因（本机只读排查，未断开 VPN）
用户发现名单里加了一个网站后，经 127.0.0.1 查这个网站的 HTTPS 记录（type 65）就拿不到了，名单外的网站照常有。原因是 §26.4 的规则：
名单内域名的 HTTPS(SVCB) 查询一律当场回空的 NOERROR，为的是不让记录里的 ipv4hint/ipv6hint（转发器没有先路由的地址）把连接带走。
代价是整条记录都没了：ALPN（HTTP/3）、ECH 密钥、端口等，浏览器只能退回普通 TCP。名单外则原样转发，记录里的 ipv6hint 在分流模式下
（pf 拦 IPv6）连不上。对照：名单外的公共站点经转发器与直接问隧道 DNS 结果一致；名单内域名拿到的是转发器自己生成的空答复（没有上游
答复里的 SOA）。转发器没有缓存，换上游、睡眠、重连都不影响这条规则，不是缓存或上游切换的问题。

### 42.2 做法（`core/src/dns_forwarder.rs` 的 `without_addresses`）
- HTTPS(65) 与 SVCB(64) 查询照常发问（名单内问本地 DNS、经物理网卡；名单外问隧道 DNS），答复交回前：每条 HTTPS/SVCB 记录删掉
  ipv4hint(4) 与 ipv6hint(6)（"mandatory" 里列了它们也一并删，删空就去掉 mandatory），A/AAAA 记录（常见于附加区）丢掉；其余原样
  （SvcPriority、TargetName、alpn、no-default-alpn、port、ech、OPT 等）。客户端只能连自己 A 查询拿到的地址：名单内的这些已先路由直连
  （§26.4），名单外的走隧道或按 geoip 判定（§26.13）。所以名单外也删两种提示，不只删 ipv6hint。
- 名单内保守处理：答复里有别的名字的 HTTPS/SVCB 记录（CNAME 指向别处）或 TargetName 不是 "."，客户端会接着去连一个名单未必覆盖的名字，
  这种照旧回空答复。名单外的这种记录照转（只删提示）。
- 只有确实要删东西时才重写报文，否则原字节交回。重写时问题区原样；名字展开后重写，只对与问题共享的后缀用压缩指针（问题区的偏移不变），
  SRV、DNAME、TargetName 不压缩。结果不会比原报文长（长了就不改：名单内回空、名单外原样），所以不会超出上游原答复的大小。
  报文读不懂（越界、指针环、长度不符）同样不改。
- AAAA 不变（§28.3），IPv6 仍不支持：隧道只配 IPv4（网关只分 IPv4，Cisco 客户端显示 IPv6 为 Drop All Traffic，§20.12），分流时 pf 拦 IPv6。
- 名单内的 HTTPS 查询现在会问一次本地 DNS（原先当场回空）。开销：重写一条带 ECH 的真实答复（195 → 147 字节）0.47 µs（release，
  同一台 Mac），每次查询整体约 96 µs（§32.6）；不加线程、计时器、缓存，空闲不变。

### 42.3 验证级别
Rust 单测（删提示而 alpn/ech/OPT 保留、丢附加区的 A、mandatory、无可删时原字节返回、名单内遇 CNAME 或别的 TargetName 回空而名单外照转、
坏报文不改；整环：名单内问本地 DNS 并删提示、名单外删提示）；dns-forwarder harness（经 Swift 壳）；local-checks 全过。
本机只读对照：真实隧道 DNS 的几条带提示与 ECH 的答复经临时端口上的转发器改写后，dig 经 UDP 与 TCP 解析正常，提示已删、ECH 与 alpn 在。
需实测：装新版后名单内网站的 HTTPS 记录可查到、浏览器能用 HTTP/3，连接页上这个网站仍经物理网卡（mac-proof I32）。

## 四十三、手机确认很快失败不再当成密码错（2026-11-09，用户重启路由器后 App 停在"账号或密码被拒绝"；用户："可以 修"）

### 43.1 现象与原因（本机 relay.log，未断开 VPN）
23:01 路由器重启，外网断了约 3 分半；期间引擎照常重试、换网关地址，断线保护一直封网。23:05:10 外网恢复，出口地址变了，网关不认旧会话，
要密码加手机确认。23:05:11 密码发出，网关扣住不回（3 秒后进入"等手机批准"，§30.9：只有密码对了网关才会去等手机）；14.5 秒后网关
退回账号密码表单（`Login failed`）。规则是"提交后 20 秒内失败 = 密码被拒，立即停下防锁号；超过 20 秒 = 批准过期，过会儿再发"
（§21.19、§30.9），14.5 秒落在前一类，于是停下、封网、写"账号或密码被拒绝"。90 秒后用户手动重连，5.5 秒批准、连上，密码并没有错。
手机确认这一步为什么失败日志分不出：手机同在刚重启的路由器上、确认没送到或回不来，或者被点了拒绝，两者网关的回答一样。

### 43.2 做法（Rust 引擎，`core/src/oc_engine.rs`）
- 这次密码请求若已进入"等手机批准"（网关扣住了回复，`approval_waited`），之后的 `Login failed` 不论多快都不是密码错。
  超过 20 秒的照旧按批准过期处理（30/60/120/300 秒重发）。
- 不到 20 秒就失败的：第一次按首个重发间隔（30 秒 ±20%）再发一次确认，状态写"手机上的登录确认没有通过，N 秒后重新发起"；
  连着第二次还这样，才停下，新的终止原因 `ApprovalDeclined`（引擎码 4，后台服务给 App 的码 5），红字与通知写
  "手机上的登录确认没有通过，已停止重连。确认手机能上网后点「重新连接」"，掉线记录原因写"手机上的登录确认没有通过"。
  只再发一次是为了真点了"拒绝"时不连续往手机推。连上即清零。
- 网关当场回绝（没进入等批准）仍按密码错立即停下，防锁号不变。停下后封网与恢复出口不变（故障关闭，面板一直有"断开 VPN，恢复直连网络"）。
- 经 Cisco 的引擎没改：Cisco 命令行对错密码打印 `Login error`，与 `Login failed` 可区分（§21.19）。

### 43.3 验证级别
CI harness：`scripts/approval-wait-test.sh` 新增 declined 场景（真 openconnect + 模拟网关：扣住密码 4 秒后 `Login failed`，过期门槛设 60 秒）：
先进入等批准、写"没有通过，N 秒后重新发起"、第二次登录、第二次失败后 `TERMINAL approval-declined`、从不出现 auth-failure、没有第三次；
原有的批准、瞬回、过期、错密码四个场景照旧通过。掉线记录对码 5 的原因由 drop-history-test 断言。真实网关上点拒绝的表现需实测（mac-proof D9）。
常驻开销：只多两个字段与一个分支，没有新线程、计时器或轮询。

## 四十四、在连接页一键加直连（2026-11-12，用户："这个看板里面能搞个一键加白到直连的功能吗？"；方案经用户确认"可以的"）

### 44.1 做法
- 设置 → 连接（§28.7）的表格加一列操作，只在"按网站分流"开着时出现内容；分流关着时这一列空着，脚注写明经 Cisco 时走向由公司的名单决定，
  打开分流后才能在这里加（不做任何绕过 Cisco 的功能）。
- 走 VPN 的行显示「加直连」菜单，范围由粗到细：整个网站（`example.com`，含所有子域名）在第一项；中间各级；点开的这个名字（"只这一个"）；
  最后是"只这个地址"（`a.b.c.d/32`）。只有 IP、没有域名的行（程序没经过系统查域名）只给"只这个地址"，并写明对方换了地址就不再生效。
  "整个网站"按名字最后两段取，倒数第二段是 com/net/org/gov/edu/co/ac/or/ne/go、最后一段是两个字母的国家后缀时取三段
  （`example.com.cn`、`example.co.uk`）；这是简化规则，不是公共后缀表，菜单里其余几级照样可选。
- 名单里已经有一条普通网址或网段覆盖这一行时：仍走 VPN 的行显示灰字"已加入"（已开着的连接要等程序重新连接，新地址由转发器答复时才换路由）；
  已直连的行显示「移除」，菜单里写明要删的是哪一条。geosite/geoip 规则不在表格里展开比对（展开要占内存），这类行不显示按钮。
- 加入或移除后底部出现一行说明与「撤销」，12 秒后自己收起（一次性，不是计时器）。
- 生效走的是"分流"页原来的同一条路：存设置 → 网段推给断线保护放行名单 → 名字推给分流 DNS 转发器（转发器答复时加直连路由；
  pf 仍只经 NetworkGuard 写）。两页共用 `DirectList.save`；分流页每次出现时重新读名单，看得到连接页的改动。后台服务不变，只更新 App 即可。
- 菜单与覆盖判断（`DirectSites.choices / covering / adding / removing`）是只在点开设置页时运行的界面逻辑，不是常驻逻辑，放在 Swift；
  没有新线程、计时器或轮询，连接页原有的 5 秒刷新不变。

### 44.2 验证级别
脚本级断言：`scripts/list-rules-test.sh` 新增 13 项（整个网站的取法、菜单顺序与去重、只有 IP 的行、菜单项都是合法名单行、覆盖判断含相似名字不误判、
网段覆盖、清单规则不展开、追加去重、从迁移来的组里只删一行）。本机 `scripts/build-local.sh --tests` 全部通过。
离屏渲染（示例数据、替身状态，不读真实设置与后台服务）核对了分流开/关两种状态的布局；弹出菜单和撤销条离屏画不出来。
真实连接页上点「加直连」后新连接改走直连、「移除」与「撤销」：**需实测**（mac-proof I33）。

### 44.3 修正：名单里的地址显示成"局域网"；"VPN 隧道本身"被截断（2026-11-12，装机后用户截图："这里显示局域网是什么意思？我指定的是某个程序的服务器 IP 吧"）
- 现象：对一个只有 IP 的行点"只这个地址"后，该行确实改走直连，但原因写"局域网"。原因：App 推给后台服务的放行名单把名单网段和自动识别的本地网段合成一份，
  后台服务的分类（§28.7）对这份名单里的地址一律写"局域网"，分不出哪条是用户加的。
- 修正（只改 App）：连接页显示原因时，后台服务给的是"局域网"、而地址落在用户名单的某个网段（含单个地址）里的，改写成"名单直连"（并显示「移除」）；
  自动识别的本地网段与网关声明的私网段照旧写"局域网"。App 本来就有名单，不用为一个标签更新后台服务。
- 布局：上一版单独占一列的操作按钮把原因列挤到 62 pt，"VPN 隧道本身"显示不全。操作改放在原因格的右端，原因列 90–112 pt，不再单独成列。
验证级别：离屏渲染核对（示例数据：名单里的单个地址显示"名单直连 / 移除"、局域网行照旧、"VPN 隧道本身"完整）；本机构建与全部检查；真机待用户再看。

## 四十五、登录证书在连接中途过期时换用新证书（2026-11-12，用户问"这个证书如果到期了，会怎么样？"，讨论后："你判断下现在要做哪些优化吧，不要过度设计"）

### 45.1 原来的情况（按代码，还没遇到过）
- 自动选择（§23.10）只在开始连接时挑一次：钥匙串里今天有效（`kSecMatchValidOnDate`）、非自签的证书，到期最晚的那张。
  过期的证书查不出来，不会被选中，菜单里也看不到；钥匙串里留着的旧证书没有影响。
- 转接（§二十三）活多久，就一直出示开始时那张；掉线重连、睡眠醒来都经同一个转接。证书在连着的时候过期，之后每次重连都出示过期证书。
  网关会拒绝（没有证书时网关在要密码之前就拒绝，§20.13；过期证书的具体回法没测过），引擎当作临时失败无限重试、断线保护一直封网，
  即使设备管理已经把新证书放进钥匙串，也要等用户点「重新连接」或重开 App 才会用上。不会当成密码错：只有网关回 `Login failed` 才算。

### 45.2 做法（只补这一个缺口）
- 转接每建一条到网关的连接前看一眼当前证书的到期时间；**仅自动选择时**，已过期就重新挑一次（与开始连接时同一规则），挑到有效的就换上，
  relay.log 记一行"client certificate expired: switched to the newest valid one in the keychain"；钥匙串里一张有效的都没有时照旧出示原来那张，
  只记一行"client certificate expired and the keychain has no valid one"（不重复记）。日志不写证书名或指纹。
- 手动选定的证书保持用户的选择，不自动换；它过期后下一次开始连接照旧报"找不到设置里选的证书，请重新选择"。
- 证书选择用 Security 框架，属于"钥匙串与证书"的 Swift 薄壳（AGENTS 硬规则），不涉及 Rust 核心。
- 常驻开销：每条到网关的连接（每次登录或重连两三条）多一次日期比较；只有过期之后才读钥匙串。没有新线程、计时器或轮询。
- 有意没做（还没遇到过，不过度设计）：到期前提醒、证书被拒时的专门提示（要先知道真实网关怎么拒，不猜）、证书没过期但有更新的那张时提前换。
  设置页的证书一行本来就显示到期日。

### 45.3 验证级别
CI harness：`scripts/relay-test.sh` 新增 3c——转接以 stranger 证书启动并标为已过期、续发的 company 证书作为新挑选结果，模拟网关读到转接出示的是 company，
relay.log 有换证书的一行；对照：没过期的 stranger 证书保持不换。本机 `scripts/build-local.sh --tests` 与 `scripts/relay-test.sh` 全部通过。
真实证书到期时的表现（网关怎么拒、换证书后钥匙串是否再问一次"允许"）：**需实测**（mac-proof I34，要等证书真的到期或公司续发）。

## 四十五、网速：连接页每条连接与两路总速度；菜单栏可选显示（2026-11-12，用户："这个能也把网速显示出来么？直连的总网速、vpn的总网速 每条链接的网速？"；"菜单栏要不要也加个这个计速的功能"——用户选"做成选项，默认关"）

### 45.1 做法（逻辑在 Rust：`core/src/traffic.rs`，App 只做显示）
- 每条连接：系统自带的 `nettop -L 1 -n -x -J bytes_in,bytes_out`（每个 socket 的累计收发字节；普通用户就能读到所有进程，不用后台服务、不用 root）。
  连接页每次刷新（5 秒）读一次，按 (pid, 协议, 远端地址, 远端端口) 和上一次相减、除以间隔，所以显示的是这 5 秒的平均；刚打开页面的第一次没有可比的，显示"—"。
  同一 key 下的多个 socket（本地端口不同）合并；页面把同一程序同一地址的多行合成一行，Rust 只把速度记在其中第一行，避免重复相加。
- 两路总速度（连接页汇总行）：内核的 64 位网卡计数（sysctl NET_RT_IFLIST2，不起进程）。走 VPN = 走 VPN 那些行所用的隧道网卡；
  直连 = 直连那些行所用的物理网卡，减去"VPN 隧道本身"那几行（VPN 自己的加密通道）的速度，隧道里的流量不重复算。
- 面板（§45.4 起；最初做成菜单栏常驻显示、通用页开关，用户纠正后改掉）：面板打开时每 3 秒（容差 0.5 秒）读一次网卡计数，"网速"卡片分"走 VPN / 直连"。
  这里不跑 nettop，看不到加密通道那条 socket，直连按"物理网卡（en*）− 隧道网卡字节 − 隧道包数 × 66 字节（IP/UDP/DTLS 头与 AES-GCM 开销的估计）"算，
  是估计值，不会小于 0；连接页的数字更准。
- 设置窗口从 620 加宽到 760：多一列"速度"在 620 里放不下（试过压窄其它列，地址和按钮被挤掉）。点"速度"列标题按速度从大到小排。
- 关掉连接页或面板（`onDisappear`）即丢掉上一次的快照、停计时器。没有新的常驻线程，菜单栏图标不显示网速。

### 45.2 开销（本机实测，2026-11-12）
- 连接页：一次 nettop 约 0.03–0.06 秒、子进程峰值约 5.5 MB，读完即退；只在连接页开着时每 5 秒一次，在后台线程跑，不卡界面。
- 面板：一次读数约 0.4 毫秒（1000 次平均），面板开着时每 3 秒一次；面板关着时为零。
- 改前基线：菜单栏 App（自建连接连着、关着设置）phys_footprint 29 MB、CPU 0.9–1.7%（含证书转接搬运 VPN 流量）。面板关着时常驻路径没有变化（不跑任何统计）。

### 45.3 验证级别
cargo test：`traffic` 7 项（nettop 解析含带点的进程名与 IPv6/未连接 UDP 的跳过、首次不出数、按 key 合并与重复行只记一次、两路总速度与隧道扣除、
计数回绕、面板总速度的估算与不为负、坏输入）；本机 `live_sample` / `live_totals`（--ignored）读到真实计数。离屏渲染核对连接页 760 宽的布局。
真实连接页速度与浏览器下载时的数字是否吻合、面板网速卡片：**需实测**（mac-proof I34）。

### 45.4 修正：网速不常驻菜单栏，放进面板；面板改版（2026-11-12，用户："状态栏里面不需要常驻显示网速，然后点击状态栏的里面，能看到vpn与直连的各自网速情况；这个界面整体可以优化下排版与布局"；效果图经用户确认"可以"）
- 去掉"菜单栏显示网速"开关与菜单栏文字（`AppSettings.menuBarSpeed` 从未装到用户机器上，直接删掉；合成 Codable 忽略多余的键）。
- 面板（`PanelAndSettings.swift`，宽 300 → 320）从上到下：状态头（已连接时灰字改为"服务器 · 已连接 N 小时 M 分"，不再显示引擎的英文"tunnel up"）、
  动作按钮（不变，红色态一键恢复直连不变）、**网速卡片**（只在已连接时出现：走 VPN 绿点 / 直连 橙点两栏，大字下载、小字上传，右上「连接详情 ›」打开设置 → 连接）、
  设置卡片（服务器 / 按网站分流 / 断线保护三行统一为"图标 + 名称 + 一行说明 + 右侧控件"；分流说明压成"18 个网站直连 · 101 个地址"，正在直连的网站名放在悬停提示里；
  断线保护说明"掉线时暂停上网，不漏走直连"/"关：掉线时改走本地网络"）、上次掉线（最多两行）、底部工具栏「设置 / 诊断包 / 恢复网络 / 退出」。
- 「恢复网络」从单独一行移进底部工具栏：始终可见、一点即出确认（§24.6 的出口不变），确认与结果仍在工具栏上方显示。
- 网速读数器 `PanelSpeed` 随面板的 SwiftUI 树创建与释放（§32.1 面板关即释放），`onAppear` 开始、`onDisappear` 停止。
验证级别：本机构建与全部检查；真实面板代码配替身状态离屏渲染（已连接 / 未连接 / 掉线重连三种，强调色按钮离屏下显示为灰）。真机面板：**需实测**（mac-proof I34）。

### 45.5 空出来的内存还给系统（2026-11-12，用户问"这么多内存是都在干嘛？"，听了分析后说"做"）
- 装上 §45.4 后，面板关着、自建连接连着，App phys_footprint 29 MB（与旧版相同）。`heap`/`footprint` 拆分：在用的约 11 MB（界面框架与系统运行库的数据，
  加约 5.5 MB 没有类型的原始内存块，推测主要是证书转接收发 VPN 数据的缓冲，未逐一确认）；分配器留着没还的空闲页约 10 MB（heap 碎片率 47%）；系统库自身的数据约 5 MB。
- 修正（`Sources/App/MemoryRelief.swift`）：面板关掉 2 秒后、VPN 连上 10 秒后，各调用一次 `malloc_zone_pressure_relief(nil, 0)`，把已释放的空闲页还给系统；
  不用计时器，期间重复的请求合成一次。Rust 的分配也走系统 malloc，同样覆盖。
验证级别：本机构建与全部检查。本机实测（2026-11-12 装机，自建连接，面板没打开过）：连上 40 秒后 phys_footprint 25 MB（改前 29 MB），heap 在用 9.8 MB、碎片率 44%（改前 47%）。关面板后的回收：**需实测**。

## 四十六、按需连接（外部贡献 PR #4；维护者 2026-11-12 同意以最终使用者主动开启的例外接入）

### 46.1 规则与判定
总开关默认关。有序规则第一条命中；条件之间且，同类多值或；空条件跳过，但整条不能无条件。
网络类型、精确 SSID、大小写不敏感的 DNS 搜索域（支持 *.example.com）、物理 DNS 地址与可选探针。
动作连接 / 断开 / 忽略，默认连接。Rust `on_demand.rs` 纯判定经 `ac_on_demand_decide` JSON FFI，
轮到探针才请求外壳执行。暂停、手动覆盖与恢复的决策也在 Rust，Swift 只执行系统操作。
事实缺失或探针失败不命中：只会多连 VPN，不会误断；这是最终使用者主动开启时的故障关闭规则例外，
仅命中断开规则时调用现有手动断开，停止引擎重连、撤销断线保护；不新增 pf 写入点。

### 46.2 验证级别
Rust 单测与脚本 harness 证明纯逻辑；编译证明链接。真实定位、物理网卡探针、VPN 断开不封网与
开销对比均需实测；未经真实 Mac + 网关验证，不宣称达到本机实测级别。
章节编号接续上游 §45，按需连接使用 §46。


### 46.3 系统外壳、隐私与连接生命周期
设置放在「连接」页的顶部：按需决定是否建立 VPN，分流页仍负责已连接时流量如何走。
AppSettings 的可选字段由合成 Codable 的 decodeIfPresent 兼容旧数据，nil 为关闭/空列表；
仍在既有 App Groups 偏好内，卸载无需新增清理位置。设置经既有私有 SettingsLink 通知菜单栏 App，
暂停与命中规则名随 remoteSnapshot 同步；无新增后台服务 XPC 方法。
只有开启且存在 SSID 条件才请求 requestWhenInUseAuthorization；编辑器填入当前网络只读取已有授权状态，不请求授权（§46.11）；
CoreWLAN 读取物理接口的 SSID，拒绝授权记未知。macOS 13 目标下 API 编译检查；真实授权需实测。
DNS 只读 en* 服务。搜索域取该服务的静态设置和运行时值，DNS 服务器取运行时值。详见 §105.4。
URL 探针先问物理服务 DNS，再以地址连接，TLS 使用原主机名并保留系统证书校验；
DNS 与 HTTP(S) 都以 NWParameters.requiredInterface 绑定 en*，总计 3 秒截止，失败不命中。
无凭据、cookie、重定向或系统代理；仅获取状态行，读缓冲有界。

既有 NWPathMonitor 与 configd 事件通知触发 1.5 秒一次性去抖；无新增轮询/重复计时器。
物理事实不变的 VPN 路由通知不取消手动覆盖。启动自动连接、后台服务恢复、孤儿会话接管、
网关换址和连接方式切换统一通过默认的自动入口；面板/快捷键/设置明确 manual=true。
暂停中自动入口不读密码、不发起连接；手动入口覆盖至下次物理网络变化或编辑规则。
命中断开调用既有 disconnect（Cisco 和自建均生效），中途准备的自建连接也检查暂停。
连接动作清除暂停；从按需暂停转为连接时必尝试恢复，不依赖启动自动连接开关（§46.10）；忽略保留原暂停。

### 46.4 限制与开销预算
Wi-Fi 名称、网络类型、DNS 搜索域/服务器和 DNS 探针不是网络身份认证，在不可信网络上可被伪造，
可能使 VPN 断开、流量走本地网络。最终使用者主动开启本功能并配置断开规则，是故障关闭规则的显式例外。
建议断开规则增加组织内网、证书受系统信任的 HTTPS 探针；系统信任链、原主机名校验通过且返回 200 才命中。
没有 HTTPS 探针的断开规则仍可保存，Rust 返回 weak 供卡片和编辑器提示「可被伪造」。
Rust valid 拒绝断开 + http:// 探针；旧规则同样视为无效、跳过匹配，设置页标记需要修改，落到默认连接。
连接和忽略动作仍允许 HTTP。弱规则与校验错误只在 Rust 判定，Swift 仅显示结果。
Cisco 全隧道过滤器可能挡住物理探针；自建连接封网时非本地探针可能被 pf 拦截。
探针不放宽 pf 或 Cisco 策略；失败不命中，VPN 保持连接。
关闭功能不采集事实、不请求定位、不发探针；运行中只保留小规则/事实快照，探针截止后释放。
改前后 footprint / CPU / 每秒唤醒需单独实测，方法与待测表见本节后续「开销」。

### 46.5 收尾竞态与验证入口
手动连接、关开关、换网络时取消旧探针，代次检查丢弃迟到结果。
若规则变化或使用者「仍然连接」发生在异步断开收尾中，先等待有界的断开收尾（见 §46.7、§46.10）再连接，
不以新的轮询等待收尾，防止 Cisco 的迟到卸载停止新会话。使用者手动断开也取消待恢复请求。
configd 物理服务变更和接口/地址指纹用于区分真实换网与 VPN 自身通知。
域名探针按需查询 A/AAAA；HTTPS 用原始域名验证证书。全部探针共用一个 3 秒截止。
`scripts/on-demand-test.sh` 用桩事实驱动编排，纳入 local-checks 和 macOS CI；
list-rules harness 同时覆盖旧 AppSettings 缺少新增字段的迁移。

启动规则可先评估，但规则发出的连接请求等既有后台服务版本检查/更新流程完成后再执行，
避免显式「连接」规则抢在后台服务更新前启动会话。

网络事件到达时即取消旧探针、使旧代次失效，去抖期间自动入口等待；稳定后才采样重判。
未完成的探针不会把网络标成「已判定」，避免相同事实的下一次事件误跳过判定。


### 46.6 验证级别与验收范围
- Rust：137 项单测通过，2 项真实采样测试默认忽略。
- 脚本级断言：23 项 Swift 集成场景、35 项生产 I/O 接线断言及 38 项名单/设置迁移断言通过。
- 编译：macOS 13 目标 App 与后台服务类型检查、编译、链接和 ad-hoc 验签通过。没有运行 App。
- CI：Linux/macOS 验证结果见 §46.9；CI harness 使用模拟网关、替身进程与测试签名。
- 环境限制：本地缺 openconnect 和测试签名身份，模拟网关、证书转接、helper-client、admin-parent、install 等完整检查以 CI 为准。
  本地 ad-hoc 包仅供编译验证，不作为安装包。
- 需实测：定位授权、SSID、真实物理探针、两种 VPN 断开/恢复、后台服务真实失联、界面与资源开销（I35）。
  CI 与离线断言不替代真实 Mac 的功能及资源验收，开销由维护者按 §46.9 在本机测量。

### 46.7 断开核验、探针与取消约束

**断开收尾不依赖 XPC completion。** Rust `Disconnect` reducer 管理单次系统操作的代次、
本地 Cisco 停止、状态核对和只完成一次的回调。断开回复丢失时，使用既有 getStatus/getNetworkHeld，
同一 proxy 发出的请求由后台服务的串行队列按序处理，优先在会话已断开且网络未被拦截时释放等待；核验无回复的有界回落见 §46.10。
自建引擎的实际停止/旧引擎替换仍由既有后台服务管理；Cisco 要先等本地 Rust CLI 停止回调，再发最后的撤保护请求；还经既有 Rust CLI 外壳读取 state（5 秒截止，单次核验 6 秒；§46.10），确认 Cisco 自身确实 Disconnected，不能把后台服务空闲或 App 的提前断开通知当作 Cisco 已停。

3 秒一次性截止只请求核对，不把本地 Cisco 停止较慢判为后台服务故障；本地停止后的 10 秒上限见 §46.10。
手动连接、关闭按需开关、后台服务正常状态/恢复、XPC interruption/invalidation、强制恢复取消或完成
均能重新核对。每个新事件让旧核对失效；强制恢复期间暂停核对并撤销此前自动恢复意图。
旧连接的失效回调不能清除替代连接。迟到/重复的旧断开回复不能释放新代次、重发 disconnect 或影响新会话。
按需断开由 reducer 管理告警，跳过手动恢复的 5 秒 watchRestore 告警；普通手动恢复保留该入口。没有新增 XPC 方法或空闲轮询。

**DNS 结果必须对应本次问题。** Swift 用系统随机源生成 16 位事务 ID，Rust 生成 A/AAAA 查询；
回包必须携带原查询供核心校验。检查 ID、QR、opcode、RCODE、TC、QDCOUNT 和 QNAME/QTYPE/QCLASS，
拒绝截断、保留标签格式、压缩环与非法长度。只接受从问题名称出发的唯一 IN CNAME 链末端的 IN A/AAAA，
不接受不相关名称、非 IN 地址或冲突/循环的 CNAME。URL 的 DNS 解析复用这套校验；失败即不命中。
随机 ID 不是网络身份认证，DNS 探针仍受当前物理网络的 DNS 可信度约束。

**设置测试可取消。** 切页/关窗时同步复位 testing，再取消探针、监视器并使旧代次失效，返回可重新测试。

验证级别：Rust 事件序列和负例、Swift 集成断言、从实际 HelperClient 方法/回调和设置 onDisappear 提取的
故障注入接线断言。后者使用确定性的 XPC/Cisco/主队列替身，覆盖无回复、服务恢复、强制恢复取消/完成、
迟到回复、仍在连接、仍被拦截、旧连接失效与排队顺序；它不实例化 App，也不证明真实 XPC 调度、VPN、TCC 或实际 pf 效果。
NetworkFacts 本体加入 harness 的类型检查，不运行真实权限或探针。真实故障注入和开销仍需 I35 实测。

### 46.8 Rust 生命周期与系统动作（PR #4）
`core/src/on_demand/runtime.rs` 经 `ac_on_demand_step` 接收当前状态、事件与物理上下文，返回新状态和动作数组。
Rust 的 Controller 保存暂停、手动覆盖、恢复意图、启动门控、网络代次及探针代次；Disconnect 保存断开代次、
核验代次、本地 Cisco 停止标志、核验中与挂起标志。Swift 只保存不可改写的 JSON 快照、执行动作并将回调送回。

Controller 事件：configure、manual/manual_request、automatic、user_stop、network_will_change/network、facts、probe、
hold_launch/launch_finished、disconnect_settled、cancel_resume、service_recovered、permit。
Disconnect 事件：begin、local_stopped、reply、deadline、transport_lost、suspend、recover/recheck、result/verify_timeout、is_current。
动作：取消旧探针/去抖、收集事实、探针、启动去抖、更新界面、开始断开、启动截止计时、请求真实状态核验、
标记需要关注、断开收尾完成、请求后台服务恢复/刷新、手动断开、发起已获准的连接。

断开核验输入是原始会话码、封网标志、是否使用 Cisco 与 Cisco 的实际状态字符串。只有状态 0、未封网，
且 Cisco（若使用）已 Disconnected 时，Rust 提前完成收尾；未知/缺失的有界回落见 §46.10。两条状态 RPC 仍使用此前 disconnect
的同一 proxy，依赖后台服务的串行队列形成屏障。Swift 不再计算 idle，也不保存暂停恢复意图或断开状态转换。
Swift 仍负责 NSXPCConnection 的实例身份、物理监视器、Cisco CLI I/O、一次性计时、资源取消与结果显示。
XPC 观察回调切回主队列再读取 App 状态或进入 reducer；只有有界 Cisco CLI I/O 在后台队列执行。

没有回复时由真实事件重新核验，并在本地停止后有界放行（§46.10）；强制恢复期间挂起；迟到/重复
断开回复不能影响新会话。额外防御：事实/探针回复只能消费一次，并带独立探针代次；排队去抖也带代次。
启动前的自动续连统一等待既有后台服务版本检查完成，显式手动连接仍可立即请求；强制恢复撤销所有待自动恢复请求。
这些收紧只消除过期/重复请求，不增加探针、轮询或后台线程。

Rust 单测覆盖原 Swift 编排和接线故障序列；原 20 项 Swift 集成场景保留为行为对照，接线 harness 仅验证
真实 HelperClient 发出动作、同 proxy RPC 顺序和回调进入 Rust。真实 Mac 的 I35 验收仍另行进行。


### 46.9 开销与验证记录
参照 §三十二，用同一台 Mac、同一构建/签名方式、同一连接方式和网络，对比 main `220a624` 与本分支。
每组稳定 60 秒后采样至少 60 秒，重复三次，记录中位数与范围。设置页、面板均关闭，另测打开规则测试页后的峰值及关闭后的回落。
记录 App 和后台服务各自的 phys_footprint（footprint）、CPU 与每秒空闲唤醒（top -stats pid,cpu,idlew；记录采样间隔），
同时记录系统版本、提交、开关、规则、连接状态及原始采样文件。只记行为/数字，不写真实 SSID、内部地址、账号或证书。

典型规则：网络类型 Wi-Fi + 搜索域 example.com，动作断开；弱规则提示保留。基线稳定网络不命中，
另在获得实测授权后观察一次命中/离开及探针规则（HTTPS 200）的瞬时开销；测量过程不得擅自改真实网络或放宽 pf。

| 代码 | 配置 | App footprint | 后台服务 footprint | CPU | 每秒唤醒 |
| --- | --- | --- | --- | --- | --- |
| main | 关闭 | 待测 | 待测 | 待测 | 待测 |
| main | 开启配置 + 典型规则（基线不支持该开关，字段被忽略） | 待测 | 待测 | 待测 | 待测 |
| 本分支 | 关闭 | 待测 | 待测 | 待测 | 待测 |
| 本分支 | 开启 + 典型规则 | 待测 | 待测 | 待测 | 待测 |

作为功能基线的 main `220a624` 没有按需功能，第二行只用于相同偏好数据/网络的控制，不能声称 main 真正启用了规则。
四组数值待维护者在自己的 Mac 上按上述方法实测后填写；本节不把编译、模拟 harness 或测量脚本视为资源验收。

原始功能基准（`1c383c0`）的验证记录：本地 Rust 129 项（2 项真实采样默认忽略）、Swift 20 项集成和 11 项 I/O 接线、38 项名单断言与
App/后台服务构建通过。六组反向实验破坏 HTTP 限制、弱规则提示、观察代次/封网核验、超时约束或断开屏障时，
对应断言均失败。CI harness：[fork run 43256332434](https://github.com/ZhangIvan1/always-connect/actions/runs/43256332434)（代码基准 `1c383c0`）的 Linux/macOS 均通过，覆盖模拟网关、证书转接与测试签名环境；真实网络、界面与开销仍由维护者按 I35 验收。

### 46.10 使用反馈：离开暂停网络后恢复，有界收尾与告警（外部贡献 PR #5，2026-11-13；维护者审后同意合入）
维护者明确免除 PR #5 本次性能对照测试；此决定仅适用于本次合入，不表示已有改前/改后开销数据，
也不改变其他常驻路径改动的资源验收要求。真实网络与界面仍按 I36 标为待测。

正式签名 v0.2.6 的使用反馈发现：命中断开后换网不恢复，以及断开时误报后台服务未响应。
规则在登录前命中时，旧 resume 只记住「当时已有会话」，同时关闭启动自动连接就导致换网的连接效果为 none。
改为：从按需暂停转到连接规则（含未命中的默认连接）必须尝试恢复，与启动自动连接开关无关；
使用者主动断开仍取消恢复意图，忽略仍保留原状态。无按需暂停的普通空闲状态不自动连。

只读实测发现 Cisco state 正常退出约 2.25 秒，旧核验 CLI 截止仅 2 秒，会在状态已输出后提前终止，
把正常 Disconnected 当成 Unknown；改为 Rust 动作指定 CLI 5 秒、单次观测 6 秒，仍受本地停止后 10 秒总上限约束。
旧 Disconnect 的 3 秒截止即使后台服务已回复，也会在本地 Cisco 停止尚未完成时发 attention；
另有普通恢复的 5 秒告警，两者会把慢操作误写成网络可能被暂停。按需断开现在只由 Rust 决定关注状态，
3 秒仅核验；真正完成本地停止并提交最后一个卸载请求后，启动不续期的 10 秒核验上限。
正常状态核验先返回则提前收尾；否则完成收尾并提示「后台服务状态未确认」，保留强制恢复入口。
面板仅在已有封网事实时说网络仍暂停。强制恢复期间记录超时，取消或完成后才释放。

超时允许的是发起新的连接尝试，不是假定保护已装好。所有旧 disconnect 在本地停止回调前已发出；
自建连接的 connect 与 disconnect 在后台服务同一串行队列执行，新引擎沿用既有等待旧引擎退出的代次屏障。
匹配 App 内版本的后台服务把已有 setKillSwitch 的系统执行也放入 disconnect 所在串行队列，新保护不等待状态回复，
即使 getStatus 回复持续丢失也能按序先卸载后重新安装。App 以已安装和包内服务的 code-directory hash 相等确认该能力；
旧版/未知服务仍先经同一 proxy 的 getStatus 屏障，核验无回复时显示保护未生效；旧版沿用更新提示，不假定具备新能力。
**旧服务保护回调的 F4 约束。** 状态屏障并不能撤销迟到的旧保护；仅检查 permit/usesCisco 不足以判断是否仍是原会话。
Rust `Protection` reducer 保存会话代次、意图代次、是否待提交以及是否允许非零保护，Swift 只持有票据并请求 claim。
手动断开、按需断开、强制恢复、切换连接方式/服务器和新会话开始都作废旧票据；每个新保护意图也替换上一个（包括 off）。
屏障回调在发 RPC 前向 Rust claim，票据只能提交一次；旧超时与回复也必须通过同一票据核对，不能覆盖新提示。
停止后忽略迟到的非零引擎意图，显式新连接才重新允许；取消强制恢复时仅对仍由本 App 管理的 Cisco 会话重新允许并发 rearm，新票据不复用旧请求。启动时仍可接管本 App 原先拥有的 Cisco 会话。
本地 Cisco 停止回调在补发最终卸载前也核对会话代次，防止快速重连/模式切换后旧回调再卸载新保护；
即使旧系统操作被替代，也向断开 reducer 报告本地停止，保持 10 秒收尾约束。
新版服务的串行入队顺序保持不变：已经发送的请求无法撤回，依赖既有 FIFO 让先发保护在后发断开前执行。
旧版/未知服务则以票据防止断开后才创建迟到 arm；旧 off 同样不能撤掉新会话保护。没有新增轮询或 XPC 方法。

服务升级沿用既有版本检查/安装流程，没有新 XPC 方法或签名变化。新的连接钩子照常安装保护；迟到/重复的旧 completion 与核验因 token 失效不再发卸载或连接。
后台服务完全不可用时无法保证系统保护，保留既有「断线封网未生效」提示，不把连接尝试说成保护成功。

代码核对：getConnections 的进程枚举在后台工作队列，nettop 在 App 侧，不占服务串行队列；
无引擎恢复可能同步等待路由日志撤销/脚本，脚本没有全局截止，不能保证 5 秒回复。
缺少实际故障日志时，不把上述潜在阻塞写成已确认的现场根因。
验证级别：Rust 事件序列复现登录前暂停与无核验回复，Swift 实际接线替身复现排队卸载后重新安装保护；
正常签名、真实 Cisco 换网与断线保护需按 I36 实测。

### 46.11 当前网络填入与设置样式（外部贡献 PR #5，2026-11-13；维护者审后同意合入）
规则编辑器的一次性 NWPathMonitor 复用 NetworkFacts，最多等 3 秒，切页/关闭即取消，不增加常驻采集。
合并物理网络的搜索域、DNS 服务器和已授权的 SSID，保留原输入的顺序/拼写并去重；DNS 域名忽略大小写去重。
网络类型仅在原来为「任意」时填入，已有明确类型不被覆盖；未授权定位时不填 SSID，也不调用授权请求。
规则安全性仍由 Rust valid/validation 判定。

连接页与服务器、名单设置同用 grouped Form + Section，规则行复用主次文字、capsule 标签、pencil 编辑及红色减号删除。
顺序操作放一个上下箭头菜单，节约条件摘要空间；卡片页脚一行，风险详情放既有 HoverHelp，编辑器只保留一句提醒。
完整可伪造风险和 Cisco 物理探针限制见 §46.4，README 完整说明保留。
验证级别：编译、合并输入断言和离屏示例渲染；定位与实际控件交互仍需 I36 实测。

### 46.12 按需断开时停止 Cisco 登录尝试（外部贡献 PR #6，#5 的后续）

取消竞态至少在 2026-11-07 的 `b4e45e3` 已存在，早于 PR #4/#5：旧引擎在取凭据、等待 Cisco 窗口退出之前检查停止，但准备完成后直接启动 CLI；停止只终止当时已发布的 PID。若在准备期间断开，旧尝试仍可能启动，迟到的登录输出也能把面板改回登录中。#4 新增的按需断开复用了该停止路径，未引入这段引擎竞态。回归在 v0.2.6 和 #5 基线均能复现；实际反馈的唯一触发时序仍需结合现场日志确认。

Rust 在取凭据、等待 Cisco 窗口退出之前保存本次意图票据，准备、CLI 启动、读取和结果始终使用同一票据；离线后恢复或快速停止再连接不能让旧准备借用新代次。连接、刷新与网络动作在同一锁内盖票入队，执行时再次核对；显式连接也递增代次，旧停止只能完成清扫屏障、不能向新连接发布终止状态；过期暂停/恢复不执行。手动停止的清扫仍按队列顺序完成并回复屏障，但不发布过期界面状态。不跨 wait/reap 保存 PID。停止后过滤旧输出与 stats 结果。现有 200ms 读取等待负责观测取消，TERM 两秒后仍未结束则终止并回收子进程；提前关闭输出也不能绕过截止或忙转。随后在同一引擎队列执行 `vpn disconnect`，取消 Cisco 守护进程的尝试；手动/按需断开仍按原入口恢复直连，离线暂停则维持保护（§60）。

快速失败按 `Login failed` 应答被读取的时刻与提交密码的时刻分类，不把 EOF/进程回收等待计入批准等待；没有应答时刻的失败按拒绝处理，不自动再发手机确认。正式阈值仍为 20 秒：19 秒收到失败、25 秒才回收仍是拒绝，21 秒收到失败才是批准超时。假 CLI 的快速失败立即回复并延迟一秒退出，测试阈值保持 0.5 秒；批准超时夹具等待约 1.3 秒，两类原断言均保留。此前接线测试的快速失败误分类已修正；脚本通过不代表真实手机批准已实测。

此处共用 §64 的 CLI 取消实现，不保留重复的状态或计时器，也不改后台服务 XPC 方法、同证书校验与保护票据规则。验证包括 Rust 的准备期间停止、拒绝 TERM/提前关闭输出，以及真实 Swift 外壳驱动假 CLI 的活动登录取消、离线取消和恢复。真实签名、真实 Cisco 网关超时与旧输出到达时的停止效果需 I40 实测。实现上游 PR：待确认。

## 四十七、版本标签触发自动发布（2026-11-13）

维护者选择把现有发布证书的私钥保存到 CI，并要求避免每次 push 都发布安装包。
普通 main push / PR 仍只运行 `.github/workflows/ci.yml`；推送 `vMAJOR.MINOR.PATCH` 标签才触发 `release.yml`。
版本号和构建号由维护者在准备发布时更新；标签必须与 App 版本一致，且指向已进入 main 的提交。

### 47.1 检查与签名边界
无秘密的 checks job 等待该提交的 main push CI，核对 `rust-linux`、`macos` 两项成功。
旧提交、PR 或其他分支的成功记录不能代替；取消、失败、缺少任务或截止仍未完成都停止发布。
之后的 publish job 使用 macOS 15 Apple Silicon runner，并在构建前确认 `uname -m` 为 arm64。
（2026-12-01 起另有 package-intel job 在 Intel runner 上构建 x86_64 包，见 §79.3。）

固定身份仍为 §35.5 的 AlwaysConnect Local Dev，`install.sh` 的 RELEASE_SIGNER 不变。
私钥和加密口令仅保存为 GitHub `release` 环境的两个 Actions secrets；环境只允许 `v*` 标签。
普通 CI、fork PR 和 main 分支任务不能读取这些环境秘密。
runner 在私有临时目录中解码、导入临时钥匙串，允许 codesign 使用，结束时无论成功失败都清理。
本机仅按证书指纹导出这一项发布身份，临时加密容器在上传后删除，不导出 VPN 登录身份。

### 47.2 打包与公开
复用 `package-release.sh`：版本匹配、同一签名者、构建路径扫描、安装包和校验文件、第三方对应源码包。
`verify-release.sh` 重新解开 ZIP，核对包内版本、固定证书、App/后台服务/openconnect 的 arm64 架构和独立运行所需的库。（§79.3 起两份包都核对，并要求第三方源码包覆盖两份包的 openconnect 源码清单。）
`release-ci.py` 先创建草稿、上传三个附件，重新下载并逐字节校验，通过后才公开并设为 Latest。
公开前再次核对标签仍指向同一提交；`v*` 标签禁止更新和删除，新正式版本须高于已有正式版本。
公开版本不覆盖，失败仅可重试同一提交的草稿。
发布说明由 GitHub 从提交与 PR 自动生成，并保留真实网络待测清单的提示。
此流程只发布安装包，不替换维护者机器上的 App，也不操作网络、钥匙串密码或后台服务安装状态。

### 47.3 验证范围
`scripts/release-ci-test.py` 用无网络替身注入错误版本、错误提交、失败或缺失 CI、已有公开版本、不同提交的草稿、附件损坏及多余附件等情况。
断言同时检查：有效流程必须在下载核对后才公开，同一提交草稿可重试，较旧版本不能设为 Latest。
workflow 的表达式、权限与 shell 经 actionlint 检查；签名导入、真实 runner 打包及 GitHub 上传由首次 v0.2.7 Release workflow 做端到端验收。

### 47.4 发布不再等 main 把同一份代码再测一遍（2026-11-26）

维护者问："现在发版怎么这么长时间？能不能优化下"。v0.3.3 从"可以 发吧"到公开约 16 分钟：
- 合并后 main 把同一份代码的 CI 又跑一遍，约 7 分钟；
- 打包签名约 3.5 分钟；
- 其余约 4 分钟是操作之间的等待（合并、等 CI、打标签）。

那 7 分钟是重复的：PR 的 CI 已经测过同一份代码。PR 的 CI 跑在 GitHub 的合并引用上，即 PR 头与当时 main 的合并结果。所以如果 PR 头在合并前已经包含 main，合并结果与 PR 头的代码完全相同，PR 的 CI 测的就是要发布的代码。

- 闸门新增一条通过条件（`same_code_pr_run`），以下全部满足时，采用这次 PR CI 的结果，不再等 main 的 push CI：
  - 标签提交与某个 PR 头的代码树相同；
  - 标签提交要么就是这个 PR 头（main 快进到它），要么是把它合进 main 的合并提交，且合并前的 main 已在 PR 头里；
  - 这个 PR 的目标分支是 main；
  - 这个 PR 头最新一次 CI 已完成且成功，四个必需 job 全部成功。
- 任一条不满足时，照旧等 main 自己的 CI。版本、main 祖先、标签指向等检查不变；签名仍在闸门通过之后。
- 操作上，合并后立刻打标签，由闸门判断，不再人工等 CI。预计从同意到公开约 5 分钟（主要是打包签名）。
- 验证级别：
  - `release-ci-test.py` 新增用例：同一代码通过；代码不同、未包含 main、最新一次失败、未完成、push 事件都不算；只有"合并前 main 已在 PR 头里"的合并才算（在临时 git 仓库里真实构造）；同一代码时闸门不等待，代码不同时等 main。
  - 用真实历史回放：v0.3.3、v0.3.1、v0.3.0 三次发布都会立即命中对应 PR 的 CI，四个 job 全绿。
  - 实际用时以下一次发布为准。
CI 发布不代表真实 VPN 行为已经实测，原有 mac-proof 清单继续适用。


## 四十八、DNS 绑定、动态直连撤销与 UDP 路径加固（2026-11-16）

本批按维护者要求先交付代码与隔离测试，不安装、不操作当前网络、不推送或发布。
目标是走 VPN 的 DNS/TCP/UDP 使用企业 VPN；明确直连的网站继续使用物理网络的 DNS 与家庭路由。
企业网关按不同目标选择不同出口是正常行为，不以全部公网 IP 相同作为验收条件。

### 48.1 公司 DNS 绑定当前隧道，系统不再旁路转发器

`Upstreams.tunnel_if` 与网关下发的 DNS 同批更新。UDP 与 TCP 都在连接之前设置 IP_BOUND_IF；
没有当前接口、接口不存在或绑定失败即不查询，不以不绑定的 socket 重试，也不改问本地服务器。
UDP 连接到指定上游，只接收该源地址/端口的回包；事务号、QR/opcode 和完整问题名称/类型/类都须一致。
路由学习还复用有界的 IN CNAME/A 校验，只接受从问题名出发的地址，不把无关记录变成直连许可。
DNS 本身不是经加密认证的协议，上述校验不等于验证了上游身份。

connect 记录本次接口；attempt-reconnect、进程退出、新进程登录前与物理网络切换将接口设为不可用，
直到 connect 或 reconnect 确认。本批 reconnect 钩子重新报告接口和脚本环境中的 DNS（包括空集合）。OpenConnect 9.21 的脚本环境可能仍为首次建隧道时的快照，当前协商的取值见 §六十七。
接口编号仅在本次配置更新时取得，UDP/TCP socket 仍在 connect 前绑定；绑定失败不降级成无绑定查询。规则、上游与停止操作共用查询代次；旧代次不能提交路由或返回旧答复。
直接查询继续绑定物理接口；VPN 不通期间，明确直连仍可问本地 DNS。

分流启动后，系统 DNS 只填 127.0.0.1，不再附带未经绑定的备用服务器；即使网关未下发 DNS，也保留转发器入口。
因此转发器异常时域名解析会等待/失败，而不是回退到其他解析器。53 端口已被占用时仍沿用原来的“全部走 VPN”退化，
不会启动另一套转发器；这一退化以及非自建/Cisco 模式仍由系统或 Cisco 管 DNS，不属于本批接口绑定保证。

### 48.2 动态直连有来源，更新与 DNS 答复在同一队列提交

`split_policy.rs` 保存本会话的“查询名 → 地址/直连来源”，新答复替换该名字的旧地址。
域名规则删除或修改时先作废在途查询，再重新核对旧来源，撤销失效的防火墙表项及主机路由。
仍由其他直连名字使用的 IP 保留；若该 IP 被实际 VPN 查询使用，或其直连规则被撤销，则 VPN 优先。
已观察的 VPN 地址按域名保留到本会话结束，防止 DNS 轮换后仍在用旧 IP 的连接又被带去直连。
使用者将一个域名明确改为直连时，解除这个域名自己的旧 VPN 记录，等本地 DNS 新答复后生效；其他域名的记录不能被解除。
两个站点共享 IP 时，部分明确直连也可能保守地继续走 VPN，直至其他 VPN 来源被明确改成直连或会话结束。

DNS 工作者不再锁住引擎并自行增路由，而是发出带代次的观察，在引擎串行队列里核对当前规则/网络/会话，
先撤销旧放行，再移除路由；新增时先持久记账、装路由，最后加防火墙许可并确认。完成后才交回 DNS 答案。
手动停止后的排队观察同样被拒绝；重新开启断线保护从当前策略重建，不能重放旧的追加列表。
已删除的路由同步移出台账，避免最终清扫再删除同地址的后来路由；记账或路由安装失败时不宣称已经装好。
防火墙删除失败或路由撤销失败会保留未完成状态并提示保护状态未确认，不把失败当成清理成功。

上限为 4096 个查询名、当前与历史合计 8192 个名称地址关联；到达上限即撤回动态直连，
本会话剩余时间只保留显式 IP 网段直连。不能为腾出空间丢掉 VPN 冲突再放行。
完全相同且已确认的地址观察只省掉重复的引擎队列提交，不缓存 DNS 答案、不省略上游查询，也不跨代次复用确认；
确认记录上限 4096 名字/8192 地址关联，更新或停止即清空。没有新增常驻线程或定时器。
显式 IP/网段规则与局域网本来就按地址直连；它们属于使用者明确选择的例外，不由域名冲突覆盖。

### 48.3 UDP/STUN/WebRTC 使用隧道路由

vpnc-script 除全局 IPv4 默认路由外，还为当前隧道安装 `-ifscope <utun> default -interface <utun>`，
供绑定 VPN 接口的 DNS socket 和 WebRTC UDP 候选使用。新隧道接替、手动恢复、崩溃后的台账恢复都撤销旧的限定路由，
仍使用既有 route-state；没有新增系统持久文件、安装步骤或 pf 写入口。
独立恢复工具也直接读取台账中经过 utun 名称校验的接口列表并去重清理，因此生成脚本缺失时仍有退路；不执行台账文本。

防火墙保持“隧道所有协议放行、明确直连放行、其余物理出口拦截”，没有禁用 STUN、WebRTC、UDP 或端口范围。
UDP 与 TCP 经同一套 IP 路由进 openconnect；DTLS 不可用时仍可由既有 CSTP/TLS 隧道承载，不要求 VPN 外层也是 UDP。
浏览器若把候选固定到物理网卡，断线保护仍会拦住它；本批不把这些物理 socket 透明改写成 VPN socket。
浏览器需使用 VPN 候选或走 VPN 的 TURN；真实浏览器候选选择与通话成功率仍需 I37 实测。

### 48.4 保证边界与验证

本方案按目标 IP 决定出口，无法区分同一 IP 上未被 DNS 转发器观察到的另一个域名。
已有应用缓存、应用自带 DoH、硬编码 IP、局域网和显式 IP 范围都受此限制。
地址清理在该名称的新答复、规则修改或会话停止时触发；没有新增按 TTL 到期自动撤销的计时器，因此尚未重新解析的旧地址仍可能保留；不能把“已观察共享 IP 时 VPN 优先”
写成任意应用逐请求隔离。IPv6 不下发 AAAA，公网 IPv6 由保护规则拦截，未新增 IPv6 隧道。
核对发现旧 DHCP 的 68→67 端口放行没有限定地址族，存在被 IPv6 UDP 借用的口子；本批限定为 inet。
保留 IPv4 局域网、fe80 链路本地与 mDNS，并显式允许目的 ff02::/16 的 ICMPv6 邻居发现及 fe80→ff02::1:2 的 DHCPv6；
这些目的地址不能路由到公网。IPv6 ULA/家庭全局前缀的单播设备仍需显式网段例外；没有新增自动放行所有 IPv6 私网。
物理 DNS 转发仍只支持 IPv4 上游，只有 IPv6 DNS 的家庭网络不在当前直连 DNS 支持范围。
既有规则允许其他 utun 通过的额外风险已提交维护者讨论，本批未擅自改变；它不是当前隧道独占保证。
当前进程的系统操作若被 macOS 拒绝，也不能仅凭内存状态证明实际路由/pf 已清除；界面保留恢复网络出口。

验证分层：Rust 回环 UDP/TCP、DNS 错源/错问题/无关地址、迟到答复、代次和共享地址事件序列；
真实引擎串行队列接线使用 no-routes 与私有台账；vpnc-script 使用 route/scutil/ifconfig 替身核对安装与撤销顺序。
这些属于单元/脚本/模拟接线级别，不等于真实网关、实际 pf 过滤或浏览器通话已通过。
App/后台服务真实 footprint、CPU 与每秒唤醒对照仍待 I37；本次不安装、不切换真实会话，不能复用旧数据声称资源不劣化。
最终命令、通过数与构建结果记在 HANDOVER；I37 保留真实 Mac 验收与资源表。


### 48.5 同网卡/网关的 DNS 变化，以及离线/唤醒

SystemConfiguration 外壳订阅物理服务 IPv4/IPv6、DNS 与 Global/IPv4 变更，只将“重新读事实”事件送进 Rust。
Rust 每次同时核对网卡、网关和本地 DNS：前两项不变但 DNS 改变时，也更新转发器代次及防火墙 DNS 放行；
事实没变就不重新装配置。暂时没有物理服务时清掉本地 DNS 和已确认的 VPN DNS 接口，不向旧本地 DNS 发送查询。
重连的 attempt/reconnect 也重新读事实。路由通知与原有 60 秒兜底保留；路由 socket 创建失败时兜底仍运行。
系统通知仅在会话期间注册，手动停止/释放引擎时取消；没有新增空闲轮询。真实睡眠唤醒的通知及时性仍需 I37。

### 48.6 自检读取实际系统配置，检查中状态改变即作废

自建连接的既有 runLeakCheck RPC 改经 Rust `network_check.rs`，Swift 只在后台工作队列调用并返回结果，不占会话串行队列。
核对：实际全局及本次接口限定默认路由；当前公司 DNS 绑定、系统首个解析器、每个公司 DNS 的限定路由；
VPN 网关的实际物理接口；实际加载的完整 pf 规则及 pf 状态；完整 ac_direct 表；本会话台账中的全部直连主机/网段路由与网关。
规则比较接受 pfctl 的已知格式化（协议/接口组展开、服务端口别名、隐含 keep state），多余放行和旧 DNS/网卡均不能通过。
各命令只读，固定系统二进制与结构化参数；每条最多 400 ms，总截止 2 秒，输出上限 512 KiB，结束回收子进程与读取线程。
App 原有自检 3 秒超时回落不变；自检复用既有 RPC。新增的网关解析 RPC 见 §48.7。检查前后比较会话、查询代次和策略快照；发生变化则全部提示重新检查。

检查关闭的断线保护只显示信息，不算防漏通过。仍允许其他 utun 时单列失败，不能声称只有本 VPN 可作为出口。
自检在使用者请求时运行，没有引入每次网络变化都执行命令的常驻检查。可用于换网、唤醒、重连及服务重启后，
但这些转换的真实系统效果、pfctl 实际打印格式与真实浏览器行为，仍需在授权装机后按 I37 验收。
诊断结果不含原始命令输出或真实地址；故障时始终保留现有“恢复网络”入口，不自动撤掉断线保护。


### 48.7 后台服务重启时也阻止系统物理 DNS 备用查询

继续核对发现：服务启动的旧台账恢复会撤掉系统隧道 DNS；即使运行中只填 127.0.0.1，系统或应用也可能选物理解析器。
自建连接的保护规则因此增加 DNS 屏障：先放行隧道/回环和 root 到当前物理 DNS 的 53 端口，再拦其余 53 端口，
最后才处理网关、局域网及直连地址例外。普通用户与系统解析器不能借局域网放行绕过转发器；物理 DNS 仅供后台服务转发直连查询与解析 VPN 网关。
UDP 上游使用 connected socket，既限定回包来源，也使系统可识别发送 socket 的身份。root 属于既有信任边界，
本规则不承诺限制其他 root 程序；mDNS/局域网发现维持既有例外。53 端口转发器没启动时，自建连接仍保留这道物理 DNS 屏障。
Cisco 模式不应用新屏障，继续由 Cisco 管理公司的网络策略。

VPN 网关本身是建立隧道前必须解析的控制目标。新增 `resolveGatewayIPv4`，受后台服务既有签名/单用户校验约束；
只接受主机名，不允许调用者指定上游或网卡。系统外壳读取当前物理网络与 DNS，Rust 在物理接口解析该网关，
随机事务 ID、回包源/问题/CNAME 校验与普通转发共用，最多两台上游、每种传输每台 200 ms。
已有保护在后台服务重启后会先按当前物理事实刷新 root DNS 白名单（仍经 NetworkGuard），然后才解析，不放开普通程序。
App 仅在已安装后台服务与包内 code-directory hash 一致时调用新方法，3 秒超时后使用已有网关地址记忆；
结果为空也不调用系统 DNS。原 connect/disconnect/getStatus 签名不变，证书转接、单隧道与用户的直连名单不变。
没有新系统文件/偏好项；`strictDNS` 是既有 guard.json 内的可选字段，新旧记录通过 decodeIfPresent/default 兼容。

验证级别：Rust 回环网关解析与坏接口/坏名字负例、完整 pf 顺序断言、实际 Swift 方法抽取的替身接线
（同版本门控、3 秒超时、迟到/重复回复、空解析只用已记住的网关地址且不碰系统解析器）；这些不等于真实 XPC 或内核 UID 匹配已验证。
真实用户/系统解析器发包被拒、root 转发可用、服务重启后网关重新解析及旧后台服务兼容均列入 I37。

### 48.8 本地隔离开销记录

为避免安装或动当前网络，使用独立 Rust 引擎进程 + 外部回环 DNS 客户端/模拟上游；模拟 openconnect 不创建隧道，
路由关闭，pf 工具关闭。基线为本批起点 main，候选为本批核心；各 65 秒负载、1000 个轮换域名，目标 100 次/秒。
实际 5438 / 5551 次查询，均无失败。预热 18 秒后，footprint 一次，top 4 次间隔 10 秒（首个累计样本丢弃）。

| 隔离核心进程 | phys_footprint | CPU（三个区间） | top idlew |
| --- | --- | --- | --- |
| 修改前 | 1520 KiB | 2.2%、2.3%、3.3% | 均 0 |
| 修改后 | 2640 KiB | 3.2%、2.7%、3.9% | 均 0 |

增加的内存包括 1000 个域名的路由来源、VPN 历史与已确认观察，均有数量上限；没有新增常驻线程/计时器。
CPU 区间重叠，中位数由 2.3% 升至 3.2%；这一轮短采样不足以确认真实 App 的资源不劣化，开销尚未验收。采样期间机器有其他构建活动，idlew=0 也不是整机空闲唤醒的证明。
完整 App/后台服务的同签名、同网络、三次至少 60 秒对照仍按 I37 待测。本表不是装机性能验收，不引用旧版 App 的数字代替本批。


## 四十九、独立审查后的恢复与时限修正（2026-11-16）

审查基准为 §48 的首次提交。以下为代码与隔离复现的修正，不将模拟结果当作真实网关验收。

### 49.1 PF 编译结果的语义比较
`network_check.rs` 用系统 `pfctl -n -v` 对中性规则产生的输出作为夹具。允许同一个 quick 屏障内重复 pass 被合并；
TCP flags 明确规范化为 `any` 或 `S/SA`，省略 flags 时按 no-state/默认 keep-state 语义解释。
不得把 no-state 的 flags-any 放行与 SYN-only 混为相同，也不得把 DNS block 移到 LAN 放行之后。
这修正了本来正确的加载规则因编译器展开/默认值被误报的问题；没有放宽实际过滤规则。
验证级别：真实编译器只解析不装载；Rust 正反例。实际加载的规则读回仍需 I37。

### 49.2 短暂物理抖动的 DNS 重新确认
connect/reconnect 保存本次子进程代次、接口编号和名字。物理事实短暂消失时仍停用 VPN DNS；恢复后，
只有原进程仍活着、代次一致、同一个接口编号仍存在且没有内部重连待确认，才恢复绑定。
不要求一定再来一次可能不会发生的 reconnect 钩子；身份不符立即撤销已有绑定并推进查询代次，恢复时直接使用已确认编号，不再按名字取得另一个编号。
不发起新的自动断开、不撤保护、不取本地 DNS 替代。
接口或代次变化时保持关闭并提示重新连接。未确认期间显示重新核对状态，原有手动恢复出口保留。
验证级别：真实 reducer + 回环接口，覆盖事实消失后无新钩子恢复、内部重连、子进程换代；未切真实网络。

### 49.3 已被系统撤销的路由按幂等处理
删除命令失败后，读取一次有截止和输出上限的完整数字 IPv4 路由表，核对精确主机/网段。
确认目标已不存在时清掉内存和台账，后续无关 DNS 不再被旧删除任务拖住。
启动/完整清理逐条保留未知或失败的普通条目，以同目录随机 0600 临时文件 fsync/rename 原子更新台账；不再忽略底层失败后删除整份记录或误报 removed。
独立恢复也仅移除已结清条目，未知地址事实或删除失败保留 direct-routes；本机地址恢复后可以重试。
读表失败、格式不明或精确目标仍存在时保留错误，不能用命令非零退出码猜测“已不存在”。
验证级别：路由命令/读表替身与实际引擎队列，覆盖已不存在、仍存在、未知输出和无关 A 查询。

### 49.4 网关解析的总时限与并发限额
Rust 的一个网关许可携带从接收请求起算的 800 ms 网络预算，全服务最多 4 个在途许可；队列中过期的请求不再查询。
UDP/TCP、connect、每次部分读写与帧头/帧体都使用剩余绝对截止，慢速逐字节不能不断重置 200 ms 超时。
App 原有 3 秒回落保持。许可由 Swift 的不透明资源外壳持有并释放，限额、时钟和决策仍在 Rust。
物理 DHCP DNS 改从 SystemConfiguration 的 DHCP option 6 读取，按服务 ID 查，Rust 解码字节；不再为此启动 ipconfig 子进程。
普通 DNS 上游也有总预算，客户端 TCP 读写同样有帧级截止。操作系统配置/PF 本身失去响应不由网络时限证明可用；并发限额始终限制该入口占用。
验证级别：回环慢速 TCP、过期许可、并发限额、坏接口、DHCP 数据解析与 XPC 接线替身；真实 XPC/内核行为仍需 I37。

### 49.5 限定默认路由的生命周期所有权
`AC_TUNS` 仅保留本项目写过 DNS 的历史，不再作为限定路由删除列表。
既有 route-state 新增当前待撤销的 `AC_SCOPED_TUN/INDEX/ADDR`，与 `AC_BOOT` 同批先记账再变更。
旧路由退休后清掉这份所有权，切到新隧道后不再重复删除旧名字；当前开机、接口编号与地址都一致才发删除。
跨开机或没有所有权的记录不删接口路由。已不存在的限定路由可由只读表确认退休；真正失败保留剩余所有权供重试；下一次 connect 独立处理剩余所有权，不依赖已清空的 DNS 历史字段，确认退休前不得覆盖。
脚本非零退出被上层识别为 pending，不再仅凭能启动就报告 restored。
独立恢复读取器使用同一身份要求，不执行台账内容。没有新增系统文件，原卸载/恢复继续删除 route-state。
验证级别：真实脚本配系统命令替身，覆盖名字重用、编号变化、地址变化、跨开机、坏数据、已不存在和失败重试。

### 49.6 常用 DNS 答复的开销
单条 IN A 答复使用不分配名字映射表的快路径；复杂答复继续走已有有界 CNAME/区段校验。
逐字节变异和截短测试将快路径与严格解码器对照，不能以提速为由弱化事务号、问题、类、owner、长度或 flags 检查。
减少名字处理与重复确认的分配，UDP 缓冲通过 socket2 的 MaybeUninit 接口接收，只把已初始化的前缀转成返回值；
不缓存 DNS 答案、不缩小最大 UDP 答复、不新增常驻缓冲或计时器。停止时确认/名字表的容量一起释放。
重复隔离采样以原 main 为基线，三个 65 秒 CPU 时间窗口中位为 2.699%；修正阶段的三次对应为 3.414%，后续减少重复 timeout 设置的一次为 3.399%。
每个窗口有 60 秒 top 样本，目标每秒 100 个查询、1000 个名字，实际约每秒 85 次，未出现查询失败。
这些是无路由、无 PF 的核心进程数据，不是完整 App/后台服务真实 VPN 验收；当前不能判定满足“开销不劣化”，公开发布仍待完整资源验收或维护者明确调整本次门槛。
§48.8 是首次版本的数据，不能冒充这些修正后的数据。


### 49.7 DNS 特殊地址的准入与控制路由保护

格式正确的 A 答复不等于可以改全局路由。动态学习排除 0/8、127/8、IPv4 link-local、组播/保留范围及当前所有接口的本机地址，
保留正常公网和 RFC1918 私网直连。DNS 答案自身仍如实返回，0.0.0.0 屏蔽语义、本机访问不因“不学习”而变成系统同步失败。
转发、策略、引擎 PF 集合及最底层路由操作都有边界；特殊地址不新增、change 或 delete 主机路由，不进入动态 PF 表。
恢复读取旧台账同样保留控制地址/本机地址；不能把旧的“已记账”当作删除系统原生路由的授权。
真正的普通单播安装失败仍提示保护未确认，不以撤保护解围。
验证级别：严格 DNS 解码、实际引擎队列和全命令替身，覆盖混合答复、重复 sinkhole、无关 VPN 名字、正常私网、旧控制地址台账；未改真实路由。

### 49.8 CI 内核 UID 屏障的证据

仅 CI 的随机 IPv4 回环端口测试从生产生成器提取 DNS 屏障；Root 只 sudo 执行固定系统 pfctl/nc，Python 服务仍为普通用户。
测试脚本不替换全局规则；父锚点缺失则失败。默认 PF 准备在工作流单独执行且仅允许空的主规则，已有非默认规则不被覆盖。
先做 root/普通用户的无屏障正例，再验证目标 anchor 的 root pass / user block 包计数增长，卸载后普通用户必须恢复；清理读回为空并检查本次 enable token 的归还。
本机只做语法/解析检查，不执行该装载测试；CI 实际结果另记。此证据不能替代用户机器完整生产规则、接口更换及真实网关的 I37。


## 五十、第二轮审核的失败路径修正（2026-11-17）

本节对应 §48–§49 的第二轮独立代码审查，修正基础保护、路由退休、静态网段重试与自检调用链四项问题。
实现和回归均在 Rust；Swift 只为持久化输入增加向后兼容的 `blockDirect` 字段。实现 PR：待确认（当前为本地分支）。

### 50.1 基础保护先装载，动态直连按成功结果启用

`load_pf` 先保存最新保护意图，装载隧道、网关、局域网与物理出口封堵的基础规则。
分流模式先省略动态表放行，再同步路由与表；同步成功才启用 `<ac_direct>` 放行。
启用前以 replace/flush 核对整张表；表更新或后续装载失败时保留基础集。
已经启用的动态例外撤销失败，也尝试切回基础集并保留错误，不能因可选路由、台账失败而跳过整套保护。
同一开机服务重启、同一服务中替换引擎时，旧动态例外同样先停用，等新会话重新核对；新空网段名单也覆盖旧例外。
首次基础装载失败以独立待办保留，同网络刷新和重复 DNS A 观察都可重试基础装载，不用循环执行缺少 record 的确认。
基础重试与可选直连同步分开，关闭保护或手动停止撤销该待办，不自动重新开启。
基础 PF 装载本身若被系统拒绝，仍明确报告未生效；软件不能把内核拒绝当作成功。

### 50.2 路由变更与退休事务

`direct-routes` 仍使用原来的 root 私有路径，新增 `install <目标> <网关>` 与 `retire <目标> <网关>` 意图行。
任何系统变更之前先以同目录随机 0600 临时文件、fsync/rename 原子记录意图；确认后的普通二列行才代表当前拥有的路由。
删除完成但最终写回失败时，内存保留“只待记录退休”的状态；错误向上传递，下次仅修复元数据，不再次执行删除。
启动清扫和独立恢复不重放中断的 install/retire 删除授权：只有只读确认不存在、被其他网关接替或属于原生/本机地址才退休。
删除前核对完整数字 IPv4 路由表中的精确目标与旧网关，忽略接口限定条目；未知结果保留 pending。
新增路由只做排他的 add，不再盲目 change 其他所有者；已存在且签名匹配的路由只借用，不写删除所有权。
换网不改借用路由，旧拥有路由被其他网关接替后也不再 change/delete；重新同步可尝试排他 add。
恢复脚本使用相同的先记意图规则，未结清条目保持在原台账，卸载与恢复入口不新增系统文件。

限制：系统路由没有本项目专属的不可复用 ID。目标与网关完全相同的外部替换、读表与操作之间的外部竞争仍不能绝对识别；
进程恰在意图与确认之间中断，可能留下不自动删除的同签名路由。此时显示 pending，保留记录而不猜测删除；不能宣称所有崩溃状态均自动恢复。

### 50.3 静态网段与换网失败保留重试

静态网段按实际已管理集合计算新增/删除，不再无条件把期望集合记成已完成。
新增、删除或记录退休失败后保留错误，原网络事件与已有兜底刷新重试，不新增轮询线程或计时器。
网关切换失败单独保留待办；即使之后网卡和网关相同，也会重试，成功后才确认当前网关。
动态路由未收敛时不重新启用动态表放行；显式 IP/网段规则仍按既有 IP 语义生效，保持 §48 的共享地址限制。

### 50.4 自检核对实际 PF 调用链

读取 PF enabled、主规则、必要的 com.apple 父规则/子锚点，再核对本项目完整编译规则。
仅确认已识别的无条件直接调用或 Apple wildcard 调用；多余过滤规则、未知分支或其他非空子锚点保守显示未确认。
“物理公网 IPv6 受保护”依赖同次完整判定；PF 关闭、父锚点未引用或有提前放行时不再显示通过。
保守未确认不代表必然漏网；真实系统的规则打印和调用链仍按 I37 验收。

### 50.5 验证范围

Rust 回归覆盖首次连接/重新开启保护的可选路由失败、活动直连撤销失败、整表重载失败、删除完成后退休写失败、
读台账/原子 rename 失败、借用/外部接替路由、静态网段新增/删除重试、网关切换重试及 PF 调用链负例。
恢复脚本用系统命令替身覆盖中断意图、后来路由接替与未知读表；这些均不修改真实路由/PF。
普通/优化 Rust 完整串行测试均 188 通过、2 原有忽略；App/后台服务编译、链接及原身份签名通过。
独立复审两条原始 P1 反例已由失败转为通过，审查员另执行 28 条不同的引擎/Guard 相邻测试通过。
最新完整 local-checks 其余检查通过，接管场景的旧 LAN 夹具断言失败；补入当前 LAN 名单后，该场景定向重跑通过。
这组结果不覆盖 §50.6 的已复现端口寿命问题，不宣称整体无阻断或真实验收完成。
首次 harness 旧断言按基础集→整表替换→启用放行的顺序修正；重连断言允许中间诊断行，仍要求真正恢复 connected。
I37 所有真实网络项目保持待测。
§49.6 的隔离资源差距尚未获得完整 App/后台服务验收；本节未新增资源通过结论。


### 50.6 测试发现的既有 DNS 停止端口问题（后续修正见 §51）

完整 Rust 并行测试曾在 `forwards_and_routes_before_answering` 的 stop 后端口复用断言失败；单项及完整串行重跑通过。
进一步在临时源码用阻塞的策略确认回调确定复现：stop 已退出监听线程，但在途 UDP 任务仍持有监听 socket，立即重新绑定返回 AddrInUse。
基线每条任务复制 UDP socket 同样会延长端口寿命；本批共享 Arc 并未消除这个旧窗口。
已证实普通独占绑定会失败；产品的 reuse 选项下是否影响立即重启仍待专门验证，不能把串行通过解释为端口寿命问题已修。维护者于 2026-11-17 明确要求继续修复，本批处理方式与后续验收见 §51。
测试仅回环临时端口、临时导出源码和阻塞回调，不修改真实 DNS、路由或 PF；I37 及发布验收仍未完成。


### 50.7 严格拦截时的 PF 旧状态核验（2026-11-21）

严格拦截的核验先确认 PF 已开启、本项目规则符合当前策略，再按实际主规则和已加载的锚点检查调用链。
Apple 通配锚点按内核的名称顺序核对，检查到本项目的无条件调用为止。前置快速放行、前置快速拦截、
无法解析的调用和读取失败分别返回未确认。

旧状态先按接口、方向、协议、地址与端口核对。保留绑定回环的状态及当前物理口的允许流量。认证前保留其他 utun 的既有状态，同时判为保护未确认，
物理口 TCP/UDP 目的端口 53 优先拦截。浮动状态、未知接口和无法判定的地址转换返回未确认。
Darwin 的 `pfctl` 只支持按接口与源、目的地址删状态，内核匹配的是 LAN 侧地址，状态列表可能省略
转换前的外部地址。只有确认同接口没有其他状态会命中选择器，且重读时同一状态标识仍然匹配，才发出删除。
删除后再读状态表。读取与删除是分开的内核操作，期间有外部变化仍可能影响结果，核验不能作持续保证。
所有错误只返回类别，诊断不输出地址或原始规则。

验证级别：Rust 合成状态表与模拟 pfctl 检查规则顺序、放行项、源和目的方向、有歧义的选择器、
状态变化与删除读回。实际保护接线、PF 输出兼容性、物理网卡抓包和资源对照需在整合后核验。

## 五十一、DNS 停止与重启的监听资源（2026-11-17）

维护者确认继续修复 §50.6 的既有端口寿命问题。实现 PR：待确认（当前本地分支）。
本节保持单隧道、DNS 绑定与名单机制，修改集中在 Rust 转发器的监听生命周期。

### 51.1 停止时释放 UDP 监听句柄

每条 UDP 任务不再复制监听 socket。每次监听只创建一份共享回复句柄，任务只持有可撤销的门闩；
同步仅包住非阻塞 send，不包住上游查询或等待引擎确认。停止先撤销回复句柄，再唤醒并等待监听线程退出。
因此在途查询即使停在策略确认回调里，stop 返回后 UDP 端口也已释放，旧任务无法经新监听器回包。
不在引擎锁内等待工作队列清空，避免查询等引擎、引擎又等查询的相互等待。

### 51.2 旧任务与新监听分代

每次监听持有独立的 active 标记。UDP 排队任务、已接收但尚未读完问题的 TCP 任务，在读取当前 DNS 配置时同时核对该标记。
停止后不能因转发器已重新启动，就拿新代次和新上游处理旧任务；已发出的旧查询仍由原 epoch 拒绝迟到确认。
TCP 已接收连接的读写继续受原有五秒帧截止约束，不会占着新监听器等待旧确认。
start/stop 对监听状态串行，包含停止、绑定与启动失败收尾；启动失败保持停用，不留下未登记监听线程。
监听器处理持续输入时检查 active，因此停止不必等 UDP/TCP 接收队列彻底变空。

### 51.3 验证与开销

原始“阻塞确认回调→stop→独占绑定 UDP”反例已由失败转为通过。
另覆盖未释放旧确认时立即启动并处理新查询、旧 UDP 不回包、旧 TCP 不查询新上游、并发启停与绑定失败后恢复。
普通/优化 Rust 完整测试均 192 通过、2 原有忽略；四条生命周期测试另重复 80 次全部通过，包含 800 次并发启停循环。
App/后台服务编译、链接及固定身份签名通过，整套 local-checks 为 FAILS=0；候选 ZIP 的版本、arm64、签名、内置依赖与对应源码包核对通过。
独立干净上下文审查对生命周期增量定向通过：18 条原有 DNS 测试、8 条独立故障时序测试通过；资源对照见 §51.4。
这些是回环、命令替身与编译级验证，不包含真实 VPN、系统 UID/PF、XPC 签名、家庭 IPv6/WebRTC 或 I37 的真机验收。


### 51.4 上游接收缓冲分配与资源对照

UDP 仍保留 65535 字节接收容量，改在调用栈上使用未初始化字节数组，recv 只写入实际长度，
只把已初始化前缀复制到结果 Vec。移除每次查询的 64 KiB 堆分配和 Vec 原始指针所有权转换；不保存常驻大缓冲。
补充超过 8 KiB 的合法 TXT 回复经实际 128 KiB 工作线程完整转发的回归；首版 64 KiB 模拟回复超出 Darwin 默认 UDP 发送限制，
失败在模拟上游 send_to，已缩小该夹具且保留失败证据。测试不修改系统或 socket 默认限制，不声称任意 64 KiB UDP 传送已验收。
普通/优化 Rust 各 193 通过、2 原有忽略；缓冲修改后的 App/后台服务另完成编译、链接和固定身份签名，Swift DNS harness 为 FAILS=0。
缓冲增量的独立定向审查通过，普通/优化各三项相关回归通过；不以此替代完整资源门槛。

完整构建结束后重新导出当前 main 源码编译基线，固定无路由/无 PF 的核心进程、回环上游、1000 个轮换名字，
目标每秒 100 个查询；预热 20 秒，按 65 秒进程 CPU 时间窗口与其中 60 秒 top 采样观察。

| 隔离版本 | footprint | CPU 时间窗口折算 | top idlew | 查询失败 |
| --- | --- | --- | --- | --- |
| main 基线 | 1472 KiB | 2.500% | 0 | 0/6981 |
| 监听生命周期修正 | 2288 KiB | 3.109% | 0 | 0/7030 |
| 栈缓冲改法的隔离原型 | 2320 KiB | 2.907% | 0 | 0/7012 |

每行只有一次窗口，不将 CPU 降低解释为统计验收通过；footprint 的小幅差值也不足以判定该缓冲改法的真实内存影响。
本批整体相对 main 仍有资源差距，完整 App/后台服务的“不劣化”未获验收，不能以这些隔离数字批准发布。
I37 的同 Mac/签名/网络三次真实对照仍待维护者明确授权安装与网络测试；所有实际路径验证也保持待测。

## 五十二、Claude 审查后的可用性与状态修正（2026-11-17）

对 f52961d 的独立审查提出一项 P1、五项 P2 和一项开销建议。本节按实际反例修正；实现 PR 待确认（本地分支）。

### 52.1 DNS 观察与可选直连收敛分开

`SplitPolicy.observe` 仍记录所有已观察的 VPN 归属，但只在有效动态直连集合变化时要求路由同步。
缓存有效地址集合，关联数量增量计数；纯 VPN 新名字不再逐个遍历全部归属、getifaddrs 和全量直连核对。
答案是否可以发布按本次地址核对，不再用“所有直连新增都成功”作为无关公司域名的条件。
可选新增逐地址处理；只给路由、台账与 PF 都确认的地址授权，其余保留重试和提示。
安装已成功而最终台账写回失败的地址也不授权，恢复元数据后原查询可重试。
路由新增保持批处理，按逐地址已安装且已持久化的结果授权，避免每个地址重复改写台账和 fsync。
PF add 部分生效后报错时，先暂停动态表，再精确替换已确认集合，避免留下未跟踪许可。
必要撤销仍先收回 PF 许可，再移除旧路由；撤销失败时保守暂停动态表，受影响答复不发布，无关 VPN 地址继续解析。
本节修订 §50.1 的失败分级：基础保护失败/撤销未确认与可选新增失败分别处理，不用撤掉保护恢复服务。

### 52.2 有界记账与可见退化

4096 个名字、8192 个当前/历史关联的会话上限保留；VPN 名字也占用容量，内部重连不会清空历史。
达到上限撤回动态直连、保留公司 VPN，仍是安全侧选择；不会通过丢弃已观察的 VPN 所有权给新直连腾位置。
现在以 Rust 的 `splitWarning` 独立状态传输，在面板明确提示“分流记录已达到容量上限，本次连接暂时全部走 VPN；请重新连接以恢复按网站分流”。
`getSplitStatus` 为增量 XPC；原三个 Phase 1 方法和 `getSplitActivity` 不改签名。
新方法只问哈希完全匹配的后台服务，三秒超时；沿用可见面板的刷新，不增加常驻轮询。设置进程由现有私有快照同步提示。
这是消除静默退化，不承诺无限容量；“全部走 VPN”指撤回动态域名名单许可，局域网和显式 IP/网段规则仍按原契约生效。手动断开、新会话清空该状态。

### 52.3 网关引导与慢 DNS

根服务的网关解析网络总预算由 §49.4 的 800 ms 修订为 2400 ms，仍最多四个在途许可、最多两个上游。
剩余预算按上游数及 UDP/TCP 槽位分配，不再固定每次 200 ms；350 ms 回环延迟可成功，慢速逐字节仍消费同一绝对截止。
App 原有新解析 RPC 的三秒回落保留。旧后台服务不会被问不存在的方法；数字 IPv4 网关本地校验后直接使用，不依赖 DNS 或新 RPC。
专用入口失败/不支持时，App 通过既有签名通道新查询 `getNetworkHeld`；只有明确回复 false 才由 Rust 授权对网关名字使用系统引导。
true、无回复、未知状态一律只用已记住的网关地址，不允许系统回落；所有网站查询的公司 DNS 绑定与物理 DNS 屏障不变。
首次未封网引导因此可使用系统的慢 DNS、IPv6-only DNS或非 DHCP 配置；保护期间 root 直接查询 IPv6-only DNS 仍未支持，缺少已记住的地址时保持失败。
这修订了 §48.7/§49 早期“任何状态都只用记忆地址”的行为；不把未知状态当作未保护。

### 52.4 网关 RPC 不改写活动连接

Guard 按 Rust 引擎持有者记录实际活动生命周期，向系统外壳提供已加载的物理接口和本地 DNS 上下文。
网关引导优先使用该上下文，不再按网卡名字排序覆盖活动有线/Wi-Fi 路径。
真正发送之前在 Guard 内再次核对；活动引擎的接口/上游已改变时，旧请求失败，不修改现有许可。
引擎结束、进程重启后无活动上下文时，才按新的系统事实刷新引导许可；Cisco 持有者的配置保持不由此改写。

### 52.5 清理待办与封网状态分开

`local_network_held` 只将 Guard 保护集或默认路由/DNS 的 route-state 作为暂停依据。
单独残留的 direct-routes 主机例外、install/retire 意图不是封网证据，不再因此阻止后台服务空闲退出或让面板永远显示暂停。
台账仍保留供诊断/下次恢复，未知或同签名外部路由仍不猜测删除；这不是把未结清任务假报为已清理。

### 52.6 PF 表重载收敛

无初始地址的 persist 声明通常保留表内容，旧文档“重载一定清空表”的描述过强。
Guard 在启用动态放行之前与最终规则 load 之后都精确 replace/flush 完整表；重载保留或清空表的实现都能收敛。
后置表操作失败会报错并尝试回到基础集，不显示完整成功；更新网段与无活动引擎的引导刷新统一使用该事务。
验证包含“每次 load 清空表”的命令替身和后置 replace 失败；真实 macOS persist 行为仍按 I37 实测，不能把替身当内核证据。

### 52.7 验证范围

先运行原反例并观察失败，再修正：单条直连冲突后的五个无关 VPN 名字、容量提示字段、纯 VPN 观察不触发同步、只剩清理台账、
活动多网卡 DNS 不被覆盖、最终规则 load 清空表、慢 DNS、旧服务未封网引导及数字网关。
补共享地址撤销失败只影响相关答复、部分成功地址仍可用、安装后台账失败不得授权等负例。
普通/优化 Rust 全套均 205 通过、2 原有忽略；原始反例均先复现失败再修正。
独立定向复核对冻结产品差异通过：49 条不同 Rust 测试及两组 Swift 实际方法替身接线通过；另有 2000 轮策略集合/计数对照。
最终 App/后台服务编译、链接、固定身份签名及整套 local-checks 通过（FAILS=0）。
隔离资源对照单独记录，不据此替代真机验收；未安装、未改变当前网络或发布。
真实网络/系统 UID/PF、休眠换网、浏览器 UDP/WebRTC 与完整资源门槛继续列为 I37 待测。

### 52.8 本轮隔离对照与交叉复审

将修正前 f52961d 与修正后 983ed72 分别新导出、用相同工具链编译，完整构建结束后顺序测量。
沿用无路由/无 PF、回环上游、1000 个轮换名字的核心负载：目标 100 次/秒，预热 20 秒，CPU 时间窗口 65 秒、其中 top 60 秒。

| 本轮候选 | footprint | CPU 时间窗口折算 | top idlew | 查询失败 |
| --- | --- | --- | --- | --- |
| 修正前 f52961d | 2480 KiB | 2.748% | 0 | 0/6982 |
| 修正后 983ed72 | 2464 KiB | 2.940% | 0 | 0/6979 |

起始 20 秒累计进程 CPU 0.922→0.698 秒，包含启动与首次名字记账；稳态单窗口略高，内存基本相同。
每版只有一次窗口，不能据此判定统计差异或满足“不劣化”；它也不是对 origin/main 的完整 App/后台服务真机验收。
整体资源门槛仍未通过，本次不以隔离数字批准发布。维护者要求修复后再交 Claude，第二轮审查以固定代码提交 983ed72 为对象；本小节只增加验证记录，不改变被审代码。

## 五十三、第二轮非阻断意见收尾（2026-11-17）

Claude 对 983ed72 的第二轮复审确认首轮问题关闭，没有新增阻断项，保留两项 P3 建议。本节处理这两项，不改变明确直连的上游/路径意图。

### 53.1 可选新增按地址限频重试

新增直连持续失败时，客户端重复 DNS 请求不再每次执行 route add/netstat。Rust 为尚未收敛地址保存 1、2、4、8、16、30 秒封顶的重试截止。
不新增计时器，复用客户端查询和现有网络刷新；到期时才再次尝试。其他新地址不继承旧地址的冷却，必要撤销与基础保护恢复不受退避限制。
通过原有 splitWarning 显示受影响网站，并提示可移出名单或重新连接；失败未解除时不自动改用 VPN 代替用户选定的直连路径。
成功、规则编辑、物理路径改变、手动停止会清理相关截止和提示；所有失败恢复后释放重试表容量。状态至多覆盖既有有界直连候选，不保存无限历史。
已有 getSplitStatus 的有效 pfError 同时显示到面板红字；不新增 RPC 或后台轮询，未知/无效状态不会据此清掉既有保护警告。

### 53.2 就绪检查只查当前答复

DirectRoutes 与 Guard 提供按地址成员查询；动态放行状态只返回标量，不再克隆整张路由表、PF 地址表或持有输入。
每次只核对本答复涉及的 IP，保持“必要撤销未确认则不回答该地址”的规则。

专项对照直接执行生产 dns_observation_ready：1000 条内存路由、1000 个许可；已关闭真实路由/PF写入，用父子私有管道驱动目标100次/秒的核验。
每版预热后采样约65秒，其中top60秒；不是完整DNS收发或真实App/后台服务的验收。

| 就绪核验专项 | footprint | CPU | 每次核验CPU | top idlew |
| --- | --- | --- | --- | --- |
| 修改前 | 3392 KiB | 2.702% | 363.6 µs | 0 |
| 修改后 | 2768 KiB | 0.171% | 23.4 µs | 0 |

分别完成4830/4757次核验，断言结果均正常。仅各一次窗口，不扩大解释为整体资源门槛通过，I37的完整实测仍待授权。

### 53.3 验证边界及追加调查

普通与优化构建的串行全量套件各206通过、2原有忽略；普通并行单次也通过，重复并行优化套件仍有下述失败。完整App/后台服务构建及local-checks通过。
新回归覆盖同地址五次客户端重试仅一次路由尝试、新地址不等待旧失败、截止后恢复、退避有界及恢复后释放状态。
重试恢复测试曾在缓存发布前读Info，已用事件队列屏障同步读取，没有增加生产发布开销。
重复并发套件仍出现已有监听端口占用失败；单次通过不作为压力验收通过。
额外受控实验确认：macOS句柄建立到CLOEXEC标记之间若启动子进程，后者可延长端口寿命；Foundation Process对照不继承该无关FD，Rust Command路径会继承。
这不证明每次端口失败都由同一机制导致；尝试移出临时端口区仍失败，已撤回该测试夹具调整。用该夹具跑旧资源泄漏实现，原反例仍失败，未弱化断言。
短互斥私有原型通过后已先与维护者讨论；维护者随后要求纳入，生产补强及验证见§54。
当前不安装、不改变本机网络、不推送发布，不将该追加问题掩盖为已解决。


### 53.4 Claude 有界复核结果

对固定提交 ab210e2 的第三轮复核已完成：两项 P3 关闭，没有新增阻断/P2。审查者在临时导出源码、独立 target 中串行运行 206 条测试通过（包含其一条新增复现，产品测试跳过 kernel_route_lookup），另有两条原有忽略。
该结论只关闭本增量的重试/提示/就绪核验意见；当时追加FD风险仍待维护者决定，随后获准并补强，见§54。I37和完整资源门槛未完成。

## 五十四、子进程描述符继承窗口补强（2026-11-17）

维护者在了解追加风险后明确要求本批修复。本节关闭本项目已登记的描述符建立/标记与Rust子进程spawn之间的窗口；不改变VPN路由、DNS选择、过滤策略或自动断开条件。实现PR待确认（本地分支）。

### 54.1 短临界区与关闭交接

`child_io`统一管理描述符建立和exec交接：socket2 socket、原始路由socket、匿名pipe、UDP中继、本地非阻塞accept与Unix双工通道，均在完成CLOEXEC标记后才发布。
Rust的Cisco/openconnect、路由脚本、pfctl、自检及lsof/nettop执行走同一spawn入口。锁只覆盖建立/标记和spawn返回，不覆盖网络连接/收发、输出读取、子进程运行或wait；不新增线程、计时器或常驻大缓存。
既有信号重置和固定可信执行路径保留；标准输入、输出、错误仍由Command显式映射，凭据与日志通道不变。

CLOEXEC在exec时清理副本，不代表fork瞬间没有短暂引用。DNS监听和UDP中继关闭自身描述符后，再等当前exec交接完成，才确认端口可重用；不等待子进程结束。
关闭屏障位于监听线程join之后，避免持有创建锁等待需要该锁的监听线程。失败路径由所有权回收FD，spawn失败释放短锁。

### 54.2 Swift私有通道

Foundation Pipe在本机默认未设置CLOEXEC，虽然Foundation Process对无关描述符有排除行为，Rust Command仍会按Unix语义继承未标记描述符。
现在通过Rust C ABI建立已标记的匿名pipe和Settings双工通道；Settings输出副本使用原子F_DUPFD_CLOEXEC。
Swift只接FileHandle和显式标准通道。与Foundation Pipe对象不同，传FileHandle后要由父进程在run返回后关闭不用的子端；所有相关capture、管理员脚本、更新和系统根证书读取已同步处理。
不引入新XPC方法、命名端点、广播或环境令牌；不写新系统文件/偏好/钥匙串条目，无新增卸载清单。

### 54.3 回归与边界

两条确定性回归先观察失败，再加同步和CLOEXEC后通过：exec不能越过注册的建立区域，无关子进程不能延长私有pipe的EOF。
另验证双工/原子dup、stdin/stdout/stderr与exec失败不损坏创建入口。4条模块测试通过，完整普通/优化Rust单次各210通过、2原有忽略。
Swift真实接线验证标记、显式标准通道、EOF、非法kind/dup、实际SystemChecks捕获与131072字节大输出；相关独立harness已补Shared文件/静态库依赖。
第一轮全套曾有5项独立编译缺依赖失败，修正测试编译输入后重跑；不把该失败隐藏为产品通过。

并发验证区分两类事实：
- 受控模型已确认继承窗口及补强效果，不推断所有先前端口失败均由同一原因导致。
- 单靠建立/标记同步后，重复套件第13轮仍有测试端口冲突；测试临时预留FD现也登记创建栅栏，监听端口按可用性动态选在默认客户端临时区外。
- 随后发现非阻塞EOF断言可能早于另一个fork副本完成exec；按同一关闭交接屏障同步验证后，完整并行套件连续25轮通过，每轮209通过/2原有忽略/跳过1条真实路由读取。
- 旧408aae6资源泄漏实现使用已调整端口选择的夹具仍触发原始失败，证明未减弱泄漏断言。

以上为普通用户、临时导出源码、匿名通道/回环和命令替身验证，未安装或修改当前网络/PF/路由/VPN。未知第三方内部创建/子进程不在本项目注册栅栏保证内；Foundation Process排除行为只按本机实验记载，不扩大到全部框架/系统版本。
最终App/后台服务构建、固定身份签名及完整local-checks已通过（FAILS=0）；私有描述符Swift接线和管理员/更新/Settings等场景包含在该范围。
隔离资源对照和Claude定向复审单独收口；真实I37及完整App/后台服务资源门槛仍需授权。

### 54.4 隔离资源对照

同工具链新导出修正前9350957（产品ab210e2）与FD补强后的39c9103，完整构建结束后依次测量；无真实路由/PF，回环上游、1000个轮换名字、目标100次/秒。
沿用20秒预热、65秒进程CPU窗口及其中60秒top；每版各一次，不作统计验收。

| 本轮FD补强 | footprint | CPU窗口折算 | top idlew原始列 | 查询失败 |
| --- | --- | --- | --- | --- |
| 修正前 | 2560 KiB | 3.422% | 样本均1 | 0/7014 |
| 修正后 | 2304 KiB | 3.345% | 样本均0 | 0/7014 |

该窗口未出现增加，但不能据单次隔离数据宣称完整App/后台服务“不劣化”已验收；不把top原始列扩大为整机空闲唤醒结论。
源码提交39c9103已交原Claude Thread定向复审，资源记录不改变被审代码。未安装、未动当前网络、未推送发布；I37仍待明确授权。

### 54.5 Claude复核与本地探测遗漏补齐

Claude对39c9103独立导出复核：209条Rust测试通过、2原有忽略、跳过只读路由项；child_io与DNS共25条定向测试重复20轮通过，Swift私有描述符接线通过，未发现阻断问题。
另指出NetworkNeighbors的本地端口占用提示仍直接在Swift创建UDP socket，未设CLOEXEC。它只连接127.0.0.1:53，占用随机本地端口，不是分流监听器或公司DNS查询路径。
现将该提示探测移入Rust，用child_io入口建立socket；Swift只调用C ABI。保持原localhost查询、收到正长度回包即提示占用的兼容语义，统一最多500ms预算，不增加线程/轮询，也不作为VPN DNS失败后的回退。
新增回环回归先在空实现上失败，修正后通过；覆盖请求内容、响应、无应答的短超时与无效端口，测试只使用随机临时端口，不探测实际53端口。
本增量普通/优化Rust各211通过、2原有忽略；neighbors接线harness与App/后台服务编译通过。前述完整local-checks和25轮压力数据对应FD主体补强，不将其改记为本增量重跑。
原Claude Thread已完成本增量定向复核：未发现新问题，独立串行Rust全套210通过、2原有忽略、跳过1条只读路由项；新增探测回归重复20次通过。审查者未跑Swift构建，不与实现方的编译结果混记。
本地候选ZIP的版本、固定签名、arm64、独立库及对应第三方源码清单/已知哈希核对通过；未安装、未改变当前网络或发布。真实VPN、权限、睡眠换网、WebRTC与完整资源验收仍属I37待测。

### 54.6 起子进程和建描述符一律经过窗口，并由测试强制（2026-12-04）

2026-12-04 main 的 Intel CI 偶发失败：`oc_engine` 的 DNS 回归在同一进程里停掉再启动 15353 端口的转发器时报"地址已被占用"。同一天的 Linux CI 另有一次：`child_io` 自己的回归发现私有双工通道被无关子进程带走、迟迟收不到结束。原因与 §54.1 相同：macOS 上建 socket 和标记 CLOEXEC 是两步，这期间如果别的线程起了子进程，子进程会带着这个 socket 活下去。§54 只把登记过的入口放进窗口，后来新增的入口直接调用了 `Command::status`、`output`、`spawn` 或直接建 socket，绕过了窗口。测试里的绕过有：`run` 的中断回归重新启动测试程序、openssl 生成证书、Python 夹具、真实 pf 和 ifconfig。正式代码里的绕过有：断网兜底调 launchctl、logger、curl 和恢复脚本，宿主机网络指纹读 pfctl 和 sysctl，分流代理的本地监听、UDP 中继和直连，Hysteria2 取空闲端口，以及路由自检的探测 socket（这个连 CLOEXEC 也没设）。正式代码的后果与测试相同：openconnect、hysteria 这类长期运行的子进程可能占住本应释放的端口。

处理不再逐个补：`child_io` 增加 `status`、`output` 与 `tcp_connect`（建 socket 在窗口内，连接在窗口外），上面这些入口全部改走 `child_io`。新增的回归测试扫描 `core/src` 全部源码：任何地方起子进程（含测试）、正式代码里建 socket、pipe 或 accept，没有经过 `child_io` 就失败，并列出文件和行号。测试模块里自建的临时 socket 不在检查范围，它们只占自己的随机端口。`bin/` 下的闸门程序是独立进程，也不检查。

验证级别：Rust 全套通过；往源码里加一行直接起子进程和直接建 socket，扫描测试即失败并指出该行。偶发失败本身无法稳定复现，结论依据 §54.1 的机制和对绕过入口的盘点。

### 54.7 端口关闭后还会多占几毫秒，重启监听要等一下（2026-12-22）

删掉原生 Cisco 链路（§一百二十四）后，`child_io` 自己的回归 `exec_waits_until_a_registered_creation_finishes` 在本机全套里 6 次全部失败：父进程关掉套接字、等过交接窗口，马上重新绑定仍报"地址已被占用"。同一天未改动的 main 全套 6 次都没有这项失败，但只挑 `child_io`、`direct_routes`、`control` 几组测试并跑时，15 次里失败 6 次和 8 次。所以问题原来就有，删掉一批测试只是改变了哪些测试同时在跑。

临时探针的统计（每种组合 500 次）：只有父进程刚用 fork 方式起过子进程（`reset_child_signals` 会走这条路）、同时有别的线程也在起子进程时才失败，分别是 6 次和 7 次；其余七种组合都是 0 次。失败瞬间查不到任何子进程还开着这个套接字，端口在 0.1–15 毫秒后自行释放。据此推断：`spawn` 靠一根管道关闭得知 exec 成功，这时内核可能还没收完子进程继承的其他描述符。§54.1 写的"等当前 exec 交接完成，才确认端口可重用"因此少算了这几毫秒。§54.6 里 15353 端口重启失败可能是同一原因，没有直接证据。

正式代码里会在同一端口停下再启动的只有 DNS 转发器，撞上时会误报"本机 53 端口被其他程序占用"，这次连接里按域名分流就不生效。没有收到过这样的反馈，是按代码推出的后果。现在监听端绑定时遇到"地址已被占用"，每隔 5 毫秒重试，至少等半秒、至少试 10 次；真被别的程序占用时照样报错，只晚约半秒。第一版写成最多等 100 毫秒，合入后 DNS-24 在 CI 的 Intel 虚拟机上失败，推断是机器忙，负责释放端口的线程没能及时醒来。UDP 中继用随机端口，不受影响。

回归 DNS-24：端口 20 毫秒后才释放时必须启动成功，一直被占用时必须报错。`child_io` 那条回归改为最多等 1 秒：子进程要活 5 秒，真把套接字带走时仍会失败。

验证级别：脚本级断言（Rust 测试，本机真实套接字）；去掉等待后 DNS-24 失败。

## 五十五、真实验收发现的 DNS 旁路与修正（2026-11-17）

### 55.1 DNS 授权先于接口通放

维护者确认临时装入0.2.8并更新后台服务后，在真实Mac上验收候选2942150。默认DNS转发的测试查询及STUN绑定请求都只在当前公司VPN接口观察到；强制物理接口的STUN请求未观察到发出，也没有收到答复。
但发送进程UID/eUID均为普通登录用户的受控查询，自行指定当前本地DNS时，UDP与TCP的查询及答复都在物理接口出现。查询名为专用测试名字；该观察不以解析器地域或不同目标公网出口判断。源进程UID还不能直接代表内核或系统代理归属，后续归属核对见§55.5。

此前端口53屏障位于隧道和回环的通放规则之后，先匹配通放就不能再受DNS屏障约束；原脚本断言也固定了这个错误顺序。这个规则边界缺口不能单独解释物理口的实测结果，不把它写成已确认根因。
现在严格DNS/按网站分流模式先处理DNS：允许访问回环DNS、允许root转发器经当前VPN接口发上游查询、允许root经当前物理接口问已配置的本地DNS，随后拒绝其他端口53查询，最后才执行普通接口/网关/局域网/动态直连放行。
普通程序统一问本机转发器；明确直连的域名仍由转发器使用本地DNS。自行指定其他DNS服务器的程序会被拒绝，不自动换服务器。非严格的Cisco保护规则保持原契约。

本节修正规则边界，不新增线程、轮询或RPC。规则生成回归先观察到失败再修正；同例真实重验仍未通过，不能据静态顺序断言宣布旁路已封堵。
首轮测试结束后，原版0.2.7 App及后台服务指纹已恢复，VPN重新连接，临时后台任务与系统暂存均清理。未推送或发布。

### 55.2 空的第三方过滤锚点不再导致误报

本机主过滤集还包含一个已留空的第三方锚点。原自检只接受单个主锚点调用，因而没有确认后面的本项目调用链。
Rust现在接受最多八个无条件裸锚点调用，要求恰好一条已支持的路径到达本项目锚点；额外命名锚点只有实际读取成功且过滤规则为空才可通过。
任何额外过滤规则、未知嵌套、读取失败、缺少目标、条件调用和不安全名字仍显示未确认。只读取第三方状态，不修改第三方或系统过滤策略。
新增回归先在原实现上失败，随后验证空锚点可通过、读取失败或含过滤规则仍不通过。此修正不会把其他utun兼容放行显示为独占公司VPN。

### 55.3 验证范围与开销边界

普通与优化Rust全套各212通过、2条原有忽略；App/后台服务构建、固定身份签名与完整local-checks通过（FAILS=0）。
曾在同时运行两套测试时遇到一次描述符测试的关闭后重绑失败；该测试目标仍取自客户端临时端口池。目标现改用默认客户端临时区之外、与DNS监听夹具分离的可用端口，并保留完整重绑错误。
隔离副本故意清除CLOEXEC后，原端口存活断言仍失败；夹具调整后的两套串行全量测试通过。该记录不把所有先前端口失败归为同一原因。

首轮真实资源采样对比已安装0.2.7和候选2942150，各三轮；每轮进程CPU时间窗口约74–75秒，其中top约60秒，footprint在窗口前部读取。下表为三轮中位数：

| 进程 | 0.2.7 footprint | 首轮候选 footprint | 0.2.7 CPU | 首轮候选 CPU | top idlew原始列 |
| --- | --- | --- | --- | --- | --- |
| App | 23.78 MiB | 24.44 MiB | 1.4533% | 7.0811% | 162→34 |
| 后台服务 | 7.05 MiB | 10.67 MiB | 0.0667% | 0.1733% | 27→15 |

实际业务负载没有锁定，不能把CPU差异直接归因为代码；另一次十秒观察有约0.64 MB/s的VPN收发，App栈样本的活动集中在UDP转接收发。
top原始列不能冒充可靠的每秒唤醒结果。本轮数字偏高，且未完成同固定负载与每秒唤醒对照，完整“不劣化”门槛仍未通过；不据此批准发布。
本节代码修正仍待相同标记抓包复测；浏览器ICE/TURN、家庭公网IPv6、睡眠换网和完整生命周期场景继续按I37验收。

验收支撑工具仅留在本地，使用独立应用标识、父子私有通道、固定证书验签后的root私有副本及launchd截止恢复；整批执行管理员操作，避免每次查状态都重新授权。
收尾已读回原App/后台服务指纹、VPN连接状态及临时任务/暂存清理结果。这些工具不属于发布App的新常驻功能。

### 55.4 回滚地址分类的多接口修正

实际回滚日志出现BSD awk的“newline in string”：ifconfig提供的多个本机IPv4地址原样作为单个-v参数传入，分类器报错。
现先在Shell中把地址列表换行归一为空格，保持原有分隔语义；分类器只有明确返回“普通单播”才继续核对删除权，执行失败则保留记录待重试，不把错误当作可删除。
恢复harness使用实际函数和多行本机地址复现原始失败；另把底层awk替换为退出2的命令，验证不删路由且保留台账。去掉失败分级的隔离变体再次失败，修正后完整恢复harness通过。
这不新增系统文件、偏好、依赖或后台轮询，原独立恢复入口与root私有验签执行方式保持。

修正后的首次限时装机复测停在“等手机确认登录”，未进入DNS抓包阶段；超时保护已恢复原版0.2.7及VPN并清理临时任务。该结果不记为DNS修正成功或失败。

### 55.5 复审修正与同例真实重验

Claude指出本机转发器无法启动时，只有root可查询隧道DNS会阻断系统解析。现记录网关下发的DNS集合；转发器正常运行时限root访问该集合，转发器缺席时允许系统解析器仅经当前隧道访问该集合。物理DNS仍只保留受限的root例外，不回退本地。
自建连接即便没有转发器，也保持物理出口的基础阻断，不因可选分流未启动就打开不在名单内的物理TCP/UDP。Swift只增加带缺省解码的DNS列表字段，决策和生成仍在Rust。
新增两个回归分别先复现“没有系统DNS备用路径”和“可选转发器失败打开物理出口”，修正后普通/优化Rust全套各214通过、2原有忽略，完整构建及local-checks通过（FAILS=0）。这部分兼容修正尚未装机验收。

采用保留服务器会话的服务退出流程后，bf35167候选的整批受控复测已完成，无需重复注销登录；完成后原0.2.7 App/后台服务指纹及VPN状态再次恢复，临时作业和root暂存均清理。
默认转发器查询和STUN仍只在当前VPN接口观察到；UID/eUID为普通用户的UDP/TCP受控查询仍在物理口出现，同时本项目“user root”物理DNS例外的包计数增长。UID为root的物理DNS正对照也成功。
因此调整规则顺序并未消除该案例。尚需独立核对套接字的内核归属、委托/代理身份和测试父进程的影响；不把源进程UID等同于PF实际匹配身份，也不据此泛称所有普通App都发生泄漏。
未得到可靠归属与封堵证据之前，整体验收仍失败，不推送或发布。其他utun兼容放行、固定负载资源门槛、完整浏览器及公网IPv6等限制继续保留。

### 55.6 本轮范围确认

维护者2026-11-17确认其他VPN不纳入本次处理：不接管、停止或重配其他客户端，也不新增针对其他VPN隧道的封锁策略；现有兼容放行保留。
本轮继续验证AlwaysConnect自身的公司DNS绑定、VPN/直连决策、失效例外清理和恢复。检查不承诺整机只有一个VPN出口，也不以其他VPN自身的流量作为本项目已确认的旁路证据。
受控DNS的内核/代理归属仍需定位，范围确认不替代该项验证；固定负载资源门槛和未完成的真实场景也不因此算通过。
恢复工具的清理边界应限于本项目，不能通过全局停用过滤影响其他VPN；原有全局PF应急兜底的移除见§55.7，不以此为由管理其他VPN。

### 55.7 恢复探测失败不再关闭共享过滤

独立恢复脚本原先在网页探测失败时执行全局PF关闭；网络或探测站点故障也能触发，超出了只清理本项目状态的范围。现移除该兜底，保留前序的本项目锚点清空及自身启用引用释放。
恢复后的网页探测未通过时，明确返回未确认和非零退出码，保留系统与其他VPN的过滤；探测成功及dry-run仍返回成功。不新增权限、常驻任务或系统文件，也不修改其他VPN的规则。

脚本级回归提取并实际执行恢复尾段，以命令替身隔离PF、路由及网页探测：成功、失败、dry-run三条分支均核对退出结果与PF调用；原脚本在探测失败分支先触发回归失败，移除全局关闭后通过。
另将恢复台账测试中的五处串联断言拆开，避免set-e忽略第一项失败。以上没有执行真实恢复、安装或改动当前网络；实际多VPN共存恢复仍待限定场景验收。
本批完整local-checks通过（FAILS=0），覆盖恢复、卸载、会话、DNS与证书转接的隔离接线；该脚本变更不在常驻路径上，不新增常驻开销。

### 55.8 Claude复审与恢复副本更新（2026-11-18）

Claude对固定候选3311b67的复审已完成：10589d6的公司DNS备用路径和3311b67的恢复边界无阻断问题。审查者在隔离副本中运行Rust套件，213通过、2原有忽略、跳过1条真实路由读取；故意恢复root独占DNS或物理通放时，回归均失败。
该结论关闭前轮转发器缺席时DNS全断的审查意见，不替代§55.5的真实DNS归属定位或I37验收。维护者随后要求先修审查收尾、不安装；本机实测继续暂停。

本批处理两项非阻断建议（实现PR待确认，本地分支）：
- 恢复harness执行前，按Shell词法检查全局PF关闭命令，覆盖裸pfctl、绝对路径及附加选项；同名文本位于注释中不会误报。旧的实际尾段替身回归保留。三个故意加入禁用命令的隔离变体都在执行前被拒绝，未运行真实PF命令。
- 本地安装和发布安装在最终App验签通过后，以普通用户调用包内的恢复副本刷新工具；只更新已存在、归当前用户所有且含本项目标记的桌面恢复脚本，不新建桌面入口、不覆盖个人文件、不跟随符号链接，也不在root身份执行该工具。旧包没有刷新工具时维持原安装兼容。

刷新以同目录随机临时文件加重命名完成，成功后仍是一份不依赖App的独立恢复脚本。临时文件平时即删；中断遗留且带本项目标记的副本纳入卸载清理，同前缀个人文件保留。
隔离文件回归覆盖旧副本内容与执行权限、重复刷新、缺失/个人/目录/链接目标、root调用与其他所有者跳过、复制/重命名失败保留旧版以及无效源文件；安装策略替身证明仅最终校验成功后调用，复制后签名失败不调用。原安装缺少调用时回归先失败，接线后通过；卸载中断临时文件回归也先失败后修正。
新增脚本仅在安装/更新时执行，不增加常驻线程、轮询、缓存、权限或钥匙串条目。以上尚未替换当前App、后台服务或桌面文件；真实更新与恢复效果待维护者恢复实测后验证。
本增量App/后台服务构建、固定身份签名及完整local-checks通过（FAILS=0），包含发布安装harness；新增副本回归的最后错误分支另行定向通过。四个恢复/安装资源与构建包逐字节一致，包签名复检通过；没有改动Rust常驻代码。

### 55.9 独立收尾与再验收准备（2026-11-18）

Claude对e5fe9e9定向复核确认前两项关闭、无新增阻断；独立恢复、副本、卸载与安装策略四组隔离脚本通过，未独立运行签名安装harness。
剩余的空临时文件现纳入卸载：只接受普通文件且非符号链接，空文件必须归目标用户所有；已有标记的副本维持原规则。新增空文件及符号链接夹具先复现三次失败，修正后卸载harness通过；恢复及副本回归同时通过。
静态PF检查注明仅做词法检查，不解析Shell变量或证明任意脚本执行结果。两项不涉及常驻路径和网络策略。
维护者随后授权本地安装实测，并要求全部在本执行会话完成，不再分派Claude；后续安装、独立自动回退和实测结论另行记录，不将准备状态当作验收通过。

## 五十六、真机代理归属与自动表自检（2026-11-18）

### 56.1 有界安装、采集与恢复

候选6ba88da已在真实Mac临时安装，后台服务与候选指纹一致，连接成功。独立launchd保护先通过运行自检，再监测连通性并提供截止回退；本轮安装、诊断和恢复三个阶段均返回成功，结束读回原0.2.7 App/后台服务指纹与VPN已连接状态，临时任务及root暂存已清理。没有修改其他VPN。
首次预检使用了PKTAP不支持的全局编译接口，安装前停止并清理，原版及连接未改变。公开源码和合成包复验确认实际过滤打印路径可用，随后更正工具完成本轮；该预检失败不记为VPN测试结果。原始抓包和实际地址只留本地，不入公开仓库。

本机转发器的UDP/TCP入口查询成功，其上游请求仅在当前VPN接口观察到；默认STUN请求和响应经VPN，强制物理接口STUN超时且未观察到物理出包。
普通用户自行指定本地DNS的受控UDP/TCP仍有物理查询；本次增加的套接字凭据读回均为普通用户。受控TCP的应用本地端口与物理查询端口不同，同事务答复的PKTAP归属指向现有公司客户端的网络系统扩展，扩展实际路径、代码签名及标识已只读核对。
这为本机网络组件接管查询提供了实测依据，不将原进程UID冒充PF归属，也不把它归为AlwaysConnect直接创建了物理查询。当前不停止、重配或绕过该公司组件；此类接管请求的兼容边界仍须由维护者决定，不据此宣布严格物理DNS拦截已通过。公网IPv6、完整浏览器、生命周期及固定负载资源门槛继续按I37核验。

### 56.2 读取实际自动表后核对规则

本轮实际PF将多条字面地址规则折成自动表，并去掉被大网段覆盖的小网段；自检原先按规则文本逐条比较，因而将等价结果显示为不一致，连带IPv6配置项不通过。
Rust自检现在只在本项目锚点内读取所引用自动表的实际成员，再比较相同规则字段与DNS屏障内的地址区间并集；不依据自动表名称猜成员，也不更改加载策略。读取失败、无效成员、额外覆盖范围或未知形态仍不通过；最多8表、每表4096成员、展开总量8192，沿用总时间预算，不增加常驻任务或缓存。
保留其他隧道的兼容事实改为灰色信息项「其他 VPN 隧道兼容」，明确本项目不接管其他VPN、不承诺整机唯一出口；实际防火墙配置、DNS路径与IPv6配置仍各自独立核验。

自动表及被覆盖前缀回归分别先失败后通过，包含成员缺失、额外地址、全网放行、无效成员和读失败；原DNS屏障、规则调用链及隐式TCP标志回归保持。普通/优化Rust全套各215通过、2原有忽略；本机PF只读解析/优化生成的规则与源规则在展开表后对照通过。这些是单元及本机只读解析结果，修改后的真实加载自检尚待下一轮安装验证。
本增量仅改变按需自检，未改逐包/逐DNS处理路径；完整App/后台服务构建及local-checks通过（FAILS=0）。修后实际自检与空闲/固定DNS三轮资源对照已准备为同一有界批次，原版仍在运行时等待系统管理员授权，未把待执行采样算作验收结果。

### 56.3 修后装机、自检与保留新版

5b660c2候选已真实装机，运行代码与安装副本匹配；资源采样前、采样后及DNS/STUN复测后的全部非信息项均通过，包含实际自动表、直连表/路由、公司DNS绑定及IPv6配置。配置通过不扩大为公网IPv6或浏览器通话实测通过。
本次另以root身份绑定当前VPN接口直接发公司DNS的TCP查询，查询和答复成功；默认STUN仍走VPN，物理绑定STUN被拦。普通用户显式绑定本地端口的DNS对照继续保留于私有证据，不修改现有公司网络扩展。

中途有一轮安装后后台服务保持空闲、未建立连接，采集因此停止并完成当时约定的回退；原版样本保留，未冒充候选数据。增加启动就绪等待、必要的正常重开和故障快照后，同一产品代码再次安装及连接成功；未确证前次空闲的具体原因，不将其写成已修复的产品缺陷。
维护者随后明确要求保留新版、有问题直接修。已按此要求重新安装并保留0.2.8 App/后台服务，VPN已连接、网页可用，临时任务与root暂存已撤除；后续应急保护只恢复本项目网络状态，不再换回旧软件。该收尾与异常分支的隔离文件测试通过，实际成功收尾也已核对。

### 56.4 本轮资源原始口径

原版与候选各采三轮无额外DNS负载、三轮目标5次/秒DNS负载；不干预使用者其他业务流量。下表为三轮中位数，footprint取窗口前后物理占用均值，CPU用实际累计时间差计算，唤醒为系统累计中断唤醒计数差除窗口秒数；不用top的idlew原始列冒充速率。

| 负载 / 进程 | 0.2.7 footprint MiB | 候选 footprint MiB | 0.2.7 CPU | 候选 CPU | 中断唤醒/秒，原→候选 |
| --- | --- | --- | --- | --- | --- |
| 无额外DNS / App | 27.829 | 26.532 | 1.506% | 2.271% | 5.045→5.386 |
| 无额外DNS / 后台服务 | 7.805 | 8.344 | 0.065% | 0.172% | 1.125→2.329 |
| 固定DNS / App | 27.751 | 27.071 | 1.433% | 1.682% | 5.031→7.282 |
| 固定DNS / 后台服务 | 7.836 | 8.633 | 0.281% | 0.450% | 0.797→2.187 |

无额外DNS窗口仍分别有约204/359 KiB/s真实VPN流量，不能称为网络空闲；固定DNS窗口约234/266 KiB/s，且原版975/975答复、候选972/973答复。使用者业务负载没有锁定，整体“不劣化”门槛尚未通过，不根据这些中位数批准发布。数据提示的空答复记账浪费另按§57确定性复现修正；其他CPU差异不凭猜测改网络变化监听。

## 五十七、空DNS答复不占分流所有权预算（2026-11-18）

资源核对发现，新的无IPv4地址答复也创建长期所有权项，4097个不同名字即可挤满域名预算，撤销无关的有效直连。没有任何地址的答复没有新的IP所有权可记，不应触发这种退化。
Rust现在不为新空答复建立所有权记录；已有名字仍先撤销旧的直连来源，只有当前地址和历史VPN冲突均为空时才回收记录。历史VPN地址的否决保留，其他直连名字的共享来源仍按原机制核对；显式规则重验后也回收无地址、无历史用途的空项。

两条反例先失败后通过：大量空答复不影响既有直连；空刷新撤销旧许可并回收记录，同时不能忘掉历史VPN冲突。完整普通/优化Rust各217通过、2原有忽略，容量及共享IP原回归保持。
专项使用生产SplitPolicy.observe、2000个地址为空的名字及200000次操作，不发DNS、不动路由/PF；各单次窗口实读footprint约1.938→1.000 MiB、CPU约124.8→53.3 ns/次。该数字仅用于本逻辑前后对照，不替代完整App/后台服务资源验收；不新增线程、轮询或计时器。
e5410aa修正已通过完整App/后台服务构建、固定签名与local-checks（FAILS=0），并原位装入、保留为0.2.8。安装后App/服务字节指纹均与候选一致，VPN连接，全部非信息自检通过，分流运行且无警告；默认DNS/STUN及公司DNS绑定TCP复核完成，临时任务与root暂存清理。
现有名单未找到可供非侵入查询的普通域名条目，本轮没有为此修改使用者名单；不将名单删改、共享IP迟到答复、睡眠/换网、浏览器或公网IPv6的未覆盖实测补勾为通过。整体资源门槛仍按§56.4保留，尚未推送发布。

## 五十八、分流恢复后的状态文字同步（2026-11-18）

继续验收时观察到状态详情仍显示直连清理失败，但结构化错误已清空、实际防火墙与路由自检均通过。源码确认重试成功只清pfError，没有替换此前推送的错误文字；这不证明前次内核操作没有失败，只说明恢复后的旧告警仍可能残留。
Rust在分流同步从错误恢复且全部步骤完成后推送一次「直连例外已恢复同步」；如还有网段或其他会话错误，则继续显示那个错误。健康同步不增加推送，不改变断线保护、路由/DNS决策或重试条件。
反例先失败后通过，覆盖恢复文字、其他错误保留和四次健康同步无额外推送；完整普通/优化Rust各218通过、2原有忽略。构建与修后实际状态复核随本轮验收记录，不将单测当成真机故障注入通过。

### 58.1 当前修正版的有限功能实测

0750890完整App/后台服务构建、固定身份签名与local-checks通过（FAILS=0），随后真实安装并保留0.2.8；装入的App和后台服务字节指纹均与冻结候选吻合。安装后及首批收尾时VPN连接，全部非信息自检通过，分流无错误；未注入路由清理故障，不将这次正常运行扩展为旧告警恢复的真机故障验证。

临时通过现有XPC加入一个未被当前规则覆盖的TEST-NET网段，再撤销；实际内核路由、保护输入及防火墙自检随之核对通过。仅修改当前物理服务的动态State DNS地址属性，保留原DNS作为备选，不写持久网络偏好；网卡编号及物理网关未变，后台服务约0.35秒发现新DNS。收尾按属性比较恢复原值，已只读核对与测试前相同。

临时DNS夹具的连通前置检查未通过；补齐物理接口限定后控制查询仍超时。因此两次夹具尝试均在动态路由、共享IP与迟到答复断言前停止，恢复原DNS/运行规则并清理任务，不据此前置失败认定产品缺陷或公司网络扩展行为。两次同网卡/网关DNS变化分别约0.35、0.34秒被发现；持久名单和Setup网络偏好未修改。

随后跳过重复安装，改用生产127.0.0.1转发器解析公共示例域名：取得两个此前没有直连路由/放行的地址，撤销规则后实际主机路由与ac_direct成员均消失。两个直连名字共享这两个地址时，撤销其中一个名字后两地址均回VPN；保留直连的另一个名字再次取得同样地址，也没有复活旧路由或放行。这是实际DNS与内核操作的有限案例；可控迟到回包及共享IP两种查询顺序的完整矩阵仍未验收。

仅对已用进程路径与父进程核对的本项目openconnect发送SIGHUP，不注销会话。新子进程约4.7秒恢复连接，观察状态为重连、已连接、已连接；重连中的首个受控DNS查询超时，随后两个查询得到公司DNS答复。13条标记DNS包中物理接口为零，当前隧道有四条包（两次查询及答复），查询目标均属于重连后当前公司DNS；重连后实际配置的全部非信息自检通过。不将本案例扩大为所有断线、换网、服务重启或睡眠状态已测。

本轮收尾再次核对App/后台服务与0750890候选字节一致，VPN及网页访问正常，分流无错误，测试规则及动态路由已撤销，物理DNS与测试前相同，临时任务和root暂存均清理。保留新版，不安装旧版，不改变其他VPN或公司网络组件。公网IPv6、浏览器WebRTC/TURN、真实换网/睡眠及§56.4整体资源门槛继续保留为未通过或未覆盖；未推送发布。

## 五十九、实用验收收尾与迟到回包回归（2026-11-18）

维护者要求“差不多就行了，不用那么严格”。本批据此按日常可用标准收尾，不再为完整边界矩阵和微小资源差异继续调整本机网络；下述结果与未覆盖范围分别记录，发布沿用维护者先前授权的main、两路CI与版本标签流程。没有将宽松验收解释为所有环境已验证或严格零开销变化。

### 59.1 迟到答复经过真实监听与生产处理队列

新增回归覆盖客户端UDP/TCP、上游UDP/TCP回退、规则撤销/DNS更新/监听停止后重启，共12组合。每组先让正常答复经过生产start_forwarder与串行处理队列，建立测试路由及放行；第二次查询到达模拟DNS后暂停应答，完成状态切换再释放旧A记录。旧答复不得发给客户端，也不能写入路由、放行或台账；第三次新查询必须仍取得正常答复。

这组测试使用真实回环套接字、生产转发器及队列，路由/PF操作采用测试模式，未接管真实53端口或修改本机网络。隔离反例仅去掉规则换代，确实观察到旧答复发给客户端并使新增测试失败；真实代码恢复构建后通过。普通/优化Rust全套各219通过、2原有忽略。本批仅增加测试，没有增加常驻逻辑或回收定时器；可控迟到A答复的实际公司DNS/内核路径仍为后续环境验证项。

### 59.2 当前安装版本的只读资源采样

保留0.2.8产品代码0750890，不切回旧软件。关闭面板/设置的当前状态下，无额外DNS与固定每秒5次DNS各采三轮，每窗口约65秒；读取实际footprint、累计CPU时间差及中断唤醒计数差，原始top输出单独留本地。正常业务流量保留，不能将第一种条件称为完全空闲。

| 条件 / 进程 | footprint中位数 MiB | CPU中位数 | 中断唤醒/秒中位数 |
| --- | --- | --- | --- |
| 无额外DNS / App | 26.985 | 0.601% | 5.038 |
| 无额外DNS / 后台服务 | 9.196 | 0.043% | 0.382 |
| 固定5Hz DNS / App | 27.017 | 0.921% | 5.039 |
| 固定5Hz DNS / 后台服务 | 9.461 | 0.325% | 0.868 |

同期真实VPN流量中位数约72/98KiB/s，固定负载975次查询取得974次答复、一次在测试客户端的0.5秒预算内超时。采样栈主要处于等待，未观察到忙循环；后台服务内存高于旧版，footprint另显示约2.17MiB可回收堆页，尚未据此确证增长来源或认定泄漏。业务流量、会话历史不同，以上数据不替代严格同负载前后对照。
采样前后实际配置自检通过、VPN保持连接，额外负载和root私有采样暂存已清理；没有安装软件、改网络配置或操作其他VPN。本批按实用标准收尾，这些边界继续作为后续验证项保留，不扩大已验证范围。

### 59.3 继续验证与CI夹具接口对齐

维护者随后追问浏览器、IPv6与完整DNS保证，并要求继续测试；发布标签保持未创建。当前物理接口已取得公网IPv6地址，相关出口检查继续进行；浏览器与特殊DNS边界仍按实际覆盖记录。
首次main CI的Linux通过，macOS的UID内核夹具在root TCP正向对照失败。夹具探针指向127.0.0.1，而提取的生产规则仍限定en0，无法匹配实际lo0路径；已将夹具的模拟物理接口对齐lo0，保留普通用户拒绝、root正向对照、计数归因及收尾检查。此修订不改变生产规则，也不在维护者Mac上执行该CI专用PF测试；最终结果以重跑CI为准。
接口修订后，CI内核UID正向/拒绝及清理检查通过。随后会话harness的严格相邻行断言失败：重连与隧道恢复之间可以插入状态提示，实际日志已有恢复。断言改为要求先重连、后恢复，仍拒绝只有重连、只有旧恢复或相反顺序；三个替身日志断言通过，不更改生产会话状态机。

## 六十、浏览器与家庭IPv6的有限补测（2026-11-18）

维护者要求继续浏览器验收。扩展连接入口不可用后，在当前Chrome配置中使用独立新窗口进行测试；没有修改浏览器设置、其他VPN或公司网络组件，也没有请求摄像头/麦克风权限。测后只关闭任务窗口，原窗口保持。

### 60.1 DNS与IPv6出口复核

当前家庭物理接口已有两个公网IPv6地址。本程序转发器的UDP/TCP查询和直接绑定当前隧道的公司DNS查询成功，普通路径的标记查询只见于当前隧道；普通STUN成功，强绑物理接口的STUN超时，原生物理接口抓包无相应STUN包。
手工指定本地DNS的UDP/TCP及显式绑定本地地址的UDP查询均取得答复，原生物理接口抓包仍有对应查询和答复；PKTAP显示系统网络扩展接管。这个特殊路径没有消除，不能声称整机所有DNS请求均已禁止物理出口，也不能将转发器自身已验证的隧道绑定扩大到其他特权组件。

物理绑定的公网IPv6 DNS UDP/TCP、STUN及源68/目标67端口探针均已发起，原生接口及所采隧道中未见相应IPv6包。普通TCP443探针返回系统API错误，不作为有效的防火墙拦截验证。IPv6链路本地路由器ping通过；最初使用了IPv4风格的ping等待参数而未发起有效请求，纠正为IPv6工具的接口参数后成功。以上不覆盖其他公网目的地、真实换网或睡眠；不把这些有限探针记为IPv6全场景通过。

### 60.2 Chrome实测与数据通道正向对照

Chrome安全设置中「Use secure DNS」关闭，控件禁用；仅作只读核对。当前配置下运行两个不获取音视频的RTCPeerConnection：普通模式得到两个mDNS host候选及两个IPv4 srflx候选，但候选对没有连通。测试对端仅在本机地址正向对照中将mDNS占位替换为本机IPv4后，UDP数据通道成功收发。该对照证明浏览器UDP/DTLS/SCTP基本收发可用，不是公网通话证明，也没有改变全局浏览器隐私策略。
本次普通host候选为mDNS名称，未在采集的候选中发现家庭公网IPv6地址；此结论只适用于当前配置、测试来源和权限状态，不推广到所有网站或已获音视频权限的来源。

受控抓包在物理接口为零包，在当前公司隧道有88包，其中STUN请求8包、答复8包，另有DNS及TURN连接尝试。所选公用TURN的IPv4名称可解析，UDP80请求与TCP443连接尝试已进入公司隧道，但没有取得任何对应答复或建立relay候选；浏览器另报告部分查询701错误，不能仅凭该错误认定IPv4未解析。未确证是测试服务、上游策略还是其他组件造成，未尝试绕过公司过滤。默认候选互连及公网TURN均保留为未通过，不能宣称完整WebRTC通话验收通过。

两次捕获均有独立恢复保护，保留现有0.2.8；没有安装其他软件、持久修改名单/DNS或重连其他VPN。收尾时VPN连接、全部非信息自检通过，抓包任务、root暂存、本地页面服务和任务窗口已清理。afe6cc1的Linux/macOS CI均通过，但CI不替代以上未通过的真实网络项；v0.2.8发布标签尚未创建。

## 六十一、Claude 审查后的 DNS 例外、容量与恢复修正（2026-11-18）

维护者把本批代码与实测交 Claude 独立审查（基线 cca2c89 → 416528a），随后要求"你直接改吧，期间不要动本地的always connect"。
修改阶段只改源码、测试与文档；2026-11-19 维护者同意后装机实测一次（结果见 §61.1），未操作其他 VPN 或公司组件。其余行为结论除特别说明外均为单元/脚本级，真机项列入 I37。

### 61.1 物理 DNS 的 root 例外：限定源端口的尝试已撤回，系统 DNS 经抓包确认走 VPN

§55.5 记录了"普通用户手工问本地 DNS 时，本项目 root 物理 DNS 例外的计数同期增长"，§56.1 的 PKTAP 指向以 root 运行的公司客户端网络扩展：
扩展替普通程序重发的查询也是 root 身份，命中了本项目自己的 `user root` 例外。审查后曾把转发器与网关引导的物理 DNS 固定到源端口 46600–46855，PF 例外只放这段端口（b90d307）。

2026-11-19 维护者同意装机实测（"装"）。带 45 秒断网自动恢复的验收工具装入后：普通用户手工问本地 DNS 的 UDP/TCP 均失败，物理口抓包无标记查询，本锚点 53 端口 block 计数增长；
转发器入口的 UDP/TCP 查询与隧道公司 DNS 正常，自检全部非信息项通过，VPN 已连接。但随后**系统解析器（getaddrinfo）整体超时**，网页打不开；直接问 127.0.0.1 的查询仍正常。
同期 53 端口 block 计数持续快速增长。测试人随即正常退出 App 恢复直连，撤回该修改（f3f2166），用同一工具重装后系统解析、VPN 与自检均恢复正常。

随后在撤回后的版本上做了 40 秒只读抓包（root 只运行系统 tcpdump，PKTAP 带进程归属，不改任何配置），同时以普通用户经三条路径发标记查询：
系统解析器（getaddrinfo）、`dscacheutil`（经 mDNSResponder）、直接问 127.0.0.1 的 dig。三条路径共约 60 个标记查询，**全部**进入本机转发器，再由转发器经当前隧道问公司 DNS；
物理口发往本地 DNS 的标记查询为 0。同期物理口只有两条本地 DNS 查询，都是名单内直连名字，由转发器按设计转发。系统日常 DNS 没有经物理口泄漏，f3f2166 中"系统 DNS 可能经扩展走物理口"的推断不成立。

抓包同时说明了失败原因：公司客户端的 socket filter 网络扩展会接管**每个** socket（包括本项目 root 转发器自己的上游查询），以自己的 root 身份、自己挑的源端口重新发出。
所以限定源端口后，转发器发往本地 DNS 的直连查询被扩展换了端口而被拦，这些查询在 2 秒预算内反复超时，占满了转发器的 64 个工作槽，连走 VPN 的名字也被丢弃，整机解析失败（这一连带问题见 §61.6）。

结论：在不改公司组件的前提下，本项目无法从端口或身份区分"扩展代发的转发器直连查询"与"普通程序手工指定本地 DNS 的查询"，PF 规则保持 `user root` 例外。
剩余缺口因此限定为：装有该扩展时，普通程序**手工指定当前本地 DNS 服务器**发出的查询仍会从物理口出去；经系统解析器的正常查询不受影响（上段抓包）。未装该扩展的 Mac 上 root 限定照常生效。

### 61.2 严格 DNS 下其他 VPN 的 DNS 也被拦（更正 §55.6 的说法）

DNS 屏障排在"其他 utun 兼容放行"之前（§55.1 的设计），因此自建连接按网站分流或严格 DNS 时，其他 VPN 经自己隧道发出的 53 端口查询同样被拦；它们的其他流量仍按兼容放行通过。
§55.6"现有兼容放行保留"只对非 DNS 流量成立。这符合"VPN 名字只问公司 DNS"的目标，本节不放开，只更正文档，并让自检灰色信息项写明这一点。
放开它等于重新允许经其他隧道查询 DNS，需维护者另行决定。验证级别：自检单元断言（有 DNS 屏障时说明文字必须提到 53 端口被拦）。

### 61.3 分流记账每个地址只计一次

§52.2 的 8192 关联上限此前把纯 VPN 名字的每个地址计两次（`current` 与 VPN 历史各一次）：2048 个各有两条 A 记录的普通 VPN 名字即饱和，多日不断开的会话可能较快转为全部走 VPN。
现在每个名字按"当前地址 ∪ VPN 历史"的不同地址计数；规则撤销把直连地址转为 VPN 否决时，不同地址数不变。名字上限 4096、关联上限 8192 不变，实际存储至多为计数的两倍，内存上界仍有界。
DNS 轮换的名字仍会累积历史并最终触发上限（安全侧，面板有提示）；真实会话一天内的增长速度未测，列入 I37。
验证级别：Rust 单元（4000 个双地址 VPN 名字不再饱和、轮换仍触发上限、撤销后计数不增）；不新增线程、轮询或计时器。

### 61.4 恢复工具读回本项目锚点，失败时给出下一步

§55.7 去掉了全局 `pfctl -d` 兜底。现在清空本项目锚点后用 `pfctl -a <锚点> -s rules` 读回：无规则或锚点已不存在算清除，仍有规则或读取失败算未确认。
只有"锚点已确认清除且网页可打开"才报告恢复成功并返回 0；网页能打开但锚点未确认时提示之后若断网就重启电脑，并返回非零（实现方复核 21beb80 时指出的缺口）。
网页探测失败时：已确认清除则提示检查 Wi-Fi/网线、仍不行就重启电脑；未确认则直接提示重启电脑（本程序开机不封网，§23.12）。失败均返回非零，不动系统及其他 VPN 的过滤规则。
验证级别：恢复 harness 用 pfctl 替身覆盖空、锚点不存在、残留规则、权限错误四种读回与 dry-run，并核对只操作本项目锚点、失败文案含下一步，以及"网页成功 + 锚点残留/读取失败"不得报告成功（该组合先在原脚本上失败）；未执行真实恢复。

### 61.5 浏览器与 IPv6 结论的更正

- §60.2 的默认候选互连失败：两个对端在同一台 Mac 同一页面，host 候选只依赖本机 mDNS 解析与回环，不经过公司网络；替换成本机 IPv4 后成功，说明问题在 mDNS 名称解析。
  原因可能在本项目（路由/防火墙）或公司扩展，**原因未定**，不能归为环境限制。需同一页面在断线保护关闭或 VPN 断开时做对照，并记录 5353 端口抓包与 `route -n get 224.0.0.251`。
- 已授予摄像头/麦克风的网站会拿到不经 mDNS 隐藏的 host 候选（可能含家庭公网 IPv6 与私网 IPv4），经 VPN 信令发给对方；这属于地址暴露，PF 拦不住。缓解只有浏览器策略，由使用者选择。
- §60.1 的 IPv6"未见物理出包"不能区分"被拦"和"没发出"；需补每个探针的返回码、本锚点最终 block 规则前后计数，以及一次有效的未绑定 IPv6 TCP 探测。公用 TURN 未通仍是"原因未定"，缺少不经公司 VPN 的同服务对照。

### 61.6 一条 DNS 路径卡住不能拖垮另一条

§61.1 的实测暴露：转发器全部查询共用 64 个工作槽，本地 DNS 一旦不通（被拦、宕机、换网后失效），直连名字的查询各自等满 2 秒预算，很快占满全部槽位，走 VPN 的名字也被丢弃，整机解析失败；反之亦然。
现在每条上游路径（公司 DNS / 本地 DNS）同时最多 48 个查询，超出的直接丢弃（客户端会重试），另一条路径始终至少留有 16 个槽。槽位在查询结束时归还；不新增线程、计时器或缓存。
验证级别：Rust 单元（一条路径占满时该路径立即丢弃且不查上游、另一条照常解析，两个方向都测；去掉上限时测试失败）；普通 Rust 全套连续 6 次通过。真机效果需在本地 DNS 不可用时复测（I37）。
另把迟到回包测试的回环端口选择改为"UDP 与 TCP 都能绑定才用"，修正并行套件中偶发的端口占用失败；不改产品行为。

### 61.7 浏览器同页互连与公用 TURN 的对照实测（2026-11-19）

维护者要求继续实测。在当前 Mac 上用独立的自动化 Chrome（不动日常浏览器配置、不申请摄像头/麦克风），运行 §60 同一测试页，按条件对照：

| 条件 | 默认候选互连 | 本机地址正向对照 | 公用 TURN |
| --- | --- | --- | --- |
| VPN 连接、断线保护开 | 失败（未形成候选对） | 成功 | 无 relay 候选 |
| 同上，组播路由临时指向物理网卡 | 失败 | 成功 | 无 relay 候选 |
| VPN 连接、断线保护关 | 失败 | 成功 | 无 relay 候选 |
| 退出 App（VPN 断开，直连） | **成功**（host 候选） | 成功 | 无 relay 候选 |

结论：同页默认候选失败与本项目的防火墙规则和组播路由无关，只在隧道存在时出现：Chrome 此时以隧道地址生成 mDNS 主机候选，抓包可见名字查询与通告在各接口发出，但对端没有解析出地址。
这属于浏览器 mDNS 候选与全隧道 VPN 的组合行为，不是本项目放行或拦截造成的；实际通话走 srflx/TURN，不依赖同机 mDNS 主机候选。是否在 Cisco 自带 VPN 下同样出现未测。
公用 TURN 在 VPN 断开时同样得不到 relay 候选，§60.2 的 TURN 未通过与本项目无关（测试服务本身不可用或被网络拦截）。
组播路由试验由 root 外壳限时执行并自动改回；改回命令把限定与非限定条目弄反，局域网 mDNS 浏览仍正常，重新连接后系统重建为原样（已核对）。
断线保护经现有 setDropProtection 临时关闭并在测试后恢复，恢复后自检全部非信息项通过。当前网络没有全局 IPv6，§61.5 的 IPv6 计数核对需在家庭网络进行；本地 DNS 不可用场景无法在不改网络的前提下模拟，保持单元级（§61.6）。

### 61.8 长时间连接不再整体退回全部走 VPN

维护者问"用久了按网站分流会提前失效、全部改走 VPN，这个不能彻底解决吗？"。原因是会话记账（4096 个名字、8192 个地址）只增不减，到上限后撤回全部动态直连直到重新连接。
现在每个名字记录最近一次 DNS 答复的时间。到上限时，先按最久未用的顺序忘掉一小时内没再查询过的名字，一次腾到上限的 7/8，之后正常记账；最近一小时内用过的 VPN 记录不会为了新的直连被忘掉。
只有一小时内访问过的不同网站本身就超过上限时，才临时撤回全部动态直连（安全侧）；一小时后自动恢复学习，不需要重新连接，面板提示与恢复提示随之更新。

取舍：被忘掉的是一小时内没再解析过的名字。若某应用一小时以上不重新解析、仍持有一条经 VPN 的长连接，而期间另一个明确直连的名字解析到同一地址，该地址会改为直连，这条长连接会断开重连（不会把内容送往物理口以外的地方；新连接按新路由）。
§48.2"会话结束前保留 VPN 历史"据此修订为"保留到一小时未用"。维护者问过为何不直接用 LRU；说明这就是带"一小时内用过的不删"保护的 LRU 后，维护者确认："可以，就这样定"（2026-11-19）。计时用单调时钟，睡眠期间不计时，因此只会更晚忘记。
开销：每个名字多一个时间戳；扫描只在到上限时进行并一次腾出 1/8，平时每次 DNS 答复不增加工作；不新增线程或计时器。
验证级别：Rust 单元（闲置名字腾出空间且分流继续、刚用过的 VPN 记录不被忘、闲置 VPN 记录被忘后对应直连生效、全部最近时的临时退回在一小时后自动恢复）；普通 Rust 全套 224 项连续 4 次通过。真机长时间运行待观察（I37）。

## 六十二、当前连接列表独立滚动（2026-11-19）

旧版把原生表格放在另一个会滚动的分组表单里，并固定表格高度。对照测试在表格内发出滚轮事件，表格位置不动。2026-11-16 的修复只进入当时的本机构建，未合入主分支，之后从主分支构建又带回了旧布局。

「连接」页默认显示「当前连接」，顶部切换「按需连接」。规则仍使用原表单，表格单独使用窗口剩余高度，避免两层容器争抢滚动；窗口默认 1040×640，可调整到 900×560 或更大。各项保持单行，协议按最长名称留宽，地址使用剩余空间，长程序名和地址可悬停看全。

只修改设置界面。仍每 5 秒刷新一次，离开页面停止采样；不新增计时器或常驻工作，也不改后台服务、路由或断线保护。

验证级别：`scripts/connections-ui-test.sh` 用生产设置视图和未显示的 AppKit 窗口，注入 180 条示例连接。覆盖两种窗口尺寸下的滚轮命中、完整滚到底与返回、连续数据刷新时保留位置、窗口缩放和协议列宽。恢复旧的嵌套表单后，滚轮位置断言失败。脚本纳入本机构建检查和 macOS CI；实际窗口的触控板、规则编辑与真机数据仍需 I38 实测。实现 PR：未创建。


## 六十三、自检加入主动防漏探测（2026-11-19）

维护者要求："自检加进去吧，包括dns泄露还有ipv6泄露等等的"。此前自检只读取系统实际配置（§48.6）；现在在同一个"运行"按钮里，同时以普通程序的身份实际发几个探测包，看是否真能漏出去。

### 63.1 探测内容

| 项目 | 做法 | 通过条件 |
| --- | --- | --- |
| 普通程序经 VPN 上网（对照） | 不绑网卡，连公共地址的 443 端口 | 能连上；连不上时其余结果只作参考 |
| DNS 不能绕过本机转发器 | 直接问公共 DNS：UDP、TCP 各一次，再加一次绑定物理网卡的 UDP | 都没有回应 |
| 物理网卡不能直连外网 | 绑定物理网卡连公共地址的 443 端口 | 连不上 |
| IPv6 外网被拦 | 物理网卡有公网 IPv6 时，连公共 IPv6 地址的 443 端口并发一次 DNS | 都没有回应；没有公网 IPv6 时显示"无需拦截" |
| 本地 DNS | 绑定物理网卡问本地 DNS（UDP/TCP，最多两台） | 没有回应；有回应时为灰色信息（§61.1：本项目只放行管理员身份，通常是其他网络组件代发） |

目标是固定的公共地址（1.1.1.1、8.8.8.8 及其 IPv6），查询名 example.com；每个探测最多一个小包或一次 TCP 握手，不改任何系统设置。
"有回应"才判为可能泄漏；被拦、超时、出错都算没漏。为避免把断网误当成防护有效，先做对照：普通路径连不上外网时，全部结果只作参考。
断线保护关闭时，结果只作参考，不显示红色失败。

### 63.2 以普通身份运行

防火墙只允许管理员身份（root）问本地 DNS，后台服务自己是 root，直接探测会看不到普通程序面对的规则。
因此后台服务把探测交给一个短命子进程：执行它自己这个已安装、归 root 所有且不可被他人改写的程序（`leak-probe` 子命令），清空环境，以 nobody 身份运行；子进程拒绝以 root 身份探测。
探测逻辑、判定与时限都在 Rust（`leak_probe.rs`），Swift 只把子命令转给 Rust；参数只有物理网卡名与本地 DNS 地址，经命令行传入，不涉及凭据。不新增 XPC 方法、系统文件或常驻任务。

### 63.3 时间与开销

所有探测并行，每个最多 0.8 秒，子进程整体 1.8 秒截止；与原有只读检查同时进行，App 的等待从 3 秒放宽到 6 秒（仍对旧后台服务回落）。
只在使用者点"运行"时发生，平时没有线程、计时器或内存占用。

### 63.4 验证

Rust 单元：有回应/无回应/ID 不符的区分；任何一项泄漏都显示红色失败；本地 DNS 有回应显示灰色说明；断线保护关闭、对照不通、以 root 运行时全部只作参考；子进程拒绝坏参数。
真机（2026-11-19，办公网络，当前已装版本，以普通用户直接运行探测函数，非后台服务子进程）：对照通过，外部 DNS 三项无回应，物理网卡直连被拦，当前网络无公网 IPv6，本地 DNS 有回应（与 §61.1 一致）；整体约 0.8 秒。
装机（ed820b0）后经后台服务连续 3 次运行自检：nobody 子进程完成探测，配置核对全部通过，主动探测结果与上面一致，整次约 0.9 秒。
安装工具在刚连上 VPN 时立刻自检，得到"检查期间连接状态已变化"（连上后的直连同步仍在进行），按其规则判为失败并恢复了网络；随后重新打开 App 连上，再检查均正常。家庭网络的 IPv6 结果待测（I39）。

## 六十四、无物理网络时暂停连接（外部贡献 PR #6，2026-11-14；维护者审阅后的修改见 64.7）

### 64.1 判定与去抖
Swift 只从 getifaddrs 与 configd 读取事实：存在 UP/RUNNING 的 `en<数字>` 或 `bridge<数字>` 接口，且对应 IPv4 或 IPv6 服务有 Router，即有物理网络（哪些算物理网卡只有 `core/src/physical_path.rs` 一处规则，§134.2）；utun 不参与，bond/PPP 等接口与没有 Router 的直连网络也不在识别范围。两种系统读取失败视为未知，继续既有连接，不把故障误判成无网。正在运行的连接尝试经过两秒去抖，截止时重新读事实；恢复立即生效。自建连接在无子进程时按 §64.8 判断是否派生。这里只判断物理联网，不判断互联网、网关或 DNS 是否可达：仍有路由器的外网故障继续遵循既有重试策略。

### 64.2 Rust 状态与执行
共用 `offline::Gate` 保存 wanted、paused、pending 代次；输入为 start、stop、availability 与 deadline(token, fresh fact)，输出为一次性 deadline、cancel、resume。手动断开清除 wanted，恢复网络不会再次连接；旧 deadline 无效。不是新的第七种面板状态，暂停是 Reconnecting 的「等待网络恢复」变体。

Cisco 的现有路由通知及 App 现有 NWPath 回调触发事实读取。去抖截止在独立的一次性任务执行，不被 180 秒 CLI connect 阻塞：暂停先终止活动 CLI，再在引擎队列读一次 `vpn state`：Cisco 已持有会话（Connected，或正在自行续接的 Reconnecting）时不断开，交给 Cisco 自己续接；只有未完成的登录（其他状态）才提交 `vpn disconnect` 取消守护进程的尝试（§64.7）。读状态只碰本机守护进程，离线不取消它，停止或更新的意图仍会取消；保留 managing/wanted，清空 retry/monitor 截止。已有保护切到 blocking，绝不发 off，也不走手动断开的撤保护路径。恢复时只清普通重试下标 `backoff_index` 并取消当前重试截止，先读 `vpn state`：Connected 直接接管、不重新登录，Reconnecting 等 Cisco 续接，其余才排队一次连接；保留批准下标 `push_backoff_index` 与 `unanswered_since`，若这次批准再次超时，继续既有累计限频，避免网络抖动不断回到最短批准间隔。显式连接或成功连接仍全清两类退避。须等待旧 CLI 有界收尾及队列中的清扫完成，不保证零等待；disconnect CLI 本身最多约 30 秒调用上限加两秒 TERM 宽限，真实 CLI 的取消表现需 I40 实测。停止后迟到的登录输出与 stats 不再发布已连接或重装保护。

自建引擎复用已有路由通知读取同一套物理事实，不增加 XPC 方法。本代子进程已建立隧道（收到 AC_HOOK）且仍在运行时，暂停不结束它，交给 openconnect 自己重连，与此前行为相同（SIGTERM 会注销会话、下次需重新批准）；Gate 记为 held，不重复去抖；它在仍无网时退出才立即进入暂停、不再 respawn，网络恢复只派生一次（§64.7）。其余情况（尚未建立隧道的登录、已退出等待重试）暂停时结束活动 openconnect，取消批准计时，并阻止所有排队 respawn；不写手动断开标记，不释放 NetworkGuard 的 holder 或规则；开启保护时显式收紧为 blocking，包括内部接口允许已连接时直连的配置，不能沿用 connected 放行。子进程退出前恢复则排队一次恢复；旧进程退出时，无论当时是否再次离线，都先消费这次等待退出的意图。新的派生代次再次清空输出抑制，避免「离线→恢复→再离线→旧进程退出→恢复」后丢掉新进程输出与 AC_HOOK。允许恢复时在旧进程退出后派生；手动断开仍按原路径撤保护。按需断开/退出同样清除连接意图，两者不被网络恢复覆盖。断线保护原本关闭时也不因无网偷偷打开。

合入上游保护/路由恢复后的接点（外部贡献，2026-11-18）：离线期间仍允许必需的基础 PF 重试与清理收敛，但不得经动态直连重装路径开放例外，也不得重新确认正在取消的旧子进程隧道。物理网络恢复且旧进程退出后这两条既有路径恢复可用；新连接仍经 spawn_next 门控，旧退出意图只消费一次。终态先停止离线意图，再通知 NetworkGuard 该引擎已结束，最后发布状态/回调。两条模拟整合回归同时核对离线封闭、恢复放行及终态清理；移除各门控后分别失败，不代替真实 PF/换网实测。Cisco CLI 沿用上游 child_io::pipe / spawn 短 fence，锁不覆盖读写、TERM/KILL 或 wait；流式观察和未交付尾行逻辑保留。

### 64.3 验证级别、限制与开销
Rust 事件序列覆盖断网、去抖、取消、恢复、手动断开及旧代次；自建引擎夹具使用假的 pfctl，验证无网不派生且原有封网记录不变。连续两次离线恢复的回归通过实际事件队列、子进程 stdout 读取和退出路径，核对新代次的 AC_HOOK 与保护安装；不是仅修改内存标记的测试。Cisco 接线脚本只驱动假 CLI，确认取消命令确实改变假守护进程状态，恢复重连，离线手动断开后不连。真实 Cisco 超时中的取消、IPv6-only、合盖/唤醒、pf 与网关行为均列 I40，脚本通过不代表已实测。

复用已有路由 socket / NWPath 通知，无新增常驻轮询；每次丢网只增加一枚两秒的一次性截止任务。Cisco 暂停期撤销原 15 秒状态检查和重试，自建停止 respawn；预期开销降低，尚无测量数据。按 §三十二在维护者机器对比 main/本分支的在线空闲与离线等待（设置窗关闭）：footprint 起止、CPU 均值/最大值、top idlew 均值/最大值均待实测；脚本结果不能以估算替代数字；提交上游 PR 前，需安排获授权的维护者本机对照测量。


### 64.4 Cisco 诊断时间线（外部贡献，休眠恢复诊断补充，2026-11-15）

在 Rust 内存保留至多 200 条且不超过两小时的操作事件，取较小窗口；不写日志文件、不增加轮询，重启即清空。时间为距导出的墙钟秒数（包含休眠），与 CLI 超时/批准退避继续使用的 Instant 分开；系统时间回拨时丢弃未来记录。每条只存固定枚举、操作 id、意图代次和时间，不保存 CLI 原文、服务器/Group、用户名、IP、接口名或名单。

操作包括 request-connect/request-disconnect、state、stats、登录 connect、disconnect、取凭据、等 GUI、网关解析、暂停、恢复和 tick。request-*、暂停/恢复的 Queued→Start 显示 FIFO 排队时间；同步子步骤的 Queued/Start 在本次调用内连续记录。Start 没有 End 可以定位尚未返回的步骤，End 的 Completed 仅表示本地步骤返回，不证明 GUI 已退出或网关接受了凭据。意图取消立即记录，CLI 另记录实际 TERM、KILL、超时和输出关闭；CLI 一读到新的 state/error 分类就记录观察事件，不等待命令结束，卡住时也能导出最后观察。完整行和提示只随流式交付记录一次；结束时仅补尚未交付的尾部残行，不重放整个 output。尾部回调仅用于诊断，不改变原控制回调或批准分类。状态与错误只经白名单枚举转换，未识别值为 Unknown/Other。过期操作即使清扫完成也标记为取消，不把它算作新会话成功。

tick 记录观测到的 Connected→Reconnecting→Disconnected 等变化及上一段停留时长；导出也显示最后一次观测状态的当前停留，最长展示两小时。观测间隔内的真实 Cisco 状态并不保证不变，这不是持续采样。解析失败记 Unknown，过期 tick 不覆盖当前观察。

诊断包增加「Cisco 引擎时间线」。FFI 直接读独立短锁，worker 正卡在 CLI/凭据/GUI/DNS 时也可导出。设置窗口通过现有父子私有 SettingsLink 按需取菜单栏 App 的内存，沿用三秒回复回落；不新增后台服务 XPC，不在状态快照里持续传送，也不为导出启动未使用的 Cisco 引擎。时间线栏目只输出固定分类；整包自由文本的公开导出边界以 §64.5 为准，不能用时间线安全代替整包校验。

原贡献版本离线时一律断开 Cisco、结束 openconnect，会放弃本可续接的会话、让唤醒后更常需要重新批准；维护者审阅后改为只取消未完成的登录、保留已建立的会话（§64.7）。会话到期后长期 Reconnecting/Unknown 的无上限等待未在此 PR 处理，先收集时间线再决定，不凭英文提示重复登录。既有有界取消预计改善串行 worker 被旧 CLI 占用的情况，不能据脚本或已恢复的诊断快照断言现场两个问题已经修复。

验证级别：Rust 覆盖容量、两小时淘汰、脱敏、事件顺序/状态停留、卡在 GUI 准备时 FFI 可读、实际假 CLI 的 TERM/KILL/输出关闭，以及恢复后批准限频不重置。Swift 编译和接线不代替真实睡眠、Cisco、面板与导出实测（I40）。缓冲固定容量但仍增加常驻内存，footprint/CPU/idlew 对照仍按 §64.3 待维护者实测，不能将无新增轮询等同于零开销。


### 64.5 完整诊断包的公开导出边界（外部贡献，既有旁路修复，2026-11-15）

旧版状态 detail 和掉线 summary 会带入 CLI/网关/系统的任意原文，按已知服务器/Group 字面替换并不充分。现仅改变导出：不再复制任何自由文本，实时面板与历史界面照旧。Rust diagnostics::classify 复用 Cisco ErrorClass，未知值固定为「已省略/未知」，不返回输入；Swift 只收集字段和展示分类。

- 状态：取数值状态码，经 Rust 固定映射；detail 和历史 failureReason 仅保留已知错误类别（挂起超时、能力不可用、解析失败、无应答、登录失败等），不带原文。超长或未知内容直接省略。
- 历史：不再使用 summary、outcomeLabel、engineLabel 文本，结果/连接方式由 Rust 白名单重建，保留数字重试/批准次数与固定格式日期。每行另有实际掉线秒数、是否睡眠记录、睡眠期间断开次数；读取 DropRecord.durationSeconds/isSleepRecord/sleepDropCount，经 Rust 边界重建固定格式。秒数须有限且在 0–315576000（十个儒略年）内，保留亚秒精度；次数在 1–1000000 内，布尔只接受 true/false；无效项省略，不透传输入。睡眠折叠的起止跨度不代表实际掉线时长，不能据此替代累计秒数。自然语言摘要、具体错误描述不导出。
- 配置/规则：服务器和 Group 只写是否设置及数量，条目名/地址/账号不读出；规则目标不导出，类型经 Rust 映射，方向与启用状态只显示枚举/布尔的固定文字。
- 版本/系统/时间：App 版本只接受 Rust 重建的三段有界数字，其余为「未提供」；系统只写数值版本三元组，不复制系统版本描述/Build 字符串；日期为 ISO 或固定数字格式。帮助服务可用性、默认模式、自动连接和计数仍来自布尔/枚举/数值。
- 时间线：导出边界再次由 Rust 按固定操作/阶段/结果/状态/错误标签及有界数字重建；未知字段或格式、超大输入直接省略该栏目。不能因来自既有 FFI 就允许后续新增任意字符串。文本不自动落盘、不改变 200 条/两小时的环形窗口，也不新增轮询。

这是原有导出旁路修复，不是新增时间线才引入的泄漏。代价是公开包不再带自然语言错误和完整系统 Build；需要更详细证据时另行确认采集范围，不恢复原文透传。公开首行承诺以整包端到端测试为准：假 CLI 的合成错误经生产 Rust/CiscoEngine 状态回调进入原样 diagnosticsText，再检查所有金丝雀；夹具含未知服务器、账号、IP、Group、规则与历史失败字段，也检查损坏时间线不透传。反向恢复 detail 原文必须失败。Rust 另覆盖类别和未知值边界，真实保存面板/诊断包可读性仍需 I40 实测。

睡眠信息保留回归（外部贡献，2026-11-15）：整包夹具对同为两小时跨度的两条记录分别构造「3 次/7 秒」和「30 次/900 秒」，断言导出不同且三项均存在；普通 0.375 秒记录保留精度，非有限秒数和越界次数省略。原整包金丝雀断言保持不变；移除三项后信息保留断言必须失败。此修改只在按需导出时运行，不改实时显示、历史存储或连接控制，无新增常驻采集。


### 64.6 rebase 后取消窗口与必要保护重试（外部贡献，2026-11-18）

保护重试和恢复可用会话是两种动作。`Core::recovery_suspended()` 包括离线 paused，以及网络恢复后仍等待已取消子进程退出的 resume_after_exit。Output、隧道复认、动态例外 rearm、转发器绑定与 DNS 应答提交都按同一边界判断；恢复网络不使收到 TERM 的旧进程重新有效。Cancel 立即退休 tunnel_if 并更新转发器，撤销旧绑定和应答 epoch；保留 DNS 监听，不重启转发器。Resume 与队列 Respawn 都必须等旧 Exited 事件消费意图，不能只看进程已回收的 alive 标记；即使输出仍在队列里，也属于已取消的旧代次。

原路由 watcher 与既有 60 秒 fallback 的 Availability + NetWatch 组合在暂停中继续执行，不新增轮询。NetWatch/NetworkChanged 的 refresh_network 先重试 pending 的基础 PF，即使物理事实为空或未变；connected/允许直连的请求在取消窗口强制收紧。必需的 PF 装载、动态表撤销、过时路由删除和台账收敛继续；新路由/动态表新增、repoint 与 rearm 暂缓，保留 split_needs_sync 等重试意图。规则删改的撤销不依赖可用网关，避免把撤权排在可选安装之后。显式关闭断线保护、手动断开与退出仍按原授权路径处理。

回归使用真实事件队列、假 pfctl 与 no_routes：首次 blocking 装载失败后，修复替身、仅发送 watcher 事件就能令 pf_needs_load=false / connected=false，同时仍暂停且不派生；稳定事实与空事实都覆盖。已建立隧道的子进程按 §64.7 不再因离线被取消，原「忽略 TERM 的已连子进程被取消」回归改为保留会话的回归；尚未建立隧道或已回收的子进程仍走取消路径，旧 epoch 和取消期间的新 epoch 应答均不提交。另覆盖取消期间撤销规则及已回收进程等待 Exited 的窗口。移除对应门控或必要重试入口，回归必须失败。它们证明模拟接线，不代替 I40 真实 PF、休眠与换网实测。上游逐事件三状态审计随实现报告交付。

### 64.7 维护者审阅后的修改：离线只暂停重试，不断开已建立的会话（2026-11-19）

维护者审阅 PR #6 后要求"你能直接改这个pr么？改到可合入的状态？"。原版本离线时一律 `vpn disconnect`、结束 openconnect，默认开启且没有开关，与 AGENTS.md"新增任何会自动断开 VPN 的功能必须默认关闭"相冲；PR 中"最终使用者已确认"不是维护者的话。改法是收窄行为，不加开关：

- Cisco：离线先读 `vpn state`。Connected / Reconnecting 表示 Cisco 已持有会话，不断开，交给 Cisco 自己续接；只有未完成的登录才 `vpn disconnect`。网络恢复时 Connected 直接接管，Reconnecting 等 Cisco，其余才重新登录。
- 自建连接：已收到 AC_HOOK 且仍在运行的子进程不发 SIGTERM（SIGTERM 会注销会话），交给 openconnect 自己重连；Gate 记为 held。它在仍无网时退出才暂停、不再 respawn，网络恢复只派生一次。
- 不变的部分：重试暂停、断线保护保持并收紧为 blocking、未完成的登录被取消、手动断开/退出/按需暂停优先、诊断时间线与整包脱敏。

验证级别：Rust 单元与真实事件队列回归（Gate held 状态；Cisco 三种状态下是否断开、恢复时是否重新登录；自建子进程离线保留、无网退出后暂停、恢复只派生一次），去掉对应判断后两条回归都失败；Cisco 接线 harness 新增"已连会话离线不断开、恢复不重新登录"场景。均为脚本级 / CI harness，真实 Cisco 与 openconnect 在断网、合盖唤醒下的表现需 I40 实测；开销对照（§三十二）也待在维护者机器上测。

开销对照的豁免（2026-11-19）：维护者问"如果改动对开销影响不大而且风险也比较低的话就就跳过？你觉得呢"，看过下面的估算后答"可以"，豁免本 PR 合入前的 §三十二 改前改后对照。依据（脚本级，非整机对照）：断网判断只在路由/NWPath 变化时运行，无轮询、无新定时器，`PhysicalConnectivity.available()` 在维护者 Mac 上实测平均约 0.36 毫秒/次；Cisco 时间线固定 200 条、每条为数字与枚举，估算常驻不到 20 KB，只在导出时读取；每次断网只多一个 2 秒的一次性截止，暂停期间 Cisco 原有的 15 秒状态检查停止。I40 的真机项不单独安排，随日常使用验证，未跑过的仍记"需实测"。

### 64.8 离网时禁止启动新的 OpenConnect

自建连接在首次派生、退避到期、立即重试和恢复后的派生共用一次物理网络读取。没有可用物理路径时，直接进入「等待网络恢复」。两秒去抖用于已经运行的子进程，防止短暂换网打断登录。已建成的隧道仍由 OpenConnect 自行续接。

暂停时丢弃旧离线截止和排队重试。恢复网络且仍有连接意图时只派生一次。手动断开后恢复网络仍保持断开。状态与诊断复用原有离线暂停状态。只在发起新进程前读一次系统事实，继续使用已有网络通知。

验证级别为 Rust 事件队列与子进程夹具。覆盖首次离线、退避和立即重试抢在去抖截止前、恢复后一轮派生、离线手动断开及已建隧道的去抖保留。修复前两轮签名来宾的 OFF-01 均在断网后第 2 秒记录到新进程，修复版按 L75 复测。

## 六十五、CI 的 macOS 部分拆成三个并行 job（2026-11-19）

维护者问"这个ci流程怎么这么长？能否优化下？"。原 macOS job 一个 runner 串行约 41 个步骤，单次约 15 分钟（2026-11-19 的 run：步骤合计 894 秒），Linux 约 1 分钟；耗时集中在几个等待型 harness：手机批准等待 212 秒、会话生命周期 114 秒、Cisco 引擎 85 秒、内核 DNS UID 81 秒、内置 openconnect 66 秒、证书转接 61 秒、安装器 50 秒、更新检查 39 秒。编译本身很快（Rust 测试 16 秒、Xcode 编译 16 秒）。

拆法只移动步骤、不改任何测试：

- `macos`：其余全部步骤（编译、pf、引擎整环、证书转接等），顺序不变（约 4–5 分钟）。
- `macos-harness`：Cisco 引擎、会话生命周期、更新检查、安装器；这几个脚本自己 `cargo build` + `swiftc`，不依赖 Xcode 产物（约 5 分钟）。
- `macos-openconnect`：重新编译 Xcode 工程拿到后台服务，`brew install openconnect` 后跑手机批准等待与内置 openconnect（约 5–6 分钟）。单独加了安装 openconnect 的步骤：`approval-wait-test.sh` 在找不到 openconnect 时会静默 SKIP，这里先确认它在 PATH 上。

发布闸门 `scripts/release-ci.py` 原来按名字要求 `rust-linux` 与 `macos` 两个 job 成功，拆分后改为要求四个 job 全部成功，`scripts/release-ci-test.py` 同步覆盖"缺任一 job、或某个 job 被跳过都拒绝发布"。代价：每次多占两台 macOS runner，各自重复约 45 秒的检出与编译；macOS arm64 runner 紧张时三个 job 可能分批排队。

验证级别：本地 YAML 解析与步骤计数核对（原 52 个 run 步骤，新增 4 个重复的编译步骤和 1 个安装步骤，共 57 个）、`release-ci-test.py` 通过；实际提速以推送后的 CI 用时为准。之后可再做的：手机批准等待的 5 个场景互不依赖，可以并行跑（端口和目录已各自独立），把这一步从约 3.5 分钟压到约 1 分钟。

### 65.1 继续提速：测试内部并行、去掉两处空等、重新均衡（2026-11-19）

维护者随后说"尽量优化下速度吧"。拆分后的首次 run 总用时约 7.7 分钟，最慢的是 `macos`（7.3 分钟）。逐步看耗时，大头是测试内部的串行等待和两处只在 CI 上出现的空等：

- 互不相关的场景改为同时跑，断言一条未删：手机批准等待的 5 个场景（本机 31 → 11 秒）、会话生命周期的 25 个场景（按 CPU 数两倍并发，报告按原顺序输出，本机 111 → 20 秒）、Cisco 引擎 harness 拆成前后两半两个进程（各用独立的假 Cisco 目录和不同的可执行文件名以分开偏好域，本机约 80 → 40 秒）。
- 内核 DNS UID 测试里，普通用户的 TCP 探测被丢包规则挡住后要等内核约 75 秒的连接超时（macOS 的 `nc -w` 管不到 connect），加 `-G 2`；被挡仍然拿不到回复，断言不变。
- 模拟网关 `mock-anyconnect.py` 的 HTTPServer 在开始监听前会反查 127.0.0.1 的主机名，CI runner 上可能卡住多秒；改为绑定时不反查。证书转接测试在 CI 上有一段约 36 秒的空档、手机批准等待每个场景 35–45 秒（本机只要几秒），推测与此有关，以推送后的实际用时为准。
- 重新均衡三个 macOS job：不依赖 Xcode 产物的脚本级测试（Rust 单测、私有描述符、诊断脱敏、卸载、退出）挪到 `macos-harness`，连接页界面、名单规则、按需连接挪到 `macos-openconnect`；`macos` 只留需要后台服务产物和真实 pf 的步骤。

验证级别：改动过的脚本在本机各跑 2–3 次全部通过，`build-local.sh --tests` FAILS=0，会话测试另用一个不存在的场景做反向对照，确认失败仍被计数；内核 DNS UID 测试会改 pf，只在 CI 上跑。

推送后实测（run f67acfb）：总用时约 4.8 分钟（原 15 分钟、拆分后 7.7 分钟）。手机批准等待 178 → 16 秒，内核 DNS UID 81 → 9 秒，证书转接 63 → 31 秒，会话生命周期 122 → 49 秒，Cisco 引擎 118 → 84 秒。此时 `macos-openconnect` 只用 2.4 分钟，另两个约 4.6 分钟，于是把证书转接（需要后台服务产物，该 job 也有）和安装器测试再挪到 `macos-openconnect`。各 runner 冷启动时编译用时差别很大（同一 Xcode 编译 22–60 秒），之后的分钟级差异以实际 run 为准。

再推送后（run 335ab5d）三个 macOS job 分别约 2.6、3.4、5.2 分钟，但 Linux 这次在 `apt-get install` 上花了约 9 分钟：Ubuntu 镜像逐个包卡 15–35 秒（平时整个 Linux job 约 1 分钟）。安装改为不装推荐包，并给 apt 加 15 秒超时与 3 次重试，镜像卡住时尽快换源重试而不是一直等。

之后（run 4887f6c）Linux 回到约 50 秒，总用时约 5.7 分钟，最慢的是 `macos-openconnect`（5.5 分钟，另两个约 3.5 分钟），于是把不依赖 Xcode 产物的安装器、名单规则、按需连接三项挪到 `macos-harness`。

## 六十六、出口保护：隧道闸门（方案，2026-11-17 起草，2026-11-19 定为隧道闸门；闸门核心与数据通路 2026-11-20 CI 验证，产品接线见 66.14）

2026-11-17 用户叫停开发、先把要求聊清楚，当时定稿了一版逐连接门禁方案（下称"11-17 草案"，全文见本分支 git 历史）。2026-11-19 接手审视（66.2），经三轮讨论与五次本机实验（66.12），用户先后否定了"定时查"（"不行啊，你这样感觉没有解决我的问题啊"）与"写死 IP 放过"（"写死ip的就放过了？不合理啊……总是有口子"），并定下取舍："我希望尽量降低漏网风险，尽量降低ip出口切换风险，能接受一定的开销"；对"全量中转"的回答是可以接受（"全量中转如果能接收呢？"、"可以"）。本节即据此定的隧道闸门方案；与 11-17 草案的差别见 66.11。

### 66.0 原始诉求（2026-11-17，用户；本版未照做的几条见 66.11）

- 背景：公司 VPN 服务端按目标地址分流，不同目标走不同出口；其中某类流量必须走指定地区的出口。
- 风险：服务端分流可能出错或变化，出口变了本地看不出来——隧道在、路由对、pf 在，流量已经从错的出口出去了。本地 fail-closed 只防本地掉线，防不住这个。
- 要求：
  - 被守护的流量必须走指定出口；出口不对就拦住，不漏网；只拦命中规则的流量，不封整个隧道，不动其他流量。
  - 被守护的流量必须走公司 VPN；断线自动断网，不回落本地；重连成功后先验证出口再放行；隧道没建起来时，命中规则的新连接直接断流。
  - 方案通用：不写死任何服务、域名、出口；所有具体值只进配置。
  - 出口是地址段（段内会轮换），不绑单个 IP；段可从本地观测自动推断。
  - 规则可从连接列表点选创建，也可手输；校验规则由本地观测自动生成，不做观察期，开启即锁定当前出口。
  - 拦截后把新出口信息推给用户，由用户决定（信任新出口并更新规则，或继续拦截）；拦截记录存最近 10 条，进诊断包。
  - 受保护的域名禁 QUIC 只走 TCP；存量连接不复查；DNS 与 DoH 走隧道。
  - 交互在分流页；尽量少手填、多点选。
  - 范围：只做自建连接，经 Cisco 的连接保持原生模式，不做出口检测。

### 66.1 问题：本地 fail-closed 防不住服务端换出口

现有防线（§16.4 vpnc-script 不拆路由、§16.6 pf 默认拒绝、§63 主动防漏探测）防的是本地掉线与本地旁路：隧道断了，流量不回落本地。服务端在隧道那头换出口时，本地全通：隧道在、默认路由指隧道、pf 锚点在，流量已经从错的出口出去了，本地看不出来。缺的是"出口对不对"这一项检查。

### 66.2 审视 11-17 草案（2026-11-19）

1. **探测查的不是目标网站的出口。** 草案经隧道问第三方回显服务"你看到的来访地址是什么"；服务端按目标分出口，回显服务得到的是"访问回显服务时"的出口，服务端只改受保护网站的出口时探测照样通过。后由用户提议改为直接问目标网站（66.4）。
2. **草案的拦截点不存在。** "每条新连接先查后放、握手完成首包前再查"放在透明代理 handleNewFlow 上，透明代理需要付费开发者账号，2026-11-05 已删除（§26.2）。现有分流是 DNS 转发器 + 主机路由 + pf，没有逐连接关口。
3. **在 pf 与路由层重造关口在本机行不通**（66.12 实验）：公司客户端的网络扩展接管每个 socket 并以 root 身份、自选端口重发（§61.1），pf 分不清中转程序自己的连接；把真实地址经路由或 pf `route-to` 引到本机中转时，中转程序的出站连接连不出去或连接根本到不了中转程序；旁路监听再拦截赶不上握手（3 次全输）。
4. 结论：唯一既在必经之路上、又能先扣住再放行的位置，是自建连接的隧道本身——数据包本来就经过随 App 打包的 openconnect。闸门放在那里（66.5）。

### 66.3 校验规则集合（用户 2026-11-19 提议）

用户："应该实现成检测的目标站点 https://xxx.xx/cdn-cgi/trace 这种形式，让后允许用户自定义设置，或者直接复用现有的链接地址替换模板里的xxx.xx"；"校验规则做成集合，支持某一批目标站点或规则，命中一个校验规则"。

出口保护由一组**校验规则**（下称"组"）组成。每组：

- **名称**：用户起，界面与通知里显示。
- **成员**：一批网站或规则——域名、通配（`*.example.com`）、`geosite:` 清单、网段，写法与"不走 VPN 的名单"相同，同一套 Rust 规则引擎解析。一个网站按顺序命中第一个包含它的组；不在任何组里的网站不检测、不受门禁影响。
- **每个成员的检测方式**：从 66.4 的检测方式里选一种，或者"不检测，跟随本组"。
- **预期出口**：国家集合，打开组时以当次检测结果自动锁定（不做观察期），可再加；IP 段可选（检测结果带地址时一起核对）。
- **同组共同触发**：组里任何一个成员查出来出口不对或查不到，整组一起拦，包括"跟随本组"的成员（66.6、66.7）。一组里至少要有一个能查的成员，否则这组不能打开。
- 来源：分流页手输；连接页点选某个走 VPN 的网站，加入已有组或新建一组；规则 JSON 导入导出（§19.3）。
- 受保护网站强制走 VPN：与直连名单冲突时按走 VPN 处理。
- 默认：总开关关闭，组集合为空。具体网站、国家只进用户自己的配置，不进代码与仓库。

### 66.4 检测方式：通用配置，设置时主动探测给选项

用户："我们的实现能通用一些不？不要跟cloudflare绑定？或者用户设置的时候主动探测下给个选项？如果这个目标站点实在没有有效的探测手段，就跳过检测？只跟同组的其他地址同时触发拦截机制？"；"可以写进去吧"（2026-11-19）。

**"漏网"的界定（用户 2026-11-19 定）**：要防的是带账号、带登录状态的请求从错的出口出去；不带身份的匿名探测碰到目标网站不算漏网。问："你直接访问目标网站不就漏网了么？"；在"只怕带账号的请求"与"一个包都不能碰目标网站"之间，用户选前者（"前者"）。门禁在查过之前一直关着，带账号的请求永远排在探测之后，出口不对就发不出去。

**检测方式是配置，不是代码**。程序不认任何一家 CDN 或服务。一种检测方式只有三项：

- 名称；
- 请求：https 地址模板（可含 `{host}`，由程序换成该成员实际访问的网站名）与方法（GET / HEAD）；
- 取值：从应答里取国家（及可选的地址）的方法，三选一——`key=value` 正文行的某个键、JSON 正文的某个字段、某个应答头按正则取出的代码（代码再经内置的公开机场代码→国家表换成国家）。

内置几条预设，用户可在设置里新增、修改；以后发现别的服务有类似地址，加一条配置即可，不改代码：

| 预设 | 请求 | 取值 | 说明 |
| --- | --- | --- | --- |
| 网站自己的 trace | GET `https://{host}/cdn-cgi/trace` | `loc`、`ip` | 部分 CDN（如 Cloudflare）在客户域名下提供；查的就是目标网站这条路的出口 |
| CDN 节点 | HEAD `https://{host}/` | `cf-ray`、`x-amz-cf-pop`、`x-served-by` 中的机场代码 | 2026-11-19 对几个公共网站各请求一次，三种头都在；节点一般离出口最近，只到国家、近似；按 DNS 位置挑节点的 CDN 可能反映 DNS 服务器位置；缓存未命中时请求会到网站服务器，同样不带身份 |
| 公共查询点 | 第三方回显服务（固定地址） | JSON 或 `key=value` | 查的是它自己那条路的出口，只能发现公司整体换出口；界面写明这一点。2026-11-19 用户在浏览器试过九个公共候选，其中三个国家一致 |

**设置时主动探测**：把网站加进组（或点[重新探测]）时，App 对这个网站把全部检测方式各试一次，列出每种的结果（查到的国家、能拿到时的地址、失败原因），能用的标绿，默认选中第一个"直接问目标网站"且成功的方式；用户可改选，或选"不检测，跟随本组"。全部失败时默认就是"跟随本组"。

- 通配或清单成员：探测用触发这次检查的那条连接报出的网站名（66.6）；在设置里预先探测时提示填一个具体网站名。
- 探测请求不带身份：不用浏览器或系统的 cookie、凭据与缓存（临时会话），不跟随跳转到别的域名，不带浏览器标识。
- 探测请求带闸门记号：TLS 握手的 ALPN 列表里除 `http/1.1` 外多带一项本次会话随机生成、只有后台服务知道的值，闸门见到即放行，探测不会被自己卡住（66.5）。服务器忽略不认识的 ALPN 值，按 `http/1.1` 应答。
- 解析（Rust）：按检测方式的取值配置解析；取不出国家判为查不到。
- 只用 HTTPS 并校验证书：检测结果决定放不放行，明文应答可被伪造成"出口正常"（AGENTS.md 触发条件可伪造须经 TLS 校验）。不用 DNS 回显。请求绑定隧道网卡发出；隧道不在时不发，直接判为未验证。
- 不做（暂不纳入本期）：逐跳路径探测（经隧道朝目标逐跳发包，看出了公司网络后的第一个公网路由器在哪国；不碰目标网站，但公司网络是否回包、路由轮换是否误报都需实测）。

### 66.5 隧道闸门：在隧道自己的数据通路上扣住、查过再放

**位置**。openconnect 有 `-S`/`--script-tun` 模式（随 App 打包的 v9.21 支持）：它不自己建 utun，而是经一对 UNIX socket 把隧道里的每个 IP 包交给 `--script` 指定的程序（环境变量 `VPNFD` 给出那一端的描述符），隧道参数照常以 vpnc-script 环境变量给出。出口保护开着时，后台服务以这个模式启动 openconnect，`--script` 指向闸门程序：

- 闸门程序（Rust，随 App 打包，按 §36.3 复制到 root 私有目录、验签后由 root 运行）自己建 utun，再以 `reason=connect`、`TUNDEV=<这个 utun>` 调用现有 vpnc-script 完成地址、路由、DNS 与 `AC_HOOK connect`，断开时同样以 `reason=disconnect` 调用（手动断开标记照旧）。路由、DNS、断线保护的现有行为不变，只是 utun 的另一端从 openconnect 换成了闸门。
- 闸门在 utun 与 VPNFD 之间搬运每一个包。只有出站方向（Mac → 隧道）要过检查；入站方向原样交回 utun。
- 闸门退出或崩溃时 utun 随之消失，现有断线保护照常封网：宁可断，不漏（§25）。后台服务按现有重连逻辑重启会话。
- 出口保护关着时，openconnect 照旧自己建 utun，闸门不参与，零新增开销。

**每条连接怎么过闸**（出站方向，按连接的五元组记一张有上限的连接表）：

1. TCP 建连的 SYN 放行（不带数据，按 66.4 的界定不算漏网）。
2. 连接发出的**第一个带数据的包**被扣住，闸门看它要去哪：
   - TLS：读 ClientHello 里的网站名（SNI）。ClientHello 可能跨多个包（后量子密钥交换会让它超过一个包），闸门最多拼接前 16 KB，拼不出完整 SNI 之前一直扣着。
   - 明文 HTTP：读请求头里的 Host。
   - 其他协议：按目的地址——在组里写的网段内，或闸门从经过隧道的 DNS 应答里记下的"受保护名字 → 地址"（有上限、按时间淘汰）。
3. 认出的网站不属于任何组：立刻放行，这条连接以后的包走快速通道，不再检查。
4. 属于某个组：取这个组的检查结论（不足 1 秒的结论直接复用；同组同时来的连接共用一次检查，66.7）。通过就把扣着的包按原顺序放出去；不通过或 3 秒内查不完，丢掉扣着的包并向 Mac 一侧回送 RST，应用立刻报错。
5. 带闸门记号的连接（66.4 的探测请求）直接放行。

**QUIC**：出口保护开着时，隧道里所有 UDP 443 丢弃。QUIC 的首包里网站名是加密的（可推导但实现复杂），且 QUIC 连接能在出口变化后迁移；浏览器会自动改用 TCP。这会让走 VPN 的所有网站失去 QUIC，属于开着出口保护的代价。

**ECH（加密握手）**：ClientHello 带 `encrypted_client_hello` 时 SNI 是外层的公共名字。本机 DNS 转发器在可改写的受保护 HTTPS 记录里去掉 `ech` 参数（与 §42 去掉地址提示同一处），使用该答复的程序可显示真实名称；闸门遇到带 ECH 的 ClientHello 时按目的地址判断，目的地址属于受保护名字或网段就按受保护处理。

**为什么能算"先查后放"**：扣住的是每条连接的第一个数据包——带账号的请求一定在它之后（TLS 要先握手）。查完到放行之间只有毫秒级的时差（66.9）。已建立的连接不复查：出口一变，TCP 连接只会留在原出口或断掉（66.0 存量连接不复查），断掉重连就是新连接，重新过闸。

**开销**：开着出口保护时，所有走 VPN 的包多一次用户态搬运与一次连接表查找，未受保护的连接只在第一个数据包上做一次解析。用户已接受一定开销；实现后按 §32 给出改前改后的 footprint / CPU / 每秒唤醒与吞吐。

### 66.6 检查：每条受保护的新连接都现查

- 检查由闸门触发、后台服务执行：用该成员选定的检测方式（66.4），`{host}` 取触发这次检查的连接报出的网站名。"跟随本组"的成员触发时，查组里其他能查的成员。
- 同组规则：组里每个能查的成员中，触发者自己（能查时）必查；相同目的的成功结论不足 1 秒可复用（§66.17）；直接目的和依赖组的连接按 §66.17 分别判定。
- 每次检查都新建连接：保持连着的检测连接会沿用旧的出口映射，看不到新出口（66.12 实测）。
- 不再需要定时检查。事件（重连、换网、睡眠唤醒）发生时丢弃所有缓存结论，下一条受保护连接到来时重新查。

### 66.7 出口不对时

- 只拦该组成员的新连接，不封隧道，不动其他组与其他流量，不断已建立的连接。
- 推一条通知：写明组名、查出问题的网站、观测到的国家与地址、预期国家；两个动作：[信任新出口]（把观测到的国家加入该组的预期集合）与[继续拦截]（默认，不操作就一直拦）。同一异常不重复推送，恢复正常时推一条"出口已恢复"。
- 面板状态行显示"出口不对，已拦截：组名"。拦截记录（时间、组、出问题的网站、观测出口、预期出口、结束时间）存最近 10 条，进诊断包。
- 不自动重连隧道：隧道没断，重连解决不了服务端分流，只会反复撞上同一个错出口。

### 66.8 范围、依赖与退出

- 只做自建连接；经 Cisco 时卡片置灰，保持 Cisco 原生模式（§二十二合规路线不变）。
- 依赖断线保护：断线保护关着时隧道一断就不封网，受保护网站会回落本地，闸门兜不住；所以断线保护关着时出口保护不可开，开着出口保护时去关断线保护，出口保护随之停用并提示。
- 打开或关闭出口保护要重启一次自建连接（openconnect 的启动模式不同），界面写明"需要重新连接一次"。重连沿用已有登录 cookie 时不需要手机确认；cookie 失效时按现有规则重新登录（§43）。
- 退出 App、手动断开：与现在相同（"退出 = 不开 VPN"，§25.2）；开机绝不封网（§23.12）。

### 66.9 诚实限制

- **查完到放行之间有毫秒级时差**：这期间服务端换出口，这条连接会走新出口。客户端单方面做不到零。
- **只核对国家**（未填 IP 段时）：服务端换到同一国家的另一个出口时看不见。
- **"跟随本组"的成员**：自己不查，只换它一家的出口时看不见。同一服务的网站宜放在同一组。
- **认不出去向的连接**：不报 SNI、不是 HTTP、目的地址既不在组的网段里也没在隧道 DNS 应答里出现过（例如应用自带加密 DNS 又用私有协议）。缓解：把受保护服务的网段写进组。
- **应用自带 DoH 且站点启用 ECH**：外层 SNI 是公共名字，目的地址也没被记下时认不出。使用本机转发器的程序按 §66.19 处理。
- **QUIC 全部禁用**：开着出口保护时，所有走 VPN 的网站都不用 QUIC。
- 要做到零漏只有两条，都不在客户端手里：服务端保证受保护目标只走指定出口；或"双跳"，而本项目不带任何服务端或线路（§34）。

### 66.10 界面

分流设置通过规则开关控制出口保护，存储仍使用兼容的组结构。读取总开关关闭的旧配置时把组的有效状态视为关闭，无需写回。用户明确保存规则后再从组状态派生总开关。切到经 Cisco 或关闭断线保护时限制出口保护入口。第一条与最后一条规则的模式切换沿用后台服务的同会话重连。

#### 66.10.1 网站范围、可用性与显式接受

连接列表点选和分流设置表单复用同一规则编辑。网站范围和待选国家在保存前可见。逐地址摘要通过当前自建 VPN 查询，详情显示未覆盖情况，结果不直接改预期国家。连接页 12 秒内可撤销，保存都核对原配置快照。近期网站与推荐使用设置进程已有的连接样本，最多保留 128 项。

后台状态区分网站可用、部分拦截、整体不可用和未知。拦截次数取实际拒绝的新连接。每规则每逻辑会话最多通知一次部分拦截、一次不可用和一次恢复。通知只有查看入口。规则详情的国家确认绑定当前直接证据，经后台原子确认。App 只在成功且连接与规则仍一致时同步返回的允许国家。重新检查读取真实结果，完成不代表解除拦截。诊断包仍只汇总证据级别，并隐去名字和地址。

隔离验收覆盖 Swift 离屏设置、连接表格原生多选与筛选、通知回调、配置迁移和接受国家后的读回。菜单栏维持四秒状态读取及一秒容差，轮询按当前状态更新，历史只在设置和诊断按需解码。带十条历史的发布优化进程对照中，两版物理内存均为 1824 KiB，六个一秒样本的 CPU 均为 0.0%，空闲唤醒均为 0。已连接的整套 App 和系统通知点击仍需真机验收 K11、K12。

#### 66.10.2 确认允许的出口网段

界面分别显示站点目的地址与检测得到的出口 IP。首次开启需要当前直接观测的短期证明。设置页和连接列表都展示将允许的单地址或前缀。App 通过后台服务确认原配置、候选配置和证明，并在成功、原配置仍一致且逻辑会话仍相同时保存。通过运行中的新出口提示添加范围时，后台重新核对当前拦截记录和直接观测，只返回这次确认的允许网段。

旧规则和导入配置的网段核对默认关闭。第三方、代理和旧观测可显示，不能授权。网段核对开启后缺少出口 IP 时说明无法核实。未知网段会拦截相应的新连接；其他地址仍各自核对，跟随规则的连接沿用该规则的判定。继续拦截不写配置。IPv6 默认建议单地址 /128，可明确选择 /64，真机尚未实测。

本地离屏和后台替身回归覆盖旧规则、建议范围、两种失败提示及拒绝后保留设置。状态轮询的发布优化进程对照中，改前和改后物理内存为 1808 和 1776 KiB，各六个一秒样本的 CPU 和空闲唤醒均读为 0。系统通知和真实连接验收见 K13。

#### 66.10.3 无法识别网站的连接

启用出口保护时，认不出网站的公网网页连接默认拦截。关闭前提示影响，经用户确认后沿用配置保存接口。详情从后台读取当前会话的实际记录。允许操作绑定记录的地址、单个端口及当前授权，撤回使用同一后台入口。App 检查设置、会话与实际回执后更新界面。例外状态随会话结束清除，不写入偏好，也不覆盖受保护目的。现有连接列表没有可靠归属所需的信息，界面显示「未知应用」。

菜单栏沿用已有计时器，只解码后台已记录的会话拒绝次数。该计数受限于记录上限和报文递交，代表已确认的拦截次数。缺少计数字段时保持未知。通知不包含地址或授权数据，只有查看入口。详情随设置窗口释放。真实 VPN 检查见 K14。

离屏测试覆盖空态、当前记录、取消关闭、拒绝和撤回。隔离轮询使用含 50 条记录的状态回执，前三次改前采样均为 1824 KiB，改后为 1824、1856、1824 KiB。两版各 18 个一秒样本的 CPU 和空闲唤醒均为 0。该结果描述隔离进程。

### 66.11 与 11-17 草案的差别

| 11-17 草案 | 本版 | 原因 |
| --- | --- | --- |
| 卡点在透明代理 handleNewFlow | 卡点在自建连接的隧道数据通路（openconnect `-S` + Rust 闸门） | 透明代理已删（§26.2）；pf/路由层重造关口在本机实测行不通（66.12） |
| 每条新连接现查，同时来的合并 | 不变（更新后的同组复用键见 §66.17） | — |
| 握手完成、首包前再查 | 扣住每条连接的第一个数据包，查过才放 | 同一意图，落在包层 |
| 同桶第三方回显端点 | 直接问目标网站；检测方式是配置，内置预设可增改，加网站时主动探测给选项 | 用户提议；匿名探测不算漏网（用户定） |
| DNS 回显快速通道 + HTTPS 接力 | 只用 HTTPS，校验证书 | DNS 应答可伪造 |
| 预期出口为地址段 + ASN + 国家，同 /24 自动扩 | 国家集合为主，IP 段可选 | 用户实测"起码country对的上" |
| 检测规则逐条匹配 | 组；组内任一成员不通过整组拦；查不了的成员"跟随本组" | 用户提议 |
| 只禁受保护域名的 QUIC | 隧道里 QUIC 全部禁用 | QUIC 首包不易认出网站 |
| 强制 DoH 走隧道 | 转发器去掉 ECH 参数；自带 DoH 列为限制 | 不经转发器的解析无从强制 |
| 写死 IP 走网段匹配 | 写死 IP 同样过闸（看 SNI/Host） | 闸门在包层，与怎么解析无关 |
| 存量连接不复查、失配只断该组新连接、记录 10 条、只做自建连接 | 不变 | — |

### 66.12 本机实验记录（2026-11-19，自建连接，一次性脚本，均带自动撤回并核对恢复）

- 两个同一 CDN 的网站经同一条 VPN 查到的出口国家不同：服务端确实按目标分出口，必须按网站查。
- 保持连着的检测连接沿用旧出口映射；检测必须每次新建连接。
- DNS 替身地址 + 本机中转：curl、Python、系统网络库（nscurl）、Node、Chrome 都能经中转连上真网站，证书正常；单次现查约 0.4–0.6 秒；出口不对时在发出任何数据前断开。替身地址不能用 127.0.0.1：Chrome 拦"公共网页访问本机回环地址"，本机 /etc/hosts 也已有大量名字指向它；198.18.0.0/15 内的地址可用。该方案认不出写死 IP 的连接，被用户否定。
- 把写死的真实地址引进本机中转：主机路由指向 lo0 + lo0 上的 rdr 能把应用连接引进中转，但中转的出站连接失败（绑定隧道网卡时"无法分配地址"，指定隧道源地址时超时），加了限定接口的主机路由也一样；pf `route-to lo0` + rdr 时连接根本到不了中转（10 秒超时）。
- 旁路监听握手再拦截：应用从连上到发出请求约 95 毫秒，监听链路（抓包 → 解析 → pfctl）用了 120–740 毫秒，3 次全部晚于请求。
- 结论见 66.2 第 3、4 条。

### 66.13 验证矩阵与已做到的级别（2026-11-20）

- **Rust 单测（已通过，CI rust-linux 与 macOS 编译）**：`core/src/egress_gate`，25 个：未受保护直接放行与快速通道；受保护扣住、查过按原顺序放出；不通过丢弃并回 RST（IPv4/IPv6 校验和、序号取客户端已确认值）；同组并发只查一次；不足 1 秒复用、过期重查；最近的失败直接 RST；ClientHello 跨两个包与重传；未受保护的跨包 hello 按序放出；HTTP Host；写死地址先按名字再按网段；隧道 DNS 应答学地址；ECH 按地址；探测记号放行；UDP 443 丢弃、其他 UDP 按地址；检查超时即拦；未完成的 hello 超时按地址；中途连接按地址；TCP Fast Open；组互不影响；失效后重查；淘汰不动扣着的连接；空闲遗忘；畸形输入不崩。
- **CI harness（已通过，脚本级之上的整环）**：`core/scripts/gate-harness.sh`，在 rust-linux job 里用真实 openconnect `--script-tun` 连本地测试网关（ocserv），闸门程序 `alwaysconnect-gate` 在中间，客户端在单独的网络命名空间里，流量只能经闸门；测试网站在网关一侧，全部用写死的地址（不经 DNS），检查由控制方经隧道发带记号的探测完成。12 项通过：未受保护的网站不查直接过；受保护的先查（带记号的探测先到网站）再放；出口国家不对的组及其"跟随本组"成员约 0.01–0.07 秒被 RST 拒绝、没有请求到达网站、只有带记号的探测完成过握手；明文 HTTP 按 Host 放行与拦截；受保护网段按地址先查后放；UDP 443 不出隧道而其他 UDP 照常；并发 5 条连接只查一次；控制方退出后受保护连接被拒、其他网站照常。
- **真实 Mac**：闸门建 utun 并完成实际连接。终止闸门后的断线保护和重连见 §66.15。
- **需 Mac 实测**（docs/mac-proof-checklist.md §K）：把某组的预期国家故意设错即可模拟"出口不对"。未实测前不宣称生效。
- **开销**：开关关着不启动闸门、控制 socket 或出口状态轮询。§66.15 记录了同机空闲采样和三次下载对照。

### 66.14 产品接线（2026-11-20）

1. 本机构建和发布校验要求闸门可执行、签名有效。安装沿用 App 的 root 私有验签副本；后台服务再核对闸门和自身的叶证书，Rust 核对 root 所有权、不可被其他用户写入的路径和可执行权限。卸载删除闸门和控制 socket，恢复网络、后台服务退出和崩溃清扫都能识别闸门进程。没有初始控制配置时不创建隧道接口。
2. Swift 只用 Network.framework 建立绑定隧道接口的新 TLS 连接，系统验证证书，发 Rust 生成的请求，单次最多读 64 KiB、总时限 2.4 秒。匿名探测使用独立连接，地址由用户配置；总开关关闭时可通过已连的自建隧道试探测。控制方核对配置、接口和连接代次，作废旧探测以及等待它的连接。同组每次查所有可查成员，通配项优先使用触发本次检查的网站名。
3. 分流页可配置组、试探测、以检测结果锁定国家、编辑检测方式和导入导出 JSON；连接页可选择入口，菜单栏显示结果并发出异常和恢复通知。信任动作会重读当前异常，确认与通知对应的观测和预期仍一致才加进预期国家。诊断包保留最近记录的时间和检测计数，隐去组名、域名、国家和地址。导入的配置从关闭状态开始。
4. 当前有效规则在 DNS 分流中优先走 VPN，撤销已知的同址动态直连和与保护网段相交的静态直连；HTTPS/SVCB 答案只在启用时去除 ECH 及其 mandatory 引用，其余参数沿用 §42。闸门只能检查进入隧道的数据。对绕过系统 DNS 的硬编码地址，如果地址同时在其他物理直连规则内，应在保护组中列出对应网段。
5. 有启用组时打开或关掉总开关，后台服务以同一登录会话重连，沿用现有 cookie 和保护交接。运行中修改组规则无需切模式；开启第一个组或停用最后一个组会改变启动模式。关掉断线保护时一并关掉出口保护。出口保护启用期间，§26.11 的联网自检不自动恢复直连，面板的手动恢复操作照常可用。
6. 验证级别：Rust 单测覆盖旧探测作废、直连冲突和 ECH 分支。本地构建、发布产物检查和模拟测试不能替代 §K。macOS 的系统探测、切换与恢复的实测更新见 §66.15。IPv6 端到端仍需验证。

关闭对照（本机、无路由的假 openconnect 空闲会话）：后台服务 footprint 从 3,136 KiB 到 3,120 KiB，连续四次 1 秒样本均为 0.0% CPU、0 idlew/s。该对照不含菜单栏 App、实际网关或吞吐，K10 保留。

### 66.15 真实会话中闸门退出后的恢复（2026-11-20）

真实 Mac 的自建连接中，写死目标 IP 的 HTTPS 请求在预期出口时返回 200，错误出口及跟随成员在 TLS 握手完成前断开。两种成员检测中仅一项无法提取国家，同组的新连接均被拦。出口保护开启时，公共 QUIC 端点的握手超时，普通 UDP 仍收到 STUN 回答。每轮结束均恢复原版 App 与后台服务并核对 VPN 连通。

初次终止闸门后观察到断线保护仍在，观测窗口内没有看到新闸门恢复。模拟子进程确认，控制连接消失后，仍在运行的 openconnect 可以一直占着该次启动。后台服务现由 Rust 控制连接的关闭事件触发重连，先撤销旧隧道的 DNS 上游并维持断线保护，再结束本代子进程，由原有退避与重连流程接手。重连信号保留已获批的会话，过期事件、已被替换的闸门和手动停止均不会触发另一次启动。

修正后再次在真机终止闸门。两次闸门之间观测到 pf 开启且封网规则在位。日志依次记录了闸门停止、掉线重试、复用 cookie 和新隧道连上，4 秒恢复。恢复后允许的网站返回 HTTP 200，需要拦截的组仍在 TLS 握手完成前断开。真机 Chrome 访问允许站点返回 HTTP/2 200，访问故障组报连接关闭。模拟进程回归另覆盖过期事件和手动断开优先。

候选包同机短时对照如下。关闭时 App / 后台服务 footprint 为 21.95 / 11.53 MiB，开启时为 21.06 / 13.02 MiB，闸门 1.44 MiB。按每秒采样去掉首个样本，关闭时两个进程的 CPU 中位数为 5.25% / 0.60%，开启时三个进程为 1.50% / 1.50% / 0.50%，窗口内各进程 idlew 增量均为 0。三次 1 MiB HTTPS 下载的速度中位数分别为 0.68 和 1.00 MiB/s。采样靠近启动，公网速率波动，不能据此判定稳态性能。

并发与检测失败仍有待核项。五条同时发出的连接曾一起通过，也曾一起被拦，单看客户端结果无法区分检测失败与出口变化。单独使用产品的 macOS 探测代码经原版 VPN 测量，网站自身探测 8 次均查到预期国家，HEAD 3 次均带可用节点头。某个延迟查询点实际快速返回 HTTP 错误，记录为查不到后拦截。另一个延迟查询点由同一探测代码在约 2.4 秒截止。

#### 复测并发、超时与空闲开销

为区分「站点没回答」和「回答的国家与预期不同」，在同一提交的私有诊断构建中只记录 HTTP 状态码、耗时和判定类别。先前单组 5 路并发曾全部成功。后一次对同组分别发起 1、5、5、1、5、5 条连接，批次相隔超过 1 秒。22 条连接均被拦；六批对应六次检查，每次探测都收到 HTTP 200 并成功解析国家，六次都与锁定值不同。未确定同一域名为何会出现不同观测值。对延迟查询点的另一项检查在 2.42 秒截止，受保护的新连接在 2.70 秒结束，未完成 TLS 握手。

以下数据来自同一台 Mac。原版采样时已有正常 VPN 会话，候选的开与关都在连上后等待 125 秒再采样。footprint 单位为 MiB，CPU 为十个 1 秒样本的中位数，idlew/s 为十秒计数差除以 10。诊断构建的额外观测只在出口检测时输出。

| 模式 | 进程 | footprint（MiB） | CPU | idlew/s |
| --- | --- | ---: | ---: | ---: |
| 原版 | App | 20.06 | 0.40% | 0.1 |
| 原版 | 后台服务 | 9.48 | 0.10% | 0.1 |
| 候选关闭 | App | 20.25 | 0.50% | 0.0 |
| 候选关闭 | 后台服务 | 8.56 | 0.10% | 0.0 |
| 候选开启 | App | 18.88 | 0.85% | 0.2 |
| 候选开启 | 后台服务 | 11.28 | 0.20% | 0.0 |
| 候选开启 | 闸门 | 1.78 | 0.20% | 0.0 |

同一下载点三次 1 MiB HTTPS 下载，关时为 0.82、1.00、0.92 MiB/s，开时为 1.20、1.00、1.23 MiB/s。该数据描述这次公网采样。结束后已核对原版 App、后台服务、偏好、VPN 默认路由和 HTTPS 连通，临时闸门和验收任务均已清理。

### 66.16 自动采集连通性与交互验证证据

一次真机验收在替换 App 前就因域名解析超时退出。故障当时缺少已知地址的 TLS 对照，无法追溯隧道数据是否仍能通过。新增只读采样器 `scripts/sample-connectivity.py`，对同一 HTTPS 主机同时使用正常解析和固定 IPv4 地址，并保留证书校验。可指定先前验证过的地址；省略地址时，仅在 HTTPS 成功且对端地址命中 macOS 解析结果后锁定，供后续轮次复用。系统配置含本机转发器时，同时采集它的 UDP、TCP 应答。每条 JSON 记录包含时间、路由类别、错误码、DNS/TLS 耗时及是否实际连到固定地址。输出省略主机名、IP 和应答正文。采集的轮次有限，结束后退出。

原版自建连接的六轮现场对照中，UDP/TCP DNS 有 A 应答，按域名和按固定地址访问均返回 200。新结果说明了该采样窗口的状态。

剩余交互的自动验证分级如下。

- Swift 回调用内存设置、模拟通知响应和服务回复执行。覆盖新成员的默认方法、失败时跟随本组、保留此前选择、过时结果作废，及当前通知信任、继续拦截、拒绝已恢复或观测变化的旧通知。设置页关闭断线保护时会保存停用的出口保护并通知服务。

- `scripts/session-test.sh egress-drop-dependency` 在临时目录直接运行真实后台服务回调。有效组在断线保护开启时可设置，关闭后再次启用被拒，恢复断线保护后可重新设置。整个场景使用桩系统命令。

- 在真实 Mac 的现有 VPN 上，另起普通用户的 Rust 控制器及私有测试 socket，使用产品的 Network.framework HTTPS 探测代码。保持同一 socket 在线，将两成员组中的一项改为不存在的取值字段，只有这一项查不到，整组拒绝，改回后下一次检查放行。把它改为延迟应答后，2.56 秒得到拒绝结论，改回后 0.38 秒得到放行结论。两次恢复都关闭了对应的拦截记录。该轮使用测试程序代替闸门客户端。

这些结果不计为实际点击 macOS 系统通知或原生控件的证据。

### 66.17 同一网站的不同目的地址可能使用不同出口（2026-11-23）

在同一真实 VPN 会话内对原受影响的网站采样约 16 分钟，共 49 轮。每轮前后都看到同一载体网关和同一客户端进程，App 没有记录连接状态切换。目标站点共 98 次请求，97 次得到有效应答。5 个目的 IP 对应 3 个出口 IP、2 个国家，11 次应答与锁定值不同。对同一数值目的地址做的 23 对产品探测传输与命令行 HTTPS 对照，国家和出口 IP 全部一致。两次请求落到不同目的地址的 25 对中，6 对国家不同。窗口内没有看到同一目的 IP 或同一出口 IP 的国家变化。独立公共查询点的 17 次应答中有 3 次与锁定值不同。

这一结果解释了按域名另行探测的风险。先前六次检查确实读到了不匹配的国家，但当时没有同时保留被扣连接和检测连接的目的 IP，无法据此判断那 22 条业务连接各自应否放行。本次沿用已有 VPN、复用产品 TLS 传输进行只读对照，未启用出口保护。

运行时闸门把组、实际站点名、数值目的 IP、端口及本次请求编号交给后台。对触发成员的直接检测连接同一目的 IP，保留方法 URL 的 HTTPS 端口、原服务名、HTTP Host 和系统证书校验。发送请求前核对数值对端。不同端口或 TLS 名称可能对应不同出口。无名流借用组内直接方式成员的身份，按配置顺序最多尝试两个，观察结果标为代理。第三方查询只供参考；已有启用组缺少直接方式时继续拦截，用户可编辑或停用该组。

同一秒内，只有组、站点名、目的 IP 和流端口全部一致的连接能合并检查或复用成功结果。同一网站的 A 地址出口错误时只拒绝发往 A 的新连接，发往 B 的连接仍可用自己当前的直接观测获准。跟随规则和借名代理观测会重查尚未恢复的失败目的，有未核实项就继续拦截。后台保留原身份、方法和已知数值对端，其他地址返回成功不能清除该项。部分恢复时只移除已重新查对的目标，迟到的成功结果不能清除更新的失败。断线重连、换网和闸门重启保留未恢复项，手动退出会话或停用组时清除。每组最多保存 8 项，溢出后整组保持拦截，等待显式重置或相关配置实质变更。没有流量时不轮询。旧的已建立连接保持准入时的决定。

DNS 转发器只在隧道上收到可安全改写的 A 应答、且还有其他候选时，才移除这次会话对同一规则、同一名字和数值地址直接查实国家不符的 IPv4 地址。地址不明、代理观测、第三方结果、不可核实或已换网络时都不据此过滤。没有其他地址或应答涉及 DNSSEC 等不能保持原义的结构时返回原字节。仅实际改写的应答把相应 TTL 上限设为 60 秒。原始应答仍用于路由和闸门识别；查询不会触发出口探测。浏览器自己的 DNS 缓存和写死地址的连接仍由闸门处理。

面板统计来自闸门实际拒绝的新流。闸门按规则和最多 32 个站点名累积，后台按当前控制连接差值合并，重复读取状态不计数。失联可能造成少计，不能拿探测次数推算拦截了多少条连接。用户主动重新检查时仅复查服务内存中尚未恢复的目标。规则详情确认允许新国家时，后台在同一把锁内核对原事件、当前未恢复的直接证据、目的 IP、方法和已保存配置。代理身份、第三方结果和已结束的事件无法执行该动作。

模拟回归覆盖同名多地址、过期回执、闸门超时与后台结果交错、IPv6 流、组内失败后重查，以及环回 TLS 的名称与证书拒绝。真实更新包中的系统通知点击、现场拦截与恢复和 IPv6 通道条件见 K 项实测清单。[PR #7](https://github.com/weiazm/always-connect/pull/7)

### 66.18 添加网站时查看各地址的出口（2026-11-23）

设置页可以按用户确认的单个具体域名发起 `probeEgressSummary`。后台服务只在自建连接已就绪时执行，经当前隧道的 DNS 查 A 与 AAAA，不走系统分流或本地 DNS。以数值地址去重，保留各地址族内的返回顺序并交替取样，最多 8 个地址。排除回环、链路本地和其他不能经隧道验证的地址。每个样本只发一次匿名 HTTPS 请求。数值目的地址固定，保留原网站的 TLS 名称、系统证书检查和 HTTP Host，证书和对端对不上就不发 HTTP。探测不跟随重定向、不携带浏览器凭据。

一次探测使用一种直接检查方式。空方式选网站检测地址 `trace`，也可显式指定 CDN 节点（近似）或已配置的同主机方式。DNS 并行查询共用 600 毫秒，HTTPS 样本并行且共用从开始算起的 2.4 秒预算，每个样本最多读 64 KiB。检查期间隧道或检测方式变化时作废结果。后台服务同一时间只处理一次设置探测，App 调用仍按 3 秒回落。

回执包含已解析与取样地址数及逐地址结果：查到国家、网站回复但没有国家、暂不可用。任一地址族没有得到可验证的 DNS 应答、地址超出上限或含无法取样的记录时，标记覆盖不完整。回执只覆盖该域名此刻这一批 DNS 应答，不包含子域名、其他时刻的地址或浏览器的自有解析结果。汇总只用于设置时查看，不写允许国家、规则、分流记录或拦截状态。高级编辑仍可调用原有的按方式试探测。

验证级别：Rust 替身覆盖去重和上限、部分失败、漏采、对端不匹配与连接变化，环回测试验证绑定的 A/AAAA 查询和固定地址的 TLS 名称及证书校验。后台服务无路由 harness 覆盖未连 VPN 的回执和旧数组接口。真实自建连接下的设置操作与抓包见 K11，仍需实测。

### 66.19 出口来源范围、证据时效与无名网页连接

来源范围需要用户显式启用。规则保存的 `exitRanges` 是允许的出口来源；用于识别受保护目的地的 `cidrs` 独立配置。国家和启用的来源范围必须同时通过。直接方式查不到出口 IP 或出现未知范围时，拒绝相应的新流。同规则中可独立核验的其他目的仍能正常使用。设置探测最多比较 8 个服务器地址。首次保存来源信任时，后台核对所选国家、真实出口 IP、短期一次性回执和当前会话。出现新的出口后，详情只接受从当前直接失败证据确认的确切地址或显示的网段。IPv4 可以建议 /24；IPv6 默认建议单地址，明确确认的 /64 和 /128 分开处理。网段建议不能证明整段由单一运营方拥有。

已准确关联到受保护网站的目的地址，可在新 TCP 连接的 SYN 到达时提前探测，SYN 本身按原规则转发。后台最多保存 8 项提前检查，同时运行 2 项。真实首数据确认的主机名、组、地址、流端口、方法、会话和配置代次都相同，才可使用其结果。在途探测最多等待 100 毫秒。提前检查本身不会批准流量、产生拦截通知或清除旧失败。实际发送首个受控数据时再次核对证据时龄，满一秒的许可不得直接使用。检测与业务 TCP 是两条连接，不能保证两者在服务器端一定使用同一出口，真实时间差仍需现场测量。

至少一条规则生效时，默认拦截新建的、不能识别网站名的公网 TCP 80、443 和 8443 流。受保护名称、明确的保护网段和已知受保护地址先按本规则核验。环回、局域网、非公网地址和其他端口维持原规则。网关认证阶段明示下发的内部包含路由仅接受有界窄前缀，默认路由和用户直连列表不能充当内网依据。无名流的临时例外只允许本次会话已经拦截过的确切 IP 和端口，需用户确认，不能覆盖已受保护的目标。计数来自闸门有界的尽力报告。不能唯一识别程序时界面标为未知。本机 DNS 只对匹配保护规则且可安全改写的 HTTPS/SVCB 应答去除 ECH。无关名字的 ECH、签名敏感的隧道应答和浏览器全局设置维持原样。

客户端使用 ECH 时，闸门只能读到外层名称。浏览器也可能发送外观相同的 GREASE 占位扩展。启用无名网页拦截时，先查已知保护目的，再参考当前 VPN 转发器确实送给客户端的 DNS 答复。普通名称的 A/AAAA 对上目的地址、且外层名等于该名称时可通行。真实 ECH 的公共外层名还可以与同一候选的 HTTPS/SVCB 记录中公布的 `public_name` 匹配。多个普通网站可共享地址。存在保护关联时先核验，多个保护组无法归属时拦截。完全没有网站名、证据已过期或缺少匹配依据时，沿用无名网页规则与本次会话的确切例外。高级页报告最近一次拒绝是否观察到 ECH 扩展。

转发器在隧道答复成功写回 UDP/TCP 客户端后提交记录。通过后台私有通道先发送新代次，再发送同代的完整记录。记录按问题名和实际类型（A、AAAA、SVCB 64、HTTPS 65）独立替换，空记录只撤回对应一项。有效期从送达时的开机单调时钟起算，最长 300 秒。会话、网闸或配置变更清空旧记录，旧查询的迟到回执不能建立新代记录。对于范围确定的普通查询错误，只撤回对应项。别名未解析完整、记录超限或队列丢失可能遮住保护关联时，清代并暂缓兼容判断，最长等待 300 秒后再以新查询重建普通候选。暂缓期间仍接收完整的保护关联，直至其自身到期。队列最多 64 项。闸门最多保留 512 个名字、4096 个地址，每个地址最多 16 个候选。

这些查询只提供普通浏览的兼容线索。自行解析的程序与普通网站共用服务器时，闸门可能认错。直接核验出口仍需要该连接自身确认的网站名。受保护名称的 DNS 改写范围和签名敏感应答的原字节沿用前述规则。

旧版在经过测试证书校验的 TLS 1.3 环回对照中误拦了普通网站的真实 ECH 和 GREASE 握手。新版环回对照把实际返回的 A 和 HTTPS/SVCB 答复经后台私有连接送进闸门。两种记录类型各测试 12 种情况。普通 ECH 在地址与公共名均匹配时通过，占位扩展在外层网站名与地址匹配时通过；缺少记录或公共名过期时仍拦，共享地址关联受保护网站时进入核验。真实 Chrome 在当前网络的可访问性和 ECH 使用情况分别记入 K14。

这些分支已有 Rust、模拟引擎、环回 TLS 和离屏界面回归；真实系统防火墙时延、用户界面操作、出口变化及 IPv6 网络条件按 K、H8 和 I43 记录。[PR #7](https://github.com/weiazm/always-connect/pull/7)

### 66.20 普通网页 DNS 线索与 CNAME 保护规则

转发器以实际交付给客户端的隧道 DNS 答复提取地址和 ECH 公共名称。线索按问题名记录，沿已验证的 CNAME 链逐跳匹配同一配置代次的保护规则。普通问题名的中间或末端别名命中保护时，本次线索标为不完整，沿用保守处理。答复中与问题无关的记录不参与匹配。保护规则已覆盖问题名时保留该名称的现有证据。普通链的有效期取整条链和记录中的最短 TTL，最长 300 秒。

验证级别：Rust 环回测试使用合成 A、HTTPS、SVCB 答复，分别覆盖普通链、中间通配命中和末端精确命中，并核对客户端收到的答复字节。真实 Chrome 验收仍按 K14 核实。

### 66.21 真机首日反馈后的修正（2026-11-23）

维护者在真实 Mac 上把 0.2.9 候选装成日常版，从连接列表加了第一条规则。随后出现三个问题，本批修正，验证级别为 Rust 单测、本地构建检查和真机复测。

- **出口网段核对误拦整组。** Chromium 内核的程序每条连接都带 ECH 扩展（多数是 GREASE），按 §66.19 这类连接的网站名只算推断，检查走代理观测。原实现在核对网段时只接受直接观测和成员观测，代理观测一律判为"未能核实出口 IP"。被拦的地址进入失败集合后，"跟随本组"的成员也一起被拦，整个网站的新连接都失败。代理观测同样固定连到这条连接的目的地址，它报告的出口 IP 就是这个目的地址实际走的出口；借用的只是网站身份，不是出口证据。所以现在代理观测只要带固定的目的地址，就可以参与网段核对。没有固定目的地址的观测和第三方查询点仍判为无法核实。
- **网站本身不再默认"跟随本组"。** 从连接列表按子域名加入"整个网站"时，主域名原先没有检查方式。现在主域名和通配子域名使用同一种直接检查方式，主域名的连接按自己的目的地址核对。
- **重连。** 后台日志显示，加规则时的那次重连是出口保护从关到开，即第一条规则生效：OpenConnect 要换成闸门模式，沿用原登录，不需要手机确认。之后在已开启的规则上加网站不会重连。后台服务现在会在日志里写明每次由出口保护引起的重连，便于以后核对。

界面同批改动见 UI-DESIGN「出口保护」：卡片按"状态—规则—添加—最近拦截—高级"排列，不再出现居中的散落按钮。连接页可以选中一个程序，勾选它当前走 VPN 的全部连接一次加入。没有网站名的地址按 /32 加进规则的目的网段，加入后这些地址的连接按代理观测检查。

### 66.22 出口保护单独成页（2026-11-24）

维护者看了 §66.21 修订后的卡片，仍认为不够好："你能通通重新设计下吗"。这批只改界面和界面里的操作流程，后台判定、XPC 与保存路径不变。界面细节见 UI-DESIGN「出口保护」。

- **位置**：出口保护从「分流」页底部的卡片移到设置里单独一页（标签 egress）。面板、通知和连接页打开的「出口保护」「认不出网站的连接」都直接切到这一页，不再滚动定位。
- **布局**：先出了三版样张（列表、紧凑表格、卡片墙），维护者选了紧凑表格：一行状态加「添加网站」和「⋯」菜单，下面是网站表格。
- **先拦再问就地显示**：后台已能证明的待答问题（出口换了国家、出口地址不在允许范围、整站打不开）显示在对应网站那一行下面，详情顶部「需要你决定」也逐条列出，答案按钮仍走原来的 allowEgressCountry、allowEgressRange、recheckEgressRule，并先确认。
- **添加只有一个入口**：「添加网站…」、详情里的「添加网站…」和连接页的「保护出口…」打开同一个两步窗口。第一步候选来自一次 getConnections 快照加连接页已记下的最近访问（上限不变），按程序分组；第二步才调用 probeEgressWebsites。连接页不再自己探测出口、不再显示内嵌网段选择、"只保护选中的域名"和"相关网站"，这些由窗口里的「包含子域名」和按程序分组替代。
- **只有地址的连接**：新建保护时，只要同时勾了至少一个能直接检查的网站，地址就按 /32 一起写进这个保护；只选地址时只能放进已有的保护。之前要分两步。
- **详情里可以直接加国家**：允许的国家用胶囊增删（最后一个不能删）。加国家是用户在界面上的明确选择，与从拦截记录"允许某国"不同，不需要后台的观测证明。
- **改动期间的重连确认**：详情窗口里切开关触发重连时，先关掉窗口再在页面上显示确认，避免确认藏在窗口后面。

验证级别：本地编译与 local-checks、离屏渲染（示例数据，空状态、全部正常、待决定、未连接、详情、添加两步、检查方法）、CI。真实 Mac 上的点击流程需实测。

### 66.23 带占位标记的普通连接不再一律当成认不出（2026-11-24）

维护者装上 §66.22 后打开保护，几分钟内「认不出网站的连接」记了三百多次。被拦最多的地址（88 次）属于一个 Chromium 内核桌面聊天程序的后台进程，另有搜索引擎和办公服务的地址，正常程序因此时连时断。

原因：Chromium 内核每条 TLS 连接都带 ECH 扩展。网站没有 ECH 配置时，这是 GREASE 占位，外层网站名就是真名；只有真实 ECH 才把外层名换成掩护名。§66.19 要求外层名对上本次 VPN 转发器送出的 DNS 答复，可是程序自己解析（HTTP DNS、内置地址、重连前的缓存）时永远对不上，于是一律拦下。

改法（维护者在"只拦真藏名字的 / 直接关掉 / 保持现状"中选了第一项）：带 ECH 扩展、地址又没有 DNS 关联的连接，外层名若是普通网站名就按真名放行。条件是这个名字不属于保护规则，不是内置的掩护名（目前为 Cloudflare 的 `cloudflare-ech.com`），也不是当前有效 HTTPS/SVCB 答复公布的 `public_name`。掩护名、公布过的 public_name、没有外层名的 ECH 握手和其他认不出的流量仍按原规则拦截。受保护名字、已知受保护地址和 DNS 关联到保护规则的地址照旧先核验。DNS 证据不完整的窗口期不再把这类普通连接全部拦下。

取舍：真实 ECH 连接若用了未知掩护名，且 DNS 绕过本机转发器，可能被当成普通网站放行，不做出口核验。界面文字同批改为"能看到真实网站名的连接照常放行"。

同批修正：整站打不开的提示原来用规则名，读起来像整个网站都打不开（维护者看到的是一个子网站查不到出口），现在写具体被拦的网站，并注明同规则的其他网站照常逐条检查。

验证级别：Rust 单测，新增一项，覆盖普通名放行、内置掩护名、公布的 public_name、受保护名、无名握手；另调整四项旧断言，把原先代表真实 ECH 的外层名换成掩护名。真机需复看拦截计数（K14）。

### 66.24 改为按 App 检查出口（2026-11-24，界面已由 §66.25 取代）

维护者认为按网站名做的出口保护"缝缝补补、总遇到问题"，要一个简单彻底的办法。复盘后的根因是：闸门要从加密握手里认出网站名，而 Chromium、Electron 内核的程序常把名字藏起来（ECH 或占位），于是才有 DNS 线索、"认不出的连接"拦截、例外这一串补丁，并误伤了无关程序。维护者在"DNS 时检查 / 按 App 检查 / 系统网络扩展"三个方向中选了按 App 检查。

- **规则**：一条保护 = 一组 App + 允许的国家。App 写成 App 包路径（如 `/Applications/Example.app`，包内的辅助程序一起算），或命令行程序的文件名（如 `example-cli`，不同安装位置、版本都算）。
- **判定归属**：闸门以 root 运行，收到新连接（TCP 的 SYN、UDP 的第一个包）时，按本地端口在受保护进程的套接字表里查（libproc：`proc_listallpids`、`proc_pidpath`、`PROC_PIDLISTFDS`、`PROC_PIDFDSOCKETINFO`）。受保护进程列表最多每 2 秒刷新一次，没查到时 200 毫秒内补刷一次。实测（维护者的 Mac，约 930 个进程）：筛出 26 个受保护进程约 3.5 毫秒，列它们的套接字 0.4–1 毫秒。`socket_fdinfo` 的字段偏移按系统头文件取（arm64 与 x86_64 相同），由一项在本机连接自身的测试核对；Intel 上由 CI 的 macos-intel job 原生跑同一测试（§七十九）。
- **只管受保护 App**：其他程序的连接在第一个包就放行，不卡、不检查、不再有"认不出的连接"拦截。受保护 App 的连接照旧卡到第一段数据，按它握手里的名字（真名或 ECH 掩护名）在它自己的目的地址上查出口：国家不在允许范围就拦下，并在页面上问是否允许该国家；连名字都没有、或对方不支持查询而读不到出口时，尽力而为，先放行并计数。受保护 App 的 QUIC 被丢弃，让它改走能检查的 TCP；其他程序的 QUIC 不受影响。
- **旧的按网站规则**：界面不再显示和编辑。任何一次保存都会把它们去掉；页面上提示"出口保护改成了按 App 保护"，并提供「现在移除」。后台仍兼容旧配置，已有的按网站规则在被替换前照旧生效。按网站的判定、DNS 线索和"认不出的连接"相关代码不再被新配置用到，已在 §66.26 删除。
- **做不到的**：按 App 分流（某些 App 走 VPN、某些直连）需要系统网络扩展，见复盘文档的方案 C；本机自签构建做不了。

验证级别：Rust 单测覆盖规则匹配、本机套接字归属（真实 libproc）、闸门只卡受保护 App、其他程序放行、受保护 App 的 QUIC 被丢弃、检查器按连接自身取样和无名连接放行；离屏渲染核对页面与 App 选择窗口。真实 VPN 下的拦截、放行和开销需实测（mac-proof K16）。

### 66.25 只按域名检查（2026-11-24，取代 §66.24 的界面）

按 App 检查装上后，维护者先问到受保护的 App 去连别家的远程工具服务时也会被查，随后提出"选 App 再填域名"，再进一步问"还有必要选 App 吗？直接输入需要保护的域名列表不就完了"。在"只输域名"和"域名 + 可选 App"之间，维护者选了只输域名。

- **规则**：一条保护 = 要保护的域名（各含子域名）+ 允许的国家。任何程序访问这些域名的连接都检查，名单外的连接不管。
- **怎么判定**：闸门读连接握手里的网站名（TLS 的 SNI、HTTP 的 Host），匹配名单才卡住检查，在这条连接自己的目的地址上用这个名字查出口；国家不在允许范围就拦下并在页面上问，查不出出口就放行并计数。名字是已知的 ECH 掩护名（`cloudflare-ech.com`）或根本没有名字时一律放行，不再拦"认不出的连接"。受保护域名在本机 DNS 里照旧走 VPN、去掉 ECH 配置，所以这类程序查地址后发出的连接都带真名。经 VPN 的 QUIC 一律丢弃，让程序改用能读出名字的 TCP（§66.5 原有做法）。
- **代价**：自己用加密 DNS 又用真实 ECH 的连接会被当成名单外放行；这是尽力而为的取舍。
- **界面**：主按钮「添加网站」；添加窗口填域名（下面列出最近经 VPN 访问过的网站，点一下加入）和国家；详情可增删域名（至少留一个）；连接页「操作」→「保护这个网站的出口…」带入那一行的网站。

验证级别：Rust 单测（任意程序按名字命中才查、名单外、掩护名、无名、仿冒后缀放行、QUIC 丢弃）；离屏渲染。真实 VPN 下的效果需实测（K16）。

### 66.26 清掉来回改留下的代码（2026-11-24）

出口保护从按网站成员、到按 App、再到只按域名改了几轮，维护者要求"把没用的东西都清理掉，搞干净点"。这批不改 §66.25 的做法，只删已经用不到的路子，并把状态格式收成现在真正会出现的几种。

- **删掉的**：按地址或网段认保护对象（规则里的 `cidrs`）；按 App 归属（libproc 套接字查找）；DNS 应答旁证（闸门学地址、转发器把送出的应答报给检查器、按错误出口剔除 DNS 答案）；"认不出网站的连接"拦截与会话例外；出口网段核对与"允许网段"；添加时的多方式探测（CDN 节点、自定义方法、第三方查询点、机场代码表）；"整条规则拦住"（缺少可直接检查的方式、失败地址超上限）。对应的 XPC/C 接口、Swift 声明和测试一起删除。
- **规则格式**：`{"enabled":…, "groups":[{"id","name","enabled","sites","expect"}]}`。旧文件里的 `members` 读入时转成 `sites`（去掉 `*.` 和 `geosite:` 这类列表项），`cidrs`、`methods`、`exitRanges`、`blockUnidentifiedWeb` 等旧键忽略，下次保存即消失。校验：最多 16 条、编号不重复、域名合法、国家为两个大写字母、打开且有域名的规则至少一个国家（此前的旧校验要求"可检查成员"，新格式规则被它拒绝，这里一并修好）。
- **检查方式只剩一种**：在这条连接自己的目的地址上，用它握手里的名字取 `https://名字/cdn-cgi/trace` 的 `loc`（国家）和 `ip`（出口）。闸门发 `{"check":{"group","host","ip","port","requestId"}}`，检查器回 `{"verdict":{"group","requestId","result","evidenceAtMs"}}`，`result` 只有 `allow`（附观测时间，闸门仍要求一秒内的观测才放行，§66.6）、`block`、`unverified`（查不出出口，放行并计数）。整条规则级别的 `blockGroup`、`timedOut`、`warm`、`dnsEvidence` 消息都不再有。修正一处旧问题：清理前检查器对"查不出出口"回的是不带观测时间的放行，闸门会把它当成证据不足而拦下，与 §66.25 说的放行不符。
- **状态格式**：规则状态只有 `ok`、`blocked`（有服务器出口不对，只拦这些服务器，其他照常逐条检查）、`unknown`。每条观测只有网站名、服务器地址、国家、出口 IP、错误和（出口不对时的）确认编号。打开中的拦截记录跟着更新为当前出口不对的服务器，"允许某国"按它核对。界面相应去掉红色"整站打不开"、证据来源说明和"认不出的连接"一行；面板在有服务器被拦时给「重新检查」「暂停保护」，规则页的「允许某国」旁边也有「重新检查」。

验证级别：Rust 单测（闸门 24 项、检查器 10 项含真套接字上的闸门与检查器联动、闸门程序 5 项、连接引擎启动约定 5 项）；本机 `build-local.sh --tests` 全部本机断言；CI 的 Linux 闸门 harness 改为按域名配置并新增"查不出出口放行""无名连接不查"两项。真实 VPN 下的效果仍按 K16 实测。

### 66.27 规则用 Clash/Surge 写法、按网段也查、查不到出口时三档（2026-11-24；写法已由 §66.30 取代）

维护者装上 §66.26 后的反馈：①规则里有些域名一直"查不到出口"（实测一套常见站点 14 个域名里 9 个在 Cloudflare 上能查，3 个在 CloudFront、1 个普通 nginx、1 个根域名无应答查不了）；②希望规则能写成 Clash/Surge 风格，并问 GEOIP 为什么不能像分流名单那样复用；③指出"查不到就放"会让查不到的连接即使走错国家也永远放行。维护者的决定：查不到时做成每条规则可选三档，默认「有异常就拦」；规则写法复用分流名单（"不忽略 GEOIP，复用已有分流规则"）；继续逐台拦，不整条拦（理由见下）。

**为什么不整条拦**：网站认地区看的是每条连接自己的来源 IP，出口不对的连接在第一个字节发出前就被拦下，网站收不到；整条拦不增加安全，只会让一个统计子域名走错就把整站拦掉（实测同一规则里有的子域名走 A 国、有的走 B 国，因为公司 VPN 按目的地址选出口）。漏洞在"查不到出口"那部分，由三档处理。

**查不了的域名不另找办法**：CloudFront 等 CDN 的节点头（如 `x-amz-cf-pop`）同一时刻给出三个不同城市，取决于 DNS 把人分到哪个节点，与 VPN 出口无关，拿来判断会乱拦；同规则里别的域名的结果也不能借用（按目的地址选出口）。所以检查方式仍只有 `/cdn-cgi/trace`（§66.26），查不到的交给三档。

#### 规则写法（复用分流名单，§26.13）

- 一条规则的 `sites` 是若干行，存成分流名单的规范写法：`example.com`（它及子域名）、`full:x`（只这一个名字）、`keyword:x`（名字里含这个词）、`geosite:名单[@属性]`、`geoip:cn`（目前只有 cn，同分流）、`a.b.c.d/n`（IPv4 网段，单个地址存 /32）。旧规则里的纯域名就是第一种，不用迁移。
- 输入和显示用 Clash/Surge 写法，App 负责互转：`DOMAIN-SUFFIX,x` ↔ `x`；`DOMAIN,x` ↔ `full:x`；`DOMAIN-KEYWORD,x` ↔ `keyword:x`；`GEOSITE,x` ↔ `geosite:x`；`GEOIP,CN` ↔ `geoip:cn`；`IP-CIDR,a.b.c.d/n[,no-resolve]` ↔ `a.b.c.d/n`。也接受分流名单的原写法（`example.com`、`geosite:x`、`geoip:cn`、网段）。`regexp:` 可用 `DOMAIN-REGEX` 往返编辑。行尾第三段是 Clash 的策略组名。`IP-CIDR6`、`PROCESS-NAME`、`URL-REGEX`、`RULE-SET` 等其他类型不支持：逐行列出"第 N 行：不支持 XXX"，其余照常加入。
- 粘贴：添加窗口有多行文本框，可一次粘贴整段 Clash 规则。带策略组名时按组名分组，每个组名建一条保护（名字就是组名，同名已有规则则并入那条）；不带组名的行进当前这条。这次新建的保护使用同一组允许国家和同一档未知出口设置。并入已有保护时沿用原先的国家、策略和启停状态。详情里的编辑框同样接受多行粘贴，组名忽略（都加入当前规则）。
- 显示：规则行和详情的胶囊、导出都用 Clash 写法；「⋯」菜单加「拷贝为 Clash 规则」，每行 `类型,值,规则名`。JSON 备份格式不变（存规范写法）。

#### 匹配（Rust，复用 `dns_forwarder::SplitRules`）

- App 发给后台服务时，每条规则多带一个 `matches` 字段：把 `sites` 按分流名单同样的方式展开成 SplitRules 认的条目（`geosite:` 用 `GeoData.geosite` 展开，`geoip:cn` 展开成 `ipcidr:` 网段，网段写成 `ipcidr:a.b.c.d/n`）。`matches` 只在发送时计算，不存进 App 设置（geoip:cn 有数千条）。后台服务原样转交 Rust；Rust 没收到 `matches` 时（旧 App）从 `sites` 推出（纯域名、`full:`、`keyword:`、网段可直接用，`geosite:`/`geoip:` 略过）。
- `egress_gate::ProtectedSites` 改为每条规则一个 `SplitRules`：`group_for(name)` 用 `SplitRules` 的名称匹配，新增 `group_for_ip(ip)` 用 `SplitRules::contains`（只 IPv4，与分流一致）。检查器发给闸门的配置仍是 `{"probe_alpn","groups":[{"id","sites":[展开后的条目]}]}`。
- DNS 转发器：受保护的名字照旧走 VPN、去 ECH；受保护网段内的地址不能被分流放成直连（`SplitRules::protects_ip` 排除受保护地址，`split_policy::revalidate` 同步撤回该地址已授予的域名及地址分流许可），否则闸门看不到这些连接。检查范围是进入自建隧道的流量。系统已直连的局域网、网关排除和独立的静态直连网段仍按 §40.1 路由。

#### 闸门（Rust）

- 先按连接露出的名字（SNI/Host）找规则；没有名字或名字不在任何规则里时，再按目的地址找网段规则。命中就扣住检查，`check` 消息的 `host` 是露出的名字，没有名字时为空字符串。
- 名字迟迟读不出（3 秒，或不是 TLS/HTTP）时：目的地址在网段规则里就以空名字送检查，否则照旧放行。比连接更早存在的中途连接仍放行（尽力而为）。自身探测的 ALPN 标记仍直接放行。

#### 检查器（Rust）

- 规则新增 `unverified` 字段，三档：`allow`（放行，计入"查不到已放行"）、`whenWrong`（默认）、`block`。旧配置缺这个字段时按 `whenWrong`。
- 有名字的检查照旧在这条连接的目的地址上查 `/cdn-cgi/trace`。名字为空时不探测，直接当作"查不到"。
- 查不到时：`allow` → 回 `unverified` 并计数；`block` → 回 `block`，并把它记成这条规则的一台问题服务器（观测里写"查不到出口"或"看不到网站名"，没有国家，因此不提供「允许某国」，只能「重新检查」或改档）；`whenWrong` → 这条规则当前有出口不对（有国家且不在允许范围）的服务器时回 `block`（计入拦截次数，但不记成问题服务器，免得自己把自己一直拦住），没有时回 `unverified` 并计数。问题服务器恢复正常或用户「允许某国」后，查不到的连接自动恢复放行（闸门的结果缓存只有 1 秒）。
- 规则状态与拦截记录：`block` 档的查不到服务器算进 `blocked` 状态和打开中的记录；`whenWrong` 的连带拦截只体现在拦截次数上，状态行可加一句"有服务器出口不对，查不到出口的连接也先拦住了"。
- 编辑规则后保留的问题服务器：仍被规则覆盖（名字或网段）且仍然有问题（国家不对，或 `block` 档下查不到）。
- 校验：`sites` 每行非空、不超过 300 字符、至多 256 行，形式须是上面几种之一（`regexp:` 须能编译）；`matches` 至多 20000 条；配置 JSON 仍限 512 KB；打开且有规则行的规则至少一个国家。

#### 界面（Swift）

- 添加窗口：「要保护的网站」改为多行文本框（每行一条，Clash 或分流写法）加"最近经 VPN 访问过的网站，点一下加入"（加入一行 `DOMAIN-SUFFIX,x`）；下面实时显示"识别 N 条（分成 M 条保护）、不支持 K 条"。「查不到出口时」三档单选，默认「有异常就拦」，每档一句说明。
- 详情：规则行用 Clash 写法的胶囊显示，可删；输入框接受单行或多行粘贴；「查不到出口时」三档。规则表格的规则行下面那句写成"N 条规则 · 查不到出口时：有异常就拦"。
- 连接页「操作」除「新建出口保护…」外，还可把这一行加入已有的保护（维护者 2026-11-24：现在都是新建）：范围同加直连菜单，"只这一个"存成 `full:` 即 Clash 的 DOMAIN，地址存成 /32。只改规则行、不改开关，不需要重连。验证级别：本机断言（范围映射）与本机完整构建；真机点按需实测（K16）。
- 连接页的保护标记用 Rust 批量匹配地址和名称，页面只保留显示所需的命中结果。通知使用后台服务给出的规则和观测。名单类的展开按需做、用完不留（§32.4）。「允许某国」的前端核对不再要求名字被规则覆盖（网段规则的连接名字可能与规则无关），由后台核对。

#### 验证

Rust 单测覆盖名称与网段匹配顺序、无名连接和超时回退、自身探测豁免、撤回已有分流许可、未知出口三档、旧规则默认值及重查。Swift 本机断言覆盖 Clash 行与规范写法往返、多组名分组、不支持行的行号、展开范围、通知与审批。离屏检查使用示例数据。Linux 闸门 harness 对照目的 IPv4 在保护范围内外的两条无名 TCP 连接，核对检查消息及对端是否收到应用数据。

在 Mac 上使用独立测试进程反复匹配 16 组、每组 32 条示例后缀。三轮改前和改后的物理内存中位数均为 1248 KiB，九个 CPU 样本均为 0.0%，每秒空闲唤醒均为 0。该对照使用同一批规则及固定的匹配频率，真实隧道、探测和大名单的稳态开销需按 K16 实测。

### 66.28 出口不对时换同一 CDN 的入口（2026-11-24，维护者确认"按方案做，就在这里做"）

**起因**（真机巡检，2026-11-24）：同一条规则里有两个子域名的服务器一直从规则外的国家出去，「有异常就拦」（§66.27）因此一直生效，把规则里查不了出口的域名（登录、支付、客服、错误上报）也一直拦着。用 `curl --resolve` 实测：这几个域名都在 Cloudflare 上，改连同一规则里主站用的那个 Cloudflare 地址，`/cdn-cgi/trace` 显示的出口就是允许的国家。公司 VPN 按目的地址选出口（§66.17），所以同一个名字换一个同 CDN 的地址就换了出口。维护者选择做（"做（推荐）"），要求先看方案。

**做法**：本机 DNS 转发器回答受保护名字的 A 查询时，只回已查证出口正确的地址。流量仍全部经公司 VPN，不改路由、不直连，只是在网站自己所在 CDN 的入口里挑一个；闸门照旧逐条检查，这一层只是让该放行的连接一开始就连到对的入口，减少被拦。

1. **出口账本（Rust，检查器里）**：每次探测记下 `(名字, 地址) → 国家, 时间`，有效 10 分钟；断线、换网络、唤醒、规则修改时清空（与闸门结论同一时机，§66.6）。（2026-12-14 改为跨重连保留、有效 24 小时、按地址共享出口不对，见 §一百一十三。）
2. **剔除**：答复里有多个地址时，去掉账本里已知出口不对的地址，留下已知正确或未知的（恢复 §66.26 删掉的 `filtered_egress_answer` 与 `EgressDnsHook` 那一路，只用新的账本）。改写过的答复 TTL 不超过 60 秒。
3. **替换**：答复里的地址全部已知不对、且这些地址都在 Cloudflare 公布的网段里时，从账本里挑同为 Cloudflare 网段、且**用这个名字**查证过出口正确的地址代替；没有现成的，就后台用这个名字依次探测几个已知出口正确的 Cloudflare 地址（最多 4 个，与普通检查共用并发上限），查证成功后记入账本，下一次查询起生效。当前这次查询仍回原答复，不等探测。Cloudflare 网段表随 App 打包（公开的 ips-v4 列表），只认 IPv4。
4. **触发**：闸门报出口不对（`block`）时，检查器顺手为这个名字找替换入口；DNS 查询时只读账本，不现场探测，不拖慢解析。
5. **范围**：只对受保护的名字；只在 Cloudflare 内换；不是 Cloudflare 的名字只做第 2 步。查证失败或账本过期时回原答复，闸门照旧把关。
6. **界面**：规则详情的拦截记录下加一句"已为 某名字 换到出口正确的入口"；不新增开关（这一层不放宽任何检查）。

**风险与限制**：换入口依赖 Cloudflare 按 SNI 分发，同一 IP 能服务任意站点；个别站点若绑定专属地址（企业版 BYOIP）会查证失败，自动退回原答复。应用自己做 DNS（DoH、内置地址）时这一层不起作用，闸门照旧拦。Cloudflare 网段表需要随版本更新，过期只会少换不会错换（每次替换都先用这个名字实测出口）。

**验证要求**：Rust 单测（账本有效期与清空、剔除、只在全部已知不对时替换、替换前必须有同名查证、非 Cloudflare 不替换、TTL 上限）；DNS 转发器 harness 覆盖 UDP/TCP 两路；Linux 闸门 harness 加"错出口地址被换掉后连接放行"；真机补 K16：两个走错出口的子域名不再被拦、整站可用。不在仓库里写真实站点、国家或地址。

**实现补充**：找到同名查证过的入口后，这个名字在 Cloudflare 上的出错入口不再算作规则的问题服务器（DNS 已绕开它们）：规则回到正常，「有异常就拦」不再因它们连带拦查不到出口的连接；有程序仍连到旧入口时闸门照样拦，并重新触发查找。受保护名字的 A 答复一律改写成只含答案地址、TTL 60 秒的简单答复（不带 CNAME 链），让找到的入口在一分钟内生效。查找在后台线程里做，DNS 只读账本、拿不到锁就保持原答复。

**验证级别**：Rust 单测（账本：剔除、替换必须同名查证、非 Cloudflare 只剔除、过期与清空；DNS 转发器：受保护名字用查证过的入口、TTL 60、未受保护的名字不改；检查器经真套接字：拦下错入口 → 后台用同名查到别的入口 → 规则恢复正常、DNS 改答、网络变化后忘掉）；本机完整构建。Linux 闸门 harness 与真机（K16）未做，需实测。

### 66.29 在详情中直接编辑整份保护规则（2026-11-24；写法改为 §66.30 的统一写法）

详情用一个多行文本框按保存顺序预填 Clash 写法。用户可直接删改现有行，点「完成」时才解析这份草稿。沿用添加窗口的 Clash 和分流名单解析。策略组名在详情中不参与分组，归一化后按首次出现的顺序去重，至少保留一条。任一行无效、数量超限或后台未确认时保留草稿。无效行显示行号与原因。

保存只替换该保护的规则列表。读取最新配置并核对编辑时看到的原始列表，防止覆盖其他入口刚刚改过的规则。名称、允许国家和拦截策略沿用最新配置，其他设置继续用各自的控制项保存。未编辑时点「完成」直接关闭。

本机断言覆盖旧规则预填、多行删改、归一化去重、无效行拒绝保存和保存后重开。离屏渲染使用示例规则核对编辑区与完成按钮。

### 66.30 分流和出口保护共用一种规则写法，网站清单自动更新（2026-11-24）

**起因**：维护者问 `GEOSITE,<清单名>,<策略>` 这种规则能不能用在分流和出口保护里，并指出两处认的写法不一样（"不应该共用的逻辑吗？"）、清单是随 App 打包写死的（"清单要支持自动更新的，不是跟 app 打包写死的"）。随后又定了方向："我们不用绑定 clash……我们按照标准方式做"；出口保护详情的规则"搞个文本框在里面就行了，要改就直接改，输入进去后保存时做格式归一化处理，转成 v2fly 格式"。

**写法合一**（取代 §66.27 的 Clash/Surge 写法）：分流名单和出口保护用同一个解析（`ListRule`），写法就是网站清单的来源 v2fly/domain-list-community 的写法，也是 v2ray/Xray 读的：`example.com`（含子域名，`domain:example.com` 同义）、`full:`（只这一个名字）、`keyword:`、`regexp:`、`geosite:清单名[@标记]`、`geoip:cn`、IPv4 网段或单个地址。存储和显示都用这种写法。分流名单因此也能写 `full:`、`keyword:`、`regexp:`（后台的分流规则本来就认，geosite 展开后就是这几种）；连接页"只这一个"在两边都存成 `full:`。正则用后台同一个 Rust 检查（`ac_list_rule_valid`），写错当场提示，不会到后台才被丢掉。粘贴进来的 Clash/Surge 规则行（`DOMAIN-SUFFIX`、`DOMAIN`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`GEOSITE`、`GEOIP`、`IP-CIDR`）只当输入，保存时转成上面的写法，第三段策略名丢掉，不再按策略名分组建保护；其他类型逐行报错。出口保护页的"拷贝为 Clash 规则"改为"拷贝全部规则"（每条保护前一行 `# 名称`，贴回来是注释）。

**出口保护详情**：沿用 §66.29 的整份文本编辑与「完成」时保存（核对原列表、保存失败保留草稿），预填与保存都改用上面的统一写法；Clash 行仍可粘贴，保存时转换。

**清单自动更新**：
1. 来源：v2fly/domain-list-community 在 GitHub Release 发布的 `dlc.dat`（includes 与 affiliations 已解开）和同目录的 `dlc.dat.sha256sum`，与打包清单同一个项目。
2. 节奏：和 App 更新检查一样不开计时器，启动 30 秒后、每次打开面板时、VPN 连上时调用，一天最多一次（失败后一小时）。真机实测（2026-11-25）：启动 30 秒时 VPN 往往还在连、断线保护封着网，第一次一定"连不上 GitHub"，原本要等一小时；改为这种"完全连不上"的失败在 VPN 连上时立即重试，否则 10 分钟后再试。先只读一次最新 Release 的标签；标签不变不下载。标签只接受纯数字（拼进下载地址）。
3. 校验：下载必须和同版本公布的 SHA-256 一致；Rust（`core/src/geosite.rs`）把 protobuf 读成打包清单的文本格式，清单少于 500 个或规则少于 2 万条的一律拒收；用户规则里写到的每个 `geosite:` 清单在新版里都还在，才换上。任何一步不过，现用的清单不动，界面显示原因。
4. 生效：文本写到 `~/Library/Application Support/AlwaysConnect/GeoData/geosite.txt`（卸载随该目录删除），`GeoData` 读文件时比对修改时间，换了就重读（设置进程和菜单栏进程各自发现）；菜单栏 App 随后把分流名单和出口保护重新展开发给后台服务（只在规则里有 `geosite:` 时；出口保护重发与改规则同一路，会重置检查器的出口账本）。
5. 界面：分流页新增「网站清单（geosite）」一节：现用版本（App 自带 / 某日版）、上次检查时间或失败原因、「立即更新」、「每天自动更新」开关（默认开）、已下载时可「改回 App 自带的清单」。设置进程里的「立即更新」交给菜单栏 App 去做。

**修订（2026-11-25，维护者看了分流页后）**："没必要强调 app 自带啊，默认 app 都不带，每次安装后如果没有就初始化拉取一遍，拉取的数据全量保存在本地，内存只留用到的数据"；"可以先下载，不用等 vpn 连上再下载"；"本地文件如果有了，也不用每次都完整下载"；"这块儿你自己判断下怎么做优化"。
- App 不再打包网站清单（geoip:cn 仍打包）。本机没有清单时，启动即检查（不等 30 秒）；断线保护封着网时请求出不去（不放宽封网），记为"连不上"，VPN 连上立即重试，否则一分钟后再试。下载前规则里的 `geosite:` 照常保留、不报错，展开为空（这段时间这些网站按没写处理：分流走 VPN，出口保护不检查），界面写"还没下载，下载后生效"；第一次下载不受「每天自动更新」开关影响。
- 少下载：标签没变不再请求；标签变了先取 74 字节的 SHA-256 文件，和本机清单对应的哈希相同就只记下新标签，不下载；内容变了才下载 `dlc.dat`。
- 少重发：换上新清单后，只有用户规则用到的清单内容变了才把分流和出口保护重新发给后台服务（重发会让出口保护的检查和换入口记录重新开始）；第一次下载总是重发。
- 版本记在清单旁的 `version` 文件（标签和哈希），不再放偏好设置：设置窗口和菜单栏 App 读到同一个答案（真机上设置窗口曾在下载完成后仍显示旧状态）。设置窗口的「立即更新」自己下载，不再经菜单栏 App 中转（中转只等 3 秒，下载要几十秒，真机上显示成"没有更新"）；换上后通知菜单栏 App 重发规则。
- 内存只留用到的：不再给全部 1500 多个清单建名字索引，只在用到某个清单时扫一遍映射文件找到它的位置并记住这一个。
- 真机复测发现（2026-11-25）：一条只写了网站清单的出口保护，在清单下载前展开为空；后台服务把"开着、有规则却没有可匹配的名字"当成无效设置拒收，App 因此不连 VPN，而连接中断线保护封着网，清单也下不来，互相卡死（用户手动断开才恢复）。改为后台服务接受空名单：这条保护先什么都不拦、VPN 照常连上，清单下载后重发规则即开始检查，不用重连；出口保护页在这样的保护下写"网站清单还没下载，清单里的网站下载后开始检查"。Rust 单测与 geo-update harness 覆盖。
- 分流页「网站清单」一节：没下载时写"还没下载"和「立即下载」，下载失败写原因（连不上时注明 VPN 连上后会自动再试）；去掉"App 自带"和「改回 App 自带的清单」。测试用的清单移到 `core/scripts/fixtures/geodata/`。

**清单逻辑下沉到 Rust（2026-11-25，维护者："这种逻辑肯定要下沉到rust做"）**：真机上清单更新当天 App 占用 37–42 MB（平时约 25 MB），在用的堆只有约 9 MB，其余是分配器留下的碎片。读清单、找清单、计数、展开和安装原来在 Swift 里做（逐条生成字符串），现在全部在 `core/src/geodata.rs`：
- 清单文件由核心映射读取，按修改时间换新；只在用到某个清单时扫一遍找它的位置并记住这一个，不建全量索引。geoip:cn 也由核心读。Swift 的 `GeoData` / `ListRule` 只是这些调用的薄壳（`ac_geodata_configure/available/has_list/rule_count/expand`）。
- 发给后台服务的内容由核心一次生成：分流名单是一段换行连接的文本（`ac_geodata_expand`），经新增的 XPC `setDirectRuleText` 发出（3 秒超时回落；已装后台服务比 App 旧时仍用 `setDirectDomains`），后台服务只存这段文本，经 `directDomainsText` 交给引擎；出口保护由 `ac_geodata_expand_egress` 直接产出带 matches 的 JSON。两个进程都不再逐条持有展开后的条目。
- 安装新清单（`ac_geodata_install`）：转换、检查用到的清单是否都在、比较它们是否变了、写入清单和 version 文件都在核心里做；转换逐个清单写入临时文件，不再先拼出整份 2 MB 文本，去重用一张复用的哈希表，不再每条规则分配一个字符串；旧文件映射读取。Swift 只保留下载和 SHA-256 校验。转换结果与之前逐字节相同（真实 `dlc.dat` 对照）。
- 实测（本机探针，链接 App 源码与核心，真实 `dlc.dat`，按 186654e 与本版对照）：安装一次后进程占用 186654e 增加 12.6 MB（4.2→16.8 MB，在用堆不变），本版增加 2.4 MB（4.2→6.6 MB）；再把分流名单（含 3 个较大的网站清单，共 8597 条）和出口保护展开发出一次，两版都只再增加约 1 MB。真实 App 上的复测需装上后再做。

**核对**：同一发布标签下，`dlc.dat` 转出的清单与用 `scripts/make-geo-data.py` 从源码生成的相比，清单数一致；少的条目都是被同清单里的父域名覆盖的子域名（官方构建去重），按名字匹配的结果相同。

**开销**：不常驻；每天一次很小的请求，只有新版本才下载约 2.5 MB 并转换（后台线程，一次性）；清单文件仍按需映射读取（§27.4）。真机（2026-11-25）：VPN 连上 5 秒后自动更新，约 27 秒下载、校验、换上并重发规则；之后 App 占用从 25 MB 升到 42 MB，其中约 30 MB 是已释放未归还的堆（`heap` 在用约 8 MB），原因是更新晚于连上后那次归还（§45.5）。已改为更新换上后 5 秒再归还一次，需下次安装复测。

**验证级别**：Rust 单测（各规则种类与标记、名字排序、截断/损坏/非清单拒收、换行注入丢弃）；本机用真实 `dlc.dat` 转换并与源码构建对照（上段）；脚本级 harness（`scripts/geo-update-test.sh`：本地假发布源，新版下载换上并重发一次、同版不下载、哈希不符、缺用到的清单、非数字标签、非清单文件均不换、改回自带）；`list-rules-test` 与 `connections-ui-test` 覆盖写法合一、Clash 行转换、错行提示、拷贝往返与连接页菜单。真机（2026-11-25）：规则加上该服务的网站清单（`geosite:<清单名>`）后，原来走另一国家出口、不在规则里的上传域名第一次连接被拦，约 70 秒后本机 DNS 改答同 CDN 的另一入口，出口变为允许的国家（§66.28 换入口生效）；从 GitHub 真实更新见 K17。

### 66.31 复用刚查过的结果，主动刷新访问最多的服务器（2026-11-25）

**起因**：真机巡检测得受保护网站的每个新连接都要等一次现场查出口，TLS 握手从约 0.1 秒变成 0.7–0.9 秒（连测 6 次）。维护者的决定："我们就复用1秒内的结果吧，这块儿还是需要有实时性的，然后对于高频访问的头部接口，是不是可以有异步自动轮询的机制"；"主动刷新最好有个数量上限，这个允许在设置页调整……取访问频率top5的站点做主动刷新，也不用写死的时间去卡了"；频率口径采用带衰减的计数（"你觉得可以就行，别搞太复杂"）；"把你认为必要的设置参数加到设置页的出口保护中"。

**做法**（Rust，`core/src/egress_control/refresh.rs`，闸门不变）：
- 检查器按（规则、网站名、服务器地址）记下每次查出口的结果和开始时间。闸门放行只认 1 秒内的结果（§66.5 不变）；检查器对 0.8 秒内的结果直接作答，留出到放行的余量。
- 同一服务器已有一次检查在进行时，新来的连接等它的结果，不再各查各的。
- 每来一个要检查的连接，这台服务器记 1 分，分数每过"半衰期"减半（设置页可调 1–30 分钟，默认 2 分钟；维护者："活跃半衰期的设置也加一下，另外这些参数的默认值你都按实际情况优化一遍，也在设置上给出作用与效果的说明"）。后台线程按分数取前 N 台（N 在出口保护页设置，默认 5，0 为关闭，最多 20），每 0.6 秒重查一次，新连接到来时基本总有新鲜结果可用。分数低于 0.5 就不再刷新（默认下只开过一次的约 2 分钟后、连续用过一阵的约 10 分钟后）；上次查不到出口的服务器也不刷新（重查读不出新东西）。没有可刷新的服务器时线程睡眠，到下一个检查才醒。
- 后台刷新查到出口不对，照常记录并让闸门拦；不算作新的"查不到出口"次数。换网络、唤醒、断线、改规则时清空所有结果，从头查。
- 出口保护页新增「检查方式」：主动刷新台数（0–20，默认 5）、活跃度半衰期（1–30 分钟，默认 2；刷新台数为 0 时不可调）、「自动换到出口正确的入口」（§66.28，默认开；关掉后只拦截、不改 DNS 答复）。每项下面写明作用、调大调小的效果和默认值的理由。复用时长（1 秒内）、刷新间隔（0.6 秒）、查出口超时固定，不放进设置。
- 默认值的依据：真机上一条保护常用的有十来个域名，真正频繁新建连接的是主站、接口、静态资源和图片等几台，前 5 台足以覆盖；半衰期从 5 分钟改为 2 分钟，离开网站后后台检查停得更快（5 台 × 每秒约两次，5 分钟的尾巴约 3000 次请求，2 分钟约 1200 次），正在用的网站因为不断有新连接，不受影响。

**真机修正（2026-11-25）**：装上后 10 个间隔连接里断了 3 个。原因是查出口结果按探测开始时间盖章，探测本身要 0.3–0.6 秒，复用的结果到闸门时常已超过 1 秒，闸门重问一次又拿到同一份旧结果，就断开连接。改为按拿到答复的时间盖章（出口就是那一刻读到的），复用与否也按闸门同一个时钟算；回归测试：探测 0.7 秒、250 毫秒后复用，旧做法结果已 961 毫秒，新做法低于 500 毫秒。

**开销**：每台热点服务器约每秒两次很小的检查请求（经 VPN 的一次 HTTPS 请求）；上限 5 时最多约每秒 8 次。非热点服务器与之前相同。

**验证级别**：Rust 单测（排名与衰减、只刷新前 N、刷新中的不重复、查不到的不刷新、复用时限与代次）；检查器经真套接字：同一服务器第二个连接不再触发检查、热点在后台被重查而上限外的不被刷新、上限设 0 后不再后台检查、三个并发连接共用一次检查。真机（握手耗时、每秒请求数、CPU）需实测（K18）。


### 66.32 「允许这个国家」偶尔找不到拦截记录：时间经 JSON 往返差一位（2026-11-26）

Linux CI 上 `approving_a_country_and_rechecking_clear_a_block` 偶尔失败，重跑就过；维护者要求修掉（"优化以及修吧"）。
- 原因：批准时用拦截记录的开始时间 `started`（秒，带微秒小数）指明是哪一条记录。这个时间写进状态 JSON 再读回来，serde_json 默认的浮点解析不保证逐位还原，偶尔差最后一位，`allow_country` 就找不到这条记录，返回空。
- 这不只是测试问题：App 里点「允许这个国家」时也会把 `started` 经 JSON 发回 Rust，同样可能偶尔没有反应。
- 修正：serde_json 开启 `float_roundtrip`，浮点解析逐位精确。
- 验证级别：新测试 `record_start_times_survive_json_exactly` 把 20 万个当前附近的时间写成 JSON 再读回，要求逐位相同。修正前第一次运行就失败（如 1795673445.4619439），修正后通过；cargo test 全部通过。

## 六十七、自建连接重连后的 DNS 更新（2026-11-20）

自建连接可能在同一个 openconnect 进程中重新与网关协商。即使隧道地址保持不变，网关下发的 DNS 也可能发生变化。转发器如果沿用已退役的服务器，应用会遇到域名查询超时。

核对了随包 9.21 的对应源码。普通模式在建隧道时准备脚本环境，内部重连执行脚本时复用该环境；`--script-tun` 模式内部重连不再执行普通的 reconnect 钩子。两种模式都会重新接受 CSTP 连接选项。用真实 openconnect 连接环回测试网关，连续协商出两组不同的 DNS，分别观察到了完整的 CONNECT、成功应答、DNS 头及协商完成消息。测试没有创建系统隧道或改动本机路由。

使用本机 DNS 转发器时，Rust 记录当前子进程的协商结果。只在本次 CONNECT 收到成功应答且 openconnect 接受整组选项后使用 DNS，最多读取前三个选项中的合法地址。新的空集合会撤回旧上游。普通重连钩子的旧环境不会覆盖新结果；脚本隧道在同一接口上更新转发器、断线保护的 DNS 列表并作废已有出口检查。新子进程重置解析状态，接口绑定及 DNS 查询代次继续由既有流程核对。

回归使用生产引擎的输出和钩子入口。修正前，同一场景在内部重连后仍采用旧地址。修正后，真实 UDP 查询通过绑定的环回接口抵达新的模拟 DNS 并获得预期应答，撤回 DNS 后查询停止。真实公司网关是否曾在报告的故障窗口更换 DNS 尚未证实，见实测清单 I41。

不完整的本次重连协商不能把首次脚本环境里的 DNS 重新投入使用。旧版测试客户端只提供钩子、没有 CSTP 协商输出时，仍使用该钩子。后台服务的无路由模拟空闲对照中，改前和改后 footprint 分别为 3,200 KiB、3,088 KiB，四个 1 秒 CPU 与 idlew 样本均为 0；该采样不代表故障当时的网络状态。

### 67.1 面板提示最近的解析失败

连接状态说明隧道是否建立。自建连接的启动自检访问公共站点，任一 HTTP 应答即可计为有网络，不能确认具体内网站点的解析。分流转发器在内存中仅保留最近一次走 VPN 的 A 查询失败，记录查询名、当前配置代次、单调时钟和固定原因。未就绪、无有效应答、NXDOMAIN、SERVFAIL、REFUSED 分别显示。打开面板时复用已有的状态读取，展示最近一分钟的事件，更新上游或规则后旧事件失效。该事件只进入本机面板接口。成功查询、AAAA 空答和 HTTPS 空答均不会产生失败提示。

网关证书被拒时，面板、菜单栏和设置以证书错误优先。只有当前会话重新确认隧道可用，或用户主动断开，才清除告警。提示与保护状态的对应见 §68.3。

验证覆盖 Rust 回环 DNS 上游的负应答和未就绪状态。真实内网站点在直连网络上的 IPv4 和 HTTPS 类型应答经本机转发器离线重放，结果与输入一致。事故时 VPN 上游针对该站点的应答尚缺，真实故障提醒见 I42。

同一台 Mac 用发布优化的转发核心在回环处理每秒约 20 次 A 查询，其中十分之一收到 NXDOMAIN。对照提交 f95e5ac 与本改动，各取五个一秒样本。两版物理内存均为 1216 KiB、每秒空闲唤醒均为 0，CPU 分别为 0.2–0.9% 和 0.3–0.7%。这是隔离进程的测量，安装后整套 App 和后台服务的开销待实测。

### 67.2 同一组 DNS 的首选服务器无应答

真实 Mac 在一次已连接 VPN 中对维护者指定的内网站点做了对照。两台上游都走当前隧道。第一台的 UDP 和 TCP 查询均没有得到有效应答；第二台对 A 查询返回两个地址，对 AAAA 和 HTTPS 查询返回空的成功应答。本机转发器第一次 UDP A 查询超过两秒；稍后 TCP A 返回两个地址。浏览器在隧道中打开站点，返回 HTTP 200。这次未复现先前报告的 NXDOMAIN。

多个上游时，转发器给首选 DNS 350 毫秒，未收到完整应答就尝试相同网络路径上的其他配置服务器。截断应答先向原服务器请求 TCP，快速尝试均失败后，仍在原总时限内尝试慢 UDP 和 TCP。后续 30 秒优先使用刚才应答的备用服务器。直连与 VPN 各自记住选择，配置代次变化即失效。完整的 NXDOMAIN 应答按原样返回。

使用隔离回环套接字重放实站 VPN DNS 的 A 应答，模拟首选 UDP/TCP 均无应答，单次传输时限设为一秒。旧版三次均超过两秒，新版首次小于半秒，其后两次均小于十毫秒，返回的 DNS 报文字节相同。单测另查完整负应答与短期上游选择。

隔离转发进程在两个上游配置下、首选正常、每秒约 20 次真实 A 报文重放时，对照进程的物理内存为 1360 KiB，候选进程为 1376 KiB，差一个 16 KiB 页；四个一秒样本的 CPU 分别为 0.2% 和 0.2–0.5%，空闲唤醒均为 0。该对照基线为 f95e5ac，包含 §67.1 前后的提示变化，不能单独归因于切换逻辑。

## 六十八、网关证书失败时的断线保护（2026-11-21）

旧版在第一次隧道钩子后才安装规则，证书拒绝可以早于该钩子。断线保护开启时，有可信地址的连接立即进入拦截。手动首连和启动自动连接在没有地址且已确认直连时，可先按 §68.4 限时准备网关。后台服务安装禁止外部通信的规则，再用当前物理接口、直连局域网和已经可信的网关地址收窄放行范围。收到成功回执才启动证书转接和登录。无地址、调用链不明、PF 未启用或有无法判断的旧连接时，保持规则并暂停登录。上级规则或已有状态未确认时，面板不得声称全部流量已经阻断。

认证前拦截生效后，普通 DNS 只走回环，物理出口仅保留确认的网关载体端口、自身所处局域网、地址配置和链路本地通信。规则不放行其他 utun。维护者已接受目的地址例外：同机的其他程序也能访问该网关的载体端口。自建连接使用 TCP，原生客户使用 TCP/UDP，默认端口为 443；两者均使用服务器条目配置的端口。手动断开、恢复网络、退出或关断线保护可解除限制。证书校验和既有手机确认继续生效。

本批将项目生成的所有放行规则显式设为无状态，避免这些规则新建的直连状态延续到策略收紧之后。自建连接的启动自检收到网关证书拒绝后保留故障提示，等待隧道恢复或用户操作。面板提示当前保护的核验边界。自检使用当前隧道接口，接口撤销后只做只读检查：没有实际拦截锚点、调用链被其他规则截断或存在无法确认的旧状态时分别显示。读取状态表失败、浮动状态和非回环接口状态一律无法确认。自检不输出连接地址。

自建引擎接管已有规则或掉线后需要重新装载规则时，如果装载失败，保持原有规则并在下一次登录前重试。规则未装成功时不会启动新的 openconnect 进程。假 pfctl 回归覆盖这个分支。命令行显式设置尝试次数时，防火墙一直安装失败也会在上限内退出；已持有的拦截保留。

#### 网关地址缓存与首连准备

后台服务按配置的 TLS 主机名和端口缓存已建立会话的实际对端。自建连接经证书转接时，记录转接的上游网关地址。Cisco 仅在状态为 Connected 且统计中有实际网关 IP 时记录。缓存最近用过的 64 台网关，每台最多 8 个地址，地址在最后一次成功使用 30 天后过期。文件在后台服务的私有支持目录中，权限为 `0600`，原子替换，卸载时一并清理。只读取缓存不会发起查询。

明确允许直连且没有连接意图时，App 可提前为当前所选网关发起一次最长两秒的 TLS 握手。只在按所选主机名通过系统证书校验、握手就绪并能读出数字对端地址时生成一个内存候选。握手不发送登录凭据或客户端证书，也关闭证书校验期间的联网取证。候选绑定主机名和端口，最多可用 60 秒，只能消费一次。连接时消费已就绪的候选。手动首连或启动自动连接可以在后台核准的剩余时限内沿用在途请求。其他恢复或重试入口缺少地址时直接安装空网关拦截。网关必须先收到客户端证书才能完成握手时，这次准备可能没有候选。

验证级别：Rust 单测覆盖有效期、容量、并发写入、私有目录、无效缓存与迟到的候选。`scripts/login-gateway-test.sh` 使用环回套接字和临时证书，核对主机名匹配、信任拒绝、互相认证要求、超时、取消及缓存读回。验收还需核对真实网关、首次启动和 Cisco 解析行为，见 I43。

严格规则提交后复核已装载的规则文本、内核启用状态和调用链，再按 §50.7 核对旧状态，仅在可以唯一定位时清理并重新读取。浮动状态、其他 utun 的活动状态、接口或地址对不明、调用链冲突都会阻止登录。同一开机的后台服务重启时恢复严格规则；其他开机的记录丢弃。自建连接用已批准的地址启动，正常隧道钩子替换认证前规则；内部重连、子进程退出和证书拒绝重新收紧。原生客户的模式切换需要同一持有代次和实际连接证据（§21.23）。公司策略若在拦截期间依赖外部 DNS，原生登录可能无法完成。真实 Mac 的验证项目见 H8、I43。


验证层级：Rust 与模拟后台服务覆盖已核验的地址、空缓存、纯数字目标、规则装载失败、旧状态不明、证书拒绝、过期回执和人工解除。数字目标同样需要可信来源。模拟已连接的后台服务空闲时，对比 f95e5ac 与本批签名构建，各取四个一秒样本。物理内存分别为 2576 和 2560 KiB，CPU 都是 0.0%，空闲唤醒为每秒 1 和 0。此处测量模拟稳态；认证前规则安装、真实网关与桌面进程的开销仍需真机核对。


### 68.1 无可信地址时的真机验收（2026-11-21）

面板可通过后台服务的只读接口核对当前服务器是否有可用的已验证地址。查询沿用登录入口的同一主机、端口、有效期和地址族过滤。查询不改动防火墙，不发起域名解析或登录。文件缺失或没有该目标的有效地址才算缓存未命中。目录权限异常、数据无效、服务版本不匹配或三秒未回执时，结果为未知，不据此启动直连查找。受保护登录仍会在安装拦截后重新读取记录。模拟后台服务覆盖地址族筛选、不同端口与没有临时候选时复用记录建立模拟隧道。

日常安装后的冷启动另行验收。真实隧道建立后，按所选主机和端口读回已保存的实际对端。重新启动 App 后立即连接，后台在没有临时候选、已从缓存取得地址并核实拦截时记录 `protected login verified (cache only)`，随后核对新隧道已连通。保存失败时后台记录写入错误，日志不含目标主机和地址。安装包和后台服务的签名检查无法验证这两项。更新或回退 App 时保留真实登录新增的记录。

在同一台 Mac 上临时安装提交 117185c 的签名 App 与后台服务，使用独立回退工具，分别从自建连接和 Cisco 的正常启动入口发起连接。两种模式都装载了认证前规则，核验通过后发现没有可信网关地址，均停在登录前。规则回读中网关列表为空，含物理 DNS 屏障和最终拦截，没有 utun 放行。

直连时，普通用户向当前物理 DNS 查询测试域名及按固定地址发起经证书校验的 HTTPS 请求均有应答。在该物理网卡按 DNS 查询标识及 HTTPS 目标地址和端口筛选，直连对照观察到 19 个匹配包。两种模式进入拦截后，相同探测都没有应答，抓包器均已就绪，匹配数均为 0。另在各自启动前建立一条 HTTPS 连接，用同一个套接字持续请求：两次都在拦截前有成功应答，之后没有新的成功应答，并在读取超时后结束。观察到的应答中止不能单独证明发生了特定 PF 状态删除。

自建连接测试中正常退出 App，复核本项目锚点已空、默认路由返回物理接口，网页访问恢复。两种模式测试结束后均核对了原 App、后台服务与连接设置。此次现场网关已通过系统 TLS 校验，没有复现先前的证书拒绝。有可信地址时的真实登录与网页访问见 §68.2。实现与模拟验证见 [PR #7](https://github.com/weiazm/always-connect/pull/7)。

### 68.2 有可信地址时的正向连接与 DNS 实测（2026-11-21）

临时安装签名构建 117185c，通过自建连接访问同一内网站点。一次试验在网关返回认证成功后、收到隧道连接钩子前结束，无法评价 DNS。随后将等待用户操作、等待连接钩子及浏览器采集分别计时，保留独立的连续断网回退。此次从后台确认登录保护到观察到默认路由切入 VPN 共 18.4 秒，采集结束时默认路由仍指向同一隧道。

两台 VPN DNS 都经该隧道查询 A 记录，每台均返回 NOERROR 和两条应答。普通用户向本机转发器连续查询三次，均获得 IPv4 地址，耗时分别为 0.291、0.383、0.217 秒。按域名和固定地址发起的 HTTPS 请求均通过证书校验并返回 302。Chrome 在目标站点完成导航，页面返回 HTTP 200，导航传输字节数大于零，随后复核默认路由仍指向 VPN。两台上游在本轮均有应答，首选无应答时的切换耗时仍以 §67.2 的实包重放为依据。

测后已还原原 App、后台服务和启动设置，确认回到物理默认路由且站点可达，临时作业已卸载。

### 68.3 网关证书被拒时的显示与恢复

面板标题显示「VPN 网关证书校验失败」，图标切换为红色叹号。菜单栏图标、悬停说明和设置页状态同步显示错误。面板隐藏旧连接时长与网速，提供恢复直连入口。后台确认拦截、拦截尚未确认和保护关闭有各自的说明。同一次持续异常只提交通知一次。

首连地址准备区分主机名或信任链校验失败、超时和取消。自建连接的证书转接在校验失败时立即通知界面，后台同时撤销当前隧道确认并推送状态。再次通过 TLS 校验后，界面按当前转接及拒绝事件向后台核对：子进程存活、隧道钩子已完成、没有在重试且所需保护已经装载，才恢复成功状态。直接运行内置 OpenConnect 时，后台识别客户端明确给出的网关证书验证失败。Cisco 的状态与证书错误标记随同一条回调到达，重试和后台服务重启期间保留拒绝标记。

模拟验收在 Mac 的回环接口使用临时测试证书和网关。先建立对照连接，再提供名称不符的证书和不受信任的证书，最后恢复有效证书。校验失败时网关未收到应用数据；实际转接回调依次记录通过、拒绝、通过。测试将这组事件送入 App 的状态绑定，控制后台回执的先后。在旧状态仍为已连接、旧拦截确认迟到、证书已通过但新隧道未确认时，离屏渲染的 SwiftUI 面板保持红色，AppKit 菜单栏按钮图片及提示文字也保持告警。真实设置进程的快照入口另行验证。Cisco 使用假 CLI，通知投递与按钮使用系统通知中心替身。线上网关再次换成坏证书、系统通知中心实际展示与点击仍需现场观察。对应实现见 [PR #7](https://github.com/weiazm/always-connect/pull/7)。

模拟已连接的空闲后台服务做了四组改前、改后对照，每次取四个一秒样本。物理内存中位数为 2536 / 2496 KiB，两版 CPU 均为 0.0%，每秒空闲唤醒均为 0。采样仅覆盖后台服务稳态，不含真实系统通知展示。

### 68.4 面板区分准备服务器地址和连接 VPN

打开面板时先用后台服务的只读接口检查当前服务器。已有可信地址时直接进入拦截和登录。维护者选择「点了先查再封」与「查好再自动连」。首次缺地址时，只有后台确认当前直连才允许在本次连接请求的三秒期限内找地址和做 TLS 准备。使用当前服务器已经在跑的准备，相同请求只启动一次。从共用登录入口开始计时，地址准备最晚在 2.5 秒时截止，给三秒预算内装载防火墙预留半秒。后台独立执行截止拦截。查询和证书校验期间其他应用仍能直连。物理接口变化、结果迟到或核验失败都会阻止本次登录。系统实际切断流量的耗时需在真机测量。自建连接准备 IPv4 地址，与后台实际放行的地址族一致。面板在后台确认直连后提示「首次连接正在查网关，当前仍直连」，并提供取消。

面板按服务器条目、连接模式和请求代次检查回执。候选到期后利用已有的面板计时更新准备状态。连接入口确定的截止时间覆盖缓存与直连确认、解析和 TLS。网关拒绝、无响应、超时或无法确认直连时，进入拦截并说明原因。切换服务器、断开或退出后，旧请求的结果作废。保护期间暂停准备，保留手动恢复入口。服务装载拦截后重新核对可信地址与当前配置。

验证级别：Rust 单测覆盖准备结果、超时、取消和过期。模拟接线与环回 TLS 覆盖点击复用、缩短在途期限、目标切换、超时与重复回调。三秒内完成系统拦截，以及保留安装后的首次真实登录，仍需按 I43 验证。

首连截止真机计时可用 [独立验收工具](docs/cold-login-pf-timing.md)。它使用正式网络闸门，
分开记录内核锚点的读回区间和原有 HTTPS 连接首次无应答的采样区间。真机入口受独立回退监督，
必须先确认产品锚点空、没有 VPN 或其他持有者。工具的替身预检不计为真机验证。


### 68.5 查服务器地址停在"暂未确认可直连"后自动重查（2026-12-13）

签名来宾里选服务器后，App 偶尔不发起查地址。查代码：查地址前要先向后台服务问缓存和是否在拦截，两次询问各有 3 秒期限。后台服务刚打开断线保护时，同一条队列还在写防火墙（来宾里约两秒），答复晚到就按"暂未确认可直连"结束，不做 TLS。之后只有状态为空闲时才会自动重查，于是停在这里，要再选一次服务器才恢复。

现在后台服务再次确认未拦截时，状态为"暂未确认可直连"也会重新查地址。查地址在每个提前结束的分支写一行日志（被新请求取代、后台服务没答复缓存或拦截询问、正在拦截、默认路由不是物理网卡），不含地址。

开销：只在面板或状态刷新确认未拦截时重查一次，失败仍停在原状态，不新增计时器。这段查地址的状态逻辑仍在 Swift，已登记到 §32.5 的迁移清单。

验证级别：CI 编译；签名来宾待复验 OWN-02、DNS-21（用例仍保留重选服务器的兜底）；真机见 L84。
## 六十九、按网站走用户自己的 SOCKS5 / HTTP 代理（2026-11-25，用户："需要一个支持分流走socks或者http代理的能力"）

用户补充："这里的分流规则跟逻辑可以复用已有的吧？然后新增一个代理的tab"。设置里新增「代理」页；每个代理 = 类型（SOCKS5 / HTTP CONNECT）+ 地址端口 + 一组网站规则，
规则与分流名单、出口保护同一种写法、同一个解析器（§66.30：网址、`full:`、`keyword:`、`regexp:`、`geosite:`），命中判断复用 DNS 转发器的 `SplitRules`。
只在「按网站分流」开启（自建连接）时生效；经 Cisco 时由 Cisco 决定流量去向（§二十一、硬规则"不绕过公司管控"），本页只提示。

### 69.1 取向与优先级
- 一个网站的去向（先到先得）：出口保护的网站（§66，留在 VPN）> 代理的域名规则（网址、`full:`、`keyword:`、`regexp:`、`geosite:`；按代理在页面上的顺序，第一个命中的代理）
  > 不走 VPN 的网站的域名规则 > 代理的地址规则（`geoip:`、网段）> 不走 VPN 的网站的地址规则 > 其余走 VPN。
  同一网站同类规则既在代理又在直连名单里时走代理，**绝不**改走直连。同一网段两边都写时，网段路由给代理。
- 旧设置没有 `proxyRoutes` 字段，读出来就是"没有代理"，行为与改动前完全相同。

### 69.2 怎么接进现有分流（不加 XPC 方法）
- 代理随分流规则文本一起下发（`setDirectRuleText` / 旧服务的 `setDirectDomains` 原样），在直连规则之后追加：
  `proxy:<n> socks5|http <地址> <端口> [<用户名> <密码>]`（用户名密码百分号编码）声明第 n 个代理；`via:<n>:<规则>` 是按名字或按答复地址的规则
  （geosite 与 geoip 由 Rust 核心展开，与名单相同，geoip 展开为 `ipcidr:`）；`vianet:<n>:<网段>` 是用户直接写的网段（既按答复地址匹配，也加路由）。
- 旧后台服务的 `SplitRules` 遇到带 `:` 的未知行一律忽略，所以旧服务上这些网站照常走 VPN，不会走直连；页面在后台服务需要更新时提示。
- 地址或端口无效、规则指向不存在的代理、填了用户名但钥匙串里没有密码：仍按"该代理"处理并拒绝连接（`proxy:<n> http invalid 0`、密码 `%00`），
  不让这些网站退回别的路径。
- 后台服务的代码全在 Rust：`core/src/split_proxy.rs`（规则表、地址池）、`split_proxy/protocol.rs`（SOCKS5 CONNECT / UDP ASSOCIATE / RFC 1929、
  HTTP CONNECT / Basic）、`split_proxy/relay.rs`（接收端：TCP 连接与 UDP 流），由 `oc_engine` 随分流会话启停。

### 69.3 数据通路与 DNS
- 按名字命中：A 查询由转发器直接回答本项目自己的地址（198.19.128.0/17，基准测试保留段的后半，公网不路由；常见代理工具的 TUN 模式用 198.18.0.0/15 或 /16，
  本段更窄、与 /16 不重叠），TTL 60 秒；AAAA、HTTPS(SVCB)、MX 等一律空答复。**不向任何 DNS 服务器查询这个名字**，名字由代理解析。
- 按地址命中（geoip、网段）：名字照常经 VPN 的 DNS 查询（和任何走 VPN 的网站一样，不多泄漏什么），答复地址落在某个代理的范围里，就改答本项目的地址；
  之后这个名字的 HTTPS 等记录给空答复，地址提示不能绕开代理。交给代理的仍是名字。
- 合成地址与直接写的代理网段由代理网卡接收，细节见 §九十五。应用直接访问网段中的地址时，代理收到原地址（SOCKS5 地址型或 `CONNECT a.b.c.d:端口`）。本地网段和更具体的直连网段仍优先走原路。
- 地址池最多记 8192 个名字，满了先忘最久没用的 1/8。忘掉的地址要把可分配范围轮一遍才会再分配。
- TCP 由内核处理连接，后台服务改写包头，再复用代理握手与双向转发。最多同时 256 条，每条两个线程（128 KB 栈），用完即退。
- UDP 经 SOCKS5 UDP ASSOCIATE，按应用地址和目的地址成流。关联期间应用重发，代理答复的中继地址是 0.0.0.0 或 :: 时用代理自己的地址。回包保留应用原先访问的源地址。流空闲 120 秒结束，最多同时 256 个。没有 UDP 通道时返回 ICMP 端口不可达，应用可转用 TCP。
- 用户名密码：SOCKS5 按 RFC 1929，HTTP 用 `Proxy-Authorization: Basic`。密码存钥匙串（服务名与 VPN 密码相同、账号 `proxy@proxy-<代理 id>`，卸载按服务名全删），
  设置里只存用户名和一个"密码版本"；App 每次运行每个密码最多读一次钥匙串（§21.12）。密码不进日志与诊断（`Server` 的调试输出隐去密码）。
- 连接代理本身走系统的正常路径：代理在局域网或直连名单里就走本地网络，否则经 VPN（0.4.2 起代理服务器一律走本地网络，见 69.21）；代理地址（或 UDP 中继地址）落在本项目的地址段时拒绝。
- 代理装在本机（地址为 127.x / localhost / ::1）时，代理程序自己也经同一个系统解析器查到本项目的地址、连回来，会形成回环（真机准备验收时发现）。
  接收端用 libproc 查这条连接（或 UDP 流）的套接字是否属于正在监听该代理端口的进程；是，就按普通分流直接连名字的真实地址（转发器跳过代理规则重新解析，
  直连名字照常先加直连路由），不再送回代理。直接写的网段不放行（其路由会再回到这里），拒绝。进程表只在代理端口变化、每 30 秒、代理进程退出或此前没找到时
  才整表查一次，平时每条连接只查代理那一个进程的套接字。`socket_fdinfo` 的字段偏移取自 SDK 头文件，并由本机套接字的单测核对。

### 69.4 失败与断线保护
- 一律故障关闭：地址记录已过期、规则已改到不再命中、代理不存在、连不上（拒绝 / 8 秒超时）、握手失败（要密码、密码不对、拒绝、403 等）——应用这条 TCP 连接被立即重置，
  UDP 包丢弃，**不会改走直连或 VPN**。原因写入后台服务日志（同一网站同一原因每分钟一条），面板沿用 DNS 提示那一行显示最近一分钟的"经代理打开 X 失败：原因"。
- 代理网卡或路由未能就绪：照样用本项目地址回答（网站打不开），面板写"代理转发没能接通，走代理的网站暂时打不开（不会改走直连）"。
- 断线保护明确放行代理网卡，VPN 掉线期间代理流量取决于连代理服务器的线路：代理在本地网络 / 直连名单里就照常可用，经 VPN 的代理随 VPN 一起不可用（0.4.2 起代理服务器都在本地网络名单里，见 69.21）。
  正常停用、退出或恢复网络会撤掉代理网卡和路由。
- 不做的及理由：①命中 HTTP 代理的 UDP——HTTP CONNECT 协议只能开 TCP 通道，做不到；②直接写 IPv6 网段走代理——按网站分流整体只给 IPv4 答复（防泄漏的既有设计），
  不接管 IPv6 目的地址；走代理的网站由代理解析，代理那边用 IPv6 没有限制，代理服务器本身是 IPv6 地址也支持（见 69.6）；③代理给的 UDP 中继是域名（极少见）——明确报错。

### 69.5 验证级别
- Rust 单测（`cargo test`，Linux 与 macOS）：规则表解析与顺序、旧服务忽略新行、地址池；用本机测试 SOCKS5 与 HTTP CONNECT 代理**实际转发**：名字到达代理、双向数据、
  半关闭、HTTP 头后紧跟的数据；SOCKS5 与 HTTP 的用户名密码（对、错、缺）；按答复地址与按网段走代理（代理收到名字或地址）、网段外的地址被拒；SOCKS5 UDP 按名字与按地址往返，
  中继答 0.0.0.0 时用代理地址；HTTP 代理的 UDP 与密码错的 UDP 关联都不外发；代理没在运行、拒绝、403、规则已改、代理不存在、未知地址、非重定向连接、代理地址落在本段
  ——全部被拒且站点收到 0 个连接；停止接收端时已有连接随之结束。DNS 转发器：同时在直连名单里的名字走代理、代理名字不查任何上游、直连的名字规则优先于代理的地址规则、
  代理的地址规则优先于直连的地址规则（经 VPN 的 DNS 查询后改答）、其后的 HTTPS 记录为空。pf 文本单测。
- 互通（CI，Linux）：`scripts/socks5-interop-test.sh` 用 Dante（广泛使用的开源 SOCKS5 服务端，实现 RFC 1928）开用户名密码认证，验证本项目客户端的
  CONNECT（按地址、按名字）、缺密码与错密码的拒绝、UDP ASSOCIATE（按地址、按名字）。以 CI 结果为准。
- Swift 脚本级（list-rules-test）：旧设置读出没有代理、下发顺序、规则展开（geoip 成为代理的地址规则、网段成为 vianet）、关着或空的代理不下发、无效地址仍声明、
  用户名密码的编码与缺密码时的占位、保存往返。
- macOS CI 以管理员权限运行真实代理网卡、系统 DNS 和只开代理的测试。Linux CI 在隔离网络命名空间验证真实 TUN。内容和待实测范围见 §九十五。
- 需实测（真机，见实测清单 L1–L6）：真实浏览器与真实代理（含 HTTP/3 走 SOCKS5、带密码的代理）、自建连接会话中的启停与改规则、断线保护开关两种状态、恢复网络、开销对照。
- 开销：没有代理规则时不起任何线程、不占端口、不装路由与 pf；有代理规则时空闲只多一个停在 poll 上的线程（不唤醒）；每条 TCP 连接两个线程、每个 UDP 流一个线程（有流时每 10 秒醒一次），
  用完即退；地址池上限 8192 个名字。常驻进程的 footprint / 唤醒对照需在真机后台服务上测（本轮未替换用户的安装）。

### 69.6 第二轮：补齐用户名密码、UDP、geoip 与网段，以及复用的取舍（2026-11-25）
用户看完第一版："感觉做的不完整啊，如果能支持udp就支持了呗，如果能做用户名密码就做了啊 然后geoip跟ipv6为啥不支持？怎么考虑的"。
- 第一版不做用户名密码和 UDP 没有技术理由，已补（69.3）。第一版不做 geoip 是为了"走代理的网站本机一次 DNS 都不查"；geoip 必须先有地址，而这次查询走 VPN 的 DNS、
  与普通 VPN 网站相同，不多泄漏，于是照直连名单的做法支持（69.1、69.3）。IPv6 不是缺口：见 69.4②。
- 复用：用户问"这些东西有没有成熟能力能复用"。查过的结论：本项目的接入层（假地址、pf 重定向、故障关闭）没有现成组件，除非嵌一整套代理核心（§26.1 已选择不叠）；
  协议层可选的库中，唯一同步、非 GPL 的 Rust SOCKS5 客户端（socks 0.3，2022 年后未更新）连接与握手都没有超时、UDP 中继地址原样使用（0.0.0.0 时远程代理不通）、
  错误不区分原因；质量好的同步协议库为 GPL-3.0（会使整个项目改为 GPL）；其余需要 tokio 异步运行时（常驻开销）。用户问"这个事情你认为有必要用成熟库吗？还是我们自建？
  成本、质量 区别怎样？"——判断：库只能替约 150 行的编解码，真正的质量风险在与真实代理的互通，于是自建客户端、用成熟服务端（Dante）在 CI 里做互通实测，许可保持 MIT。

### 69.7 真机安装验收中的一次断网与修正（2026-11-25）
用户授权"装本地验证下，先用开源的代理，然后用baidu地址来验证"。本机用开源代理 pproxy（SOCKS5 与 HTTP，同一端口）实测：`www.baidu.com` 经 SOCKS5、`baike.baidu.com` 经 HTTP，
DNS 得到 198.19.128.x，HTTPS 200，代理日志记录的是域名；未列入规则的 `baidu.com` 照常；停掉代理后两个网站 10–30 毫秒内被重置，不走直连。
随后为下一轮测试重连 VPN 时，登录前检查报"已有连接的拦截未确认，已停止登录"，断线保护拦住了网络，用户用面板恢复直连。原因：`rdr pass` 产生的连接记录不绑定网卡
（pfctl 显示为 all），PR #7 的登录前检查（§68）不认可不绑定网卡的记录。修正：重定向改为 `rdr` + `pass in quick on lo0 … keep state (if-bound)`，记录绑定 lo0，
检查对 lo0 一律放行。CI 真实 pf 测试在代理连接开着时读取连接记录：必须全部在 lo0，且用登录前检查的同一套判定通过。
同轮还发现：pproxy 按 `#用户:密码` 配置时并不校验密码（错密码、无密码都放行），所以那一轮的"带密码"只证明了客户端带上密码不出错；密码校验改用会校验的开源代理 gost 实测（错密码、无密码均被拒）。
另一个在真机准备阶段发现的问题——代理装在本机时代理程序自己的连接回环——见 69.3 末条。
修正后重装（2026-11-25）再用 gost（校验密码、支持 SOCKS5 UDP）实测：`www.baidu.com` 经 SOCKS5 返回 200，代理日志 `<-> www.baidu.com:443`；`tieba.baidu.com` 经 HTTP，代理日志
`<-> tieba.baidu.com:443`（网站对脚本请求回 403，与代理无关）；`baike.baidu.com` 配错密码，15 毫秒内被重置，代理日志 `authentication failed`；直接连代理网段里的地址，
代理日志 `<-> 124.237.177.200:443`（按地址交给代理）；同网段中属于直连名单网站（按名字）的地址有直连主机路由，照"直连名单的名字优先于代理的地址规则"走直连；
`sntp ntp.aliyun.com` 经 198.19.128.x 拿到时间，代理日志有 SOCKS5 UDP 中继；本机代理自己的出站按普通分流放行。保持一条代理连接开着时断开并重连 VPN，登录不再被拦；
恢复原设置后重连，测试规则、回环路由全部清除。用户决定"解耦先不拆，不做"（VPN、代理、出口检测各自独立开启）。
测试过程的教训：测试密码用 `security` 命令行写进钥匙串时，钥匙串只信任命令行工具，App 每次读取都弹授权框（用户连填多次）；产品路径由 App 自己保存密码，不会这样。
以后真机测试带密码的代理，应在「代理」页里填写，不要用命令行写钥匙串。

### 69.8 代理与 VPN 是否正常；面板四个开关（2026-11-25）
用户："这个vpn、代理 现在也看不出来是否是健康的，我刚试了个无效的代理也能配置上"；面板选 B 版"磁贴"，"磁铁大小跟比例优化下……内部右侧空白较多"。
- **代理检测**（Rust `split_proxy/probe.rs`，FFI `ac_proxy_probe`）：一条连接、用完即关——连上代理、完成握手与用户名密码（SOCKS5 RFC 1929；HTTP 只在请求时核对密码），
  再请代理打开规则里的第一个普通域名（`example.com` 或 `full:` 写法）的 443 端口，不向网站发任何数据。结果三档：**正常**（带用时毫秒）、
  **有问题**（代理本身能用，但它打不开那个网站，如 SOCKS5 回"网站拒绝"、HTTP 403/502）、**连不上**（解析不了、拒绝连接、超时、对方不是这种代理、密码被拒）。
  界面上只写结论——"正常 · N ms" / "部分网站打不开" / "连不上"，不写代理名称和协议细节（用户："代理连不上就说连不上……不要绑死实现"）；具体原因在悬停和编辑窗里。
  规则里没有普通域名时只测到握手（HTTP 只测到端口能连上，并写明密码要等用时才核对）。计时口径以 §70.7、§69.22 和 §69.23 为准。
- **保存前先测**：编辑窗点「完成」先检测，正常才保存；不正常时在规则框下方写明原因，按钮变成「仍然保存」（代理可能稍后才开、或只在某些网络可达，所以不硬拦）。
- **运行中的实际结果**：后台服务按代理（App 列表里第 n 个启用的代理）记最近一次经它连成与失败的时间和原因（10 分钟内），随分流状态（`getSplitStatus` 的 `proxyHealth`，
  面板开着时每 3 秒问一次）带给 App；比上次检测更新的失败先显示为"最近一次经它失败：…"并立即再测一次，分清是代理坏了还是只是那个网站。不加 XPC 方法。
- **什么时候测**：「代理」页打开时、面板开着且已连接时（每个代理至少隔 30 秒）、打开某个代理的开关或面板的代理总开关时、`⋯` 菜单「重新检测」。结果只存在 App 内存里，不写盘。
- **VPN 是否通**：面板开着且已连接时，每 10 秒对几个常用网址（同 §26.11 自检的那组）发 HEAD，取最快的应答显示"已连接 · 86 ms"；超过 1.5 秒为"慢"；
  连续两轮都没有应答才显示"网络不通"。面板关掉即停（检测器随面板释放）。这测的是"此刻经现在的路由能不能上网"，不单测隧道本身。
- **面板**改为 B 版：状态头下方两列四个矮磁贴——VPN、代理、出口保护、断线保护。每个磁贴第一行"图标 + 名称 + 开关"，第二行整宽一行状态（带颜色点），
  点名称或状态打开对应设置页。开关用 App 自己画的开关（§21.14，系统开关在面板不是活动窗口时显示成灰色）。宽度 320 → 340，保证四字名称不被截断。
  - VPN 开关：打开 = 连接；关闭 = 内联确认后断开；红色态（重连中、网络暂停、证书不对）时一键断开、不确认。大按钮只在红色态、缺账号、受保护登录可取消时出现。
  - 代理总开关（设置里的 `proxiesPaused`）：关掉时所有代理暂停、规则保留，这些网站照常按分流名单走（用户主动关，不算"静默改走别的路"）；「代理」页顶部提示并可一键打开。
  - 出口保护总开关：关 = 暂停所有开着的保护并记下是哪几个（`egressPausedRules`）；开 = 恢复记下的那几个（没有记录时恢复所有有网站和允许国家的）。需要重连时同出口保护页的内联确认。
    经 Cisco 或断线保护关着时开关不可用，并写明原因。
  - 断线保护：沿用原逻辑（关掉会一并关闭出口保护）。
  - 网速卡压成一行两栏、整卡可点开「连接」页；服务器与按网站分流仍在下方卡片里。
- 验证级别：检测分级与每个代理的成败记录为 cargo test（本地 SOCKS5 / HTTP 测试代理：正确密码、错密码、无密码、拒绝、未运行、不是代理的端口）；界面为离屏截图；
  真机效果"需实测"（docs/mac-proof-checklist.md L7、L8）。开销：面板关着时不新增任何定时器或连接；后台服务只多一张最多 64 项的小表。

### 69.9 分流直连与分流代理：同一类功能，一个「分流」（2026-11-25）
用户："按网站分流还有必要放到下面吗？……直连有分流、代理也有分流，那不歧义了么""感觉本质像是一个 分流直连 分流代理 的功能？都同类型的？"
"你应该写清楚 分流直连 分流代理""服务器跟vpn合成一个特殊卡""设置页A挺好的"。
- 概念：按网站分流 = 按规则决定每个网站从哪条路出去，三个去向——**分流直连**（本地网络）、**分流代理**（用户自己的代理）、其余走 VPN；两份规则同一写法、同一解析器。
  原面板上的"按网站分流"开关其实决定的是连接方式（自建连接 / 经 Cisco），是两种分流的前提，切换要重连、手机确认；它从面板移到 设置 →「分流」最上面。
- **分流直连开关**（新，设置 `directPaused`，旧设置无此键 = 开）：关掉时 `listRules` 为空——域名规则不再发给后台服务（`setDirectRuleText` 当场生效），
  名单里的网段也从断线保护放行与直连路由里撤下（`updateAllowNetworks` 当场生效）；名单本身保留，本地局域网直连不受影响。不需要重连。
- 面板：顶部"VPN 卡"把状态头、服务器选择与 VPN 开关合在一起，整卡随状态着色；下面四个磁贴改为 分流直连、分流代理、出口保护、断线保护。
- 设置：标签 7 → 6（通用、账号、分流、出口保护、连接、诊断），「代理」页并入「分流」，用分段控件切换 分流直连 / 分流代理 / 局域网；
  打开 "proxy" 标签的请求改为打开「分流」并切到分流代理。
- VPN 卡的开关表示"现在开着或正在连"：受保护的登录停下（如后台服务没有及时回应，见 69.10）、网络没有被拦时，开关显示为关、卡片为橙色并写明原因，
  打开开关即重新登录（装机当天用户实测发现："没连上开关为什么是打开的"）。网络被拦、证书不对、正在准备网关时开关仍为开，红色按钮照常一键恢复直连。
- 验证级别：名单停用后不发规则为脚本级断言（list-rules-test）；界面为离屏截图；真机"需实测"（docs/mac-proof-checklist.md L8）。

### 69.10 "后台服务没有及时确认网络拦截"：装机后第一次登录被停（2026-11-25）

自动连接现在按 §106 等待。以下为 2026-11-25 的现场和当时的处理。
用户："后台服务没有及时确认网络拦截，这个也要解决啊……看不懂，另外为啥确认不了？你好好梳理下这块儿"。
- 这一步是什么：断线保护开着时，App 每次登录前先请后台服务把"登录期间只放行 VPN 服务器"的防火墙规则装好并核对（§68），
  后台服务答"好了"才开始登录；3 秒内没有回答，App 不登录——宁可不连，也不在没设好保护时登录（否则登录期间可能漏走直连）。网络这时没有被拦，照常直连。
- 这次为什么没回答（本机系统日志）：21:04:17 新 App 启动并连上旧的后台服务；21:04:28 用户输完管理员密码，旧服务被替换，21:04:28.4 新服务启动；
  21:04:30 App 紧接着发出登录前的保护请求。新服务刚起，要先接管上一个服务留下的防火墙与路由状态、装好规则再核对，3 秒内没答完。
  （后台服务自己的日志 root 才能读，这次没有取到逐步耗时；"刚启动来不及"是按时间线的判断。）
- 修正：没回答时 App 自己再试两次（隔 1.5 秒，提示"后台服务还在准备断线保护，稍后自动重试；网络照常直连"），仍不行才停下，
  提示改为大白话"没有连接：后台服务没能及时设好断线保护，为免漏网先不登录。网络照常直连，打开开关可重试"；停下时 VPN 卡开关为关、卡片为橙色（69.9）。
  重试只在登录意图仍在、网络没被拦、没有别的登录在进行时进行；用户断开或手动再连会清零。不改 3 秒的 XPC 回落（硬规则）。
- 重试是 App 侧的一小段状态（计数与一次延时），登记到 §32.5 迁移清单：以后登录编排整体移进 Rust 时一并迁走。
- 验证级别：on-demand 接线测试（生产代码 + 桩）断言"不回答 → 重试两次 → 停下并给出原因；从不在没保护时登录；再打开即连"；真机"需实测"（装机后第一次登录不再被停）。
- 另一处根因修正：启动时先更新后台服务再自动连接（§30.5），原来更新完立刻连接；现在等新服务答复 getStatus（最多 10 秒）再连。

### 69.11 后台服务更新改用系统授权框（可用指纹）（2026-11-25）
用户："每次安装都弹两次输入密码框，这个还能优化吗？以及输入密码能改为支持指纹验证不"；评估风险后选"改用系统授权框，支持指纹"（不选完全免密）。
- 两个框是什么（本机系统日志）：① 管理员密码——"以管理员身份执行"（AuthorizationExecuteWithPrivileges 的 system.privilege.admin），
  SecurityAgent 日志明写"TouchID is not enabled"；② 钥匙串——自签名（无开发者团队）的程序按每个构建的 cdhash 记"允许访问"，
  新构建第一次读 VPN 密码 / 证书私钥时问（"ACL partition mismatch … asking user about XARA partition for cdhash"）。② 没有开发者账号去不掉，每版问一次。
- 为什么不做完全免密：签名证书的私钥就在本机钥匙串里（每次构建都用），以用户身份运行的恶意程序能用它签名，再借更新通道不经用户同意拿到 root；
  现在至少还要过管理员密码框。免密会把门槛从"要你的密码"降到"能以你身份运行"。
- 做法：App 用 AuthorizationCopyRights 向系统要 `com.apple.auth.admin`（Apple 自带的管理员权限，非 password-only、不共享、5 分钟），
  系统授权框可用指纹（本机实测：同一台 Mac 上这个权限的授权框走 LocalAuthentication 指纹界面，system.privilege.admin 不行）；
  把授权的外部形式经新 XPC 方法 `updateService` 交给后台服务。后台服务（root）先用 AuthorizationCopyRights（不交互）向系统核实这项权限确已授予，
  再从发起调用的 App 包（按进程取路径）跑与密码路径完全相同的 root 引导（RootBootstrap，App 与后台服务共用）：复制成 root 私有快照、拒绝外链、
  按同一张证书验签，另加"不能比已装版本旧"（版本记在 root 私有的 installed-version），通过后在独立会话里运行快照里的 dev-helper.sh install
  （安装会把服务自己 bootout，独立会话才不被一并结束），立即答复"已开始"；App 等新服务代码与自己一致并答复后算完成（最多 60 秒）。
- 何时走这条：仅"更新"且已装的服务在它的 launchd plist（全员可读）里声明 ALWAYSCONNECT_SERVICE_UPDATE=1（旧服务不认识新方法，调用会断开 XPC）；
  首次安装、旧服务、3 秒没答复、系统拿不到授权时仍走原来的管理员密码框。用户点取消 = 取消，不再弹第二个框。
- 安全性与原来相同：每次更新都要用户本人在系统框里确认，恶意程序无法替用户确认；root 只运行验过签名的 root 私有副本；新增防降级。
- 验证级别：引导脚本顺序（验签在版本检查前、版本检查在运行前）、防降级判定（相等 / 更新 / 更旧 / 不可读）为脚本级断言（privileged-bundle-test）；
  授权框是否出指纹、后台服务自我更新、更新期间 VPN 的表现"需实测"（docs/mac-proof-checklist.md L9）。

### 69.12 设置导航与分流卡（0.3.1）

- 设置顶部六个标签采用上图标下名称，选中或悬停有底色。旧「代理」入口仍直接打开「分流代理」。AppKit 的分页容器只显示当前页，窗口打开期间保留切走页面的编辑状态。
- 「按网站分流」卡同时说明开关两种状态。连接中切换仍需确认重连。总开关与每个代理的开关沿用 App 样式，使用可通过键盘操作的按钮。
- 代理保存后同步分段标签的数量，作用提示跟随总开关。切换登录证书时读取最新设置，只更新证书这一项，保留刚编辑的代理。
- 验证级别：实际设置视图用示例数据离屏渲染，本机脚本检查与连接页界面 harness 独立运行。连着 VPN 切换模式和代理设置的现场效果需实测（L10）。

### 69.13 更新装回旧版、后台服务没换上；连接页标出走代理的连接（0.3.2，2026-11-26）

用户从 0.3.0 前的构建点「更新」后，设置页仍是旧导航，后台服务要手动再装（"我在设置里更新之后，没有自动安装后台服务，要我手动点安装"）。本机日志与 update.log 给出两处原因：

- **更新装回 0.3.0**：「更新」用的是一天一查时记下的发现（v0.3.0），这时 0.3.1 已经发布。update.log 写着"已安装 AlwaysConnect 0.3.0"。修正：点「更新」先再查一次发布列表，装最新的那一版；查不到（离线、限流）时仍装显示的那版；已是最新则不装。
- **后台服务自更新没换上**：指纹授权成功，旧服务也验过授权并开始更新。但它的 `launchctl bootout` 在旧服务还在退出时就返回了（旧服务又过了约 2 秒才退出）。紧接着的 `bootstrap` 被拒（"Operation already in progress"）。脚本在 `set -e` 下退出，系统里没有后台服务，直到用户手动用密码再装。修正：dev-helper.sh 的 `stop_service` 在 bootout 后等 launchd 撤掉这项服务（最多 15 秒）；`start_service` 被拒时每秒重试，共 10 次。卸载同样先等旧服务退完。
- **连接页标出走代理的连接**（用户："当前连接页，也要区分下走代理的链接啊"）：经分流代理的连接，程序连的是假地址或代理网段，内核路由到回环，原来被算成"本机"。现在由 Rust 判定（connections.rs 调 `Routing::proxy_for`，规则与转发时相同，不延长假地址的有效期）。这类连接的走向为「代理」（紫色），原因写"经「代理名」"，筛选新增「走代理」，汇总多一项"走代理 N 条"。转发器自己连到代理服务器的连接标为"代理「名称」本身"，按最近 10 分钟实际连过的地址与端口判断，最多记 64 个。
- **更新只点一次**（用户："这个更新的流程交互体验差劲，我点了更新为什么下面还要再点一遍啊？"）：去掉面板与通用页的「继续更新」确认，影响在点之前就写明。确认行里"会请你输一次电脑密码"自 §69.11 起已不准确，一并删除。
- 验证级别：
  - service-swap-test.sh 用桩 launchctl 复现"bootout 早返回、bootstrap 被拒"，并验证等待与重试；
  - update-check-test 验证「更新」装最新一版、离线时装显示的那版；
  - cargo test 验证假地址、代理网段和代理服务器连接的标注；
  - 连接页 harness 验证分组与筛选。
  - 真机上的指纹更新与连接页显示需实测（L11）。

### 69.14 设置窗口改版：七页、统一的设计语言、无标题栏（0.3.3，2026-11-26）

用户看了 0.3.1 的设置页："可以有点自己的设计语言跟思路吗？别搞得这么糙""设置页里面的 tab 分类、tab 下的内容归属这里好乱啊"。看了效果图后选定：
- 导航仍用顶部标签（"导航栏还是用顶部吧"），没有选侧边栏；
- 登录证书离开「分流」（"证书那个挪走"）；
- 分成 7 页（"可以优化成7页"）；
- 流量列表不为好看减少信息（"流量列表这里还是需要详细的列表信息的，没必要为了美观精简信息密度"）；
- 其余优化"按你建议来"；
- 窗口顶部的标题要去掉（"设置页的页面顶部的窗口能隐藏吗？美观一些啊"）。

- **乱在哪**：
  - "连接"指三样东西：通用页的一节（自动连接、断线保护）、连接标签（实时连接列表和按需连接规则挤在一页）、诊断页的"当前连接"。
  - 断线保护放在「通用」，和其他"什么时候连"的设置分开。
  - 登录证书放在「分流」：它只在按网站分流时用到，但它是登录用的。
- **七页**：通用 · 账号 · 连接 · 分流 · 出口保护 · 流量 · 诊断。
  - 「连接」只管什么时候连、断了怎么办：打开 App 时自动连接、按需连接、断线保护、上次掉线。
  - 实时连接列表单独成「流量」页，表格列不变。
  - 登录证书在「账号」里，紧跟服务器。
  - 诊断的"当前连接"改名"本次连接"。
  - 旧的标签名仍可用（SettingsPages.resolve）："proxy" 打开分流 → 分流代理，"connections" 打开流量，认不出的名字打开通用。
  - 面板「连接详情 ›」打开流量，断线保护磁贴打开连接。
- **设计语言**（SettingsDesign.swift）：
  - 每页第一行是页首，放在第一节的标题位置，随页面滚动：本页颜色的图标块、页名、一行状态（圆点表示好坏），右边是本页的主操作。
    初版页首是一张带本页颜色渐变的卡，用户看后说"每个tab页上面的渐变色块 没必要吧？"，改成不带底色的一行。
  - 颜色只表达走向：绿 VPN、橙直连、紫代理、青出口保护，和面板、流量页一致。
  - 行前是彩色图标块，名称下至多一行灰字。
  - 分流的先后顺序画成一条带色点的路，不再写成一句话。
  - 尺寸统一（用户："有的大小还不协调"，SettingsSize）：
    - 页首图标 30、页名 16 半粗；
    - 行前图标 22；开关一律 34×20，分流总开关也是这个尺寸；
    - 空状态图标与页首图标同大。
    - 分流的分段控件铺满所在的卡（系统分段控件宽度固定，在宽卡里显得很小）。
    - 分流代理的列表标题与「不走 VPN 的网站」一样是节标题，右边一个「添加代理」，不再是一张带大按钮的卡。
    - 同一张卡里的行要么都有图标、要么都没有：登录证书与用户名、密码同卡风格（无图标），快捷键两行都有。
- **其余优化**（按用户同意的建议）：
  - 通用页只剩启动与通知、快捷键，以及一张「关于 AlwaysConnect」卡：版本与更新、说明文档、卸载（原来是三张卡）；
  - 诊断改成「一键体检」：一次跑完其他 VPN 与代理、泄漏自检、访问本地路由器，每项一行结果（原来是三个按钮，分在三处）；
  - 分流直连名单、分流代理、出口保护、按需连接规则在空的时候显示引导卡，带第一步的按钮；
  - 深色和浅色两种外观都出图核对；
  - 窗口记住上次的大小、位置（frame autosave，存在 App 自己的偏好里，卸载照常删除）和标签。
- **去掉标题栏的做法**：
  - 标题栏设为透明、标题隐藏，内容铺到窗口顶部。标签行由 SwiftUI 画在内容的最上面，空白处可拖动窗口。
  - 窗口挂一个没有任何项目的 unified 工具栏：它只把标题栏撑到 52 点高，让三个窗口按钮与标签行垂直居中。
  - 没有把标签做成工具栏项目：macOS 26 会给工具栏项目自动加一层玻璃底板（原型里渲染出一条白色胶囊），无法关掉，与设计不符。
  - 原型里用模拟点击确认，标题栏区域里的 SwiftUI 按钮能收到点击，有没有空工具栏都一样。
- 验证级别：
  - 每页在屏幕外用真实窗口渲染，深色、浅色共 16 张核对：标题栏、页首与卡片对齐、颜色、尺寸、空状态（离屏，示例数据）。
  - 连接页界面 harness 验证七页的顺序、旧标签名的跳转、表格与滚动。
  - 在同一个窗口里依次切换全部标签，没有 SwiftUI 布局循环警告；只有批量渲染时同时开着多个窗口才出现。
  - 真机上的窗口拖动、记住大小、按钮与标签对齐需实测（L12）。

### 69.15 后台服务自更新：换服务交给独立的系统任务（0.3.4，2026-11-26）

用户从 0.3.1 点「更新」装上 0.3.3 后，后台服务又没了，面板显示"请更新后台服务"（"我点了下更新，然后又这样了，能不能彻底解决掉"）。
- 本机日志：
  - 指纹授权成功，旧服务启动更新脚本，脚本执行 bootout，旧服务约 2 秒后退出；
  - 接着 launchd 撤掉这项服务（"removing service"），同时结束了它启动的全部进程，更新脚本也在其中；
  - 之后没有任何 bootstrap，新服务的文件也没换（后台服务程序的修改时间还是旧的）。
- 根因：launchd 会把一项服务启动的所有进程算作这项服务的一部分，服务退出时一并结束。服务自己启动新的会话（setsid）也逃不出去。
  - §69.13 修的"bootout 早返回"只是同一个问题的另一面：那次脚本抢在旧服务退出前 bootstrap，被拒；
  - 这次脚本等旧服务退完再装，可旧服务一退，脚本自己也被结束了。
  - 只要"旧服务启动的脚本去替换旧服务"，就一定在这一步断掉。密码框装法（系统授权工具启动的进程，不属于这项服务）没有这个问题，所以手动安装总能成功。
- 修正（dev-helper.sh）：
  - `install` 先看自己是不是由后台服务启动的：沿父进程往上找后台服务程序本身，名字相近的不算。
  - 是的话，先在旧服务还在运行时装好新文件和 plist，再把"换服务"交给一个独立的 launchd 任务（com.alwaysconnect.app.service-swap），由这个任务完成 bootout、等旧服务退完、bootstrap、kickstart。这个任务不属于任何服务，旧服务退出不影响它。
  - 任务运行的是复制到 root 私有目录（/Library/Application Support/AlwaysConnect，0700）里的 dev-helper.sh；plist 也放在那里。做完后删掉自己的文件，最后撤掉自己。
  - 由密码框启动的安装照旧当场换。
  - 卸载时一并撤掉可能残留的这个任务。
- 兜底（用户："出现过多次了 能不能彻底解决"）：若自更新已经开始，但一分钟内没有新服务应答，App 立刻改走密码框安装（这条路由系统授权工具启动，从来不受上面的问题影响），提示"后台服务的自动更新没有完成，再授权一次就能装好"。这样最坏也只是多授权一次，不会留下没有后台服务的状态。服务明确拒绝（例如版本比已装的旧）时不走兜底。
- 新旧版本都走得通：执行这段的是"新 App 包里的 dev-helper.sh"（旧服务按新 App 的签名验过后运行它的副本），所以从 0.3.3 更新到 0.3.4 就已经用上新的做法。
- 验证级别：
  - service-swap-test.sh 用替身 ps / launchctl 验证：能认出"由后台服务启动"，系统授权工具启动的和名字相近的都不算；独立任务的 plist（root 私有副本、swap 命令、立即运行、不常驻）；任务内的顺序（撤掉旧的、等它退完、加载新的、启动）。
  - uninstall-test 验证卸载会撤掉这个任务。
  - 真机上从 0.3.3 更新到 0.3.4 时后台服务自动换上新版，需实测（L13）。

### 69.16 面板数据刷新更快；每次打开面板都查新版本（0.3.4，2026-11-26）

用户的三条要求：
- "这个面板上的信息，刷新快一些，感觉有点慢""界面上的一些延迟数据 刷新太慢了"；
- "每次打开这个面板都顺带检查一下有没有新版本app，有就显示更新按钮啊"；
- "检查更新这里，直接检查到最新版本，不是一个一个版本升"。

- **刷新**：
  - 这些数据只在面板打开时测（用户："这些数据不需要长期自动检测啊，只有打开面板做就行啊"），关上即停，后台不跑（§32 开销规则不变）。
  - 面板开着时：一打开就测，之后每 2 秒测一次 VPN 延迟和每个代理（原为 10 秒和 30 秒；用户嫌 15 秒也不算快："你管15秒叫快吗？"）。
  - VPN 延迟上一次的结果保留一分钟，重新打开面板先显示它，同时测新的。
  - 网速第一个数从 1 秒提前到 0.5 秒，之后每 2 秒一次（原为 3 秒）；面板的活动刷新从 3 秒改为 2 秒。
- **每次打开面板都查新版本**：
  - 原来一天只查一次。现在每次打开面板都查一次，同一次打开过的 30 秒内不重复查。
  - 用条件请求：带上次发布列表的 ETag，列表没变时 GitHub 回 304，不计入每小时的次数限制，所以频繁打开面板也不会被限流。
  - 304 时沿用上次对这份列表的判断，但仅限 App 版本和"跳过的版本"都没变；任一变了就重新整份读取。
  - 有新版就在面板上显示「更新」。
- **直接到最新版本**：判断本来就取发布列表里最新的一版（Rust update_check）。之前看到"一个一个升"，是因为一天前记下的结果没有刷新（§69.13 已改为点「更新」前再查一次）。这次每次打开面板都会刷新，显示的就是当前最新版。
- 验证级别：
  - update-check-test 新增：同时有 0.4、0.5、0.9 三个新版时直接给 0.9；列表没变时服务器回 304，结果不变；跳过某版后 304 仍判为"已跳过"；面板刚查过不重复查，30 秒后再查。
  - 刷新间隔是界面计时的改动，真机观感需实测（L14）。

### 69.17 面板网速多一栏「代理」（0.3.5，2026-11-26）

用户："这里为啥不把代理的网速也列出来？"
- 原来的网速按网卡算：物理网卡减去 VPN 隧道就是直连。经分流代理的流量，App 到转发器这一段走本机回环，不计入；转发器到代理服务器这一段，按代理服务器走哪条路，算进了「直连」或「走 VPN」。所以面板上看不到代理网速，代理流量还混在另外两栏里。
- 修正：
  - 后台服务的转发器转发时按方向计字节（TCP 两个方向、UDP 收发）。按到代理服务器的路线分三类：直连、VPN、本机代理（看内核把代理服务器地址路由到哪块网卡）。运行中的累计数随分流状态报给 App（proxyBytes）。
  - 本机代理自己的转发（原样直通的连接）不算代理流量。
  - 面板每 2 秒取一次分流状态。Rust 核心用前后两次累计数和收到的时间算出每条路线的代理网速，并从对应的「直连」「走 VPN」里扣掉同一份，不重复算，也不会低于 0。代理在本机时，它自己往外发的流量按普通分流走、分不出来，仍算在那条路上。
  - 面板网速卡三栏：走 VPN（绿）· 代理（紫）· 直连（橙）。代理一栏只在这次连接里有代理在转发时出现。三栏都改成下载在上、上传在下，最宽的数也不截断（原来两栏时"↓ 147 K…"会被截）。
- 开销：每个转发块多一次原子加法；读取仍只在面板打开时，每 2 秒一次。
- 验证级别：
  - cargo test 新增：经一个本机测试代理往返后，本机路线两个方向的字节数正好等于往返的字节数，另外两条路线为 0；网速计算（两次读数才出数、同一次读数保持、扣减不低于 0、没有代理时不变）。
  - 网速卡用最宽的数离屏渲染核对。
  - 真机上代理网速与直连 / VPN 互不重复，需实测（L15）。

### 69.18 更新后登录卡在"网络已拦截，正在连接 VPN"；网速卡一打开就定好栏数（0.3.6，2026-11-26）

用户："更新完成后，这里卡了老半天"；"刚开始打开界面下面只有两个网速，随后再刷出来代理的网速，两个跳变成3个，这是什么鬼交互啊，你优化掉"。

**登录卡住**
- 本机日志（统一日志加 App 自己的 relay.log，时间为本地时间）：
  - 17:00:41 旧 App 退出，VPN 断开；
  - 17:00:48 新 App 启动，用户按指纹同意更新后台服务；
  - 17:00:54 新后台服务起来（换服务约 3 秒，§69.15 生效）；
  - 17:00:58 App 连上新服务，开始登录：登录前的网络拦截已设好（面板显示"网络已拦截，正在连接 VPN"），钥匙串读了密码，证书转接 17:00:59 在本机端口就绪；
  - 此后 87 秒里没有启动 OpenConnect（统一日志里没有这个进程，转接上也没有任何连入），App 没有超时、没有报错，网络一直被拦着；
  - 17:02:26 用户点了开关，旧的转接被停掉；17:02:30 重新登录，0.6 秒内 OpenConnect 启动，随后手机批准、17:03:01 连上。
- 卡在哪一步：转接就绪之后、请后台服务启动 OpenConnect 之前。这段里有几处会悄悄停下：会话已不是当前这次就直接返回；出口保护设置 3 秒内没得到后台服务确认，就只写一条错误、不再连接；后台服务不接受连接请求，也只写一条错误。写下的错误在面板上被"网络已拦截，正在连接 VPN"这行盖住，用户看不到。后台服务的日志只有管理员能读，这次没能确定是哪一处。用户手动重来时后台服务已经运行了一会儿，一切正常。
- 修正（判定在 Rust，core/src/on_demand/runtime.rs 的 LoginWatch；App 只负责计时和执行）：
  - 登录设好网络拦截后开始盯着：每完成一步（转接就绪、请后台服务启动、后台服务接受）重新计时；15 秒内没有下一步、引擎仍未动，就从头再登录一次。最慢的正常一步是问本机 Cisco 的状态，最多 8 秒。
  - 某一步明确失败（出口保护设置没被确认、后台服务不接受连接请求、转接没准备好），不等 15 秒，立刻重来。
  - 重来时网络拦截保持不动，不会出现一段直连的空档；重来同样受监视，连还没设好拦截就没了回应的那次也算。
  - 最多重来两次。之后不再显示"正在连接"，而是"没能开始登录：<哪一步>。网络仍处拦截，可点「断开 VPN，恢复直连网络」，或关掉开关再打开重试"。
  - 引擎一动（进入连接中、登录中等），或用户断开、退出、强制恢复网络，监视就结束。手机批准只在引擎启动之后才会发生，所以重来不会多弹手机确认。
  - 只管自建连接：经 Cisco 时引擎是 Cisco 自己的。
  - 每一步写进 App 自己的 relay.log（~/Library/Logs/AlwaysConnect，不需要管理员权限）："login: network held…"、"relay ready"、"asking the service to start the engine"、"the service took the connect"、"step failed: …"、"starting the login again"。下次再卡，能直接看出停在哪一步。
- 验证级别：
  - cargo test：卡住后重来两次再放弃；每一步都推迟期限，旧的计时不起作用；失败的一步立刻重来；引擎动了或停止后不再处理。
  - on-demand-test 用真实的 HelperClient 登录代码（桩后台服务）：设好拦截的登录被监视并写日志；卡住时带着拦截重来两次，第三次停下并说明原因；失败的一步立刻重来；断开后不再重来；已不在等待的登录不处理。
  - 真机上更新后自动连上、不再卡住，需实测（L16）。

**网速卡**
- 原来代理一栏要等两次分流状态读数后才出现：打开面板先出两栏，一两秒后变成三栏。直连、走 VPN 两栏还会先把代理流量算进去，随后再降下来。面板关上时 App 留着上次的代理累计数，再打开时第一个代理网速是两次打开之间几分钟的平均值。
- 修正：
  - 栏数在面板打开时就按设置定好：自建连接下有启用的代理，就是三栏。设置刚改、后台服务还在转发代理流量时，也照样显示代理一栏。
  - 三栏的数一起出：每次先向后台服务要分流状态（正在直连的网站和代理累计数），拿到后再读网卡计数。代理还缺第二次读数时，三栏都显示"…"（Rust complete()）。
  - 两次代理读数相隔超过 10 秒，不当作一段区间，重新起算（PROXY_READING_GAP）。
  - 面板原来自己每 2 秒问一次分流状态，现在并到网速的 2 秒节拍里，后台服务的请求次数不变。
- 验证级别：cargo test 覆盖相隔过久的读数重新起算、三栏一起出数。真机看打开面板时栏数不变，需实测（L16）。

### 69.19 更新时登录被新后台服务拒绝的根因；钥匙串只问一次（0.3.7，2026-11-26）

用户："我安装后要输入两次keychain授权？能不能简单点"；"这个授权是没法用指纹么？"

**登录被拒的根因（§69.18 的两次卡住都是它）**
- 0.3.6 每一步都写进 relay.log。这次从 0.3.5 更新时记下：
  - 20:13:13 登录设好拦截；
  - 20:13:21 证书转接就绪；
  - 20:13:29 请后台服务启动引擎，被拒（"后台服务没有接受连接请求"）；
  - 立刻从头重来，20:13:32 被接受，随后手机批准、连上。
- 统一日志对上了时间：
  - 20:13:12 用户按指纹同意更新后台服务；
  - 旧服务 20:13:15 退出，新服务 20:13:16 起来；
  - 而登录在 20:13:13 就开始了，登录前的准备做在了旧服务上。
- 原因：自更新时（§69.15），新程序文件先装好，几秒后换服务的系统任务才结束旧服务。App 判断"更新好了"只看两点：装着的文件和自己一致，有服务回应。这两点在旧服务还没退出时就都成立，登录于是做在旧服务上，随旧服务一起没了。新服务没有这次登录的准备，按规定拒绝启动引擎（"protected login paused: missing current preparation"）。0.3.5 及以前这个拒绝只写一条错误，被"正在连接"盖住，于是一直卡着（17:00 那次卡了 87 秒）。
- 修正：开始自更新前记下正在回应的服务进程，以及到它的连接断过几次。只有换了一个进程回应，或者那条连接断过（旧服务退出了），才算更新好。旧服务不退，就等到一分钟的期限，转为输密码的安装（§69.15 原有的退路）。§69.18 的重来机制保留，作为其他原因的兜底。

**钥匙串**
- 为什么每次更新都要问：App 用自签名证书签名，没有 Apple 开发者团队标识。钥匙串按"分区"记住允许过的程序；没有团队标识的程序，分区就是这一版二进制的代码哈希，每个新版本都不同。所以选了"始终允许"，也只对那一版有效，每个新版本对每个条目各问一次。§35.5 认为固定的自签身份能让"始终允许"跨版本有效，实际不成立。§21.15 用临时钥匙串的探针没测出分区这一层。
- 原来 VPN 密码和每个代理的密码各是一个条目，所以有一个带密码的代理，每次更新就问两次。
- 修正：所有密码放进同一个条目（"vault"，JSON，按"用户名@服务器"取），每次更新只问一次，代理再多也一样。
  - 条目的不加密属性里只记有哪些名字，"有没有存密码"不读密码、不弹框（§21.12 不变）。
  - 老版本的单独条目第一次读到时复制进来。老条目留着不删，因为删除可能再问一次。删除某个密码时，老条目一起删；卸载按服务名全部删除。
  - 打不开的 vault（用户点了拒绝）绝不覆盖写，否则会丢掉其他密码；也不再退回去读老条目，免得多问一次。
  - §21.16 的"换签名后重建条目"一并去掉：它针对的是从 ad-hoc 换到固定签名那一次，已经过去，而且 vault 本身就由当前版本创建。
  - 0.3.7 第一次运行时还会问两次：读两个老条目，各问一次。从下一次更新起只问一次。
- 指纹：这个框是系统的钥匙串访问确认，只认登录密码，不能用指纹。钥匙串里能用指纹的条目，以及"更新后完全不问"，都需要 Apple 开发者团队签名（Developer ID，开发者计划年费）。App 可以带上钥匙串访问组，分区按团队记，跨版本不变。是否办理由用户决定。后台服务更新那一步本来就是系统授权框，已能用指纹（§69.11）。
- 验证级别：
  - secret-vault-test：钥匙串换成内存替身，不碰真实钥匙串。覆盖：老条目读一次就复制进 vault；第二个密码进同一个 vault；之后只读 vault；有没有密码只看名字；保存、修改、删除一个不影响其他；打不开的 vault 不覆盖写、不退回老条目；不复制的读取；全新安装第一个密码才建 vault。
  - 更新时只认换过的服务进程：本机编译与 on-demand、会话等现有检查通过。
  - 需实测（L17）：从 0.3.6 更新到 0.3.7 时，登录不再被拒；0.3.7 第一次运行问两次；之后再更新只问一次。

### 69.20 只开代理（Cisco 关着也能用分流代理）；面板改为设计 C；界面上的"VPN"改叫 Cisco（0.4.0，2026-11-26）

用户："是时候考虑支持关闭公司vpn的能力，只开代理了"；"公司vpn这个说法应该改掉，改为Cisco"；四版设计稿里选了 C（"c"），代理一行选了线条版（"线条版"）；Hysteria2 等新代理类型另做（"在分流代理里面新增一种……类型就行吧"，代理服务器走不走 Cisco 照分流名单）。

**原来为什么做不到**：分流代理挂在自建连接的分流会话上。系统 DNS 是 vpnc-script 借隧道的服务项（OverridePrimary 的 utun 服务、DNS 指 127.0.0.1）指到本项目的转发器，没连 Cisco 就没有这条路，转发器、重定向、路由也都随连接启停。

**不靠隧道让系统问我们的转发器**（CI 的 macOS runner 上 root 实测，临时分支，没合并）：
- 单独登记一个只有 DNS 的服务项 `State:/Network/Service/AlwaysConnect-Proxy/DNS`：ServerAddresses = 127.0.0.1，SupplementalMatchDomains = [""]（空域名，即所有域名）。它成为第一个解析器，所有查询到了转发器。默认路由、主服务、其他服务都不变；删掉这一项，系统马上回到原来的解析器。
- 不用的办法：
  - 改写主服务的 State DNS：删掉后 DHCP 给的 DNS 也没了，runner 断了 DNS，直到续租；
  - 自造一个带 IPv4、OverridePrimary 的主服务：可行，但它会成为主服务，换网时旧路由器会卡住默认路由；
  - 只登记具体域名的 supplemental：可行但只能按后缀，keyword、regexp、geoip 规则做不到。
- 只有 DNS，没有 IPv4，所以这一项永远成不了主服务，也不会带出路由。

**做法**（core/src/proxy_only.rs，Rust；后台服务里 ProxyOnlySession 只做外壳）：
- 转发器还是同一个：命中代理的名字答本项目的地址、不问任何 DNS；其余名字问本地网络自己的 DNS，绑定物理网卡，不会绕回自己。没有隧道，所以不命中代理的流量照常走本地网络。AAAA 与现有分流一样一律空答复。
- 代理的接收端、回环路由、pf 重定向（锚点 301）与自建连接的分流共用 `split_proxy::redirect`（从 oc_engine 抽出，步骤和故障关闭规则一致），路由台账也是同一个 proxy-routes；同一时刻只有一方拥有它们。
- 谁来跑由核心判断（`should_run`）：用户要代理、没有自建连接在跑、Cisco 客户端的断线保护没在管。后台服务在这些时刻对一次（reconcileProxyOnly）：App 设置、规则更新、连接开始前（先交出 53 端口、DNS 设置和重定向，再起引擎）、引擎结束后（接回来）、Cisco 断线保护开关。
- 网络变化（换 Wi-Fi、DNS 变）时，按物理网卡重新取本地 DNS。优先取这项网络服务的手动设置（`Setup:/Network/Service/…/DNS`），再取动态状态或 DHCP。后两者可保留旧的 DHCP 地址，即使系统解析器已采用手动设置。监听同一服务的设置变化，重新绑定物理网卡并应用新地址。
- 收尾与兜底：
  - 停止时先删 DNS 设置，再撤重定向、路由，最后停转发器。
  - 后台服务启动时删掉上一次崩溃留下的 DNS 设置。
  - 「恢复网络」（reset-network.sh）和卸载也会删它，只删本项目这一项。
  - App 没说一声就不见了（崩溃）：像网络闸门一样先拉起 App，2 分钟内没回来就停掉；App 正常退出时先关代理。
- App 一侧：
  - 新 XPC 方法 `setProxyOnly(on)`，只发给与本 App 同一版本的后台服务，3 秒超时。
  - 每次推送分流规则后都同步一次。经 Cisco 客户端时只推代理规则，Cisco 连着时不要求只开代理。
  - 只开代理从同一条 XPC 连接依次确认分流规则、已启用的出口保护与启动回执。登录后若后台服务没有答复或连接中断，Rust 按 1、2、4、6、8、8 秒有界重试，每次重发整组配置。设置改变、退出或恢复网络会作废旧请求。配置被拒绝时报告原因，出口保护启用时须先确认应用规则才启动代理。验证级别为 Rust 单测和 XPC 桩，重启后的签名来宾路径由 PRX-20 复验。
  - 「恢复网络」时把代理开关也关掉，开关上看得出来。
- 面板与图标：网速卡在只开代理时显示（代理、直连两栏）；菜单栏地球全亮、不加角标，和"全关"的半透明区分开；代理检测在只开代理时也跑。

**面板设计 C（线条版）**：
- 一张总控卡，上下两行。
  - 上行 Cisco：地球、服务器菜单、"Cisco 已连接 · 93 ms"、开关。连接时长挪到悬停提示里。
  - 下行分流代理：和地球同画法的线条标记，名称点开列出各代理和「管理代理…」。状态写"2 个代理 · 正常 · 42 ms"，或"关"、"未添加，点这里添加"、"Cisco 连着时由 Cisco 管，断开后恢复"、"Cisco 连上后接着用"；另有开关。
  - 卡片中性色，状态行带颜色；掉线、拦网、证书不对时卡片描边变红。
- 分流直连、出口保护、断线保护收成卡下一张列表（每行：图标、名称、状态、开关）。Cisco 关着时这三行只显示名称、变灰、不显示开关，下面一行"这三项跟着 Cisco，连上后生效"。
- 原来的四个磁贴（PanelTile）删去。

**说法**：
- 界面上指这条连接的"VPN"改叫 Cisco：面板、菜单栏提示、通知、设置各页、诊断包、连接页、按需连接，以及「断开 Cisco，恢复直连网络」等。
- 不改的：
  - 其他程序的 VPN（"另一个 VPN"、"其他 VPN 与代理"）；
  - 法律提示（"只连接你所在单位授权你使用的 VPN"）；
  - Cisco 自己的设置名；
  - 后台服务与核心日志、诊断里的原话。唯一例外是"网关证书校验失败"：App 要比对它，两边一起改成 Cisco。
- "联系 VPN 管理员"改为"联系 IT 管理员"。

**验证级别**：
- cargo test：只开代理的运行条件；DNS 设置只登记本项目的 DNS、不带 IPv4、不抢主服务；会话真实收发——命中的名字答本项目地址且不问任何服务器，其余名字问本地网络的 DNS，规则即改即生效，停止后端口释放；自建连接的分流改用共用重定向后原有测试全过。
- CI（macOS runner，root，proxy-only-check）：
  - 系统里出现本项目的 DNS 设置；
  - 经系统解析器，代理网站拿到本项目地址，普通网站照常解析；
  - 应用按地址连过去，经 pf 到本机 SOCKS5、代理收到的是名字；
  - 停止后 DNS 设置、路由、重定向都没了，名字回到网络本来的解析。
- 本机检查：恢复网络与卸载脚本会删这一项（桩命令），App 与后台服务编译、现有各项检查全过。
- 需实测（L18）：真 Mac 上 Cisco 关时开代理、和 Cisco 之间来回切、换 Wi-Fi、崩溃后的恢复、经 Cisco 客户端的模式。

### 69.21 代理服务器一律不走 Cisco（0.4.2，2026-11-27，用户：「那我建议所有代理地址都默认直连，不要走公司」「不要走cisco」）
- 起因：Hysteria2 经 Cisco 隧道根本连不上（70.6）。用户随即决定：所有代理（SOCKS5、HTTP、Hysteria2）的服务器都默认走本地网络，不经 Cisco。
- 做法：70.6 的处理扩到每个启用中的代理——服务器写成域名的进自建连接的 DNS 分流（`full:<主机>`），写成 IPv4 地址的作为 /32 进本地网络名单（`effectiveAllowNetworks`：路由经物理网卡，断线保护拦网期间与用户写的直连网段一样放行）。本机上的代理（`127.*`、`localhost`）和 IPv6 地址不加；同一服务器只加一次；代理暂停时一并撤掉；名单界面上不出现。
- 编辑窗：连着自建 Cisco 且服务器还没走本地网络时（新加或改了地址），「完成」先保存、2 秒后列表检测（保存前检测会经隧道，不是代理实际走的路）；灰色说明改为「代理服务器自动走本地网络，不经 Cisco。保存后再检测。」；说明页把「连代理本身按分流名单走」换成「代理服务器本身一律走本地网络，不经 Cisco」。
- 合规：等同用户把这些服务器写进分流直连，只作用于用户自己配置的代理服务器；Cisco 官方客户端的连接不受影响。
- 来宾 PRX-12 发现普通分流代理规则命中代理服务器本身时，DNS 会先返回代理使用的合成地址。后台服务现在识别启用代理的精确服务器名，普通分流代理规则对该名字保留本地 DNS 应答。出口保护仍按其规则检查。Rust 夹具覆盖服务器名与代理域名及 IP 规则相交、以及同域的其它网站继续走代理。签名来宾复测中，服务器名返回其本地回环地址，目标网站由 SOCKS5 转发。Apple Silicon 隔离转发器改前改后各三轮，空闲 footprint 的中位数均为 1536 KiB，CPU 均为 0.0%，每秒空闲唤醒均为 0。
- 验证级别：Swift 脚本级（`list-rules`：各类型都加、名字变 `full:`、地址变 /32、跳过本机与重复、只算启用的、暂停即撤、已保存的服务器编辑时视为已绕开）；路由与断线保护放行沿用分流直连已有实现；真机待测 L25。

### 69.22 分流代理只显示测到的网站延迟（2026-12-12）

代理的规则没有可测试的普通域名时，健康检测只验证代理握手（HTTP 只连端口）。设置了自定义 DNS 的代理原先也只测握手，0.7.12 起改为沿实际路径测网站，见 §69.23。旧版把只测握手的用时也显示为网站延迟。对 Hysteria2，这个数可能只是连到本机客户端和完成 SOCKS5 握手的时间。

Rust 仅在经代理发送 TLS 问候、等到网站握手或告警的首字节后返回毫秒值。HTTP CONNECT 回复后随附的数据发生在问候之前，不能算网站应答。未取得网站回应时，数值为空。面板、下拉与设置行用「已连上，未测网站」表示只测到代理（0.7.11 写作「可连接」，维护者 2026-12-12 问「什么叫 可连接 啊」后改为直说）；有网站应答时仍显示「正常 · N ms」。只收到实际流量的成功记录时显示「正常」。多条代理的检测结果不同时分别计数。

验证级别：Rust 回环夹具覆盖 SOCKS5 握手、HTTP 端口、网站回应前的额外数据、无回应和模拟延迟 120 ms 的网站；macOS 界面 harness 覆盖结果解码和面板数值。需要用真实代理线路复核显示，见 L80。

### 69.23 自定义 DNS 的代理沿实际路径测网站（2026-12-13）

维护者看到面板「分流代理 · 正常 · 1 ms」（2026-12-12：「这个分流代理延迟1毫秒 明显不合理啊」），0.7.11 改成「可连接」后又问「什么叫 可连接 啊」。用户的代理配了自定义 DNS，检测因此只测到本机 Hysteria2 客户端的握手。

检测现在照实际访问的路径走：App 把线路的 DNS 设置按后台服务的 `proxydns:` 行附在规则后交给检测（SOCKS5 / HTTP 在 App 内由 Rust 执行，Hysteria2 经已有的检测 XPC 交给后台服务，XPC 签名不变）。Rust 先经该代理的 CONNECT 通道向自定义 DNS 查规则里第一个普通网站名的 A 记录，主备顺序、回落和地址挑选与转发器一致（§八十三）；再请代理连查到的数值地址 443 端口，TLS 问候里带原网站名，等到网站的握手或告警首字节。网站延迟只算这一段，与代理端解析时口径相同；DNS 查询耗时写在悬停说明里（「经代理打开 X 正常（自定义 DNS 查询 N ms）」）。

- 回落选「代理端解析」时，查不到地址才把网站名交给代理，与实际访问一致；只有这种情况代理会收到网站名。
- 回落选「隧道 DNS」时，检测不尝试回落：那条路属于后台服务的会话。主备都查不到即显示查询失败。
- 查不到时先单独测一次代理握手：代理连不上或密码不对照旧报「连不上」，代理本身正常才报橙色「代理可用，但经它的自定义 DNS 查不到 X：原因」。
- 检测用一份新编译的 DNS 策略，不改动运行中线路的主备偏好、统计和连接池（同 §九十二 的一键体检）。App 传来的 DNS 行解析不了时不测网站，绝不改用代理端解析。
- 规则里没有普通网站名时仍只测握手，面板显示「已连上，未测网站」。

验证级别：Rust 回环夹具覆盖经 SOCKS5 查自定义 DNS 后按地址连网站（代理只收到 DNS 服务器地址和查到的地址）、域名不存在、回落代理端解析、代理不可达，以及 App 传来的 DNS 行解析；macOS 界面 harness 覆盖检测输入和新文案。真实代理线路（含 Hysteria2 与 DoH）需实测，见 L81。

## 七十、分流代理支持 Hysteria2（2026-11-26，用户同意方案后交接落地）

用户（2026-11-26）：「感觉就是我们在分流代理里面新增一种除了socks5、http之外的一种新的类型就行吧，其余的逻辑都能复用」「Hysteria2服务器本身，要不要走单位vpn，这个取决于服务器有没有在直连白名单啊」「可以的，你准备下设计跟注意事项，然后交接给agy去开发落地」。计划与决策见 `docs/hysteria2-plan.md`。

### 70.1 选型与可行性
- 随 App 打包官方 Hysteria2 客户端（`HyNetworks/hysteria`，Go 实现，MIT 许可，固定发布版本 `app/v2.14.0` + 精确 SHA-256 校验），安装后台服务时复制到 `/Library/Application Support/AlwaysConnect-hysteria-client/bin/hysteria`，用与 App 同一张证书签名。干净来宾中后台服务目录可能是 0700。客户端用单独的 root 所有目录，低权限的 `nobody` 能运行它。
- 不另起协议栈：官方客户端仅在 `127.0.0.1:<随机端口>` 开放带随机用户名和密码的 SOCKS5 入口（启用 UDP），后台服务在内部把对应代理改写为该本地 SOCKS5，复用现有的规则匹配、合成地址池、回环路由、pf 锚点 301 重定向、TCP/UDP ASSOCIATE 转发和故障关闭。
- 项目内关掉 QUIC 的两处（出口保护、HTTP 代理）只作用于浏览器的网页流量，不拦截 Hysteria2 自己连服务器的 UDP/QUIC；命中 Hysteria2 代理的网站支持 TCP 与 UDP（含 HTTP/3）。
- 服务器路由原先严格沿用分流直连名单与局域网规则（不做自动直连）；实测经 Cisco 隧道 QUIC 根本过不去，2026-11-27 改为 Hysteria2 服务器一律走本地网络，见 70.6。

### 70.2 链接、规则与钥匙串
- URI 解析写在 Rust（`core/src/split_proxy/hysteria.rs`，经 `ac_hysteria_parse_uri` 供 Swift 复用）：支持 `hysteria2://` 与 `hy2://`，默认端口 `443`，支持端口跳跃（`443,5000-6000`、`20000-50000`）、`sni`、`pinSHA256`、`obfs`（`salamander` / `gecko`，已核对 `app/v2.14.0` 源码支持两者与 `ech`）、`obfs-password`、`ech`、`upmbps`、`downmbps`、`hop`（≥ 5 秒，默认 30 秒）、`#名称`。
- 安全底线：拒绝 `insecure=1` / `insecure=true`（提示改用 `pinSHA256`）；服务器为 IPv4 且未填 `sni` 时必须带 `pinSHA256`；拒绝 IPv6 字面量、`hysteria2+realm://`、`ca`、mTLS 及任何未支持的查询参数（不静默丢弃）。注意：官方客户端基于 Go `crypto/tls`，仅在配置了 `pinSHA256` 时客户端配置 JSON 设 `tls.insecure: true`，使自签证书能够进入 `VerifyPeerCertificate` 严格校验 64 位 SHA-256 指纹（已由互通测试锁住错指纹必拒）；未配 `pinSHA256` 时 `tls.insecure` 恒为 `false`。审查时读过 `app/v2.14.0` 的 `app/cmd/client.go`：指纹只比对链上第一张（服务器自己的）证书，中间人把真证书塞成第二张骗不过去。
- 分流规则行：`proxy:<n> hysteria2 <host> <ports> auth=<enc> [sni=…] [pin=…] [obfs=…] [obfs_password=…] [ech=…] [upmbps=…] [downmbps=…] [hop=…]`（百分号编码）。旧版后台服务的 `Server::parse` 拒绝未知类型，命中的网站按代理不存在拒绝连接（故障关闭，不回退直连或 Cisco）。
- 钥匙串 vault（§69.19）：`auth` 存 `proxy@proxy-<id>`，`obfs-password` 存 `proxy-obfs@proxy-<id>`；删除代理时两者一并删除；编辑窗显示链接时隐藏两者，未重填且混淆类型未变时沿用已存密码。日志与诊断导出对 `hysteria2://`、`hy2://` 与凭据打码。

### 70.3 后台进程监管、特权边界与统计去重
- 监管逻辑全部在 Rust（`core/src/split_proxy/hysteria.rs`）：单代理一进程；规则与解析 IP 未变时在「只开代理 ↔ 自建 Cisco」交接期间保留进程（15 秒宽限期）；异常退出按 `1/2/5/10/20/30` 秒退避重启，期间故障关闭并汇报大白话原因；无 Hysteria2 条目、代理关闭、服务退出或空闲退出时立即停止。
- 特权与配置隔离：每次要运行客户端前，Rust 侧核对客户端文件由 root 所有、无组或其他用户写权限、是普通文件，并核对从它到 `/` 的每一级目录由 root 所有且普通用户不可写。文件的这一版（设备、inode、大小、修改与变更时间）没验过签时，回调后台服务的 `ClientRequirement.verifiesHysteria(atPath:)` 按本服务叶证书验签，验签前后文件不变才记下并运行。后台服务在使用客户端时验签，文件被替换后下一次运行前重新验。官方客户端 v2.14.0 使用 viper 读文件，作为 `nobody` 启动。临时配置写在 `0711 root:wheel` 目录 `/Library/Application Support/AlwaysConnect-hysteria` 下 128 位随机名 `0700 nobody` 子目录中的 `0400 nobody` `config.json`。看到 `"SOCKS5 server listening"` 后即删除配置文件，进程结束删除整个子目录。启动时加 `--disable-update-check --log-format json`。
- DNS 解析与统计去重：后台服务经转发器的 `resolve_plain` 解析服务器 IPv4 并写入 `server`，`tls.sni` 保留原主机名或显式 `sni`，客户端自身不查 DNS。规则或网络变化时的同步从不等 DNS：服务器写的是域名的，在后台线程重新解析，地址变了（换网络、动态域名）才重启那个客户端。转发层用 `Routing::leg_for` 按服务器实际 IPv4 的路由归属记入 `Leg::Direct` 或 `Leg::Vpn`（不再计为 `Leg::Local`），避免面板网速重复计数；流量页通过 `Routing::upstream_proxy` 按服务器 IP 与端口范围把客户端的 UDP 连接标为「代理本身」。
- 失败原因与保存前检测：Rust 纯函数把官方客户端 JSON 日志映射为「密码不对」「证书对不上」「UDP 出不去」「服务器没回应」（忽略 `quic-go` 接收缓冲告警）。新增 XPC 方法 `startProxyProbe` / `getProxyProbeResult`（仅发给同版本后台服务，每次 XPC 调用 3 秒超时、异步轮询结果）：若已有同配置受管进程直接复用其本地 SOCKS5，否则起临时非特权客户端测试握手与规则内网站。
- 打包、卸载与恢复网络：`scripts/bundle-hysteria.sh` 校验固定版本的 SHA-256 和签名。`package-release.sh` 复查签名及构建机路径。更新清理旧的 `/Library/PrivilegedHelperTools/AlwaysConnect-hysteria`，恢复网络结束新旧位置留下的客户端进程并清理临时配置。卸载清理两处旧目录和新客户端目录。

### 70.4 验证级别
- Rust 单测（`cargo test`）：URI 全参数与拒绝用例、`Server::parse` 对旧服务的故障关闭、规则行往返、JSON 配置生成（IP 与 SNI 分离、不打密码）、日志错误映射与打码、监管状态机（启停、交接保留、退避重启）、托管未就绪故障关闭与 `Leg` 去重。
- Swift 脚本级（`list-rules-test`）：`ProxyLink` 解析（含带逗号端口跳跃）、摘要文案、内存 vault 替身存取与删除、`ProxyLink.display` 隐去密码、Cisco UDP 提示判定、旧设置解码兼容。
- 卸载与恢复网络脚本断言（`uninstall-test`、`reset-network-test`）：覆盖新二进制、运行目录与进程清理。
- CI 互通（`scripts/hysteria-interop-test.sh`，Linux job 与本机均跑）：真实官方 `hysteria` 服务端（自签证书 + `pinSHA256`、TCP/UDP ASSOCIATE、`salamander`、Linux 下 `iptables` 端口跳跃、错密码、错指纹、端口不可达）。
- CI macOS harness（root，`proxy-only-check`）：只开代理 + 受管 Hysteria2。测试进程像 App 一样按名字连：系统解析器给出本项目地址、pf 转到转发层、转发层把名字交给以 nobody 运行的受管客户端、客户端经 QUIC 到本机官方服务端，服务端用 ACL（`direct(suffix:…, *, 127.0.0.1)`、`direct(127.0.0.1)`，其余 `reject(all)`）把测试名字指到本机回显站点，字节原样回来；停止后零残留。
- 界面核对：真实设置视图与编辑窗离屏渲染（示例数据）。
- 真机待测（`docs/mac-proof-checklist.md` L19–L24）：真实网络 UDP 连通、连 Cisco 且服务器在直连名单、断线保护期间、换 Wi-Fi、带宽参数速度与常驻开销（`footprint` / CPU）。

### 70.5 合并前审查的修正（2026-11-26，用户："把你认为有必要解决的问题都解决掉"）
- 同步不等 DNS：原先每次同步都在管理器的锁里重新解析每个在跑的服务器，换网络时 DNS 一慢就卡住转发层的同步和子进程的就绪汇报。改为只比对配置，域名服务器放到后台复查（见 70.3）。cargo test 回归通过；后台复查本身没有专门用例，真机见 L22（换 Wi-Fi）。
- 一个代理一个进程：退避重试与一次同步同时为同一代理启动时，后到的那个发现已有进程就自行结束，不再留下没人管的客户端。代码修正，这个竞态没有专门用例。
- 验签改为用到时才做、文件变了重做（见 70.3）：去掉每次后台服务启动的开销，也补上"启动时验过、之后运行的是另一个文件"的空档。CI 编译 + harness；真机见 L19。
- 代理服务器自己落在用户写的网段里（例如服务器 198.51.100.7、规则写了 198.51.0.0/16）：原先服务器的连接也被路由回本机转发层、再交给同一个代理，绕圈直到"同时经代理的连接太多"，这个代理整体不可用。现在 `redirect::sync` 把写成 IPv4 地址的代理服务器（SOCKS5、HTTP、Hysteria2 一样）从要路由的网段里切出去（一个网段最多拆成 32 段，pf 重定向用同一份列表），服务器照常走分流直连名单或 Cisco。写成域名的服务器不在此列，仍由连接数上限兜底（故障关闭）。cargo test（`redirect::tests`）。
- 真机检查补成 App 视角的完整一跳（见 70.4），原先只直连了受管客户端的本地端口。CI harness（root）。


### 70.6 Hysteria2 服务器一律绕开 Cisco（2026-11-27，用户：「这个不能让我们程序处理掉吗？」「包大小能调整不？」）
- 现象（用户真机，0.4.0）：自建连接连着 Cisco 时添加 Hysteria2 代理，保存前检测「UDP 出不去」；换服务器端口仍然一样。
- 本机实测（只读与回环外的单个 UDP 包，不改网络）：到服务器的路由经 utun；隧道 MTU 1230。经隧道发 1200 字节的 QUIC 版本协商探测包（未知版本号），服务器回 35 字节的版本协商——服务器在、端口通；同样的包 1252、1280、1350、1400 字节（DF）都没有回应。官方客户端（v2.14.0）带同一条链接经隧道连接：`timeout: no recent network activity`。经隧道 TCP 和非 443 的 UDP（STUN）正常；UDP 443 到常见 QUIC 站点也没有回应。
- 结论：QUIC 的第一个包至少 1200 字节，官方客户端（quic-go）发 1252 字节（IP 1280），而网关给自建连接的隧道 MTU 是 1230（以前见过 1159）。经 Cisco 隧道 Hysteria2 无论哪个端口都连不上。包大小调不了：MTU 由网关下发；官方客户端不提供首包大小配置；就算自己编译把首包压到下限 1200（IP 1228），离 1230 只差 2 字节，网关一给 1159 照样不通。
- 做法：Hysteria2 服务器当作用户写进分流直连的条目——写成域名的进自建连接的 DNS 分流（`full:<主机>`，`resolve_plain` 走本地 DNS，应答钩子照常加直连路由），写成 IPv4 地址的作为 /32 进本地网络名单（`effectiveAllowNetworks`，与用户写的直连网段同一条路：路由经物理网卡，断线保护拦网期间同样放行）。只算启用中的 Hysteria2 代理；代理暂停时一并撤掉。名单界面上不出现。SOCKS5 / HTTP 代理服务器不变，仍按分流直连名单走（0.4.2 起也一律走本地网络，见 69.21）。
- 编辑窗：连着自建 Cisco 且服务器还没走本地网络时（新加或改了地址），「完成」先保存（不做保存前检测，那时检测必然经隧道失败），2 秒后列表检测一次；规则框下方原来的橙色「可能被挡」提示换成灰色说明（UI-DESIGN）。
- 合规：与用户在分流直连里写这个地址等价，只作用于用户自己配置的代理服务器；Cisco 官方客户端的连接不受影响（那时分流代理本就不运行）。
- 验证级别：Swift 脚本级（`list-rules`：名字变 `full:`、地址变 /32、只算启用的、暂停即撤、已保存的服务器编辑时视为已绕开）；路由与断线保护放行沿用分流直连已有的实现与实测；真机待测 L20、L21。

### 70.7 每条新连接多等约 1 秒：打开 fast open；检测量到网站回应为止（0.4.3，2026-11-27，用户：「这个hy2的延迟怎么比socks5延迟高那么多？」）
- 本机实测（用户的服务器，经家里网络）：到服务器 UDP 往返约 78 ms（版本协商探测包），客户端启动到就绪约 235 ms；但经官方客户端每开一条新连接（SOCKS5 CONNECT 到拿到回复）都要 1080–1180 ms，名字和 IP 地址一样、443 和 22 端口一样，与 DNS、端口无关。客户端配置加 `fastOpen: true` 后：CONNECT 立即返回，CONNECT 加完整 TLS 握手到 www.google.com 127–201 ms。
- 原因：不开 fast open 时客户端要等服务器回复才告诉应用"连上了"，应用在此之前不发数据；而这台服务器在连目标之前先等第一份数据（看起来是开了嗅探），只好等到超时，两边互等约 1 秒。fast open 把请求和应用的第一份数据一起发，没有这一等。
- 改动：受管客户端（含保存前检测的临时客户端）一律 `fastOpen: true`。代价：目标连不上时应用看到的是连接被关，而不是代理报的原因；规则上仍然打不开、不改走别的路。
- 检测口径：原来 SOCKS5 / HTTP 的检测量到代理回复 CONNECT 为止，Hysteria2 的检测从启动临时客户端算起（含进程启动与 QUIC 握手），两者不可比；开了 fast open 后 Hysteria2 的 CONNECT 又会立即返回、量不出网站能否打开。对可检测的网站，所有类型在 CONNECT 之后都发一个 TLS 客户端问候（带 SNI，`probe::client_hello`），等到网站的握手或告警首字节为止，8 秒没回应或被关即「代理可用，但它打不开 X：网站没有回应」；Hysteria2 的延迟只算经客户端打开网站这一段，不含临时客户端自己的启动（那是一次性的）。网站只收到这一个问候。只完成代理握手时的显示见 §69.22。

### 70.8 Hysteria2 新请求卡住时按需核对上游认证

HY-02 在来宾复现，服务端停服后，本地 SOCKS5 仍会接受新连接，首字节等到客户端自身超时。转发层只在受管 Hysteria2 的新 TCP 请求已经发出数据、首字节等待满一秒时，才对同一已解析地址、认证和 TLS 配置进行短期握手。使用已验签内置客户端的纯认证命令，跳过下载和上传，探测上限 1.8 秒。相同受管进程的并发探测共用一次结果，并短暂复用两秒。正常返回首字节、闲置以及已收到过数据的连接不会发起该探测。

仅当认证探测到期、原连接依然无应答且代理代次未变时，断开这条新请求并显示「代理没有回应（超时）」。独立握手成功时，留给原请求按服务器和应用的正常时限继续等候。探测本身不可执行时沿用原路径。受管客户端继续用原有机制恢复，全程保持故障关闭。本机回环用内置二进制验证纯认证和慢源站对照，签名来宾复测入口为 HY-02。

### 70.9 空闲后才发数据、重连时等待 SOCKS5 应答

§70.8 的一次性计时从本地 SOCKS5 已接通时开始。应用先打开连接再延后发数据，可能错过认证检查。官方客户端重连时也可能把本地 SOCKS5 CONNECT 应答留到重新认证结束。两种情形均可用满应用自己的 5 秒等待。

在受管 Hysteria2 的 SOCKS5 CONNECT 等应答期间，以及在转发第一份上行数据后等网站首字节期间，各给一秒等待。到期且原连接仍没回应时，同一客户端的并发请求共用一次短认证，期间原连接有应答即照常转发。认证超时或客户端明确报告认证步骤失败，并且当前客户端、线路和原连接仍符合条件时，结束这条请求并记录固定原因。正常空闲、服务端先发数据及已经收到网站数据的连接无需定时器或认证。实际流量始终走原代理，后续请求继续由官方客户端重新连接。

本机回环互通使用官方二进制与参考服务。旧版本两个场景均由应用等满 5 秒后放弃，修复后均在约 2.8 秒关闭。健康慢源站、暂停后恢复、TCP、UDP、错密码与错指纹均有回环对照。签名来宾及现网仍需 HY-02、L19 复核。

签名来宾一次停服探测由 curl 等满 5.04 秒，重跑通过。旧版由连接等待认证结果两秒，认证进程启动后才开始计算 1.8 秒的上游时限。本机回环在启动认证进程前增加 650 毫秒延迟，复现了调用方先放弃认证结果并一直等到应用超时。现将等待结果的上限设为三秒，覆盖进程准备、启动及回收时间。上游认证仍限时 1.8 秒。原连接先回应即继续传输，认证尚无结论时保持原连接的处理。签名来宾的同场景复测待 HY-02。

官方二进制回环复测中，延迟场景在 3.47–3.48 秒结束，健康慢源站及恢复对照通过。独立 Rust 回环中每个版本两轮，每轮 320 次正常请求。空闲 footprint、CPU 和每秒空闲唤醒的中位数改前改后均为 1536 KiB、0.0%、0；有请求时依次为 1968 → 1960 KiB、4.8% → 3.9%、2.5 → 0。这是组件样本，真机按 L19 复核。

Linux 互通测试暂停参考服务时，4 秒空闲时限可能已让旧 QUIC 会话失效。恢复服务后本地 SOCKS5 可先接受连接，第一笔请求仍可能在会话重建期间结束。测试先在 8 秒内确认经同一代理完成一次带数据的往返，再进入下一轮停服断言；故障期间的 4 秒上限和零回落断言照旧。

## 七十一、出口保护覆盖分流代理与只开代理（0.5.0，2026-11-27）

起因：0.4.x 起支持「分流代理」（SOCKS5 / HTTP / Hysteria2）与「只开代理」（Cisco 关闭），但出口保护仍只接在自建 Cisco 的隧道闸门（`alwaysconnect-gate`）上，且此前 DNS 转发器强制让出口保护排在分流代理之前。用户需求与三项产品决策（2026-11-27 确认）：
- **D1 代理优先**：受保护网站同时命中分流代理规则时，走该代理并核实该代理的出口；未命中代理时再走 Cisco（或只开代理下的本地网络）。不再因出口保护把命中的代理网站强行拉回 Cisco；分流直连仍排除受保护网站。
- **D2 只开代理下未命中代理的受保护网站（`LocalPolicy::Probe`）**：经本机转发层核实本地网络出口国家，符合才放行、不符即拦截（故障关闭）。
- **D3 开关复用**：不新增单独开关，沿用现有出口保护开关（依赖断线保护开启）；界面注明「Cisco 关闭时也保护」。
- **界面版式与输入体验**：出口保护页采用方案 C（规则表带彩色路线标签与最近核实国家/时间，拦截提示与记录均带路线名）；面板采用方案 A（出口保护置顶且 Cisco 关闭时保持高亮可用，分流直连与断线保护变灰）；编辑代理窗命中受保护网站时给出青色盾牌提示；统一美化输入框（圆角 8 浅色底框与聚焦边框）并在粘贴、失焦、提交时自动清理首尾空白与粘贴缩进/换行（不打断正常输入）。

### 71.1 路由优先级与本地受保护目标
- `core/src/dns_forwarder.rs`：取消代理域名与代理地址匹配中的 `!rules.protects_name` / `!protects_ip` 排除，使命中代理的受保护网站走代理合成池（`198.19.128.0/17`）；分流直连名单仍排除受保护网站。
- 只开代理模式（无隧道）下，未命中代理但命中出口保护的域名/IPv4 目标先由转发器经本地 DNS 解析出真实 IPv4，再分配 `198.19.128.0/17` 合成地址并登记为 `RouteVia::Local`（`Routing::answer_local_protected`），由 `pf` 锚点 `301.AlwaysConnectProxy` 重定向到本机转发层统一执行出口核实；即使没有配置任何代理，只要开启出口保护，`split_proxy::redirect::sync_with_egress` 也会维持回环路由与接收端。

### 71.2 按路线隔离的进程内门禁与缓存（Rust）
- `EgressPath`（`core/src/egress_control.rs`）：区分 `Cisco`（`"cisco"`）、`Proxy(usize)`（`"proxy:<n>"`）与 `Local`（`"local"`）。所有缓存键、观测记录（`Observation.path`）、规则状态（`GroupStatus.path` / `paths`）与拦截记录（`BlockRecord.path`）均按路线隔离，互不污染。
- 缓存与后台刷新（`core/src/egress_control/refresh.rs`）：
  - `Cisco` 路径保持 §66.31 原样（1 秒复用窗口、后台 600 ms 刷新、支持 DNS 换入口 `steer`）；
  - `Proxy` / `Local` 路径的放行结果按 `half_life` 复用（默认 2 分钟）。已核实国家不符的拦截结果短缓存 10 秒（`PROXY_BLOCK_REUSE`）。因无应答拦截的连接不复用结论，下一条连接重新核实。后台热点刷新周期 `(half_life / 2).max(30s)`，且不做 DNS 换入口（`steer` 仅限 `path.is_cisco()`）。
  - 代理配置变更、Hysteria2 节点就绪/失效、只开代理换网时，自动调用 `invalidate_path` / `invalidate_all` 作废旧判定。
- `RelayGate`（`core/src/egress_control.rs`）与 `split_proxy/relay.rs`：
  - 转发层 `serve()` 在向代理发起连接（`open_through`）或向本地目标直连之前同步调用 `routing.check_connection()`，使用 `Condvar` singleflight 去重并发探测；未通过时立刻断开，**零字节业务流量外发**（含 Hysteria2 `fastOpen: true` 路径）。
  - 转发层 `datagram()` 对所有受保护目标及 `RouteVia::Local` 无条件丢弃 UDP（禁 QUIC），浏览器自动回落 TCP 受门禁保护。
  - 只开代理模式使用 `Controller::in_process`（纯内存控制器，不创建 UNIX 闸门套接字，不启动 `alwaysconnect-gate` 子进程）。

### 71.3 经代理与本地核实出口的一次性回环桥（`OneShotBridge`）
- `core/src/egress_control/bridge.rs`：后台服务做 TLS 核实（`Sources/Helper/EgressProbe.swift`）时，`OneShotBridge` 在 `127.0.0.1:0`（CLOEXEC）开一个一次性监听，只接受一条连接并随即关闭监听，通过 macOS `libproc`（`PROC_PIDFDSOCKETINFO`，`split_proxy::owner::owns`）校验来连端口属于本后台服务 PID 后，再把字节转发到经 `Routing::open_for_probe` 打开的目标代理通道（SOCKS5 / HTTP CONNECT / 受管 Hysteria2）或本地真实 IPv4（443 端口），全程透传真实域名 SNI、系统根证书校验与 HTTP `Host`。未使用时经停止管道立刻退出，无常驻监听或句柄泄漏。
- `Sources/Helper/EgressProbe.swift`：生产构建仅在 `interface == "lo0"` 且 `connectIp == "127.0.0.1"` 时放行回环（`NWPathMonitor(requiredInterfaceType: .loopback)`），其余对 `lo0` 的请求仍拒绝。
- EGR-07 在来宾复现 trace 无应答时，4 秒的核实预算用完仍未及时断开客户端。已建立的核实通道使用 3.5 秒预算，为返回拦截结果留出时间。核实拒绝后以零 linger 关闭客户端的最后一个描述符。macOS 回环实验确认，先调用 `shutdown` 会使客户端读到 EOF，直接关闭则收到 RST。短缓存由 Rust 单测覆盖，整条路径的重置与下一条连接的放行需来宾复测。

### 71.4 后台服务与 App 接线、版本兼容
- `core/src/proxy_only.rs` / `core/src/ffi.rs` / `Sources/Helper/ProxyOnlySession.swift` / `Sources/Helper/HelperDaemon.swift`：只开代理支持接收与热更新出口保护配置，并把 `getEgressStatus`、`recheckEgressFailures`、`allowEgressCountry` 路由到活动会话（自建引擎优先，否则只开代理）。复用现有 XPC 协议，不新增 XPC 方法。`allow_country` 对 `proxy:*` 路径接受无 `peerAddress` 的观测（代理远端解析目标地址），历史无地址且非代理路径的观测仍拒收。
- `HelperDaemon.reconcileProxyOnly` 在 `proxyOnlyWanted || egressActive` 且无自建连接/Cisco 断线保护时自动拉起只开代理会话；断线保护关闭时同步停用出口保护（保持现有 `egress-drop-dependency` 契约）。
- 界面更新见 `UI-DESIGN.md`（方案 C、面板 A、顺序条、代理编辑窗盾牌提示、统一输入框与自动 trim）。目标版本 `0.5.0`（构建号 `24`）。

### 71.5 开销与验证级别
- **隔离开销对照**（Rust release 隔离基准，本机 `footprint` 与 `top -l 4 -s 2 -stats pid,cpu,idlew`，不触碰本机网络与正在运行的 App）：
  - 出口保护关闭（仅 `split_proxy::Routing` + 本地测试 SOCKS5）：`phys_footprint` 1040 KB（峰值 1056 KB），CPU 0.0%，`idlew` 0 次/秒。
  - 出口保护开启（进程内 `Controller::in_process` + `RelayGate`，经 `OneShotBridge` 完成首次 `Allow` 核实并执行 1000 次缓存命中判定后空闲）：`phys_footprint` 1136 KB（峰值 1168 KB，增量 +96 KB），CPU 0.0%，`idlew` 0 次/秒；首次本机回环探测 1.16 ms，1000 次缓存判定共 0.73 ms（约 0.73 µs/次）。
  - App 侧无新增常驻定时器或缓存；只开代理模式不启动 `alwaysconnect-gate` 子进程。完整真机 App / 后台服务三组对照需实测（`docs/mac-proof-checklist.md` L31）。
- **验证级别**：
  - Rust 单测与集成测试（`cargo test`，435 + 5 全通过）：`OneShotBridge` 一次性转发与早停（关闭写端经 `POLLHUP` 唤醒，无写已关闭管道触发 `SIGPIPE` 风险）、代理/本地缓存隔离与 `half_life` 复用、`Controller::in_process` 核实/拦截/重查/按路径批准、并发 singleflight 去重、`LocalPolicy::Block`、转发层 `RelayGate` 放行/拦截/禁 QUIC/拦截 Hysteria2 类 fast-open 代理与本地路径、DNS 代理优先与本地受保护合成地址。
  - Swift + Rust 跨语言联合测试（`scripts/egress-proxy-bridge-test.sh`）与 `EgressProbe` 生产分支守卫（`scripts/egress-peer-probe-test.sh`）：
    - 真实 Swift `EgressProbe.exchange`（`NWConnection` 走 `lo0` + `SecTrust`）↔ 真实 Rust `OneShotBridge`（`libproc` PID 校验）↔ Rust `split_proxy` SOCKS5 客户端 ↔ 本机 SOCKS5 代理 ↔ 本机 TLS `/cdn-cgi/trace` 服务器同进程联调，覆盖允许与缓存复用、错误国家拦截、重新检查恢复、无 `peerAddress` 的 `proxy:0` 国家批准与不受信任证书零 HTTP 故障关闭（该联调直接抓出并修复了 `OneShotBridge::finish` 向已关读端管道写字节引发 `SIGPIPE` 的问题）。
    - 不带 `-D EGRESS_PROBE_TEST` 编译生产版 `EgressProbe.swift`，验证 `lo0` 仅允许 `127.0.0.1`（`::1`、`127.0.0.2` 与 `nil` 均在建连前被拒）。
  - 本机构建与全套脚本/模拟套件（`scripts/build-local.sh --tests`，`FAILS=0`）：含新增的 `session-test` `proxy-only-egress-lifecycle`（验证零代理启停、断线保护联动与 `setProxyOnly(false)` 立即停止退出清理，防止退出后残留 DNS 设置）、`egress-notification`（含 `proxy:0` 无 `peerAddress` 批准与历史记录拒收）、`connections-ui`（含 `TextTrim` 全部边界用例与方案 C / 面板 A / 代理编辑窗 / 添加与详情页的实际 SwiftUI 离屏渲染目视核对）等全部检查。
  - CI macOS harness（root，`core/examples/proxy-only-check.rs`）：真实 `scutil` + `pf` 锚点 301 + 进程内出口门禁端到端核实，覆盖三条链路——SOCKS5 + 出口保护（正确国家放行、错误国家零业务连接拦截）、真实官方 Hysteria2（`fastOpen: true`）+ 出口保护、以及零代理 `RouteVia::Local`（`EgressPath::Local`，无代理配置下系统解析仍返回 `198.19.128.x` 并经 `pf` 拦住错误出口，停止后零残留）。
  - 真机待测（`docs/mac-proof-checklist.md` L27–L31）：真实代理/Hysteria2 出口放行与拦截、只开代理本地网络出口核实、Cisco 与代理并存及切换重查、面板交接与真机开销对照。
- 验证级别：cargo test（fast open 写进配置；关闭连接的网站得「网站没有回应」；问候的记录与握手长度一致、带站点名）；本机手动（`--ignored`）真实 HTTPS 站点对问候回 0x16；互通测试（官方服务端，带 fast open 的 TCP 与 UDP 往返）通过；真机待测 L26。

### 71.6 分流直连、分流代理与出口保护的规则例外（0.5.0）

- 三处复用同一规则输入框。例外与正向规则均可用域名、`full:`、`keyword:`、`regexp:`、`geosite:`、`geoip:cn` 和 IPv4 网段。`geosite:名称@!属性` 取未标记该属性的条目，正向与例外均可用。旧版配置缺少例外字段时视为空。网站清单更新后，使用这些清单的代理、直连与保护重新展开规则。
- 例外优先于同一名单的正向规则。分流直连的例外回到默认路线，自建连接时走 Cisco。代理的例外只跳过当前代理，后续代理、分流直连与默认路线照常判断。出口保护的例外只跳过本条，剩余保护仍按原有顺序匹配。
- 三处共用 Rust 匹配器。分流直连规则更新时复核已有动态路由。IPv4 例外从自己列表的显式网段路由中扣除，自动局域网与代理服务器的本地网络规则仍独立生效。域名例外用于能识别名字的匹配。系统静态网段路由和直接访问 IP 只看地址，同一 IP 上的多个网站共用静态路由。需要从静态网段排除时，用 IP 或网段例外。
- IP 例外需要地址证据。代理按域名命中且规则带 IP 例外时先查转发器上游 DNS，命中任一例外地址就跳过这条代理。分流直连用隧道 DNS 获取地址，再为符合规则的地址安装动态直连。隧道出口保护按实际目的地址判断。经代理时按转发器已知的地址判断，有任一地址仍需保护就继续核实。
- 验证级别：Rust 单测与回环模拟 DNS、代理转发选择和出口保护控制器测试覆盖匹配、配置更新、网段裁剪及旧规则。Swift 脚本断言覆盖旧配置读入、保存与发送的配置、文本清理和取反写法。四个编辑界面的离屏检查使用示例数据。真实 Cisco、代理、浏览器缓存和系统静态路由仍需按 [L32](docs/mac-proof-checklist.md) 实测。
- 本机隔离 Rust release 对照，使用示例规则完成一百万轮直连、代理和出口保护匹配后采样。改前／改后空例外／改后三处各一条例外的 `phys_footprint` 分别为 1120／1104／1136 KB，空闲 CPU 都为 0.0%，每秒唤醒都为 0。每轮三次匹配分别为 108／130／156 ns。该对照仅运行 Rust 匹配和代理地址分配，完整 App 与后台服务见 L32。

## 七十二、换网后恢复分流代理并同步检测结果

### 72.1 本地路由就绪后重连

自建连接先建立 DNS 转发与分流规则。后台服务在连接钩子完成、本地代理服务器的直连路由安装成功后启动受管 Hysteria2。代理规则在等待期间继续拒绝无法转发的请求。只开代理时以物理网卡和网关识别网络，切换后重新核对路由及服务器地址。域名服务器的受管解析器要等到本地分流应答可用才交出地址。

每次尝试从解析、启动到退避都持有同一张票。网络改变会撤销旧票，新路由就绪立即发起本次尝试。相同物理路径上的正常交接可复用已就绪的客户端；确认物理网络消失则结束旧客户端，即使回来时网关相同也重新连接。已保存的 Hysteria2 用配置标识发起检测，等待规则安装时显示「正在等代理配置生效」。相同服务器地址的两条配置各自检测承载该条流量的客户端，等待期间显示「正在等本地网络就绪」或「正在连接 Hysteria2 代理」。新编辑的配置仍可启动临时客户端验证。

验证级别为 Rust 单测及真实 Hysteria2 客户端和服务端的回环互通。覆盖等待路由、同网交接、物理网络失去后重连，以及恢复后 TCP 数据回传。真实 Wi-Fi 切换待 L33。

### 72.2 两个进程共用已保存代理的检测结果

菜单栏进程拥有检测结果。设置进程通过已有的父子私有通道订阅显示快照，点击「重新检测」把代理 ID 交给菜单栏。窗口与代理页都可见时才请求刷新，离开页面、遮住或关闭窗口即停止。编辑已有配置时展示同一份状态，改了地址或规则后的试测标为「本次编辑检测」。

每份已保存配置有一个检测标识，旧设置沿用原代理 ID。调整顺序时流量记录仍跟随原配置，改配置后旧记录失效。核心用系统单调时钟合并探测与真实流量。探测开始后确认的网站应答优先。换网前的探测回调及旧网络上已发请求的迟到回包均作废。同时点多次「重新检测」最多补做一次。TCP 收到上游首批数据、UDP 收到首个有效回包才记成功。Hysteria2 本地监听就绪只表示可以开始试连。

验证包括 Rust 乱序与配置替换回归、隔离的双进程设置窗口测试、官方 Hysteria2 回环互通。双进程用例先在设置收到菜单栏的成功状态，再从设置发起一次确定失败的检测，两端必须得到同一次失败。

同一台 Mac 上，改前与改后各运行五次 Rust release 隔离进程，装入一条 SOCKS5 规则，读取健康状态后空闲。两版 footprint 中位数均为 992 KB，三个一秒采样的 CPU 均为 0.0%，空闲唤醒均为 0 次/秒。真实 App 与后台服务的整机对照及换网见 L33。

## 七十三、连接阶段和多个代理的状态

### 73.1 面板进度与代理汇总

设置里一条代理正常、另一条连不上时，面板显示「1 个正常 · 1 个连不上」。警告和等待中的条目也分别计数，单条正常代理保留延迟。最近一分钟的转发错误标明时间范围。

菜单栏接受连接请求、开始准备引擎后显示正在连接。重连期间也展示网关应答、隧道协商完成等阶段，隧道实际就绪后才显示已连接。收到后台状态推送时使更早发出的状态查询失效，菜单栏图标与提示跟随阶段更新。断线保护的恢复按钮继续按真实保护状态工作。

隔离 Swift 回归覆盖双代理一成一败、单代理延迟、启动准备、重连协商中及最终就绪。真机面板时序见 L34。

### 73.2 认证成功后启动 DTLS

本机 0.5.0 的一次连接从点击到显示已连接约 30 秒。网关在密码请求发出 11.4 秒后答复认证成功，再过约 1 秒证书转接建立 UDP 套接字，14 秒后 OpenConnect 启动网络闸门，随后一秒显示已连接。上一轮重连也在建立 UDP 套接字后约 15 秒显示已连接。套接字建立只表示本机准备好转发。

OpenConnect 9.21 的 GnuTLS 实现在首轮 DTLS 握手时最多等待 12 秒，主循环在等待期间推迟建立网卡。原来自建连接在网卡建立前一直只允许到可信网关的 TCP 载体，首轮 UDP 握手遇到本地登录保护。上述时段没有逐包记录，公网 UDP 的影响仍需真机对照。

签名 App 经私有 XPC 通知后台当前转接套接字的四元组、物理接口和回环监听端口。后台核对当前转接身份、活跃连接和 OpenConnect 自身接受的 CSTP CONNECT 响应，双方的回环端口必须一致。只有目标是本次已信任的网关 IP 和登录端口、物理接口也一致时，NetworkGuard 才为这个源地址和源端口增加一条精确的无状态 UDP 规则。其余登录保护规则原样生效。材料不全、端口不同或旧服务继续沿原有连接流程。收到通知本身不会让界面显示已连接。

这条规则只属于当前登录保护持有者，套接字信息不持久化。建立网卡、拒绝证书、网络变更、子进程退出、断开或 App 失联都会撤销。后台独立的 15 秒截止也会撤销，撤销失败时在同一持有者和同一四元组下重试。服务重启只恢复普通登录保护。

脚本与核心验证使用回环 UDP 和替身 pfctl，核对真实源端口、两边证明到达顺序、认证前封网、错误接口或端口、只新增精确规则及过期撤销。隔离 Rust release 的已建立转接空闲对照中，改前改后各五次 footprint 中位数均为 1088 KB，CPU 均为 0.0%，每秒空闲唤醒均为 0。真实网关提速、整机开销及断线保护验收见 L34。

### 73.3 唤醒后保留当前握手并确认隧道恢复

两次旧版唤醒的转接日志记录了「网络变化时取消握手」，其中一次从创建转接到被取消落在同一秒，约 10 秒后才出现下一次尝试。全局路径通知原来关闭所有正在握手的连接，也会取消刚创建、尚未确定路径的连接。OpenConnect 9.21 的内部重试第一次等待 10 秒，此后逐次增加 10 秒。一轮误取消会推迟下一次网关尝试。另一次从唤醒到最终就绪约 83 秒，期间先恢复又掉线并重新认证。网关何时拒绝续用会话及各阶段的真实耗时需再次观测。

网络变化通知到达时，Swift 读取当前系统路径与握手自己的路径，Rust 只在两边都有不同的物理接口，或同一个已确认的单一物理接口上网关不再重叠时提前结束旧握手。路径未确定和已在当前路径上的连接继续握手。连接自己的等待、失败和原有握手超时仍负责收尾。已建立的连接使用原有的丢失路径处理。

出口保护使用 OpenConnect 的 `--script-tun`。9.21 在该模式下跳过 `attempt-reconnect` 和 `reconnect` 脚本钩子，保留原来的隧道网卡。只凭物理网络恢复和原网卡存在会过早报告已连接。后台服务从同一条 OpenConnect 输出流识别内部重试等待或新的 CSTP CONNECT，期间清除旧隧道 DNS 绑定、保持断线保护并显示重连。必须收到完整的 CSTP 协商成功，并核对当前子进程与原隧道网卡标识，才能恢复规则、DNS 与正常状态。正常的系统通知顺序不需要新轮询、额外重启或重新认证。

Rust 回归覆盖缺少连接路径时保留新握手、确认旧路径时取消、物理网恢复与真实隧道恢复的区别、被拒绝和不完整的协商、同一子进程完成协商及停止后的迟到输出。Swift 与 Rust 的转接及会话验证使用本机构建和隔离网关。真实睡眠与换网后恢复耗时、网关续会话和防漏见 L38。

同一台 Mac 各测三次 release 隔离进程。每次取三个一秒窗口，转接空闲监听时物理占用中位数为 3344 → 3280 KiB，后台服务连接到假引擎并空闲时为 2528 → 2432 KiB。两侧 CPU 均为 0.0%，累计空闲唤醒变化均为 0 次/秒（`top -stats pid,cpu,idlew,mem`）。完整 App 与真实会话开销随 L38 对照。

## 七十四、开启分流代理时的泄漏自检

断线保护规则放在 `com.apple/300.AlwaysConnect`，分流代理在 `com.apple/301.AlwaysConnectProxy` 安装回环转发与过滤规则。旧自检要求兄弟锚点的过滤规则为空。健康的分流代理也会触发此条件，导致防火墙配置、调用链和物理公网 IPv6 三项同时失去确认。

核对系统调用链时，后台从内核分别读取代理锚点的 NAT 和过滤规则，与当前转发会话安装的规则核对。PF 合并到自动表的目的地址也从该锚点读取并比对。检查保留转发目标、方向、接口、协议、监听端口、状态的接口绑定及末尾拒绝规则。仅有相同的锚点名字不足以通过。无法读取、端口或规则不符、出现未确认的其他过滤分支时，继续报告未确认并说明原因。检查前后重新取会话快照，代理切换期间的结果失效。自检只读系统状态。

「其他 VPN 与代理」一次读取进程可执行路径，只展示已知外部代理名称。忽略后台服务安装目录中随 App 提供的 Hysteria2，其他路径的同名程序仍可显示。只开代理时，本项目的 DNS 转发器占用 53 端口属于预期。

同一份 macOS pfctl 只解析输出在 0.5.1 的三项均为失败，修复后均通过。Rust 回归覆盖错端口、缺少接口绑定、外部规则及自动表读回失败。macOS PF 回环转发测试也调用同一校验函数核对内核规则。本机只读核对一个内置 Hysteria2 进程，修复后的外部 Hysteria 提示为零。用户 Mac 的已加载规则与完整界面复测见 L35。

## 七十五、配置分享：导出与导入（2026-11-28）

用户："我希望引入一个always connect的配置导入导出功能，这样能分享给其他人来直接套用我的配置 包括分流的站点白名单配置，还有代理节点之类的，还有cisco配置之类的，配置内容格式你来定，最好支持注释与说明，但是要注意隐藏个人敏感信息"。
评审中的决定（同日，均为用户原话）："导出时允许用户勾选导出哪些配置，以及敏感信息要不要导出"；"Cisco节点是公司里公用的，应该还好吧？然后注释不必多，清晰就行"；"重点应该是分流规则、直连规则、出口校验规则 这些，可以原封导出"；代理"不能搞成一行链接吗"；"代理没必要区分地址跟用户密码，合成一个就行"；"给对方的话 没必要啊"；导入"过度设计了啊，清晰让用户好理解，然后简单点的交互"、"能不能直接输入完整代理链接就行"、"得让用户能看懂导入的是啥吧？比如能主动展开后看看规则"、"代理的链接格式得说明下"。界面选定：导出 B（左边选项、右边实时显示文件），导入单栏（数量标签加开关、可展开）。评审过程与比较见 docs/config-share-plan.md，示例文件 docs/examples/share-sample.toml（全部虚构）。

### 75.1 文件
- TOML（有规范、字符串必须加引号、没有引用其他文件的语法），扩展名 `.toml`。`[file]` 写 `kind = "alwaysconnect-share"`、`format`、`app_version`、`exported`（只到日期）、`contains_secrets`。含自定义 DNS 时用格式 2，其余用格式 1。同一 `format` 只加可选字段。比 App 新的整份拒绝并提示更新。设置窗口跳过并列出不认识的键和代理类型。命令行严格校验字段，见 §89.8。
- 注释由 App 固定生成，不含任何配置值：文件头三行，每节一行。
- `[general]` 五个开关；`[cisco]` 组、选中的服务器名、`[[cisco.server]]`（name、cisco_entry、address）原样；`[split.direct]` 与每个 `[[proxy]]`、`[[egress.rule]]` 都是一对 `rules` + `exceptions`（例外为空也写），写法同规则框；带名字的直连分组写成 `[[split.direct.group]]`。出口保护的全局调优参数不导出也不导入。
- `[tunnel_dns]` 写自建连接的 `dns` 和 `rules`，详见 §八十六。
- 每个代理是一行标准链接（与「代理地址」框收的写法相同）：`socks5://用户:密码@地址:端口`、`http://…`、`hysteria2://认证@地址:端口/?sni=…&obfs=…&obfs-password=…&upmbps=…`。

### 75.2 导出
- 自建连接的 DNS 和其余五部分分别可勾，代理与出口保护可逐个勾；右边实时显示将保存的完整文本，保存的字节与显示完全相同。
- 敏感信息只有一个开关"代理的完整链接"，默认关：关时地址、账号、密码、SNI、证书指纹、ECH 在链接里写成 `{host}`、`{password}` 这类占位（花括号在链接里不能直接出现，真实值的花括号写成 `%7B`，所以不会混淆），类型、端口与其他参数照写；导出不读钥匙串。打开时读一次钥匙串 vault（最多一次授权框），文件头写明含密码。
- 关着时代理名里含这台服务器地址或用户名，文件里改叫"代理 N"并在窗口里说明。
- Cisco 账号、密码、登录证书任何时候都不导出（每个人用自己的账号；带出去等于账号外泄）。按需连接、热键、连接方式、面板暂停状态首版不导出（按需连接会自动断开 Cisco，须由使用者自己开启）。

### 75.3 导入
- 设置 → 通用 → 导入…；也接受出口保护页以前导出的 JSON 备份（只导入出口保护）。文件 ≤ 1 MB、UTF-8；代理、出口保护、Cisco 服务器各 ≤ 64，名单 ≤ 10000 条（代理 ≤ 512，与编辑框相同），超限整份拒绝；TOML 解析器有嵌套深度上限。每条规则过规则框同一套校验（`valid_rule`，网站清单已下载时还要清单里有这个名字），用不了的跳过并在窗口底部列出。
- 只加不删：已有的规则（规范化后相同）跳过；代理追加在后面，同名加"（导入）"；出口保护追加、本机重新编号、一律先暂停；Cisco 服务器按条目名或地址判断，本机没有的才加，组和选中的服务器只在本机还没设置时填上；通用开关会改现有值，默认不导入，打开后逐项改（关掉断线保护会同时关掉出口保护，与连接页一致）。
- 每个代理只有一个链接框，用代理编辑框同一个解析器（`ProxyLink.parse`）；还带 `{…}` 的链接不收。粘贴了链接的代理直接启用，与手动添加一样照常检测、照常显示状态；空着的先停用、规则照样导入，在「分流代理」里编辑时粘贴链接即可（编辑框对没有地址的代理从空白开始）。文件带完整链接时链接框预先填好。
- 写入：Rust（`core/src/config_share.rs`，`ac_share_export` / `ac_share_preview` / `ac_share_apply`）由本机配置、文件和勾选算出新的名单与新增项；Swift 写密码（与编辑框相同的 vault 条目与密码戳）、写设置，再按各页保存时的现有路径通知后台服务（放行网段、分流域名或只开代理同步、断线保护、审批提示），不加 XPC 方法。出口保护经现有的 `saveEgress` 保存；后台服务拒绝时（例如出口保护开着且连着 Cisco）其余照常导入，结果里写明出口保护没导入。
- 导入后一行结果和"撤销"：导入了出口保护时提示新规则先暂停，重新开启时需要确认出口。撤销把设置与 Cisco 服务器列表放回导入前、删掉这次写进钥匙串的代理密码、出口保护经 `saveEgress` 改回。撤销快照只在设置窗口内存里，不落盘，没有新增的系统文件或偏好键。

### 75.4 依赖、开销与验证级别
- 新依赖 `toml`（只开 parse 与 serde，链接进来的是 toml、toml_parser、toml_datetime、serde_spanned、winnow），已重跑 `scripts/make-rust-notices.sh`。
- 只在两张表单打开时运行，关上即释放；没有计时器、轮询或常驻数据，常驻路径不变，所以没有做改前改后的 footprint 对照。
- 脚本级：cargo test 14 项（隐去时文件里没有地址、账号和密码；完整链接经 Hysteria2 解析器读回各字段一致，SOCKS5 链接百分号编码；导出再解析逐项一致；只写勾选的部分；泄露地址的代理名改名；转义；示例文件可读；整份拒绝的各种情形含嵌套深度；单项跳过不整份失败；已有内容标记；只加不删；导入两次不重复；旧出口保护备份；同名编号）。
- 脚本级整环（`scripts/config-share-test.sh`，进 local-checks）：App 自己的导出、导入、写入和撤销代码加 Rust 核，独立的设置域、内存里的钥匙串替身、记录调用的后台服务替身，32 项：隐去时不读钥匙串、文件里没有地址账号密码、规则和例外一条不少；完整链接经代理编辑框的解析器读回账号密码一致；导入保留本机原有内容再追加，粘贴链接的代理启用且密码只进钥匙串，空着的停用并显示"还没填链接"，出口保护追加后暂停，Cisco 只补缺的服务器和空着的组，勾了的开关才改，后台服务按各页的路径收到通知；再导入一次不重复；撤销后设置、服务器列表和这次写的密码都回到导入前；后台服务拒绝出口保护时其余照常并写明；导入关掉断线保护时一并关掉出口保护并通知；旧出口保护备份可读。把撤销删密码、关断线保护连带关出口保护两处故意改坏，对应两项报 FAIL。
- 本机演练（只在本机跑，不进仓库，不打印内容）：把本机真实设置复制到独立设置域，隐去导出后核对文件里没有任何代理地址、账号、SNI 和 Cisco 账号，规则与例外一条不少、读回无跳过；导入到空设置后直连名单、代理（全部停用、规则一致）、出口保护（全部暂停）、Cisco 服务器与组都齐。演练用的设置副本已删除。
- 本机构建：build-local 通过；导出、导入两张表单用示例数据离屏渲染核对，链接框的三种状态（读出、读不出并禁止导入、等待填写）显示正确（不读真实钥匙串和设置）。
- 需实测（mac-proof L36）：两台 Mac 或两个用户之间导出、导入、粘贴链接后代理能用、撤销、出口保护先暂停后打开时的出口确认、连着 Cisco 时出口保护被拒的提示。

## 七十六、从出口拦截提示添加域名例外

出口国家走错时，设置 → 出口保护的规则行与详情提示都提供「加入例外…」。确认后把观测中的有效主机名规范化为 `full:host.example`，追加到提示所属规则的「例外」。只有该名字跳过这条规则，同级域名、子域名、同 IP 的其他名字和其他保护规则继续匹配。提示只有 IP 或缺少网站名时不显示这个操作。

以保存时的设置为基线，复用 `saveEgress` 及后台的配置更新接口。已有相同条目时不重复写入，规则已停用、列表已满或后台拒绝时显示错误。后台确认后保存并刷新，现有连接无需重连。可从规则的「例外」删除该条目，规则列表的成功提示也提供「撤销」。

验证级别：`scripts/connections-ui-test.sh` 覆盖精确匹配、重叠规则、重复添加、未收到保存确认和隔离设置回读，使用虚构站点离屏检查界面。真实网关及浏览器重新请求见 L37。

## 七十七、降低出口闸门读包开销

出口闸门使用固定大小的描述符数组等候事件。macOS 的 utun 控制套接字直接用非阻塞方式读取下一包，省掉批内每包的就绪检查，写入方式保持原样。每批仍最多处理 64 包，出口判断、超时和控制消息处理沿用现有顺序。

Apple Silicon 回环对照各四轮取中位数，每轮处理 262,144 个数据报，每批预排队 8 包，读端 CPU 时间约 264 → 118 ms。真实 utun 的资源开销与重连验证见 L39。


## 七十八、直连路由的真实下一跳与所有权

一次真机只读对账中，574 条普通台账行里有 28 条主机路由的内核下一跳与台账不同。抽查 12 条的实际查询均显示同一物理接口、不同网关。另有 177 条未确认意图，不能据此认领内核路由。截图中的默认隧道、DNS、防火墙和公网 IPv6 检查通过。此证据定位到直连路由偏差；没有逐条记录能确定当时每次写入或变更来自哪个进程。

Darwin 的 `route` 在路由套接字写入报错时可以打印错误并以 0 退出。原实现丢弃输出，会将失败的独占添加记为自己拥有，也可能过早把切换目标记为新网关。后台现在检查数字模式下与该操作、目标和网关相符的完整成功回执。添加冲突后只借用内核中已匹配目标、网关及所需接口的可用路由；借用不授予修改或删除权限。

换网时，后台在修改前重新核对每条路由的旧签名，每批最多 32 条先写意图，修改后从内核读回目标、网关与接口才完成记账。读回不明时保留未确认意图。服务重启沿用原有保守恢复规则。恢复工具也会读回删除结果，单有成功退出码不能清掉台账。

正常运行期间复用已有路由通知与慢速恢复检查。相关 IPv4 网关路由有变化时合并事件检查，最多每分钟一次，无新常驻定时器。发现偏差先撤受影响地址的动态放行，按当前规则重建缺失项或切换已确认归属的路由。无法确认归属的冲突保留给原所有者，受影响地址沿用独占重试，基础断线保护保持。自检仍然只读，并保留仍需安装的目标；失败可区分缺少路由、网关不同、接口不同、路由不可用及无法完整读取。

Rust 隔离回归覆盖零退出码错误回执、换网部分失败和读回、错误网关期间撤销动态放行、冲突消失后自动恢复。macOS CI 在测试路由上核对真实重复添加和借用清理。750 条匹配主机路由的隔离 release 对照（三轮中位数），自检计算从 88.9 ms 降至 0.11 ms；检查后空闲 footprint 为 1376／1360 KB，CPU 均为 0.0%，空闲唤醒均为 0 次/秒。整机换网验收见 L40。

## 七十九、Intel Mac：两份包（2026-12-01）

用户要求（2026-12-01）："继续推进吧，支持intel芯片"，"采用发两份包的方案"。给身边用 Intel Mac 的人用；维护者手上没有 Intel Mac，真机验收由使用者帮忙做（mac-proof N1–N6）。此前（2026-11-07）的"只发 arm64"决定由此作废。

### 79.1 为什么是两份包，不是通用二进制
- 同一版本发 `AlwaysConnect-<版本>-macos-arm64.zip` 和 `-macos-x86_64.zip`，各带 `.sha256`，共用一份第三方源码包。
- install.sh 按硬件选包（`hw.optional.arm64`，Rosetta 下的 shell 也选 arm64；§35.2），已发布的旧版一键更新也按 `-macos-<架构>.zip` 后缀挑包，所以 Apple Silicon 用户不受影响，Intel 用户第一次用一行命令安装就拿到 x86_64 包。脚本级断言：scripts/install-test.sh 本来就覆盖两种架构的选包。
- 通用二进制要把 openconnect 和 13 个动态库逐个合并双架构再签名，而两边的 Homebrew 来源不同，合并后任何一边出错都难定位；只发通用包时旧版更新还找不到 `-macos-arm64.zip`。两份包各在本架构的 runner 上原生构建、原生跑测试。

### 79.2 Intel 版 openconnect（scripts/install-openconnect.sh）
- 自包含不变（§27.3）：仍由 bundle-openconnect.sh 从构建机的 Homebrew openconnect 打包，root 只运行安装到 PrivilegedHelperTools 的那份。
- Homebrew 对 Intel 已降为最低支持级（Tier 3，2026 年 9 月起不再出 Intel bottle）。2026-12-01 CI 实测（macos-15-intel runner）：runner 镜像里的配方数据把 gnutls 3.8.13_2、p11-kit 0.26.5、libunistring 1.4.2 当作当前版本，都有 Intel bottle（sonoma），一分钟装完；同时 arm64 是 gnutls 3.8.14、p11-kit 0.26.6、libunistring 1.5。先 `brew update` 再装则拿到新版本，它们没有 Intel bottle，源码编又要先从源码编 Python、CMake 等编译工具，Homebrew 直接拒绝（同日实测）。
- 0.7.8 的 Intel 打包两次在安装依赖时超时。`HOMEBREW_NO_AUTO_UPDATE=1` 仍会使用滚动的 Homebrew API 数据。配方把 gnutls、p11-kit 和 libunistring 升级到缺少 Intel bottle 的版本，并引入一批源码构建依赖。主线 CI 成功使用了此前构建的 OpenConnect 缓存，当时没有走发布的依赖安装路径。附注标签保留，双架构发布顺延到 0.7.9。[发布记录](https://github.com/weiazm/always-connect/actions/runs/48925501585)
- 0.7.9 起，Intel CI 和发布固定使用 Homebrew core 的同一提交 `2881ed801408e20236ebd2d883ac7eaca3769485`，关闭 API 配方和自动更新。该提交的 Intel 预编译依赖版本与 0.7.7 一致。安装要求预编译包，随后核对所有运行依赖的已装版本和 bottle 来源。生成 `SOURCES` 时沿用同一份配方数据，源码包覆盖两种架构。
- Intel 的 gnutls 等组件仍可能比 Apple Silicon 版本旧。更新 Intel 依赖时应同时核对可用的 Intel bottle、签名包运行情况和源码清单。如果 Homebrew 停止提供这些 bottle，后续需从固定版本源码构建 Intel 组件。
- 最低系统：openconnect 与动态库的 minos 不高于 15.0（Intel bottle 为 14.0、源码编为 15.0），与"自建连接 macOS 15+"一致；App、后台服务、闸门和 Hysteria2（官方 amd64 版，哈希固定，§七十）不高于 13.0，Cisco 模式仍是 macOS 13+。scripts/check-app-bundle.sh 逐个 Mach-O 核对架构与 minos，并在能运行该架构时确认 openconnect 仍是 GnuTLS 且带 DTLS。
- 已知期限：Homebrew 已不再出 Intel bottle（见上）；GitHub 最后一种 Intel runner（macos-15-intel）预计 2027 年下线。之后 Intel 包要在 Apple Silicon runner 上交叉编译、Rosetta 下测试。

### 79.3 CI 与发布
- ci.yml 新增 `macos-intel`（macos-15-intel runner，发布闸门必需）：x86_64 原生 `cargo test`（含 §66 闸门读套接字表的偏移测试），build-local.sh --tests 整套本机断言，check-app-bundle.sh，打包的 openconnect 经证书转接对模拟网关登录（relay-test），真实 pf（DNS UID 屏障、回环连接保持）与经打包的 x86_64 Hysteria2 的代理重定向。0.7.9 起，CI 安装与发布相同版本的预编译依赖并重新打包。package-release.sh 拒绝使用已打包的 CI 缓存。
- release.yml：`package-intel` job 在 Intel runner 上用同一发布身份（scripts/release-keychain.sh，两边同一套命令）构建签名 x86_64 包、verify-release.sh 核对后作为 artifact 交给 publish；publish 先取回 Intel 包，构建 arm64 包时把两份 openconnect SOURCES 合并（scripts/fetch-third-party-sources.sh 接受多份清单），只出一份第三方源码包（§34.2）；然后对两份包一起核对：固定证书、版本、架构、独立库，并要求每份包 SOURCES 的每一行都在源码包的清单里，有一行没覆盖就停止发布。release-ci.py 要求五个附件齐全才上传，缺任一架构即停止（release-ci-test.py 覆盖）。
- 2026-12-02 首次实跑：v0.6.5 标签的 Release 在 package-intel 的"导入发布身份"一步失败，`scripts/release-keychain.sh` 提交时没有执行权限（Permission denied），这一步只在打标签时运行，PR 的 CI 碰不到。没有任何包发出，v0.6.5 标签按 §47 不改不删、不再发布，修正后发 0.6.6。补上：macos job 新增 `scripts/release-keychain-test.sh`，用一次性身份在 CI 里实跑导入、签名、删除（不用发布秘密）；release-ci-test.py 检查 scripts/ 与 core/scripts/ 下带 shebang 的 .sh 都可执行。
- 2026-12-02 v0.6.6：Intel 包已签名打包，但 package-intel 下载第三方源码时，Intel runner 两次都解析不了 openconnect 源码站点的域名（`Could not resolve host`，同时本机与 arm64 runner 可访问），没有包发出。Intel job 本来不必生成源码包：改为 `ALWAYSCONNECT_SOURCES_ELSEWHERE=1` 时 package-release.sh 不生成、verify-release.sh 不核对源码包，只核对程序本身；唯一的源码包由 publish job 按两份 SOURCES 合并生成并核对覆盖。v0.6.6 标签同样不再发布，发 0.6.7。
- 2026-12-02 v0.6.7：Intel 包签名、打包、核对全部通过，交给 publish 时 upload-artifact 报"找不到文件"：它默认跳过隐藏路径，而包在 `.local-build` 下。改为先拷到 `$RUNNER_TEMP/intel-package` 再上传。v0.6.7 标签不再发布，发 0.6.8。publish job 余下各步（取回 Intel 包、从 zip 读 SOURCES、合并源码包、双包核对、五个附件上传）的脚本已在本机或单元测试里各自跑过，整条流程仍只在打标签时实跑。
- 2026-12-02 v0.6.8：Intel job 通过；publish job 在下载 openconnect 源码时同样解析不了 www.infradead.org。查明是该域名的 DNSSEC 签名过期（公共校验解析器返回 SERVFAIL，"Signature Expired"；关掉校验能解析到地址），GitHub runner 用的是校验解析器。v0.6.6 那次也是这个原因，不是 Intel runner 特有。改法：publish job 先取上一个正式版的第三方源码包解开备用，fetch-third-party-sources.sh 只在上游下载失败、且备用副本与清单里的 SHA-256 一致时才用它（`ALWAYSCONNECT_SOURCES_CACHE`）；清单没有校验值的条目不用备用副本。本机脚本级验证：所有源码地址改成不可解析时，用 v0.6.4 的源码包补齐全部 14 项并通过；改错 openconnect 的校验值时拒绝使用副本。v0.6.8 标签不再发布，发 0.6.9。
- 代价：每个 PR 多一台 Intel runner，整套本机断言在 Intel 上 23–40 分钟（runner 快慢不一，编译 8–14 分钟），是 CI 里最慢的 job，PR 的 CI 总时长随之变长；openconnect 安装约 1 分钟，缓存命中时跳过。发版多等一个 Intel job。

### 79.5 Swift 调 Rust 的 Bool 与窄整数（2026-12-01，Intel CI 发现）
- 现象：macos-intel 上登录网关准备的"服务器在超时后才回 TLS"用例稳定失败，应为"超时"却报"暂时无法验证"。临时诊断任务在 Apple Silicon 的 macOS 15.8 与 Intel 的 macOS 15.7 上各跑三次：两边 Swift 都在 2 秒处以"已超时"结束，只有 Intel 上 Rust 收到的是"未超时"。
- 原因：Swift 用 `@_silgen_name` 声明 Rust 函数，调用走 Swift 自己的约定，Bool 以 `i1` 传、不做零扩展；Rust 的 `extern "C"` 按 C 约定把 `bool`/`u8`/`u16` 参数标成"调用方已扩展"（LLVM `zeroext`）。两边对寄存器高位的假设不一致，Apple Silicon 上碰巧没出错，Intel 上读错。受影响的是 33 个 Rust 接口和 1 个系统 C 函数（DHCPInfoGetOptionData 的 UInt8），包括断线保护的封网与登录放行（ac_guard_apply、ac_guard_login）、停止连接（ac_oc_stop）、断线保护开关、证书转接的方向标志等。返回值和经指针传的 Bool 不受影响（Rust 返回已扩展的值；内存布局两边一致）。
- 修法：这类参数在边界上一律按 32 位整数传（Swift `UInt32`/`Int32`，Rust `u32`/`i32`，进函数第一行转回 `bool`/`u16`）。Swift 侧保留原名、原签名的包装函数，调用处不变；Rust 内部和测试的调用同步改。新增 `scripts/ffi-abi-check.py`（CI 的 rust-linux 与 local-checks 都跑）：任何 `@_silgen_name` 声明或被 Swift 声明的 Rust `extern "C" fn` 再出现 Bool 或 8/16 位整数参数就失败。对旧代码做的反向对照能报出原来的问题声明。
- 开销：每次调用多一个可内联的 Swift 包装和一次整数转换，不分配内存、不加计时器；真机开销对照未做，归入 N6。
- 同批：进程清扫用例在 Intel 构建机上 0.5 秒内还没执行到 `exec`，改为最多等 5 秒。另外 macos-intel 是 CI 里唯一跑在 macOS 15 上的 job（其余 macOS job 是 macOS 26），兼顾了 macOS 15 的回归。

### 79.4 验证级别
- CI 编译与 harness：见 79.3，以 PR #32 的 CI 结果为准。
- 发布流程（package-intel、双包核对、五个附件）只有打标签发版时才实跑；脚本级断言只覆盖 release-ci.py 的附件规则。
- 脚本级断言：ffi-abi-check.py（静态）；Swift→Rust 边界修正由 macos-intel 的整套本机断言在 Intel 上覆盖，Apple Silicon 由原有 job 覆盖。
- 需实测（Intel 真机，mac-proof N1–N6）：一行命令安装与选包、后台服务安装与更新、两种连法的真实连接、断线保护与恢复、出口闸门与代理、一键更新。

## 八十、无主直连路由、换网后的自愈与断开后的重连（0.6.4，2026-12-02）

用户在一次换网后遇到三件事：面板出现「部分直连路由安装失败」和「直连网站…暂时不可达」；Hysteria2 一直停在「正在等本地网络就绪」；断开后几次重连都报 "the engine did not start"，最后重启电脑才恢复。用户要求：「把问题都弄清楚，然后给出比较彻底的修复方案，必要的话做一些架构上的重构优化，避免再次出现这类问题」。2026-12-02 用户在问答卡里选择了全量方案。

### 80.1 后台服务日志里的故障链

- **更新服务会留下无主路由。** 每次更新后台服务后，日志都有一行 `direct routes at start: pending N`，最近六次的 N 分别是 163、260、231、211、285、468。
  - 原因是断开时每删一条路由都要重读一次整张路由表（§78 的所有权核对），468 条大约需要 14 秒。
  - 删除前，程序一次性为全部路由写下退休意图。
  - 更新流程在断开后约 10 秒结束旧服务，而 SIGTERM 处理会立即退出。
  - 新服务按 §26.5 的规则不会重放已经用掉的意图，所以这些路由一直留到重启。
- **同一个网络上看不出问题。** 新会话的独占添加遇到一条完全相同的路由，按 §78 借用，不报错。
- **换网后问题暴露。** 借来的路由在换网时只是不再跟踪，内核里仍然指向旧网络的下一跳。新的独占添加因此一直返回 `File exists`。
- **失败形成自激循环。** 内核会把每个路由请求（包括失败的）回显给所有路由套接字。引擎的网络监视把失败的回显当成网络变化，立即重试直连网段（网段没有退避），重试再次被拒绝。70 分钟里出现了约 1.95 万条相同错误，约每秒 4.7 条，每条都推给 App。
- **代理被不相关的错误挡住。** 代理是否就绪原本要求「直连网段全部装好」，一个装不上的网段就让 Hysteria2 一直等待。
- **面板和体检归错了类。** 面板与体检只显示一条错误，路由错误被当成防火墙未确认。
- **断开后重连起不来。**
  - 断开时清理 477 条路由用了 14 秒。
  - 新连接在旧引擎上登记的「已停止」通知，如果在旧引擎已经结束后才送达，就会被丢弃，只能等 20 秒兜底。
  - App 的登录看门只等 15 秒就重新开始，这一步又作废了正在等待的启动。
- **断线保护本身正常。** 这期间防火墙规则与断线保护都正常。

### 80.2 路由归属：同一张快照、按组记账、接管搁浅路由（Rust `direct_routes`）

- **按组处理。** 添加、切换网关和删除都按 32 条一组：先写这一组的意图，整组只读一次路由表，再写回日志。进程在中途被结束时，最多留下一组用掉的意图。删除时的退休意图也按组写。
- **四种归属。** 一条路由只会是以下之一：自己装的、借来的（完全相同，只用不改）、搁浅的、别人的（不碰，地址等待重试）。
- **搁浅路由的定义。** 挂在物理网卡（en*）上的静态网关路由，其下一跳不在任何已接入的网络里。这种路由对谁都不起作用。
- **何时接管搁浅路由。** 只有当新网关本身就在已接入的网络里时才接管：先有意图记录，再执行 `route change`，读回确认后算作自己的，断开时随会话删除。换网途中所有路由看起来都不通，这时一律不接管。隧道网卡上的路由、拒绝或黑洞路由、动态路由和含义不明的条目都不接管。
- **服务重启与恢复工具。** 日志中留下的意图，如果内核里对应路由仍带着当时记录的下一跳并且已经搁浅，就删除并读回确认。这类路由是我们自己留下的，而且已经不通，删除不会影响别人。其余意图保持 §26.5 的保守规则。
- **核对网关时认得搁浅的自有路由。** 切换网关和删除时的所有权核对，也认可下一跳已失效、但仍是自己签名的路由。

### 80.3 引擎：失败不扩散（Rust `oc_engine`、`route_watch`、`network_check`）

- **路由监视忽略被拒绝的请求。** 带 `rtm_errno` 的回显不算变化。如果一批回显全部是被拒绝的请求，就继续等待，不唤醒引擎。
- **主机地址与网段走同一条对账路径。** 两者共用 `converge_routes`（撤掉不再需要的，再安装该装且已到时间的），也共用同一种退避 `RetryBook`：第一次失败后等 1 秒，之后每次翻倍，最长 30 秒。撤销未确认时不做新的添加。
- **代理就绪只看三件事。** 物理路径、连接钩子，以及换到当前路由器的切换是否完成。直连网段的冲突不再挡住代理，代理服务器地址仍由其解析器逐个确认（§72.1）。
- **两类错误分开存放。** 直连路由的问题放在 `route_error`，与防火墙的 `pf_error` 分开。面板仍只显示一行，防火墙问题优先。体检里「防火墙配置一致」只看防火墙；「直连路由」一项单独列出仍指向之前网络网关的条数，并附上后台服务给出的原因。
- **状态没变就不重复上报。** 状态和文字都相同的报告只交给后台服务一次。
- **迟到的停止请求立即答复。** 引擎已经结束后才收到的停止请求会马上得到回复。

### 80.4 外壳（Swift）

- **退出前先收尾。** 后台服务收到 SIGTERM 时，如果有连接正在断开，最多等 10 秒让它收尾后再退出，仍在 launchd 的 20 秒之内。正在运行的连接保持原来的处理方式（子进程收到 SIGHUP，会话保留）。
- **替换等待短于 App 的看门。** 替换连接等待旧连接的兜底时间从 20 秒降到 12 秒，低于 App 的 15 秒登录看门。

### 80.5 验证级别与开销

- **Rust 单测**（cargo test，474 项全过）：
  - 搁浅路由在换网途中不接管；新网关可达后接管，且不碰隧道路由、可达路由和动态路由；随会话删除。
  - 100 条路由的切换只读 8 次路由表（每组一次核对、一次读回），删除最多 5 次，同一时刻最多 32 条退休意图。
  - 重启只删除自己留下的搁浅路由。
  - 失败回显不算变化。
  - 网段在退避期内不发命令。
  - 冲突网段不挡住代理。
  - 状态去重。
  - 迟到的停止请求立即答复。
  - 体检能指出搁浅路由。
- **macOS CI**：`proxy-redirect-check` 以 root 在 runner 的真实路由表上造一条搁浅的 TEST-NET 主机路由，验证独占添加被拒绝、接管后指向真实路由器、随会话删除。
- **会话模拟**（2026-12-22 补，§108.15）：`session-test.sh update-after-disconnect` 在 openconnect 还没退出时停掉后台服务，核对服务先撤掉自己的直连路由才结束。去掉 80.4 的等待，这一条失败。
- **本机检查**：`build-local.sh --tests`、Cisco 引擎和证书转接 harness 全部通过。
- **开销**：在同一台 Mac 上做隔离的 release 对照。路由表读取用真实的 netstat 子进程，477 条路由，三轮取中位数：

  | 操作 | 改动前 | 改动后 |
  | --- | --- | --- |
  | 切换网关 | 9043 ms，读路由表 492 次 | 824 ms，30 次 |
  | 全部删除 | 8923 ms，477 次 | 547 ms，15 次 |

  完成后空闲时，测试进程的 footprint 为 3280 / 3328 KB（测试二进制本身较大），CPU 均为 0.0%，空闲唤醒均为 0 次/秒。常驻路径没有新增线程或定时器。
- **整机实测**：需用户在场（换网、断开后立即重连、更新服务），见 L41。

## 八十一、关键路径以内核实际选用的路由为准，并能自愈（0.6.10，2026-12-02）

用户在 0.6.3 下又遇到一次断网。电脑在一个网络合盖，到另一个网络唤醒。VPN 登录成功，但隧道建立后，VPN 网关和 Hysteria2 服务器都不再回包：转接统计显示发出 1384 个包，只收到 1 个。之后断开、重连，握手连续 4 次超时。用户退出 App、Wi-Fi 重新连上之后才恢复。旧版不记录路由明细，事后无法确定是哪一条路由挡住了路径。用户的要求是：「咱们能不能不要头痛医头脚痛医脚啊，别case by case的打补丁……有没有彻底解决的办法」。2026-12-02 用户选定分两步做：本节是第一步；第二步把路由统一交给 Rust 单一写入方，另开 PR，需要真机验收。

### 81.1 为什么逐类补洞不够

物理网卡上的路由由三方写入：连接脚本负责默认路由和网关主机路由，Rust DirectRoutes 负责直连地址与网段，恢复脚本负责清理。三方各自记账。每条路由都绑定在某个网络的下一跳上，换网时要逐条追；只要漏掉一条，就会一直保留到重启或 Wi-Fi 重连。§七十八和 §八十 补上了「借用」和「升级中断」这两类来源，但只要还有没想到的来源，同样的问题就会再出现。另外，没有任何一步核对过最终结果，也就是路径到底通不通。

### 81.2 只看会话依赖的目标走哪条路由（Rust `route_health`）

- **关键目标**：VPN 网关（登录网关、防火墙里的网关、证书转接的网关地址）、物理网络的 DNS 服务器、以地址形式写入的代理服务器（本地网络名单里的 /32）。
- **怎么判断**：对每个关键目标，按内核实际会选用的路由来判断，也就是最长的非作用域前缀，包括默认路由，不论这条路由是谁写的。挂在物理网卡上、下一跳不在任何已接入网络里的静态网关路由视为失效。
- **怎么修**：
  - 默认路由，以及 VPN 网关的主机路由：改指当前路由器，且只在当前路由器本身位于已接入网络时才改。
  - 我们记过账的路由：交给日志里的读回重指（§78、§80）处理。
  - 其他失效路由：删除，让目标回落到仍然有效的路由上。
  - 与关键目标无关的失效路由：只计数，不改动。
- **何时运行**：
  - 换网时；
  - 每次重试前，最多每 10 秒一次；
  - 断开后。断开就意味着本地网络必须可用，DNS 和默认路由前面不能挡着失效路由。
- **代价**：每次读一次路由表。在本机 189 行的路由表上，单次检查的中位数约 12 ms。

### 81.3 结果自检和自动清理

- **触发条件**：连续两次尝试在连接钩子之前就结束。
- **探测方法**：后台服务发起一次绑定物理网卡的 TCP 连接，连到 VPN 网关的登录端口，超时 3 秒，在单独的线程里运行。
- **连不上**：修掉物理网卡上所有失效的静态路由，最多每分钟一次，不改动防火墙。效果等同于自动关开一次 Wi-Fi，断线保护照常生效。
- **连得上**：在日志里记下「失败不是本机路由造成的」。

### 81.4 日志与隐私

每次检查最多写一行日志，只写角色与数量，例如「VPN 网关 0 通、1 条挂在失效下一跳上」「另有 2 条无关的失效路由（未改）」，以及修复成功和未成功的条数，不写任何地址。探测结果只在发生变化时记录。

### 81.5 验证级别与开销

- **Rust 单测**（cargo test，479 项全过）：
  - 最长前缀判定（含默认路由）；
  - 失效判定（隧道路由、动态路由、拒绝路由、含义不明的条目都不算失效；没有任何网络时不下结论）；
  - 关键目标前方的失效路由按归属分别改指、交给日志或删除；
  - 无关的失效路由只计数；
  - 引擎在换网时修复默认路由、网关路由和挡在 DNS 前面的网段；
  - 探测不通时清理全部失效路由，过期的探测结果被忽略，每分钟最多清理一次；
  - 探测本身对监听端口、已关闭端口和不存在的网卡的结果正确。
- **本机检查**：`build-local.sh --tests`、Cisco 引擎和证书转接 harness 全部通过。
- **开销**：空闲时不变，没有新增常驻线程或定时器；只在上述事件发生时读一次路由表。
- **整机实测**：需要用户在场，见 L42。
## 八十二、加快 CI 与发布（2026-12-02）

用户提出：「现在这个CI流程 执行太慢了，而且最近也做了支持intel平台的改造，尤其是intel的流水线，这里能优化下吗？ 能不能精简一下 或者 提高并行度， 加速CI与发布流程啊」。

### 82.1 慢在哪里（2026-12-02 的几次 run）

- **单个 PR 的 CI。** 时长由 macos-intel 决定，约 23 分钟；其余四个 job 是 2–9 分钟。macos-intel 里的「构建 x86_64 App 并跑全部本机检查」一步就占了 18.4 分钟：编译约 5 分钟，50 项本机检查在 4 核的 Intel runner 上一项接一项串行，共 13.5 分钟。其中大头是各检查自带的 Swift harness 编译，比如 geo-update 136 秒、connections-ui 110 秒、session 69 秒。
- **合并以后。** 每次合并，main 的 push 又把五个 job 原样重跑一遍，又是约 23 分钟。这份代码在 PR 上刚刚全绿过，发布闸门（§47.4）也已经承认 PR 的结果。重跑占用的是共享的 macOS runner，会让别的 PR 排队，甚至排到被取消（§80 的 PR 有两次 job 没分到 runner 就被取消）。
- **发版。** arm64 包要等 Intel 包打完才开始打，原因只是要用 Intel 包的 SOURCES 清单一起做源码包。两次打包是串行的。

### 82.2 改法

- **本机检查并行跑（scripts/local-checks.sh）。**
  - 每项检查改为一个具名函数。互不冲突的检查（各自用 mktemp 目录、没有固定端口、不测时长）交给 `xargs -P` 并行跑，工作进程数等于 CPU 核数，最多 6 个。
  - 用到固定端口或固定 /tmp 路径的检查，以及测等待时长的检查，在并行部分结束后按原顺序串行跑，让它们在空闲的机器上运行。前者包括：模拟网关 4444、证书转接 4463/4464、`/tmp/ac-pf.conf`、导出的 vpnc-script；后者包括：进程清扫、会话生命周期、手机批准等待。
  - 输出仍按原顺序打印，断言一条未改。`ALWAYSCONNECT_CHECK_JOBS=1` 恢复完全串行。
  - macos-intel 的这一步超时从 55 分钟降到 45 分钟。
- **合并后 main 不重跑同一份代码（ci.yml 新增 reuse job）。**
  - 只在 push 时运行：用 release-ci.py 与发布闸门共用的同一判断 `passed_on_pull_request` 检查。条件是：这次 push 是某个 PR 合进 main 的结果，PR 的头已经包含当时的 main，树完全相同，并且该 PR 的 CI 五个必需 job 全部成功。满足则输出 `skip=true`，五个 job 都跳过。
  - 判断不出、API 出错或条件不满足时照常全跑（`!cancelled()` 保证 reuse 失败也不挡 CI）。PR 和手动触发总是全跑。
  - 新增 `workflow_dispatch`，需要时可以手动对 main 跑整套 CI。
- **发版两份包并行打（release.yml）。**
  - 新增 `package-arm64` job，与 `package-intel` 同时打包、签名并各自核对。两者都设 `ALWAYSCONNECT_SOURCES_ELSEWHERE=1`，源码包留到最后统一做。
  - `publish` 不再编译、不再签名：取回两份包，用新的 `scripts/package-sources.sh` 按两份 SOURCES 清单做一个源码包，再对两份包和源码包一起核对，然后上传。
  - `publish` 从 2026-12-23 起用 Intel runner（维护者同意：「改」）。发 v0.7.25 时它等 Apple Silicon runner 等了约一小时，Intel 的几分钟就有。这一步在 Intel 上启动不了 arm64 的 openconnect 和代理程序，这项检查由 `package-arm64` 在 Apple Silicon 上做，其余核对不变。`package-arm64` 仍要等 Apple Silicon。验证级别：在 Intel runner 上用 v0.7.25 的两份包跑过做源码包和核对两步，2 分 20 秒通过；上传要到下次发版才走到。
  - package-release.sh 本机打包时也调用同一个 package-sources.sh，源码包的做法只保留一份实现。

### 82.3 验证级别与效果

- **本机（Apple Silicon，10 核，同一份构建产物）**：local-checks 串行 324 秒，并行 132 秒（6 个工作进程）。两次输出的 PASS 行逐行相同、顺序相同，FAILS=0。
- **脚本级**：
  - release-ci-test.py 新增两项：只有同一份代码、PR 头已包含 main、目标是 main、五个 job 全部成功时才判定跳过，缺 job 或有 job 被跳过都不算；ci.yml 的五个必需 job 都依赖 reuse，并且只在不跳过时运行。
  - package-sources.sh 的参数检查。
  - 两个 workflow 能正确解析，job 依赖正确。
- **CI 实跑（2026-12-02）**：
  - **PR 的 CI**：本节所在 PR 的 macos-intel 先后两次用了 14.1 分钟和 11.4 分钟，改动前约 23 分钟。其中本机检查一步由 4 个工作进程完成，用时 312 秒，改动前串行 13.5 分钟。整套 CI 由 macos-intel 决定，目前约 11–14 分钟。
  - **合并后的 main**：PR #38 合并后，main 的 CI 只跑了 reuse，五个必需 job 全部跳过，判定的是同一份代码已在 PR 上全绿，整次运行约半分钟；改动前约 23 分钟，还要占用 macOS runner。
  - **发版**：v0.6.10 首次按新流程发版。package-intel（5 分 42 秒）与 package-arm64（3 分 43 秒）同时进行，publish 用了 1 分钟，从标签到公开共 7 分 8 秒。上一次 v0.6.9 用旧流程，共约 18 分钟。两份包发出后，在本机用 verify-release.sh 核对通过，解包后 132 个文件的关键词扫描为 0 命中。

### 82.4 PR 按改动挑 job，合并后跑全套（2026-12-04）

维护者 2026-12-04："现在这个CI严重阻塞我们进度"，"所有pr都有必要完整跑ci吗？ 这个ci能不能优化到5分钟以内搞完"，"甚至2分钟内"。

当时一次 PR 的情况：macos-intel 约 19 分钟，其中"构建 x86_64 App 并跑全部本机检查"一步就占 830 秒；macos-harness 约 8.5 分钟，rust-linux 的系统依赖安装占 243 秒，各 job 都要从头编 Rust。改法：

- 新增 `changes` job（ubuntu，十几秒），由 `scripts/ci-scope.py` 按 PR 的改动文件分类，用例见 `scripts/ci-scope-test.py`。只改文档（`*.md`、`docs/`、`spec/`、图片）时，重型 job 一律跳过。macos-intel 只在改到这些内容时跑：FFI（`core/src/ffi*`、Swift 的 `@_silgen_name` 声明行）、按偏移读的内核表（`core/src/reroute*`）、Cargo 清单、打包与本机检查脚本、CI 和发版脚本本身。推送到 main 和手动触发时始终跑全套。
- 原来 rust-linux 里的秒级检查（发版门槛用例、FFI 位宽、功能登记）挪到新的 `checks` job，任何改动都跑。macos-harness 后半段的脚本 harness 拆到 `macos-harness-2`，与前半段并行。
- rust-linux、macos、macos-harness、macos-harness-2、macos-openconnect 都会恢复 Cargo 缓存（registry 与 `core/target`），按 job 类型和 Cargo.lock 分键。缓存只在 main 跑全套成功后写入，PR 只读，避免每个 PR 都往 10 GB 的仓库缓存里塞内容。
- 发版门槛（`scripts/release-ci.py`）的必需名单加入 `checks`、`macos-harness-2`。PR 上被跳过的 job 结论是 skipped，不算通过，所以 main 合并后的那次 run 会跑全套，发版仍要求这一套全绿。
- 改版本号（`Info.plist`）的 PR 直接跑全套（2026-12-23）：它就是要发的那份代码，合并后 main 复用这次结果，打标签不用再等一轮。

取舍：PR 阶段可能漏掉只有 Intel 或全量本机检查才能发现的问题，由合并后 main 的全套 run 兜底，出问题再在 main 上修。作者仍须按 AGENTS.md 在本机跑 `build-local.sh --tests`。

验证级别：分类规则和发版门槛用例在本机通过（脚本级）；各 job 的实际耗时以本 PR 及之后 main 的 run 为准，记录在 PR 描述里。

### 82.5 Intel CI 的 OpenConnect 测试依赖

0.7.8 及以前，Intel CI 可复用先前的 x86_64 组件包。0.7.9 起，`macos-intel` 和 `package-intel` 都用 `install-openconnect.sh` 安装固定版本的 Intel bottle。CI 在发版前实际验证依赖安装、源码清单生成、x86_64 打包和模拟网关连接。正式发布仍在 Intel runner 上用发布身份签名。[§79.2](#792-intel-版-openconnectscriptsinstall-openconnectsh)

## 八十三、DNS 随线路设置（0.6.11，2026-12-02）

维护者选择把 DNS 配置放在三处现有设置中。普通自建连接在「连接」设置，出口保护与分流代理各随规则生效。默认使用公司下发的 DNS 或代理端解析，分流直连使用当前网络 DNS。网站同时命中保护和代理时，由实际选中的代理决定 DNS。自定义项适用于解析前能从域名确定线路的查询。地址规则或必须核对 IP 的例外先沿现有路径取得地址。

每处都可选公共递归 DNS 预设或自定义首选和备用。备用选填。普通 DNS 接受 IPv4，自建连接经当前绑定隧道发送 UDP 或 TCP，代理经自己的 CONNECT 通道发送 TCP。使用 DoH 时两项均使用 HTTPS 地址，证书由系统信任库校验。DoH 目标如果写成域名，自建连接仅用隧道 DNS 解析该服务器名，代理端解析其服务器名。固定 IPv4 的 HTTPS 地址直接连接。

自定义主备组遇到超时、无效应答或服务器故障才切备用。备用应答后短时优先用它，30 秒后在下一次查询试首选。完整的 NXDOMAIN 结束主备组。每处独立的「查不到时回落」默认关闭，打开后有效主备都失败、返回 NXDOMAIN 或 A 查询没有地址时，使用所选目标再试一次。线路默认可选隧道下发的 DNS 或代理端解析，代理另可显式选自建隧道的 DNS。指定回落地址通过规则线路发送，使用该规则的 DNS 协议。自建隧道不可用时，选它为回落目标的查询返回现有结果或解析失败。走隧道的查询识别到网关下发的内网后缀、命中内网名单的名字或短主机名时，直接问隧道 DNS。内网名单可在「连接」补填，规则详见 §八十六。

代理用指定 DNS 返回的数值地址建连，出口检查取得原域名和相同的数值目标。用户选择回落代理端解析时，代理收到目标域名。域名绑定、解析和实际连接的策略状态改变后，过期的地址映射会被拒绝。普通应答交给系统和应用按 TTL 缓存。代理合成地址的 TTL 取真实应答与既有上限的较小值，代理端解析沿用原来的合成地址有效期。实际配置的普通隧道 DNS 端点由 NetworkGuard 写入隧道 DNS 放行项。代理上的 DNS 使用既有代理通道。关闭规则或改变解析策略后，从下一次查询应用新配置。

配置分享可保存自建连接、出口保护和代理规则的 DNS 设置。含该设置的文件使用格式 2。旧设置和分享文件里的「回落公司 DNS」开启时读为「隧道 DNS」。自建连接的分享见 §八十六。入口保存自定义设置时核对后台服务版本。

验证级别包括 Rust 模拟 SOCKS5 和隧道 DNS，覆盖 NXDOMAIN、回落关闭和三个目标、无隧道时的结果、私有后缀和按返回地址建连。回环 HTTPS 测试覆盖正确证书名称和拒绝错误名称。App 与后台服务完成本机构建。路由脚本检查了有后缀与无后缀两种格式。

隔离开销对照使用同一台 Mac 上链接相同系统框架的两个 release 转发器，保持自定义 DNS 关闭。改前和改后的空闲 footprint 都是 1504 KiB，CPU 和每秒空闲唤醒均为 0。五轮各 20000 次回环查询的单次耗时中位数从 115.56 μs 到 114.40 μs。真实线路的普通 DNS、DoH、重连及整机开销见 L43。

## 八十四、统一自建连接的路由写入与恢复

### 84.1 路由所有权

- 网关的主机路由、隧道的全局和作用域默认路由、分流直连的地址与网段共用 `route-ledger`。首行记录开机标识，隧道记录包含物理路径、VPN 网关、隧道名称、序号和地址，后续行沿用 §八十的直连意图格式。挂在回环的分流代理转发路由继续由代理生命周期接管。
- 旧版的两本台账先按开机标识导入，再原子写入、移除旧文件。导入按字段解析。启动和恢复时仅对当前开机的台账执行清理。判断网络仍被本项目占用时，只看隧道记录和原有防火墙持有状态。
- 网关先独占添加。完全相符的现有路由允许借用，换网只改归属已确认或下一跳已失效的静态路由。直连列表里与 VPN 网关完全重合的地址交给 VPN 网关记录管理。
- 安装先确认网关和作用域默认路由，再切全局默认路由并读回。恢复和接管核对隧道的序号及 IPv4 地址；接口名复用时保留其它连接的路由与 DNS。恢复时优先用当前网络的路由器。系统已经接手默认路由时保留该路由。

### 84.2 调用入口与恢复

- openconnect 的连接脚本配置隧道接口，通过已安装在系统私有位置的后台服务子命令同步执行路由对账。路由确认后才配置 DNS 并发出连接就绪通知。补连和换网共用 Rust 对账。系统先装回物理默认路由时，仍存活的自建隧道会重新接管，读回确认后才恢复连接状态。§八十一的失效路由检查读取同一份归属信息。
- 断开、后台服务重启和恢复工具共用同一套恢复逻辑。独立恢复工具在后台服务二进制缺失或不支持该命令时，用兼容旧格式的恢复路径。读回未确认时保留待清理台账。原有断线保护仍按会话状态装载和撤销。
- 路由变更前记录意图。直连继续按组处理，路由对账期间用目录锁串行化后台服务和 openconnect 的同步调用。没有新增长期运行的线程或计时器。

### 84.3 验证

- **Rust 单测**覆盖换网重连、系统生成的默认路由、同名隧道、借用网关、切默认路由中途失败后的恢复、同次开机迁移和跨开机清理。
- **脚本级**覆盖连接脚本的调用顺序、失败后无就绪通知、掉线保持及主动断开。macOS CI 的独立 runner 另使用测试网段和实际隧道读回两种默认路由及网关路由。
- **真实连接及常驻开销**需按 L41–L44 核验。

### 84.4 Apple Silicon 实机（2026-12-02）

- 0.6.10 连线时重载后台服务。日志确认新进程接管了同次开机的保护，并记录一次直连路由清理完成，未见 `direct routes at start: pending`。回退时限内未确认隧道恢复，恢复工具随后成功恢复直连，IPv4 HTTPS 返回 200。
- 清理后安装本节候选版，App 与后台服务的二进制均与本机签名构建一致。真实连接建立后，全局和作用域默认路由均指向本次隧道，VPN 网关从物理网卡出去。统一台账已生成，Hysteria2 进程在运行，IPv4 HTTPS 返回 200。这一轮安装前已清掉旧台账，旧台账导入仍以模拟验证为准。
- 强制结束本次 openconnect。掉线后第一笔 HTTPS 探测未连通，78 秒后读到新的 openconnect 和隧道接口，网关仍走物理网卡，HTTPS 返回 200。后台服务继续运行，未见待清理路由日志。另一次换网测试等候到时限仍未观测到新的物理网络，自动恢复成功。复核时默认路由走物理网卡，IPv4 HTTPS 返回 200，并确认候选版仍在。
- 之后实测切到另一张 Wi-Fi。物理网络指纹发生变化，后台服务运行了路径检查，从日志首次记录网卡变化到隧道重新建立为 18 秒。随后 HTTPS 返回 200。维护者决定本轮跳过合盖唤醒。
- 候选版连线时用同一签名构建重装后台服务。31 秒后观察到新的后台服务及 openconnect 进程，隧道、网关物理出口及 HTTPS 恢复，Hysteria2 重新运行。日志确认同次开机接管保护并清理了直连路由与统一台账，未见 `pending` 记录。
- 对后台服务发出 SIGKILL 后，系统约 3 秒内拉起服务，约 12 秒后 App 进入等待手机批准。第一次在 155 秒内未确认恢复，自动回退后直连 HTTPS 返回 200。复验时完成手机批准，强退后 20 秒恢复，HTTPS 返回 200，日志确认同次开机接管保护并清理直连路由和统一台账。
- 此后重新打开 App，候选恢复真实连接。局域网路由器通过 Wi-Fi 可达。配置中的 Hysteria2 IPv4 上游路由经物理网卡，命中现有代理规则的域名解析到应用的合成地址，经该地址发出的 HTTPS 请求收到 302。在主动重连观察窗口内未见断开，窗口关闭后确认隧道仍连通。
- 手动断开后，维护者看到「未连接，网络仍处暂停 · manual disconnect」和本机 53 端口占用提示，分流代理无法单独使用。随后重新发起连接，连通探测从断开到恢复为 62 秒，包含等待重新发起和手机批准的时间。见 §84.5。
- 短样本按 `top` 的物理内存、CPU 和累计空闲唤醒差值记录。0.6.10 稳定连接为约 13 MiB、CPU 中位 2.6%、每秒空闲唤醒 0，候选刚连通为约 14 MiB、0.5%、0。强制掉线恢复时见约 19–22 MiB，后台服务重载并重连后为约 16 MiB，稍后稳定样本约 11 MiB、0.5%、0。断开交接修复后的真机和隔离开销样本见 §84.5。

### 84.5 手动断开时交还分流代理

- 用户请求断开时，核心立即停止重试。退出状态等连接子进程退出、DNS 监听释放以及隧道路由与断线保护清理完成后上报。正常断开不带错误文案。恢复网络未确认时保留恢复入口。
- 后台服务先用当前配置启动独立分流代理，再发布断开完成状态。断开完成时读到的代理状态反映实际接管结果。手动重复断开会尝试清理残余隧道状态，处于运行中的独立代理继续持有自己的代理路由和重定向。
- 独立代理启动期间，面板在可见时也能从后台服务确认是否接管。代理由本项目管理时，DNS 监听失败由后台服务报告，邻居检查跳过回环 53 端口探测，避免把交接中的本项目监听判为外部冲突。
- 隔离会话验证覆盖慢退出、一次完成上报与重复断开保留独立代理路由。旧版本复现提前报告断开和首次独立代理状态未就绪，修复版 31 个会话场景通过。
- Apple Silicon 真机安装修复版后，第一次断开后 16 秒重新发起连接，发起后 26 秒恢复，含手机批准。另一次关闭 VPN 并保留分流代理，确认默认路由回到物理网卡，openconnect 已退出，隧道路由台账和保护记录已清理。后台服务启动独立代理，Hysteria2 进程运行。命中代理规则的域名解析到应用的合成地址，经该地址发出的 HTTPS 请求返回 302，普通 IPv4 HTTPS 返回 200。
- 修复前后使用相同空闲模拟连接，`top` 物理内存中位数由 2528 到 2552 KiB，CPU 中位数和每秒空闲唤醒均为 0。现场安装前的现有连接短样本约为 13 MiB、CPU 中位 2.3%、每秒空闲唤醒 0.6，修复版刚连通约为 14 MiB、3.0%、0。现场样本对应不同运行时刻，同负载对照采用隔离实验。

## 八十五、功能覆盖登记与检查（2026-12-03）

维护者在自定义 DNS 漏接诊断和配置分享后，选定用功能注册表、CI 和 PR 模板核对六面。新增或修改功能时，在 `docs/features.toml` 同批记录设置、面板、体检、诊断包、配置分享和卸载的实现，以及设计节号、测试文件和真机实测编号。不适用的面写 `none: 理由`，影响用户可见行为的取舍先由维护者确认。现有缺口标记为 `todo: 工作包 …`，由对应 PR 接上实现后替换。

本机检查和 Linux CI 运行同一个 Python 3.11+ 检查器。它验证六面登记、体检项及诊断段的固定标识、测试路径和实测编号。标识从 Rust 体检及诊断包生成器读取，也识别 Swift 补充的体检行。从 §八十五起，新章还须被功能引用，或在 `[non_features]` 说明用途。`[settings_fields]` 逐字段登记实际分享键或不分享的理由，检查器从 Swift 模型的直接成员反查未登记或已删除的字段，跳过计算属性及类型属性。DNS 策略和回落的子模型也纳入反查。分享读写是否生效仍由代码评审与分享测试验证。

验证级别为脚本级。`scripts/feature-coverage-check-test.sh` 先检查当前仓库，再在临时目录用夹具验证漏填六面、无理由例外、无效标识或编号、新章未登记以及新增 Swift 字段未登记都会失败。另用 v0.6.11 的 Swift 模型重放，去掉 `tunnelDNS` 的登记后，检查报告该字段缺少分享决定。检查仅在开发与 CI 时执行。

## 八十六、分享自建连接的 DNS 与内网规则

自建连接采用自定义 DNS 时，「连接」页的「走公司 DNS 的网站」用分流同款规则框。裸域名匹配自身与子域名，也支持 `full:`、`keyword:`、`regexp:`、`geosite:`。查询前只有名称，所以 IP、网段和 `geoip:` 无法参与这一选择。每行一条，最多 512 条。旧设置 `companyDomains` 读成域名后缀规则，保存时使用 `rules`。

App 经现有的网站清单展开规则，后台服务复用 Rust 分流匹配器。网关下发的后缀与短主机名仍照常使用隧道 DNS。网站清单暂不可用时，受这份名单约束的查询先使用隧道 DNS，清单就绪后恢复规则匹配。更换后台服务前也沿用隧道 DNS。代理、直连和地址核对的选路顺序见 §八十三。

「通用」的分享文件用可勾选的 `[tunnel_dns]` 保存 `dns` 和 `rules`，使用格式 2，同时接收旧写法 `company_domains`。本机未配置自定义 DNS 时，文件可填上 DNS。替换不同的本机 DNS 默认不勾选。导入按规范化后的规则合并去重，到上限后在预览里列出跳过项。后台服务版本不匹配时，导入结果提示先更新后台服务。撤销会恢复此前的 DNS 和规则。代理与出口保护的导入预览也会展示各自的自定义 DNS。

导入预览按当前屏幕上设置窗口可用的高度布局。列表单独滚动，底部操作栏保持可见，避免在 1024×768 点桌面上超出屏幕。

验证包括 Rust 规则匹配、旧键、分享格式及回环 DNS 选路，Swift 配置分享整环 44 项与本机构建。局部移除撤销时恢复 DNS 的逻辑后，对应断言失败，恢复后全通过。两台 Mac 之间分享与真实连接选路待 L45。

Apple Silicon Mac 上隔离对照改前改后的 release 转发器。每轮配置同样的 64 条域名后缀，空闲与每秒 200 次回环查询分别用 `top` 取样。两轮中位数再取中位数，空闲 footprint 均为 1,560 KiB，CPU 与每秒空闲唤醒均为 0。负载时 footprint 从 1,784 KiB 到 1,760 KiB，CPU 从 4.45% 到 4.88%，每秒空闲唤醒均为 0。每轮 1,600 次查询全部正确。每轮总 CPU 时间在改前为 299–472 ms，改后为 332–455 ms，两轮的波动大于中位数差异。

## 八十七、自定义 DNS 运行状态与面板告警

Rust 记录实际发出的自定义 DNS 查询。自建连接汇总隧道、分流代理和出口保护三类线路，只开代理时只汇总代理。每条线路记录首选和备用的成功、失败次数、使用回落目标的次数，以及最近一次成功、失败的单调时钟时间。备用优先期仍是 30 秒。网络、配置或会话变化后按转发器的新代次重新统计，旧请求的结果不会覆盖新代次。

最近五分钟有首选或备用失败、且两者都没有有效应答时，该线路进入告警。有效的 NXDOMAIN 算一次应答。成功回落仍单独计数，自定义服务器恢复应答后清除告警。五分钟没有新的失败记录时，告警也会消失。状态在已有的 `getSplitStatus` 回执中附带 `dnsHealth`，协议、主备选择、计数与错误均使用固定字段。错误分类为超时、证书错误、连接被拒、无效应答和服务器故障。仅有线路标识，不含查询名称、DNS 地址、原始答复或错误原文。

面板沿用现有橙色提示行，优先保留具体查询和代理故障提示。自定义 DNS 告警用本机设置里的线路名称说明影响范围。诊断包可在导出时经菜单栏 App 从相同的只读回执取状态，版本匹配才发请求，三秒没结果便回落。没有新增 XPC 方法、主动查询和定时器。

验证级别为 Rust 单测、回环 SOCKS5/DoH 及本机构建。真实线路、面板显示和整机开销待 L46 验收。

同一台 Apple Silicon Mac 上用 Rust release 测试进程做改前／改后对照，各三轮。无外部请求时 footprint 中位数为 1872／1856 KiB，CPU 都为 0.0%，每秒空闲唤醒均为 0。单独用内存应答模拟两百万次首选查询，耗时中位数为 33.6／60.8 ns 每次。每轮 20,000 次回环 UDP 查询时，进程 CPU 时间中位数为 30.47／30.22 μs 每次，包含测试解析器线程；单次往返耗时中位数为 55.49／54.96 μs。回环对照波动包含前后差值。

## 八十八、只开代理告警随会话结束（2026-12-03）

- 0.6.12 实机发现，VPN 已接管分流时，面板仍显示只开代理启动失败的旧告警。隔离用例复现了同一流程：断线保护仍持有时启动只开代理失败，VPN 连通后后台仍回送那条启动告警。受影响时实测命中 Hysteria2 规则的 HTTPS 返回 302。
- 后台服务用未运行、启动失败、运行中三种状态描述当前只开代理会话。启动成功替换失败状态。关掉只开代理或有 VPN 接管时结束该状态，包括启动失败、尚未创建会话的情况。启停时机继续由 Rust 判断。
- 面板在只开代理模式下显示当前启动故障。恢复后的运行状态会清除告警，App 以请求版本丢弃过期回复。VPN 接管后，分流代理行显示当前连接的代理健康。
- 本机 DNS 端口被占时，只开代理按 Rust 返回的 2 秒间隔重试。后台服务只保留一个待执行重试，启动成功、关闭只开代理、VPN 接管或 App 离开时撤销。CLI 有启动告警时读取后台状态，使无人值守的命令也能观察到恢复。 签名来宾 PRX-09 验证端口释放后自动启动，命中网站经代理访问成功。
- 会话隔离回归覆盖故障仍存在时显示告警、释放保护后只开代理恢复、主动关闭及 VPN 接管。实机复核见 L47。
- 修复候选带回退装机后，关闭 VPN，默认路由经物理网卡，命中 Hysteria2 规则的 HTTPS 返回 302。告警出现后再恢复清除的面板过程需真机复测。

## 八十九、命令行操作入口（2026-12-03）

维护者希望 agent 能自己操作 AlwaysConnect 做变更和自动化测试，不再需要人点界面。维护者确定了四条原则：能力尽量覆盖完整，只排除个别敏感、高危的操作；默认开启；不过度设计；断网不能把 agent 困住。

命令名用 `alwaysconnect`，因为 macOS 自带 `/usr/sbin/ac`。命令行就是 App 自己的可执行文件，以 `ctl` 模式运行，经控制通道连接正在运行的菜单栏 App，调用和界面按钮同一套动作。不拆进程，因为 Cisco 引擎、钥匙串和证书转接的私钥签名都要在登录会话里运行，设置也存在 App 的偏好里。也不直连后台服务，否则会出现两份状态，还要在 root 进程上开新入口。

控制通道是用户私有目录下的 Unix 套接字。每个连接都按审计令牌校验同一用户、同一张证书签名，这是 AGENTS.md "父子继承私有通道"一条的唯一例外。命令行默认开启、不设开关：同一用户的程序本来就能改 App 的偏好设置，开启命令行并没有增加实质风险。每次修改都写日志并记录来源。不支持的操作只有三项：读写密码等机密、卸载、手机确认登录。

可能断网的测试经 `run` 执行：开始前导出设置，结束后导回并确认外网恢复。运行期间后台服务登记一个截止时间，由一个独立的 root launchd 任务兜底；到时外网仍不通，就运行 root 私有目录里的 `reset-network.sh`。

动作表在 Rust 里，按钮和命令行共用。`docs/features.toml` 增加 `cli` 面，CI 防止界面代码绕过动作表。接口约定与工作包见 `docs/cli-control-plan.md`，各小节由对应工作包实现时补充。各小节记录实现及验证级别。

### 89.1 控制通道与只读命令

签名 App 启动后监听用户目录内的 `control/control.sock`。目录为 0700，套接字为 0600。目录锁串行化监听与清理，启动前试连残留套接字，只有明确拒绝连接才删除。退出时核对套接字仍属于本实例再删除，卸载移除整个用户支持目录。双方从内核取同一用户的套接字审计令牌，按 App 签名标识和签名证书校验对端。没有签名证书的构建无法使用控制通道。监听、接收和发送由 DispatchSource 唤醒，无空闲计时器，最多 16 个会话，单行 JSON 上限 1 MiB。

`scripts/alwaysconnect` 先查「应用程序」，再查本机构建，以包内协议标记识别支持命令行的 App。给可执行文件传 `ctl` 时，在构建 AppKit 界面之前进入客户端。Rust 动作表生成帮助、参数校验和机器可读动作清单。`status --json` 直接输出状态对象，其他命令的 `--json` 输出协议回执。`watch --json` 每个事件输出一行 JSON，毫秒时间为 Unix 时间。`watch` 和 `wait` 只在有订阅时监听现有状态模型，先发当前状态再发变化。等待钥匙串期间暂停登录重试计时，读完后恢复，手动停止可撤销这次登录。

`status`、`watch`、`drops`、`connections`、`egress status`、`split status` 用固定字段呈现面板及设置的数据。状态、掉线和诊断包里隐去地址、账号、证书和本机线路名。`split status --json` 另按 §89.8 返回已保存的直连规则。需要选定线路时，`config get cisco.server` 从本机分享配置读取服务器列表。命令行与诊断页共用 §九十二 的体检。命令行返回诊断包允许的项目标识、判定和控制通道状态。诊断包沿用脱敏文本，附控制通道和最近命令行修改来源。

分流状态命令按需读取后台服务已记录的代理健康数据。当前代理最近一次观测为 SOCKS5 或 HTTP 凭据拒绝时，`split status --json` 提供固定文案字段 `proxy_auth_failure`，其余情况省略该字段。本机 Swift 类型检查和状态夹具覆盖字段脱敏。签名来宾 PRX-07 确认 SOCKS5 与 HTTP 错密码均被拒绝，且 CLI 显示固定类别。

`split status --json` 的 `proxy_count` 和 `proxy_health` 按当前启用且有规则的代理顺序返回数量与状态。每行带从 1 开始的 `proxy_index` 和固定的 `state`（`ok`、`failing`、`unknown`）。最近一次代理握手超时时，该行还带固定的 `failure_reason`「代理没有回应（超时）」。Hysteria2 的密码和证书指纹错误分别只输出固定文案「密码不对」和「证书对不上」。没有有效观测或读取期间连接、配置变化时显示未知。读取沿用现有一次性后台服务请求。体检的 `proxy.health` 行带同一个编号，便于与状态核对。Rust 单测覆盖编号和体检结果。签名来宾分别按 PRX-08 和 PRX-13 验证超时和两条线路的健康状态。

`egress status` 按需读取后台服务已核实的线路。总体判定、当前拦截规则编号和线路结果使用同一次读取，拦截规则只列当前启用的规则。每条 `paths` 记录包含规则编号、脱敏线路名 `name`、判定 `state` 和可用时的两位国家代码 `country`。代理按当前启用顺序编号，例如「代理 #1」，本地线路标为「本地网络」。没有实际观测或查询期间配置变化时返回空线路列表。Rust 标签校验和来宾 EGR-01 验证脱敏。EGR-11 复测新增保护时，首条被拦截的连接对应的规则编号应与总体判定同时出现。

`config get` 默认输出分享 TOML，可指定段或键，数组以从零开始的下标取值（如 `proxy.0.rules`）。无键的 `config get --json` 在 `result.toml` 保留分享文本，并在 `result.keys` 列出 `config set` 支持的全部键。显式查询 `local.*` 读取本机设置。热键返回组合或 `null`，按需连接返回开关和有序规则。代理开关返回按配置顺序排列的 `{id,value}`，用 `local.proxy_enabled.0` 读取第一项。代理顺序返回 `{ids:[...]}`。代理的本机回执只含标识、顺序和开关。配置导出沿用分享格式，代理链接为占位模板，配置文件可包含用于分享的地址及名单。两种导出都由客户端从当前目录解析相对路径，以 0600 保存。分享配置要求新路径，诊断包可以按 §89.8 替换已有文件。退出码 0 为成功，1 为动作失败，2 为参数错误，3 为 App 或通道不可用，4 为对端校验拒绝，5 为等待超时。命令行用 `--help` 查看写法。

`config export <文件> --snapshot` 请求本机回滚快照。命令行先按调用目录补全路径，App 收到 `snapshot: true` 和绝对路径后交给回滚快照导出入口写入。客户端只报告路径。快照覆盖命令行能修改的本机配置，文件权限为 0600。App 按键排序写入 JSON，数组保持原始顺序，未变化配置的重复导出可按字节比较。尚未接入快照导出入口的构建返回 `not_implemented`。签名套接字模拟覆盖参数、相对路径、私有文件及入口缺失的回执。

快照中尚未设置出口保护时，恢复操作先向后台服务应用空规则，获确认后清除本机的出口保护配置字段。切换连接方式完成后也精确恢复快照中的原字段，包括以默认连接方式运行时缺省的情况。CFG-08 覆盖出口保护这种回滚；连接方式已在 §一百二十四 删除。

验证级别为 Rust 单测、本机构建和签名套接字模拟。签名要求在首次校验对端时推导。Apple Silicon 上用相同签名模拟进程对照三轮，未监听与空闲监听的 footprint 中位数均为 1536 KiB，CPU 均为 0.0%，每秒空闲唤醒均为 0。真实 VPN、面板状态时间和运行中的完整 App 开销待 [O1](docs/mac-proof-checklist.md#o-命令行控制design-八十九) 验收。

### 89.2 断网兜底

命令行测试开始前，App 通过已验签并绑定登录用户的 XPC 通道调用 `armNetworkFallback`。参数是 Unix 时间戳（`Int64`，秒），须晚于后台服务当前时间且在未来 24 小时内。同一台 Mac 同时保留一份登记。发起登记的登录用户可调用无参数的 `disarmNetworkFallback`，已撤销时重复调用也成功。两个方法均可返回 §94.9–94.10 的回执。App 会先核对后台服务版本，登记的 XPC 回复最多等 3 秒。撤防需完成宿主机恢复与复检，XPC 等 25 秒。文件已换好、后台服务还在切换进程时，`status` 的 `helper.updating` 显示更新中，命令行返回等候更新的提示。新服务就绪后才可登记。

后台服务把开机标识、发起用户和截止时间原子写入 root 私有的待处理目录。`launchd` 独立启动已安装的签名程序，以 `network-fallback` 模式运行。`WatchPaths` 监听目录变化，`QueueDirectories` 在文件还在时补足变更事件遗漏。登记、撤销和恢复用同一个目录锁串行化。操作结束即显式释放锁，避免并发启动的子进程短暂继承文件描述符时延长持锁时间。Rust 按截止时间或目录事件唤醒，空队列时退出。重启后旧登记作废。

到期后任务以系统网络路径访问固定 Apple HTTPS 端点，探测最多 6 秒。外网可达时直接清除登记。探测失败时再次核对登记，确认这次测试的登记还在后才执行恢复。脚本取自验签过的 App 副本，安装到 root 私有目录。脚本按 §24.6 清理并核验，停止后台服务时按 `daemon` 子命令匹配进程，使使用同一个二进制运行的兜底任务可以等到清理结束。任务将结果写入系统日志，随后删除登记。卸载先停止任务，再移除脚本和登记。测试以外的日常断线保护沿用 §25.2。

登记、撤销和后台任务把开机标识经 `withCString` 传给 Rust。Apple Silicon 来宾中，直接传 Swift `String` 会中断后台服务的 XPC，导致登记超时。ABI 静态检查会拦住这类参数。

Rust 测试覆盖截止时间、撤销、重启后旧记录失效、文件描述符仍有副本时释放锁，以及 macOS 的文件事件与定时唤醒。安装卸载用桩命令验证，本机编译通过。隔离的 macOS launchd 任务在原子写入记录后启动，队列清空后退出，空队列时没有工作进程。实际断网后的独立恢复见 L58。

Apple Silicon macOS 26.6.2 虚拟机实测了认证前封网、强制结束 App 和后台服务后按截止时间恢复 HTTPS、清空防护锚点与登记并回到空闲。一次完整的强退恢复用例从启动到确认 HTTPS 恢复耗时 56 秒。同轮核对了已联网到期、主动撤销、重启后旧登记失效、卸载清理。

### 89.3 防漂移检查

`docs/features.toml` 的每项功能都登记命令行覆盖，写动作 id、动作 id 列表，或带理由的 `none:` 和 `todo:`。检查器读取 Rust 测试核对的 `docs/cli-actions.txt`，验证每个登记的动作存在且归属正确，也要求动作表里的每个动作登记在所属功能下。PR 模板的功能清单增加「命令行」。

`scripts/action-bypass-check.py` 扫描 SwiftUI 页面、面板和 AppKit 界面文件，检查直接调用 `HelperClient` 的修改方法、写入 `ProfileStore` 或直接操作受管偏好的代码。配置导入、安装后台服务、恢复网络和退出等现有写入入口也纳入检查。界面导航、窗口位置、只读查询及页面状态刷新仍可直接调用。检查按源码识别调用位置，业务动作的实际分发由集成测试验证。

旧调用逐处登记在 `scripts/action-bypass-allowlist.txt`。检查按文件、成员名和归一化的源码行匹配，重复调用分别计数。迁移到 `ActionDispatcher` 后同步移除白名单条目。CI 还与 PR 的目标分支提交比较，拒绝给已有白名单增加条目。

验证级别为脚本级。本机检查和 Linux CI 通过同一入口运行，夹具验证缺少或错误登记、动作归属不一致、界面新增直接写入、白名单扩张和迁移后残留均会失败。检查仅在开发和 CI 时运行。

### 89.4 修改命令与按钮走动作表

Rust 动作表登记连接、切换服务器、保护和分流开关、规则重查、配置保存与导入、清理历史、更新和恢复。面板和设置经 `ActionDispatcher` 使用原有的连接、保存和恢复入口。设置窗口由子进程承载，操作和偏好更新通知沿已有的父子私有通道传送，打开的界面收到通知后重新读取设置。界面原有的确认步骤继续保留。统一日志的 `com.alwaysconnect.app` 子系统、`actions` 类别以 notice 级别记录动作 id、来源和结果类别，这三个固定字段可见。参数与文件内容省略。来宾中的日志可见性与诊断包排除日志原文需按 DIAG-04 实测。

`connect`、`server switch` 和 `server select` 可用 `connections` 返回的编号或标识选择服务器，也识别唯一的本机名称。连接和断开回执表示 App 已接收请求，可接着用 `wait` 确认状态。切换模式待 App 更新模式后回执。恢复网络和安装后台服务经现有系统授权对话框。

`config set <键> <值>` 沿用分享设置键，布尔接受 `on/off` 或 `true/false`，数组和值对象用 JSON。常用键包括 `general.drop_protection`、`general.auto_lan`、`general.auto_connect_on_launch`、`general.approval_card`、`general.site_lists_auto_update`、`cisco.selected`、`cisco.group`、`cisco.server`、`split.direct.rules/group/exceptions`、`tunnel_dns`、`tunnel_dns.dns/rules` 和 `egress.rule`。代理的 `proxy.rules/exceptions/dns` 接收包含 `name` 和 `value` 的对象，用于编辑已有代理，例如 `{"name":"A","value":["example.com"]}`。本机开关用 `local.` 前缀，`local.direct_paused` 和 `local.proxies_paused` 设为 true 时暂停对应分流。热键可写 `null` 清除组合。已有的代理名写法继续可用，`local.proxy_enabled` 也接受读取所得的 `{id,value}`，`local.proxy_order` 也接受 `{ids:[...]}`。账号密码和完整代理链接由界面与钥匙串处理。本机 Swift 和 Rust 夹具验证读取与写回格式，脚本桩核对全部可写键复原；签名来宾的完整回归待 CFG-01。

`config import <文件>` 沿用分享文件的合并去重路径，遇到未生效的部分会报出结果。已有不同的自建连接 DNS 时默认保留 DNS 及其内网名单，显式传 `--replace-dns` 才替换 DNS，并合并内网规则。测试回滚使用 `config export <文件> --snapshot` 与 `config import <文件> --snapshot`。App 独占创建权限为 0600 的快照文件，恢复时核对文件类型、属主、权限与格式版本。回滚替换本机可修改的设置，保留规则顺序和暂停状态。快照不读取钥匙串，也不保存账号或登录证书选择。已有代理仍按其本机标识查找凭据。快照可能包含本机服务器和规则地址，仅在本机用于回滚。

验证级别为 Rust 动作参数与白名单断言、签名套接字 harness、隔离偏好下的规则和快照回滚测试、Swift 构建及配置分享与连接页脚本检查。真实网关、打开的两个界面和管理员授权走 O3。动作分发只处理显式操作和界面订阅，没有空闲轮询，也没有新的逐包路径。

### 89.5 run 与测试脚本

`scripts/alwaysconnect run [--max-offline 150] [--probe https://www.apple.com] [--timeout 300] -- <命令…>` 由短命令行进程编排。`--timeout` 限制测试时间，`--max-offline` 是测试结束后回滚与恢复网络的共同预算。两段时限之和小于 24 小时。子命令原样接收参数及重定向的标准输入，超时或收到中断时结束这一测试的进程组，再执行收尾。 CLI 等待时解除启动器继承的 SIGINT、SIGTERM 和 SIGHUP 屏蔽，使中断能进入同一收尾流程。

同一用户的测试经 `control/run.lock` 串行化。开始前检查菜单栏 App 有回滚和恢复命令，在 `control` 里的私有临时目录用 `config export <文件> --snapshot` 保存本机设置。文件由 App 独占创建，权限必须为 0600。快照只覆盖命令行可改的设置。卸载时清除 `control` 及留存的快照。经 App 登记 §89.2 的截止时间后才启动测试。后台服务版本不匹配时提示更新。

测试结束后执行 `config import <文件> --snapshot` 精确恢复设置。回滚失败时保留私有快照，供手动导回。外网探测用系统信任的 HTTPS，跳过 shell 的代理环境。连续两次探测失败后，`run` 经系统授权执行面板使用的恢复脚本，等待清理回执。脚本在进程、项目防火墙和路由台账均确认清理后返回回执。CLI 在剩余预算内继续探测 HTTPS，直到确认连通才撤防。物理链路仍在自主恢复时，清理成功后不会再次发起授权。较旧 App 拒绝内部恢复操作时沿用普通 `recover`。超时前仍未确认连通就保留独立兜底，等待其按固定 HTTPS 端点再判定。测试已启动时保留子命令退出码，回滚、恢复和撤销的异常写入标准错误。测试命令超时使用退出码 5。

CLI 对登记的控制通道请求最多等 4 秒。授权和清理共用一次控制请求，最多等 60 秒，并从剩余预算里给 HTTPS 核对留时间。确认外网已通、发出撤防请求后，CLI 单独等最多 30 秒，等后台服务确认撤下兜底任务。`--max-offline` 约束前面的回滚与连通性确认，撤防等待从发出请求起计算。

`drop-test.sh` 自动包进 `run`，用 App 报告的连接状态和实际 HTTPS、DNS、局域网探测判断掉线期间的表现。`accept-check.sh` 与 `soak-check.sh` 从同一状态入口取连接信息，继续读回实际路由、DNS 和进程数据。Rust 单测和签名套接字模拟覆盖快照回滚、子命令异常和兜底分支。三份脚本用桩命令验证。真机验收见 O2 和 L58。

Apple Silicon 的空闲签名套接字模拟对照各三轮，改前和改后的 `footprint` 中位数均为 1536 KiB，`top` 的 CPU 均为 0.0%，每秒空闲唤醒均为 0。`run` 的工作仅发生在用户或 agent 启动的命令行进程和当次控制请求里。

### 89.6 新装后台服务的版本核对

在干净的 macOS 来宾中，带私有权限的安装流程会创建只供 root 访问的后台服务目录。服务可以正常运行，普通用户却无法读取已安装二进制的签名信息，App 因此把版本报告为未确认。

安装与更新时，从已复制的后台服务读取代码目录哈希（CDHash），记录到现有的 root 所有的 LaunchDaemon 文件。App 优先从二进制比较哈希。路径不可读取时，只从属主为 root、普通用户不可写且指向预期后台服务的文件读该字段。该读法保留后台服务目录权限。签名校验仍由各自的控制通道与 XPC 入口执行。

命令行状态、一键体检和诊断包用同一安装状态判定。开发版能读到后台服务二进制或可信安装记录时显示已安装，系统管理的安装则读取注册状态。

本机构建通过。Apple Silicon 的 macOS 来宾用同一签名重新安装，后台服务目录保持 0700，安装记录中的哈希与已安装二进制一致，App 报告匹配。删除记录时报告未确认，恢复记录后再次报告匹配。见 L59。

### 89.7 外网探测只看能否连上，不看网页下得多快（2026-12-04）

2026-12-04 在维护者的 Mac 上核对 `run --require-host-network-restore -- /usr/bin/true` 时，自建连接和分流代理都正常，外网可用。但 `run` 收尾时判定为断网，调用 `recover`，断开了 VPN，并关掉了分流代理和出口保护。原因是探测要求 4 秒内用 GET 下完 Apple 首页（约 250 KB），失败就立即恢复网络。当时经 VPN 下载这一页要 8 秒以上，而同一网络上只取响应头的请求约 0.5 秒。断网兜底的探测也是 6 秒内下完整页、只试一次。到期时网络如果很慢，root 会直接执行恢复脚本。

现在两处探测的规则统一：
- 外网可达只看两件事：经系统信任的 TLS 连上，并收到 HTTP 状态行。只发 HEAD 请求，任何状态码都算可达。证书校验不变，强制门户冒充不了目标站点。
- `run` 单次探测上限 8 秒，连续两次失败才调用 `recover`。第一次失败后最多隔 1 秒就做确认探测（不超过剩余时限的四分之一），所以 `--max-offline` 很短时也来得及恢复；之后的重试仍隔 3 秒。断网兜底到期时先探测，失败后隔 3 秒再试一次，两次都失败才恢复网络。

验证级别：Rust 单元测试覆盖探测参数（只取响应头、不因状态码失败）、单次慢探测不触发恢复、连续失败后恢复与恢复失败重试。真机上，同一网络里取响应头约 0.5 秒，旧探测下载整页超过 8 秒。修复后在维护者的 Mac 上重跑核对，结果写在本节末尾。

### 89.8 诊断文件替换、严格配置导入和直连规则读回（2026-12-05）

- `diag export` 可替换当前用户拥有的普通文件。先写完并同步同目录的 0600 临时文件，再通过重命名替换目标。符号链接、其他类型和不属于当前用户的文件返回失败。写入失败保留旧文件。涉及用户选择的同一路径，重复导出会替换上一份诊断。
- `config import` 在写入设置前检查分享 TOML 和旧出口保护备份里的字段。发现未知字段时整份拒绝，并报告所在节和字段名。已知字段与未知字段混在一起也拒绝。分享文件的节和表数组写法错误时返回失败。
- `split status --json` 的 `direct_rules` 返回已保存的直连规则原文，按设置顺序平铺分组。输出可能包含内网域名和网段。文本分流状态、普通状态订阅和诊断包继续用脱敏数据。

验证入口为 Rust 分享配置单测、签名控制通道夹具和来宾 DIAG-07、CFG-06、ADD-01。

### 89.9 墙钟前跳后按时到期（2026-12-13）

断网兜底用内核的绝对定时器按截止时间（墙钟）唤醒。签名来宾的 FB-07 把墙钟前移两小时后，兜底有时立即到期，有时要等原来剩下的约两分钟才醒，超出用例 45 秒的窗口：内核没有在墙钟跳变后可靠地重新计算绝对定时器。

现在每次等待最多 10 秒就返回一次，Rust 重读墙钟：已过截止时间就按 §89.2 探测与收尾，没到就继续等。登记失效（撤销、替换）照旧由目录事件立即唤醒。代价是登记存续期间每 10 秒醒一次，登记清空后任务照旧退出，空闲时没有进程。墙钟往回拨时，未到截止时间会继续等待，与原来一致。

验证级别：Rust 单元测试（等待提前返回且墙钟已前移两小时时，只探测一次并清除登记；macOS 文件事件与定时唤醒测试照旧通过）。签名来宾待复验 FB-07。

## 九十、诊断包导出脱敏状态

面板与设置 → 诊断导出同一种文本诊断包。维护者在 2026-12-03 选定只导出脱敏状态。App 按需读取设置、状态快照和现有事件记录，Rust 的 `ac_diagnostics_report` 按 §64.5 的边界重建整份文件。后台服务版本来自安装时记录的版本。版本匹配时读取已有状态接口，超过三秒或未得到相应字段时显示未知或未提供。导出不发探测请求，不读日志文件。

- `app` 与 `connection` 记录应用、系统和后台服务版本、运行架构、安装和匹配状态、连接方式、状态分类、整分钟连接时长、断线保护和启动自动连接。
- `split`、`proxy` 与 `egress` 记录直连与例外数量、局域网开关、暂停状态、各类代理数量及健康、只开代理状态、出口保护规则状态和最近十次拦截。代理和规则按设置顺序编号。拦截记录保留起止时间和观测数量。
- `dns` 按线路记录是否自定义、协议、备用、回落目标类别、走公司 DNS 的本地规则数量，以及后台服务已取得的运行分类和计数。缺少运行数据时显示未提供。
- `on_demand`、`geodata` 与 `certificate` 记录按需连接开关、暂停与规则数量、网站清单版本与自动更新开关，以及自建连接选证书与到期分档。证书字段只含选择状态和有效期分类。
- `checkup` 只记录诊断页已取得的本次体检项目标识与结果，可分为通过、失败、留意、信息。面板或诊断页未运行体检时写「导出时未体检」。
- `drops` 保留最多十条已存掉线记录和经过 §64.4 校验的 Cisco 内存时间线，时间统一为 UTC。保留实际掉线秒数、睡眠标志和折叠次数。规则内容、地址、账号、凭据、任意名称、状态详情和日志原文均不写入。

**验证级别**：Rust 单测覆盖输入与数值上限、证书天数边界、DNS 分类和代理归属、体检项目白名单及拦截记录上限。模拟 harness 使用假 Cisco CLI、Swift 生产快照和 Rust 渲染器核对整份文件，夹具包含网关、账号、IP、代理、DoH、内网规则、证书和体检详情。真实菜单和设置窗口保存文件见 L48。

## 九十一、减少转接、出口检查和 DoH 的开销

- 证书转接把一次读取中 Rust 已经分好的记录放在同一份 Swift Data 里。逐条发送时取切片，CSTP 每条记录仍对应一次 TLS 写入。该方向发送完才读下一批。原先每条记录各分配并复制一份 Data。收到成功的 CONNECT 后释放登录解析和日志暂存。
- 出口保护用衰减的连接计数选前 N 台。隧道上的新连接为该目标产生一次预探测需求，活跃的一批连接合并成一次。发出后台探测后，等新的连接产生需求才继续。代理和本地路径仍按自身刷新周期处理。刷新线程睡到最近一次待执行的探测时刻，有请求、新配置或探测完成时再重排。隧道的新连接要求 1 秒内的出口证据。
- 自建连接与走隧道的出口保护规则共用最多两条空闲 DoH 连接。端点和解析代次一致时才复用，空闲最多 4 秒，连接总寿命最多 20 秒。连接仍绑定当前隧道。换网、改规则或停止转发器时释放空闲连接，过期代次的答复不进入新会话。每条连接串行处理 DNS 查询，读取完整应答后才归还。若空闲对端已关连接，在原有时间预算内向同一端点新连一次。主备及所选回落目标仍由原有 DNS 策略处理。

Rust 测试核对出口探测按需重启、顶端数量、证据时效和 DoH 回环握手，通过同一 socket 完成两次查询，随后验证静默关闭后重拨、代次清理和显式关连接。未连接隧道时的代理 DNS 回落由既有模拟测试覆盖。真实线路的开销与切换见 L49。

Apple Silicon 隔离对照用同一个 Rust 转接器，每批输入 48 条 1032 字节的模拟 CSTP 记录，分别运行 5 次，每次 30000 批。仅替换 Swift 侧复制和切片方式，检查每次输出的记录数和字节。CPU 时间中位数从 142.04 ms 降至 76.57 ms，空闲 footprint 从 2048 KiB 降至 2016 KiB，每秒空闲唤醒都是 0。这是转接复制路径的测量，整套 App 的常驻占用另行实测。

## 九十二、统一一键体检（2026-12-03）

设置中的「诊断」按连接与防漏、分流与代理、出口保护、DNS、后台服务与版本分组，默认展开。检查只在点击后启动。
App 并行采集证书有效期、后台服务版本和网站清单状态，保留其他 VPN 与代理的检查。局域网路由器检查以普通用户运行，使用同一个总时限，
只显示数量和应答情况。App 沿用现有只读 XPC 和 6 秒等待，旧后台服务的回复提示更新。检查期间模式、绑定或规则改变时清除旧结果。诊断页导出时附上本页已完成的体检，只传固定标识和结构化结论（§九十）。

- Cisco 从断线保护快照取得已确认的隧道、当前网关和物理网卡。Rust 核对实际路由、防火墙规则及调用链。
  Cisco 控制 DNS 和分流，显示解析器数量和路由信息。以普通身份沿系统正常路径测试公网 TCP，并在物理网卡有公网 IPv6 时记录正常路径的 IPv6 应答。
  Cisco 的分流例外和 IPv6 可达性作为信息显示。断线保护关闭且没有快照时，界面说明未确认的项目。
- 自建连接继续核对绑定路径、实际路由及地址表、防火墙和主动防漏。只开代理时，物理默认路由按本地网络校验，
  同时检查本机 DNS 转发器、实际代理转发及过滤规则、系统对锚点的调用。按编号显示近期代理连接状态、出口闸门状态及各启用规则近期的拦截。
- 自定义 DNS 用固定的公开测试域名发 A 查询。每条线路并行启动，首选与备用共享 0.8 秒预算。普通隧道 DNS 沿已有网卡绑定发 UDP 或 TCP；
  DoH 沿同一绑定连接，并按现有规则校验证书。分流代理用对应代理的 CONNECT 通道。首选失败但备用应答标为「留意」，
  按 §八十七的运行状态读取当前代次的主备偏好。没有自定义 DNS 时显示信息。测试查询独立于正常查询的统计、连接池、缓存和路由安装。
- 对配置了公司 DNS 名单的连接，调用实际转发用的域名匹配器在内存中核对，用同一个公开测试域名向隧道内的公司 DNS 验证应答。网站清单未就绪时显示沿公司的 DNS 临时解析。结果只含线路序号、
  协议和状态，不输出 DNS 地址、名单、路由器地址、证书名称或代理地址。只开代理时依附自建隧道的出口保护 DNS 显示为无需检查。

验证级别：Rust 桩读回覆盖 Cisco、只开代理、代理转发规则缺失与系统默认解析器变化。DNS 桩验证错配应答、备用应答和同一次探测预算。
App 与后台服务本机构建通过。新增采样只在点击时运行，无新增常驻计时器。真实 Cisco、代理线路和普通 DNS/DoH 结果见 L50–L52。

## 九十三、规则和开关立即生效

2026-12-03 真机确认，自建连接里重新打开分流代理时，转发器已经返回合成地址，系统仍用关闭代理期间缓存的真实地址。刷新 mDNSResponder 后新请求立即回到代理。已有连接仍能使用之前的地址。短间隔切换还发现代理重新分配了之前已应答过的合成地址。

### 93.1 生效次序

分流名单与例外、分流代理、自定义 DNS、出口保护、断线保护和放行网段在各自后台入口提交。自建连接连上、掉线、重连和断开、只开代理交接、Cisco 隧道变化，以及活动会话的换网和上游 DNS 变化，沿用同一套刷新逻辑。单次或一组相邻更新在约 300 毫秒后提交刷新，持续有更新时最多合并一秒。Rust 按需启动一个线程，空闲时没有轮询线程。测试模式的后台服务和无路由测试不执行真实刷新。

应用仍在使用的代理转接由后台服务按最新目的和代理检查，结束受影响的流。关闭分流代理时，先停止提供合成地址，在回环重定向和路由还在的情况下结束旧流，随后清理重定向与路由。出口保护配置变化后，受影响的旧连接重连时通过新规则。相同配置下延续 §66.0。后台服务的存续期间，合成地址跨代理停止和连接交接保留对应名字，最多 8192 项。退下时清除真实地址和自定义 DNS 的旧绑定。

### 93.2 系统缓存与旧连接

后台服务刷新系统 DNS，并按内核连接表、当前路由和近期 DNS 应答定位需要重连的 IPv4 连接。同一地址最多记最近四个名字。两个网站共用地址时，可能一起重连。只处理签名校验后认领的登录用户，跳过系统进程、本项目和本机代理自己的连接。系统连接的处理限定在回环接口和本机地址，Cisco 过滤器与防火墙继续按原流程工作。对端地址已换、本端地址已消失、应用自行缓存 DNS、接口绑定及未连接 UDP 的表现由操作系统与应用决定。面板显示检测到的结果，应用负责是否重试。

诊断包保留最近 10 次的时间、固定原因、DNS 刷新状态和连接计数。程序名只供本机面板使用。实现由 Rust 单元测试、模拟代理与后台服务脚本核对；管理员权限的回环验证在 macOS CI 上运行。真实网关下的切换效果、恢复及常驻开销见 L53–L57，需按清单实测。

Apple Silicon Mac 的隔离转发器对照每轮完成 20,000 次回环 DNS 查询，涉及 3,000 个地址。各三轮，查询结束后采样的 footprint 中位数为 2,224／2,208 KiB，CPU 均为 0.0%，每秒空闲唤醒均为 0。查询总耗时中位数为 2.61／2.44 秒，改动前后的区间重叠。

### 93.3 开代理前已建立的直连：预先解析规则里的整名（2026-12-13）

签名来宾的全量回归里，IMM-01、IMM-03 两次复跑都失败：开代理或新增代理规则后，事先建立的直连 TCP 仍然存活。查下来分两层。

- 用例本身：来宾的直连源站 `203.0.113.31` 挂在 lo0 上，连接的本端也在 lo0。§93.2 有意不处理回环连接（回环上只有本项目的转接，由转接自己结束），所以这两条用例无论产品对错都过不了。改为 PUB-07、PUB-08 经物理网卡连真实网站验证（§109.7），IMM-01、IMM-03 保留系统解析与经代理连接这两半。
- 产品边界：只开代理从关到开时，转发器是新起的。代理关着期间应用经系统自己的 DNS 解析，转发器没见过这些应答，按地址认不出旧连接属于哪个网站，§93.2 也就不会结束它。已经开着代理再改规则不受影响，因为那时的解析经过转发器。

维护者 2026-12-13 在三种做法里选了"开代理时预先解析规则里的确切域名"（另两种是记为已知边界、开代理时断开所有直连）。做法（`core/src/dns_forwarder/warm.rs`）：

- 只开代理启动、以及代理规则变化时，转发器在后台把代理规则里的整名各解析一次：`full:` 的名字和后缀规则（`domain:` 或不带前缀的名字）的主域名，去掉例外。关键字、正则和后缀规则下的子域名列不出来，不解析。
- 按普通线路解析，跳过代理规则（与代理服务器自己的名字相同，`resolve_plain`），即代理关着时系统会问的本地 DNS。解析结果照常记进地址与名字的对应，之后 §93.2 就能认出旧连接。
- 出口保护规则里的名字不解析：它们约定只走规则指定的 DNS，不回落到本地 DNS（§94.7）。
- 每个代理会话最多解析 64 个不同的名字，同一会话里问过的名字不再问；最多 8 个并行，由一个临时线程收尾，空闲时没有线程。查到地址后再发一次 `reroute::request`（原因"分流规则改变"），与启动时的那次在合并窗口内会并成一次。

代价与边界：每次开代理或改代理规则，本地 DNS 会多收到最多 64 个整名查询（包括用户没访问过的名字）。CDN 轮换或按地区应答时，本次查到的地址可能与应用当初拿到的不同，这样的旧连接仍认不出，由应用自己重连。规则超过 64 个整名时，超出部分同样留给应用。

验证级别：Rust 单元测试（`dns_forwarder::tests::warm_tests`）覆盖整名与后缀主域名各问一次、跳过关键字、正则与出口保护的名字、同一会话不重复问、上限 64、转发器停下后不再发查询，以及预解析后旧地址被认作走代理。签名来宾待复验 PUB-07、PUB-08；真机见 L53。

## 九十四、登录不被旧连接卡住；面板只显示实际状态（2026-12-04）

### 94.1 起因

2026-12-04，用户合盖到公司。开盖后自建连接用原会话恢复了隧道，之后的两次手动连接都停在"已有连接的拦截未确认，已停止登录"，没有发起登录，也没有出现手机确认。断线保护在此期间保持拦截。用户断开后只开代理运行，出口保护拦下了受保护网站。点「恢复网络」后，后台服务重启，只开代理会话没有重新启动，出口保护实际已经停止，面板仍显示"N 组保护中"。

当时读取的 pf 状态表有 506 条不绑定网卡的状态（pfctl 显示为 `ALL`），其中 106 条是虚拟机 NAT 网段经地址转换的记录，另有换网前建立、超时为 24 小时的旧连接。宿主机运行使用共享网络的虚拟机时，系统的 NAT 规则会产生这类状态，虚拟机停止后仍会保留。§50.7 的精确核验把浮动状态、未知接口和地址转换都判为未确认，一律停止登录。2026-11-25 的 §69.7 是同一类问题，当时来源是本项目的 `rdr pass`。只要出现新的来源，就会再次卡住。

### 94.2 登录前旧连接清理的兜底

精确清理（§50.7）仍然先执行，保留允许的局域网与网关连接。精确清理失败时（表中有不认识的行、浮动或转换状态、地址对有歧义、时限不足），Rust 改为整表兜底：

- 读取状态表，按接口逐个执行 `pfctl -i <接口> -k 0.0.0.0/0` 和 `-k ::/0`，浮动状态的接口名为 `ALL`。回环 lo0 保留，那里只有本项目的重定向。读不出表时不带 `-i`，清除所有状态。
- 清除后重读状态表。比清除开始时更早的非回环状态视为残留。更晚的状态是在已装载的严格规则下新建的，不算残留。时间按 pf 输出的 age 判断，以秒为单位，允许 1 秒误差。
- 只要局部写入失败或仍有残留，严格规则就继续生效。登录照常进行，面板以橙色提示"掉线前的部分旧连接没能清除，已继续登录；断线保护仍在拦截"。用户 2026-12-04 选定"照常登录"，代价是登录的十几秒内，未清除的旧连接可能仍走直连。不再因此停止登录。提示在下一次干净核验或释放拦截时清除。
- 规则本身未确认（规则文本、启用状态、调用链）时仍停止登录，这一项不变。

整表兜底会让局域网里的连接断开一次，例如 NAS 和投屏。只有精确清理失败时才会发生。

### 94.3 「恢复网络」与后台服务重启

「恢复网络」会关闭本项目的所有功能：代理暂停（§69.20），出口保护也一并关闭（设置开关置为关）。面板显示"已暂停"，用户再次打开即恢复。恢复结束后，以及后台服务被中断（更新、崩溃）重新连上后，App 都会把规则、代理和出口保护的期望状态重新发给后台服务。后台服务启动时为空状态，不再依赖之后某次设置改动才能恢复。

恢复网络时把暂停出口保护作为一次显式的出口保护设置更新保存。一般偏好写入会保留已有的出口保护配置。

### 94.4 面板只显示实际状态

面板的状态说明只来自后台服务报告的实际情况，设置里的开关状态不能代替。出口保护行在后台服务没有执行时显示"未生效：原因"（橙色）。自建连接掉线时显示"掉线中，断线保护在拦截"。只有真正执行时才显示"N 组保护中"或出口核实结果。

`docs/features.toml` 为每个功能增加 `panel_status`，填写面板读取的 HelperClient 状态，或写 `none: 理由`。`scripts/feature-coverage-check.py` 检查三点：每个名字都是 HelperClient 的状态；面板确实读取了 `manager.<名字>`；不接受设置字段。新功能必须登记后才能通过 CI。

### 94.5 验证级别

- Rust 单元测试：精确清理拒绝虚拟机 NAT 表、整表兜底的接口顺序、新建状态不算残留、残留计数、清除命令失败、读不出表时整体清除；Guard 在兜底成功时照常完成登录，在兜底失败时保留严格规则、继续登录并给出提示。
- CI 真实 pf（root 的 macOS runner）：测试锚点产生浮动状态，确认 pfctl 将其显示为 `ALL`，并确认整表兜底能清掉。
- 功能登记检查的反例：缺少登记、填写设置字段、写在注释里的状态、面板未读取的状态。
- 需实测：真机上虚拟机 NAT 状态的清除效果、登录与手机确认的完整流程、「恢复网络」后出口保护的显示与恢复。见 L60–L61。

### 94.6 已连接时打开出口保护，受保护网站解析失败

2026-12-04 真机复现：先连上自建连接，再打开出口保护，受保护域名一直返回"不存在"（ENOTFOUND），出口状态停在"核实中"。先打开出口保护再连接则正常。原因在 DNS 转发器：`set_proxy` 推进了设置的 epoch，没有同步重置加密 DNS（DoH）连接池。连接池按 epoch 校验每次查询，对不上时直接失败，不发起连接。受保护网站的组 DNS 用的是 DoH，所以全部失败，也就不会触发出口核实。修正后，epoch 只能通过 `advance_epoch` 推进，它同时重置连接池。

验证级别：Rust 单元测试覆盖规则、代理、上游变化后连接池与 epoch 一致，旧代码下这条测试失败。真机复现与修复后复测见 L62。

### 94.8 旧版回环转发受防火墙跳过影响

2026-12-04 真机确认 `lo0 (skip)` 让旧版回环转发规则命中为零。重新加载防火墙选项后，两站请求分别恢复为 HTTP 302 和 200。新版由 §九十五的代理网卡接流量。

### 94.7 DNS 失败后不能长时间不恢复（一类问题的通用解法）

§94.6 修好之后，真机上仍有一次受保护域名持续秒失败。原因是本地转发器已经能正常回答，系统 DNS 缓存却还留着之前没答上时的失败结果，几分钟后才过期。同一天的诊断包还显示，公司 VPN 里自建连接和两条出口保护规则用的 DoH（1.1.1.1、1.0.0.1）经常超时；出口保护规则的 DNS 没开回落，首选和备用都超时，那一次查询就失败。

这几种情况都属于同一类问题：DNS 状态切换或临时失败之后迟迟恢复不了。通用处理分两条：

1. **按代缓存的状态遇到更新的代就自动接上。** DoH 连接池与 `rule_dns` 的统计用同一条规则：请求带来更新的代时，清掉旧内容并接上；只拒绝比自己旧的请求。即使某个入口忘了重置，查询也不会因此全部失败。盘点结果：`dns_forwarder`、`rule_dns`、`egress_control`、`oc_engine`、`split_proxy` 里其他按代或按序号的比较，都是"拿到结果时如果权威状态已经换代，就丢弃这份结果"，方向正确；只有 DoH 连接池是反过来的，以自己为准拒绝新代，本节已统一。
2. **失败之后第一次答上来，就刷新系统 DNS 缓存。** 转发器记录有没有没答上的查询。之后第一次成功回答时，通过 `reroute::request`（原因"DNS 恢复"）刷新系统 DNS 缓存，并按现有规则检查需要重连的连接。两次刷新至少间隔 30 秒，避免 DoH 时好时坏时频繁刷新。

DoH 超时的情况，界面里每条线路的 DNS 都有备用和回落设置。出口保护规则默认不回落，是为了让受保护网站的 DNS 只走指定服务器；要不要为它打开回落，由用户决定。

验证级别：Rust 单元测试覆盖连接池接上新代、拒绝旧代，以及恢复后只刷新一次和 30 秒间隔。真机上的效果需要实测，见 L63。

### 94.9 测试结束时核对并还原宿主机网络（防虚拟机残留）

2026-12-12 起已退役（§108.5）：虚拟机改用用户态网络后，宿主机不再有这类残留。以下保留为历史记录。

2026-12-04 的几处故障都来自宿主机上跑过的共享网络（NAT）虚拟机：防火墙里不绑定网卡的转换状态挡住了登录前检查（§94.2），"跳过回环"让分流代理全断（§94.8）。IP 转发和系统互联网共享的顶层锚点在虚拟机关闭后也没有还原。维护者要求从机制上避免这类残留："这明显是虚拟机使用残留啊，事情没做彻底，得想个机制避免再出现"。

机制：`alwaysconnect run` 登记断网兜底时，后台服务（root，Rust `host_network`）记下宿主机网络指纹，包括防火墙跳过的接口、顶层防火墙锚点、`net.inet.ip.forwarding` 和 `net.inet.ip.check_interface`，保存在兜底目录（root 私有，不在被监视的队列里）。测试结束、外网探测通过并撤销兜底时，后台服务逐项核对：

- 新增的接口跳过：执行 `pfctl -O -f /etc/pf.conf`，只重新加载系统选项来清除。
- 两个系统参数有变化：改回测试前的值。
- 新增的顶层锚点：只报告。删除锚点需要重新加载主规则集，后台服务不会自行这样做。
- 虚拟机的共享网桥（bridge100 及以上）还在时，以上各项都只报告不改，因为这时它们是在用的状态。

报告经撤销兜底的回复带给 `run`。已还原的项写成警告；还原不了的项写成警告，并让本来通过的测试以退出码 6 失败，测试本身失败时保留原退出码。AGENTS.md 同批规定：宿主机上的虚拟机会话必须整段包在 `run` 里。

虚拟机停机拆网桥时，宿主机恢复与复检可能超过旧的 3 秒 XPC 时限和 4 秒控制通道时限。撤防使用 §89.2、§89.5 的独立时限。后台服务给恢复与复检的系统命令共 20 秒，结果日志另有 1 秒预算。读不到共享网桥状态时停止写入，返回未核对。重新加载防火墙选项后读不到接口跳过状态时，报告该项仍待确认。

后台服务用兜底目录锁把登记与指纹采集串在一起，给采集系统命令共 2 秒。撤防持同一把锁，核对登记属于调用方，再保留登记和指纹完成恢复与读回。报告生成后先撤掉兜底登记，再清理指纹。后台服务若中途退出，独立兜底仍有登记可用。没有有效登记的撤防请求返回未核对，下一次登记先清理遗留指纹。

验证级别：Rust 单元测试覆盖指纹解析、残留恢复、共享网络仍在运行、读不到接口或防火墙复检、指纹保留至恢复完成，以及 `run` 收到超过旧时限的模拟回执后保留正确的退出码。后台服务的真实系统调用和虚拟机停机后的 XPC 回执需实测，见 L65。

### 94.10 宿主机网络核对的回执与能力参数

2026-12-12 起随 §94.9 退役（§108.5），`--require-host-network-restore` 现在是用法错误。以下保留为历史记录。

接入虚拟机执行器时发现 §94.9 有三处不足：新旧版本都显示 0.7.0，测试端无法确认核对真的做过；指纹缺失或读不到时，结果会被当成干净；`arm` 在拿到登记之前就先删掉旧指纹、写入新指纹，重复 `arm` 被拒时，会覆盖原来那次登记的指纹。修正如下：

- **能力参数**：`run --require-host-network-restore`。旧版命令行不认识这个参数，直接以用法错误（退出码 2）拒绝运行。
- **登记回执**：在同一把锁内先写入登记，再读齐四项（接口跳过、顶层锚点、两个系统参数），任何一项读不到都算未取得指纹。指纹先写临时文件再改名，保存在兜底目录。`run` 在标准错误输出 `host-network: armed {"captured":true,"fingerprint":"<16 位十六进制>"}`；失败时输出 `{"captured":false,"error":"…"}`。加了参数时，登记被拒（包括旧版后台服务）或缺少有效指纹都以退出码 7 拒绝启动子命令。只有已确认登记且缺指纹时才发出撤防，登记被拒时保留原错误原因。
- **核对回执**：撤销兜底时总会返回报告，`run` 输出 `host-network: verified {"verified":true,"fingerprint":"…","restored":[…],"remaining":[…]}`。指纹缺失、无法解析或当下读不到时，`verified` 为 false，并附带 `error`。加了参数时，只有 `verified:true` 且指纹与登记回执一致才算通过，否则本来通过的测试以退出码 7 失败。仍有残留的情况照旧用退出码 6。
- 指纹的摘要是 JSON 形式上的 FNV-1a 64 位值，用来把开始和结束的两次核对对应起来，不作安全用途。

验证级别：Rust 单元测试覆盖读不全即失败、摘要随内容变化、缺回执拒绝启动且立即撤销登记、核对回执缺失、未核对或指纹不一致时以退出码 7 失败、不加参数时只警告。XPC 回执的真实传递需实测，见 L65。

### 94.11 自定义 DNS 跨重连不再回 SERVFAIL，且恢复刷新按线路精确判定

2026-12-04 真机复现（已含 §94.6 与 §94.7）：VPN 短暂闪断 1.3 秒并重连后，受保护域名仍持续 21 秒报解析失败；另一次重连刚完成时 DoH 超时 4 秒，导致同一域名持续 68 秒秒失败。系统 `mDNSResponder` 日志确认了两个原因：

1. **自定义 DNS 失败时主动合成 `SERVFAIL`，且隧道路径漏了代次校验。** 隧道/出口保护的自定义 DNS 在 `resolve_with` 末尾没有检查 `self.current(epoch, session)`：只要查询在途遇到掉线、重连或规则切换，跳过回落后仍返回 `SERVFAIL`；同时稳态下自定义 DNS（含代理 DNS）偶发超时也返回 `SERVFAIL`，立即终止 `mDNSResponder` 正在进行的重试并在系统缓存里留下数十秒的负缓存。修正后：隧道路径在失败记录前先检查 `self.current(epoch, session)`，过时代次直接丢弃（返回 `None`）；隧道与代理自定义 DNS 未取得有效应答时也返回 `None`（与普通 VPN DNS 一致），不再合成 `SERVFAIL`，让系统解析器自然重试且不污染负缓存；上游显式返回的 `NXDOMAIN` 仍原样透传。
2. **§94.7 的恢复刷新没有区分查询类型、线路和错误码。** 原实现只用 `answer.is_some()` 判定成败：上游 `SERVFAIL`/`REFUSED` 被误记为成功；本地直接生成的 `AAAA` 空答或代理合成地址从不走外网，却会清掉失败标记并占掉 30 秒冷却窗口；后台反向 `PTR` 查询无应答又反复置位，导致诊断记录每 30 秒触发一次「DNS 恢复」刷新。修正后：`RecoveryFlush` 只统计当前代次内真正发起上游解析的 `A` 记录查询，按物理直连、隧道（含隧道与出口保护自定义 DNS）、代理 DNS 三条线路分别记录失败位，只把 `NOERROR` / `NXDOMAIN` 记为成功、`None` / `SERVFAIL` / `REFUSED` 记为失败，并维持 30 秒最小刷新间隔。结构体仍为固定字节，不增加常驻内存或计时器。

验证级别：Rust 单元测试覆盖自定义 DNS 失败与跨代次均返回 `None`、不产生过期提示、上游 `SERVFAIL` 记为失败、后台 `PTR` 超时和本地 `AAAA` 空答与直连成功均不干扰隧道恢复刷新。真机闪断重连和诊断包刷新频率需实测，见 L66。

### 94.12 虚拟机回归批次与逐条证据

宿主机执行器在启动来宾前确认共享网络没有在用、专用 Tart 存储的基线存在且磁盘空间足够（§108.8）。整批原由一次 `alwaysconnect run --require-host-network-restore` 包裹，2026-12-12 起改为用户态网络加前后只读对照（§一百零八）。最多两个来宾槽位。冒烟组在槽位 1 先跑，同时槽位 2 先跑预计最长的一组；这一组的结果扣到冒烟通过才记入，冒烟没过就让它停在下一条用例或克隆前、结果作废并记为未执行，冒烟仍决定整批是否继续（2026-12-12 起，§108.6）。冒烟通过后其余各组按预计耗时从长到短进入空闲槽位，含卸载的组最后执行。冒烟之后各组从本批预装的签名候选镜像克隆，冒烟和 `fresh-base` 用例仍从基线克隆并完整安装；相邻的 `fresh-clone` 用例在复用核对通过时可共用一台（§108.7）。构建归档期间独占测试目录。来宾进程属于执行进程的进程组，正常结束逐台回收，中断时由批次入口终止该组进程再对照宿主机网络。

执行器按登记编号保存观察值、克隆和运行时间。缺入口、环境阻塞、注入自检失败和产品断言失败分别保存。断言首次失败后在新克隆里最多复跑一次，复跑通过仍记录为 `flaky`。外层回执缺失或宿主机仍有残留即停止。执行顺序、断网保护和证据格式见 `spec/vm-tests/README.md`。验证级别以每份来宾报告及宿主机模拟结果为准。
只改来宾脚本或用例时可用 `stage --reuse-app`。执行器核对上一次候选与当前提交的构建输入、归档 SHA-256、代码签名及随附组件，并为当前提交重新生成测试输入。无入口的用例直接记为未执行，没有已接入用例的组无需开机。

空闲体检可用 `batch --case DIAG-01` 在单台 APFS 克隆上复测。磁盘预检预留基线已分配块的大小，流程只安装候选 App 并执行体检。仍核对无活动来宾、宿主机网络前后状态与专用存储残留。宿主机空间不到 60 GiB 时，`HOST-01` 留在阻塞状态，复测报告不作为完整批次验收。

`HOST-04` 当时在虚拟机启动前与网络回执核对后请求同一个代理目标，只保存退出码和 HTTP 状态码。这个检查后来退出虚拟机批次，见 §108.8。

`HOST-03` 和 `HOST-07` 核对当轮克隆回收。来宾退出后即删除克隆盘，外层在正常、失败及中断后清除专用存储中已停机的测试克隆，保留基线和验收证据。收尾报告带可用空间及基线、测试盘分配块大小。复用签名归档时归档文件可共享同一份数据。验证入口为存储清理断言和带中断演练的签名来宾批次。

`regress` 复用同一组宿主机守卫、克隆与用例执行器。无人值守模式会记录冒烟和各组断言的结果，允许后续独立组继续运行。完成并回收克隆的组逐组写入 JSON 和 Markdown，续跑重做尚未落盘的组。只重跑失败项时，每条结果同时保留实际验证的提交。报告累计 Tart 启动次数和到 SSH 就绪的耗时，中断或启动失败只计次数。宿主机中断演练仍由验收批次单独验证。启动和续跑以 `spec/vm-tests/README.md` 为准。

代理网卡的来宾专项以真实套接字、系统解析和内核选路为证据。仅当接口含代理网卡的固定测试地址时才计为代理 utun。已配置的本地上游、旧连接和不受规则改动影响的活连接分别提供对照。来宾只在有时限的注入里改动防火墙，并在回执中读回原状态。离线路由快照和无上联的进程崩溃测量单列证据，实际签名来宾与授权网关均待测。旧通路和新通路的资源开销当时由 PRX-19 用同一段回环 SOCKS5 与 TLS 负载采样，这条用例只记录不判定，已删除，开销改由 EGR-20 与上一正式版对比并按上限判定。入口见 `spec/vm-tests/README.md`。

QE-3 的十条用例均通过签名 macOS 26.6.2 来宾验收，覆盖运行时组件验签、外部父进程拒绝、标准账号隔离、私有提权副本、合成凭据掩码、代理输入、畸形 DNS 应答、备用 DoH 和配置回滚。OWN-02 用不可执行的文件触发验签拒绝，核对停止连接、面板重装提示、断线保护及重装后的连接与重连。CFG-12 从设置界面导入带完整链接的分享，验证代理和选中的 DNS 即时生效，新出口规则暂停且开启后拦截。撤销后，配置快照、DNS 和代理路由恢复，原代理处理新的 HTTPS 请求，未改线路的同一条旧连接在四个阶段均可用。模拟 CSTP 网关的离线协议测试覆盖隧道内 TLS、两种 DoH 响应和可缓存的 DNS 答复切换。

### 94.13 后台服务断开时撤销旧的运行状态

EGR-12 的来宾在后台服务被替换时一度持续报告出口保护正在运行。控制连接的中断与失效现在立即撤销只开代理的运行确认，淘汰旧服务的代理状态回执。自建隧道的出口保护状态也要求后台服务可用。已有重启恢复流程向新服务重发设置和规则，新服务确认后，面板和命令行恢复运行状态。该变化由现有连接事件触发，复测入口为签名来宾 EGR-12。

### 94.14 虚拟机共享网络会再次跳过回环

2026-12-05 真机确认，共享网络虚拟机可以在前一次路由刷新之后再次写入回环跳过。旧版监听网卡的补救已随回环转发一起由 §九十五取代。宿主机的虚拟机网络回执曾按 §94.9–94.10 核对；2026-12-12 起来宾改用用户态网络，碰不到宿主机防火墙（§一百零八）。

## 九十五、分流代理虚拟网卡

### 95.1 IPv4 包解析与 TCP 改写

`split_proxy::tun_packet` 解析无 IPv4 选项且未分片的 TCP 和 UDP 包。TCP 保留 MSS 等选项；只改源和目的地址与端口，按 RFC 1624 增量更新 IPv4 和 TCP 校验和。UDP 可读取原始地址、端口及载荷。

TCP 以应用原始源和目的地址及端口为一条流，首个 SYN 分配虚拟对端端口。接收端用虚拟对端端口查回原始流，返回包据此改回原地址。最多同时保留 256 条映射，表满时已有流继续使用，拒绝新流。单边 FIN 保留半关闭连接，双边 FIN 或 RST 后保留 5 秒供最后的包通过；长期空闲 2 小时的映射在查找和表满时失效。映射端口按顺序轮换，减少过早复用。

验证级别：Rust 单元测试对照固定双向包及其校验和，覆盖 IPv4 分片、IPv4 选项、异常包长、TCP 正常选项、半关闭、空闲和容量限制。本步只编入单元测试，运行时接入见 [分流代理改用虚拟网卡方案](spec/split-proxy-tun.md)。

### 95.2 闸门与代理共用的网卡描述符

Rust `tun` 模块统一网卡读写，读取直接返回可原地改包的缓冲区。macOS 分支打开 utun、读取接口名、处理四字节地址族前缀。读取仍按调用非阻塞，写入仍阻塞。闸门继续用 `vpnc-script` 配置 macOS 网卡；Linux 测试继续用 `linux:<name>[:netns=…]` 建立 TUN 和默认路由。描述符设置为在执行子进程时关闭。

验证级别：Rust 单元测试用本机数据报套接字核对逐包读取、无包时立即返回、IPv4 和 IPv6 的写入前缀；真实 Linux 网卡和闸门往返由 CI 的 `gate-harness.sh` 验证。

### 95.3 代理网卡的 TCP 接收端

合成地址池保留末尾的 `198.19.255.248/29`，最后一个可分配地址是 `198.19.255.247`。网卡的本机地址应为 `198.19.255.249`，对端应为 `198.19.255.250`。

接收端可以监听已配置的代理网卡地址，在同一个线程等待网卡包、TCP 接入以及停止信号。网卡包按 §95.1 翻译，接收端以映射查回应用的原始地址及目的地址。分流规则、出口检查、代理握手和双向转发复用原接收端。本机代理防回环和连接切换使用原应用端口。

路由计划先按原长度裁去更具体的直连网段、已连接的本地网段及代理端点。同长度的分流直连和代理规则由代理优先。剩余片段超过一个地址时，父前缀保留回环拒绝路由，两个子前缀指向代理网卡。合成地址段与单个真实地址直接指向网卡。后台服务退出时，更具体的路由随网卡撤销，父前缀仍拒绝对应流量。单地址的重启空档待隔离来宾量测。

同一个 `proxy-routes` 台账支持旧版数值网关和本版接口记录，活动记录带开机标识、路由标记和网卡身份。后台服务写入台账后再修改内核路由，并读取内核结果。恢复工具只清理当前开机中身份吻合的旧记录，保留无法核对的记录。macOS CI 用真实网卡验证关闭描述符后接口路由撤销，拒绝路由保留，并验证恢复时清掉拒绝路由。

验证级别：Rust 单元测试验证地址池在预留段前回绕。CI harness `proxy-tun-check` 验证真实 macOS utun 和 Linux 网络命名空间里的 TUN，从 curl 的合成地址连接到测试 SOCKS5，核对代理收到的目的域名及应用收到的 HTTP 内容。后台服务的切换与路由台账接入另行验证。

### 95.4 代理网卡的 UDP 转发与回包

网卡来的 UDP 包直接提供应用地址和目的地址，按这对地址复用现有 SOCKS5 UDP 关联和流量统计。收到代理响应后，重新生成 IPv4 和 UDP 头，源地址和源端口是应用原先访问的地址和端口。每条流复用构包缓冲区，UDP 工作线程在等待上游时不持有网卡描述符。

没有可用 UDP 通道的目标由网卡回 ICMP 端口不可达，使只支持 TCP 的代理和受出口保护的目标能尽快回落到 TCP。出口保护继续在任何真实连接前判断，受保护的 UDP 不外发。

验证级别：Rust 单元测试逐字节核对 UDP 回包和 ICMP 引用的原始包头。Linux 与 macOS CI 的 `proxy-tun-check` 检查经 SOCKS5 的 UDP 往返、应用收到的原始源地址，以及 TCP-only 代理的 UDP 立即收到端口不可达。

### 95.5 启用代理网卡与兼容现有网络保护

只开代理和自建连接共用代理网卡及转换表。规则变化时更新路由，再结束去向或保护结果改变的连接并刷新系统 DNS。交接时保留网卡和仍适用的连接。退出、关闭代理或转到 Cisco 后，释放网卡及路由台账。现有登录和断线保护规则明确放行代理网卡的 IPv4 流量，DNS 授权规则仍先匹配。代理网卡流量由代理统计，连接页按内核当前路径分类。

后台服务在同一次开机内重启时，保留仍有台账记录的拒绝路由，直到新会话接手或服务退出。这样重启过程也覆盖可拆分的代理网段。恢复网络和正常停用仍撤销这些路由。

后台服务启动时及每 60 秒向保留地址发送一次绑定网卡的本机 TCP 探测，地址和网卡变化也会触发检查。检查失败时重新建立网卡并更新路由，仍失败则显示现有分流代理告警。体检核对网卡、实际路由和自检，诊断包记录网卡名、路由条数、无覆盖拒绝路由的单地址计数和自检结果。

验证级别：Rust 单元测试检查登录及已连接防火墙规则、分流代理与更具体直连的分类。macOS CI 的只开代理测试核对系统解析、实时规则更新与交接。签名虚拟机回归、真实 Cisco 连接及开销对照见 L68。

### 95.6 旧版代理状态迁移

后台服务启动时清除旧版代理锚点、释放其遗留启用引用。恢复工具继续识别旧格式的回环路由记录。代理由网卡转发，诊断读取网卡和路由结果。

### 95.7 防火墙变化时的代理验收

macOS CI 用真实网卡及本地 SOCKS5 服务核对三种情况：系统跳过回环、防火墙关闭、启用防火墙后清空子锚点。每种情况都通过实际的 TCP 与 UDP 流量验证。只开代理流程另测系统解析、存量连接和会话交接。来宾及宿主机的实测范围见 L68。

### 95.8 降低代理网卡的逐包开销

PRX-19（现已删除，由 EGR-20 代替）在同一签名来宾环境中分别向旧 PF、新 utun 通路发送 53 次 HTTPS 请求。后台服务的持续负载 CPU 中位数由 0.15% 升至 0.55%，常驻内存由 4.39 降至 4.36 MiB，唤醒均为 1 次/秒。空闲时两边 CPU 中位数均为 0%，唤醒均为 0.5 次/秒。采样反映进程总开销，无法单独归因到某个系统调用。

批量读取前的代理网卡循环每处理一包就重新 `poll`。TCP 接收队列无事件时也会取描述符创建锁，调用一次会返回空结果的 `accept`。新版只在接收端可读时调用 `accept`。macOS 的非阻塞读每轮最多处理 32 包，读空或达到上限就返回 `poll`，接收端和停止信号仍有调度机会。TCP 已有正向映射在同一次查找里更新时间。包头在原缓冲区更新，热路径无逐包日志。进出 utun 的读写属于新路径本身的成本。

验证级别：Rust 单元测试覆盖每轮上限、顺序、读空恢复及保留阻塞设备每轮一包的行为。实际 TCP、UDP 由 CI 的真实网卡用例验证。签名来宾 CPU、内存和唤醒当时用同样的 PRX-19 流量复测，结果见下。

同配置来宾复测中，旧 PF、初版 utun、批量读取后的后台服务 CPU 中位数分别为 0.15%、0.55%、0.35%，持续负载中每秒唤醒分别为 1、1、0。三版空闲 CPU 中位数均为 0%。三版从代理空闲到承载请求均增加 32 KiB。与初版 utun 相比，批量读取版在未启用代理时已多占 144 KiB，启用代理两种状态都多占 224 KiB。仅凭该样本无法把这部分差值归到逐包转发缓冲区。

IPv4 校验和与 TCP 伪首部复用同一份地址校验和增量。Apple Silicon 上隔离计算相同包头，优化构建的指令由 48 条减至 42 条。五轮各两百万次的单次计算中位数约由 6.37 ns 降至 4.25 ns。该结果只衡量 TCP 校验和更新。utun 相对旧 PF 仍需把每包读入用户态并写回内核，整进程 CPU 的剩余差值待同配置复查。

### 95.9 升级后的代理路由与一键体检

旧版可能遗留经回环的合成网段路由，导致新版拿不到同一个精确前缀并无法完成网卡自检。读到符合旧版特征的回环路由时，代理网卡用两个更具体的路由覆盖本项目保留的合成地址池。干净安装仍使用原来的一条路由。后台服务仅撤销台账中可确认属于本项目的路由。来宾 TUN-09 模拟保留旧路由并验证 HTTPS、自检和旧路由的读回。

防火墙体检和登录前检查复用调用链解析。体检完整读回过滤分支，接受已识别的仅入站拦截和非快速规则，同时要求保护入口唯一。额外快速过滤、调用链不完整、无法读取以及加载规则不同仍报告未确认。Darwin 会删除被同一段双栈规则覆盖的单栈放行。比较器只在同一个放行段内识别这项等价优化，不跨 DNS 等快速拦截规则。物理 IPv6 结论依赖完整保护证据。

DoH 体检沿原线路使用独立连接池，首选和备用各有两秒完成引导解析、TCP、TLS 和应答。普通 DNS 保留原总时限。只要首选通过就结束，备用通过仍显示留意，错配应答保持失败。改动只增加点击体检后的探测预算。DNS-22 用延迟和错配应答覆盖结果转换。现场复核见 L69。

### 95.10 代理网卡自检不再每分钟断开代理连接

0.7.1 现场：分流代理开启约 20 分钟后，经代理的长连接每 60.4 秒被切断一次，重试的请求也在下一个节拍断开。路由监听看到后台服务每分钟撤掉代理网卡地址、重新拉起网卡并重加路由。诊断包持续显示「确认路由 0 条，自检失败」，期间经代理的流量在两次重建之间仍然可用。

原因有两层。第一，网卡重建后系统可能复用同一个 utun 名称，却给出另一个网卡编号。`netstat` 只按名称显示网卡路由，台账里旧编号的记录因此和新网卡的路由对得上。清理时确认旧网卡已不存在，于是跳过删除，最后的读回却仍把新路由当作旧记录的残留，路由同步每次都报错。第二，每 60 秒的检查只要路由未确认就关闭网卡并重建，重建会结束所有经代理的连接，而同步错误又被直接丢弃，日志里没有原因。

修复：旧网卡已不存在的台账记录在清理读回时不再按名称比对，同步成功后台账只保留当前网卡的记录，已出问题的台账在升级后的首次同步中自愈。周期检查分三种结果：网卡自检通过且路由已确认则不动；网卡自检通过但路由未确认，只重新同步路由，不重建网卡、不断开连接；网卡自检失败才重建。路由同步失败的原因写入后台服务日志，同一原因只记一次，恢复后记一条确认。路由未确认期间，网卡事件也等到下一个周期再处理，避免同步自身触发的事件形成循环。

验证级别：Rust 单元测试用只按名称读回路由的模拟内核复现复用名称、编号改变后的同步失败，并确认修复后同步、再次核对和释放都成功；另测周期检查的三种处理结果。真实 Mac 上的回归见 L70。

### 95.11 自检应答被套接字过滤丢掉，代理网卡被误重建（2026-12-13）

0.7.12 现场：体检和状态都正常，后台服务的事件记录里约 21 小时有 175 次 `proxy-rebuilt`，每小时 5～14 次。每次重建都会结束所有经代理的连接。诊断包里的「代理没有回应」也多紧跟在重建之后。

本机实测：用普通用户按后台服务的方式探测（绑定代理网卡，连保留地址的 9 号端口，等 1 个应答字节），失败率稳定在 12%～15%。失败率与探测间隔（0.05 秒到 1 秒）和 DNS 负载都无关。抓包显示地址转换正确，接收端也接下了连接，随后只发出 FIN，没有数据也没有 RST。这就排除了映射缺失和连接数满两条路径，因为这两条都会以 RST 结束。同一台 Mac 上做对照：两个普通程序经本机局域网地址通信，服务端写 1 字节后立刻 `close()`，客户端有 13%～25% 只收到 EOF；先 `shutdown(SHUT_WR)` 再立刻关闭也一样；半关闭后等对方关闭，300 次全部收到。经 127.0.0.1 时 400 次全部收到。由此判断，是本机套接字过滤类网络扩展（VPN 客户端或安全软件自带的内容过滤）在关闭时丢掉了还没放行的数据，与本项目无关。旧的应答端写完立刻关闭，正好踩中这个窗口，周期检查于是误判网卡失效并重建。

修复：
- 自检应答端写出应答字节后半关闭，等对方确认收到我方 FIN 再关闭，最多等 2 秒（§95.12 的稳妥关闭）。
- 周期检查一次探测没收到应答时，立刻换一条新连接再探一次，两次都失败才重建网卡。

验证级别：Rust 单元测试覆盖一次失败后重探、两次失败才重建，以及应答为 1 字节后正常结束。稳妥关闭的测试见 §95.12。本机对照实验只证明这台 Mac 的过滤行为。装有过滤扩展的真实 Mac 上的回归见 L85。

### 95.12 经代理连接的末尾数据被套接字过滤丢掉（2026-12-13）

§95.11 的过滤行为不只影响自检，每条经代理的连接都会碰到。应用与后台服务的接收端之间走代理网卡，不是回环地址，所以接收端写给应用的数据同样要先经过滤扩展。本项目其他本机 TCP 服务都只绑 127.0.0.1：DNS 转发、Hysteria2 本地代理、出口保护桥和证书转接。两种关闭顺序各在回环地址上测 1000 次，没有丢失。

本机用 Rust 照接收端的系统调用做对照，经本机局域网地址测试，每组 150～300 次：
- 写完立即 `close()`：应用没有半关闭时丢 21%～70%，应用先半关闭时丢 87%～96%。写之前先等 5 或 50 毫秒也不改善。
- 半关闭后等我方 FIN 被确认再关闭：应用没有半关闭时 450 次全部收到。应用先半关闭时仍丢 81%～91%。这时我方 FIN 会越过过滤扩展还扣着的数据，对方确认 FIN 后，数据随即被丢。
- 应用先半关闭时，先等 5、20 或 50 毫秒再发 FIN，共 450 次全部收到。过滤扩展放行数据的延迟中位数约 1 毫秒，最长约 6 毫秒。
- `SO_NWRITE` 和 `tcpi_txbytes` 都看不到过滤扩展扣着的数据，不能拿来判断数据是否已放行。

修复（接收端，Rust）：
- 连接正常结束时，接收端先半关闭，等应用确认收到我方 FIN（TCP 状态到 FIN_WAIT_2、TIME_WAIT 或 CLOSED）再关闭，最多等 2 秒。读不到状态时不等。
- 应用先半关闭时，上游的 EOF 先等 50 毫秒再转成给应用的 FIN。应用这时已不再发送，只是晚 50 毫秒看到结束。
- 出错、规则改变或出口保护拦截时仍用 RST 立即结束，不受影响。

开销：正常结束时多一次 TCP 状态读取，通常立即返回；未确认时按 1、2、4……毫秒退避重读，最长 64 毫秒一次。应用先半关闭的连接多占用所在线程 50 毫秒。不新增常驻计时器。

验证级别：Rust 单元测试用接收窗口塞满的本机连接确认：FIN 未被确认时会等到上限，对方读完后立即返回。去掉等待后该测试失败。另一项接收端夹具测试确认应用先半关闭时，FIN 比末尾数据晚至少 40 毫秒；去掉这段宽限后该测试失败。本机对照实验只证明这台 Mac 的过滤行为。真实 Mac 上经代理网卡的回归见 L86。改前改后的 footprint、CPU 和每秒空闲唤醒需实测。

### 95.13 过滤扩展扣数据的时段，接收端朝外一侧同样处理（2026-12-13）

排查确认 §95.11–95.12 的丢数据是过滤扩展的缺陷、不是安全策略之后，用户问"我们能给修复一下吗"。扩展本身不归本项目，这一节把本项目这边能修的补齐。本机只读排查：系统防火墙关闭，路由和 pf 碰不到已写入套接字的数据。经本机局域网地址的连接两端都被内核内容过滤挂上（每 40 对连接挂上数增加约 80），回环地址不挂。启用中的套接字过滤扩展有三个，分别来自 VPN 客户端和安全软件，只读手段分不出是哪一个所致。内核日志里没有与丢失连接对应的过滤记录，看到的放行记录属于后台服务自己的连接（2026-12-14 更正：此前写成"判定日志是放行"）。

本机对照实验，经本机局域网地址，普通套接字（Python 与 Rust 各测），每组 150～300 次。场景是对方先半关闭，我方随后写入末尾数据并立即关闭：
- 主动连接一侧和被动接受一侧都会丢，分别丢 92%～97% 和约 92%。阻塞与非阻塞、先 `shutdown` 再关闭都一样。
- 我方先发 16、256、1024 或 4096 字节后仍丢 94%～96%；先发满 64 KB 后 150 次都没丢。
- 先完成一次"我方发、对方回"（如 25 字节换 10 字节，或 3 字节换 2 字节），之后 150 次都没丢。只有对方先发、我方后发时仍丢约 96%。

结论：过滤扩展在一条连接完成"我方发、对方回"或我方发满约 64 KB 之前扣住我方写出的数据，在这段时间里关闭或越过它发 FIN 就会丢。接收端朝外一侧经远端代理（SOCKS5、HTTP）时握手已完成这一步，经本机局域网地址的 SOCKS5 夹具在改前改后各 300 次都没丢。没有握手的朝外连接仍可能碰到：出口保护的本地网络直连和本机代理自己的连接，站点先半关闭、应用随后才发最后数据时。

扣数据是功能，丢数据是缺陷。先扣住连接开头一段做内容检查，是内容过滤的正常工作方式；用户看到这个规律后问"他是不是在分析内容啊"，答案是肯定的。丢数据不属于这一行为，依据有三条：
- 同一份数据晚几毫秒关闭就全部送达，可见过滤本来要放行。
- 公开的 XNU 源码（`bsd/net/content_filter.c`）里，有外发数据待判定时，`cfil_sock_shutdown` 把协议层的 shutdown 推迟到过滤给出最终判定之后。关闭时，`cfil_sock_close_wait` 最多等 `net.cfil.close_wait_timeout`（本机 1000 毫秒），等过滤给出放行或丢弃。只有目的地是回环地址、且还没有初次判定的连接才跳过这段等待。
- 过滤真要丢弃时，`cfil_action_drop` 会把套接字标为失效并断开连接。实测却是正常 FIN 抢在数据前面发出，毫秒级就丢，没有复位。

这与系统自己的设计不符。毛病出在某个扩展对关闭通知的处理，还是出在系统框架在对方已半关闭时的处理，只读手段分不清，需要 IT 或厂商逐个停用扩展复测。

修复（接收端，Rust）：
- 正常结束时，应用和上游两侧都先半关闭，等两侧都确认我方 FIN 再关闭，共用一个最多 2 秒的上限。
- 任一端先半关闭后，另一端的 EOF 都先等 50 毫秒再转成 FIN。§95.12 只处理应用先半关闭的方向，现在两个方向都处理。

开销：与 §95.12 相同，正常结束时多读一次上游的 TCP 状态，通常立即返回。不新增常驻计时器。

验证级别：Rust 夹具测试确认站点先半关闭时，给上游的 FIN 比应用末尾数据晚至少 40 毫秒；去掉这段宽限后该测试失败，间隔约 2 微秒。两侧等待确认沿用 §95.12 的机制测试，没有单独针对上游一侧的失败测试。没有握手的朝外路径没有用接收端本身实测，依据是同一台 Mac 上的普通套接字对照。源码对照只说明公开源码的设计意图，本机系统版本的实现可能不同。真实 Mac 上的回归见 L87。

## 九十六、0.7.2 后的加固与清理

### 96.1 体检结果与升级残留

自建连接的体检开头采集待核对的路由与规则，收尾只比较隧道、DNS 绑定、物理网卡、网关、DNS、开关与代次。新解析的直连地址可在体检期间继续入账，已采集的检查结果仍然保留。真正切换会话或规则代次后提示重测。后台服务用代理网卡的只读弱引用采集网卡与路由计划，离开连接锁和网卡状态锁后读回实际路由。网卡的停止和路由收尾仍由其独占所有者执行。

自建连接的体检给系统命令 3.5 秒总预算，单次读取最多 600 毫秒。系统 DNS、路由表、防火墙状态、规则及直连表与主动探针并行。体检只在请求时采集。App 等待后台服务回复最多 8 秒，超时使用 `checkup.timeout`，解析失败使用一般读取错误，收到旧版无标识的结果时提示核对后台服务版本。设置分别统计通过、有问题、留意、仅供参考。

代理网卡同步时，只尝试删除符合旧版特征的合成网段回环路由，前缀为 `198.19.128.0/17`，下一跳为 `127.0.0.1`，网卡为 `lo0`。读回确认移除后装一条指向代理网卡的 `/17`。旧路由仍在时沿用 §95.9 的两条 `/18` 覆盖。主菜单栏进程启动后，在普通用户的后台队列清理其 App 支持目录中特定名称的旧 `alwaysconnect-vpnc.sh` 普通文件，保留符号链接及目录。

验证范围：Rust 单测覆盖 DNS 新增直连路由与切换规则代次，也覆盖旧路由删除、删除失败回退、再次同步和退出时的路由收尾。Swift 夹具模拟超时、迟到回复、旧格式、损坏和空白结果，验证只完成一次和四类计数。隔离 macOS CI 在系统路由表注入并回读旧路由。TUN-09 在 `scripts/vm-tests/cases_tun_data.rb` 检查代理运行时的覆盖路由、HTTPS 和体检，在 `scripts/vm-tests/host.py` 复核旧路由。真实升级、体检以及改前改后整进程的 footprint、CPU 和每秒空闲唤醒需按 L71 实测。

### 96.2 命令行 DNS 状态、诊断格式和计时器容差

自建连接已连或只开代理已运行时，`status --json` 按需从匹配版本的后台服务读取自定义 DNS 健康记录。
有任一线路近期全部失败时，`dns_health` 为 `failing`，其余为 `no_alert`。读取不可用时沿用本次会话最近一次仅含 DNS 的结果，无记录时显示 `no_alert`。
`watch` 使用同一份布尔状态，连接状态切换时清除，晚到的旧会话回复作废。状态查询沿用三秒超时的后台服务请求。

诊断包的实际掉线时长保留一位小数，睡眠期间标为「是」或「否」。Cisco 模式或收到时间线内容时显示 Cisco 引擎时间线，自建模式收到时间线不可用的占位回复时省略该段。
连接页的五秒刷新容许一秒延迟，向导后台服务步骤及面板活动的两秒计时容许 0.4 秒延迟。

验证级别：Rust 单元与 Swift/Rust 导出夹具覆盖诊断格式、时间线选择。模拟内核验证多个原因合并为一次 DNS 刷新。
真实会话的命令行字段、诊断导出及开销仍按 O1 和 L48 核对。

### 96.3 分流代理 TCP 每条连接由一个线程转发

连接完成代理握手后，两个 TCP 套接字切换为非阻塞模式，由原来的接入线程等待 `poll` 并双向转发。每个方向在第一次读取时分配一个 16 KiB 缓冲区，保留尚未写出的字节。在一个方向读到 EOF 后，向对端关闭该方向的写端，反方向可继续转发。套接字出错时结束连接。空闲时阻塞等待，无定时唤醒。

Hysteria2 从写出首块请求开始计算首回包等待时间。等待期和鉴权检查期间继续转发上行，避免需要多块请求数据的连接延迟一个等待周期。鉴权失败继续按原条件结束连接并记录原因，成功仍在收到并转发第一次下行数据后记录。流量统计按实际转发字节计数。

验证级别：Rust 单元测试使用本机 TCP 套接字覆盖同时传输大块数据、两种半关闭顺序、连接重置、Hysteria2 首次上传失败及较大的首请求。真实后台服务的并发资源对照见 L72。

Apple Silicon Mac 回环测试让独立 Rust 进程同时转发 20 条经本机 HTTP 代理的 TCP 连接。每轮每条连接双向各传 16 KiB，两轮之间间隔 20 ms。旧版到新版的进程总线程数为 42 → 22，负载中的物理内存（`footprint`）为 3472 → 3072 KiB。`top` 五次一秒采样的 CPU 中位数为 10.6% → 10.5%，`idlew` 均为 0。开流前两版各有 2 个线程，空闲 CPU 与 `idlew` 均为 0，物理内存为 1888 → 1856 KiB。

### 96.4 检查脚本、临时文件与历史代码清理

CI 和本机检查都运行代理崩溃测量、体检条目标识及性能采样的三组 Ruby 单测。来宾代理体检固定核对 `proxy.tun`；代理网卡是否存在仍按系统接口上的代理地址判断。

本机构建和检查把日志及测试夹具放在每次运行独立的临时目录，正常退出、报错或收到退出信号时清理。构建打包失败时先输出日志尾部。

卸载时如果找不到网络恢复脚本，兜底清理会读取旧版代理防火墙引用文件，仅对有效的数字令牌执行 `pfctl -X`。卸载测试用假文件系统和命令日志验证缺失恢复脚本时的调用，并验证无效令牌会被跳过。

删除未被调用的 Rust DNS 路由模块、Swift 防火墙封装和会话结构，以及 16 个无人调用的 C 导出。会话驱动保留在 Rust 内部。XPC 协议签名沿用原定义。

验证级别：Ruby 单元测试、脚本级断言、Rust 单元测试和 Swift 编译链接。卸载兜底仅在命令替身中测试。

### 96.5 Rust 核心拆分与代理链接解析迁移

`oc_engine.rs` 保留引擎入口和共享状态，将连接生命周期、分流与路由、状态查询和体检分别移到子模块。`dns_forwarder.rs` 保留监听、解析调度和工作线程，将 DNS 报文、分流规则和上游交换分别移到子模块。调用方沿用原 Rust API。

代理编辑和配置导入经 `ac_proxy_link_parse` 读取 Rust 的解析结果。SOCKS5、HTTP、无前缀、IPv6 地址、逗号写法沿用原字段和校验文案，Hysteria2 继续复用已有的解析器。通过 `unicode-segmentation` 保留旧解析的字符边界。设置保存格式和代理摘要沿用原定义。

验证级别：Rust 单元测试覆盖引擎、分流与 DNS，Swift 脚本级断言经 Rust 静态库覆盖代理链接和配置导入，ABI 检查覆盖新增入口。另用同一组 11,009 条输入对照迁移前后的字段与错误文案，结果一致。

### 96.6 App 的后台服务客户端按职责拆分

`HelperClient.swift` 集中定义可观察状态、保存的属性、初始化、XPC 传输和状态推送。读取和清除密码缓存的两个方法与私有缓存留在同一文件。
`HelperClient+Connection.swift` 管理连接、登录保护、证书转接、重连、断开与退出。`HelperClient+SplitProxy.swift` 管理分流直连、分流代理和出口保护。
`HelperClient+OnDemand.swift` 接收按需连接事件。`HelperClient+ServiceAdmin.swift` 包含后台服务安装与更新、网络恢复、体检、诊断和掉线记录。
五个文件由同一个 App 目标编译。只有扩展跨文件需要的成员使用模块内访问级别。XPC 协议、状态转换和方法实现沿用原定义。

验证级别：Swift 本机编译链接、Xcode 工程的 App 目标编译，以及从实际源码提取的网关解析、证书状态和按需连接脚本级断言。功能登记检查还覆盖界面直接调用扩展中的修改方法。

### 96.7 文档同步与功能覆盖核对

交接文档只保留 0.7.x 当前状态和待验收项，README 同步四步向导、代理虚拟网卡和 Hysteria2 的验证范围。诊断页导出已有体检结果时，诊断包的 `checkup` 段包含自建连接绑定路由与分流直连路由的判定。路由台账和待清理记录的脱敏汇总、离线暂停的命令行原因、逐连接流量查询与过滤、掉线通知合并开关是否纳入分享，仍列在 [功能登记](docs/features.toml)。

验证级别为源码对照与 `scripts/feature-coverage-check-test.sh` 脚本断言。各项运行行为的验证记录见前文和 [Mac 实测清单](docs/mac-proof-checklist.md)。

## 九十七、发布回归与架构门禁

### 97.1 代理长连接、体检背景负载与并发开销

签名来宾的核心回归核对代理网卡的 TCP、UDP、Hysteria2 与旧路由清理，也覆盖一键体检、DoH、配置分享、凭据和开销采样。DIAG-12 先用受控慢 DoH 证实体检仍在进行，再发出退出命令。退出后核对直连、设置恢复和重新启动后的体检。

- **TUN-10** 重现 0.7.1 出错时的网卡状态（§95.10）：先另开一块编号更靠后的 utun，再强杀后台服务，恢复后的代理网卡名字不变、编号变了，而路由台账还记着旧编号。不先占一块 utun，macOS 会把同名同编号还回来，造不出这个状态。名字或编号不符合这个前提就记 `inject-failed`。之后一条 TLS 长连接跨越两次 60 秒检查，持续至少 130 秒，按原套接字往返，采样网卡编号与收发计数，核对 `proxy.tun`、实际选路和路由台账。体检、台账与诊断包确认的已安装路由应保持一致。下面 0.7.4 的记录用的是旧做法：由用例主动重建网卡，重建前后各测一条连接。
- **DIAG-13** 先让两个代理 DNS 上游都停止应答并核对 `failing`，恢复后同时向转发器查询普通域名和命中代理规则的域名。用夹具记录应答，核对两路解析与连续三次体检均有重叠，三次条目标识相同、核心项通过且状态为 `no_alert`。
- **PRX-21** 在代理空闲、20 条 TLS 连接都持续交换数据及连接关闭后采样同一后台服务。线程增量上限为 26，关闭后最多比空闲多 4。带载及关闭后物理内存增量上限分别为 16 MiB、8 MiB。

验证级别以签名来宾逐条结果、宿主机网络恢复回执及克隆回收报告为准。用例注册与入口由仓库检查脚本核对。真实网关、自建 VPN 隧道和 Intel Mac 的验证仍见 [Mac 实测清单](docs/mac-proof-checklist.md)。

0.7.4（构建 44）在签名 macOS 26.6.2 来宾分批通过 13 条核心用例及以下三条新增用例。TUN-10 重建前后分别保持 130.9 秒和 131.0 秒的原连接，路由台账均确认一条。DIAG-13 三次体检各有 12 项，状态从双上游故障的 `failing` 恢复为 `no_alert`。PRX-21 记录线程数 11 → 31 → 11，物理内存 4.42 → 5.42 → 5.05 MiB。宿主机网络回执匹配，无剩余网络项或测试克隆。

### 97.2 CI 与本机架构门禁

`scripts/arch-guard-check.py` 与离线夹具随 CI 的 `checks` job 和本机并行检查运行。门禁检查四项约定。

- Rust 与 Swift 生产文件最多 1,400 行，独立 Rust 测试文件除外。历史大文件有各自的固定上限。PR 同时对照目标分支的实际行数，文件只能缩减，降到 1,400 行后按通用上限执行。`ffi.rs`、`cisco.rs` 和 `egress_control.rs` 拆分后已移出历史名单。
- Rust 的公开 C 导出须在产品或 Swift 测试夹具中有 `@_silgen_name` 声明。测试模块不计入。四个旧导出已移除，`LEGACY_FFI` 清零。FFI 子模块改动与模块根一样触发 Intel CI。
- App 的 `Timer.publish` 调用必须显式传 `tolerance:`。后台服务的计时器上限为已有的两处空闲退出计时器，PR 同时核对目标分支的数量。
- 功能登记的自动脚本须在 CI 的 `run` 步骤或本机已排程的检查中调用。手工真机与虚拟机脚本有单独入口。Shell 测试、本机检查与构建脚本用 `mktemp` 创建临时文件，允许只读断言读取被测对象产生的固定路径。

验证级别为静态扫描和离线正反例。脚本调用检查识别命令位置、解释器、运行步骤及本机排程。测试运行结果由对应的 CI 或本机检查提供。

`core/src/split_proxy/hysteria.rs` 与 `core/src/config_share.rs` 保留模块根。Hysteria2 将链接及规则解析、客户端进程、日志、按需探测分别放入子模块，配置分享将导出、文件解析、导入预览与合并拆入子模块，测试单独存放。两组生产文件均执行 1,400 行通用上限。

### 97.3 CI 快速回归与本机巡检

CI 用防火墙桩和真实状态处理代码核对受保护登录、重连、无引擎封网、连接成功和断开。连接成功后仍可有允许隧道通行的防火墙规则，命令行撤销断线拦截提示。测试也覆盖等待期间手动断开、离线防抖期间拒绝启动新进程、撤销兜底的跨进程时限和指纹保留。代理输入、畸形 DNS 应答、出口保护 DNS 备用端点、配置导入和凭据掩码使用 Rust 单测或脚本级断言。回环 CSTP 夹具在 `macos-openconnect` 和本机检查中验证双向 TLS、认证及隧道协议交互。

`host.py schedule` 复用签名来宾回归执行器。预览只读 Git、用例登记和可用空间。执行时与手动回归共用存储锁，另持有巡检锁。清理停止的测试克隆后检查磁盘，默认门槛 35 GiB。整批来宾原由 `alwaysconnect run --require-host-network-restore` 守护；2026-12-12 起改为批次前后只读对照宿主机网络，退出码 6 写入告警并终止该轮（§108.3）。历史按档位对比当轮实际跑过的用例，只有此前失败且本轮通过的用例才记为已修复。

验证级别为 Rust 单测、脚本桩和回环协议检查。签名来宾端到端仍按登记表验收，首次完整巡检安排在后续工作包。手动入口、报告和定时模板见 [虚拟机用例与执行指南](spec/vm-tests/README.md#本机巡检)。

### 97.4 界面状态、开销与日志来宾回归

界面用例从虚拟机控制台读取实际菜单栏面板与设置窗口，并与命令行、来宾防火墙和受控请求核对。断线保护分别读取 App 崩溃前后的面板、命令行持有状态和 pf 规则。出口保护用受控 HTTPS 源站观察允许、拦截与例外，分流代理用可独立停用的两个 SOCKS5 监听器核对数量和状态。网速用 50 MiB 的受控下载对照客户端吞吐，检查代理栏和直连栏归属，以及传输结束后代理读数归零。

开销用例在同一签名来宾依次运行上一正式版与候选版。每个阶段保留四个一秒样本和中位数，比较 App 与后台服务的物理内存、CPU 和空闲唤醒。日志用例在隔离来宾写入合成填充行，执行 1,000 次代理规则变动和一次连接，验证后台服务保留受限尾部，App 与证书转接在越过上限后重新写入。

验证级别覆盖用例登记、离线断言及 macOS 26.6.2 签名来宾。QE-4 十二条用例累计通过，待补清单清零。CLI-11 五次操作的三处读回均在 2.82 秒以内。OD-02 验证物理服务搜索域触发自动连接，撤销后断开。OD-03 在设置中核对风险标记、HTTPS 选项及明文断开规则被拒。来宾批次的宿主机网络恢复回执一致，测试克隆已回收。首轮夜间巡检单独核对。

### 97.5 图形诊断与流量回归的 OCR 取证

全量失败时的截图显示 DIAG-11 的诊断设置页已显示「导出…」，全屏 OCR 没识别这个按钮。执行器先定位「诊断包」行，再放大识别同一行右侧的实际按钮。TRF-02 的截图显示两栏均为零，直连栏的裁剪边界切掉了零的左侧。裁剪区域向左移后仍严格解析速率和单位，覆盖代理栏和直连栏的归属判定。

CFG-12 的两次复现均打开了面板。来宾的本地网络授权对话框盖住了面板说明，测试等待超时。分享测试用已有的来宾授权识别处理这个对话框，再按原步骤核对预览、导入和撤销。

验证级别为脚本级和签名来宾。重放全量失败截图时，导出按钮和两栏零速率均能读到。DIAG-11 与 TRF-02 的来宾复跑通过。CFG-12 的新克隆已完成预览和 DNS 选择，后续自建连接等待超时，整条用例仍失败。

### 97.6 TRF-02 按下载箭头定位速率裁剪区（2026-12-13）

TRF-02 九次里只过两次，失败报「没读到空闲的代理」或「没读到代理下载」，而截图上两栏速率清楚可见。原因在执行器的裁剪定位。§97.5 用 OCR 返回的「代理」「直连」标签中心当裁剪区左边，Vision 有时把标签前的彩色圆点并进同一个文字框，有时不并，标签中心因此在相邻两帧之间左右跳约 12 像素（2048 宽的控制台）。下载行里「↓」与数值之间只隔一个空格，约 11 像素，跳动比这段间隙还大。直连栏中心偏左时，裁剪区含进箭头右缘，读成「• 512 B/s」「, O B/s」，严格解析拒收。代理栏标签框不含圆点时，裁剪区切掉数字左侧，读成「) B/s」。通过轮次的两帧里标签像素完全一致，OCR 给出的直连中心却分别是 0.7791 和 0.7849。

现在标签只用来定行和大致的栏位，执行器在下载行的像素里找标签下方的第一个深色字形，即「↓」，裁剪区从箭头右缘后约 5 像素开始。箭头总由面板画在数值前面，找不到箭头时该栏不出读数，用例照常重试，速率仍严格解析。

面板上方出现 DNS 查询失败的橙色横幅时，速率卡片整体下移，裁剪区跟着标签走，不受影响；有无横幅的截图都能读出。

验证级别为脚本级。用宿主机同一个 OCR 程序离线重放 14 张有速率卡片的历史截图，其中 4 帧旧逻辑读错（3 张失败截图和 1 张通过轮次的中间帧），新逻辑全部读出与截图一致的两栏读数。把标签中心左右平移 ±0.009，裁剪区不变。签名来宾复跑需实测。

## 九十八、网络现场留证

维护者于 2026-12-07 确认现场留证常开，设置页没有开关。后台服务私有日志可保留排查所需的地址。诊断包只使用脱敏后的数据。

### 98.1 网络事件与写操作日志

后台服务通过 Darwin `PF_SYSTEM/SYSPROTO_EVENT` 接收 Apple 网络类事件，记录 IPv4 地址变动、地址冲突、路由器 ARP 失败、物理网卡链路变化和接口增删。连接模式各自的路由监听器生命周期短于后台服务。后台服务把留证套接字挂到已有的系统事件队列，覆盖登录前和两次连接之间的事件。同一类型和接口按 10 秒窗口合并，由已有的空闲检查或退出收尾输出计数。收集最多 64 组，超出另计。后台服务在已有的空闲检查中修剪日志。

防火墙装载记录集合类型、规则数、网关数、登录端口、规则文本 SHA-256 前 12 位和操作结果，清空记录原因及结果。路由按命令和角色合并已确认的命令回执，冲突、失败和未确认项单独记录。连接清理同时记录跳过原因，后台服务回收遗留进程时记录进程名和信号，自建连接记录启动、隧道就绪和子进程退出时已知的物理网卡、路由器与隧道接口。

验证包含 Darwin 合成事件解析、窗口合并和防火墙及路由日志格式的 Rust 单测。实际内核事件与真实网关的联动按后续来宾用例与真机清单验证。

### 98.2 采集与保存网络现场

内核的路由器 ARP 失败、地址冲突、外部网卡地址删除、网关探测失败和代理或 DNS 的网络不可达错误可触发采集。保护撤销后 60 秒内的故障额外标明撤销时间关系。后台服务替换使用私有更新标记，旧版服务停止前和新版启动完成后分别申请采集，首次跨入支持留证的版本从新版启动时开始记录。

Rust 按需读取关键地址的内核选路、默认路由、网卡地址和路由器 ARP 表项，同时记录防火墙实际规则摘要、系统转发参数、进程内连接状态和最近 60 秒的写操作。读取工作在临时线程执行。每个触发原因 5 分钟最多一份，所有原因每小时最多 6 份、每天最多 30 份。已用额度跨后台服务重启保留，跳过次数写入下一份现场。

每份文本最多 32 KiB，写进后台服务私有日志，并原子地写入后台服务支持目录下的 `incidents/`。目录仅所有者可访问，写时禁止跟随符号链接，只保留最近 20 份。卸载递归清除目录和更新标记。

验证包含 Rust 的滚动限频、截断、受限目录与轮换断言，Mac 上的回环选路只读测试，以及卸载与后台服务替换脚本断言。故障触发、升级前后现场与真实网关仍需来宾或真机验证。

### 98.3 免密读取与可分享诊断

已认证的命令行连接经菜单栏 App 调用后台服务。匹配版本的后台服务提供固定的现场及日志读取操作，App 等待最多 3 秒。`diag snapshot` 请求现场采集，`diag incidents` 列出已有现场并可按编号读取，`logs` 按来源和时间窗读取最多 2,000 行。`--redact` 使用固定事件码与角色化摘要。诊断页提供「采集现场」，体检用 ARP 表项和最近 10 分钟失败计数给出「路由器可达」。

App 发起登录时生成一个 8 位编号，经同证书 XPC 通道交给后台服务。相关日志与现场带有该编号。证书转接记录系统错误名和网卡，连续三次收到网络或主机不可达时申请一份现场。用户动作写入 App 的 `app.log`。证书转接继续使用 `relay.log`。

App 和后台服务各将结构化事件原子地保存到自己的 `events.jsonl`。只保留 14 天内最多 500 条，文件最多 256 KiB。同类事件在一分钟内合并。导出合并两侧最近 200 条至 `[events]`，并附上最近五份现场的 `[network.incidents]`。导出内容使用固定事件码、角色、计数、编号和结果，用于分享。卸载清除两份持久历史。

脚本验证命令行参数、控制通道授权和诊断包的脱敏边界。Rust 单测覆盖事件合并、限额与重新打开存储后的历史保留。签名来宾用例覆盖后台服务与 App 跨进程的行为。

### 98.4 来宾回归与真机验证

OBS-01 至 OBS-06 验证路由器 ARP 故障、登录时网关路径、服务替换前后现场、持续故障的留证限额、读取授权和跨重启错误历史。物理网络变化限定在签名来宾，宿主机当时由 `run --require-host-network-restore` 核对并恢复（2026-12-12 起改为用户态网络，§一百零八）。实际工作网络的升级和登录见真机验收 L74。

在签名 macOS 26.6.2 来宾分轮验证，六项均通过。路由器故障期间同时读到 ARP 日志和现场，撤销后体检通过。六分钟代理故障内同一主动采集原因保存一份，目录共五份，最大 4,799 字节。获授权的当前用户可免密读取，未签名 XPC 调用及其他 UID 对控制套接字的访问被拒绝。App 与后台服务各重启后，诊断包仍包含先前的登录传输失败、代理不可达和本轮服务替换。登录夹具用正常退出和重开完成连接清理。

宿主机网络指纹核对通过，共享网络造成的回环跳过已还原。收尾可用空间约 112 GiB，基线分配约 25.93 GiB，测试盘占用及残留克隆数均为零。本机隔离进程以相同的空闲计时器比较监听和历史写入启用前后，物理内存 1,504 → 1,792 KiB，采样 CPU 均为 0.0%，每秒空闲唤醒均为 0。该数据的测量对象为隔离进程。

### 98.5 测试程序不写用户的 app.log（2026-12-12）

2026-12-12 排查合盖后直连时发现，用户 `~/Library/Logs/AlwaysConnect/app.log` 里有成串的假事件：同一秒 8 条 `disconnected role=on-demand`、一条 `login-preparation-failed role=service-unavailable`，随后是 `split-proxy-disabled role=cli`、`drop-protection-enabled role=cli` 和 12 条 `gateway-connected`。出现时间与本机检查开始的时间吻合（例如 03:58 开始 `cargo test` 和 `local-checks.sh`，04:00 出现这一串）。原因是 `ac_event_history_record` 只看是否为 root，非 root 进程记一条事件就写一行用户日志，没有改向。本机检查里编进 `Observability.swift` 的测试程序（如 `on-demand-test.sh` 的接线测试）因此把合成事件写进了用户真实的日志，这会误导排查。

现在只有启动过事件历史的进程才写 `app.log`。事件历史只在菜单栏 App 启动时由 `Observability.start(at:)` 初始化。后台服务也会初始化，但它以 root 运行，本来就不写这个文件。设置窗口子进程不初始化，它的动作经父子通道交给菜单栏 App 执行并记录（§32.15），所以面板事件照常进日志。测试程序都不初始化事件历史，也就都不再写。这是宿主机隔离改造的第一批，见 `spec/vm-host-isolation.md`。

验证级别：Rust 单测覆盖四种组合（已启动或未启动、root 或非 root），只有"已启动且非 root"会写。本机跑 `scripts/on-demand-test.sh`（接线测试全部通过），前后对比用户 `app.log`，行数和内容都没有变化（1121 → 1121）。同一测试在旧代码下写入的那一串事件，是由时间吻合和代码路径推断的，没有在旧版本上重跑复现。菜单栏 App 自身的事件照常写入，需要随下一版安装后确认（无新增常驻路径，开销不变）。

### 98.6 现场不再把上一份现场的写操作当成最近写入（2026-12-18）

2026-12-18 巡检维护者的 Mac 时发现，后台服务日志里的现场带有 `recent-write=recent-write=…` 这样层层叠加的前缀，最多叠了十一层。12-18 的现场还把 12-17 升级时的防火墙清空（`reason=legacy-proxy`、`startup-no-record`）列成「最近 60 秒的写操作」，排查时会误以为保护刚被撤过。

原因：现场是一整段多行文本，作为一条日志写进后台服务日志，只有第一行带时间戳，其余各行（包括 `recent-write=…`）没有时间戳。采集下一份现场时，「最近写入」按第一个空格切出时间戳再与 60 秒前比较。对 `recent-write=2026-…Z [guard] …` 这样的行，切出来的是 `recent-write=2026-…Z`，字母排在数字后面，比任何时间戳都大，所以总被当成最近的写操作，加上一层前缀再抄进新现场。这些旧行在日志里离末尾更近，还会挤掉真正的最近写入（只取最后 32 条）。日志也因此每份现场多出最多 32 行。

现在只有以 `YYYY-MM-DDTHH:MM:SSZ` 加空格开头的行才算写操作，现场自身的行一律不算。日志条目的格式抽成 `network_guard::log_entry`，写日志与测试共用。只改 Rust，不改界面、设置和现场格式。

验证级别：整环模拟（OBS-08）。用产品的现场格式与日志条目格式，在临时日志里连续采集三份现场并逐份写回，每份只列 60 秒内的两条写操作，三份相同。去掉修复时第二份就多出上一份的旧行，用例失败。真机上的效果需装新版后再看现场（本次没有在真机上重新采集）；不涉及常驻路径的开销。

## 九十九、一键体检重读与防火墙判定

### 99.1 系统读回短暂失败

防火墙启用状态同时参与「实际防火墙配置」「pf 已开启」和「物理公网 IPv6」的判断。0.7.4 任一次读取失败都会把这三项标为有问题，而第二次体检读到状态后可以同时通过。

一键体检的系统命令读取失败时，在本轮原有时限内自动再读一次。单次尝试仍受原有上限约束。读到明确异常继续报「有问题」。防火墙状态、规则、调用链、已有状态表或直连放行表读不完整时，受影响的结果显示「留意」，详情指出缺少的读数。独立确认的失败优先于缺失读数。重复体检重新采集系统状态。

判定影响诊断页、命令行与诊断包中的体检结果，复用既有项目标识和「留意」状态。读取重试只在体检期间运行。登录保护的核验与防火墙写入沿用原路径。

Rust 单测覆盖第一次读不到、重读成功、连续读不到、明确禁用及读取不全时仍发现规则不匹配。同一台 Apple Silicon macOS 26.6.2 来宾运行改前、改后签名测试程序，注入防火墙状态命令超时，正常时读取来宾真实防火墙状态，其他输入用夹具。0.7.4 首轮三项报「有问题」，立即复测全部通过。修复版首轮在本轮内重读成功，连续两次超时时三项显示「留意」。真实网关上的回归按 L73 核对。

## 一百、历史豁免清零与功能覆盖收口

### 100.1 路由台账脱敏汇总与命令行缺口补齐

补齐功能登记中剩余的五项历史待办，使 `docs/features.toml` 待办数归零：

- **诊断包路由台账脱敏汇总（`route.ledger`）**：`core/src/route_owner.rs` 新增只读 `sanitized_summary`，核对当前开机标识并仅输出布尔与计数（开机标识是否匹配、隧道默认路由有无、直连路由条数、代理路由条数、待清理记录数），不带任何地址、域名或网关信息。经既有可观测性汇总通道送入诊断包 `[route.ledger]`，不新增 XPC 方法。
- **离线暂停命令行区分**：`ControlStatus.snapshot()` 保持 `connection.state = "reconnecting"` 向下兼容，同时补充 `connection.pause_reason`（无物理网络暂停时为 `"no_network"`，否则 `null`）；`status` / `watch` 文本输出显示「等待网络恢复（暂停重连）」。
- **命令行逐连接流量查询（`traffic`）**：新增只读动作 `traffic [--via <all|vpn|proxy|direct|local>] [--query <关键字>] [--json]`，按需向后台服务读取当前连接并复用界面分组与筛选规则，不留常驻轮询或内存快照。
- **掉线通知合并开关（`notificationAggregation`）**：与菜单栏网速、全局热键同属本机展示偏好（命令行键为 `local.notification_aggregation`），在功能登记中明确记为不随配置分享（维护者 2026-12-07 确认按建议收口）。

验证级别：Rust 单测覆盖路由台账计数、严格反序列化拒收未知字段、离线暂停与 `traffic` 参数及文本渲染；`scripts/diagnostics-redaction-test.sh` 校验 `[route.ledger]` 零敏感信息；`scripts/control-test.sh` 覆盖 `traffic` 筛选与离线暂停状态；`scripts/feature-coverage-check.py` 与 `scripts/feature-coverage-check-test.sh` 核对 0 pending entries。真实联网下的逐连接流量与台账汇总仍属真机验证范围。

### 100.2 设置页拆分与受保护登录重试状态机迁入 Rust

- 按设置页职责将 `Sources/App/SettingsPages.swift` 拆分为 `SettingsPages.swift`（容器与通用辅助）及 `GeneralSettingsPage.swift`、`CredentialsSettingsPage.swift`、`SplitSettingsPage.swift`、`DiagnosticsSettingsPage.swift` 五份文件（均低于 450 行），同步将 `scripts/feature-coverage-check.py` 对 `LeakCheckItem(id:` 的扫描扩展至 `Sources/App/*.swift`，并将 `Sources/App/SettingsPages.swift` 与已低于 1,400 行的 `Sources/Helper/HelperDaemon.swift` 移出 `scripts/arch-guard-check.py` 的 `LEGACY_LINE_LIMITS`。
- 将 `§69.10` 受保护登录在后台服务无响应时最多重试两次、每次间隔 1,500 ms 的状态与计数迁入 Rust（`core/src/protected_login.rs`，经 32 位整数 C ABI 供 `Sources/App/ProtectedLoginRetry.swift` 薄壳调用），`HelperClient+Connection.swift` 仅保留延时触发壳与提示文案；`§32.5` 迁移清单全部清空。

验证级别：Rust 单测覆盖重试次数上限、定时消费与重置；`scripts/on-demand-test.sh` 以真实 Rust 静态库和生产接线断言覆盖 §69.10 全路径；`scripts/ffi-abi-check.py`、`scripts/arch-guard-check.py`、`scripts/build-local.sh --tests` 与 CI（含 `macos-intel`）通过。

## 一百零一、0.7.5 本机复检与遗留问题收口

### 101.1 后台服务版本匹配缓存与设置窗口断连记录

0.7.5 开启出口保护时，每轮 4 秒状态轮询会在主线程重复读取签名，真机样本约有 139 次/分钟 `SecKeyVerifySignature`。App 现在每个进程只读取一次自身的开发团队签名信息。后台服务版本匹配使用包内二进制、已装二进制和启动项清单三个文件的指纹，包括设备、inode、大小以及纳秒精度的修改与变更时间。指纹相同时直接复用匹配、不匹配或未知的结果。指纹有变化才重新读签名或安装回执。计算期间文件变化时丢弃本次结果，安装回调和 XPC 断连也会清空缓存。出口保护调用与立即重试登录只检查一次版本匹配。缓存只用于界面状态和 XPC 兼容判定。提权验证仍由后台服务逐条校验审计令牌，以及 `PrivilegedBundle` 按证书校验 root 私有副本执行。

设置窗口结束只读 XPC 查询时，先清除本地连接引用和两个回调，再关闭连接。菜单栏 App 的实际断连通过既有传输故障入口记录 `xpc-disconnected`。

验证级别：`scripts/helper-installer-test.sh` 使用临时文件与可计数的签名结果替身检验缓存命中、二进制替换、回执回退、清空及并发，并静态断言只读连接关闭顺序和日志接线。本机隔离进程使用相同的签名夹具与 4 秒查询间隔，各采 12 个一秒样本。预热后三轮调用 Security.framework 的次数从 15 降到 0，`phys_footprint` 从约 1,888 KiB 降到 1,712 KiB，CPU 中位数均为 0.0%（峰值 0.1% → 0.0%），每秒空闲唤醒均为 0。装版后需在相同出口保护配置下复测完整 App 的 `SecKeyVerifySignature` 频率、footprint、CPU 和每秒唤醒，以及打开和关闭设置时的日志。

### 101.2 流量连接过滤与诊断包整理

- 流量页与 `alwaysconnect traffic` 共用 Rust 连接列表。生成记录前跳过远端地址为代理网卡两端保留地址的套接字。应用使用的代理合成地址、代理服务器连接、回环及普通直连和 VPN 连接仍按实际线路分类。
- 自建连接导出诊断包时省略未启动的 Cisco 引擎时间线。当前使用 Cisco 或快照提供了时间线时，继续按 §64.4 的白名单重建。
- 诊断包 `[events]` 仅配对 App 与后台服务各自记录的同一登录轮次事件。事件类型、细节、索引和登录轮次都相同，时间相隔两秒以内时，保留较早时间和较大计数。每条事件最多参与一次配对，同源或没有登录轮次的事件各自保留。配对后按时间升序取 14 天内最近 200 条。

Rust 单测覆盖保留地址过滤、其他线路分类、Cisco 时间线和跨源去重边界。`scripts/diagnostics-redaction-test.sh` 与 `scripts/control-test.sh` 使用模拟数据验证诊断脱敏和命令行。真实网关下的流量列表与诊断导出仍需实测，相关场景见 I34、L48 和 L74。

## 一百零二、自建连接首连保护与断开

### 102.1 首连封网时更新放行网段

首连建立登录防火墙时，后台服务将当前物理网卡的局域网（「本地局域网直连」关着时除外，§125.4）与已启用的静态直连 IPv4 网段合并；同一次连接里掉线再登录时，还有网关声明不走 VPN 的私网段（§125.17）。Rust 从规则中区分静态网段和用于 DNS 的 GeoIP 匹配项，对静态网段扣除地址例外、校验并去重。有待完成的限时网关准备时，后续装载也使用最新网段。Cisco 继续使用自己的严格登录策略。

封网期间修改规则时，后台服务保留原有登录轮次、网关、接口及载体规则，在同一锚点重载放行网段。撤回网段时按新策略清理已失效的防火墙状态，保留仍符合策略的状态。随后请求刷新 DNS 缓存与旧路径；网段集合相同则跳过重载。

### 102.2 无引擎时核验断线保护

自建连接仍持有封网记录时，一键体检使用当前记录生成预期规则，从系统读回防火墙状态、规则、调用链、IPv6 防护及已有防火墙状态。体检期间记录发生变化时提示重新检查。体检在后台读取，期间防火墙、路由与设置保持只读。

### 102.3 预建连断开与首次失败提示

断开时，尚未建立隧道的 OpenConnect 子进程收到终止信号，1 秒后仍未退出则强制结束。已有隧道的子进程有 8 秒完成登出。App 在预建连期间立即停掉证书转接，用连接轮次取消迟到的准备和启动。后台服务完成会话清理后发布已断开；从未建立隧道且没有待清理路由的会话跳过路径修复探测。

首次传输失败时，状态和 `status --json` 的 `last_error` 返回固定文案，包括网关不可达、拒绝连接、超时或隧道建立前中断。再次尝试期间可以查看该原因，连接成功或手动断开后清除。

验证级别为 Rust 单测、Swift 模拟调用和替身后台服务回归。覆盖初始放行、更新及撤回、Cisco 隔离、只读体检、预建连强制退出、登出宽限和首次失败的脱敏。VMA-2 签名来宾复测见 L75。

### 102.4 手动断开后禁止接回正在停止的连接

后台服务接受断开后，子进程退出和路由清理完成前仍可能回报认证中。没有证书转接时，App 之前会把这个状态认成旧 App 崩溃后留下的会话，从而再次发起自建连接。修复前的两轮签名来宾追踪均显示，旧连接在断开请求当秒完成停止，App 随即又发起一次新的连接。

接回遗留会话必须由新 App 的初始连接轮次认领一次。Rust 使用已有的连接轮次检查这一权限。主动连接、断开、恢复直连或切换后，迟到的状态回执只用于显示。后台服务完成清理后，面板和命令行显示已断开。

验证级别为 Rust 单测和 Swift 模拟调用。模拟后台服务先回执、仍返回认证中、随后变为已断开的顺序，并核对 App 重启接回一次的路径。强杀真实 OpenConnect 三次后经完整 App 与签名后台服务断开的回归见 L75。

## 一百零三、自建连接重连期间显示实际断线保护

签名来宾的 `OWN-TUN-02` 两轮都观察到：网关断开后，公开 HTTPS 已被拦截，物理口探针为零，命令行和体检仍未反映封网。App 只在已断开时查询持有状态。体检也依赖 App 的缓存决定是否查询后台服务，仍在运行的分流转发器会让体检按已连接的直连表来核对重连状态。

自建连接登录、重连和等待批准时，App 通过只读 XPC 读取后台服务是否持有自建连接的封堵规则。已断开时仍用既有恢复判定，覆盖残留的防火墙规则或隧道路由。已连接时 `holding` 归为 `false`。封堵规则变化会更新状态，即使连接阶段没变。迟到回执按读取代次、阶段和连接方式核对。旧版后台服务按兼容规则跳过新调用。面板、命令行 `status` / `watch` 和诊断包共用这个标志。无新增轮询。

一键体检在自建连接重连或等登录时也查询后台服务。处于封网时，Rust 按防火墙持有记录核对规则、启用状态、调用链、IPv6 防护和已有状态。转发器留在运行时仍按封网规则核对。独立读回失败和发现异常沿用原有判定，采样期间规则或会话改变时提示重查。`holding` 表示后台服务的持有记录，`protection.*` 反映体检当时的系统读回。

验证级别为 Rust 单测和 Swift 模拟调用。覆盖重连钩子、后台服务持有记录、实际规则读回、规则不匹配、保护释放、迟到回执和恢复连接。签名来宾的系统防火墙与网关复验见 L76。

## 一百零四、自建连接组件的运行时验签

每次后台服务以 root 拉起 OpenConnect 时，Rust 核对固定路径的主程序和随附的动态库。文件和上级目录须由 root 持有、禁止组及其他用户写入，且路径中没有符号链接。后台服务通过 Security.framework 严格验证各文件的代码签名，所有架构的叶证书均须与运行中的后台服务一致。每次重连重新核验文件，证书要求在进程内复用。检查仅在准备启动子进程时运行。

组件缺失、签名损坏或证书不一致时，当前连接结束并停止重试。面板提示重新安装后台服务，已生效的断线保护继续拦截，用户可手动恢复直连。固定路径校验失败时禁止回落到其他 OpenConnect 路径。

Rust 单测检查 root 路径选择与重连时重新验签。macOS 签名脚本检查同一证书、其他证书、ad-hoc、无签名及文件签名后被修改。签名来宾 OWN-02 以不可执行的文件触发实际后台服务的拒绝，核对面板提示、断线保护、手动恢复公网 HTTPS 和重装后的连接及重连。实机验证见 I24。

## 一百零五、签名来宾验收发现的界面与配置恢复问题

### 105.1 组件验签失败提示

启动组件校验失败时，后台服务用固定文案发布终止状态。App 将这条文案作为自建连接错误显示并保留，后台服务正常答复状态查询后仍可看到「请重新安装后台服务」。新的连接操作或故障消除时清除。断线保护按 §104 继续执行。

### 105.2 撤销配置分享导入

撤销先还原设置并同步偏好，再推送直连网段、断线保护、分流和 DNS。菜单栏进程从同步后的偏好读取规则。活动线路等后台服务接受分流规则后再还原出口保护。接收失败或超时显示可重试，撤销入口保留。后台服务安装分流和出口规则时沿用 `reroute::request` 刷新系统 DNS 缓存，并清理已改变线路的旧连接。

QE-3 读回已确认设置、DNS 和新增代理路由恢复，也观察到原代理收到新连接。HTTPS 返回 35 或 28 的原因待隔离环境复验。Swift 替身覆盖规则回执超时和重试。Rust 回归用同一合成地址在原代理、导入代理和恢复后的原代理间验证转发，并核对未变线路保持既有连接。

### 105.3 流量与出口保护的代理名

只开代理时，后台服务的连接查询也读取代理路由和合成地址对应的域名。查询在工作队列执行，不占用后台服务处理连接控制的队列。流量页按后台服务回报的代理序号解析当前名称。命令行 `traffic --json` 对有名称的记录添加 `proxy_name`，纯文本在「代理」后显示名称。

面板在出口保护状态后显示已启用规则所用的代理名称。正常、检查中、尚未核实和拦截时使用同一来源。一个代理的名称最多出现一次，多条线路按分流页的代理顺序展示。没有对应的代理线路时显示状态。

### 105.4 按需连接的物理 DNS 搜索域

App 先选择活跃物理服务。主物理接口上有多个服务时优先选其主服务，其余按系统服务顺序选择。对同一服务的 `SearchDomains` 和 `DomainName` 分别优先取 `Setup:/Network/Service/<id>/DNS` 的配置值，缺字段时取 `State:/Network/Service/<id>/DNS` 的运行时值。DNS 服务器仍取该服务的运行时值。监听这两处变化与主服务变化，继续使用已有的去抖。聚合的 `State:/Network/Global/DNS` 可能含隧道或代理的搜索域，按需条件只使用物理服务。

验证级别为 Rust 单测及 Swift 模拟调用。组件提示、代理名展示和搜索域选择均有脚本级断言。真实界面与系统 DNS 行为复验见 I24、I35、L77 和 L78。


## 一百零六、开机自动连接等后台服务和物理网络就绪

开机日志显示 App 先于后台服务和 Wi-Fi 地址就绪。旧版在登录前拦截后读不到物理路由器，后续没有自动继续。进入后台服务队列的一次过期请求仍可能装拦截。上述服务分支是根据 App 和系统日志对照代码推断，现场未读后台服务日志。

每次登录前保护请求仍在 3 秒内回落，后台服务在处理队列的第一步用单调时钟核对截止时间。过期请求直接回复，当前会话、准备票据和防火墙保持原样。已经接受的首次网关准备仍由 §68 的独立截止保护约束。

后台服务能应答时先装断线保护，再核对物理 IPv4 路由。服务未应答或请求已过期期间，App 等待新一轮保护确认，面板不推断网络状态。已确认拦截但没有物理路由时，App 显示等待网络；只读本机物理路由，物理网络变化可提前触发重试，定时补查覆盖系统事件晚到的情况。后台服务再次核对路由和拦截后才允许引擎登录。Rust 管理等待、重试和退避，自动连接从 1.5 秒退避到最多 30 秒，离线期间不反复重装防火墙。用户手动发起连接时，服务无回应仍只重试两次。停止连接、恢复网络、切换服务器或连接方式时结束原等待。证书拒绝和没有可信网关地址仍停下并给出提示，已拦截时不打开直连查网关窗口。

验证级别为 Rust 单测及 Swift 替身。替身覆盖服务晚于旧上限、无物理路由、两者叠加、请求排队时网络抖动、取消后的迟到通知，后台服务替身核对过期请求不会改动直连或已有拦截。签名 macOS 26.6.2 来宾的 CSTART-01～04 均通过（CSTART-03 后来并入 CSTART-04）。网络晚到时先拦截，服务晚到时先等待应答。两种延迟叠加或 DHCP 短暂恢复后再次丢失时，等到两项都就绪才发起一次模拟 Cisco 登录。四条均读回断开后锚点清空且 HTTPS 恢复。来宾自动解锁支持已有输入的密码框，模拟 Cisco 使用来宾钥匙串中的合成账号。真实开机、Cisco 网关、手机确认和常驻开销见 H9，需实测。

## 一百零七、在同一张表选择首选和备用 DNS

自建连接、出口保护与分流代理的 DNS 编辑器按当前协议列出候选地址，接受自定义地址。首选和备用可跨服务商组合，备用可清除。将备用升为首选时两者互换。应用或保存后复用已有配置与线路切换入口。回落独立设置。旧配置和分享文件继续按实际地址读取。

设置页可见并有可用线路时，每轮沿该线路查询固定公开域名的 A 记录。每批最多三个候选，单次两秒，显示最近结果和本次打开期间最近十次的成功数。使用独立连接，沿现有隧道绑定或选中代理发送；新代理或已修改的代理需保存并启用。后台服务通过私有通道接收请求，按会话、解析代次和已保存的代理标识核对结果。探测不安装路由、不改变正常主备偏好、连接池或计数。隧道内的普通 DNS 受现有 53 端口放行名单约束，未获放行的地址显示「应用后可测」。切换线路、协议或隐藏列表后释放显示样本，停止发起查询。

Rust 代理夹具验证候选走指定代理和过期代次丢弃，Swift 断言覆盖主备编辑和最近十次的显示模型。DNS-23 在签名 macOS 26.6.2 来宾通过。自建隧道内的两个模拟 DoH 端点各收到六次测速查询；列表显示一个端点连续失败、另一个六次成功。切换页面后留出在途查询的收尾时间，再持续观察 14 秒，两个端点均未收到新请求，返回后两端均恢复。用表格选择 Cloudflare 首选和 Google 备用并应用后，从运行中的 App 读回两个 DoH 地址及原线路默认回落。真实代理线路和整机界面开销按 L79 继续验收。

隔离开销对照使用同一台 Mac、同一套链接选项与系统框架，在回环临时端口启动 release 转发器，设置页关闭。交替十二组，改前 footprint 中位数 1520 KiB（1504–1536），改后 1504 KiB（1504–1520）。改前改后三次空闲采样的 CPU 均为 0.0%，每秒空闲唤醒均为 0。整机设置窗口开关与活动测量开销仍按 L79 验收。

## 一百零八、虚拟机测试不改宿主机网络（2026-12-12）

### 108.1 起因

2026-12-11 晚，宿主机上跑一批虚拟机回归。按当时 AGENTS.md 的规则，整批包在 `run --require-host-network-restore` 里（§94.9–94.10）。批次在合盖睡眠期间结束。`run` 收尾时外网探测失败，因为睡眠中断线保护在封网。`run` 于是判定断网并调用 `recover`：暂停分流代理、关掉出口保护、断开 VPN。开盖后约 80 秒走直连，维护者手动重新打开分流代理和出口保护。App 进程本身没有退出。

根子在共享网络（NAT）虚拟机：系统互联网共享会建网桥、打开 IP 转发、改防火墙，于是需要 `run` 兜底，而兜底本身又会改宿主机 App 的状态。维护者的要求："你虚拟机不管怎么搞，怎么运行，怎么自动化，不应该影响我宿主机的情况啊，我能接收资源共享，但是虚拟机不应该直接改我宿主机的网络状态啊"。完整盘点与取舍见 `spec/vm-host-isolation.md`。测试程序写真实 `app.log` 的问题在 §98.5 修正。

### 108.2 来宾用用户态网络

测试来宾不再用 Tart 默认的共享网络。每台来宾配一个 gvproxy（gvisor-tap-vsock 0.9.1，Apache-2.0）。它与 Tart 一样首次使用时经 HTTPS 下载到 `.local-build/virtualization/`，按固定 SHA-256 核对，只在维护者的 Mac 上用，不进 App 包。执行器绑定一个数据报 Unix 套接字，连到 gvproxy 的私有套接字，把描述符交给 `tart run --net-fd`。来宾的以太网帧逐个经这条套接字传递。gvproxy 的用户态协议栈把来宾的连接变成一个普通用户进程的套接字发出去，宿主机不建网桥、不开 IP 转发、不改防火墙，也不需要 root。

- 地址：网关 `192.168.127.1` 提供 DHCP 和 DNS（经宿主机解析器）；来宾 `192.168.127.2`；来宾经 `192.168.127.254` 访问宿主机回环。模拟 CSTP 网关的宿主机转发只监听 `127.0.0.1`。
- gvproxy 内置的租约只给一个固定 MAC，而 Tart 在另一台运行中的虚拟机用着同一个 MAC 时会给克隆换 MAC。所以每台克隆先 `tart set --random-mac`，再用配置文件把来宾地址租给它自己的 MAC。SSH 连接失败时若发现 MAC 被 Tart 换过，直接报出原因。
- SSH 经 gvproxy 从宿主机 `127.0.0.1` 的空闲端口转发到来宾 22 端口，每台克隆用自己的 known-hosts。
- 只有批次入口能起虚拟机。原来连接外部已启动虚拟机的 `enroll`、`smoke` 两个动作已删掉，因为那样的虚拟机只能用共享网络。
- 来宾出网仍经宿主机的路由：宿主机 VPN 断线或断线保护封网时，来宾同样没网，这时判为环境阻塞。

### 108.3 批次不再借宿主机的 App

批次入口不再把执行进程包在宿主机的 `run` 里，也不再导出导入宿主机设置、登记断网兜底或恢复直连。执行进程在自己的进程组里运行，带截止时间。中断或超时时先对整个进程组发 SIGINT 让来宾收尾，180 秒后强制结束。执行进程只接受批次入口作父进程。

批次前后各只读一次宿主机网络，不需要 root：`net.inet.ip.forwarding`、`net.inet.ip.check_interface`、虚拟机网卡（`bridge100` 及以上、`vmenet*`、`feth*`）、系统互联网共享和 `bootpd` 进程，以及残留的 gvproxy。路由、DNS 和隧道网卡随 Wi-Fi、睡眠和 VPN 自行变化，用户态网络碰不到，所以不对照。任一项有变化，`HOST-03` 记失败，批次以退出码 6 停止，不自动重跑；执行器只读不还原，由维护者按报告处理。预检发现虚拟机网卡、运行中的虚拟机或 gvproxy 时拒绝启动。

`run` 与断网兜底（§89.2、§89.5）保留，宿主机网络指纹（§94.9–94.10）退役，见 §108.5。

### 108.4 验证级别（用户态网络）

脚本级：虚拟机执行器的 95 条单元测试覆盖宿主机网络对照（隧道网卡不计、虚拟机网卡计入）、执行进程的父进程检查、无人值守调度对退出码 6 的处理和报告字段，以及 gvproxy 配置（来宾地址租给克隆自己的 MAC、SSH 只转发宿主机回环）和帧套接字的握手。本机实测（2026-12-12，维护者的 Mac，签名候选 0.7.8，来宾 macOS 26.6.2）：一台来宾跑冒烟组，13 条全部通过，`HOST-01`–`HOST-05`、`HOST-08` 通过。批次前后 IP 转发（0）、`check_interface`（1）、虚拟机网卡（无）、系统互联网共享（未运行）和 gvproxy（无）一致。另起的每 2 秒只读哨兵整程没有发现变化。宿主机 VPN 保持已连接，分流代理保持运行，App 的 CDHash 不变。从克隆到收尾约 2 分钟，测试克隆和 gvproxy 当轮回收。单组批次不跑 `HOST-06`、`HOST-07`，按原有规则以 1 结束。两台来宾并跑断线保护与网络故障两组（含冒烟）：冒烟 13/13、断线保护 11/12、网络故障 9/9 通过，网关 ping、网关延迟和抓包类用例都正常。未过的 DROP-01 记为环境阻塞：它需要公网 UDP DNS，而宿主机此时自己也连不上公网 UDP DNS。整批约 19 分钟，同时运行的来宾最多 2 台，宿主机网络、VPN、分流代理和 App 签名前后一致，收尾没有残留克隆与 gvproxy。首轮发现两台并跑时 gvproxy 收到 SIGTERM 后要十几秒才退出，原先各 5 秒的等待抛出超时，把已通过的用例记成阻塞；改为 SIGTERM 与 SIGKILL 后各等 30 秒且不再抛错，真留下的 gvproxy 由批次收尾的网络对照报出（退出码 6）。另在来宾运行中手动中断批次：来宾和 gvproxy 停止，克隆当轮删除，宿主机网络不变。`HOST-07` 的自动中断演练只在整批全部通过后执行，这次因 DROP-01 阻塞没有触发，待下次全绿批次确认。

### 108.5 保留 run，退役宿主机网络指纹

维护者问："这个run到底还有没有用啊，要不要保留啊，还有意义吗？"盘点后结论是保留 `run` 与断网兜底，只删宿主机网络指纹：

- `run` 仍有两种用途。一是来宾里的安全绳：来宾里的封网、断线和故障注入用例由来宾自己的 `run` 包着，测试把来宾网络弄坏时到截止时间自动恢复，SSH 能连回来，碰不到宿主机。二是维护者在场时宿主机上的真实网关实测（如 `drop-test.sh`），这类测试要真实 VPN 和手机上确认登录，虚拟机里做不了。
- 12-11 的事故（§108.1）来自用 `run` 包长时间、无人值守的虚拟机批次。这种用法已由 §108.3 去掉，批次入口不再调用宿主机的 `run`。AGENTS.md 同批改为：可能断网的验证优先在虚拟机里做，宿主机上的 `run` 只用于维护者在场的真实网关实测。
- 宿主机网络指纹、还原与回执（§94.9–94.10）是为共享网络（NAT）虚拟机加的。来宾改用用户态网络后，宿主机上不再出现网桥、IP 转发和防火墙残留，这一套没有用处，一并删除：Rust `host_network` 模块、两个回执 FFI、App 对回执的转发、`run --require-host-network-restore` 以及退出码 6 和 7。现在 `run` 的退出码只有子命令自己的退出码和 1、2、3、5 与信号中断。防火墙列表解析留给网络快照用，移到 `pf_listing`。旧版本留在兜底目录的 `host-network.json` 在下一次登记或撤防时删除，卸载照旧删除整个兜底目录。
- 同批删去只测指纹的来宾用例 RUN-10 至 RUN-16。`residue` 组当时保留，后来随 IMM-05 一起删除：跳过回环对产品的影响由 `utun` 组的 TUN-07 验证。其余用 `run` 包着的来宾用例只去掉严格参数，退出码和收尾检查不变。

验证级别：Rust 单元测试与 `control-test.sh` 覆盖去掉回执后的编排、旧参数按用法错误拒绝、撤防等待长于 App 的 XPC 等待，以及登记与撤防都会清掉旧指纹文件。本机实测（2026-12-12，签名候选 0.7.9，两台来宾，用户态网络）：冒烟、`cli-run`、`fallback`、`residue`、`utun`、`lifecycle` 共 59 条来宾用例中 56 条一次通过。RUN-09 首次没看到「恢复网络」的授权框、重试通过；IMM-05（现已删除，内容在 TUN-07 里）那台克隆在安装 App 时 SSH 断开（退出码 255），单独复跑通过。宿主机网络、VPN、分流代理和 App 签名前后一致，收尾没有残留克隆。前一轮里 `HOST-07` 的自动中断演练通过：运行中的来宾被中断，没有残留克隆。

同批修了回归暴露的四处：来宾里两处还按旧签名调用收尾检查（RUN-09 报参数个数错误）；自建隧道握手预检在用户态网络下把同网段的直连路由当成异常（ROUTE-01）；要求干净系统的用例（SEC-05）与后面的用例共用克隆，留下的状态挡住了 RUN-17，现在除冒烟组外这类用例独占一台克隆；装 App 时 SSH 断开改为重装一次（安装本身可重复）。用例没有返回证据时，执行日志里记下异常。

### 108.6 虚拟机回归提速

维护者："虚拟机自动化这里，你也看看有没有优化提并发、提速的方式"。一台 Mac 最多同时跑两台 macOS 虚拟机，槽位不能再加，所以从缩短每台克隆的准备和排满两个槽位入手。方案与实施记录见 `spec/vm-speedup.md`。

- 分段耗时：每台克隆在 `environment.json` 的 `phase_seconds` 里记下各段秒数（克隆、换 MAC、起网络、启动、SSH、图形登录、App 与后台服务、组夹具、用例、停机删盘）。批次报告的 `clone_timing` 汇总本批克隆的数量、准备耗时和各段的中位数与合计，候选镜像单列。
- 缩短每台克隆的准备（只对 `regress` 用的签名候选镜像）：烘焙候选镜像时顺带信任本次测试证书，记下证书的 SHA-256。每台克隆先核对系统钥匙串里有同一 SHA-256 的证书、且 `security verify-cert -p ssl` 通过，才跳过逐台信任；对不上或旧镜像没有这条记录时，照旧逐台信任。故障注入工具原本就预置在候选镜像里、逐台核哈希。App 的 CDHash 与签名、故障注入工具的哈希这两项只读核对改在图形登录的同时进行，核对项本身不变。DNS 夹具的两个 HTTPS 预检同时发出。结果是凡从候选镜像克隆的来宾都已信任这张只签测试域名的证书，不论用例是否声明 `tls_cert`；没有用例依赖它不被信任。当时 `batch` 入口不用候选镜像，每台从基线安装 App；§108.7 起 `batch` 也从候选镜像克隆（冒烟与 `fresh-base` 用例除外）。
- 排满两个槽位：原来冒烟组独占首轮约 2 分钟，另一槽位空着。现在冒烟在槽位 1 跑的同时，槽位 2 先跑预计最长的一组。冒烟仍是闸门：这一组的逐条结果和整组结果先扣在执行进程里，冒烟通过（无人值守时为 P0 冒烟全过，或执行时加了 `--continue-on-smoke-fail`）才写进报告和回归状态；冒烟没过，这一组在下一条用例或下一台克隆之前停下，已跑的结果作废，各条记为未执行并注明原因，续跑时重做。正在跑的那一条会跑完，所以冒烟失败后最多多等一条用例加一次收尾。冒烟仍在自己的克隆上跑，与另一台来宾互不影响，和原有的两槽并行一样。
- 按实测耗时排序：每批收尾把每条用例最近一次通过或失败的实际耗时，以及本批克隆准备耗时的中位数写进测试目录的 `duration-history.json`。下一批按"各条实测耗时（没有的用登记的超时）+ 要开的克隆数 × 克隆准备中位数（没有时按 48 秒）"从长到短排组（`batch`）或工作单元（`regress`），长的先开、末尾少剩一台空转。

验证级别：脚本级（单元测试覆盖本批时间窗筛选、失败克隆、候选镜像单列和缺字段记录；预置证书的哈希与信任判定、跳过条件、旧镜像回落和登录期间核对的取结果；冒烟期间最长一组同时开跑、结果扣到冒烟通过、冒烟失败时停下并记为未执行、回归单元在取消后不再开新用例和新克隆，以及耗时记录的读写与排序）。真实批次的分段数据、`verify-cert` 在来宾里的实际结果、每台克隆省下的秒数和整批墙钟需实测。

本机实测（2026-12-12，维护者的 Mac，签名候选 0.7.9，两台来宾，用户态网络，`batch` 入口）：冒烟 + 网络故障 + 断线保护三组整批 17.0 分钟，此前 main 上同样三组三次为 19.0–19.4 分钟，省下的主要是冒烟期间另一槽位不再空等。22 台克隆，准备中位数 55 秒，其中 SSH 连上 18 秒、装 App 与后台服务 35 秒（`batch` 不用候选镜像，证书预置在这里不起作用）。两台克隆在装 App 前后 SSH 断开（退出码 255），所载用例记为阻塞：一处在安装命令（§108.5 已改为重装一次），一处在装完后第一次读状态，同批改为读状态遇到 255 时等 2 秒再读一次。DROP-01 照旧因宿主机连不上公网 UDP DNS 记为环境阻塞。宿主机网络前后一致，收尾没有残留克隆。`regress` 入口的证书预置与分段数据仍需实测。

### 108.7 `batch` 用候选镜像

`batch` 原来每台克隆都从基线装一遍 App、授权后台服务、逐台信任测试证书、装故障注入工具。2026-12-12 那批（冒烟、断线保护、网络故障）开了 22 台克隆，每台准备的中位数 55 秒，其中装 App 与后台服务 35 秒（§108.6）。

`batch` 也烘焙 `regress` 用的同一种签名候选镜像（`candidate_pool.prepare_candidate`：装好 App 与后台服务、故障注入工具和测试证书，退出 App 后停机），冒烟之后、含非 `fresh-base` 用例的组都从它克隆，每台只核对签名、CDHash、工具哈希和证书后启动 App。安装路径本身受测的仍完整安装：冒烟组整组从基线克隆并安装（它证明 App 装得上）；`fresh-base` 用例也从基线克隆并安装，用了候选镜像时它们不再和用候选镜像的用例共用一台（`next_clone_cases`）；冒烟组之外的 `fresh-base` 用例按 §108.5 本来就各自单开一台。两个槽位时，槽位 2 在冒烟跑的同时先烘焙，烘焙只占槽位 2、只允许那一台运行中的冒烟克隆；需要镜像的组等烘焙结束再克隆。一个槽位或没有冒烟组时，在冒烟之前烘焙，与 `regress` 相同。烘焙失败不让批次失败：各组回落到逐台从基线安装，报告的 `candidate_image` 记下失败类型、经过的阶段和回落方式。镜像在批次收尾由与 `regress` 相同的清理删除（停机、删盘、`disk_cleanup` 报告，残留则 `HOST-03` 失败）。每台克隆的 `environment.json` 记下 `clone_source`。`--case` 单条复测不烘焙。

试过一并让相邻的 `fresh-clone` 用例在复用核对（`reuse_gate.py`）下共用一台（断线保护、兜底、网络故障共 14 条），实跑后撤回，没有合入：两轮里同一台克隆上的第二条用例都在夹具准备阶段阻塞（DROP-08、DIAG-06、DROP-06、DROP-02，"Protection preflight failed at fixture account setup / DNS fixture setup"），说明这些用例的夹具准备不能在同一台来宾上重复执行，复用核对看不到这类状态。要做需先让夹具准备可重复，见 `spec/vm-speedup.md` 5.5。

验证级别：脚本级，单元测试覆盖冒烟旁烘焙后最长组才用镜像、冒烟和只有 `fresh-base` 的组不用、单槽在冒烟前烘焙、没有可用组时不烘焙、烘焙失败回落且报告不含异常原文；烘焙只占槽位 2 并只容许一台运行中的测试克隆；冒烟之外的 `fresh-base` 用镜像与否都单开基线克隆。本机实测（2026-12-12，维护者的 Mac，签名候选，两台来宾，用户态网络，`batch` 入口，冒烟 + 生命周期 + 兜底 + 网络故障 + 断线保护，含共用克隆的版本跑两轮）：候选镜像两轮都烘焙成功，每轮约 1 分钟、与冒烟重叠；每台克隆准备的中位数 41–44 秒（此前 55 秒），其中装 App 与后台服务一段 21–24 秒（此前 35 秒）；整批 26.2 与 26.5 分钟。宿主机网络前后一致，收尾没有残留克隆与镜像。除上面的共用克隆假阻塞外，DROP-01 照旧因宿主机连不上公网 UDP DNS 记为环境阻塞；第二轮两台从镜像克隆的来宾在核对 App 时 SSH 断开（退出码 255），所载 FB-06、DNS-17 记为阻塞。撤回共用克隆后复跑一轮（冒烟 + 网络故障 + 断线保护，17.3 分钟）：没有夹具准备阻塞，每台准备中位数 41 秒、装 App 与后台服务 21 秒，宿主机网络前后一致；仍有两台在登录后的下一次远程调用上 SSH 断开或超时（LAN-01、DIAG-06 阻塞），与从基线安装时的同类断线相同，试过登录后等 SSH 连续两次调用成功（最多 30 秒），复跑时宿主机负载均值 23–32、开机到 SSH 的时间从 18 秒拖到 40 秒，这个等待把 4 台本可恢复的卡顿变成了失败，已撤回；只保留登录后第一次调用（防休眠）遇到 255 时重试一次。来宾在登录前后 gvproxy 报连不到来宾 22 端口（no route to host）的原因待查。撤回后再跑一轮（宿主机负载正常）：冒烟 + 网络故障 + 断线保护整批 15.8 分钟（main 上改前 19.0–19.4 分钟），22 台克隆只有 1 台在核对 App 时 SSH 断开（DROP-08 阻塞），每台准备中位数 41 秒、装 App 与后台服务 22 秒；DROP-01 照旧环境阻塞；宿主机网络前后一致，收尾没有残留克隆与镜像。

### 108.8 批次不读取宿主机 App

虚拟机的预检、正常收尾和中断收尾都只读取系统网络、磁盘和专用 Tart 存储。原本的宿主机 App 状态、配置、签名和真实代理目标探测已从执行器删除。需要连通性的用例在来宾内做自己的预检。`HOST-04` 保留编号，在报告里记为 `not-run` 并说明原因。`HOST-03` 继续比较系统网络和核对来宾、镜像、gvproxy 残留，网络有变化以退出码 6 停止。

`regress stop` 与外部中断转成对执行组的 SIGINT。执行进程停止接收新用例与克隆，保留此前写入的结果，已启动的克隆走原有清理。来宾和 gvproxy 同属该执行组，180 秒后可一同强制终止。收尾时读取系统和 Tart 核对残留。

验证级别为脚本断言，覆盖正常和中断分支的允许命令、分流代理状态核对明确未执行、已落盘结果保留，以及网络变化仍返回退出码 6。

### 108.9 手机确认模拟网关由系统分配端口

`OWN-04` 和 `APR-02` 共用的手机确认检查曾把五种模拟响应绑在固定回环端口上。端口已占用时，测试会连接到其他进程，批准成功情形因此可能误报。模拟网关现在直接绑定 `127.0.0.1:0`，保持占用实际端口并在 TLS 准备好后输出端口号。脚本收到这个端口号才启动 OpenConnect。夹具启动失败会单独报告。

验证级别为模拟网关整环。本机占住五个原端口后，手机确认检查的五种情形全部通过。

### 108.10 体检回归区分线路与路由器可达性

签名来宾的 DIAG-05 与 DIAG-12 复跑都返回了空闲线路项和独立的 `router.reachable` 项。测试原先把后者计入线路项，导致空闲线路被判成旧路径残留。两条用例的线路判定现排除这项本地检查。旧代理路径的检查与 DIAG-12 的后台服务版本检查仍按原判定执行。

验证级别为脚本级，用全量失败时的来宾体检行复核路径判定。

### 108.11 路由器 ARP 用例选不被应答的地址

OBS-01 把默认路由指向同网段一个未使用的地址，期待产品记录路由器 ARP 失败（§98.4）。用户态网络里，gvproxy 会代答网段最高可用地址（它的宿主机映射），旧选址从网段顶端往下取第一个不在 ARP 表里的地址，正好取到这一个。来宾内核取证显示该地址回了 ARP，邻居表有 MAC，没有失败事件可记，用例超时。

改为对每个候选先 ping 一次，再查 ARP 表：有 MAC 即跳过，仍未解析的才选用，并删掉探测留下的未完成条目。选址不改宿主机，也不改来宾的路由，只在来宾内发 ARP 请求。

验证级别：脚本级（`ruby -c`）。签名来宾待复验 OBS-01。

### 108.12 OWN-02 与 DNS-21 保留真实失败原因

DNS-21 失败后，收尾里的"断开并等回到直连"超时，抛出的错误盖掉了原来的失败，结果只剩"等候指定状态超时"。现在收尾出错时保留原错误，收尾错误另记在结果里；用例本身没出错时，收尾失败照样判失败。

OWN-02 在组件被拒后只核对了已断开、仍在拦截、没有启动连接进程，看不出拒绝的原因。面板截图显示的是"查找 Cisco 服务器超时"，而不是用例期待的"请重新安装后台服务"。结果里现在附上状态里的最后错误，以及后台服务和 App 日志中登录、网关相关的最近 24 行，地址替换为 ADDR。

验证级别：脚本级（`ruby -c`）。签名来宾复验中。

### 108.13 首次受保护登录前先等服务器地址准备好

OWN-02、DNS-21 在打开断线保护后立即连接。首次连接还没有缓存的网关地址，按 §68.4 要在 2.5 秒内查到地址。来宾里后台服务读防火墙和装载截止规则就用了约两秒，查地址赶不上截止时间，登录停在"暂无可信网关地址"，面板显示"查找 Cisco 服务器超时"。去掉 §110 的改动做对照，同样复现，说明与 §110 无关。

真机上用户的路径是：打开面板或选服务器时先查地址，"服务器地址已准备好"后再连（§68.4）。命令行打开断线保护不会触发自建连接的查地址（来宾里 15 秒内网关没有收到握手），切换服务器会。两条用例现在先停在一个占位服务器上，等状态显示断线保护已开、未拦截，再用 `server switch` 选回测试网关，等模拟网关记到 App 查地址的那次 TLS 握手后发起连接。来宾里偶尔选服务器后 8 秒内没有查地址，用例最多重选三轮；仍不查时附上 App 日志末尾。首次受保护登录时，在 2.5 秒内查地址这条路径的耗时只在真机上衡量；来宾里不判这一项。

验证级别：脚本级与签名来宾。OWN-02 在来宾里通过：登录装载并核验了含网关的规则（§110），组件被拒后面板显示"请重新安装后台服务"；DNS-21 通过。选服务器后不查地址的原因还没查清，记为待查。

### 108.14 来宾基线换成 macOS 27.3.1（2026-12-22）

旧基线随被回收的工作区丢失，macOS 26.6.2 又已停止签名，重建用 27.3.1。第一轮完整回归暴露的都是测试脚本与新系统、新基线不合，逐项改成：

- **管理员授权框**：macOS 27 不再显示 App 传入的说明文字，统一问「Allow administrator access for “AlwaysConnect”?」，按钮是「Allow Access」。脚本因此分不清是安装还是恢复，只在自己的请求等着时应答。用户看到的也是这段通用文字，App 写的原因不再出现。
- **被拒的连接**：端口拒绝后，对同一个非阻塞 socket 再调一次 `connect`，macOS 27 返回 `EISCONN`。系统自带的 Ruby 2.6 据此认为连上了。来宾脚本改用阻塞连接（`tcp.rb`）。产品的 Rust 代码读 `SO_ERROR`，本机实测仍得到「拒绝」。
- **退出后马上重开**：App 的进程和控制套接字都没了，`open` 仍可能返回 -600。脚本最多重试 10 秒。更新流程在退出与重开之间要复制文件，崩溃后由后台服务拉起见 OWN-TUN-04。
- **本地网络权限**：macOS 27 上，代理开着、面板测网络时系统才第一次弹窗，制作镜像时触发不了。会用到面板或设置的代理用例，先打开面板答应它，再开始点击。
- **面板识别**：面板更透明，叠在风景壁纸上时底部小字读不全，基线改用纯色壁纸。测速卡的标签前现在是图标，弹窗标题会折行，识别规则相应放宽。
- **文件权限**：测试脚本在私有 umask 下构建，候选里的文件权限和发布包不同。现在按发布包的权限构建，权限不对就拒绝使用。这一轮里 App 一直提示「还没装上自带的连接组件」与此无关，那是产品自己的安装脚本在 `umask 077` 下复制造成的，发布包装上也一样，已在 §124.7 修好，由 SVC-08 覆盖。
- **识别程序偶尔不返回**：`console-ocr` 平时 0.3 秒，偶尔以 0% CPU 停住 45 秒以上，原因未查清。改为 6 秒不返回就重启。

来宾关机前会把 App 和后台服务的崩溃报告、内存不足记录收到本地的运行目录。OBS-07 登记后从未跑过，补上登录要用的测试账号；它原来只改路由表里的默认路由，而产品从系统网络配置读路由器，真实故障里两者是同一台，所以改用 `router-lost`：把系统网络配置里的路由器换成不应答的地址。用例也改为开着断线保护：没开断线保护又没选登录证书时，服务拿不到网关地址，会跳过探测，面板只写「连接在隧道建立前中断」，这个缺口待产品处理。磁盘快满时保存设置的用例（CFG-09）和它专用的填盘故障已删除（维护者 2026-12-22：「这个case删掉吧，没必要」）。

### 108.15 自审来宾用例：连上之后才是重点，坏了要能红（2026-12-22）

维护者：「你详细自审一遍，现在的端到端测试用例是否完备的，有没有要补充优化修改的地方」「可以，你去做吧」。205 条来宾用例当天已全部通过，这次不看结果，逐条对着代码问「产品的这处行为坏了，它会不会红」，再拿 124 个历史故障反查。问题有四类：

1. **真正连上 VPN 的太少。** 205 条里只有 9 条连上过，且都是 P1。连着时断网、App 或后台服务崩溃、换路由器、换服务器、改设置、更新，都没有来宾用例。
2. **约 20 处检查不会红。** 常见写法有：对照连接本来就不走代理，证明不了「没受影响的连接没断」；现场里 `gateways=0` 也算「记录了网关」；脱敏只查一节；脚本删失败了也只看它打印的话；产品坏了导致命令出错，被记成「环境不满足」。
3. **19 个历史故障没有用例能发现修复被撤掉。** 例如连着时更新后台服务要重新批准、家里打不开光猫管理页、更新后自动登录被新服务拒绝。
4. **没有一条真的点过 App 自己的开关**，还有 17 条被别的用例完整包含。

**改法**

- 连上之后的用例（`cases_connected.rb`、`connected_cases.py`）：`OWN-TUN-03` 至 `OWN-TUN-18`。从出事之前就在物理网卡上抓包，不允许的包必须为 0；再看模拟网关收到几次登录，多一次就等于让用户多批准一次手机。`DNS-07` 至 `DNS-09` 原来只能人工做，模拟网关能在隧道里提供两台 DoH 之后也进了来宾。
- 点真实界面的用例：`UI-02` 至 `UI-06`、`WIZ-03`、`UNI-05`、`NQ-03`。面板开关、恢复直连、首次向导、账号页、设置里的增删和卸载都由宿主机经控制台点击，再用命令行读回实际状态。
- 代理换备用、按顺序降级：`PRX-22`、`PRX-23`。慢网不当断网：`RUN-18`。从 Cisco 配置文件导入：`CIMP-03`，用合成的配置文件。
- 不会红的检查逐条改严，改法写在各自的提交信息里。产品坏了一律记 `fail`，只有来宾失联才记 `blocked`。
- 删除 17 条：APR-01、CFG-10、CSTART-03、DNS-03、FB-02、FB-05、HY-01、IMM-05、LAN-01、OWN-01、PRX-19、SPD-01、SVC-04、SVC-06、TUN-01、UNI-01、UNI-03。删之前逐条核对，少掉的检查并入留下的那条。
- `test-cases-check.py` 新增一条：`docs/features.toml` 里每项功能至少有一条在来宾里跑。只有模拟和真机清单时，整块界面坏了也没人发现。没有用例使用的故障注入会让单元测试失败。

**测试台自己的坑**

- 连着 VPN 时默认路由属于隧道。注入故障和核对恢复都改从网卡的网络服务找路由器。`ipconfig set` 之后，这个服务的编号不再是 UUID。
- 第二台路由器最初借用 `192.168.127.254`，那正是模拟 VPN 网关的地址，等于让网关和路由器是同一台，VPN 自然恢复不了。现在用户态网络另给一个地址。
- App 首次连上 30 秒没有网页流量会自动断开（§26.11）。模拟网关默认在隧道里放一个 App 自检会访问的网站。
- 系统 DNS 缓存的刷新按「两次至少隔 30 秒」核对，不按「30 秒内只有一次」：第二次恰好在第 30 秒补上，是对的。

### 108.16 来宾的屏幕不看宿主机接什么显示器（2026-12-29）

维护者的主屏换成 1080p 外接屏后，来宾的屏幕从 2048×1536 变成 1024×768，要看字、点按钮的用例全部失败。维护者：「不要跟我硬件条件绑死，要有个通用解法啊」。

原因：Tart 按「点」设来宾屏幕时，照抄宿主机主屏的清晰度，主屏是 Retina 就给两倍像素，不是就给一倍。小字在一倍屏上信息已经丢了，把截图放大再识别仍会认错（「恢复」认成「悔复」）。改成按像素设，尺寸固定了，但 Tart 写死每英寸 72 点，macOS 仍按一倍绘制；来宾里没有可选的两倍模式，打开 `DisplayResolutionEnabled` 或加显示器描述文件都不起作用（来宾实测）。

做法：克隆一律设成 2048×1536 像素；启动来宾用 Tart 的一份本地副本，加载一个二十行的小库（`scripts/vm-tests/guest-density.m`），把每英寸点数换成 220。副本在 `.local-build/virtualization/` 下，用本机签名，只带启动虚拟机的权限；原来的 Tart 不动，克隆、改配置、删除仍用它。每次登录来宾后由 `guest-display` 核对是 1024×768 点、2048×1536 像素，不是就当场报出实际模式，不再让用例去猜。

结果：同一台宿主机、主屏仍是 1080p，`UI-04` 与 `CLI-11` 从两次都失败变为一次通过。`test_display.py` 看住「按像素设」和「原来的 Tart 不动」。

刚登录时窗口服务偶尔会让第一次核对一直挂着（全量回归 50 次启动里 4 次），原来一次等 15 秒、总共只等 12 秒，挂一次就判失败。改为每次最多 6 秒、总共 45 秒，挂住就重问。

同一轮还有两条用例靠着宿主机的网络才通过，一并改成只看产品自己的行为：`RCV-01` 恢复网络后请求旧的合成地址，原来按 curl 的错误码判断，而宿主机背后若另有代理占用同一段保留地址，错误码就会变，改为看代理接口、路由和代理收到的请求数；`PUB-04` 遇到真实 DNS 暂时答 `SERVFAIL` 时没有可比的答案，改为等它恢复，一直不恢复记为环境不具备。

来宾从 2 个处理器加到最多 4 个（不超过宿主机的三分之一），内存仍是 4 GiB：启动到能跑用例从约 46 秒降到约 34 秒，129 条用例 49 分钟跑完。

## 一百零九、签名来宾的真实公网用例（2026-12-12）

### 109.1 起因与取舍

来宾改用用户态网络后（§108.2），来宾能直接上真实公网。此前各组的网站、DNS 和出口 trace 都是来宾里的夹具，能证明逻辑，证明不了真实证书校验、真实 DNS 应答和真实出口。维护者选择继续在 macOS 来宾里用夹具，不另起 Linux 虚拟机，只在投入小、收益明显的地方提高真实程度。新增 `public-net` 组，三条用例 PUB-01 到 PUB-03，代理仍是来宾里的 SOCKS5 夹具。

目标地址按维护者的要求选："你目标测试的地址不要用我们实际工作时使用的，最好是固定一些测试专用的通用地址，比如你别用openai的接口，或者claude的接口做事情"。只用三个地址，集中写在 `scripts/vm-tests/fixtures.rb` 的 `PUBLIC_TEST_ENDPOINTS`：IANA 保留的 `example.com`、`example.org`，以及 Cloudflare 公共解析器的站点 `one.one.one.one`。最后一个提供 `/cdn-cgi/trace`，正是产品核实出口时读的页面（§66.4）。增加地址先经维护者同意。

### 109.2 做法

- 这一组不装来宾 DNS 夹具，名字经来宾的真实 DNS（gvproxy 转给宿主机解析器）解析。
- SOCKS5 夹具只在用例打开转发时，才把这三个名字转发到真实网站。它不自己解析名字，因为规则生效后系统会返回代理的合成地址，又绕回夹具自己。用例在加规则前解析出公网 IPv4 交给夹具。夹具拒绝转发到回环、私网、合成地址段、文档网段等非公网地址，只记录名字和是否连上，不记地址。
- curl 不带 `--cacert`，也不带 `--insecure`，由系统信任链校验真实证书，并以 `ssl_verify_result` 为 0 作证据。
- PUB-01：`example.com` 命中规则，解析到 198.19.128.0/17，`route -n get` 走代理网卡（§95），HTTPS 返回 200，夹具收到的是域名。
- PUB-02：代理开着，规则只有 `example.com`。`example.org` 解析到真实地址，路由和实际连上的地址都走默认路由的物理网卡，HTTPS 返回 200，夹具没收到这个名字。
- PUB-03：先直连读一次真实 trace，记下国家。规则只允许这个国家时，访问成功，`egress status` 报正常且国家一致，夹具至少转发了产品的 trace 和这次请求。规则改成只允许 AQ 后，新连接 7 秒内在代理网卡上被断开，没有 HTTP 应答，状态为拦截并写同一国家。改回后立即放行。改规则会清掉核实缓存（`replace_config`），所以每次判定都要重新读真实 trace。

### 109.3 判定与隐私

- 每条用例先在来宾自己的 `run` 之外做公网预检：三个地址都要解析到公网地址，并返回证书校验通过的 200，trace 还要报出可用的国家。预检不通记 `blocked`。用例中途出错时，如果直连 `example.org` 也不通，同样记 `blocked`，不算产品失败。PUB-03 的产品报出的国家与直连不一致时，再直连读一次。出口变了记 `blocked`，没变才算失败。
- 来宾出网经宿主机，出口国家就是宿主机当时的公网出口。用例只拿同一次运行里直连读到的国家作比较，不依赖宿主机 VPN 是否连着。
- 出口国家只写进本次运行的本地证据。trace 的 `ip=` 和真实网站的地址一律不记。任何提交的文件、日志样本和夹具都不写观察到的国家或地址。
- 已知缺口：若公网在用例结束后仍不通，来宾 `run` 收尾时确认不了外网恢复，这条会按收尾未完成记失败并停用克隆，与其他用例一致。

### 109.4 验证级别

脚本级：`ruby -c`、登记表检查（`scripts/test-cases-check.py`）和功能登记检查通过。离线核对了夹具的地址过滤（回环、合成地址段、文档网段与未登记的名字都不转发）、trace 国家解析（拒绝 XX、T1 与 AQ、BV）和 curl 输出解析。签名来宾待复验：三条用例还没在来宾里跑过，结论等调度方执行 `public-net` 组后补上。

### 109.5 第二批：DHCP 下发的本机 DNS、真实 DoH 与网卡断开（2026-12-12）

维护者要求只在投入小、收益明显的地方提高来宾测试的真实程度。逐组对照了夹具与真实网络的差别，排序和没做的项见 [spec/vm-realism.md](spec/vm-realism.md)。先做排在前面、能单独跑的三处：

- 本机 DNS 的来源。其余 DNS 用例都用 `networksetup -setdnsservers` 写死来宾的 DNS（Setup 键）。后台服务找本机 DNS 时先看 Setup 键，没有才读 State 键和 DHCP 第 6 项（`LocalDNS.servers`）。真实网络走后一条路，来宾此前没跑过。用户态网络下 DHCP 给的 DNS 是 gvproxy。
- 真实应答的改写。夹具的应答只有一两条记录，没有签名，也没有 HTTPS 地址提示。转发器对真实应答的处理（AAAA 一律为空 §28.3，HTTPS 去掉地址提示 §42，其余原样）没在真实数据上验过。
- DoH 客户端。代理线路的 DoH 是项目自己写的 HTTP/1.1 客户端加系统 TLS（`core/src/rule_dns.rs`），来宾只对过项目自己的 DoH 夹具和测试证书。

三条用例都在 `public-net` 组：

- PUB-04：本机 DNS 来自 DHCP，代理开着。对未命中的 `example.org` 分别问 DHCP 的 DNS 和转发器：A、TXT、NS、MX 逐条一致（不比 TTL），TCP 也能答，`+dnssec` 时记录类型一致；AAAA 为空；HTTPS 记录条数一致且没有地址提示。不存在的名字两边都是 NXDOMAIN。
- PUB-05：代理 DNS 设为只有首选的 DoH `https://one.one.one.one/dns-query`。命中的 `example.com` 解析到合成地址，DoH 以域名经 SOCKS5 夹具真实连到 Cloudflare。第一次查询要经转接建立 TLS，允许 10 秒内重试，证据记下查了几次。诊断为自定义 DoH、当前首选、没有回落，体检 `dns.custom` 通过。加规则前先直接向这台 DoH 读出 `example.com` 的真实 HTTPS 记录带地址提示，经转发器后 AAAA 为空、HTTPS 没有地址提示。最后经代理访问 `https://example.com/`，返回证书校验通过的 200。按 §八十三，代理收到的是 DoH 应答里的数值地址而不是域名（见 §109.6）。
- PUB-06：同 PUB-04 的前提，注入 10 秒 `link-down`。网卡回来后 DHCP 重新给出 DNS，仍没有手动 DNS。20 秒内转发器答出未命中名字的公网地址，并与 DHCP 的 DNS 一致。只开代理和系统解析器里的 127.0.0.1 都还在，命中网站经代理、未命中网站经物理网卡都返回 200。它要断网，所以单独克隆，并用来宾故障执行器。

目标地址不变，仍只用 `PUBLIC_TEST_ENDPOINTS`。DoH 用的是读 trace 的同一主机 `one.one.one.one`，它是 Cloudflare 的公共解析器，接受 RFC 8484 的 HTTP/1.1 POST。PUB-04 另查一个不存在的名字 `vm-missing.example.org`，只走 DNS，不建连接。产品「Cloudflare」预设用的是 IP 字面量 `https://1.1.1.1/dns-query`，不在清单里，这次没测，见 spec/vm-realism.md 第 1 项，加地址要先经维护者同意。

判定沿用 §109.3：公网预检不通，或用例中途断了公网，记 `blocked`。来宾服务有手动 DNS、DHCP 没给 DNS，或 DHCP 的 DNS 对不存在的名字不答 NXDOMAIN，也记 `blocked`。DHCP 的 DNS 经宿主机当时的解析器出去，应答取决于宿主机，所以只比同一次运行里两边的结果。缓存过期会让两次应答不同，每项最多比三次。证据只记条数、类型和是否一致，不记地址。

验证级别：脚本级。`ruby -c`、登记表检查（`scripts/test-cases-check.py`）、功能登记检查和虚拟机执行器单元测试通过。另用桩离线核对了应答比对与重试、HTTPS 地址提示计数（RFC 3597 与文本两种写法）、DoH JSON 解析和 `networksetup` 服务名解析。在宿主机上只读访问过这些公共地址，确认 `one.one.one.one/dns-query` 接受 HTTP/1.1 POST 并返回 `application/dns-message`，`example.com` 与 `example.org` 的真实 HTTPS 记录各带两个地址提示，`example.org` 的 A 在 `+dnssec` 时带 RRSIG，`vm-missing.example.org` 为 NXDOMAIN。签名来宾待复验：三条用例还没在来宾里跑过。gvproxy 的 DNS 是否转发 HTTPS 记录和 `+dnssec` 也要等来宾确认。不转发时，PUB-04 证据里的 `real_hints` 为 0，去掉地址提示这一项就没有用真实数据验到。

### 109.6 PUB-05 按 DoH 应答的地址转发（2026-12-12）

签名来宾（macOS 26.6.2）上 PUB-05 在 4 个批次共 8 次尝试中都失败，现象一致：DoH 经 SOCKS5 夹具以域名连到 Cloudflare，合成地址、路由、诊断、体检、AAAA 与 HTTPS 地址提示各项都通过，最后的 `curl https://example.com/` 连到合成地址后以 35 结束（在 TLS 握手阶段被重置）。夹具没有以域名转发 `example.com`。

原因在用例，不在产品。§八十三约定：代理配了自定义 DNS 时，转接用该 DNS 应答里的数值地址向代理建连（`Routing::target` 取应答时绑定的地址，`ResolvedTarget::dial_target` 发 SOCKS5 IPv4 地址），只有选了「回落代理端解析」才发域名。夹具只转发登记过的域名，收到公网地址的 CONNECT 就记一条后关掉，转接随即重置应用连接。PUB-01 没配代理 DNS，代理收到域名，所以通过。后加的两版失败说明都看不到按地址的请求：前一版只列出主机名等于 `example.com` 的请求，按地址的请求被筛掉；后一版列出全部请求，但说明被截到 250 个字符，只露出前三条 DoH 请求，后面的请求被截掉。

修正：

- PUB-05 加规则前直接向同一台 DoH 读出 `example.com` 的 A 记录，写进 `public-forward-addresses.json`。夹具收到 CONNECT 公网地址时，只有地址在某个公网测试名字的这份清单里才转发，转发事件仍按名字记，证据不记地址。`example.com` 不再登记按名字转发，产品若改发域名会直接失败。
- 用例另外核对代理收到的是应答地址：按应答地址的请求至少一条，按域名和清单外地址的请求都为 0。失败说明改为三类请求的条数，不再列清单，避免被截断。
- Rust 测试 `custom_proxy_doh_answer_reaches_socks5_as_the_answered_address` 经转接整条走一遍：DoH 线路的应答绑定 `203.0.113.7` 后，应用连合成地址，SOCKS5 代理收到 `203.0.113.7:443` 并往返数据；去掉代理 DNS 后，同一合成地址被拒绝，代理收不到请求。此前只核对过 `dial_target` 的值，没有经过转接。

验证级别：Rust 单元测试与脚本级（`ruby -c`、离线核对夹具的地址清单查找和请求分类）。上面的原因由代码和现有证据推断，来宾里还没看到按地址的那条请求；签名来宾待复验 PUB-05，新的失败说明会直接给出三类请求的条数。另一风险待来宾确认：加规则前读到的 A 记录与经代理查到的应答若不是同一组，用例会报出清单外地址的条数。

### 109.7 第三批：改路线前已建立的真实直连（2026-12-13）

IMM-01、IMM-03 的直连源站在 lo0 上，§93.2 有意不处理回环连接，来宾里证明不了"应用自己的直连被结束"（§93.3）。新增两条用例，经物理网卡连真实网站：

- PUB-07：代理关着，用真实 DNS 解析 `example.com` 与 `example.org`，各建一条 80 端口的 keep-alive 连接并各收一次应答。打开只开代理后，`example.com` 立即解析为合成地址，旧连接 4 秒内收到 TCP 重置，`example.org` 的对照连接还能再发一次请求，下一次 `https://example.com/` 经代理且证书校验通过。这条覆盖 §93.3 的预解析。
- PUB-08：代理已开、规则只有一个无关名字时，经转发器解析两个名字并建立同样的两条连接。规则加入 `full:example.com` 后判定同上；删掉规则后立即回到公网地址。

判定只认 TCP 重置：产品结束连接发的是重置，真实服务器关掉空闲连接发的是 FIN，后者记 `blocked`，不算产品失败。用 80 端口的明文 HEAD 请求只为得到一条活着的连接，TLS 路径由 PUB-01、PUB-02 覆盖。目标地址仍只用 `PUBLIC_TEST_ENDPOINTS`，证据不记地址。

验证级别：脚本级（`ruby -c`、登记表检查）。签名来宾待复验。

### 109.8 规则切换用例保留失败阶段

PUB-08 在全量中的首次执行只留下命令失败，随后的新克隆通过。用例结果现记录执行阶段；遇到意外异常时另外保留类型、退出码和夹具文件行号。记录不包含请求参数、原始错误输出、真实地址或来宾绝对路径。已判为环境阻塞的异常仍保留原判定。

验证级别为脚本级与签名来宾。脚本级覆盖失败阶段、脱敏堆栈和环境阻塞。签名来宾在同一克隆里先跑 PUB-07 再跑 PUB-08，两条均观察到旧直连收到 TCP 重置。初次执行异常在这组复跑中未重现。

## 一百一十、装载防火墙规则时关闭规则优化（2026-12-13）

### 110.1 起因

签名来宾的全量回归里，OWN-02、DNS-21、CFG-12 都停在"登录保护规则未确认，已停止登录"。后台服务日志新增的规则差异行（`[guard] login rules unconfirmed: expected=… loaded=… missing=[…] extra=[…]`，地址、数字区间和端口都已掩码）给出：生成 12 条，读回 11 条，少的是网关那条 `pass out quick on en0 proto tcp ... to <网关> port N`。读回的锚点里有 `pass out quick on en0 inet from any to <放行网段> no state`，而来宾的网关恰好落在放行的局域网段里。

`pfctl` 默认的规则优化（`-o basic`）会删掉被其他规则完全覆盖的规则，并把相近的规则折成自动表。网关规则是放行网段规则的子集，被删掉了；放行效果不变，但读回文本与生成文本不再逐条相同，登录前的精确核验（§50.7）就判为未确认。真实家庭网络里网关在放行网段内的配置同样会触发，不是来宾独有。

### 110.2 做法

NetworkGuard 的两处锚点装载（正常写入与限时的登录写入）都带 `-o none`，关闭优化，装进去的规则与生成的规则逐条一致。核验逻辑不放宽：读回仍须逐条相同。其他写入点不变（pf 只经 NetworkGuard 写）。体检和夹具锚点的装载同样带 `-o none`，与生产一致。核验失败时后台服务日志记一行差异（生成与读回的条数、末条是否为拦截、缺少与多出的规则），地址、数字区间和端口掩码后写入，诊断包随服务日志带走。

关闭优化只影响规则的组织方式，不改变放行与拦截的结果；锚点只有几十条规则，不需要优化带来的匹配加速。

### 110.3 验证级别

- Rust 单元测试：后台服务的桩命令按新参数位置识别装载；`cargo test` 全过。
- macOS 上的 `pfctl -n` 干跑（不写内核）：网关 `192.168.127.254` 在放行网段 `192.168.127.0/24` 内时，默认优化下读回与生成不一致，`-o none` 下一致（`network_check::tests::login_rules_print_unchanged_without_the_pf_optimizer`）。
- 签名来宾：待复验 OWN-02、DNS-21、CFG-12、OWN-TUN-02。

## 一百一十一、来宾 DNS 夹具给首次启动留出时间（2026-12-13）

### 111.1 起因

UPD-03（从上一正式版升级到候选版，`fresh-base`）从未跑出结果，两次都停在"group fixtures"：来宾 DNS 夹具起来后，`dig +time=3 +tries=2` 对来宾 en0 地址的 53 端口查询退出码 9（没有应答）。同一套夹具在候选镜像克隆和其他 `fresh-base` 克隆（SVC-07、RCV-02 等）上一直正常。

对比准备流程：UPD-03 是唯一一个"不装 App 又要 DNS 夹具"的用例（`install_app=False`，用例自己先装上一正式版）。其他克隆在夹具之前都已经过 SSH 读过共享输入目录、跑过 Ruby（基线克隆装 App 时跑 `guest.rb install`，候选镜像克隆跑 `guest.rb verify`），夹具在图形登录后 20–35 秒才启动。UPD-03 的克隆登录完立刻进夹具，由 launchd 按第一个查询拉起的 Ruby 是本次开机第一个读共享目录、第一个启动的 Ruby 进程，而查询只等 6 秒。

佐证（只读现有记录）：失败的两台克隆"group fixtures"阶段分别耗时 23.9 秒和 22.9 秒；候选镜像克隆走同一段代码（含两次 HTTPS 预检和查询）只要 2.8 秒，基线克隆装完 App 后为 4.8 秒。除去查询超时的 6 秒，仍多出十几秒，说明这段时间来宾整体偏慢（刚登录完）或收尾撤销 launchd 任务时在等进程退出，与"任务进程已经拉起、但在 6 秒内没走到应答"相符。来宾内没有留下这个任务的输出，具体卡在读共享目录还是 Ruby 冷启动，现有记录无法区分。用例需要的上一正式版归档已缓存在宿主机，不是外部条件缺失。

### 111.2 做法

- 来宾 launchd 套接字任务（DNS 夹具、直连源站）注册前，先经 SSH 用来宾的 Ruby 读取并编译一遍共享目录里的夹具脚本（`ruby -c`），与装 App、核对 App 的路径一样先由 SSH 读过共享目录、预热 Ruby。
- DNS 夹具的首次应答改为有界等待：每次查询 2 秒、只发一次，没有应答（退出码 9 或超时）就隔 0.5 秒再查，最多 30 秒；应答了别的地址、SSH 断开等其他失败照旧立即失败。正常情况第一次查询就有应答，耗时不变。
- 30 秒仍没有应答时，失败信息附上 launchd 对该任务的记录（状态、启动次数、上次退出码或终止信号），下一次失败能直接看出任务是没被拉起、起来后退出还是一直没应答。

### 111.3 验证级别

- 脚本级：`scripts/vm-tests/test_dns_peer.py` 覆盖慢启动后成功、错误地址立即失败、其他退出码不重试、超时附带 launchd 记录、注册任务前先经 SSH 读取夹具脚本；`scripts/vm-tests` 单元测试全过。
- 来宾复跑需实测：UPD-03 在基线克隆上的夹具准备与整条用例尚未复跑；若仍失败，按失败信息里的 launchd 记录继续定位。

## 一百一十二、网速卡显示网络状况：慢在哪一段（2026-12-14）

维护者 2026-12-14 在办公室觉得网络很差，面板写「Cisco 已连接 · 网络慢 1733 ms」，问是不是本 App 的问题。当场只读测量：电脑到办公室路由器（Wi-Fi 第一跳，不经过本 App）80 次里只有 9 次在 10 ms 内、8 次超过 200 ms、最高 639 ms；绕开隧道到 VPN 网关 50–253 ms；经隧道到外网 66–378 ms，只比到网关多出正常开销。慢在 Wi-Fi，面板却把慢记在 Cisco 头上；代理延迟和 DNS 失败又散在别处。维护者要求常驻显示网络健康与问题所在（"其实就是想知道网络现在健康度，有问题的话问题在哪，是代理还是vpn还是本机网络环境"），在三版设计里选「C 并进网速卡」，0.7.16 照此上线。维护者看了实物后否掉（"这优化后的效果也太挫了吧？什么玩意啊，你能不能用点心去设计思考啊""重新搞！"），并指出提示「有网站打不开」不说是什么网站、为什么、怎么办，也没有本地记录（"你告诉我打不开有啥用啊，只报报问题不给解法？"）。按深色面板渲染了几版效果图重做，维护者选「链路图常驻」。设计稿与经过见 `spec/panel-network-quality.md`。本节取代 §69.8 里面板 Cisco 行的毫秒数与「网络慢」。

> §一百二十七起，网络卡和网速卡合成一张。§112.1 的画法、「被拖慢的段变灰」和 §112.3 里「被拖慢」「测不到」的说法以 §127 为准；测量（§112.2）、阈值、体检和 §112.7、§112.8 不变。

### 112.1 界面（链路图常驻，2026-12-14 选定）

网速卡上方单独一张「网络」卡，一直画出这条路：Wi-Fi（有线时为「有线」）→ 外网出口 → Cisco，代理从外网出口分出一支；只开 Cisco 或只开代理时是一条直线。每个节点一个圆形图标，下面或右边写名字和往返；正常为淡绿底，出问题的那一段实心橙（慢）或红（不通），被它拖慢的段灰色、连线变虚线。悬停任一节点写测的是什么、最近 10 秒的中位数、最慢一次和丢失。

卡片顶上一行结论（「网络良好」「Wi-Fi 慢」「外网出口慢」「Cisco 隧道慢」「代理连不上」等）；有问题时下面一行写问题在哪（如「问题在本机网络，VPN 和代理本身正常」），链路图下面一个浅色框写怎么办，能直接做的给一个按钮：Wi-Fi 慢或外网问题「打开 Wi-Fi 设置」或「换个网络」（打开系统设置的 Wi-Fi 页，有线打开网络页），代理问题「代理设置」。点结论行或「详情」打开 设置 → 诊断（一键体检、掉线记录）。某个网站刚失败过只在卡片底部灰色一行写明是哪个网站、为什么、该怎么做，不改结论（§112.7）。

网速卡保持三栏，栏目前的彩色点换成小图标（锁、代理标记、箭头），卡上只有链路图的颜色表示好坏。Cisco 行只写「Cisco 已连接」，隧道本身不通时写红色「Cisco 已连接 · 隧道不通」；代理行不再写毫秒。详见 UI-DESIGN.md 面板第 4 条。

### 112.2 测量（只读，面板打开时）

每 2 秒一轮，Rust（`core/src/net_quality.rs`）一次 FFI 调用做完一轮并给出结论，最长约 2.5 秒，在后台线程跑；面板关上即停。数字统一是一次往返，前后段才能比较：

- 本机网络：向物理网卡的默认路由器发 1 个 ICMP 回显（普通用户可用的 `SOCK_DGRAM` ICMP，绑定物理网卡）。物理网卡取路由网关所走的 en* 网卡（没有 VPN 时取默认路由的网卡），其次取 configd 里的物理服务；路由器取该网卡的限定范围默认路由（一次 `RTM_GET`）。
- 外网出口（「直连」栏）：VPN 连着时，绑定物理网卡向 VPN 网关做一次 TCP 握手，握手完即关、不发数据。自建连接用转接本次固定的网关地址与端口，防火墙对网关地址的任何端口放行；Cisco 用其 `vpn stats` 报告的网关地址与配置端口，Cisco 连着时我们的防火墙放行物理网卡出站。没有 VPN（只开代理）时取探测网址里从物理网卡出去的那几个。
- Cisco 栏：向现有 4 个探测网址（§69.8）做 TCP 握手，按握手后本端地址所在的网卡分类：物理网卡算直连，分流代理的假地址段（198.18/15）跳过，其余算隧道；取隧道里最快的一个。原来的 HTTPS HEAD 改为握手，少了 TLS。
- 代理栏：现有代理检测（§69.22）的等级与毫秒数，原样传入。
- DNS：现有「最近一分钟查询失败」一行。同一行也会带分流代理的最近失败，此时结论写「有网站打不开」。
- Wi-Fi 信号：CoreWLAN `rssiValue()`，本机实测不需要定位权限（读 SSID 才需要，§46.3）；有线时不读。

窗口取最近 5 轮（10 秒）。网卡、路由器、网关或 VPN 状态一变就清空窗口；最近一轮在一分钟内时，重开面板先显示它。

### 112.3 判断

按段的先后找第一个有问题的：本机网络 → 外网出口 → Cisco、代理（两者互不影响）。单个网站的失败（DNS 查询失败、经代理打开某站失败）不是网络的状态，不参与结论（§112.7）；代理网卡本身没接通（「代理转发没能接通」）则算代理这一段不通。起步阈值（需实测后再调，L88）：

| 段 | 慢 | 不通 |
| --- | --- | --- |
| 本机网络 | 中位数 > 30 ms，或 5 轮里有 2 轮 > 200 ms 或没回应 | 最近 3 轮都没回应（之前回应过） |
| 外网出口 | 中位数比本机网络多出 > 300 ms | 最近 2 轮都握手失败 |
| Cisco | 中位数比外网出口多出 > 300 ms（外网出口测不到时：中位数 > 800 ms） | 最近 2 轮都握手失败 |
| 代理 | 现有「部分网站打不开」 | 现有「连不上」 |

- 后面的段只要「多出的部分」正常，就是「被拖慢」：灰色空心点，数字照写，不另报问题；前一段不通时，后面的不通也算被拖累。
- 流量能过就证明下面那一段是通的：隧道里握手成功时，网关握手失败记为「测不到」而不是不通（Cisco 自己的过滤可能拦旁路连接）；隧道、出口或代理任一正常时，路由器不回 ping 记为「测不到」。路由器从没回过 ping（有的路由器关了 ICMP）同样记为「测不到」，不报警。
- 结论、问题在哪、怎么办、按钮和悬停文字都由 Rust 生成，中文与英文、数字之间自动加空格。Wi-Fi 慢时按信号区分：不弱于 -67 dBm 写「信号不差，多半是这里人多、路由器忙；插网线或换个 Wi-Fi 会好」，更弱写「信号弱，靠近路由器或插网线会好」；有线写「检查网线和交换机」。Cisco 隧道慢或不通时写「直连和代理的网站不受影响；可以断开再连一次 Cisco」，不给按钮（面板没有单独的重连动作）。

### 112.4 体检、诊断包与命令行

体检新增「网络状况」一行（`connection.quality`，归「连接」组）：另起窗口连测三轮（约 6 秒），不动面板的窗口；断线保护正在拦截时写「断线保护正在拦截，未测」（信息）。结论正常为通过，慢为留意，不通为有问题；详情写结论、各段数字和说明。设置进程没有转接对象，自建连接的网关取上次固定并记住的地址（§30.6）。诊断包导出不发探测（§90），网络状况只随体检行的结果代号进入诊断包，不写地址和数字；命令行 `checkup` 同样带出这一行。

### 112.5 开销

只在面板可见时运行，和原来的「网络慢」探测同一节奏：每 2 秒 1 个 ICMP、1 次网关握手、4 次探测握手（原来是 4 次 HTTPS HEAD，含 TLS）；窗口只有 3 段各 5 个数字。面板关上后不再有任何探测或线程；常驻路径不变，空闲开销不变。线程上限 24 个，名字解析卡住的探测不再新开线程；物理网卡的地址每轮只读一次。

每轮 CPU（2026-12-14，维护者的 Mac、办公室 Wi-Fi、自建连接，同一时段新旧交替各 3 次、每次 15 轮）：旧的 4 次 HEAD 3.4 / 3.8 / 4.1 ms，新的一轮 4.4 / 4.2 / 4.1 ms，即面板打开时每 2 秒多约 0–1 ms CPU。

### 112.6 验证级别

- 脚本级：`cargo test` 覆盖判断与原话（用 2026-12-14 的实测数字、都正常、路由器不回 ping、路由器中途停回而流量正常、Wi-Fi 断、隧道慢、隧道不通、网关拦旁路、出口慢、代理不通、代理网卡没接通、单个网站失败只作一行、有线、弱信号、只开代理、刚开始、按钮）以及握手、ICMP（macOS）对回环地址的探测；§112.7、§112.8 的转接行为有各自的测试；离屏渲染 `scripts/connections-ui-test.sh` 画出 Wi-Fi 慢与正常两种面板。
- 本机只读：2026-12-14 在维护者的 Mac（自建连接、办公室 Wi-Fi）上直接跑 5 轮 Rust 探测：路由器从限定范围默认路由找到，ICMP 无需管理员权限有回应，绑定物理网卡的网关握手成功，走分流直连的探测网址被分到直连、其余分到隧道；结论为「慢在本机 Wi-Fi」（路由器中位数 36–60 ms），隧道与出口为被拖慢，与当天手工测量一致。只读，不改路由、DNS、防火墙。
- 需实测（L88、L89）：装上新版后面板与体检的实际显示、Cisco 下的网关握手、有线网络、开销对照；后台服务日志里不再出现经代理打开代理网卡自身地址的失败，过期应答不再被拒。

### 112.7 不把不是网站的连接报成「有网站打不开」（2026-12-14）

维护者截图里的「有网站打不开」：后台服务日志 4 小时里 20 次「经代理打开 198.19.255.249 失败：这个地址的记录已过期，请重新打开网页」，198.19.255.249 是代理网卡自己的地址，不是网站；另有 1 次是局域网组播 224.0.0.251。Mac 上有程序不时连向这些地址（没抓到是哪个，连接一闪即断），转接按假地址查记录查不到就当成网站失败报到面板，0.7.16 又把它放大成整张卡的结论。

- 转接仍拒绝这些连接，但代理网卡自己的 /29（本机、对端、自检目标）和组播、广播地址不再记成失败，也不写日志（`split_proxy::not_a_site`）。
- 记录已经不在的假地址（后台服务重启后应用还拿着旧地址）只写一次日志，不上面板：应用一分钟内就会重新查地址。
- 单个网站的失败不再是卡片的结论，只在卡片底部灰色一行写明哪个网站、为什么，原因能对上时附上怎么做（换代理的 DNS、检查代理的用户名和密码）。

验证级别：脚本级（`cargo test`：这些地址判定为非网站、经转接连过去不上面板、记录不在只记日志、真网站失败仍上面板）；真实 Mac 上日志不再出现需实测（L89）。

### 112.8 代理 DNS 的应答过期后沿用一段时间（2026-12-14）

同一份日志里 3 次「代理的 DNS 设置已变化或应答已过期，请重新打开网页」（www.googleapis.com 等），设置没有变：应用在代理 DNS 应答的有效期过后几分钟仍用同一个地址连，转接按过期拒绝，让人重开网页。改为沿用过期不超过 30 分钟的应答（serve-stale，RFC 8767），应用下次查地址时自然换成新的；DNS 设置确实改过时仍拒绝旧连接，提示改为「代理的 DNS 设置刚改过，请重新打开网页」，与「规则和开关改了立即生效」一致。

验证级别：脚本级（`cargo test`：过期 5 分钟的应答经代理连到原地址且不上面板，判定函数在 30 分钟边界内外）；真实 Mac 需实测（L89）。

## 一百一十三、出口保护换入口不再因重连失忆（2026-12-14）

### 113.1 起因

维护者反馈：经自建连接时，一个受保护网站的静态资源域名一直连不上，TLS 握手第一个包就被重置；同一地址换一个不受保护的名字正常，同网站的主域名正常。另一个 agent 据此判断是公司按 SNI 拦截，维护者认为是本项目的问题。

本机只读排查（不改网络）：
- 同一 Cloudflare 地址 A 上，规则内的任何名字（包括本来正常的主域名）都被重置，规则外的名字正常；换到同 CDN 的地址 B、C，规则内的名字都正常。RST 只跟「受保护的名字 + 地址 A」有关。
- 经隧道读 A 的 `/cdn-cgi/trace`，出口国家是规则外的 YY、出口 IP 与 B、C 不同；B、C 是规则允许的 ZZ。公司 VPN 按目的地址选出口（§66.17），A 走的是另一个出口。
- 所以重置来自本项目的出口保护闸门（§66.5：出口不对就回 RST），不是公司拦截。闸门的判断没错，错在 §66.28 的换入口没有稳定生效：几分钟后同一名字的 DNS 已改答到 B、C，页面恢复；但之前一直把 A 发出去。

### 113.2 根因

§66.28 的出口账本（`(名字, 地址) → 国家`）只活 10 分钟，并且在断线重连、换网、唤醒、规则下发时整本清空。后台服务每次拉起隧道都会把出口保护配置再发一次（`replace_config`），也就是每次重连都清空。维护者这台 Mac 的隧道每隔几分钟会闪断一次、1 秒内重连（helper.log 可见），账本一直被清空：DNS 又把 A 发给应用，应用连 A 被拦，查到 B、C 后不久又被清掉，周而复始。另外两处让它更难自愈：
- 找替换入口的候选只来自「别的名字最近 10 分钟经闸门查过、出口正确」的地址；长连接不产生新检查，重连后往往一个候选都没有，就根本不找。
- 已知地址 A 出口不对，只对当时那个名字算数；同一网站的兄弟名字解析到 A 时还要各自先被拦一次才开始找。
- 找到入口后，系统 DNS 缓存里还是 A（最长到答复的 TTL），应用重试仍连 A。

### 113.3 做法（通用，不针对任何网站）

账本里记的是观测到的事实（某地址此刻从哪个国家出去），只用来挑 DNS 答复；闸门仍逐条检查每个新连接，过时的事实最多让一条连接被拦一次，随后新检查就把它改掉。所以：
1. **不再随事件清空**：重连、换网、唤醒、规则下发都保留账本，只在这次连接结束（手动断开、退出）时随控制器释放；有效期从 10 分钟改为 24 小时，每次检查都会刷新用到的条目。总量仍按 4096 条封顶。
2. **按地址共享「出口不对」**：一个地址被任何名字查出出口不对，其他名字的 DNS 答复里也先去掉它；名字自己查过的结果优先。兄弟名字不用先被拦一次就能开始找替换入口（DNS 查询时只读账本、找入口仍在后台线程，不拖慢解析）。
3. **候选不依赖别的网站正好被打开**：先用出口正确的同 CDN 地址，再用最近受保护名字 DNS 答复里出现过、出口未知的 Cloudflare 地址（最多记 64 个），每次最多试 6 个，仍先用这个名字实测出口和证书。
4. **找到入口后立即生效**：经 `reroute::request`（原因「出口保护换入口」）刷新系统 DNS 缓存，应用下一次查地址就拿到出口正确的入口；不断开任何已有连接（§九十三的判定里这个原因不改任何路线）。
5. 找入口时隧道变了（代次变化）也会结束这次查找，不会把名字一直留在「正在找」里。

不放宽任何检查：出口不对的连接照样被拦，换入口仍只在 Cloudflare 内、只对受保护的名字、每个替换都先用这个名字查证。

### 113.4 开销

无新线程、计时器或轮询；账本多一张按地址的表（与原表同样 4096 条封顶）和最多 64 个地址的候选队列，上限约几百 KiB，实际随访问的受保护地址数增长。刷新 DNS 缓存只在找到新入口时发生一次。

### 113.5 验证级别

- 脚本级：`cargo test`（账本：按地址共享出口不对、名字自己的结果优先、候选先已验证后未知且有上限；控制器经真套接字：换网和重新下发配置后仍按查证过的入口改答，兄弟名字在没有其他流量、没被拦过的情况下由 DNS 答复触发查找并改答，已知出口不对的地址不再被探测）。
- 本机只读：2026-12-14 在维护者的 Mac 上用 `curl --resolve` 和 `/cdn-cgi/trace` 对照得出 113.1 的结论，只读，不改路由、DNS、防火墙。
- 需实测（K19）：装新版后在隧道闪断重连的情况下，长期走错出口的子域名不再反复被拦。

## 一百一十四、自建连接隧道闪断：查明来源并记下每次的原因（2026-12-14）

### 114.1 起因与实测

维护者问：隧道经常断开又重连，正常吗？2026-12-14 维护者的 Mac（自建连接、办公室 Wi-Fi）一天里有 10 次隧道内部重连（`state=5 隧道断了，正在重连…`），大多 1 秒内恢复。只读对照后台服务日志、证书转接日志（relay.log）和系统日志，分成两类：

- **6 次：系统把连接断开。** 证书转接连网关的那条连接以 `POSIXErrorCode 50: Network is down` 失败，而系统日志里同一条连接的路径仍是 satisfied、Wi-Fi 信号稳定（约 -57 dBm，没有漫游）。同一秒内系统日志有 20–88 个进程（包括本 App、后台服务、浏览器、系统服务）同时报「Filter XPC connection」出错，nesessionmanager 记录本机的内容过滤器会话被注销后重新登记。触发方是本机安装的第三方安全与设备管理软件：其中两次正好在设备管理软件给终端安全软件做（重新）安装，系统扩展列表里留着约 10 个「等待重启卸载」的旧版本；其余几次对应安全软件的更新或配置变化。过滤器重新登记时，系统会断开它挂着的所有连接，全机所有程序同时受影响，不是本项目造成的，也不该绕开（AGENTS.md：不绕过公司管控）。
- **4 次：openconnect 自己发起重连。** 转接日志是 `end of stream from openconnect`，其中一次重连后 10 秒内连不上网关（`handshake timeout`），共 26 秒才恢复。openconnect 为什么重连（对端无响应、服务器断开、重新协商等）当时没有记下来：引擎只在内存里留最后 40 行输出，几分钟后就被冲掉。

### 114.2 做法

- 后台服务日志记下 openconnect 说明传输断开或更新的那句话（`[engine] openconnect: …`）：对端无响应（CSTP/DTLS Dead Peer Detection）、`rekey due`、`Server terminated connection…`、`Read/Write error on … session`、`Idle timeout`、重连失败等。这些话不含主机名、Cookie、用户名，照样过一遍脱敏。同一句话 60 秒内只记一次，持续断网时重试不会刷满日志（判断在 Rust，`cstp_dns::transport_event`）。
- 证书转接（Swift，转接本来就在 App 里）连网关的连接以 `Network is down` 失败、而路径仍是 satisfied 时，转接日志在原因后注明「path still up: dropped by the system」，下次一眼能看出是系统层断开而不是网络断了。
- 这类闪断的后果由已有机制处理：openconnect 带 Cookie 1 秒内重连，断线保护在这期间封网，出口保护的换入口不再因重连失忆（§一百一十三）。

### 114.3 验证级别

- 脚本级：`cargo test`（识别这些原话、不误认普通保活和重连请求、同一句 60 秒内只记一次、换了原因立即记）。Swift 只改日志文字，本机构建覆盖编译。
- 本机只读：114.1 的时间对照，只读日志，不改网络。
- 需实测（I44）：装新版后出现隧道闪断时，后台服务日志里有 openconnect 的原话，转接日志对系统断开有注明。

## 一百一十五、新的分流规则不再把已连接的放行名单换成登录名单（2026-12-17）

### 115.1 起因与实测

维护者：「现在的always connect的代理连不上，查一下」。2026-12-17 维护者的 Mac（自建连接、分流与分流代理都开、断线保护开、Hysteria2 代理服务器写成 IPv4 地址）在办公室 Wi-Fi 上，代理健康检查从某一刻起一直失败。只读排查结果：

- 代理服务器本身在线：经隧道 ping 通；经本地网络 ping、TCP 与 UDP traceroute 连第一跳本地路由器都没有回应，而直连名单里的地址和 VPN 网关的第一跳都正常。即包没出本机。
- 管理员只读查看 `com.apple/300.AlwaysConnect`：放行的网段只剩本机当前网段（示例 10.0.0.0/21），代理服务器的 /32 和用户写的 192.168.0.0/16 都不在，代理服务器也不在 `<ac_direct>` 表里，于是落到最后的 `block drop out quick all`。
- 时间线：隧道对端无响应后当场重连（规则 24 条，与正常时同一摘要），12 秒后 App 自动更新网站名单并推送新的分流规则，规则立即重载成 22 条，此后代理一直不通。在分流代理上关、开一次（App 重新推送放行名单）后，规则回到同一摘要的 24 条，代理恢复。此前 12-15 晚、12-16 凌晨的代理不通也是同样的现象。

### 115.2 根因

后台服务收到新的分流规则（`setDirectRuleText`）时会调用 `update_login_networks`，把「登录阶段」的放行名单（本机网段加规则里写成 `directnet:` 的网段）刷新进当前规则。它认定「登录阶段」的条件是：不是直连放行的连接态、不是 Cisco 持有、带登录端口。可分流模式下隧道已连上时，引擎装的也是封网形式（最后一条是 block，`connected=false`），并且为下一次掉线保留了登录端口，同样满足这三个条件。于是已连接状态的放行名单（引擎按 App 推来的名单与网关排除网段算出，含代理服务器 /32 与用户网段）被换成了登录名单，代理服务器的 UDP 被拦。直到引擎自己因别的事件重载规则才会恢复，所以表现为时好时坏。

### 115.3 做法

- `update_login_networks` 只刷新真正的登录规则：在原有三个条件之外要求还没有隧道（`tunnel_if` 为空），与 `network_guard::text` 选择登录规则的条件一致。已连接时的放行名单只由引擎决定（App 推送放行名单、换网、重连时重算）。
- 只改 Rust（`core/src/network_guard.rs`），不改界面与设置。

### 115.4 验证级别

- 脚本级：`cargo test`（新增「已连接的分流封网规则在收到新分流规则时不被改写、不重载」；原有「登录阶段按新规则刷新放行网段」与「Cisco 持有不受影响」保持通过）。
- 整环模拟（OWN-07，`scripts/session-test.sh own-split-rules-keep-allowlist`）：真实后台服务会话、Rust 引擎与断线保护，假 openconnect 经受保护登录连上分流连接，连接中推送新的分流规则后，代理服务器 /32 与用户网段仍被放行。去掉修复时本用例失败，放行名单变成本机网段加规则网段，与真机一致。
- 本机只读：115.1 的排查与规则对照，读取规则用了一次管理员授权；分流代理关开一次是恢复操作，不是复现实验。
- 需实测（I45）：装新版后在分流与分流代理都开、代理服务器写成地址的情况下，等网站名单自动更新（或在设置里改一条分流规则），代理保持可用。

## 一百一十六、找不到路由器时直接说出来，没发出密码前不提手机（2026-12-18）

### 116.1 起因与实测

维护者：「现在always-connect连不上公司vpn，一直没发触发手机确认」，并补充「当时的体验是，提示我去手机审批，这个肯定不对吧？」。2026-12-18 维护者的 Mac（自建连接、经证书转接、断线保护开）刚到办公室连上 Wi-Fi，隧道对端无响应后重连，随后手动断开再连了两次，约两分半都没连上。只读排查（地址都换成示例值）：

- 转接日志：每次连接都是 `handshake timeout (openconnect ready: true, gateway ready: false) errno=none`，即本机 openconnect 已连上转接，转接到网关的 TLS 10 秒没完成；没有一次走到发出密码（没有 `POST with the password sent`），网关不可能向手机推送。
- 后台服务日志与网络现场：同一时段每 15–30 秒一次 `[net] router-arp-failure if=en0`；`gateway-unreachable` 现场里 `router-arp=present resolved=false reject=true`；分流代理同时报 `sendmsg: no route to host`（这时防火墙已撤）。即这台 Mac 找不到 Wi-Fi 路由器，所有经路由器的包都出不去，与本项目的防火墙无关。约两分半后系统重新拿到地址（`[net] addr-changed`），网关探测随即通过，之后只读复查到路由器与网关 TCP 端口都通。
- 网关探测其实在第二次失败后就测到了「经物理网卡连不上 VPN 网关」，但只记进日志并整理路由，日志写的「VPN 网关 1 通」是路由表结论；面板一直是自建连接登录中的固定文案「登录中…（手机收到批准请求时请点批准）」，3 秒后气泡也写「收到手机请求请批准」。用户看到的是「去手机审批」，实际上密码根本没发出去。

### 116.2 根因

- 文案：§29.1 时 openconnect 没有等批准的信号，自建连接只能在「登录中」就提醒留意手机。§30.9 起引擎按「密码发出 3 秒仍无答复」识别真正的等批准（`awaitingApproval`，面板与气泡写「请在手机上批准」），「登录中」的手机提示就成了误导：网关不通、证书被拒、路由器找不到时也一直让人等手机。
- 诊断：网关探测失败只用于路由清理，没有判断是不是本机找不到路由器，也不告诉用户。

### 116.3 做法

- Rust（`core/src/oc_engine/split.rs`）：自建连接每次在隧道前结束都做一次网关探测（原来要连续两次）。探测不通时读路由器的 ARP 表项（`network_snapshot::router_unresolved`，只读 `NET_RT_FLAGS`，表项存在且未解析或被标为不可达才算）；是则立即报告「这台 Mac 找不到路由器，登录发不出去；网络恢复后自动继续，久了可关开一次 Wi-Fi」，写进 `last_error`，此后每次尝试结束也用这句，直到探测通过或隧道建立。日志写 `path check (网关探测): 路由器地址解析不到…`，恢复时写 `路由器地址已能解析`。不改重试节奏，不自动动网络。
- 这句话进 `login_failure_detail` 白名单，面板、`status.last_error`、诊断包都能显示。
- 界面（`HelperClient.stateLine`、`ApprovalPromptTracker`）：自建连接「登录中」不再提手机。面板状态行写上一次尝试的原因（如上句），没有原因时写「正在连 VPN 网关…」；气泡的登录中副标题改为「正在连 VPN 网关 · m:ss」。手机只在引擎报等批准后出现。

### 116.4 验证级别

- 脚本级：`cargo test`（新增「网关探测失败且路由器未解析时报告找不到路由器，网关不通而路由器正常时维持原提示，隧道建立后不再报告」）；`scripts/approval-prompt-test.sh`（登录中气泡文案）。
- 来宾实测（OBS-07）：签名来宾里开着断线保护，把系统网络配置里的路由器换成同网段不回 ARP 的地址（`router-lost`，§108.14），再连接一个经该路由器才能到达的网关，等 `status.last_error` 变成上句并在日志里找到路由器未解析的记录。
- 本机只读：116.1 的日志、网络现场与路由器、网关可达性复查，未在维护者的 Mac 上复现。
- 需实测（I46）：真实办公室网络上路由器不回 ARP 时的面板与气泡文案、恢复后自动接着登录。

## 一百一十七、分流代理支持 Trojan，代理连不上时改用备用代理（2026-12-19）

### 117.1 起因与实测

维护者：「今天晚上我去一个地方连上wifi后发现，代理连不上，查一下日志看看什么原因」「如果直连连不上能不能自动降级到走公司vpn连代理」，讨论后选定「那就走Trojan方案吧」。方案与取舍见 [spec/trojan-proxy.md](spec/trojan-proxy.md)。只读排查（地址都换成示例值）：

- 那个 Wi-Fi 上 Hysteria2 每 35 秒报一次「UDP 出不去」（官方客户端 `failed to initialize client … no recent network activity`），持续约 4 小时，没有一次连上；到代理服务器的路由经物理网卡（`path role=proxy-server … if=en0`），线路判断正确。同一网络上走 TCP 的自建连接一直在线。推断该 Wi-Fi 丢弃了到服务器的 UDP。
- 维护者当时也开了 SOCKS5（TCP 1080），同样连不上。后台服务日志只保留约 1000 行，Hysteria2 的重复报错把那段时间挤掉了，SOCKS5 的原因无法确认。
- 经 Cisco 隧道连 Hysteria2 仍不可行（§70.6）：本机复测，隧道 MTU 1230；经隧道发 1280 字节的 QUIC 版本协商探测，不许分片时无回应，允许分片时去程可达；不分片的 1228 字节包也无回应。QUIC 首包至少 1200 字节载荷，每个满尺寸包都要分片，回程还取决于网关，放弃这条路。

### 117.2 Trojan 代理

- 第四种代理类型，链接 `trojan://密码@服务器:端口?sni=名字&pinSHA256=指纹#名称`，端口缺省 443。只支持直接走 TCP 的 TLS；`type=ws`、`grpc`、`security=reality`/`none`、未知参数一律拒绝并说出参数名；`allowInsecure=1` 拒绝，自签证书用 `pinSHA256`；服务器写 IPv4 时必须带 `sni` 或 `pinSHA256`。解析在 Rust（`split_proxy/trojan/uri.rs`），经 `ac_proxy_link_parse` 给编辑窗。日志与诊断对 `trojan://` 打码。
- 客户端写在 Rust（`split_proxy/trojan/`），没有新打包的程序：每个启用中的 Trojan 代理在后台服务里起一个只监听 `127.0.0.1` 随机端口、带随机用户名密码的本地 SOCKS5 入口，登记为受管代理（与 Hysteria2 的本地 SOCKS5 同一条路），转发层、出口保护、经代理的 DNS、检测、流量统计都不另开一套。每条连接：连服务器 → TLS（系统信任或指纹，至少 TLS 1.2）→ 发 `hex(SHA224(密码)) CRLF 01 地址 端口 CRLF` → 双向转发；UDP 关联用一条 TLS 连接承载（命令 03，`地址 端口 长度 CRLF 载荷`）。
- TLS 引擎（Security.framework，经 `native-tls`）只读写内存缓冲，套接字由一个线程用 `poll` 双向搬运，任何一边慢都不卡另一边，空闲时不唤醒。两边都结束才普通关闭（应用没读完的数据保留）；出错时重置应用的连接（故障关闭）。服务器先结束后 TLS 引擎还要回的 close_notify 无处可写，直接丢弃，不当成失败。
- 检测：编辑窗与列表在 App 进程内检测（与 SOCKS5 相同），经临时入口走同样的步骤；没有网站时只核对服务器 TLS。Trojan 服务器对错密码不报错而是当成网页访问，检测时网站回的是 HTTP 而不是 TLS，据此写「服务器没认这个密码」。
- 服务器本身与其他代理一样走本地网络（§69.21）。

### 117.3 连不上时改用备用代理

- 每个代理可选「连不上时改用」另一个代理。App 在分流列表里多发 `fallback:<n>:<m>`（旧后台服务因含冒号忽略）；只许一层，互相指向的一对都不生效。被选作备用、自己没写网站的代理也会启用（「只作备用」）。
- 转发层：代理 n 的一条新连接没建起来时，在同一条连接里改经备用 m 重试一次（重新做出口保护判定），之后 60 秒内 n 的网站先走 m，过后先试 n；受管代理（Hysteria2、Trojan）未就绪时（如「UDP 出不去」）直接走 m。两个都不通才拒绝，仍然不改走直连或 Cisco（§69.4 的故障关闭不变，只是多了用户指定的一条代理路）。
- 改用备用只影响新连接，已经经备用建立的连接照常可用，不需要 `reroute` 切断；设置里改「连不上时改用」属于规则变化，沿用保存时的立即生效路径。
- 面板与设置：健康行带 `fallback`，主代理那一行写「改用「备用名」」，悬停写「连不上，正在改用「备用名」：原因」；多个代理的汇总单列「N 个改用备用」。

### 117.4 Trojan 直连不通时经 Cisco

- Trojan 编辑窗独有的开关，默认关闭，说明写明「公司能看到你在连这台服务器，看不到内容」。开启且自建连接在线时，本地网络连服务器失败（TCP 4 秒不通或 TLS 握手失败；证书或密码错误不算）后，同一请求改用绑定隧道网卡（`IP_BOUND_IF`）的套接字再试，之后 60 秒内的新连接直接经隧道，过后先试本地网络；不改路由表，不改 pf。隧道网卡取网络闸门记下的那个，闸门不在时取默认路由上的 utun（排除代理网卡）。只开代理与 Cisco 官方客户端时不生效。
- 这只作用于用户自己配置的代理服务器，等同于用户让这台服务器走 Cisco；不绕过公司管控（流量经公司出口）。

### 117.5 日志合并

后台服务日志里同一受管代理同一原因的失败行，10 分钟内只写第一次，过后再写时注明此前又发生几次。

### 117.6 服务端

维护者的服务器上的 sing-box 在 TCP 443 加了 Trojan 入口，与 Hysteria2（UDP 443）共用域名和证书，证书续期后一起生效；不是 Trojan 的请求转给只监听本机的一个静态网页，主动探测只看到网页。改动前备份了原配置，改后 Hysteria2 照常可用。

### 117.7 验证级别

- Rust 单测与整环（`split_proxy/trojan/tests.rs`，真套接字、测试内 Trojan 服务端替身）：链接解析与拒绝、规则行往返与旧解析器拒绝、请求编码与 SHA-224 参考值、UDP 帧分包、TCP 往返与两个方向同时 4 MiB、UDP 关联、错指纹、服务器不通、错密码检测、备用改道与 60 秒粘滞、无备用时不改道、日志合并。`config_share/tests.rs`：Trojan 链接隐去与完整导出、备用与经 Cisco 随分享往返、备用没被导入时不留悬空引用。
- 真实服务端互通（本机，不经 App）：见 117.8。
- 需实测（L90）：挡 UDP 的网络上自动改用、Trojan 经 Cisco、装进后台服务后的真实开销。

### 117.8 与 Hysteria2 对照（2026-12-19，本机经家里网络，不经 App）

- 用本实现的测试程序（`trojan::tests::real_server_interop_from_env`，`--ignored`，链接从环境变量读）连维护者服务器上的 sing-box Trojan 入口；Hysteria2 用打包的官方客户端连同一台服务器（UDP 443），经它的本地 SOCKS5 用同一检测口径。每项 7 次取中位数，「经代理打开网站、收到网站 TLS 回应」：

| 经代理打开 | 每次新连 | 用过后有预备连接 | Hysteria2 |
| --- | --- | --- | --- |
| www.google.com | 513 ms | 128 ms | 129 ms |
| www.youtube.com | 506 ms | 127 ms | 128 ms |

- 每次新连慢在 TCP 加 TLS 的握手（系统 TLS 只到 1.2，两个来回）。因此入口在每次使用后预备一条已完成 TLS 的连接给下一个请求（30 秒没用就关，空闲时不预备；同一时间最多一个线程负责关闭）。服务器把空闲 TLS 连接留了 60 秒以上；预备连接上发请求约 135 ms，现场新建 300 ms 以上（单独测量）。
- 下载 20 MB：Trojan 87–91 Mbit/s，Hysteria2 109 Mbit/s。经 Trojan 的 UDP（DNS 查询）约 130 ms。
- SOCKS5 没能对照：服务器上的 SOCKS5 只放行一个固定的来源 IP，现在家里的出口不在其中；这也解释了 117.1 那晚 SOCKS5 连不上（与 Wi-Fi 无关）。
- 组件开销（`overhead_phases_for_sampling`，release 测试程序，进程里还有测试内的服务端替身）：空闲时 CPU 0%、每秒唤醒 0；起入口后 footprint 1.9 MB → 5.5 MB，主要是加载 Security.framework 与替身服务端的 TLS（后台服务本来就加载 Security.framework）；每秒 20 个请求时 CPU 约 12%（含替身服务端）；用后预备连接开着时 CPU 0%、唤醒 0。装进后台服务后的整机数字见 L90。

## 一百一十八、低版本 macOS 界面布局与面板长服务器名兼容（2026-12-19）

### 118.1 背景与最低系统版本核对

- 用户反馈低版本 macOS（现场为 macOS 14.2）上窗口与菜单栏面板界面显示异常。
- 核对工程目标与接口：App 最低支持系统为 **macOS 13.0**（`project.yml`、`Info.plist` `LSMinimumSystemVersion`、`scripts/build-local.sh` `-target *-apple-macos13.0`）；全部 SwiftUI/AppKit 接口通过 macOS 13.0 编译目标校验，全部 SF Symbols 均在 macOS 13.0 或更早版本可用（核对 `CoreGlyphs` `name_availability.plist`）。自建连接证书转接仍按 §23 要求 macOS 15.0+ 并已有 `#available(macOS 15.0, *)` 保护与界面提示。
- 根因不在缺失高版本 API，而在 SwiftUI / AppKit 布局在长服务器名与 macOS 13–14 下的运行时差异：
  1. **菜单栏面板横向溢出与左缘裁切**：`PanelView.ciscoRow` 的服务器下拉 `Menu` 同时用了 `.menuStyle(.borderlessButton)`、`.menuIndicator(.hidden)` 与 `.fixedSize()`。服务器名是较长域名（约 21 字符起，从 Cisco 导入的条目常直接用域名）时，底层 `NSPopUpButton` 拒绝截断并撑破 308 pt 内容宽（340 − 16×2）；`controlCard` 的 `VStack` 默认居中对齐，导致分隔线与「分流代理」行相对 Cisco 行错位；外层 `VStack(alignment: .leading)` 被撑宽后又被 `.frame(width: 340)` 居中，使总控卡下方全部行（拦截提示、红色恢复按钮、选项卡、底部工具栏）整体左移至负坐标并被 `NSVisualEffectView` 左缘裁切、右侧留白。
  2. **macOS 13–14 分组表单单行脚注右对齐**：`.formStyle(.grouped)` 在 macOS 13–14 下会把未占满宽度的 `Section` `footer`（例如账号页服务器脚注、按需连接脚注）按尾缘对齐，呈现右对齐（macOS 15+ 已改为左对齐）。
  3. **macOS 13–14 `NSHostingController` / `NSHostingView` 尺寸约束**：`SettingsWindow` 根控制器与 `SettingsPageContainer` 的 7 个标签页子 `NSHostingController` 保留默认 `sizingOptions`，切页时可能向 `NSWindow` 传播子页最小/固有尺寸约束；菜单栏面板 `PanelHostingView` 亦未限制 `sizingOptions` 且首次定位前未先 `layoutSubtreeIfNeeded()`，高度超高时也未限制下沿不超出屏幕可见区。

### 118.2 修复

- **面板总控卡与容器（`Sources/App/PanelAndSettings.swift`）**：
  - `ciscoRow` 与 `proxyRow` 的下拉 `Menu` 去掉 `.fixedSize()` 与 `.menuIndicator(.hidden)`，保留原生 `.menuStyle(.borderlessButton)` 箭头与 `.fixedSize(horizontal: false, vertical: true)`，文字长时在列内截断且下拉箭头始终可见，悬停提示完整服务器名；中间列与 `controlCard`、外层 `VStack` 均改为左对齐占满可用宽度。
  - 确认行文案加 `.fixedSize(horizontal: false, vertical: true)` 避免 macOS 13–14 截断。
  - `PanelHostingView` 设 `sizingOptions = .intrinsicContentSize`，首次定位前执行 `layoutSubtreeIfNeeded()`，`place` 钳制下沿不落出屏幕可见区。
- **分组表单脚注（`Sources/App/SettingsPages.swift`、`SettingsDesign.swift`、`CredentialsSettingsPage.swift`、`OnDemandSettings.swift`、`RouteDNSFields.swift`、`EgressPage.swift`、`EgressRuleDetail.swift`、`ConfigShareViews.swift`）**：
  - `Footnote` 增加 `.multilineTextAlignment(.leading)` 与 `.frame(maxWidth: .infinity, alignment: .leading)`；`SplitOrderStrip`、`PageHeader` 及各设置页/弹窗的分组表单 `footer` 统一改用 `Footnote` 或显式占满宽左对齐。
- **设置窗口宿主尺寸（`Sources/App/SettingsWindow.swift`、`SettingsPages.swift`）**：
  - `SettingsWindow` 根 `NSHostingController` 与 `SettingsPageContainer` 各页子 `NSHostingController` 显式设 `sizingOptions = []`，由 `NSWindow` 独占最小尺寸（900×560）与记忆窗口大小。

### 118.3 验证级别

- **CI harness / 离屏渲染（`scripts/connections-ui-test.sh`，用例 `UI-01`）**：
  - 用真实 `PanelView` / `PanelHostingView` 覆盖短名、22 字符和 41 字符服务器名，断言面板宽度固定 340 pt 且所有子视图横向落在 `[0, 340]` 内；在去掉修复的旧代码上复跑确认失败（22 字符域名子视图左移至 `x = -11.5`）。
  - 在 600 pt 尾对齐容器内实测 `Footnote` 与 `SplitOrderStrip` 占满宽度且左缘从 0 起。
  - 核对 `SettingsWindow` 根与全部 7 个标签页 `NSHostingController` 的 `sizingOptions == []`。
- **需实测（L91）**：本机暂无 macOS 13 / 14 虚拟机环境，真机 macOS 13 / 14 上的面板、设置 7 页与弹窗视觉表现仍需在对应系统版本上复核。

## 一百一十九、安装引导重构与配置导入（2026-12-19）

### 119.1 起因与选型

收到用户两项安装引导反馈：① 连接设置页高度不够，要向下滚动才能点到「保存」，点之前底栏「下一步」一直置灰；② 旧四步向导（欢迎 → 后台服务 → 账号 → 家里局域网）与当前实际功能脱节，缺少分享配置导入，且「家里局域网」页脚注仍指向已删除的「设置 → 网络」。

离屏渲染三版深色效果图（方案 A 三步直达 `640 × 540`、方案 B 侧栏四步 `740 × 520`、方案 C 单页清单 `640 × 620`）后，维护者选定 **方案 A：三步直达**。

### 119.2 做法

- **三步流程与窗口**（`Sources/App/SettingsViews.swift`、`Sources/App/AlwaysConnectApp.swift`）：窗口扩大至 `640 × 540`，透明标题栏居中展示「1 准备 — 2 账号 — 3 连接方式」三步进度条，统一沿用 `SettingsDesign` 的图标块、语义色与输入框样式。
  1. **准备**：欢迎头与四项能力标签（断线保护 / 分流直连 / 分流代理 / 出口保护）、必选的「安装后台服务」卡、可选的「导入同事分享的配置」卡（支持点击选择与拖放 `.toml` 文件，复用 `ShareImportSheet` 预览、代理链接粘贴与撤销；需先装好后台服务再导入，避免自定义 DNS 与出口保护因后台服务未就绪而跳过）以及使用须知（§34.4）。
  2. **账号**：紧凑的服务器与登录表单，**彻底去掉单独的「保存」按钮**。常规 2–3 台服务器一屏展示不滚动，超过 3 台或行内增改时仅服务器列表在固定高度内滚动，登录框与底栏始终可见；点「下一步」或回车自动校验并保存服务器、用户名、密码与 Group。同时提供「暂不填，只用分流代理」入口，方便暂不连 Cisco 的用户。
  3. **连接方式**：卡片二选一「按网站分流（自建连接）」与「经 Cisco 连接」。导入过分流直连、分流代理、出口保护或自定义 DNS 且本机满足系统与证书条件（`LoginCertificate.problem == nil`）时自动推荐「按网站分流」，否则回落「经 Cisco 连接」（如 macOS 14 或缺登录证书时原地说明原因）。选「经 Cisco 连接」时内联显示家里局域网状态与「打开 Cisco / 复查」按钮，取代原第四步独立页面。下方提供「开机时自动打开」「断线保护」快捷开关，底栏提供「稍后连接」与「完成并连接」（跳过账号时为「完成」）。
- **状态与兼容**（`Sources/App/ProfileStore.swift`、`Sources/App/ActionConfiguration.swift`）：
  - 新增可选字段 `AppSettings.wizardCompleted`（仅 UI 经 `ActionDispatcher` 的 `local.wizard_completed` 写入，老版本偏好缺键时自然解码为 `nil`）。已有已保存用户名的老用户升级后不重弹向导；跳过账号完成引导的新用户不再每次启动重复弹出。
  - `ActionDispatcher.saveCredentialsFromUI` 先裁剪并校验服务器、用户名与密码再写入 `ProfileStore`，避免密码缺失时把用户名提前落盘。
  - 关闭向导窗口即释放控制器，计时器仅在准备页等待后台服务时以 2 秒 / 0.4 秒容差检查一次，不增加常驻开销。

### 119.3 验证级别

- 脚本级与 UI harness（`scripts/connections-ui-test.sh`，对应 `WIZ-01`）：覆盖 `WizardLogic` 展示判定、账号自动保存校验、推荐模式与摘要、`ActionDispatcher` 负例与 `local.wizard_completed` 权限边界，以及真实 `WizardView` 三步在 `640 × 540` 窗口下的按钮可见性、无多余「保存」按钮、2 台服务器无需滚动条等布局断言，并离屏渲染各步深色画面目检。已在去掉修复的旧向导代码上对照确认回归用例会失败。
- 需实测（`I47`、`WIZ-02`）：真机首次安装（含装后台服务、拖放/导入 `.toml`、只输密码点下一步自动保存、按网站分流或经 Cisco 完成并连接，以及 macOS 14 回落经 Cisco）。

## 一百二十、不需要手机确认的 VPN 不再弹确认窗，补齐旧版 AnyConnect、多登录组与切服准备（2026-12-19）

### 120.1 起因与排查

有用户反馈「他的 VPN 连接时其实不需要手机确认，但依然弹出确认窗口、一直自动消不掉，而且 VPN 连不上」，附带面板与向导截图（以下均脱敏，示例名用 `VPN-A`、`VPN-B`、`Normal`）。对照 `origin/main` 代码逐条查清：

- **确认窗误弹且一直消不掉、还压在打开的面板上**：
  1. 自建连接侧（`ApprovalPromptTracker.ownLoginSignal` / `ApprovalPrompt`）：`ownLoginSignal` 把所有不在白名单里的 `detail`（含 `连接在隧道建立前中断`、`无法到达 VPN 网关`、`这台 Mac 找不到路由器…`、`openconnect exited` 等失败与退出信息）都 `default` 归成 `.ownLogin`。只要处于 `authenticating` 超过 3 秒（哪怕 `openconnect` 早已退出，引擎只是停在 5/10/30 秒退避里），就会弹出带着橙色响铃手机图标（`ApprovalBubble`）的气泡；每轮重试发 `spawning openconnect` 又清空 `hidden`，下一秒失败退避 3 秒后气泡再次弹回，而且不检查菜单栏面板是否开着，直接盖在打开的面板上方。
  2. Cisco 引擎侧（`core/src/cisco.rs`）：看到 `Username:` 立刻 0 毫秒上报 `AWAITING_APPROVAL`（「已提交密码，等你在手机上确认登录」），不等网关是否很快通过；不需要手机确认的 VPN 也会立刻触发手机确认气泡和通知。
- **VPN 连不上**：
  1. **旧版 AnyConnect CLI 未识别**：`CiscoProfiles` 已同时读取 `/opt/cisco/secureclient/vpn/profile` 与 `/opt/cisco/anyconnect/profile`（能导入标着 `Cisco` 徽章的服务器与默认 `Group`），但 `CiscoEngine` 只检查 `/opt/cisco/secureclient/bin/vpn`，漏了 `/opt/cisco/anyconnect/bin/vpn`，导致只装了旧版 AnyConnect 的 Mac 被静默退回 OpenConnect（用户并未开启按网站分流）。
  2. **Cisco CLI 缺交互式 `Group:` 与横幅 `accept? [y/n]:` 应答**：`cisco.rs` 原来没传 `group`，启动 `vpn -s` 时把 `connect <entry>\n<username>\n<password>\n` 一次写完并立即关闭 stdin；遇到提供多个登录组（先弹 `Group: […] ` 提示）的网关时，用户名被当成组名提交导致登录失败；遇到登录须知横幅 `accept? [y/n]: ` 时读到 EOF 中止连接。
  3. **OpenConnect 隧道前认证/配置失败被吞成「连接在隧道建立前中断」并无限重试**：实测本机 `openconnect 9.21`，填错登录组输出 `Auth choice "..." not available`、网关要求额外输入（如动态口令/二次密码）输出 `fgets (stdin):`、无中转时网关要求客户端证书输出 TLS fatal alert，均不含 `"Login failed."`，旧引擎全部报「连接在隧道建立前中断」并反复退避重试。
  4. **连接中切换未缓存服务器触发「暂无可信网关地址」死锁**：`HelperClient.switchServer(to:)` 在断开旧连接后未传 `manual: true`（`allowLookup = false`），自建连接分支也只固定 `asyncAfter(2s)` 未等旧引擎停稳；切到从未连过的 `VPN-B` 时，`requestProtectedLogin` 不允许直连准备而直接封网并停在「网络已拦截。暂无可信网关地址」。

### 120.2 做法

- **只在真正等手机批准时弹气泡**（`ApprovalPromptTracker.swift`、`ApprovalPrompt.swift`、`AlwaysConnectApp.swift`）：
  - 移除 `ApprovalPrompt` 的 3 秒 `.ownLogin` 定时器；引擎进入 `awaitingApproval`（或已进入后的批准超时）之前，不再主动弹出提醒气泡。
  - `gatewayReply`（「网关已回应」）、`configuring`（「正在配置 Cisco 网络」）、`establishing` 与 `connected` 仅更新或收尾已有的批准卡片，没有等过批准时不新弹气泡。
  - `ownLoginSignal` 将所有登录前失败与退出文案映射为 `.other`，立即收起任何旧卡片；`ApprovalPrompt.isPanelOpen` 接入 `PanelController.isShown`，面板打开期间气泡不压到面板上方。
- **Cisco 引擎安静等待窗口、旧版 CLI 与交互式提示**（`core/src/cisco/cli.rs`、`core/src/cisco.rs`、`core/src/ffi/cisco.rs`、`Sources/App/CiscoEngine.swift`、`Sources/App/HelperClient.swift`）：
  - `CiscoEngine` 依次查找 `/opt/cisco/secureclient/bin/vpn` 与 `/opt/cisco/anyconnect/bin/vpn`。
  - 看到 `Username:` 后按 `min(3 秒, approval_timeout_minimum)` 安静等待（复用 `cli.rs` 现有 200 ms `poll` 循环，不新增线程或计时器）；窗口内收到 `Establishing VPN` / `Connected` / 失败即不再报 `AWAITING_APPROVAL`，不需要手机确认的 VPN 全程零确认弹窗。
  - `vpn -s` 保持 stdin 打开按实际提示逐项应答：`Group:` 提示写配置的 `group`（空则回车用网关默认），`Username:` 写用户名与密码，`accept? [y/n]:` 写 `y` 并关闭 stdin；遇到错误、重弹 `Username:`、开始建隧道或返回 `VPN> ` 立即关闭 stdin，并清零内存中的临时口令缓冲。
- **OpenConnect 隧道前明确报错停重试**（`core/src/oc_engine.rs`、`core/src/oc_engine/lifecycle.rs`、`core/src/oc_engine/lifecycle/process.rs`）：
  - 识别 `Auth choice "..." not available`（报错「网关没有这个登录组（Group）…」并停重试）、无中转时的 TLS fatal alert / `certificate required`（报错「VPN 网关需要客户端证书…」）、`fgets (stdin):`（密码未发出前报「网关要求额外验证输入…」，密码发出后立刻重问报「登录未通过…」并停重试防锁号），全部加入 `login_failure_detail` 白名单供面板与诊断展示。
- **切换服务器等停稳后允许准备新网关**（`Sources/App/HelperClient+Connection.swift`）：
  - `switchServer(to:)` 先等 `disconnect` 完成（自建连接再等 `whenOwnEngineStopped`），确认期间未切到其他服务器也未手动停止后，以 `connectWithStoredCredentials(manual: true)` 连接目标服务器，让未缓存的服务器在直连状态下完成可信网关准备。

### 120.3 验证级别

- 脚本级断言：`scripts/approval-prompt-test.sh`（不需手机确认的快速登录、反复「连接在隧道建立前中断」退避、以及回应后退出均不弹或立即收起气泡）；`cd core && cargo test`（OpenConnect 错组、缺客户端证书、额外输入停重试与白名单）。
- 整环模拟（`OWN-08`）：
  - `scripts/cisco-engine-test.sh`（新增 `fast-no-approval` 场景：模拟多组 `Group:` 提示 + 横幅 `accept? [y/n]:` + 立即通过的网关，断言选中 `Normal`、接受横幅、成功连上且全程无 `awaitingApproval`；原需手机批准的 `good` 与超时场景照常通过）。
  - `scripts/approval-wait-test.sh`（真实 `openconnect 9.21` + `AlwaysConnectHelper` + `mock-anyconnect.py` 新增 `badgroup` 与 `otp` 场景：断言立即以 `auth-failure` 停下、报出准确原因、无 `awaiting-approval`、无二次重试）。
- 需实测（I48）：在真实无需手机确认的企业 VPN（含旧版 AnyConnect CLI、多登录组或登录横幅）及连接中切到新服务器时核对全程无确认弹窗且能直接连上。

## 一百二十一、七种分流代理统一接入精简版 sing-box（2026-12-19）

### 121.1 架构与清理（取代 §七十独立 Hysteria2 客户端与 §117.2 Rust 内置 Trojan 客户端）

维护者确认：「统一到sing-box吧」「SOCKS5、HTTP 保留在runst」「把代码搞干净一些，别有什么一堆老逻辑残留」。方案详见 [spec/sing-box-proxy.md](spec/sing-box-proxy.md)。

- **协议归属（零双引擎）**：
  - 仅 **SOCKS5、HTTP** 保留为 `core/src/split_proxy/` 的 Rust 原生上游实现（启用原生代理时进程数为 0）。
  - **Trojan、Hysteria2、VLESS-Reality、AnyTLS、Shadowsocks 2022、TUIC v5、VMess-WS / WSS** 全部统一接入后台服务监管的**单个精简版 sing-box 独立子进程** `alwaysconnect-proxy`；删除旧 Rust Trojan 客户端（`split_proxy/trojan/*`）、旧独立 Hysteria2 客户端（`split_proxy/hysteria/*`、`scripts/bundle-hysteria.sh`、`scripts/hysteria-interop-test.sh`、`ac_hysteria_*` FFI 与 `third_party/licenses/hysteria-MIT.txt`）。
- **Rust 仍是唯一架构中枢**：代理网卡、DNS 转发、分流匹配、主备代理与 60 秒粘滞、出口保护、自定义代理 DNS、Trojan 经自建 VPN 隧道重试判定、流量统计与进程监管仍在 Rust（`core/src/split_proxy/managed/`）。

### 121.2 精简版 sing-box 构建、五项兼容补丁与 GPL-3.0 交付

- 上游源码固定在 `third_party/sing-box/VERSION`（`SagerNet/sing-box v1.14.10`，SHA-256 校验，固定 Go `1.27.4`，构建标签 `with_quic,with_utls,http2legacy`），由 `scripts/bundle-proxy-engine.sh` 从源码离线可重建编译并打包为 `AlwaysConnect.app/Contents/Resources/proxy-engine/bin/alwaysconnect-proxy`，安装后台服务时由 `scripts/dev-helper.sh` 先校验全部组件与 CDHash 齐备、暂存并经 root 私有固定槽位回滚目录（`/Library/Application Support/AlwaysConnect/install-rollback`，`0700 root:wheel`，带 `active` 标记、拒 symlink 与非 root 属主、校验五槽位无冲突，只还原 5 个固定安装目标、绝不从磁盘读任意路径）原子切换至 `/Library/Application Support/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy`（`root:wheel`、`go-w`、同叶证书签名校验）。无论是管理员密码直装（`from_service=0`）还是后台自更新经独立 `service-swap` 任务延迟移交（`from_service=1`），均须确认 `start_service` 与 `kickstart_service` 两者成功才清理回滚目录与旧版 Hysteria2 三个目录；任一步失败即卸载坏新版、自动还原完整旧版并重新拉起旧服务。若上一轮异步更新或中断仍留有校验通过的有效回滚目录，新安装先取消上一轮挂起的 `service-swap` 任务并保留原槽位旧版备份（绝不用磁盘上未验证版本覆写待回滚旧版），而无有效标记的非 symlink 半截遗留目录会被安全重建以免永久阻塞后续安装。
- 五个最小兼容补丁（`third_party/sing-box/patches/`，均带 Go 单测）：
  1. `0001-tls-certificate-sha256.patch`：实现严格叶证书 DER SHA-256 指纹校验（`certificate_sha256` 校验 `rawCerts[0]`，不降级为 SPKI，拒绝同公钥重签叶证书与非叶 CA 证书，TLS 与 QUIC 均生效）。
  2. `0002-trojan-spare-tls.patch`：为 plain TLS-over-TCP Trojan 恢复单条 30 秒空闲回收预连接，切网或关闭空闲连接时立即回收。
  3. `0003-socks-classified-errors-and-udp-lock.patch`：为本地 SOCKS5 入站输出固定私有错误码（`0x81` 证书/Reality、`0x82` 认证、`0x83` 建连超时/不可达、`0x84` 瞬时 TLS 中断、`0x85` `bind_interface` 失败、`0x01` 保守未知），并在回环 UDP ASSOCIATE 锁定首包来源端口。
  4. `0004-minimal-proxy-engine-entry.patch`：精简入口 `cmd/alwaysconnect-proxy/main.go`，仅注册 `socks` 入站与 `block` + 7 种托管出站，不编译 `direct`、`tun`、`clash_api`、`v2ray_api`、`wireguard`、`ssh`、`tor`，启动时强校验全 `127.0.0.1` 认证入站并经 `run -c stdin` 私有管道读入白名单 JSON 配置（零落盘）。
  5. `0005-websocket-request-query.patch`：修复 `transport/v2raywebsocket/client.go` 将含 `?` 的 WebSocket 路径整段传给 `URLSetPath` 导致 `?` 被编码为 `%3F` 的问题；仅按字面 `?` 拆分 `RawQuery` 与 `ForceQuery`，完整保留路径转义字节、重复查询键与签名。
- **GPL-3.0-or-later 对应源码**：`scripts/package-sources.sh` 与 `scripts/verify-release.sh` 将上游源码包、五项补丁、构建脚本、许可证与精确编译期 Go 模块缓存（`sing-box-1.14.10-gomod-proxy.tar.gz`，离线 `GOPROXY=file://` 重建验证通过）随 Release 的 `third-party-sources.tar.gz` 一并分发，`README-GPL.txt` 指导重编重签后经 App 自身授权入口（`PrivilegedBundle`）安装，不在用户可写 `.app` 包内直接 `sudo` 执行脚本；打包前检查无构建机路径泄露与无旧 `Resources/hysteria` 残留。

### 121.3 单进程共享、降权与故障恢复

- 所有启用的托管节点共享 1 个 `alwaysconnect-proxy` 子进程，每个节点分配独立 `127.0.0.1` 随机端口与 128 位随机凭据（开启「直连不通时经 Cisco」的 Trojan 在自建连接在线时额外分配绑定 VPN `utun` 的 `bind_interface` 第二入口）。
- **降权与安全边界**：在 `pre_exec` 中严格按 `setgroups(0, NULL)` → `setgid(nobody)` → `setuid(nobody)` → 核验 `geteuid/getegid` 非 root 顺序降权；root 下查不到有效 `nobody` 时常驻与探测均故障关闭拒绝启动；启动验活先经内核套接字归属检查确认子进程 PID 真正占有监听端口后再发送随机凭据，防止被抢占端口窃取凭据。
- **零重启重排、热切换保活与 0 Hz 崩溃监控**：节点仅调整顺序或同网交接时按 `(spec, tunnel_if)` 复用在跑进程不重启；配置变更切换新代次时，未变节点的在途连接持有旧代 `Arc<GenerationLease>` 直到自然结束，`stop_all` / 物理离网立即清理所有在跑与排空中的旧代进程；macOS 崩溃监控用 `kqueue EVFILT_PROC(NOTE_EXIT) + EVFILT_USER` 实现 0 Hz 空闲唤醒，且 `GenerationLease` 缓存退出状态、动态读取当前 `Routing` 与 `desired_rev`，跨交接后意外退出也能自动退避拉起。
- **Trojan 分类经隧道重试**：仅 `0x83`（建连不通/超时）与 `0x84`（瞬时 TLS 中断）在自建连接在线且开启开关时改经隧道重试并粘滞 60 秒；`0x81`（证书/Reality）、`0x82`（认证）、`0x01`（未知）严禁绕隧道重试。

### 121.4 配置兼容与降级安全

- 0.7.21 已存的 `socks5`、`http`、`hysteria2`、`trojan` 保持原样编码解码；5 种新增协议（`vless`、`anytls`、`ss2022`、`tuic`、`vmess`）在 plist 中写入版本化键 `managedKind`/`managedHost`/`managedPort`/`managedPasswordStamp`，同时将旧顶层 `kind`/`host`/`port` 置为惰性占位（`"unsupported"` / `""` / `0`），防止降级到 0.7.21 时被误当成 SOCKS5 向真实服务器发明文握手。未知未来协议解码时保留条目与规则并故障关闭。
- 钥匙串凭据按节点与用途隔离（`proxy`、`proxy-obfs`、`proxy-uuid`、`proxy-wspath`），仅同条目同协议允许沿用，切换协议清除旧凭据与无关字段。配置分享支持全部 9 种协议，默认以 `{…}` 占位脱敏（含 VMess 带 `?` 令牌的路径）。

### 121.5 验证级别

- **Go 补丁单测**（`PROXY_ENGINE_RUN_TESTS=1`，`common/tls`、`protocol/trojan`、`protocol/socks`、`cmd/alwaysconnect-proxy`、`transport/v2raywebsocket`）：叶证书 DER 指纹（含同公钥重签与非叶拒绝）、Trojan 预连接复用与 30 秒超时、SOCKS5 分类错误码与 UDP 首包锁定、精简入口白名单与 `box.New` 启动、WebSocket 路径与查询参数原样保留均通过。
- **Rust 单测与跨语言整环联调**（`cd core && cargo test` + `scripts/proxy-engine-interop-test.sh`，含 §121.6 的 `SGP-02`–`SGP-04` 与 `TRJ-02`）：全部 7 种托管协议（9 入口，含 Hysteria2 salamander 与带查询参数的 VMess-WSS）通过真实环回 `sing-box` 服务端握手、TCP 双向及适用 UDP 转发；叶证书错指纹 / 同公钥重签 / CA 非叶、错密码、错 Reality 公钥、重复键/别名与不支持非空参数均故障关闭；9 入口共享 1 个进程、节点重排 PID 不变、真实 relay 热切换保活、跨交接 `SIGKILL` 并发轮询下自动恢复、主备切换与双故障 0 直连且原生 SOCKS5 不中断、root 无 `nobody` 拒绝、端口抢占零凭据发送、Trojan 分类重试均通过。
- **双架构离线构建与包检查**：`darwin/arm64`（19.36 MiB / gzip 7.31 MiB，`minos 13.0`）与 `darwin/amd64`（21.09 MiB / gzip 8.22 MiB，`minos 13.0`，Rosetta 可运行）均完成编译与无构建机路径扫描，精确 Go 模块缓存离线双架构重建与五组 Go 单测通过；`scripts/build-local.sh --tests`（含 `proxy-engine` 与 `service-swap`）、架构门禁、FFI ABI、功能六面登记、卸载/恢复脚本单测与 0.7.21 兼容/降级单测均通过。
- **需实测（L92、N5）**：真实 Mac 与真实多协议公网服务端连通、隔离虚拟机/真机下以 `root -> nobody` 实际降权后核对 UID/GID/附属组、真实旧版升级清理及长期运行常驻开销、Intel 真机实测。

### 121.6 跨语言端到端回归（SGP-02–04、TRJ-02）与沉淀出的真实缺陷

针对本次大改动，在 `scripts/proxy-engine-interop-test.sh`（macOS 与 Linux CI、`scripts/local-checks.sh` 的 `proxy-engine` 项）中接入真实 App 持久化与跨语言端到端回路（[core/scripts/ManagedProxyRoutes.swift](core/scripts/ManagedProxyRoutes.swift) + [core/src/split_proxy/tests/managed_e2e.rs](core/src/split_proxy/tests/managed_e2e.rs)），并实际复现并修复了两项跨层缺陷：

- **缺陷 1（VLESS `shortID` 跨语言丢失）**：`core/src/split_proxy/link.rs` 的 `Link` 使用 `#[serde(rename_all = "camelCase")]` 将 `short_id` 编为 `"shortId"`，与 Swift `ProxyLink.shortID` 字段名不一致，导致 App 解析 VLESS-Reality 链接时静默丢掉 `sid`、回环服务端拒绝握手。修复为在 `short_id` 上显式标注 `#[serde(rename = "shortID")]`，并在 `SGP-02` 端到端链路断言非空 `sid` 经 Swift → plist → Rust → `alwaysconnect-proxy` → Reality 服务端原样保留并回显成功。
- **缺陷 2（带查询参数的 VMess-WSS 路径把 `?` 编进路径）**：上游 `sing-box` `transport/v2raywebsocket/client.go` 将含 `?` 的完整 `options.Path` 传给 `URLSetPath`，把 `?` 百分号编码进路径导致服务端报 `bad path`。修复为新增第 5 项最小补丁 `0005-websocket-request-query.patch`（含 `TestRequestTargetWithQuery`），仅按字面 `?` 拆分 `RawQuery` 与 `ForceQuery`，保留路径转义与查询参数原值。
- **四条沉淀的端到端回归用例（均登记于 `spec/vm-tests/cases.toml` 并接入 `local-checks.sh` 与 CI）**：
  - **SGP-02**：9 条链接（7 种托管协议共 9 个入口）经 Swift `ProxyLink.parse`、内存钥匙串单次原子写入（`SecretVault.commit`）、XML plist 编码校验无凭据落盘与解码往返后生成真实 `proxyLines`，由单共享 `alwaysconnect-proxy` 进程逐一命中服务端各自独立放行该域名的 9 个入站并完成双向回显。
  - **SGP-03**：严格拒绝 VMess 重复键/畸形 `tls` 与各协议不支持的非空参数；模拟批量导入及跨协议编辑（HY2 → TUIC）钥匙串写入失败，核验原凭据与原路由零损失；模拟读取不到 VMess `wsPathStamp` 对应密路径，核验规则保留但发 `wspath=%00` 故障关闭（0 字节到达源站）、普通 WS 不受影响、分享不回落 `/`；恢复密路径后含查询参数与转义（`?ticket=fixture-only&sig=a%2Fb%3Dc`）的 WSS 双向回显成功。
  - **TRJ-02（修订）**：修正原测试误写的 `proxybackup:0 1` 为真实 `fallback:0:2` 语法；构造 HY2 上游认证失败，核验同一条请求经唯一放行 `switch.interop.example` 的 Trojan 入口完成回显，下一条请求沿用 60 秒粘滞窗口且不重探主代理；主备同时不可用时新连接拒绝（源站计数不增）且已有在途流与其他节点保持可用。
  - **SGP-04**：在 `scripts/service-swap-test.sh` 验证 `dev-helper.sh` 缺失 `alwaysconnect-proxy`/`alwaysconnect-gate` 时先拒绝切换、不动旧安装与旧目录；覆盖 `from_service=0` 与 `from_service=1`（独立 `/bin/bash` 子进程执行 `service-swap.sh swap`，零父进程回滚变量）两条入口，核验 `bootstrap` 失败或 `kickstart` 失败时均卸载坏新版、经 root 私有固定槽位 `$SUPPORT/install-rollback` 还原旧版五项（含首次升级时移除新 `ENGDIR`/`installed-version`）并重拉旧服务、保留旧 Hysteria2 目录；仅在两者均成功后清理回滚目录与旧目录；进一步覆盖上一轮异步移交未完成或半截中断时再来重叠安装（`from_service=1` / `from_service=0`）先撤旧 `swap` 任务并保留原确认可用旧版备份、失败时回退到最初可用旧版而非未验证中间版、以及无有效标记的非 symlink 残留目录自动重建不永久阻塞；验证重复 `swap` 幂等不误删与拒绝 symlink / 权限放宽 / 篡改标记；同时断言 `README-GPL.txt` 不含对可写 `.app` 包执行 `sudo` 的指引。
  - **SGP-05（虚拟机测试服务端暂存、执行器接线与无 VM 回环校验）**：`scripts/vm-tests/host.py` 的 `stage_inputs` 按 `third_party/sing-box/VERSION` 构建、缓存复用、校验架构/版本并向来宾 `inputs/sing-box-test-server`（`0755`）投放测试服务端（禁止打进 `AlwaysConnect.app`，由 `verify_staged_app`、`check-app-bundle.sh`、`local-checks.sh` 三重拦截）；同步修正 `cases_proxy.rb`/`cases_hysteria*.rb`/`cases_service.rb`/`host.py` 适配 `alwaysconnect-proxy` 惰性建连与规范报错文案。新增无 VM 可运行的 `scripts/vm-tests/test_proxy_server_staging.py`（零读取宿主 App、后台服务或控制套接字，直接运行时若存在任何 skipped 用例必非零失败），接入 `regression_cli._mock_arguments` 白名单（仅允许 `scripts/vm-tests/test_*.py` 单层受控文件并校验实路径不越界，非 macOS 委托 `ci` 避免跳过误报）、`local-checks.sh` `vm-regression` 与 CI `macos-harness-2`；`test_regression_cli.py` 自动核对 `cases.toml` 中所有非委托 `mock` 命令均可被 `_mock_arguments` 识别、拒绝任意 Python/shell/越界/symlink 逃逸，并通过真实 `_run_mock` 跑通 `SGP-05`。
- **防漏跑守卫**：`scripts/proxy-engine-interop-test.sh` 除强制 `--exact` 与断言 `1 passed; 0 failed` 外，显式核对日志中出现 `PASS SGP-02`、`PASS SGP-06A`、`PASS SGP-06B`、`PASS SGP-06`、`PASS TRJ-02` 与 macOS 的 `PASS SGP-03`；`scripts/local-checks.sh` 的 `app-notices` 强校验包内存在签名有效的 `alwaysconnect-proxy` 与全部五项补丁文件。

### 121.7 常驻开销优化：按需启动、0 Hz 安全空闲释放与 Go 运行时调优

针对统一单引擎初版在隔离回环对照中暴露的常驻与负载开销（单 Trojan 冷启/空闲 `11.7–14.7 MiB`、传输 `15.97 MiB`，单 HY2 空闲 `14.66 MiB`，双协议 `paced` CPU 偏高），在不恢复旧引擎、不削弱安全校验、不牺牲主备与长连接的前提下，落地三项优化：

- **Go 精简引擎运行时调优（`0004-minimal-proxy-engine-entry.patch`）**：入口 `configureRuntime()` 设定 `runtime.GOMAXPROCS(1)` 与 `runtimeDebug.SetGCPercent(50)`（附 `TestConfigureRuntime` 单测）。多核 Mac 上 Go 默认按物理核数调度导致 `quic-go` 连接锁与 `sync.Pool` 分片跨核争抢与空转；单 P 调度与收紧 GC 目标使活跃期内存直降 `3–5 MiB`，单 HY2 总 CPU 降约 `29%`（较基线官方客户端）/`31%`（较优化前）、HY2+Trojan 总 CPU 降约 `48%` 且吞吐反升。实验验证过低 `GOMEMLIMIT`（`8–10 MiB`）会引发 GC 抖动使 CPU 上涨约 `25%`，因此不设低内存硬上限。
- **未引用节点过滤与按需启动（`core/src/split_proxy.rs`、`managed.rs`、`relay.rs`）**：`Table::active_managed_specs()` 仅保留有规则或被活跃规则指定为备用的托管节点；`sync_on_path` 在当前无在跑子进程时将节点置入零子进程 `Standby`（冷启动 `0` 子进程、`0.0 idlew/s`），`Routing::target` 保持完全非阻塞不卡 TUN 主循环；首个 TCP/UDP 连接、出口保护探测、代理 DNS 查询或手动连通性测试在工作线程经单飞 `ensure_ready_for` 拉起唯一 `alwaysconnect-proxy` 并原子获取 `ActiveStreamGuard`；`verify_entrances_ready` 改为 `5→10→…→25 ms` 渐进验活缩短冷启延迟。
- **0 Hz 安全空闲释放与并发收敛（`managed.rs`、`managed/process.rs`、`split_proxy.rs`、`relay.rs`）**：
  - 每条在途 TCP 流、活跃 UDP 关联与探测均持有 `ActiveStreamGuard` 引用计数；有活跃流时 `ac-proxy-idle` 阻塞于 `Condvar::wait`（`0 Hz` 唤醒，绝不误关长连接与 UDP 会话）；全部活跃流归零满 35 秒（超过 Trojan 30 秒预连接寿命，不提前浪费预连接）后以单次 `wait_timeout` 到期并在锁内二次核对零活跃流后平滑退回 `Standby`、锁外终止子进程。
  - **并发窗口与路由身份收口**：`GenerationLease` 将 `active_streams`、`retired` 封口标志与 `last_idle_at` 统一置于同一把 `LeaseActivity` 互斥锁下，退役前由 `try_retire_if_idle` 原子置 `retired = true`，快路径 `try_acquire_stream` 遇已封口代次立即拒绝并回落 `ensure_ready_for_spec` 透明拉起新代次（杜绝退役与获取之间的竞态窗口）；`ActiveStreamGuard::drop` 在释放 `LeaseActivity` 后按严格单向锁序（`ManagerInner → Lease.activity`，绝不反向嵌套）经 `ManagerInner` 串行递增 `idle_notify_epoch` 并调用 `idle_cv.notify_all()`，彻底消除 1→0 归零与 `idle_cv.wait` 之间的丢通知窗口且保持 0 Hz 零轮询。`RouteVia::Proxy` / `RouteVia::ManagedStandby` 携带精确 `ManagedSpec` 身份，同 `index` 换节点或改凭据时 `RouteVia::same_route` 判否、`reroute` 立即切断旧流、未变节点不受影响，并在 `Routing::set_table` 中同步清除发生配置变更的代理索引上的旧 `down` 退避记录；`relay.rs` 在按需拉起完成后更新 `open.streams` / `Flow` 为具体 `RouteVia::Proxy` 并核验流未被中途切断。
- **三方 3 轮交替隔离回环实测（`git archive` 临时目录、非 root、排除外部测试服务端/源站/压测端；`burst` 为 4 并发 × 64 连接 × 256 KiB = 32 MiB 双向回显，`proc_pid_rusage` 纳秒级总 CPU 时间交叉核验 `top` 与 `footprint`）**：
  - **不启用 / 仅原生 SOCKS5**：三方完全持平（`1.47–1.78 MiB`，`0` 子进程，`0.0 idlew/s`）。
  - **单 HY2**：冷启动 `10.19 → 11.66 → 1.50 MiB`，真正空闲 `10.38 → 14.66 → 1.66 MiB`（恢复中位数 `33.94 ms`），持续传输 `16.80 → 17.00 → 13.06 MiB`（`top 35.6% → 36.5% → 24.5%` / `rusage 29.6% → 30.5% → 21.8%`），`burst` 总 CPU `1574.0 → 1626.3 → 1119.4 ms`（吞吐 `24.69 → 25.14 → 27.18 MiB/s`），停用 `1.81 → 1.97 → 2.02 MiB`。
  - **单 Trojan**：冷启动 `1.52 → 11.72 → 1.50 MiB`，真正空闲 `3.09 → 14.72 → 1.66 MiB`（恢复中位数 `35.16 ms`），`burst` 总 CPU `223.4 → 238.8 → 215.4 ms`（吞吐 `103.03 → 100.22 → 102.97 MiB/s`），停用 `7.20 → 1.94 → 1.95 MiB`。**固有架构差值（如实记录）**：持续传输 `7.23 → 15.97 → 13.00 MiB`（较基线仍高 `+5.77 MiB`）、热态预热 35 秒窗口 `3.12 → 11.72 → 11.11 MiB`（`+7.99 MiB`），系独立 Go 进程（dyld 共享库脏页约 `4.1 MiB` + Go 运行堆约 `4.3 MiB` + 工作集）相较旧进程内 Rust+Security.framework 实现的固有底噪，空闲 35 秒后自动归还至 `1.66 MiB`（低于基线）。
  - **HY2 + Trojan**：冷启动 `9.97 → 12.72 → 1.50 MiB`，预热后 `11.77 → 13.73 → 10.75 MiB`，真正空闲 `11.74 → 14.73 → 1.69 MiB`（恢复中位数 `43.56 ms`），持续传输 `20.27 → 16.97 → 13.08 MiB`（`top 22.1% → 25.6% → 19.3%` / `rusage 19.1% → 21.2% → 15.2%`），`burst` 总 CPU `944.3 → 873.6 → 490.7 ms`（吞吐 `39.87 → 48.02 → 56.84 MiB/s`），停用 `6.20 → 1.94 → 2.02 MiB`。
  - **长存服务端混合协议空闲后首包 HY2 专项复测**：早期 3 轮交替中 HY2 曾出现 2 次约 `3.0 s` 慢样本；随后在**同一长存 `sing-box-test-server`（`log.level=debug`，同时开启 `hy2-in` + `trojan-in`）**上针对混合负载专门采集 21 次首包走 HY2 恢复的分段耗时（`1` 次初始冷启 `99.4 ms`；`5` 轮真实 `35 s` 生产空闲退出后恢复，中位数 `64.4 ms`、范围 `55.5–68.9 ms`，其中 `acquire 54.9 ms` / `open_through 7.4 ms` / `echo 2.0 ms`；`15` 轮快速退回 `Standby` 后恢复，中位数 `65.1 ms`、范围 `39.6–73.7 ms`），`21/21` 均无 `>200 ms` 慢样本，服务端 `debug` 日志 `0` 条 HY2 告警或错误。结论：早期 2 次 `~3 s` 样本在专项复测中**未复现**（属偶发慢样本，未证实具体成因，不将重传推论作定论）。
  - **退化与并发回归（`SGP-06` + `managed::tests`）**：已接入 `scripts/proxy-engine-interop-test.sh`、`cargo test` 与 `cases.toml`：`SGP-06A` 独立验证纯 TCP 从零进程冷启、跨两倍空闲窗口同 PID 保活、关闭归零自动退出与透明恢复；`SGP-06B` 经真实 `relay`/`Flow`（测试专用短 `UDP_IDLE`/`UDP_CHECK`，不改生产 120s/10s）独立验证纯 UDP 从零进程冷启、跨两倍引擎空闲窗口同 PID 保活、真实 `Flow` 到期自动退回 0 进程与透明恢复；`SGP-06C` 验证 8 并发 TCP+UDP 冷启单飞共享 1 进程、同 `index` 活跃换凭据时 `reroute` 切断旧流且未变节点不断流、冷态 `Standby` 下同 `index` 换节点按新配置执行；另在 `managed::tests` 沉淀可稳定复现的退役/获取互斥与 `1→0` 丢通知两条确定性并发交错单测及 `RouteVia::same_route` 反例。真机长期运行常驻开销仍随 `L92` 复核。

## 一百二十二、分流代理按顺序自动降级，拖动调整顺序（2026-12-20）

### 122.1 起因

§117.3 的「连不上时改用」只许一层，而且要逐个指定；列表顺序只决定一个网站归哪个代理，排在前面的代理连不上时直接拒绝，不会往下找。维护者：「我觉得需要支持按顺序自动降级，上面代理连不上，就跳过走下一级，各自代理里面有配置黑白名单，所以访问站点走哪个出口是用户可配置的，以及调整代理优先级顺序这里最好也支持拖拽方式，交互友好一些」。

### 122.2 降级顺序（Rust，`split_proxy.rs` / `split_proxy/table.rs`）

- 每个网站算出一条候选链：先是规则取到它的代理（与原来相同：名字规则优先，其次地址规则），然后是这个代理的备用（§117.3），再按 App 里的顺序依次加上**规则也命中这个网站**的其余代理，每个后面紧跟它自己的备用；重复的只留第一次。直接写的网段同样按顺序排出命中这个地址的代理。
- 规则没命中这个网站的代理不进链：例外规则（`except:`）排除了它、或地址规则因 IP 例外不成立的，都不算。网站走哪个出口仍由各代理的规则决定，降级只在用户写过的代理之间发生。
- 选路：取链里第一个当前可用的代理（没被标成连不上、受管代理已就绪或处于按需待命 `Standby`）；一个可用的都没有时，取链里第一个能解析出路由槽的代理照常试。
- 连接失败：一条新连接经某个代理没建起来时，在同一条连接里沿链往后逐个重试（每一个都重新做出口保护判定，仅因该网站出口保护被拒的代理会跳过但不标成全站不可用），直到有一个建起来或链走完；连接失败的代理标成连不上，之后 60 秒内新连接先跳过它，过后再先试它。链走完仍不通才拒绝，仍然不改走直连或 Cisco（§69.4 的故障关闭不变）。只有一个代理命中的网站，行为与原来完全相同。
- 代理自己的 DNS 查询（§94）仍只用它本身和它的备用，不借别的代理。
- 跳过只影响新连接，已经建立的连接照常可用，不需要 `reroute` 切断（同 §117.3）。
- 健康行（`proxy health`）多一个 `skipped`：这个代理正被跳过、而且后面还有代理。面板与设置在这一行写「改用「后面的代理」」，悬停写「连不上，也命中排在后面代理的网站正改走后面的代理：原因」。指定了备用的仍写备用名。

### 122.3 拖动调整顺序（Swift，`ProxyPage.swift`）

- 多于一个代理时，每行最左边一个把手图标（`line.3.horizontal`，悬停说明「拖动调整顺序：排在前面的先用，连不上时依次改走后面的」）；整行可以拖动，放到哪一行上就占那一行的位置，中间的代理顺次挪一格，落点上方显示一条强调色细线。放下后立即保存，沿用原来的立即生效路径。`⋯` 菜单里的「排到前面 / 排到后面」保留。
- 拖动内容带本 App 的前缀，别处拖进来的文字不会改动列表。备用按代理 id 记，拖动后发给后台服务的 `fallback:<n>:<m>` 跟着新序号走。
- 说明文字：卡片下注改成先备用、再依次改走后面也命中的代理、都不通才打不开；问号说明里加「按顺序降级」一条。

### 122.4 验证级别与开销

- Rust 单测与整环（`split_proxy/tests/order_tests.rs`，9 条用例，真套接字、测试内 SOCKS5 替身）：候选链的顺序、备用插在自己代理后面、例外规则排除的代理不进链、网段按顺序成链；连接失败沿链逐个后移、失败的代理一分钟内被跳过、全部标成连不上时退回第一个；仅因单站点出口保护被拒时不标成全站不可用；受管代理不可用被跳过、`Standby` 按需待命时照常选中；前两个代理都不通时同一条连接经第三个打开、下一条直接走第三个；规则没命中的代理不被借用、唯一命中的代理不通时照常拒绝。`cd core && cargo test`（704 + 5 passed）与 `scripts/build-local.sh --tests`（含 `arch-guard`、`feature-coverage`、`list-rules`、`proxy-engine` 等，FAILS=0）均通过；§117.3 与 §121 原有用例照过。
- 脚本级断言（`ListRulesTest.swift`）：拖动后的顺序、拖动后备用行按新序号发出。
- 界面：只经编译，拖动手感需实测（L93）。
- 常驻开销：本次不新增进程、线程、计时器或后台轮询；只在建立单条新连接做一次代理表匹配时构造短 `Vec<usize>` 候选链（元素数不超过已配置代理数）并在健康快照里多输出一个布尔字段 `skipped`。未在真机后台服务上复测 `footprint` / CPU / 每秒唤醒，随真机实测项 L93 一并复核。
- 需实测（L93）：挡 UDP 的网络上，Hysteria2 在前、规则相同的 Trojan 在后，不设备用时网站自动改经 Trojan 打开；拖动排序；以及改后真机常驻开销复核。

## 一百二十三、Cisco 登录横幅防误判、登录前不刷空 DNS 缓存与 302 跳转型集群网关支持（2026-12-20）

### 123.1 起因与排查（外部贡献）

在采用负载均衡 302 跳转网关、多登录组并在登录前打印含 `"Username:"` 字样 `Connection Banner` 的企业 VPN 环境下，经 Cisco 与自建连接均无法完成登录：

1. **Cisco CLI 横幅中的 `"Username:"` 触发提前提交凭据**：`core/src/cisco.rs` 的 `Group:` 分支检查了 `is_prompt`，但 `Username:` 分支仅判断 `line.contains("Username:")`。网关在 `Group:` 提示之前打印 `>> Connection Banner` 及 `>> Username:…` 说明行时，引擎误判为用户名提示，立即写入 `<username>\n<password>\n` 并置位 `pushed`，导致后续真正的 `Group:` 提示被跳过、用户名被当成组名提交、网关返回 `Login failed.`。
2. **Cisco 登录封网后立即刷空系统 DNS 缓存**：首次启动经 Cisco 连接时，App 在 `finishProtectedLogin` 安装登录前 `pf`（封禁 53 端口）后紧接着调用 `updateAllowNetworks`。后台服务 `HelperDaemon.updateAllowNetworks` 虽然在 `loginPort != nil` 时既不调 `KillSwitch.updateAllowNetworks`、`NetworkGuard.updateHeldAllowNetworks` 也会直接返回，但仍因首次初始化 `self.allowNetworks` 从空数组变更而触发 `ac_reroute_drop_protection_changed()`，向 `mDNSResponder` 发 `SIGHUP` 清空系统 DNS 缓存；紧接着 Cisco `vpnagentd` 解析网关域名时 53 端口已被封死，卡死直至 DNS 超时失败。
3. **302 跳转型负载均衡集群网关在登录前 `pf` 下无法跟随跳转**：入口网关完成 TLS 后返回 `HTTP 302 Location: https://node-X.example.test/` 指向不同 IP 的后端节点。登录前准备阶段（`LoginGatewayPreparation`）原先只完成入口 TLS 握手并只放行入口单 IP，导致后续无论经 Cisco 还是自建连接（`--resolve` 仅绑定入口域名），在跟随 302 跳转时均因 53 端口被封且落地节点 IP 不在登录白名单而失败。

### 123.2 做法

- **仅在真实交互提示符上提交组名与凭据**（`core/src/cisco.rs`）：新增 `is_cli_prompt(line, is_prompt, label)`，要求 `is_prompt == true` 且行首非 `>>`（排除 Banner / notice 行）才响应 `Group:` 与 `Username:`。
- **登录前 `pf` 持锁期间不再因未生效的 `updateAllowNetworks` 刷空 DNS 缓存**（`Sources/Helper/HelperDaemon.swift`）：当 `NetworkGuard.shared.held?.inputs.loginPort != nil` 时（`KillSwitch` 与 `NetworkGuard` 均跳过应用），不再触发无意义的 `ac_reroute_drop_protection_changed()`，保留直连准备阶段刚预热好的系统 DNS 缓存；连接建立或释放后修改放行网段仍照旧立即生效。
- **登录前准备阶段按故障关闭原则跟随 HTTPS 3xx 跳转**（`core/src/login_cache.rs`、`core/src/login_cache/bridge.rs`、`Sources/App/LoginGatewayPreparation.swift`、`Sources/App/HelperClient.swift`、`Sources/App/HelperClient+Connection.swift`、`Sources/Helper/LoginGatewayCache.swift`、`Sources/Helper/HelperDaemon.swift`）：
  - Rust 侧新增 `parse_https_redirect`：仅在已通过严格系统证书校验的 TLS 连接上解析 `HTTP/1.x 301/302/303/307/308` 的 `Location`，仅允许显式 `https://`、同端口、无 userinfo、非自跳转的目标（不放宽 `pf` 端口，拒绝降级 `http://`）。
  - `LoginGatewayPreparation` 在入口 TLS 握手成功后于同一条已验签连接上发送轻探（至多 2 跳、单次窥探 400 ms 上限，不响应或非 3xx 立即回落原入口）；若命中合法 HTTPS 跳转，则对落地节点执行同样严格的 `SecTrust` 证书校验（证书不通过按故障关闭报 `certificateRejected`），校验通过后返回落地节点 IP 与落地主机名。
  - App 与后台服务将本次连接的登录白名单、自建连接 `--server`/`--resolve`、Cisco 本次登录目标（`ciscoLoginEntryOverride`，钥匙串仍按用户配置的服务器名读取）以及连接成功后的网关缓存均绑定到已验签的落地节点，避免用动态落地 IP 污染负载均衡入口的缓存。

### 123.3 验证级别与开销

- Rust 单测：`cd core && cargo test`（新增 `cisco::tests::banner_lines_with_username_never_trigger_prompt_submission`、`login_cache::tests::parse_https_redirect_accepts_same_port_https_and_rejects_unsafe_locations`、`login_cache::tests::preparation_preserves_verified_redirect_landing_until_consumed`）。
- 整环模拟（`OWN-09`）：
  - `scripts/cisco-engine-test.sh` 新增 `banner-username` 场景：在 `Group:` 前输出含 `>> Username:` 的 `Connection Banner`，断言选中 `Normal`、不误提交凭据、成功连接且无 `terminal=2` / `awaitingApproval`。
  - `scripts/login-gateway-test.sh` 新增真实回环 TLS 302 跳转服务器（`RedirectTLS` 与 `BadCertRedirectTLS`）与 `LoginGatewayCache.parsePreparedCandidate` 用例：验证合法 HTTPS 302 跳转返回经证书校验的落地主机与 IP，且跳转目标证书不可信时故障关闭报 `certificateRejected`，端口不一致的候选被拒绝。
- 常驻开销：不新增常驻进程、线程或计时器；`LoginGatewayPreparation` 仅在一次直连准备的短暂 TLS 连接内复用现有串行队列做至多 2 跳 HTTPS 跳转探测，连接完成后立即释放。
- 需实测（I49）：在采用 302 负载均衡跳转、多登录组且登录横幅含 `Username:` 的真实企业 VPN 上，分别验证经 Cisco 与自建连接首次连接及断线重连均能正常通过且登录前不泄露 DNS。

## 一百二十四、删除原生 Cisco 链路，只留一种连接方式（2026-12-22）

### 124.1 起因与定位

外部用户在 0.7.22 / 0.7.23 上经原生链路（调用本机 Cisco Secure Client 命令行）一直连不上，外部贡献 PR #216 试着修其中一处。对照代码与引入改动的提交，根因在 0.7.22 对交互式提示的支持（§一百二十）：引擎把第一次出现的 `VPN>` 提示符当成"命令行已经读完输入"，随即关闭标准输入。真实命令行每执行完一条命令都会打印 `VPN>`，登录提示出现之前就已经打印过，所以用户名和密码根本没送进去。假命令行的替身没有模拟这一行，测试因此是绿的。PR #216 改的是横幅识别，不解决这个问题。

维护者 2026-12-22：「做比较干净的修复方式吧，原生的链路删掉清理干净吧，老版本提示清楚用户不支持」。原生链路维护者自己早已不用，它的提示文案又随 Cisco 版本变化、只能在真机上发现问题，因此整条删除，不再修补。

### 124.2 删了什么、留了什么

- 删除：原生引擎（`core/src/cisco.rs`、`Sources/App/CiscoEngine.swift`）、原生会话的掉线监视（`core/src/kill_switch.rs`、`Sources/Helper/KillSwitch.swift`）、原生会话流量统计、对应的 C 接口、后台服务分支、命令行动作 `mode.set`、配置键 `local.connection_mode`、设置里的总开关「按网站分流」、假命令行替身与它的测试、`scripts/drop-test.sh`（真机断线测改用 `scripts/own-drop-test.sh`）。防火墙规则里给原生登录留的"放行物理 DNS"选项一并删除。
- 保留：从本机 Cisco 导入服务器、用户名和登录组（§三十八，只读它的文件）；§一百二十三里登录准备阶段跟随 302 跳转的部分；界面里仍把这条连接叫「Cisco」。
- 分流直连、分流代理、出口保护各用自己的开关，不再有决定连接方式的总开关。
- `docs/cli-actions.txt` 去掉 `mode.set`，旧脚本再调用时返回 `unknown_action`。状态 JSON 的 `engine` 仍为 `own`。

### 124.3 旧设置怎么搬

- App 每次启动时检查一次（`ProfileStore.retireCiscoConnection`）：设置里的连接方式不是自建连接就改过来。直连名单在原生链路下从来没生效过，搬过来时保留名单但停用，由用户自己打开，更新不会让任何网站悄悄绕开 VPN。名单为空时不动开关。
- 只告诉真正受影响的人：存过用户名且本机装着 Cisco Secure Client 的，发一条系统通知，面板写一段说明，点「知道了」后不再出现。
- **行为变化**：原生链路按公司下发的名单分流，自建连接是全部走 VPN，只有家里局域网和用户自己的直连名单例外。原来由公司名单直连的网站现在也走 VPN；分流代理在连着时也生效。说明和发布记录里都写明。
- 从 Cisco 导入的服务器平时按条目名到 Cisco 的配置文件里查地址。现在不需要 Cisco Secure Client 了，用户可能把它卸载，查不到条目名时改用导入时存下的地址（`CiscoProfiles.resolve`）。
- Cisco Secure Client 自己连着时点连接：登录前先让它断开（`core/src/cisco_client.rs`，最多等 28 秒），两条隧道不会同时存在；它没装或没连着时不发断开。不点连接就不碰它的会话。

### 124.4 换版那一刻正封着网

旧版本可能在断线保护封网时被换掉，磁盘上的封网记录写着持有者 `cisco`，而新版本已经没有对应的代码。`network_guard` 照旧认领这份记录：拦截不断开；面板的「恢复网络」和手动断开照常放行；第一次自建连接登录直接接管。没有 App 来认领时按原有的 2 分钟宽限期放行（§25.2），不会把用户困住。

### 124.5 最低 macOS 15，低版本明确写不支持

自建连接的证书转接用到 macOS 15 的接口，原生链路是 macOS 13、14 上唯一能用的连接方式，所以最低版本一起提高到 15.0（`project.yml`、构建脚本、包检查同步）。「老版本」按系统版本低于 macOS 15 理解。

- 更新：已发布的旧版点「更新」时运行自带的 `install.sh`，它在动任何文件之前检查包里的最低系统版本，不满足就停下并在面板显示原因。已发布版本里的这句话是「这个版本需要 macOS 15.0 或更新，本机是 …」，改不了；原来的 App 保留、照常能打开。
- 新的 `install.sh`（README 的一行命令每次都取最新的）写得更清楚：已装过的写「这个版本需要 macOS 15.0 或更新，本机是 …，已不受支持。现有的 AlwaysConnect 没有改动，升级 macOS 后再更新」；第一次装的写「请先升级 macOS 再安装」。
- 发布记录第一行写明需要 macOS 15。macOS 13、14 上原生登录可用的最后一版是 0.7.21，可用 `install.sh --version v0.7.21 --allow-downgrade` 装回，不再维护。
- 最低版本提高后，为 macOS 13、14 写的界面兼容分支已删除；§一百一十八的尺寸约束仍然保留。

### 124.6 验证级别

- 脚本级与整环模拟：`OWN-10`（旧封网记录由新版接管，拦截无空档，断开后放行）、`OWN-11`（旧设置迁移、只告诉该告诉的人、卸载 Cisco 后导入的服务器仍有地址）、`OWN-12`（Cisco 自己连着时先断开，桩命令）、`UPD-06`（系统版本太低时拒绝且旧 App 原样保留）。
- 来宾：`CSTART-01`、`02`、`04` 改为自建连接，按后台服务日志里登录进程的启动次数计数；`UPD-03` 固定从 0.7.21 升级，核对直连名单保留但已停用。
- 开销：删除了原生会话在后台服务里的两秒监视与流量读取，没有新增常驻线程、计时器或轮询；旧设置检查只在 App 启动时做一次。
- 需实测：I50（真实网关上从原生链路升级后第一次连接）、I51（macOS 13 或 14 上点更新的提示）。

### 124.7 装好了后台服务，App 仍说连接组件没装上（2026-12-22）

合入后的完整虚拟机回归发现：全新系统装好后台服务，分流页一直红字提示「后台服务还没装上自带的连接组件」，照提示重装也不消失。「账号」页和首次设置向导用同一个判断。

原因是 App 以普通用户身份去看 `/Library/PrivilegedHelperTools/AlwaysConnect-openconnect` 里的文件在不在。安装脚本在 `umask 077` 下复制（§36.3），这个目录只有 root 能进，全新系统上它的上级目录也一样，看不到就被当成没装。装过 Homebrew 版 openconnect 的机器会命中另一个路径，所以开发机上一直没暴露。以前只有选了自建连接的人会看到，§124 之后人人都会看到，它还会盖住「没找到证书」这类真实提示。

现在改用安装回执判断后台服务装没装（`HelperInstaller.isInstalled`，读所有人可读的 launchd 配置）。连接组件和后台服务由同一次安装一起放进去、一起回退（§121.6），不用单独判断；真缺了，后台服务连接时会报「内置连接组件缺失或不可信」。目录权限不放宽。

回归 SVC-08：全新来宾装好后台服务、没有证书，分流页的红字必须说证书，不能说没装。

验证级别：脚本级断言（界面检查，覆盖装了与没装两种情形）。来宾：修复前的现象已在来宾看到；SVC-08 需在来宾跑。

## 一百二十五、自审来宾用例时发现的产品问题（2026-12-23）

补来宾用例（§108.15）时，有些新用例在产品上就是红的。维护者：「你发现的问题都自动修复掉」。每个问题先提交能复现它的用例，再提交修复。

### 125.1 断线保护关着时，隧道接不上就先还本地网络

- **现象**：断线保护关着、VPN 网关不再应答时，整机上不了网，来宾实测 364 秒后才恢复直连。界面承诺的是「关 = 掉线后走本地网络」（§26.19）。掉线后再去关断线保护也一样，要等很久才有网。
- **原因**：openconnect 自己在进程里重试，默认 300 秒，期间隧道网卡和默认路由都还在，流量全进了死隧道。§26.19 把它当「短暂自重连」，没有给「短暂」定上限。
- **改法**（`core/src/oc_engine/hand_back.rs`）：进程内重连 15 秒没接上，且断线保护关着，就用 SIGHUP 结束 openconnect。它不注销会话，退出后走原有的掉线路径：归还路由和 DNS，再按退避继续重连。断线保护开着时行为不变，继续拦。
- 掉线期间关掉断线保护，立即归还本地网络。新的登录还在等应答或等手机时也归还，网关还没批下隧道之前连接脚本不会碰路由。万一正好撞上脚本接管路由的瞬间，连上后发现路由已被还掉，就用同一个会话重来一次。
- **顺带少批一次手机**：以前保存的会话只要有一次在隧道建立前失败就丢掉，改用密码重新登录，哪怕网关根本没应答。现在网关明确回绝才丢，或者一直不应答满 5 分钟。断线保护开着时也受益。
- 没有新增常驻线程或轮询，只有掉线时的一个一次性计时。
- **验证级别**：Rust 单测用真的子进程替身，覆盖归还、会话保留与被拒、拦着时关开关，逐个去掉改动都会变红。来宾：`OWN-TUN-19`。

### 125.2 代理服务器连不上时，重新留下现场

- **现象**：代理服务器连不上时，后台服务不保存网络现场，和 §98.2 写的不符。
- **原因**：触发留证的唯一调用点在旧 Hysteria2 客户端里，2026-12-19 换成统一引擎时随旧代码一起删掉了。
- **改法**：连接失败时带上「服务器本身没有应答」的标记，SOCKS5、HTTP 和托管的几种都覆盖，TCP、UDP 都算。每个代理从能用变成连不上时申请一份现场，恢复过才会再申请，限额沿用 §98.2。密码错、证书不符、网站打不开都不触发。HTTP 代理接受连接后不回应也不触发，因为分不清是代理还是网站的问题。
- **验证级别**：Rust 单测与本机真套接字。来宾：`OBS-10`。没有新增常驻线程或计时器。

### 125.3 设置里的「出口保护」按实际状态写

- **现象**：后台服务停着时，设置页仍写「N 个保护已开启 · Cisco 关闭时也保护」，违反 §94.4。
- **原因**：页首在服务没执行时直接写「已开启」。设置窗口是单独的进程，也拿不到服务启动失败的原因。
- **改法**：面板和设置改用同一处判断（`HelperClient.egressInactive`），没在执行时写「未生效：原因」，掉线拦截时写「掉线中，断线保护在拦截」。
- **验证级别**：界面单测。来宾：`EGR-16` 收紧，设置页出现「保护已开启」就失败。

### 125.4 关掉「本地局域网直连」后，重新登录期间也不放行

- **现象**：关掉开关后，连着时局域网不通，掉线重新登录期间又能访问。
- **原因**：登录阶段的规则（§102.1）一律放行 Mac 所在的私有网段，没有看这个开关。
- **改法**：App 每次改开关或换网络都会推一次放行名单。名单不包含本机自己的地址，就说明开关是关的，登录规则跟着不放行。没有网络时沿用上一次的判断。网关地址和 DHCP 另有规则，不受影响。
- **验证级别**：Rust 单测。来宾：`OWN-TUN-17`，它的「拦着时」一步在修复前两次都红。

### 125.5 掉线记录带上编号

- **现象**：`drops delete` 要填编号，`drops` 的输出里却没有编号。
- **改法**：每条记录加上 `id`，与 `drops delete` 用的是同一个。
- **验证级别**：来宾 `SLP-01`，按列表里的编号删掉一条，其余保留。

### 125.6 命令行说出 App 自己写的原因

- **现象**：App 在连上后 30 秒上不了网时自动断开（§26.11），面板写了原因，`status` 只写「其他详情已省略」。
- **原因**：命令行和诊断包只重复认识的句子，其余一律当成可能含地址的内容省略，而 App 自己写死的提示大多不在名单里。
- **改法**：固定文案集中到 `core/src/app_notice.rs`。单测直接读写这些句子的源码，新增或改动一句而没同步，测试就会失败。句子里夹着系统报错或地址的，只保留句子，原因省略。
- **验证级别**：Rust 单测。来宾 `OWN-TUN-06`，`status` 的原因要说到「上不了网」。

### 125.7 不知道网关地址时也查路由器

- **现象**：断线保护关着、又没选登录证书时，路由器不应答，面板只写「连接在隧道建立前中断」。
- **原因**：§116 的检查先探测网关，拿不到网关地址就整个跳过，路由器也没查。
- **改法**：没有网关地址时改为去连路由器，让系统问一次它的地址，仍解析不到就写「找不到路由器」。不对网关下结论，也不触发针对网关的留证和清理。
- **验证级别**：Rust 单测。来宾 `OBS-09`，与 `OBS-07` 相同但断线保护关着。

### 125.8 崩溃重开后，面板同一句话不写两遍

- **现象**：App 崩溃重开、网络仍拦着时，面板写「未连接，网络仍处暂停 · 未连接，网络仍处暂停（断开即恢复直连）」。
- **原因**：Cisco 那一行由标题和说明拼成，这时两边是同一句。
- **改法**：说明里只留标题没说过的内容。重连时重复的「正在重连」也一并去掉。
- **验证级别**：界面单测。来宾 `DROP-13`，崩溃前后各查一次面板有没有重复的整句。

### 125.9 面板不超出屏幕

- **现象**：内容多、屏幕小时，面板向上顶出屏幕，开关点不到。
- **原因**：面板只限制了下边，高度没有上限。
- **改法**：高度止于菜单栏和程序坞之间。两个开关和底部工具栏固定，只有中间滚动，断开确认自动滚到眼前。放得下时和原来一样，不滚动。中间部分不显示滚动条：系统设成始终显示时（接着鼠标默认如此），放得下也会多出一条，还把右边撑出去 16 点（发版前在来宾里发现）。
- **验证级别**：界面单测与离屏渲染。来宾 `UI-07`，1024×768 的屏幕上展开最长的面板，核对上下边并点最下面的按钮；`TRF-02` 用滚轮滚到最后一行读网速。

### 125.10 更新时不把命令行进程当成 App

- **现象**：`alwaysconnect run` 正在跑时更新 App，安装脚本先退出 App，再干等一分钟，最后报「没有退出」。
- **原因**：命令行和菜单栏 App 是同一个可执行文件，脚本把命令行进程也算成没退出的 App。
- **改法**：只数菜单栏 App 和设置窗口。有 `run` 在跑时，在退出 App 之前就停下，说明要等它结束。
- **验证级别**：脚本级（`scripts/install-test.sh`）。

### 125.11 出口保护真正生效后才报「已生效」

- **现象**：连着 VPN 时打开出口保护，`egress status` 立即报 `active: true`，规则约 2 秒后才生效。来宾实测两次，这 2 秒里查受保护的网站都超时，没有漏出去。
- **原因**：打开出口保护要用原来的登录重连一次（§66）。后台服务先答复「已保存」，重连的状态稍后才推给 App，App 手里仍是「已连接」。
- **改法**：后台服务一决定重连就先推「正在连接」，再答复。App 收到答复时已经知道旧隧道没了，新隧道接通才再报生效。面板同样受益。
- **验证级别**：整环模拟（`session-test.sh` 的 `egress-on-while-connected`，进 CI）。来宾 `DNS-07`～`DNS-09`，报 `active` 后的第一次查询就要由规则的 DNS 答上。

### 125.12 本机网络时快时慢，不再写成「到路由器要 4 ms，正常应在 10 ms 内」

- **现象**：来宾所在的 Mac 很忙时，网络卡片写「本机网络慢」，建议却是「到路由器要 4 ms，正常应在 10 ms 内。检查网线和交换机」，自相矛盾。
- **原因**：判断「慢」有两条：中位数超过 30 ms，或最近几次里有两次超过 200 ms 或没回应。建议只按第一条写。
- **改法**：因后一条判慢时，写明最近几次里有几次超过 200 ms 或没回应。判断标准不变。
- **验证级别**：Rust 单测，用当时的数字。

### 125.13 设置里的输入框，点框里任何位置都能输入

- **现象**：设置 → 分流「不走 Cisco 的网站」的输入框画满一整行，只有最右边文字那一小截点得动，点中间或左边没反应。
- **原因**：分组表单里输入框只有文字那么宽、靠右，外面的框是另外画的。
- **改法**：点框里任何位置都进入输入。向导、代理编辑和 DNS 设置共用这个输入框，一起变。
- **验证级别**：来宾 `UI-06`，点的就是框的中间。

### 125.14 保存没有密码的代理，不再弹钥匙串授权框

- **现象**：更新 App 后第一次保存一个没有密码的代理，系统会问「AlwaysConnect 想访问钥匙串」。
- **原因**：保存时会顺手删掉这个代理可能有的四种密码，为此读了整个条目，哪怕从没存过（2026-12-19 起）。
- **改法**：条目的属性里本来就记着存了哪些名字，读它不会弹框。先看名字，没有就不读内容。
- **验证级别**：`secret-vault` 单测，去掉改动会变红。来宾 `PRX-10`，钥匙串里已有别的密码时保存一个没有密码的代理。

### 125.15 后台服务崩溃后，重连不再多要一次手机确认

- **现象**：连着时后台服务崩溃，launchd 几秒内拉起新的，App 也会自己连回去，但网关收到了一次新的登录。来宾连续两次复现，网关记录里先有一次注销。
- **原因**：§30.3 的设计是让上一次留下的 openconnect 由新的后台服务用 SIGHUP 收尾，不注销。但 openconnect 和后台服务在同一个进程组，launchd 发现后台服务没了，会先给组里剩下的进程发 SIGTERM，openconnect 收到就注销了会话。
- **改法**：openconnect 单独一个进程组。后台服务正常停止、更新、卸载时照旧由它自己收尾，清扫规则不变。
- 新的后台服务用保存的会话去连，第一次没等到网关应答也不丢会话，和掉线重连时（§125.1）一样，网关明确回绝才改用密码。
- **验证级别**：Rust 单测（子进程自成一组；没有应答时第二次仍用保存的会话）。来宾 `OWN-TUN-05`。它以前能过，是因为模拟网关不理会注销，改严之后才暴露。

### 125.16 断网恢复后，VPN 不再偶尔一直连不回来

- **现象**：连着时断网十秒再恢复，来宾里大约三次有一次 VPN 再也没连回来，面板一直是「正在重连」，手动断开再连才好。
- **原因**：链路先恢复，地址晚一点才回来。中间那一刻后台服务给网关补路由，系统按「去路由器怎么走」来定这条路由挂在哪块网卡上，这时只有隧道能走，于是网关的路由挂进了隧道，网关从此不可达。之后每次核对，看到的都是一条不认识的路由，按规则不动别人的，就一直停在「路由仍待切换到当前网关」。
- **改法**：加完发现挂进了自己的隧道，立即删掉，等下一次网络事件或下一次重连再加。以前留下的也认得出来：去网关、下一跳是本地路由器、却在我们自己的隧道里，只可能是我们加的。别的程序写的、下一跳不同的照旧不动。
- **验证级别**：Rust 单测（假内核复现挂错网卡，去掉改动会变红）。来宾 `OWN-TUN-03` 改为连续断网五次。

### 125.17 掉线重连期间，光猫管理页也打得开

- **现象**：公司网关声明 `192.168.0.0/16` 不走 VPN（§28.5），连着时能打开路由器后面一级的设备，比如光猫管理页。VPN 一掉，重新登录期间就打不开了，连回来才恢复。家里断网要看光猫的时候，正好是这段时间。
- **原因**：登录阶段的规则（§102.1）只放行 Mac 所在网段和规则里写明的网段，漏了网关声明的私网段。连着时的规则里有。
- **改法**：引擎把网关声明的私网段告诉断线保护，同一次连接里再登录时一并放行。换服务器或重新点连接后，等网关再次声明。「本地局域网直连」关着时不放行。
- **验证级别**：Rust 单测（去掉改动会变红）。来宾 `OWN-TUN-17` 的「断线期间」一步，修复前两次都红。

### 125.18 小屏幕上，设置里弹出的窗口不被程序坞挡住

- **现象**：1024×768 的屏幕上点「添加保护」，弹出的窗口比屏幕剩下的地方高，「开始保护」在程序坞后面，看不见也点不到。来宾 `UI-06` 点到这一步，连续两次失败。
- **原因**：弹出窗口的高度写死（660 点）。只有「导入配置」会按屏幕收缩。
- **改法**：添加出口保护、出口保护详情、导出配置和导入配置共用一个算法，高度止于程序坞上方，中间部分滚动。放得下时和原来一样。
- **验证级别**：来宾 `UI-06`。真机小屏需实测。

### 125.19 钥匙串授权框开着时，App 不再卡住

- **现象**：macOS 问「AlwaysConnect 想使用钥匙串里的密码」时（每次更新后第一次连接都会问，§69.19），先不去点它，App 就整个卡住：面板和设置点不动，`alwaysconnect` 命令等到超时。来宾里 `run` 因此回滚不了设置、撤不掉断网兜底，`OBS-02` 连续三次失败。点掉授权框才恢复。
- **原因**：密码在后台线程读，授权框由系统弹出。这期间同一个进程里任何对这条记录的查询，都会在系统的钥匙串库里排队等这次读完，只看「有没有存密码」也一样，而这个查询在主线程上。
- **改法**：读之前先记下已知的结果（有没有、有哪些名字）。读没结束时，其他查询直接用它回答，不再去碰那条记录。读完后照旧现查。另（2026-12-31 `fix-obs02`）：`HelperClient` 内存密码缓存拆为 `PasswordCache`（短锁 `cacheLock` + 代次 `generation` 与后台读锁 `readLock` 分离），授权框开着期间主线程 `credentialsChanged()` 清缓存不再被 `passwordLock` 卡住，旧读晚归也不覆写新密码；并发 `storedPassword` 仍经 `readLock` 串行，不叠弹第二个授权框。
- **验证级别**：`scripts/secret-vault-test.sh`（替身钥匙串按记录加锁 + 提取生产 `HelperClient.storedPassword`/`credentialsChanged` 验证授权框开着期间主线程清缓存不阻塞、晚归旧读不污染缓存、并发读取只弹一次，去掉改动均变红）。来宾 `OBS-02`。

## 一百二十六、登录时的二次验证：验证码、先选方式、一步多项（2026-12-24）

外部贡献（PR #224）提出：有的网关验证完账号密码后不发手机推送，而是再给一张表单要一次动态口令。引擎写完密码就关掉 `stdin`（§30.9 防锁号），openconnect 问第二项时读到 `EOF` 退出，面板只写「登录未通过」。维护者同日要求："我建议你做通用解法"，"你最好调研下一次性把支持的主流验证方式都做好"，随后定下范围："只做常见的吧"。

### 126.1 哪些常见，支持到哪

依据是 Cisco、Duo、Okta 的公开资料和本机真 openconnect 9.21 的实测输出，不是真实网关：

| 方式 | 网关怎么问 | 现在 |
|---|---|---|
| 手机上点批准 | 扣住对密码的应答 | 支持（§30.9） |
| 动态口令、短信码 | 密码之后再给一张表单 | 支持 |
| 「第二密码」 | 和密码在同一张表单里 | 支持 |
| 先选方式（1 推送、2 短信）再验证 | 表单里列出选项，回答后可能再问 | 支持 |
| 一步多项、连续多步（如令牌换 PIN） | 一张表单几个输入框，或接连几张 | 支持 |
| 客户端证书加密码 | TLS 握手 | 支持（§二十三） |
| 浏览器单点登录（SAML） | 给一个网址 | 停下并说明（126.4） |
| 设备安全检查（HostScan）、两张证书、先改过期密码、没填登录组 | 各有固定的形状或报错 | 停下并说明（126.4） |

### 126.2 引擎：跟着 openconnect 的提示走

- **以真的停下来问为准**：openconnect 只有一种问法，在标准错误写出没有换行的提示，然后读 `stdin`。它按表单里输入框的先后顺序问，用户名由 `--user` 填，密码填进第一个密码框，不管那个框叫什么。引擎从 `--dump-http-traffic` 的应答里读出表单，算出它接下来会问哪几项，看到提示出现才问用户。表单编号、字段名、有没有 `<config-auth>` 外层都不影响。
- **引号里的 `>` 是文字**：网关的原话可能写成「App -> 工作台」，不能当成标签结束。`%s` 取 `param1`，实体和 CDATA 照常解码。
- **防锁号不变**：密码只给一次。密码发出后又问同一个密码框（或表单里又有用户名）就是拒绝，立即关掉 `stdin`，不问用户。没有表单能解释的提示，3 秒后关掉。
- **每一段等待都有上限**：连上网关前 120 秒，收到第一张表单到密码发出 30 秒，应答开始到表单收完 10 秒，回答之后到 openconnect 发出去 10 秒，等用户 300 秒。应答读不懂也会到点关掉 `stdin`；PR 初版遇到没有外层标签的拒绝表单会一直卡住，拦着网络，实测 185 秒后手动结束。
- **答完不提手机批准**：回答之后网关 3 秒没回，多半是在核对验证码，不再切到「等手机批准」。用户选了推送时手机上会有请求，气泡写「手机有请求就批准」。
- **结果**：密码之后的验证码被拒写「二次验证没有通过」；和密码一起发出去的，网关不说是哪个错，写「密码或验证码没有通过」；到点没人输写「没有及时输入验证码」。都以 `AuthFailure` 停下，不自动重试，下一个验证码总要用户来给。
- **不留痕迹**：回答一次性写进 `stdin` 后内存清零，不落盘。登录请求里除用户名以外的每个字段都打码，因为验证码可以装在任何名字的字段里。日志和诊断只有固定的「网关要求输入验证码」，命令行 `status` 的 `waiting` 为 `code`，都不带网关原话。转接日志（§30.9）原来会记下每张表单提示的前 60 个字，现在只记登录表单（`auth=main`）的，第二步的提示可能写着公司 App 的名字或手机尾号。这一处是 `OWN-TUN-20` 第一次跑时查出来的。

### 126.3 界面

后台服务新增 `getLoginChallenge`、`answerLoginChallenge` 两个 XPC 方法（App 侧 3 秒超时，版本不一致不发）。面板开着时在总控卡下方出卡片，没开时由菜单栏下方的气泡展开，见 [UI-DESIGN](UI-DESIGN.md)。提交走 `ActionDispatcher` 的 `login.answer`，只接受界面来源；命令行只报告在等，不能代答。

### 126.4 做不到的方式：停下并说清楚

这几种原来都报「连接在隧道建立前中断」并一直重试。现在一次就停，面板写明原因：单点登录、设备安全检查、两张客户端证书、先改密码、没填登录组。

- 单点登录要在网页里完成，而断线保护在登录期间只放行网关，网页打不开。要做就得在登录时放行身份提供方，这是保护策略的取舍，等维护者决定。
- openconnect 遇到外部浏览器方式会自己启动浏览器，而它以 root 运行。引擎固定传 `--external-browser=/usr/bin/false`，并在看到这种表单时立即结束它。
- 不改对网关声明的能力（没有用 `--no-external-auth`），免得影响现在能连上的网关。

### 126.5 验证级别

- Rust：`core/src/oc_engine/challenge_tests.rs`，走真的队列、管道和替身 openconnect。
- 整环模拟（`OWN-13`）：`scripts/approval-wait-test.sh`，真 openconnect 9.21 加模拟网关，验证码 10 种场景、做不到的方式 5 种；同一脚本放回 PR 原来的引擎有 15 项失败。`scripts/session-test.sh own-login-challenge` 走后台服务会话。
- 来宾：`OWN-TUN-20`（气泡输错、面板输对）、`OWN-TUN-21`（选短信再输码、选推送、同一张表单），签名 App 加模拟网关，在屏幕上点击和输入，2026-12-24 通过；故意弄坏引擎后两条都失败。
- 真实网关：没测过，见实测清单 I52。
- 同日重跑全部要登录的来宾用例时有 5 条打不开面板，查明是脚本点错位置：macOS 27 不告诉别的进程菜单栏图标在哪，脚本退回固定坐标，来宾时钟到 10:00 多一位数，把图标往左挤了 17 像素。改为从画面上找图标（`console.py` 的 `menu_button`），离线检查覆盖不同的时钟宽度。

## 一百二十七、网络卡和网速卡合成一张：一图三路（2026-12-24）

维护者看着面板问："这里现在的显示效果有时候会让我困惑，节点明明是健康的为啥是灰色？"看过只改颜色的三版效果图后提出："简洁、美观、有一些自己的设计思考跟想法""这页里的网速跟质量，要不要合并啊，感觉有点冗余？"按深色面板重新渲染后，维护者选「一图三路」。设计稿与经过见 `spec/panel-network-quality.md`。

### 127.1 原来为什么看不懂

维护者的截图：标题「Wi-Fi 慢」「问题在本机网络，VPN 和代理本身正常」；Wi-Fi 橙色 93 ms，外网出口灰色 66 ms，Cisco 橙色 534 ms，代理灰色 189 ms。

- **一种灰色四个意思**：被前一段拖慢（本身健康）、检测中、测不到、前一段不通所以到不了，都是灰底灰字加灰虚线。截图里两个灰节点都是健康的。
- **标题和图矛盾**：Cisco 比外网出口多花 468 ms，超过 300 ms，已经判成它自己慢；标题只说第一个有问题的段，副标题固定写「VPN 和代理本身正常」，没看它们自己的状态。
- **同一条路出现两次**：Cisco 和代理在网络卡写延迟，在网速卡又写一次网速；「外网出口」量的就是不走 VPN 出去的往返，和网速卡的「直连」是同一条路的两个名字。
- **刚打开就说良好**：只要代理那边先有结果，别的段一个都没测，标题就写「网络良好」。

### 127.2 新的画法

一张卡，左边是 Wi-Fi（有线时「有线」），分出 Cisco、代理、直连三条线，没开的不画。每条路右边写名字、往返、下载和上传。

- **颜色只说这一段自己好不好**：绿健康、橙慢、红不通。灰色只留给没有答案的：检测中、测不到、到不了（前一段不通）。被拖慢的段照样是绿的，往返照写，悬停说明「被 Wi-Fi 拖慢，不算它的问题」。
- **线的粗细只说流量**：上下行合计不到 1 KB/s 是 1.5 pt 细线，之后每多十倍粗一档，到 6.5 pt 为止。没有流量的路写「空闲」，不写 0 B/s。粗细随每 2 秒一次的读数变，没有动画。
- **外网慢时三条线都是橙的**：直连就是出去的那段路，另外两条也从那里过；圆点仍按各自的状态上色。
- **平时安静**：正常时只有「网络良好」。有问题时标题下写一句为什么和怎么办，句尾是能点的链接（打开 Wi-Fi 设置、换个网络、代理设置）。原来的彩色底框和副标题去掉。
- 点标题打开诊断，点图打开连接详情。单个网站失败仍是底部灰色一行（§112.7）。

### 127.3 判断的改动（Rust，`core/src/net_quality.rs`）

测量和阈值没变，改的是怎么归类、怎么说：

- **几段同时有问题就都说**：都是慢写「Wi-Fi 和 Cisco 都慢」，种类不同逐个列出，如「Cisco 隧道不通，代理连不上」；等级取最重的，建议先说离电脑最近的那段。Cisco 行的「隧道不通」也不再要求它是第一个有问题的段。
- **流量过得去就算健康**：路由器不回 ping、网关不接旁路连接，但后面的流量正常时，显示绿色「通」，不再是灰色「测不到」。
- **不冤枉 Wi-Fi**：不少路由器把回应 ping 排在最后。最近几轮到网关或网站的往返全部没丢、每次都在 30 ms 以内时，不因为 ping 慢说 Wi-Fi 慢。
- **时快时慢的 Wi-Fi 不连累后面**：Wi-Fi 因为偶尔很慢被判慢时，后面的段拿它最慢的一次作底，不拿中位数作底。
- **代理能用就不说「外网不通」**：只开代理时，直连的网站连不上而代理正常，标题写「直连不通」。这一条是 `TRF-02` 在来宾里重跑时看出来的。
- **前一段不通时后面不下结论**：一律「到不了」。
- **一轮都没测完时写「检测中…」**；测完一轮仍没有任何探测经过的段写「测不到」（有流量证明时写「通」），不会一直转。

体检的「网络状况」一行用同一套结论，「外网出口」改称「直连」，去掉副标题。

### 127.4 开销

探测、网速读数和定时器一个没加，一张卡代替两张，没有动画。只在面板打开时画，关上即释放。

### 127.5 验证级别

- Rust：`cargo test net_quality`，含维护者截图的数字（93 / 66 / 534 / 189 ms）、几段同时有问题、ping 慢而网站快、路由器不回 ping、前一段不通、没有探测经过的段。
- 离屏渲染（`NQ-04`）：`scripts/connections-ui-test.sh` 把结论 JSON 交给真的卡片画出来，逐个读圆点的颜色，深色浅色各 7 种状态；健康的节点画成灰色就失败。
- 来宾：`NQ-03`（有线变慢时说对是哪一段）、`TRF-02`（经代理下载时代理一栏的速度）改成按新布局读屏，2026-12-24 用 0.7.27 候选包在来宾里通过。
- 真机：显示、链接点击和有线网络需实测（L88）。

## 一百二十八、关闭断线保护时也识别登录网关跳转（2026-12-24）

外部贡献。0.7.27 在关闭断线保护时绕过 §123 的登录准备。证书转接和 OpenConnect 绑定到入口后，登录 POST 可能反复收到 302，未进入手机确认。

- 未连接、关闭断线保护、使用证书转接且入口没有自定义路径、查询或片段时，先向后台确认未封网。只有明确未封网才用现有 TLS 探测器发送无凭据 GET。探测时还没读密码。切服、取消、改开关或登录代次变化使结果失效。
- 本次探测最多 10 秒，每跳等响应头最多 1.5 秒。开启断线保护时仍为 2 秒与 400 毫秒，登录拦截时限不变。没有新常驻任务或持久化配置。
- 仅接受同端口 HTTPS，最多两跳。每跳校验主机名与系统信任，本次直连探测还要求入口和节点的叶证书一致。不同证书的集群需另行配置受信节点策略。确认跳转后若节点不可用或证书校验失败则停止。没有发现跳转时保留原入口和解析逻辑，兼容要求客户端证书的网关。
- 登录密码仍按原配置读取。经验证的节点名和对端地址一起交给证书转接，OpenConnect 也使用节点名。没有重放 POST。仅在 POST 时跳转、GET 和 POST 跳转结果不同的网关不在本次修复范围内。
- 回归用例 OWN-14 覆盖模拟网络和登录入口。真实 MFA 和隧道需实测 I53。

## 一百二十九、全 TCP 分流代理经 Cisco 降级、按跳退避与非阻塞回探（2026-12-26）

起因：维护者遇到本地 Wi-Fi 到海外代理节点直连丢包（约 20% 丢包、DoH 反复超时），而备用节点已关闭导致分流代理连不上；询问直连不通时能否先经公司 Cisco VPN 再连代理，以及多代理按优先级依次降级。

### 129.1 真实隧道协议对照结论（只读端到端实测）

在 MTU 1230 的企业 VPN 隧道（`utun`）上用精简版 `alwaysconnect-proxy` 对多协议代理端做只读端到端实测：
- **QUIC 协议（Hysteria2 / TUIC）不可走隧道**：QUIC Initial 报文带 DF 标志（约 1252 B）超过隧道 MTU 1230，隧道内必丢包；因此保持直连专用，界面不提供「经 Cisco」开关并写明原因。
- **TCP 协议可经隧道通行**：SS2022（约 543 ms）、VLESS-Reality（约 639 ms）在隧道内稳定连通且延迟低于丢包中的本地直连；带自定义 SNI 的 Trojan / AnyTLS / VMess-WSS 若 SNI 触发企业出口规则可能被握手即 RST，而换用常规大厂 SNI（或 VLESS-Reality / SS2022）可正常通行。

### 129.2 统一按跳优先级顺序与状态机（Rust）

在 `core/src/split_proxy/failover.rs` 中以统一的 `(proxy_index, Road::{Direct, Tunnel})` 跳（Hop）模型取代旧的按代理 60 秒扁平冷却表：
- **切换顺序**：对命中某网站的有序代理链 `[P1, P2, ...]`，每条代理按 `Pi 直连 → Pi 经 Cisco（仅当该协议支持、已开启「直连不通时经 Cisco 连接」且 Cisco 隧道在线）` 展开，再进入下一条代理，全部不通时故障关闭（不泄露到直连或 Cisco）。
- **协议覆盖**：除 Trojan 外，扩展至全部 7 种基于 TCP 的代理协议（Trojan、VLESS-Reality、AnyTLS、SS2022、VMess-WS/WSS、原生 SOCKS5、原生 HTTP）；托管代理为每条开启的节点准备独立绑定到 `utun` 的隧道入口，原生 SOCKS5/HTTP 通过 `IP_BOUND_IF` 绑定隧道接口（含 UDP ASSOCIATE）。
- **单次建连预算与分类错误**：单次请求整条降级链共享 12 秒预算（`CHAIN_BUDGET`），TCP 连接 4 秒、TLS/Reality 握手 5 秒、QUIC 握手 4 秒；仅网络不可达 / 握手失败 / 超时（如 `0x83`/`0x84`）触发向隧道或下一跳降级，认证 / 配置错误（`0x81`/`0x82`/`0x85`）跳过本代理隧道直接进入下一条代理。
- **指数退避与防抖**：每跳独立冷却，步进为 `60s → 120s → 300s → 600s`；恢复后 30 秒内再次失败（`HYSTERESIS_WINDOW`）直接升档防止来回抖动；网络路径切换、物理断网重连、手动重置或配置变更时立即清空冷却；Cisco 断开时立即清除隧道跳状态。
- **非阻塞单飞回探（零常驻定时器）**：不新增任何后台轮询定时器（0 Hz 空闲开销）。当高优先级跳冷却到期且当前正走隧道或低优先级代理服务真实流量时，由到来的请求异步触发一次单飞后台回探（`try_claim_reprobe`），不影响当前请求响应；仅在回探确认成功后再把后续新连接切回高优先级，失败则直接进入下一档退避。
- **DoH 连续超时感知与全链路覆盖**：同一跳上代理自定义 DNS / DoH 连续超时 2 次（`DOH_TIMEOUT_THRESHOLD`）自动将该跳降级冷却，避免像本次故障一样在黑洞直连上反复卡死；代理转发（TCP 与 UDP）、代理自定义 DNS 解析与出口保护探测统一遵循同一按跳降级逻辑，流量统计按实际所走 `Road` 归属（经隧道计入 Cisco 路，不重复计数，无环路）。

### 129.3 保存时双路径试测与界面

- 开启「直连不通时经 Cisco 连接」且当前连着 Cisco 时，保存编辑会同时试测直连与经 Cisco 两条入口；若企业网络重置 TLS 握手，明确提示可改用 VLESS-Reality 或 SS2022。
- 分流代理列表在拖动手柄旁显示优先级序号（`1`、`2`、`3`…）；若某代理指定的「连不上时改用」备用处于关闭状态，行内给出橙色提醒「备用「…」已关闭，不会生效」。
- 所有基于 TCP 的协议均在编辑器显示「直连不通时经 Cisco 连接」开关（默认关闭）；对 SOCKS5 / HTTP / 无外层 TLS 的 VMess-WS，打开该开关时给出明文可见性橙色提醒；Hysteria2 / TUIC 标明因隧道 MTU 限制仅直连。
- 面板、设置列表、一键体检与诊断包统一把正在经隧道的代理标为「经 Cisco」（如「经 Cisco · XX ms」），配置分享支持全部 7 种 TCP 协议的 `cisco = true` 导入导出（自动忽略 QUIC 协议）。

### 129.4 验证级别

- **Rust 单元与端到端模拟**：`cargo test`（733 + 5 通过），含 `split_proxy::failover`（指数退避、30 秒防抖、单飞回探、DoH 超时）、`split_proxy::tests::order_tests`（HY2 → VLESS 直连/经 Cisco → SS2022 直连/经 Cisco 多跳降级、0x82 认证失败不走本代理隧道、DoH 连续 2 次超时切隧道、原生 SOCKS5/HTTP `cisco=1` 解析）与 `config_share::tests`。
- **本地全套 CI 对应检查**：`scripts/build-local.sh --tests` 全绿（含 `list-rules`、`config-share`、`connections-ui`、`proxy-engine` 7 协议实测互操作、`arch-guard`、`feature-coverage`、`test-cases`）。
- **回归用例**：`TRJ-04`（整环模拟）、`PRX-24` 与 `PRX-25`（签名来宾实测），并更新 `PRX-22` 覆盖非阻塞回探切回。
- **签名来宾实测（2026-12-26，macOS 27.3.1 虚拟机）**：`PRX-22`、`PRX-23`、`PRX-24`、`PRX-25` 与 `OWN-TUN-02` 全部一次通过（宿主机网络零改动、0 残留克隆）：验证禁用备用跳过、60 秒后非阻塞单飞回探与失败升档退避、真实签名 App `config export` 仅对 TCP 协议写出 `cisco = true`、主代理停机后透明冷启单进程 `alwaysconnect-proxy`（AnyTLS + `viaCisco`）接管、双停故障关闭 0 直连，以及真 CSTP 隧道下代理与断线保护重连。
- **真机待测**：在真实丢包/挡直连网络上实测全 TCP 经 Cisco 降级、DoH 超时切换、非阻塞回探切回及常驻开销（见 L94）。

## 一百三十、命令行支持导入含完整代理链接的分享配置并补齐代理配置键（2026-12-26）

维护者决定（2026-12-26：「放开cli这个限制，允许操作」「让cli跟正常使用能达到同样的效果」）：此前 `alwaysconnect config import` 拒绝含完整代理链接（`contains_secrets = true`）的分享文件且不向 `ConfigShare.importNow` 传链接映射，导致命令行无法像设置窗口一样完成代理导入与凭据保存。

- **完整代理链接导入与私有权限核验**：`alwaysconnect config import <share.toml>` 不再拒绝含完整代理链接的文件，改为按设置窗口相同逻辑由 `preview.proxies` 填充 `links` 映射并校验完整链接合法性后交由签名菜单栏 App 本身经 `ConfigShare.importNow` 原子写入钥匙串并立即生效；占位符链接沿用设置窗口语义（停用导入规则与 DNS）。凡文件声明 `contains_secrets = true` 或任一代理链接包含密码、混淆密码、UUID 或带 `?` 参数的 WebSocket 路径，一律要求文件为当前用户私有普通文件（非符号链接、`chmod 600`），否则失败拒绝。
- **补齐 `proxy.cisco` 与 `proxy.fallback` 配置键**：`config set` / `config get` 新增 `proxy.cisco`（仅 TCP 协议允许设 `true`，QUIC 拒绝）与 `proxy.fallback`（按唯一代理名指定或 `null` 清除，拒绝自指），与 `local.proxy_order`、`local.proxy_enabled`、`proxy.rules`、`proxy.exceptions`、`proxy.dns` 配合实现命令行与设置界面一致的完整代理管理能力。
- **验证级别**：
  - Swift 单元：`ConnectionsUITest` 覆盖 `0644` 拒绝、`0600` 完整 VLESS-Reality/SS2022 链接导入并原子写入内存钥匙串、设置 `viaCisco`/`fallbackID`，以及 `proxy.cisco`/`proxy.fallback` 合法与非法写入。
  - 签名来宾实测：`CFG-01`（全 37 个可写配置键往返，含 `proxy.cisco`/`proxy.fallback`）与 `CFG-13`（`0644` 拒绝、`0600` 完整 AnyTLS 链接经命令行导入写钥匙串、配置 `proxy.fallback` 与 `local.proxy_order` 并经真实 `alwaysconnect-proxy` 与代理虚拟网卡完成 HTTPS、0 直连）。
  - 真机待测：见 `O4`。

## 一百三十一、0-RTT 代理建连后被掐断时的首包重放切跳、探活与 443 回探验证（2026-12-26）

起因：维护者实测新建的 SS2022 代理在开启「直连不通时经 Cisco 连接」且隧道实测可通（约 292 ms）的情况下，设置页测试和直连仍报错未切隧道。根因是本地出口允许 TCP 建连（约 76 ms），但随后掐断或丢弃 0-RTT 流首包；精简版 `alwaysconnect-proxy` 在 TCP 连通时即返回本地 `SOCKS5 0x00`，导致三处盲区：

- **探活切路过窄**（`core/src/split_proxy/managed/probe.rs`）：旧 `is_transport_failure` 仅认「连不上服务器」「TLS 握手中断」，对 0-RTT 建连后 DoH 超时（`DNS 没有回应`）或网站 TLS 握手被关闭/超时（`网站没有回应`）不试测经 Cisco 隧道入口。改为 `should_try_alternate_road`：在排除明确的证书、认证、策略拒绝、域名不存在及配置错误后，允许在主路与备用路（直连 ↔ 经 Cisco）之间互试；仅当备用路返回 `Ok` 时采用备用路结果，否则保留原失败原因。
- **运行期首包 TLS `ClientHello` 重放与零回应计数**（`core/src/split_proxy/first_flight.rs`、`relay.rs`、`failover.rs`）：
  - `open_on_proxy` 不再仅凭 `SOCKS5 0x00` 提前标记跳成功，改为收到上游首个有效字节后再确认跳健康并清除失败计数；服务器先发字节的协议（如 SSH）通过双向 `poll` 零延迟透传，非 TLS 明文协议立即移交 `splice` 不重放。
  - 若客户端首包为幂等 TLS `ClientHello`（`0x16 0x03 ... 0x01`，上限 16 KiB）且上游在首字节前 EOF、重置或 4 秒内零回应，保留该 `ClientHello` 在剩余预算内沿「本代理备用路（直连 ↔ 经 Cisco）→ 后续代理」顺序重放：任一备用跳返回首字节即证实网站可达并立即把失败跳打入退避，首条连接无感成功；若所有跳均零回应（如目标网站自身故障），仅累计连续零回应计数，达到 `ZERO_REPLY_THRESHOLD = 2` 才降级，避免单次坏站误伤健康代理。
- **443 端口非阻塞回探核验 TLS 应答**（`core/src/split_proxy/relay.rs`、`probe.rs`）：冷却到期触发的异步单飞回探对 443 端口且有域名目标的跳，在 `SOCKS5 0x00` 后额外调用 `site_answers_within` 确认收到 TLS 应答（`0x15`/`0x16`），防止 0-RTT 直连仍被掐断时每 60 秒误判已恢复而反复切回。
- **验证级别**：
  - Rust 单元与整环模拟：`first_flight::tests`（TLS 识别、首包后 EOF/黑洞超时可重放、服务器先发、明文 HTTP 立即移交）、`order_tests`（0-RTT 直连建连后 EOF 透明重放经 Cisco 成功且次连接跳过坏直连、双路均失败单次不误降级二次才降级、443 端口回探拒绝伪恢复并升档退避、`should_try_alternate_road` 正反分类）；登记回归用例 `TRJ-05`（已验证去掉修复代码时用例失败）。
  - 签名来宾回归：复跑 `PRX-24`、`PRX-25` 确认全链路与开销无回归；真机长测归入 `L94`。

## 一百三十二、连接过程只说下一步该做什么（2026-12-26）

起因是维护者问（2026-12-26）："我记得以前链接过程中会有小弹窗提醒点击手机确认什么的，现在怎么没了？"，随后："我想一起看看链接过程的体验问题，你给一些好的优化设计思路吧"。给了两版效果图，维护者选 A：小弹窗只说下一步，不加进度线。

### 132.1 查到的问题

- **关掉面板后没有任何提醒**：0.7.22（§120.2）起，进入等手机确认时面板开着，小弹窗就不弹；面板关掉后只有验证码卡片会补弹（§126）。系统通知也不发，因为开着小弹窗设置时由它代替。真机 0.7.30 的一次登录：面板 14:20:07 打开，14:20:09 开始等手机确认，14:20:20 面板关上，14:20:41 确认通过，中间约 20 秒什么提醒都没有。点「连接」本来就要开着面板，所以这是最常见的走法。
- **点图标关不掉面板**：同一段系统日志里，面板关上后 118 毫秒和 25 毫秒又打开了两次。点图标也算「点了面板以外的地方」，面板先因此关上，随后图标自己的动作见面板没开，又打开一次。
- **面板像出了故障**：等手机确认时露出引擎的英文 `awaiting approval`；断线保护为登录暂停网络，却和掉线一样给一个红色大按钮。
- **看不出轮到谁**：机器在忙和等人操作，菜单栏图标是同一个黄点。
- **验证码没说时限**：最多等 300 秒，界面只有正着走的计时；登录期间电脑上不了外网，发到邮箱的验证码在这台电脑上收不到，也没说。
- **输错后无处重来**：小弹窗消失，文字让人「重新连接」，面板里没有这个按钮。

### 132.2 做法

- **为面板让开，不等于用户关掉**（`ApprovalPromptTracker`）：隐藏分两种。点 × 的，本次等待内不再出现；给面板让位的，面板关上时如果仍要用户动手（等手机、要验证码、已超时、已停下）就补弹，沿用原来的计时。只是在报进度的阶段不补弹。
- **点图标就是开关**：因点击别处而关上的 0.3 秒内，图标的动作不再打开面板。
- **失败留在原处**：第二步没通过（验证码错、没及时输、手机确认没通过）时，同一张卡片改写原因，给「重新登录」和「恢复直连」（网络没被暂停时只有前者）。没让用户做过事的登录失败不弹卡片。密码被拒也不给「重新登录」，再试会锁号。卡片或面板已经说了，就不再发同样的通知。
- **不放开网络就能重新登录**：第一次登录就失败时，后台服务还没有存过这个网关的地址，网络暂停着又查不了，直接再连会停在「暂无可信网关地址」。现在 App 在内存里记住刚才那个地址十分钟，条件是网关已经走到第二步（证书已验过）。不写盘，换服务器不用，证书被拒即忘掉，后台服务照旧核验。
- **面板就地操作**：验证码输入框和「重新登录」在 Cisco 那一行下面，不再另出橙色卡片。登录期间的暂停写成一行「登录期间暂停上网」，右边「取消并恢复直连」，一次点击、不确认。掉线重连和登录停下后仍被拦截时，红色大按钮不变。引擎的英文说明只进日志。
- **图标**：等用户操作时角标为橙色手机或钥匙，机器在忙仍是黄色省略号。
- **以网关在等什么为准**：登录暂停网络后，后台服务会推一句「网络已更新，等待确认 VPN 接口」，盖掉「网关要求输入验证码」，标题和图标随之退回「正在连接…」，输入框却还在。`OWN-TUN-23` 第一次跑时查出来的。现在只要答案还没交，就一直写「输入验证码」。
- **输入框的蓝边**只在键盘真的在这里时才画。小弹窗不抢键盘，原来却也画着蓝边，像是可以直接打字。
- **文案**：「批准」统一写「确认」；验证码写还剩多久，`scripts/approval-prompt-test.sh` 核对它与引擎的 `CHALLENGE_WAIT_SECS` 相同。

选项变成按钮、等手机时「重新发送」留到下一批：要先弄清旧的手机请求会怎样。

### 132.3 验证级别

- 脚本级断言：`scripts/approval-prompt-test.sh`（让位与补弹、× 不补弹、失败卡片、时限）、`scripts/gateway-status-test.sh`（图标与标题）、`scripts/connections-ui-test.sh`（暂停、停下与记住的地址）。
- 签名来宾：`OWN-TUN-22`（面板开着时等手机确认、点图标关面板、补弹、× 不补弹）和 `OWN-TUN-23`（第一次登录就输错、不放开网络重新登录），连同改过文案的 `OWN-TUN-16`、`OWN-TUN-20`、`OWN-TUN-21`，2026-12-26 在 macOS 27.3.1 来宾通过。分别去掉补弹和点图标的修复后，`OWN-TUN-22` 都失败，报的正是对应那一步。
- 真实网关：需实测，见 I54。

常驻部分没有新增开销：没有新增计时器或常驻数据，面板的计时只在面板开着、等手机确认时每秒走一次。

## 一百三十三、不用证书登录时，分流和出口保护也要生效（2026-12-27）

外部贡献（PR #234）。维护者 2026-12-27 看过评审结论后同意：「你推进 直到发版」。

### 133.1 现象与原因

登录证书选「不使用证书」，或钥匙串里没有可用的证书时，openconnect 直接连网关，不经 App 的证书转接。这样的连接上，分流直连、分流代理和出口保护都不生效。出口保护最要紧：设置保存成功，`egress status` 报 `active: true`，实际没有任何检查。

后台服务拿「有没有证书转接」当成「是不是自建连接」：只在有转接时才把分流规则和出口保护交给引擎，改出口保护时也只在有转接时才重连。0.7.24 删掉原生 Cisco 链路（§一百二十四）后，每一条连接都是自建连接，这个判断已经没有意义。

### 133.2 做法

- **后台服务**：每次启动引擎都带上分流规则和出口保护。出口保护的开关和规则有改动时，看有没有正在运行的引擎，不看有没有转接。
- **引擎**：「这次连接自己管 DNS」只由一处判断（`Core::manages_split_dns`），取本地 DNS、写防火墙规则、跟随换网都用它。
- **测试用的转发器端口**改为系统分配，并行的会话场景不再抢同一个端口。正式运行仍是 53。

不用证书的用户更新后要知道两点：以前保存过、一直没生效的规则会开始生效；连接期间本机 53 端口由转发器占用，被别的程序占着时照旧连接，只是不能分流，面板会说明（§26.5）。

### 133.3 连上之后才开断线保护，再开出口保护会卡住

`OWN-TUN-24` 第一次真跑时查出来的，0.7.31 的证书登录也有。断线保护开着时，后台服务只肯带着「已核实的网关地址」启动登录。连接时断线保护是关的，就没有准备过这个地址；连着时把它关掉再打开，地址也会被清掉。这时打开出口保护，后台服务先停掉旧隧道，再因为缺地址拒绝启动新的，日志写 `protected login paused: missing current preparation`。面板停在「正在连接」，网络一直封着，没有谁会再试。

现在因出口保护重连前先补上地址：有证书转接就用转接正在连的网关，没有就用这条隧道连上时记下的网关（§68 的缓存，只记连通过的对端）。两处都没有时照旧拦着，不放开网络。

### 133.4 验证级别

- Rust 与整环模拟：`cargo test oc_engine`；`scripts/session-test.sh` 的 `direct-login-split-and-egress`（`OWN-15`）和 `egress-after-late-protection`（`OWN-16`）。放回 0.7.31 的产品代码，前者有三处失败，后者两种登录都失败。
- 签名来宾：`OWN-TUN-24` 用不要客户端证书的模拟网关，2026-12-27 在 macOS 27.3.1 来宾通过：名单里的网站 1.4 秒内改走物理网卡，代理请求到达夹具；打开、关掉出口保护各约 5 秒重连好，掉线后约 10 秒连回，都没有多登录一次；允许的国家能打开，换成别的国家后打不开。放回 0.7.31 的产品代码后失败，当时 `egress status` 报 `active: true`，国家不符的网站照样打开。
- 证书登录没有变坏：`OWN-TUN-02`、`OWN-TUN-04`、`OWN-TUN-05`、`OWN-TUN-07`、`DNS-08` 同日通过。其中 `OWN-TUN-02`、`OWN-TUN-07` 跑在加入 §133.3 的修复之前。
- 开销：没有新增计时器。不用证书的连接多了一个 DNS 转发器，同一来宾里连上后后台服务常驻内存从约 14 MB 变为约 18 MB（`ps` 的 RSS，各两次），CPU 累计时间都约 0.1 秒。真机的 `footprint` 和每秒唤醒没有测。
- 真实网关：需实测，见 I55。来宾里的网关证书由测试写进后台服务的根证书文件，没有覆盖真实网关的证书校验。

## 一百三十四、两块网卡同时在用时不再整机断网，图标说真话（2026-12-29）

维护者 2026-12-29 真机 0.7.32：合盖唤醒后 Cisco 显示已连接，所有网站和代理都打不开，断开没有反应，强制结束后台服务后又重新登录不上；菜单栏图标一直是绿锁（「连不连得上，状态栏的icon没变化，没啥其他的反应，不点开页面根本看不出来呢」）。维护者要求先查清楚再定方案，「不要case by case地打补丁」，看过方案后选了红色感叹号的图标并同意开工。方案全文见 [spec/connection-resilience.md](spec/connection-resilience.md)。

### 134.1 现象与原因

一块网卡的分歧，一步步变成整机不可用：

1. Wi-Fi 先连上，约 5 秒后网线接入，两边是同一台路由器。系统改走网线。我们写的路由只说「经某路由器」，落在哪块网卡由系统定，新加的两条直连路由于是落在网线上，而连接仍认定 Wi-Fi。
2. 约一分钟后例行核对，发现这两条路由对不上，于是改写。改写不会换网卡，永远对不上。我们自己的改写又被系统当成「网络变了」通知回来，马上再改一遍，每秒约 4 次，停不下来。
3. 所有事都在引擎的一条线程上做。它忙着改路由，域名应答、面板状态、断开都排在后面，先是变慢，再是全部超时。一条路由对不上，还会让整批直连路由都算没就绪，直连网站全部拒绝应答。
4. 后台服务没有回应断开，App 的证书转接就一直占着本机端口（原来只在收到回应时才归还）。强制结束后台服务以后也没人归还，之后每次登录都报端口被占用。
5. 图标只看登录状态，登录还在，所以一直是绿锁。

旧版本上重现过两次：脚本里用真实转发器和引擎，直连名字全部被拒，隧道名字从 1.7 秒慢到 6.7 秒，断开 5 到 8 秒；签名来宾里真的接上第二块网卡（`OWN-TUN-25`），一分钟后开始循环改写路由，150 秒内 251 次和 253 次，直连网站从此打不开，断开后连不回来。

### 134.2 用哪块网卡只有一个来源，路由一条归一条

- **会话认路由器，系统认网卡**（`core/src/physical_path.rs`）：会话守住登录时的那个网络，用路由器地址认它，这个路由器还在就不换，因为换网络会换出口地址，网关可能要求重新在手机上确认。经哪块网卡到这个路由器，直接问系统。登录、引擎、防火墙、路由核对、面板和命令行都用这一处的答案。系统配置由 Swift 读取后交给 Rust，规则只写一份。插上另一个网络的网线时，会话留在原来的网络上，与以前相同。
- **一条路由对不上，只处理这一条**：改写后仍不在该在的网卡上，就撤掉这一条，它的地址按平常的办法重新添加，自带退避。别的直连网站不受影响。整张路由表读不出来或台账写不进去时，才整批等待。
- **没做完的事由一处决定何时再试**：网络真的变了马上处理；没变就按 1、2、4……60 秒退避。自己改路由引起的通知不算网络变化。例行核对仍是 60 秒一次。
- **日志**：一分钟内重复的路由日志合并成一行加次数。这次一千八百行相同的日志把故障开头挤出了日志。

### 134.3 谁都不等引擎线程

- **域名应答**（`oc_engine/direct_gate.rs`）：直连名字要先有直连路由才能应答，这一步改为查一份账本，路由已经就绪就立即应答；没就绪的只等自己那一条，最多 3 秒。走隧道的名字不再排队。
- **状态、体检、连接列表**：读引擎每次处理完事情后留下的快照，不拿引擎的锁。
- **断开**：在引擎的收件箱里排在最前面，同类的网络通知合并成一条，排在用户和后台服务的要求之后。提问不插队：刚打开断线保护就体检，看到的是打开之后的状态。
- **必须由引擎本人回答的少数请求**（网关证书被拒、提交验证码、体检前的核对）有 2.5 秒上限，也不占用后台服务处理断开的队列。
- 引擎有事情等了 2 秒以上时，日志写 `[engine] behind`，事件史记 `engine-behind`，一分钟最多一次。

### 134.4 谁占用谁归还，每个请求都有结果

- App 发给后台服务的每个请求都走同一个入口（`HelperClient.ask`）：要么收到回应，要么到时限算没有回应，只会有一次结果。原来有三十来处各写各的，其中断开、连接和读状态没有时限。
- 证书转接由 App 自己收回：断开后留 6 秒给 openconnect 退出登录；后台服务没有回应时，最多 11 秒；后台服务没了，立即收回。
- 断开 5 秒没有回应，面板给「强制恢复」，与以前相同；换服务器时不再卡在这里，会接着连新的。

### 134.5 图标和小弹窗说的是能不能上网

登录状态和能不能上网分开记，图标由两者共同决定，绿锁表示真的能用。规则在 `core/src/on_demand/runtime/reachability.rs`，Swift 只负责发请求和计时。

- **平时不发任何探测**：后台服务的域名转发器只看程序本来就在查的名字（`dns_forwarder/unanswered.rs`）。8 秒内至少三个不同的名字都没有应答，才通知 App。代理网站的地址是我们自己给的，不算应答。
- **App 再真查一次**：访问 §26.11 的四个网址，同时查三个从没有人查过的名字，因为系统会记得以前的结果，光看网页可能误以为正常。刚连上、换网、唤醒后也各查一次，开着出口保护时同样查。
- **确认不通**：图标变成红色感叹号，悬停提示、面板和 `status` 的 `network: down` 都写明，菜单栏下弹一次小弹窗「上不了网了 / Cisco 连着，但网站都没有应答」，带「重新连接」和 ×。之后按 5、10、20、30 秒复查，恢复后变回绿锁，小弹窗写「恢复了」并收起。只开代理时只变图标和文字，不弹。
- **不会因此断开**：只有从没上过网的新会话，30 秒不通才自动断开（§26.11，规则不变，开着出口保护时仍不断开）。电脑自己没有网时不报。
- **网络卡片**：断线保护或登录暂停了上网时，写「上网已暂停」，不再让人去检查网线。
- **管不到的情况**：本机 53 端口被别的程序占着时，转发器没有运行，看不到名字有没有应答，这时只剩连上、换网、唤醒后的那次检查。只有个别网站或某一条线路打不开时，图标不变，仍由面板的网络卡片说明。

### 134.6 防止再犯

- **风暴测试**（`core/src/oc_engine/storm_tests.rs`）：不管是哪种原因让路由收敛不了（落错网卡、改写被拒、别人的路由、删不掉、路由表读不出、台账写不进），断言都一样：改写次数有上限、别的网站照常、状态和断开及时、故障消失后自己恢复。以后遇到新原因，加一行故障就行。
- **架构门禁**（`scripts/arch-guard-check.py`）：引擎的锁只有引擎线程能拿；代码里不许写死网卡名；App 只能经 `HelperClient.ask` 问后台服务。各有反例自测。

### 134.7 验证级别

- 脚本与整环模拟（本机）：核心单测全部通过；风暴测试对「每个通知都去改」「一条不对整批停」「每个名字都等引擎」三种退化各改坏一次都会失败。`scripts/on-demand-test.sh`（后台不回应、后台被换掉、按时收回转接）、`scripts/connection-check-test.sh`（什么时候查、什么时候报）、`scripts/approval-prompt-test.sh`（小弹窗）、`scripts/relay-test.sh`（图标与标题）、`scripts/session-test.sh` 通过。
- 真实内核：`physical_path::tests::runner_two_cards_behind_one_router`，两块网桥网卡、同一路由器，在 CI 的 macOS 机器上以 root 运行。
- 签名来宾（macOS 27.3.1，2026-12-29）：
  - `OWN-TUN-25` 接上第二块网卡并由系统提升为首选，保持 150 秒：路由改写 2 次（0.7.32 为 251、253 次），隧道域名最慢 26 毫秒，状态最慢 46 毫秒，直连网站 10 次全部打开，断开 0.7 秒恢复直连；拦网登录时发往网关的包从第二块网卡出去，随后重新连上。
  - `OWN-TUN-26` 隧道 DNS 停止应答后 7 秒报出，小弹窗出现，会话保留 35 秒以上，恢复后自己收起，点「重新连接」能连回。
  - `OWN-TUN-27` 后台服务停住时断开，端口按时释放；后台服务换新后恢复直连，App 没有自己连回去，再连接成功。第一次跑时查出「用户断开后又自己连回去」，修好后通过。
  - `OWN-TUN-06`（30 秒自动断开）照旧通过。
  - 同一批用例放到 0.7.32 上都失败：`OWN-TUN-25` 改写 251 次、直连从第 61 秒起全断、登录规则只放行 `en0`；`OWN-TUN-26` 没有可用的状态；`OWN-TUN-27` 端口 20 秒没有释放，之后连直连都没能恢复。
- 来宾里的第二块网卡是套着原网卡的网桥，不是真的扩展坞；模拟网关的应答经测试自己的 SSH 通道绕回原网卡，用例单独给它放行。真实的双网卡、合盖唤醒后插扩展坞、断外网时的图标：需实测，见 I56。
- 开销：没有新增常驻计时器或定时探测。域名转发器每次查询多记一条固定大小的记录（最多 16 条）；App 只在连上、换网、唤醒、名字没有应答时各查一次，每次约 4 到 7 个请求。改前改后的内存、CPU 与唤醒对照见 `EGR-20`。

回归中顺带处理的三件事：命令行被 App 拒绝时，偶尔把「拒绝」报成「控制通道写入失败」（对方先关了连接），现在写失败也先把对方留下的话读完，`SEC-01` 改为连做 20 次；`PRX-08` 还按 0.7.28 以前的 10 秒判代理握手超时，改为 6 秒；`DNS-12` 失败时写出实际收到的记录。

全量回归中又见到一次 `SEC-01` 退出码 3，前面那一改只堵住了一半：App 挂断后，macOS 对这条连接设等待时限会报 `EINVAL`，核对对端身份也取不到凭据，命令行在读那句话之前就先报了「无法设置时限」或「签名不符」。现在把取凭据放到最前面，`EINVAL` 当作「对方已挂断」继续往下读。`control-test.sh` 加了一个来一个拒一个、挂断时刻逐次推迟的假 App，连做 60 次：改之前只有 7 次报对原因，改之后 60 次全对（脚本级，签名测试身份，真套接字）。

0.7.33 发布后的来宾全量回归（234 条，签名来宾，2026-12-29）全部有通过记录：87 条在 0.7.33 上跑过；19 条此前已在同一份产品代码上通过，没有重跑；其余 128 条在 0.7.34 上跑，其中 7 条是 0.7.33 上没直接通过的复测。没有发现连接、分流、断线保护和出口保护的产品问题。`OWN-03` 在 0.7.34 上先失败两次：网关一直挂断时，App 会把登录前查跳转的 10 秒用满，引擎 15.7 秒才来，用例只等 15 秒；改为等 26 秒后通过。

## 一百三十五、提前排查第一批：换网、代理恢复与系统代理（2026-12-29）

维护者：「这种问题不能提前梳理预判到然后解决吗？能不能拿不要拖到实际发生后才知道啊」。五块代码分头只读审查，列出代码对环境的默认前提，再看现实里什么会打破它，共 35 条，清单与分工见 `spec/foresight.md`。本节是 F-01 到 F-06。

### 135.1 两个网络同时在用（F-01、F-02、F-03）

§134.2 的「会话守住原来的路由器」是为了省一次手机确认，却也用在了没有会话可守的地方：

- **登录的放行规则不再绑网卡**：到网关的那一条只认地址和端口，与连上之后的规则一致（§25.3）。原来登录走系统默认路由，规则却只放行登录开始时那块网卡，这时插上另一台路由器的网线，登录就再也出不去。放行的目的地没有增加；局域网那几条仍各认自己的网卡。
- **有会话才守**：第一条隧道建立之前，新的登录跟着系统的默认路由走，已经发出的登录留在原来的网络上等回答（§137.8）。只开代理没有会话，始终用系统正在用的网络，域名也问那边的 DNS。
- **守着的网络不通就换**：隧道断着、这台 Mac 另有一个网络时，经原网络探测网关；连续两次没有回应就换到另一个，并守住新的。只有一个网络时不换。可能要在手机上再确认一次，但留在原处只会一直断着。

### 135.2 托管代理自己恢复（F-04）

- 从一块网卡直接换到另一块（没有「无网络」的间隙）时，节点先被清空，后台核对又因为服务器地址没变而认为「不用做什么」，于是一直停在「正在应用新的代理配置」。现在清空时连同旧代次的标记一起清掉。
- 代理服务器的域名解析失败，不再当成配置错误。沿用上次的地址；从没解析成功过的，隔 1 到 30 秒后由下一条连接再问一次，手动检测立即再问。等待期间没有线程和计时器。
- 经某个节点连不上服务器时，最多每 15 秒重新解析一次它的域名，地址变了就按新地址重建。

### 135.3 后台服务能同时打开的文件（F-05）

launchd 给后台服务的上限是 256 个描述符，而代码允许 256 条代理连接，每条要 4 个。约 55 条时用光，域名转发、`pfctl`、`route` 一起失败，接入循环还会空转。现在启动时提到 8192；真用光时停 0.1 秒再接，不空转。

### 135.4 系统设置里的代理（F-06）

App 自己的探测、登录、证书转接和出口检测都不走系统设置里的代理。直连探测没有回应、而系统设了代理时，再经那个代理问一次，任一有回应就算能上网。代理指向本机、又没有程序在听时，体检与面板直接说明，并说在哪里关掉。

**验证说明（防御性修改，未重现）**：0.7.32／0.7.33 中 `Reachability.swift` 的 `URLSession` 未设 `connectionProxyDictionary = [:]`，理论上会跟随系统全局代理；但连接 Cisco 后 `VpncScript.swift` 会为隧道服务写入 `OverridePrimary # 1`，macOS 将主服务切到 `utun`，原本挂在以太网或 Wi-Fi 服务上的代理不再出现在 `SCDynamicStoreCopyProxies`（`scutil --proxy`）中。2026-12-29 签名来宾实测（`OWN-TUN-29` `primary_interface=utun4`、`OWN-TUN-30` 连接后 `connection.neighbors` 未触发）也印证了这一点。因此「连着 Cisco 因旧系统代理 30 秒被误断」无法仅靠旧版代码证明必然发生，探测绕过系统代理属于防御性修改（未重现），可防止全局或登录前／只开代理场景下失效系统代理干扰探测与登录；失效本地代理的体检与面板提醒在系统代理实际生效的场景（未连接、只开分流代理）下触发。

### 135.5 验证级别

- 单测：`a_login_follows_the_mac_to_a_second_network_and_a_session_stays`、`a_session_leaves_a_network_the_gateway_no_longer_answers_through`、`a_dead_network_is_left_only_for_another_one`、`a_second_card_keeps_only_the_gateway`、`the_service_has_room_for_every_connection_it_allows`。
- 真实代理程序，本机回环：`scripts/proxy-engine-interop-test.sh` 加了直接换网卡、域名先解析不到、服务器换地址三步。
- 脚本级：`scripts/neighbors-test.sh`、`scripts/connection-check-test.sh`。
- 签名来宾实测（macOS 27.3.1，2026-12-29）：`OWN-TUN-28`、`OWN-TUN-29`、`OWN-TUN-30`、`PRX-26`、`PRX-27`、`PRX-28` 全部通过（见 §141.3）。真实双网卡与真实网关见 `docs/mac-proof-checklist.md`。

## 一百三十六、提前排查第二批：登录等待、配置卡住、重复拒绝与网关踢下线（2026-12-29）

承接 `spec/foresight.md`，本节处理登录引擎的四条问题（F-07、F-10、F-12、F-13）。

### 136.1 登录等待与退避改用含睡眠时钟，唤醒立即重算（F-07）

- **现象与原因**：等手机确认或重试退避期间合盖睡眠，macOS 上 `Instant` 和 `thread::sleep` 会随睡眠暂停，密码发出后又没有上限时限。唤醒后可能一直停在「在手机上点确认」、把睡眠后才到达的 `Login failed.` 当成密码错或手机上点了拒绝，或继续苦等剩下的退避时间。
- **做法**：
  - 密码等待计时、批准超时门槛（`approval_expiry_minimum`）、退避截止、静默期（`QUIET_AFTER`）和验证码输入时限统一改用包含睡眠时间的单调时钟（`evidence_clock_ms`，macOS `CLOCK_MONOTONIC` / Linux `CLOCK_BOOTTIME`），并与不含睡眠的清醒时钟（macOS `CLOCK_UPTIME_RAW` / Linux `CLOCK_MONOTONIC`）对照判断是否在等待期间睡过。
  - 不对真实网关的手机确认超时做一刀切猜测：等待期间睡过（真实时间比不含睡眠时间多出 30 秒以上）时，密码发出满 180 秒真实时间仍无任何网关回应即结束卡住的 OpenConnect 进程并按「手机上的批准已超时」走现有重新发起流程；一直醒着时放宽到 10 分钟（`APPROVAL_UNANSWERED_AWAKE_SECS = 600`），仅兜底连接已死却无人知晓的情况，绝不当成密码错或手机拒绝。
  - 后台服务通过 IOKit（`IORegisterForSystemPower`，`Sources/Helper/SystemWake.swift`）接收系统唤醒事件（含暗唤醒，无轮询、无常驻计时器），经 `ac_oc_woke` 通知引擎立即重算所有截止时间：已过期的马上处理，未过期的按剩余真实时间重设。

### 136.2 隧道协商完成后限时等连接脚本，超时保留会话重试（F-10）

- **现象与原因**：登录成功并完成 CSTP 隧道协商后，若 `vpnc-script` 在 `connect` 阶段失败退出（如路由被其他 VPN 占用或系统网络波动），OpenConnect 9.21 会忽略脚本退出码继续运行而不回报 `AC_HOOK connect`，界面一直停在「正在配置 Cisco 网络」且断线保护持续封网。
- **做法**：从收到 `CSTP connected. DPD …` 到收到 `AC_HOOK connect` 之间加一次性 30 秒时限（`CONNECT_HOOK_TIMEOUT_SECS`，唤醒时同步复核）。到时发送 `SIGHUP` 结束子进程并保留已保存的会话 cookie，直接用会话重试、不再要手机确认；单次与连续多次失败都向面板说明原因，不再被「连接在隧道建立前中断」覆盖。

### 136.3 重复密码表单等同拒绝，被拒后阻止自动与按需重连（F-12）

- **现象与原因**：
  1. 密码发出 3 秒静默后（`approval_waited`），只有字面 `"Login failed."` 会进入 §43 的「再试一次」拒绝规则；网关换一种说法拒绝并重发密码表单时，只关闭 stdin，退出后落进无限瞬时重试。
  2. 凭据被拒（`AuthFailure` / `ApprovalDeclined`）并点击「恢复直连」后，按需连接状态机只看当前是否活跃、不记拒绝原因，换网或重新打开 App（开机自动连接）仍会反复发送同一份被拒凭据，有锁账号风险。
- **做法**：
  - 提交密码后再次收到密码表单（`Form::Password`）记为 `saw_password_reprompt`，与 `"Login failed."` 同等走 §43（3 秒后拒则再试一次后停在 `ApprovalDeclined`，20 秒以上算批准过期，立即拒则停在 `CredentialsRejected`）。
  - 防忙时误判：`ac-engine-pipe` 读出子进程输出时即记录含睡眠与清醒时间戳并随 `Event::Output` 传递；`credential_answered` 与 `child_exited` 在清理静默计时器前额外复核「应答读取时间 ≥ 密码发送读取时间 + 静默期（3 秒）」。即使后台服务主循环正忙导致多批输出排队到达，或 `Timer::ApprovalProbe` 线程晚到一步，手机确认被拒后满 3 秒才回话的拒绝仍会归为 `ApprovalDeclined` 而不会误判成密码错停掉自动连接；而 50 毫秒立即返回的真错密码在主循环忙时仍准确归为 `CredentialsRejected`。
  - 在 Rust 登录引擎拆出独立的 `Terminal::CredentialsRejected`（XPC 原因码 7），仅当网关明确拒绝账号密码（立即 `"Login failed."` 或立即重发密码表单）时发出；其余终止原因（`AuthFailure` 下的验证码超时/失败、Group 不对、不支持的登录方式，以及 `ApprovalDeclined` 手机未确认）只停这一次，不影响之后的自动连接，Swift 侧按原因码判断、不做文案匹配。
  - 在 Rust `on_demand::runtime::Controller` 增加 `auth_refused` 门控（跨重启记在 `ProfileStore` 的本机偏好键中，随卸载清除）：仅收到 `CredentialsRejected`（原因码 7）后阻止按需连接、换网自动重连与启动自动连接（点击「恢复直连」不解除），直到修改凭据或用户手动连接；被拦时面板和状态行明确提示「上次账号或密码被拒绝，已暂停自动连接。更新密码或手动连接后恢复」。

### 136.4 识别网关主动断开，长活清零退避、连踢停下（F-13）

- **现象与原因**：OpenConnect 9.21 收到网关主动断开包时输出 `Received server disconnect: %02x '%s'`（或 `Received server disconnect`、`Session terminated by server; exiting.`），但旧日志过滤只看 `Server terminated connection`，原因完全丢失；且每次建连立刻清零退避，两台设备共用账号或被管理员下线时会每 1–2 秒互相顶掉线。
- **做法**：
  - 按 OpenConnect 9.21 公开源码与实机二进制确认的格式解析并记录网关断开原因（本地界面展示原因，导出诊断包归类为固定文案不泄露自由文本）。
  - 建连时保留当前退避，仅当隧道稳定存活满 60 秒（`STABLE_TUNNEL_SECS`）才清零退避和连续被踢计数（无需额外常驻计时器，在掉线或重连时按含睡眠时钟结算）。
  - 连续 3 次短命隧道均由网关主动断开时停止重连（`Terminal::ServerDisconnected` / reason code 6）并向用户说明原因与下一步：断线保护开着时保持 pf 封网，面板直接给出「重新连接」和「恢复直连」两个出口；断线保护关着时停止分流并归还路由与防火墙，网络立即恢复直连。真实网关的断开措辞与多设备策略待真机核对，见 `docs/mac-proof-checklist.md`（I57）。

### 136.5 验证级别

- 核心单测与进程级模拟（`core/src/oc_engine/login_resilience_tests.rs`、`core/src/oc_engine/cstp_dns.rs`、`core/src/on_demand/runtime.rs`）：15 条登录引擎用例（全部采用显式状态握手与可注入时钟，覆盖睡眠 180 秒 / 持续清醒 10 分钟、连接脚本超时、慢重复密码表单、计时器晚到与主循环阻塞时凭读取时间戳防误判、仅明确密码被拒触发 `CredentialsRejected`、网关连踢与断线保护开/关两种收尾）+ 1 条解析单测 + 1 条按需门控单测全部通过；去掉每条修复后对应测试均确认失败。
- 真实 OpenConnect 9.21 + 模拟网关（本机回环 TLS）：`scripts/approval-wait-test.sh` 新增 `unanswered`（无应答 7 秒超时重发）和 `slow-bare-refusal`（6 秒后换措辞重复密码表单按 §43 试一次即停）。
- Swift + Rust 集成：`scripts/on-demand-test.sh`、`scripts/approval-prompt-test.sh`、`scripts/drop-history-test.sh`、`scripts/session-test.sh`、架构门禁与 FFI ABI 检查全部通过。
- 真机待测：真实 Mac 合盖睡眠唤醒、真实网关换措辞拒绝与真实网关踢下线措辞，见 I57。
- 开销：没有新增常驻计时器或轮询线程；`SystemWakeMonitor` 仅在连接运行期间注册 IOKit 系统电源事件并在停止时同步注销，隧道稳定期在掉线时按时钟差计算。

## 一百三十七、提前排查：网关换地址、改密码生效与证书处理（2026-12-29）

本节对应 `spec/foresight.md` 中的 F-08、F-09、F-11、F-14、F-15、F-16、F-17。

### 137.1 网关换地址或停掉其中一个（F-08）

- **现象与原因**：§68 缓存每个连上过的网关地址 30 天，只要缓存里有任意一条，登录就跳过准备阶段且只放行缓存里的地址；网关换地址或下线某个地址后，用户关开开关仍一直命中死地址。且每次只记住建连的那一个地址，学不到同一名字下的备用地址；运行中切址（§30.6）也只把握手超时算作不可达，遇到连接被拒（`ECONNREFUSED`）或被重置（`ECONNRESET` / `errSSLClosedAbort`）不切换。
- **做法**：
  - `core/src/login_cache.rs` 新增 `forget` 与 `remember_all`。受保护登录若经缓存地址发起并在从未到达网关的情况下结束，后台服务立即从缓存中淘汰该地址，使下一次手动连接在直连状态下重新走 TLS 准备并找到新地址；App 侧 `GatewayMemory` 同步淘汰。
  - 直连准备阶段（`LoginGatewayPreparation`，尚未拦网）主连接通过 TLS 证书校验后，如域名解析出多个 IPv4，在剩余短预算内对其他地址并行做同样的主机名与信任链 TLS 校验，仅接纳通过校验的地址；建连成功后后台服务把全部已校验地址一并写入缓存。拦网登录期间仍不放开普通 DNS，已有的 TLS 校验不放松。
  - `CertificateRelay` 把网关侧握手拒绝、重置、中止、超时（排除网关证书被拒）一并计入连续 3 次不可达切换（§30.6），并经 `forgetLoginGatewayAddress` 通知后台淘汰失效地址。

### 137.2 连着时改密码、证书或 Group 并保存（F-09）

- **现象与原因**：设置页点「保存」只清了 App 内存里的密码缓存，没有通知正在运行的连接，会话过期重登仍用旧密码导致被拒；修改登录证书或 CLI 修改 Group 同样不作用到当前连接。
- **做法**：保存账号信息或修改登录证书且当前有活跃连接时，先对比服务器、Group、用户名、密码摘要与当前在用证书摘要，**没有任何实际变化时直接返回、不重连**；只有真的改了才把新凭据交给正在运行的连接：密码、Group 变更直接复用现有转接发 `connect`；密码与证书变更命中后台服务 `sameLogin`（`SIGHUP` 保留会话，无需重新手机确认），同服务器交接前确保 `preparedLogin` 就绪不断网；Group 或用户名变更时清空旧 cookie 再用新参数认证。所选新证书或密码读取失败时保留当前连接不中断；未连接时保存绝不自动发起连接。

### 137.3 证书过期而新证书没到（F-11）

- **现象与原因**：自动选证只查当前有效的证书，证书过期且尚未续发时悄悄改走无证书直连；强制客户端证书的网关回 error 86 `Certificate Validation Failure` 和只有 Group 下拉的表单（§20.13），被误报成缺少 Group。
- **做法**：`CertificateRelay.resolveLoginIdentity` 仅在**这个网关主机**曾用证书登录成功过（`CertificateMemory.loadExact(host)` 精确匹配，不用 `*` 兜底）或用户手动选定该过期证书时，在没有有效证书的前提下直接停下并报出具体过期日期（`yyyy-MM-dd`），绝不误拦不需要客户端证书的网关（§133）。若未记录过的网关明确返回 `Certificate Validation Failure`，引擎按证书错误停下（不报成 Group），App 再核对本机过期证书并补报过期日期。App 侧用结构化枚举 `RelayPreparationFailure` 区分不可重试的本地证书故障，不再用文案匹配分支。

### 137.4 查跳转时网关直接挂断（F-14）

- **现象与原因**：`LoginGatewayPreparation` 忽略了 `NWConnection` 的 `.waiting` 状态，遇到连接被拒、被重置、直接挂断或匿名 TLS 失败时白等满 10 秒（直连预算）或 2 秒（受保护预算）。
- **做法**：对 `.waiting(.dns)` 立即按解析失败结束，对 `.waiting(.tls)` 与 `.waiting(.posix)` 的 `ECONNREFUSED` / `ECONNRESET` / `ECONNABORTED` / `EPIPE` 立即按不可用结束查看并继续登录。同步把 `OWN-03` 等待上限从 26 秒收回 15 秒、`OFF-01` 从 26 秒收回 16 秒。

### 137.5 钥匙串里多了到期更晚的公司证书（F-15）

- **现象与原因**：自动选证只按到期时间排序，IT 新下发到期更晚的 Wi-Fi 或设备证书会抢走登录选证；已选中的未过期证书被提前删掉时，运行中的转接只在过期后重选。
- **做法**：登录成功时按主机名（并带全局兜底）在本机记住该证书规范化签发者与主体的 SHA-256 摘要，自动选证优先匹配该签发者与主体的有效证书（同签发者与主体的续期证书仍取到期最晚）；用户手动选定的证书始终优先。自动模式下每次建连前确认当前证书仍在钥匙串中（不触发授权弹窗），被删掉时自动重选并记日志。

### 137.6 系统在问是否允许使用证书私钥（F-16）

- **现象与原因**：系统弹出钥匙串私钥授权框或钥匙串锁定时，超过 10 秒未点击就被转接掐断并记为网关静默，连续 3 次触发切址，久了还可能被引擎当成网关失联而丢掉已保存的会话。
- **做法**：`CertificateRelay` 上游改用 `sec_protocol_options_set_challenge_block`。收到 `CertificateRequest` 后保留正常 10 秒／20 秒握手时限不变，仅在握手未完成期间经 `CGWindowListCopyWindowInfo` 检查在屏窗口是否存在 `SecurityAgent`（无需录屏权限）。**仅当确认 `SecurityAgent` 窗口在屏时**，才放宽时限至 300 秒、显示「等你允许使用证书」（`status.waiting` 为 `keychain`）、暂停 `login_watch` 与引擎静默丢会话计时（`ac_oc_set_key_permission_waiting`）且不计入网关静默；窗口消失后立刻撤回提示并恢复正常 10 秒／20 秒时限。慢网关或要证书后线路断开（无系统窗口）均按原时限超时并照常计入网关无回应，无常驻轮询。

### 137.7 不用客户端证书时信任管理员添加的根证书（F-17）

- **现象与原因**：直连 openconnect 的 `--cafile` 原先只导出 `/System/Library/Keychains/SystemRootCertificates.keychain`，MDM 或管理员安装到 `/Library/Keychains/System.keychain` 的公司私有 CA 无法通过校验。
- **做法**：`Sources/Helper/SystemRoots.swift` 在 Apple 内置根证书之外，额外合并同时满足「位于 `/Library/Keychains/System.keychain`、是 CA 证书、在 `SecTrustSettingsDomain.admin` 中对无域名限制的 SSL 设为 `trustRoot`（或空设置数组）」的根证书，并遵循管理员 `deny`（含对内置根的拒绝）。绝不读取 `.user` 信任域，绝不关闭证书校验，并在 `System.keychain` 或 `Admin.plist` 变更时刷新缓存。

### 137.8 登录等回答时保留仍通的原连接，不因出现更好网络重发确认（OWN-TUN-28）

- **现象与原因**：来宾实测 `OWN-TUN-28` 发现，等手机确认期间插上另一台路由器的网线后，网关收到了两次确认请求（用户得在手机上点两次）。原因是 `CertificateRelay` 的 `betterPathUpdateHandler` 不分阶段、也不看原连接是否仍通，只要系统报告出现更好路径就在 3 秒后以 `another network took over` 断开连接，白白丢掉正在等网关回答的登录请求。
- **做法**：
  - 由 Rust 侧 `ac_relay_stream_in_tunnel`（`core/src/relay.rs` `Stream::in_tunnel`，以 `CONNECT /CSCOSSLC/tunnel` 收到 200 为界）判断该对连接是否已建好隧道。
  - **隧道建立之前**（包括等手机确认、等验证码）：收到 `betterPath == true` 时只要原连接仍 `viable`，就保留原连接继续等网关回答；只有原连接真的不通（`viable == false`）才断开，且此时已有更好路径可用时把等待时限从 8 秒缩短为 2 秒（无论 `betterPath` 与 `viable == false` 谁先到达），期间若恢复 `viable == true` 则取消断开。
  - **隧道建立之后**：保持原有行为不变（收到 `betterPath == true` 后 3 秒断开重连，由已固定路由和重连流程接管，§28.1、§134.2）。

### 137.9 验证级别

- Rust 单测：`login_cache::tests::forget_drops_only_unreachable_peer_and_remember_all_keeps_all_verified_peers`、`login_cache::tests::prepared_gateway_carries_all_verified_peers`、`relay::tests::stream_connect_opens_dtls_and_forwards_datagrams`（校验登录 `POST` 阶段 `in_tunnel()` 为 `false`、`CONNECT` 200 后为 `true`）、`oc_engine::challenge::tests::what_openconnect_will_ask_is_told_from_the_password_asked_again`、`oc_engine::hand_back::tests::key_permission_wait_preserves_session_and_resets_silent_clock`。
- 整环模拟与脚本级（真套接字、测试证书）：`scripts/login-gateway-test.sh`（F-14、F-08 多地址校验）、`scripts/session-test.sh`（`stale-gateway-cache-drops-dead-peer`、`credential-update-while-connected`）、`scripts/on-demand-test.sh`（F-09 App 侧热更新）、`scripts/relay-test.sh`（F-08 拒连/重置切址、F-11 过期停下、F-15 签发者与主体记忆及删证重选、F-16 放宽握手时限与界面提示，以及 §137.8 经可注入路径事件验证的三种情形：登录等回答时出现更好路径且原连接仍通不断开并送达回答、出现更好路径且原连接不通在两种事件顺序下均尽快断开、隧道已建立时出现更好路径保持 3 秒断开；去掉修复后第一条必败）、`scripts/system-roots-test.sh`（F-17 策略筛选与真 openconnect 对私有 CA 网关正反对照）。已登记为 `OWN-25`～`OWN-29`。
- 签名来宾实测（macOS 27.3.1，2026-12-29）：`OWN-TUN-28`、`OWN-03`、`OFF-01`、`OWN-TUN-30` 均已通过。真实钥匙串私钥授权弹窗下的 F-16、真实 `/Library/Keychains/System.keychain` 管理员信任导入后的 F-17，以及真实网关换址与续证仍需真机实测（I34、I43）。

## 一百三十八、提前排查：DNS、防火墙与局域网共存（2026-12-29）

本节对应 `spec/foresight.md` 中的 F-18 到 F-25，收拢防火墙外部关闭、DNS 上游异常与旁路、酒店门户拦截、本机虚拟机网段、局域网网段重合和 `/32` 路由器。

### 138.1 系统防火墙被外部程序关闭（F-18）

- **现象与原因**：别的程序执行 `pfctl -d` 后，我们缓存的启用凭据已失效；后续装规则跳过 `-E` 把规则装进关闭的防火墙，断线时漏网，登录前核验也一直卡在「系统防火墙状态未确认，已停止登录」。
- **做法**：`core/src/network_guard.rs` 每次复核或复用凭据前先读 `pfctl -s info`，发现未启用就丢掉旧凭据重新 `-E`，装完后再核对防火墙处于开启状态且本锚点存在有效规则；在引擎现有的 60 秒例行核对里顺带调用 `Guard::audit_pf`，不新增计时器，只启用和管理我们自己的锚点，不动别人的规则。

### 138.2 第一台 DNS 返回 SERVFAIL 或 REFUSED（F-19）

- **现象与原因**：本地与隧道 DNS 转发器收到任意结构合法的应答就立刻返回，第一台上游答 SERVFAIL 或 REFUSED 时不会继续问第二台。
- **做法**：`core/src/dns_forwarder/upstream.rs` 统一仅把 NOERROR（0）和 NXDOMAIN（3）视为最终应答（与 `rule_dns.rs` 一致）；其余错误码继续问下一台，所有上游都失败时把最初收到的错误应答还给程序。

### 138.3 只开代理时不适合接管域名解析（F-20）

- **现象与原因**：物理网卡没有可用 IPv4 DNS（仅 IPv6）、系统 DNS 指向本机回环（如本机 DNS 程序），或默认路由在别的 VPN 的 `utun` 上时，只开代理仍登记 `127.0.0.1` 接管全机解析，导致网站无法解析或绕过别的 VPN 解析；但若出口保护有生效中的规则，撤掉 DNS 和代理网卡会让受保护网站经直连或别的 VPN 漏出，违反故障关闭。
- **做法**：在 `core/src/proxy_only.rs` 写一处统一判定 `check_dns_takeover`（返回 `TakeoverIssue`）。
  - 出口保护没有生效规则时，进入暂停态：不登记（运行中则撤掉）自己的 DNS、停转发器与代理网卡，在面板和体检说明原因，由现有 `PhysicalNetworkChanges` 监听在条件恢复后自动恢复。
  - 出口保护有生效规则时，保持故障关闭：不撤 DNS、不撤代理网卡，受保护网站继续按原规则由转发器分配假地址并经出口保护闸门拦截（无可用 IPv4 DNS 或回环 DNS 时清空上游避免自环，别的 VPN 接管时保留非回环 IPv4 上游并加提示），并在面板和体检说明当前状况与退出方式（换网、改回 DNS 或先关掉出口保护）。
  - 暂停期间打开出口保护立即切入上述拦截态；拦截态下关掉出口保护立即转回暂停态。

### 138.4 系统不向本机转发器查域名（F-21）

- **现象与原因**：加密 DNS 描述文件、iCloud 专用代理或别的 VPN 接管解析后，系统根本不来问 `127.0.0.1:53`，代理和分流规则静默失效。
- **做法**：`core/src/dns_forwarder/self_probe.rs` 在接管系统 DNS 和换网后，用一次性短线程（`Condvar` 等待，无轮询、停止或换代立即退出）通过系统解析器在约 10 秒内分 6 次（0.25 s、1 s、2 s、4 s、6 s、10 s）查询随机 `ac-probe-<16hex>.example.com` 域名。之所以避开 `.invalid`，是因为 RFC 6761 §6.4 允许解析器本地直接返回 NXDOMAIN 而不发查询（Apple 开源 `mDNSResponder-2881.120.11` 的 `mDNSCore/mDNS.c` `AnswerNewQuestion` / `mDNS_StartQuery_internal` 已按 RFC 6761 §6.3 本地拦截 `localhost.`，且新版 `mDNSMacOSX/` 未开源），而 RFC 6761 §6.5 规定 `example.com` 必须按普通域名解析；同时本机转发器在规则匹配与上游查询之前拦截该随机名并直接回本地 NXDOMAIN，绝不发往任何上游、不记失败。任一次探测或任意普通系统查询到达即算正常；全部超时未到时在面板和体检提示代理和分流规则未生效及可能原因，不改别人的设置。

### 138.5 酒店、机场的网页登录门户（F-22）

- **现象与原因**：断线保护拦网时门户登录页打不开，旧版只报连不上网关或网关证书校验失败，而 §十三 和 `UI-DESIGN.md` 曾误写为已实现单域临时放行。
- **做法**：在 `core/src/route_health.rs` 与 `oc_engine` 中，当网关连不上或证书校验失败且路由器正常时，发一次绑定物理网卡的明文 HTTP 探测判断 511 / 重定向 / 跳转特征（对路由器自身仅认明确门户特征以防家用路由器管理页误报）。命中时提示「这个 Wi-Fi 要先在网页上登录：点「恢复直连」，登录后再连接」，不自动放行、不放松防火墙，并同步更正 §十三 和 `UI-DESIGN.md`。

### 138.6 Cisco 连着时访问本机虚拟机与容器，统一物理网卡规则（F-23）

- **现象与原因**：App 里有三处只认 `en*` 网卡，未统一走 `core/src/physical_path.rs`；同时本机无路由器的虚拟机、容器私网（`bridge*`、`vmenet*`、`vmnet*`）在连接 Cisco 时被防火墙拦截。
- **做法**：App 三处（`ListRules.swift`、`NetworkFacts.swift`、`CertificateRelay.swift`）全部收拢到 `PhysicalNetwork` / `core/src/physical_path.rs`；在 Rust 中收集无路由器的本机虚拟私网，仅在「本地局域网直连」打开且已连接时放行，掉线拦网期间保持 §25.3 现状。

### 138.7 所在局域网与公司内网网段重合（F-24）

- **现象与原因**：所在局域网与公司内网网段重合时，系统直连路由优先于隧道默认路由，部分内网站点静默打不开。
- **做法**：转发器缓存本机已连接局域网网段；当走 VPN 的域名解析结果落入本机所在网段时，在面板和体检说明网段重合，不改路由。

### 138.8 路由器不在网卡自身网段（/32）（F-25）

- **现象与原因**：`/32` 链路或 NAT64 环境下，系统配置给出的路由器不在网卡自己的子网内，原逻辑把所有来源都做子网包含过滤导致拒绝可用路由器。
- **做法**：`core/src/route_owner.rs` 对系统配置（configd）明确给出的路由器只检查对应网卡在线，不再要求在本网段；子网包含过滤只保留给从路由表和台账推断的来源。

### 138.9 验证级别

- 单测（Rust 核心，去掉修复均确认失败）：`disabled_pf_drops_stale_token_reenables_and_verifies_rules`、`minute_audit_re_enables_pf_disabled_outside_engine`、`servfail_or_refused_primary_falls_through_and_keeps_first_error_when_all_fail`、`proxy_only_pauses_without_usable_ipv4_dns_or_with_loopback_or_other_vpn`、`proxy_only_keeps_active_egress_closed_across_network_and_toggle_transitions`、`default_probe_schedule_spans_about_ten_seconds_with_multiple_attempts`、`probe_detects_bypassed_system_resolver_and_clears_when_reached`、`captive_portal_detector_recognises_redirects_and_511_without_flagging_normal_responses`、`captive_portal_is_reported_without_opening_pf_on_cert_rejection_or_unreachable_gateway`、`routerless_local_vm_private_networks_are_collected_and_routed_or_public_excluded`、`vm_networks_are_allowed_only_while_connected_with_local_lan_on`、`vpn_name_resolving_into_attached_lan_reports_overlap_notice_without_routing`、`configured_router_outside_a_slash32_subnet_is_accepted_while_table_and_ledger_keep_subnet_filter`。
- 登记回归用例：`DROP-20`、`DROP-21`、`DNS-30`～`DNS-33`、`LAN-10`、`LAN-11`（`spec/vm-tests/cases.toml`）。
- 真实系统交互（真实 `pfctl -d`、真实加密 DNS 描述文件、真实酒店门户、真实虚拟机网桥、真实 `/32` 运营商链路）：需虚拟机或真机实测。

## 一百三十九、提前排查第五批：出口保护、规则更新、换网切断与设置防清空（2026-12-29）

对应 `spec/foresight.md` 的 F-26 到 F-30。

### 139.1 清单更新或改无关规则不误断长连接（F-26）

- **现象与原因**：规则更新或清单自动更新触发重查时，代理转发器调用 `Routing::target(ip)` 重新检查已有连接：自定义 DNS 应答超过 30 分钟过期，或同域名解析到新的 CDN 地址导致 `dial_target()` 变化，都会把正在用的长连接切断。出口保护在规则或清单变化时对全部受保护连接按整批「保护改变」切断，不区分具体哪条规则有变动。
- **做法**：
  - 代理转发器改用 `Routing::target_for_existing`（`core/src/split_proxy/reroute_eval.rs`）：对已建立连接只比较域名/目标、命中代理与自定义 DNS 策略本身是否变化，不再因为缓存应答过期或 CDN 地址轮换切断连接；DNS 策略本身改变、改走别的代理或移出代理时仍立即切断。
  - 出口保护引入按规则的 `EgressRuleStamp` 与 `ProtectionDiff`（`core/src/egress_control/rule_diff.rs`），代理转发器按连接打开时的规则印记逐条比较，隧道内连接在 `reroute::request_protection` 中按 `ProtectionDiff` 筛选，只切断新增受保护或规则策略（允许国家、无法核实策略、自定义 DNS、本地策略）真有变化的连接；共用 CDN 地址无法唯一归属时仍按故障关闭切断。

### 139.2 清理过期的「出口不对」记录（F-27）

- **现象与原因**：出口保护的失败记录按「网站 + 地址 + 线路」保存，换网时只清缓存未清本地线路记录；代理被停用、删除或替换时未清该代理的失败记录；经代理的命名网站若 CDN 换地址，恢复探测也清不掉旧地址记录，导致规则长期显示已拦截并在「有异常就拦」下误拦同规则里查不到出口的网站。
- **做法**：换网调用 `Controller::invalidate` 时清理 `EgressPath::Local` 失败记录并结算状态；系统睡眠唤醒（`Event::Woke`）同样调用 `egress_invalidate`（§66.6）；代理表变化或清空时经 `RelayGate::reconcile_proxies` 按 `path_epochs` 仅清理和作废已变更或消失的 `EgressPath::Proxy(n)` 失败记录、缓存与在途探测，不再全局 `retire_checks()` 误丢 Cisco 在途闸门核验或其它未变路径；`RelayGate::invalidate_all` 同步向 `alwaysconnect-gate` 发送 `{"invalidate":true}`；经代理的域名记录在匹配失败条目时忽略目标 IP。`Unverified::Block` 与活跃线路的异常记录仍严格故障关闭。`EgressProbe` 探测失败时向 `helper.log` 写一条脱敏且限频（每 5 秒最多 1 条）的失败阶段与数值错误码日志，便于定位隧道内探测异常。

### 139.3 只开代理插网线不切断仍在网的 Wi-Fi 连接（F-28）

- **现象与原因**：只开代理（无 VPN 隧道）时，Wi-Fi 保持在线的情况下插入网线，系统默认路由切到网线；`reroute::decide` 把所有所在网卡与当前默认路由网卡不同的连接都判为 `Cut::Road` 切断。
- **做法**：`reroute::decide_with_router` 核对连接所在物理网卡是否仍在系统配置中保有路由器（`physical_path::services`）。无隧道且原物理网卡仍有地址与路由器、目标也未落入代理接口时，不按 `Cut::Road` 切断；原网卡失去路由器、或目标命中代理规则/进入 VPN 隧道时仍立即切断。

### 139.4 读不懂设置先原样备份、不覆盖并尽量保留（F-29）

- **现象与原因**：`ProfileStore.loadAppSettings` 遇到任意一个字段无法解码（如降级后遇到新版枚举值，或手工改坏 JSON）即返回默认 `AppSettings()`，随后启动迁移立刻把默认值写回覆盖原设置。
- **做法**：`ProfileStore` 解码失败时先把原始字节原样另存至 `appSettingsBackup` 键和 0600 权限的 `~/Library/Application Support/AlwaysConnect/settings-backup.json`，启动迁移（`migrateSplitList`、`retireCiscoConnection`）与自动 Cisco 同步（`syncWithCisco(force: false)`）一律禁止覆盖原键；同时逐字段抢救可读设置（未知 `EgressProtection.Unverified` 枚举按故障关闭回落为 `.block`），并通过系统通知和面板橙色提示告知用户。用户经设置窗口、命令行或配置导入主动修改并保存时，先确认原始数据已原样备份成功（含 0600 文件），再以抢救出的设置为基础正常落盘并清除提示；若备份失败（如磁盘满）则拒绝覆盖并明确提示未保存。`Profile` 采用同类机制（备份至 `profileBackup` 与 0600 权限的 `profile-backup.json`）。备份文件已纳入 `scripts/uninstall.sh` 与 `scripts/uninstall-test.sh`。

### 139.5 经代理上游开启 TCP 保活并重置失活本端连接（F-30）

- **现象与原因**：代理虚拟网卡在本机终结 TCP，程序自己的保活只到本机内核；转发器连向代理的上游套接字未设 TCP 保活，中间设备静默丢弃或换网后本端地址消失时，`splice()` 无限阻塞。
- **做法**：为上游 TCP 套接字与 SOCKS5 UDP 控制连接统一开启 TCP 保活（空闲 60 秒、间隔 10 秒、重试 5 次，`core/src/split_proxy/protocol.rs`）；换网时经 `Listener::reset_dead_upstreams` 检查所有非回环上游本端地址，本端地址已不在本机接口上的连接立即重置，促使应用立刻重连。

### 139.6 验证级别

- 核心单测（本机）：`f26_existing_stream_survives_dns_ip_rotation_and_pin_expiry_but_cuts_on_policy_change`、`f26_egress_reroute_cuts_only_streams_whose_protection_rule_changed`、`f26_per_rule_protection_diff_cuts_only_changed_or_newly_protected_tunnel_sockets`、`f27_network_change_clears_local_failures_and_proxy_failures_ignore_target_ip`、`f27_unverified_block_still_fails_closed_after_clearing_stale_failures`、`f27_disabling_deleting_or_replacing_a_proxy_clears_its_stale_egress_failure`、`reconcile_proxies_does_not_drop_inflight_cisco_gate_check`、`reconcile_proxies_discards_stale_inflight_proxy_probe_via_path_epoch`、`reverification_matrix_across_all_invalidating_and_preserving_changes`、`system_wake_invalidates_egress_gate_verdicts`、`multi_segment_probe_hello_passes_while_protected_client_hello_waits`、`f28_proxy_only_cable_plug_keeps_wifi_connections_while_wifi_still_has_router`、`f30_upstream_proxy_connections_enable_tcp_keepalive`、`f30_dead_local_address_resets_idle_proxied_streams_immediately`。
- 脚本级断言（本机）：`scripts/settings-recovery-test.sh`（独立测试 suite 与临时备份文件，覆盖未知 DNS 回落枚举、未知出口未核实策略故障关闭、损坏 JSON、损坏 Profile 与正常读写）、`scripts/uninstall-test.sh`。
- 端到端回归与签名来宾实测（macOS 27.3.1，2026-12-29）：`spec/vm-tests/cases.toml` 已登记 `IMM-10`–`IMM-12`、`EGR-30`–`EGR-31`、`CFG-20`、`PRX-40`；签名来宾中 `DNS-08`、`OWN-TUN-24`、`DNS-21` 以及全部现有 `EGR-*`、`DNS-*` 均通过。真实双网卡保活/换网与中间路由静默丢包效果需真机复验。

## 一百四十、提前排查：系统状态（后台项关闭、合盖兜底、磁盘满、多用户与移动 App）（2026-12-29）

对应 `spec/foresight.md` 中的 F-31 到 F-35，处理五类打破「后台服务总能重启、时钟总在走、磁盘有空间、单用户、App 不移动」默认前提的系统状态变化。

### 140.1 系统设置里关掉后台项目（F-31）

- **现象与原因**：用户在系统设置的「登录项与扩展」里关掉 AlwaysConnect 的后台项目后，launchd 向后台服务发 `SIGTERM`；原 `shutdown()` 只停 openconnect 和代理，不释放 pf 锚点和路由，两分钟宽限时钟也只活在已退出的进程里，导致整机断网；App 重试后放弃并把状态报成「后台服务未运行」，点「安装后台服务」又反复在 `dev-helper.sh` 里重试 `launchctl bootstrap` 10 次并抛出原始错误；退出 App 时服务 5 秒无回应却仍直接退出，留下封网状态。
- **做法**：
  - 后台服务收到 `SIGTERM` 时经 Rust 的 `ac_service_update_pending` 校验 `service-update.pending`（属主私有常规文件、120 秒内新鲜）。更新自己时保留原交接行为（保持封网、SIGHUP 不登出）；非更新时按退出处理（`HelperDaemon+Shutdown.swift`），立即释放 pf 并恢复路由与 DNS。崩溃（SIGKILL/异常退出）不走 `SIGTERM`，仍保留 2 分钟宽限与故障关闭。
  - `dev-helper.sh` 的 `start_service` 在重试 `bootstrap` 前先查 `launchctl print-disabled system`，发现已被禁用立即带 `SERVICE_DISABLED_IN_LOGIN_ITEMS` 退出；App（`HelperAvailability` + `HelperInstaller`）识别「已安装但系统不让启动」或对应 launchctl 错误，面板改为说明「后台服务已在系统设置的「登录项与扩展」中被关闭，系统不让启动」并提供「打开登录项设置」（调用 `SMAppService.openSystemSettingsLoginItems()`），不再展示原始 launchctl 报错。
  - 退出 App 时若网络仍被拦截且后台服务 5 秒无回应（`QuitRecovery`），不再静默退出，而是恢复菜单栏图标并弹出提示，提供「强制恢复网络并退出」（走 `recover.force`）、「取消退出」和「仍然退出」。`applicationShouldTerminate:` 入口同步读取 `kAEQuitReason`（`shut`/`rest`/`logo`/`rlgo`）并结合 `willPowerOffNotification`、`UpdateChecker.shared.installing` 以及命令行 `app.quit` / 卸载的非交互标记，确保系统关机、重启、注销、App 内更新与命令行退出不弹窗、不阻塞。

### 140.2 `alwaysconnect run` 期间合盖（F-32）

- **现象与原因**：`run.rs` 的测试超时用 `Instant`（macOS 上不含睡眠），而根进程 `network_fallback.rs` 仅按墙钟 `libc::time` 判定租约截止。合盖超过租约时长后，唤醒瞬间（含暗唤醒）墙钟已过截止，兜底进程在 Wi-Fi/隧道恢复前连探两次失败并执行 `reset-network.sh`，强杀 App 并断开 VPN。
- **做法**：`network_fallback.rs` 同时读取 `CLOCK_REALTIME`、`CLOCK_MONOTONIC`（macOS 含睡眠连续时钟）和 `CLOCK_UPTIME_RAW`（不含睡眠的清醒运行时间），`deadline.json` 保留原墙钟 `deadline` 字段并补充 `uptime_deadline` 与 `sleep_base`。租约到期按清醒时间判定；若墙钟前进量超出睡眠增量（未睡眠而系统时钟被往前拨），仍按原逻辑触发在线复核并清记录，保持 FB-07 行为不变。检测到睡眠唤醒后（`continuous - uptime` 跳升 >= 5 秒），若租约到期，先等待物理网卡经 `physical_path` 恢复并稳定 15 秒（最多等 45 秒，且期间 `disarm` 仍由 `kqueue` 立即唤醒退出），再探测决定是否恢复直连。

### 140.3 磁盘满（F-33）

- **现象与原因**：每次登录都原子重写未变化的 `alwaysconnect-vpnc.sh` 且在临时目录生成临时证书，磁盘满时直接失败并报「生成本地临时证书失败」或「后台服务没有接受连接请求」；「恢复网络」和「强制恢复网络」都要先把 62 MB 的 App 复制到 `/private/tmp` 再校验，磁盘满时两个恢复入口全部失效。
- **做法**：
  - `VpncScript.install` 先用 `O_NOFOLLOW` + `fstat` 核对已有脚本（常规文件、属主一致、权限 0700、字节完全一致），匹配时直接复用、零写入；`RelayClientIdentity.ensure` 目录与密钥权限已就绪时也不做多余属性写操作。
  - `RootBootstrap.recoverScript`（供 `NetworkReset` 与 `HelperInstaller.forceRecover` 共用）优先校验并使用已装好的 root 私有 `/Library/Application Support/AlwaysConnect/network-fallback/reset-network.sh`：逐级确认父目录与脚本均非符号链接、属主 root、权限 `mode & 077 == 0`，并用 `codesign --verify --strict -R='certificate leaf = H"..."'` 校验 `/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper` 与当前 App 同证书，校验通过即直接执行、零临时拷贝；未安装或未通过校验时才回落到原有的整包拷贝验签路径。提权边界不放松。
  - `CertificateRelay.makeListenerIdentity` 捕获 `NSFileWriteOutOfSpaceError`、`ENOSPC`、openssl `No space left on device` 及卷余量不足，归类为 `RelayError.diskFull` 并明示「磁盘空间不足，无法启动登录，请清理磁盘后再试」。

### 140.4 第二个用户也开着 App（F-34）

- **现象与原因**：快速切换用户时，`ClientUIDPolicy` 拒绝第二个登录用户的 XPC 连接，App 误把拒绝当成「后台服务未运行」并展示「安装后台服务」按钮；第二个用户输入管理员密码重装会直接停掉第一个用户的隧道。另一方面，后台服务卡死（如被 `SIGSTOP` 或应答超时）或崩溃重启时，`launchctl print` 仍显示服务在运行，若仅凭「已安装且在运行」就判成另一账号占用，会把单用户困死且隐藏安装入口。
- **做法**：仅当同时满足两项正面证据时，`HelperAvailability.classifyUnavailable` 才判为「另一个账号正在使用」：
  1. XPC 连接被**立即拒绝**（触发 `invalidationHandler`，而非应答超时或崩溃后的 `interruptionHandler`）；且
  2. 通过只读 `sysctl(KERN_PROC_ALL)` + `proc_pidpath` 查到本机确有**另一个非 root 用户**的 `AlwaysConnect` App 进程在运行（不做轮询）。
  满足时，面板改为提示「另一个账号正在使用后台服务，请先在那个账号退出 AlwaysConnect，再回到这里操作。」并隐藏安装按钮，`HelperClient.installHelper` 共用同一判断拒绝安装；缺少任一证据（如服务卡住超时、崩溃重启或并无另一用户的 App 进程）则仍按未运行/无响应处理，保留恢复、强制恢复与安装入口。

### 140.5 运行中移动或改名 App（F-35）

- **现象与原因**：运行中在访达移动或改名 App 后，`Bundle.main` 仍指向旧路径，`SettingsProcess` 静默启动失败、`AppIdentity.leafRequirement` 与 `bundledHelperPath` 重算失败导致误报「请更新后台服务」且恢复入口失效。
- **做法**：App 启动时经 `HelperInstaller.warmLaunchCaches()` 预先缓存自身签名叶证书要求（`AppIdentity.leafRequirement` 改为 `static let`）与内置 Helper 哈希；面板打开、启动设置进程、发起连接或安装时通过 `HelperAvailability.isBundlePresent` 检查原路径是否存在，缺失时明确提示「AlwaysConnect 已被移动或改名，请退出后从新位置重新打开」。恢复网络走 140.3 的 root 私有已装恢复脚本，并在 `AdminScript` 子进程无法启动时回落到进程内授权执行，移动或改名后仍可恢复网络。

### 140.6 验证级别

- Rust 单测：`network_snapshot::tests::service_update_pending_requires_fresh_owner_private_regular_file`；`network_fallback::tests::{sleep_longer_than_lease_does_not_expire_or_reset_on_wake, expiry_after_wake_waits_for_physical_network_settle_before_probing, expiry_after_wake_still_recovers_if_physical_network_never_returns, forward_wall_clock_jump_without_sleep_still_expires_like_fb07}`。
- 脚本与整环模拟（本机）：`scripts/session-test.sh`（`sigterm-releases-network`、`sigterm-update-keeps-hold`、`update-after-disconnect`）、`scripts/service-swap-test.sh`（禁用后台服务快速失败）、`scripts/helper-installer-test.sh`（登录项禁用、launchctl 错误归类、另一账号占用、移动 App 检测）、`scripts/privileged-bundle-test.sh`（root 私有恢复快路径顺序与语法、只读目录下 `VpncScript` 零写入复用与篡改拒绝、`CertificateRelay` 磁盘满分类）。均已确认去掉修复后会失败。
- 需签名来宾或真机验证：系统设置里真实切换「登录项与扩展」开关后的 `launchctl` 实际返回码、真实合盖唤醒、真实占满卷后的全流程、双用户快速切换、访达拖拽改名运行中 App（见 `SVC-20`、`SVC-21`、`SVC-22`、`RUN-20`、`RCV-10`）。

## 一百四十一、提前排查 F-01～F-06 的来宾用例与随机组合演练（2026-12-29）

### 141.1 现象与原因

§135 修复了 F-01～F-06 后，来宾自动化还缺少双路由器双网卡、原路由器停转、只开代理切网与 80 条并发长连接、失效系统代理这些端到端回归用例；同时 `second-interface` 原只支持同一台路由器，且 `OWN-TUN-25` 的 `login-card` 仍按旧版登录规则绑定第二块网卡名来匹配，在 §135.1 取消登录网关规则绑网卡后会误报。另外单条用例只能覆盖事先想到的路径，需要一套按种子可复现的随机组合演练。

### 141.2 做法

- **注入扩展（`scripts/vm-tests/faults.rb`）**：`second-interface` 支持可选参数 `mode`（`same` / `other-router`）、`dns` 和 `rank`（`primary` / `secondary`）。`other-router` 模式在不给宿主机加网卡的前提下，在用户态网络上给 `bridge1` 划出 `/25` 独立子网（`192.168.127.128/25`）并指向 gvproxy 的第二台路由器（`192.168.127.253`），与 `en0`（`192.168.127.1`）分走两张网卡；无论 `same` 还是 `other-router` 模式，`bridge1` 未显式指定 DNS 时一律剔除 `en0` 本机地址（回落到 `target_router`），防止 `IP_BOUND_IF=bridge1` 向 `en0` 本机发包导致作用域路由不通或触发 `DHCP DECLINE`；提升 `ServiceOrder` 后重新查询 `ethernet_service` 并轮询 8 秒以兼容前序 `link-down` 后 `configd` 替换临时服务键；若指定的自定义 DNS（如 `PRX-26` 的 `192.0.2.54`）原挂在 `en0` 上，注入期间自动把该 `/32` 别名挪到 `bridge1` 并在撤销时迁回（否则转发器 `IP_BOUND_IF=bridge1` 的作用域路由无法命中 `en0` 别名）；因 `192.168.127.253` 只回 ARP 与转发流量、不回 ICMP Echo，无拦网规则时先清掉 `en0` 旧 ARP 以确保 `bridge1` 主动发出带自身地址与 MAC 的 ARP 请求（同时刷新 gvproxy 邻居表），再校验 ICMP/ARP 解析，并在默认路由不在 VPN `utun` 上时追加 `https_probe --interface bridge1`（VPN 隧道接管默认路由且关断线保护时系统 DNS 走隧道，L2/L3 仍由 ICMP/ARP 核验）。另增 `first-router-dead`（在 `com.apple/150.VMTestRouterDead` 只拦截 `en0` 发往网关的包，保留 SSH 与 `bridge1`）与 `system-proxy`（将系统 HTTP/HTTPS 代理指向本机无人监听端口并自动回滚）。`fixtures.rb` 启动代理夹具时将 `RLIMIT_NOFILE` 提至 4096 并输出 `pid` 与上限，避免 80 并发长连接触及 Ruby 夹具默认 256 FD 上限。
- **`OWN-TUN-25` 登录校验更新**：`login-card-N` 改为核对 §135.1 的不绑网卡放行规则（或放行第二块网卡）的放行计数，并在 `bridge1` 上抓包确认发往网关的 TCP 包实际从第二块网卡发出且未被拦截。
- **测试模拟网关直连宿主机回环（消除 `com.apple/100.VMTestGateway`）**：原先 `mock_cstp_gateway.py` 跑在来宾里，经宿主机回环中转与 SSH 转发绕回来宾 `en0:22 -> 192.168.127.1`，关局域网或切到第二张网时会切断 SSH 返回包，不得不在 `com.apple/100.VMTestGateway` 放一条先于 `300.AlwaysConnect` 的 `pass out quick`；一旦触发受保护登录，`pf_verify::verify_rule_chain`（§94.2）就会按设计报「防火墙调用顺序未确认，已停止登录」。现改为由 `host.py`（`cstp_host_gateway`）直接在宿主机 `127.0.0.1:0` 启动 `mock_cstp_gateway.py`（通过 VirtioFS 共用 `output/<case>/cstp` 控制目录），来宾经 gvproxy NAT 直接访问配置的网关 `192.168.127.254:<port>`——完全落在产品登录规则与隧道规则已放行的网关目的地上，不再经过 `en0:22` 也不再安装 `com.apple/100.VMTestGateway`，彻底消除与 `verify_rule_chain` 的冲突且不掩盖任何抓包泄漏（反而去掉了唯一一条非产品放行规则）。因 macOS VirtioFS 对宿主机就地追加的 `events.jsonl` 会缓存约 1 秒的文件大小与内容（导致 `DNS-08`、`DNS-21`、`OWN-TUN-24` 在 HTTPS 请求成功返回后立即读事件漏看 `exit-trace`/`exit-business`），`mock_cstp_gateway.py` 新增快照响应线程，来宾 `own_tun_events` 通过全新一次性文件名 `events-sync-<nonce>.req/.jsonl` 读取宿主机内存中的实时事件并在读后清理，绕开 VirtioFS 文件缓存。
- **F-01～F-06 来宾回归用例（`scripts/vm-tests/cases_foresight.rb`）**：登记 `OWN-TUN-28`（等手机确认期间接入另一网段另一路由器）、`OWN-TUN-29`（单网停转不换、双网停转自动切回且断线保护不漏）、`PRX-26`（只开代理切第二张网且首网 DNS 停答）、`PRX-27`（托管代理持长连接直接切网卡 15 秒恢复）、`PRX-28`（80 条并发长连接下普通域名照常解析且后台 CPU 不打满，记录应答码与夹具/后台 FD 计数）、`OWN-TUN-30`（记录连接前后 `scutil --proxy`，连着 Cisco 60 秒不断开、网站能打开且全局代理未生效时不误报；未连接、只开分流代理时系统代理实际生效，体检与面板说明代理没在运行）。7 条新用例失败时均保留已观测内容并附带连接状态、`waiting`、`last_error`、网关事件计数、转接日志与后台服务日志尾部及 IPv4 路由表（同时加固 `own_tun_failure_evidence` 逐项容错，避免缺少 `relay.log` 时清空现场）。
- **随机组合演练 `CHAOS-01`（`scripts/vm-tests/cases_chaos.rb`、`chaos_cases.py`）**：纯确定性 `chaos_plan(seed, count:, max_steps:, skip_steps:)` 按种子排列 16 种网络/进程/开关动作（含 `first_router_dead` 仅在双异路由器时触发，以及 8 秒 `link_down`/`link_up`），复用现有注入与检查；初始出口保护规则按 `enabled: false` 预置；每步捕获超时异常（`step_completes`）并检验五条不变量（`status` ≤ 1s、`converges` 预期已连接时 45 秒内必须收敛回 `connected` 且隧道 DNS 与站点均通不漏判卡在 `reconnecting`/`holding`、该通则通该拦则拦——代理启用后 `toggle_proxy` 等常规动作限 2 秒内生效以贴合 §93.1 的 1 秒合并刷新，仅 `restart_helper` 保留 15 秒上限覆盖 App 重启恢复，且每步记录实际 `proxy_wait_seconds` 与 `converge_trace`、无路由循环改写、断开 ≤ 5s 恢复直连）；断开或关断线保护期间的 `restart_helper` 走 `restart-helper-any-*` 观察器请求不强求存在拦网规则；单次限 8 分钟内，支持 `--chaos-seed`、`--chaos-steps N` 与 `--chaos-skip 3,5`（及同名环境变量）指定种子、前缀重放与跳步最小化，失败写出 `chaos-failure.json` 含种子、完整序列、首条被打破的不变量、网关事件计数、转接日志最后 25 行、后台服务日志最后 40 行、路由表与重放命令。当 `status` 超过 1 秒时，立即记录来宾 `/usr/bin/true` 耗时（区分整机慢与程序慢），并通过 root 观察器并行对后台服务与 App 各抓一次 1 秒 `sample` 及当时子进程列表写入失败记录；关掉断线保护后 `holding` 与防火墙规则出现瞬时不一致时隔 1.5 秒复核一次，仍不一致才判失败；收尾清理按 `split.proxy` 开关状态关闭代理。
- **全量回归暴露的测试脚本加固（`mock_cstp_gateway.py`、`cases_connected.rb`、`cases_quality.rb`、`quality_ui_cases.py`、`sharing_cases.py`）**：
  - `mock_cstp_gateway.py` 在 `serve-doh` 与 `serve-web` 同时开启时合并两张域名表，避免 `OWN-TUN-24` 等开启 `serve-doh` 后无法解析 `www.gstatic.com` 导致 App 误报 `no site answers`；`OWN-TUN-24` 改为在 `vm_egress_set_rules` 之前读取 `connected` 基线（避免重连发生在采样前导致空等 60 秒）并断言出口保护重连后 `status.network == "ok"`。
  - `DROP-13` 在 App 崩溃后 `state` 已是 `disconnected` 但 `holding=true`，原 `cli('wait', '--until', 'disconnected')` 0.02 秒即返回并提前退出 `alwaysconnect run`，触发退出前 HTTPS 探活撞上防火墙清理并弹出 55 秒管理员授权框；改为 `cli('wait', '--until', 'direct', '--timeout', '18')` 并记录 `disconnect_wait_s`，同时放宽宿主侧结果等待上限至 55 秒。
  - `CFG-12` 不再按固定横向偏移点击「替换」旁的开关，改为按实际渲染像素位置（优先对齐上方已开启的蓝色开关，回落扫描右侧灰色开关轮廓）定位并连续两帧稳定后再点击。
- **首轮演练暴露的 AB-BA 死锁、状态查询阻塞与断开超长等待修复**：
  - **消除 DNS 转发器 AB-BA 死锁（`core/src/dns_forwarder.rs`、`self_probe.rs`）**：`Forwarder::advance_epoch` 原先持 `inner.settings.write()` 调用 `self_probe.reset()`（拿 `self_probe.state`），而 `ac-dns-self-probe` 后台线程持 `gate.state` 调用 `inner.current()`（拿 `inner.settings.read()`），换路由器与自检定时重合即永久死锁，导致 `ac-engine` 冻结、`getSplitStatus` 卡死（`status --json` 触发 3 秒 XPC 超时）及 `disconnect` 20 秒超时。现改为释放 `settings` 锁后再更新 `self_probe`，`self_probe` 也不再在持 `gate.state` 期间读 `settings`。
  - **全链路只读状态快照（`network_guard.rs`、`split_proxy/tunnel.rs`、`proxy_only.rs`、`HelperDaemon+ReadSnapshot.swift`、`ProxyOnlySession.swift`、`ControlStatus.swift`）**：`Guard::snapshot`、`Supervisor::published`、`ProxyOnly::StatusView` 与 `HelperSession.ReadSnapshot` 独立发布只读状态，8 个只读 XPC（`getStatus`、`getSessionInfo`、`getNetworkHeld`、`getOwnProtectionHeld`、`getEgressStatus`、`getSplitActivity`、`getSplitStatus`、`getStats`）不再排队等 `HelperSession.queue` 或慢 `pfctl`/探测；`ControlStatus` 里的附加刷新最多等 0.5 秒。
  - **断开路径全部限时与并发换网抢占（`child_io.rs`、`oc_engine/`、`direct_routes.rs`、`route_owner.rs`、`HelperDaemon.swift`、`HelperClient.swift`）**：`child_io::run_bounded` 为 `pfctl`（加载/读取 5 秒、卸载 2 秒）、`route`（2 秒）、`scutil`（2 秒）加硬超时并杀收超时子进程；`Engine::stop` 立即置 `stopping`、写 `manual-disconnect`、向存活子进程发 `SIGTERM`/`SIGHUP` 并启动独立 `ac-stop-kill` 线程在宽限期（隧道已建从 8 秒缩至 3 秒、未建 1 秒）后杀整个进程组（`-pid`）；`follow_network`/`refresh_network`/直连路由收敛等长阶段均检查 `is_stopping` 立即中止；`releaseEverythingLocked` 先 `stop()` 再 `supersedeOwnHolders()` 与 `release()`，防止并发换网重装 PF；`Supervisor::drop` 立即取消在途探测；`startEngine` 等待上限从 12 秒缩至 5 秒；App 收到 `.disconnected` 时立即停止 `retiringRelay` 释放本机转接端口。
  - **关掉断线保护立即清拦截状态（`HelperDaemon.swift`、`HelperClient+Connection.swift`）**：出口保护激活期间调用 `setDropProtection(false)` 时，先 `supersedeOwnHolders()` + `release()` 冲掉 PF 再触发 `restartForEgressChange()` 推 `.connecting`；`HelperClient.refreshHeld()` 去掉 `guard state == .disconnected` 限制，任何状态都刷新 `networkHeld`，避免面板和 `status` 卡在 `drop_protection.on=false` 且 `holding=true`。
- **宿主机侧只读连通监控与断网防误报（`scripts/vm-tests/host_connectivity.py`、`batch.py`、`regression_guest.py`、`host.py`、`regression.py`）**：批次运行器在宿主机侧每 5 秒对用例使用的 `https://example.org/` 做一次只读探测（不碰宿主机 App、不改任何设置），记录断网区间写入批次报告和 `regression.md`；用例失败时若前后 30 秒内宿主机断网，将该次尝试标为「环境：宿主机断网」并在恢复联网后自动重跑（最多 2 次），重跑通过记为 `pass`（不记 `flaky`），不计入产品失败。

### 141.3 验证级别

- Rust 单测与脚本/整环自测（本机，未启动虚拟机）：
  - Rust：`probe_and_upstream_updates_never_deadlock`、`status_reads_do_not_wait_for_slow_pfctl`、`snapshot_does_not_wait_while_supervisor_state_is_busy`、`status_view_does_not_wait_for_slow_network_update`、`run_bounded_kills_slow_child_within_limit`、`stop_aborts_inflight_network_change_and_signals_child_immediately`、`stop_kills_hung_child_process_group_within_four_seconds`。
  - Swift 整环与接线：`scripts/session-test.sh`（新增 `status-reads-never-wait-for-slow-pfctl`、`drop-protection-off-flushes-before-egress-restart`）、`scripts/on-demand-test.sh`（新增非断开态 `refreshHeld` 断言）。
  - 虚拟机框架脚本自测：`ruby -c`、`python3 scripts/test-cases-check.py`、`python3 scripts/feature-coverage-check.py`、`python3 scripts/arch-guard-check.py`、`python3 scripts/ffi-abi-check.py`、`scripts/vm-tests` 全套 Python 单测（含 `test_chaos_drill.py` 与 `test_host_connectivity.py`）。
- 签名来宾实测（macOS 27.3.1，2026-12-29～2026-12-30，宿主机网络前后一致、残留克隆 0）：
  - **发版前必要回归矩阵 97 条**：**96 条通过**（涵盖全部 `EGR-*`、`DNS-*` 含 `DNS-08`/`DNS-21`、全部 `OWN-TUN-01`～`OWN-TUN-30`、`PRX-07`/`20`/`21`/`26`/`27`/`28`、`TUN-07`～`09`、`FB-03`/`04`、`SVC-03`/`07`/`08`、`UNI-02`、`CSTART-01`、`PUB-07`/`08`、`RCV-01`、`UI-02`、`OFF-01`、`OWN-02`/`03`、`DROP-03`/`09`/`16`）；`DROP-01` 阻塞未验证（该用例专门验证 `auto_lan=on` 时防火墙拦截发往非局域网公网地址的 UDP 53 查询，受当前宿主机网络拦截公网 UDP 53 限制且无法在不放松断言的前提下改写，0.7.34 记为未验证）。
  - **随机组合演练 `CHAOS-01` 6 个种子历史与复测记录**（并非全部首轮即过，逐种子如实记录）：
    - `seed=20261229`：首轮即过（14/14 步，49.8s，路由改写 5 次），发版后全量回归再次一次通过（2/2）。
    - `seed=2026`：首轮即过（14/14 步，59.7s，路由改写 1 次；1/1）。
    - `seed=42`：先失败 8 次（step 6 两次因观察器要求断开态存在拦网规则、两次因后台服务重启后立即探测未等 App 2 秒重启恢复；step 12 四次因 `second-interface` 在前序 `link-down` 后未轮询 `en0` 恢复与同模式 DNS 夹具缺陷），修完测试脚本后通过（49.6s），收紧代理上限至 2 秒后单槽复测再次通过（48.8s；`toggle_proxy` 实际等待 `0.015s`，断开只开代理下 `restart_helper` 实际等待 `1.675s`）。
    - `seed=101`：先失败 3 次（step 12 两次因 `second-interface` 在隧道默认路由下误跑直连 HTTPS 探活；step 15 一次在 `alwaysconnect-test-cfa6d9c9e5` 出现最终断开 `12.885s`、`restored=false`），修复 `bridge1` 剔除 `en0` 本机 DNS（`2bf6b697`）后先过 1 次（70.3s），随后在收紧代理上限至 2 秒的脚本上连续单槽通过 5/5 次（69.4s–70.6s，全部 `attempts=1`）。受控复现对照（仅回退 `bridge_dns` 一行）首轮即在同一步复现 `bridge1` 拿到 `192.168.127.2`、最终断开 `12.907s` / `restored=false`，证实 12.9 秒失败仅由测试把 `bridge1` DNS 配成 `en0` 本机地址引起（`IP_BOUND_IF=bridge1` 作用域路由无法送达 `en0` 本机地址），非产品故障。另经 step 4 抓拍后台服务与转接日志证实：`seed=101` step 4 `toggle_proxy` 的 `proxy_wait_seconds` 仅 `0.018s–0.020s`；其 `converge_seconds=5.07s` 来自前一步 `switch_router` 用 `scutil` 覆盖 DHCP 网卡路由器后，本步建代理 `utun` 触发 `configd` 将 `en0` 恢复为 DHCP 路由器并引发 3 秒 `betterPathDelay` 隧道切换（`pair 4 -> pair 5`），首轮 4 秒 `curl` 撞上该切换后重探一次即通。
    - `seed=777`：先失败 2 次（step 1 开着断线保护切开代理后未等 §93.1 合并刷新即判失败），加限等待后通过（57.2s），收紧至 2 秒上限后单槽复测再次通过（57.1s，step 1 `toggle_proxy` 实际等待 `0.846s`）。
    - `seed=9999`：先失败 2 次（step 9 `second-interface` 在隧道默认路由下误跑直连 HTTPS 探活导致 `curl` 退出码 6），修完测试脚本后通过（52.2s）。
  - **发版后全量回归（241 条，双槽）及后续单槽定性**：初轮 235/241 通过（227 一次通过、8 条重试通过：其中 `IMM-04` 首轮 20 次写入全部成功但双槽竞争耗时 `5252ms` 超 5 秒 252ms，`DNS-12` 首轮未命中域 HTTPS 记录返回空，`PRX-10`/`PRX-11`/`PRX-16`/`UI-07` 为小屏 OCR/点击时序抖动，`PUB-04` 为公网实测 `one.one.one.one` TYPE65 记录实时变化，`SEC-05` 为 `reset-network` 短生命周期子进程在 `kill -STOP` 前已退出）；初轮未通过项经修复脚本与单槽复验后：`OWN-TUN-24` 连过 3/3（均 `network=ok`）、`DROP-13` 1/1 通过（`disconnect_wait_s=0.162s`，不再触发管理员授权框）、`CFG-12` 1/1 通过、`HY-02` 单槽 1/1 通过（停服 30 秒后 `123ms` 恢复，证实原双槽退出码 5 超时系资源竞争而非卡死）、`NQ-03` 单槽 1/1 通过；仅 `DROP-01` 因宿主机拦公网 UDP 53 仍未验证。

## 一百四十二、更新提示里显示新版本改了什么（2026-12-30，用户："补充一个 我觉得更新的界面上最好能简单提示出新版本的改动内容"、"跨多个版本更新怎么办"）

### 142.1 需求与原则
- 在菜单栏面板和设置 → 通用 → 关于 AlwaysConnect 的更新提示下方，简要列出新版本的改动标题，而不是整篇搬进界面；同时保持命令行 `app.update.check` 与界面一致，返回同一份结构化改动清单。
- 不新增网络请求、计时器或下载源：直接复用既有 GitHub releases 列表响应里每个版本自带的 `body` 字段。
- 外部内容按纯文本处理：解析、跨版本合并、净化与长度/条数/总量限制全部在 Rust `core/src/update_check.rs` 完成，Swift 只负责展示（并使用 `Text(verbatim:)` 杜绝富文本或链接渲染）。
- 取不到就不显示：发布说明为空、格式不符或刚发布还没写好时，界面与之前完全一致，不显示空行、报错或自动生成的英文 `What's Changed`。

### 142.2 解析、安全净化与跨版本合并（`core/src/update_check.rs`）
- **提取规则**：只解析第一个标题为「主要变化」或「亮点变化」的 Markdown 小节，遇到下一个标题行立即停止；在小节内只取顶层列表项（前导空格不超过 1 个、以 `- ` 或 `* ` 开头）开头 `**...**` 里的加粗标题，忽略其余正文和 `## What's Changed`。
- **净化与限界**：去掉 Markdown 链接/图片目标地址（仅留文字）、尖括号 URL 与 HTML 标签、反引号与强调标记、控制字符及双向文字控制符（Bidi override/isolate 与零宽字符），折叠空白并去掉尾冒号；单条展示上限 40 字符（超出加 `…`），单版最多计 20 条，设置页最多存 3 组、每组最多 5 条、总字符上限 800 字符。
- **跨版本范围**：更新仍是一步到最新版。汇总范围包含「当前版本之后、到目标版本为止」的所有非草稿正式版本（之前点过「跳过」的中间版本同样计入，因为其改动会一并安装）；预发布版本仅在目标本身是预发布、或范围内不存在对应正式版时才保留，避免同一批改动出现两遍。中间某个版本无可解析说明时直接略过该组，其余照常显示。
- **分页截断保护**：只有列表中存在任意非草稿版本 `<= 当前版本` 时才视为覆盖到当前版本；若列表未覆盖当前版本且包含多个新版或达到单页 20 条上限（`truncated = true`），绝不报假的版本总数或剩余项数，也不为此多发请求。
- **查看地址**：只跨一个版本时 `url` 仍指向该版本的 `/releases/tag/<tag>`；跨多个版本或列表截断时，由已校验 `https://github.com/` 开头的 `html_url` 推导出仓库发布列表页 `https://github.com/<owner>/<repo>/releases`（仍受前缀校验约束），面板「查看」与设置「打开发布页」统一使用该地址。

### 142.3 缓存、304 复用与界面呈现（`UpdateChecker.swift`、`UpdateViews.swift`、`ActionDispatcher.swift`）
- **偏好与兼容**：`updateFound` 扩展为 4 元素字符串数组 `[tag, url, prerelease, summaryJSON]`，仅保存已净化、有界的摘要（约 1–2 KB）；`reload()` 兼容旧版 3 元素格式，先经 Rust `ac_update_decide` 核验版本、跳过状态与地址前缀再恢复摘要。`etagContext` 带 `v2|` 前缀，升级过渡时自动刷新旧版无摘要的 ETag 缓存；列表未变返回 304 时从偏好恢复同一份清单，发布说明被编辑导致 ETag 变化时重新拉取并刷新。
- **面板（`UpdateBanner`）**：跨版本时先用一行小字写「包含 X～Y 共 N 个版本的改动」（截断时写「包含多个版本的改动」）；随后灰色小字最多列 3 条单行截断标题（先取最新版，不足 3 条往前补）；所有版本合计还有更多时末行写「另有 N 项，点「查看」看全部」（截断时写「更早的改动见发布页」）。开始下载后自动收起，给下载进度让位。面板中间区可滚动，小屏幕上不超出屏幕且不挤掉底部「恢复网络」；面板关闭即释放，常驻开销不变。
- **设置（`UpdateRows`）**：单版本最多列 5 条，超出时写「另有 N 项，点「更多 → 打开发布页」看全部」；跨版本按版本从新到旧分组，最多 3 组、每组最多 5 条，更早的写「更早的 N 个版本见发布页」（截断时写「更早的改动见发布页」）。
- **命令行（`app.update.check`）**：JSON 返回附带 `url`、`version_count`、`from_version`、`truncated`、`panel_items`、`panel_more`、`groups`、`older_versions`；非 `--json` 文本模式按同口径分行输出。
- **发版说明防错检查**：新增 `core/examples/check-release-notes.rs`，复用同一个 `check_release_notes` 解析函数打印界面将显示的标题，0 条或超过建议上限 28 字符时返回非 0（已写入 `AGENTS.md`）。

### 142.4 验证级别
- Rust 单测（`core/src/update_check_tests.rs`、`core/src/control/mod.rs`）：以 0.7.30～0.7.34 真实发布说明为夹具，另覆盖空正文、无标题、纯 `What's Changed`、超长截断、控制字符与 Bidi 字符、恶意链接、跨 2/5 版本、含跳过/无说明/预发布去重、当前版本不在列表、跨版本列表页 URL、CLI 文本渲染及 `check-release-notes` 示例。
- CI harness：`scripts/update-check-test.sh`（本地假列表整环：首次取到、304 复用、编辑后 ETag 变化刷新、跨 5 版本含无说明中间版、旧 3 元素 `updateFound` 兼容）与 `scripts/connections-ui-test.sh`（文案、小屏高度约束及离屏渲染 12 张浅/深色截图）。
- 签名虚拟机实测：`UPD-01`（CLI 跨版本返回与预发布去重）与 `UPD-07`（真实菜单栏面板 OCR 看到跨版本范围、前 3 条标题与「另有 1 项」）。
- 需实测：发布 0.7.35 后在真实 Mac 上对照真实 GitHub Releases 列表核对面板、设置页和点击「查看」打开的页面（见 `I19`）。

## 一百四十三、换服务器或替换连接时消除断线保护交接空窗（2026-12-30）

### 143.1 现象与根因
- PR #239 首轮 CI 的 `macos-harness` 出现 `session-test` 中 `own-replace` 失败：`FAIL the new engine holds (own:2)`（期望 `own:3`），日志中两次装载之间出现了 `-F rules`、`-F Tables`、`-X 10001`、再 `-E` 重新装载的序列；本机对修复前代码做 30 次串行 + 30 次 10 并发复现测试，空闲 8/30、高负载 13/30 稳定复现同样的空窗。
- 经在 `v0.7.33` 上对照实测（`own-replace` 30 次串行 30/30、`own-replace-mid-load` 10 次 10/10 全部 `holder=own:3`、0 空窗、1 次 `-E`），确认该空窗由 **0.7.34**（提交 `1a370500`）引入：`v0.7.33` 的 `NetworkGuard::is_holding()` 读取 `self.state.lock()` 会等在途 `pfctl` 完成；`0.7.34` 为避免只读 XPC 被慢 `pfctl` 阻塞，将其一并改成了读无锁快照 `snapshot.record.is_some()`。
- 具体触发路径在 `Sources/Helper/HelperDaemon.swift` 的 `startEngine`：替换正在运行的引擎时，原代码用 `if stoppingEngine != nil, dropProtection, NetworkGuard.shared.isHolding` 决定是否调用 `supersedeOwnHolders()`。旧引擎在 `NetworkGuard::apply_locked` 中先执行 `pfctl -E` 与 `pfctl -a ... -f -`，返回后才在 `record_applied` 发布快照。若替换请求恰好落在旧引擎首次装载 PF 尚未发布快照的窗口，`isHolding` 返回 `false` 而跳过 `supersedeOwnHolders()`；随后旧引擎完成首次装载并响应 `stop()`，拿着未被标记过期的 `own:1` 调用 `guard.release(Some("own:1"))`，直接清空防火墙规则并释放 PF 引用，造成直到新引擎重新 `-E` 装载规则之前整机失去断线保护的真实空窗。

### 143.2 修复
- `HelperDaemon.startEngine` 去掉 `, NetworkGuard.shared.isHolding` 守卫：只要 `stoppingEngine != nil && dropProtection`，一律无条件调用 `NetworkGuard.shared.supersedeOwnHolders()`。
- `supersede_own_holders()` 会获取 `NetworkGuard` 内部的 `state` 互斥锁，与旧引擎正在进行的 `apply_locked` 严格串行：若旧引擎先完成首次装载，代次紧接着被递增，其随后的 `release("own:1")` 因过期被忽略，原有 PF 引用与规则全程不断；若交接先于首次装载拿到锁，旧引擎随后的 `apply` 与 `release` 均因过期被忽略，由新引擎接管。

### 143.3 验证级别
- 回归用例（`DROP-17`，`core/scripts/SessionHarness.swift`）：加固 `own-replace` 校验交接全程 0 次中途 `-F rules`/`-X` 且仅 1 次 `-E`；新增 `own-replace-mid-load`（`FAKE_PFCTL_SLEEP_ON_LOAD=0.3` 确定性命中首次装载未发布快照窗口）。修复前 `own-replace-mid-load` 必现空窗失败；修复后通过，且修复后对 `own-replace` 做 30 次空闲 + 30 次并发复测 60/60 零空窗通过。
- 签名虚拟机实测（macOS 27.3.1，宿主机网络前后一致、残留克隆 0）：`DROP-03`、`DROP-09`、`DROP-16` 与 `OWN-TUN-11`（连着时换服务器）均一次通过（1/1）。

## 一百四十四、网络闸门快照读与持锁决策分离及架构门禁（2026-12-30）

### 144.1 根因与逐处审计
- 0.7.34 提交 `1a370500` 为解决只读状态 XPC 被慢 `pfctl` 堵住（§141），把 `NetworkGuard` 的全部只读接口（`is_holding`、`is_blocking_own`、`held`、`held_record`、`holder`、`was_superseded`、`is_lan_closed`、`has_pending_login_deadline`、`bootstrap_context`、`direct_addresses`、`dynamic_direct_enabled` 等）统一改成读 `self.snapshot`。只给界面、状态 XPC 与诊断使用的读取走快照完全正确；但拿结果做控制决策或在读取后再调用 `apply`/`release` 的代码在 `pfctl` 装载期间会读到旧状态，并在 0.7.35 上复现出真实漏流量与断网：
  - **真实漏流量（已在 v0.7.35 复现红灯）**：
    - `oc_engine/split.rs` `suspend_dynamic_direct`：在并发 `rearm`（正把 `block_direct` 改为 `false`）装载期间读到旧快照 `block_direct == true` 而提前返回，装载结束后 `<ac_direct>` 保持放行，导致掉线/暂停分流时直连地址泄漏；
    - `oc_engine/split.rs` `rearm_direct_after_sync`：先读旧快照 `inputs` 再 `apply`，若并发 `update_held_allow_networks` 正在移除局域网或放行网段，旧快照会把已移除的网段重新写回 PF 并放开；
    - `HelperDaemon.swift` `resolveGatewayIPv4`：在 `installLogin` 首次装载期间读到旧快照 `held == nil`，未能拒绝直连网关 DNS 解析而发出直连查询。
  - **真实断网 / 多拦 / 冲突（已在 v0.7.35 复现红灯）**：
    - `HelperDaemon.swift` `setDropProtection(false)`（无引擎分支）：在 `adoptAtStart` / `installLogin` 装载期间读到 `isHolding == false`，跳过释放，导致用户关掉断线保护后整机仍被 PF 拦死；
    - `oc_engine/lifecycle.rs` `take_over_held_set`：在已有拦截装载期间读到 `held() == None` 直接返回；断线保护关着时不释放旧拦截（整机断网），开着时不接管 `holder` 与新网关 IP（新引擎连不上）；
    - `oc_engine/split.rs` `rearm_direct_after_sync`：在并发 `suspend` 装载期间读到旧快照 `block_direct == false` 而提前返回，导致恢复后 `<ac_direct>` 持续被拦（多拦）；
    - `HelperDaemon.swift` `reconcileProxyOnly` 与 `isFullyIdle`（经 `oc_engine::local_network_held`）：首次装载期间读到 `false`，导致在正在装载的 PF 拦截之上误启只开代理，或后台服务误判空闲提前退出。
  - **其他决策点与非决策只读点**：
    - `HelperDaemon.swift` `ownerGone`（紧跟在 `ownerLost` 之后，`ownerLost` 先持 `state.lock()` 故单测未重现失败，但仍存在解锁到读快照的极窄窗口）、`updateAllowNetworks`（非 root 夹具 `reroute` 未启用，改在 Rust 单测复现锁前快照读错 `login_held`）、`isIdle`、`requestProtectedLogin`、`oc_engine/lifecycle.rs` `finish_manual_stop` / `settle_gate` / `reject_certificate`、`oc_engine/split.rs` `apply_base_pf` / `try_sync_split_routes`、`oc_engine/lifecycle/process.rs` `spawn_next`、`oc_engine.rs` `has_verified_tunnel` 统一改为持锁读取或单锁原子操作；
    - `split_proxy/managed.rs` `active_vpn_tunnel_if` 原在持有 `ManagedManager.inner` 锁时读 `guard.held()` 快照（慢装载期间可能拿到旧 `utun`），且处于代理转发热路径不可阻塞等 `pfctl`；改为由 `oc_engine/split.rs` 在 `sync_with_egress` / `sync_on_path` 直接传入 `vpn_tunnel_if: Option<&str>`，彻底消除对 `NetworkGuard` 的快照与锁依赖；
    - 纯界面 / 只读 XPC / 诊断留证点（`HelperDaemon+ReadSnapshot.swift` `getNetworkHeld` / `getOwnProtectionHeld`、`oc_engine/lifecycle.rs` `report` 去重键、`oc_engine/check.rs`、`ffi/diagnostics.rs`、`network_events.rs`、`network_snapshot/system.rs`、`dns_forwarder/candidate.rs`）不改 PF 或路由且不得被慢 `pfctl` 阻塞，保留走快照。

### 144.2 通用做法与锁顺序
- **显式分离命名**：Rust 侧所有读 `self.snapshot` 的方法统一命名为 `*_snapshot`（`is_holding_snapshot`、`is_blocking_own_snapshot`、`held_snapshot`、`held_record_snapshot`、`expected_rules_snapshot`、`direct_addresses_snapshot`、`excludes_tunnel_dns_snapshot`、`has_pending_login_deadline_snapshot`、`local_network_held_snapshot`），并从 `Snapshot` 移除不再需要的 `own_generation`、`active_own`、`lan_closed` 字段；决策读取统一命名为 `*_locked`（`is_holding_locked`、`held_locked`、`holder_locked`、`direct_addresses_locked`、`has_pending_login_deadline_locked`、`was_superseded_locked`、`is_lan_closed_locked`、`local_network_held_locked`）。Swift 侧仅暴露两个只读 XPC 快照入口（`isBlockingOwnSnapshot`、`localNetworkHeldSnapshot`），其余一律为 `*Locked` 或原子操作。
- **判断与动作合并为单锁原子操作**：
  - `Guard::take_over_held_set`：单次 `state.lock()` 内完成检查与释放或接管装载；
  - `Guard::set_direct_blocked`：单次 `state.lock()` 内完成 `holder`/`direct_table`/`block_direct` 检查并基于最新 `state.record.inputs` 更新装载；
  - `Guard::release -> bool`：在已持有的 `state.lock()` 退出前直接返回 `still_holding`，`finish_manual_stop` 零额外加锁、不增加断开耗时；
  - `Guard::owner_lost -> bool`：在 `state.lock()` 内返回 `s.record.is_some() || session_active`，`ownerGone` 直接据此决定是否拉起 App；
  - `Guard::update_held_allow_networks -> bool`：在 `state.lock()` 内返回是否处于 `login_port` 拦截；
  - `Guard::gateway_lookup_context_locked`：显式区分 `status: "disabled"`（仅闸门未初始化）、`"blocked"` 与 `"allowed"`，Swift 侧 `decodeGatewayLookupContext` 对 `nil`、解析失败和未知状态一律按 `.blocked` 故障关闭；`resolveGatewayIPv4` 先获取 `GatewayLookupLease` 再持锁检查，`install_login` 与 `login_deadline::apply_deadline_rules` 调用 `GatewayPermit::invalidate_all()` 作废所有在途租约，且 `refresh_bootstrap_dns` 在登录拦网期返回 `false`，彻底封死「检查与拿租约之间并发装登录拦截」的窗口；
  - `Guard::direct_gate_state_locked`：单次 `state.lock()` 为 `settle_gate` 同步返回 `(dynamic_direct_enabled, direct_addresses)`；
  - `HelperDaemon.setDropProtection(false)`（无引擎）：先 `supersedeOwnHolders()` 串行在途装载并作废旧登录票据，再按 `isHoldingLocked` 释放。
- **锁顺序与无阻塞保证**：`oc_engine::Core` / `HelperSession.queue` → `NetworkGuard::state` 严格单向，`NetworkGuard` 回调均异步派发，无 AB-BA 死锁；8 个只读状态 XPC 继续全走快照，不被慢 `pfctl` 阻塞；`ManagedManager` 不再触碰 `NetworkGuard`。
- **架构门禁（`scripts/arch-guard-check.py`）**：新增三条 `RESTRICTED` 规则，按文件与精确次数白名单锁定 Rust `*_snapshot`、`local_network_held_snapshot` 与 Swift `*Snapshot` 的全部允许位置，禁止任何决策代码新增快照读取（附单元测试 `test_decision_code_cannot_read_guard_snapshots`）。

### 144.3 验证级别
- **v0.7.33 对照验证**：将全部 10 条中段装载用例（5 条 Rust `oc_engine` + 5 条 Swift `SessionHarness`）连同 `own-replace`（30 次）与 `own-replace-mid-load`（10 次）移植至 `v0.7.33` 对照运行，结果 **10/10 + 30/30 + 10/10 全部通过**，证实该批中段装载缺陷仅存在于 `0.7.34` 与 `0.7.35`，`0.7.33` 及更早版本不存在。
- Rust 单测（`core/src/oc_engine/tests/session_and_policy_tests.rs`、`core/src/network_guard/tests.rs`、`core/src/split_proxy/tests.rs`）：5 条 `oc_engine` 中段装载用例修复前在 v0.7.35 上 5/5 失败红灯，修复后全部通过；另含 `decision_ops_wait_for_slow_pfctl_and_return_locked_truth`、`install_login_invalidates_existing_gateway_permits`、`status_reads_do_not_wait_for_slow_pfctl`、`managed_active_tunnel_interface_comes_from_sync_on_path`。
- Swift 整环（`scripts/session-test.sh`，登记为 `DROP-18`）：`drop-protection-off-mid-load`、`proxy-only-mid-load`、`resolve-gateway-mid-load`（含 `decodeGatewayLookupContext` 故障关闭/disabled 分支及 `installLogin` 作废在途租约断言）修复前在 v0.7.35 上 3/3 失败红灯，修复后与 `update-allow-networks-mid-load`、`owner-gone-mid-load`、`status-reads-never-wait-for-slow-pfctl`（0.000s）及全套 51 项全部通过。
- 架构门禁与 FFI ABI 检查：`scripts/arch-guard-check.py`、`scripts/arch-guard-check-test.py`、`scripts/ffi-abi-check.py`、`scripts/gateway-resolution-test.sh` 通过。
- 签名虚拟机回归（发版前必要集）：全部 `DROP-*`、`OWN-TUN-*`、`EGR-*`、`DNS-*`、`IMM-*`、`RCV-*` 与 `CHAOS-01` 六个种子；发版后补跑全量虚拟机回归。

### 144.4 关断线保护持锁抑制在途与排队引擎重装（2026-12-30）
- **现象与根因**：慢 `pfctl` 重叠矩阵（`queued-reload x drop-off`）在 `22770b6f` 上发现一处 **0.7.34 提交 `1a370500` 引入的退步**（`v0.7.33` 对照实测 PASS 不存在）：连接运行中当引擎正在执行慢 `pfctl` 且 `engine.inbox` 里还有排队的 `AllowNetworks`/换网/`connect` 事件时，`HelperDaemon.setDropProtection(false)` 先调 `NetworkGuard.shared.release(holder: nil)` 释放 PF 并回复 `true`，再把 `Event::DropProtection(false)` 排到 `inbox` 末尾；引擎随后先消费旧事件（此时 `c.config.drop_protection` 仍为 `true`），重新执行 `pfctl -E` 和两段 `-f -` 把刚放开的防火墙再次封上并写回 `guard.json`，直到后面消费到 `Event::DropProtection(false)` 才再卸掉（真实命令速度约 50–600 ms）。该窗口内若用户立刻开启只开代理，`reconcileProxyOnly` 会报「本地网络恢复未确认」且取消重试；若期间服务崩溃重启，`adoptAtStart` 会误接管幽灵写入的 `guard.json`。
- **修复**：将关闭抑制放入 `NetworkGuard::state` 同一把互斥锁内，消除读状态与装载之间的 TOCTOU：
  - `NetworkGuard::State` 新增 `suppressed_own_generation: u64` 与两个单锁原语：`disable_drop_protection_and_release`（持锁记录 `suppressed_own_generation = max(..., own_generation)` 并释放 PF、删 `guard.json`）与 `enable_drop_protection`（持锁清零恢复）；
  - `apply`、`install_login`、`install_and_verify_login`（引擎 `require_login_hold` 使用）、`set_direct_blocked`、`audit_pf`、`allow_login_flow`、`take_over_held_set` 均在同一把 `state` 锁内检查 `is_suppressed`：被抑制的旧 holder 直接跳过装载，不调 `pfctl`、不写 `guard.json`、不返回错误也不触发重试；
  - 合法装载入口逐一确认无误伤：`adopt_at_start` 仅在启动时运行（`suppressed == 0`）；受保护登录（`startLoginHolder`）与带保护启动（`startEngineNow`）均先恢复允许并递增 `own_generation`；出口保护强制依赖 `dropProtection == true`；`take_over_held_set` 自身按 `drop_protection` 判定释放或接管；
  - `oc_engine::Shared` 同步记录最新开关代次，快速「开 → 关 → 开」与「关 → 开 → 关」连续切换时跳过被覆盖的中间事件，并在最终为「开」且当前未持锁拦截时重新装载 PF。
- **验证级别**：Rust 单测（`disable_drop_protection_and_release_suppresses_queued_loads_without_error_and_enable_restores`、`drop_protection_off_mid_queued_loads_never_ghost_reloads_and_rapid_toggles_converge`）与 Swift 整环（`scripts/session-test.sh` `DROP-19`：`drop-off-queued-no-ghost-reload`、`drop-off-then-proxy-only`、`drop-off-crash-restart-clean`、`drop-protection-rapid-toggles`），并经慢 `pfctl` 190 组合矩阵与 100 次连续重跑验证。

## 一百四十五、操作重叠与断开收尾交接（2026-12-30）

### 145.1 断开收尾移交 `stoppingEngine` 防止立即重连被吞与旧回调覆盖
- **现象与根因**：慢 `pfctl` 重叠矩阵（`disconnect-slow-flush x connect-same`，v0.7.33 对照亦复现）发现：`HelperSession.releaseEverythingLocked` 向活跃引擎发 `engine.stop()` 并释放 PF 后立即回复 `disconnect`，但未把 `self.engine` / `self.activeParameters` 清空或移交 `stoppingEngine`（等到异步 `onTerminal` 才清）。在旧引擎退出或慢 `pfctl -F` 收尾窗口内，若用户立即用相同参数发起 `connect()`，会命中 `self.activeParameters == parameters` 去重并静默返回 `true`；随后旧引擎 `onTerminal` 把会话置回 `disconnected`，用户最后一次「连接」被丢弃。
- **修复（`Sources/Helper/HelperDaemon.swift`）**：
  - `releaseEverythingLocked` 立即将活跃引擎移交 `stoppingEngine` 并清空 `engine = nil`、`activeParameters = nil`，在 `supersedeOwnHolders()` / `release()` 之前以 `startGeneration` 守卫登记 `stopping.stop(completion:)`；
  - 回调内先按对象引用清 `stoppingEngine = nil`，再校验 `self.startGeneration == generation` 决定是否 `publishManualStop()`；
  - `isIdle` 增加 `stoppingEngine == nil` 守卫并以 5 秒 `stoppingDeadline` + 超时回调兜底，避免后台服务在旧引擎正常退出前自退；若旧引擎卡死触发 5 秒兜底，经与 `HelperDaemon+Shutdown` 共用的 `forceStopAndRestoreLocalNetwork` 结束子进程（`killChild` 同时置 `abandoned` 标记）并恢复本地路由/DNS/PF，旧引擎迟到的 `finish_manual_stop` 见到 `abandoned` 或已有新连接接管时仅释放自身进程内句柄、绝不触碰共享路由与 PF；`publishManualStop` 按 `CLIOrchestrator.localNetworkHeldLocked()` 判定是否真的恢复，未确认时向面板与设置页显示「本地网络恢复未确认，可点「恢复网络」」（红感叹号图标 + 红色「恢复网络」按钮），绝不误报「已断开」；冷登录准备失败后关闭断线保护经 `disableDropProtectionAndRelease` 同步复位 `login_deadline_needs_recovery` 并清残留 PF/令牌。
- **四条保证**：
  1. 断开后马上以相同或不同参数连接，均经 `startEngine` 等旧引擎退出后只登录一次（不多触发手机确认）；
  2. 旧引擎迟到的 `onState` / `onTerminal` / `publishManualStop` 被对象引用与 `startGeneration` 拦截，绝不覆盖新连接状态；
  3. 连续点击「断开 → 连接 → 断开」，被覆盖的中间连接返回 `false` 且不拉起新登录，最终收敛为断开并在 5 秒内恢复直连；
  4. 断开后 5 秒内恢复直连不变，且旧引擎卡死时 5 秒上限兜底恢复 `isIdle`。
- **额外规则一致性校验**：已连接且开启断线保护时连续点击「关 → 开」，在 1 秒内恢复完整拦截规则且规则全文与关闭前完全一致（含 `<ac_direct>`、放行网段、隧道口与 `block drop out quick all`）。
- **验证级别**：Swift 整环（`scripts/session-test.sh` 登记为 `OVL-01`、`OVL-02`：`disconnect-reconnect-same-server`、`disconnect-reconnect-switch-server`、`disconnect-connect-disconnect`、`disconnect-stuck-engine-becomes-idle`、`disconnect-stuck-engine-restores-and-unconfirmed-notice`、`drop-off-after-failed-cold-login-resets-deadline-recovery`、`drop-off-on-restores-identical-rules`）、Rust 单测 `oc_engine::tests::abandoned_engine_late_manual_stop_does_not_clobber_new_route_ledger` 与 `GatewayStatusHarness` 未确认恢复显示断言。

### 145.2 统一可控命令替身与有状态假路由表（甲批公共基础）
- **定位（`spec/test-coverage.md` §四.1）**：集中建设可复用的命令替身目录 `core/scripts/fault-stubs/`（供甲/乙/丙/丁批共用），覆盖 `pfctl`、`route`、`netstat`、`scutil`、`ifconfig`、`openconnect`、`managed-proxy`、`route-helper` 八个命令入口，支持先录下正常流程的外部命令轨迹（`stub-trace.jsonl`），再自动展开为对每一次调用逐个注入 `slow` / `fail` / `hang` / `fake_success` / `kill_before` / `kill_after` 六种故障。
- **有状态假 IPv4 路由表**：`route` 与 `netstat` 经文件锁共享 `fake-routes.json`，支持 Darwin `route(8)` 精确回执与 `File exists` / `not in table` 报错、`route -n get [-ifscope]` 最长前缀匹配及 `netstat -rn -f inet` 输出；`fake_success` 模式返回合法回执且不改表，用以验证读回核验与漂移修复。
- **严格测试编译隔离（守住正式 App / 后台服务 / CLI 边界 §36.3）**：
  - `core/Cargo.toml` 新增默认关闭的 `test-stubs` feature；正式构建（不带 `--features test-stubs`）中 `child_io::system_tool(default_path)` 直接编译为 `PathBuf::from(default_path)`，不读取任何环境变量，不导出 `ac_test_set_tool_root`；
  - 仅在 `#[cfg(any(test, feature = "test-stubs"))]` 下，由测试程序显式调用 `set_test_tool_root` / `ac_test_set_tool_root`（同时仍校验非 root）打开替身目录；`Sources/App/`、`Sources/Helper/`、命令行入口均不出现调用或开关；
  - `scripts/arch-guard-check.py` 强制禁止正式 App/Helper/CLI 和 `child_io.rs` 引用 `ac_test_set_tool_root` / `test-stubs` / `ALWAYSCONNECT_TEST_ROOT`；`scripts/package-release.sh` 在打包产物中核验正式二进制不含 `ac_test_set_tool_root` / `test-stubs` 符号且不响应 `ALWAYSCONNECT_TEST_ROOT`。
- **验证级别**：`python3 -I core/scripts/fault-stubs/test_fault_stubs.py`（7 项自测，接入 CI `checks`）、Rust 单测 `child_io::tests::system_tool_ignores_override_as_root_and_resolves_non_root_executable`、`scripts/arch-guard-check-test.py`；并在正式构建产物核验不含 `ac_test_set_tool_root` / `ALWAYSCONNECT_TEST_ROOT` 且不响应环境变量。

### 145.3 C-02 / C-03 逐次注入发现并修复的 `NetworkGuard` 故障与强杀缺陷
- **缺陷 1（#B，C-03 强杀防漏、释放防反封与原子落盘；v0.7.33 已有老问题）**：
  - **装载先落盘再装规则**：原 `apply_locked` 先执行 `pfctl -E` + `pfctl -f -` 装载规则、完成后才写 `guard.json`，在 `pfctl -f -` 前后被 `SIGKILL` 会导致重启走 `startup-no-record` **直接清空拦网规则（漏流量）**并泄漏 PF 开启令牌。改为 `load_and_persist` 在 `acquire_enable()` 拿到令牌后、执行 `pfctl -f -` **之前**用原子写盘（临时文件 `guard.json.tmp` + `chmod 0600` + `rename`，不做 `sync_all`/目录同步以避免持锁期间拖慢断开与改规则；断电重启后旧开机记录本就作废）先落盘 `guard.json`；若 `pfctl -f -` 自身失败则回滚 `guard.json`——有旧记录时把 `prior.token` 更新为当前 `s.pf.token` 再写回（防止 `acquire_enable` 刚换的新令牌丢失），无旧记录则删除并归还令牌。
  - **落盘失败不放弃拦网**：磁盘满或权限受限导致 `guard.json` 写失败时，仍照常执行 `pfctl -f -` 装载拦截规则，不因写盘失败放弃保护；同时经 `old_state_notice` 向面板和状态接口展示提示（`PERSIST_NOTICE`），下次落盘成功或释放后自动清除。
  - **释放先作废记录再清规则**：原 `release_locked` 先执行 `pfctl -F rules` 再删 `guard.json`，在两者之间被 `SIGKILL` 会导致重启把用户已放开的网络重新封上。改为先删除 `guard.json` 再执行 `pfctl -F rules`，两步之间任何一刻被杀重启后均走 `startup-no-record` 保持放开；若进程存活且 `pfctl -F rules` 失败，则重落盘 `guard.json` 维持真实拦截状态并由宽限期继续重试。
  - **重启接管一律全量装载并受宽限期约束**：`adopt_at_start` 对非登录持锁改为无条件按 `guard.json` 全量重新装载拦截规则（覆盖「落了盘、规则还没装」以及「换服务器 / 改放行网段重装写完新记录、新规则未装」时被杀的场景，不留空锚点也不留旧新混合规则），并统一启动 2 分钟宽限期，不困住用户；半截/损坏的 `guard.json` 仍删除并走 `startup-no-record` 放开。
- **缺陷 2（#A，C-02 `pfctl -s info` 三态、持有与确认分离及退避重试）**：原 `is_enabled()` 将命令失败/超时与明确的 `Status: Disabled` 混同为 `false`，导致瞬时失败清空令牌并泄漏；改为三态 `PfStatus::{Enabled, Disabled, Unknown}`（并拆分 `core/src/network_guard/pfctl.rs`），仅明确 `Status: Disabled` 时丢弃旧令牌。将「有没有拦着」与「拦截是否确认生效」拆成两个字段：
  - `is_holding_snapshot` / `is_blocking_own_snapshot` 仍看 `record`（宁可多报），保证规则已装但状态读不到时，面板的一键恢复直连出口、`status` 的 `drop_protection.holding`、`wait --until direct` 与 `run` 兜底全部照常生效，不把断着的网络当成已直连；
  - 新增 `is_confirmed_snapshot`（经 `ac_guard_is_confirmed_snapshot` 写入 `getSplitStatus` 的 `"pfConfirmed":false` 与 `ControlStatus` 的 `drop_protection.confirmed = false`），未确认时界面与命令行写「正在确认断线保护」而不是「网络已拦截」，并提示 `UNCONFIRMED_ERROR`（`断线保护状态未确认，正在重试确认`）；引擎按 `Repair::pause`（1s → 2s → 4s → 8s → 16s → 32s → 60s 上限）退避重试（`audit_pf` 失败亦置 `pf_needs_load`），不每秒空转。
- **缺陷 3（#C，C-02 `pfctl -X` 归还失败保留令牌且不重复 `-E`）**：`release_enable_timeout` 仅在 `pfctl -X` 成功时清空 `self.token`；保留旧令牌后下次 `acquire_enable` 直接复用（`Enabled | Unknown` 不再重复调用 `pfctl -E` 丢掉旧令牌），后续释放可干净 `-X` 归还。另补充三处边界修复：初始装载失败时清除 `persist_notice` 并卸载可能半落地的锚点规则；`release_locked` 卸载与回写 `guard.json` 同失败时保留 `pf-release-token`；`adopt_at_start` 跨重启同步删除旧周期残留的 `pf-release-token`。
- **剩余已知物理边界（接受）**：`pfctl -E` 自身返回令牌前的 `kill_after` 与 `pfctl -X` 的 `fake_success`（macOS `pfctl` 无列举活跃令牌接口）属操作系统 CLI 原子性边界，不影响断线保护不漏与直连恢复。
- **验证级别**：Rust 单测 9 项 + `control::tests::status_rendering_and_wait_use_the_same_fields` + Swift 整环 `session-test.sh unconfirmed-pf-still-holds-and-recovers` + `v0.7.33` 对照实测 + `scripts/fault-injection-test.py` 全量 C-01（190 + 60 组）/ C-02 / C-03 整环复跑。

### 145.4 救急恢复与卸载脚本的纯 Shell 有界超时、优先恢复顺序、安全隔离与卸载防断网兜底
- **现象与先证红灯**：对 `scripts/reset-network.sh`、`scripts/dev-helper.sh recover`、`scripts/uninstall.sh`（覆盖桌面双击副本、`dev-helper.sh recover`、`alwaysconnect run` 到期兜底与卸载四个入口）做逐次命令故障注入，修前代码在 `scutil` / `launchctl` 卡死时均无限挂死（`HANG (>8s)`），且旧版 `reset-network.sh` 先做 `scutil` / `dscacheutil` / 台账清理最后才清防火墙规则。
- **修复（`scripts/reset-network.sh`、`scripts/uninstall.sh`）**：
  1. **纯 Shell 有界超时（零 perl/python 依赖）与安全参数边界**：在两个脚本内提供 `run_bounded`、`capture_bounded`、`capture_err_bounded`（默认单条命令上限 `CMD_TIMEOUT=4s`）；**root 运行时完全忽略外部超时环境变量**，仅非 root 沙箱测试接受纯数字 `1..30` 校验（杜绝原始环境变量进入 `$(( ))` 算术展开）；四个轮询函数与 `watch_diskless_child` 均同时按步数计数（`max_ticks`）与 `$SECONDS` 墙钟上限（`wall_limit = limit + 1` s）双重判定、先到先算，避免高负载下每一拍变长把 4 秒上限拖成十几秒；超时后发 `SIGTERM`→`SIGKILL` 且**绝不调用 `wait` 死等子进程**，确保即使子进程卡在内核不可中断态（D-state）也不会拖死恢复流程；两脚本各自只登记唯一一个 `EXIT` 清理入口（`on_recovery_exit` / `on_uninstall_exit`，配合 `HUP`/`INT`/`TERM` 转发与清理末恢复信号），同时覆盖私有临时目录、卸载暂存目录与 `bootout` 后空闲后台服务的重新登记（`wait_for_stop` 与 `reload_background_service` 重试均受墙钟约束；独立救急 `FROM_APP=0` 须同时确认无残留后台服务与无残留 App 后才重新登记以防 RCV-02 再次封网，仅 `openconnect`/闸门/代理引擎残留或后续其他步骤超时不阻断重新登记）；失败或超时的步骤经 `note_failed`（兼容 macOS `/bin/bash` 3.2 `set -u`）汇总打印。
  2. **root 私有临时目录、属主存活保护与磁盘满无盘管道限时回退**：两脚本绝不读取 `$TMPDIR`；root 仅在 `/private/var/root` 下创建临时目录（含 `uninstall.sh` 的 `STAGE`），设 `0700` 并经 `stat -f '%u'/'%Lp'` 与 `! -L` 校验属主和权限，同时在目录内写入 `owner.pid`（记录属主 `$$`）；`uninstall.sh` 将 `UNINST_TMP`、`TARGET_UID` 与 `USER_HOME`（`id -u` / `dscl`）延后至 `--finish` / `--dry-run` 阶段（避免 `FINISH=0` 预备阶段白起子 shell），清理历史残留的 `alwaysconnect-uninst.*` / `alwaysconnect-reset.*` 时不跟随软链接、且仅在确认属主进程已退出时删除（属主仍存活或 `owner.pid` 缺失/损坏且无法排除并发运行时一律保留）；当磁盘满导致 `mktemp` 或写盘失败时，所有捕获命令自动切换到匿名内核管道（`exec 3< <(...) 2>/dev/null` + `watch_diskless_child` 直接轮询，不另起后台看门狗子 shell 与后台 `sleep`，极短命令零孤儿 `sleep`，超时经 `terminate_tree` 杀进程树后立即输出 `__AC_RC__=124` 返回且绝不调用 `wait "$p"`，即使子进程卡在 D-state 也零孤儿 subshell；外层 `capture_pipe_read` 在两脚本中均严格维持 `hard_limit = limit + 1` s，单条默认上限 `CMD_TIMEOUT=4` s / 最坏 `<= 5` s，`uninstall.sh` 调 `reset-network.sh` 上限 `25` s / 最坏 `<= 26` s；子进程 PID 不经标准输出传递，避免与无换行输出交错），不退回无时限命令也不依赖磁盘块。
  3. **关键顺序前移与结束前二次清网**：`reset-network.sh` 调整为「先有界停掉本项目进程 → **立刻作废 `guard.json`、清空我们的 PF 锚点并归还令牌 → 立刻恢复默认路由与路由台账（回退路径在台账清理之后再采样 `DEF_IF`）** → 做 `scutil` 隧道/代理 DNS 清理、刷新 DNS 缓存、清理其余台账与重新登记空闲后台服务 → **结束前复核是否仍有未停掉的本项目进程并逐个报出名称与 PID，同时再次读回 PF 锚点，若发现被存活进程重新装回则再次清空**」，保证任何一条辅助命令卡死时用户都能在 15 秒内先恢复上网。
  4. **卸载防断网兜底与超时子孙进程清理**：`uninstall.sh` 在删除 App 包和桌面「AlwaysConnect 恢复网络.command」之前，执行有界 `pfctl -a com.apple/300.AlwaysConnect -s rules` 复核（仍有规则或无法确认时重试一次 `-F all` / `-F rules`）；若仍无法确认拦截已清，**拒绝删除 App 与桌面恢复工具**并提示先恢复网络或重启电脑后非零退出，避免留下「App 没了但还在拦」的状态。两脚本的超时终止统一经 `collect_tree_pids` / `terminate_tree`（纯 Bash 3.2 + `/bin/ps` 递归发 `SIGTERM` 后合并首尾快照补发 `SIGKILL`），确保连同忽略 `SIGTERM` 的孙进程一起结束，并在文件与无盘两种模式下均保留超时前已输出的恢复进度（`uninstall-test.sh` 第 7～8 节与 `reset-network-test.sh` 覆盖）。
- **验证级别**：`scripts/reset-network-test.sh`（忽略 `SIGTERM` 子进程超时返回 124、零 perl/python、禁 `$TMPDIR` 与 root 私有目录检查、恶意 `ALWAYSCONNECT_RESET_CMD_TIMEOUT` 算术注入负例、无盘管道限时模式、PF→路由→DNS 顺序与 Bash 3.2 `note_failed`）、`scripts/uninstall-test.sh`、`scripts/recovery-shortcut-test.sh`、`scripts/network-fallback-test.sh`、`scripts/emergency-fault-test.sh`（`FLT-04`：5 入口录制 + 全量 `fail`/`hang` 逐次注入 + 4 项卸载 PF 拦截兜底 + 磁盘满同时 `scutil` 卡死 + 存活后台服务重装 PF 复清）及来宾真内核用例 `FLT-05`（`scripts/vm-tests/release_recovery_cases.py`，交虚拟机批次执行）。

## 一百四十六、乙批测试覆盖：状态×事件表、落盘文件、升级、边界输入与显示一致（2026-12-30）

按 `spec/test-coverage.md`（乙批：C-04、C-05、C-06、C-07、C-15）补齐状态迁移矩阵、落盘文件异常、跨历史版本升级、边界输入及四处显示一致性的自动化回归用例与校验门禁。

### 146.1 C-04 状态 × 事件表与表驱动回归（`STA-01`～`STA-10`）

- **矩阵登记与自动校验**：建立全仓库唯一的状态 × 事件表 `spec/test-matrix-c04.toml`（与 `spec/test-matrix.toml` 的 `state_event_matrix_file` 格式完全对齐，仅保留此一份），完整列出 12 种连接状态（未连接、登录准备、登录中、等手机、等验证码、已连接、掉线重连拦截中、无网暂停、被拒停下、被踢停下、只开代理、正在更新后台服务）× 67 个入口（25 项用户操作、12 项系统事件、6 项进程与外部程序事件、24 项 `core/src/oc_engine.rs` 生产 `enum Event` 变体）共 804 格。按严格口径（仅当用例真正在该状态触发该入口并断言 V1～V8 至少一条才计入已覆盖，名称相近不算）补齐全部剩余 159 格（`STA-09`、`STA-10`）并经 40 格分层抽样复核（错配率 0/40）后，804 格分布为：已有覆盖 87 格、新补覆盖 580 格、**待补 0 格**、不适用 137 格、空格 0 格；校验脚本 `scripts/state-matrix-check.py --strict` 随 CI `checks` 与 `local-checks.sh` 运行，校验 12 状态与 `enum Event` 变体零遗漏、804 格零空格零待补、引用真实存在，且不适用理由须具体（>= 8 有效字符，禁止敷衍理由）。
- **Rust 表驱动引擎矩阵（`core/src/oc_engine/state_matrix_tests.rs` + `core/src/oc_engine/state_matrix_rest_tests.rs`，登记为 `STA-01`～`STA-03`、`STA-09`）**：构造带真实 `pfctl` 规则回显桩与按状态定制的模拟 openconnect 脚本，表驱动覆盖 8 种引擎状态 × 17 类非破坏性事件、手动断开、断线保护开关、保会话替换、网络通断恢复、二次验证码作答，以及全状态 × 电源睡眠/唤醒/暗唤醒/时钟跳变、DHCP 换网段/DNS 变化/换网、外部 `pfctl -d` 自动恢复、后台崩溃同开机接管、竞争 VPN 抢默认路由不盲删、注销/关机跨开机不封网与 `run` 快照回滚，逐格校验 V1～V7。
- **Swift 编排与脚本层状态矩阵（`core/scripts/StateMatrixHarness.swift` + `scripts/state-matrix-test.sh` + `core/scripts/StateMatrixRestHarness.swift` + `scripts/state-matrix-rest-test.sh`，登记为 `STA-04`～`STA-07`、`STA-10`）**：在隔离 `ALWAYSCONNECT_TEST_ROOT` 下直接驱动 `HelperSession` / `NetworkGuard` / `CLIOrchestrator` / `ClientUIDPolicy`，补齐登录准备、等手机、等验证码、正在更新后台服务、只开代理连接/换服、重连退回手机批准与拒绝、8 状态恢复网络、11 状态快速切用户拒他 UID、9 状态 App 崩溃宽限期保持与到期释放，以及 9 状态救急脚本 `reset-network.sh` 与 10 状态 `uninstall.sh` 隔离清理。
- **验证级别**：Rust 单测与 Swift CI harness（mock `pfctl` / 模拟 openconnect，不碰真实网络与 pf）；另经变异验证确认故意改坏产品代码（如移除 `keep_session` 对 `SIGHUP` 的分支或撤除登录准备期不放松 pf 的保护）时新用例稳定失败。真实网关与跨进程 UI 仍见 `docs/mac-proof-checklist.md`。

### 146.2 C-05 落盘文件七种故障矩阵（`FILE-01`～`FILE-05`）

- **全量覆盖对象与七类故障**：按 `spec/test-coverage.md` C-05，对后台服务与 App 落盘的 `guard.json`（含遗留 `pf-state.json`、`proxy-pf-token`）、`last-release.json`、`route-ledger`（含遗留 `route-state`、`direct-routes`）、`proxy-routes`、`session.json`（Rust 引擎与 Swift `CookieStore`）、`login-gateway-cache.json`、`network-fallback/pending/deadline.json`（含遗留 `host-network.json`）、`events.jsonl`、`incidents/rate.json` 与快照、`service-update.pending`、`GeoData/{geosite.txt, version}`、`appSettings`、`profile`、`rules`、`dropHistory`、`alwaysconnect-vpnc.sh`，统一以表驱动注入 7 种故障：损坏、半截、空文件、旧格式、未来版本、无写权限（`0500` 只读目录）、写到一半断电（残留 `.tmp`）。
- **验证不变量**：损坏/半截/空 `guard.json` 启动自动清空 pf 不将用户困在断网；同开机有效/未来版/带残留 `.tmp` 的 `guard.json` 正常接管不漏；无写权限时 pf 仍在内存强制生效，设置备份不可写时拒绝覆盖原数据；缓存与 `vpnc-script` 损坏后自动安全重建。
- **实现与接入**：Rust 侧位于 `core/src/persisted_files_tests.rs` 及 `network_fallback.rs` / `event_history.rs` / `network_snapshot/store.rs` 单测；Swift 侧位于 `core/scripts/PersistedFilesTest.swift` + `scripts/persisted-files-test.sh`，接入 `scripts/local-checks.sh` 与 CI，登记为 `FILE-01`～`FILE-05`。
- **验证级别**：Rust 单测（Linux + macOS CI）与 Swift CI harness（隔离 `UserDefaults` 与 `mktemp` 目录，不触碰真实系统配置与网络）。

### 146.3 C-06 跨历史版本升级、新旧混用与降级拒绝（`MIG-01`～`MIG-04`）

- **10 个历史正式版真实设置格式迁移（`MIG-01`）**：从 git 历史 tag 逐版提取持久化模型演进节点（`v0.2.0`、`v0.2.9`、`v0.3.0`、`v0.5.0`、`v0.6.11`、`v0.7.0`、`v0.7.21`、`v0.7.22`、`v0.7.24`、`v0.7.29`），在 `core/scripts/fixtures/settings-migrations/` 下建立 10 份真实格式夹具，由 `core/scripts/UpgradeMigrationTest.swift` + `scripts/upgrade-migration-test.sh` 验证无警告迁移（含旧 `directGroups`/`allowNetworks`、旧出口 `members`、旧无 `kind` 代理、旧 `companyFallback`/`companyDomains`、版本化托管代理向前防误拨编码、`cisco` 退场暂停直连，以及未知未来托管协议的故障关闭）。
- **连着 VPN + 断线保护 + 出口保护升级与新旧混用（`MIG-02`、`MIG-03`）**：由 `core/scripts/UpgradeCompatHarness.swift` + `scripts/upgrade-compat-test.sh` 覆盖四组整环场景：①已连 VPN + 断线保护 + 出口保护开启时后台服务热升级（pf 零清空、openconnect 收 `SIGHUP` 不注销、`guard.json` 留盘）；②新版后台服务同开机启动无缝接管封网并重推出口与直连规则；③App 升级正常退出彻底释放 VPN、出口保护与 pf 恢复直连；④旧 App（仅 Phase 1 三方法与旧版 `setDirectDomains` / `beginProtectedLogin`，不订阅 `watchNames`）配新后台服务正常连接、保护不漏且干净断开。
- **降级拒绝原样保留（`MIG-04`）**：串联 `scripts/install-test.sh`、`scripts/privileged-bundle-test.sh` 与 `scripts/upgrade-migration-test.sh`，验证 App 与后台服务默认拒绝降级且原包与设置均原样保留。
- **验证级别**：Swift CI harness（隔离 `UserDefaults`、mock `pfctl` 与模拟 openconnect，不触碰真实网络与系统目录）；跨真实旧正式版签名包升级仍见 `UPD-03` / `SVC-02` / `SVC-07`。

### 146.4 C-07 边界输入测试矩阵（`EDGE-01`～`EDGE-04`）

- **凭据与 Group 特殊字符（`EDGE-01`）**：`core/src/boundary_input_tests.rs` 覆盖 9 组特殊字符（双引号、单引号、空格、`&`/`<`/`>`、反斜杠、`DOMAIN\user`、`user@domain`、中文、表情、前后空白、shell 元字符、空 Group），经真实 `oc_engine` 送入模拟 openconnect，验证 argv 与 stdin 逐字节无损、空 Group 不传 `--authgroup`、`redact()` 零泄露。
- **国际化域名（`EDGE-02`）**：验证 Punycode（`xn--...`）在 `SplitRules`、`egress_control::valid_rule`、`config_share`、`cisco_import` 中一致匹配，非 ASCII Unicode 域名被安全拒收或跳过不崩溃。
- **上万条规则与 64KB+ 超长单行（`EDGE-03`）**：验证 12,000 条 `SplitRules` 构建与 1,000 次查询快速准确、超 `MAX_MATCHES`（20,000）出口规则与超 1 MiB 配置分享被安全拒绝、1,500 条 CIDR 经 `pf::generate` 正确去重、70KB 超长单行在规则/脱敏/XML 解析中无崩溃。
- **命令行与控制套接字边界（`EDGE-04`）**：`core/src/control/mod.rs` 新增 `boundary_input_cli_and_wire_edges`，验证超 1 MiB 线消息、原始多行帧、`\0` / `\u0000` 空字节、200 层深嵌套 JSON 均安全拒绝，64KB 合法参数及含换行/引号/中文/表情的 CLI 参数单行 JSON 转义无损通过。
- **验证级别**：Rust 单测（Linux + macOS CI，不触碰真实网络与系统状态）。本节最初记录的 3 项边界隐患已全部收口：密码换行与跨行脱敏见 §146.6 及 `fix-review-a`，`oc_engine` 子进程 stdout/stderr 无换行超长单行已于 `lifecycle/process.rs` `consume` 加 64 KiB 硬上限（UTF-8 字符边界与标签/Cookie 保护切块，`line_buffer_cap_tests` 守门）；同时 `pf.rs` 与 `config_share/schema.rs` 的 6 处规则/网段去重已由 `Vec::contains`（O(N²)）改为 `HashSet` 保序去重（O(N)）。

### 146.5 C-15 四处显示一致性矩阵与缺陷修复（`SHOW-01`～`SHOW-03`）

- **查出并修复的 3 处显示不一致缺陷**：
  1. `Sources/App/ConnectPage.swift` 原仅按 `showsConnected` 返回绿色「已连接」，未检查 `cutOff`（导致连着但打不开网站时设置页仍显示绿色已连接），且按 `manager.state == .disconnected` 而非 `panelConnectionState` 判定（导致登录准备期误显示「没有连接」并露出「连接」按钮，被拒/被踢/只开代理/更新后台服务也未区分）。现抽为 `ConnectPage.statusLook(for:serverName:)` 与 `showsConnectButton(for:)`，严格与图标、面板和 CLI 对齐；
  2. `Sources/App/HelperClient.swift` `remoteSnapshot()` / `applyRemoteSnapshot()` 原漏传 `loginChallengePending`、`awaitingCertificatePermission`、`helperUpdateWaiting`，导致独立设置进程看不到等验证码/等证书/等更新状态，现已补齐；
  3. `Sources/App/AlwaysConnectApp.swift` 菜单栏图标订阅原未监听 `$loginChallengePending`、`$awaitingCertificatePermission`、`$helperUpdatePending`、`$dropRetryCount`、`$authRefused`、`$rejectedLoginHeld`，现已补齐。
- **12 种状态 + 4 类关键子态（16 行）四处对照表**（由 `core/scripts/DisplayConsistencyHarness.swift` + `scripts/display-consistency-test.sh` 离屏渲染与跨进程 `remoteSnapshot()` 往返逐行断言）：

| 状态行 | 菜单栏图标 | 面板头颜色 | 设置页连接页（点色 / 连接按钮） | CLI `status --json` 核心字段 |
|---|---|---|---|---|
| 1. 未连接（直连） | `.none` | 灰 | 无点 / 显示连接 | `state="disconnected"`, `holding=false` |
| 1b. 未连接但仍在拦截 | `.alert` | 红 | 红点 / 隐藏连接 | `state="disconnected"`, `holding=true` |
| 2. 登录准备 | `.busy` | 橙 | 橙点 / 隐藏连接 | `state="connecting"`, `holding=false` |
| 3. 登录中 | `.busy` | 橙 | 橙点 / 隐藏连接 | `state="authenticating"` |
| 4. 等手机 | `.phone` | 橙 | 橙点 / 隐藏连接 | `state="awaiting_approval"`, `waiting="phone"` |
| 5. 等验证码 | `.code` | 橙 | 橙点 / 隐藏连接 | `state="authenticating"`, `waiting="code"` |
| 6. 已连接且可上网 | `.lock` | 绿 | 绿点 / 隐藏连接 | `state="connected"`, `network="ok"` |
| 6b. 已连接但上不了网 | `.alert` | 红 | 红点 / 隐藏连接 | `state="connected"`, `network="down"` |
| 7. 掉线重连（拦截中） | `.alert` | 红 | 红点 / 隐藏连接 | `state="reconnecting"`, `holding=true` |
| 8. 无网暂停 | `.alert` | 红 | 红点 / 隐藏连接 | `state="reconnecting"`, `pause_reason="no_network"`, `holding=true` |
| 9a. 被拒停下（证书拒绝） | `.alert` | 红 | 红点 / 隐藏连接 | `state="certificate_rejected"`, `holding=true` |
| 9b. 被拒停下（密码被拒） | `.none` | 灰/橙 | 橙点 / 显示连接 | `state="disconnected"`, `holding=false` |
| 10. 被踢停下 | `.none` | 灰/橙 | 橙点 / 显示连接 | `state="disconnected"`, `holding=false` |
| 11a. 只开代理且正常 | `.proxy` | 灰（Cisco 未连） | 绿点 / 显示连接 | `state="disconnected"`, `proxy_running=true`, `network="ok"` |
| 11b. 只开代理但上不了网 | `.alert` | 灰（Cisco 未连） | 红点 / 显示连接 | `state="disconnected"`, `proxy_running=true`, `network="down"` |
| 12. 正在更新后台服务 | `.none` | 灰+横幅 | 橙点 / 隐藏连接 | `state="disconnected"`, `helper.updating=true` |

- **验证级别**：SwiftUI `NSHostingView` 离屏位图像素断言 + `remoteSnapshot()` 跨进程镜像往返 + `ControlStatus.snapshot()` JSON 断言（CI `macos-openconnect` 运行）。真机屏幕外观与动态交互见 `docs/mac-proof-checklist.md`。

### 146.6 密码换行防注入与跨行脱敏（`EDGE-05`）

- **修复前各入口现状核查**：
  1. **界面（账号设置页 `CredentialsSettingsPage`、首次向导 `SettingsViews` → `ActionConfiguration.saveCredentialsFromUI`）**：密码未校验也未裁剪，粘贴带尾换行或中间换行的字符串会原样存入钥匙串；用户名、登录组与服务器地址仅做首尾空白裁剪，中间换行/空字符仍可落盘。代理编辑器走 `split_proxy::uri` 的 `check_uri_bounds` 与 `percent_decode`，已拒绝 `\r`/`\n`/`\0`。
  2. **命令行 CLI（`ActionConfiguration.setConfig`）**：不提供 VPN 密码/用户名写入键；`cisco.group` 与 `cisco.server` 已按 `.controlCharacters` 拒绝控制字符。
  3. **分享导入（`config_share/schema.rs` → `ConfigShare.swift`）**：`cisco.group` 与 `cisco.selected` 仅截断长度未拦截 `\r`/`\n`/`\0`；代理链接凭据已由 `split_proxy::uri` 拦截。
  4. **钥匙串旧数据（`HelperClient` → `oc_engine`）**：历史版本已存入钥匙串的含换行密码读取后原样写入 openconnect `stdin`（`process.rs` 对密码保持 `stdin` 打开供二次验证），换行后字节残留在管道里可能被当作二次验证码自动提交导致锁账号或错填表单；同时 `oc_engine::redact` 与 `challenge::mask_request` 仅按单行匹配 `<password>...</password>` 与 `<auth>...</auth>`，多行 XML 输出存在脱敏盲区。
- **修复**：
  - **保存与导入入口（`Sources/Shared/CredentialInput.swift`、`ActionConfiguration.swift`、`SettingsViews.swift`、`core/src/config_share/schema.rs`）**：密码仅按 Unicode 标量剥离末尾 `\r`/`\n`（保留前后空格，因为空格可能是密码组成部分），剩余内容含 `\r`/`\n`/`\0` 时立即拒绝并报明确中文提示；用户名、登录组（含 CLI `cisco.group`）、服务器地址统一走 `CredentialInput.sanitizeSingleLine` 裁剪首尾空白并拒绝内部换行与空字符；分享导入 `cisco.group`/`cisco.selected` 同样剥离末尾换行并跳过含内部换行或空字符的条目。
  - **引擎侧兜底（`core/src/oc_engine/redact.rs`、`lifecycle/process.rs`、`challenge.rs`）**：拉起 `openconnect` 前校验用户名、登录组与待发送密码，发现 `\r`/`\n`/`\0` 立即以明确原因停在 `Terminal::AuthFailure`，零启动、不发送、不重试；二次验证码 `usable_answer` 继续拒绝任何控制字符与换行。
  - **跨行脱敏（`core/src/oc_engine/redact.rs`、`challenge.rs`）**：`redact_single` 与 `mask_request` 支持跨行及未闭合 `<password>` / `<auth>` 字段尾部掩码；`Core` 为 stdout/stderr 各自维护 `StreamRedactor` 状态机，跨多行拆分的 `<password>` 与 `<auth>` 字段逐行掩码，确保 `helper.log`、内存 `tail` 与导出诊断包中均不残留任何片段。
- **验证级别**：Rust 单元与引擎整环测试（`core/src/oc_engine/redact.rs`、`core/src/config_share/tests.rs`）及 Swift 单测（`scripts/credential-input-test.sh`），登记为 `EDGE-05`；本提交在 `v0.7.36` 打标签前先留本地，待打标签解禁后跑本地与 CI 验证。

### 146.7 后台服务更新单飞互斥、登录准备/验证码延后与自动续跑（`SVC-23`）

- **现象与根因**：`Sources/App/HelperClient+ServiceAdmin.swift` 原先的 `installHelper()` 仅在 `state` 属于 `[.connecting, .authenticating, .awaitingApproval]` 时延后更新，未覆盖「登录准备」（`preparingEngine`、`pendingProtectedStart`、`protectedLoginRetryPending`）、「重连期间等二次验证码」（`.reconnecting` + `loginChallengePending`）与「等钥匙串证书私钥授权」（`awaitingCertificatePermission`）；且 `helperUpdatePending == true` 时没有在协调器层做单飞互斥，面板、启动自动更新或 CLI 并发调用可能重入两次安装。
- **修复**：新增可独立单测的纯状态协调器 `Sources/Shared/HelperUpdateCoordinator.swift` 并接入 `HelperClient` / `HelperClient+ServiceAdmin`：
  - `Snapshot.shouldDefer` 完整覆盖 `connecting`/`authenticating`/`awaitingApproval`、登录准备三项标志、`loginChallengePending`（含 `.reconnecting`）与 `awaitingCertificatePermission`；
  - `request()` 保证任意时刻全局最多一次更新在跑（`.waiting` 或 `.installing`），并发调用方加入同一批回调队列，绝不并发启动两次 `HelperInstaller.install`，完成后全部调用方均收到结果；
  - `HelperClient` 在 `applyStatus` 及上述状态标志清零的 `didSet` 中事件驱动调用 `scheduleDeferredHelperUpdateCheck()`，状态一允许即立刻自动续跑延后的更新（绝不丢失），原有 2 分钟 `whenSettled` 保留作兜底且经 `tryResume` 严格幂等不重复触发。
- **验证级别**：Swift 单测（`scripts/helper-update-race-test.sh`，登记为 `SVC-23`）与既有 `scripts/helper-installer-test.sh`；本提交在 `v0.7.36` 打标签前先留本地，待打标签解禁后跑本地与 CI 验证。

### 146.8 国际化域名规则自动转 Punycode 匹配与界面保留原文（`EDGE-06`）

- **现象与根因**：DNS 线上传输的国际化域名均已转为 ASCII Punycode（`xn--...`）。此前 `DirectSites.clean` 与 `egress_control::valid_host` 仅接受 ASCII 域名，`keyword:` 虽允许非 ASCII 但永远无法命中线上的 Punycode 查询，导致用户填写国际化域名规则要么写不进、要么悄悄不生效。
- **修复（零新增依赖）**：
  - 新增纯 Rust RFC 3492 Punycode 编码模块 `core/src/idn.rs`（`label_to_ascii`、`host_to_ascii`、`normalize_dots`），支持全角分隔符（`。`/`．`/`｡`）归一化、大小写折叠、单段 63 字节与总长 253 字节校验，拒绝首尾连字符、空白、零宽与非法标点字符；
  - `egress_control::valid_host`、`valid_rule`、`dns_forwarder::SplitRules`、`rules::domain_matches`、`rule_dns::company_rule` 与 `config_share::rule_ok` 统一接入 `idn`：Rust 侧在编译匹配表时将国际化域名转为 Punycode 匹配线上查询，而 `config_share` 与 Swift 界面（`DirectSites.clean`、`ListRule`）保留可读原文供保存和显示；
  - 无法转换的非法/超长国际化域名及非 ASCII `keyword:` 在界面与导入校验时当场拒绝并给出中文提示（`ListRule.problem`、`config_share::rule_ok`）。
  - **组合音标域名 NFC 归一化与核心拒绝（交叉审查 `review-a` #6 修复）**：
    - 界面（`DirectSites.clean`、`ListRule.parse`、`EgressRuleInput`）、命令行（`ActionConfiguration` 含 `tunnel_dns` / `tunnel_dns.rules` 与快照恢复）与分享导入（`ConfigShare.preview` / `importNow`）三个入口先按 Unicode NFC（`precomposedStringWithCanonicalMapping`）归一化再校验和存储（保留 `regexp:` 原文），避免从 macOS 粘贴 NFD 组合音标欧文域名（如 `mu\u{0308}nchen.de`）编码成错误 Punycode 导致规则不命中；
    - 历史已落盘设置经 `ProfileStore.decodeAppSettings`（严格解码与逐字段抢救两条路径）与 `TunnelDNSSettings.init(from:)` 读取时自动对全部域名规则字段（`directCustom`、`directSites`、`directExceptions`、`proxyRoutes`、`tunnelDNS`、`egressProtection`）执行 NFC 归一化；
    - Rust 核心（`core/src/idn.rs`、`config_share/schema.rs`、`egress_control::valid_rule`、`rule_dns::TunnelConfig::valid`）禁止组合音标区间（`U+0300..U+036F`、`U+1AB0..U+1AFF`、`U+1DC0..U+1DFF`、`U+20D0..U+20FF`、`U+FE20..U+FE2F`）直接进入 Punycode 编码，遇到未标准化或不可合成的组合音标当场拒绝并返回清晰中文提示（「域名包含未标准化的组合音标，请改用标准字符（NFC）或重新输入」）。
- **验证级别**：Rust 单元与规则匹配测试（`core/src/idn.rs`，覆盖 10 组 RFC 3492 向量、NFD 组合音标拒绝与 NFC 正常编码）及 Swift `scripts/list-rules-test.sh`、`scripts/config-share-test.sh`（按 UTF-8 原始字节核对 UI/CLI/分享导入/旧配置严格与抢救读取的真 NFC 归一化与不可合成组合音标提示），登记为 `EDGE-06`；均经先证红灯后修绿。

## 一百四十七、测试覆盖登记检查、并发检查、测试有效性与畸形输入验证（2026-12-30）

### 147.1 测试覆盖登记检查（`spec/test-matrix.toml`、`scripts/test-matrix-check.py`）
- **背景**：靠人工列场景容易漏掉操作重叠、新增接口或落盘文件恢复路径；需要一份与源码强绑定的登记矩阵，任何新增资产未登记或理由敷衍都在 CI 的 `checks` 阶段直接拦截。
- **自动提取六类生产资产**：`scripts/test-matrix-check.py` 剥离注释、`#[cfg(test)]` 与测试文件后，自动从代码提取：
  1. `[xpc_methods]`：`Sources/Shared/HelperXPC.swift` 中全部 `@objc protocol` 方法（当前 49 项）；
  2. `[engine_events]`：`core/src/oc_engine.rs` 中 `enum Event` 的全部非测试变体（当前 24 项）；
  3. `[external_commands]`：Rust `Command::new` / 封装调用及 Swift `Process.executableURL` / `posix_spawn` 涉及的全部外部命令（当前 25 项；未在映射表登记的新动态命令直接报错）；
  4. `[persisted_files]`：Rust 与 Swift 生产代码读写的落盘文件（当前 36 项）；
  5. `[system_notifications]`：`NSWorkspace` / `NotificationCenter` / `SCDynamicStore` / `NWPathMonitor` / `IOKit` / `PF_SYSTEM` / 信号处理订阅（当前 21 项）；
  6. `[cli_actions]`：`docs/cli-actions.txt` 全部命令行动作（当前 41 项）。
- **状态 × 事件表（唯一数据源）**：统一指向乙批的 `spec/test-matrix-c04.toml`（12 状态 × 67 入口 = 804 格），不重复维护两份；当该文件在仓库中存在时，`scripts/test-matrix-check.py` 一并校验 12 状态、全部 `oc_engine::Event` 变体、引用存在性与不适用理由。
- **「已对应」门槛与校验规则**：用例必须实际执行到该入口并检查 V1～V8 中至少一条结果；每格须为 `spec/vm-tests/cases.toml` 中已存在的非空不重复用例 ID 数组、`不适用：<具体理由>`（不少于 8 个有效字符且禁止笼统废话及「很少见」类敷衍）或过渡期的 `待补：<负责批次>...`（`allow_todo = false` 或 `--strict` 时一律报错）；代码新增未登记、代码已删仍残留登记均报错。
- **抽查与全量复核及清零**：初稿随机抽查 40 项发现 9 项错配（22.5% > 5%），随后将全部 196 项逐项对照测试源码复核，先收紧为 166 已对应、27 待补、3 不适用；随后通过 `MTX-01`（`SessionHarness` `xpc-matrix-coverage`，8 个 XPC 方法 + `session.json`）、`MTX-02`（`core/src/matrix_coverage_tests.rs` + `network_fallback.rs`，6 个落盘文件 + 真 `/bin/ps` + `Event::Datagram`）与 `MTX-03`（`scripts/signal-and-notify-matrix-test.sh` + `NotifyMatrixTest.swift` + `alwaysconnect-gate` 信号单测，6 项通知/监视器 + 4 项信号）将全部 27 个待补项清零，并把 `spec/test-matrix.toml` 的 `allow_todo` 切为 `false`：**总计 196 项 = 193 已对应、0 待补、3 不适用**（状态 × 事件 804 格待乙批 `spec/test-matrix-c04.toml` 合入后由同一检查器一并计入）。
- **接入与验证级别**：已接入 `.github/workflows/ci.yml` 的 `checks` job 与 `scripts/local-checks.sh` 的 `PARALLEL` 列表；离线正反例测试 `scripts/test-matrix-check-test.py`（16 条，含 C-04 矩阵正反例）与仓库本体校验通过；`MTX-02` 已随 GitHub Linux `rust-tsan` / `rust-coverage` 全量实跑通过，`MTX-01` / `MTX-03` 因宿主机停编令交由集成 CI 的 macOS harness 跑通。

### 147.2 C-12 并发错误检查：锁顺序强制检查与线程检查器
- **锁顺序检查器（`core/src/lock_order.rs`）**：为 `core/` 中会嵌套持有的互斥锁与读写锁建立全局单调层序 `LockRank`（覆盖 `oc_engine`、`dns_forwarder`、`dns_forwarder::self_probe`、`rule_dns::HttpsPool`、`network_guard`、`direct_routes`、`egress_control`、`split_proxy::{tunnel, redirect, managed}`、`proxy_only::StatusView`）。非测试构建（`#[cfg(not(test))]`）为 `#[repr(transparent)]` 零开销直通 `std::sync`；测试构建（`#[cfg(test)]`）按线程维护持锁栈，任一线程尝试获取 `rank <= 已持锁 rank` 时立即 panic 并打印完整持锁栈与调用位置。
- **首轮跑全量 Rust 单测即抓出的两处真实产品隐患**：
  1. `core/src/dns_forwarder/self_probe.rs` 第 191 行（`spawn_probe` 收尾处）残留持 `gate.state`（rank 50）期间调用 `inner.current()`（拿 `inner.settings.read()`，rank 40），为 §141（`c1eb1d62`）未清理彻底的反向持锁点；改为锁外读取 `inner.current(epoch, None)` 后再持 `gate.state` 更新。并核查 `dns_forwarder.rs` 调用处无持 `settings` 再拿 `gate.state` 的路径。
  2. `core/src/proxy_only.rs` `publish_view` 在持有 `StatusView` 快照锁（rank 101）期间直接覆盖 `snap.egress`，若该句柄为最后引用会在持锁期间同步触发 `egress_control::Controller::drop`（拿 `EgressControlState` rank 70 并停止后台线程），违背 §141 只读快照无阻塞设计；改为用 `std::mem::replace` 换出旧句柄，在释放快照锁后再 `drop`。
- **反证验证（去掉 §141 死锁修复 `c1eb1d62`）**：临时恢复 `self_probe.rs` 等待循环里的 `inner.current(epoch, None)` 后，运行 `dns_forwarder::self_probe::tests::probe_and_upstream_updates_never_deadlock` 立即在首次进入时确定性 panic：`lock order violation: acquiring DnsForwarderSettings(40) while holding DnsForwarderSelfProbe(50)`（退出码 101），证明不依赖并发时机即可抓出 AB-BA 反转。
- **数据竞争检查（ThreadSanitizer）**：
  - **Rust TSan（云端 Linux 实跑通过）**：修复 2 处 TSan 减速下暴露的测试同步竞态（`egress_control/tests.rs` `ctl.steer` `try_lock` 与 `split_proxy/tests/order_tests.rs` 在 `relay.rs:1035` `confirm_hop_succeeded` 落盘前抢读 `using_tunnel`）后，在 GitHub `ubuntu-latest` 跑完最终全部 **877/877** 条 Rust 核心单测（Run `52737657786`），**`TSAN_WARNINGS=0`、0 失败**（41.95 s）。
  - **Swift TSan（`scripts/tsan-swift-test.sh`）**：本机首次试跑 52 场景记录 `TSAN_WARNINGS=0`（5 条超时发生于宿主机负载 164，不采信）；遵 16:20 停编令未在本机重跑，留交集成后在干净环境跑 `quality-audit.yml` `swift-tsan`。

### 147.3 C-13 测试有效性：覆盖率、变异测试与时序用例连跑
- **时序用例连跑（`scripts/timing-stress-test.sh`）**：支持 `--mode rust|swift|all --runs N`，任一轮失败立即退出非 0、绝不重试放行。已接入 `.github/workflows/ci.yml` 的 `rust-linux`（Rust 并发/锁序用例连跑 10 轮）与 `macos-harness`（9 个 Swift `SessionHarness` 中段装载/交接竞态场景连跑 10 轮，单 job 增加在 2 分钟以内）；发版前本机或 `quality-audit` 可传 `--runs 100`。
- **代码覆盖率（云端 Linux `cargo-llvm-cov` 实跑前后对比，Run `52706493878` → `52737657786`）**：
  - 6 大核心模块共 41 个非测试生产文件合计行覆盖率：**87.1%（14,322 / 16,441）→ 88.5%（14,610 / 16,509，+1.4%）**；剔除 Linux 下未编译调用的 macOS FFI 桥接 `login_cache/bridge.rs`（0/199）后达 **89.6%**。
  - 重点文件提升：`network_guard.rs` **89.2% → 95.0%**（+5.8%）、`egress_gate.rs` **87.6% → 92.4%**（+4.8%）、`login_cache.rs` **89.2% → 94.9%**（+5.7%）、`oc_engine/check.rs` **61.4% → 83.0%**（+21.6%）、`egress_control.rs` **91.5% → 93.6%**（+2.1%）、`oc_engine.rs` **80.7% → 82.2%**、`route_owner.rs` **72.0% → 73.3%**、`rule_dns.rs` **92.1% → 93.3%**、`direct_routes.rs` **93.4% → 94.3%**、`dns_forwarder.rs` **84.3% → 85.2%**。
  - 仍未在 Linux 覆盖的分支说明：`login_cache/bridge.rs`（0%，macOS Swift FFI 桥接，由 `login-cache-test.sh` 在 macOS 覆盖）、`route_owner.rs` `impl Kernel for System`（调用 Darwin `/sbin/route`、`/usr/sbin/scutil` 与 `getifaddrs`，由虚拟机与 macOS 路由用例覆盖）、`dns_forwarder/candidate.rs`（46.4%，需真实上游 DoH/代理探针，由 `DNS-23` 覆盖）。
- **变异测试（云端 Linux `cargo-mutants` + `lld` 21 路分片，改前 Run `52711427402` → 改后 Runs `52722411375` / `52730215173`）**：
  - `network_guard`：**59.2%**（100/169）→ **79.0%**（271/343，+19.8 pt）；补齐 `Inputs::login` `strict_dns`、跨 holder 误释放拦截、快照与锁内决策、`supersede_own_holders` 代次递增、`owner_lost` 立即撤回 DTLS 临时放行、`expire_login_flow`、`excludes_tunnel_dns_snapshot`、`last_release` 断言。
  - `egress_gate`：**73.2%**（52/71）→ **85.0%**（91/107，+11.8 pt，末批又补 3 条严格边界断言）；补齐 `evidence_clock_ms`、`ProtectedSites` DNS 策略与例外地址匹配、`BlockedFlows` 去重计数、`invalidate` 拦待提交放行并保留前置 RST、`send_checked` 入队失败/证据过期/缺时钟故障关闭、`verdict` 与 `send_checked` 严格 `< EVIDENCE_AGE_MS` 边界、`tick` 复用期边界。
  - `login_cache`：**66.9%**（87/130）→ **82.8%**（135/163，+15.9 pt）；补齐广播/IPv6 link-local 拒收、`Cache::valid` 全字段篡改拒绝、`checked_lookup` `NotFound` 与损坏区分、`MAX_FILE_BYTES` 严格边界、`unix_time`、`PreparedGateway::Address::peers`。
  - `egress_control`：**56.1%**（92/164）→ **76.6%**（206/269，+20.5 pt）；补齐空 host / 非法 host / 缺 opener / 并发请求合并探针。
  - `direct_routes`：**47.3%**（43/91）→ **64.6%**（170/263，+17.3 pt）；补齐 Darwin `route(8)` 确认格式与 VM 网段 `/16` 封顶边界。
  - `on_demand`：**81.9%**（77/94）→ **81.2%**（221/272，评估面扩大 2.8 倍）。
  - `oc_engine`：**68.8%**（141/205，4 分片）→ **61.9%**（229/370，6 分片覆盖更深层 `challenge`/`lifecycle`/`split` 路径）；其中 `direct_gate` 4/4 原存活变异全部击杀，并补齐时钟、`handle_hook`、`run_network_check`、`reinitiate_expired_approval` 退避断言。
  - `route_owner`：**57.1%**（60/105）→ **53.2%**（159/299，评估面扩大 2.7 倍；剩余存活主要集中在 Darwin `impl Kernel for System` 系统调用层）。
  - **已定性的等价/非功能/平台专属存活变异**：
    1. 互斥位标志 `|` 换 `^`（`login_cache.rs` `O_NOFOLLOW | O_CLOEXEC | O_DIRECTORY` 等，独立 2 的幂位图满足 `A | B == A ^ B`）；
    2. `oc_engine::redact` 光标推进 `start + 3` 换 `start - 3`（因关键字长度 `>= 7`，`start - 3` 仍落在已匹配关键字尾部之内，不会重复命中同一关键字）；
    3. 纯内存回收/日志/栈大小提示（`egress_gate::take_release` `shrink_to_fit` 阈值、`network_guard::log`、`stack_size(64 * 1024)`）；
    4. 冗余前置防线（`login_cache::parse_https_redirect` 字符检查与后续 `Gateway::new` 校验重合、`read_cache` `fstat` 上限与 `take(MAX_FILE_BYTES + 1)` 重合）；
    5. 仅 macOS 生效路径（`login_cache::recent_addresses` `#[cfg(target_os = "macos")]`、`route_owner::System`、`direct_routes::attached_interfaces` 的真网卡列表）。

### 147.4 C-11 随机畸形输入测试（`core/src/fuzz_tests.rs`、`scripts/fuzz-test.sh`）
- 零新增第三方依赖，采用确定性 SplitMix64 生成器（`AC_FUZZ_SEED` 固定种子可重放，`AC_FUZZ_ITERS` 默认 256 随 `cargo test` 跑短轮，`scripts/fuzz-test.sh --long` 或云端 `quality-audit` 跑长轮 3 种子 × 3,000 次 × 8 目标 = 72,000 组）。
- **长跑实测捕获并修复的真实产品 Bug（`d5caee80`）**：`FUZ-02`（DNS 畸形报文）捕获 `core/src/dns_forwarder/packet.rs:488` `needs_fallback` 直接索引 `reply[3]` 导致 1 字节截断 DNS 应答时 panic（`index out of bounds: len is 1 but index is 3`）；已改为 `let Some(&flags) = reply.get(3) else { return true };` 并在 `core/src/split_proxy/probe.rs:98` 同步加边界防线，复跑 72,000 组全过。
- 覆盖全部 8 类边界输入（登记为 `FUZ-01`～`FUZ-08`）：网关应答与 CSTP 分帧/头/脱敏、DNS 报文（含压缩指针自环/互环与 DHCP/按需探测）、9 种分流代理链接与端口/指纹、分享配置 TOML、站点清单 `dlc.dat` protobuf 与出口规则 JSON、GitHub 发布列表与发布说明 Markdown、XPC/C ABI 空指针与非 UTF-8 边界、控制套接字协议帧与命令行参数。
- 每类统一检验不崩溃、不卡死、内存/输出有界及畸形/越界输入故障关闭。

## 一百四十八、网络环境、时间、长跑资源稳定与随机演练重叠模式（2026-12-30）

对应 `spec/test-coverage.md` 丁批（C-08、C-09、C-10 及 `CHAOS-01` 重叠模式；C-14 转由专责线程推进），不依赖真机，全部通过一次性 macOS 来宾、用户态网络与核心整环模拟闭环覆盖，并补齐一处排查中发现的系统 PAC 自动代理提示缺口。

### 148.1 `CHAOS-01` 随机演练重叠模式

- **做法**：在 `scripts/vm-tests/host.py`、`chaos_cases.py` 与 `cases_chaos.rb` 新增 `--chaos-overlap`（对应 `ALWAYSCONNECT_CHAOS_OVERLAP=1`）和可选比例 `--chaos-overlap-rate`（默认 `0.5`）。原模式（未开启时）产出的步骤序列、动作和断言与 §141 完全一致。
- 开启重叠模式后，规划器用与种子确定性绑定的独立随机数源，为最多连续 2 步可重叠动作标注 `overlap_next: true` 与短延迟（`0.0 / 0.15 / 0.35 / 0.65` 秒），跳过中间的收敛等待、仅执行快速不变量抽检（`status` ≤ 1 秒、断线保护开启期间抽检 PF 防火墙不为 0 规则静默放通）即立刻发起下一步，碰撞组末尾执行全套收敛与流量不变量校验。失败报告 `chaos-failure.json` 写出带 `--chaos-overlap` 的单行重放与 `--chaos-skip` 最小化命令。

### 148.2 C-08 网络环境覆盖（`ENV-01`–`ENV-09`）、近似差别与 PAC 提示补齐

- 所有来宾注入严格限制在一次性 macOS 来宾与 gvproxy 用户态网络内，绝不修改宿主机网络；新增 8 个自撤销故障注入（`ipv6-only`、`mtu-cap`、`dhcp-renew-ip`、`other-vpn`、`system-pac`、`internet-sharing`、`block-udp` 以及 `second-interface` 的 `hotspot` 窄 `/28` 模式），配合 `mock_cstp_gateway.py` 的 `mtu-cap`（下发 `X-CSTP-MTU` 并静默丢弃超限 DATA 帧及提供 `/large` 8 KiB 响应），覆盖全部 8 种网络环境：
  - **来宾完整闭环（`vm`）**：小 MTU/静默丢大包（`ENV-02`）、同网络换 IP（`ENV-03`）、另一张 `utun` 抢默认路由与 DNS（`ENV-05`）、系统代理自动配置脚本 PAC（`ENV-06`）、物理口屏蔽全部非 DHCP UDP（`ENV-08`）。
  - **来宾近似 + 核心整环闭环（`vm-approx` + `ENV-09`）——明确差别、风险及「不漏、不困住用户」闭环**：
    - **纯 IPv6 / NAT64（`ENV-01` + `ENV-09`）**：差别在于 gvproxy 用户态网络不转发公网 IPv6 与运营商 NAT64 路由器；风险是 NAT64 合成地址（`64:ff9b::/96`）登录行为无法在用户态网络直接建隧。闭环做法：来宾内真实移除 `en0` IPv4 并配置文档 IPv6 路由与 IPv6 DNS，验证代理暂停/出口保护故障关闭/断线保护拦网/恢复 IPv4 复原；`ENV-09` 另在 Rust `NetworkGuard` 与 `pf` 整环里证明拦网规则拦截全部 IPv6（含 `64:ff9b::/96`）且 `release()` 立即清空锚点不困住用户。
    - **手机热点（`ENV-04` + `ENV-09`）**：差别在于来宾无真实手机 USB/Wi-Fi 蜂窝热点硬件驱动；风险是窄子网掩码误判为 `/16` 扩大放行范围或热点断链残锁。闭环做法：来宾用 `/28` 窄掩码 + 网关兼 DNS 首选网络完成登录、代理/DNS、掉线保护零泄漏与 5 秒断开恢复；`ENV-09` 直接以真实热点段 `172.20.10.0/28` 与 `NetworkGuard` 核对精准 `/28` 放行、公网不漏与释放清零。
    - **互联网共享（`ENV-07` + `ENV-09`）**：差别在于来宾单物理口无法开启系统 GUI「互联网共享」并让系统写入共享 PF NAT 锚点；风险是 `bridge100` 共享私网在掉线拦网期被误放行，或关闭 VPN 时困住用户。闭环做法：来宾内真实建 `bridge100`（`192.168.2.1/24`）并开来宾 `ip.forwarding=1`，验证登录、代理/DNS、掉线保护零泄漏与 5 秒恢复直连；`ENV-09` 验证 `bridge100` 掉线期被排除出放行列表且 `release()` 清空规则不困住用户。
- **PAC 系统代理提示补齐（`Sources/App/NetworkNeighbors.swift`）**：排查 `ENV-06` 时发现 `NetworkNeighbors.systemProxy()` 原仅检查 HTTP/HTTPS/SOCKS 静态代理，未检查 `kSCPropNetProxiesProxyAutoConfigEnable`（PAC 自动配置脚本），导致用户配了 PAC 时面板和体检无任何提示。现补充纯只读 PAC 识别（拆出 `systemProxy(from:listens:)` 便于单测）：本机回环 PAC 端口未监听时报 warning，活跃本地或远端 PAC 报 info，不动断线保护、出口保护、路由或登录逻辑。

### 148.3 C-09 时间与过期（`TIME-01`–`TIME-05`）

- `faults.rb` 放宽 `clock-jump` 支持负数回拨（`+-7200` 秒）并新增 `timezone` 时区切换；`mock_cstp_gateway.py` 新增 `session-timeout`（下发 `X-CSTP-Session-Timeout`，到期作废旧 cookie 并发送 CSTP `DISCONNECT`）；`host.py` 的 `stage_cstp_identities` 支持 `client_valid_seconds`（用 OpenSSL CA 签发短有效期客户端证书，在连着 VPN 期间真实过期）。
- 来宾用例：`TIME-01`（时钟回拨 `-3600` 秒不断线且掉线仍按单调时钟秒级重连）、`TIME-02`（切换 `America/New_York` / `Asia/Tokyo` 时区）、`TIME-03`（网关会话上限被踢后零泄漏重新认证恢复）、`TIME-04`（客户端证书在连着期间过期，掉线重连时拦截不漏并明确报过期、可手动恢复直连）。
- 反复暗唤醒闭环（`TIME-05`）：在离线 `network_fallback` 与 `env_soak_tests` 覆盖时钟回拨与 10 轮暗唤醒的同时，已正式接入 `Guest.pause` / `sleep_fixture.py` 升级为 `method = "vm"`（`scripts/vm-tests/env_time_soak_cases.py:case_time_05` + `cases_time.rb:case_time_05`），并在真实签名来宾虚拟机单槽实跑 1 次即通过（`0057104f`，`diagnostic-d301682478.json`，来宾耗时 74.7 秒）：已连隧道下连续 10 轮 2s/1s 暗唤醒（宿主机 29.10s / 来宾墙钟跳变 30s）未误重置网络并恢复可达；掉线拦截期 2 轮暗唤醒（5.01s / 6s）9.13 秒抓包 `forbidden_packets = 0`、`new_dns_packets = 0`、`ipv6_probe_packets = 0`、`kernel_drops = 0`（19 次并发探测全拒）；断开 1.52 秒恢复直连。

### 148.4 C-10 长时间运行资源稳定（`SOAK-01`–`SOAK-03`）

- 平时短跑 `SOAK-01`（默认 20 轮，归 `system-edge`）与发版前长跑 `SOAK-02`（默认 200 轮，可用 `--soak-cycles` 指定）共用 `cases_soak.rb` 与 root 观察器 `soak-metrics`：先跑 3 轮预热再拍基线，循环覆盖连接、断开、换路由器、开关断线保护/分流代理/出口保护，结束后回空闲态核对两进程未中途崩溃重启，并执行 V8 全部 7 项硬上限（超出即失败）：
  - 文件句柄增长：后台服务 `<= +10`，App `<= +12`；
  - 线程数增长：后台服务 `<= +3`，App `<= +4`；
  - 物理内存增长（优先 `footprint`，回落 RSS）：短跑 `<= +12 / +20 MiB`，长跑 `<= +16 / +28 MiB`；
  - 空闲唤醒增长（`top -l 2 -s 1 -stats idlew`）：两进程均 `<= +5 次/秒`；
  - 日志总大小（`/Library/Logs/AlwaysConnect` + 用户日志目录）：`<= 25 MiB`；
  - 残留 PF 规则（`300.AlwaysConnect` + `301.AlwaysConnectProxy`）：`0`；
  - 残留 `198.18.`/`198.19.`/`utun` 路由与新增泄漏 `utun` 接口：`0`。
- 另设离线核心 300 轮高频单测 `SOAK-03`（`env_soak_tests::soak_300_cycles_core_components_do_not_leak_fds_or_state`），验证打开文件句柄增长 `<= 4`。

### 148.5 验证级别

- 离线单元测试与整环模拟（已在本机通过）：`scripts/vm-tests/test_chaos_drill.py`（17 项，含重叠规划与 PF 空窗断言）、`scripts/vm-tests/test_env_time_soak.py`（5 项，含 35 秒短有效期证书真实签发与 V8 7 项阈值告警）、`scripts/vm-tests/test_faults_used.py`、`scripts/mock-cstp-gateway-test.py`（14 项，含 `mtu-cap` 与 `session-timeout`）、`scripts/neighbors-test.sh`（11 项，含 PAC 活/死/远端分类）、Rust `env_soak_tests`（`ENV-09` 含 `NetworkGuard` 拦网与解封闭环、`TIME-05` 10 轮暗唤醒闸门与出口保护闭环、`SOAK-03` 300 轮 FD 零泄漏）与 `network_fallback`（墙钟回拨与 10 轮暗唤醒）、`scripts/test-cases-check.py`、`scripts/feature-coverage-check-test.sh`、`scripts/arch-guard-check.py`。
- 签名来宾实测（`ENV-01`–`ENV-08`、`TIME-01`–`TIME-04`、`SOAK-01`、`CHAOS-01 --chaos-overlap`）：待 0.7.36 虚拟机批次空闲后执行并回写结果。

### 148.6 同网络更换本机 IPv4 导致静态路由源地址失效（rt_ifa 老化）与全链路重建

- **现象与根因（来宾实测复现）**：
  - 在一次性 macOS 来宾实跑 `ENV-03`（同一物理口 `en0`、同一路由器 `192.168.127.1`，仅通过 DHCP 续租将本机 IPv4 从 `192.168.127.2` 换为 `192.168.127.10`）时，连续 2 次均复现严重故障：
    1. 静态路由（VPN 网关主机路由、分流直连、代理服务器、本机 DNS 主机路由）在 macOS XNU 内核里缓存了创建时的源接口地址 `rt_ifa = 192.168.127.2`；地址变更后，路由表的出口网关和网卡名未变，但发包被内核立刻拒绝并返回 `POSIXErrorCode 49 (EADDRNOTAVAIL: Can't assign requested address)`。
    2. 旧版路由台账 `Physical { interface, router }` 与 `DirectRoutes` 行只记录 `(网关, 网卡)`，未包含本机 IPv4；`route_owner::pin_gateway` 判定 `Change::Retain` 直接跳过，`DirectRoutes::drift` 未发现失效；`oc_engine` 与 `proxy_only` 仅对比 `(gateway, interface)` 未触发重建。
    3. 旧版 `path check`（`route_health::plan`）只看 `netstat -rn` 即报「VPN 网关 1 通」并误报「网络已更新，继续使用当前 VPN」，而后台证书转接每 5 秒撞一次 `EADDRNOTAVAIL` 陷入死循环。
- **修复设计（全在 Rust `core/`，不新增 Swift 常驻逻辑与 FFI 签名）**：
  1. **路由身份纳入本机 IPv4、多地址选同网段与旧台账/救急脚本兼容（`route_owner.rs`、`direct_routes.rs`、`reset-network.sh`）**：`Physical` 新增 `#[serde(default)] pub local: Option<Ipv4Addr>`，优先选与路由器同网段的本机地址（确定性排序，避免别名顺序变化反复重建）；`DirectRoutes` 台账扩展为 `dst gateway interface local_ip`（向后兼容旧 2 列行，缺 `local_ip` 按「需要核对」重建一次不报错），同步修正 `scripts/reset-network.sh` 的 4/5 列行解析并补测 `reset-network-test.sh`。
  2. **一次 `NET_RT_DUMP` 批量核对 + 关键地址 `EADDRNOTAVAIL` 探测（`local_addr.rs`、`route_health.rs`）**：大名单直连路由的 `drift` / `repoint_entries` 通过单次 `sysctl(NET_RT_DUMP)` 读出整张内核路由表并在内存中 O(1) 核对 `RTA_IFA`（零逐条套接字，1000 条核对毫秒级；源地址只要仍属该网卡即判健康）；零发包 UDP `connect(2)` 仅对网关/本地 DNS/代理服务器等关键地址执行。`path check` 遇失效报「`N` 条源地址失效」，修复后必须重新读表复核再决定 `healthy`；连续 3 次修不好时停止死等并报用户可理解的提示（「当前网络路由未能自动修复，可重新连接或点击恢复网络」）。
  3. **优先原地替换、`needs_refresh` 判定与删加间隙边界**：`pin_gateway` 仅对 `needs_refresh()`（`StaleIfa`/`AddrNotAvailable`）触发 `Change::Refresh`，断网 `Unreachable` 不重写路由，并纳入共享 `RouteRefreshBudget`（60 秒最多 4 次）。优先 `route -n change ... -ifa <new_ip>`，复核仍老化才回落 `delete + add`。断线保护开着时 PF 规则全程不动、间隙零泄漏；关着时毫秒级间隙走当前默认路由，不额外开启拦网。
  4. **只开代理锁序化与可取消延迟刷新（`proxy_only.rs`、`ffi/proxy.rs`）**：`ProxyOnlyHandle` 改为单一 `OrderedMutex<ProxyOnlyShared>`（接入 `LockRank::ProxyOnlyEngine` 锁序检查）+ `OrderedCondvar`，在同一把锁内决策待办、重排截止时间与工作线程启停，彻底消除锁外 `AtomicBool` 竞态导致的最后一次刷新丢失；停止时 `notify_all` 立即唤醒并 `join`，不再残留 60 秒睡眠线程。两端同网换 IP 均重置代理死上游并调用 `reroute::request(NETWORK)`。
  5. **路由所有权类型边界与系统路由禁动（交叉审查 #1/#3/#4 补强）**：
     - `route_health::Fix::Refresh(OwnedGatewayRoute)` 通过私有字段类型约束仅允许从「物理口、静态、非 `default`、属当前 VPN 网关主机」构造；`fix_for_stale_ifa` 只允许动 `DirectRoutes` 已登记路由（`Fix::Ours`）或自有 VPN 网关主机路由（`Fix::Refresh`），严禁对内核维护的局域网直连子网路由（`link#`）、系统 `default`、他程序静态路由或竞争 VPN `utun` 发出 `Fix::Delete` 或改写（只记 `stale_src` 等待操作系统自身更新，避免路由器兼作 DNS 换 IP 时删掉 `LAN/24` 致整机断网）。
     - 删除无路由器参数的 `local_addr::interface_ipv4`，全仓唯一保留 `interface_ipv4_for_router(interface, router)`，`System::physical()` 与 `check_paths` 共享同一选路函数，消除多 IP 网卡互踩与预算耗尽。
     - §81 死默认路由修复补传 `-ifa <local_ip>`；`DirectRoutes::add_via` 的 `Conflict::Borrow` / `TakeOver` 刷新在 `change -ifa` 后补齐 `NET_RT_DUMP` 复检与 `delete + add -ifa` 回退，要求路由表与 `rt_ifa` 双健康方确认。
- **验证级别**：
  - **离线单元测试与脚本级断言**：`route_health::tests`（路由器兼 DNS / 系统 `default` / 竞争 `utun` / 第三方静态路由在 `stale_ifa` 下零删除零改写）、`route_owner::local_addr::tests`（含 1000 条直连 `drift` 耗时基准 `~1.3 ms`、多地址同网段优选与别名健康、断网 `Unreachable` 不重写与网关限流、`check_paths` 不改系统 `default` 与死 `default` 补 `-ifa`、`Borrow` 冲突 `delete+add` 回退、`ProxyOnly` 冷却自动补做）、`ffi::proxy::tests`（`LockRank::ProxyOnlyEngine` 锁序、停止即时取消不留 60s 睡眠线程、锁内无丢刷新）、`oc_engine::local_ip_tests`、`scripts/reset-network-test.sh`（新 4 列台账救急回收）。
  - **签名来宾实测**：`v0.7.33` 对照 `ENV-03`（`diagnostic-9701168917.json`，2/2 稳定复现 `path check` 误报通后 `POSIXErrorCode 49` 死循环，证实为历史问题）；修复版 `ENV-03`、`ENV-10`、`ENV-11`（路由器兼 DNS 换 IP 全程高频查局域网路由不消失）及双网卡/换路由 6 条回归（`OWN-TUN-12/25/28/29`、`PRX-26/27`）。

## 一百四十九、去真机化闭环验证（2026-12-30）

维护者明确要求（2026-12-30）：「我们没有真机给你去测试用，这种依赖真机的地方，你自己想各种办法解决，mock也好还是模拟也好，你自己闭环掉」。本节登记 `spec/vm-tests/cases.toml` 中原 26 条 `method = "real"`、2 条 `method = "vm-approx"` 以及 `docs/mac-proof-checklist.md` 全量未结条目的自动化替代方案、产品缺陷发现与剩余物理差别保证；详细逐条映射见 `spec/no-real-mac.md`。

### 149.1 自动化替代体系（`real` 与 `vm-approx` 归零）
1. **真实网关协议对照（`SIM-01`）**：在 Linux CI（`rust-linux`）使用同一个真实 `openconnect` 同时连接真实 `ocserv` 服务端与本仓库 `scripts/vm-tests/mock_cstp_gateway.py`，逐项对比初始表单、错密码拒绝、Cookie 颁发、CSTP `CONNECT` 响应头、DPD/Keepalive、`REKEY (6)` 应答、`SIGTERM` 注销令旧 Cookie 失效、`Session-Timeout` 与服务端 `DISCONNECT` 踢下线。`rust-linux` 实测 14/14 协议对照项一致，唯一已知差异为畸形 Cookie 时 `ocserv` 不回标准 HTTP 状态行（或以 503 + `X-Reason: Cookie is not acceptable` 拒绝）而模拟网关回 `401`——两者均拒绝连接，注销后的真 Cookie 两者均返回 `401`，且 `ocserv` 503 拒会话文案已由 §151（`DROP-22`）专项覆盖，故模拟网关无需改动。
2. **网关行为档案与未知变体（`SIM-02`）**：`scripts/gateway-profiles-test.sh` 使用真实 `openconnect` + `AlwaysConnectHelper` 整环跑完 DESIGN 已实测的批准通过/超时/拒绝两次、错密码、横幅误导词、证书过期 `<error id="86">`、302 跳转、连踢 3 次停下，以及未知非标准中英文拒绝、空消息重发密码、502/503/200 HTML 门户页、未知断开原因，验证故障关闭、不锁账号、不死循环、0 凭据泄漏。
3. **GitHub 真实 macOS 15 / Intel / 26 实装闭环（`HWR-01`～`03`，覆盖 `C-14` 与 `N1`～`N6`）**：新增 `scripts/ci-macos-e2e-runner.sh` 及三个顶层 CI 任务 `macos-15-e2e`、`macos-15-intel-e2e`、`macos-26-e2e`（由 `ci-scope.py` 的 `os_e2e` 专用范围控制 PR 触发，合入 main 与发版全跑）。每个任务在临时钥匙串现生成现销毁自签证书，先验证 ad-hoc 签名包被拒绝，再完整执行手动 `sudo dev-helper.sh install` 实装 App/后台服务/`network-fallback`、`alwaysconnect-proxy` `nobody` 降权、真实模拟网关隧道、带 45 秒独立超时兜底的真实 `pf` 锚点装载/拦截/恢复，以及 `reset-network.sh` + `uninstall.sh` 零残留卸载。
4. **来宾睡眠/暗唤醒、硬断电、磁盘满、UDP/TCP 阻断与全量 `real`/`vm-approx` 升级**：
   - `scripts/vm-tests/host.py` 与 `sleep_fixture.py` 新增宿主机侧 `Guest.pause(seconds, cycles, awake_between)`（`SIGSTOP`/`SIGCONT` 外包 `finally` 防卡死，供 `SLP-03`、`ROUTE-03` 与丁批 `TIME-05` 共用）及 `Guest.power_cut_and_reboot()`（`SIGKILL` 模拟拔电源硬断电，重建 gvproxy 帧套接字后核对新 `kern.bootsessionuuid` 与开机零封网，`SYS-01`）。
   - `scripts/vm-tests/faults.rb` 扩展 `clock-jump` 支持 `-7200..+7200` 正负偏移，新增 `sleep-wake`（含 `probe-pmset` 探查来宾 `pmset sleepnow` 与多轮 `dark-wake`）、`block-udp`/`block-tcp`（静默丢包测试 `pf` 锚点，`TRJ-03`）与 `disk-full`（8 MiB APFS 映像写满触发真 `ENOSPC`，`SYS-02`）。
   - `HY-05` 与 `EGR-14` 增加 `router-switch`（换第二台路由器与出口国家切换）升级为 `vm`；原 26 条 `real` 用例中 11 条与现有 `OWN-TUN-*`/`WIZ-03`/`CIMP-03`/`TRF-02`/`DIAG-*`/`EGR-*`/`IMM-*` 重复的用例经对照后直接精简删除（并将 `APR-03` 的「气泡不抢前台窗口焦点」独有断言并入 `OWN-TUN-16`），其余 15 条升级为无替代 `vm`（13 条）或 `mock`（2 条：`OWN-05`、`SGP-01`），另新增 `SIM-01`～`SIM-06`、`HWR-01`～`HWR-03`、`SYS-01`、`SYS-02`、`PERF-01`，移除 `[groups.real-mac]`。全仓 365 条用例中 `real = 0`、`vm-approx = 0`（由 `scripts/vm-tests/test_no_real_mac_registry.py` 守门）。

### 149.2 本轮发现并修复的产品缺陷
- **`scripts/dev-helper.sh` 手动 `sudo` 安装的 `codesign` requirement 语法缺陷**：`macos-15-e2e` 在真实 macOS 15.8.3 ARM64 上首次暴露 `dev-helper.sh:274` 写了非法语法 `-R='certificate leaf exists'`，导致手动终端 `sudo dev-helper.sh install` 在验签时报错 `Requirement syntax error: unexpected token: exists`（此前 App 传 `--verified-snapshot` 且桩测试未跑真 `csreq` 而被掩盖）。已改为 `-R='certificate leaf[subject.CN] exists'`，用真 `/usr/bin/csreq` 扫描全仓全部 6 处 `codesign -R` / `SecRequirementCreateWithString` 表达式并在 `scripts/network-fallback-test.sh` 固化静态防回归检查，同时在 `ci-macos-e2e-runner.sh` 补齐 ad-hoc 包拒绝反例与完整手动安装正例。

### 149.3 替代不了的物理差别与故障关闭保证
- **真实公司网关私有固件/文案变更**：无法预演未见过的厂商私有修改；产品保证任何认不出来的表单或立即重发密码即停不锁号、认不出来的断开原因连踢 3 次停下、全程保持断线保护（`SIM-01`、`SIM-02` 守门）。
- **Apple Silicon 真实合盖电源态与硬件 Wi-Fi 射频切换**：来宾无物理合盖芯片与 Wi-Fi 射频；产品不依赖单一唤醒事件，在含睡眠单调时钟（`ac_oc_woke`）、网络路径失效、网关探测失败三条独立路径上收敛且断线期故障关闭（`SLP-03`、`SIM-04`、`SIM-05` 守门）。
- **商业第三方内核/套接字过滤扩展共存**：来宾未安装公司安全软件；对已实测的吞尾数据与自检丢包特征已在协议层加固并有高并发回归守门，绝不绕过或篡改其过滤规则。
- **绝对真机性能基线**：虚拟机绝对值不同于物理机；改为同一来宾跨版本（上一正式版 vs 当前候选版）同条件相对对比并设硬回归容差（`PERF-01` / `EGR-20`）。

### 149.4 实测验证级别与记录
- **Linux CI 对照实测（`SIM-01`）**：GitHub `rust-linux` 实测通过（14/14 协议项一致，已知差异 1 项：`bogus_cookie_status` `ocserv=None` vs `mock=401`）。
- **GitHub 机器实测（`HWR-01`～`03`）**：`macos-15-e2e` 在实机上捕获并证实修复 `dev-helper.sh` 非法 codesign 语法缺陷；含 ad-hoc 反例与手动 `sudo` 正例的完整 `macos-15-e2e` / `macos-15-intel-e2e` / `macos-26-e2e` 三平台闭环随集成线程推集成分支在 GitHub Actions 统一跑通。
- **模拟整环与本机断言（已实跑通过）**：
  - `scripts/build-local.sh`（签名 `AlwaysConnect Local Dev`）：通过；
  - `SIM-01`（macOS `ocserv-parity-test.py --mode mock-only` + `mock-cstp-gateway-test.py` 13/13）：通过（同时修复 macOS `--script-tun` 子进程管道继承挂起）；
  - `SIM-02`（`scripts/gateway-profiles-test.sh`）：26/26 项全部通过（10 个已实测与未知变体档案，0 凭据泄漏）；
  - `SIM-03`（`network_guard::login_deadline` 11/11 + `oc_engine::tests::session_and_policy_tests` 34/34）：45/45 通过；
  - `SIM-04`（`DropHistoryTest` 10 次暗唤醒折叠与时钟回拨 + `network-fallback-test.sh` 7/7 静态 `codesign -R` 经真实 `/usr/bin/csreq` 核对）：通过（`SIM-04` 的 Rust `login_resilience_tests` 及 `SIM-05`/`SIM-06`/`OWN-05`/`SGP-01` 交集成线程 CI 统一运行）；
  - 仓库静态与元测试：`test-cases-check.py`（365 条用例，32 功能，41 CLI 动作，`real = 0`、`vm-approx = 0`）、`test-cases-check-test.py`、`feature-coverage-check-test.sh`（30/30）、`arch-guard-check.py` & `test`（13/13）、`release-ci-test.py`（20/20）、`ci-scope-test.py`（19/19）、`test_sleep_fixture.py`、`test_no_real_mac_registry.py`、`test_faults_used.py`、`test_harness_fixes.py`、`test_gateway_events.py` 全部通过。
- **虚拟机实测（macOS 27.3.1 签名来宾，gvproxy 用户态网络，单槽分批；按真实执行尝试逐条计次，不含宿主机盘满 `HOST-01` 预检拦下或批次异常中断导致的 `not-run`）**：
  - **8 条核心无替代用例（实跑 15 次，通过 8 次，失败/阻塞 7 次，均为测试脚本/夹具问题，修复后复跑各 1 次通过）**：
    - `KEY-02`：共 1 次（1 通过，0 失败；`ef9e06f1`；快捷键设置与无辅助功能权限发送组合键不崩溃）；
    - `NTF-03`：共 1 次（1 通过，0 失败；`ef9e06f1`；断线保护与面板等价入口）；
    - `SEC-08`：共 1 次（1 通过，0 失败；`64879699`；第二标准账户隔离 + 篡改副本严格验签拒绝 + 干净退出无残留）；
    - `UPD-05`：共 1 次（1 通过，0 失败；`64879699`；从 GitHub 上一正式版 `0.7.35` 开启断线保护升级到 `0.7.36`，后台服务自动换版 PID `920 → 1131`）；
    - `SYS-01`：共 2 次实际尝试（1 阻塞，1 通过；另前期 `91a3f850` 在记次前触发宿主机 `power_cut_and_reboot` 的 `PosixPath.startswith` 异常，由 `c9947023` 修复；首跑 `c9947023` 硬断电重启后 `kern.bootsessionuuid` 变更与 0 条 PF 已通过，但紧接 `_https` 9 秒超时，`e40c5753` 补 30 秒重试后 1 次通过）；
    - `SLP-03`：共 3 次（2 失败，1 通过；`ef9e06f1` 两次在 `wait --until` 报「等钥匙串授权超时」，原因是 `sleep_fixture.watch_pause_requests` 占用 `during` 回调但未放行来宾钥匙串/本地网络弹窗；`64879699` 补 `approve_prompts=True` 后 1 次通过，实测来宾 `pmset sleepnow` 返回 `exit=71 / 0xe00002e2` 不支持，改由宿主机 `SIGSTOP/SIGCONT` 15 秒冻结 + 3 轮暗唤醒 + 时钟推进 + `router-switch` 全恢复）；
    - `RCV-05`：共 3 次（2 失败，1 通过；`ef9e06f1` 两次报 `Generated recovery .command is missing or not executable`，原因是脚本误以为 `refresh-recovery-shortcut.sh` 会在空桌面新建快捷方式，而设计契约仅原地刷新已有带 §24.6 标记的自有脚本；`64879699` 按契约预置自有脚本并同步核验保护个人文件/符号链接后 1 次通过）；
    - `PERF-01`：共 3 次（2 失败，1 通过；`64879699` 两次报 `EGR-20 did not publish the expected detached case marker`，原因是 `quality_system_cases._run` 硬编码读 `EGR-20/{variant}/result.json` 而非 `output.name`；`6bf00bb6` 改用 `output.name` 后 1 次通过，同来宾 `0.7.35 → 0.7.36` 4 阶段均在回归预算内）；
  - **其余 10 条无重复升级用例（实跑 14 次，通过 10 次，失败/阻塞 4 次，均为测试脚本/夹具问题，修复后复跑各 1 次通过）**：
    - 一次通过（7 条）：`HY-05`（1/1，`91a3f850`，同网 `link-down` + `router-switch`）、`EGR-14`（1/1，`c9947023`，`router-switch` + 源站国家 `US → JP` 翻转拦截再恢复）、`DNS-20`（1/1，`40b7987b`）、`NQ-02`（1/1，`e40c5753`，`dummynet slow` 350ms/15% 丢包 + 0 组播误报）、`SPD-03`（1/1，`d9686dfb`）、`LAN-03`（1/1，`d9686dfb`，关分流无 53 监听下 `192.168.200.1` 连着/封网/重连全可达）、`ADD-02`（1/1，`1c48a054`）；
    - 修脚本后通过（3 条）：`SYS-02`（共 2 次：1 次 `inject-failed`，1 次通过；`40b7987b` 因 `faults.rb` 未放行 `disk-full` 参数，修复 `91a3f850` 后 `c9947023` 通过，实测 8 MiB APFS 触发 `ENOSPC`）、`TRJ-03`（共 2 次：1 次 `blocked` 360 秒超时，1 次通过；`40b7987b` 因 `HYSTERIA_VAULT_CASES` 漏登记 `TRJ-03` 卡在钥匙串弹窗、脚本取不存在键 `server_ip` 及 `faults.rb` 漏 `block-udp`/`block-tcp` 参数，修复 `91a3f850` 后 `c9947023` 通过）、`DROP-04`（共 3 次：2 次失败，1 次通过；`c9947023` 两次报 `Expected a registered protection case`，因 `protection_cases.py` 白名单漏 `DROP-04`，修复 `e40c5753` 后通过）；
  - **对照组回归实测**：`OWN-TUN-03`（共 1 次，1 通过，0 失败；`64879699`，连断 5 次，物理抓包 `forbidden_packets = 0`，`logins = 0`）、`OWN-TUN-14`（共 1 次，1 通过，0 失败；`64879699`，掉线期间改 DNS/分流/`no-address`，`forbidden_packets = 0`，`logins = 0`）；
  - **精简删除前已跑过的 7 条重复用例与 `DROP-15` 重登根因定位**：
    - `CIMP-02`（1/1 通过，`40b7987b`）、`TRF-04`（1/1 通过，`40b7987b`）、`IMM-08`（1/1 通过，`1c48a054`）、`DIAG-10`（1/1 通过，`1c48a054`）、`PRX-18`（共 4 次：3 失败 1 通过；`e40c5753` 3 次因 `CSTP_PACKET_OBSERVER` 白名单漏 `PRX-18` 及 1 次宿主机离线，`d9686dfb` 补白名单后通过）、`TDNS-03`（共 4 次：0 通过 4 失败；`d9686dfb`/`1c48a054` 均在 `config set` 报 `Cisco 的 DNS 或内网规则写法无效`，后因与 `OWN-TUN-01`/`DNS-07..09`/`TDNS-01..02` 重复而删除）、`DROP-15`（共 6 次：0 通过 6 失败；前 4 次为抓包观察器白名单/缺 `direct` 基线脚本错误，后 2 次 `1c48a054` 物理抓包 0 泄漏但报 `Coming back took 1 logins at the gateway instead of 0`）；
    - **`DROP-15` 多登录 1 次的逐行根因（非本分支回归，属既有策略边界）**：`1c48a054` 的 `cases_no_real_mac_tunnel.rb:21-23` 先置位 `reject-connect` 再执行 `kill-openconnect-1`（`SIGKILL` 杀 `openconnect`）。来宾日志显示 `openconnect` 退出后引擎先用已存 Cookie 拉起新进程（`attempt 2, credential cookie`），`mock_cstp_gateway.py:290-292` 见 `reject-connect` 返回 `HTTP/1.1 503 Service Unavailable` 并关流（`connect-rejected`）。新进程在 `connect` 钩子触发前退出，其输出 `Got inappropriate HTTP CONNECT response: HTTP/1.1 503 Service Unavailable` 命中既有产品逻辑 `core/src/oc_engine/hand_back.rs:16-19` 的 `gateway_answer()`，将 `gateway_answered` 置 `true`，导致 `hand_back.rs:41-44` 的 `session_may_live()` 返回 `false`，随后 `core/src/oc_engine/lifecycle.rs:1051-1056` 在第 1053 行删除 `session.json` 并立即发起 `attempt 3, credential password` 重登（`login-complete: 1 → 2`）。对照：`OWN-TUN-14`（`cases_connected.rb:582-586`）用 `drop-tunnel` + `reject-connect` 使原 `openconnect` 存活并在进程内重试 `CONNECT`，不触发 `lifecycle.rs:1051`，故 `logins = 0`；而同样组合 `reject-connect` + `kill-openconnect-1` 的既有 `OWN-TUN-09`（`cases_connected.rb:325-340`）原本就按此行为断言 `logins: 1`。同时注明实网风险边界：若真实网关在 `openconnect` 崩溃重启瞬间返回临时 HTTP 503（而非 401），`hand_back.rs:16-19` 当时会把 503 与 401 同等视为会话失效并清 Cookie 触发一次额外密码登录（该问题随后已在 §151 专门修复）。
  - **宿主机隔离与收尾核对**：全部批次宿主机网络无变化，收尾 `host.py cleanup` 核对残留克隆 `0`、测试盘 `0 B`、基线盘 `28.0 GiB`、可用磁盘 `62.4 GiB`。

## 一百五十、正式 App 测试环境变量隔离与更新脚本环境白名单（2026-12-30）

### 150.1 风险与边界
- 非 root 正式 App 若响应测试用环境变量，普通进程或启动环境即可篡改清单源、更新源、清单目录、中继日志路径甚至执行指定代理程序；同时 `UpdateChecker.scriptEnvironment` 此前直接拷贝整个 `ProcessInfo.processInfo.environment` 传给内置 `install.sh`，会把 `ALWAYSCONNECT_RELEASE_SIGNER`、`ALWAYSCONNECT_DOWNLOAD_PREFIX` 等测试变量透传进去，削弱正式发布包的签名校验和下载源限制。

### 150.2 隔离机制
- **编译期彻底移除（不进正式产物）**：
  - `ALWAYSCONNECT_TEST_PROXY_ENGINE`（`core/src/split_proxy/managed/process.rs` 与 `Sources/Helper/HelperDaemon.swift`）与 `ALWAYSCONNECT_RELAY_LOG`（`core/src/relay_log.rs`）分别门控在 Rust `#[cfg(any(test, feature = "test-stubs"))]` 与 Swift `#if ALWAYSCONNECT_TEST_ENV` 下；正式 App、Helper、CLI 均不开启这两项开关。
  - `scripts/relay-test.sh` 使用独立目录 `core/target-test-stubs` 编译 `--features test-stubs`，不污染 `core/target/release`。
- **root 拥有标记文件（仅供签名来宾虚拟机夹具）**：
  - 其余 4 个非执行类覆盖变量（`ALWAYSCONNECT_GEO_FEED`、`ALWAYSCONNECT_UPDATE_URL`、`ALWAYSCONNECT_GEO_DIR`、`ALWAYSCONNECT_GEODATA`）统一经 `Sources/Shared/TestEnvOverrides.swift` 调用 Rust 核心 `core/src/test_env.rs`（`ac_test_env_overrides_allowed`）判定：
    - 本机自编 Swift 夹具（`geo-update-test.sh`、`config-share-test.sh`、`connections-ui-test.sh`、`list-rules-test.sh`、`update-check-test.sh`、`install-test.sh`）编译时传 `-D ALWAYSCONNECT_TEST_ENV`，不依赖标记文件；
    - 正式构建仅当 `/Library/Application Support/AlwaysConnect-test-env` 通过严格校验时才放行：逐级 `lstat` 父链（非符号链接、`uid == 0`、无组/他写位 `0o022`），对标记文件 `open(O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)` + `fstat` 校验常规文件、`uid == 0`、`gid == 0`、无特殊位与组/他写位（`(mode & 0o7022) == 0`）且内容精确匹配 `alwaysconnect-test-env-v1\n`。
    - 仅虚拟机夹具（`scripts/vm-tests/host.py` / `lifecycle_cases.py`）在运行 `GEO-01`、`GEO-02`、`UPD-01`、`UPD-07` 时由来宾 root 临时创建并在结束时删除；安装脚本与 App 绝不创建它。
    - `scripts/uninstall.sh`（及 `scripts/uninstall-test.sh`）一并清理该标记文件。
- **HTTPS 强制与 `127.0.0.1` 窄口**：
  - `GeoUpdater` 与 `UpdateChecker` 正式路径仅接受 `https`（含 `FeedRedirectGuard` 拦截降级重定向）；仅当测试覆盖被授权时额外允许精确 `host == "127.0.0.1"` 且无 `user`/`password` 的 `http`，仍拒绝 `localhost`、其他主机和 `file://`。
- **`install.sh` 环境白名单**：
  - `TestEnvOverrides.installScriptEnvironment` 改为白名单，仅传递 `PATH`、`HOME`、`USER`、`LOGNAME`、`TMPDIR`、`SHELL`、`LANG`、`LC_ALL`、`LC_CTYPE` 及经 `isAllowedFeedURL` 校验后的 `ALWAYSCONNECT_RELEASES_API`；正式构建绝不透传 `ALWAYSCONNECT_RELEASE_SIGNER`、`ALWAYSCONNECT_DOWNLOAD_PREFIX`、`ALWAYSCONNECT_INSTALL_NO_OPEN` 或任意外部环境变量。
- **架构门禁与发布包静态扫描**：
  - `scripts/arch-guard-check.py` 强制禁止 `Sources/App/` 直接读 `ProcessInfo.processInfo.environment`，强制登记 `Sources/App/`、`Sources/Shared/`、`core/src/` 中所有 `ALWAYSCONNECT_*` 字面量及用途，并禁止 `project.yml`、`scripts/build-local.sh`、`scripts/package-release.sh` 开启 `test-stubs` 或 `ALWAYSCONNECT_TEST_ENV`。
  - `scripts/package-release.sh` 静态扫描正式打包的 App、Helper、CLI 二进制，禁止出现 `ALWAYSCONNECT_TEST_PROXY_ENGINE` 与 `ALWAYSCONNECT_RELAY_LOG`。

### 150.3 验证级别
- Rust 单测（`core/src/test_env.rs`）：覆盖常规文件 `0644`/`0444`、缺失、目录、符号链接、父目录符号链接、组/他可写权限、错属主/属组、错内容与正式路径默认关闭。
- 脚本与编译验证：`scripts/env-isolation-test.sh`（无测试开关正式编译产物 + `-D ALWAYSCONNECT_TEST_ENV` 对照）、`scripts/arch-guard-check-test.py`、`scripts/uninstall-test.sh`、`scripts/geo-update-test.sh`、`scripts/update-check-test.sh`、`scripts/install-test.sh`、`scripts/list-rules-test.sh`、`scripts/config-share-test.sh`、`scripts/relay-test.sh`。
- 签名虚拟机双向端到端用例（待集成后虚拟机实测）：无标记 `SEC-09` 验证正式签名包零请求/零落盘/零执行；同产物挂标记运行 `GEO-01`、`GEO-02`、`UPD-01`、`UPD-07`。

## 一百五十一、重连遇 HTTP 503 等暂时性错误保留会话（2026-12-30）

### 151.1 问题与 openconnect 9.21 实测输出
- **现象与根因**：戊批在 `DROP-15` 排查中发现，重连时网关返回 HTTP 503（暂时不可用），`core/src/oc_engine/hand_back.rs` 原把任意 `Got inappropriate HTTP CONNECT response: ` 与 `VPN service unavailable; reason: ` 一律记为 `gateway_answered = true`，导致 `lifecycle.rs` 立即删除 `session.json` 并用密码重登，多弹一次手机确认。
- **本机 `openconnect 9.21` 实测（`--cookie-on-stdin --dump-http-traffic` 对回环 HTTPS 逐码验证）**：
  - `401 Unauthorized`：`Got inappropriate HTTP CONNECT response: HTTP/1.1 401 Unauthorized` + `Cookie was rejected by server; exiting.`（exit 2）；
  - `403 Forbidden`：`Got inappropriate HTTP CONNECT response: HTTP/1.1 403 Forbidden`（exit 1）；
  - `503 Service Unavailable`：openconnect 不打印 `Got inappropriate HTTP CONNECT response`，而是单独打印 `VPN service unavailable; reason: <X-Reason 或 <unknown>>`（exit 1）；当 `ocserv` 以 503 拒假 Cookie 时，`X-Reason` 含 `Cookie is not acceptable` 等明确拒会话文案；
  - `429`、`500`、`502`、`504` 与未知状态码（如 `520`）：均打印 `Got inappropriate HTTP CONNECT response: HTTP/1.1 <CODE> <REASON>`（exit 1）；
  - `openconnect 9.21` 在非 200 的 CSTP `CONNECT` 上默认不转储响应头，但 HTTP 表单/未来版本或代理可能输出 `< Retry-After: ...` 或 `Retry-After: ...`。

### 151.2 分类、退避与上限契约
- **明确拒绝会话（立即作废 `session.json` 并密码重登一次）**：`401`、`403`，以及已有实测依据的拒会话文案（`Cookie is no longer valid`、`Cookie was rejected by server`、`Cookie is not acceptable`、`VPN session expired`，以及 `VPN service unavailable; reason: ...` 中 `reason` 明确含 `cookie` / `session expired` / `invalid session` / `unauthorized` / `forbidden`）。
- **暂时性错误（保留 `session.json` 用原会话重试）**：`503`（`VPN service unavailable; reason: ...` 不含上述拒会话词或 `HTTP/1.x 503`）、`502`、`504`、`429`、`500` 及所有认不出的非 2xx 状态码；`2xx` 不判为拒绝。
  - 若输出中带 `Retry-After`（支持秒数与 RFC 7231 HTTP-date，含可选 `< ` 前缀），尊重该延迟并设上限 **60 秒**（0 或过期时间回落常规退避）；无 `Retry-After` 时走现有退避。
  - 界面与诊断状态显示 `VPN 服务器暂时不可用，正在重试`（断线保护开着时前置 `网络已拦截 · `，且在 `login_failure_detail` / `diagnostics::detail` 白名单放行）。
- **上限与防重复重登**：连续暂时性错误达到 **5 次或 3 分钟（取先到）** 后，删除 `session.json` 并密码重登**仅一次**（`cookie_fallback_used = true`）；若此后继续 503，不再二次删除会话或重复密码登录。成功建立隧道（`AC_HOOK connect`）后重置 `cookie_fallback_used` 与暂时性计数/计时。
- **断线保护与手动操作**：断线保护开启期间全程持锁拦截（零 pf 清空）；用户随时可手动断开；手动重新登录新建引擎实例不受影响。

### 151.3 模拟网关拆分与验证级别
- `scripts/vm-tests/mock_cstp_gateway.py` 拆分两种控制文件：`reject-session` 返回 HTTP **401** 并记 `session-rejected` + `connect-rejected`；`reject-connect` / `unavailable-connect` 返回 HTTP **503**（文件写入内容时附带 `Retry-After` 头）并记 `connect-rejected`。
- `OWN-TUN-09`（`scripts/vm-tests/cases_connected.rb`）同步改为两段验证：先用 `reject-session`（401）断言重连 `logins: 1`，再用 `reject-connect`（503）断言保留会话 `logins: 0`。
- 自动化单测与整环回归（`DROP-22`）：`core/src/oc_engine/hand_back.rs` 单测 + `core/src/oc_engine/transient_gateway_tests.rs` 整环（覆盖 401/403/500/502/503 带与不带 `Retry-After`/504/429/未知码 520/无响应断开、503 恢复 0 次登录、持续 503 达 5 次与时间窗上限仅重登 1 次、上限重登拿回新会话后建隧道又连遇 503 绝不二次要手机确认、断线保护全程不漏与随时断开、手动重登不受影响）及 `scripts/mock-cstp-gateway-test.py`；提交 `c21bec52` 保留未修复代码上的复现用例。待本机负载回落或集成 CI 跑通 Rust 单测与虚拟机 `OWN-TUN-09`。

## 一百五十二、消除只开代理出口保护竞态误拒与控制通道拒绝误报（2026-12-30）

### 152.1 只开代理启用出口保护后的并发误拒（`PRX-20` 根因修复）
- **现象与根因**：在只开代理模式下启用出口保护后，首次访问受保护 HTTPS 网站偶发被立即重置（`curl 35`）。查清非测试服务端未就绪，而是产品内两处并发竞态：
  1. App 端 `HelperClient.applyEgress` 在 `setEgressProtection` 返回成功后异步触发 `syncProxyOnly()` → `setDirectRuleText`，即使规则未变，`ProxyOnly::update_rules` 仍无条件调用 `sync_all(None)`，后者无条件调用 `ctl.update(cfg)` 递增 `epoch` 并作废正在进行中的首条 `probe_via_relay`（返回 `"block"` 导致 TCP RST）；修改无关分流规则也会触发同一无谓作废。
  2. `Routing::set_egress` 每次同步都先执行 `prev.set_relay_opener(None)` 再重新写入 `g.set_relay_opener(Some(opener))`，即使新旧为同一个 `Controller` 也会短时清空 `relay_opener`，并发到达的 `check_connection` 见到 `None` 即立即拒绝（TCP RST）。
- **修复契约**：
  - `ProxyOnly::update_rules` 仅在「规则列表未变化且当前无重定向错误（`self.error.is_none()`）」时直接返回；上次重定向失败（`REDIRECT_FAILED`）时再次推送相同规则仍会重试 `sync_all(None)` 恢复。
  - `ProxyOnly::sync_all` 改为调用 `Controller::update_if_changed`，仅在出口保护配置实际变化时刷新 `epoch` 与缓存（换网仍走 `ctl.invalidate()`，代理变更仍走 `reconcile_proxies`）。
  - `Routing::set_egress` 先在新 `RelayGate` 安装 `relay_opener` 并替换 `self.egress`，仅当旧控制器与新控制器不是同一实例（`!RelayGate::same_controller`）时才清空旧 `relay_opener`，彻底消除并发空窗。
- **验证级别**：Rust 确定性并发单测（`core/src/split_proxy/tests/foresight_tests.rs`：`proxy_only_noop_and_unrelated_rule_updates_do_not_abort_inflight_egress_probe`、`set_egress_reattaching_same_controller_never_drops_relay_opener`；`core/src/proxy_only.rs`：`update_rules_with_same_lines_retries_after_redirect_error`），修复前均稳定复现失败、修复后稳定通过；待集成后经虚拟机 `PRX-20`（无重试）复验。

### 152.2 控制通道被立即拒绝时消除 `ac_control_connect` 的 `EINVAL` 误报（`SEC-01` 根因修复）
- **现象与根因**：`SEC-01` 连续 20 次以未签名客户端连控制套接字时，第 13 次偶发返回 `unavailable`（「菜单栏 App 未运行，或控制通道不可用」）而非 `rejected`，但 App 与控制服务并未退出或重启。`ControlClient.swift:170` 已对对端挂断后的 `setsockopt` `EINVAL` 做了容忍，但 `core/src/control/socket.rs` 的 `connect()` 在 `connect_timeout()` 之后调用 `socket.set_write_timeout(Some(5s))?`；当服务端在 `acceptReady()` 里校验签名失败并立即写回拒绝报文后挂断时，macOS 对已挂断 Unix 套接字的 `setsockopt(SO_SNDTIMEO)` 返回 `EINVAL`（`os error 22`），导致 `ac_control_connect` 返回 `-EINVAL`，上层误判为「App 未运行」。
- **修复契约**：在 `connect()` 中将 `socket.set_write_timeout(Some(5s))?` 移到 `socket.connect_timeout(...)` 之前，确保无论服务端多快拒绝并挂断，客户端都能拿到有效描述符并读出缓冲区里的 `rejected` 报文。
- **验证级别**：Rust 确定性并发单测（`core/src/control/socket.rs::tests::connect_survives_immediate_peer_rejection_and_hangup`），修复前稳定在 300 次内复现 `os error 22 (EINVAL)` 失败，修复后连续 5×500=2500 次全过。

### 152.3 鼠标在底部工具栏上时锁定面板窗口高度（`UI-07` 根因修复）
- **实测测量**：打开菜单栏面板时，`PanelPathCard` 初始 `pending` 面板高 `502.0 pt`，`NetworkQuality` 首轮探测（最长 2.5 s，后每 2 s 复测）、更新提示或报错出现后，面板向下拉伸（2 行建议 `+34 pt`、`UI-07` 2 行建议 + 2 行提示 `+72 pt`、3 行建议 + 链接 + 2 行提示 `+87 pt`），把底部工具栏（「设置」「诊断包」「恢复网络」「退出」）在鼠标底下推走。
- **修复契约**：
  - 正常状态面板保持原有紧凑高度（`502 pt`，底部不预留空白）。
  - 在 `PanelHostingView` 通过单个 AppKit `NSTrackingArea`（无计时器，绑定底部 `56 pt` 工具栏区域并在 `mouseEntered`/`mouseExited` 校验 `trackingArea === toolbarTracking`）配合 `PanelController.place` / `nextFrame`：鼠标位于底部工具栏上时，忽略增量 `setFrame` 并记 `deferredResize`，多出的网络卡、更新提示或报错内容留在上方 `ScrollView` 内，底部工具栏纵坐标位移为 `0.0 pt`；鼠标移出底部工具栏（含 `updateTrackingAreas()` 重算时 `pointerInToolbar` 从 `true` 变为 `false` 且不会触发 `mouseExited` 的情形）后立即按最新 `fittingSize` 调整窗口高度。
  - 「退出」与「恢复网络」确认行放在底部分隔线上方、滚动区下方；「断开」与「出口保护切换/暂停需重连」确认行保留在开关下方原位置（断开仍保留 `scrollTo`）。上述全部五处内联二步确认行显示期间，无论鼠标是否仍在底部工具栏，面板窗口高度均保持锁定（同步通知 `PanelController.confirmationActive`，确认行出现与消失时工具栏纵坐标均不变；期间网络卡、更新提示或报错变高仅留在滚动区，确认按钮与工具栏位移均为 `0.0 pt`），避免 `OWN-TUN-31` 中鼠标离开工具栏上移去点确认按钮瞬间解锁把确认按钮顶走；确认行收起且鼠标不在底部工具栏后再恢复自适应高度。
- **验证级别**：Swift 离屏 `NSHostingView` 回归测试（`core/scripts/ConnectionsUITest.swift` / `scripts/connections-ui-test.sh`），覆盖正常态 `502 pt` 基线、鼠标在工具栏上时网络卡最长建议加提示 / 更新提示 / 报错三种变高场景（按钮纵坐标 0 pt 偏移且溢出留在滚动区）、全部四类确认行（底部「恢复网络」「退出」与开关下方「断开」「出口保护」）出现与消失工具栏不动且显示期间无视鼠标位置在下方网络卡/更新提示/报错变高时确认按钮与工具栏坐标不变、收起后恢复自适应高度、`updateTrackingAreas()` 从 `true -> false` 无 `mouseExited` 触发推迟高度恢复；去掉确认行锁定修复前稳定失败；离屏输出 `disconnect-confirm.png` 供目检；待集成后经虚拟机 `UI-07` 与 `OWN-TUN-31` 复验。

## 一百五十三、第二轮交叉审查修复：恢复网络启停、退出收尾与多版本救急（2026-12-30）

对应 `review2-b` 的 R2-12A/B、R2-12C、R2-11A/B/C 与低项 4。

### 153.1 面板「恢复网络」期间后台服务被 launchd 重新拉起（R2-12A/B）
- **现象与原因**：`reset-network.sh --from-app`（面板「恢复网络」、「强制恢复网络」与 `dev-helper.sh recover` 共用）原只发 `launchctl kill SIGTERM` 与 `kill -9`，未先 `launchctl bootout`。恢复期间面板 2 秒轮询（`MachServices`）或 `kill -9` 触发 `KeepAlive.Crashed` 会立刻由 `launchd` 拉起新后台服务：不仅让结束前的最终复核（§145.4）误报「没能确认 AlwaysConnect 已停止」，若拉起抢在删 `guard.json` 之前还会执行 `adopt_at_start()` 把封网规则重新装回。同时原先 `launchctl bootstrap` 排在最终复核之前，重登记后立即被面板唤醒也会撞上同一误报。
- **做法**：
  - `stop_background_service` 与 `daemon_quiescent` 对 `--from-app` 与独立脚本统一先 `launchctl bootout system/com.alwaysconnect.app.helper`（绝不调 `launchctl disable`）并等待进程与登记均退出，再对残留进程 `kill -9`。恢复全程 `KeepAlive.Crashed` 与 `MachServices` 均无法拉起新服务。
  - 将空闲重登记移到最终安全复核（确认无残留进程、`guard.json` 已删、PF 锚点已空）之后，由 `reload_background_service` 执行并最多重试 3 次（规避 `bootout` 尚未完全释放域时的瞬态退出码 37）；在 `--from-app` 下即便前面的步骤报错，只要没有残留后台服务进程仍会重新登记空闲服务，不留「服务永久停用」状态。救急脚本仍不依赖 App 与网络。
  - 中断兜底：在 `EXIT` 清理 `on_recovery_exit` 中补上同等条件的空闲重登记（已 `bootout`、非 `--keep-unloaded`、无残留后台服务进程且尚未执行过重登记），并接管 `HUP`、`INT`、`TERM` 走同一出口，同时继续清理临时目录，避免脚本中途被中断后服务一直未登记到下次重启。
  - 残留进程提示：后台服务始终无法结束导致暂未重新登记时，`# 6 verify` 在普通恢复、清理检查和网页仍打不开三种回执中均明确提示下一步「请重启电脑，重启后后台服务会恢复正常（本程序开机时不会封网）」。
  - 面板与防重连：`HelperClient.resettingNetwork` 改为 `@Published`（同步进设置进程快照）；恢复期间 `PanelView` 在 `!manager.helperAvailable` 分支优先显示「正在恢复网络…」，不闪出「后台服务未运行：断线时无法封网 · 安装后台服务」，`HelperClient` 跳过 `refreshStatus()` 与 `probeHelperUnavailable`，且 `helperTransportLost` 传入 `resetting: resettingNetwork` 由 Rust 状态机（`core/src/on_demand/runtime.rs`）抑制 `recover_service`，不会自动重连 VPN。
- **验证级别**：脚本级（`scripts/reset-network-test.sh` 的 `from-app-race-harness.sh`、`interrupt-harness.sh` 与 `# 6 verify` 断言覆盖 4 种竞争、bootout 期间与之后 TERM/HUP/INT/异常退出中断兜底及残留进程重启提示；`scripts/helper-installer-test.sh` 覆盖面板状态与防自动重连接线；去掉修复前均确认失败）。已登记虚拟机回归用例 `OWN-TUN-31`（连模拟网关开断线保护 → 面板点「恢复网络」→ 核对不闪「安装后台服务」/不误报失败/不自动重连 → 再连成功），待虚拟机排队实跑。

### 153.2 恢复网络延迟写盘与收尾状态补齐（R2-12C）
- **现象与原因**：`ActionDispatcher` `"recover"` 原在弹管理员密码框之前就调用 `prepareForNetworkReset()` 写盘设置 `proxiesPaused = true`、`egressProtection.enabled = false` 并断开活跃连接；用户点取消密码框后，磁盘上的代理与出口保护仍保持关闭，没有恢复。同时 `networkResetFinished()` 未清 `helperUnresponsive` / `awaitingRestartRecovery`，`forcedRestoreDone()` 未调用 `pushDirectDomains()` / `refreshHeld()`。
- **做法**：
  - `prepareForNetworkReset()` 仅置 `resettingNetwork = true` 并暂停 `onDemandDisconnect`，不写盘、不停代理、不断开当前会话；`ActionDispatcher` 在 `NetworkReset.run` 返回之前不广播 `notifyPreferencesChanged()`。
  - 用户取消密码框（或未签名构建未实际执行恢复脚本）时调用 `networkResetCancelled()`，仅清除 `resettingNetwork` 并恢复 `onDemandDisconnect`，磁盘设置与当前连接原样保留。
  - 密码通过、脚本实际执行完毕（`.restored` 或已执行的 `.failed`）后，由 `networkResetFinished()` 写盘暂停代理与出口保护、清理本地中转与会话/恢复状态（含 `helperUnresponsive`、`awaitingRestartRecovery`、`proxyOnlyRunning`），并触发 `notifyPreferencesChanged()`、`refreshStatus()`、`refreshHeld()`、`pushDirectDomains()`。
  - `forcedRestoreDone()` 补齐 `refreshHeld()` 与 `pushDirectDomains()`，确保强恢复重登记后台服务后规则同步到位。
  - 恢复执行确认标记：`RootBootstrap.recoverScript` 仅在管理员授权与 root 验签全部通过、即将调用 `reset-network.sh`（并以 `2>&1` 合并输出避免 `osascript` 在非零退出时丢弃 stdout）前一刻输出固定行 `AC_RESET_STARTED=1`。`NetworkReset.classify`（由 `NetworkReset.run` 与 `HelperInstaller.forceRecover` 共用）见到该标记才判定脚本已执行；任何非 `-128` 的系统授权错误、未签名构建或验签失败均不含该标记，按取消处理（`networkResetCancelled()` / `forcedRestoreAbandoned()`）、原样保留磁盘代理与出口保护设置，并把真实错误原因展示给用户。
- **验证级别**：生产 Swift 代码接线单测（`core/scripts/on-demand-wiring.py` / `scripts/on-demand-test.sh`）、`NetworkReset.classify` 编译单测（`scripts/helper-installer-test.sh`）与 `RootBootstrap.recoverScript` 10 组执行标记行为断言（`scripts/privileged-bundle-test.sh`），去掉修复前均确认失败。

### 153.3 退出台账空转、退出重入与断开态后台服务崩溃重试（R2-11A/B/C）
- **R2-11A（退出时台账清理失败导致后台服务常驻空转）**：
  - 原因：正常退出释放 PF 后，若 `route-ledger` 清理失败，`localNetworkHeldLocked()` 恒返回 `true` 且无人再试 `undoJournalAtStart()`，使 `isFullyIdle` 永为 `false`，后台服务每 15 秒空转直至重启。
  - 做法：在 Rust `core/src/oc_engine.rs` 新增 `idle_exit_step`（经 `ac_oc_idle_exit_step` 暴露给 `HelperDaemon`）：有活跃会话或 PF 仍拦截（如 App 崩溃 120 秒宽限期）时绝不退出并清零计数；PF 已放开且仅剩 `route-ledger` 时，在快速退出（每 5 秒）与常驻空闲（每 15 秒）检查中最多重试 3 次 `undoJournalAtStart()`，若成功则立即走正常空闲退出，若 3 次后仍失败则保留磁盘台账供下次启动或恢复脚本处理并干净退出，不再永久空转。
- **R2-11B（强制恢复密码框等待期间再次 ⌘Q 重入退出）**：
  - 原因：弹出 `QuitRecovery` 强制恢复窗口前先将 `quitting` 复位为 `false`，选「强制恢复网络并退出」打开管理员密码框期间再按 ⌘Q 会重新进入 `applicationShouldTerminate:`。
  - 做法：在 `QuitRecovery.Phase` 显式区分 `idle` / `shuttingDown` / `awaitingForcedRecovery` / `exiting`；在关闭中或等待强制恢复弹窗/密码框期间收到重复 ⌘Q 返回 `.terminateCancel`（既不重入也不误杀正在运行的恢复），仅在用户取消或恢复失败时回到 `idle`；系统关机/注销仍立即放行。
- **R2-11C（断开状态下后台服务崩溃仅重试一次）**：
  - 原因：`scheduleRestartRecovery(wasActive: false)` 原把 `awaitingRestartRecovery` 置为 `false`，导致第 0 次 2 秒尝试超时后第 1～5 次重试全部被 `guard self.awaitingRestartRecovery` 提前截断，未连 VPN（如仅开分流代理或断开封网态）时服务稍晚拉起就永远停在未连接。
  - 做法：拆分 `restartRecoveryPending`（控制最多 6 次有界重试，收到应答或重试耗尽后清零）与 `awaitingRestartRecovery`（仅 `wasActive == true` 时屏蔽服务初连的 `disconnected` 推送）。断开态服务崩溃也会持续重试至服务应答，自动 `markHelperReachable()` 并 `pushDirectDomains()` 恢复分流代理/出口保护，且绝不自动连回 VPN。
- **验证级别**：Rust 单测（`core/src/oc_engine/recovery_tests.rs::idle_exit_step_retries_route_ledger_and_bounds_exit_when_pf_is_clear`）、生产 Swift 接线单测（`core/scripts/on-demand-wiring.py` / `scripts/on-demand-test.sh`）与 `QuitRecovery.Phase` 编译单测（`scripts/helper-installer-test.sh`），去掉修复前均确认失败。R2-11C 另由 `SVC-25`（`scripts/service-restart-sync-test.sh`）真正跑完重试：前三次没有回应时继续问，一直没有回应时问 6 次后停下；去掉修复后只问 1 次而失败。

### 153.4 升级后未更新后台服务时不复用旧版救急脚本（低项 4）
- **现象与原因**：`RootBootstrap.recoverScript` 为兼容磁盘满与移动 App（§140.3、§140.5）总是优先执行已装在 `/Library/Application Support/AlwaysConnect/network-fallback/reset-network.sh` 的 root 私有脚本；升级 App 后尚未更新后台服务时，该脚本仍是旧版本（缺少新版救急修复），而新 App 包内已有新版脚本。
- **做法**：`RootBootstrap.recoverScript` 与 `PrivilegedBundle.runRecover` 新增 `preferInstalled: Bool = true`，由 `NetworkReset.run` 与 `HelperInstaller.forceRecover` 传入 `HelperInstaller.installedHelperMatchesBundle`。版本一致时保持原有零写入快路径；升级后版本不一致（`preferInstalled == false`）时优先创建并深验签新版 App 快照执行新版 `reset-network.sh`，不将 `run_verified_snapshot` 置于 `||` 左侧（避免 bash 禁用函数内 `set -e`），对 `find`、`readlink`、`chown`、`chmod`、`codesign` 每一步均显式 `|| { echo … >&2; exit 1; }` 故障关闭，仅在 App 已被移动或 `mktemp`/`ditto` 失败（如磁盘满）时通过变量 `SNAPSHOT_UNAVAILABLE=1`（不占用退出码）回退到已验签的 root 私有已装脚本。
- **验证级别**：脚本与编译单测（`core/scripts/PrivilegedBundleTest.swift` / `scripts/privileged-bundle-test.sh` 验证两种顺序、`bash -n` 语法，并逐一注入 `readlink`/`chown`/`chmod`/`find`/`codesign` 失败、新版脚本退出码 2、磁盘满 `mktemp`/`ditto` 失败与移动 App 10 组行为断言；`scripts/helper-installer-test.sh` 验证两处调用方传参，去掉修复前确认失败）。

### 153.5 终审提权与隐私边界收口（R4-C1、R4-C2、R4-C5）
- `scripts/uninstall.sh`：root（`id -u == 0`）不再读取 `ALWAYSCONNECT_UNINSTALL_ROOT` / `ALWAYSCONNECT_UNINSTALL_HOME`，与 `ALWAYSCONNECT_RESET_CMD_TIMEOUT` 保持同一护栏（R4-C1）。
- `Sources/Helper/HelperDaemon+Handover.swift`：`ALWAYSCONNECT_DEBUG_CHILD_OUTPUT` 限制为仅 `TestSeam.isActive`（非 root 测试模式）生效，且 `shutdownFinish` 同步清空 `enginePasswords` 与 `pendingConnectPasswords`（R4-C2）。
- `scripts/dev-helper.sh`：手动 `sudo dev-helper.sh install`（无 `--verified-snapshot`）的快照在 `codesign --verify --strict --deep` 之前补齐外部符号链接拒止、`chown -R root:wheel` 与 `chmod -R go-w`（R4-C5）。
- **验证级别**：脚本级与编译单测（`scripts/uninstall-test.sh`、`scripts/network-fallback-test.sh` 与 `scripts/build-local.sh`，去掉修复前均确认失败）。R4-C2 由 `SEC-10`（`scripts/session-test.sh service-stop-forgets-passwords`）真跑：非测试环境不理会调试变量，停止时三处密码都清空；去掉修复后失败。原来的源码文字检查已删除。

## 一百五十五、第二轮用户路径对照修复：新旧升级混用、断线保护/出口连点竞态与跨重启令牌（2026-12-30）

第二轮按 12 条真实用户操作路径将集成代码与 `v0.7.33` 逐行对照审查后，本批收口下列 12 处产品缺陷与回归验证（含 `0.7.33 → 0.7.36` 混用期虚拟机用例 `MIG-05`）：

### 155.1 后台服务与核心引擎修复（R2-8A、R2-8B、R2-1A、R2-7B）
- **无证书直连中途开断线保护卡死预登录封网（R2-8A）**：`Sources/Helper/HelperDaemon.swift` `connect` 去重条件由 `activeParameters == parameters` 改为 `activeParameters == parameters && preparedLogin == nil && pendingLogin == nil`，避免无证书（`relay == nil`）连接进行中打开断线保护、`startLoginHolder()` 接管并挂起预登录封网后，后续同凭据 `connect` 误早退、旧引擎被 superseded 永远无法切入连接态规则而把用户卡死在封网里。
- **出口保护与断线保护连点交接期误清会话 Cookie（R2-8B）**：`HelperDaemon` 新增 `stoppingParameters` 记录 `startEngine` 交接中旧引擎的参数（手动断开 `releaseEverythingLocked` 与关停 `HelperDaemon+Shutdown.swift` 显式清 `nil`）。交接期间若因连点再次进入同账号 `startEngine`，按 `stoppingParameters` 判定 `sameLogin = true`，不再误判为换号而清空 `session.json`。另将底部 `@_silgen_name` 声明移至 `Sources/Helper/HelperDaemon+FFI.swift` 保持文件低于 1400 行门禁。
- **`pf-release-token` 跨重启不误归还（R2-1A）**：`core/src/network_guard.rs` `write_release_token` 保持第 1 行纯数字令牌兼容旧版，并在第 2 行写入 `boot=<boot_id>`；`read_release_token_state` 区分当前开机与跨重启旧令牌，`adopt_at_start` 跨重启启动时直接清除旧开机残留令牌且不装入 `s.pf.token`；`scripts/reset-network.sh` 与 `scripts/uninstall.sh` 同步比对第 2 行 `boot=` 与当前 `kern.bootsessionuuid`，不一致时只删文件、不调用 `pfctl -X` 也不报「归还防火墙引用」失败（无第 2 行按旧格式处理）。
- **3xx 重定向不计入暂时性失败预算（R2-7B）**：`core/src/oc_engine/hand_back.rs` 将 `HTTP/1.x 300..=399` 归入 `GatewayReply::None`，避免正常网关重定向消耗暂时性重试次数或过早触发密码重登。

### 155.2 App 侧混用期兼容、切换取消与超时对账（R2-10A/B/C、R2-7A、R2-5A/5B、R2-8C/D/E、低项 1/5）
- **新 App 配旧版 `v0.7.33` 后台服务混用期（R2-10A/B/C、低项 5）**：
  - `HelperClient.updateNetworkHeld` 在 `!HelperInstaller.installedHelperMatchesBundle` 时直接回落 `fetchNetworkHeld`（`getNetworkHeld`），不再经 `egressRPC` 返回 `nil` 导致掉线封网时界面与 CLI 谎报 `holding = false`（R2-10A）；
  - `resumeOwnSessionIfOrphaned` 在旧版后台服务上已连接且开着断线保护时不触发孤儿重连误打断，`startStoredConnection` 因旧版后台服务早退时复位 `loginIntentActive = false`（R2-10B）；
  - `syncProxyOnly()` 在连着旧版后台服务期间（`installedHelperOutdated && state != .disconnected`）跳过向旧服务推送退化直连名单，保留已生效的 `tunneldns` 策略（R2-10C）；
  - `ActionConfiguration.egressSaveFailureMessage` 与 `ActionDispatcher` 在旧版后台服务导致保存出口保护失败时，明确提示「后台服务还是旧版本，请先更新后台服务后再修改出口保护。」（低项 5）。
- **状态同步、切换与连点竞态（R2-7A、R2-5A/5B、R2-8C/D/E、低项 1）**：
  - 面板关闭时一旦进入持锁拦截，`updateNetworkHeld` 主动触发 `refreshPfConfirmed()` 刷新 `pfConfirmed`，断开且无锁后自动复位 `pfConfirmed = true`（R2-7A）；
  - `restartSession` 引入 `restartSessionGeneration` 代次取消令牌（被 `disconnect`/`disconnectByUser`/`switchServer`/`reconnect` 立即作废），并在重连前串联 `whenOwnEngineStopped` → `getStatus` → `fetchNetworkHeld` 确认直连（R2-5A）；`switchServer` 立即复位 `preparingEngine = false`（R2-5B），且仅在尚未拦截（`!networkHeld`）且处于已武装 2.5 秒冷登录准备窗口（`pendingProtectedStart != nil`）时调用 `disconnect()` 撤销后台服务的 `pendingLogin` 定时器防止 2.5 秒后误封网；若网络已处拦截（`networkHeld == true`）则严格保持故障关闭、不调用 `disconnect()` 并保留「服务器已切换，本次登录已取消。请先恢复直连。」提示（低项 1）；
  - `applyEgress` 发送前先 `proxyOnlyStartup.cancel()` 防止在途只开代理启动覆写新出口配置（R2-8C）；同版本后台服务下 `pushDropProtection` 3 秒超时不再锁死 `helperIgnoresDropSetting = true` 并调用 `refreshHeld()` 对账（R2-8D）；同版本后台服务下 `applyEgress` 3 秒超时（`answer == nil`）回推已持久化配置 `stored` 对齐后台服务与界面（R2-8E）。

### 155.3 验证级别
- **Rust 单测**：`hand_back::tests`（4/4，先证 301 红灯后绿）与 `network_guard::tests`（33/33，先证跨重启 `pf-release-token` 红灯后绿）。
- **Swift 整环与单元测试**：`scripts/session-test.sh` 新增 `drop-on-mid-connect-no-relay-starts-new-engine`（R2-8A）与 `drop-off-on-with-egress-keeps-session-cookie`（R2-8B），均先证红灯后与 6 条交接/重连回归共 8/8 绿灯；`scripts/gateway-status-test.sh`（R2-10A/7A 红→绿）与新增 `scripts/round2-app-fixes-test.sh`（R2-8D/8E、低项 1/5 红→绿，及 R2-5A/5B、R2-8C、R2-10C 全绿，已接入 `scripts/local-checks.sh`）。
- **虚拟机回归用例（已编写并登记，待虚拟机队列执行）**：`MIG-05`（`scripts/vm-tests/service_cases.py:case_mig_05` + `scripts/vm-tests/cases_service.rb:case_mig_05` + `spec/vm-tests/cases.toml`），安装 `v0.7.33` 并开启断线保护与出口保护连上隧道，保留旧后台服务替换候选版 App，依次验证混用期隧道 DNS 保留、掉线封网持锁、断开、恢复网络，再更新后台服务并确认自动重新接上。

## 一百五十六、连接/断开/强停编排迁入 Rust 纯状态机与穷举模型检验（2026-12-30）

### 156.1 背景与统一事务模型（根除 R3-1、R3-2、R2-9A/9B、SH-1～SH-4）
- 连续三轮交叉审查均在 `HelperDaemon` 的断开、重连、超时强停回调交错中暴露竞态（R2-9A/9B、R3-1、R3-2）：根本原因是 Swift 侧分散维护了 `stoppingEngine`、`stoppingParameters`、`stoppingDeadline`、`stoppingTimeoutGeneration`、`startGeneration`、`activeParameters` 六组可变变量，靠各异步回调自行记住检查顺序。
- 按「常驻逻辑用 Rust，Swift 只做系统外壳」硬规则，新增纯状态机 `core/src/session_handover.rs`（`SessionHandover`），经 3 个 §79.5 合规 C ABI 入口（`core/src/ffi/handover.rs`：`ac_handover_new`、`ac_handover_free`、`ac_handover_step`）与 `Sources/Helper/HelperDaemon+Handover.swift` 接入，`HelperDaemon.swift` 与 `HelperDaemon+Shutdown.swift` 删除上述全部 6 组旧变量，Swift 只把事件送入 Rust 并按返回 `Action` 列表顺序执行。
- **核心不变量与事务机制**：
  - 每个引擎实例分配单调 `EngineId`，每次停止分配唯一事务号 `StopTxId`，每次外部 `connect` 请求分配 `ConnectReqId`。
  - 任意时刻最多一个 `active` 与一个 `stopping`，两者互斥，绝不并发存在两个活 `openconnect`。
  - 停止期间的新指令（`Connect` / `Disconnect` / `StartLoginHolder`）只更新当前 `StoppingTx.intent`（被取代的 `ConnectReqId` 立即回复 `false`，保证每个连接请求恰好回复一次），不覆写 `tx`、`kill_in_flight` 或 `abandoned`；第一条匹配当前 `(tx, engine)` 的结束回调（`EngineStopped` 或 `ForceKillDone`）原子消费事务并执行清理或启动，非当前 `tx` 的迟到回调一律返回空动作、不碰任何共享状态和网络（根除 R3-1、R3-2）。
  - **强停后先还原路由再启新引擎且不撤 PF（R2-9A/9B）**：旧引擎被 `killChild()` 标为 `abandoned`（或被 `StartLoginHolder` 抬高 `own:<gen>`）后，其迟到的 `finish_manual_stop` 会跳过路由清理；状态机在发出 `StartNewEngine` 之前先发 `RestoreRoutesKeepingGuard`（`ac_oc_restore_routes_keeping_guard`），清理 `route-ledger`、隧道 DNS 与代理转发接管而不触碰 `NetworkGuard` PF。
  - **凭据隔离与脱敏**：`ConnectParams` 中的 `password_tag` 仅保存本进程随机 32 字节盐的 SHA-256 摘要（且 `fmt::Debug` 显式脱敏为 `<redacted>`），绝不跨 FFI 传明文密码也不打印日志；明文密码仅留在 Swift 内存按请求/引擎编号存放，引擎停止、终态、启动失败或关停时立即清除。

### 156.2 过渡态显示（R2-9C）、等手机确认不重发密码（R2-6A）与边界收口（SH-1～SH-4）
- **断开 0–5 秒过渡态（R2-9C）**：用户断开进入停止事务时，状态机立即发出 `PublishState(Disconnecting)`（Helper 推 `state=0, detail="正在断开…"`，保持 `reasonCode=0` 使 `whenOwnEngineStopped` 继续等待登出）；App 侧 `HelperClient.isDisconnecting` 使 `switchIsOn == false`、`showsConnected == false`（CLI `alwaysconnect connect` 不再被吞，面板不再误显绿盾「已连接」），期间 `updateNetworkHeld` 仅查 PF 持锁（不因旧 `route-ledger` 尚未卸完误判封网），四端统一显示「正在断开…」，CLI `status --json` 输出 `connection.state = "disconnecting"`，`wait --until disconnected` / `direct` 持续等待至 `ManualStop` 收尾完成（同步登记于 `docs/cli-control-plan.md §3.8`）。
- **等手机确认时改保护设置（R2-6A）**：在 `Connecting / Authenticating / AwaitingApproval` 阶段关出口保护，或开着出口保护时关断线保护，状态机不终止等待中的登录、不重发密码、不多弹手机确认；关断线保护立即发出 `DisableDropProtectionAndReleaseGuard` 放开网络，同时立即下发 `UpdateEngineEgress` / `UpdateEngineDropProtection`，待登录成功到达 `Connected`（会话 Cookie 已写入 `session.json`）后自动发起 `keep_session = true` 同登录无缝重启切回普通隧道；相反，等手机确认时**开**出口保护（当前引擎无闸门）仍立即重启先拦住，不放松保护。
- **交接期断开清会话（SH-1）**：无论处于活跃态、同账号交接（`keep_session = true`）还是空闲态，`Event::Disconnect` 与断开事务收尾均发出 `Action::ClearSavedSession` 删除 `session.json`，同时 `core/src/oc_engine/lifecycle/process.rs` 在 `c.stop_requested || self.stopping` 为真时不再写回 Cookie，确保断开后磁盘上不残留会话凭据。
- **`StartLoginHolder` 预登录失败无后续 `connect` 的最终状态与用户出路（SH-2）**：若无证书连接正在运行（`active = Some(eng1)`）时打开断线保护触发 `StartLoginHolder`，状态机立即将已失效归属的旧引擎 `eng1` 移入 `StoppingTx(IdleKeepingGuard, login_holder_interleaved: true)` 停掉并推 `ConnectingRestart`（保留 `handover_login` 以兼容随后的同账号 R2-8A/8B 连接）。若预登录准备随后失败（如无网关缓存，`installProtectedLogin` 失败且不再发 `connect`）：
  - 旧引擎退出后状态机执行 `RestoreRoutesKeepingGuard`（清理旧路由、**不撤预登录 PF**，保持故障关闭零漏流量），并推 `PublishState(StoppedHolding)`（`state=0, detail=""`），最终收敛到「无活引擎、无脏路由、PF 拦截保持、界面与封网一致显示未连接仍处暂停或登录保护提示（绝不显示已连接）」的确定态；
  - 用户随时可点面板「断开 / 恢复直连」或执行 `alwaysconnect disconnect`（触发 `Event::Disconnect` → `RestoreAllAndReleaseGuard` + `ManualStop`）一键回到直连网络，不会被困住。
- **启动失败恢复只开代理与 SIGTERM 收尾（SH-3、SH-4、Shutdown）**：`StartEngineFailed` 清除 `active` 后补发 `ReconcileProxyOnly` 与 `StoppedHolding`，确保被交接暂停的只开代理自动恢复且界面不卡死；`SetDropProtection(false)` 同步复位 `login_hold_superseded`；`shutdown(releaseNetwork:)` 经 `Event::Shutdown` 原子取出在途引擎并取消待回复连接，避免 SIGTERM 与断开收尾事务互相打架。

### 156.3 验证级别
- **Rust 穷举模型检验与单测**（`core/src/session_handover/tests.rs` + `core/src/control/mod.rs`，18/18 全绿，0.39 s）：
  - `exhaustive_unpruned_all_7_event_sequences`：零剪枝穷举 15,951 条完整 7 事件序列（按先强停与先正常停两种异步排空序共 31,902 次终态校验），5 条核心不变量 0 违背；
  - `exhaustive_all_event_interleavings_depth_7`：将 `Connect(A/B)`、`Disconnect(User/AppGone)`、`StartLoginHolder`、`SetDropProtection`、`SetEgressActive`、`Connected`、`EngineTerminal`、`StartEngineFailed`、`WaitTimeout`、`EngineStopped`、`ForceKillDone` 全量交叉穷举，遍历 49,258 个状态（28,006 叶子），去掉豁免条件并新增「断开后磁盘无会话」与「界面状态与封网一致」两条不变量，0 违背；
  - `exhaustive_policy_toggles_and_approval_wait_depth_7`：遍历 3,642 个策略切换与审批等待态，0 违背；
  - 另含 15 条定向单测覆盖 R3-1a/b、R3-2/2b、R2-8a/b、R2-9a/c、R2-6a、SH-1～SH-4、`Shutdown` 与 `ConnectParams` 脱敏 `Debug`。
- **模拟整环与四端一致验证**：`scripts/display-consistency-test.sh`（21 行状态含 `01e-disconnecting`，0 失败）与 `scripts/session-test.sh` 全量整环（含新增 `disconnect-pushes-disconnecting-immediately`、`double-disconnect-during-kill-restores-and-notifies`、`replace-timeout-kill-then-disconnect-completes`、`r2-6a-approval-toggle`、`sigterm-during-disconnecting-releases-cleanly`、`sh1-handover-disconnect`、`sh3-start-fail-proxy`、`disconnect-reconnect-stuck-engine-restores-routes-keeping-guard`、`replace-stuck-engine-kills-child-before-new-start`）。

### 156.4 后台服务更新时，剩下的 `openconnect` 按会话还要不要来结束（R4-B4，2026-12-31）

- **现象**：后台服务更新自己时，先等正在停的连接收尾，最后再清一遍自己的子进程。这最后一遍对谁都发 `SIGTERM`，而 `openconnect` 收到 `SIGTERM` 会登出。要是那时还有一个该保留会话的 `openconnect` 没退出，网关上的会话就作废了，更新完要多做一次手机确认。0.7.33 也有。
- **什么时候会剩下**：旧引擎卡住、10 秒内没停完；或者正在用的连接被 `SIGHUP` 结束后，引擎在服务退出前又用旧会话起了一个。
- **做法**：
  - 由 Rust 状态机判断（`ShutdownFinish.keep_session`），Swift 只照做。正连着、同一账号的交接、重新准备同一次登录，都保留会话；用户已经点了断开、换了服务器或账号，以及不是更新而是真的停止服务，都登出。
  - 保留会话时，最后一遍只对带着我们连接脚本的 `openconnect` 发 `SIGHUP`，其他子进程仍是 `SIGTERM`；2 秒不退的照旧 `SIGKILL`。
  - 更新时补发给正在停的引擎的停止请求也用同一个判断，不再一律当成保留会话。
- **没有变的**：更新期间断线保护照样保持拦截；等待上限 10 秒不变，没有新增等待。
- **验证级别**：Rust 单测 `update_shutdown_keeps_the_session_unless_it_was_given_up`；Swift 整环 `SVC-24`（`scripts/session-test.sh` 的三个 `sigterm-update-leftover-*` 场景，真的走 `HelperDaemon.shutdown`，用替身 `openconnect` 记录收到的信号）。去掉修复后，正连着和交接两个场景都收到 `SIGTERM` 而失败。来宾里的完整更新流程没有重跑。

## 一百五十八、引擎单定时线程调度与休眠线程收口（SOAK-01 线程泄漏与起线程失败防丢重连，2026-12-30）

### 158.1 现象、根因核实与原有时间语义
- **现象**：`SOAK-01`（20 轮反复连接/断开，约 3 分钟）两次失败，后台服务线程数由 30 涨至 59、61。
- **核实根因**：
  1. `core/src/oc_engine/lifecycle.rs` 的 `Shared::after()` 与 `Shared::respawn_at()` 每次武装定时器均新起一个 OS 线程执行不可中断的 `std::thread::sleep(Duration)`；`Shared::cancel()` 仅将 `c.tokens[timer]` 清零，睡眠中的线程不会醒来退出。每轮连接会武装 `ApprovalUnanswered`（90–180s）、`ConnectHook`（45s）、`Challenge`（45–90s）、`ApprovalProbe`（3s）等，20 轮在 3 分钟内累积 30+ 个仍在死睡的过期定时线程（30 + 20 + ~10 = 60 左右，与实测完全吻合）。
  2. `let _ = std::thread::Builder::new().spawn(...)` 静默吞掉起线程失败；一旦系统线程上限或内存压力导致 `respawn_at` 起线程失败，重连事件永久丢失，引擎停在断开态不再重连。
- **原有时间语义（改造前后严格一致）**：
  - 原 `std::thread::sleep(Duration)` 与 `Instant::now()` 在 macOS 均基于 `CLOCK_UPTIME_RAW`（系统休眠期间不走时）；改为 `Instant` 排期 + `Condvar::wait_timeout` 后，系统休眠期间同样不走时。
  - 含休眠墙钟截止时间（`approval_probe_deadline_ms`、`connect_hook_deadline_ms`、`challenge.deadline_ms`、`respawn_deadline_ms`、`credential_sent_at_ms`）仍由 `self.now_ms()` 判定，清醒时长（`credential_sent_awake_ms`）仍由 `self.awake_ms()` 判定，唤醒或换网时仍经 `recheck_deadlines(c, woke)` 按墙钟与清醒钟补触发或重武装，行为完全不变。

### 158.2 单定时线程调度器与起线程失败后路
- 新增 `core/src/oc_engine/timer.rs`（`TimerScheduler`，新叶锁 `LockRank::OcEngineTimer = 99`，绝不在持锁时调用 `Inbox::send` 或 `Inbox::wake`）：
  - **懒启动单线程**：引擎未设任何定时前占 0 线程；首次设定时起唯一一个 `"ac-engine-timer"` 线程，按 `(due, seq)` 升序触发（同截止时间按入队先后 FIFO）；队列为空时阻塞在 `Condvar::wait`（0 次 CPU 唤醒）。
  - **即时取消与退出**：按 `TimerKey`（`Named(Timer)`、`Respawn`、`OfflineDeadline`、`NetWatch`、`StopKill`、`Once`）即时移除或覆盖并唤醒 `Condvar`；`stop()` 清空全部定时、`finish_terminal()` 停止定时线程、`Shared::run` 退出及 `Drop` 永久关闭调度器，定时线程毫秒级退出。
  - **起线程失败后路**：若 `spawn` 返回 `Err`，记录日志 `[engine] timer thread spawn failed (...); falling back to engine loop timer wait`，保留队列条目并置 `fallback_active = true` 唤醒 `Inbox::wake()`；`Shared::run` 通过 `Inbox::recv_until(fallback_next_due())` 在既有的 `"ac-engine"` 线程上直接等到期并投递事件，保证重连与超时定时绝不丢失。

### 158.3 常驻路径「起线程只为睡一会儿」全仓审计与一并收口
- **已一并收口**：
  1. `core/src/oc_engine/lifecycle.rs` `after()` / `respawn_at()` → 全部迁至 `TimerScheduler`。
  2. `core/src/network_guard.rs` `allow_login_flow()`（`"ac-dtls-bootstrap"` 原不可中断睡 15s + 1s 轮询）→ 改用 `Guard.dtls_wake` 条件变量 + `dtls_flow_generation`，隧道连上、换流或释放时毫秒级唤醒退出。
  3. `core/src/split_proxy/managed.rs` `sync_on_path()`（L285）与 `begin_handover()`（L574，`"ac-proxy-handover"` 原 100ms 轮询/死睡 15s `HANDOVER_GRACE`）→ 改用 `idle_cv.wait_timeout` 并在每次 `handover_token` 递增时 `idle_cv.notify_all()`，交接被取消或停止时零轮询即时退出。
- **已逐项核查、无需改动（已有界或已改用条件变量）**：
  - `core/src/ffi/proxy.rs`（`ProxyOnlyHandle`）：已用单 `OrderedMutex` + `OrderedCondvar` 并在 stop 时唤醒并 join。
  - `core/src/network_guard.rs`（`"ac-guard-grace"`）与 `core/src/network_guard/login_deadline.rs`（`"ac-login-deadline"`）：均已用各自 `OrderedCondvar`（`grace_wake`/`login_wake`）且最多 1 个线程。
  - `core/src/reroute.rs`（`"ac-reroute"`）：全局单工作线程（`running` 互斥，空闲退出，仅睡 ~250ms 防抖）。
  - `core/src/oc_engine/lifecycle.rs` `signal_child_stop()`（`"ac-stop-kill"`）：每退出子进程至多 1 个、上限 1–3s 且每 50ms 查 `alive` 立即退，按 §141 刻意不拿 `Core` 锁。
  - `Sources/App/*`：`Task.sleep` 属 Swift 结构化并发协程，不占 OS 线程。

### 158.4 验证级别
- **Rust 单测与 TSan（云端 Linux 实跑，登记为 `SOAK-04`）**：`core/src/oc_engine/timer_tests.rs` 覆盖 4 项回归：① 连续设置和取消 1000 次定时后 `worker_spawn_count == 1` 且进程线程数不增长；② 含 3600s 定时与重连定时的引擎停止后定时线程 2 秒内退出归零；③ 注入起线程失败后重连仍借主循环 `Inbox::recv_until` 正常触发；④ 乱序及同截止时间定时严格按 `(due, seq)` 触发且已取消项不触发（均已反证去掉修复必失败）。
- **虚拟机实测**：`SOAK-01` 真实来宾 20 轮线程增长验收待合入集成分支后随虚拟机批次复跑。

## 一百五十四、第二轮审查：重连收口、登录保护重试与开机离线续连（2026-12-30）

承接第二轮用户路径交叉审查（`review2-b`）中的 R2-7C、R2-7D 及低项 2、3、6。

### 154.1 `--script-tun` 同进程内部重连补齐稳定计时、连接时间与重连通知（R2-7C）

- **现象与原因**：`--script-tun` 模式下 OpenConnect 进程内重连走 `begin_script_tun_reconnect` / `finish_script_tun_reconnect`（`core/src/oc_engine/split.rs`），此前只重装 PF 与直连路由，漏了结算旧隧道稳定时长（`settle_tunnel_stability`）、刷新新隧道建立时间（`tunnel_connected_at_ms`）、清除陈旧的 `server_disconnected` 标记以及发出 `reroute::CONNECTION`。
- **做法**：在 `begin_script_tun_reconnect` 先结算旧隧道稳定计时并发出 `reroute::CONNECTION`；在 `finish_script_tun_reconnect` 隧道重新确认后（`c.tunnel_if.is_some()`）兜底结算稳定计时、复位暂时性网关错误与重登状态（`transient_attempts`、`transient_since`、`cookie_fallback_used`、`force_password_once`、`transient_password_in_flight`、`transient_password_attempted_at`、`silent_since`，与 `handle_hook("connect")` 对齐）、刷新 `c.tunnel_connected_at_ms = Some(self.now_ms())`、清零 `server_disconnected` / `server_disconnect_reason` 并发出 `reroute::CONNECTION`。
- **验证级别**：Rust 核心单测（`oc_engine::r2_core_tests::script_tun_reconnect_settles_stability_refreshes_connected_time_and_reroutes`），覆盖满 60 秒稳定重置与短于 60 秒不重置两条路径，修复前确认失败、修复后通过。

### 154.2 重连途中登录期封网失败立即标记重装并启动 1 秒重试（R2-7D）

- **现象与 60 秒窗口漏流核实**：`attempt-reconnect` / `reconnect`（路由未确认）/ `connect`（网关地址未获准）/ `reject_certificate` / `child_exited` 直接调用 `require_login_hold`；此前该函数失败只设 `pf_error` 而不设 `c.pf_needs_load = true`，导致 `schedule_repair` 认为无未完成工作而不排程 1 秒重试，拖到 60 秒巡检（`pf_audit_due`）才补救。
  - **旧规则还在不在**：`pfctl -a com.apple/300.AlwaysConnect -f -` 原子替换失败时内核不清空已有锚点，`NetworkGuard::load_and_persist` 见 `s.record` 已有 `prior` 时仅回写 `prior` 而不卸载锚点（`core/src/network_guard.rs`）。因此只要此前 PF 处于启用且已成功装入连接态规则，旧连接态规则仍在内核里。
  - **有没有流量能直接出去**：
    1. **走 VPN 的普通流量**：自建连接 `allow_direct_egress_when_connected == false`，旧连接态规则底部依然是 `block drop out quick all`（`core/src/pf.rs` `generate_with_proxy`），因此只要旧规则仍在且 PF 开启，**普通流量不能经物理口直接出去**。
    2. **分流直连表与网关端口（未收紧）**：开启分流时，旧连接态规则里仍挂着 `pass out quick on <phys> to <ac_direct>`（已解析的直连域名 IP）、对本地 DNS 的 53 端口放行与全端口网关放行，尚未收紧为登录期规则（登录期规则 `login_rules_with_proxy` 封全部 53 端口、移除 `<ac_direct>` 并仅放行网关 `port login_port`），所以这 60 秒内已入 `<ac_direct>` 的直连地址仍可直接出去。
    3. **极端前提（PF 被外部关掉 / 上次已装载失败锚点为空 / 物理网卡已切换）**：若上述任一前提成立，这 60 秒内因无有效锚点保护，**所有流量都可能直接出去**。
  - **证明方式**：
    - 规则文本与回滚代码证据：`core/src/pf.rs`（`generate_with_proxy` 末尾 `block drop out quick all` 与 `login_rules_with_proxy` 差异）、`core/src/network_guard.rs`（`load_and_persist` 失败保留 `prior` 锚点不卸载）；
    - 自动化用例证明：`oc_engine::r2_core_tests::require_login_hold_failure_marks_pf_needs_load_and_schedules_repair`（注入 `pfctl` 故障并保持网络事实不变且距 60 秒巡检尚远，修复前确认不设 `pf_needs_load`、不排程 1 秒重试；修复后立即置 `pf_needs_load = true`、故障恢复后约 1 秒自动重装登录期规则并经 `verify_login` 读回 `Status: Enabled` + 主规则锚点 + 锚点规则确认），并与 `network_guard::tests::external_pf_disable_is_detected_and_restored` / `crash_after_persist_before_pf_load_adopts_blocking_and_respects_grace` 互补覆盖。
- **做法**：在 `require_login_hold`（`core/src/oc_engine/lifecycle/process.rs`）内部统一维护 `c.pf_needs_load`（失败或缺少网关地址时置 `true`，装载并验证成功或断线保护在锁内被关掉时清 `false` 并刷新 `last_pf_audit`），一次性覆盖所有 6 处调用，触发 `schedule_repair` 以 1 s → 2 s → 4 s 退避立即重试，不再苦等 60 秒巡检。

### 154.3 503 重登上限触发密码兜底时遵守 `Retry-After`（低项 2）

- **现象与原因**：`child_exited`（`core/src/oc_engine/lifecycle.rs`）在连续暂时性错误达到 5 次 / 3 分钟上限、首次切往 `force_password_once` 时直接调用 `self.spawn_next(c)`，未遵守该次 503 响应里的 `Retry-After` 延迟。
- **做法**：当 `retry_after_delay` 大于 0 时改走 `self.respawn_after(c, delay)`（沿用 §151 的 60 秒上限与含睡眠时钟唤醒重算），无 `Retry-After` 时仍立即 `spawn_next(c)`。
- **验证级别**：Rust 整环单测（`oc_engine::transient_gateway_tests::transient_cap_password_fallback_respects_retry_after`），修复前确认未等待即发出第 3 次尝试而失败、修复后按 45 秒 `Retry-After` 排程并在到时后用密码发起重试通过。

### 154.4 后台服务重启接管登录期保护时保留「关掉局域网直连」（低项 3）

- **现象与原因**：`NetworkGuard::adopt_at_start`（`core/src/network_guard.rs`）接管带 `login_port` 的 `guard.json` 时，直接重建 `Inputs::login(...)`，内部走 `LoginNetworks::default().on(physical)`（`lan_closed = false`），导致用户先前关掉「本地局域网直连」后，后台服务崩溃/升级重启接管时重新把局域网网段放开，且新进程的 `state.login.lan_closed` 也回到 `false`。
- **做法**：在 `Inputs` 持久化可选字段 `lan_closed`（`#[serde(default, skip_serializing_if = "std::ops::Not::not")]`，兼容旧版 `guard.json`），`apply_locked` 写入当前 `s.login.lan_closed`；`adopt_at_start` 同时结合 `saved.inputs.lan_closed` 与 `lan_left_out`（兼容无该字段的旧版记录）恢复 `s.login.lan_closed`，接管纯登录态时保留原 `allow_networks`，由分流隧道降级为登录态时用恢复后的 `s.login.on(...)` 计算，不再放开局域网。
- **验证级别**：Rust 核心单测（`network_guard::tests::adopt_at_start_preserves_closed_lan_for_login_hold`），修复前确认重启接管后规则从 10 条变成 11 条（重新加入局域网放行）且 `is_lan_closed_locked()` 归假而失败，修复后重启接管及后续 `install_login` 均保持局域网关闭通过。

### 154.5 断线保护和按需都关着时，开机无网等联网后自动续连（低项 6）

- **用户预期确认**：用户已显式开启「启动时自动连接」（`autoConnectOnLaunch == true`），其余两条开机无网路径（断线保护开着时的 `ProtectedLoginRetry`，以及断线保护关着但进到 `oc_engine` 后的 `offline::Action::Resume`）都会在 Wi-Fi 连上后自动发起连接；仅当「断线保护关 + 按需连接关 + 尚未进引擎（如证书中继首次解析失败）」时，开机时网卡尚未就绪会直接失败停在断开态，联网后不再自动连，属于状态衔接缺口而非预期。
- **做法**：在 `HelperClient+Connection.swift` 的 `startStoredConnection` 无断线保护分支，仅对自动启动（`start == .automatic`）且当前无物理网络（`PhysicalNetwork.current() == nil`）复用既有的 Rust `ProtectedLoginRetryMachine`（`requireDropProtection: false`），不装 PF 拦截、状态显示「等待网络恢复」，等 `NWPathMonitor` 回调 `protectedLoginPathChanged()` 发现物理网络就绪后立即进入正常直连登录；用户主动断开、切服或 `onDemand` 不允许连接（含密码被拒暂停自动连接）时均会取消等待，手动点击离线启动不进入无限等待。
- **验证级别**：Swift/Rust 生产接线测试（`scripts/on-demand-test.sh` 经 `core/scripts/on-demand-wiring.py` 提取生产 `startStoredConnection` / `scheduleProtectedLoginRetry` / `protectedLoginPathChanged`），修复前确认失败、修复后覆盖无保护开机无网等待→联网后仅启动 1 次以及用户手动断开取消等待，全部通过。

## 一百五十七、第二轮交叉审查与来宾实测补强：只开代理锁外刷新、唤醒与换 IP 托管代理、证书过期 TLS 提示（2026-12-30）

### 157.1 只开代理换 IP 冷却后补刷改由单队列可取消任务驱动（`review4-a` 简化替代原后台重试线程）
- **问题**：此前为只开代理同网段连续换 IP 节流后的补刷单独开了 `ac-proxy-ip-retry` 后台线程，又引入锁外 `DeferredIpRefreshJob/Result`、`rollback` 与进程级 `PROCESS_OWNER` 归属表；多轮交叉审查（`review2-a` #3、`review4-a` R4-1/R4-2）持续在该线程与主流程并行写 DNS/路由的窗口里发现竞态（锁外回滚误删活会话 `AlwaysConnect-Proxy/DNS` 造成漏流量、改规则递增 `generation` 永久丢弃在途 IP 更新）。
- **契约**：
  1. **去掉 `ac-proxy-ip-retry` 后台线程**，同时删除 `DeferredIpRefreshJob/Result`、`rollback`、`PROCESS_OWNER` 归属表、`generation` / `in_flight_job` 及 `LockRank::ProxyOnlyOwner`。
  2. Rust `ac_proxy_only_update_network`（返回 `u32`，遵循 §79.5）遇到冷却期时**不起线程、不留待办**，直接返回剩余冷却毫秒数（`> 0`）；未受节流时直接完成更新并返回 `0`。
  3. Swift `ProxyOnlySession.networkChanged()` 运行在串行 `HelperSession.queue` 上：收到 `waitMs > 0` 时安排一条可取消的 `DispatchWorkItem`，到期后仍在 `HelperSession.queue` 上重新读取当前最新网络并再次调用 `ac_proxy_only_update_network`；每次 `networkChanged()`、`stop(handover:)` 或换会话都会先取消旧任务。所有规则、出口保护、换网与停止均在同一串行队列上依次执行，彻底消除并发回滚竞态且零额外常驻线程；状态读取仍走不加锁的 `StatusView` 快照（§141）。
  4. **最坏情况下断开耗时**：单次 `update_network` 内的外部命令均有硬上限（`scutil` 写 DNS 上限 2 秒，§141；`routes.repoint_via` 单条路由命令上限 2 秒；正常仅换 IP 且 DNS 已注册时不调 `scutil`）。若用户在冷却到期补刷刚开始执行的瞬间点断开或切 Cisco，`disconnect` 在 `HelperSession.queue` 上排在本次 `update_network` 之后，与平时收到系统换网回调时点断开完全一致：最坏约多等本次单次刷新完成（常规 ~2 秒，极端含 DNS 写 + 路由重指约 ≤ 4 秒），随后进入标准断开收尾（`stopTimeout` 上限 5 秒，总计仍在可接受范围内）。
  5. **断网恢复瞬态失败自动退避重试（`fix-resume`）**：断网/暂停后恢复或开启出口保护进入 `holding` 时，若 `activate()` 因瞬态原因失败（`DNS_FAILED` 如 `scutil` 超时，或 `PORT_BUSY` 端口暂被占用），`ProxyOnly` 记录 `resume_failures` 并经同一返回值契约（`ac_proxy_only_update_network` / `ac_proxy_only_update_egress` 返回重试毫秒数）驱动 Swift `ProxyOnlySession` 现有的 `HelperSession.queue` 可取消 `DispatchWorkItem` 按 1、2、5、10、30 秒（上限 30 秒）退避重查；处于该瞬态失败态时收到相同网络不再因 `network == self.network` 提前返回，激活成功、切回非瞬态暂停（其他 VPN、无可用 IPv4 DNS、回环 DNS）或停止/交接时清零计数并取消重试；非瞬态暂停不空转重试。
- **验证级别**：Rust 单元测试（`core/src/ffi/proxy_tests.rs`、`core/src/proxy_only_tests.rs` 覆盖冷却期内连换多次 IP 最终生效且线程数不增、改规则/切出口保护不丢更新且不误删 DNS、停止/停后立即重开/移交 Cisco 无残留、断网恢复遇 DNS 写失败或端口占满时同网按 1/2/5/10/30s 退避自动恢复、出口保护 `holding deferred` 退避恢复与关开关取消、非瞬态暂停不空转重试；`core/src/route_owner/local_addr_tests.rs`）与 `scripts/session-test.sh` 整环验证。

### 157.2 只开代理换 IP 通知托管代理与监听唤醒（`review2-b` R2-2A）
- **问题**：只开代理同网卡同网关仅换本机 IPv4 时未通知托管代理（`sing-box`），且 `ManagedManager` 的 `last_path` 不含本机地址，旧源 IP 套接字会卡到超时；`ProxyOnlySession` 未挂 `SystemWakeMonitor`，唤醒后若网段/IP/网关/DNS 恰好相同不会失效出口保护缓存。
- **契约**：
  1. `ManagedManager::sync_on_path_with_local_ip` 将本机地址纳入路径比较，同网卡同网关换本机 IP 时视为 `path_changed` 撤销旧入口并重建；`ProxyOnly` 检测到 `local_ip_changed` 时额外调用 `managed::shared().physical_network_lost(&s.routing)` 与 `reset_dead_upstreams()`。
  2. `ProxyOnlySession` 持有 `SystemWakeMonitor`（仅 IOKit 回调，0 轮询），收到唤醒后在服务队列调用 `ac_proxy_only_woke`（失效 `egress` 缓存、重置代理健康与死上游、触发 `reroute`）并补做 `networkChanged()`。
- **验证级别**：Rust 单元测试（`sync_on_path_with_local_ip_revokes_live_entrance_when_same_network_local_ip_changes`、`proxy_only_wake_invalidates_egress_cache_even_when_network_is_unchanged` 全部通过）、`ffi-abi-check.py` 与 `arch-guard-check.py` 通过。

### 157.3 自建连接接通记本机 IP、DHCP 瞬态保留与唤醒清死上游（`review2-b` R2-2B）
- **问题**：`oc_engine` 中 `handle_hook("connect")` 未记录 `c.physical_local_ip`；DHCP 续租瞬间本机地址短暂为 `None` 时 `refresh_network` 将 `c.physical_local_ip` 覆盖成 `None`，新 IP 回来后 `same_net_ip_changed` 判 `false` 跳过刷新；`Event::Woke` 未调用 `proxy.reset_dead_upstreams()`。
- **契约**：`handle_hook("connect")` 记录当前 `physical_local_ip`；同一 `(gateway, interface)` 下 `local_ip` 瞬态读不到时保留上次已知值（真正断网 `path == None` 仍清空）；`Event::Woke` 同步调用 `proxy.reset_dead_upstreams()`。
- **验证级别**：Rust 单元测试（`oc_engine::local_ip_tests::connect_initializes_local_ip_dhcp_none_gap_preserves_it_and_wake_resets_dead_upstreams` 先证 RED 后证 GREEN）。

### 157.4 连接中途客户端证书过期被 TLS 拒接时明确提示（`TIME-04` 实测发现）
- **现象与根因**：来宾实测 `TIME-04` 发现客户端证书在连着期间过期、隧道断开重连时，网关在 TLS 握手层以 `-9828: certificate expired` 拒接，不会发 HTTP `<error id="86">`；`CertificateRelay` 只在日志写 `client certificate expired and the keychain has no valid one` 却未通知 `HelperClient`，导致 App 在断线保护封网下无限停在 `reconnecting` 且 `last_error` 为空。
- **契约**：`CertificateRelay` 新增 `onClientCertificateExpired` 回调；当本地客户端证书已过期且钥匙串无有效新证书（自动选择与手动选择均覆盖）且网关在 TLS 层以证书过期/被拒错误断开时，向 `HelperClient` 推送带日期的过期文案（复用 `CertificateRelay.expiredMessage`），并通过 `app_notice::is_expired_client_cert_notice` 纳入 `own_login_failure` 白名单以防 `markHelperReachable()` 轮询清掉；断线保护保持不漏，手动断开或换入有效新证书建连后自动清除。
- **验证级别**：Rust 单测（`app_notice::tests` 2/2 通过）与模拟整环（`scripts/relay-test.sh` 新增 `3c-expired-no-renewal` 通过，`relay FAILS=0`）；待在集成最终候选包上实跑虚拟机 `TIME-04` 闭环验收。

### 157.5 服务重启或离线等待物理网络就绪时不再永久卡死封网（`CHAOS-01 seed=20261230`，2026-12-31）
- **现象与根因**：
  1. 连着 VPN 时后台服务被杀重启，新服务接管封网并执行 `undoJournalAtStart()` 删除旧网关路由、还原路由台账的同一瞬间，App 侧 `recoverAfterInterruption(wasActive: true)` 按 §27.5 先把界面状态设为 `.reconnecting` 再调用 `connectWithStoredCredentials()` 申请登录保护；后台服务恰逢默认路由瞬态缺失，返回 `physicalNetworkUnavailable` 并保持 PF 封网。
  2. App 侧 `scheduleProtectedLoginRetry` 虽已挂载 `1.5 s → 3 s → … → 30 s` 有上限兜底定时器和 `wakeProtectedLoginForNetwork`（`NWPathMonitor` 回调），但触发守卫写死了 `guard self.state == .disconnected`：1.5 秒后定时器一响（或收到路径通知）即因 `state == .reconnecting` 触发 `cancelProtectedLoginRetry()`，永久撤掉定时器和路径回调，留下 `state = .reconnecting`、`holding = true`、`loginProtectionNotice = "网络已拦截，等待物理网络就绪后自动连接"` 且无引擎运行。**`v0.7.33`（`7b6ded08`）存在完全相同的缺陷**（`HelperClient+Connection.swift:611`）。
  3. 同步审计全仓「等网络就绪」路径还发现两处同类空档：① App 侧进入等待后未在挂好回调后再查一次当前物理网络，若网络在检查与武装之间已恢复且无后续 `NWPathMonitor` 事件会空等整轮退避；② Rust 侧 `oc_engine::suspend_offline` 暂停后仅依赖 `RouteWatch` 的 `Event::Availability(true)`（`no_routes` 下无监听，正常时最差等 60 秒轮询），且 `Event::Woke` / `Event::NetworkChanged` 不会唤醒已暂停的引擎；③ 只开代理 `reconcileProxyOnly` 在启动暂停态后才挂 `PhysicalNetworkChanges`，武装后未立即复查。
- **通用契约**：
  1. **App 侧（`HelperClient+Connection.swift` / `ProtectedLoginRetry.swift`）**：`scheduleProtectedLoginRetry` 允许 `.disconnected` 与 `.reconnecting`（且 `!preparingEngine`、仍受当前 `sessions.isCurrent(session)` 与 `loginIntentActive` 约束），同时覆盖断线保护开/关两种自动登录与重启恢复；先武装 `protectedLoginRetryTimer` 与 `wakeProtectedLoginForNetwork`，武装后立即复查 `PhysicalNetwork.current() != nil`，已就绪时首次等待按 0.05 s（无保护）/ 0.5 s（有保护）尽快复试，且保留有上限（1.5 s → 30 s）定时重查，不单靠 `NWPathMonitor`。
  2. **Rust 引擎侧（`core/src/oc_engine/lifecycle.rs` / `timer.rs`）**：复用单定时线程调度器新增 `TimerKey::OfflineRecheck`（0 额外线程，非暂停态 0 唤醒）；`suspend_offline` 在进入暂停后立刻复查 `(self.hooks.network_available)()`（若已恢复则 0.05 s 内异步续连，避免同步递归），否则按 `[1.5, 3.0, 6.0, 10.0]` 秒有上限退避定时重查；`Event::Woke` 与 `Event::NetworkChanged` 在暂停态同样即时复查恢复；`Action::Resume`、`stop`、`finish_terminal` 立即取消定时器。
  3. **只开代理（`HelperDaemon.swift`）**：首次武装 `proxyOnlyNetwork` 后若会话处于暂停态立即触发一次 `networkChanged()` 复查。
- **验证级别**：
  - Swift/Rust 生产接线测试（`scripts/on-demand-test.sh`，158 条断言）：覆盖服务重启 `.reconnecting` 瞬态无网后零路径通知自动续连、XPC 在途已恢复的武装后复查、退避后零通知续连、无断线保护重启/开机零通知续连（去掉修复必失败）。
  - Rust 核心单测（`oc_engine::recovery_tests::offline_pause_*` 与 `manual_stop_cancels_offline_recheck_cleanly`，4/4 通过）：覆盖无 `Event::Availability` 靠 `OfflineRecheck` 恢复、武装前已恢复即时复查、`Event::Woke`/`NetworkChanged` 即时恢复、手动停止彻底清理定时（去掉修复 3/3 必失败）。
  - 签名来宾实测：在修复版构建包上使用同一种子 `CHAOS-01 seed=20261230` 连续实跑 5 次验收。

### 157.6 断开收尾期间手动连接未缓存服务器使用独立 10 秒等待（`review5` R5-2，2026-12-31）
- **现象与根因**：`R4-B5` 在旧引擎 0–5 秒断开收尾期（`stopTimeout = 5 s` + 强停）对未缓存服务器返回 `ProtectedLoginNotice.requestExpired`，借用了 `ProtectedLoginRetry` 的「后台服务无响应」3 秒手动预算（2 × 1.5 s），导致旧连接断开超过 3 秒时提前放弃并误报后台服务未确认断线保护。
- **契约**：
  - 后台服务在旧引擎收尾期返回独立原因 `ProtectedLoginNotice.previousSessionStopping`（`"正在断开上一次连接…"`），不占用服务无响应预算。
  - Rust `ProtectedLoginRetry` 新增 `WaitFor::PreviousStop` 与独立计数器 `stop_retries`：手动连接每 1 秒重试一次、最多 10 秒；「服务真的无响应」仍保持原 3 秒（2 × 1.5 s）预算。
  - App 收到该原因后显示 `"正在断开上一次连接…"`（主按钮为「取消连接」，随时可点断开取消）；收到旧连接收尾完成的状态推送（`wasDisconnecting && !isDisconnecting`）时立即唤醒续连，同时保留 1 秒定时兜底；只有超过 10 秒仍未断开才报 `ProtectedLoginNotice.previousSessionDidNotStop`（`"上一次连接尚未断开，已停止登录。请稍后重试，或点「恢复网络」。"`）并在面板主按钮给出「恢复网络」出路。
- **验证级别**：Rust 核心单测（`protected_login::tests`、`app_notice::tests`）、Swift/Rust 生产接线测试（`scripts/on-demand-test.sh`：4.5 秒停完即时唤醒与定时续连、10 秒超时报错、等待中取消、服务无响应仍 3 秒）、模拟整环（`scripts/session-test.sh` `prelogin-defers-direct-prep-while-stopping`）与全套静态门禁。

## 一百五十九、切入或收紧断线保护时同步清理既有 PF 状态表（ENV-06，2026-12-31）

### 159.1 起因与分析
- 签名来宾 `ENV-06`（系统启用 PAC 自动代理、隧道建立后开断线保护、随后断线重连期间在 `en0` 抓包）抓到 2 个禁止出网的 IPv4 TCP 443 包（`https_tcp=2`、`https_ipv4_syn=0`、`https_ipv4_payload=0`、`https_ipv4_rst=1`），同期并发 `curl` 探针 `https_ipv4_syn=0`。
- 规则与日志逐项核验结论：
  1. **排除规则加载空档**：`ENV-06` 抓包窗口（`17:15:49.33Z–17:16:04.06Z`）内无任何 `flush` 或 `kind=connected` 加载；三条日志摘要（`197ce111c801`、`d2b10b2ac43e`、`59e9fb6610e7`）按 SHA-256 与 `core/src/pf.rs` 输出逐字节匹配，均以 `block drop out quick all` 结尾且全部 `pass` 规则带 `no state`（`/sbin/pfctl -n -v -o none -f -` 复核）；`held-0.reply` 确认 86 条展开规则与 3 条 `block` 规则；`<ac_direct>` 为空；`pfctl -a … -o none -f -` 经内核 `DIOCXCOMMIT` 原子切换；`verify_rule_chain` 已确认前置链无 `pass … quick`。
  2. **排除 `reroute` 自发收尾包**：`ENV-06` 所有 `reroute:` 日志均为 `cut=0 failed=0`，且 `reroute::sys::cut` 绑定 `lo0` 向本机注入伪造 `remote -> local` RST，不会从 `en0` 发包。
  3. **代码确认的真实产品缺口（`v0.7.33` 同在）**：`pf_verify::clear_states` / `flush_states` 此前只在登录前核验（`verify_login_locked`）与登录期放行网段收缩（`login_networks_changed`）时调用；经 `Guard::apply()` 在已连接状态下打开断线保护（`ENV-06` 的 `17:15:44Z`，以及用户在连上后才开开关）、从放行切入拦截、`audit_pf()` 恢复被外部 `pfctl -d` 停掉的 PF、或运行期收缩 `allow_networks` / 关停 `<ac_direct>` 时**从未清理既有 PF 状态表**。在 `ENV-06` 里，`17:15:49.33Z` 开始抓包时 `clear_states` 尚未运行，直到 `attempt-reconnect`（`17:15:49.xZ`）才首次执行。
  4. **数据外泄风险**：在 XNU `pf_test(PF_OUT)` 中，状态表匹配（`pf_test_state_tcp`）先于过滤规则（`pf_test_rule`）求值。只要物理网卡或浮动表（`ALL`）里存在既有状态，不仅零负载 FIN/RST，**存活连接的正常用户数据也会直接命中状态表 `PF_PASS` 绕过 `block drop out quick all`**；反之若无匹配状态，XNU 的 `block drop out quick all` 会把出向 FIN/RST 一并丢弃。因此绝不能放宽抓包用例的零泄漏判定。

### 159.2 做法
- `core/src/pf_verify/states.rs` 新增 `BlockingPolicy::for_tunnel(physical_interface, verified_gateways, lan_networks, direct_ips)`：保留 `lo0`、`utun*`、已核验网关（不限端口）、物理口允许的局域网/直连网段与当前有效的 `<ac_direct>` 地址，拒绝端口 53 与其余公网物理口状态；浮动/转换/有歧义表仍按 §94.2 回退整表 `flush_states`。
- `core/src/network_guard.rs` 与 `core/src/network_guard/state_cleanup.rs` 在 `State` 中统一维护单一标志 `states_cleared: bool`（不再由各调用方分散判断，R5-1）：
  - **统一置假**：解除封网（`release_locked`）、装载连接态规则（`connected == true`）、接管上次记录（`adopt_at_start`、`take_over_held_set`）、外部停用/丢失锚点（`audit_pf`、`confirm_active` 失败）、放行名单/网关/`negotiated_flow`/直连表收紧（含 `block_direct: false -> true`、`direct_table: true -> false`、`remove_direct`、`flush_direct`）均将 `states_cleared` 置为 `false`。
  - **统一清理**：任何一次封网规则成功装载确认后（统一收口在 `apply_locked`、`adopt_at_start`、`verify_login_locked` / `apply_deadline_rules`），只要 `states_cleared == false` 就执行一次 `ensure_blocking_states_cleared_locked`；清净才置 `true`，清不净保持 `false` 并保留 `OLD_STATE_NOTICE`（供下次封网装载自动重试）。`verify_login_locked` 复用同一标志避免重复扫描；稳态重复装载保持 `true` 不扫描，零额外常驻开销。

### 159.3 验证级别
- Rust 单元测试（先证修复前失败、再证修复后通过）：
  - `pf_verify::tests::tunnel_blocking_policy_preserves_tunnels_gateway_lan_direct_and_kills_public_and_dns`
  - `network_guard::tests::apply_entering_blocking_clears_preexisting_physical_states_and_keeps_allowed_ones`
  - `network_guard::tests::audit_pf_restoring_blocking_anchor_clears_floating_states_via_fallback`
  - `network_guard::tests::r5_1_adopt_at_start_clears_preexisting_states_and_retries_if_unconfirmed`
  - `network_guard::tests::r5_1_install_login_empty_gateway_fallback_clears_preexisting_states`
  - `network_guard::tests::r5_1_clearing_direct_table_while_blocking_kills_former_direct_state`
  - `network_guard::tests::r5_1_every_blocking_load_entry_point_is_registered_and_clears_old_states`（源码静态扫描硬编码全部 15 个封网装载入口防遗漏，并逐一实测装完后 `states_cleared == true` 且旧状态已清）
- 静态门禁（`arch-guard-check.py`、`ffi-abi-check.py`、`feature-coverage-check-test.sh`）与 Rust 单元测试通过；虚拟机 `ENV-06` 复跑待集成后执行。
- 注：本次未在 `ENV-06` 既有产物中看到当时来宾的 `pfctl -vv -s states` 快照与两包原始头部（临时抓包文件已按脱敏约定销毁），因此尚无法事后确认 macOS 27.3.1 来宾里最初是哪条系统锚点建立了该状态；若复跑仍出现非零禁止包，需在测试观察器中补充无地址/无载荷的 `pfctl -s states` 接口计数与 TCP 标志统计进一步取证。

## 一百六十、单飞登录准备、转接端口释放同步与短暂冲突重试（CHAOS-01，2026-12-31）

### 160.1 起因与分析
- 签名来宾随机故障测试 `CHAOS-01`（seed=20261230，第 14 步：断开 → 关断线保护 → 重启后台服务 → 插第二块网卡 → 连接）出现：
  - `18:49:40Z` 后台服务日志记录 `prepareRelay ok`；
  - 同秒 App 日志记录 `login: step failed: 本机 49381 端口被其他程序占用，转接无法启动`（`relay_events` 仅 1 条 `login-start` 与 1 条 `login-preparation-failed`），随后引擎未启动、卡住直至 80 秒超时。
- 逐项核实结论：
  1. **该次单笔日志本身并非起两份转接**：在单次 `prepareRelay`（`Sources/App/HelperClient+Connection.swift`）里，App 先发 XPC `prepareRelay`（后台服务写 `prepareRelay ok` 返回证书），拿到证书后才调用 `relay.start()` 在 `127.0.0.1:<port>` 绑 `NWListener`，因此同秒出现 `prepareRelay ok` 与绑端口失败是同一次调用的先后两步。上一次连接的转接已在 9 秒前（`18:49:31Z` 断开与 `18:49:33Z` 后台服务重启）停掉。
  2. **测试端口冲突机理**：来宾测试网关由宿主机绑 `127.0.0.1:0` 分配了 macOS 临时端口段（`49152–65535`）中的 `49381`；断开后第 11–13 步在来宾内跑只开代理与回环探测，内核给本机回环客户端连接分配临时源端口时落在 `49381`（已建立或 `TIME_WAIT`）。本机 macOS 实测证实：只要 `127.0.0.1:<port>` 存在回环客户端套接字（无论 `ESTABLISHED` 还是 `TIME_WAIT`，即使设 `allowLocalEndpointReuse = true`），`NWListener` 绑同端口立刻报 `POSIXErrorCode.EADDRINUSE`。
  3. **真实用户（端口 443）同样会触发的三处产品缺陷（`v0.7.33` 同在）**：
     - **异步关端口竞态**：`CertificateRelay.stop()` 把 `listener?.cancel()` 异步投递到旧队列，且 `NWListener.cancel()` 本身异步释放内核套接字（直到 `.cancelled` 才真正释放）；而 `prepareRelay()` 调完 `takeRelay()?.stop()` / `retiringRelay?.stop()` 后不等待即起新 `NWListener`，且遇 `EADDRINUSE` 零重试。本机实测 `NWListener` 异步 `cancel()` 后立即在同端口起新监听，20 次里失败 7 次（35%）。用户断开后立刻重连、切换服务器、运行期换证书、后台服务重启恢复等都会在 443 端口命中；`v0.7.33` 有完全相同的实现。
     - **登录准备单飞缺口**：`startStoredConnection` 在 `prepareDirectLogin` 结束后清空 `loginPreparationForConnection`（或保护模式 `finishProtectedLogin` 后清空 `pendingProtectedStart`）进入 `continueStoredConnection`（读钥匙串 / `prepareRelay`）期间，`preparingEngine` 仍为 `true`，但并发触发的第二次 `startStoredConnection` 未被拦住，会另起一轮 `prepareRelay` 并在 443 端口上与前一份竞态。
     - **关断线保护后不重试**：`LoginWatch` 只在开断线保护（`watchLogin("held")`）时启用；关断线保护时 `loginStepFailed` 调 `watchLogin("failed")` 为空操作，一次短暂的 `EADDRINUSE` 即永久放弃、停在未连接。

### 160.2 做法
- **单飞登录准备**（`Sources/App/HelperClient.swift`、`Sources/App/HelperClient+Connection.swift`）：记录当前登录准备键 `activePreparationKey`（服务器、用户名、断线保护开关三元组），在 `preparingEngine` 置 `false` 时自动清空。非重试的 `startStoredConnection` 遇到同目标同模式的在途准备（`preparingEngine && loginIntentActive` 或 `pendingProtectedStart != nil`）直接沿用返回，不重复起第二份准备；若用户切换断线保护/服务器/账号，或由 `retry` / `loginWatchRetrying` 发起，则正常顶掉旧准备。
- **端口真正释放同步与 `EADDRINUSE` 有界重试**（`Sources/App/CertificateRelay+Port.swift`、`Sources/App/CertificateRelay.swift`）：
  - 引入进程内轻量端口账本 `RelayPortBook`（仅 `NSLock`，无常驻定时器或后台线程）：`CertificateRelay.stop()` 在切到队列前**同步**登记本端口正在关闭，直到旧 `NWListener` 真正进入 `.cancelled`（或终态失败/尚未起监听）才释放并唤醒等待者（1.5 秒兜底超时防死锁）。
  - `CertificateRelay.start()` 先等待同端口所有关闭中的旧转接释放再绑定；若仍遇 `POSIXErrorCode.EADDRINUSE`（内核回收尾延迟或短暂本机回环占用），按 `[50ms, 100ms, 150ms, 250ms, 400ms, 500ms]`（共约 1.45 秒）短暂退避重试，中途 `stop()` 立即取消并退出；重试耗尽（确属其他程序长期占端口）才报 `"本机 <port> 端口被其他程序占用，转接无法启动"`。

### 160.3 验证级别
- Swift/Rust 生产接线测试（`scripts/on-demand-test.sh`，192 条断言）：覆盖无断线保护 `prepareDirectLogin` 与 `prepareRelay` 阶段并发连接合并为一次、开启断线保护顶掉无保护准备、有断线保护 `finishProtectedLogin` 后并发合并、以及断开后立即重连正常起连（修复前失败，修复后通过）。
- 真实 `CertificateRelay` + `NWListener` 端口生命周期测试（`scripts/relay-test.sh` `port-lifecycle`，4 组实测，登记 `OWN-30`）：连续 20 次 `stop()` 后零延迟同端口 `start()` 20/20 通过（修复前 4/20 报 `EADDRINUSE`）、150 ms 短暂外部占端口自动重试恢复（修复前必失败）、长期外部占端口准确报占用文案、`stop()` 中断重试等待并放行后续转接。
- `cargo test app_notice`、`scripts/privileged-bundle-test.sh`、`scripts/build-local.sh` 全套静态门禁与构建验证通过；虚拟机 `CHAOS-01` 复跑待集成后执行。

## 一百六十一、CLI 恢复网络超时收口、等待态暴露与恢复中拒绝新测试（EGR-11，2026-12-31）

### 161.1 起因与分析
- 0.7.36 候选包全量回归中，`EGR-11` 紧接 `EGR-14` 后启动，6.7 秒后回滚快照报 `设置回滚失败：正在恢复网络。`（`ActionConfiguration.restoreSnapshot` 的 `guard !client.resettingNetwork`）。
- 源码审计确认四处联锁的产品缺陷：
  1. **CLI 恢复超时期满后进程与状态泄漏**：`alwaysconnect run` 探测外网连续 2 次失败后发 `run(operation: recover)` 给 App，CLI 按 `remaining / 2`（上限 60 秒）限时等待；但 `AdminScript.run` 拉起的 `--admin-script` 子进程在无人输入管理员密码时无限阻塞，超时后既不终止子进程也不清 `HelperClient.resettingNetwork`，导致面板被锁死、自动重连与后台服务重连全部被 `!resettingNetwork` 拦截。
  2. **等待态未上报**：`NetworkReset.run` 与 `HelperInstaller.forceRecover` 漏调 `ControlPrompt.begin("admin")`，导致 `status --json` 的 `waiting` 仍为 `null`，CLI 与外部调用无法感知 App 正在等待管理员授权/恢复网络。
  3. **`alwaysconnect run` 启动不拦、回滚才拦**：`ActionConfiguration.exportSnapshot` 与 `ControlStatus.runFallback("arm")` 未检查 `resettingNetwork`，允许新一次 `alwaysconnect run` 改完设置后再在回滚阶段因 `正在恢复网络` 报错丢设置。
  4. **`networkResetCancelled()` 未续接被拦住的自动重连**：若在密码框打开期间后台服务重启恢复（`restartRecoveryPending`）或登录重试被 `!resettingNetwork` 拦截，取消恢复后未刷新状态与续接重连。

### 161.2 做法
- **CLI 授权限时、脚本执行不限时与抗断管（两层防线）**（`core/src/control/{mod.rs,run.rs}`、`Sources/App/{AdminScript,PrivilegedBundle,NetworkReset,ActionDispatcher,ControlStatus}.swift`、`scripts/reset-network.sh`）：
  - `run(operation: recover)` 支持可选 `timeout`（1～115 秒），`alwaysconnect run` 发送严格小于 socket 预算（`budget - 2s`，下限 1 秒）的时限并保留对旧版 App 的逐级兼容降级；手动执行 `alwaysconnect recover` 未传 `timeout` 时默认 **110 秒**（留足人工输密码时间且小于 ControlServer 120 秒上限）；UI 面板点击「恢复网络」仍传 `timeout: nil`，完全不变。
  - **第一层（到点不打断在跑脚本）**：`AdminScript.runInChild` 到点时先调用 `shouldAbortOnTimeout`（`NetworkReset.probeRootResetScript() == .notRunning`）检查系统进程表中是否存在 `uid == 0` 且含 `reset-network.sh` 或 `AC_RESET_STARTED=1` 的 root 进程；**若 root 脚本已在运行则不结束 `--admin-script` 子进程**，等它正常跑完并取回真实结果；仅在确认尚未授权时才 `SIGTERM`（1 秒兜底 `SIGKILL`）并 `waitUntilExit()` 确认退出，返回 `-1712`（绝不回落 `runHere` 二次弹窗）。
  - **第二层（`reset-network.sh` 自身抗输出端断开）**：`scripts/reset-network.sh` 注册 `trap on_broken_pipe PIPE`（首次 `SIGPIPE` 时 `exec >/dev/null 2>&1`）并用 `safe_echo` 包裹 `say()` 与全部顶层状态输出（写失败立即重定向 `/dev/null`）：既避免 `SIG_DFL` 下进程被 `SIGPIPE` 中途杀死，也避免 macOS bash 3.2 在继承 `SIG_IGN` 时把未冲出的 `EPIPE` 缓冲区泄进后续 `$(...)` 命令替换；同时保持 `PIPE` 为捕获处理器（非 `SIG_IGN`），使 `exec` 出的子命令内部管道仍按 `SIG_DFL` 工作。
  - **极端竞态与超长收尾保锁**：若在极窄窗口内子进程已退但 root 脚本刚启动，`NetworkReset.resolveTimeoutOutcome` 按 `reset-network.sh` 各段命令最坏上限核算的 `maxRootScriptWait = 180` 秒（`CMD_TIMEOUT=4` / 5 秒单命令上限：停进程 ~17 s + 清 PF ~35 s + 恢复路由 ~45 s + 清 DNS ~30 s + 复核/重登记 ~51 s + 校验 ~13 s）等待其退出；若超过 180 秒仍未退出，返回 `.stillRunning`：**保持 `resettingNetwork == true` 不放开重连**，先答复调用方 `busy`，并在后台通过带 250 ms 容差的 `NetworkReset.watchUntilRootScriptExits` 持续监测，直至 root 脚本真正退出才执行 `finishNetworkResetAfterRefresh` 重新读回后台服务真实状态（`getStatus`）与防火墙持有状态（`getNetworkHeld`），应用后再清 `resettingNetwork`。若 `ps` 不可读分不清，失败关闭按 `.executedUnknown` 经 `finishNetworkResetAfterRefresh` 核实真实状态后清锁。
- **等待态暴露与启动前置拦截**（`NetworkReset.swift`、`HelperInstaller.swift`、`ControlStatus.swift`、`ActionConfiguration.swift`）：
  - `NetworkReset.run` 与 `HelperInstaller.forceRecover` 全程包裹 `ControlPrompt.begin("admin")`，`ControlStatus.snapshot()` 在 `manager.resettingNetwork == true` 时保证 `waiting` 上报 `"admin"`。
  - `ActionConfiguration.exportSnapshot` 与 `ControlStatus.runFallback("arm")` 在 `resettingNetwork == true` 时立即拒绝（`busy`：`"正在恢复网络，请等待恢复完成或取消系统密码框后再运行。"`），在修改任何设置之前中止。
- **取消恢复后续接被拦住的重连（排除密码错误）**（`NetworkReset.swift`、`HelperClient+ServiceAdmin.swift`、`HelperClient.swift`）：
  - `terminalReasonCode == 7`（密码被拒）时同步清 `loginIntentActive = false`；`networkResetCancelled()` 传入 `authRefused: authRefused || terminalReasonCode == 7` 给 `NetworkReset.cancelResumeAction`，确保密码错误停下的登录绝不会被误重连，而正常被拦住的后台服务重启恢复或登录重试得以续接。

### 161.3 验证级别
- Rust 单元测试（`cargo test control::`，74 条全通过）：覆盖协议参数校验、超时传递与旧版降级、恢复中前置拒绝零修改、以及连续两次 `run`（首跑超时清态 → 次跑正常回滚）闭环（修复前失败，修复后通过）。
- 沙盒故障注入与断管实测（`scripts/emergency-fault-test.sh` 全套 + `check_broken_pipe_mid_recovery`）：在 `SIG_DFL` 与继承 `SIG_IGN` 下于 `reset-network.sh` 首行输出后立即关闭读端，核实 PF 清空、默认路由恢复、隧道/代理 DNS 清除、`guard.json` 删除全部完成（去掉断管修复前 `SIG_DFL` 必以 `rc=-13` 中途退出且网络保持封锁）。
- Swift 可执行单测（`scripts/helper-installer-test.sh`）：真实子进程验证 `AdminScript.runInChild` 超时杀未授权子进程且**不杀**已在跑的 root 脚本（返回真实输出）；表驱动验证 `cliTimeout`（CLI 默认 110 s、UI 为 `nil`）、`resolveTimeoutOutcome` 超过 `maxWait` 返回 `.stillRunning` 保持锁死、`watchUntilRootScriptExits` 后台等待退出、`ps` 不可读失败关闭、`ControlPrompt(admin)` 成对清理，以及 `cancelResumeAction` 在 `authRefused == true` 时绝不重连（修复前失败，修复后通过）。（另含若干源码接线静态断言，仅作防退化门禁，不计入行为实测。）
- `scripts/uninstall-test.sh`、`scripts/admin-parent-test.sh --adhoc-only`、`scripts/privileged-bundle-test.sh`、完整构建（`build-local.sh`）、全套门禁与 `scan.py` 通过；虚拟机 `EGR-11` 回归待集成后执行。

## 一百六十二、后台服务重启后作废旧 XPC 连接并统一有界重读状态（UI-03，2026-12-31）

### 162.1 起因与分析
- 0.7.36 候选包（`3bfcb184`）在虚拟机 `UI-03` 首跑失败：`The network was still blocked after reset`；补采诊断后在虚拟机连续复现 5 轮（9/9 次提交密码的尝试 100% 复现同一故障）。
- 实证时间线显示问题属于「**防火墙已清干净，但 App 没有把 `networkHeld` 更新为 `false`**」：
  1. `reset-network.sh --from-app` 执行 `launchctl bootout` 停旧服务时，PF 已立刻清空（`flush reason=service-stopped result=ok`，`rules=0`），App 侧 `NSXPCConnection` 仅收到 `interruptionHandler`（记录第一次 `xpc-disconnected`），**没有**把 `self.connection` 置空。
  2. 脚本完成 `launchctl bootstrap` 重登记并退出 0，App 收到 `restore-complete` 进入 `networkResetFinished()`，紧接着经 `refreshStatus()` 和 `refreshHeld()` 向**未作废的旧 `bootout` 前 `NSXPCConnection`**发消息。macOS 上 MachService 经 `bootout` + `bootstrap` 替换后旧连接无法自动重连，发消息立即触发 `invalidationHandler`（与 `restore-complete` 同秒记录第二次 `xpc-disconnected`），且 `ensureConnection` 原先使用无 `errorHandler` 的 `remoteObjectProxy`，两次查询均超时返回 `nil`、`holdReadVersion` 被递增。
  3. 面板因管理员密码框弹出已自动关闭，`updateNetworkHeld(for: .disconnected)` 遇 `nil` 直接静默返回且无后台重试，导致新 `bootstrap` 的后台服务在整整 45 秒内从未被唤醒，`client.networkHeld` 一直卡在 `true`（菜单栏持续红色感叹号），直到 45 秒后重新打开面板或 CLI 发新请求才建新连接读回 `false`。
- 0.7.33 对照：`v0.7.33` 的 `networkResetFinished()` 与 `updateNetworkHeld` 同样存在旧连接未作废和单次 3 秒超时放弃的缺口，但 0.7.33 在弹密码框前已提前 `disconnect()`，正常路径不会带着 `networkHeld == true` 进 `networkResetFinished()`；0.7.36 的 R2-12C（§153.2）把清理推迟到密码确认之后，使该缺陷成为必现第一类问题。同样的问题也影响 `forcedRestoreDone()`、升级/安装后台服务（`performHelperInstall`）、`finishNetworkResetAfterRefresh()` 与崩溃重启后的 `getNetworkHeld` 偶发漏答。

### 162.2 做法
- **作废旧连接、区分超时与传输出错及重试节流**（`Sources/App/HelperClient.swift`、`HelperClient+ServiceAdmin.swift`、`HelperClient+Connection.swift`）：
  - 新增 `HelperClient.resetConnection()`：清除旧 `NSXPCConnection` 的 `interruptionHandler` / `invalidationHandler` 并 `invalidate()` 后置空 `connection`，避免向已 `bootout` 的旧 Mach 端口发请求或触发虚假断连事件。
  - `HelperClient.askDetailed(within:)` 经 `ensureConnection(onError:)` 使用 `remoteObjectProxyWithErrorHandler`，明确区分 `.value`、`.timedOut` 与 `.transportError`；**仅在明确知道服务刚被 `bootout`/重装或收到 `.transportError` 时才调用 `resetConnection()`**，服务只是高负载慢答（`.timedOut`）时绝不作废活跃连接，避免后台服务触发 `removeClient` / `ownerGone()` 误停只开代理或撤掉已协商 DTLS 通道。
  - `waitUntilServiceAnswers` 在 `.timedOut` 与 `.transportError` 时统一间隔至少 `0.5 s` 再重问（旧服务答复仍为 `1.0 s`），避免服务未登记时 `errorHandler` 立即返回造成主线程空转；并已全量审计 `Sources/App/` 全部 `ask` 调用点确认无其他零延迟自重试循环。
- **Rust 有界状态同步状态机**（`core/src/service_sync.rs`、`core/src/ffi/app_policy.rs`、`Sources/App/ServiceSync.swift`）：
  - 重试代次、间隔与上限全部收口在 Rust `ServiceSync`（初始立即试一次，失败后按 `0.5s, 1s, 1s, 1.5s, 2s, 3s, 3s, 5s, 5s` 最多重读 9 次、总计 ~22 秒，任一次确认 `(status, networkHeld)` 或外部权威读回即刻停止；遇新一轮恢复或退出立即取消）。
- **统一全部「后台服务重启后状态读回」入口，绝不在未确认清网时虚报直连**（`Sources/App/HelperClient+ServiceAdmin.swift`、`HelperClient+Connection.swift`、`ActionDispatcher.swift`）：
  - 所有服务重启或重登记后的读回路径——`networkResetFinished(persistDisabled:confirmedCleared:)`、`forcedRestoreDone(confirmedCleared:)`、`finishNetworkResetAfterRefresh`、`performHelperInstall`（安装/升级完成且非活跃会话）、`scheduleRestartRecovery` 重试与 `updateNetworkHeld` 漏答——统一经 `syncStateAfterServiceRestart(resetConnection:pushRules:delayed:)` 读回真实的 `(getStatus, getNetworkHeld)` 并推回直连名单。
  - **不骗人约束**：仅当恢复脚本明确退出 0 并核实规则已清（`confirmedCleared == true`）才允许先乐观置 `networkHeld = false`，且仍会从新服务核对真实状态（若新服务回报 `held == true`，以真实状态覆盖）；脚本失败（`confirmedCleared == false`）或超时状态未知时绝不先置 `false`，完全以重启后服务读回的真实状态为准。

### 162.3 验证级别
- Rust 单元测试（`cargo test service_sync`，4 条）：覆盖首查成功即停、状态/封网任一漏答按表重试至上限、新代次与取消丢弃旧回调、外部权威同步立即停试。
- Swift 生产方法接线测试（`scripts/service-restart-sync-test.sh`，29 条断言，接入 `local-checks.sh` 与 macOS CI）：复现 pre-`bootout` 旧连接异步 `invalidationHandler` 场景，验证 `networkResetFinished`（成功与失败两种分支）、`forcedRestoreDone`、`performHelperInstall`、`recoverAfterInterruption`、`updateNetworkHeld` 漏答、取消重入与上限收口；修复前 19 条断言失败（含 `networkResetFinished` 卡死 `networkHeld == true`），修复后 29/29 通过。
- 虚拟机实测（`UI-03` 连续 5 轮，单槽）：修复前 5/5 失败（9/9 次提交密码尝试均为 `restore-complete` 同秒 `xpc-disconnected` 且 `pf rules=0 / holding=True`）；修复后 **5/5 一次通过**（0 次重试，密码提交至直连 `4.7–4.8 s`，至设置回滚完成 `6.9–7.0 s`，`https_status=200`，`protection_rules=0`）。



## 一百六十三、开机前残留 Skywalk 用户态连接（QUIC/TCP）的实测与提醒方案（DROP-23，2026-12-31）

### 163.1 现象与虚拟机实测数据
- 排查 `ENV-06`、`ENV-07` 封网窗口内 `pfctl -s states` 为 0 仍抓到物理网卡出站包时，在 macOS 27.3.1 一次性签名来宾（用户态网络）对照 `bsd_tcp`、`nw_tcp`、`url_session`、`nw_udp` 与 `NWConnection(.quic)`（IPv4 `quic4` 及来宾内隔离 `feth0` ↔ `feth1` IPv6 `quic6`）证实：
  1. **开机后、AlwaysConnect 首次触碰 `com.apple/300.AlwaysConnect` 锚点之前**，`sysctl net.filter_state` 为空，macOS 允许系统进程与普通用户 App 在物理网卡上建立用户态 Skywalk flowswitch 通道（`skywalkctl flow -n` 中 `Port > 1`、非 `kernel_task`）。
  2. **普通 TCP / HTTP/2 / UDP 在首次封网瞬间即被系统吊销**：`bsd_tcp`、`nw_tcp`、`url_session`、`nw_udp`（IPv4 与 IPv6）在加载 `block drop out quick all`（`net.filter_state: "" → "pf"`）后 1 ms 内均收 `ENETDOWN`/`ENOTCONN`，0 漏包。
  3. **已建连的 `NWConnection(.quic)`（IPv4 `quic4` 与隔离 IPv6 `quic6`，普通用户 App 无需任何特权）完全绕过 PF 且不中断**：在 `pfctl -s states == 0` 下，`active` 与 `idle` 探针均未收到 `ENETDOWN`，持续双向收发 100% 用户数据（IPv4 45/45、35/35、25/25 包；隔离 `feth0↔feth1` IPv6 26/26 包），直走物理网卡且不经 VPN 隧道，直至进程退出。
  4. **系统进程开机态残余流（5 轮 25 s 无处理基线）**：`quic4`（`networkserviceproxy`、`WeatherWidget`、`amsaccountsd`）持续 **5–60 包 / 332 B–61.7 KB**，最晚 **22.3 s**；4/5 轮中系统 `tcp4`（`parsecd`、`com.apple.geod`、`networkserviceproxy`）也发出 **31–3,003+ B** 负载（最晚 2.7 s）及 0 字节 `FIN`/`RST`。`v0.7.33` 存在完全相同行为，非 0.7.36 回归。
  5. **锚点首次被触碰之后**：`net.filter_state` 锁定为 `"pf"` 直至重启，之后所有新建连接（含 IPv4/IPv6 QUIC）全部强制走内核 BSD 栈（`Port = 1`），`pf` 100% 拦截。

### 163.2 XNU 源码根因与已证伪的清除手段
- 核查 `apple-oss-distributions/xnu`（`main` 及 `xnu-11215.81.4` / `xnu-11417.101.15` / `xnu-12377.1.9`）：
  - `bsd/net/pf.c:354-358, 11131-11195`：`com.apple/300.AlwaysConnect` 不在 `compatible_anchors[]` 内，触碰后 `net_filter_event_mark(NET_FILTER_EVENT_PF, false)` 置位 `net.filter_state = "pf"`（`bsd/skywalk/lib/net_filter_event.c:55,171`，macOS 15 / 26 / 27 一致），`bsd/net/dlil.c:1318-1336` + `fsw.c:1376-1421` 清除 `NETAGENT_FLAG_NEXUS_PROVIDER` 并调 `necp_update_all_clients()`，但内核**不主动吊销**已建立的 `flow_entry`。
  - `bsd/skywalk/nexus/flowswitch/fsw_dp.c:3166-3236`：Skywalk TX 直接 `fsw_frame → netif_qset_enqueue`，绕过 `ip_output()`/`ip6_output()` 与 `pf_test(PF_OUT)`。
  - **发行版 macOS 无可用清流接口**：`SIOCSIFLOWPOWER`（`bsd/net/if.c:4827-4833`）与 `kern.skywalk.flowswitch.*` 均为 `#if (DEVELOPMENT || DEBUG)`（返回 `EOPNOTSUPP`）；`kern.skywalk.netif.default_drop`（`nx_netif_filter.c:35-55`）需私有 entitlement；`necp_session_open`（`bsd/net/necp.c:1034-1053`）需 `necp_is_platform_binary`（返回 `EACCES`）；`NEFilter*` 需 Apple Developer ID + System Extension（§35 无开发者签名）。
  - **虚拟机逐一证伪的曲线手段**：
    - 重设同 IPv4（`ifconfig en0 inet <ip> netmask <mask>`，+0.1 s ×6）：**0/6 失败**（`fsw_dp.c:1754-1757` `_flow_route_laddr_validate` 仍返回 `TRUE`），且在登录中惊动 AlwaysConnect 自身换网检测。
    - 删 IPv4 后等 0.2/0.35/1.5 s 再加回同 IPv4（×6）：**0/6 失败**（即便 1.5 s 内接口完全无 IPv4 地址，活跃 `quic4` 仍继续发包，恢复后 35/35 与 34/34 全部穿透）。
    - 删全局与 `-ifscope` 默认路由（×6）：**0/6 失败**（`flow_route.c:1077-1089` 保留 `FLOWRTF_HAS_LLINFO`，`fsw_dp.c:3216` 沿用旧路由器 MAC 发包）。
    - 删默认路由 + `arp -d <gw>`（×3）：**0/3 失败**（局域网/网关 ARP 重解析触发 `flow_route.c:1144` `ROUTE_LLENTRY_RESOLVED`，重新置位 `FLOWRTF_HAS_LLINFO | FLOWRTF_RESOLVED`）。
  - **自然衰减对照**（仅启动翻 `net.filter_state`、不封网）：系统用户态流 55 → 1.1 s 剩 9 → 10.1 s 时系统 `quic4` 归 0 → 120 s 仍剩 2 条空闲 `parsecd` `tcp4`；而普通 App 活跃 `NWConnection(.quic)` 不会自然衰减。

### 163.3 用户决定与提醒方案（2026-12-31）
- 用户明确选择**「不加开机小任务，只提醒」**（继续严守 §25.6 开机不运行我们的程序，且不杀其他进程、不做网卡 down/up、不放松断线保护、不新增自动断开 VPN）。
- **核心逻辑全在 Rust**（`core/src/skywalk_residuals.rs`）：
  1. **启动前采样与初始态**：`NetworkGuard::adopt_at_start` 首次触碰锚点**之前**经 `sysctlbyname("net.filter_state")` 记下启动前状态（`empty` / `pf_present` / `unknown`）；触碰完成后立即在独立短线程跑一次 `/usr/sbin/skywalkctl flow -n`。首次扫描完成前状态为 `checking` 且 `cached_snapshot_json()` 返回 `None`，绝不在未查完前误报 `clear`。
  2. **按需查询，严禁后台常驻轮询**：仅在（a）后台服务启动后、（b）开始封网或连上 VPN 时（并安排一次性的 15 s 延迟复查，若仍有用户程序残留再发通知，避免切网瞬态误报）、（c）用户打开面板（仅在存在用户程序残留时复用既有活动计时器按 5 s 节流复查，无用户残留或关闭面板即停止）或运行体检 / CLI `status`（`ControlStatus` 并发在 0.5 s 内刷新，高负载超时回落缓存不阻塞）时查询。
  3. **macOS 15 / 26 / 27 格式解析与严格失败兜底**：按表头 + `NetIf / Port / [Adv] / Flags / [State] / [RTT(支持带空格单位如 0.22 ms)] / Process.PID` 结构解析，过滤物理网卡（`en<数字>`）、用户态（`Port > 1` 且非 `kernel_task`）、排除监听与已失效/本地多播流。物理网卡上**任意一行**解析失败且未发现其他用户程序残留时，一律按 `unknown` 处理并在日志记录未识别条数（不记原始行与 IP）；即使启动前 `filter_state` 已含 `pf`（后台服务同次开机重启），命令失败或表头无法识别也返回 `unknown`，绝不当成 `clear`。
  4. **按 PID 追责主程序与路径归类（PID 仅驻内存）**：用行尾 PID 在内存里经 `responsibility_get_pid_responsible_for_pid` + `proc_pidpath` 查负责它的主程序路径：`/System/Library/`、`/Library/Apple/`、`/usr/libexec/`、`/usr/sbin/`、`/sbin/`、`/usr/bin/`、`/bin/` 以及独立 `.appex/`（如桌面小组件）、`.xpc/` 自动归为系统进程；位于 `.app` 包（含 `/Applications/`、`~/Applications/`、`/System/Applications/` 及 Cryptexes 下的 `Safari.app` 等）的取最外层 `.app` 显示名，不会把 Mail 等其他程序的 `com.apple.WebKit.Networking` 误报成 Safari。仅当 PID 查不到时才回落名称判断，并将 `com.apple.WebKit*` 显示为「Safari 或其他显示网页的程序」。PID 仅在内存中使用，绝不进状态、JSON、诊断包或日志。
  5. **不打扰原则与场景化措辞**：
     - **仅系统残留**、**正在确认（`checking`）**、**没能确认（`unknown`）** 三种情况：**面板和系统通知一律保持安静**，只在体检、`status --json` 与诊断包里如实写出；
     - 面板与通知**仅在存在用户可退出重开的程序残留**时出现：
       - 断线保护关且未连 VPN：面板不提醒、不发通知；
       - 断线保护关且连着 VPN：只说「仍走本地网络，不走 Cisco VPN」，不提断线保护；
       - 断线保护开且连着 VPN：说「不走 Cisco VPN，断线保护也拦不住」；
       - 断线保护开（含封网）：说「断线保护拦不住」。
     - 连上 VPN 或进入封网后 15 s 复查若仍有用户程序残留，经既有 `Notifier` 发一次系统通知（按 `kern.bootsessionuuid` 每次开机最多一次，不弹窗）。
  6. **面板、体检、CLI、设置与诊断包**：
     - 面板：紧凑单条提示（`lineLimit(4)`，位于滚动区 `details` 内，与 §152.3 高度锁兼容，不因网站/程序数量撑高面板）；
     - 体检：`protection.pre_flows` 项（用户程序残留或 `unknown` 标为「留意」，仅系统残留标为「提示」，无残留标为「通过」，并附在「设置 → 通用」打开「开机时自动打开」的建议）；连接页「断线了怎么办」脚注同步提示；
     - CLI：`alwaysconnect status --json` 返回脱敏 `pre_protection_flows`（`status`、`filter_state_before`、`user_apps`、`user_flow_count`、`system_flow_count`、`unparsed_physical_rows`、`notice`）；
     - 诊断包：`core/src/diagnostics.rs` 仅记录状态、启动前 `filter_state`、程序显示名与条数（及未识别条数），零 IP/端口/PID；
     - GitHub Actions：`scripts/ci-macos-e2e-runner.sh` 在 `macos-15` / `macos-15-intel` / `macos-26` 上只读记录 `net.filter_state` 与 `skywalkctl flow -n` 表头格式（零流表原始行与 IP）。

### 163.4 验证级别
- **Rust 单测**（`core/src/skywalk_residuals_tests.rs`、`core/src/diagnostics.rs`）：覆盖 macOS 15 / 26 / 27（含带空格 RTT 单位）输出格式、PID→主程序路径归类（Mail 的 WebKit 不误报 Safari、未知 `/System/Library` 守护进程与 `.appex` 自动归系统、无 PID 时 WebKit 退回「Safari 或其他显示网页的程序」）、仅系统残留与 `unknown` 面板静默、单条未识别物理网卡行与 `PfPresent` 失败报 `unknown`、未查前为 `checking` 且缓存返回 `None`、JSON 与诊断包零 IP/端口/PID 泄漏。
- **本机构建与门禁**：`scripts/build-local.sh --tests`、`scripts/display-consistency-test.sh`（含 `ControlStatus` 超时回落缓存断言与四态措辞矩阵）、`arch-guard-check.py`、`ffi-abi-check.py`、`feature-coverage-check-test.sh`、`scan.py`。
- **离屏截图（深色 + 浅色）**：验证封网提醒、连上 VPN 提醒与仅系统残留静默三种面板的深/浅色布局与紧凑高度（§152.3）。
- **虚拟机实测（`DROP-23`、真 Safari HTTP/3 与 120 秒稳态开销对照）**：
  - `DROP-23` 在最终方案包（`0274a8d3`）连跑 3/3 一次通过、在最终发版包（`3fe98ede`）完整一轮一次通过，在未修复基线（`af9ca954`）上 2/2 稳定失败：开机前建真实 `NWConnection(.quic)`（含普通程序与伪装为 `com.apple.WebKit.Networking` 的非 Safari `.app`），启动 AlwaysConnect 并封网后核实 `status --json`、体检 `protection.pre_flows`、脱敏诊断包均如实报出程序名且不误报为 Safari；两探针退出后即使仍有系统后台残留，面板/通知 `notice` 归 `null` 保持安静；`net.filter_state` 含 `pf` 后新建 QUIC 零误报；同时如实记录 QUIC 漏包作为已知限制。
  - 来宾真 Safari HTTP/3 实测：装 App 前打开测试站点建立 3 条 `quic4` 与 24 条用户态 `tcp4`，封网后 `status --json` 去重合并报出 `Safari` 并给出提示，退出 Safari 后仅余系统连接时提示归空，重开 Safari 后全部走内核 `Port=1` 且零残留。
  - **120 秒稳态常驻开销对照**（独立签名来宾，面板关闭、静置 120 秒后同步采集 `top -l 13 -s 10 -stats pid,cpu,idlew` 与 `footprint`）：
    - 未连接空闲组（改前 `af9ca954` vs 改后 `bd6ced67`）：App `31 MB` / CPU `0.008%` / 唤醒 `56` 次（`0.467` 次/秒）→ `32 MB` / CPU `0.0%` / 唤醒 `56` 次（`0.467` 次/秒）；后台服务 `3409 KB` / CPU `0.0%` / 唤醒 `12` 次（`0.100` 次/秒）→ `3489 KB`（+80 KB）/ CPU `0.0%` / 唤醒 `14` 次（`0.117` 次/秒）。
    - 已连模拟 VPN 组（断线保护开启、面板关闭，全程 240 秒保持已连接，`v0.7.35` vs 0.7.36 最终包 `3fe98ede`）：App `18 MB` / CPU `0.0%` / 唤醒 `16` 次（`0.133` 次/秒）→ `18 MB`（+0 MB）/ CPU `0.0%` / 唤醒 `18` 次（`0.150` 次/秒）；后台服务 `5313 KB` / CPU `0.0%` / 唤醒 `28` 次（`0.233` 次/秒）→ `5633 KB`（+320 KB）/ CPU `0.0%` / 唤醒 `28` 次（`0.233` 次/秒，+0 次）。无常驻开销劣化。
- **GitHub 机器只读核验**：CI `52954251311`（`3fe98ede`）中 `macos-15-e2e`、`macos-15-intel-e2e`、`macos-26-e2e` 三项均已真实运行通过，确认 `net.filter_state` 与 `skywalkctl flow -n` 表头格式检查正常。

## 一百六十四、点面板外面关掉面板后，紧接着点菜单栏图标没有反应（2026-12-31）

### 164.1 现象与原因
- 点面板外面（桌面、别的窗口、系统的本地网络授权窗）关掉面板，0.3 秒内再点菜单栏图标，面板不打开，0.7.33 起就有。虚拟机里 CFG-12 四轮有两轮碰到，两次间隔都是 272 毫秒；`v0.7.33` 对照十轮，隔 150 毫秒的十次全被吞掉，隔 450 毫秒的十次全部打开。
- §132 要防的是「点图标关面板」的同一次点击：按下时全局监听先关掉面板，松开时图标的动作又把它打开。原来的做法是面板从外面关掉后 0.3 秒内一律不开，把用户的下一次点击也算了进去。按住图标超过 0.3 秒再松手，面板又会闪回来。

### 164.2 做法
- 认「是不是同一次按下」，不认位置和间隔（`PanelController.isRestOfClosingClick`），只比较鼠标事件自带的时刻：关面板时记下那次按下的时刻（失去焦点而关闭时记当时）；App 自己收到的图标按下事件也记下时刻。图标那次按下早于面板关闭，就是关掉面板的那一次，不管按多久都不重新打开；晚于关闭，就是用户新点的，立即打开。
- 面板打开后没有收到图标按下（旁白、键盘），只有关闭后 0.3 秒内的动作算同一次。
- 最初用系统的「最近一次按下」（`CGEventSource.secondsSinceLastEventType`）比较，是错的：来宾里两次点击之间这个值不更新，落后几秒，新的点击被当成旧的，1.5 秒内都打不开，比原来还差。`UI-10` 的记录里，事件时刻前进了 153 毫秒，系统值没动。
- 比较图标按下事件时刻的做法在 macOS 27 上不可靠，已由 §一百八十取代。
- 没有采用按图标位置判断的方案：鼠标停在图标上时弹窗抢走焦点，下一次点击仍会被吞；多显示器时图标窗口的坐标可能属于另一块屏幕，点图标关面板会闪回。

### 164.3 验证级别
- 脚本级（`scripts/connections-ui-test.sh`，用例 UI-08）：走 `PanelController` 的真实开关判断，窗口和时钟用替身，不在屏幕上开面板。覆盖外部点击后 100、150、272 毫秒再点，按住图标 10 毫秒到 3 秒，右键后左键，弹窗抢焦点，App 忙时才处理到外部点击，以及不用鼠标打开。换回 0.3 秒判断后用例失败。
- 虚拟机实测：UI-10 真实点击图标、按住 1 秒再松手、点桌面和设置窗口后 150 毫秒点图标，结果见 §174.3。

## 一百六十五、设置窗口开着弹窗时再次打开 App，焦点留在弹窗上（2026-12-31）

### 165.1 现象与原因
- 设置里正开着「导入配置」一类弹窗时，从 Finder、聚焦搜索或 `open -a` 再次打开 App，焦点先被菜单栏进程抢走，再落到弹窗后面的设置窗口，第一次点击弹窗会丢（CFG-12）。0.7.33 已有。
- 菜单栏进程收到再次打开时自己先 `NSApp.activate`，它没有窗口可用；设置进程收到「显示」后对父窗口 `makeKeyAndOrderFront`，没有看弹窗。

### 165.2 做法
- 设置进程已在运行时，菜单栏进程不再抢前台，由它自己 `NSApp.activate`（`SettingsLink.reopen`、`show`）。设置没开着时照旧先激活再启动，窗口不会躲在后面。
- `SettingsWindow.bringForward`：有弹窗时，父窗口只提到前面，焦点交给最里层的弹窗；没有弹窗时与原来相同。设置进程始终先 `NSApp.activate`，控件不会画成灰色。

### 165.3 验证级别
- 脚本级（`scripts/connections-ui-test.sh`，用例 UI-09）：核对无弹窗、一层和两层弹窗时谁拿到焦点，以及设置进程在运行时菜单栏进程不激活自己。去掉任一处修复用例失败。
- 需虚拟机复验：导入弹窗开着时 `open -a`，弹窗仍有焦点、第一次点击有效；设置被别的窗口挡住时 `open -a`，窗口回到最前、控件不是灰色。真机见 L96。

## 一百六十六、密码被拒后命令行也说明已暂停自动连接（2026-12-31）

- 现象：网关拒绝账号密码并恢复直连后，面板、设置和菜单栏提示都写「上次账号或密码被拒绝，已暂停自动连接。更新密码或手动连接后恢复」，`alwaysconnect status --json` 的 `last_error` 却是 `null`（§136.3 加入暂停时漏了命令行）。
- 做法：这句话只留一份（`HelperClient.authRefusedText`），面板、状态行和 `last_error` 都取它。`last_error` 里它排在更具体的错误之后，只在未连接时出现。整句列入 `core/src/app_notice.rs` 的固定句子，不会被脱敏成「其他详情已省略」。
- 手动连接或更新密码时，Rust 状态机清掉拒绝标记，`last_error` 随之变回 `null`。
- 验证级别：脚本级（`scripts/display-consistency-test.sh`，用例 CLI-11），逐一对照四处文字，并经真实状态机验证两种清除方式；去掉修复用例失败。Rust 单测核对 App 写出的句子都在固定名单里。真实网关拒绝密码后的命令行输出需实测（L97）。

## 一百六十七、只开代理时，面板不把「域名不存在」当故障，也不说成 VPN DNS（2026-12-31）

### 167.1 现象与原因
- 没连 VPN、只开代理时，面板网络卡写「刚才 experiments.apple.com 查询失败：VPN DNS 返回域名不存在（NXDOMAIN）」（EGR-16 截图）。
- 这句话由转发器生成（`core/src/dns_forwarder.rs`，§67.1）。只开代理时没有隧道，转发器的「隧道」一路其实就是本地网络的 DNS，文字没有区分。

### 167.2 做法
- 按实际问的 DNS 说名字：隧道与物理网卡是同一块（只开代理）说「本地 DNS」；有独立隧道说「VPN DNS」；网卡还没有时说「DNS 尚未就绪」。
- 只开代理时，本地 DNS 回「域名不存在」是正常答案，不再提示。超时、SERVFAIL、REFUSED 照旧提示。程序收到的应答不变。
- 连着 VPN 时，VPN DNS 回「域名不存在」仍然提示：公司网站在 VPN 上查不到正是 §67.1 要让用户看见的情况，转发器分不出这个名字该不该存在。
- 顺带改正：「给这个代理换个 DNS」的建议只跟在代理或自定义 DNS 的失败后面，不再跟在 VPN DNS 和本地 DNS 后面。

### 167.3 验证级别
- Rust 单测，用例 DNS-34：转发器经真套接字问本机假 DNS，配置取自只开代理的产品函数，逐一核对 NXDOMAIN、SERVFAIL、REFUSED、超时和没有网络，以及 VPN 的对照。去掉修复用例失败。
- 需虚拟机复验：EGR-16 的面板截图里不再出现这一行。

## 一百六十八、测试误删真实 App 的统一沙箱与救急脚本收尾（2026-12-31）

### 168.1 起因与统一沙箱

- **真实发生的现象**：故障注入测试 `scripts/emergency-fault-test.py` 两次在维护者自己的 Mac 上执行了 `uninstall.sh`，而且都报「全部通过」。
  - 2026-12-30 17:06，测试刚写好，只把系统路径改到沙箱，漏改用户目录：删掉了用户目录里的 `Application Support/AlwaysConnect`、日志目录和桌面恢复工具。16 分钟后补上了这处改写，但没人发现已经删过真实文件。
  - 2026-12-31 04:14，`uninstall.sh` 的测试入口在 §153.5 改写后，测试仍按旧文本替换；替换落空也不报错，脚本里的根目录变成空，删掉了 `/Applications/AlwaysConnect.app`。运行中的 App 不受影响，但磁盘上的包没了。
- **根因**：靠替换脚本文本做隔离，换不中时没有任何提示；隔离只有这一层；测试收走了脚本输出又不打印；测试只检查沙箱里的结果，不检查真实路径。
- **做法**：`scripts/test_jail.py` 是唯一的沙箱入口，shell 测试在开头引入 `scripts/test-jail.sh`，会在沙箱里重新运行自己。三层各自独立，任何一层失效都不会碰到真实路径：
  1. `sandbox-exec` 在内核层只允许写临时目录、仓库和 Cargo 缓存；同时禁止写具名偏好域、发送 Apple 事件、给沙箱外的进程发信号，以及执行 `launchctl`、`security`、`defaults`、`tccutil`、`pfctl`、`route`、`scutil`、`networksetup`、`sudo` 等工具；个别测试要放行时逐项写明理由。故障注入测试更严：每个用例只能写自己的目录，真的 `/bin/rm` 也不能执行。
  2. PATH 最前面放一个记账版 `rm`：目标先解析成真实路径，在沙箱外就拒绝并判失败，在沙箱内才删，每条都记账；故障注入测试把每个脚本删掉的路径打印进日志。
  3. 跑前跑后对照真实 App、后台服务、用户支持目录、日志、偏好文件和桌面恢复工具。App 没在运行时任何变化都判失败；App 在运行时，它自己会写的文件只看有没有丢失、目录有没有被重建。`local-checks.sh` 整轮也做这项对照，覆盖没进沙箱的测试。
- 是否已在沙箱里，看内核是否真的拒绝写用户目录，不看环境变量；变量泄漏时直接失败。沙箱启动前先用临时文件证明限制有效，无效就不运行脚本。
- 决定写哪、删哪的文本替换必须命中，落空即停。root 运行时 `uninstall.sh` 仍不认测试环境变量（§153.5 不变）。
- 测试的偏好域一律写成自己目录下的文件路径。具名域经系统服务落到用户的 `Library/Preferences`，沙箱的文件规则拦不住，已在那里留下几百个空文件。
  - 文件路径形式的偏好域有一个坑：进程启动前文件已经存在时，本进程写入后再读，读到的一直是旧值，文件里却是新值（macOS 27 实测，与沙箱无关；没有旧文件时正常）。`connections-ui-test.sh` 先后跑两个进程，第二个进程存好代理后，`HelperClient` 启动时读到旧设置又存回去，设置子进程读不到代理就退出。换进程前先删掉上一个进程留下的设置文件；用例在启动子进程前核对刚存的设置能读回。App 用的是具名偏好域，不受影响。
- **静态门禁** `scripts/test-jail-guard.py`：测试只要执行安装、卸载、恢复脚本，或写用户偏好，就必须先进沙箱；例外逐条写明理由。

### 168.2 卸载与恢复脚本收尾

- `uninstall.sh` 普通用户不带参数运行时，Bash 3.2 把空数组当成未定义变量，在要密码之前就退出。现在能正常走到 `sudo`，并从 `ci-shell-guard.py` 的豁免名单移除；没跑到结尾的卸载一律以非 0 退出。
- 清理以前中断留下的目录时，增加卸载副本 `alwaysconnect-uninstall.*` 和 App 快照 `alwaysconnect-root.*`。只删自己（root）所有、权限 `0700`、不是软链接、没有进程在用的；先列目录再取一次有时限的进程表，读不到进程表就全部保留。
  - 有任何一个管理脚本引导程序在运行，就保留所有快照。
  - `sudo` 会留下两层带脚本名的父进程，过去只排除一层，会误判成另一个卸载在跑而一直不清理；现在排除整条父进程链。
  - `ps` 在没有语言环境时会转义中文文件名，桌面恢复工具改按不含中文的部分识别。
- `reset-network.sh` 与 `uninstall.sh` 超时后结束整棵进程树（§145.4 已有）。读取进程表改为每次最多等 2 秒：`ps` 失败或卡住时只结束直接子进程，恢复照常往下走。
- `reset-network.sh` 读 `proxy-pf-token` 前先确认是普通文件且不是软链接，与 `pf-release-token` 一致。那里若是命名管道，过去会一直卡住。

### 168.3 验证级别

- 沙箱：脚本级。`scripts/test-jail-test.py` 在沙箱外放一台假 Mac，重放 04:14 的事故，并逐层单独验证；放开范围后事故确实会删掉假 App，证明反例有效。`scripts/test-jail-guard-test.py` 覆盖门禁正反例。
- 卸载与恢复脚本：脚本级断言（`uninstall-test.sh`、`reset-network-test.sh`、`emergency-fault-test.sh`）。以 root 清理 `/private/var/root` 的效果需在虚拟机里实测。

## 一百六十九、系统起不了线程时，放行与断开收尾照样完成（2026-12-31）

### 169.1 起因
- 对账时读代码发现：App 离开后的 2 分钟放行计时靠一个单独的线程，起线程失败被忽略。计时标记已经记下，线程却没有，之后也不会再起，网络会一直封到 App 回来。只有系统或本进程的线程耗尽时才会碰到，没有在真实环境里复现过。0.7.33 也有。
- 顺着查 `core/src` 里所有起线程的地方，负责放行、恢复直连、断开收尾的还有四处，同批处理（169.2）；其余见 169.3。

### 169.2 做法
- **放行计时**（`network_guard/grace.rs`）：截止时刻在 App 离开那一刻就定下，和有没有线程无关。起线程失败时记日志，由后台服务每 15 秒的检查（`check_grace`）补起，用剩余时间，不重新计时；到了截止时刻还起不来，就由这次检查直接放行，最多晚 15 秒左右。App 已回来或已经放行时计时作废，迟到的线程按编号核对后直接退出。计时本身不碰防火墙，只通知后台服务走正常的放行流程。
- **放行通知**：原来为它另起一个线程，起不来会崩掉计时线程。现在起不来就在当前线程通知。
- **`pfctl`、`route`、`scutil`**（`pfctl.rs`、`child_io.rs` 的 `run_bounded`）：原来用辅助线程收发数据，起不来会直接崩溃。现在起不来就在当前线程收发，时限不变。
- **结束不听话的 `openconnect`**（`ac-stop-kill`）：线程起不来时，由引擎自己的定时器到点结束它。
- **等 `openconnect` 退出**（`ac-engine-wait`）：改成先起线程、再启动 `openconnect`。线程起不来就按启动失败重试，不会留下一个没人知道它已退出的进程。
- 起线程统一经 `core/src/threads.rs`，只有测试能注入失败。

### 169.3 其余「起线程失败被忽略」的地方（只列出，没有改）
| 位置 | 失败后的影响 |
|---|---|
| `ac-engine-netwatch`（`split.rs`） | 这次连接不再跟随换网，也没有 60 秒的防火墙复查；重连后恢复 |
| `ac-path-probe`、`ac-portal-probe`（`split.rs`） | 本次连接不再探测网关，断网换路和酒店登录页的提示不出现 |
| `ac-engine-pipe`（`process.rs`） | 读不到 `openconnect` 的输出，它会因管道关闭退出，引擎照常重试 |
| `ac-engine`（`oc_engine.rs`） | 直接崩溃，后台服务由系统重新拉起并接管拦截 |
| `ac-proxy-handover`、`ac-proxy-idle`、`ac-proxy-watch`、`ac-proxy-retry`、`ac-proxy-address`（`split_proxy/managed`） | 代理进程晚收回，或出错后不自动重试；断开和退出时照样结束它 |
| `ac-proxy-stderr`、`ac-proxy-reprobe`、`egress-steer` | 少一条出错原因，或少一次重测、换地址 |
| `ac-skywalk-check`、`ac-dns-self-probe`、`ac-network-snapshot` | 少一次提醒、自检或留证 |
| 体检与出口检测里的并发检查（`network_check.rs`、`proxy_only.rs`、`leak_probe.rs`） | 用的是会崩溃的写法；只在手动体检或检测时运行 |

### 169.4 验证级别
- Rust 单测 `DROP-24`：注入起线程失败，覆盖按剩余时间补起、一直起不来时到点放行、App 回来或放行后不再计时、无辅助线程时防火墙与系统命令照常完成、忽略停止信号的 `openconnect` 被结束、没有等待线程时不启动 `openconnect`。去掉修复后 6 条失败。
- 没有在真实系统上耗尽线程验证。常驻开销：没有新增计时器，只在已有的 15 秒检查里多看一次状态。

## 一百七十、虚拟机用例被一条命令中断时，留下命令和输出（2026-12-31）

- **起因**：`DNS-23` 在 `af9ca954` 第 6 段开始 9 秒后停下，报告只有 `CalledProcessError`，来宾产物随克隆删除，查不出是哪条命令。
- **查到的**：报告当时记着来宾里没有 `orchestrated` 文件，说明停在用例主体之前。整段日志里 `alwaysconnect-cstp-cfg` 的导出记录有 3 条，正好对应 `CFG-12` 两次和 `OWN-TUN-16` 一次，没有 `DNS-23` 的，所以停在 `own_tunnel_fixture` 导出设置之前：重开界面、查路由、来宾 DNS、信任证书、建测试钥匙串其中一步。再往下**证据不够**，不写结论。没有走到产品连接这一步。同一用例 11:08 那轮通过，不能说明原因。
- **做法**：批次执行器遇到这类中断时，把出错位置、完整命令、退出码、最后的输出写进批次报告的 `failure`，同时打进日志；测试用的密码替换成 `***`。整台来宾准备失败时也打同样一行。所有用例都适用，不只 `DNS-23`。
- **验证级别**：框架离线单测 `test_a_case_stopped_by_a_command_keeps_the_command_and_its_output`；没有在虚拟机里重现那次失败。

## 一百七十一、保留下来的引擎不再被作废（CHAOS-01 seed=20270201，2026-12-31）

### 171.1 起因
- 随机演练里：连着、断线保护开，打开出口保护，新引擎刚起来就关掉断线保护。之后一直停在「正在连接」，不再连，也不报错。
- 原因：关断线保护时，状态机对正在登录的引擎是保留不动的（§156.2，免得再要一次手机确认），但之前先发了「作废」，把它在网络闸门里的占用也收走了。引擎起 `openconnect` 前发现自己已作废，就什么都不做直接返回。等手机确认的引擎也一样，第一次没连上、要重试时就会卡住。

### 171.2 做法
- **保留的引擎不作废**：关断线保护时保留正在登录的引擎，就不发「作废」。
- **关掉后不会再封网**：靠原有的抑制机制（§144.4）。释放网络和记下当前代次在同一把锁里完成，这个引擎之后任何迟到的装规则动作都被跳过，直到用户重新打开断线保护。
- **真正被替换的引擎一律作废**：以前只在断线保护开着时才作废，现在不看开关。
- **不再静默等待**：引擎起 `openconnect` 前发现自己已作废，先记日志，2 秒后再看一次（真正被替换的，这段时间里停止请求早就到了）；仍然作废就以「这次登录已经失效，请重新连接」结束，界面能看到。
- **逐个核对其他发「作废」的地方**：换连接、排队中的换连接、断开（三种情形）、开始登录前的拦截，都会同时把引擎移出在用状态，没有同样的矛盾。`reject_certificate` 里的同类判断只影响作废的引擎，在用的不会再走到。

### 171.3 验证级别
- 状态机穷举加两条不变量，每一步都查：在用的引擎从不作废，换下来的一律作废；断线保护关着时，任何还活着的引擎都装不上规则。
- 整环 `DROP-26`：复现演练的序列，新引擎第一次登录失败、等着重试时关断线保护，要求接着连上；同时要求关掉后防火墙一次都没再装，重新打开后恢复拦截。
- 引擎单测：占用被收走时带原因结束，不登录，迟到的停止请求照样有回应。
- 去掉修复后，穷举、整环和引擎单测都失败。虚拟机里同一个种子没有重跑。

## 一百七十二、DNS 转发停止后，空闲线程马上退出（2026-12-31）

- **起因**：DNS 转发用一组 `ac-dns` 线程回答查询，空闲 30 秒才退出。停止时没有叫醒它们，反复重连或切换代理时会叠起来，长跑 20 轮从 10 条涨到 29 条，停下后回落。旧转发器占的内存也要等这 30 秒才释放。
- **做法**：停止时置一个标志并叫醒所有空闲线程，没活可做的马上退出。正在做的和已经排队的查询照常做完再退出。重新启动时先清掉标志再收查询；这时还没来得及退出的线程直接接着用。启动失败时恢复成停止状态。空闲的加密 DNS 连接在停止时本来就会清掉，不受影响。
- **验证级别**：Rust 单测 `DNS-35`，覆盖停止、正在做的查询、连续 20 次停了马上启动、销毁、起线程失败，核对线程数、空闲数和在途数。去掉修复后停止、在途、连续启停、销毁和起线程失败各条都失败。长跑没有重跑。

## 一百七十三、正在等重试时关掉断线保护，继续重连（CHAOS-01 seed=20270203，2026-12-31）

### 173.1 现象与原因
- 连着时后台服务重启，App 显示「正在重连」；网络还没就绪，App 等着重试登录。这时关掉断线保护，App 变成「未连接」，不再重连，也没有提示。同一种子两次都出现，0.7.33 有同一行代码。
- `dropProtectionChanged()` 在关保护时，只要登录还在等后台服务或网络，就调用 `disconnect()`。这一行写于 `41cb5dde`（§106）之前，那次把范围扩到「等着重试」。当时没有约定关保护等于取消连接；§21.23 说的是关保护可以解除拦截，§156.2 要求等手机确认时关保护不终止登录。

### 173.2 做法
- **关保护只放开网络，不收回连接**：先让后台服务放开拦截，确认后再按「保护关」的方式接着登录；中间不发断开，后台服务保留原会话，不多要一次手机确认。第一次登录还在等时也一样。
- 后台服务当时没有应答（可能正在重启）时，过一会儿再告诉它一次，直到它放开，再继续登录。等待期间仍算「正在连接」，用户点断开立即结束。
- 不继续的情况：密码被网关拒绝、网关证书被拒、用户已经断开。这几种照旧放开网络并停下。
- 续连后不再封网。等待期间又打开保护，先取消这次等待，马上按有保护的方式登录；以前那次等待会把新的登录吞掉。
- **关着保护重连时，准备步骤失败会继续试**：原来的重试（§69.18）只管已经拦住网络的登录，保护关着时解析不到网关这类失败会一直停在「正在重连」。现在按 1.5 秒到 30 秒退避重试；读不到钥匙串密码不重试。
- 同一批核对了附近的操作：
  - 关出口保护、关「打开 App 时自动连接」不影响正在等的登录，不用改。
  - 换服务器：保护关着、只是在等网络时，以前会无提示地停下，现在改为等新服务器。有拦截时的做法后来改成在拦截下直接连新服务器（§175.2）。
  - 等待期间保存了另一个用户名：以前到点就放弃，也没有提示；现在用新的账号登录。

### 173.3 验证级别
- 模拟整环，用例 DROP-25：`scripts/on-demand-test.sh` 编译 App 的真实登录、重试和恢复代码，后台服务、网络和计时用替身，重现「后台服务重启 → 等网络 → 关保护」。覆盖网络先恢复或后恢复、后台服务没应答、首次登录，以及密码被拒、证书被拒、断开在前或在后、关了又开。换服务器由 `scripts/login-continuity-test.sh` 覆盖（§175）。去掉修复用例失败。
- 虚拟机实测（最终包 `3fe98ede`，macOS 27 签名来宾）：`OWN-TUN-32` 在完整一轮中一次通过，`CHAOS-01` 种子 `20270203` 一次通过（14/14 步）。

## 一百七十四、点面板里的行没有反应，和面板浮在设置窗口上（EGR-16、UI-10，2026-12-31）

### 174.1 现象与原因
- `EGR-16` 点面板里的「出口保护」没有反应，面板还开着，盖在设置窗口上。来宾里多次首遍失败。点击前后的截图和行的位置（`row-click.json`）：瞄准时这一行在屏幕高度的 0.3017，点下去时在 0.3200，正好低了 14 点。
- 上面的状态行从「先填服务器、账号和密码」变成「还没填账号 · 先填服务器、账号和密码」，一行变两行，下面每一行都往下移。行只有文字那一段能点，上下各 7 点是空的，这一下落在空的地方。真人在那一刻点也会点空。
- 用例看不出来：设置窗口早已开着，它直接往下走，最后才因为找不到「添加保护」失败。
- `UI-10`：面板开着时再次打开 App，设置到了前台，面板还浮在上面。面板的层级高于普通窗口，设置进程到前台时它不会自己收起。

### 174.2 做法
- 行的整个高度都能点，不只是文字。
- 鼠标停在行上时，上面状态行保持原来的高度，变长变短都不推动下面的行；鼠标移开后显示完整内容（与 §152.3 对底部工具栏的做法一致，没有计时器）。
- 从任何入口打开设置，面板都先由自己收起（`SettingsLink.beforeShow`）。
- 去掉 §165 加的 `yieldActivation`：`UI-10` 有它没它结果一样，设置进程自己能到前台。
- 用例点行后要求面板关闭，没关就判失败，并存下点击前后的截图和行的位置，不重试。

### 174.3 验证级别
- 脚本级（`scripts/connections-ui-test.sh`，用例 UI-09、UI-11）：真实面板离屏布局，在行的上沿、中间、下沿点击都打开对应页；鼠标在行上时状态行变长或变短，行不移动，移开后恢复；再次打开 App 先收起面板。去掉修复用例失败。
- 虚拟机实测（签名来宾，macOS 27.3.1）：
  - 修复前（`8e161905`）：`EGR-16` 三遍里两遍点空，瞄准 0.3017，点下去时行在 0.3200。`UI-10` 有三步失败：面板开着时再次打开 App，点桌面和点设置窗口后 150 毫秒点图标。
  - 修复后（`1aabc442`）：`EGR-16` 连续 5 次首遍通过；`UI-10` 12 步全过，包括按住图标 1 秒再松手不闪回。最终包 `3fe98ede` 完整一轮（237 条）中 `EGR-16`、`UI-10`、`UI-11` 均首遍通过。
  - 未覆盖：多显示器。

### 174.4 用例在机器忙时误报（2026-12-31）

- 现象：`connections-ui-test` 与另外三项检查同时跑时，「点行的上沿打开对应页」失败过一次，单独跑能过。
- 原因：用例的问题，点击没有丢。模拟点击后，用例等到 50 毫秒没有新事件就下结论；机器忙时面板刚显示后的第一次点击要多花 17–32 毫秒。8 份同时跑，48 次里重现 8 次，页面随后都打开了，行的位置没变。
- 做法：等到页面打开再判断，最多等 3 秒；打开后再等 50 毫秒，多开一次也能发现。

## 一百七十五、登录被打断后，一定有人接着往下走（2026-12-31）

### 175.1 起因
- 排查「停住不动、也没有提示」的路径，App 侧找到 5 处漏洞、5 处影响较小的。共同点：App 自己在等的那一步被别的操作作废了，回调发现「已经不是我了」就直接返回，没有人收尾。
- 最要紧的一处：点连接后的几秒里打开「恢复网络」再取消，后台服务的答复被丢掉。面板一直显示「正在连接」，网可能已经封住，再点连接也没用。
- 其余四处：
  - 换服务器时丢掉原来的连接意图，例如几秒内连换两次、等网络时换。
  - 断线保护关着，后台服务崩溃后重新登录失败，一直显示「正在重连」。
  - 等网络时保存账号，提示仍说会自动连接，其实不会了。
  - 「强制恢复」点了取消，之前在等的重连没人接。

### 175.2 做法
- **只有一处记「用户要不要连着」**：`loginIntentActive`。只有用户断开、退出 App、恢复网络真正执行、密码被拒会清掉它。换服务器、取消恢复、保存账号、关开保护、服务重启、按需连接都不再动它。以前在 App 打开前就连着的会话也算用户要连。
- **只有一个出口**：`continueLogin(after:)`。每个会作废或取消等待的操作，每个发现自己已经过期的回调，最后都到这里。判断在 Rust（`core/src/on_demand/runtime/login_continuation.rs`），Swift 只收集状态和执行。结果只有三种：
  - 马上连：直接开始；先断开旧的再开始；先放开拦截再开始；过一会儿再试；先问重启后的后台服务。
  - 接着等：确实有一个属于当前会话的请求、计时或后台服务在推进，或者恢复窗口还开着，关掉时会再问一次。
  - 停下：写明原因。封着网时一定带上恢复直连的办法。
- **已经说明原因停下的登录不自己重来**：只有界面上真的写着原因才算。网关拒绝、重试用完、证书不可用之后，关开保护、取消恢复、保存账号都不会再发起登录，免得多要一次手机确认。用户点连接才重新开始。
- **「有没有人在推进」只认当前会话的请求和真实的计时器**，不看单独的标志；已经发出、还没答复的 `connect` 也算。后台服务里的引擎要连得上网关才算：直接比较「引擎用的转接」（`engineRelay`，发出 `connect` 时记下）和当前的转接，不是同一条，它自己就回不来，要由 App 接着推。答复还在路上时改服务器或账号，等答复到了再决定，这时已经知道网有没有封住。
- **迟到的「密码被拒」只算在当时那次登录上**，不影响之后新开始的登录。
- **封网不提前放开**：等待期间换服务器，在拦截下直接连新服务器。新服务器没有存过可信地址时，照旧停下并提示先恢复直连（§155）。只有还没封网、正在直连查网关的，才先让后台服务取消那次查询。
- **后台服务不在时做的选择会补上**：那时断开或关掉断线保护，新的后台服务起来后会再告诉它一次，旧的封网随之放开。「恢复网络」执行完后，之前没做完的换服务器也不会再把 VPN 连回来。
- 读不到钥匙串密码时写明原因，并把「正在重连」改回未连接；不自动重试，免得反复弹钥匙串。之后按需连接、服务重启、关开保护也不会再读，要等用户点连接、换服务器或保存账号。
- **掉线后的恢复不放弃，但越来越慢**：用户上次点连接之后连上过的会话，准备步骤失败后按 1.5 秒到 30 秒退避，直到重新连上才回到最短间隔。第一次登录仍是重试两次后写明原因（§69.18）。

### 175.3 验证级别
- **模拟整环，用例 OWN-31**：`scripts/login-continuity-test.sh` 编译 App 真实的登录、恢复、断线保护和按需连接代码，放在虚拟时钟上跑；后台服务、证书转接、钥匙串用替身。
  - 10 种起点乘断线保护开关，31 种操作和外部变化，两两、三三紧挨着排列，间隔 0 到 4 秒。日常跑约 6.8 万组，`ALL=1` 跑全部约 63.4 万组。
  - 后台服务的会话是真实代码（§175.6）；启动要 0.5 到 10 秒，也可能一直起不来、整个卡住，或只有会话队列卡住而读状态照常。
  - 每半秒查一次：显示正在连接就必须有人在推进；没有允许放开的操作时，封网不能放开；App 说的「网络被拦」和「已连接」要和后台服务一致；拒绝钥匙串后不再自动读。故障一直不好时，40 秒内同一种请求不超过 4 次（只读状态的不超过 14 次）；上一个 `connect` 没答复、也没有新的操作时，不发第二个；App 得知登录已经结束后，它再发的连接不会让手机响，除非用户又操作了。
  - 最后查：要连的要么连上，要么写明原因；用户断开的不会连回来；断线保护关着时不封网；被拒的密码不会再试；同一次登录手机只响一次。
- 逐条去掉修复（`--without 1` 到 `5`、`refusal`、`r1` 到 `r6`、`s1` 到 `s5`、`t1` 到 `t6`、`u1`、`v1`），用例都失败。
- Rust 单测覆盖判断逻辑：关掉、被拒、退出三种情况，在任何状态组合下都不会开始登录。
- 虚拟机实测（最终包 `3fe98ede`，macOS 27 签名来宾）：完整一轮（237 条）中 `OWN-TUN-31`、`OWN-TUN-33`、`OWN-TUN-34`、`OWN-TUN-36` 首遍一次通过；`OWN-TUN-35`、`OWN-TUN-37` 修正用例为真实自动重连前置后各 2/2 一次通过；`SOAK-01`（20 轮）、`SOAK-02`（200 轮）均一次通过；`CHAOS-01` 26 个种子全部在来宾内走完 14/14 步（其中曾在 `d12fb6cf` 2/2 复现 §175.5 假在线漏流量的 `seed=20270209` 在最终包上 4/4 通过）。`OWN-31` 模拟整环的 6.8 万组操作排列仍仅在模拟整环上运行（真实 XPC 与引擎进程未逐一跑 6.8 万组排列）。

### 175.4 同批的小问题
- 改出口保护没存成功时，被它取消的「只开代理」启动会重新开始（`scripts/round2-app-fixes-test.sh`）。
- 网关证书恢复正常后，核实请求没有答复时隔 5 秒再问，最多 6 次；以前图标会一直报证书错误，到下次打开面板才恢复（`scripts/gateway-status-test.sh`，由 `relay-test.sh` 调用）。
- 恢复窗口开着时触发的按需连接、被窗口打断的换服务器，关掉窗口后接着做完（OWN-31）。

### 175.5 独立复查后补的（2026-12-31）
第一版的替身比真实服务理想：不推送接入状态，总在 1.5 秒内启动，转接停了引擎照样能连。复查指出 6 处，先改替身确认都能复现，再按类改：
- **推进的依据**：
  - 后台服务自己在重连时，App 换转接失败一次就不再试，一直「正在重连」。现在知道引擎已经没有转接，会接着试（判断办法见 §175.6）。
  - 后台服务启动慢于 2 秒时，它的第一条消息结束了恢复计时，却没有恢复。现在听到它的任何答复就马上恢复；计时和「正在恢复」同时开始、同时结束。约 45 秒没有答复就写「后台服务没有恢复运行，已停止重连」，不再显示「已连接」；它之后又有答复时自动接着恢复。
  - 关保护后等后台服务，每次重试都从最短间隔开始。现在逐步变长。
- **「已经说明原因」**：重启后的后台服务报「未连接」但没有原因，不再当成已经说明；恢复窗口关掉后会接着连。
- **不重复问**：拒绝钥匙串后不再自动重读；同一次读取也不再为旧版本的条目多问一次（`scripts/secret-vault-test.sh`）。
- **不误报网络被拦**：断开之后才到的登录答复不再改状态。改变会话的请求超时后，它的答复迟到时重新读一次真实状态。
- 新替身另外抓到并修掉的：恢复窗口开着时仍会让后台服务开始连接；关掉保护时后台服务正好重启，新的服务没有被告知，网一直封着；执行完「恢复网络」而后台服务没有起来时，界面仍显示「已连接」；App 已经放弃的连接请求，被卡住的后台服务事后又执行，引擎用的转接早已停掉，也没人接手。

### 175.6 替身改跑真实的会话交接（2026-12-31）
第二次复查又指出 4 处，都因为手写的替身和真实服务顺序不同：真实服务先推「正在连接」，等旧引擎停完才答复 `connect`；登录前的拦截会让它停掉旧引擎；读状态不经过会话队列。
- **替身**：`HelperDaemon+Handover.swift` 整份编进来，连接、断开、登录前拦截、读状态取自 `HelperDaemon.swift` 等文件的真实代码，由真实的 Rust `SessionHandover` 决定动作和顺序；执行层遇到不认识的动作直接失败。只有引擎进程、防火墙、证书转接、钥匙串和进程间通信是替身。引擎会以手机没通过、密码被拒、网关断开结束；连不上网关时一直重试，不自己结束。换证书走真实的 `applyCredentialsToRunningSession`。
- **保护关着时换转接会无限重连**：服务先推「正在连接」，App 却等 `connect` 答复后才认新转接，就把刚发出的连接和转接一起作废重来。现在发出时就记下，换一次转接或证书只发一次 `connect`。旧引擎推来的状态也不再打断正在准备的新转接。
- **掉线恢复几次后放弃**：服务停掉旧引擎时状态变成未连接，被当成第一次登录。现在只看这次连接有没有连上过。
- **已经结束的登录在服务长时间中断后自己重来**：放弃等待时保留原来的结束原因；新的服务推来不带原因的「未连接」也不覆盖它。
- **会话队列卡住时反复重发**：超时的请求还在队列里，会照常执行，不再重发；只有服务进程换了才重新告诉它。
- 状态标志：去掉 `engineCutOff`、`unansweredRelay`、`serviceGivenUp`、`serviceMissed`、`loginReachedEngine`、`sessionStopExpected`、`engineAccepted`，新增 `engineRelay`、`engineRequest`、`sessionWasUp`。
- 新替身另外抓到并修掉的：
  - 换证书或账号的同时点断开，后台读完钥匙串后又自己连上。
  - 服务崩溃后重连时，登录监视没有解除：手机没通过之后，它又重新发起登录。
  - 手机没通过的结果晚到，而 App 的自动重试还在排队，会再响一次。
  - 会话队列卡住时断开没有答复，读状态的答复却把「强制恢复」的入口收了起来。
  - 恢复窗口开着时网关失联，关掉窗口后只在仍然失联时才换地址。
- **验证级别**：模拟整环（OWN-31）；虚拟机实测覆盖见 §175.3（最终包 `3fe98ede` 完整一轮与 `CHAOS-01` 26 种子）。真实 XPC 与真实引擎进程未逐一跑 6.8 万组排列。

### 175.7 第三次复查后补的（2026-12-31）
- **保存账号、密码、登录组、证书只走一条路**（`applyCredentials`）：引擎好好在跑时才套用到当前会话；转接已停、正在准备、在等重试或在等后台服务恢复时，只走 `continueLogin(.accountSaved)`。读完密码后再判断一次。以前两条路同时走，会用空的转接发出 `connect`，引擎永远连不上，界面一直「正在连接」。
- **该有转接却没有时不发 `connect`**：先准备一条；准备好之后又换掉了，也不再用旧结果去连。
- **网关恢复后，之前的无响应不再算数**：转接两头接通、开始传数据时就清零，不等连接关闭。以前关掉恢复窗口，会把已经自己恢复的会话拆掉重连。真实转接的测试在 `scripts/relay-test.sh`。
- 两个 `connect` 重叠时，旧的那个被拒，不再把「引擎用的转接」改回更旧的一条；每个 `connect` 的答复只算在它自己头上，不会因为又开始了别的步骤就一直当作没答复。
- 替身同时改了：停引擎 0.5 到 5 秒，超过就强制结束；每次重启换进程号；加上后台服务被卸载再装上、旧通信连接永久失效的情形；引擎对着停掉的转接空等，不算有人在推进。另外抓到并修掉的：
  - 后台服务被卸载重装后，App 一直显示「已连接」，不恢复。现在同样去问新的服务，最多 6 次，没有答复就写明原因。
  - 连着时换了服务器再保存密码，会拿旧服务器的转接去连新服务器。现在按换服务器处理。
  - 后台服务重启的那几秒里保存密码，新的服务不认识旧转接，连不上。现在服务一换，转接也重新准备。

### 175.8 第四次复查后补的（2026-12-31）
- **后台服务彻底不在时，会数满 6 次再写明原因**：向不存在的服务每发一次请求，都会再收到一次连接失效，以前每次都从头数，出口保护和面板的读取一直在触发，界面就一直显示「已连接」。现在已经在等恢复时不重新数。
- **因为证书过期或钥匙串被拒停下、但界面仍是「正在重连」时，换证书或保存密码会重新开始**：那条转接已经停了，只能由 App 接手。密码被网关拒绝的不受影响：登录意图已经清掉，要用户点连接。断线保护开着时，登录前的拦截已经停掉旧引擎，界面是「未连接」并写明原因，仍要用户点连接。
- **验证级别**：模拟整环（OWN-31），替身里后台服务可以不再装回，每次请求都再报一次连接失效；后一条另有 Rust 单测。虚拟机实测见 §175.3（最终包 `3fe98ede` 完整一轮 237 条与 `CHAOS-01` 26 种子）。

### 175.9 回滚设置后不再留下封网（OD-02，2026-12-31）
- **现象**：`alwaysconnect run` 的任务结束后外网没有恢复，走到要管理员密码的「恢复网络」。虚拟机里来宾的网络整个不通。
- **原因**：任务里按需规则暂停了连接，回滚时按需连接被关掉，按规则会接着连；这次登录先请后台服务封网，紧接着服务器又被换回原来的。以前换服务器会取消这次登录并放开网络；§175 之后改成接着用新服务器登录，而换回的服务器为空或没有可信地址，于是停在封网状态。
- **做法**：回滚会关掉按需连接、又换掉服务器时，被规则暂停的那次连接属于要换掉的服务器，先按断开处理，再应用设置（`willRollBack`）。服务器没变时照旧。
- **验证级别**：模拟整环（OWN-31，`v1`），后台服务的会话是真实代码。虚拟机实测（最终包 `3fe98ede`，macOS 27 签名来宾）：完整一轮（237 条）中 `OD-02` 首遍一次通过。

## 一百七十六、出口保护关着时，命令行不再说它在生效（EGR-16，2026-12-31）

- 现象：出口保护暂停、分流代理开着时，`alwaysconnect egress status` 和 `status --json` 报 `on: false, active: true`。`EGR-16` 在后台服务重启后暂停出口保护，8 遍里有 4 遍等不到 `active: false`；能过的几遍，是因为代理还没重新启动。
- 原因：`active` 直接取「只开代理正在运行」（bb53d523 起就这样），没有看出口保护开没开。只影响命令行，面板和设置先看开关，显示一直是对的；实际的拦截和放行也不受影响。
- 做法：没开就不算生效，`active` 只在 `on` 为真时才可能为真。
- 验证级别：脚本级（`scripts/display-consistency-test.sh`，用例 CLI-12）：各种连接状态下没开时都报 `false`；代理运行时，打开报 `true`，暂停立即报 `false`。去掉修复用例失败。虚拟机见 `EGR-16`（§174.3）。

## 一百七十七、只改用户名、密码留空时，不再存成连不上的账号（2026-12-31）

- 现象：设置 → 账号里改了用户名、密码留空，点保存会成功。新用户名在钥匙串里没有密码，App 之后停在「还没有填写账号或密码」；断线等网时改，网络还会一直被拦着。密码框却写着「已保存，留空则不改」。
- 原因：密码按用户名存，保存前却用旧用户名判断有没有存过；密码框的提示也按旧用户名显示。
- 做法：
  - 按输入框里的用户名和服务器判断（`ActionDispatcher.passwordStored`）。没存过又留空时什么都不保存，提示「换了用户名，请同时填写密码」；存过的照旧可以留空。
  - 前后空格先去掉再比较。大小写不同按另一个用户名算：钥匙串区分大小写，发给网关的也是原样。
  - 旧版本按服务器存的密码仍然认，只对那台服务器有效。
  - 不把旧用户名的密码用到新用户名上。
  - 账号页的密码提示、「密码已存在钥匙串里」和首次向导的密码提示，都跟着正在输入的用户名变。
  - 判断只查有没有条目，不读密码，不会弹钥匙串授权。
- 其他入口：命令行和导入配置不能改登录用户名。首次向导与账号页用同一个保存入口，一起改好。
- 验证级别：脚本级（`scripts/connections-ui-test.sh`，用例 WIZ-04），走真实的保存代码和账号页，钥匙串用内存替身，同时核对全程没有读过密码。去掉修复用例失败。

## 一百七十八、打开分流代理后，路由就绪才给出代理用的地址（CHAOS-01 seed=20270101，2026-12-31）

- 现象：断线保护开着、VPN 已连上时打开分流代理，马上访问走代理的网站，第一条连接会一直卡着，直到程序自己超时（用例里是 7 秒）。同样的失败在 seed=20270103 也出现过。
- 原因：打开代理时，DNS 转发先开始回答代理用的合成地址，然后才建代理网卡、重载防火墙、装 `198.19.128.0/17` 的路由。断线保护开着时要多装载两次防火墙规则，空档更长。空档里发起的连接按默认路由进了 VPN（虚拟机里网关直接收到了包）；路由装好后它也不改道，`reroute` 又只处理已经建立的连接，没有人结束它。
- 影响范围：只在 VPN 已连着时打开代理的那一瞬间。只开代理时，是一切就绪后才登记系统 DNS，没有这个空档。
- 做法：
  - 启动代理期间，合成地址的应答先扣住，网卡、防火墙和路由都处理完才发出（`split_proxy/readiness.rs`）。平时不多等。
  - 扣住期间不改用真实地址，代理网站不会因此绕开代理；中途关掉代理，这次查询就不回答。
  - 最多等 2 秒、最多 16 个查询同时等，超过就不回答，由系统自己重问，不拖住其他网站的查询。
  - 防火墙规则、断线保护和出口保护都没有改动。
- 验证级别：
  - 脚本级：`cargo test redirect::tests` 走真套接字问 DNS 转发，核对就绪前没有应答、就绪后立即应答。去掉修复用例失败。
  - 虚拟机，修复前（384b2690 的安装包）：`PRX-41` 单独跑 2 遍，每遍 5 轮，第一条连接 10 次全部在 2 秒内没接通。模拟网关在隧道里收到了发往代理专用地址的包，记录到的几轮每轮 3 个；结束时系统里通往代理的路由已经装好，连接仍没有改道。宿主机网络前后无变化。
  - 虚拟机，修复后（最终包 `3fe98ede`，macOS 27 签名来宾）：`PRX-41` 在完整一轮中一次通过，`CHAOS-01` `seed=20270101` 与 `seed=20270103` 均一次通过（14/14 步）。

## 一百七十九、断开慢在哪一步要写明，虚拟机被拖慢不算产品问题（CHAOS-01，2026-12-31）

- 现象：`CHAOS-01`（种子 20261231）换路由后断开用了 13.4 秒才恢复直连，上限是 5 秒。
- 判断：不是产品问题，产品没有改。
  - 同一个包、同一个种子另一次运行，这一步只用 1.9 秒。
  - 出问题那次什么都慢：`status` 从 0.05 秒变成 0.98 秒，故障工具里和 App 无关的一步从 1 毫秒变成 1.4 秒。
  - 现存日志里 128 次换路由后的路径检查，127 次在 2 秒内，只有这次用了 5 秒。
  - 断线保护当秒就放开了。后台服务 6 秒完成收尾，其余是用例自己的查询和探测。
- 原因（推断）：宿主机内存不足，虚拟机的内存被换到磁盘。那轮交换区用到过 99%，系统报过 2 级内存压力；负载只有 25，没到「宿主机繁忙」的 48，所以被算成产品失败。当时没有记录换入速度，不能直接证实。
- 做法（只改测试工具，5 秒上限不变）：
  - 断开分段计时：命令返回、显示已断开、隧道接口消失、外网可用、拦截规则清空。
  - `CHAOS-01` 全程每半秒跑一次最小的命令。断开超时的那一步里，中位耗时达到 0.1 秒、是开始时的 5 倍以上，而且不是 App 自己占满处理器，才算环境慢：放到最后重跑一次，第一次的记录保留；再慢仍判失败。
  - 环境慢而重跑的用例在报告里单独列出（慢了多少倍、负载、内存压力、交换区、换入速度），不算一次通过。
  - 开跑前先看宿主机内存。系统报 2 级以上压力、而且换入达到 50 MB/s 时先等，最多 10 分钟；等不到就写明原因，不开跑。一轮中间遇到时，每条用例最多等 2 分钟，等待记在报告里。
  - 门槛的依据：两台虚拟机正常运行时，压力是 1 级，约 90 秒里换入最多 11.5 MB/s，50 MB/s 约为它的 4 倍。出问题那次没有换入数据，这个门槛要等以后的记录再校准。交换区的已用比例不作门槛：系统会随时增减总量，正常时也在 80%–90%。
- 验证级别：测试工具单元测试。虚拟机里没有重跑；拖慢虚拟机的复现也没有做。

## 一百八十、App 忙时点菜单栏图标，面板关了又弹回，或者打不开（OWN-TUN-22，2026-12-31）

### 180.1 现象与原因
- 等手机确认时点图标关面板，面板关掉后马上又打开，看起来像没反应。§164 改成比较事件时刻后仍会出现。
- 在虚拟机（macOS 27.3.1）里记下 App 收到的事件，点一次图标会来两份：
  - 一份由外部监听收到，带真实的按下时刻。
  - 一份给图标，是系统转发时新造的，时刻是造出来的时间，事件编号为 0。平时比真实按下晚 7–30 毫秒，App 忙时晚 0.46–0.9 秒。
  - 两份谁先到不一定。
- §164 认为两个时刻最多差 50 毫秒。App 一忙就超过，关面板的那次点击被当成新的点击，面板又打开。
- 同一份记录里还有一处反过来的问题：图标的动作先打开面板，迟到的真实按下随后被当成「点了面板外面」，又把它关掉。App 忙时 7 次点击碰到 3 次。

### 180.2 做法
- 不再拿图标事件的时刻判断新旧，只看真实按下（`IconClicks`）：关面板之后又听到新的真实按下，才是新的点击；没有，就是关掉面板的那一次，丢弃。和 App 处理得快慢、按住多久都无关。
- 关面板的那次按下不在菜单栏上时，下一次点图标一定是新的，立即打开。
- 真实按下可能还没到，这时最多等 0.2 秒；App 卡住时重新等，不会提前下结论。面板关上后继续听 3 秒的按下，之后停止监听。
- 比「打开面板的时刻」还早的按下，不再关面板。
- 旁白、键盘没有按下事件，照旧直接打开；点小弹窗打开面板不走这套判断。
- macOS 15、26 上图标收到的是原来的按下事件，时刻准确，仍直接比较。
- 虚拟机用例失败后，收尾步骤再出错会盖住原来的失败，`OWN-TUN-22` 因此只报 `blocked`。现在报原来的失败，收尾的错误附在 `cleanup_failure`，并换掉这台克隆。

### 180.3 验证级别
- 脚本级（`scripts/connections-ui-test.sh`，用例 UI-08）：按虚拟机里记下的事件形式，覆盖 App 晚 0–2 秒、三种先后顺序、按住 3 毫秒到 3 秒，以及旁白、小弹窗和 macOS 15、26 的事件形式。换回时刻比较，或去掉「迟到的按下不关面板」，用例都失败。
- macOS 15、26 的事件形式是按旧版行为写的替身，没有在这两个系统上记录过。
- 虚拟机实测（签名来宾，macOS 27.3.1）：
  - 修复后（`f5d222f7`）：`OWN-TUN-22` 连续三遍首次通过，包括停住 App 1 秒时的两次打开和两次关上；`UI-10` 12 步全过；`EGR-16` 首次通过。最终包 `3fe98ede` 完整一轮（237 条）中 `OWN-TUN-22`、`UI-10`、`EGR-16` 均首遍一次通过。
  - 等手机确认时连点 14 次图标，7 次不忙，7 次让 App 每 1.3 秒停住 1 秒：每次都只切换一次。修复前同样点 14 次，忙的 7 次里有 3 次没打开。
  - 修复前（`384b2690`）：新的 `OWN-TUN-22` 两遍都失败，报的是「点图标没有关上面板」。
  - 未覆盖：多显示器，macOS 15 和 26。

## 一百八十一、点断开时，不再误报成密码不对或掉线（CI 52948727756，2026-12-31）

- 现象：GitHub 上 `approval-wait-test.sh` 的 `code-unanswered` 偶尔失败：正在问验证码时停止，报出来的不是手动断开。真人在输验证码那一步点断开，机器正忙时，会先看到「密码不对」一类的提示，自动连接可能因此暂停，还会记下一条假的登录被拒。
- 原因：`Engine::stop()` 先给 openconnect 发信号，再把 `Stop` 交给引擎。发起停止的线程恰好在两步之间被系统挂起时，openconnect 的最后几句输出和退出先到，引擎不知道这是用户要停的：
  - 正在问验证码：退出前的 `fgets (stdin)` 被当成密码被拒。
  - 已经连上、断线保护开着：退出被当成掉线，多封一次网，还会安排重连，随后才断开。
- 做法：先把 `Stop` 放进队列，再发信号。`Stop` 在队列里本来就排在最前，放进去也不用等引擎，所以信号不会变慢；信号引起的输出和退出一定排在它后面。只报一次手动断开。
- 只看 `stop_requested` 的地方不用逐处改：它们都在引擎线程里运行，处理到信号引起的事件时 `Stop` 已经处理过。逐处改成 `is_stopping` 反而有害：引擎可能抢在手动断开标记写好之前收尾，留下一个没人清理的标记。
- `is_stopping` 继续用在原来的地方：一次处理正做到一半、停止才到来时，让它尽早退出。
- 不变的：密码真的被拒、被踢下线、真的掉线，都先于用户的停止发生，照旧按原来的结果处理；断线保护没有放松。换账号、换服务器时结束旧连接走同一个 `stop()`，一起修好。
- `approval-wait-test.sh` 失败时，打印每个场景的状态、问题、结束原因和 openconnect 的错误输出（密码和验证码已遮住）。
- 验证级别：
  - 脚本级：`cargo test oc_engine`，让发起停止的线程停在发信号之后，直到引擎处理完退出，稳定重现这个先后顺序。覆盖正常断开和换账号、换服务器用的保留会话两种停止，正在问验证码和已连上两种状态；另有一组对照，没人要求的退出仍然封网。换回旧顺序，两条用例都失败，报的正是「登录被拒」和「多封一次网」。
  - GitHub 机器与虚拟机：CI `52954251311`（`3fe98ede`）`macos-openconnect`（84 项含 `code-unanswered`、`no-group`）通过；最终包 `3fe98ede` 虚拟机完整一轮（237 条）通过。

### 181.1 网关要选登录组时，偶尔白等 30 秒
- 现象：没填登录组、网关又有多个组时，本该马上提示「请填写 Group」。机器忙时偶尔要等 30 秒，最后说「网关要求额外验证输入，暂不支持」。`approval-wait-test.sh` 的 `no-group` 也会因此偶尔失败。
- 原因：提问走错误输出，表单走标准输出，先读到哪个不一定。提问先到时还没有表单能解释它；表单随后读到，却没有回头再看那句提问。
- 做法：读完带登录组的表单后，如果提问已经在等，马上按它处理。只认以 `]:` 结尾的登录组提问，半行普通输出不算。
- 验证级别：脚本级，`cargo test oc_engine::challenge` 固定让提问先到；去掉修复，5 秒内等不到结果，用例失败。另一条确认半行输出不会误停登录。

### 181.2 `approval-wait-test.sh` 在机器忙时不再误报
- 「密码被拒」：脚本把「多晚的拒绝算手机批准超时」调成了 2 秒，机器一慢，马上给出的拒绝也会被当成超时。现在只有测超时的场景用 2 秒，其余 60 秒；不测手机确认的场景，多久没答复才算在等手机也从 3 秒放宽到 20 秒。
- 「马上停止」：不再固定 8 秒，改成不超过同一批里一次普通登录的耗时加 8 秒。引擎自己的等待上限是 10 秒和 30 秒，机器正常时仍能分辨。
- 24 个场景分三批，每批 8 个；模拟网关最多等 30 秒启动。启动失败时也打印各场景的输出。
- 验证级别：脚本级。用真实 openconnect 跑完 84 项全过，耗时和原来一样约 20 秒。让网关 2.5 秒后才拒绝，旧脚本失败，新脚本通过。
