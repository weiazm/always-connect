# 去真机化验证规范：全量待测项归类与自动化替代方案

状态 · 已落地并完成来宾实测闭环（2026-12-30；其中与现有 `OWN-TUN-*`/`WIZ-03`/`CIMP-03`/`TRF-02`/`DIAG-*`/`EGR-*`/`IMM-*` 重复的 11 条已精简删除，`APR-03` 独有焦点断言并入 `OWN-TUN-16`，详见 DESIGN §149）。

维护者原话（2026-12-30）：
> 「我们没有真机给你去测试用，这种依赖真机的地方，你自己想各种办法解决，mock也好还是模拟也好，你自己闭环掉」

从本规范落地起，不再设立「等维护者真机验证」环节。此前登记在 `spec/vm-tests/cases.toml` 的 26 条 `method = "real"` 用例、2 条 `method = "vm-approx"` 用例，以及 `docs/mac-proof-checklist.md` 中全部未结条目与 `spec/test-coverage.md` 的 `C-14`（旧系统覆盖），均按本规范归类并闭环为自动化验证（模拟整环、Linux CI 对照、签名来宾虚拟机、GitHub macOS 机器实测）。

**验证级别纪律（绝不把模拟说成「真机已验证」）：**

- **Linux CI 对照实测**：在 Linux CI 上用同一个真实 `openconnect` 同时对接真实 `ocserv` 服务端与模拟网关，验证协议契约一致性。
- **模拟整环**：产品组件（Rust 核心、Swift 编排、真实 `openconnect`、`alwaysconnect-proxy`、本地 TLS/SOCKS5/HTTP/DoH 夹具）走真套接字或真子进程，仅将公司网关、外部探针或硬件事件源替换为可控替身。
- **虚拟机实测**：在一次性签名 macOS 来宾（gvproxy 用户态网络，不改宿主机网络）中安装真实签名 App 与后台服务，操作真实系统网络、防火墙、路由、DNS、钥匙串与原生界面。
- **GitHub 机器实测**：在 GitHub Actions 真实 `macos-15`、`macos-15-intel`、`macos-26` 机器上用现生成现销毁的临时自签证书打包、实装 App 与后台服务、跑模拟网关隧道/保护/断开/卸载闭环。

---

## 一、26 条 `real` + 2 条 `vm-approx` 用例逐条归类表

| 原编号 | 原方式 | 原依赖真机的点 | 自动化替代方案 | 目标编号与方式 | 替代不了的物理差别与故障关闭保证 |
| --- | --- | --- | --- | --- | --- |
| `DROP-04` | `real` | 宿主机 NAT 虚拟机残留导致的未绑定/经 NAT 旧连接 | 来宾在登录前建立发往非回环目标的长 TCP + 已连接 UDP 流，配合 `pf` 锚点拦截与内核连接表清理核对 `old connections cleared` 与登录不被卡住；Rust/Swift 整环另覆盖清理失败时仍保持断线保护不卡死 | `DROP-04` → `vm`（`protection`）+ `SIM-03`（`mock` 补清理失败兜底） | 物理差别：真实 NAT 虚拟机/第三方内核过滤器的非本机状态表项。风险可控：无法逐条清理时产品走整表清空或继续受保护登录（DESIGN §94.2），并保证封网不撤、由 `DROP-04` 与 `SIM-03` 守住 |
| `DROP-15` | `real` | 真实公司 VPN 掉线封网与恢复 | 来宾 `OWN-TUN-02`/`03`/`04`/`05`/`14` 已覆盖模拟 CSTP 隧道掉线、断网连断 5 次、App/后台服务崩溃、掉线期网络配置变动下物理口零泄漏与恢复；配合 `SIM-01` 验证模拟网关与真实 `ocserv` 协议对齐 | 合并归入 `OWN-TUN-03`/`14`（`vm`）+ `SIM-01`（`mock`） | 物理差别：真实企业网关的广域网链路抖动与出口 NAT。产品掉线即故障关闭封网（不依赖网关配合），并保留一键恢复直连与独立兜底 |
| `OWN-05` | `real` | 真实公司网关完整登录、DTLS、批准超时、退出与重启 | 拆分为四层闭环：① `SIM-01`（Linux CI 真实 `ocserv` vs 模拟网关逐项协议对比）② `SIM-02`（网关行为档案 + 未知变体整环）③ `OWN-TUN-01`～`30`（来宾真实签名 App + 模拟网关完整隧道、退出、重启、自检）④ `relay-test.sh`（DTLS UDP 转发与双向 TLS） | `SIM-01`、`SIM-02`（`mock`）+ 已有 `OWN-TUN-01`～`30`（`vm`） | 物理差别：真实公司网关私有固件行为与实时 DTLS 跨公网丢包。风险可控：任何认不出来的表单/断开均故障关闭、不锁账号、不无限推手机（`SIM-02` 覆盖） |
| `PRX-18` | `real` | 真实代理服务器与真实 Cisco 隧道共存 | 来宾 `OWN-TUN-02`、`OWN-TUN-14`、`OWN-TUN-24`、`PRX-01`～`28` 已在真实隧道 `utun` + 代理 `utun` + `en0` 三接口并存下验证 SOCKS5/HTTP/托管代理直连、断线期代理服务器放行与恢复 | 归入 `OWN-TUN-02`/`14`、`PRX-24`/`25`（`vm`） | 物理差别：公网真实代理节点延迟与运营商 QoS。路由与防火墙放行逻辑完全一致 |
| `SGP-01` | `real` | 真机（含 Intel）跑七种托管协议与 `nobody` 降权、开销 | `SGP-02`～`06` 覆盖七协议跨语言 9 入口回环、按需启动/空闲释放、凭据隔离与旧目录清理；GitHub `macos-15`/`macos-15-intel`/`macos-26` 实装任务 `HWR-01`～`03` 实测真实 `root -> nobody` 降权进程与架构；开销由 `EGR-20` 同机相对对比 | `SGP-02`～`06`（`mock`）+ `HWR-01`～`03`（`mock`/CI 实装）+ `EGR-20`（`vm`） | 物理差别：公网多协议服务端的 TLS 指纹审查与真实广域网拥塞。协议握手与降权隔离均经真实 `sing-box` 二进制实跑 |
| `TRJ-03` | `real` | 真实挡 UDP 网络上 Hysteria2 切 Trojan 及 Trojan 经 Cisco | 来宾用测试 `pf` 锚点屏蔽代理服务器 UDP 端口（模拟挡 UDP 的 Wi-Fi / 热点），实测 Hysteria2 自动改用 Trojan 备用及恢复后切回；再拦截物理口到 Trojan 的 TCP，实测连着模拟 Cisco 时经隧道切通 | `TRJ-03` → `vm`（`hysteria`）+ 已有 `TRJ-04`/`05`（`mock`） | 物理差别：运营商对 UDP 的静默黑洞 vs 显式拒绝（测试锚点用 `block drop` 静默丢包对齐真实黑洞） |
| `DNS-20` | `real` | 真实线路 DNS 与 DoH 主备切换、告警与恢复 | 来宾 `DNS-01`～`23`、`PUB-04`～`06` 已覆盖 DHCP DNS、真实公网 DoH、隧道内双 DoH 故障切换与恢复刷新、DNS 选择表 | 归入 `DNS-01`～`23`、`PUB-04`～`06`（`vm`） | 物理差别：真实企业内部 DNS 服务器的偶发抖动与私有记录类型。通过 `DNS-13`（大包/TC）、`DNS-09`（双停不回落）兜底 |
| `TDNS-03` | `real` | 真实隧道里的内网后缀与自定义 DNS 路由 | 来宾 `OWN-TUN-01`/`07`、`TDNS-01`、`DNS-07`/`08`/`09`/`23` + `TDNS-02`（`mock`）+ `DNS-33`（网段重合提示）已完整覆盖隧道内网域名、规则类型与网关下发后缀 | `TDNS-03` → `vm`（`own-tunnel`，核对隧道内裸域/`full:`/`keyword:`/`regexp:`/`geosite:` 与网关下发后缀并存） | 物理差别：企业内网私有后缀名。解析优先级与防泄漏逻辑无差别 |
| `EGR-19` | `real` | 真实隧道的出口保护闸门、换入口、主动刷新与开销 | 来宾 `OWN-TUN-24`、`DNS-08`/`21`、`EGR-01`～`23` + Linux CI `gate-harness.sh`（真实 `openconnect --script-tun` + `alwaysconnect-gate`）+ `EGR-24`（换入口跨重连）已覆盖；补齐来宾连着模拟隧道时杀闸门进程保持封网、关断线保护联动停用出口保护与恢复 | `EGR-19` → `vm`（`own-tunnel`，覆盖隧道闸门进程被杀保持封网与开关联动）+ 已有 `EGR-20`/`24` | 物理差别：服务端动态改分流对存量 TCP 的行为（K8 属远端服务端行为，客户端只保证新连接必检、无静默换出口） |
| `IMM-08` | `real` | 真实隧道与只开代理双向交接，旧代理流保持与路由回滚 | 来宾在模拟 CSTP 隧道与只开代理间双向交接：保持同一代理 `utun`、交接前后对长 TCP 与已连接 UDP 持续收发，核对 `alwaysconnect-proxy` PID 不变、停用后路由/DNS/PF 全回滚 | `IMM-08` → `vm`（`own-tunnel`） | 物理差别：真实网关会话建立耗时更长。交接期间代理 `utun` 与子进程保活逻辑完全一致 |
| `SPD-03` | `real` | 真实隧道下的分流直连、规则写法（含 `geoip:`/`full:`/`keyword:`/例外）与开关 | 来宾 `OWN-TUN-07` 已覆盖开关与直连走物理口；扩充覆盖 `full:`、`keyword:`、子域名例外、IPv4 网段例外与规则修改立即切断旧连接 | `SPD-03` → `vm`（`own-tunnel`）+ 已有 `list-rules-test.sh`（`mock`） | 无实质差异（来宾内核路由表与真实 Mac 相同） |
| `LAN-03` | `real` | 两层路由家庭网络（光猫在路由器上一级） | 来宾 `OWN-TUN-17` 已用 `split-exclude` + 用户态网络映射到上游目标验证连着、断线、重连均可达；补验关闭分流（无 53 监听）时同样可达且断开后无 `direct-routes` 残留 | `LAN-03` → 合并进 `OWN-TUN-17`（`vm`）并补充无分流分支验证 | 物理差别：真实光猫 Web 管理页的浏览器渲染与 HTTP 特性。路由与放行规则完全一致 |
| `ROUTE-03` | `real` | 真实换网、双网卡、合盖唤醒后的路由收敛与台账自检 | 来宾 `OWN-TUN-12`（换路由器）、`OWN-TUN-25`/`28`/`29`（双网卡同/异路由器与原网停转）、`OWN-TUN-10`（连着更新后台服务）+ 新增来宾整机暂停/时间跳变+换网用例 `SLP-03` | `ROUTE-03` → `vm`（`own-tunnel`，叠加更新后台服务/换路由器/暂停唤醒后的台账与 `direct routes at start` 核对） | 物理差别：真实硬件 USB 扩展坞驱动重置时序。产品以统一物理路径源 + 路由单归属 + `path check` 自愈兜底 |
| `UPD-05` | `real` | 从上一个正式版经真实 GitHub 发布页更新到最新正式版（含连着且保护开着） | 来宾从 `fresh-base` 安装上一公开正式版，在「已连接模拟隧道 + 断线保护开启」状态下触发真实 GitHub Release 更新（或受控切换至真实 GitHub API + 候选包校验，离线/限流时明确记录 `blocked`），核对版本、签名校验、后台服务自动换版、钥匙串续用与直连不卡死 | `UPD-05` → `vm`（`update-geo`，连着且开保护的实装升级与真实 GitHub 发布列表检查）+ 已有 `UPD-01`/`03`/`07` | 物理差别：真实 CDN 跨国下载带宽波动。版本校验、签名固定、降级拒绝与断网报错全在本地和来宾实测 |
| `RCV-05` | `real` | 桌面双击「AlwaysConnect 恢复网络.command」恢复直连 | 来宾在断线保护封网下，经桌面双击/经 `open` 调起桌面真实 `.command` 文件（模拟 Finder 打开终端执行），核对授权后恢复直连、清防火墙与路由、且 App 不再自动连回；同步测同名个人文件/符号链接不被覆盖 | `RCV-05` → `vm`（`lifecycle`）+ 已有 `recovery-shortcut-test.sh`（`mock`） | 无实质差异（来宾为真实 macOS 桌面与 Terminal.app） |
| `DIAG-10` | `real` | 真实隧道下诊断页一键体检（保护开/关、IPv6、重读与诊断包） | 来宾在模拟 CSTP 隧道 + 分流代理 + 公网样式 IPv6 下经控制台点诊断页「一键体检」并导出诊断包，覆盖保护开、保护关（主动探测显示灰色参考）及连续两轮体检 | `DIAG-10` → `vm`（`own-tunnel`）+ 已有 `DIAG-02`/`06`/`11` | 物理差别：家庭公网可路由 IPv6 出口。来宾通过虚拟公网 IPv6 前缀与邻居表核对内核 `pf` 拦截计数 |
| `TRF-04` | `real` | 真实大文件下载时流量页与面板网速口径、排序及关窗零轮询 | 来宾在模拟隧道 + 代理下通过本地限速 HTTPS 大流量源站发起下载，对比 `traffic --json`、面板三栏与系统 `getifaddrs` 计数，验证排序、不重复计代理自身、关面板后停止采样 | `TRF-04` → `vm`（`ui`）+ 已有 `TRF-01`/`02`/`03` | 物理差别：真实浏览器多并发流。字节归属与速率计算在内核/后台服务层完全一致 |
| `CIMP-02` | `real` | 本机 Cisco 配置文件首次向导导入、删改不回弹、重新导入 | 来宾 `CIMP-03` 已覆盖合成 Cisco profile 导入、变动跟随与卸载保留；扩展经控制台在向导和设置账号页真实点「从 Cisco 重新导入」，核对预填、删除不复活、手动改地址不重复 | `CIMP-02` → `vm`（`ui`，合并扩展 `CIMP-03` 覆盖界面点选） | 物理差别：各企业 Cisco profile 专有扩展字段。解析器只读公开标准 XML 字段，多余字段忽略 |
| `APR-03` | `real` | 真实手机批准、超时、拒绝两次、锁屏通知与气泡不抢焦点 | 来宾 `OWN-TUN-16`/`22`/`23` 已在真面板/气泡上覆盖等待、补弹、验证码重登；新增 `SIM-02` 覆盖真实 `openconnect` 的批准超时重发、拒绝两次停在 `approval-declined` 且不报密码错；来宾 `APR-03` 补测激活别的窗口时气泡弹出不抢当前窗口焦点 | `APR-03` → `vm`（`ui`）+ `SIM-02`（`mock`）+ 已有 `OWN-TUN-16`/`22`/`23` | 物理差别：真实手机推送 App 延迟与锁屏界面。App 仅按网关 HTTP 挂起时长与响应形态判定（§30.9、§43） |
| `SLP-03` | `real` | 真实合盖睡眠、唤醒与多次暗唤醒折叠掉线记录 | 两层闭环：① `SIM-04`（整环模拟：通过产品同一 `ac_oc_woke` / `NSWorkspace.didWakeNotification` 处理入口注入多次睡眠与暗唤醒 + 含睡眠时钟跳变，覆盖登录期合盖超时、退避期唤醒立即重连、多次暗唤醒折叠为一条「睡眠中」记录、醒着掉线独立成条）② 来宾 `SLP-03`：测试 `pmset sleepnow` / 整机暂停（或断网+时钟前跳+换网组合）验证挂起几十秒后恢复隧道不卡死、不漏网 | `SLP-03` → `vm`（`own-tunnel`）+ `SIM-04`（`mock`） | 物理差别：Apple Silicon 真实合盖电源管理与硬件 Wi-Fi 重新关联。产品在内核时钟跳变、系统唤醒通知、网络路径失效三条独立触发点上均有兜底（DESIGN §28.2、§136.1） |
| `ADD-02` | `real` | 连接页一键加直连 → 立即走本地 → 移除 → 撤销 | 来宾在已连接模拟隧道且开启分流下，打开设置 → 流量/连接页，经控制台点击某走 VPN 网站的「加直连 → 整个网站」，验证名单新增、新请求立即走物理口（不重连）、移除回 VPN、撤销恢复，以及分流关闭时操作列为空 | `ADD-02` → `vm`（`ui`）+ 已有 `ADD-01`（`vm`） | 无实质差异 |
| `KEY-02` | `real` | 全局快捷键实际触发（辅助功能权限） | 来宾在已签名的独立克隆中对测试 App 授予辅助功能（或通过控制台验证辅助功能授权提示与注册路径）后发送全局快捷键，核对面板打开/触发动作；无权限时核对引导说明不崩溃 | `KEY-02` → `vm`（`ui`）+ 已有 `KEY-01`（`vm`） | 物理差别：用户自定义键盘布局/第三方冲突快捷键。已覆盖系统级快捷键注册、分发与缺权限兜底 |
| `NTF-03` | `real` | 系统通知实际送达与点击动作 | 来宾在开启通知权限的图形会话中触发断线/出口拦截通知，经通知中心进程/日志或桌面截图 OCR 核对通知横幅出现，同时配合 `NTF-02` 验证动作回调（恢复直连/信任国家/查看详情） | `NTF-03` → `vm`（`ui`）+ 已有 `NTF-01`/`02` | 物理差别：用户开启「勿扰模式」时的系统投递策略由 macOS 控制；所有关键动作在面板与气泡上均有同等入口，不依赖通知送达 |
| `SEC-08` | `real` | 多用户隔离、提权副本篡改拒绝、设置私有通道跨进程校验 | 来宾 `SEC-01`～`06` 已覆盖 ad-hoc 客户端、外部 `--admin-script`、第二用户拒绝、文件权限与私有执行；`SEC-08` 在来宾中补测第二用户快速启动 App 无法接管第一用户宽限期、篡改副本后提权被拒、以及父 App 退出时设置子进程自动退出且旧分布式通知无效 | `SEC-08` → `vm`（`service-security`）+ 已有 `SEC-07`（`mock`） | 无实质差异（来宾为真实 macOS 多用户与 Mach/XPC 审计令牌） |
| `NQ-02` | `real` | 拥挤 Wi-Fi 下「一图三路」网络卡结论与体检一致、无误报 | 来宾用 `slow` 注入物理口高延迟/丢包，并在接口层测试 Wi-Fi / 有线标签切换，经控制台打开面板与一键体检，核对结论为「慢」而健康分支保持绿色、体检「网络状况」一致、关面板后唤醒归零、日志无代理网卡自身/组播误报 | `NQ-02` → `vm`（`ui`）+ `SIM-05`（`mock`，覆盖 Wi-Fi SSID/接口类型替身）+ 已有 `NQ-01`/`03`/`04` | 物理差别：真实 Wi-Fi RSSI 射频干扰。网络延迟与丢包由真实内核 `dummynet` 制造，分类逻辑在 Rust 中完全一致 |
| `WIZ-02` | `real` | 首次安装引导走通装后台服务、导入 `.toml` 配置、自动保存与连接 | 来宾 `WIZ-03` 已点通首次向导；扩展 `WIZ-02` 在 `fresh-base` 来宾中走完整 3 步：第 1 步装后台服务 + 导入 `.toml` 分享配置并核对摘要与撤销；第 2 步核对预填与自动保存；第 3 步分别验证完成并连接与重启不再弹向导 | `WIZ-02` → `vm`（`ui`）+ 已有 `WIZ-01`/`03` | 无实质差异 |
| `HY-05` | `vm-approx` | 来宾原只测同一网关 `link-down`，缺换到另一个路由器的网络切换 | 升级为 `vm`：在来宾中先后测 `link-down`（同网断连恢复）与 `second-interface other-router` / `router-switch`（换另一台路由器后 Hysteria2 自动恢复、旧连接断开、新连接 15 秒内通） | `HY-05` → `vm`（`network-faults`，升级去掉 `vm-approx`） | 物理差别：真实 Wi-Fi SSID 变更；路由与源地址变更已在来宾真实内核栈复现 |
| `EGR-14` | `vm-approx` | 来宾原只测同一网关 `link-down`，缺换网后本地出口判定作废重查 | 升级为 `vm`：在来宾中测 `router-switch` 换路由器后同时切换 origin 夹具返回的新国家代码，验证旧出口缓存立即作废、按新出口重新核实并放行/拦截 | `EGR-14` → `vm`（`network-faults`，升级去掉 `vm-approx`） | 物理差别：真实公网出口 IP 随 Wi-Fi 变化；通过路由器切换 + 源站国家切换完整触发同条失效路径 |

---

## 二、新增专项替代用例（覆盖 `C-14`、系统硬件/异常与相对开销）

除上表 26+2 条外，补齐以下专项自动化闭环：

| 编号 | 类别 | 执行位置与方式 | 覆盖内容 |
| --- | --- | --- | --- |
| `SIM-01` | 真实网关协议对照 | Linux CI（`rust-linux`）+ macOS CI（`macos-openconnect`） | 同一个真实 `openconnect` 分别连真实 `ocserv` 与 `mock_cstp_gateway.py`，逐项对比表单 XML、错密码、`Set-Cookie`、401 关连、`CONNECT` 响应头、DPD/Keepalive、Rekey、Session-Timeout、主动注销令旧 Cookie 失效与服务端踢下线 |
| `SIM-02` | 网关行为档案 + 未知变体 | 本地 & macOS CI（`macos-openconnect`） | 真实 `openconnect` + `AlwaysConnectHelper` 整环跑完 DESIGN 全部已实测网关行为档案（批准通过/超时/拒绝、错密码、横幅误导词、多登录组、证书过期 error 86、302 跳转、连踢 3 次停下）及未知变体（非标准中英文拒绝、空消息重发密码、502/503/200 HTML 门户页、未知断开原因），验证不锁号、不崩溃、不泄露凭据 |
| `SIM-03` | 旧连接清理失败兜底 | 本地 & macOS CI | 模拟旧连接逐条/整表清理失败与异常内核表返回，验证登录不卡死且断线保护全程不撤（补齐 `DROP-04` 边界） |
| `SIM-04` | 睡眠 / 暗唤醒 / 时钟跳变 | 本地 & macOS CI | 通过产品同一唤醒入口（`ac_oc_woke` + 含睡眠时钟 + `DropHistory`）验证登录期睡眠超时、退避期唤醒立即重连、多次暗唤醒折叠、时钟回拨与时区变化（补齐 `SLP-03`、`I57`、`D8`） |
| `SIM-05` | Wi-Fi 接口层替身 | 本地 & macOS CI | 在系统接口层替换 Wi-Fi SSID、定位权限拒绝、网卡介质类型，验证按需连接 SSID 条件、拒绝定位不弹窗且其他条件照常、网络卡 Wi-Fi/有线标识切换（补齐 `I35`、`NQ-02`、`L88`） |
| `SIM-06` | Hysteria2 带宽参数与 SOCKS5 UDP | 本地 & macOS CI | 校验 `split_proxy::managed::tests` 生成 `up_mbps`/`down_mbps`（Brutal/BBR）配置，并经真实 Dante `socks5-interop-test.sh` 验证 TCP 与 UDP ASSOCIATE 互操作（补齐 `L4`、`L23`） |
| `HWR-01` | GitHub `macos-15` (ARM64) 实装闭环 | GitHub Actions（`macos-15-e2e`） | 现生成现销毁临时自签证书打包、实装 App 与后台服务（真实 LaunchDaemon）、验证同证书校验与降权代理、连模拟 CSTP 网关建真实隧道、带独立超时自动恢复兜底验证 `pf` 锚点装载/拦截/恢复、干净卸载 |
| `HWR-02` | GitHub `macos-15-intel` (x86_64) 实装闭环 | GitHub Actions（`macos-15-intel-e2e`） | 同 `HWR-01` 在真实 Intel macOS 15 上跑全套 x86_64 实装、自包含 openconnect（GnuTLS+DTLS）、`alwaysconnect-proxy` x86_64、保护与卸载，覆盖 `N1`～`N6` 与 `C-14` |
| `HWR-03` | GitHub `macos-26` (ARM64) 实装闭环 | GitHub Actions（`macos-26-e2e`） | 同 `HWR-01` 在真实 macOS 26 上跑全套实装与卸载，覆盖 `C-14` |
| `SYS-01` | 强制断电再开机 | 来宾虚拟机（`reboot`） | 连着模拟隧道且开启断线保护时强制 `tart stop`（模拟硬断电、跳过正常关机脚本），再重新开机，核对开机绝不封网、旧开机 ID 封网记录自动作废、直连 HTTPS 立即正常 |
| `SYS-02` | 小容量磁盘映像写满 | 来宾虚拟机（`system-edge`） | 挂载小容量 APFS 磁盘映像并写满，验证日志/现场/台账写入失败时不崩溃、不破坏原设置文件、不断网、给出可理解状态（不恢复已删除的 `CFG-09` 保存设置项） |
| `PERF-01` | 跨版本相对开销对比 | 来宾虚拟机（`system-edge`） | 复用并扩展 `EGR-20`：同一来宾先后安装上一正式版与当前候选版，覆盖空闲、自建隧道+分流、代理+出口保护、持续负载、关窗回落五段，对比 `footprint` / CPU / 每秒唤醒中位数相对值 |

---

## 三、`docs/mac-proof-checklist.md` 全量待测项归类总表

统计基线（2026-12-30 扫描 `docs/mac-proof-checklist.md`）：已勾选 25 项、部分勾选 2 项（`L4`、`L5`）、未勾选具名项 189 项（合计 191 个具名未结项）及 109 个未编号子项。逐项归类如下，无一遗漏：

### 3.1 直接结掉（功能已删除 / 旧版已退役 / 非软件测试项）

| 清单编号 | 结掉依据 |
| --- | --- |
| `H3`、`H4`、`I4` | 原生 Cisco 链路已在 DESIGN §124 删除，不再存在 |
| `I37` 下「Cisco 自带 VPN 下同页默认候选对照」 | 同上（§124） |
| `I40` 下 5 条原生 Cisco CLI 子项 | 同上（§124） |
| `K1`、`K4`、`K11`、`K12`、`K13`、`K14` | 探测方式选择、整组拦截、按地址汇总、出口网段确认、认不出网站的连接等已在 DESIGN §66.25、§66.26 删除 |
| `L64`、`L67` | 旧版回环过滤记录，已由 §95 代理虚拟网卡与 `TUN-07` 取代 |
| `L65` | 宿主机网络指纹已随用户态网络在 DESIGN §108.5 退役 |
| `G1` | 流程提醒项（结论写回 DESIGN），不是用例；本规范收口写入 DESIGN §149 |
| `G2` | 视觉稿主观评价与 GitHub 仓库 About 文案，属产品文案/视觉决策，非测试项 |
| `E1` | Apple Developer 公证与团队标识决策（当前仓库采用无开发者签名的一行脚本分发，DESIGN §35；同证书校验已由 `SVC-03`、`HWR-01`～`03` 覆盖） |
| `K8` | 远端服务端改分流对存量 TCP 的行为，属服务端性质观察项；客户端不静默换出口的保证由 `EGR-19`、`gate-harness.sh` 覆盖 |
| `I14`、`L89` | 原为人工挂机 2 小时观察；由丁批 `C-10` 长时间自动化演练 + `PRX-28`（80 并发长连接）+ `NQ-02`（无代理网卡/组播误报日志检查）替代 |

### 3.2 已由既有自动化用例覆盖（直接关联闭环）

| 清单章节 / 编号 | 对应既有自动化用例 |
| --- | --- |
| `H8`、`H9` | `OWN-TUN-08`、`OWN-TUN-14`、`DROP-01`/`02`/`07`、`CSTART-01`/`02`/`04` |
| `I6`、`I7`、`I8`、`I10`、`I11`、`I12`、`I13`（断线保护关）、`I15`、`I17`、`I20`、`I21`、`I22` | `DROP-08`/`09`/`11`/`12`、`OWN-TUN-04`/`05`/`06`/`07`/`09`/`10`/`19`、`PRX-20`、`UNI-02`/`05`、`UPD-03`、`SVC-02`/`03`、`CIMP-03` |
| `B3`、`C1`、`C2`、`C3`、`D1`、`D2`、`D5` | `DROP-10`、`SVC-01`/`02`/`05`、`OWN-TUN-01`/`07`、`DIAG-01`～`06`、`helper-installer-test.sh`、`pf-loopback-test.sh`、`pf-dns-uid-test.sh`、`quit-test.sh` |
| `I23`、`I24`、`I25`、`I26`、`I27`、`I28`、`I29`、`I30`、`I31`、`I32`、`I34`（证书过期 + 网速） | `OWN-02`、`SEC-02`/`03`/`05`/`07`、`UPD-03`/`04`、`OWN-TUN-17`/`ROUTE-01`、`DNS-10`、`OWN-27`、`TRF-02`、`install-policy-test.sh`、`settings-transport-test.sh` |
| `I35`（17 子项 + `OD-02`）、`I36`（7 子项） | `on-demand-test.sh`、`OD-01` 等按需连接用例 + `SIM-05`（Wi-Fi 接口层替身补 SSID/定位权限） |
| `I37`（48 子项，扣除已作废 1 项） | `DNS-01`～`23`、`DNS-31`～`33`、`OWN-TUN-13`（IPv6）、`DIAG-06`、`dns-forwarder-test.sh`、`pf-dns-uid-test.sh`、`reset-network-test.sh`、`recovery-shortcut-test.sh`、`EGR-20`（相对开销） |
| `I38`（3 子项） | `connections-ui-test.sh`、`UI-06`、`TRF-01`、`settings-transport-test.sh` |
| `I39`（2 子项） | `OWN-TUN-13`（IPv6 拦截）、`DIAG-10`（保护关时主动探测显示灰色参考） |
| `I40`（19 子项，扣除已作废 5 项） | `OFF-01`、`OWN-03`、`OWN-20`、`OWN-22`、`OWN-23`、`DIAG-03`/`04`、`diagnostics-redaction-test.sh`、`session-test.sh` |
| `I41`、`I42`、`I43`（共 6 子项） | `OWN-09`、`OWN-14`、`OWN-TUN-01`/`02`、`login-gateway-test.sh`、`gateway-resolution-test.sh`、`SIM-02` |
| `I44`～`I55`、`I57` | `OWN-TUN-11`/`15`/`16`/`20`～`24`、`OWN-06`～`14`、`OWN-20`/`22`/`23`、`OBS-07`、`WIZ-01`/`03`、`UPD-06`（`I51` 低版本 macOS 拒绝安装/更新） |
| `K3`、`K6`、`K17`、`K19` | `EGR-02`/`07`/`15`/`21`/`24`、`GEO-01`/`02` |
| `L6`、`L7`、`L8`、`L9`、`L10`～`L18`、`L19`、`L21`、`L22`、`L24`、`L26`～`L37`、`L40`、`L43`、`L45`～`L55`、`L58`、`L60`～`L63`、`L66`、`L68`～`L87`、`L90`～`L94`、`L79` | `EGR-01`～`31`、`PRX-01`～`28`、`TUN-02`～`10`、`HY-02`～`06`、`SGP-02`～`06`、`TRJ-01`/`02`/`04`/`05`、`DNS-01`～`23`、`IMM-01`～`07`、`CFG-01`～`13`、`OBS-01`～`08`、`DIAG-01`～`12`、`RUN-01`～`09`、`FB-01`～`04`、`PUB-01`～`08`、`UI-01`～`07`、`OWN-TUN-01`～`30`、`SVC-02`/`07`/`08`、`UNI-02`/`05` |
| `O1`～`O4` | `CLI-01`～`11`、`RUN-01`～`09`、`CFG-13`、`RCV-01`/`02`、`DIAG-01`～`12` |

### 3.3 原来确实缺口、由本规范新增/升级自动化用例补齐的项

| 清单编号 | 缺口内容 | 补齐用例 |
| --- | --- | --- |
| `I5`、`I9`、`I18`、`A1`～`A4`、`F1`～`F3` | 模拟网关与真实 `ocserv` 协议对齐、已知/未知网关行为档案、DTLS 通道与退出码表 | `SIM-01`（Linux CI 协议对照）、`SIM-02`（网关行为档案 + 未知变体）、`relay-test.sh` |
| `B1`、`B2`、`L5`（保护关与掉线） | 真实隧道掉线封网、保护关掉线直连与路由清理 | 已有 `OWN-TUN-03`/`09`/`14` + `SIM-01` 补强协议可信度 |
| `L4`（HTTP/3 UDP 经 SOCKS5）、`L23`（Hysteria2 带宽参数） | 经 SOCKS5 UDP 实际回环与 Hysteria2 带宽参数生效 | `TUN-02`/`08`、`SGP-02`/`06`、`socks5-interop-test.sh`（真实 Dante UDP）+ `SIM-06`（校验 `upmbps`/`downmbps` 生成配置） |
| `L20`、`L25`、`K7`、`K9`、`K15`、`K16`、`K18`、`L39` | 连着隧道新加代理走本地、隧道闸门被杀封网、关保护联动停出口保护、主动刷新与相对开销 | `OWN-TUN-02`/`14`、`EGR-19`（`vm`）、`PERF-01`（`vm`） |
| `L44`（7 子项）、`L56`、`L57`、`L41` | 隧道与只开代理双向交接、换网后 `direct routes at start` 清理与相对开销 | `IMM-08`（`vm`）、`ROUTE-03`（`vm`）、`PERF-01`（`vm`） |
| `I13`（合盖）、`I56`、`I57`、`D6`、`D8`、`L38`、`L42` | 合盖睡眠、暗唤醒折叠、双网卡唤醒恢复、被网关踢下线 | `SLP-03`（`vm`）、`SIM-04`（`mock`）、`SIM-02`（`mock`）、已有 `OWN-TUN-25`～`29` |
| `I19`、`I20`（实装更新）、`I28`、`I29` | 连着且保护开着时从旧正式版经 GitHub 发布页更新 | `UPD-05`（`vm`）+ `install-test.sh` / `install-policy-test.sh` |
| `I33`、`I47`、`D3`、`D4`、`D7`、`D9`、`L88`、`I22`、`I30` | 连接页一键加直连、首次向导导入、大流量测速、快捷键、通知送达、气泡不抢焦点、拥挤网络卡、Cisco 导入界面、多用户宽限期 | `ADD-02`、`WIZ-02`、`TRF-04`、`KEY-02`、`NTF-03`、`APR-03`、`NQ-02`、`CIMP-02`、`SEC-08`、`RCV-05`（全 `vm`）+ `SIM-05`（`mock`） |
| `N1`～`N6`、`C-14` | Intel macOS 15、ARM macOS 15、ARM macOS 26 真实系统实装、保护与卸载 | `HWR-01`（`macos-15`）、`HWR-02`（`macos-15-intel`）、`HWR-03`（`macos-26`） |
| 断电、磁盘满 | 强制断电重启不封网、磁盘写满不崩不断网 | `SYS-01`（`vm`）、`SYS-02`（`vm`） |

---

## 四、Linux CI `ocserv` vs 模拟网关逐项协议对比设计（`SIM-01`）

为了确保来宾与本地整环使用的 `mock_cstp_gateway.py`（以及 `mock-anyconnect.py`）对真实 `openconnect` 的行为高度可信，在 Linux CI 的 `rust-linux` job 中新增 `scripts/ocserv-parity-test.py --mode parity`：

使用**同一个**系统 `openconnect --dump-http-traffic` 分别对接：
1. 真实 `ocserv` 服务端（`core/scripts/ocserv-test.sh`）
2. 本仓库模拟网关 `scripts/vm-tests/mock_cstp_gateway.py`

逐项自动对比：

| 对比维度 | 对比方式 | 期望结论 / 已知差异说明 |
| --- | --- | --- |
| 初始表单 XML | `POST /` 抓包解析 `<config-auth>`、`type="auth-request"`、`X-Transcend-Version`、`Set-Cookie` | 一致 |
| 错密码拒绝 | 传错误密码，对比 HTTP 200、`auth-request`、`Login failed.`、无 `webvpn` cookie、`openconnect` 非零退出 | 一致（`mock_cstp_gateway.py` 补齐 `reject-password` 能力） |
| 正确密码颁发 Cookie | 传正确密码，对比 `type="complete"`、`Set-Cookie: webvpn=...` 与 `webvpncontext=...` | 一致 |
| 伪造 Cookie `CONNECT` | 用无效 `webvpn` 发起 `CONNECT /CSCOSSLC/tunnel`，对比 HTTP 401 且立即关闭连接无挂死 | 一致 |
| CSTP `CONNECT` 响应头 | 用 `--script-tun` 对两者建立真实 CSTP 隧道，对比 `X-CSTP-Version`、`X-CSTP-Address`、`X-CSTP-Netmask`、`X-CSTP-MTU`、`X-CSTP-DPD`、`X-CSTP-Keepalive` | 一致（数值按各自配置，头名与格式一致） |
| 隧道保活与 DPD | 保持隧道并验证 CSTP `DPD_REQ/DPD_RESP`、`KEEPALIVE`、`REKEY (6)` 帧处理 | 一致（`mock_cstp_gateway.py` 补齐 `REKEY` 应答） |
| 主动注销（`SIGTERM`） | 向 `openconnect` 发 `SIGTERM` 触发 CSTP `DISCONNECT`，再用旧 Cookie 重新 `CONNECT`，确认两者均返回 401（旧会话作废） | 一致 |
| 服务端踢下线 / 会话超时 | 模拟网关发送 `DISCONNECT` 帧含原因码与文本（及 `X-CSTP-Session-Timeout`），确认 `openconnect` 打印 `Received server disconnect:` 并退出 | 模拟网关覆盖；`ocserv` 在 `occtl` 或短 `session-timeout` 下的退出文案同源（OpenConnect 同一段解析代码） |
| DTLS UDP 通道 | `ocserv` 启用 `udp-port` 时下发 `X-DTLS-*` 头；`mock_cstp_gateway.py` 专注 CSTP over TLS | **已知差异**：来宾隧道用 CSTP TCP，DTLS 帧封装与 UDP 绑定由 `scripts/relay-test.sh` 与 Rust `relay` 单元测试独立覆盖 |

---

## 五、网关行为档案与未知变体矩阵（`SIM-02`）

**原则**：只有仓库 `DESIGN.md` 已记录的真实网关实测表现才标为「已实测档案」；从未实测过的网关措辞一律作为「未知变体」，验证产品「认不出来时也能故障关闭、不锁账号、不死循环、不泄露凭据」。

1. **已实测档案**（全部用真实 `openconnect` + `AlwaysConnectHelper` 整环跑过）：
   - 批准等待后通过（§30.9）
   - 批准超时（静默后 `Login failed.` → 自动重试不锁号，§21.19、§30.9）
   - 手机拒绝（静默后拒绝 → 再试一次后停在 `approval-declined`，不报密码错，§43）
   - 错密码立即拒绝（立即停在 `credentials-rejected`，0 重试，§16、§136.3）
   - 登录横幅含误导词 `Login failed` / `expired`（正常继续登录，§123）
   - 多登录组选对通过 / 选错立即停在 `auth-failure`（§120）
   - 客户端证书校验失败 `<error id="86">` 伴随 `group_list`（归为证书失败，§45、§137）
   - 二次验证多种表单、菜单选方式与密码同表单（§126）
   - HTTPS 302 负载均衡跳转入口（§123、§128）
   - 网关主动踢下线（`Received server disconnect` 连续 3 次短命断开 → 停在 `server-disconnected`，§136.4）
2. **未知/认不出来的变体档案**：
   - 非标准英文拒绝文案重复密码表单（立即拒 → 立即停，0 重试）
   - 非标准中文拒绝文案等待后重复密码表单（静默后拒 → 按 §43 最多再试一次即停，不无限推手机）
   - 空 `<message>` 重复密码表单（立即拒 → 立即停，不误当二次验证提问）
   - 网关返回 HTTP 502 / 503 HTML 维护页（不崩溃、不误报密码错、不弹验证码、按瞬时退避耗尽停下）
   - 网关返回 HTTP 200 HTML 门户拦截页（非 XML，不崩溃、不弹验证码、不锁号）
   - 网关发送未知自定义断开文案（连踢 3 次停下，且脱敏诊断不泄露原文）
   - 全程校验日志与输出中 0 次出现密码、Cookie、验证码

---

## 六、GitHub macOS Runners 实装方案（`HWR-01`～`HWR-03`，覆盖 `C-14` 与 `N1`～`N6`）

GitHub Actions 提供真实的 `macos-15`（ARM64）、`macos-15-intel`（x86_64）、`macos-26`（ARM64）机器并带免密 `sudo`。

安全约束与防断联设计：
1. **临时证书**：在临时独立钥匙串中现生成自签代码签名证书，签完 App 与后台服务后仅用于本轮校验，脚本 `EXIT` trap 彻底删除临时钥匙串与私钥，**绝不使用发布证书**。
2. **不切断 GitHub Runner 通信**：
   - 先启动独立的 root 兜底进程（固定 45 秒硬截止，超时无条件清空 `com.apple/300.AlwaysConnect` 锚点、释放 `pfctl` 令牌、删除测试路由并恢复网络）。
   - 实装验证包含：真实 `codesign --verify --strict --deep`、安装 `/Library/PrivilegedHelperTools/` 与 `/Library/LaunchDaemons/com.alwaysconnect.app.helper.plist`（验证 `launchctl` 加载与同证书校验）、验证自带 `openconnect`（GnuTLS+DTLS）与 `alwaysconnect-proxy` 架构、`alwaysconnect-proxy` 以 `nobody` 降权运行、连接本地 `mock_cstp_gateway.py` 建起真实 `utun` 隧道、装载真实 `pf` 锚点并用隔离目标验证拦截与放行（保留 runner 既有控制连接不断线）、主动断开恢复、执行 `reset-network.sh` 与 `uninstall.sh` 完整清理并核对零残留。
3. **CI 集成**：新增 `macos-15-e2e`、`macos-15-intel-e2e`、`macos-26-e2e` 三个 job，按 `ci-scope.py` 在改动底层/构建/CI 或合并主线时运行，并同步加入 `scripts/release-ci.py` 必需名单。

---

## 七、替代不了的物理差别与安全保证

以下物理层差别在没有真实公司环境与真实笔记本硬件时无法 100% 复现，但每一项均有产品级故障关闭保证和对应自动化用例守门：

1. **真实公司网关私有固件/策略更新**：可能返回未见过的新表单或新断开文案。保证：任何认不出来的表单或立即重发密码均停止重试防锁号；认不出来的断开原因连踢 3 次停下；全程不放开断线保护。守门用例：`SIM-01`、`SIM-02`。
2. **Apple Silicon 真实合盖电源管理与硬件 Wi-Fi 射频切换**：来宾无真实合盖芯片电源态与 Wi-Fi 射频。保证：产品不依赖单一唤醒事件，同时在含睡眠单调时钟（`ac_oc_woke`）、系统网络路径失效、网关探测失败三条独立路径上收敛，断线期间始终故障关闭封网。守门用例：`SLP-03`、`SIM-04`、`OWN-TUN-03`/`12`/`25`/`28`/`29`。
3. **真实第三方内核/套接字过滤扩展共存**：来宾未装商业安全软件。保证：不绕过、不篡改第三方过滤器；对已实测出的过滤器吞尾数据与自检丢包特征（DESIGN §95.11–§95.13）已做协议层等待确认与重探加固，并有高并发与半关闭收尾回归用例守门。
4. **公网运营商 QoS / IPv6 广域网出口**：用户态网络不转发公网 IPv6，公网带宽受宿主机影响。保证：来宾通过虚拟公网 IPv6 前缀与邻居表实测内核 `pf` 拦截，通过 `dummynet` 与 `pf` 丢 UDP 实测弱网与降级；开销采用同来宾跨版本相对对比（`PERF-01` / `EGR-20`）。
5. **绝对真机性能基线**：虚拟机虚拟化开销与物理机绝对值不同。保证：同一台来宾前后装上一正式版与当前候选版做同条件相对对比，并设硬回归容差拦截劣化。
