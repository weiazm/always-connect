<h1 align="center">AlwaysConnect</h1>

<p align="center">
  <b>让单位授权的企业 VPN 一直在线、掉线不漏网的 macOS 菜单栏小工具</b><br>
  打开就连 · 掉线自己连回来 · 断开的那几秒不走本地网络 · 按网站分流直连或走你自己的代理 · 配置一键分享
</p>

<p align="center">
  <a href="https://github.com/weiazm/always-connect/actions/workflows/ci.yml"><img src="https://github.com/weiazm/always-connect/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/weiazm/always-connect/releases/latest"><img src="https://img.shields.io/github/v/release/weiazm/always-connect?include_prereleases&label=release" alt="最新版本"></a>
  <img src="https://img.shields.io/badge/macOS-15%2B-black?logo=apple" alt="macOS 15+">
  <img src="https://img.shields.io/badge/Apple%20Silicon%20%7C%20Intel-native-black" alt="Apple Silicon | Intel">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT"></a>
</p>

<p align="center">
  <img src="docs/images/panel.png" width="360" alt="菜单栏面板：一张卡里上面是 Cisco 与服务器、下面是分流代理，各一个开关；下面是出口保护、分流直连、断线保护，最下面一张图画出 Wi-Fi 分到 Cisco、代理、直连三条路的好坏、延迟和网速">
</p>

---

## 这是什么

如果你每天要连公司的 Cisco VPN（AnyConnect / Secure Client 类网关），AlwaysConnect 替你连、也替你盯着它：
记住账号，开机打开就连；网络一抖断了，它一直重连到连上为止；**断开的那段时间里，它把本地网络出口先关上**，
工作流量不会悄悄换成家里的 IP 发出去。连着 VPN 时，家里的路由器、NAS、打印机照样能用。

需要的话，还可以**分流**：指定的网站走本地网络，指定的网站经你自己的代理，其余照常走单位 VPN；
**出口保护**确保要求固定国家出口的网站不会从别的国家连出去。整套配置可以**导出成一个文件**分享给同事，对方一键导入。

它住在菜单栏里，平时不打扰你，只有登录要你确认或输验证码时才会提醒。

> **定位：** AlwaysConnect 只是一个客户端，用来连接**你所在单位授权你使用**的企业 VPN。它不运营、不提供、
> 不内置任何 VPN 服务器、代理或网络线路，也不提供任何跨境访问服务；只连你自己填写的单位网关，代理也只用你自己填的。
> 使用前请确认符合单位的 IT 规定，详见 [使用须知与责任声明](RESPONSIBLE-USE.md)。
> AlwaysConnect 是独立的个人项目，与 Cisco 没有任何关联（见文末商标声明）。

## 你可能正被这些事烦着

| 😩 以前 | 😌 用 AlwaysConnect 后 |
| --- | --- |
| 每天手动打开、输密码、点连接 | 打开 App 就自动登录，密码存在 macOS 钥匙串里 |
| Wi-Fi 一抖就断，断了也不会自己连回去 | 一直重连，直到连上为止，不需要你回到电脑前操作 |
| 登录失败或掉线，流量可能改走本地网络 | **断线保护**：登录前和掉线期间都拦住本地出口，只留 DNS、局域网和 VPN 网关（开机后、首次打开 AlwaysConnect 之前已建好的少数 QUIC 连接不受系统防火墙约束，App 会主动提醒退出重开对应程序） |
| 连着 VPN，家里 192.168.x.x 的设备打不开 | 自动识别你当前的局域网，路由器、NAS、打印机直连 |
| 不需要经过单位网络的网站也挤在 VPN 里，又慢又占单位带宽 | **分流**：「分流直连」的网站走本地网络，「分流代理」的网站经你自己的代理，其余照常走单位 VPN |
| 有的网站要求固定国家的出口，换了线路就出问题 | **出口保护**：连接前核实出口国家，不对就直接拦住 |
| 同事想照着你的分流规则配一套，只能一条条抄 | **分享配置**：分流名单、DNS 和代理可以一起分享。导入时预览每项改动，也可以粘贴自己的代理链接 |
| 连没连上、代理通不通，只能靠打开网页去试 | 面板上 Cisco 显示实时应答时间，每个代理显示正常 / 连不上 |

## 亮点

- **🔁 断了自己连回来**：会话一丢就按退避间隔一直重连；物理网络断了就先等网络恢复，再接着连。只是短暂抖动的话，原来的会话会自己续上，不用重新登录。
- **🚦 图标说真话**：绿锁表示真的能上网。连着 Cisco 却什么网站都打不开时，图标变成红色感叹号，菜单栏下弹一次提醒，点一下就能重新连接。
- **📋 不用抄服务器地址**：自动读出 Cisco 里保存的服务器，默认选上次连的那台；密码存在钥匙串，没存过时提示你填。
  使用证书转接时，即使关闭断线保护，也会在登录前检查服务器入口是否跳转到集群节点。这条直连路径要求入口和节点使用同一张有效证书、相同的 HTTPS 端口。
- **🛡️ 断线不漏网**：断开期间用 macOS 自带的防火墙关掉本地出口，只留 DNS、局域网和 VPN 网关；网关证书校验失败时也保持拦截。连回来，或者你主动断开，才恢复正常上网。
- **🔀 按网站分流**：在 设置 →「分流」里填名单，连着 Cisco 时网站有三个去向：
  - **分流直连**：名单里的网站走本地网络、不经过单位网络；
  - **分流代理**：命中规则的网站经你自己的 SOCKS5 / HTTP / Trojan / Hysteria2 / VLESS-Reality / AnyTLS / SS2022 / TUIC / VMess-WS 代理，粘贴一行链接即可（支持用户名密码、端口跳跃、叶证书指纹、Reality 与 UDP）；代理连不上时先改经你指定的备用代理，再按列表顺序依次改走规则也命中这个网站的其余代理（比如挡 UDP 的网络里 Hysteria2 改用排在后面、走 TCP 的 Trojan），拖动即可调整顺序；都不通才打不开，不会改走直连或 VPN。Cisco 关着时也能只开代理；
    面板收到网站回应时显示耗时，设了自定义 DNS 的代理也照实际访问的路径测。规则里没有可测的网站名时显示「已连上，未测网站」。
  - 其余照常走 VPN。

  规则写法统一：域名、`full:`、`keyword:`、`regexp:`、网站清单 `geosite:名称[@属性]`、`geoip:cn`、IPv4 网段，粘贴的 Clash 规则行会自动转换；每份名单都能写「例外」。网站清单每天自动更新。
- **🌍 出口保护**：给网站规定允许的出口国家，走 Cisco、代理或本地网络时都先核实，出口不对直接拦住；查不到出口时可选放行、有异常就拦或一律拦。可从拦截提示将单个域名加入当前规则的例外。默认关闭，需要断线保护开启。
- **自定义 DNS** 可在「连接」「出口保护」的规则详情或「分流代理」的编辑器里按线路选。公共 DNS 有预设，也可填首选和备用，独立选用 DoH 与 DNS 回落。打开回落后可选线路默认或指定地址，代理还可选隧道 DNS。已识别的内网后缀用隧道 DNS，可在「连接」补填后缀。面板会提示近期自定义 DNS 持续失败的线路。
  选「自选服务器」可以在同一张表里查看当前线路的 DNS 查询耗时和最近十次成功数，分别指定首选与备用，再决定是否回落。
  隧道上的 DoH 会短时复用连接，减少连续查询的握手开销。
- **一键体检** 在设置 →「诊断」按当前连接状态检查路由、断线保护、代理、出口保护和 DNS。只开代理也可以体检，自定义 DNS 会按配置线路确认首选及备用是否应答。
- **网络诊断** 遇到路由器或网关故障时自动保留本机现场。诊断包附带近期的脱敏错误和现场摘要，App 或后台服务重启后仍能回看。可在诊断页主动采集，也可用 `alwaysconnect diag incidents` 和 `alwaysconnect logs` 免密读取。
- **改动立即生效**：应用规则或开关时刷新系统 DNS，并关闭能识别的旧线路连接，让程序重连。面板会报告旧连接的处理结果。
- **📤 分享配置**：设置 → 通用 →「分享配置」。把分流名单（含例外）、代理、出口保护、Cisco 服务器导出成一个带注释的 TOML 文件，勾选导出哪些；代理是一行标准链接，默认把地址、账号、密码写成 `{…}` 占位，Cisco 账号密码永不导出。导入时逐项看清会加什么，只加不删，每个代理粘贴自己的链接（没有就先空着），导完可以撤销。
- **⏱️ 按需连接**：按 Wi-Fi、网络类型、DNS 或 HTTPS 探针组合规则，自动暂停或恢复 VPN（默认关）。
- **🎛️ 面板与流量页**：面板一张卡管 Cisco 和分流代理两个开关，下面是出口保护、分流直连和断线保护。「流量」页列出每个程序正在连哪里、走哪条线路及原因。流量页和出口保护状态都显示对应的代理名称。
- **🏠 家里局域网照常用**：自动识别你现在连的网段，不写死 192.168，换了地方也能用。
- **🆘 永远有退路**：面板上一直有「恢复网络」按钮，一键断开 VPN、清掉所有改动、回到直连；App 打不开时，还有一条终端命令能做到同样的事。
- **📱 只在需要时提醒**：要在手机上确认登录，或者网关要输验证码时，菜单栏下面弹出一张小卡片，弄完自己收起。
- **🧹 干净卸载**：设置里点一下「卸载…」，后台服务、随附组件、日志、设置、钥匙串里的密码全部删掉。
- **📦 开箱即用**：不用装 Homebrew 或其他软件，连接组件已经打包在 App 里；关掉的窗口立即释放内存。

分流时 DNS、路由、WebRTC 与已知限制的细节见 [DESIGN.md](DESIGN.md)，各项的真机验证进度见 [实测清单](docs/mac-proof-checklist.md)。

## 命令行

打开菜单栏 App 后，可从仓库运行 `scripts/alwaysconnect status --json`、`scripts/alwaysconnect watch --json` 或 `scripts/alwaysconnect checkup`。也可以直接执行 `/Applications/AlwaysConnect.app/Contents/MacOS/AlwaysConnect ctl --help` 查看命令。

可以用 `scripts/alwaysconnect connect` 发起连接、`scripts/alwaysconnect disconnect` 断开，或用 `scripts/alwaysconnect split direct on` 打开分流直连。配置键和快照回滚的用法见 [命令行修改动作](DESIGN.md#894-修改命令与按钮走动作表)。

开机自动连接的定期手动复跑见 [启动时序用例](spec/vm-tests/README.md#启动时序复跑)。

维护者在场的宿主机实测由 `scripts/alwaysconnect run -- <命令>` 保存设置、登记断网兜底，并在测试结束后恢复设置和确认外网。真机断线测用 `sudo scripts/own-drop-test.sh`，超时会自己恢复直连。自动化回归在来宾内执行，批次的宿主机预检与收尾只读取系统网络和专用 Tart 存储。[来宾执行指南](spec/vm-tests/README.md#无人值守回归)

## 截图

<table>
  <tr>
    <th>分流：分流直连、分流代理一页管</th>
    <th>通用设置</th>
  </tr>
  <tr>
    <td><img src="docs/images/settings-split.png" width="400" alt="分流设置：分流直连 / 分流代理 / 局域网三个标签，不走 Cisco 的网站名单和例外，网站清单每天自动更新"></td>
    <td><img src="docs/images/settings-general.png" width="400" alt="通用设置：启动与通知、快捷键、分享配置（导入、导出），关于 AlwaysConnect"></td>
  </tr>
  <tr>
    <th colspan="2">分享配置：左边勾选导出哪些，右边就是将要保存的文件</th>
  </tr>
  <tr>
    <td colspan="2"><img src="docs/images/share-export.png" width="820" alt="导出配置：左边勾选分流直连、分流代理、出口保护、Cisco 服务器、通用开关和代理的完整链接，右边是带注释的 TOML 文件，代理地址和密码写成橙色占位"></td>
  </tr>
  <tr>
    <th>第一次打开：三步向导</th>
    <th>菜单栏图标：一眼看出状态</th>
  </tr>
  <tr>
    <td><img src="docs/images/wizard.png" width="400" alt="首次向导的账号一步：从本机 Cisco 读出的服务器、用户名、密码和登录组"></td>
    <td><img src="docs/images/icons.png" width="400" alt="四种状态图标：未连接、连接中或等确认、已连接、断线保护中"><br>
      未连接 · 连接中 / 等你确认 · 已连接 · 断线保护中，或连着但上不了网</td>
  </tr>
</table>

## 系统要求

- **macOS 15 或更新**，Apple 芯片和 Intel 芯片都可以。
- **不需要 Cisco Secure Client。** AlwaysConnect 自己连（内置开源的 OpenConnect），用钥匙串里单位发的证书登录，私钥不离开钥匙串。
  装着它也没关系：服务器和用户名会从它那里读过来；它自己连着时，点连接会先让它断开。
- **macOS 13、14 已不受支持。** 更新或安装时会直接说明，已经装着的旧版保留不动。旧版经 Cisco Secure Client 登录的方式从 0.7.24 起删除；
  需要继续用它，可以装回最后一个登录正常的版本 0.7.21（不再维护）：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/weiazm/always-connect/main/install.sh | bash -s -- --version v0.7.21 --allow-downgrade
  ```

**从旧版的「经 Cisco」升级过来：** 设置会自动搬过来，第一次连接时允许使用钥匙串证书、在手机上确认一次登录即可。
原来由单位名单直连的网站现在也走 VPN，想让某些网站走本地网络，自己加进「分流直连」；以前填过的直连名单还在，但先停用着，要用时打开。

## 它是怎么工作的

AlwaysConnect 由两个程序组成：**菜单栏 App** 和**后台服务**。改防火墙和路由要管理员权限，所以交给后台服务；
钥匙串里的密码和证书只有你的账号能用，所以用到它们的部分留在 App 里。

<p align="center">
  <img src="docs/images/overview.svg" alt="菜单栏 App 和后台服务各管什么，以及连上以后流量怎么走">
</p>

<details>
<summary><b>给想改代码的人：每一块在哪</b></summary>

| 图里的 | 代码 |
| --- | --- |
| 面板、设置、登录提醒、检查更新 | `Sources/App/`（设置窗口是同一个程序以 `--settings` 启动的子进程） |
| 从本机 Cisco 导入服务器 | `Sources/App/CiscoProfiles.swift` + `core/src/cisco_import.rs` |
| 证书转接 | `Sources/App/CertificateRelay.swift`（钥匙串证书与 TLS 握手）+ `core/src/relay.rs`（分包与 DTLS 转发） |
| App 给后台服务发指令 | XPC：`Sources/Shared/HelperXPC.swift`；后台服务外壳在 `Sources/Helper/` |
| 运行 openconnect、掉线重连 | `core/src/oc_engine.rs`；配置隧道接口和 DNS 的 vpnc-script 在 `Sources/Helper/VpncScript.swift` |
| 分流直连 | `core/src/dns_forwarder.rs`（本机 DNS 转发）、`core/src/direct_routes.rs`（直连路由）；名单写法的解析在 `Sources/App/ListRules.swift` |
| 分流代理 | `core/src/split_proxy/`（经 utun 虚拟网卡收发流量、SOCKS5 / HTTP CONNECT 转发、启动内置 Hysteria2 客户端、内置 Trojan 客户端、备用代理切换、代理检测）；一行地址的解析在 `Sources/App/ProxyRoutes.swift` |
| 断线保护 | `core/src/network_guard.rs`（全项目唯一修改 pf 的地方） |
| 路由设置与恢复 | Rust 的 `core/src/route_owner.rs`；VPN 连接与分流直连共用一本路由台账 |

长时间运行的逻辑都用 Rust 写在 `core/` 里，Swift 只负责界面和系统接口。这张图由 `scripts/make-overview-diagram.py` 生成，改图请改脚本再运行。
完整设计和每一条实测结论见 [DESIGN.md](DESIGN.md)。
</details>

## 安装

最新版本和校验文件见 [Releases](https://github.com/weiazm/always-connect/releases/latest)。

在「终端」里粘贴下面这一行，回车：

```bash
curl -fsSL https://raw.githubusercontent.com/weiazm/always-connect/main/install.sh | bash
```

它会下载最新的发布版本、核对校验值、放进「应用程序」并打开。以后想更新，再执行一次同样的命令就行；
已经装着的旧版会先正常退出再替换。不需要另外解除系统拦截。

然后：

1. 打开 AlwaysConnect，按向导走三步：安装后台服务（输入电脑开机密码）、填账号、确认。账号页会导入 Cisco 里保存的服务器并默认选上次连的那台，也可手动添加。最后点「完成并连接」，在手机上确认登录。
2. 系统问是否允许使用钥匙串里的密码和证书时，选「始终允许」。以后打开就会自动连上。

<details>
<summary><b>不想用命令行？手动下载安装</b></summary>

这是没有经过苹果公证的个人构建，用浏览器下载的 App 第一次打开会被系统拦下，提示「无法验证开发者」或「Apple 无法检查其是否包含恶意软件」。

1. 从 [Releases](https://github.com/weiazm/always-connect/releases) 下载对应芯片的包：Apple 芯片（M 系列）选 `AlwaysConnect-版本号-macos-arm64.zip`，Intel 芯片选 `-macos-x86_64.zip`（「关于本机」里能看到芯片）。解压后把 `AlwaysConnect.app` 拖进「应用程序」。一行命令安装会自动选对。
2. 双击打开一次，看到拦截提示后点「完成」或「取消」。
3. 打开「系统设置 → 隐私与安全性」，拉到「安全性」，点 AlwaysConnect 旁边的 **仍要打开**，输入开机密码，再点「打开」。只需要做一次。

macOS 15 起已经不能用「右键 → 打开」绕过拦截了，只能走上面第 3 步。也可以用终端一步解除：

```bash
xattr -dr com.apple.quarantine /Applications/AlwaysConnect.app
```

</details>

**和 Clash、sing-box、Surge 一起用：** 它们只开「系统代理」时可以同时用。开了 TUN 或增强模式（接管全部流量）会和任何 VPN 抢路由，
连之前请先关掉。AlwaysConnect 发现它们时会在面板上提示，但不会去改它们的设置。

**更新：** App 每天自动查一次 GitHub 上的发布（包括预发布）。有新版本时，菜单栏面板里会出现「有新版本」，点 **更新** 并确认，
它会下载、校验、退出旧版、换上新版并重新打开。VPN 会断开一下再自动连上，可能要在手机上再确认一次登录。
也可以在 设置 → 通用 →「关于 AlwaysConnect」里点「检查更新」，或者在终端再执行一次上面的安装命令。

## 网络出问题时

换网时会核对 VPN 网关、本地 DNS 和代理服务器当前使用的路由，并修复仍指向旧网络的路径。

- 命令行测试登记的断网兜底随后台服务安装。到截止时间外网仍不通时，macOS 的独立任务会尝试恢复网络。
- 在面板上点 **恢复网络**（输一次开机密码），会断开 VPN，清掉 AlwaysConnect 改过的路由、DNS 和防火墙设置，回到直连。
- App 打不开时，在终端执行下面这条命令，效果相同，而且不需要联网：
  ```bash
  sudo /Applications/AlwaysConnect.app/Contents/Resources/reset-network.sh
  ```

**卸载：** 设置 → 通用 → **卸载…**。Cisco Secure Client 不受影响。App 打不开时，在终端执行
`sudo bash /Applications/AlwaysConnect.app/Contents/Resources/uninstall.sh`（加上 `--dry-run` 只列出会删除什么，不真删）。

## 限制与须知

- **只支持 Cisco AnyConnect / Secure Client 类网关**，不支持其他品牌的 VPN。
- 手机上的登录确认没办法自动化，第一次连接和会话过期后都需要你确认一次。短暂掉线后很快重连上的话，通常不需要再确认。
- 连着时默认全部流量走单位 VPN，包括单位名单里本来可以直连的网站；要直连的网站自己加进「分流直连」。
- 分流只按网站和网段分，不按应用分。
- 多用户 Mac 的后台服务归第一个连接它的登录用户；切换用户不会转交 VPN 控制权。其他用户需等原用户退出 App、后台服务空闲退出后再连接。
- 这是个人构建，没有苹果开发者签名与公证：用浏览器下载需要手动解除一次系统拦截（用上面的一行命令安装则不需要），后台服务要用管理员密码安装。
- Apple 芯片与 Intel 芯片各有一份安装包。Intel 版在 CI 的 Intel 机器上构建和跑自动测试，真机实测还在进行（DESIGN §七十九）。
- 单位 VPN 怎么用由单位说了算：使用前请确认单位允许用这类第三方客户端连接；
  并遵守所在地的法律法规。详见 [使用须知与责任声明](RESPONSIBLE-USE.md)。
- 发现安全问题请按 [SECURITY.md](SECURITY.md) 私下报告，不要开公开 Issue；反馈问题前请先把服务器地址、账号、内网地址换成示例值。

<details>
<summary><b>验证状态（0.7.36）</b></summary>

| 项目 | 状态 |
| --- | --- |
| 真实网关连接（App 内证书转接，手机确认登录） | ✅ 历史真机实测；Linux CI `ocserv` 对照（`SIM-01`）与模拟整环（`OWN-31`/`OWN-32`）持续回归 |
| 断线期间不漏网、开机前旧连接提醒 | ✅ 历史真机实测零泄漏；签名来宾全套保护回归与 `DROP-23`（含真 Safari HTTP/3 对照）通过 |
| 掉线自动连回、换网/睡眠恢复与长跑稳定性 | ✅ 历史真机实测；签名来宾 237 条完整回归、`SOAK-02` 200 轮与 `CHAOS-01` 26 种子通过 |
| 从旧版升级（含 0.7.33 → 0.7.36 与旧原生设置迁移） | ✅ 签名来宾实测（`MIG-05`～`07`、`UPD-05`、`UPD-07`）与安装脚本断言通过 |
| 分流直连、七种分流代理与只开代理 | ✅ CI 与签名来宾实测（含 `PRX-41` 路由就绪门控、备用切换与跨语言托管代理回归） |
| 出口保护 | ✅ CI 整环与签名来宾实测（`EGR-01`～`32`） |
| 分享配置（导出、导入、撤销、命令行导入） | ✅ CI 整环与签名来宾实测（`CFG-01`～`13`） |
| 编译、Rust 核心单测、脚本故障注入、pf 解析与多系统实装卸载 | ✅ GitHub CI 11/11 全绿（Linux + macOS 15 arm64/Intel + macOS 26 实装卸载） |
| 尚未覆盖项 | ⏳ 多显示器；macOS 15/26 上图标点击事件顺序；真实公司网关多天连续使用 |

完整自动化对照与历史真机记录见 [docs/mac-proof-checklist.md](docs/mac-proof-checklist.md) 与 [spec/no-real-mac.md](spec/no-real-mac.md)。
</details>

<details>
<summary><b>从源码构建</b></summary>

构建机需要 Command Line Tools（不需要 Xcode）、Rust 和 Homebrew 的 `openconnect`。构建时会把 openconnect 和它的库打包进 App，
用户那边不需要再装。

```bash
scripts/dev-signing-identity.sh       # 第一次：建本机自签名身份（后台服务只接受同一证书签名的 App）
scripts/build-local.sh --tests        # 编译 + 组装 .local-build/AlwaysConnect.app + 跑本机断言
open .local-build/AlwaysConnect.app
scripts/install-app.sh                # 装到「应用程序」
```

有 Xcode 时也可以先 `xcodegen generate` 生成工程。各脚本的用途见 [AGENTS.md](AGENTS.md)。

**维护者发布：** 普通 push 和 PR 只跑检查。需要发版时，先更新 `Info.plist` 的版本和构建号、推送 main，
再对该提交推送 `v<版本>` 标签。Release workflow 等待该提交的 Linux/macOS CI 通过，自动签名、打包并发布三个附件。
签名使用 GitHub `release` 环境保存的原有证书；失败停在草稿，已公开的版本不覆盖，修复后使用新版本号。
发布流程见 [DESIGN §47](DESIGN.md#四十七版本标签触发自动发布2026-11-13)。

文档：[DESIGN.md](DESIGN.md)（设计与实测结论）· [UI-DESIGN.md](UI-DESIGN.md)（界面）·
[HANDOVER.md](HANDOVER.md)（当前状态）· [AGENTS.md](AGENTS.md)（给贡献者和 AI 助手的约定）
</details>

## 许可证

本仓库代码采用 [MIT](LICENSE) 协议。App 内随附的第三方组件各按自己的许可证提供：OpenConnect 及其依赖库（LGPL 等，
可替换，对应源码由 `scripts/fetch-third-party-sources.sh` 下载）、链接进核心的 Rust 库（MIT）、APNIC 公开数据；
网站清单（v2fly/domain-list-community，MIT）不随 App 打包，首次启动时下载。完整清单、许可证正文和源码获取方式见
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)；App 里在 设置 → 通用 → 关于 →「许可证与第三方声明」。

## 商标声明

Cisco、Cisco Secure Client、AnyConnect 是 Cisco Systems, Inc. 及/或其关联公司的商标或注册商标。
AlwaysConnect 是独立的个人项目，与 Cisco 没有任何关联，未获其认可、赞助或授权；本文提到这些名称只为说明兼容的软件。
AlwaysConnect 不包含、不分发、不修改 Cisco 的任何软件或图形。
