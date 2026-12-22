# 交接说明

AlwaysConnect 是 macOS 菜单栏 VPN 助手。经 Cisco 时负责登录、自动重连和断线保护，分流由 Cisco 执行。自建连接通过钥匙串证书登录 OpenConnect，支持按网站和网段分流直连或走代理。两种方式都可访问本地局域网。

## 当前状态

- **未发布（外部贡献）** Cisco 自动登录按 `Username:` / `Password:` 分别提交，避免密码提示出现前就写入口令；手机批准计时从提交密码开始。整环回归 `OWN-10` 已复现旧故障并验证修复，正式签名 App 的真实网关验收待 I50。见 [DESIGN §124](DESIGN.md#1242-做法)。

- **0.7.23（构建 63）** 分流代理按顺序自动降级：一个网站先走规则取到它的代理，连不上时先改经它的备用，再依次改走排在后面、规则也命中这个网站的代理（例外规则排除的不算），失败的代理一分钟内先被跳过，都不通才打不开、不改走直连或 Cisco；面板对被跳过的代理写「改用「后面的代理」」。设置里代理列表可拖动调整顺序。[PR #213](https://github.com/weiazm/always-connect/pull/213) · [DESIGN §一百二十二](DESIGN.md#一百二十二分流代理按顺序自动降级拖动调整顺序2026-12-20)
- **0.7.22（构建 62）**
  - **统一精简版 sing-box 托管代理引擎**：仅 SOCKS5、HTTP 保留在 Rust，Trojan、Hysteria2、VLESS-Reality、AnyTLS、SS2022、TUIC v5、VMess-WS/WSS 七种协议统一接入单个精简版 `sing-box`（`v1.14.10`，GPL-3.0-or-later，仅注册 `socks` 入站与 7 种出站，`run -c stdin` 零落盘）进程 `alwaysconnect-proxy`，并彻底移除旧 Rust Trojan 与旧独立 Hysteria2 客户端实现及打包脚本。维护五项最小兼容补丁（叶证书 DER 指纹、Trojan 预连接、SOCKS5 分类错误码与 UDP 锁定、精简白名单入口含 `GOMAXPROCS=1` / `GOGC=50` 调优、WebSocket 查询参数保留），支持按需启动与 35 秒零活跃流 0 Hz 安全空闲释放（长连接 TCP/UDP 保活不中断）、0 Hz `kqueue` 崩溃自启、节点重排零重启、Keychain 原子提交与回滚、版本化安全降级编码及 `dev-helper.sh` 失败回滚与旧 Hysteria2 升级清理；沉淀跨语言端到端回归 `SGP-02`–`SGP-06` 与修订的 `TRJ-02`。[PR #211](https://github.com/weiazm/always-connect/pull/211) · [DESIGN §一百二十一](DESIGN.md#一百二十一七种分流代理统一接入精简版-sing-box2026-12-19) · [方案](spec/sing-box-proxy.md)
  - **无需手机确认的 VPN 提示与登录修复**：仅在引擎真正进入手机确认等待时显示确认气泡并避让已打开的菜单栏面板；支持旧版 AnyConnect CLI 及交互式 `Group:` / `accept? [y/n]:` 提示；显露自建连接隧道前认证失败原因，切换服务器先停旧引擎再手动发起连接；新增 `OWN-08`。[PR #210](https://github.com/weiazm/always-connect/pull/210) · [DESIGN §一百二十](DESIGN.md#一百二十无需手机确认的-vpn-不弹确认窗并显露认证失败2026-12-19)
  - **三步直达安装引导与低版本 macOS 界面修复**：安装引导重构为三步直达并加入配置导入与下一步自动保存；修复 macOS 13–14 面板长服务器名溢出裁切、grouped Form 尾注对齐与 `NSHostingController` 尺寸问题（新增 `UI-01`）。[PR #212](https://github.com/weiazm/always-connect/pull/212) · [PR #209](https://github.com/weiazm/always-connect/pull/209)
- **虚拟机回归隔离** 预检和收尾只读系统网络与专用 Tart 存储。宿主机 App 状态记为未执行，批次可在宿主机没有启动 App 时执行。中断时保留已落盘用例并核对网络和克隆残留。[DESIGN §108.8](DESIGN.md#1088-批次不读取宿主机-app)
- **0.7.21（构建 61）** 分流代理加第四种类型 Trojan（TLS over TCP，客户端写在 Rust，不新打包程序），每个代理可选「连不上时改用」的备用代理：起因是维护者在一个挡 UDP 的 Wi-Fi 上 Hysteria2 一直「UDP 出不去」。Trojan 可选直连不通时经 Cisco 连服务器（默认关）。用过后预备一条连接，经代理打开网站约 128 ms，与 Hysteria2 持平。重复的代理失败日志合并，不再挤掉别的记录。新增 TRJ-01–03。[PR #207](https://github.com/weiazm/always-connect/pull/207) · [DESIGN §一百一十七](DESIGN.md#一百一十七分流代理支持-trojan代理连不上时改用备用代理2026-12-19) · [方案](spec/trojan-proxy.md)
- **0.7.20（构建 60）** 连公司 VPN 一直没弹手机确认：路由器不回 ARP 时登录根本发不出去，面板却写「登录中…（手机收到批准请求时请点批准）」让人等手机。现在网关探测失败且路由器地址解析不到时直接写「这台 Mac 找不到路由器……」，网络恢复后自动接着登录；密码真正发到网关前，面板和气泡都不再提手机。新增端到端回归用例 OBS-07（虚拟机环境恢复后补跑）。[PR #205](https://github.com/weiazm/always-connect/pull/205) · [DESIGN §一百一十六](DESIGN.md#一百一十六找不到路由器时直接说出来没发出密码前不提手机2026-12-18)
- **0.7.19（构建 59）** 分流代理时好时坏、一断就一直连不上：自建连接开着分流时，网站名单自动更新（或改一条分流规则）会把已连接的放行名单换成登录阶段的名单，代理服务器和用户写的网段被断线保护拦住。改为只在还没建立隧道时按登录名单刷新。新增端到端回归用例 OWN-07。[PR #202](https://github.com/weiazm/always-connect/pull/202) · [DESIGN §一百一十五](DESIGN.md#一百一十五新的分流规则不再把已连接的放行名单换成登录名单2026-12-17)
- **0.7.18（构建 58）** 受保护网站的子域名一直被重置（看着像公司按 SNI 拦截）：实为出口保护换到同 CDN 好入口后，每次隧道闪断重连就忘掉，又把出口不对的地址发给应用。改为跨重连保留查到的出口、按地址共享「出口不对」、找到后立即刷新系统 DNS 缓存；隧道闪断时后台服务日志记下 openconnect 的原因，转接日志注明系统层断开。新增端到端回归用例 EGR-24、OWN-06，修 bug 默认同批沉淀端到端用例。[PR #201](https://github.com/weiazm/always-connect/pull/201) · [DESIGN §一百一十三](DESIGN.md#一百一十三出口保护换入口不再因重连失忆2026-12-14) · [DESIGN §一百一十四](DESIGN.md#一百一十四自建连接隧道闪断查明来源并记下每次的原因2026-12-14)
- **0.7.17（构建 57）** 面板网络卡改为「链路图常驻」（0.7.16 的并进网速卡被维护者否掉后，按渲染效果图选定）：Wi-Fi → 外网出口 → Cisco / 代理一直画出，出问题的段标橙或红、被拖慢的段变灰，写明问题在哪和怎么办并给按钮；单个网站失败只作一行。同时修掉误报根因：代理网卡自身地址和组播不再报成「网站打不开」，代理 DNS 应答过期 30 分钟内照常可用。[PR #199](https://github.com/weiazm/always-connect/pull/199) · [DESIGN §112.7](DESIGN.md#1127-不把不是网站的连接报成有网站打不开2026-12-14)
- **0.7.16（构建 56）** 面板网速卡并入网络状况：顶上一句结论（网络正常、慢在本机 Wi-Fi、慢在外网出口、Cisco 隧道慢、代理连不上、有网站查不到地址等），每栏网速下一行往返，只把出问题的那一段标橙或红，被它拖慢的段标灰；体检新增「网络状况」一行。判断与探测在 Rust。[PR #197](https://github.com/weiazm/always-connect/pull/197) · [DESIGN §一百一十二](DESIGN.md#一百一十二网速卡显示网络状况慢在哪一段2026-12-14)
- **0.7.15（构建 55）** 同一过滤行为只在一条连接完成"发出、收到回复"之前扣数据，朝外一侧也会碰到。接收端收尾时两侧都等确认再关闭，任一端先半关闭时都晚 50 毫秒转发结束信号；经远端代理的连接不受影响，受益的是没有握手的本地网络直连。[PR #194](https://github.com/weiazm/always-connect/pull/194) · [DESIGN §95.13](DESIGN.md#9513-过滤扩展扣数据的时段接收端朝外一侧同样处理2026-12-13)
- **0.7.14（构建 54）**
  - 装有套接字过滤类网络扩展（VPN 客户端或安全软件自带）的 Mac 上，代理网卡自检约每 8 次有 1 次收不到应答，后台服务误判网卡失效并重建，切断所有经代理的连接（现场约每小时 6～14 次）。应答端改为等对方确认后再关闭，一次没回应先重探，两次都失败才重建。[PR #192](https://github.com/weiazm/always-connect/pull/192) · [DESIGN §95.11](DESIGN.md#9511-自检应答被套接字过滤丢掉代理网卡被误重建2026-12-13)
  - 同一过滤行为会吞掉经代理连接末尾的数据，应用先半关闭时最严重。接收端改为应用确认收到全部数据后再关闭；应用先半关闭时，结束信号晚 50 毫秒发出。[PR #192](https://github.com/weiazm/always-connect/pull/192) · [DESIGN §95.12](DESIGN.md#9512-经代理连接的末尾数据被套接字过滤丢掉2026-12-13)
- **0.7.13（构建 53）**
  - 开只开代理或改代理规则时，后台预先解析规则里的确切域名，开代理前已建立的直连也能被认出并重连到代理。[PR #180](https://github.com/weiazm/always-connect/pull/180) · [DESIGN §93.3](DESIGN.md#933-开代理前已建立的直连预先解析规则里的整名2026-12-13)
  - 网关落在放行的局域网段内时，防火墙默认优化会删掉网关规则，导致登录前核验失败、登录停止；装载时改为关闭优化。[PR #186](https://github.com/weiazm/always-connect/pull/186) · [DESIGN §110](DESIGN.md#一百一十装载防火墙规则时关闭规则优化2026-12-13)
  - 查服务器地址因后台服务答复晚到而停在"暂未确认可直连"时，确认未拦截后自动重查。[PR #189](https://github.com/weiazm/always-connect/pull/189) · [DESIGN §68.5](DESIGN.md#685-查服务器地址停在暂未确认可直连后自动重查2026-12-13)
  - 断网兜底在系统时钟前跳后按时到期。[PR #187](https://github.com/weiazm/always-connect/pull/187) · [DESIGN §89.9](DESIGN.md#899-墙钟前跳后按时到期2026-12-13)
- **0.7.12（构建 52）** 设了自定义 DNS 的分流代理也沿实际路径测网站延迟：经代理问自定义 DNS，再按查到的地址连网站。只测到代理时改写「已连上，未测网站」。[DESIGN §69.23](DESIGN.md#6923-自定义-dns-的代理沿实际路径测网站2026-12-13)
- **0.7.11（构建 51）** 分流代理收到网站回应才显示延迟。只连到代理时，面板与设置显示「可连接」。[DESIGN §69.22](DESIGN.md#6922-分流代理只显示测到的网站延迟2026-12-12)
- **0.7.10（构建 50）**
  - 命令行 `run` 保留断网兜底，去掉宿主机网络指纹、`--require-host-network-restore` 和退出码 `6`、`7`；旧版留下的指纹文件在下次登记或撤防时删除。[PR #173](https://github.com/weiazm/always-connect/pull/173) · [DESIGN §108.5](DESIGN.md#1085-保留-run退役宿主机网络指纹)
  - 虚拟机测试改用用户态网络，批次不再调用宿主机 App，前后只读对照宿主机网络。[PR #172](https://github.com/weiazm/always-connect/pull/172) · [DESIGN §一百零八](DESIGN.md#一百零八虚拟机测试不改宿主机网络2026-12-12)
  - 虚拟机回归提速（同三组 19 分钟降到约 16 分钟），新增访问固定公网测试地址的 PUB-01～06。[PR #174](https://github.com/weiazm/always-connect/pull/174) · [PR #175](https://github.com/weiazm/always-connect/pull/175) · [PR #176](https://github.com/weiazm/always-connect/pull/176)
- **0.7.9（构建 49）** 开机自动连接等待后台服务和物理网络就绪；自建连接、出口保护和分流代理在同一张表选首选与备用 DNS；独立救急等后台服务退出；后台服务启动内置 OpenConnect 前核对签名；测试进程日志与 App 隔离；Intel CI 与发布共用固定版本的 Homebrew 配方。[PR #158](https://github.com/weiazm/always-connect/pull/158)–[PR #171](https://github.com/weiazm/always-connect/pull/171)
- **0.7.8（构建 48）** 保留附注标签。Intel 打包在安装依赖时两次超时，未生成公开 Release。[发布记录](https://github.com/weiazm/always-connect/actions/runs/48925501585)
- **0.7.7（构建 47）** 修复签名虚拟机端到端验证暴露的 7 项产品缺陷：自建连接首连封网期间新增放行网段即时生效、无引擎封网时一键体检核验真实防火墙、预建连断开快速收敛并暴露首次连接失败原因、手动断开后禁止误接回正在停止的会话、物理离网期间禁止误拉起 OpenConnect、撤防超时等待与宿主机恢复回执保护，以及自建连接重连封网期间状态与体检如实反映封网（[DESIGN §一百零二](DESIGN.md#一百零二自建连接首连保护与断开)、[§一百零三](DESIGN.md#一百零三自建连接重连期间显示实际断线保护)、[§94.9](DESIGN.md#949-测试结束时核对并还原宿主机网络防虚拟机残留)）；同步落地虚拟机变更选组、10 条 P1 保护/故障用例与模拟 OpenConnect CSTP 隧道网关用例（[VMA 升级规范](spec/vm-automation-upgrade.md)）。
- **0.7.6（构建 46）** 为后台服务版本匹配增加文件指纹缓存消除出口保护 4 秒主线程重复验签，修复设置窗口只读 XPC 正常关闭误记 `xpc-disconnected`，过滤流量页与命令行 `traffic` 中的代理网卡内部转发连接，并收口自建连接诊断包未启动 Cisco 时间线与跨源重复事件（[DESIGN §一百零一](DESIGN.md#一百零一075-本机复检与遗留问题收口)）。
- **0.7.5（构建 45）** 补齐网络可观测性与 14 天脱敏事件历史（[DESIGN §九十八](DESIGN.md#九十八网络现场留证)）、一键体检系统读回短暂失败自动重读（[DESIGN §九十九](DESIGN.md#九十九一键体检重读与防火墙判定)），并清零 CI 架构门禁历史豁免与功能登记全部 `todo:`（[DESIGN §97.2](DESIGN.md#972-ci-与本机架构门禁)、[DESIGN §一百](DESIGN.md#一百历史豁免清零与功能覆盖收口)）。
- **0.7.x 分流代理** 通过自建虚拟网卡接收流量，支持 SOCKS5、HTTP 和 Hysteria2。[DESIGN §九十五](DESIGN.md#九十五分流代理虚拟网卡) 记录路由、断线与出口保护、旧版状态清理及验证范围。
- **本地回归与门禁** 已有签名候选、两槽复用、续跑、失败项复跑和 `OBS-01`–`OBS-06` 留证回归（见 [虚拟机用例与执行指南](spec/vm-tests/README.md#无人值守回归)）。PR 按改动范围选 CI job，发版要求主线全套通过（含 `macos-intel`），见 [DESIGN §八十二](DESIGN.md#八十二加快-ci-与发布2026-12-02)。
- **本机巡检入口** `host.py schedule` 支持按变更、核心矩阵或全量预览，并保存同档位历史对比。首轮签名来宾巡检待验收，见 [虚拟机用例与执行指南](spec/vm-tests/README.md#本机巡检)。

## 未结事项

- DNS 同表选择已接入自建连接、出口保护和分流代理。签名来宾已通过自建连接的点选保存、线路测速及切页停测。真实线路与整机开销见 [L79](docs/mac-proof-checklist.md)。

- 开机自动连接在后台服务或物理网络晚到时会等待恢复。[启动时序分组](spec/vm-tests/README.md#cisco-启动时序复跑) 包含四条已通过的签名来宾回归。真实开机、手机确认及常驻开销看 H9。

- [签名来宾验收回归](DESIGN.md#一百零五签名来宾验收发现的界面与配置恢复问题)需核对组件维修提示、流量和出口保护的代理名称、物理服务搜索域，以及撤销配置后经原代理的 HTTPS（I24、I35、L77、L78）。

- 虚拟机回归提速（[DESIGN §108.6](DESIGN.md#1086-虚拟机回归提速)、[§108.7](DESIGN.md#1087-batch-用候选镜像)、[方案](spec/vm-speedup.md)）：每台克隆的分段耗时、冒烟同时先跑最长一组、按实测耗时排序已实测（同三组 19 分钟降到 17 分钟）；`batch` 冒烟之后从候选镜像克隆，每台准备从 55 秒降到 41–44 秒。相邻 `fresh-clone` 用例共用克隆试过、因夹具准备不能重复而撤回。`regress` 入口的证书预置仍需实测；测试账户自动登录待维护者决定。

- 现场回归统一看 [Mac 实测清单](docs/mac-proof-checklist.md)。当前重点是分流代理网卡、旧版升级、长连接、后台服务开销与实际工作网络留证（L68–L74），Hysteria2 停服与恢复（L19、HY-02），挡 UDP 网络上改用 Trojan 备用与 Trojan 经 Cisco（L90），七种托管代理真机连通、升级清理与真实 `root -> nobody` 降权验收（L92），以及 Intel 安装和运行（N1–N6）。
- [功能登记](docs/features.toml) 29 项功能均已补齐（0 pending entries），[架构门禁](scripts/arch-guard-check.py) 历史大文件与旧 FFI 豁免均已清零。

## 工作入口

- 开工、验证和恢复网络按 [AGENTS.md](AGENTS.md) 执行。可能断网的验证优先在虚拟机里做；本机上只有维护者在场的真实网关实测用 `scripts/alwaysconnect run -- <命令>`。虚拟机只经 `scripts/vm-tests/host.py` 的批次入口起，用用户态网络，不包 `run`（DESIGN §108）。宿主机网络指纹与 `--require-host-network-restore` 已删除（§108.5）。
- 已落地的契约与历史验证见 [DESIGN.md](DESIGN.md)，界面见 [UI-DESIGN.md](UI-DESIGN.md)，安装与用法见 [README.md](README.md)。
