# 虚拟机自动化测试集：执行指南

状态：2026-12-04 建立，会持续补充。维护者的要求：

- "你重点区分一下case分类，哪些是基础冒烟，哪些是复杂情况处理，哪些是边界场景等等的，注意要完整、有效、能覆盖各种情况的，我到时候让codex并发验证"
- "有一些场景，比如断网、合盖、切wifi等等场景的，我不确定通过虚拟机是否能直接模拟，还是要走mock方式，这里你要弄清楚，给出指导，尽量让codex只做执行工作"
- "测试用例建议按测试覆盖类型 与 功能方式整理，尽量做到完整覆盖，比如包括出口保护触发、vpn断网保护、各功能dns逻辑等，你自己判断梳理，后续我们可能要持续补充建设这套测试集"

本目录回答"测什么、怎么测、怎么判定"。为什么只用一台 macOS 来宾、宿主机为什么不能动网络，见 [spec/local-automation-test.md](../local-automation-test.md)。

## 一、文件

| 文件 | 作用 |
| --- | --- |
| [cases.toml](cases.toml) | 用例登记表，唯一来源。每条用例都有编号、功能、覆盖类型、执行方式、执行组、步骤和判定 |
| [scripts/test-cases-check.py](../../scripts/test-cases-check.py) | 检查登记表，并输出覆盖矩阵、分组执行清单和待补清单。CI 的 checks job 每次都跑 |
| `scripts/vm-tests/`（PR #61） | 现有的虚拟机自动化入口：`python3 scripts/vm-tests/host.py <入口>` |

常用命令：

```sh
python3 scripts/test-cases-check.py              # 检查登记表
python3 scripts/test-cases-check.py --matrix     # 功能 × 覆盖类型的用例数
python3 scripts/test-cases-check.py --group dns  # 某个组按顺序的步骤与判定（交给执行方）
python3 scripts/test-cases-check.py --todo       # 还没有自动化入口的用例，按组列出
python3 scripts/vm-tests/host.py stage           # 生成本次提交的签名归档
python3 scripts/vm-tests/host.py stage --reuse-app # 只改来宾测试时复用已经验签的 App
python3 scripts/vm-tests/host.py batch --slots 2   # 冒烟先跑（另一台同时先跑最长的一组），最多两台来宾
python3 scripts/vm-tests/host.py batch --case DIAG-01 # 单台来宾复测空闲体检
python3 scripts/vm-tests/host.py batch --case CHAOS-01 --slots 1 --chaos-seed 42 # 按种子跑一轮随机组合演练（≤8 分钟）
python3 scripts/vm-tests/host.py batch --case CHAOS-01 --slots 1 --chaos-seed 42 --chaos-overlap # 重叠模式：部分步骤不等收敛就发起下一步
python3 scripts/vm-tests/host.py batch --case CHAOS-01 --slots 1 --chaos-seed 42 --chaos-steps 5 --chaos-skip 3 # 仅重放前 5 步并跳过第 3 步以缩小失败序列
python3 scripts/vm-tests/host.py regress run --changed-from origin/main --plan-only # 预览本次改动的来宾回归
```

## 二、用例怎么分

每条用例按两个维度登记，另外标明在哪里、用什么手段验证。

- **功能（feature）**：`docs/features.toml` 里的每一项功能，加上"宿主机与测试环境安全"和"提权与进程边界"两项。检查器要求每项功能至少有一条冒烟或主流程用例，并且至少有一条在来宾里跑：只有模拟和真机清单时，整块界面坏了也没人发现。
- **覆盖类型（type）**：
  - 冒烟 smoke：最短路径，证明能装、能用、能恢复。冒烟没全过，其余组不跑；与冒烟同时提前开跑的那一组停在下一条用例前，结果作废、记为未执行。
  - 主流程 functional：功能的正常用法。
  - 复杂情况 complex：多个功能组合、先后顺序、状态迁移、并发操作。
  - 边界 edge：非法输入、极限值、超时、竞态。
  - 故障注入与恢复 fault：进程被杀、断网、弱网、上游失败、重启。
  - 回归 regression：真实发生过的故障，refs 写出处。
  - 隐私与安全 security：脱敏、权限、签名校验、进程边界。
  - 界面一致性 ui：面板和设置显示的必须是实际状态（DESIGN §94.4）。
  - 开销趋势 perf：同一来宾里改前改后对照，只看趋势，不能替代真机基线。
- **执行方式（method）**：
  - `vm`：在一次性 macOS 来宾里制造真实的系统状态。
  - `vm-approx`：来宾里只能近似。`notes` 写明证明不了什么，以及去哪补。
  - `mock`：在宿主机或 CI 上跑模拟，不提权、不改网络。命令写在 `run` 里。
  - `real`：只能真机，由维护者按实测清单执行，Codex 不执行。
  - `host`：宿主机侧只读核对，包在整批虚拟机测试外层。
- **优先级**：P0 是发版门槛，P1 应测，P2 补充或看趋势。

## 三、执行方只做执行

1. 按 `--group` 输出的顺序执行，不改判定、不换注入方法、不跳步骤。遇到登记表没写到的情况，把这条记为"未定义"并停下，写进报告，不要自己发挥。
2. 每条判定都要给出证据：命令输出、文件、日志行或抓包计数。
3. 结果只有六种：
   - `pass`：通过。
   - `fail`：失败。
   - `blocked`：环境阻塞，例如来宾公网预检不通、缺少需要的归档。
   - `inject-failed`：注入的自检没过（见第五节），这不算产品失败。
   - `not-run`：没有执行，例如缺入口。
   - `flaky`：失败后在新克隆里重跑才通过。
4. 失败的用例可以在新克隆里重跑一次，两次结果都要写进报告。P0 用例结果为 `flaky` 时不算通过，要写明原因。
5. 销毁或回退虚拟机只能用于收尾，不能把用例记为通过。
6. `harness = "todo"` 的用例要先按登记表实现入口，代码放在 `scripts/vm-tests/`。实现时不改判定。实现和执行可以交给不同的 agent 并行做。
7. 红线：
   - 宿主机上不用 sudo，不装或替换 `/Applications` 里的 App，不改宿主机网络。
   - 只能经批次入口启动虚拟机（HOST-02）。
   - 来宾里会断网的注入一律在后台执行，并且自带自动撤销。
   - 所有数据都用合成值。报告只留在 `.local-build/`，不提交。
8. 验证级别：来宾里的结果写"来宾实测"，不写成真机通过。回写 `docs/mac-proof-checklist.md` 时，只记实际测过的那部分。

## 四、场景能不能在虚拟机里做

| 场景 | 结论 | 来宾里怎么做（第五节的注入名） | 能证明 | 证明不了，去哪补 |
| --- | --- | --- | --- | --- |
| 断网：拔网线或关 Wi-Fi | 来宾真实触发 | `link-down` | 网卡消失与回来的整条路径：系统路由消息、configd 服务键、代理恢复、断线保护不漏 | 无 |
| 断网：拿不到地址 | 来宾真实触发 | `no-address` | DHCP 失败与重新获取 | 无 |
| 连着网但上不了外网 | 来宾真实触发 | `blackhole` | 局域网和网关 DNS 通、公网不通时的判断、提示与兜底 | 无 |
| 只有 DNS 不通 | 来宾真实触发 | 停 DNS 或 DoH 夹具 | 首选、备用、回落和恢复后的刷新 | 无 |
| 弱网：延迟、丢包 | 来宾真实触发 | `slow` | 连着时不误判为掉线，面板说对慢在哪一段 | 限速没有用例 |
| 同一网络短暂抖动 | 来宾真实触发 | `link-down` 3 到 5 秒 | 同一网络断开再回来时重新连接（§72.1） | 无 |
| 合盖睡眠：网络这一侧 | 来宾近似 | `link-down` 60 秒或 300 秒 | 睡眠在网络上的表现：网关连接失效、物理网络消失后回来。产品没有单独的唤醒通道，触发点就是网络本身（§28.2） | 系统睡眠通知、睡眠期间计时器停摆、暗唤醒、Wi-Fi 重新关联。去 mock：`scripts/drop-history-test.sh`、Rust 的 §73.3 回归；真机：D8、I13、L38、L42 |
| 合盖睡眠：系统睡眠本身 | 不在来宾做 | 不在来宾里执行 `pmset sleepnow`，也不用暂停整台虚拟机冒充合盖：来宾的睡眠和真机不同，结果不能当证据 | 无 | 同上 |
| 切 Wi-Fi：同一网关重连 | 来宾近似 | `link-down` 5 秒 | 物理网络消失后，即使回来时网关相同也重新连接 | 换到另一个网关的网络 |
| 切 Wi-Fi：换到另一个路由器 | 来宾近似 | `router-switch` | 系统网络配置换成另一台能用的路由器时，VPN、默认路由和直连名单都跟过去，途中不漏 | 网段和出口地址变化：网关按出口地址认会话，换了要重新批准。mock：`cd core && cargo test route_watch`、`direct_routes`、`route_health`，`scripts/session-test.sh`；真机：I13、L22、L33、L40–L42、L56 |
| 本机 DNS 服务器或搜索域变化 | 来宾真实触发 | `dns-servers`、`search-domain` | 换网后本地 DNS 跟着走（§28.1），按需连接的 DNS 条件 | 无 |
| 双网卡同网段切换首选（有线接入同一路由器） | 来宾近似 | `second-interface` | 同网段、同一路由器下新增第二块物理网卡（`bridge` 成员挂接 `en0`）并成为系统首选：新主机路由落点、60 秒路由核对、域名解析、状态查询与断开重连 | 真实硬件 USB 网卡驱动、双 Wi-Fi/有线独立物理链路、唤醒后热插拔扩展坞。去真机清单 |
| Wi-Fi 名称条件、手机热点、真实 USB 网卡热插拔 | 不在来宾做 | 无 | 无 | mock：`scripts/on-demand-test.sh`；真机清单 |
| 重启、开机 | 来宾真实触发 | 在来宾里 `sudo shutdown -r now` | 开机不封网、旧兜底作废、开机后恢复设置 | 连着真实 VPN 重启见 I7 |
| App 或后台服务崩溃 | 来宾真实触发 | `kill -9`、`launchctl kickstart -k` | 宽限期、自动拉起、面板等于实际 | 无 |
| 时钟跳变 | 来宾真实触发 | `clock-jump` | 兜底与计时不受改时钟影响 | 无 |
| 第二个用户 | 来宾真实触发 | `sysadminctl -addUser` | 控制通道与后台服务的用户隔离 | 快速用户切换的界面见 I30 |
| 防火墙跳过回环（共享网络虚拟机的残留） | 来宾真实触发 | `lo0-skip` | 对代理通路的影响（§94.8） | 宿主机上真实的 Tart 残留：HOST-03 与真机 L60、L64 |
| 代理、上游、证书指纹故障 | 来宾真实触发 | 夹具开关 | 失败原因、不改走直连、恢复 | 无 |
| 真实公网网站、真实证书与真实出口国家 | 来宾真实触发（只用固定的通用测试地址） | `public-net` 组：来宾经用户态网络直连公网，SOCKS5 夹具把规则命中的名字转发到真实网站 | 真实 DNS 与路由、系统证书校验、代理收到域名、未命中的网站走物理网卡、出口保护读真实 `/cdn-cgi/trace` 后放行与拦截 | 真实代理服务器、Hysteria2 与 QUIC 丢弃：真机 L1、L18、L27 |
| 公网 IPv6 | 来宾近似 | 给物理网卡配一个公网样式的 IPv6 网络，邻居表写死一个不存在的路由器 | 连着、拦截、重连时 IPv6 包不从物理网卡出去 | 用户态网络不转发 IPv6，真实 IPv6 出口去真机 I37、I39、L35 |
| 公司网关登录、手机批准 | 来宾近似 | `own_cstp` 夹具：要求客户端证书的模拟网关，`hold-approval` 扣住密码的应答，`second-factor` 要验证码或先选方式 | 证书转接、账号密码两步、等批准的状态与气泡、批准后连上、在气泡和面板里输验证码、换服务器 | 真实网关的文案、过期时间、多登录组。mock：`approval-wait-test`、`login-gateway-test`、CI 的 ocserv；真机 A、I 节 |
| 真实隧道（utun、隧道里掉线重连） | 来宾真实触发 | `own_cstp` 夹具：签名 App 的转接、引擎、路由和防火墙都是真的，只有网关是模拟的 | 连上之后断网、换路由器、App 或后台服务崩溃、更新后台服务、直连名单、自检断开 | DTLS、大流量、真实网关的断线原因。mock：`session-test`、`relay-test`、CI rust-linux 的 ocserv 与 gate-harness；真机 I 节 |
| 两层路由的家庭网络（光猫管理页） | 来宾近似 | `own_cstp` 夹具的 `split-exclude`：网关声明 192.168.0.0/16 不走 VPN；用户态网络把 `192.168.200.1` 映射到宿主机回环 | 声明的网段经本地路由器走物理网卡，连着、断线、重连都连得上；公司网段和公网网段仍走 VPN；断开后无残留 | 真实光猫的页面，真机 I31 |
| 公司安全软件共存 | 不在来宾做 | 无 | 无 | 真机清单 |
| 通知送达、全局热键 | 不在来宾做 | 需要真实通知中心；热键要先在系统设置里授权辅助功能 | 无 | 真机 D4 |
| 严格开销基线 | 来宾只看趋势 | 同一来宾改前改后各采样 4 次取中位数 | 有没有明显变差 | 真机按 DESIGN §三十二 的基线 |
| Intel | 不在来宾做 | Apple Silicon 上只能跑 ARM macOS | 无 | CI 的 macos-intel 与 Intel 真机 N 节 |

### 真实公网组

其余各组的网站、DNS 和 trace 都是来宾里的夹具。`public-net` 组改为访问真实公网，代理仍用来宾里的 SOCKS5 夹具（DESIGN §109）。维护者的要求："你目标测试的地址不要用我们实际工作时使用的，最好是固定一些测试专用的通用地址，比如你别用openai的接口，或者claude的接口做事情"。所以只访问 `scripts/vm-tests/fixtures.rb` 里 `PUBLIC_TEST_ENDPOINTS` 列出的三个地址：IANA 保留的 `example.com`、`example.org`，以及 Cloudflare 公共解析器的站点 `one.one.one.one`（提供 `/cdn-cgi/trace`）。增加地址要先经维护者同意。

- PUB-01：`example.com` 命中代理规则，解析到合成地址并走代理网卡；夹具收到域名后转发到真实网站，系统证书校验通过并返回 200。
- PUB-04：本机 DNS 来自 DHCP（不是 `networksetup` 写死的），代理开着时，未命中的 `example.org` 经转发器的 A、TXT、NS、MX 与直接问 DHCP 的 DNS 一致，AAAA 为空，HTTPS 记录去掉地址提示，不存在的名字仍是 NXDOMAIN。
- PUB-06：同 PUB-04 的前提，网卡断开 10 秒再恢复，20 秒内转发器重新用上 DHCP 给的 DNS，命中和未命中的网站都能打开。

其余 DNS 用例都用写死的夹具 DNS，后台服务读的是 Setup 键；真实网络的 DNS 来自 DHCP，走 State 键和 DHCP 第 6 项，只有 PUB-04、PUB-06 覆盖。还没做的真实程度改进按性价比排在 [spec/vm-realism.md](../vm-realism.md)。

每条用例在来宾自己的 `run` 之外先做公网预检：三个地址都要经真实 DNS 解析到公网地址，并返回证书校验通过的 200。预检不通，或用例中途断了公网，都记 `blocked`，不记 `fail`。这一组不装来宾 DNS 夹具。夹具只转发到用例在加规则前解析出的公网地址，不自己解析。出口国家只写进本次的本地证据，trace 里的 `ip=` 一律不记，任何提交的文件都不写观察到的国家或地址。来宾出网经宿主机，所以出口国家就是宿主机当时的公网出口。用例只拿同一次运行里直连读到的国家作比较，宿主机 VPN 连没连不影响判定。

### 三档分级与克隆合并

精简后的用例按 `tier` 分三档，可通过 `host.py regress run --tier <档位>` 执行：

- `fast`（快速档）：核心 30 条 P0 冒烟、断线保护、分流、出口保护、DNS、自建隧道与恢复用例，6 台克隆，15 分钟内完成，适合改代码后随手跑。
- `release`（发版档）：精简后的全部 219 条常规来宾用例加 `CHAOS-01` 六个随机种子（约 54 台克隆，目标 60 分钟内）。发版档每次自动生成 `--order-seed` 随机打乱可复用组内的用例顺序，并将种子写入 `regression.json` / `summary.json` / `regression.md`。
- `long`（长跑档）：`SOAK-01`、`SOAK-02`、`PERF-01` 与 `CHAOS-01` 20 个重叠种子。凡动到 App、后台服务、引擎、路由或防火墙的版本必跑长跑档。

可清理的用例按夹具合并入同一台克隆串行执行；每条用例结束后由 `reuse_gate.verify` 核对六项基线（连接与配置状态、PF 锚点、路由与接口别名、系统 DNS 与 `AlwaysConnect` 注册键、残留隧道/代理/抓包进程、用户钥匙串搜索表与条目、私有设置摘要）。任何一项不干净直接判定该用例 `fail`（`dirty_cleanup = true`）并换新克隆继续后续用例，不以换克隆遮盖清理缺陷；任意一条失败时同组剩余用例也在新克隆上执行。

DNS-07、DNS-08、DNS-09 在模拟网关能于隧道内提供两台 DoH 之后改在来宾里跑（`cases_dns_tunnel.rb`）：先连上再打开出口保护，这是 DESIGN §94.6 出错的顺序；两台 DoH 都停时，本机 DNS 和公司 DNS 都不能收到受保护的名字；恢复后刷新系统缓存，两次刷新至少隔 30 秒。登录前旧连接切断与浮动状态兜底由 `DROP-01` 和 Rust `pf_verify`（含 CI 真实 PF 用例）共同覆盖。

### 分流代理网卡验收

收到明确启用代理 utun 的签名候选后，再从已设宿主机守卫的批次入口起机。将该候选和本次用例提交的指纹一同记录。

```sh
python3 scripts/vm-tests/host.py batch --groups utun hysteria reroute lifecycle --slots 2
```

新版无人值守执行器的定向入口为 `regress run --groups utun hysteria reroute lifecycle --slots 2`。专项结束后继续全量回归。两种入口都要记录 HOST-02 与 HOST-03 的宿主机回执和收尾磁盘。支持开机计数的执行器还要保存实际启动次数和 SSH 就绪耗时。

| 场景 | 入口与证据 | 仍需实测 |
| --- | --- | --- |
| 假地址走 TCP 和 UDP | TUN-09、TUN-02。读内核所选路由，确认接口持有代理网卡的 IPv4 标识，核对 SOCKS5 夹具接收记录、HTTPS 响应与 UDP 返回源 | 签名来宾 |
| 更具体的直连赢过代理 | TUN-03。只读测试记录精确前缀、代理同组对照和默认路径 | 在授权的隔离自建隧道和物理侧夹具上核对请求确实走中选接口 |
| 两个 /1 与断线保护 | TUN-04。离线路由模型可同时留下字面上的默认路由并改变实际选路 | 网段准入策略明确后，在线隔离环境分别核对代理仍可达且无关物理流量被拦。沿用 DROP-02、DROP-08 的保活和正对照证据 |
| 后台服务崩溃与 /32 | [TUN-05 独立入口](../split-proxy-tun.md#tun-05-崩溃恢复测量单独运行)。断开所有来宾上联后测量内核路由空窗及后台服务替换 | 保留采样精度和是否观察到恢复。要量实际直连时长，还需一条不会转发到外部的隔离物理路径和测试源站 |
| 规则立即生效 | TUN-06。预热系统解析与两条已建立的连接，改一条代理规则，确认旧连接结束、新连接进新上游、对照连接续用 | 与 IMM-01 至 IMM-06 一起复测 |
| 防火墙跳过回环 | TUN-07。独立来宾中注入，验证跳过前后仍在业务请求窗口内，并回读撤销结果 | 产品的完整 PF 独立性仍需隔离 CI 中的停用 PF 和清空锚点检查 |
| Hysteria2 与双向交接 | TUN-08 验证 HTTPS 和 UDP。HY-02 验证上游停服及恢复，HY-04、HY-06 验证进程生命周期；`OWN-TUN-02` 验证只开代理↔隧道双向交接保持同一代理网卡 | 已全部在签名来宾自动化覆盖 |
| 来宾与宿主机收尾 | TUN-06 回读停用后的合成路由，PRX-14 回读退出后的接口、DNS、PF 和路由。再跑恢复、卸载和 HOST-02、HOST-03、HOST-07 | 宿主机在共享网络运行期间的实测和真机资源数据另验 |

开销由长跑档 `PERF-01` 判定：`regress run --case PERF-01` 在同一台来宾上先后装上一正式版和候选版，分别在都没开、只开代理加出口保护后空闲、持续请求、关掉之后四个阶段采样 App 和后台服务的物理内存、CPU 和唤醒次数，每个阶段隔一秒采样四次取中位数，超出上限就不通过，上限见用例登记。20 条并发长连接的线程数和内存由 PRX-21 判定。

### 模拟自建隧道验收

```sh
python3 scripts/mock-cstp-gateway-test.py
python3 scripts/vm-tests/host.py stage
python3 scripts/vm-tests/host.py batch --groups own-tunnel --slots 1
```

协议测试使用临时证书和回环 TCP，无需权限或虚拟机。签名来宾可以使用自带的 Python 3.9 或更高版本。对于没有 Python 的来宾，`stage` 会把宿主机已有的 uv 托管 Python 3.12 随测试输入传入，预先在宿主机执行一次 `uv python install 3.12` 即可。来宾直接运行该解释器，测试只用标准库。模拟网关监听来宾回环，宿主机使用一个与来宾默认路由器不同的现有私网地址转发 TCP，只接受该来宾的连接。来宾按指纹选定临时客户端证书。批次通过宿主机网络守卫启动，测试证书、登录钥匙串身份和转发都随用例收尾或克隆回收。

DNS 主备选择器的签名来宾用例为 `DNS-23`。控制台读取实际设置表的延迟与成功次数，受控隧道记录两个候选的查询。用例比较页面打开、离开和重新打开三个阶段，最后在表中选定主备并从运行中的 App 读回。

QE-3 的 `OWN-02`、`SEC-06`、`DNS-21` 和 `CFG-12` 复用隔离网关。`DNS-21` 的首选 DoH 返回 503，备用端点经已校验的 TLS 回传真实 DNS 报文，来宾随后核对出口验证与业务请求。`CFG-12` 从设置导入带完整链接的分享，勾选 DNS 替换，在核对新增出口规则的暂停和开启效果后用设置里的撤销恢复原配置。单条来宾验收用 `host.py regress run --case <编号> --slots 1`，通过 `--plan-only` 可先核对选中的用例、隔离方式与预计克隆数。

`OWN-TUN-01` 核对证书转接、VPN 网卡、路由、系统 DNS 与回滚。`OWN-TUN-02` 核对 VPN 网卡、代理网卡和 `en0` 共存，并用同一个 HTTPS 探针的直连抓包对照断线保护期间的物理口发包。解除注入后再次检查隧道 DNS 和 SOCKS5 转发。该组使用模拟网关，真实网关的验收见 [Mac 实测清单](../../docs/mac-proof-checklist.md)。

`OWN-TUN-03` 起都从"已经连上"开始出事，代码在 `cases_connected.rb` 和 `connected_cases.py`。共同的做法：从出事之前就在物理网卡上抓包，同时不停访问一个公网网站，直到重新连上才停，不允许的目的地址包必须为 0，首尾各 ping 一次路由器证明抓包有效、局域网可达；再看网关收到几次登录，多一次就等于让用户多批准一次手机。模拟网关默认在隧道里放一个 App 自检会访问的网站（`serve-web`），否则 App 会在 30 秒后自动断开（`OWN-TUN-06` 测的就是这个）。客户端正常注销后，网关让旧会话失效；只是断线的可以带着原会话回来。

首次连接前，来宾使用系统 SSL 信任策略检查网关证书，并核对解析地址、`en0` 网关路由和断线保护状态。失败报告记录 TLS 握手中的服务器名称是否匹配、网关是否完成双向 TLS、是否收到认证表单，并区分 TCP 预检产生的关闭和转接失败。

### GEO-01 网站清单

在独立克隆里通过回环夹具提供标签、SHA-256 和新清单。CLI 回执提供 `changed`，版本和日期由落盘的版本戳读回。更新前核对目标未命中，更新后用系统 DNS、HTTPS 和 SOCKS5 请求记录确认同一条规则生效。仅此更新组用例启用 `test_dns(guest)`，为来宾断网兜底的外网 HTTPS 探测固定一个已通过证书校验的地址。真实 HTTPS 不通时仍报告阻塞。

### 无人值守回归

```bash
python3 scripts/vm-tests/host.py regress run --tier full --slots 2 --background
python3 scripts/vm-tests/host.py regress run --changed-from origin/main --plan-only --json
python3 scripts/vm-tests/host.py regress run --changed-from origin/main --slots 2
python3 scripts/vm-tests/host.py regress run --case OWN-TUN-12 DNS-09 --slots 2 # 只跑挑出来的几条，两台来宾并行
python3 scripts/vm-tests/host.py regress status --json
python3 scripts/vm-tests/host.py regress resume --slots 2 --background
python3 scripts/vm-tests/host.py regress rerun-failed --slots 2 --background
```

从干净的提交启动。脚本检查或自动准备签名候选，执行登记的宿主机模拟，再读取系统网络与 Tart 基线。冒烟先跑，P0 冒烟失败就收尾。其他组失败会写入报告，独立组继续运行。卸载组最后跑。可用 `--continue-on-smoke-fail` 继续诊断，用 `--skip-mock` 只跑来宾，或用 `--groups`、`--features` 定向筛选。

`--changed-from` 读取与指定 Git 引用的共同祖先到 `HEAD` 的改动。预览也计入本地修改和未跟踪文件，正式运行仍须先提交。命中功能路径时先跑冒烟，再跑受影响的组。核心连接编排改动走全量。共享测试脚本、用例登记表、未匹配代码和无法读取的 Git 差异回退到 P0。纯文档或空差异无需执行来宾回归。可用 `--tier p0` 或 `--tier smoke` 进一步限制范围。`--changed-from` 与 `--groups`、`--features`、`--case` 只能选一个。

`--plan-only` 也可预览手动选择。它显示选组模式、改动文件摘要、来宾组、调度波次及有批次入口的用例总数，加 `--json` 可读到各波次的用例编号。预览只读 Git 和用例登记表，不准备签名候选、不写回归报告、不启动虚拟机。

`.local-build/virtualization/regression.json` 是当前进度与续跑状态，`summary.json` 供工具读取，`regression.md` 供人查看。后台启动会输出监管进程 PID，启动、签名与运行错误写入 `regression-supervisor.log`。省略 `--background` 可以等待运行和退出码。需要中止时使用 `regress stop`，等报告记录清理结果后再续跑。

同组可共享状态的用例连续运行，只有需要隔离、失败后复跑或来宾失去可靠控制时才换克隆。摘要累计本次回归及续跑的 Tart 启动次数，包含未能启动到 SSH 就绪的尝试。平均值为启动 Tart 到 SSH 就绪的时长，只使用测完这一段的尝试。

回归为本次提交临时预装一个签名候选镜像，只供本轮复用，卸载和初装条目从原始基线另克隆。能共享夹具的用例连续执行，每条通过来宾状态、路由、PF 和 HTTPS 的复用核对才会继续使用同一台。来宾批处理通过 `events.jsonl` 逐条落盘，宿主机持有专用存储锁直至清理结束。回执匹配后才按保留策略回收已过期、无证据引用的历史产物。

`regress resume` 在同一签名候选上执行尚未落盘的用例。`regress rerun-failed` 从上一次记录选择失败、波动、环境阻塞和注入失败的入口。修复后可以在新提交上重跑，报告按用例注明实际验证的提交。缺入口和真机项仍需另做验收，发版前仍核对完整用例与宿主机中断演练。

### 启动时序复跑

在维护者 Mac 上手动启动这个分组，适合改动启动、后台服务或断线保护后定期复跑。先保存当前工作，只在虚拟机空闲时运行。

```bash
python3 scripts/test-cases-check.py --group startup
python3 scripts/vm-tests/host.py regress run --groups startup --tier full --plan-only --json
python3 scripts/vm-tests/host.py regress run --groups startup --tier full --slots 1
```

| 用例 | 注入顺序 | 通过条件 |
| --- | --- | --- |
| CSTART-01 | App 启动 → DHCP | 拦截持续生效；DHCP 恢复后发起一次登录 |
| CSTART-02 | App 启动 → 后台服务应答 | 等待超过旧版上限；应答后确认拦截并发起一次登录 |
| CSTART-04 | App 启动 → DHCP 恢复再掉线 → 后台服务应答 → DHCP 稳定 | 短暂就绪时无登录；后台服务应答后先装拦截，DHCP 稳定前登录次数为零；稳定后发起一次 |

每条用独立签名来宾，启动真正的菜单栏 App 和后台服务，按后台服务日志里登录进程的启动次数计数。用例末尾核对手动断开、拦截清除和直连 HTTPS。整批校验宿主机网络恢复回执并回收来宾。真实操作系统登录项、VPN 网关和手机确认按 [H9](../../docs/mac-proof-checklist.md) 做真机验收。

### 本机巡检

```bash
python3 scripts/vm-tests/host.py schedule --profile nightly --plan-only --json
python3 scripts/vm-tests/host.py schedule --profile changed --plan-only
python3 scripts/vm-tests/host.py schedule --profile full --plan-only
python3 scripts/vm-tests/host.py schedule --print-launchd --hour 3 --minute 30
```

`changed` 从当前分支可达的最新正式版本标签选组，也可用 `--changed-from` 指定比较基线。先跑冒烟，再跑命中组。遇到未映射路径时追加 P0 用例。`nightly` 按当前用例登记选择冒烟、断线保护、网络故障、自建隧道、断网兜底、生命周期、后台服务安全和重启。`full` 选择全量来宾矩阵。预览显示选组、当前可用磁盘与预计命令。打印的模板含本地路径占位符和手动启停步骤，适用于维护者自己安装。

正式运行省略 `--plan-only`。巡检和手动回归共用同一测试存储锁。磁盘门槛在清理已停止的克隆后检查，默认 35 GiB，可用 `--min-free-gib` 调整。宿主机网络回执缺失或仍有残留时，本轮以退出码 6 或 7 结束。`--json` 输出结构化摘要。

每轮在 `.local-build/virtualization/history/` 保存 JSON、Markdown 和本轮日志。摘要给出同档位的新增失败、已修复项、计数差异、宿主机网络回执以及可用空间和克隆数。`--keep-reports` 默认保留最近 30 轮；更详细的回归证据继续由批次保留策略管理。

### 升级、重启和救急恢复

这些用例各用独立的签名来宾。可用 `host.py batch --slots 1 --case <编号>` 逐条复跑。

- UPD-05 从最近已发布正式版升到候选版并核对断线保护与后台服务换版；SVC-02、SVC-07 用版本号加一的同签名包，后者还核对换版前后的实际 Hysteria2 流量、出口拦截和进程数；降级拒收与历史配置迁移由 `install-test.sh` 与 `upgrade-migration-test.sh` 覆盖。
- PRX-20 重启前后使用同一代理端点，登录后核对自启动、代理 HTTPS 与出口拦截。ROUTE-01 分别核对退出、恢复网络、封网后主动断开的路由清理。RCV-02 暂停 App 后调用独立救急脚本，再核对真实防火墙、路由、DNS 和 HTTPS。
- RUN-09 先在项目锚点留一条拦 443 端口的残留规则，再实际断开来宾网卡 20 秒（`--max-offline 50`）。探测 DNS 固定在来宾回环接口，公网 TLS 仍经来宾上联。批准后核对残留规则由恢复脚本清掉，再核对设置、HTTPS 和子命令退出码。不批准的对照里残留规则一直在，登记截止后读取系统兜底日志，确认由兜底清掉规则、公网恢复。

### 界面、开销与日志验收

QE-4 在签名来宾读取实际面板和设置。UI 与命令行交叉核对，断线保护再检查来宾 pf 及 HTTPS，出口保护再检查受控源站收到的请求。网速用限速的 50 MiB HTTPS 下载核对流量归属和停止后的归零。

`PERF-01`（长跑档）在同一新来宾依次安装低于候选版本的最近已发布 Release 和候选，每段保留四个一秒样本。App 与后台服务的物理内存中位数回归容差为 12 MiB 与 8 MiB，空闲 CPU 与唤醒容差为 1 个百分点与 6 次/秒（空闲中位数实测为 0–2 次，每秒十次的遗留计时器要拦得住），带载容差为 10 个百分点与 40 次/秒。出口保护停止负载并恢复设置后，两进程的物理内存最多比本轮关闭时多 8 MiB。报告保留原始样本与中位数。

日志轮转上限（`relay.log` 1 MB、0600 与拒收符号链接，`helper.log` §32.3）由 `DIAG-08` 下放至 Rust 单测（`relay_log`、`network_log`）覆盖。

## 五、注入做法（来宾里固定的命令）

在来宾里以 root 执行。开始前先取默认网卡与对应的网络服务名：

```sh
IF=$(route -n get default | awk '/interface:/{print $2}')
SVC=$(networksetup -listallhardwareports | awk -v i="$IF" '/^Hardware Port:/{p=substr($0,16)} /^Device:/{if ($2==i) print p}')
GW=$(route -n get default | awk '/gateway:/{print $2}')
```

每个注入都按同样的四步走：

1. 先在后台起一个自动撤销：`nohup sh -c "sleep <秒数>; <撤销命令>" >/dev/null 2>&1 &`。会断网的注入必须先做这一步。
2. 执行注入。
3. 立刻做自检。自检没过，就撤销并把这条用例记为 `inject-failed`。
4. 每一步的时间戳和结果追加到共享输出目录的 `faults.jsonl`，一行一个 JSON。

会断网的用例要在来宾后台执行（`host.py` 的 `launch_detached`），整段包在来宾自己的 `alwaysconnect run --timeout <T> --max-offline <M>` 里，T 要大于注入秒数加 30。宿主机只从共享目录读结果。

| 注入名 | 注入 | 自检 | 撤销 |
| --- | --- | --- | --- |
| `link-down` | 逐一关闭来宾中原先启用的物理 `en` 接口，默认出口最后关闭。连着 VPN 时默认路由属于隧道，按物理网卡自己的网络服务找出口 | 所有物理 `en` 接口均已关闭，IPv4 路由表中没有可用的物理默认路径 | 重新启用本次关闭的接口，在原出口重新发起 DHCP 并等待恢复，30 秒内确认原物理默认路由和地址恢复 |
| `no-address` | `ipconfig set $IF NONE` | `ipconfig getifaddr $IF` 为空 | `ipconfig set $IF DHCP` |
| `blackhole` | `route -n add -net 0.0.0.0/1 127.0.0.1 -blackhole; route -n add -net 128.0.0.0/1 127.0.0.1 -blackhole` | `curl --max-time 5 https://example.org/` 失败，`ping -c1 $GW` 成功 | `route -n delete -net 0.0.0.0/1; route -n delete -net 128.0.0.0/1` |
| `slow <毫秒> <丢包率>` | `dnctl pipe 1 config delay <毫秒> plr <丢包率>`；`echo "dummynet out quick on $IF all pipe 1" \| pfctl -a com.apple/990.VMTestFault -f -`；`pfctl -E` 并记下令牌 | `ping -c5 $GW` 的平均往返不小于设定延迟 | `printf '' \| pfctl -a com.apple/990.VMTestFault -f -; dnctl -q flush; pfctl -X <令牌>`。不要用 `pfctl -F all`，它会清掉全局连接状态 |
| `dns-servers <地址>` | `networksetup -setdnsservers "$SVC" <地址>` | `scutil --dns` 里出现该地址 | `networksetup -setdnsservers "$SVC" Empty` |
| `search-domain <域>` | `networksetup -setsearchdomains "$SVC" <域>` | `scutil --dns` 里出现该域 | `networksetup -setsearchdomains "$SVC" Empty` |
| `clock-jump <+秒>` | `systemsetup -setusingnetworktime off; date $(date -v+<秒>S +%m%d%H%M%Y.%S)` | `date +%s` 比注入前大约多出设定秒数 | `systemsetup -setusingnetworktime on; sntp -sS time.apple.com` |
| `router-lost` | `scutil` 把 `State:/Network/Service/<主服务>/IPv4` 的 `Router` 换成同网段不回 ARP 的地址 | 配置与默认路由都指向该地址 | `scutil` 写回原路由器 |
| `router-switch` | 同 `router-lost`，但换成 `192.168.127.253`：用户态网络的路由器也用它应答 ARP 并转发，相当于另一台能用的路由器。不能用 `.254`，那是模拟 VPN 网关的地址 | 该地址有 ARP 应答，网络配置里的路由器已换 | `scutil` 写回原路由器 |
| `second-interface [mode] [dns] [rank]` | 创建 `bridge1` 并把原物理网卡加为成员；`same`（默认）为同网段同路由器，`other-router` 划出 `/25` 独立网段并指向用户态第二台路由器 `192.168.127.253`；经 `scutil` 写入动态存储 IPv4/DNS 键并按 `primary`/`secondary` 调整 `ServiceOrder` | 目标路由器路由落到预期接口，原网卡保留原地址与原路由器；未启用断线保护时经 `bridge1` 的路由器 ping 与 HTTPS 均通 | 恢复原 `ServiceOrder`，移除 `scutil` 动态存储键，停用并移除成员后销毁 `bridge1` |
| `first-router-dead <网关IP>` | 在 `com.apple/150.VMTestRouterDead` 锚点加载拦截规则，丢弃原物理网卡发往指定网关 IP 的出站包，保留 SSH 与第二块网卡 | `pfctl -a com.apple/150.VMTestRouterDead -sr` 含该拦截规则 | 清空该测试锚点并释放 `pfctl -E` 令牌 |
| `system-proxy <端口>` | 用 `networksetup` 将主网络服务的系统 HTTP 与 HTTPS 代理指向 `127.0.0.1:<端口>` 并开启 | `scutil --proxy` 显示 HTTP 与 HTTPS 代理均指向该回环端口 | 关闭系统 HTTP 与 HTTPS 代理并核对 `scutil --proxy` 恢复 |
| `lo0-skip` | `printf 'set skip on lo0\n' \| pfctl -O -f -` | `pfctl -s Interfaces -v` 显示 `lo0 (skip)` | `pfctl -O -f /etc/pf.conf` |

宿主机侧的注入只有一种：中断整批（HOST-07）。宿主机的网卡、路由、防火墙和 DNS 一律不碰。

## 六、夹具约定

沿用 `scripts/vm-tests/fixtures.rb` 的名字，新夹具也按这些约定：

- 域名只用 `.example` 或 `.test`，例如代理目标 `vm-proxy.example`，DoH 为 `vm-dns-primary.example` 与 `vm-dns-backup.example`。
  唯一例外是 `public-net` 组访问的真实公网地址，只能取自 `PUBLIC_TEST_ENDPOINTS`（见第四节「真实公网组」）。
- 地址只用文档网段：`192.0.2.0/24`（首选 DNS `192.0.2.53`）、`198.51.100.0/24`（备用 DNS `198.51.100.53`）、`203.0.113.0/24`（目标 `203.0.113.31`）。被代理或受保护的目标不能用回环地址或来宾所在网段（spec/local-automation-test.md 三.4）。
- 服务器名用 VPN-A、VPN-B，Group 用 Staff。账号和密码每个克隆随机生成。
- 来宾屏幕固定为 1024×768 点、2048×1536 像素，与宿主机接什么显示器、合不合盖无关（DESIGN §108.16）。登录来宾后会核对，不符时报告 `environment.json` 里的 `display`。
- 空闲体检用例给当次来宾放入合成网站清单，并设为不使用登录证书。首次体检若弹出 macOS 本地网络授权，在来宾控制台许可后由产品实测局域网应答。
- 出口保护的用例需要 origin 夹具同时提供这几样：
  - `/cdn-cgi/trace`，返回的 `loc=` 可以改，也可以切到延迟应答或不应答；
  - 业务请求计数（trace 之外的请求）；
  - UDP 443 监听计数。
- 代理夹具需要这几种模式：正常、停止、错密码、只 accept 不回应。DNS 夹具需要：正常、停止、延迟、坏包、超过 512 字节并设 TC 位。
- 手机确认模拟网关（OWN-04、APR-02）直接绑定系统分配的回环端口，TLS 就绪后把端口交给 OpenConnect，见 DESIGN §108.9。
- DIAG-11 放大诊断包行右侧按钮后识别；面板速率裁剪区定位与流量归属由 `TRF-01`、`NQ-03` 与 `test_quality.py` 覆盖，见 DESIGN §97.5。
- UNI-02 在活动卸载前核对本次开机的兜底登记，旧版指纹文件的删除由 UNI-04 合成夹具验证，见 DESIGN §31.6。

## 七、并发怎么跑

- **并发单位是组。** 一个组从一台新克隆开始，组内按登记顺序串行。需要退出当前克隆时，后续用例在新克隆继续。不同组之间互不影响，可以并行。
- **克隆从哪来（DESIGN §108.7）。** `batch` 先烘焙一台签名候选镜像（两个槽位时在槽位 2 与冒烟同时烘焙），冒烟之后的组从它克隆；冒烟组和 `fresh-base` 用例照旧从基线克隆并完整安装，因为它们验的就是安装。烘焙失败时回落到逐台安装，报告的 `candidate_image` 写明原因，批次不因此失败。镜像在批次收尾删除。
- **生命周期。** 有用例才启动来宾。每组结束或失败后停止来宾并删除该克隆及其磁盘，中断后的外层收尾核对并删除已停机的测试克隆。只有脚本被强制终止、无机会收尾时才交给下一批预检回收。也可在闲置时运行 `python3 scripts/vm-tests/host.py cleanup`，基线与验收证据保留。
- **同时最多 2 台来宾。** Apple 的虚拟化框架限制同一台 Mac 最多同时运行 2 台 macOS 虚拟机。`host-mock` 组在宿主机上跑，不起虚拟机，可以与来宾同时进行。`real-mac` 组不由 Codex 执行。
- **来宾只用用户态网络（HOST-02、DESIGN §108）。** 每台来宾由自己的 gvproxy 经 `tart run --net-fd` 提供网卡，宿主机不建网桥、不开 IP 转发、不改防火墙。批次前后只读对照系统网络和 Tart（HOST-03），有网络变化即以退出码 6 停止。HOST-04 依赖宿主机 App 状态，始终记为未执行并说明原因。
- **波次：**
  1. 先做 HOST-01，同时按 `--group host-mock` 跑无提权的命令。Dante 和真实 pf 的检查回读 CI；`split-test.sh` 随真实自建隧道的实测执行。
  2. `smoke` 组在槽位 1 跑；同时槽位 2 先跑预计最长的一组，它的结果先扣住，冒烟通过才记入，冒烟没过就停在下一条用例或克隆前并记为未执行（DESIGN §108.6）。
  3. 冒烟通过后，其余 order 为 2 的组走 2 个槽位，预计耗时长的先排：按上一批实测的每条用例耗时（`duration-history.json`，没有的用登记的超时）加上要开的克隆数乘以实测的克隆准备中位数（没有时按 48 秒）。
  4. `service-security` 组含卸载，放到最后。
  5. 最后做 HOST-03 到 HOST-08。
- **执行入口：**
  1. 把 `host.py` 的单个 `automation.lock` 改成 2 个槽位锁。stage 仍然独占，每组用自己的克隆和输出目录（现有的 `runs/<克隆名>/output` 已满足）。
  2. 批次入口 `host.py batch --groups <组…> --slots 2` 在自己的进程组里起执行进程，带截止时间；中断或超时先发 SIGINT 让来宾收尾，180 秒后强制结束。执行进程只接受批次入口作父进程。
  3. 按 `--todo` 补齐各组入口和夹具。注入命令统一放进一个来宾脚本（建议 `scripts/vm-tests/faults.rb`），照第五节实现。
  可以用 `--slots 1` 串行。指定 `--groups` 时仍先跑冒烟组，随后只执行选中的组。
  `--case <编号>` 复测一条已有入口的来宾用例，仍核对宿主机基线和前后网络对照，复测报告单独保存。仅空闲体检 `DIAG-01` 按单台来宾已分配的基线镜像大小预留空间。不到 60 GiB 时，`HOST-01` 仍记为阻塞。
- **Codex 分工建议：**
  - 调度 agent：唯一能启动虚拟机的 agent，负责 HOST 组、批次入口和槽位。
  - mock agent：跑 `host-mock` 组。
  - 实现 agent：可以有多个，按组并行补 `todo` 入口，只写代码、不起虚拟机，写完交给调度 agent。
  - 汇总 agent：合并报告，对照第三节判定，起草实测清单的回写。

## 八、报告格式

整批写一份 `.local-build/virtualization/acceptance-<编号>.json`：

报告的 `disk_cleanup` 记录当轮回收的克隆、可用空间、基线和测试盘分配块大小及剩余克隆。APFS 克隆可能共享块，分配块统计只作目录核对。宿主机可用空间单独记录。

```json
{
  "sha": "<完整提交号>",
  "guest_macos": "<来宾版本>",
  "started_at": "<UTC 时间>",
  "host_baseline": {"forwarding": "0", "check_interface": "1", "vm_interfaces": []},
  "cases": {
    "HY-02": {
      "group": "hysteria",
      "status": "pass",
      "attempts": [
        {"clone": "alwaysconnect-test-…", "started_at": "…", "ended_at": "…", "status": "pass",
         "evidence": ["runs/<克隆名>/output/HY-02/result.json"],
         "observed": {"outage": {"origin_accepts": 0}, "recovery": {"authenticated_and_served": true}}}
      ],
      "notes": ""
    }
  }
}
```

放行口径：

- 来宾 P0 必须全部 `pass`，`flaky` 留待复测。真机 P0 以维护者记录的真机验收证据核对；
- `host-batch` 按入口核对适用的项目，`HOST-04` 记为未执行；
- P1 失败要登记问题；
- P2 只记录。

## 九、怎么补用例

- **新功能**：先在 `docs/features.toml` 登记，同一个 PR 里在 `cases.toml` 至少补一条冒烟或主流程用例。检查器会拦住没有用例的功能。
- **新命令行动作**：至少在一条用例的 `actions` 里出现。
- **修完一次真实故障**：补一条 regression，`refs` 写 DESIGN 小节和实测清单编号。
- **选执行方式**：
  - 能在来宾真实触发的用 `vm`；
  - 只能近似的用 `vm-approx`，并在 `notes` 写明证明不了什么；
  - 做不到的写 `mock`（`run` 给出宿主机命令）或 `real`（`refs` 给出实测清单编号）。
- **编号**：功能前缀加两位序号，接着现有的最大号往下编。
- **改完之后**：运行 `python3 scripts/test-cases-check.py`，再看 `--matrix` 里哪些功能的哪类覆盖还是空的。
