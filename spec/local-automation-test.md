# 本地自动化测试方案（单 macOS 虚拟机精简版）

状态：维护者 2026-12-03 确认方向（宿主机只跑模拟，单台 macOS 虚拟机隔离系统网络验证；不搭 Linux `ocserv` 虚拟机与自建 VPN PKI）。

完整用例集与执行指南见 [spec/vm-tests/](vm-tests/README.md)，第四节的表格是首批验收子集。

## 一、目标与原则

本方案解决的核心问题是：**本地开发与发版前自测会改动本机 `pf` 防火墙、路由、DNS 和后台服务，不能在维护者日常使用的宿主机上反复折腾网络。**

坚持四条精简原则：

1. **宿主机零网络副作用**：宿主机只负责签名构建与仓库现有无副作用模拟，绝不改宿主机网络配置，也绝不碰宿主机「应用程序」里的正式 App。
2. **只维护一台 macOS 虚拟机**：使用 Apple Silicon 原生虚拟化（Tart，默认 NAT）建立一份干净基线镜像，每次测试做 APFS 克隆、跑完即删；**不搭**第二台并发 macOS 虚拟机，也**不搭** Linux `ocserv` 测试网关和自建 VPN 证书体系。
3. **连公司 VPN 做不了的直接走 mock**：公司网关认证、Cisco 客户端交互、手机上确认登录、证书转接和 Cookie 复用继续依赖仓库现有夹具与 CI，不在虚拟机里强造复杂替代品。
4. **验证级别诚实分开**：汇报与文档回写严格区分「模拟断言 / CI」「单 macOS 来宾系统实测」「真机实测」，绝不把来宾结果冒充为公司网关或真机通过。

## 二、两层架构与分工

```mermaid
flowchart LR
    Build["宿主机：固定 Git SHA 签名构建"] --> Mock["第一层：宿主机无副作用模拟 + GitHub CI"]
    Build --> Clone["第二层：单台 macOS 来宾干净克隆（Tart NAT）"]
    Clone --> Auto["全自动系统用例（CLI / 兜底 / 只开代理 / 立即生效）"]
    Clone --> Manual["少量人工确认项（首次授权 / recover 弹窗 / 界面目视）"]
    Auto --> Report["收集脱敏结果与验证级别，销毁克隆机"]
    Manual --> Report
    Mock --> Report
```

### 第一层：宿主机（普通用户，零网络改动）

- **构建与打包校验**：在固定 Git SHA 下执行 `scripts/build-local.sh`（正式发版前用与 `scripts/package-release.sh` 同口径的签名构建），确认 `AlwaysConnect.app`、`AlwaysConnectHelper` 及内置的 `openconnect`、`hysteria`、`alwaysconnect-gate` 全部齐全且经同一证书签名；输出 `.zip` 与 `.sha256` 传给来宾。
- **无副作用模拟回归**：运行 `cd core && cargo test` 与 `scripts/local-checks.sh`，覆盖：
  - 假 Cisco CLI 引擎逻辑（`scripts/cisco-engine-test.sh`）
  - 模拟 AnyConnect 网关、Cookie 复用、等手机批准超时（`scripts/approval-wait-test.sh`）
  - 证书转接、mTLS 与 DTLS framing（`scripts/relay-test.sh`）
  - 签名控制套接字与协议校验（`scripts/control-test.sh`）
  - 配置分享、诊断包脱敏、功能覆盖登记、安装/卸载脚本逻辑等全部本机断言
- **配合 GitHub Actions CI**：利用远端 5 个必需 job（`rust-linux`、`macos`、`macos-harness`、`macos-openconnect`、`macos-intel`），覆盖 Linux `ocserv` 认证与 `alwaysconnect-gate`、Hysteria2/SOCKS5 互通、root `pf` / `route_owner` / `reroute` 回环测试以及 Intel 架构构建。
- **禁止项**：宿主机不安装/替换 `/Applications/AlwaysConnect.app`，不执行 `sudo scripts/dev-helper.sh` / `reset-network.sh`，不执行来宾测试脚本。

### 第二层：单台 macOS 虚拟机（Tart，默认 NAT）

- **资源与磁盘预算**：
  - 架构与网络：Apple Silicon 上运行 ARM macOS，使用 Tart 默认 NAT（`VZNATNetworkDeviceAttachment`），禁止桥接网卡。
  - 采用通过来宾验收的最低配额。当前 macOS 26.6.2 基线记录的启动要求是 2 个虚拟 CPU、4 GiB 内存。虚拟磁盘上限为 60 GB。
  - 用 Apple 官方 IPSW 建完基线镜像后立即删除 IPSW 安装包；日常只保留一份干净基线（如 `alwaysconnect-base`），测试前通过 `tart clone` 秒级克隆（APFS CoW），结束后用 `tart delete` 清理克隆体。
- **干净基线一次性初始化**：
  1. 在来宾建立专用管理员测试账号（不含任何个人或公司凭据），启用测试所需登录会话。
  2. 通过 Tart 共享目录分设只读输入目录（传入签名构建归档与测试脚本）与独立输出目录（回收脱敏日志与结果 JSON）。
  3. 传入同证书签名的 App 归档，在来宾校验 SHA-256 与代码签名后装入来宾 `/Applications/AlwaysConnect.app`。
  4. 在来宾控制台完成一次后台服务与 `launchd` 兜底任务安装（输入来宾管理员密码），确认：
     - `scripts/alwaysconnect version` 与归档版本一致；
     - `scripts/alwaysconnect status --json` 中 `helper.installed == true` 且 `helper.matches_bundle == true`；
     - 桌面恢复工具就位，来宾基线 HTTPS 可达。
  5. 保持未连接状态、清理临时文件后关机，定格为干净基线。每次测新提交时，从基线克隆并替换来宾里的 App，再核对后台服务匹配情况，必要时在来宾完成更新。

## 三、落地必守的五条防踩坑约束

1. **宿主机防误触硬护栏**
   - `scripts/alwaysconnect` 会优先查找 `/Applications/AlwaysConnect.app`。所有面向来宾的自动化测试脚本在启动最前面必须强制校验虚拟化运行环境（例如同时检查 `sysctl -n kern.hv_vmm_present` 为 `1` 且存在来宾专用标记文件），在宿主机上误执行时立即以退出码 `2` 中止，绝不触碰宿主机正式 App。

2. **彻底避免 `run -> recover` 弹窗卡死**
   - 现有 `alwaysconnect recover` 经 `NetworkReset` / `AdminScript` 弹出 macOS 管理员密码框（无自动超时），而 `alwaysconnect run` 对单次 `recover` 的预算上限为 15 秒。无人值守下触发 `recover` 会导致超时并把 `resettingNetwork` 锁成 `busy`。
   - **分工规则**：
     - **全自动常规用例**：子命令结束前必须自行通过 `disconnect`、`split proxy off`、`drop-protection off` 等无弹窗 CLI 动作恢复直连，随后退出让 `run` 正常完成快照回滚与 `disarm`；
     - **独立兜底故障用例（§89.2）**：故意在封网后强杀 App 和后台服务，由 root `launchd` 兜底任务在截止时间自动执行 `reset-network.sh`，全程不经 `recover` 弹窗；
     - **人工交互用例**：明确需要输来宾密码或目视界面的操作（首次安装/更新后台服务、人工验证一次 `recover` 弹窗、核对面板/设置默认勾选）单独归组，不混入无人值守批处理。

3. **脱离 SSH 前台执行，防断网触发 `SIGHUP`**
   - 来宾测试启用断线保护、关闭局域网直连或修改放行网段时，宿主机到来宾的 SSH 连接可能中断；若通过 SSH 前台运行 `alwaysconnect run`，断链产生的 `SIGHUP` 会被 `run` 捕获并提前终止测试。
   - 因此来宾测试统一通过脱离终端会话的后台 runner（如 `nohup` 或来宾内常驻测试任务）启动，持续把阶段状态、时间戳与心跳写入共享输出目录。宿主机监督脚本只读取共享目录并施加外层总超时：
     - 外层超时应严格大于 `run` 的 `timeout + max-offline` 再加兜底探测裕量；
     - 若超时仍未确认恢复，先记录失败并留存来宾日志/路由/pf 快照，再停机销毁克隆体；**销毁或回退虚拟机只能收尾，不能把原用例记为通过**。

4. **隔离宿主机 NAT 出口干扰与回环地址盲区**
   - **公网基线前置检查**：Tart 默认 NAT 经宿主机现有网络出公网。常规用例在来宾检查 `https://example.org/`，独立兜底和「恢复网络」用例同时检查产品内置的 `https://www.apple.com/`。探测使用正常 TLS 证书校验。基线不通时标记本轮为「环境阻塞」并停止，避免误判网络恢复。
   - **只开代理测试目标不可用 `127.0.0.1` 或同网段地址**：`core/src/reroute.rs`（`decide`）与 `core/src/direct_routes.rs`（`ordinary_unicast`）都会跳过回环地址，且 `pf` 始终放行 `lo0` 与局域网放行网段。验证「只开代理」的 DNS 缓存刷新、合成地址（`198.19.128.0/17`）和旧连接切断（L53–L55）时：
     - 在来宾本地启动轻量可控测试代理（SOCKS5 / HTTP 及受控 Hysteria2 节点）与可控测试 DNS 解析器；
     - 被测目标域名须解析到非回环、非本机直连子网的可达测试地址（或通过受控代理转发至可控服务端），并在对照中保留一条不受规则变化影响的连接。

5. **公开仓库零敏感信息**
   - 来宾内所有配置使用合成数据（服务器示例 `VPN-A`、`VPN-B`，Group `Staff`，合成测试域名、合成规则与合成测试账号）。
   - 所有执行报告、脱敏输出、日志和截图只留在本地 `.local-build/` 或共享输出目录，不纳入 Git 追踪；推送与发版前按 `AGENTS.md` 执行敏感词审查。

## 四、单来宾测试用例清单（对齐 `origin/main` 的 `docs/mac-proof-checklist.md`）

以下编号均以 `origin/main` 当前的 [docs/mac-proof-checklist.md](../docs/mac-proof-checklist.md) 为唯一口径；所有改动网络、DNS 或规则的用例均串行执行。

| 清单编号 | 对应设计 | 执行方式 | 优先级 | 关键操作 | 通过标准与证据 |
| --- | --- | --- | --- | --- | --- |
| `O1`（单来宾子集） | DESIGN §89.1 | 全自动 + 1 次目视面板 | P0 | 在签名 App 与匹配后台服务下运行 `actions --json`、`status --json`、`watch --json`、`wait`、`checkup --json`；验证 App 未启动（退出码 3）、未签名/异名客户端被拒（退出码 4）、`wait` 超时（退出码 5）、退出后套接字清理 | 退出码与 JSON 字段符合契约；只开代理和已断开状态下与面板一致；无敏感原文泄漏。*真实 Cisco/自建态留真机* |
| `O2`（`run` 回滚子集） | DESIGN §89.5 | 全自动 | P0 | 用 `alwaysconnect run` 包住 `config set`，分别覆盖子命令正常退出、返回 23、超时（返回 5）和中断；另测并发 `run` 互斥锁、缺 App 及旧后台服务拒绝启动 | 启动前生成 0600 私有快照并登记兜底，结束精确恢复原值并清理快照；缺恢复能力时子命令未执行。*`drop-test.sh` 依赖真实 Cisco，留真机* |
| `L58` | DESIGN §89.2 | 全自动 | P0 | 开启断线保护，用 `run` 登记短截止时间。用一个没有可信地址缓存的测试端点发起自建连接，核对认证前拦截状态、已装载的 `com.apple/300.AlwaysConnect` 规则和公网 HTTPS 失败，再强制结束 App 与后台服务。另测到期前已连通、主动撤销、重启旧记录作废和卸载清理 | 到期仍断网时，独立 `launchd` 任务探测后运行恢复脚本，恢复 HTTPS、清空项目锚点与路由台账、删除截止记录。已连通或撤销时清除记录。重启后旧记录作废。空闲时任务无进程 |
| `L45`（单来宾配置与 CLI 导入子集） | DESIGN §八十六 | 全自动 + 1 次目视勾选 | P0 | 在同一来宾用两份独立配置（或两个来宾测试账号）完成 `config export` 与 4 种 CLI 导入：① `config import <分享> --json`；② `--replace-dns`；③ `--snapshot`；④ `--snapshot --replace-dns` 互斥；设置页目视核对遇到不同 DNS 时默认不勾选替换 | 默认保留本机 DNS 与内网名单且 `result.tunnel_dns_preserved == true`；`--replace-dns` 替换 DNS 并合并去重规则；`--snapshot` 精确还原原值与顺序；互斥参数返回退出码 2（`usage`）且配置未变。*真实公司网关下发后缀留真机* |
| `L46`（只开代理子集） | DESIGN §八十七 | 全自动 | P0 | 在只开代理模式下，配置可控主备测试 DNS/DoH 解析器，依次触发首选故障切备用、主备均失败、回落生效、首选恢复，以及改规则/开关切换 | `split status` 与面板按当前线路准确显示告警与恢复清除，旧代次告警不残留，回执仅含脱敏字段。*自建隧道线路与严格开销留真机* |
| `L47`（只开代理故障与恢复） | DESIGN §八十八 | 全自动 | P0 | 开启只开代理，分别注入本地代理监听或 Hysteria2 上游故障，观察告警；随后恢复代理并访问命中规则的 HTTPS 目标 | 故障时 `split status` 与面板显示具体原因，恢复后告警清除，命中规则的 HTTPS 经代理成功。*从失败态切真实 VPN 接管由 session harness + 真机覆盖* |
| `L48` | DESIGN §九十 | 全自动 + 界面复核 | P0 | 写入带检查标记的合成账号、地址、域名、规则与证书名；分别在体检前、诊断页手动体检后从面板、设置与 `diag export` 导出 | 体检前显示「导出时未体检」，导出本身不触发体检；手动体检后导出包含已有结果；全部敏感标记与日志原文不出现 |
| `L51` | DESIGN §九十二 | 全自动 | P0 | 关闭 VPN、开启只开代理，运行诊断页与 CLI `checkup --json`；注入一次代理失败后重测 | 本地默认路由、本机 DNS 转发器、代理防火墙锚点与出口闸门判定正确，近期代理失败/拦截分类准确，普通直连网站正常 |
| `L52`（只开代理与可控 DNS/DoH 子集） | DESIGN §九十二 | 全自动 | P0 | 在只开代理与出口保护下配置可控普通 DNS / DoH，依次测首选应答、首选不可达但备用应答、主备均失败；体检期间切换开关/配置 | 首选正常、备选应答标「留意」、主备均失败文案准确；体检期间状态变化清除旧结果。*隧道内公司 DNS 名单实连留真机* |
| `L53`–`L55`（只开代理模式） | DESIGN §九十三 | 全自动 | P0 | 预热长 TTL 系统 DNS 缓存，保持已建立 TCP 与已连接 UDP，以及一条未改路线的对照连接。依次测：`L53` 关代理→缓存真实地址→重开代理；`L54` 编辑代理规则、例外、自定义 DNS；`L55` 已打开连接时新增/修改出口保护规则（核验期间绝不手动清系统缓存） | `dscacheutil` 立即切回合成地址（`198.19.128.0/17`）或新解析结果，短时开关保留合成地址对应域名；受影响旧连接被切断重连并走新路径/新保护规则，未受影响的对照连接持续可用 |
| `L61`（只开代理子集） | DESIGN §94.3–94.4 | 系统授权后自动核验 | P0 | 只开代理时启用出口保护，强制重启后台服务。然后执行「恢复网络」，检查状态后重新启用代理与出口保护 | 新后台进程恢复代理与出口保护，未受影响地址仍可访问。恢复网络后开关与实际状态均暂停，重新启用后受保护地址按原规则处理 |
| `O3` | DESIGN §89.4 | 全自动 + 1 次人工确认 `recover` | P1 | 同时打开面板与设置窗口，经 CLI 切换开关、模式、`config set`、`app quit`；人工确认一次 `recover` 管理员对话框 | 面板、设置页与 CLI 状态一致，`wait` 读到终态，`recover` 后网络恢复直连，退出无残留进程或套接字 |
| `I17` / `I21`（虚拟化子集） | DESIGN §三十一、§36.3 | 人工授权 | P1 | 用异签名/ad-hoc 小程序调用后台服务确认被拒（`refused client`）；使用干净克隆执行一次完整卸载 | 异签名客户端被拒；卸载后 App、后台服务、`launchd` 兜底任务、`control` 目录及系统残留清空，直连恢复 |

## 五、能力边界：留在 Mock / CI / 真机清单的部分

以下内容**不**在单台 macOS 虚拟机里强行模拟，保持透明边界：

| 类别 | 对应清单项 | 不在单 VM 硬做的原因 | 替代与最终验证方式 |
| --- | --- | --- | --- |
| 真实公司 Cisco 登录、手机批准、设备准入 | `H1`–`H8`、`A1`–`A4`、`D7`、`D9`、`L50`、`O1`/`O2` 的 Cisco 部分 | 来宾无公司设备证书与真实手机推送 | 假 Cisco CLI（`scripts/cisco-engine-test.sh`）、`approval-wait-test.sh` + 真机按需抽验 |
| 真实 `utun` 隧道、DTLS、自建连接掉线重连与网关下发后缀 | `I1`–`I16`、`I41`–`I43`、`L44`、`L45`/`L46`/`L52`/`L56` 的隧道部分 | 精简方案不维护 Linux `ocserv` 虚拟机与自签 VPN PKI | Rust 单测、`relay-test.sh`、Linux CI `ocserv` + `gate-harness.sh` + 改动隧道底层时真机抽验 |
| 物理 Wi-Fi 漫游、热点切换、合盖暗唤醒、公司安全组件共存 | `I13`、`D8`、`I35`–`I37`、`I40`、`L33`、`L38`、`L42`、`L56` 换网 | 虚拟网卡无物理 Wi-Fi/合盖硬件与公司网络扩展 | 现有状态机/事件夹具 + 真机清单 |
| 公网 IPv6 防漏 | `I37`/`I39` IPv6 项 | Tart 默认 NAT 无公网 IPv6，`leak_probe` 自动降级为信息项 | 具备公网 IPv6 的家庭网络真机实测 |
| 严格常驻开销基线（`footprint`/CPU/唤醒） | `L49`、`L57`、`O1` 开销对照 | 虚拟化 CPU/内存调度与真机 DESIGN §三十二 基线不可直接换算 | 来宾仅作改前/改后同环境趋势参考；严格基线按隔离 release 基准或真机实测 |
| Intel 架构实机安装与运行 | `N1`–`N6` | Apple Silicon 上的 Tart 仅运行 ARM macOS | GitHub CI `macos-intel` + Intel 真机验收 |

## 六、执行与发版验收口径（0.7.0 及后续版本）

1. **同一提交固定基线**：待发版 PR 全部合入 `main` 后，固定完整 Git SHA 进行一次构建；宿主机模拟、GitHub CI 与单来宾系统测试全部绑定这个 SHA。
2. **合并与发版放行门槛**：
   - 宿主机 `cd core && cargo test` 与 `scripts/local-checks.sh` 全绿；
   - GitHub CI 5 个必需 job 全绿（`scripts/release-ci.py` 校验通过）；
   - 单 macOS 来宾表内全部 **P0 用例**通过，且对应人工确认项留有脱敏记录；
   - 测试归档包含完整内置组件（`openconnect`、`hysteria`、`alwaysconnect-gate`）并通过代码签名校验。
   - 自建连接的两个出口保护组共用 DoH 时，代理配置同步前后都应触发 DoH 建连。Rust 回归检查建连入口，真实连接另核对 DNS 应答和出口核实请求。
3. **证据报告与文档回写**：
   - 报告按条记录：Git SHA、来宾 macOS 版本、执行环境（宿主机 mock / 单来宾实测）、命令、观测时刻、脱敏证据、区分原始失败/重试/环境阻塞；
   - 把已验证结论按真实级别写回 `DESIGN.md` 与 `docs/mac-proof-checklist.md`：单来宾只覆盖子集的条目（如 `L45`/`L46`/`L52`/`L53`–`L55`、`O1`/`O2`）只记录实际测过的范围，未测的真实 Cisco/隧道/真机部分保持未勾选并写明边界，不混标为全项真机通过；
   - 推送与发版前执行公开仓库敏感词审查，测试报告与日志仅留本地 `.local-build/`；双架构打包与回读沿用 `scripts/package-release.sh` 与 `scripts/release-ci.py`。

## 七、后续实施顺序（交接给实现方）

1. **对齐分支与清单编号**：将 `run` 对齐最新 `origin/main` 后合入。确认全部 CLI 改动已合入，包括 `--replace-dns`，并核对 §89.2 的验收编号 L58。完成后开始编写来宾测试套件和搭建环境。
2. **编写极简来宾执行套件**：
   - 来宾测试入口脚本（带虚拟机环境防误触断言 + 后台 runner + 共享目录心跳/报告落盘）；
   - 来宾本地轻量测试代理（SOCKS5/HTTP + 受控 Hysteria2 故障注入）与可控测试 DNS/DoH 夹具；
   - 宿主机编排脚本（构建验签归档 → 克隆基线 → 投递与外层超时监控 → 回收脱敏报告 → 删除克隆机）。
3. **搭建唯一基线并执行首轮验收**：经维护者确认可下载 Tart 与 Apple 官方 macOS IPSW 后，搭建 `alwaysconnect-base` 基线镜像，删除 IPSW，先跑通 `O1`/`O2`/`§89.2` 兜底，再跑完整 P0 矩阵并整理 0.7.0 验收报告。

## 八、执行入口与证据

在待测的 Git 提交运行以下命令。宿主机需要 Apple Silicon、Python 3.11+、Command Line Tools 和 AlwaysConnect 的签名身份。脚本将归档和夹具放在来宾的只读输入目录。

```sh
python3 scripts/vm-tests/host.py stage
python3 scripts/vm-tests/host.py clone-acceptance
```

各组用例依次从 `alwaysconnect-base` 克隆，完成后删除克隆。基线使用专用测试账号、SSH 密钥和 2048×1536 控制台。安装、恢复网络的系统授权和界面用例均从来宾控制台执行。

宿主机上的 0.6.12 曾因 Tart NAT 活动卡在登录前检查。只在实际执行用例时启动虚拟机，构建、等待 CI 和排查报告时停机。真机登录与手机批准的核对见 L60。

用 `--help` 查看单组重跑入口。报告存放在 `.local-build/virtualization/`，标明源码提交、来宾版本和每组结果。来宾侧脚本同时核对虚拟化状态和专用测试账号标记。断网用例在来宾后台执行，从共享目录回收结果，公网基线不可达时记录为环境阻塞。

来宾自身的上游 DNS 夹具由来宾的 launchd 分配专用套接字，实际答复由普通测试用户处理。系统转发仍经真实的物理接口绑定和防火墙规则。公网探测使用来宾能通过 TLS 校验的固定 HTTPS 地址。DoH 使用当前归档生成的测试证书，只在当次克隆信任。宿主机网络、钥匙串和已安装的 App 均无需修改。
