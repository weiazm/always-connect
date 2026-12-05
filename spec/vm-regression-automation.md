# 虚拟机端到端回归提速与一键执行方案

状态：设计方案（待维护者审阅，暂不修改现有实现）。

本文在现有单机 Tart macOS 虚拟机测试体系（[spec/local-automation-test.md](local-automation-test.md)、[spec/vm-tests/README.md](vm-tests/README.md)、[spec/vm-tests/cases.toml](vm-tests/cases.toml) 及 `scripts/vm-tests/`）之上，系统性解决**执行慢、重复开关机、agent 依赖多次工具调用拼步骤、磁盘历史产物缺少回收、用例元信息与代码割裂、以及新功能/存量用例防遗漏不足**六个核心问题，目标是将整套端到端回归升级为**可定时无人值守全量运行、agent 只需触发单条脚本入口即可完成验证并交付结论**的工程化流水线。

---

## 一、目标与不变红线

### 1.1 核心目标

1. **显著提速且减少重复开关机**：通过「每轮临时候选预烘培镜像 + 跨组长寿命槽位复用 + 轻量软重置门禁 + SSH 连接复用与来宾内批处理执行」，把单轮全量回归的虚拟机启停次数从当前 **25–30 次**压降到 **7–10 次**，同时消除 20+ 次高抖动的重复装包与 VNC OCR 系统授权弹窗。
2. **真正的一键回归**：将宿主机无副作用模拟（`host-mock`）、签名候选准备、来宾两槽端到端执行、宿主机网络回执核对、磁盘与历史产物回收、以及最终放行判定收敛到**唯一脚本入口**。无论是人工、本地 agent 还是定时任务，只需触发一条命令，不再靠 agent 逐轮调用工具拼凑流程。
3. **严格的按需生命周期与磁盘闭环**：零常驻运行虚拟机；任何临时镜像、一次性测试克隆和过期中间产物都在结束或中断时自动清理，绝不长期占用宿主机 CPU、内存或磁盘。
4. **可持续沉淀的用例治理体系**：把用例的隔离级别、夹具依赖、超时预算与可执行入口全部声明回 `spec/vm-tests/cases.toml`，在 CI `checks` 中建立「功能登记 × 命令行动作 × 用例表 × 实际代码入口」的双向门禁，并给存量 41 条 `todo` 用例建立只减不增的收口机制。

### 1.2 不变红线（继续严格遵守）

本方案不放宽 `AGENTS.md`、DESIGN §94.9–94.10 与 `spec/local-automation-test.md` 的任何安全边界：

- **宿主机零网络副作用**：绝不在宿主机执行 `sudo`、不触碰宿主机 `/Applications/AlwaysConnect.app`、不改宿主机网络配置。
- **单次外层网络护栏**：宿主机上一切涉及虚拟机的操作必须整段包在单次 `scripts/alwaysconnect run --require-host-network-restore` 中；退出码 `6`（宿主机存在网络残留）或 `7`（缺回执或指纹不匹配）必须立即中止并上报告警，**绝不静默忽略或自动重跑**。
- **资源配额硬上限**：Apple Silicon 上最多并行 **2 台** ARM macOS 来宾，单台维持 **2 核 CPU / 4 GiB 内存 / 60 GB 磁盘上限**，使用 Tart 默认 NAT，宿主机保留唯一一份干净基线 `alwaysconnect-base`。
- **能力边界诚实透明**：真实公司 Cisco 登录、手机上确认登录、真实 `utun`/DTLS 隧道、物理换网、合盖睡眠、公网 IPv6、严格常驻开销基线及 Intel 真机仍归 `real-mac` 真机清单，不在来宾里伪造结果。
- **公开仓库零敏感信息**：全套用例、夹具、脚本与报告仅使用合成域名（`.example`/`.test`）、文档网段（RFC 5737：`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`）及示例名称（`VPN-A`、`VPN-B`、`Staff`），报告与日志仅留本地 `.local-build/`。

---

## 二、现状盘点与瓶颈诊断（基于 `origin/main` 代码实查）

### 2.1 现有底座的可复用成果

当前 `origin/main` 已建成一套相当扎实的底座，本方案直接吸收其有效设计：

- **用例盘点清晰**：`spec/vm-tests/cases.toml` 已登记 **240 条**用例，覆盖全部 28 项产品功能 + 2 项安全扩展功能与 38 个命令行动作：
  - `host`（8 条，6 P0 / 2 P1）：宿主机前后基线、网络回执、克隆回收与防误触（全部已接入 `batch`）。
  - `vm` + `vm-approx`（180 条，69 P0 / 83 P1 / 28 P2）：**139 条已接入 `batch`（含全部 69 条 P0）**，41 条为 `todo`（32 P1 + 9 P2）。
  - `mock`（26 条，20 P0 / 6 P1）：宿主机无副作用单测与模拟脚本。
  - `real`（26 条，7 P0 / 16 P1 / 3 P2）：真机清单项。
- **核心护栏完备**：`batch.py` 已实现两槽锁（`automation.slot-1/2.lock`）、外层 `run --require-host-network-restore` 包装与回执校验、`HOST-01..08` 自动记录、`stage --reuse-app` 复用未变更的签名 App，以及每台克隆结束/中断后的 `tart delete` 回收。
- **无人值守雏形已落地**：PR #91 已在 `host.py` / `regression.py` 中增加了 `regress --all|--resume|--rerun-failed --slots 2 --background` 与 `regression.json`/`regression.md` 输出。

### 2.2 六大真实瓶颈与短板

对照代码实查，当前实现距离「高速、稳定、可定时全量跑、可持续维护」存在六处结构性瓶颈：

| 编号 | 瓶颈现象 | 代码实证（`origin/main`） | 实际影响 |
| --- | --- | --- | --- |
| **B1** | **「功能分组 = VM 克隆」导致重复开关机爆炸** | `cases.toml` 有 18 个 VM 组；`host.py` 的 `run_group()` 按组起克隆，遇到 `ISOLATED_CASES`（7 条）或 `stop_clone=True`（如 `GRAPHICAL_UPDATE_CASES` 3 条、`UNI-02`/`UNI-03` 等）还会继续拆克隆 | 一轮全量（仅 139 条已接入项）就要启停 **~25–30 台**克隆；补齐 41 条 `todo` 后可达 30–40 次。其中 9 个常规组（102 条用例）彼此完全不破坏系统，却反复开关机 9+ 次 |
| **B2** | **每台克隆重复做冷装包 + VNC OCR 审批** | `clone_test()` 每次从旧的 `alwaysconnect-base` 启动后，均串行执行 `guest.login()`（OCR 登录）→ `install()`（解压验签 App + **VNC OCR 填密码装后台服务**）→ `trust_fixture_certificate()`（**再一次 VNC OCR 填密码**）→ `hysteria_vault()`（**再一次 OCR 点 Always Allow**） | 单台来宾光准备就绪就要 **90–150 秒**，且 VNC 帧缓冲与 Vision OCR 是无人值守环境下最主要的偶发超时/抖动源 |
| **B3** | **通道与执行器碎片化** | `Guest.ssh_args()` 每次命令新建冷 SSH 连接（无 `ControlMaster`）；`run_case()` 对所有不断网常规用例也逐条 `launch_detached` + 起 2 秒心跳子循环 + 重载数千行 Ruby 代码 + 宿主机 0.5 秒轮询 `exit-code` | 上百次 SSH 握手 + 上百次 Ruby 冷加载与轮询，在非断网用例上额外消耗数分钟纯框架开销 |
| **B4** | **现有 `regress` 缺少完整闭环与细粒度控制** | ① 未纳入 26 条 `host-mock`；② `regression.checkpoint()` 仅在**整组完成**后落盘（`batch.py:509–514`），长组跑一半中断必须整组重跑；③ `unattended` 模式下 `smoke` 失败仍继续跑完全部 17 组（`batch.py:524`）；④ 固定 `BATCH_TIMEOUT=21600`，缺 `--tier`/`status`/`stop`；⑤ `.local-build/virtualization/input/` 与 `runs/` 只增不删，缺乏历史产物滚动清理 | Agent 仍要手工分跑 `cargo test`、`local-checks.sh` 和 `host.py regress`；中断续跑浪费大；冒烟挂了白耗电；长期定时跑会悄悄把宿主机磁盘写满 |
| **B5** | **调度元信息硬编码在 2006 行 `host.py` 中** | `HYSTERIA_VAULT_CASES`、`GUI_KEYCHAIN_CASES`、`ISOLATED_CASES`、`GRAPHICAL_UPDATE_CASES`、`fault_case_ids`、`direct_origin` 列表、`prepare_idle_checkup` 列表均以硬编码集合散落在 `host.py` 的 6+ 处 `if/else` 分支中 | 违背 `cases.toml` 作为唯一来源的原则；每补一个新用例要改多处全局集合，极易漏配夹具或误入共享克隆导致隐性串台 |
| **B6** | **防遗漏门禁存在关键盲区** | `test-cases-check.py` 只检查 `[harness]` 名是否作为字面量出现在 `host.py`，**不验证每条 `batch` 用例在 Ruby/Python 中是否真有实现**；允许新功能用例长期挂 `todo`；41 条存量 `todo` 无棘轮限制；9 个历史 `clone-*` harness 零用例引用仍滞留 | 可能出现「表里写着 `batch` 实则跑出 `not-run`」或「新功能挂一个 `todo` 绕过 CI」的假覆盖 |

---

## 三、自动化脚本提速与一键执行架构

### 3.1 总体流水线与唯一总入口

用统一入口覆盖从构建、宿主机模拟到双槽虚拟机回归与收尾核对的全流程（可由现有 `scripts/vm-tests/host.py regress` 演进，对外提供语义清晰的子命令）：

```mermaid
flowchart TD
    Trigger["触发方：定时任务 / Agent / 维护者 — 单条命令 regress run --tier full"] --> Guard["Stage 0a：前置门控与去重（锁/电量/磁盘/SHA去重/清残留）"]
    Guard --> StageBuild["Stage 0b：签名候选准备（stage --reuse-app + 验签与内置组件检查）"]
    StageBuild --> HostMock["Stage 0c：宿主机无副作用模拟 host-mock（cargo test + local-checks）"]
    StageBuild --> WrapRun["进入唯一外层护栏：alwaysconnect run --require-host-network-restore"]
    HostMock --> Gate0{"host-mock 是否通过？"}
    Gate0 -->|失败且开启熔断| Abort0["直接出报告，零开机退出"]
    Gate0 -->|通过| Prep["Stage 1：候选预烘培（1 台来宾，装 App + 审后台服务 + 装 faults.rb -> 关机定格 cand）"]
    WrapRun --> Prep
    Prep --> Smoke["Stage 2：冒烟门控（1 槽，从 cand 克隆执行 smoke 13 条）"]
    Smoke --> Gate1{"smoke 是否全过？"}
    Gate1 -->|失败且未指定继续| Teardown["Stage 5：回收全部克隆与 cand 镜像，退出 run 核对宿主机网络回执（禁忽略 6/7）"]
    Gate1 -->|通过| Wave2["Stage 3：两槽并发调度（复用槽位跑 shared 桶 + LPT 并发跑 fresh-clone/fresh-base）"]
    Wave2 --> Wave3["Stage 4：尾置组 service-security（卸载与初装类显式走纯净 alwaysconnect-base）"]
    Wave3 --> Teardown
    Teardown --> Report["产出 summary.json / regression.json / regression.md 并滚动清理过期历史产物"]
```

> **并行优化细节**：`Stage 0c`（`host-mock`）完全不碰宿主机网络也不启动虚拟机，可以与 `Stage 0b` 复用构建产物并在进入 `alwaysconnect run` 之前跑完（或在 `--skip-mock` 时跳过）。这样如果 Rust 单测或本机模拟已经挂了，连 1 台虚拟机都不用开，2–3 分钟内直接失败返回。

### 3.2 提速核心一：每轮临时候选预烘培镜像（Ephemeral Prepared Candidate Image）

这是**降耗时与去抖动的最大杠杆**，直接解决 B2：

1. **原理**：
   - 每轮回归开始时，只启动 **1 台**短命预热来宾：从纯净 `alwaysconnect-base` APFS CoW 克隆为 `alwaysconnect-cand-<sha8>-<nonce>`。
   - 在这 1 台来宾里**一次性完成**所有高频重复初始化：
     - 安装并校验候选 `AlwaysConnect.app`（`ditto` + `codesign --verify --deep --strict`）；
     - 完成唯一一次后台服务更新/安装与 VNC OCR 管理员密码确认，核验 `helper.matches_bundle == true` 与 `launchd` 运行态；
     - 将经 SHA-256 校验的只读 `faults.rb` 与受限 `sudoers` 规则安装到 `/private/var/root/alwaysconnect-vm-tests/`；
     - 确认 App 干净退出（未连接、`pf` 锚点空、无兜底文件、无多余偏好）后正常 `shutdown -h now`，定格为本轮候选镜像。
2. **磁盘占用与按需清理保证**：
   - 因为基于 `alwaysconnect-base` 做 APFS CoW 克隆，`alwaysconnect-cand-*` **仅占增量写入块（约 100–300 MB）**，不会额外复制一份 28 GB 镜像。
   - 该镜像严格绑定当次回归生命周期：无论本轮成功、失败、超时还是被 `SIGINT`/`SIGTERM` 中断，外层 `finally` 都会在回收测试克隆后**立即 `tart delete` 销毁 `alwaysconnect-cand-*`**。宿主机平时仍只保留唯一一份 `alwaysconnect-base`。
   - 例外场景（单轮 `--resume` 断点续跑）：只有在用户明确传入 `--keep-cand-on-interrupt` 时才允许保留；默认一律销毁，`--resume` 若未找到对应 `cand` 则自动重建一次（约 90s），宁可多花 90 秒也绝不违反「用完即清」硬约束。
3. **语义零污染边界（哪些用例绝不能用 `cand`）**：
   - 以下用例显式声明 `isolation = "fresh-base"`，强制直接从纯净 `alwaysconnect-base` 克隆，确保验证的仍是未经预热的真实初始态：
     - `SVC-02`（换新版 App 后自动更新后台服务）、`SVC-04`（受限安装目录权限）、`SVC-07`（代理与出口保护运行时更新后台服务）；
     - `UPD-03`（从上一正式版升级到候选版）；
     - `UNI-01` / `UNI-02` / `UNI-03`（完整卸载与卸载后重装）；
     - 任何要求「系统根证书尚未信任测试证书」的安全校验用例（因此测试 TLS 证书**不**烘进通用 `cand`，改为只在需要证书的复用桶启动时信任 1 次，或按 `fixture_profile` 独立信任）。
4. **基线镜像顺手优化（一次改造，永久受益）**：
   - 在维护者确认下，为 `alwaysconnect-base` 的专用测试账号 `vmtest` 开启 macOS 自动登录（仅测试账号、仅 NAT 离线克隆），可直接省去每台克隆启动后 10–20 秒的 `guest.login()` VNC OCR 交互，进一步消除开机阶段抖动。

### 3.3 提速核心二：解耦「功能分组」与「VM 隔离域」——跨组复用槽位来宾

直接解决 B1 与维护者关切的「不是每个 case 都开关虚拟机一遍吧」：

- **现状问题**：`cases.toml` 里的 `group` 同时承担了「按功能归类」和「每组起一台新克隆」两重职责，导致 `cli-run`、`proxy`、`hysteria`、`dns`、`egress`、`reroute`、`residue`、`sharing-diag` 等完全互不破坏系统的组，白白启停了 9+ 台虚拟机。
- **新模型**：保留 `group` 作为人类阅读与按模块筛选的维度；引入用例级 **`isolation`（隔离级别）** 与 **`requires`（夹具组合）** 作为调度器分配虚拟机的唯一依据：

| 隔离级别（`isolation`） | 克隆来源 | 运行模式 | 适用场景示例 |
| --- | --- | --- | --- |
| `shared`（默认） | `cand` | **同槽位来宾跨组连续复用**，用例间执行轻量软重置门禁（Soft Reset Gate） | `smoke`（除需重装项）、`cli-run`、`proxy`、`dns`、`egress`、`reroute`、`hysteria`、`sharing-diag`、`residue` 等 ~110 条用例 |
| `relaunch` | `cand` | 可复用同一台来宾，但在用例前后重置测试偏好并 `reopen` App（无需重启整机） | `GEO-01`、`GEO-02`、`UPD-01`、`UI` 普通一致性检查等改过私有启动参数/界面状态的用例 |
| `fresh-clone` | `cand` | 独立克隆启动，跑完当组/当条立即销毁 | `fallback`（强杀 App+Helper）、`reboot`（整机重启）、`protection`/`network-faults`（高危断网/改网卡）、`system-edge`（`disk-fill`/`clock-jump`）、`DIAG-11` |
| `fresh-base` | `alwaysconnect-base` | 从纯净基线克隆启动，跑完立即销毁 | `SVC-02`、`SVC-04`、`SVC-07`、`UPD-03`、`UNI-01/02/03`、`SEC-02/03`（新增系统用户/升级/卸载） |

#### 跨组复用如何保证「零串台、零污染」：标准软重置门禁（Soft Reset Gate）

在复用槽位上，**每一条 `shared` 用例结束后、下一条开始前**，来宾内执行器必须自动跑一次 ~0.5–1 秒的轻重置门禁：

1. **状态归零**：确认外层 `alwaysconnect run` 已回滚配置快照（或主动执行无弹窗清理：`disconnect`、`split proxy off`、`egress off`、`drop-protection off`），清理本用例临时文件和受控夹具状态（例如 DNS 故障开关复位为正常）。
2. **七项不变量核对**：
   - `connection.state == "disconnected"`；
   - `split.proxy_running == false` 且 `egress.active == false`；
   - `pf` 锚点 `com.apple/300.AlwaysConnect` 与 `com.apple/301.AlwaysConnectProxy` 规则为空；
   - 兜底目录不存在残留 `deadline.json`；
   - `App` 控制套接字响应正常且 `helper.matches_bundle == true`；
   - 未留存多余的测试路由或临时 `lo0`/`en0` 别名；
   - 来宾公网 HTTPS 基线可达。
3. **污染即淘汰（Taint & Retire）**：
   - 只要任一条用例失败且不变量门禁未通过，或者用例返回 `stop_clone = true` / `blocked` / `inject-failed`，调度器**绝不强行修复复用**，而是立即将该槽位来宾标为 `tainted`、收集脱敏日志后停机销毁，在该槽位自动从 `cand` 克隆一台新机（约 25s）继续队列，并把失败用例单独记入「干净新克隆复跑队列（最多 1 次）」。

#### 按夹具兼容性合桶（Fixture Bucketing）

为了避免同一台复用克隆里反复装卸系统级夹具（如信任 TLS 证书或添加 Hysteria 钥匙串项），调度器自动把 `shared` 用例按 `requires` 归入少量**复用桶（Reuse Buckets）**，分配给 2 个槽位并发消费：

- **桶 A（基础 DNS + 系统控制桶）**：仅需 `test_dns`（无需信任测试根证书、无需 Hysteria 钥匙串）——承接 `cli-run`、`sharing-diag`、`residue` 等约 42 条用例，**1 台来宾一口气跑完**。
- **桶 B（代理 + DNS/DoH + 出口保护 + 立即生效桶）**：需 `test_dns` + 一次 `trust_fixture_certificate` + 按需 `hysteria_vault`——承接 `proxy`、`dns`、`egress`、`reroute`、`hysteria` 等约 55 条用例，**1 台来宾一口气跑完**（若拆成 2 个均衡子桶，可由 Slot 1 / Slot 2 并行平分）。
- **桶 C（控制台 UI 桶）**：需图形界面稳定窗口状态——把适合同机连续跑的 UI 项合并，`DIAG-11` 等改全局权限/隐私标记的项独立 `fresh-clone`。

### 3.4 提速核心三：通道与来宾执行器优化

直接解决 B3：

1. **SSH ControlMaster 持久化复用**：
   - `Guest` 连接成功后在 `WORK/runs/<clone>/ssh.sock`（权限 `0600`）建立单条 `ControlMaster=auto` + `ControlPersist=yes` 连接，同机后续上百次 `call()`/`root()` 直接复用信道，消除重复 TCP + SSH 密钥握手。
   - 在 `cuts_network = true` 用例执行前主动关闭或容忍控制连接断链，断网恢复后自动探活重建，避免僵尸套接字卡住。
2. **双模执行器（In-Guest Batch Worker vs Detached Runner）**：
   - **高速批处理模式**（`cuts_network = false` 且无宿主机 VNC/root 协同）：宿主机一次写入计划文件 `plan.json` 到共享输入/运行目录，在来宾内启动**单个常驻 Ruby worker 进程**，一次性加载 `guest.rb` 与全部 `cases_*.rb`，按序逐条执行用例 + 软重置门禁；每条完成立刻原子写入 `<case_id>/result.json` 并向 `events.jsonl` 追加一行 JSON 事件。宿主机增量读取 `events.jsonl` 实时更新总进度。
   - **断网/协同安全模式**（`cuts_network = true` 或需要宿主机协同如 `fallback`/`protection`/`reboot`/VNC 弹窗）：继续严格走现有 `launch_detached` + 心跳机制，确保 SSH 断链产生 `SIGHUP` 时绝不中断来宾测试。

### 3.5 量化提速预估（基于现有代码路径的结构化估算，待实测校准）

> 验证级别说明：以下为基于现有 `host.py`/`batch.py` 代码执行路径的结构化估算，**不是**实测结论；落地后须在真实宿主机上对同一提交做改前/改后同口径计时并回写 `DESIGN.md`。

| 维度 | 现状（`origin/main` 139 条已接入） | 优化后（同等 139 条） | 补齐 180 条全量后预估 |
| --- | --- | --- | --- |
| 虚拟机克隆启停次数 | ~25–30 次（18 组 + 7 孤立项 + 拆机） | **~8–10 次**（1 预烘培 + 1 冒烟 + 2 复用桶 + 4–6 隔离组） | **~11–14 次** |
| VNC OCR 管理员弹窗审批 | ~30–45 次（每克隆装包 + 证书 + 钥匙串） | **~5–8 次**（1 次预烘培 + 少量 `fresh-base`/UI 组） | **~8–12 次** |
| 单克隆就绪耗时 | ~90–150 秒（冷启 + OCR 登录 + 装包 + OCR 审后台） | **~20–35 秒**（`cand` CoW 克隆直启即用） | **~20–35 秒** |
| 2 槽全量纯 VM 生命周期开销 | ~25–40 分钟（不含用例执行） | **~4–6 分钟**（降幅约 **75–85%**） | **~6–9 分钟** |
| 整轮端到端墙钟时间（2 槽） | ~55–90 分钟（且未含 `host-mock`） | **~18–30 分钟**（含 `host-mock` 与核对） | **~25–40 分钟** |

### 3.6 并发调度、断点续跑与失败策略

1. **四波次排程与 LPT 负载均衡**：
   - **Wave 0（无 VM）**：`HOST-01` 前置检查 + `host-mock`（26 条宿主机模拟检查）。
   - **Wave 1（1 槽独占）**：预烘培 `cand` + `smoke` 组（13 条）。**默认开启冒烟熔断**：`smoke` 任一 P0 失败直接跳过 Wave 2/3 并进入收尾回收，避免坏包空烧几十分钟；排查时可用 `--continue-on-smoke-fail` 显式放开。
   - **Wave 2（2 槽并行，LPT 排程）**：将所有工作单元（复用桶 + 独立隔离组）按**预计耗时（用例 `timeout_sec` 或历史实际耗时加权）降序排列（Longest Processing Time first）**，谁先空槽谁领下一个最重任务，消除末尾单槽长尾空等。
   - **Wave 3（1 槽尾置）**：`service-security` 等卸载/跨版升级组（`fresh-base`）。
2. **用例级实时断点续跑（升级现有组级 checkpoint）**：
   - 宿主机消费 `events.jsonl` 后，**每完成 1 条用例**即原子更新 `regression.json`、`summary.json` 和 `regression.md`（原 `batch.py` 需等整组 20 条全部跑完才写一次）。
   - 支持 4 种常用运行模式：
     - `regress run --tier smoke|p0|full`（默认 `full`，日常快速回归用 `p0`，提交前秒验用 `smoke`）；
     - `regress run --groups <g...>` / `--features <f...>`（定向回归）；
     - `regress resume`（绑定同一 `sha + candidate`，精准跳过已落盘 `pass` 用例，从中断的那一条继续）；
     - `regress rerun-failed`（只重跑 `fail`/`flaky`/`inject-failed`/`blocked` 项；支持修复 bug 切到新 `sha` 后直接复测，并在报告中逐条记录实际验证通过的 `sha`）。
3. **动态超时与早停保护**：
   - 外层 `alwaysconnect run --timeout <T>` 不再硬编码 `21600`，而是由调度器根据本次入选用例的 `sum(timeout_sec) / slots + 克隆预热裕量` 自动计算（封顶 `21600`，下限 `900`）。
   - **环境阻塞早停**：若连续 2 个独立克隆在公网 HTTPS 预检阶段均报 `blocked`，自动中止队列并记 `env_blocked`，不反复开机重试。
   - **失败复跑口径**：仅产品断言 `fail` 自动在全新克隆里复跑 **1 次**；若复跑通过记为 `flaky`（保留两次完整证据），**P0 项为 `flaky` 时放行判定仍为不通过**；`inject-failed` 与 `blocked` 单独归类，不冒充产品缺陷也不冒充通过。

### 3.7 虚拟机生命周期、磁盘回收与宿主机安全

1. **命名与三层回收**：
   - 所有临时对象严格限定在专用 Tart 存储（`TART_HOME=.local-build/virtualization/store`）并带固定前缀：
     - `alwaysconnect-cand-<sha8>-<nonce>`（临时候选预烘培镜像）
     - `alwaysconnect-test-<slot>-<nonce>`（一次性执行克隆）
   - **第一层（单机退出）**：每个 `clone_test` 的 `finally` 立即 `tart stop`（超时则 `SIGTERM`→`SIGKILL`）并 `tart delete`。
   - **第二层（批次/信号收尾）**：外层监管捕获 `SIGINT`/`SIGTERM`/`SIGHUP`，按进程组优雅中止来宾，回收全部 `alwaysconnect-test-*` 与 `alwaysconnect-cand-*`，退出 `alwaysconnect run` 完成宿主机网络回执核对。
   - **第三层（预检与手动兜底）**：下次启动前预检以及独立命令 `regress cleanup` 统一扫描并清理任何已停机的临时克隆/临时候选镜像，始终保护 `alwaysconnect-base` 与验收证据不被误删。
2. **`.local-build/virtualization/` 历史产物滚动回收（补齐现网缺口）**：
   - 现有 `host.py` 每次都会在 `input/` 与 `runs/` 新增子目录但从不清理。新方案在每次成功收尾和 `cleanup` 时按策略自动裁剪（可配环境变量/参数）：
     - `input/`：保留当前有效候选 + 最近 **3** 份历史归档；
     - `runs/`：保留最近 **10** 轮的证据目录（失败/阻塞轮次优先保留，纯通过的历史详细日志与截图按轮次滚动清理）；
     - 报告 JSON/MD：保留最近 **30** 份摘要。
   - 收尾报告继续强制输出：`可用空间`、`基线分配块占用`、`测试盘与 cand 占用（应为 0）`、`残留克隆数（应为 0）`、`本轮清理的过期历史目录体积`。
3. **宿主机网络异常熔断（退出码 6/7）**：
   - 若某轮外层 `alwaysconnect run` 返回 `6`（网络残留）或 `7`（缺回执/指纹不匹配），脚本立即写入本地标记 `.local-build/virtualization/host-network-incident.json` 并以对应退出码退出。
   - 后续定时任务看到该标记存在时**自动拒绝启动并报错退出**，直到维护者排查清理并执行 `regress cleanup --ack-host-incident` 后才恢复自动调度，避免宿主机在异常网络态下反复启 VM 滚雪球。

### 3.8 `host.py` 模块化拆分规划

为了告别当前 2006 行单文件大杂烩（B5），建议在实施阶段将 `scripts/vm-tests/` 重构为职责单一的内部包（对外仍保留 `scripts/vm-tests/host.py` 兼容入口）：

```text
scripts/vm-tests/
  host.py                  # 薄 CLI 入口（兼容旧命令，委派给 runner/）
  runner/
    cli.py                 # 参数解析、regress run/resume/rerun-failed/status/stop/cleanup
    catalogue.py           # 读取 cases.toml（schema v2）、校验、按 tier/group/feature 过滤
    guard.py               # 前置门控、单实例锁与僵尸锁检测、alwaysconnect run 包装与回执校验
    pool.py                # cand 预烘培、APFS 克隆生命周期、taint & retire、磁盘滚动清理
    scheduler.py           # 波次门控、夹具分桶、LPT 两槽并发调度、失败复跑
    guest_session.py       # SSH ControlMaster、VNC Console/OCR、detached 启动与 events.jsonl 消费
    fixtures.py            # 声明式夹具注册表（按用例 requires 自动装配/回收）
    reporting.py           # 用例级 checkpoint、summary.json / regression.json / regression.md 生成
    host_cases/            # 仅存放需要宿主机 VNC/root 协同的少量用例（lifecycle / protection / ui / sharing）
  guest/                   # 来宾侧 Ruby 执行器（批处理 worker + 软重置门禁 + faults.rb + fixtures.rb + cases_*.rb）
```

---

## 四、产出格式、Agent 一键触发与定时全量回归

### 4.1 三层报告契约与退出码

每次回归在 `.local-build/virtualization/` 下同步原子刷新三份文件（权限 `0600`，全部脱敏，禁止包含宿主机用户名、绝对家目录路径或真实凭据）：

1. **`summary.json`（极简机器摘要，< 2 KB，专为 Agent 与定时通知设计）**：
   ```json
   {
     "schema": 2,
     "run_id": "20261205T023000Z-408ef6d",
     "sha": "408ef6d...",
     "tier": "full",
     "phase": "finished",
     "gate_verdict": "fail",
     "duration_sec": 1420,
     "clones_used": 9,
     "counts": {
       "host_mock": {"pass": 26, "fail": 0},
       "vm_p0": {"pass": 69, "fail": 0, "flaky": 0, "blocked": 0, "todo": 0},
       "vm_p1": {"pass": 78, "fail": 1, "flaky": 1, "blocked": 0, "todo": 3},
       "vm_p2": {"pass": 24, "fail": 0, "flaky": 0, "blocked": 0, "todo": 4},
       "host_safety": {"pass": 7, "fail": 0},
       "real_mac_pending": 26
     },
     "failures": [
       {
         "id": "EGR-12",
         "priority": "P1",
         "status": "fail",
         "notes": "后台服务重启后出口保护状态未在 25s 内恢复",
         "evidence": "runs/alwaysconnect-test-1-a1b2c3/output/EGR-12/result.json",
         "rerun_cmd": "python3 scripts/vm-tests/host.py batch --case EGR-12"
       }
     ],
     "host_network_receipt": "verified_clean",
     "disk_after_gib": {"available": 142.3, "base": 28.4, "test_residue": 0.0, "leftover_clones": 0}
   }
   ```
2. **`regression.json`（全量权威状态）**：包含每条用例的状态、实际验证提交 SHA、执行模式（复用/独立克隆）、耗时、每次尝试的 `observed` 与证据路径、槽位并发采样、宿主机基线/收尾快照与断点续跑游标。
3. **`regression.md`（人可读一屏报告）**：首屏 5 行直接给出「放行结论、提交号与耗时、各层通过率、失败清单及一键复测命令、磁盘与宿主机网络回执、真机边界提示」，方便维护者 10 秒扫完。

#### 统一退出码契约

| 退出码 | 含义 | Agent / 定时任务动作 |
| --- | --- | --- |
| `0` | 全部选定项通过（满足当前 tier 放行门槛）且宿主机回执干净 | 记录通过，无需人工介入 |
| `1` | 存在产品断言 `fail` 或 P0 `flaky`（宿主机现场已安全清理） | 读 `summary.json` 失败项与证据，进入定位或通知维护者 |
| `2` | 参数错误、用例表校验失败或工作区脏 | 修正调用参数或提交工作区 |
| `3` | 前置门控跳过/环境阻塞（磁盘不足、电量低、公网不通、SHA 未变） | 记为本轮跳过/阻塞，不误报产品缺陷 |
| `4` | 已有回归实例正在运行（锁冲突） | 查看 `regress status --json`，不叠加启动 |
| `6` | **宿主机存在虚拟机网络残留** | **最高级告警，写 incident 锁并通知维护者，禁止自动重试** |
| `7` | **宿主机网络回执缺失或指纹不一致** | **最高级告警，写 incident 锁并通知维护者，禁止自动重试** |

### 4.2 Agent 一键触发协议

彻底告别「agent 反复 tool call 拼步骤」的工作方式：

- **前台同步触发（短回归，如 `--tier smoke` 或 `--case`）**：
  ```bash
  python3 scripts/vm-tests/host.py regress run --tier p0
  ```
- **后台异步触发（长回归，如 `--tier full`）**：
  ```bash
  python3 scripts/vm-tests/host.py regress run --tier full --background
  # 查询进度（随时零副作用）
  python3 scripts/vm-tests/host.py regress status --json
  # 优雅中止（安全停机、回收克隆并退出外层 run）
  python3 scripts/vm-tests/host.py regress stop
  ```
- **Agent 唯一职责**：触发上述单条命令 → 结束后只读 `summary.json`（必要时再按 `evidence` 路径读失败用例的 `result.json`）→ 向维护者汇总结果或基于 `rerun_cmd` 精准复现修复。**Agent 不再直接调 `tart`、不手工拼 SSH/Ruby 命令、不手工拼接多份报告。**

### 4.3 定时全量回归接入设计

因为宿主机是维护者日常使用的主力 Mac，定时全量回归必须做到**零打扰、防冲突、去重跑、有通知**：

1. **定时前置守卫（`--scheduled` 模式自动启用）**：
   - **SHA 去重（`--skip-if-unchanged`）**：记录上次全量通过的 `origin/main` SHA；定时触发时仅对最新干净 `main` 提交对比，若无新提交则零开机以退出码 `3`（`unchanged_sha`）退出。
   - **干净源码隔离**：定时脚本只从干净的只读检查或独立回归工作树读取目标提交，绝不干扰维护者正在开发中的工作分支；若目标目录有未提交改动则跳过并记录原因。
   - **宿主机状态保护**：
     - 电源检查（`pmset -g batt`）：默认仅在**接通交流电源**或电量 ≥ 50% 时启动；
     - 磁盘检查：可用空间 ≥ 60 GiB 且无 `host-network-incident.json` 熔断标记；
     - 无冲突活动：无运行中的 `tart run`、无 `bridge100+`、无其他正在执行的 `alwaysconnect run`；
     - **宿主机 VPN 活跃态策略**（见第七节待拍板项）：默认检测 `alwaysconnect --json status`，若宿主机正连着真实 VPN（`connection.state != "disconnected"`），建议延迟/跳过，避免 Tart NAT 期间短暂干扰宿主机工作会话。
2. **两种定时触发接入方式（共用同一套脚本入口）**：
   - **方式 A：外部本地编排器/Agent 定时任务（推荐）**：在夜间窗口（如每日 `02:30`）定时唤醒只负责触发的轻量任务，执行 `python3 scripts/vm-tests/host.py regress run --tier full --scheduled`；结束后直接读取 `summary.json` / `regression.md`，**全绿静默记账或一行报平安，有失败/阻塞/退出码 6–7 则立即推送摘要给维护者**。
   - **方式 B：macOS 原生 `launchd` LaunchAgent（备选/补充）**：仓库提供模板脚本与 `com.alwaysconnect.vm-regression.plist.example`（不自动安装、不进产品包、经维护者显式启用），在固定时间窗口执行同一命令，日志轮转写入 `.local-build/virtualization/scheduled.log`，需要时由维护者或 agent 查看最新 `regression.md`。

---

## 五、用例沉淀体系与防遗漏门禁

### 5.1 `spec/vm-tests/cases.toml` Schema v2 声明式契约

将目前散落在 `host.py` 里的 6+ 处硬编码白名单全部收口到 `cases.toml`，让 `cases.toml` 成为**文档、调度器与 CI 门禁三方共用的唯一事实来源（SSOT）**：

```toml
schema = 2

# 1. 声明标准夹具清单（替代 host.py 中的硬编码 if/else）
[fixtures]
dns = "来宾确定性物理 DNS 夹具（test_dns）"
product_probe = "同时固定 www.apple.com 探测地址（兜底/恢复类）"
tls_cert = "在当前克隆系统钥匙串信任本次测试根证书"
hysteria_vault = "向测试钥匙串写入合成 Hysteria2 凭据"
hysteria_rejections = "额外写入错密码与错指纹测试路由"
direct_origin = "在 lo0 绑定 203.0.113.31:443 本地可控源站"
direct_origin_udp = "在 203.0.113.31:443 额外监听 UDP 计数"
fault_worker = "需要 root 私有的 faults.rb 注入执行器"
console = "需要 VNC 图形控制台与 OCR 交互"
local_net_perm = "预授权 macOS 本地网络弹窗（空闲体检）"

# 2. 用例声明示例（新增 5 个可选/必填调度字段）
[[case]]
id = "PRX-01"
feature = "split-proxy"
type = "functional"
priority = "P0"
method = "vm"
group = "proxy"
isolation = "shared"                     # shared | relaunch | fresh-clone | fresh-base
cuts_network = false                     # false -> 来宾内高速批处理；true -> detached + 心跳
requires = ["dns", "tls_cert", "direct_origin"]
entry = "ruby:cases_proxy:case_prx_01"   # 显式绑定可执行入口符号，或 "todo"
timeout_sec = 90                         # 单条超时预算（秒）
title = "命中 SOCKS5 规则的 HTTPS 经代理成功，直连目标不走代理"
actions = ["split.proxy.set", "split.status"]
steps = ["..."]
expect = ["..."]
refs = ["DESIGN §六十九", "L18"]
```

**Schema v2 带来的三个直接收益**：
1. **消灭硬编码**：`host.py` 不再维护 `ISOLATED_CASES`、`HYSTERIA_VAULT_CASES`、`fault_case_ids` 等 6 个手工集合；调度器读取 `isolation`、`requires`、`cuts_network`、`timeout_sec` 自动分桶、自动装配夹具、自动计算超时。
2. **清理历史包袱**：删除 `[harness]` 中已零引用的 9 个旧 `clone-*` 入口及 `host.py` 对应 `CLONE_CASES` 遗留分支，保持唯一执行口径。
3. **支持 CI 静态双向校验**：`entry` 直接精确到文件与函数名（`ruby:<file>:<fn>`、`py:<module>:<fn>`、`mock:<cmd>`），CI 几毫秒内就能验证实现真实存在。

### 5.2 用例编写与落位规范

新增或补齐用例时遵循固定决策树：

1. **选落位（Method）**：
   - 纯状态机、规则匹配、协议编解码、pf 文本生成、模拟网关、假 Cisco CLI → **`mock`**（写进 `cargo test` 或 `scripts/*-test.sh`，并挂进 `local-checks.sh` 和 `cases.toml` 的 `host-mock` 组，零 VM 成本、CI 每次必跑）。
   - 依赖真实 macOS 内核 `pf`、路由表、`mDNSResponder` DNS 缓存、XPC、LaunchDaemon、App/Helper 进程边界、钥匙串、NAT 断网注入 → **`vm`**（能近似且边界清晰则 `vm-approx` 并在 `notes` 写明盲区）。
   - 依赖公司设备证书、手机确认、真实 `utun`/DTLS、物理 Wi-Fi 切换、合盖睡眠、公网 IPv6、严格开销基线、Intel 架构 → **`real`**（必须对应 `docs/mac-proof-checklist.md` 条目）。
2. **选实现语言（Ruby vs Python）**：
   - 优先写进 **来宾内 Ruby 模块（`scripts/vm-tests/cases_*.rb`）**，享受高速批处理与统一软重置门禁；
   - 只有涉及 **宿主机侧协同**（如跨重启等待重连、强杀 App/Helper 时宿主机读日志、VNC OCR 点击原生弹窗/菜单栏）时，才写进 `runner/host_cases/*.py`。
3. **统一断言与隔离纪律**：
   - 每条用例必须产出结构化 `observed` 字典，绝不允许空断言通过；
   - 涉及断网/改接口/改系统参数的故障注入必须走 `faults.rb` 的四步标准流程（后台自动撤销 → 注入 → 立即自检 → 写 `faults.jsonl`），自检失败一律记 `inject-failed`；
   - 遵循 `AGENTS.md` 硬规则：凡涉及**改变访问线路的规则、DNS、代理、出口保护、断线保护、放行网段**的用例，必须成对覆盖「改动前系统已缓存 DNS」和「改动前 TCP/UDP 连接已建立」，同时保留一条不受影响的对照连接。

### 5.3 防遗漏四维联动门禁（CI `checks` 秒级阻断）

把现有 `scripts/feature-coverage-check.py` 与 `scripts/test-cases-check.py` 升级为闭环门禁，全部在秒级 `checks` job 和 `scripts/local-checks.sh` 运行：

```mermaid
flowchart LR
    F["docs/features.toml（功能六面 + 设置字段 + DESIGN 章节）"] -->|"每项功能必须有 smoke/functional"| C["spec/vm-tests/cases.toml（唯一用例登记表 schema v2）"]
    A["docs/cli-actions.txt（全部命令行动作）"] -->|"每个动作必须在可执行用例 actions 中出现"| C
    M["docs/mac-proof-checklist.md（真机实测清单）"] -->|"real 用例 refs 存在性"| C
    C -->|"静态双向入口校验（ruby:/py: 符号存在）"| Impl["scripts/vm-tests/ 实际测试实现"]
    Impl -->|"禁止未登记的孤儿 case_* 函数"| C
    C -->|"todo 只减不增棘轮（比对 PR base）"| Ratchet["CI checks 放行门禁"]
```

具体新增 **5 条 CI 静态检查**：

1. **双向入口存在性校验**：
   - 正向：凡 `entry != "todo"`，解析 `ruby:<file>:<fn>` 或 `py:<module>:<fn>`，静态确认对应文件存在且定义了 `def <fn>`；不再只靠 `host.py` 字符串子串匹配。
   - 反向：扫描 `scripts/vm-tests/cases_*.rb` 与 `runner/host_cases/*.py` 中所有 `def case_<id>`，若该 `<id>` 未在 `cases.toml` 中登记（或标为 `todo` 却已有实现），立即报错提示同步，杜绝孤儿代码和过时 `todo`。
2. **`todo` 只减不增棘轮（Ratchet Allowlist）**：
   - 复用仓库在 `feature-coverage-check.py` 中已验证成熟的「对比 `PR base` 允许名单只减不增」模式：
     - 将当前 41 条存量 `todo` 冻结为基线清单（`spec/vm-tests/todo-allowlist.txt`）；
     - **任何新 PR 都不允许新增 `todo` 项**；每补齐一条存量 `todo`，必须同 PR 从 allowlist 删除（留着过时项也会报错）；
     - **P0 用例零容忍 `todo`**（当前已 69/69 清零，CI 永久锁死不可回退）。
3. **新功能与新动作强绑定「可执行用例」**：
   - `docs/features.toml` 新增 `[[feature]]` 或 `docs/cli-actions.txt` 新增动作时，对应在 `cases.toml` 中覆盖它的用例必须已有可执行 `entry`（`mock` 或 `vm`/`vm-approx` 非 `todo`，或经明确归类为 `real` 且关联了 `mac-proof-checklist.md` 新编号）。
4. **调度元信息一致性校验**：
   - 若用例声明 `cuts_network = true`，检查其不允许进入高速批处理，且 `timeout_sec` 必须 ≥ 60；
   - 若用例在 `requires` 里声明了未在 `[fixtures]` 注册的夹具名，CI 报错；
   - 若用例涉及卸载/升级/首次安装组（`service-security` 卸载类），默认校验其 `isolation` 为 `fresh-base` 或 `fresh-clone`。
5. **路由/开关立即生效核对提示**：
   - 新增或修改 `docs/features.toml` 中标记 `affects_routing = true` 的功能时，要求该功能在 `cases.toml` 中同时存在带 `reroute` 标签（或归属 `reroute` 组）的可执行回归用例。

### 5.4 存量 41 条 `todo` 用例的分批收口路线

当前 69 条来宾 P0 用例已 **100% 接入自动化**，剩余 41 条 `todo`（32 条 P1 + 9 条 P2）按投入产出比与技术依赖拆成三批，方便并行补齐：

| 批次 | 数量 | 优先级 | 用例编号 | 共同特点与落地方式 |
| --- | --- | --- | --- | --- |
| **第一批：纯 CLI / 网络与故障逻辑** | 18 条 | 17 P1 / 1 P2 | `PRX-10`、`PRX-11`、`TRF-01`、`DNS-14`、`DNS-21`、`CFG-12`、`SEC-06`、`DIAG-06`、`DROP-10`、`DROP-11`、`OWN-01`、`OWN-03`、`FB-06`、`DROP-06`、`DROP-07`、`EGR-14`、`OFF-01`、`OD-02` | 无复杂 UI OCR 依赖，复用现有 Ruby 夹具与 `faults.rb` 即可快速落地；其中 10 条归 `shared` 槽位复用，几乎不增加开关机次数 |
| **第二批：生命周期、安全边界与重启升级** | 12 条 | 10 P1 / 2 P2 | `RUN-09`、`RUN-16`、`ROUTE-01`、`RCV-02`、`PRX-20`、`OWN-02`、`SVC-02`、`SVC-07`、`SEC-02`、`SEC-03`、`SEC-05`、`UPD-03` | 需宿主机协同、多用户（`sysadminctl`）、重启、旧版归档或后台服务热更新；除 `ROUTE-01`、`SEC-05` 外多归 `fresh-clone` / `fresh-base` |
| **第三批：UI 一致性与开销趋势** | 11 条 | 5 P1 / 6 P2 | UI 7 条（`CLI-11`、`DROP-13`、`PRX-16`、`EGR-16`、`EGR-17`、`OD-03`、`TRF-02`）+ 开销/日志 4 条（`PRX-19`、`EGR-20`、`SVC-06`、`DIAG-08`） | UI 项当前强依赖 VNC OCR，易受字体/渲染/布局微调抖动；建议为测试态评估补充只读 Accessibility 标识（`accessibilityIdentifier`）或受签名保护的只读 UI 状态快照查询，再补齐 7 条 UI 自动化；开销趋势 3 条在单台静默克隆内各采 4 次取中位数记录趋势 |

> 注：以上三批精确合计 `18 + 12 + 11 = 41` 条（32 P1 + 9 P2），全部对应当前 `python3 scripts/test-cases-check.py --todo` 输出。

---

## 六、分阶段实施路线（与并行回归零冲突）

本方案只做设计，经维护者确认后按三阶段独立 PR 推进，不干扰当前 0.7.0 回归工作：

1. **阶段一：核心提速与一键闭环（收益最高，约 2–3 个 PR）**
   - 实现 `alwaysconnect-cand-*` 每轮临时候选预烘培 + 用完即删；
   - 实现 `shared` 跨组槽位复用 + Soft Reset Gate + 污染淘汰；
   - 引入 SSH ControlMaster、来宾内常驻批处理 worker 与 `events.jsonl` 用例级实时 checkpoint；
   - 补齐 `host-mock` 集成、冒烟默认熔断、`summary.json`、`regress status/stop`、动态超时与 `.local-build/virtualization/` 历史产物滚动清理；
   - 在真实宿主机对同一提交跑一次改前/改后对比计时，把实测数据回写 `DESIGN.md`。
2. **阶段二：声明式契约与防遗漏门禁（约 1–2 个 PR）**
   - `spec/vm-tests/cases.toml` 升级至 schema v2，迁出 `host.py` 全部硬编码用例集合，删除零引用的旧 `clone-*` 入口；
   - 将 `host.py` 拆分为 `scripts/vm-tests/runner/` 子模块；
   - 升级 `scripts/test-cases-check.py`：双向入口校验 + `todo-allowlist.txt` 只减不增棘轮 + 调度字段校验，同步更新 `scripts/test-cases-check-test.py`。
3. **阶段三：存量 `todo` 清零与定时全量上线（渐进 PR）**
   - 按 5.4 节三批节奏逐步清零 41 条 `todo`（第一批 18 条优先）；
   - 启用定时全量回归任务（按维护者选定的触发器与时间窗口），连续跑稳一周无宿主机网络残留和磁盘泄漏后定型。

---

## 七、需要维护者拍板的 4 个关键取舍

在进入代码实现前，请确认以下四个影响工作方式或安全偏好的取舍（每项均给出推荐选项）：

1. **是否启用「每轮临时候选预烘培镜像（`alwaysconnect-cand-*`）」及测试账号自动登录？**
   - **选项 A（推荐）**：启用。每轮回归只装 1 次候选 App 和后台服务，基于 `alwaysconnect-base` 做 APFS CoW 克隆（增量约 100–300 MB），整轮结束/中断立即销毁；初装/升级/卸载类用例强制走纯净 `alwaysconnect-base`。同时为 `alwaysconnect-base` 里的专用 `vmtest` 开启自动登录省去每次 OCR 登录。
   - **选项 B（更保守）**：不做预烘培、不改 `alwaysconnect-base`，仅做「跨组槽位复用 + SSH 复用 + 批处理 worker」。镜像逻辑更简单，但重启/隔离组仍会重复经历装包与 VNC OCR 审批（提速幅度约为选项 A 的一半）。
2. **定时全量回归的触发方式与宿主机避让策略？**
   - **选项 A（推荐）**：夜间固定窗口（如每日 `02:30`）由本地编排器的定时任务触发同一脚本入口（`regress run --tier full --scheduled`），跑完直接把 `regression.md` / `summary.json` 摘要发回项目对话；**仅当 `origin/main` 有新提交、接通电源（或电量 ≥ 50%）、磁盘 ≥ 60 GiB 且宿主机未连着真实 VPN 时运行**，否则静默跳过。
   - **选项 B**：使用 macOS 原生 `launchd` LaunchAgent 定时跑，结果只落盘在 `.local-build/virtualization/regression.md`，不主动推送通知；宿主机即使连着 VPN 也照跑（依赖 `alwaysconnect run --require-host-network-restore` 兜底）。
3. **冒烟失败时的默认策略与 `todo` 棘轮门禁？**
   - **选项 A（推荐）**：无人值守模式下 `smoke` 组任一 P0 失败**默认立即熔断停止**（节省 20–30 分钟无效耗时，需看全貌时传 `--continue-on-smoke-fail`）；同时在 CI 启用 `todo` 只减不增棘轮（禁止新功能或新 PR 新增 `todo`）。
   - **选项 B**：保持现状——无人值守下即使 `smoke` 失败仍继续跑完全部剩余独立组；新功能允许先挂 `todo` 登记占位。
4. **`host-mock`（26 条宿主机无副作用检查）是否默认并入 `regress run` 总入口？**
   - **选项 A（推荐）**：默认并入作为 Stage 0 前置执行（支持 `--skip-mock` 显式跳过），让 agent 触发一条命令即可拿到「宿主机模拟 + 来宾端到端 + 宿主机网络回执 + 真机边界」的完整放行判定。
   - **选项 B**：保持 `regress` 只跑虚拟机用例，`cargo test` 与 `local-checks.sh` 继续由 agent 或 CI 单独执行。
