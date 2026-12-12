# 虚拟机自动化测试能力升级方案（变更选组、高危故障补齐与模拟自建隧道网关）

**状态** · 已全部合入（`VMA-1` [PR #146]、`VMA-2` [PR #147]、`VMA-3` [PR #154] 均已通过验证并合入 `main`，随 `0.7.7` 发版）。

背景：当前虚拟机自动化共登记 259 条用例（196 条来宾用例中 P0 78/78 已 100% 自动化，整体来宾自动化率 79.6%，剩余 40 条 P1/P2 `todo`），但存在三处高价值提升空间：
1. 日常改动跑完整 `--tier full` 耗时约半小时至一小时，缺少类似 `scripts/ci-scope.py` 的变更感知选组能力；
2. `network-faults` / `protection` / `fallback` 三组还有 10 条已有底层故障注入器却未接脚本的高危 P1 `todo` 用例；
3. 来宾内缺少本地模拟 OpenConnect CSTP 隧道网关，无法在虚拟机里端到端验证「真实 VPN 隧道 `utun` + 代理 `utun4` + 物理口 `en0`」多接口共存与断线重连场景。

---

## 执行波次与宿主机虚拟机互斥约定

- **所有工作包均严格遵守 `AGENTS.md` 硬规则**：零敏感信息、不改宿主机网络与 `/Applications`、宿主机启动任何共享网络虚拟机必须经 `host.py` 外层 `alwaysconnect run --require-host-network-restore` 包裹、每轮结束回收全部测试克隆并汇报可用空间与残留克隆数（须为 0）。（2026-12-12 起作废：来宾改用用户态网络，宿主机网络指纹与该参数已删除，见 DESIGN §108.3、§108.5）
- **并发与虚拟机排期**：
  - **`VMA-1`**：纯离线 Python 开发与单测，**不启动虚拟机**，可立即并行开发、CI 绿后直接合入 `main`。
  - **`VMA-2`**：编码并在本机签名来宾验收 10 条新增 P1 用例，**优先独占宿主机 Tart 虚拟机槽位**，验收通过、回收克隆、CI 绿后合入 `main`。
  - **`VMA-3`**：第一阶段与 `VMA-1`/`VMA-2` 并行完成模拟 CSTP 网关、离线协议单测与来宾用例脚本（**不启动虚拟机**）；待 `VMA-2` 合入 `main` 且宿主机无活动虚拟机后，再基于最新 `main` 跑签名来宾实测 `OWN-TUN-01` / `OWN-TUN-02`，通过并回收克隆、CI 绿后合入 `main`。
- **文档与门禁**：
  - 所有新增离线测试脚本均须接入 `scripts/local-checks.sh` 与 `.github/workflows/ci.yml`，确保 `python3 scripts/arch-guard-check.py` 通过；
  - `spec/vm-tests/cases.toml` 与 `spec/vm-tests/todo-allowlist.txt` 的任何变更须通过 `python3 scripts/test-cases-check.py`；
  - 不改动 `Sources/` 与 `core/src/` 生产代码，不修改 `docs/features.toml`（除非需要补充测试入口登记）。

---

## VMA-1：按改动范围自动选组（`--changed-from` 与 `--plan-only`）

### 目标
为 `python3 scripts/vm-tests/host.py regress run` 增加基于 Git diff 的变更感知选组和干跑预览能力，使日常开发改动可在 5–10 分钟内定向验证 `smoke` + 受影响组，而无需每次启动完整全量回归。

### 具体改动
1. **新增变更选组模块 `scripts/vm-tests/regression_scope.py`**：
   - 提供纯函数 `select_for_files(files, catalog)` 与 `changed_files(repo, base_ref)`（执行 `git diff --name-only <base_ref>...HEAD` 并兼容未跟踪/校验失败时安全回退）。
   - 维护清晰、保守的路径前缀 → 受影响来宾组映射（宁可多选不可漏选）：
     - `core/src/split_proxy/`、`core/src/tun/`、`Sources/App/Proxy*` → `utun`、`hysteria`、`proxy`、`reroute`
     - `core/src/dns_forwarder`、`core/src/rule_dns`、`Sources/App/RouteDNS*` → `dns`、`proxy`
     - `core/src/egress_`、`Sources/App/Egress*`、`Sources/Helper/Egress*` → `egress`
     - `core/src/pf`、`core/src/kill_switch`、`core/src/network_guard`、`core/src/network_fallback`、`Sources/Helper/KillSwitch*` → `protection`、`fallback`、`network-faults`
     - `core/src/route_owner`、`core/src/reroute`、`Sources/Helper/DirectRoutes*` → `reroute`、`utun`、`protection`
     - `core/src/control/`、`Sources/App/Control*`、`docs/cli-actions.txt` → `cli-run`
     - `core/src/config_share`、`core/src/diagnostics`、`core/src/event_history`、`core/src/network_snapshot`、`Sources/App/ConfigShare*`、`Sources/App/Diagnostics*` → `sharing-diag`、`observability`、`diagnostics`（以 `cases.toml` 实际存在的组名为准）
     - `core/src/oc_engine`、`Sources/Helper/HelperDaemon*`、`Sources/Helper/HelperMain*`、`Sources/App/HelperClient*`、`Sources/App/HelperInstaller*` → `full`（核心编排改动走全量或 P0 全集，在结果里明确标出 `mode = "full"`）
     - `scripts/vm-tests/cases_<name>.rb` 等测试文件改动 → 精准映射到其对应组；基础设施改动（`host.py`/`batch.py`/`faults.rb`/`fixtures.rb`/`guest.rb`）→ `smoke` + 核心验证组或 `p0`
     - 纯文档改动（`*.md`、`docs/` 下非 `cli-actions.txt`、`spec/` 下非 `spec/vm-tests/cases.toml`）→ 返回空来宾组（`groups = []`, `doc_only = True`）
     - 未命中的其他代码路径 → 安全回退到 `p0`（不静默跳过）。
   - 启动/加载时校验映射表中声明的每个组名都真实存在于 `spec/vm-tests/cases.toml` 的 `[groups]` 中，杜绝拼写漂移。
   - 选中任何非空功能组时自动把 `smoke` 组排在前面。
2. **接入 `scripts/vm-tests/regression_cli.py` 与 `scripts/vm-tests/host.py` 参数定义**：
   - 新增 `--changed-from <git-ref>`：仅适用于 `regress run`，与 `--groups`、`--features`、`--case` 互斥。
   - 新增 `--plan-only`：仅适用于 `regress run`，输出本次选中的模式、命中的改动文件摘要、最终执行的组与波次、以及预计运行的来宾用例总数（支持 `--json` 或清晰文本输出），**不触发 `stage`、不写 `regression.json`、不启动任何虚拟机**。
3. **新增单测并接入本地与 CI**：
   - 新增 `scripts/vm-tests/test_regression_scope.py`，覆盖：各类路径映射、多文件跨组并集去重、纯文档改动零来宾、未知代码路径安全回退、映射组名与 `spec/vm-tests/cases.toml` 一致性、`--changed-from` 与 `--groups`/`--case` 互斥报错、`--plan-only` 不启动虚拟机。
   - 补充 `scripts/vm-tests/test_regression_cli.py` 对新 CLI 参数的校验用例。
   - 将 `python3 -m unittest scripts/vm-tests/test_regression_scope.py`（按既有 `test_regression*.py` 调用方式）接入 `scripts/local-checks.sh` 与 `.github/workflows/ci.yml`。
4. **同步文档**：在 `spec/vm-tests/README.md` 的常用命令与无人值守回归节补充 `--changed-from` 与 `--plan-only` 示例。

### 文件边界与禁区
- 允许修改：`scripts/vm-tests/regression_scope.py`（新增）、`scripts/vm-tests/test_regression_scope.py`（新增）、`scripts/vm-tests/regression_cli.py`、`scripts/vm-tests/test_regression_cli.py`、`scripts/vm-tests/host.py`（仅 argparse 注册两个选项）、`scripts/local-checks.sh`、`.github/workflows/ci.yml`、`spec/vm-tests/README.md`。
- 禁止修改：`Sources/`、`core/`、`spec/vm-tests/cases.toml`、`spec/vm-tests/todo-allowlist.txt`、`scripts/vm-tests/cases_*.rb`、`scripts/vm-tests/protection_cases.py`、`scripts/vm-tests/faults.rb`；**不启动虚拟机**。

### 验证要求
- `python3 -m unittest discover -s scripts/vm-tests -p 'test_*.py'`
- `python3 scripts/test-cases-check.py`
- `python3 scripts/arch-guard-check.py`
- `scripts/local-checks.sh`（或 `scripts/build-local.sh --tests`）相关检查全绿
- PR CI 全绿、敏感词扫描通过后合入 `main`。

---

## VMA-2：补齐 `protection` / `network-faults` / `fallback` 10 条高危 P1 用例自动化

### 目标
将以下 10 条已有底层故障注入能力的 P1 `todo` 用例全部接入虚拟机自动化，严格按 `spec/vm-tests/cases.toml` 登记的步骤与判定实现，并从 `spec/vm-tests/todo-allowlist.txt` 删除这 10 个编号：
- **`fallback`（1 条）**：`FB-06`（到期时恰好断网：登记 60 秒兜底，截止前 10 秒注入 `link-down` 40 秒；到期探测失败、恢复脚本只运行一次，网卡恢复后公网 HTTPS 可达且不反复运行恢复）
- **`protection`（5 条）**：
  - `DROP-10`（holding 时 `config set` 增加放行网段 `203.0.113.0/24`，5 秒后核对锚点规则包含该网段，删除后再核对不再包含，且期间无重新连接）
  - `DROP-11`（`drop-protection off` 后向不可达测试端点发起自建连接等其失败，全程公网 HTTPS 可达且项目锚点为空）
  - `OWN-01`（断线保护关，向不可达测试端点发起自建连接，等 `status` 给出失败原因后 `disconnect`，确认状态回 `disconnected`、无 `openconnect` 进程残留、`/Library/Application Support/AlwaysConnect/direct-routes` 不存在）
  - `OWN-03`（断线保护关，连接测试端点期间 `sudo kill -9 openconnect` 循环 3 次，确认无孤儿进程、重试有退避且每分钟不超设计次数、最后 `disconnect` 后状态与进程干净）
  - `DIAG-06`（holding 时记录锚点规则与 `config export --snapshot`，执行 `checkup --json` 后再次核对：体检报告拦截规则已加载，且前后规则与设置完全一致）
- **`network-faults`（4 条）**：
  - `DROP-06`（进入 holding 后注入 `no-address` 20 秒，取回地址后仍为 holding，且抓包验证无漏包）
  - `DROP-07`（进入 holding 后注入 `dns-servers 192.0.2.53`，主动发向新 DNS 服务器的查询抓包出网为 0）
  - `EGR-14`（出口保护放行状态下注入 `link-down` 15 秒，恢复后 30 秒内读 `egress status` 并发起访问：状态不卡在「核实中」，访问成功或按规则拦截与 `status` 一致）
  - `OFF-01`（断线保护关，自建连接对不可达端点重试时注入 `link-down` 60 秒，统计断开期间无新连接尝试且 App CPU 接近 0，网卡恢复后 10 秒内重新尝试）

### 具体改动
1. **新增独立来宾脚本模块（避免已有文件过度膨胀）**：
   - 在 `scripts/vm-tests/` 下新增 `cases_protection_extra.rb` 与 `cases_network_faults.rb`（按需复用 `cases_protection.rb`、`faults.rb`、`lifecycle_cases.py`、`protection_cases.py` 已有工具与 root observer），并将 10 条用例注册到 `guest.rb` / `protection_cases.py` / `host.py`（对于 `FB-06` 接入 `fallback` 调度路径）。
   - 所有断网类用例必须走 `vm_fault_run` / `launch_detached` + 自动撤销机制，确保异常时不把来宾锁死。
   - **严禁弱化判定或更改原用例预期**：若实测暴露真实产品 bug，如实记录并停下来汇报，不得修改断言绕过。
2. **更新登记表与白名单**：
   - 更新 `spec/vm-tests/cases.toml` 中上述 10 条用例的 `entry`、`harness = "batch"`、`requires`、`isolation`、`cuts_network`、`timeout_sec`。
   - 从 `spec/vm-tests/todo-allowlist.txt` 移除这 10 个编号。
3. **本机签名来宾实测验收（独占宿主机 Tart 槽位）**：
   - 在通过离线语法/登记表校验后，使用 `python3 scripts/vm-tests/host.py stage` 与 `python3 scripts/vm-tests/host.py batch --groups protection network-faults fallback --slots 2`（外层已自动包 `alwaysconnect run --require-host-network-restore`）在签名 macOS 来宾上实跑这 10 条新增用例验收，核对全部通过且宿主机网络恢复回执一致、所有测试克隆回收清零。（2026-12-12 起作废：来宾改用用户态网络，宿主机网络指纹与该参数已删除，见 DESIGN §108.3、§108.5）

### 文件边界与禁区
- 允许修改：`scripts/vm-tests/cases_protection_extra.rb`（新增）、`scripts/vm-tests/cases_network_faults.rb`（新增）、`scripts/vm-tests/cases_protection.rb`、`scripts/vm-tests/protection_cases.py`、`scripts/vm-tests/guest.rb`、`scripts/vm-tests/host.py`（仅登记新用例与 `FB-06` 入口）、`scripts/vm-tests/faults.rb`（如观察器需补充只读查询）、`spec/vm-tests/cases.toml`、`spec/vm-tests/todo-allowlist.txt`、`DESIGN.md`（如需记录验收结论可记入 §97.1 末尾，不新增未登记小节号）。
- 禁止修改：`Sources/`、`core/`、`scripts/vm-tests/regression_scope.py`、`scripts/vm-tests/regression_cli.py`、`scripts/vm-tests/mock_cstp_gateway.py`；不修改 `/Applications`。

### 验证要求
- `ruby -c scripts/vm-tests/cases_protection_extra.rb scripts/vm-tests/cases_network_faults.rb scripts/vm-tests/guest.rb`
- `python3 scripts/test-cases-check.py`（确认剩余 todo 数量从 40 降至 30）
- `python3 -m unittest discover -s scripts/vm-tests -p 'test_*.py'`
- `python3 scripts/arch-guard-check.py`
- 签名来宾实跑 10 条新增用例全部通过，收尾汇报可用空间、基线/测试盘占用、残留克隆数（0）与宿主机网络恢复回执。
- PR CI 全绿、敏感词扫描通过后合入 `main`。

---

## VMA-3：来宾内模拟 OpenConnect 隧道网关（CSTP）与双/三网卡端到端用例

### 目标
在 macOS 来宾内提供一个自包含、零外部依赖的本地模拟 OpenConnect CSTP 隧道网关夹具，使真实签名的 AlwaysConnect App + `CertificateRelay` + 内置 `openconnect` 能在虚拟机中真正建立自建连接隧道 `utun`（`198.18.200.2`），打通「隧道 `utun` + 物理口 `en0`（+ 代理 `utun4`）」多网卡共存的虚拟机自动化验证。

### 具体改动
1. **新增本地模拟 OpenConnect CSTP 隧道网关 `scripts/vm-tests/mock_cstp_gateway.py`**：
   - 纯 Python 3 标准库实现（`ssl`、`socket`、`threading`、`struct`、`json`、`pathlib`），不依赖 Homebrew 或外部包。
   - **TLS 与认证阶段**（对齐 `core/scripts/mock-anyconnect.py` 与真实 OpenConnect 9.x 协议）：
     - 加载服务端测试证书与私钥；支持 `--require-client-cert <ca.pem>` 校验测试 CA 签发的客户端证书（验证 `CertificateRelay` 完整证书转接路径）。
     - 完整处理 `POST /`（用户名表单）→ `POST /auth`（密码表单）→ `POST /auth`（`type="complete"` + `Set-Cookie: webvpn=...; webvpncontext=...`）。
     - 处理 `CONNECT /CSCOSSLC/tunnel HTTP/1.1`：校验 Cookie 后返回 `HTTP/1.1 200 CONNECTED` 及标准 CSTP 响应头：
       - `X-CSTP-Version: 1`
       - `X-CSTP-Address: 198.18.200.2`、`X-CSTP-Netmask: 255.255.255.0`（RFC 2544 保留测试网段，与局域网及 `198.19.128.0/17` 代理池无交集）
       - `X-CSTP-DNS: 198.18.200.1`（仅隧道内可达的模拟公司 DNS）
       - `X-CSTP-MTU: 1300`、`X-CSTP-DPD: 30`、`X-CSTP-Keepalive: 20`、`X-CSTP-Split-Include: 0.0.0.0/0.0.0.0`
   - **CSTP 8 字节帧循环（`STF\x01` + uint16 length + uint8 type + 0）**：
     - 处理 `DPD-REQ (0x03)` → 回 `DPD-RESP (0x04)`；`KEEPALIVE (0x07)` → 回 `KEEPALIVE (0x07)`；`DISCONNECT (0x05)` → 优雅断开。
     - **隧道内 IPv4 数据包处理（`DATA 0x00`）**：
       - **UDP DNS（目标 `198.18.200.1:53`）**：解析 IPv4 + UDP 头与 DNS 查询名，返回受控合成 A 记录（如 `corp-tunnel.example -> 198.18.200.20`），构造正确 IPv4 校验和与 UDP 回包重新封装为 CSTP `DATA` 帧发回；将所有收到的查询名写入事件日志 JSONL（供用例断言该域名确实经隧道 DNS 解析、未泄漏到物理 DNS）。
       - **ICMP Echo（目标 `198.18.200.1` 或 `198.18.200.20`）**：直接构造 ICMP Echo Reply IPv4 包回写，便于用例快速验证隧道三层连通性。
   - **可控故障控制目录（`--control-dir`）**：
     - 写入 `drop-tunnel` 控制文件 → 主动断开当前所有 CSTP 隧道连接（模拟网关闪断，触发 App 进入 `holding` 与自动重连）；
     - 写入 `reject-connect` 控制文件 → 暂时拒绝新连接到来（让用例观测断线保护封网 `holding` 抓包不漏），删除后允许自动重连恢复；
     - 写入 `dns-down` 控制文件 → 暂停回答隧道 DNS 请求，删除后恢复。
2. **新增离线单测 `scripts/mock-cstp-gateway-test.py` 并接入本地与 CI**：
   - 使用临时自签测试 CA / 服务端证书 / 客户端证书（`mktemp -d` + 清理，零敏感词），不依赖真实 `openconnect` 或虚拟机：
     - 测完整 `POST /` → `POST /auth` → `CONNECT /CSCOSSLC/tunnel` 握手与 CSTP 头；
     - 测 `--require-client-cert` 校验客户端证书；
     - 测 `DPD-REQ/RESP`、`KEEPALIVE`、隧道内 IPv4/UDP DNS 查询应答（校验 IPv4/UDP 头与 A 记录）、ICMP Echo Reply、以及 `drop-tunnel` / `reject-connect` / `dns-down` 故障控制开关。
   - 接入 `scripts/local-checks.sh`（放并行名单）与 `.github/workflows/ci.yml`（`checks` 或 `macos` job），确保通过 `arch-guard-check.py`。
3. **新增来宾端到端自建隧道用例（`OWN-TUN-01`、`OWN-TUN-02`）**：
   - 在 `scripts/vm-tests/` 新增 `cases_own_tunnel.rb` 与必要的网关生命周期辅助（如向来宾临时登录钥匙串导入由测试 CA 签发的客户端身份 `.p12`，在用例结束时彻底清理，测试地址严格使用文档/保留网段 `192.0.2.x` / `198.18.200.x`）。
   - 在 `spec/vm-tests/cases.toml` 新增 `own-tunnel` 组并登记两条已接入（`harness = "batch"`，非 `todo`）P1 用例：
     - **`OWN-TUN-01`（P1，functional）**：在签名来宾中用真实 AlwaysConnect 自建连接经 `CertificateRelay` + `openconnect` 连上 `mock_cstp_gateway.py`，核对：
       1. `alwaysconnect status --json` 返回 `connection.engine == "own"`、`connection.state == "connected"`；
       2. 内核存在真实隧道 `utun` 持有 `198.18.200.2` 且不同于物理口 `en0`；
       3. 查询 `corp-tunnel.example` 得到 `198.18.200.20`，且模拟网关事件日志记录了该查询、物理 DNS 夹具未收到该查询；
       4. `checkup --json` 隧道与 DNS 核心项通过；断开后状态与路由完全回退。
     - **`OWN-TUN-02`（P1，fault）**：在 `OWN-TUN-01` 连通基础上同时开启分流代理（`utun4`）+ 断线保护，确认三口共存（隧道 `utun` + 代理 `utun4` + 物理口 `en0`），通过 `reject-connect` + `drop-tunnel` 触发模拟网关断线，核对进入 `holding` 且 pf 封网生效、外网不漏；移除 `reject-connect` 后自动重连恢复 `connected`，隧道查询与分流代理均恢复正常。
4. **分两步执行以避免虚拟机冲突**：
   - **第一阶段（立即可与 `VMA-1`/`VMA-2` 并行）**：完成 `mock_cstp_gateway.py`、`mock-cstp-gateway-test.py`、来宾用例脚本、`cases.toml` 登记与离线测试（不启动虚拟机）。
   - **第二阶段（待 `VMA-2` 合入 `main` 且宿主机无活动虚拟机后）**：变基到最新 `main`，使用 `host.py batch --groups own-tunnel --slots 1` 在本机签名来宾实跑 `OWN-TUN-01` / `OWN-TUN-02` 验收，通过并回收克隆后提交合入 `main`。

### 文件边界与禁区
- 允许修改：`scripts/vm-tests/mock_cstp_gateway.py`（新增）、`scripts/mock-cstp-gateway-test.py`（新增）、`scripts/vm-tests/cases_own_tunnel.rb`（新增）、`scripts/vm-tests/guest.rb`、`scripts/vm-tests/host.py`（仅 `own-tunnel` 组与网关夹具接线）、`spec/vm-tests/cases.toml`（仅 `own-tunnel` 组与 `OWN-TUN-01/02`）、`spec/vm-tests/README.md`（补充模拟隧道说明）、`scripts/local-checks.sh`、`.github/workflows/ci.yml`。
- 禁止修改：`Sources/`、`core/`、`spec/vm-tests/todo-allowlist.txt`、`scripts/vm-tests/cases_protection*`、`scripts/vm-tests/cases_network_faults.rb`、`scripts/vm-tests/regression_scope.py`、`scripts/vm-tests/regression_cli.py`；不修改 `/Applications`。

### 验证要求
- `python3 scripts/mock-cstp-gateway-test.py`
- `ruby -c scripts/vm-tests/cases_own_tunnel.rb scripts/vm-tests/guest.rb`
- `python3 scripts/test-cases-check.py`
- `python3 scripts/arch-guard-check.py`
- 待 `VMA-2` 合入后，在签名来宾实跑 `OWN-TUN-01` / `OWN-TUN-02` 通过，收尾汇报可用空间、基线/测试盘占用、残留克隆数（0）与宿主机网络恢复回执。
- PR CI 全绿、敏感词扫描通过后合入 `main`。
