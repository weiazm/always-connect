# 质量水位全面提升方案（CI 快测防线、本机定期虚拟机巡检与 30 条盲区清零）

**状态** · 四个工作包和夜巡收尾均已合入 `main`，随 `0.7.9` 发布。[待补用例清单](vm-tests/todo-allowlist.txt) 已清零。

- `QE-1` 接入 CI 快测和本机巡检入口。[PR #157](https://github.com/weiazm/always-connect/pull/157)
- `QE-2` 补齐 8 条升级、重启与救急恢复用例。[PR #161](https://github.com/weiazm/always-connect/pull/161)
- `QE-3` 补齐 10 条安全边界、代理、DNS 与配置用例。[PR #164](https://github.com/weiazm/always-connect/pull/164)
- `QE-4` 补齐 12 条界面一致性与资源开销等用例。[PR #165](https://github.com/weiazm/always-connect/pull/165)
- 夜巡收尾修正面板识别，并补全断网救急的验证记录。`RCV-01` 在签名来宾通过，宿主机恢复检查另报退出码 6。`DROP-09` 的面板识别修复已过离线断言，完整用例待签名来宾复验。[PR #167](https://github.com/weiazm/always-connect/pull/167)

---

## 1. 背景与两层质量防线分工

VMA-1/VMA-2/VMA-3 落地过程中，真实签名 macOS 虚拟机连续挖出了 7 个此前单测和假脚本未拦住的产品缺陷（首连封网放行网段不更新、无引擎封网体检漏报、预建连断开超时、手动断开后误重连、离网仍误拉起 OpenConnect、撤防 3 秒超时丢失宿主机回执、重连封网时 `holding` 与体检均报未封网）。

同时，当前仓库（`v0.7.7` 前夕）已登记 261 条测试用例（含 VMA-3 的 `OWN-TUN-01/02`），仍有 **30 条虚拟机用例**留在 `spec/vm-tests/todo-allowlist.txt` 未自动化（集中在升级/热更新/重启恢复、安全与多用户边界、面板与后台状态一致性、资源与日志上限），且缺少可定期执行的本机虚拟机巡检入口与历史趋势对比。

为了把质量水位一次性拉上来、又不拖垮 GitHub CI，明确划分为两层防线：

| 防线层级 | 载体与执行频率 | 耗时与开销红线 | 职责定位 |
| --- | --- | --- | --- |
| **第一层：CI 轻快防线** | GitHub Actions（每次 PR / push 自动跑，零嵌套虚拟机） | `checks` < 30s；`rust-linux` ~3m；`macos-*` 单 job ≤ 6m；新增总耗时 ≤ 60s | 锁死跨层状态不变量（App ↔ 后台服务 ↔ pf/体检）、模拟 CSTP 协议回环、配置/DNS/代理边界逻辑、架构与功能门禁 |
| **第二层：本机定期/发版前虚拟机防线** | 维护者本机 Tart 签名来宾（`scripts/vm-tests/`，按需或定时执行） | 变更选组 5–15m；核心定期巡检 25–40m；全量按需执行；磁盘剩余 < 35 GiB 拒绝启动 | 验证 GitHub CI 无法覆盖的真实 macOS 内核 `pfctl`/`route`/`utun`/`scutil --dns`、真实签名 XPC/多用户边界、真实升级/热更新/重启恢复与 UI 一致性 |

### 为什么重型/长耗时端到端用例不放进 GitHub CI
- GitHub 托管 macOS arm64 runner 为共享资源池，排队抖动明显，不支持嵌套 macOS 虚拟化（Tart），且单 job 超时或排队取消会拖慢所有 PR。
- 因此：**只把执行快（秒级至 1 分钟内）、确定性高、无重型休眠的跨层契约和协议测试前移到 CI**；涉及真内核路由/防火墙、多用户、重启、升级和真实抓包的端到端用例留在维护者本机虚拟机层，通过 `QE-1` 的定期巡检和发版前 `--changed-from` 纪律持续兜底。

---

## 2. 执行波次、发版配合与虚拟机互斥约定

- **与 `v0.7.7` 发版不冲突**：`VMA-3`（`PR #154`）合入后先切出并发布 `v0.7.7`（build 47），把已有 7 个产品缺陷修复与 VMA-1/2/3 落袋。
- **宿主机 Tart 虚拟机严格互斥（同一时间最多 1 个线程起机）**：
  - 所有启动共享网络虚拟机的步骤必须由 `host.py` 经 `scripts/alwaysconnect run --require-host-network-restore` 包裹，不得在 `run` 之外起机，不得忽略退出码 6 或 7。（2026-12-12 起作废：来宾改用用户态网络，宿主机网络指纹与该参数已删除，见 DESIGN §108.3、§108.5）
  - 每轮结束、失败或中断后立即回收测试克隆，汇报可用磁盘空间、基线占用、测试盘占用与残留克隆数（须为 0）。
- **四包推进顺序**：
  1. **`QE-1`（离线开发 + CI 验证，不占虚拟机槽）**：立即启动，与 `v0.7.7` 收尾并行。完成后直接过 CI 合入 `main`。
  2. **`QE-2`（8 条升级/热更新/重启/路由与救急恢复用例，`todo-allowlist.txt`：30 → 22）**：可先离线编码，待 `v0.7.7` 收尾且虚拟机槽空闲后独占槽位完成签名来宾验收、CI 绿并合入 `main`。
  3. **`QE-3`（10 条安全边界与代理/DNS/配置用例，`todo-allowlist.txt`：22 → 12）**：在 `QE-2` 占槽期间离线编码与过离线单测，接槽完成签名来宾验收、CI 绿并合入 `main`。
  4. **`QE-4`（12 条 UI 一致性、资源开销趋势与收尾用例，`todo-allowlist.txt`：12 → 0）**：在 `QE-3` 占槽期间离线编码，接槽完成签名来宾验收、CI 绿并合入 `main`，最终达成 **已登记虚拟机用例 100% 自动化（待补清单清零）**。
- **发现真产品 bug 的处置**：任何工作包在签名来宾实测中撞出真实产品缺陷时，**严禁削弱或绕过用例断言**；立即留存脱敏证据并回报，由独立的不占虚拟机修复线程先修产品代码并合入 `main`（同时补齐对应 CI 快测），再由测试线程变基复验。

---

## 3. 工作包详细设计

### QE-1：CI 轻快防线扩容 + 本机定期虚拟机巡检执行器

**虚拟机占用**：无（仅离线开发、单测与 CI 验证；完整本机定时执行器实跑验收安排在 `QE-2..QE-4` 后统一跑一轮）。

#### A. CI 轻快防线扩容（目标：不增新 job，现有 job 总增时 ≤ 60s）
1. **将模拟 CSTP 协议回环测试接入 `macos-openconnect` CI**：
   - 将 `scripts/mock-cstp-gateway-test.py` 及其离线协议契约接入 `.github/workflows/ci.yml` 的 `macos-openconnect`（以及 `scripts/local-checks.sh`），确保每次改动自建连接/证书转接/引擎时 CI 自动验证双向 TLS、认证与 CSTP 握手（< 30s，不启动虚拟机）。
2. **扩充跨层状态不变量矩阵（`macos-harness` CI）**：
   - 扩展 `core/scripts/SessionHarness.swift`、`core/scripts/GatewayStatusHarness.swift` 及相关 Rust 单元测试，覆盖已暴露的 7 类跨进程状态边界不变量：
     - `pf` 封网生效 ⟺ `status.drop_protection.holding == true` ⟺ 体检确认防火墙规则，完整覆盖 `protected_login`、`reconnecting`、`engine_less_hold`、`connected`、`disconnected` 五类态转换；
     - 任意预建连/重连态下手动 `disconnect` 不得再次触发 `OnDemand` 或 `spawn_next`；
     - 物理链路断开防抖期内不得新拉起 OpenConnect；
     - `disarmNetworkFallback` 的 CLI 与 App 超时预算严格大于后台服务还原与复检窗口，且失败时不得提前丢弃宿主机指纹。
3. **将可秒级验证的协议/配置边界前移至 CI（`rust-linux` / `checks` / `macos-harness`）**：
   - 为 `PRX-10`（代理地址/规则首尾空白清理）、`PRX-11`（非法代理配置拒绝）、`DNS-14`（上游坏包安全处理）、`DNS-21`（出口保护 DNS 首选失败自动回退）、`CFG-12`（原子多段配置导入）、`SEC-06`（日志脱敏不含夹具密码）补齐快速单测或桩测试（注：不提前移出 `todo-allowlist.txt`，仍由 `QE-3` 在签名来宾端到端验证后才移出）。
4. **完善 `scripts/vm-tests/regression_scope.py` 映射**：
   - 确保涉及 `oc_engine`、`CertificateRelay`、`pf`、`network_guard`、`HelperDaemon`、`HelperInstaller` 的变更也正确选中 `own-tunnel` 等新增来宾组，并补齐 `test_regression_scope.py` 单测。

#### B. 本机定期/发版前虚拟机巡检执行器（`scripts/vm-tests/scheduled.py` + `host.py` 集成）
1. **新增子命令 `python3 scripts/vm-tests/host.py schedule`**：
   - 支持三档预设档位（`--profile`）：
     - `changed`（发版前定向回归）：接收 `--changed-from <git-ref>`（默认自动取最近一个正式版本 tag），仅跑 `smoke` + 受影响组；
     - `nightly`（定期核心巡检）：固定跑 `smoke`、`protection`、`network-faults`、`own-tunnel`、`fallback`、`lifecycle`、`service-security`、`reboot`（约 25–40 分钟，按当前已注册可用组动态过滤）；
     - `full`（完整矩阵）：跑 `--tier full`。
   - 支持 `--plan-only`（只打印本次会跑的组、磁盘检查结果与预计命令，不起机）、`--json` 与 `--keep-reports N`（默认保留最近 30 份历史报告，自动清理过期报告与日志）。
2. **宿主机安全硬门槛**：
   - **单实例文件锁**：放在 `.local-build/virtualization/scheduled.lock`，若已有虚拟机批次在运行则以明确提示退出，不争抢来宾槽；
   - **起机前先清理残留并检查可用磁盘**：可用空间低于 `35 GiB`（可通过 `--min-free-gib` 调整）时拒绝启动；
   - **强制经 `alwaysconnect run --require-host-network-restore` 外层保护**：遇到退出码 6 或 7 立即中止并记录告警，绝不继续启动下一组；（2026-12-12 起作废：来宾改用用户态网络，宿主机网络指纹与该参数已删除，见 DESIGN §108.3、§108.5）
   - **只读输出历史趋势报告**：每次执行在 `.local-build/virtualization/history/<timestamp>-<profile>.{json,md}` 落盘结构化摘要，自动对比上一次同档位报告，输出：通过/失败/不稳定/阻塞统计、新增失败项、新修复项、宿主机恢复回执、残留克隆数（须为 0）、基线与可用磁盘空间。
3. **可选的本机 `launchd` 定时模板（严禁自动安装）**：
   - 提供 `python3 scripts/vm-tests/host.py schedule --print-launchd [--hour 3 --minute 30]`，仅在标准输出打印一份适用于 `~/Library/LaunchAgents/` 的定时配置模板与手动启停/卸载命令（须经维护者本人决定是否安装，不得自动写入 `~/Library/LaunchAgents/`，也不得在卸载脚本之外静默落盘）。
4. **文档与离线单测**：
   - 补齐 `scripts/vm-tests/test_scheduled.py`（覆盖档位解析、文件锁冲突、磁盘门槛拒绝、历史对比与保留清理、`--print-launchd` 输出校验与零敏感词检查），接入 `scripts/local-checks.sh` 与 `.github/workflows/ci.yml` 的 `checks` job；
   - 同步更新 `spec/vm-tests/README.md` 与 `DESIGN.md`（若涉及产品契约修订则同步 `docs/features.toml`）。

---

### QE-2：高危升级、热更新、重启恢复与路由/救急恢复用例（8 条，待补 30 → 22）

**目标**：消除“升级版本、热更新后台服务、重启电脑或紧急恢复时把用户断网”的最大盲区。

**覆盖用例（全部实现签名来宾端到端断言并从 `todo-allowlist.txt` 移除）**：
1. `UPD-03`（`update-geo`）：从上一正式版（或构造的旧版本号同签名测试包）升级到候选版，验证设置、钥匙串配置与后台服务平滑衔接。
2. `SVC-02`（`service-security`）：替换为新版签名 App 后，后台服务自动完成版本更新且 `helper.matches_bundle == true`。
3. `SVC-07`（`service-security`）：在分流代理与出口保护运行期间更新后台服务，更新后代理与出口保护正常恢复、无残余规则或失联。
4. `PRX-20`（`reboot`）：仅开启分流代理与出口保护（未连 VPN）后重启来宾，验证开机后代理与出口保护自动恢复、无误封网。
5. `ROUTE-01`（`lifecycle`）：连接/启用分流与保护再彻底断开收尾后，核对系统路由表无 AlwaysConnect 残留路由。
6. `RCV-02`（`lifecycle`）：在来宾内人为制造残留 pf/路由/DNS 故障后运行 `scripts/reset-network.sh`，验证救急脚本不依赖 App 即恢复直连网络。
7. `RUN-09`（`cli-run`）：`alwaysconnect run` 包裹的子命令在断网状态尚未恢复时异常退出，验证 `run` 在退出前自动恢复网络与设置。
8. `RUN-16`（`residue`）：模拟旧后台服务无法返回宿主机网络恢复回执时，`alwaysconnect run --require-host-network-restore` 明确拒绝并以退出码 7 失败。（2026-12-12 起作废：来宾改用用户态网络，宿主机网络指纹与该参数已删除，见 DESIGN §108.3、§108.5）

**验收标准**：8 条用例签名来宾全部 `pass`、宿主机恢复回执一致、残留克隆 0、离线校验与所选 CI 全绿、敏感词扫描通过。

---

### QE-3：安全边界、防篡改与核心代理/DNS/配置用例（10 条，待补 22 → 12）

**目标**：把此前仅靠代码审查与单测守着的安全提权边界，以及剩余高价值代理/DNS/配置组合场景全部拉到签名来宾实测。

**覆盖用例（全部实现签名来宾端到端断言并从 `todo-allowlist.txt` 移除）**：
1. `OWN-02`（`service-security`）：篡改 App 内置 openconnect 组件（或签名失配）时拒绝启动并安全停止，不以 root 执行被篡改二进制。
2. `SEC-02`（`service-security`）：由非 AlwaysConnect 的外部进程直接调用管理员脚本时被拒绝（校验父进程边界）。
3. `SEC-03`（`service-security`）：在来宾内用第二个非管理员 macOS 账号尝试访问第一个用户的控制套接字或 XPC，确认全部拒绝、无法读取状态或控制连接。
4. `SEC-05`（`lifecycle`）：核验 root 后台服务与提权流程只执行 root 私有目录内且验签通过的副本，不执行用户可写目录中的副本。
5. `SEC-06`（`sharing-diag`）：全量检索来宾内各类日志来源（App、后台服务、relay、诊断包），确认零夹具密码或敏感凭据明文泄漏。
6. `PRX-10`（`proxy`）：代理地址与分流规则含首尾空白时自动清理并正常生效。
7. `PRX-11`（`proxy`）：非法代理配置被明确拒绝，且不破坏原有生效配置。
8. `DNS-14`（`dns`）：模拟上游返回畸形 DNS 报文时，本地 DNS 转发器不崩溃、不污染缓存、正常查询仍可用。
9. `DNS-21`（`dns`）：出口保护首选 DNS 探测端点挂掉时自动切换备用并照常完成核实。
10. `CFG-12`（`sharing-diag`）：一次导入带完整代理链接、出口保护规则和 DNS 的分享，验证代理和选中的 DNS 立即生效，新出口规则先暂停，主动开启后立即生效，撤销恢复三项（DESIGN §75.3）。

**验收标准**：10 条用例签名来宾全部 `pass`、宿主机恢复回执一致、残留克隆 0、离线校验与所选 CI 全绿、敏感词扫描通过。

---

### QE-4：面板 UI 一致性、资源/日志开销趋势与剩余尾项清零（12 条，待补 12 → 0）

**目标**：彻底清空 `spec/vm-tests/todo-allowlist.txt`（归零），确保面板显示等于后台实际状态、常驻资源与日志体积符合 `AGENTS.md` 硬规则。

**覆盖用例（全部实现签名来宾端到端断言并清空 `todo-allowlist.txt`）**：
1. `CLI-11`（`ui`）：命令行改动开关或规则后，面板与设置界面同步更新。
2. `DROP-13`（`ui`）：封网拦截期间，面板显示的断线保护拦截状态等于实际 pf 拦截状态。
3. `PRX-16`（`ui`）：面板显示的代理数量与告警状态等于后台实际运行状态。
4. `EGR-16`（`ui`）：面板出口保护状态行等于实际出口保护判定结果。
5. `EGR-17`（`ui`）：出口保护拦截提示里点击“允许某国”与“加入例外”后规则立即生效。
6. `TRF-01`（`proxy`）：连接列表准确标出经代理转发的连接。
7. `TRF-02`（`ui`）：面板实时网速在有流量时正确刷新、无流量时归零。
8. `OD-03`（`ui`）：配置可伪造的按需连接条件（如明文/Wi-Fi/DNS 搜索域）时，界面明确显示风险提示。
9. `OD-02`（`network-faults`）：DNS 搜索域按需条件触发自动连接/断开符合预期。
10. `EGR-20`（`system-edge`）：出口保护运行期间采样 CPU、内存占用与唤醒趋势，验证在基线预算内且无持续泄漏。
11. `SVC-06`（`system-edge`）：空闲态采样 App 与后台服务 CPU、内存与唤醒趋势，验证在基线预算内。
12. `DIAG-08`（`system-edge`）：高频写入日志后核验所有日志文件均受大小上限约束、自动轮转不无限增长。

**验收标准**：12 条用例签名来宾全部 `pass`、`spec/vm-tests/todo-allowlist.txt` 归零（除注释行外 0 条）、宿主机恢复回执一致、残留克隆 0、离线校验与所选 CI 全绿、敏感词扫描通过；随后用 `QE-1` 的 `host.py schedule --profile nightly` 实跑一轮完整定期巡检验收并留存首份历史趋势报告。

---

## 4. 长期质量纪律（落地后的常态运转）

1. **每次 PR（自动）**：GitHub CI 跑第一层轻快防线（含跨层状态不变量与模拟 CSTP 协议回环），不放重型/长耗时任务，保持 PR 反馈在 3–6 分钟内。
2. **每次发版前（强制）**：在本机执行 `python3 scripts/vm-tests/host.py schedule --profile changed --changed-from <上一正式版tag>`，全绿且宿主机恢复回执干净才打 tag 发版。
3. **本机定期巡检（按维护者节奏）**：通过 `host.py schedule --profile nightly`（手动或由维护者按 `--print-launchd` 自主装入个人定时任务）定期在空闲时段自动跑核心虚拟机矩阵，追踪 `.local-build/virtualization/history/` 趋势报告。
4. **真机清单（不可替代项）**：涉及真实公司网关手机批准、真实 Cisco 共存、合盖长休眠与真实双栈网络（26 项 `real-mac`），继续按 `docs/mac-proof-checklist.md` 在发版前后由维护者真机核验，汇报时严格区分 CI / 签名虚拟机 / 真机三类验证级别。
