# 发布质量验证、高价值长跑用例与长期架构防腐门禁方案

状态：维护者 2026-12-07 确认推进（优先级排序：① 确保最新版 `0.7.4` 无大问题；② 补齐虚拟机端到端长跑/噪声/并发用例，避免真实使用中的问题逃过回归；③ 接入自动化架构防腐门禁，长期防止代码腐化）。本文面向执行侧（Codex），两条并行线源码与运行资源零冲突，按方案直接落地。

## 一、并行两条执行线与硬边界

- **Track 1（Codex · 独占宿主机虚拟机，避免多个 `alwaysconnect run` 抢宿主机网络锁）**：
  - **阶段 A（最高优）**：对 `0.7.4`（`03ee9d1` 及之后最新 `main`）构建签名候选并在签名来宾中跑核心回归，验证 Wave 1 + Wave 2 全部改动零回归；若发现任何真回归，当场最小修复并合入 `main`（随后补发 `0.7.5`）。
  - **阶段 B（次高优）**：新增并跑通 3 条防漏网高价值虚拟机用例（`TUN-10`、`DIAG-13`、`PRX-21`），把 0.7.1 断连、自检骤减与并发线程膨胀彻底锁死在自动回归里。
- **Track 2（Codex · 纯静态脚本与 CI 门禁，完全不启动虚拟机）**：
  - 实现秒级静态门禁 `scripts/arch-guard-check.py` 与自测 `scripts/arch-guard-check-test.py`，接入 `.github/workflows/ci.yml`（`checks` job）和 `scripts/local-checks.sh`，长期防止大文件膨胀、死 FFI 导出、缺容差计时器、已登记未跑测试和 `/tmp` 泄露。

**共用硬约束（AGENTS.md）**：
- 所有涉及宿主机的虚拟机操作必须包在 `scripts/alwaysconnect run --require-host-network-restore` 内，单组结束/失败/中断立刻停机并回收测试克隆，汇报收尾可用空间、基线/测试盘占用、残留克隆数。（2026-12-12 起作废：来宾改用用户态网络，宿主机网络指纹与该参数已删除，见 DESIGN §108.3、§108.5）
- 严禁往 `/Applications` 安装或替换本机 App（须等维护者明确说「装」）。
- 零敏感信息；合并前过敏感词扫描与 CI 全绿。
- DESIGN 预分配节号：Track 1（如有代码修复或新增验收契约）用 **§97.1**，Track 2（架构防腐门禁）用 **§97.2**。

---

## 二、Track 1：0.7.4 签名来宾验证与 3 条防漏网用例

### 阶段 A：0.7.4 重点回归（优先完成并确认无大问题）

使用 `python3 scripts/vm-tests/host.py`（基于当前 `main` 签名构建候选包），至少覆盖以下核心用例集（对应 Wave 1 + Wave 2 全部高风险改动面）：
- **代理网卡与旧残留清理**：`TUN-01`、`TUN-02`、`TUN-08`、`TUN-09`（验证 0.7.4 单线程 `poll` TCP/UDP/Hysteria2 转发，以及旧 `198.19.128/17 -> lo0` 回环路由被自动清理且仅留单条 `/17 -> utun`）。
- **体检与 DoH**：`DIAG-01`、`DIAG-02`、`DIAG-05`、`DIAG-11`、`DIAG-12`、`DNS-22`（验证新体检核心键、锁外读取、并行查询、诊断包格式与 DoH 探测）。
- **配置分享、CLI 与开销**：`CFG-01`、`PRX-07`、`PRX-19`（验证 `ProxyLink.parse` 迁 Rust、`HelperClient` 拆分、CLI `status --json` `dns_health` 口径及单线程 `poll` 开销无劣化）。

若阶段 A 发现任何属于产品代码的回归，优先开独立修复 PR（自测 + CI 全绿 + 复跑失败来宾用例通过后合入 `main`），再继续阶段 B。

### 阶段 B：补齐 3 条高价值防漏网虚拟机用例

**独占文件范围**：`spec/vm-tests/cases.toml`、`scripts/vm-tests/*`（不动 `core/`、`Sources/`、`.github/workflows/ci.yml`、`scripts/local-checks.sh`）。

1. **`TUN-10`（跨周期长连接 + 代理网卡同名换编号重建不自毁）**
   - **防范历史缺陷**：0.7.1 在 `utun4` 重建换编号后，每 60 秒自毁重建并切断所有经代理的长连接（DESIGN §95.10）。
   - **执行步骤**：
     - 在签名来宾开启只开代理模式并建立一条经代理 `utun` 的真实长连接（保活发送/读取持续至少 **130 秒**，横跨 2 个完整的 60 秒周期检查）；
     - 同步记录初始代理 `utun` 名称、内核接口编号、`netstat -I <utun>` 收发包计数与台账条数；
     - 另测一次受控的「关闭/触发代理网卡重建（或前置占号使新 `utun` 拿到新 `if_index`）」后，持续观察至少 2 个周期（130 秒），确认路由台账收敛、不再每分钟重置接口计数、长连接全程不断开、`proxy.tun` 体检持续通过、诊断包确认路由数 > 0。
   - **登记**：`spec/vm-tests/cases.toml` 新增 `TUN-10`（`feature = "split-proxy"`, `type = "regression"`, `priority = "P0"`, `method = "vm"`, `group = "utun"`），并在来宾实跑通过。

2. **`DIAG-13`（带背景噪声的体检稳定性 + `status --json` DNS 口径一致性）**
   - **防范历史缺陷**：体检期间后台高频解析域名导致条目数从 29 骤降到 6；偶发超时或代理报错后关面板导致 `status --json` 长期误报 `dns_health: "failing"`（DESIGN §96.1、§96.2）。
   - **执行步骤**：
     - 在来宾启用分流代理与自定义 DNS，后台持续循环发起普通与规则域名解析（制造真实背景噪声）；
     - 连续运行 3 次 `alwaysconnect checkup --json` 与 `alwaysconnect status --json`；
     - 断言：3 次体检条目数完全一致（不出现「检查期间连接状态已变化」整批作废，也不触发超时退化），`proxy.tun` 与核心项全部通过；在未出现全路由持续失败（`allFailing == false`）时，`status --json` 持续返回 `dns_health == "no_alert"`。
   - **登记**：`spec/vm-tests/cases.toml` 新增 `DIAG-13`（`feature = "diagnostics"`, `type = "regression"`, `priority = "P0"`, `method = "vm"`, `group = "diagnostics"`），并在来宾实跑通过。

3. **`PRX-21`（多并发长连接下的后台服务线程数与内存红线）**
   - **防范历史缺陷**：每条代理 TCP 连接开双线程导致日常仅二三十条长连接时后台服务飙到 74–83 线程（DESIGN §96.3）。
   - **执行步骤**：
     - 在来宾先采样空闲后台服务的线程数 `T0` 与内存 `M0`；
     - 同时打开并保持 **20 条**经代理 `utun` 的活跃并发 TCP 长连接（每条连接持续收发小数据）；
     - 采样稳态后台服务线程数 `T1` 与内存 `M1`，断开后采样回收状态 `T2`；
     - 断言：并发增量 `T1 - T0 <= 26`（严格锁死单连接 1 线程上限，防止退回每连接 2 线程的 +40 膨胀），断开后线程数回落（`T2 <= T0 + 4`），且物理内存无明显泄漏。
   - **登记**：`spec/vm-tests/cases.toml` 新增 `PRX-21`（`feature = "split-proxy"`, `type = "perf"`, `priority = "P1"`, `method = "vm"`, `group = "split-proxy"`），并在来宾实跑通过。

**验收**：`python3 -I scripts/test-cases-check-test.py`、新增 3 条用例在签名来宾全部 PASS，收尾清理克隆并核对宿主机网络还原回执。

---

## 三、Track 2：秒级 CI 架构防腐门禁（`arch-guard-check.py`）

**目标**：把核心架构不变量变成 5 秒跑完的自动化 CI 门禁，接入 `.github/workflows/ci.yml`（`checks` job）和 `scripts/local-checks.sh`（`PARALLEL` 名单），无需人工记忆就能长期防腐化。

**独占文件范围**：
- `scripts/arch-guard-check.py`（新增）
- `scripts/arch-guard-check-test.py`（新增，离线反例单元测试）
- `.github/workflows/ci.yml`（仅在 `checks` job 追加一步）
- `scripts/local-checks.sh`（仅在 `PARALLEL` 名单追加 `arch-guard`）
- `AGENTS.md`（在 CI / 硬规则处加一行说明新门禁）
- `DESIGN.md`（新增 **§97.2**）与 `docs/features.toml`（`[non_features]` 登记 `97.2`）

**4 条强制检查规则（零外部依赖，仅用 Python 3.11+ 标准库，运行 < 3 秒）**：

1. **生产源文件行数上限 + 历史文件只减不增棘轮**
   - 扫描 `core/src/**/*.rs`（跳过 `**/tests.rs` 与 `*_tests.rs`）和 `Sources/**/*.swift`。
   - 通用硬上限：**1,400 行**。
   - 对当前已超过 1,400 行的 7 个历史文件设固定棘轮上限（写死在脚本内 `LEGACY_LINE_LIMITS` 字典，只准缩减或移除，不准涨）：
     - `core/src/ffi.rs`: 2365
     - `core/src/split_proxy/hysteria.rs`: 2240
     - `core/src/config_share.rs`: 2005
     - `Sources/App/SettingsPages.swift`: 1530
     - `core/src/cisco.rs`: 1530
     - `Sources/Helper/HelperDaemon.swift`: 1420
     - `core/src/egress_control.rs`: 1410
   - 若某历史文件降到 ≤ 1,400 行后，脚本提示可从棘轮名单移除（可选告警或直接允许）。

2. **零未调用的 `pub extern "C" fn` 死 FFI 导出**
   - 扫描 `core/src/**/*.rs`（非测试模块）中所有 `pub extern "C" fn <name>` 声明；
   - 逐一检查 `<name>` 是否出现在 `Sources/`、`core/scripts/` 或显式白名单（若存在如 C 入口回调/测试专用符号，需注明理由；当前清理后预期白名单为空或极小）的 `@_silgen_name("<name>")` 中；
   - 任何孤立 C 导出直接失败，杜绝死 FFI 堆积。

3. **Swift 计时器容差与后台服务轮询边界**
   - 扫描 `Sources/App/**/*.swift` 中所有 `Timer.publish(` 调用（忽略注释）：必须在调用表达式内显式包含 `tolerance:` 参数，否则失败（直接把 AGENTS.md「重复计时器给容差」变成 CI 硬检查）。
   - 扫描 `Sources/Helper/**/*.swift` 中 `DispatchSource.makeTimerSource`、`Timer.scheduledTimer`、`Timer.publish` 的出现总数，设棘轮上限为当前数量（目前仅 `HelperDaemon.swift` 的 `idleTimer` / `quickTimer` 两处空闲退出计时器），禁止后台服务 Swift 外壳再新增常驻轮询定时器。

4. **测试脚本登记闭环 + 测试脚本 `/tmp` 卫生守卫**
   - 读取 `docs/features.toml` 中所有 `tests = [...]` 里的 `scripts/*.sh`、`scripts/*.py`、`scripts/*.rb`（排除手动真机脚本白名单如 `drop-test.sh`、`own-drop-test.sh`、`split-test.sh`、`accept-check.sh`、`soak-check.sh`、`vm-tests/*`）：每一份自动测试脚本必须被 `.github/workflows/ci.yml` 或 `scripts/local-checks.sh` 实际调用，否则失败（彻底杜绝「登记了却没跑」）。
   - 扫描 `scripts/*-test.sh` 与 `scripts/local-checks.sh`、`scripts/build-local.sh`：若脚本写入 `/tmp/ac-*` 或 `/tmp/alwaysconnect-*` 固定路径（非 `mktemp`），必须失败（允许测试脚本里只读断言被测对象的输出除外）。

**自测与验收**：
- `scripts/arch-guard-check-test.py` 使用临时目录夹具逐条构造正例与反例（超限文件、棘轮上涨、死 FFI 导出、缺 `tolerance:` 的 `Timer.publish`、Helper 新增计时器、未接入 CI 的 `features.toml` 测试脚本、固定 `/tmp/ac-*` 写入），全部精准拦住；
- 真实仓库运行 `python3 -I scripts/arch-guard-check.py` 与 `python3 -I scripts/arch-guard-check-test.py` 全绿；
- `scripts/feature-coverage-check-test.sh` 与 `scripts/build-local.sh --tests` 全绿，PR 选中 CI 全绿并合入 `main`。
