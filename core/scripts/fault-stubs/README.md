# 统一可控命令替身与有状态假路由表（`core/scripts/fault-stubs/`）

供甲、乙、丙、丁批整环模拟测试复用（`spec/test-coverage.md` §四.1，DESIGN §145.2）。

**严格测试编译隔离**：Rust 核心中 `child_io::system_tool` 默认不启用替身也不读取环境变量；只有在测试构建显式开启 Cargo feature `test-stubs`（`cargo build --features test-stubs`）并由测试程序主动调用 `ac_test_set_tool_root(root)`（且进程非 root）后，系统工具调用才会路由到这里的替身。正式 App、后台服务、命令行构建不带 `test-stubs`，二进制内不含该入口（由 `scripts/arch-guard-check.py` 与 `scripts/package-release.sh` 双重门禁保证）。

## 覆盖的外部命令

| 工具 | 作用 | 状态落盘文件 |
|---|---|---|
| `pfctl` | 防火墙锚点、`-E`/`-X` 令牌引用计数、`<ac_direct>` 表、时间线（V1 检查） | `pf-state.json`、`current.rules`、`pfctl.log`、`pf-timeline.jsonl` |
| `route` | 有状态假 IPv4 路由表（`add`/`change`/`delete`/`get`，严格对齐 Darwin `route(8)` 输出与冲突/缺失报错） | `fake-routes.json`、`route.log` |
| `netstat` | 按 Darwin `netstat -rn -f inet` 格式输出同一份 `fake-routes.json` | 共享 `fake-routes.json` |
| `scutil` | 模拟 `State:/Network/Service/...` 键值增删与 `--dns` 输出 | `fake-scutil.json`、`scutil.log` |
| `ifconfig` | 模拟网卡配置（`inet`/`mtu`/`up`/`down`/`destroy`）与查询 | `fake-ifconfig.json`、`ifconfig.log` |
| `openconnect` | 兼容 `fake-openconnect.sh` 全部环境变量并支持录制与故障注入 | `openconnect.log` |
| `managed-proxy` | 模拟 `sing-box`（经 `ALWAYSCONNECT_TEST_PROXY_ENGINE` 或 `$ALWAYSCONNECT_TEST_ROOT/managed-proxy`），解析 stdin 配置并监听本地端口 | `managed-proxy.log` |
| `route-helper` | 配合 `ALWAYSCONNECT_FAKE_ROUTES=1` 让 `VpncScript` 真正执行 `routes connect/follow/restore` | 调用同目录 `route`、`scutil` 与 `support/route-ledger` |

## 支持的 6 种故障注入模式（`fault-rules.json`）

按全局调用序号 `seq`、单工具序号 `(tool, tool_seq)`、操作类型 `op` 或参数正则 `args_regex` 匹配：

- `slow`：记录 `stub-entered.log` 后休眠 `delay_sec` 秒再执行正常逻辑（用于 C-01 重叠窗口精确同步）
- `fail`：不改假状态，向 stderr 输出 `stderr` 并以 `exit_code`（默认 1）退出（用于 C-02）
- `hang`：记录 `stub-entered.log` 后阻塞 `delay_sec` 秒直到被 `child_io::run_bounded` 超时强杀（用于 C-02）
- `fake_success`：输出完全合法的成功回执并退出 0，但**不改**底层假状态（PF 规则/假路由表/scutil/监听端口），验证读回核验与漂移修复（用于 C-02）
- `kill_before`：执行命令前向 `ALWAYSCONNECT_HELPER_PID` 或 `<root>/helper.pid` 发 `SIGKILL`（用于 C-03）
- `kill_after`：执行命令并写完状态后立刻向目标进程发 `SIGKILL`（用于 C-03）

## 录制 → 自动逐次注入用法

```python
from pathlib import Path
import sys
sys.path.insert(0, "core/scripts/fault-stubs")
import driver

# 1. 在隔离目录装入 8 个替身并初始化假路由表
root = driver.install_stubs(tmp_dir)

# 2. 正常跑一遍目标流程（设置 ALWAYSCONNECT_TEST_ROOT=root、ALWAYSCONNECT_FAKE_ROUTES=1）
#    每次外部命令调用自动记录在 <root>/stub-trace.jsonl
trace = driver.load_trace(root)

# 3. 自动展开为「对每一次调用逐个注入 slow/fail/hang/fake_success/kill_before/kill_after」
plans = driver.generate_per_call_faults(trace, modes=("fail", "fake_success", "kill_before", "kill_after"))
for rule in plans:
    driver.set_faults(run_root, [rule])
    # 跑一遍流程，然后用 driver.verify_v1_no_pf_gap / verify_v2_clean_release 检查不变量
```

## 自测

```bash
python3 -I core/scripts/fault-stubs/test_fault_stubs.py
```
