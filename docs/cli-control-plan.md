# 命令行操作入口（alwaysconnect 命令）实施计划

状态：维护者 2026-12-03 确认方向，按本文的工作包并行实施。设计结论记录在 DESIGN §八十九；每个工作包实现后补对应小节。

维护者确定的原则：
- 能力尽量覆盖完整，只排除个别敏感、高危的操作。
- 默认开启，不设开关。
- 不要过度设计。
- 交给 Codex，多开线程并行推进。

## 一、目标

让 agent 不用人点界面，就能操作 AlwaysConnect、读取状态，完成开发自测和自动化测试。测试或 bug 把网络断掉时，agent 不能被困住。

## 二、总体做法

- **命令行就是 App 本身**：`AlwaysConnect.app/Contents/MacOS/AlwaysConnect ctl …`。仓库提供 `scripts/alwaysconnect` 包装脚本，负责找到已安装的 App（先找 `/Applications`，再找 `.local-build`）。不用 `ac` 这个名字，因为 macOS 自带 `/usr/sbin/ac`。
- **连接正在运行的 App**，不直接连后台服务，也不拆进程。这样状态只有一份，面板会立即反映命令行做的改动；后台服务和它的安全边界都不变。
- **默认开启，不设开关**。同一用户下的程序本来就能用 `defaults write` 改 App 的偏好设置，命令行没有增加实质风险。每次修改都写进 App 日志，并记录来源（`ui` 或 `cli`）。

## 三、接口约定（所有工作包共同遵守）

### 3.1 进程角色

- `AlwaysConnect ctl <参数…>` 是命令行模式，在创建 NSApplication 之前就分流处理（参考 `AdminScript.isChild`）。这个模式不建窗口，不连后台服务，不读钥匙串。
- 命令行模式只做三件事：连接控制通道、发出请求、打印结果。`run` 命令另外负责运行子进程（见 3.7）。

### 3.2 控制通道

- 位置：`~/Library/Application Support/AlwaysConnect/control/control.sock`。目录权限 0700，套接字权限 0600。路径超过 `sun_path` 上限（104 字节）时报错退出，不静默截断。
- App 启动时开始监听，退出时删除套接字。启动时如果发现残留的套接字，先试连一次；连不上才删除重建，避免两个 App 实例互相抢。
- 每接受一个连接，就用 `LOCAL_PEERTOKEN` 取对端的审计令牌，校验两件事：
  - 对端是同一个用户（uid 相同）。
  - 对端用同一张证书签名：复用 `ClientRequirement` 的推导逻辑，抽到 `Sources/Shared/`。

  任何一项不满足就立即关闭连接，并写日志。
- 通道由事件驱动（DispatchSource），空闲时没有计时器。单条消息最大 1 MiB；写操作防 SIGPIPE。
- 一个连接只处理一个请求。`watch` 例外，它持续推送到对端断开为止。

### 3.3 协议（JSON Lines）

请求：
```json
{"v":1,"action":"split.direct.set","args":{"on":true}}
```
成功：
```json
{"ok":true,"result":{...}}
```
失败：
```json
{"ok":false,"error":{"code":"not_connected","message":"大白话说明"}}
```
`watch` 的事件：
```json
{"t":1764750000123,"event":"status","status":{...}}
```

固定的错误码：`usage`、`unknown_action`、`not_implemented`、`rejected`（对端不是本 App）、`busy`、`failed`、`timeout`、`needs_human`（等待手机确认、管理员密码或钥匙串授权）。

### 3.4 动作表（唯一来源）

- 动作表放在 Rust：`core/src/control/`。
  - `mod.rs`：类型定义、argv 解析、参数校验、人读输出渲染（W1）。
  - `read_actions.rs`：只读动作（W1）。
  - `write_actions.rs`：修改动作（W4）。W1 先建一个空表。
  - `run.rs`：`run` 命令的状态机（W5）。
- 每个动作登记以下字段：
  - `id`：例如 `split.direct.set`。
  - `cli`：命令行写法，例如 `["split","direct"]` 加上位置参数 `on|off`。
  - `args`：参数名、类型（bool / string / int / path / enum）、是否必填。可选的布尔选项裸写时表示 true，不消费后面的参数。
  - `kind`：`read` 或 `write`。
  - `human`：可能需要人参与的步骤，取值 `none`、`phone`、`admin`、`keychain`。
  - `feature`：对应 `docs/features.toml` 的功能 id。
  - `summary`：一句中文说明，用于生成帮助。
- FFI 一律传 UTF-8 JSON 字符串，返回的字符串由 `ac_string_free` 释放；参数里不出现 Bool 或 8/16 位整数（遵守 ffi-abi-check）。
  - `ac_control_actions_json() -> *mut c_char`
  - `ac_control_parse_argv(argv_json) -> *mut c_char`：返回请求 JSON，或 `{"error":…}`。
  - `ac_control_render(action, response_json, json_mode: u32) -> *mut c_char`
- 基准文件：`docs/cli-actions.txt`，每个动作一行（id、kind、human、feature、命令行写法）。`cargo test` 会对照它；动作有变化时，用 `UPDATE_CLI_ACTIONS=1 cargo test` 重新生成。

### 3.5 Swift 侧分工

| 文件 | 内容 | 负责 |
|---|---|---|
| `Sources/App/ControlServer.swift` | 监听、校验对端、按动作 id 分发 | W1 |
| `Sources/App/ControlClient.swift` | `ctl` 模式：连接、发送、打印、设置退出码 | W1 |
| `Sources/App/ControlStatus.swift` | 组装 `status` 和 `watch` 的数据，来源是面板读取的同一组模型 | W1 |
| `Sources/App/ActionDispatcher.swift` | `perform(id, args, source) async -> ControlResult`；界面按钮和控制通道共用这一个入口 | W4 |

W1 合并时，ControlServer 把 `write` 类动作转给 `ActionDispatcher`。W4 未合并前，这些动作返回 `not_implemented`。

### 3.6 退出码

| 退出码 | 含义 |
|---|---|
| 0 | 成功 |
| 1 | 动作失败 |
| 2 | 用法错误 |
| 3 | App 没在运行，或控制通道不可用 |
| 4 | 被拒绝（签名或用户不符） |
| 5 | `wait` 超时，或需要人参与而超时 |

### 3.7 `run` 与断网兜底

```
alwaysconnect run [--max-offline 150] [--probe https://www.apple.com] -- <命令…>
```

依次执行：
1. 执行 `config export <临时文件> --snapshot`，由 App 写入本机回滚快照（权限 0600）。
2. 经 App 调后台服务新增的 XPC 方法 `armNetworkFallback(deadline)`，截止时间 = 现在 + 命令时长上限 + `max-offline`。App 侧照规定 3 秒超时回落；旧版后台服务不认识这个方法时，提示先更新后台服务再退出。
3. 运行命令。
4. 无论成败，执行 `config import <临时文件> --snapshot` 导回设置。
5. 探测外网；不通就执行 `recover`，再探测，直到恢复或超过 `max-offline`。
6. 调 `disarmNetworkFallback`，以子命令的退出码退出。

root 侧兜底（W2）：
- 后台服务把截止时间写进 root 私有目录里的一个文件。
- 一个 launchd 任务监视这个文件（WatchPaths），平时不运行。它运行的是 root 私有目录里那份验过签名的脚本：睡到截止时间，如果文件还在、外网也不通，就调用同目录下的 `reset-network.sh`，写日志后删除文件。
- 这个任务不依赖 App 和后台服务的进程，所以 App 或后台服务本身有 bug 时也能恢复网络。
- 平时不生效，不改变断线保护的行为。

### 3.8 `status --json` 的顶层字段

`version`、`connection`（engine、state、server、since）、`waiting`（null 或 `phone` / `admin` / `keychain`）、`drop_protection`（on、holding、可选 confirmed）、`split`（direct、proxy）、`egress`（on、alerts）、`helper`（installed、matches_bundle）、`dns_health`、`network`（unknown、ok、down：Cisco 或代理开着时，网站有没有应答，DESIGN §134.5）、`last_error`。

- `connection.state` 取值：`disconnected`、`connecting`、`authenticating`、`awaiting_approval`、`connected`、`reconnecting`、`disconnecting`（用户断开后 0–5 秒引擎收尾过渡态，此时 `wait --until disconnected` 与 `wait --until direct` 继续等待直至收尾完成、`state` 变为 `disconnected`，且 `alwaysconnect connect` 不会被误当成已连接吞掉，DESIGN §156）、`certificate_rejected`。
- 字段只增不改名。
- 输出按诊断包的规则脱敏（`DiagnosticsRedaction`）：不含完整地址、账号和证书名。

## 四、命令覆盖

原则：面板和设置里能做的事全部支持。

| 类别 | 动作 id 与命令行写法 | 负责 |
|---|---|---|
| 状态 | `status`、`watch`、`wait --until <connected/disconnected/holding/direct> --timeout <秒>`、`version`、`actions` | W1 |
| 读数据 | `connections`（连接页）、`drops`（掉线记录）、`egress.status`、`split.status`、`config.get [键]`、`config.export <文件> [--snapshot]` | W1 |
| 检查 | `checkup [--json]`（一键体检，含主动防漏）、`diag.export <路径>` | W1 |
| 连接 | `connect [--server]`、`disconnect`、`retry-login`、`server.switch <名>` | W4 |
| 开关 | `split.direct.set`、`split.proxy.set`、`drop-protection.set`、`egress.set`、`egress.recheck <规则>`，以及面板上其余每个开关 | W4 |
| 设置 | `config.set <键> <值>`、`config.import <文件> [--replace-dns]`，与设置窗口走同一条保存和生效路径。已有不同 DNS 时默认保留 | W4 |
| 其他 | `recover`（同面板「恢复网络」）、`drops.clear`、`geo.update`、`helper.install`（弹系统管理员密码框）、`app.quit` | W4 |
| 测试 | `run` | W5 |

W4 负责把面板和设置窗口里其余每个会改状态的控件都登记成动作。`config.get/set/export/import` 的键沿用配置分享文件的段和键（`core/src/config_share.rs`）；不随分享的本机设置补充 `local.` 前缀的键。

**不支持的操作：**
- 读写密码等机密：会留在 shell 历史、agent 日志和对话记录里。
- 卸载：不可逆；已有 `uninstall.sh`。
- 手机确认登录：只能人来做；`status` 中的 `waiting` 字段会告诉 agent 去叫人。

`config export <文件> --snapshot` 将 `path`（绝对路径）和 `snapshot: true` 一并传给 App。W1 调用快照导出入口，W4 提供 `ActionDispatcher.exportSnapshot(path:)` 负责写入。快照只记录可经命令行修改的本机配置，回执报告导出路径。

## 五、防漂移

1. 按钮和命令行共用一张动作表：按钮经 `ActionDispatcher` 发出动作，命令行和帮助由动作表生成。
2. `docs/features.toml` 增加第七面 `cli`：每个功能写对应的动作 id，或写 `none: 理由`。检查器做双向核对：登记表引用的动作必须存在，动作表里每个动作的 `feature` 也必须存在于登记表中。
3. 防绕过检查 `scripts/action-bypass-check.py`，放进本机检查和 CI：
   - 界面文件（面板、设置页、各类 Views）不许直接调用会改状态的 HelperClient 方法，也不许直接写设置模型，只能调用 `ActionDispatcher`。
   - 存量违规记在 `scripts/action-bypass-allowlist.txt`，名单只许变短：新增一条违规就失败。
4. PR 模板的功能覆盖清单增加「命令行」一项。

## 六、工作包

W1–W4 同时开始；W5 等 W1 和 W2 合并后开始。每个工作包开工前和提 PR 前都 rebase 到最新 main，遵守 AGENTS.md 的全部规则（敏感词审查、CI 全绿、文档同批改、常驻开销对比）。

### W1 控制通道与只读命令
- 范围：
  - 3.1–3.6 和 3.8 的全部内容，以及第四节中标为 W1 的动作。
  - `scripts/alwaysconnect` 包装脚本。
  - DESIGN §89.1。
- 测试：
  - Rust：argv 解析、参数校验、渲染、动作表与基准文件一致。
  - 脚本级 harness `scripts/control-test.sh`：拉起测试构建，验证 `status`、`actions` 和错误码；用 ad-hoc 签名的另一个程序连控制通道，必须被拒。
- 常驻开销：附 App 空闲时改动前后的 footprint、CPU 和每秒唤醒。

### W2 断网兜底（root 侧）
- 范围：3.7 中后台服务和 launchd 的部分：
  - `armNetworkFallback` 和 `disarmNetworkFallback` 两个 XPC 方法。
  - 截止时间文件、launchd 任务、root 私有脚本副本。
  - 随后台服务一起安装和卸载；`uninstall.sh` 和 `uninstall-test.sh` 同批修改。
  - DESIGN §89.2。
- 约束：截止时间的判断逻辑写在 Rust；root 只运行 root 私有、验过签名的副本；不写可预测路径的临时文件。
- 测试：用桩命令断言兜底脚本的各个分支（未到期、到期但外网通、到期且外网不通、文件已被撤销）；同时跑 `install-test.sh` 和 `uninstall-test.sh`。
- 真机实测：杀掉 App 和后台服务后，在截止时间内恢复直连。登记到实测清单。

### W3 防漂移机制
- 范围：
  - 第五节第 2–4 条。
  - 现有功能的 `cli` 面：已有动作的直接填写，其余先写 `todo: W4 …`。
  - `scripts/feature-coverage-check-test.sh` 增加对应反例。
  - DESIGN §89.3。
- 依赖：动作表的格式按 3.4 开发，开发期间用夹具测试。在 W1 之后合并；如果 W4 先合并，按 W4 的结果重算白名单。

### W4 修改命令与按钮改走动作表
- 范围：
  - 实现 `ActionDispatcher`，以及第四节中标为 W4 的全部动作。
  - 面板和设置的按钮改为调用 `ActionDispatcher`，逻辑不变。
  - `config.set/import` 与设置窗口共用保存和生效路径：改完立即生效，打开着的设置窗口同步刷新。
  - DESIGN §89.4，UI-DESIGN 无需改动。
- 依赖：动作 id 按第四节先写；在 W1 之后合并。
- 测试：Rust 中 `write_actions` 的参数校验；Swift 侧每个动作至少有一条脚本级断言。现有的 connections-ui-test、config-share-test 等全部通过。
- 范围很大时可以拆成两个 PR：连接和开关一个，设置和其他一个。

### W5 `run` 与测试脚本迁移
- 范围：
  - 3.7 中命令行侧的 `run`，状态机放在 `core/src/control/run.rs`。
  - `drop-test.sh`、`accept-check.sh`、`soak-check.sh` 改为通过命令行读状态。
  - AGENTS.md 的「构建与验证」中补充命令行的用法。
  - DESIGN §89.5。
- 测试：用桩命令断言 `run` 的各个分支（子命令失败、外网不通时调用 `recover`、App 不在运行时、旧版后台服务）。

## 七、验证级别（汇报时分开写）

- CI 和脚本级：协议、签名拒绝、动作表一致性、防绕过检查、`run` 和兜底脚本的分支。
- 需实测，登记进 `docs/mac-proof-checklist.md`：
  - 在真机上经命令行连接、断开、切换开关，面板同步变化。
  - 杀掉 App 和后台服务后，兜底在截止时间内恢复直连。
  - `watch` 记录的掉线时间与面板一致。
