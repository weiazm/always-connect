# 交接说明

AlwaysConnect 是 macOS 菜单栏 VPN 助手。经 Cisco 时负责登录、自动重连和断线保护，分流由 Cisco 执行。自建连接通过钥匙串证书登录 OpenConnect，支持按网站和网段分流直连或走代理。两种方式都可访问本地局域网。

## 当前状态

- **0.7.9（构建 49）**
  - 开机自动连接会等待后台服务和物理网络就绪。后台服务在处理队列拒绝过期登录请求。[PR #166](https://github.com/weiazm/always-connect/pull/166)
  - 自建连接、出口保护和分流代理可在同一张表选择首选及备用 DNS，查看当前线路的应答耗时和最近十次结果。自建连接的点选保存、隧道测速及切页停测已通过签名来宾验收。[PR #168](https://github.com/weiazm/always-connect/pull/168)
  - 独立救急会等后台服务退出，再停止 App。重启后，代理和出口保护会从已保存的配置恢复。[PR #158](https://github.com/weiazm/always-connect/pull/158) · [PR #159](https://github.com/weiazm/always-connect/pull/159)
  - 命令行在断网清理后复验 HTTPS。要求宿主机网络恢复回执时，旧后台服务无法提供回执会返回退出码 `7`。[PR #160](https://github.com/weiazm/always-connect/pull/160)
  - 后台服务以管理员权限启动内置 OpenConnect 前核对签名。组件校验失败时，面板提示重新安装后台服务。[PR #162](https://github.com/weiazm/always-connect/pull/162) · [PR #163](https://github.com/weiazm/always-connect/pull/163)
  - 撤销配置导入会等待分流规则确认。流量页、命令行和出口保护状态显示具体代理名。按需连接优先使用物理服务的静态 DNS 搜索域。[PR #163](https://github.com/weiazm/always-connect/pull/163)
  - `QE-1`–`QE-4` 接入 CI 快测、本机定期巡检和 30 条虚拟机回归用例，待补用例清单清零。夜巡收尾改进菜单栏面板定位与救急记录，复验进度见 [质量提升方案](spec/quality-elevation-plan.md)。
  - 测试进程的合成事件与菜单栏 App 的日志隔离。[PR #170](https://github.com/weiazm/always-connect/pull/170)
  - Intel CI 和发布共用固定版本的 Homebrew 配方，CI 重新安装并核对 Intel 预编译依赖。[DESIGN §79.2](DESIGN.md#792-intel-版-openconnectscriptsinstall-openconnectsh)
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

- 现场回归统一看 [Mac 实测清单](docs/mac-proof-checklist.md)。当前重点是分流代理网卡、旧版升级、长连接、后台服务开销与实际工作网络留证（L68–L74），Hysteria2 停服与恢复（L19、HY-02），以及 Intel 安装和运行（N1–N6）。
- [功能登记](docs/features.toml) 29 项功能均已补齐（0 pending entries），[架构门禁](scripts/arch-guard-check.py) 历史大文件与旧 FFI 豁免均已清零。

## 工作入口

- 开工、验证和恢复网络按 [AGENTS.md](AGENTS.md) 执行。可能断网的验证优先在虚拟机里做；本机上只有维护者在场的真实网关实测用 `scripts/alwaysconnect run -- <命令>`。虚拟机只经 `scripts/vm-tests/host.py` 的批次入口起，用用户态网络，不包 `run`（DESIGN §108）。宿主机网络指纹与 `--require-host-network-restore` 已删除（§108.5）。
- 已落地的契约与历史验证见 [DESIGN.md](DESIGN.md)，界面见 [UI-DESIGN.md](UI-DESIGN.md)，安装与用法见 [README.md](README.md)。
