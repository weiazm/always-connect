# 交接说明

AlwaysConnect 是 macOS 菜单栏 VPN 助手。经 Cisco 时负责登录、自动重连和断线保护，分流由 Cisco 执行。自建连接通过钥匙串证书登录 OpenConnect，支持按网站和网段分流直连或走代理。两种方式都可访问本地局域网。

## 当前状态

- **0.7.5（构建 45）** 补齐网络可观测性与 14 天脱敏事件历史（[DESIGN §九十八](DESIGN.md#九十八网络现场留证)）、一键体检系统读回短暂失败自动重读（[DESIGN §九十九](DESIGN.md#九十九一键体检重读与防火墙判定)），并清零 CI 架构门禁历史豁免与功能登记全部 `todo:`（[DESIGN §97.2](DESIGN.md#972-ci-与本机架构门禁)、[DESIGN §一百](DESIGN.md#一百历史豁免清零与功能覆盖收口)）。
- **0.7.4（构建 44）** 完成核心 Rust/Swift 大文件拆分与 `ProxyLink` 解析迁入 Rust（[DESIGN §九十六](DESIGN.md#九十六072-后的加固与清理)），并在签名来宾中补齐代理长连接、DNS 噪声体检与 20 并发回归（[DESIGN §97.1](DESIGN.md#971-代理长连接体检背景负载与并发开销)）。
- **0.7.x 分流代理** 通过自建虚拟网卡接收流量，支持 SOCKS5、HTTP 和 Hysteria2。[DESIGN §九十五](DESIGN.md#九十五分流代理虚拟网卡) 记录路由、断线与出口保护、旧版状态清理及验证范围。
- **本地回归与门禁** 已有签名候选、两槽复用、续跑、失败项复跑和 `OBS-01`–`OBS-06` 留证回归（见 [虚拟机用例与执行指南](spec/vm-tests/README.md#无人值守回归)）。PR 按改动范围选 CI job，发版要求主线全套通过（含 `macos-intel`），见 [DESIGN §八十二](DESIGN.md#八十二加快-ci-与发布2026-12-02)。

## 未结事项

- 现场回归统一看 [Mac 实测清单](docs/mac-proof-checklist.md)。当前重点是分流代理网卡、旧版升级、长连接、后台服务开销与实际工作网络留证（L68–L74），Hysteria2 停服与恢复（L19、HY-02），以及 Intel 安装和运行（N1–N6）。
- [功能登记](docs/features.toml) 29 项功能均已补齐（0 pending entries），[架构门禁](scripts/arch-guard-check.py) 历史大文件与旧 FFI 豁免均已清零。

## 工作入口

- 开工、验证和恢复网络按 [AGENTS.md](AGENTS.md) 执行。可能影响本机网络的测试用 `scripts/alwaysconnect run -- <命令>`。共享网络虚拟机整段加 `--require-host-network-restore`。
- 已落地的契约与历史验证见 [DESIGN.md](DESIGN.md)，界面见 [UI-DESIGN.md](UI-DESIGN.md)，安装与用法见 [README.md](README.md)。
