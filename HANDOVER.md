# 交接说明

AlwaysConnect 是 macOS 菜单栏 VPN 助手。经 Cisco 时负责登录、自动重连和断线保护，分流由 Cisco 执行。自建连接通过钥匙串证书登录 OpenConnect，支持按网站和网段分流直连或走代理。两种方式都可访问本地局域网。

## 当前状态

- **0.7.3（构建 43）** 加固一键体检并清理升级残留。命令行按需读取 DNS 健康状态，分流代理每条 TCP 连接改用一个线程转发。改动与验证级别见 [DESIGN §九十六](DESIGN.md#九十六072-后的加固与清理)。
- **0.7.2** 修复分流代理每分钟断开长连接的问题。网卡自检通过时，路由未确认只会触发路由同步。见 [DESIGN §95.10](DESIGN.md#9510-代理网卡自检不再每分钟断开代理连接)。
- **0.7.x 分流代理** 通过自建虚拟网卡接收流量，支持 SOCKS5、HTTP 和 Hysteria2。[DESIGN §九十五](DESIGN.md#九十五分流代理虚拟网卡) 记录路由、断线与出口保护、旧版状态清理及验证范围。
- **本地回归** 已有签名候选、两槽复用、续跑和失败项复跑入口。完整命令、环境要求和证据位置见 [虚拟机用例与执行指南](spec/vm-tests/README.md#无人值守回归)。PR 按改动范围选 CI job，发版要求全套通过。见 [DESIGN §八十二](DESIGN.md#八十二加快-ci-与发布2026-12-02)。

## 未结事项

- 现场回归统一看 [Mac 实测清单](docs/mac-proof-checklist.md)。当前重点是分流代理网卡、旧版升级、长连接和后台服务开销（L68–L72），Hysteria2 停服与恢复（L19、HY-02），以及 Intel 安装和运行（N1–N6）。
- 功能覆盖的剩余缺口在 [功能登记](docs/features.toml) 标为 `todo:`，范围见 [WP6](spec/post-072-hardening-and-cleanup.md#wp6文档瘦身同步与-docsfeaturestoml-缺口收口)。

## 工作入口

- 开工、验证和恢复网络按 [AGENTS.md](AGENTS.md) 执行。可能影响本机网络的测试用 `scripts/alwaysconnect run -- <命令>`。共享网络虚拟机整段加 `--require-host-network-restore`。
- 已落地的契约与历史验证见 [DESIGN.md](DESIGN.md)，界面见 [UI-DESIGN.md](UI-DESIGN.md)，安装与用法见 [README.md](README.md)。
