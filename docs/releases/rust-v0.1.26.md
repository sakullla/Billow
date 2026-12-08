### 问题修复

- 修复 TUN 模式下经代理的 UDP 连接超过 32 条后新流量被丢弃、多流 UDP 下载失败的问题；桌面端 UDP 连接上限提高到 4096 条。
- 修复 Android 内核峰值内存被少算为实际值 1/1024 的问题。
- 修复 WireGuard 与 OpenVPN 节点使用 `interface-name`、`routing-mark`、`ip-version` 等通用拨号选项，或 `ip-stack` 中的 `mode` / `congestion-controller` 时被拒绝加载的问题。

### 优化与调整

- 桌面端 TUN 吞吐大幅提升：macOS TCP 上传约 3.9 → 11 Gbit/s、下载约 6.5 → 20 Gbit/s，1 Gbit/s 流量下的功耗约从 0.7 W 降到 0.16 W。
- 内核启动与重载配置不再同步读取系统根证书，启动约 130 → 24 ms，重载约 130 → 27 ms。
