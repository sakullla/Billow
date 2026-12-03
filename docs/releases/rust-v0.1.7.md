### 新功能

- VLESS 支持 Vision 流控和基于 X25519 的 TCP REALITY 客户端握手。
- DNS 上游支持 `system` 和 `system://`。支持订阅分组过滤器的正则前瞻和更多 Mihomo YAML 配置。

### 问题修复

- 修复 iOS 首页可能一直显示「正在采集流量」的问题，减少 VPN 状态变化触发的重复轮询。
- 改善 DoH 引导和订阅 DNS 重试。导入 Billow 备份时兼容由较新客户端导出的备份。
- 降低正常握手关闭的日志级别，macOS 不支持 TCP Fast Open 时继续使用普通 TCP。

### 优化与调整

- 更新首页布局和流量图表，调整用户态 TUN 的数据批处理与 TCP 接收窗口。
