### 问题修复

- 修复 macOS 通过系统 VPN（Packet Tunnel）连接时，菜单栏实时网速长时间停留在旧数值、基本不刷新的问题；现在会按秒持续更新，窗口隐藏后同样生效。
- 修复 Rust 版 Windows 后台服务缺少 wintun.dll，导致重启后 TUN 启动失败的问题。
