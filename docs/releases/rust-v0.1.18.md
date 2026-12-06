### 新功能

- Shadowsocks 原生支持 simple-obfs HTTP/TLS、ShadowTLS、ResTLS、JLS，以及 `v2ray-plugin` 和 `gost-plugin` 的 WebSocket/WSS 传输。
- 支持 Trojan REALITY，并扩展 VLESS REALITY 的传输组合和 X25519MLKEM768 密钥交换。导入链接时保留握手参数，并明确提示当前内核无法满足的证书验证要求。
- 补齐 VMess 的全局填充、认证长度和 mKCP 多跳组合，扩展 Mekya 的 HTTP/1.1 回退、HTTP/2 连接复用和多跳支持。Mieru 支持在 TCP 载体上传输 UDP。

### 问题修复

- 修复 AnyTLS 对端关闭、握手取消和复用连接失效时的清理与重新拨号，改善多跳和 HTTP 转发的稳定性。
- 修复 Mekya 大流量下的读写互相阻塞，以及低速持续下载可能被总时长限制提前截断的问题。
- 补齐 HTTPS 控制器的 HTTP/2 支持、入站 TCP Fast Open 和 MPTCP 设置，以及适用出站的 IP4P 地址转换与 QUIC 开关。

### 优化与调整

- 加速 Shadowsocks AES-GCM 转发，降低 AnyTLS 多跳握手的栈占用，并缩小部分 mKCP 和 Mekya 场景的发送积压。
- 新增严格配置预检，发现当前内核无法执行的代理选项时指出具体字段，避免配置看似成功却没有按预期生效。
