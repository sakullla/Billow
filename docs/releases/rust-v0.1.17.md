### 新功能

- 支持原生读取 age 加密配置和代理订阅，补齐 VLESS XHTTP 的 HTTP/1.1、HTTP/2、HTTP/3 传输、连接复用和 REALITY 认证。
- 扩充规则与入站兼容性，支持命名 DNS、REJECT 和 REMATCH 出站、PASS 规则、QUIC 域名嗅探，以及 Linux REDIR 和 TPROXY 透明入站。
- HTTPS 控制器支持客户端证书认证，在线更新认证配置后，新连接按新策略握手。

### 问题修复

- 修复规则集显式发送 `Accept-Encoding: gzip` 后，服务端返回 gzip 响应导致的 UTF-8 错误和启动失败。
- 修复 Shadowsocks 加密记录分片到达时可能丢失读取进度、导致大文件下载提前结束的问题。
- 修复桌面系统切网后的出站恢复、监听器热重载后端口释放，以及损坏订阅影响启动的问题。

### 优化与调整

- 减少 UDP 会话和 Smart 选路的内存开销，复用未变化的订阅和策略组快照，并直接查询 MRS 自带索引。
- 复用 AnyTLS、Hysteria、TUIC 和 ShadowQUIC 的部分传输连接，减少握手开销。
