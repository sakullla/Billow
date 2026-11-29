### 新功能

- Windows 支持按进程名或路径分流，并在识别到进程的 TCP 连接详情中显示进程信息。`find-process-mode` 支持 `strict`、`always` 和 `off`。
- Windows 首页显示 Rust 内核的实时内存占用。

### 问题修复

- `geodata-mode: false` 可直接加载已有的 `geoip.metadb` 或 `geoip.db`。更新返回无效 MRS 时会保留上一次可用的规则缓存。
- 调整 Windows TUN 的路由、DNS 和启停顺序，减少接管过程中的网络中断。降低默认 QUIC MTU 探测上限，减少部分节点的 UDP 数据报超长错误。
- 修复 Rust 版开机自启状态与 Mihomo 版相互干扰的问题。点击「断开」会释放内核和监听端口。
- 修复 iOS 打包流程，继续提供可自行重签安装的 IPA。

### 优化与调整

- 批量累加高吞吐连接的总流量统计，减少并发连接争用同一计数器。
- DNS 合并查询与缓存共享响应，减少响应复制，并缩短复用连接的过期检查路径。
