# Rust Smart 平台验收

集成候选为 `e03c4f25c9300762b089bacf933aee7198421941`。Linux 真实 TUN 四个路由阶段共获八个唯一收据，健康 P95 均在 11 ms 以内，共享高 RTT 经过学习后三轮换路为零。Windows x64 已从该提交交叉链接出 19,150,336 字节的 PE32+，原生运行仍待验证。[最终三平台产物摘要](../smart-final-e03c4f25/identity.json) · [Linux 实测路由](../smart-final-e03c4f25/linux-route.json) · [集成候选的平台范围](../../../../docs/testing/2026-12-03-rust-smart-policy.md#平台覆盖与未完成项)

## 开发阶段的平台记录

2026-12-03 在 Apple Silicon 开发机及其 Linux 虚拟机验证。以下记录对应 Billow Rust 0.1.11 候选 `d4a365d5c97dc446530e8b944dcd87db1a137dc9`；Linux 对照来自未引入 Smart 的 `296c43e1194c2172d451736456515e4db8d587e7`。两套 Linux release 二进制均以 `--locked --features desktop-tun` 构建，逐轮数据包含实际二进制 SHA-256。测试环境、构建错误及设备预查记录见[平台记录](platform-checks.json)。

| 平台 | 已取得的证据 | 待验收的用户场景 |
| --- | --- | --- |
| Linux ARM64 | Linux 6.8.0-117-generic，显式代理双出口冻结对照通过；实际 `/dev/net/tun` 收发成功，替换默认路由及仅保留专网路由后首请求均成功。 | 实际网卡漫游与整机睡眠唤醒。隔离测试使用 dummy 接口和可达的本地代理。 |
| macOS ARM64 | 显式代理对照在[主报告](../../../../docs/testing/2026-12-03-rust-smart-policy.md)。当前开发账号直接创建临时 utun 时系统返回 `Operation not permitted`。 | 需获授权的系统隧道环境，重复默认接口切换、睡眠与恢复，核对实际出口及存量会话。 |
| Windows x64 | `d4a365d` 交叉构建缺少本地控制器参数。`593eed47` 已修复，MinGW release 链接成功，产物为 AMD64 PE32+。[修复源码与产物摘要](windows-593eed47.json) | 在 Windows 宿主运行显式代理、具权限的 TUN、命名管道控制器及网络恢复。 |
| Android | 已有宿主回归以 API 36 对应的 Android framework 类库编译 VPN Service 源码，JUnit 的 4 项网络状态机用例通过。现开发机 Android CLI 列出 0 个已安装 SDK 包，PATH 无 adb，USB 设备清单未见 Android。 | Android 原生 VPN 真机接入、Wi-Fi/蜂窝来回切换、Doze/锁屏恢复、额外唤醒、流量和耗电。 |
| iOS | 现有宿主源码类型检查及 C ABI 开发测量覆盖开始、停止与重启。在已配对的 iPhone 15 Pro Max 上查到现用 `Billow-Rust 0.1.11 (13)`。本机 Xcode 常用的两个描述文件目录共有 3 份可读文件，满足 Rust 宿主和扩展标识、App Groups 与 Packet Tunnel 的各为 0 份。 | 需使用适配设备和两个 target 的签名运行当前候选，记录 Wi-Fi/蜂窝切换、锁屏与恢复，并采集整个 Packet Tunnel 扩展的 Physical Footprint。上限 40,000,000 字节；本次真机峰值待测。[真机操作入口](../../../../tool/ios/verify-device.md) |

设备复验由可使用相应原生测试机与权限的测试人员执行。应记录内核源码与产物哈希、主机或设备版本、起始网络、故障及恢复时间、源站收据、仍在传输的会话和资源指标，附原始测量后再判定未验项。

## Linux 双出口

同一 Linux VM、同一节点映像和 2 CPU 配额下，固定健康出口及 `url-test` 各测三轮，再测默认 Smart 及关闭备用拨号的 Smart 各三轮。每份报告 714 个应用请求；健康、全断、黑洞等阶段均保留在分母内。Linux 基线以自身六轮波动固定健康 P95 上限 11 ms。候选报告校验其基线 SHA-256 为 `e108d0674c033b255ad13917c268067e29aa9d380fecbb10ff1cd02f297a4b46`，所有冻结检查通过。[冻结对照](linux-baseline.json) · [候选原始记录](linux-d4a365d.json)

| 观测 | 固定健康 B | url-test | Smart 默认 | Smart 关闭备用 |
| --- | ---: | ---: | ---: | ---: |
| 健康阶段各轮成功请求的 P95，ms | 7.49 / 4.16 / 4.53 | 6.04 / 4.70 / 5.40 | 7.37 / 4.37 / 4.84 | 4.92 / 4.64 / 4.79 |
| 已选路径握手挂起时同一客户端请求获救 | 0/3 | 0/3 | 3/3 | 0/3 |
| A 握手阻塞后拒绝，成功数 | 24/24 | 0/24 | 24/24 | 21/24 |
| 共享瓶颈突发，单轮在途握手峰值上界 | 12 | 12 | 12 | 12 |
| 每轮主动探测拨号 | 0 | 20 | 2 | 2 |
| 整组重复提交 / 全断时实际源站收据 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |

复测冻结对照时，从匹配源码构建 Linux release 并将构建清单及实物挂载到 `/evidence`，输入此目录中的 `linux-baseline.json`。工具会核对实物 SHA-256、平台及基准负载。命令从仓库根目录执行，`EVIDENCE` 指向放置构建产物与报告的目录。

```sh
docker run --rm --cpus 2 -v "$EVIDENCE:/evidence" \
  -v "$PWD/tool/kernel-performance:/tools:ro" \
  -v "$PWD/tool/kernel-compat:/kernel-compat:ro" -w /tools node:24-trixie-slim \
  node smart-baseline.mjs --catalog /evidence/candidate-catalog.json \
  --baseline /evidence/linux-baseline.json --out /evidence/linux-repeat.json
```

## Linux TUN 路由恢复

目标 `203.0.113.42/32` 单独路由到 `billow0`，代理端点位于回环。测试替换两个 dummy 接口之间的 IPv4 默认路由、删除默认路由，随后恢复 A。在每种路由状态发出编号请求，200 ms 后再发一笔。基线 select 和候选 Smart 各收到 8 个不同编号，四个阶段的首次尝试都成功。候选首次业务成功耗时依次为 4.59、1.97、1.39、1.57 ms。独立单请求还在代理侧核对了 CONNECT 目标与源站 HTTP GET。这里测到的是内核在主机路由变动后仍能使用可达的专网出口。[路由快照与逐笔收据](linux-tun.json)

在只含回环接口的 Linux 网络命名空间运行。下例使用安装了 `python3` 和 `iproute2` 的本地 Debian bookworm 测试映像；程序会先检查命名空间的接口。

```sh
docker run --rm --network none --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$EVIDENCE:/evidence:ro" -v "$PWD/tool/kernel-performance:/tools:ro" \
  billow-smart-linux-tun:local python3 /tools/smart-linux-route.py \
  /evidence/billow-kernel-candidate smart
```


## Windows x64 交叉构建

原候选 `d4a365d` 的编译错误保存在平台记录。`593eed47` 将 Windows 命名管道的本地控制器标志传给 `serve_connection`。release 构建取自提交前的工作树，独立审查核对了修改文件的 SHA-256 与该提交一致，并读取可执行文件的 PE 头、架构与摘要。使用 Rust 的 `x86_64-pc-windows-gnu` 目标和 MinGW-w64 链接器，按记录中的 `buildCommand` 可复建。在开发环境实测到的文件 SHA-256 为 `1c7e1f8bc881568db99361d1963435ae394f4f80939c5e319082ddedd94f8a09`。Windows 宿主启动、Wintun 和命名管道权限仍待原生验证。[原候选编译器输出](platform-checks.json) · [修复后的构建身份与 PE](windows-593eed47.json)
