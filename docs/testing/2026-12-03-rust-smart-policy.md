# Billow Rust 原生 Smart 选路验证

2026-12-03，在 macOS ARM64 和 Linux ARM64 的双出口实验中，默认 Smart 三轮都在主出口仍挂起时，用同一笔客户端提交接通了备用出口。两个平台的固定出口、`url-test` 和关闭备用的 Smart，在同一场景均为 0/3。UDP 的收益发生在后续新流。只丢 A 的回包时，Smart 每轮前两次超时，后两次经 B 收到有效回应。服务端记录的每个业务编号均只出现一次。[macOS 逐请求与拨号时间线](../../tool/kernel-performance/evidence/smart-macos-candidate.json) · [Linux 平台原始记录](../../tool/kernel-performance/evidence/smart-platform/README.md)

本次受测内核为 `d4a365d5c97dc446530e8b944dcd87db1a137dc9`。本轮发现 Windows 专属命名管道分支尚未同步控制器函数签名，GNU x64 交叉构建失败。该候选的 Windows 运行验收受阻。Android、iOS 的系统切网和锁屏、iOS 整个扩展的真机 Physical Footprint 也仍待验。功能边界、机器与二进制身份分别见需求及各平台记录。[需求 R1–R8](../requirements/2026-12-02-rust-kernel-smart-policy.md) · [平台清单](../../tool/kernel-performance/evidence/smart-platform/README.md)

## 双出口对照

macOS 27 / Apple M3、Node v26.13.0。Linux 在独立的 ARM64 Linux 6.8 环境中先跑原版，再测候选。两个平台各自以原版 `296c43e1194c2172d451736456515e4db8d587e7` 建立冻结基线。每个模式运行 3 轮，种子 20261202，每轮新内核与空历史、15 个阶段、119 次提交。每个平台共 1,428 次提交。固定 B 标定已知健康出口，`url-test` 作为产品对照，两组候选使用同一可执行文件，关闭备用的一组设置 BILLOW_SMART_DISABLE_BACKUP=1。数据文件保留每个失败和超时的持续时间，以及全部实际出口、单次提交编号和观测窗口。[macOS 原版与冻结预算](../../tool/kernel-performance/evidence/smart-loopback-baseline.json) · [负载与复测命令](../../tool/kernel-performance/README.md#rust-smart-双出口基线)

下表为 macOS 三轮汇总。P95 范围取每轮独立 P95，跨站、慢首包和慢大对象取各阶段后半段，早期样本仍计入总成功率。P50/P95 的成功时延与含失败的分母分别列出。健康检查端点全程可用且 A 较快。

| 任务和观测 | 固定 B | url-test | Smart | 关闭备用的 Smart |
| --- | ---: | ---: | ---: | ---: |
| 全部成功 / 提交，包括故障注入 | 345/357 | 309/357 | 342/357 | 336/357 |
| 冷启动 3 次耗时，ms | 8.97 / 4.34 / 4.34 | 4.47 / 4.27 / 4.23 | 5.46 / 4.51 / 4.50 | 4.71 / 4.58 / 4.68 |
| 健康请求成功数，每轮完成 P95，ms | 36/36，4.39–6.54 | 36/36，4.29–4.38 | 36/36，4.55–4.95 | 36/36，4.54–4.82 |
| 同站并开 8 个标签，成功数，每轮出口数 | 24/24，1 | 24/24，1 | 24/24，1 | 24/24，1 |
| 甲站优选 A、乙站优选 B，完成 P95，ms | 95.86–99.69 | 95.65–99.76 | 11.32–12.26 | 11.51–14.38 |
| A 只对甲站慢首包，完成 P95，ms | 7.89–8.00 | 106.09–109.04 | 8.98–11.63 | 9.48–11.53 |
| 1 MiB 慢下载，完成 P95，ms | 5.43–5.90 | 259.81–262.89 | 8.60–12.97 | 8.03–14.80 |
| 已选主路一直挂起，原请求救回 | 0/3 | 0/3 | 3/3 | 0/3 |
| A 在 420 ms 后明确拒绝，成功数 | 24/24 | 0/24 | 24/24 | 21/24 |
| 两个出口全坏，成功数 / 源站收据数 | 0/9，0 | 0/9，0 | 0/9，0 | 0/9，0 |
| 恢复后的首个成功，每轮 ms | 4.24 / 6.18 / 5.32 | 4.81 / 3.56 / 8.96 | 7.36 / 7.64 / 6.91 | 6.38 / 6.04 / 7.46 |
| UDP 健康 / 丢 A 回包 / 恢复阶段 | 12/12、12/12、12/12 | 12/12、0/12、12/12 | 12/12、6/12、12/12 | 12/12、6/12、12/12 |
| 每轮主动探测 / 额外业务拨号 | 0 / 0 | 20 / 0 | 2 / 6 | 2 / 0 |

Smart 在主路挂起场景的完成时间分别为 58.08、56.88、56.27 ms。关闭备用后，同一提交等待约 1,202 ms 直至截止。全坏时默认 Smart 试完两个允许出口并返回 502，P50/P95 为 56.92/58.45 ms，关闭备用时为 28.79/29.45 ms。每轮 107 次 TCP 业务请求中，Smart 额外启动 6 次拨号，单请求至多 2 个候选，实际 TCP 业务收据 312 个、UDP 业务收据 36 个，重复收据为零，每个客户端成功都能匹配到同一出口的收据。UDP 黑洞中的 6 个超时请求均到达了源端点一次，未引起内核重发。[服务端时间线、收据与失败](../../tool/kernel-performance/evidence/smart-macos-candidate.json)

健康 P95 的冻结上限为 9 ms，阶段后半段三项 P95 改善线分别为 91.54、103.14、256.73 ms。跨站和慢首包的 Smart 全样本最慢一轮 P95 仍分别为 99.03 和 109.15 ms，首次遇到陌生路径时可能等待慢出口。慢首包阶段后半段合并成功样本，首个业务字节 P50/P95 从 `url-test` 的 59.45/108.48 ms 降至 9.96/11.29 ms。慢大对象后半段按每个成功对象大小除以端到端完成时间，有效吞吐中位数从 423.56 提至 1,125.26 Mbit/s。数值含回环传输和代理建连时间，且此阶段沿用前一阶段的同站历史。单独区分“首包快、大对象持续慢”的验证使用独立回归。[macOS 冻结对照](../../tool/kernel-performance/evidence/smart-loopback-baseline.json) · [候选采样](../../tool/kernel-performance/evidence/smart-macos-candidate.json)

共同限速阶段，Smart 后半段每个站点每轮相邻请求切换次数均为 0。共享瓶颈同时启动 12 个请求，Smart 在途握手的最大值为 12，冻结上限为 13，36 笔全部完成。Linux 原样负载中，Smart 的三轮健康 P95 为 7.37、4.37、4.84 ms，低于该机预设的 11 ms，两个操作系统的自动检查都无预算越界。[实际评估条件](../../tool/kernel-performance/smart-baseline.mjs) · [Linux 基线与候选](../../tool/kernel-performance/evidence/smart-platform/README.md)

## 用户场景与需求回归

| 需求 | 验证入口与观察 |
| --- | --- |
| R1 配置与出口边界 | 覆盖内联及 provider、嵌套/拒绝、过滤、禁 UDP、默认空组拒绝与显式回退、未支持参数标明影响。全部已配置候选失效时，回环目标端没有收到任何业务。 [组约束回归](../../native-kernel/crates/billow-kernel/tests/groups.rs) |
| R2 登录与站点亲和 | 同站首批并发保持一个叶子。两站点在重复访问后分别选 A、B。回归覆盖 `example.co.uk` 的同站子域及 `github.io` 上的独立租户，provider 换端点后旧反馈不能覆盖新成员。 [站点与成员身份](../../native-kernel/crates/billow-kernel/tests/groups.rs) |
| R3 业务质量 | 首包慢与大对象慢分别观测。活动传输采样区分真实下行、HTTP/2 交错上行、接收方空闲与无数据预连接，共同慢后收敛。 [流量阶段回归](../../native-kernel/crates/billow-kernel/src/smart_tcp.rs) |
| R4 当前连接救回与无重放 | 代理端双握手、源站唯一提交和客户端结果三方对应。HTTP 转发、TUN 已缓冲数据、半途断开的上传、取消/半关闭用例覆盖未发业务时的接管及已发业务后的单次交付。 [显式代理](../../native-kernel/crates/billow-kernel/tests/sessions.rs) · [TUN](../../native-kernel/crates/billow-kernel/tests/ios_tunnel.rs) |
| R5 UDP | 新流识别只丢回包的路径，同一 association 内多目标各自保持叶子。真实 Quinn 握手与应用数据、代理端远程解析、QUIC 版本协商、TFTP 协商新端口、Fake-IP 与明确拒绝均有 SOCKS/TUN 回归。 [SOCKS UDP](../../native-kernel/crates/billow-kernel/tests/protocols.rs) · [TUN 包入口](../../native-kernel/crates/billow-kernel/tests/ios_tunnel.rs) |
| R6 网络与配置恢复 | 控制器明确离线会停止探测。单个 DoH 失败时其他目标仍能解析及收发，IPv6-only 叶子不可达时同一请求可经 IPv4 备用接通。Linux 在真实 TUN 中替换默认接口、撤掉默认路由并保留私网 /32、再恢复默认路由，逐次获得真实代理收据。 [解析回归](../../native-kernel/crates/billow-kernel/tests/dns.rs) · [平台路由实验](../../tool/kernel-performance/evidence/smart-platform/README.md) |
| R7 本地历史与解释 | 活动连接的 Smart 叶子与两个服务端逐条核对。诊断区分未选到候选、取消、实际握手失败与备用胜出。带认证清除只影响当前 profile，旧 writer、订阅同名换端点、主动/后台写失败后恢复均有回归。缓存介质不可写时代理仍可转发，清除返回 500，恢复写权限后重试返回 204 并跨重启保持为空。进程在介质恢复前退出，失败的清除意图无法落盘。 [控制器与两端收据](../../native-kernel/crates/billow-kernel/tests/controller.rs) · [持久化、并发与故障恢复](../../native-kernel/crates/billow-kernel/src/groups/smart/history/tests.rs) |

## 已建立 UDP 流的回包间隔

为区分「以后新建的流恢复」与「当前通话丢包」，另开一条 SOCKS UDP 关联，按 20 ms 周期发送 60 个带独立编号的 DNS 请求。仅在 A 的第 25–36 个请求压掉回包，目标仍记录收到的编号。每轮使用一个客户端 UDP socket、一条控制连接和同一目标。先用原版在本机完成三个固定 B 与三个 `url-test` 控制轮次，记录探测字节上限后再测 Smart。这里的业务是合成的持续交互数据，语音编码、抖动缓冲和对讲应用均未参与。[编号流实验代码](../../tool/kernel-performance/smart-udp-stream.mjs) · [冻结负载与控制原始记录](../../tool/kernel-performance/evidence/smart-udp-stream-baseline.json)

| macOS 三轮实测 | 固定 B | url-test | Smart |
| --- | ---: | ---: | ---: |
| 目标按序收到的编号 / 应有编号 | 180/180 | 180/180 | 180/180 |
| 客户端有效回包 / 已发送 | 180/180 | 144/180 | 144/180 |
| 同一流出口改变 / 重复投递数 | 0 / 0 | 0 / 0 | 0 / 0 |
| 每轮回包相邻间隔 P95，ms | 22.00–22.08 | 21.42–22.17 | 21.57–22.84 |
| 每轮最大回包间隔，ms | 22.34–26.19 | 259.81–260.53 | 259.21–259.96 |
| 成功报文每轮 RTT P95，ms | 1.29–1.73 | 1.02–1.44 | 1.48–1.89 |
| 每轮健康探测实际双向 TCP 字节 | 0 | 470 | 470 |

Smart 冷启动的关联在三轮都选了 A，12 个丢回包请求均保留原出口。P95 约 22 ms 掩盖了连续丢包，最长间隔约 260 ms 更接近实时应用可能感受到的停顿。探测字节取自通往健康站点的 SOCKS CONNECT 流，包含 SOCKS 和 HTTP，链路头、操作系统重传及移动无线开销未计入。[逐包收发时间、实际出口和字节数](../../tool/kernel-performance/evidence/smart-udp-stream-candidate.json)

## 真实浏览器与短时资源观测

Chrome 158 实际播放同一段 5 秒视频。每轮从空历史播放一次，执行 8 次同站下载后再次播放，记录 video 元素的 playing、waiting、ended 事件、解码帧数和源端的字节范围。`url-test` 在学习阶段后仍走 A，三轮播放中途停顿 3,579.8、3,578.3、3,580.1 ms，固定 B 为 0。Smart 冷启动走 A，三轮停顿 3,567.4、3,588.0、3,560.5 ms，有记录后均走 B，停顿均为 0，起播时间分别为 16.8、15.3、14.9 ms。6 次均播至末尾，逐次解码 120 帧并取得完整 1,746,868 字节。冷启动的首轮起播耗时 1,878.1 ms，另两轮为 338.2、344.3 ms，首轮从页面开始到第一个等待事件已有约 1,542 ms，原因未定位，该样本保留在结果中。[播放器事件及服务端收据](../../tool/kernel-performance/evidence/smart-client/playback/candidate.json) · [已冻结的播完、帧数及卡顿判据](../../tool/kernel-performance/evidence/smart-client/playback/frozen.json)

同机另跑 10 个阶段，每阶段 240 笔请求。1,600 个一次性站点穿插 800 次对 7 个重复站点的请求。三组均取得 2,400/2,400 个正确且唯一的服务端收据，每组约 5 分 10 秒，以下为实际观测。[冻结资源负载](../../tool/kernel-performance/evidence/smart-client/soak/frozen.json) · [逐阶段采样](../../tool/kernel-performance/evidence/smart-client/soak/candidate.json)

| 进程及本地存储观测 | 固定 B | url-test | Smart |
| --- | ---: | ---: | ---: |
| 观测时长 / 末次累计 CPU 时间，秒 | 309.67 / 1.95 | 311.38 / 2.31 | 311.97 / 3.57 |
| 采样峰值 RSS，字节 | 18,251,776 | 18,530,304 | 22,462,464 |
| 末次状态文件数 / 总字节 | 0 / 0 | 0 / 0 | 7 / 174,545 |
| 实际健康探测次数 | 6 | 12 | 12 |

默认 Smart 在本轮消耗更多 CPU、驻留内存及磁盘空间。首尾各 12 秒空闲窗口的 CPU 时间在 ps 的 0.01 秒分辨率下未见增加。末五个阶段静置后的 RSS 从 22,003,712 逐步增加到 22,462,464 字节，增量 448 KiB。磁盘状态在第二阶段后约维持 175 kB。5 分钟结果尚不足以判定连续运行时的内存是否最终稳定，也不能外推移动端耗电或后台唤醒。需要用同一进程延长负载、观察多轮空闲回收及应用活对象，再判长期内存条件。

## 尚待验收的平台与开销

| 平台 | 已有证据 | 补验条件、责任与观测 |
| --- | --- | --- |
| macOS ARM64 | 显式代理、真实浏览器和持续请求，TUN 数据面由受控设备包覆盖。普通用户打开空 utun 收到 EPERM。 | 有批准的测试机由桌面验证人员运行 CLI/TUN，实际睡眠、唤醒、换接口，记录首次请求、旧流、探测及峰值。 |
| Linux ARM64 | 真实 Linux 内核、显式代理、隔离空间内的 /dev/net/tun、四个路由阶段及服务端收据。 | 物理网卡漫游与整机休眠需要 Linux 宿主验证人员补测。 |
| Windows x64 | 本轮交叉构建发现命名管道编译错误。 | 内核维护者修复后以新提交重建，桌面验证人员在 Windows 原生宿主分别运行显式代理、Wintun、受认证控制器及停机。 |
| Android | VpnService、Kotlin 状态机、控制器到真实内核链路有开发验证，C ABI 用模拟 TUN 描述符执行。 | 移动验证人员需专用已授权真机，打开 VPN，录制 Wi-Fi/蜂窝切换、Doze/恢复、包到达率和间隔、额外流量、唤醒与可测耗电。 |
| iOS | 本机可识别已配对的 iPhone 15 Pro Max，手机现用版本 0.1.11，未安装本轮候选。当前本地可读签名配置没有同时覆盖 Rust 宿主、扩展和 App Groups。 | 有合格签名与专用设备后由 iOS 验证人员测实际 Packet Tunnel 六种状态。取整个扩展的系统 Physical Footprint 峰值，须 ≤ 40,000,000 字节。 |

生产时长负载、移动后台唤醒及电量仍待同机对照。当前播放器和 UDP 数据使用本地受控端点，真实会议客户端的音视频质量、跨公网运营商的路径变化还需要对应应用和网络环境。设备具备条件后必须记录候选字节摘要、网络恢复到首次成功的计时、真实出口与原始系统采样。[平台环境与复验](../../tool/kernel-performance/evidence/smart-platform/README.md) · [iOS 真机测量](../../tool/ios/verify-device.md)

## 复验

在 macOS 或 Linux 分别从原版提交和待验提交构建 release 产物。每份 catalog 指向按二进制 SHA-256 命名的目录。双出口和持续 UDP 均核对 catalog、可执行文件摘要以及对照环境。执行以下命令时两份报告均来自同一台机器，采样期间保持其他负载一致。浏览器用仓内冻结片源，Linux 的 TUN/路由实验在隔离网络命名空间运行。[五平台操作和缺项](../../tool/kernel-performance/evidence/smart-platform/README.md) · [浏览器及持续负载](../../tool/kernel-performance/smart-client/README.md)

```sh
node tool/kernel-performance/smart-baseline.mjs --catalog "$CONTROL_CATALOG" --out control.json
node tool/kernel-performance/smart-baseline.mjs --catalog "$CANDIDATE_CATALOG" --baseline control.json --out candidate.json
node tool/kernel-performance/smart-udp-stream.mjs --catalog "$CONTROL_CATALOG" --out udp-control.json
node tool/kernel-performance/smart-udp-stream.mjs --catalog "$CANDIDATE_CATALOG" --baseline udp-control.json --out udp-candidate.json
node --test tool/kernel-performance/smart-acceptance.test.mjs
```

原候选的附加完整 DNS 套件在 macOS 有两项环境差异，其中同机前代也在相同用例失败。OpenSSL 4.1 拒绝生成有效期为零天的测试证书，改用 OpenSSL 3.6.4 后该例通过。本机连接 127.0.0.2 的首地址耗尽用例预算。Linux 6.8 ARM64 上集成阶段的全部 55 项 DNS 用例通过，R6 单解析器故障有单独回归。[DNS 用例与网络条件](../../native-kernel/crates/billow-kernel/tests/dns.rs)
