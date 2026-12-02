# Billow Rust 原生 Smart 选路验证

2026-12-03 验证的集成内核为 `e03c4f25c9300762b089bacf933aee7198421941`。macOS、Linux 的同一笔请求在主出口握手挂起时，六次均由备用出口接通，源站各收到一次提交。两条线路共同波动时，Linux 三轮的同站后八笔都保持原出口。macOS 60 波、14,400 笔长测均有唯一收据，末 20 波固定工作集的静置 RSS 净增 32 KiB。Windows x64 的 release 交叉链接成功，产物为 PE32+ 可执行文件。Windows 实机代理和隧道、移动平台真机切网和锁屏、iOS 整个 Packet Tunnel 的内存峰值仍待实测。[候选构建及集成用例](../../tool/kernel-performance/evidence/smart-final-e03c4f25/identity.json) · [需求 R1–R8](../requirements/2026-12-02-rust-kernel-smart-policy.md)

## 候选、对照与用户请求

固定健康 B 和 `url-test` 都来自引入 Smart 前的 `296c43e1194c2172d451736456515e4db8d587e7`。macOS、Linux 各自先冻结这两种策略各三轮的时间波动和预算，再在同平台比较集成候选的默认 Smart 与关闭备用拨号的 Smart。种子 20261202。每轮新内核、空历史，15 个阶段共 119 笔，含主动注入的成功、失败和超时。每个平台 714 笔对照、714 笔候选。源站校验请求编号和载荷，客户端核对实际出口及响应摘要。[macOS 冻结对照](../../tool/kernel-performance/evidence/smart-loopback-baseline.json) · [Linux 冻结对照](../../tool/kernel-performance/evidence/smart-platform/linux-baseline.json)

| 每个平台，除注明外均为三轮汇总 | 固定 B | url-test | e03c4f25 Smart | e03c4f25 关闭备用 |
| --- | ---: | ---: | ---: | ---: |
| 成功 / 提交，含全部故障注入 | 345/357 | 309/357 | 342/357 | 339/357 |
| 健康成功 / 提交 | 36/36 | 36/36 | 36/36 | 36/36 |
| 同站首批并发，成功 / 提交，每轮出口数 | 24/24，1 | 24/24，1 | 24/24，1 | 24/24，1 |
| 选中的主路一直挂起，同一笔请求救回 | 0/3 | 0/3 | 3/3 | 0/3 |
| A 握手先阻塞再拒绝，成功 / 提交 | 24/24 | 0/24 | 24/24 | 24/24 |
| A、B 全断，成功 / 提交，源站收据 | 0/9，0 | 0/9，0 | 0/9，0 | 0/9，0 |
| UDP 健康、只丢 A 回包、恢复后的成功 / 提交 | 12/12、12/12、12/12 | 12/12、0/12、12/12 | 12/12、6/12、12/12 | 12/12、6/12、12/12 |
| 每轮主动探测 / 额外业务拨号 | 0/0 | 20/0 | 2/5 | 2/0 |

每个平台默认 Smart 的 15 笔失败来自九次全断后的 HTTP 502 与六次 UDP 等待回包超时。源站留下 312 个 TCP 编号、36 个 UDP 编号，重复均为零。挂起的同一笔业务在 macOS 用时 58.28、57.95、53.85 ms，在 Linux 用时 59.42、55.97、57.20 ms。关闭备用时两平台六笔均等到约 1,200 ms 截止。全断失败 P50/P95 分别为 56.63/58.50 与 63.52/71.34 ms。恢复后首笔在 macOS 为 7.37、6.37、4.67 ms，在 Linux 为 6.23、5.93、7.00 ms。每轮 107 笔 TCP 业务有 5 次额外拨号，单请求最多两个候选。每轮共享瓶颈并发 12 笔，Smart 全部成功，在途业务握手峰值均为 12，上限 13。[macOS 逐笔事实](../../tool/kernel-performance/evidence/smart-final-e03c4f25/macos-loopback.json) · [Linux 逐笔事实](../../tool/kernel-performance/evidence/smart-final-e03c4f25/linux-loopback.json)

| 用户任务与统计口径 | macOS url-test | macOS Smart | Linux url-test | Linux Smart |
| --- | ---: | ---: | ---: | ---: |
| 冷启动首笔耗时，三轮 ms | 4.47 / 4.27 / 4.23 | 5.73 / 4.64 / 4.65 | 5.11 / 4.30 / 4.41 | 4.74 / 3.92 / 3.85 |
| 健康阶段，三轮各自的完成 P95，ms | 4.38 / 4.29 / 4.34 | 4.80 / 4.75 / 4.61 | 6.04 / 4.70 / 5.40 | 8.94 / 4.14 / 5.16 |
| 两站分别偏好不同出口，后半段完成 P50/P95，ms | 53.19/98.80 | 10.58/11.65 | 54.45/108.61 | 9.54/11.70 |
| 单一路径首包慢，后半段首个业务字节 P50/P95，ms | 59.45/108.48 | 9.80/10.67 | 58.60/116.67 | 9.18/12.10 |
| 1 MiB 下载慢，后半段完成 P50/P95，ms | 133.42/262.89 | 6.88/7.77 | 168.30/333.73 | 8.70/9.25 |
| 同一下载，有效吞吐中位数，Mbit/s | 423.56 | 1,220.95 | 280.05 | 965.07 |

健康 P95 冻结上限为 macOS 9 ms、Linux 11 ms。后半段指标按阶段、三轮合并，分别覆盖 36、18、12 笔；每轮的预算由单轮样本重新判断。路径间首包和吞吐收益来自可重放的本地 SOCKS 出口，慢下载阶段沿用已有站点历史。三类内核测试分别核对了真实变快、共同变慢以及不同阶段出现相反证据时的行为。[指标与预算实现](../../tool/kernel-performance/smart-baseline.mjs)

## 同站出口稳定性与条件反转

Linux 6.8 ARM64 在隔离网络命名空间中通过 `tc netem` 给两个 SOCKS 出口的 TCP 回程分别设置 85–120 ms 延迟。每阶段 16 笔、每八笔覆盖八档，三轮各使用相同的逐笔配置对比固定 B、`url-test` 和 Smart。先测两个出口同步变化，再测各自独立排列，第二阶段继承第一阶段历史。每笔读取内核按代理入端口计的 SYN、整形队列计数和实际源站出口。[整形与计数实现](../../tool/kernel-performance/smart-jitter.mjs) · [192 笔原版对照](../../tool/kernel-performance/evidence/smart-jitter-baseline.json)

| 两出口时延轨迹 | e03c4f25 成功 / 提交 | 三轮 P95，ms | 冻结上限，ms | 实际 A / B | 各轮总切换 / 后八笔切换 | 额外 SYN |
| --- | ---: | --- | ---: | ---: | --- | ---: |
| 共同变化 | 48/48 | 519.54 / 504.04 / 513.69 | 538 | 45/3 | 2、2、2 / 0、0、0 | 0 |
| 独立变化 | 48/48 | 520.35 / 521.53 / 505.82 | 539 | 48/0 | 0、0、0 / 0、0、0 | 0 |

两组对照三轮也各有 48/48 个唯一收据，固定始终走 B，`url-test` 始终走 A。Smart 同步波动时每轮早期试走 B 一次，三轮稳定期切换均为零，冻结上限一次。96 笔没有失败、超时、重复或额外拨号；完成时延 P95 在 16 笔中按秩取最大值。这组实验检验请求间时延起伏，单条连接内随机丢包和物理公网仍需对应场景。[集成候选逐笔出口和时延](../../tool/kernel-performance/evidence/smart-final-e03c4f25/linux-jitter.json)

同一内核源码的独立审查使用另一份 macOS release，实物摘要 `a8fcac93…`，与本轮冻结对照使用的 `30936998…` 分别记录。mixed 入口测试首包慢和 1 MiB 下载慢各 96 笔，两次反转的三个阶段末 30/32 笔依次稳定走 B、A、B。另测 128 笔首包与吞吐证据冲突，竞争路径仅得到有限试探。共 320 笔组内业务另加四笔直连备选出口的标定请求，记录含时间、出口与代理侧收据。审查核对 158 项源码清单。集成测试 619 项通过，其中组测试 61 项。四项忽略分别涉及 ZeroTier 身份计算、受权 utun、固定版本的 GOST 和 Sudoku 对端。[独立审查逐笔记录](../../tool/kernel-performance/evidence/smart-final-e03c4f25/independent-review.json) · [实物与测试套件](../../tool/kernel-performance/evidence/smart-final-e03c4f25/identity.json)

## 真实桌面播放器、持续 UDP 与隧道路由

- **浏览器播放。** macOS 上 Chrome 158 播放同一段 5 秒合成视频。Smart 三轮冷启动都走 A，播放中途等待 3,577.4、3,569.2、3,583.7 ms。每轮同站下载八次后都走 B，起播耗时 20.1、13.9、20.7 ms，中途等待均为 0。六次均播完，每次浏览器报告 120 总帧（含丢弃帧），并收到完整的 1,746,868 字节。原版 `url-test` 学习阶段后三次仍停顿约 3.58 秒，固定 B 均为零。[播放器事件与源站收据](../../tool/kernel-performance/evidence/smart-final-e03c4f25/macos-playback.json) · [冻结片源与判据](../../tool/kernel-performance/evidence/smart-client/playback/frozen.json)
- **20 ms 持续 UDP 流。** 三轮各在一条既有 UDP 会话发送 60 个编号请求。服务端依序记录 180/180，均维持 A；每轮刻意丢 12 个回包，客户端收到 144/180。三轮回包间隔 P95 为 21.39、22.46、21.88 ms，最大 259.64、259.25、259.88 ms。每轮实际健康探测 470 字节，达到冻结预算。新 UDP 流在前述丢包阶段最终学会使用 B；已建立的流仍承担原出口的丢包。真实会议应用的编解码和播放缓冲尚待验证。[已建会话记录](../../tool/kernel-performance/evidence/smart-final-e03c4f25/macos-udp.json) · [持续流冻结对照](../../tool/kernel-performance/evidence/smart-udp-stream-baseline.json)
- **Linux 真 TUN。** 隔离空间内的 `/dev/net/tun` 依次经历原默认链路、切换默认接口、只留专网路由、恢复原默认链路。每阶段首笔均成功，分别为 4.34、1.46、1.49、1.87 ms；四笔稍后的请求也成功。源站有八个不同编号。此实验保持本地代理和专网目标可达。[四次路由快照与八个收据](../../tool/kernel-performance/evidence/smart-final-e03c4f25/linux-route.json)
- **缓存介质故障。** 最终 macOS release 在介质仍不可写时检查点连续返回 500，恢复可写后重试 204，重启后已学出口 B 保留。清空历史的分支在恢复写权限后获得 204，重启后选路学习为空。[检查点重试](../../tool/kernel-performance/evidence/smart-final-e03c4f25/macos-checkpoint-retry.json) · [后台写失败](../../tool/kernel-performance/evidence/smart-final-e03c4f25/macos-background-retry.json) · [清除与重启](../../tool/kernel-performance/evidence/smart-final-e03c4f25/macos-clear-control.json)

## macOS 资源与长跑

5 分钟持续代理负载中，每组均完成 2,400 笔唯一请求。固定 B、`url-test`、Smart 的进程 CPU 累计为 1.95、2.31、3.30 秒，采样峰值 RSS 为 18,251,776、18,530,304、22,708,224 字节。Smart 在 311.50 秒内产生 12 次探测，末次 7 个状态文件共 174,903 字节。首尾两个 12 秒空闲窗口在 `ps` 的 0.01 秒分辨率下都未见 CPU 时间增加。Smart 末五个静置 RSS 从 22,167,552 增至 22,708,224 字节，增加 528 KiB。[短时资源逐阶段记录](../../tool/kernel-performance/evidence/smart-final-e03c4f25/macos-soak.json) · [原版对照与冻结负载](../../tool/kernel-performance/evidence/smart-client/soak/frozen.json)

延长实验使用同一进程执行 60 波，每波 240 笔，逐笔等待收据后间隔 40 ms，波后静置 6 秒。前 40 波累计访问 6,400 个高基数域名及 7 个反复访问的登录站，末 20 波重复固定 480 个请求编号对应的目标，业务提交编号仍逐笔唯一。首尾各空闲 12 秒，每波结束和静置后各采样一次，每个进程共 123 次采样。冻结条件为 14,400 个唯一成功收据、零失败、零重复、静置活动连接数为零、Smart 落盘行数不超过 512、单份历史文件最多 524,288 字节。另报告末 20 个静置 RSS 的首尾、极值、上升和下降次数；实验前未给 RSS 指定数值阈值。[预先登记的协议](../../tool/kernel-performance/evidence/smart-soak-extended/protocol.json) · [冻结对照和摘要](../../tool/kernel-performance/evidence/smart-soak-extended/frozen.json)

开发版原脚本只等显式代理就绪。开发快照的一次运行和后续提交的三次尝试均在控制器第一次采样时被拒绝，均为零样本、零业务。复测在第一条样本前等待控制器接收连接。前后的脚本、原始对照及校正后两种策略的对照均已归档；请求时序、两秒截止、采样间隔和门槛保持原协议。两组对照进程曾在同一台 Mac 上同时运行，最终 Smart 的开头也与播放器或五分钟基准部分重叠，CPU/RSS 均为待测内核进程观测。本页不从这些数字推断整机或移动设备耗电。[准备阶段记录](../../tool/kernel-performance/evidence/smart-soak-extended/readiness-history.json) · [脚本和复算方法](../../tool/kernel-performance/smart-client/README.md#60-波固定工作集)

| 60 波单进程运行 | 唯一成功收据 | 时长 / CPU，秒 | 采样峰值 RSS，字节 | 状态行数 / 全部文件字节，采样最大值 | 主动探测次数 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 原始固定 B | 14,400 | 1,024.47 / 14.75 | 18,399,232 | 0 / 0 | 18 |
| 原始 url-test | 14,400 | 1,025.74 / 15.36 | 18,563,072 | 0 / 0 | 36 |
| 等待就绪后固定 B | 14,400 | 1,025.03 / 8.05 | 18,579,456 | 0 / 0 | 18 |
| 等待就绪后 url-test | 14,400 | 1,025.01 / 8.01 | 18,563,072 | 0 / 0 | 36 |
| 等待就绪后 e03c4f25 Smart | 14,400 | 1,029.54 / 19.26 | 25,247,744 | 512 / 185,329 | 36 |

| 末 20 波固定工作集 | 静置 RSS 首点 → 末点，字节 | 最低 / 最高，字节 | 首尾差，字节 | 相邻 RSS 上升 / 下降次数 | 此 20 波 CPU，秒 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 原始固定 B | 13,352,960 → 13,352,960 | 13,352,960 / 13,352,960 | +0 | 0 / 0 | 5.36 |
| 原始 url-test | 18,563,072 → 13,664,256 | 12,828,672 / 18,563,072 | -4,898,816 | 3 / 2 | 4.16 |
| 等待就绪后固定 B | 13,156,352 → 13,287,424 | 13,074,432 / 13,336,576 | +131,072 | 5 / 4 | 2.46 |
| 等待就绪后 url-test | 13,205,504 → 13,254,656 | 13,074,432 / 13,385,728 | +49,152 | 4 / 2 | 2.43 |
| 等待就绪后 e03c4f25 Smart | 25,214,976 → 25,247,744 | 25,214,976 / 25,247,744 | +32,768 | 2 / 0 | 6.50 |

全部五次运行均为零失败、零重复，每次的 60 个静置点都没有活动连接。Smart 结束时 7 个状态文件合计 185,054 字节；采样时全部文件之和已能给单份历史文件大小提供上界。Smart 首尾两个 12 秒空闲窗口分别累计 0.00、0.00 秒 CPU。所有阶段的静置、活跃和末次 RSS/CPU、打开的连接与持久化行数都可逐点复算。[最终候选 123 个原始样本](../../tool/kernel-performance/evidence/smart-final-e03c4f25/macos-soak-extended.json) · [固定 B 重测](../../tool/kernel-performance/evidence/smart-soak-extended/ready-fixed.json) · [url-test 重测](../../tool/kernel-performance/evidence/smart-soak-extended/ready-url-test.json)

Smart 前 40 波静置 RSS 从 20,545,536 增至 25,214,976 字节；固定工作集的末 20 波只出现两次各 16 KiB 的上升，另外 17 对相邻样本持平，净增 32 KiB。原版同夹具两组的末段净增分别为 128 KiB 和 48 KiB。这个窗口中没有逐波持续上升，绝对峰值及累计 CPU 仍明显高于同夹具的两组原版。17 分钟单次观测无法判断连续数日使用的回收行为。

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

## 平台覆盖与未完成项

| 平台 | e03c4f25 实测或构建 | 待补的原生验收 |
| --- | --- | --- |
| macOS ARM64 | 本地显式代理、Chrome、持续 UDP、资源采样和持久化。此前普通用户创建临时 utun 收到 EPERM。 | 具备系统隧道权限的桌面验证人员测实际 TUN、接口漫游、睡眠唤醒和存量会话。 |
| Linux ARM64 | 显式代理、两出口真实整形、隔离空间内 /dev/net/tun 与路由变更。 | Linux 宿主验证人员测物理网卡漫游和整机睡眠唤醒。 |
| Windows x64 | 对固定提交的 release 执行 GNU 交叉链接并核对 AMD64、PE32+、19,150,336 字节及完整 SHA-256。 | Windows 验证人员在原生宿主测显式代理、Wintun、命名管道权限、恢复及停机。 |
| Android | Android 接入逻辑与集成套件的受控描述符测试，先前宿主状态机验证见平台清单。 | 移动验证人员在专用设备上验证 VpnService、Wi-Fi/蜂窝切换、Doze 恢复、探测流量、唤醒及耗电。 |
| iOS | Packet Tunnel 接入逻辑和受控描述符测试。配对 iPhone 上现用 0.1.11，系统没有可用于本候选宿主和扩展的匹配签名。 | 在有签名的专用设备上验证换网、锁屏和恢复，测整个 Packet Tunnel 扩展的 Physical Footprint 峰值，要求 ≤ 40,000,000 字节。 |

整日使用、语音或会议客户端体验、跨公网与运营商路径波动尚未覆盖。实机复验需同时保留二进制摘要、网络恢复到首笔成功的时间、源站收据和系统采样。[五平台环境与操作](../../tool/kernel-performance/evidence/smart-platform/README.md) · [iOS 真机入口](../../tool/ios/verify-device.md)

## 已保留的早期失败

- `d4a365d` 的同站共同波动 3/3 轮均在后八笔切换两次，超过一次上限。其 Windows 命名管道编译缺少本地标志，`593eed47` 只修正 Windows 调用，随后取得可审查的 x64 PE。对应阶段的数值、修复前测量、编译错误及当时的环境缺项完整保留。[开发候选报告](2026-12-03-rust-smart-policy-d4a365d.md) · [前次 Windows 修复](../../tool/kernel-performance/evidence/smart-platform/windows-593eed47.json)
- 临时候选 `3d4ac22` 与多个构建同时运行时，Linux 零号轮 12 笔健康请求均成功，P95 为 19.10 ms，超过 11 ms 上限。失败是当次实测，不能据此把成因单独归结到并行负载。最终提交的 Linux 测量在构建结束后执行，使用原来的 11 ms 上限，三轮最高为 8.94 ms。[临时候选全部样本及失败检查](../../tool/kernel-performance/evidence/smart-platform/linux-3d4ac22.json)

## 复算与重放

在仓库根目录执行以下命令，复算冻结预算、实际出口、服务端回执、播放器等待时间和资源采样。Node 检查也回算了已归档的开发候选失败，从而保留原来的判据。

```sh
base=tool/kernel-performance
records="$base/evidence/smart-final-e03c4f25"
node --test "$base"/*.test.mjs
python3 "$base/smart-client/verify.py" "$records/macos-loopback.json" --candidate-directory "$records"
python3 "$base/smart-client/verify-extended.py"
```

用 `smart-baseline.mjs`、`smart-udp-stream.mjs` 和 `smart-jitter.mjs` 重新测量时，传入待测 release 的 `--catalog`、同平台原版输出的 `--baseline` 及独立 `--out` 路径。Linux jitter 需要独立网络命名空间和 NET_ADMIN，TUN 另需 /dev/net/tun。浏览器复测固定 Chrome 版本及归档片源。[双出口基线](../../tool/kernel-performance/README.md#rust-smart-双出口基线) · [隔离测试命令](2026-12-03-rust-smart-policy-d4a365d.md#复验) · [播放器和长跑命令](../../tool/kernel-performance/smart-client/README.md)
