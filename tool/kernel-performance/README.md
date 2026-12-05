# Billow Rust 性能基线

`benchmark.mjs` 用相同的本地受控负载比较 Rust 0.1.3、Rust 0.1.4 和仓库锁定的 Mihomo。0.1.3 对应需求中的历史参照，0.1.4 对应此次开工版本。采样轮次轮换运行顺序。各内核单独运行，使用临时目录、随机回环端口与同一份逻辑配置。

## 采集回环对照

准备当前平台两个 Rust 发布版的 `billow-kernel` 执行文件，保留发布包来源以及包和内核校验值。也可使用两个 Git 标签按同样的 release 配置编译，`--origin` 记录所用来源。Mihomo 复用 `tool/kernel-compat/baseline.mjs` 的校验和缓存。可显式传 `--mihomo` 指定文件，采集会核对它的 SHA-256 与锁定二进制是否相同。

```sh
node tool/kernel-performance/benchmark.mjs --collect --rust-013 <runtime-0.1.3> --rust-014 <runtime-0.1.4> --origin "published release runtime" --out <results.json>
node --test tool/kernel-performance/benchmark.test.mjs
```

- 默认三轮，每轮每个内核分别经过基础配置和 20,000 条确定性域名规则的配置启动，并验证首个代理请求的出口和完整载荷。
- 内核混合端口接收 HTTP CONNECT 请求。实际出站是另一个本地 CONNECT 中继，按正常、60 ms 单向附加延迟，以及该延迟叠加最大 20 ms 方向内抖动运行。受控终点校验上传 SHA-256，客户端校验下载 SHA-256 和两侧路由标记。
- 每种条件运行 8 MiB 上传、下载。上传窗口和停顿取自受控终点实际收到的请求体，下载取自客户端实际收到的响应体。终点和客户端用同一单调时钟。每个长传输记录首个与末个载荷块的时刻，短探针从首个载荷块到达时开始调度。只有探针请求区间与载荷窗口相交才计入并行整体耗时。有效吞吐以端到端请求时长和校验通过的字节数计算。断流实验在传输首个载荷抵达后切断实际出站，中断期间发起失败探针，随后开启出站并测量首个成功请求。
- 进程样本覆盖首次成功请求后、带规则启动后、空闲、活跃期、活跃结束和每轮重载。记录 Windows 工作集及进程寿命内的峰值、私有字节、CPU 时间、线程、句柄和内核 `/connections` 的活跃连接计数。Linux 使用进程 RSS、CPU 时间和 `/proc` 的峰值，macOS 桌面用 `ps` 读 RSS 和 CPU 时间。关联活跃期的实际持续时间、完成请求数和已验证字节量后比较 CPU。
- 切换节点、无效配置更新和成功重载通过内核控制接口触发。记录接口状态、首个实际可用请求及其出口。启动样本是新内核进程，操作系统文件缓存会影响各轮表现。

环境、三个二进制的身份与哈希、负载配置、原始逐次样本、分布和失败计数写入同一份 JSON。`--rounds`、`--rules`、`--payload-mib`、`--delay-ms`、`--jitter-ms`、`--outage-ms`、`--activity-ms`、`--resource-interval-ms`、`--idle-ms` 和 `--cycles` 可调整。延长活跃采样时同步设定间隔并保留前后对等空闲样本。避免在编译、差分或其他持续高负载作业期间采集正式数据。

### 采集候选构建

候选采集前，由构建方归档对应提交的产物及构建清单。桌面开发可运行下列入口，从当前 `HEAD` 的 Git 归档在临时目录中执行带 `desktop-tun` 的锁定 release 构建，输出候选产物及单平台构建清单。

```sh
node tool/kernel-performance/candidate-build.mjs --out <artifact-directory>
node tool/kernel-performance/benchmark.mjs --collect --rust-013 <runtime-0.1.3> --rust-014 <runtime-0.1.4> --origin "published release runtime" --candidate <built-executable> --commit <full-sha> --candidate-builds <artifact-directory>/candidate-builds.json --out <results.json>
```

采集核对当前检出、内核版本、运行架构及构建清单，从候选文件读取实际字节并核对 SHA-256。成功后将同一份字节写入本轮临时执行文件，探测版本并运行，报表记录其目标架构和构建来源。发布包的测量使用发布构建方另行归档的随包产物。

### 证据覆盖范围

回环脚本的延迟加在实际出站字节流，系统 TCP 的拥塞窗口、包丢失和重传仍需在受控网络或网卡上测量。HTTP 流量基线只代表这个协议和入口。真实系统代理与 TUN/VPN、UDP、设备切网、休眠和 App 正常入口的操作时间需另取相应平台证据。生产规则集、真实持续在线及周期资源回收需加实际任务负载。iOS 真机的扩展峰值使用 `Physical Footprint`，复用 [设备验证入口](../ios/verify-device.md) 和 [内存测量场景](../../docs/testing/2026-11-23-ios-rust-extension-memory.md)。

## 加密出站的高延迟对照

在 Linux 上准备同架构 release 二进制，安装 Python 3.11+、iproute2、ethtool 和 OpenSSL。用该平台锁定的 Mihomo 并记录构建来源和校验值。

```sh
sudo unshare -n python3 tool/kernel-performance/tls-wan.py <Billow候选> <Rust-0.1.3> <Mihomo> > tls-wan.json
```

脚本在独立网络命名空间用 `tc netem` 对节点 TCP 连接的两个方向分别限速到 24 Mbit/s，比较 2 ms RTT、200 ms RTT、叠加单向 20 ms 抖动及 0.2% 随机丢包。短时断流场景在首个载荷块到达后双向丢包 1.2 秒。每轮走 HTTP CONNECT 并验证源站 TLS，传输 8 MiB 后按 SHA-256 校验，同时记录并发 1 KiB 请求的首字节耗时、节点转发记录、RSS、CPU 时间和文件描述符。该采集按需执行。

加上 `--protocols shadowsocks` 可使用 Shadowsocks AES-256-GCM。`--direction upload` 切换到长上传，源站计算已接收数据的摘要并返回给客户端，源站首次读到载荷后触发并发短下载和断流。客户端每次最多写 64 KiB。客户端写完后，测试最多等待 60 秒收取源站确认，并记录源站读取进度及最长块间停顿。`--outage-rounds` 可单独指定断流轮数，默认每种协议、每个内核做一次。

节点连接使用 `127.0.0.2`，源站连接使用 `127.0.0.1`。共用地址的额外压测捕获了 Mihomo 对端环路保护造成的五次握手失败。分开地址后，两侧各 2,400 次请求均通过校验。 [夹具对照数据](evidence/2026-12-05-anytls-reuse-recovery.json)

2026-12-04 的 Linux arm64 候选在四种网络条件下完成 20 次大下载和 160 次短请求，全部通过载荷校验。两个协议各经历一次 1.2 秒断流，恢复后首个成功短请求分别耗时 0.827 秒和 0.834 秒。200 ms RTT 无丢包时，Reality + Vision 的候选下载耗时为 4.68–8.25 秒，Mihomo 为 4.70–8.48 秒。 [逐轮记录](evidence/2026-12-04-reality-anytls-wan.json)

12-05 用 `--rounds 8 --protocols reality-vision --profiles high-rtt` 再做八组交替对照。200 ms RTT、每方向 24 Mbit/s、无配置丢包时，Billow 和 Mihomo 的 8 MiB 下载有效吞吐中位数分别为 1.694 和 1.687 MiB/s，并行短请求首字节 P95 分别为 2.279 和 2.181 秒。两侧各 8 次下载、64 次短请求均通过校验。 [复测数据](evidence/2026-12-05-reality-rtt-followup.json)

AnyTLS 复用故障实验只丢弃一条已缓存 TCP 连接双向的包，节点仍能接收新连接。旧 Billow 等到客户端 12 秒超时，旧连接仍在。修复版在 3.01 秒结束受影响的请求并回收旧连接，后续请求通过新连接完成并通过载荷校验。连续六轮资源回收对照中，本地 FIN 修复前有两轮分别耗时 33.99 秒和 35.07 秒，修复后六轮均在 6.71–11.33 秒内清空连接并回到初始文件描述符数。修复后 1,440 个请求有两次在源站 TLS 握手阶段提前结束。 [复用与回收记录](evidence/2026-12-05-anytls-reuse-recovery.json)

带 `--rounds 3 --protocols trojan-reality --profiles local high-rtt` 可复跑 Trojan Reality 对照。200 ms RTT 下两侧各完成 3 次 8 MiB 下载和 24 次短请求，载荷校验全部通过。Billow 与 Mihomo 的下载吞吐中位数分别为 1.681 和 1.687 MiB/s，进程峰值 RSS 分别为 14.37 和 38.83 MiB。 [Trojan Reality 逐轮数据](evidence/2026-12-05-trojan-reality.json)

### 12-05 Shadowsocks 长传输

Linux arm64 上以 Rust 0.1.3 与随包 Mihomo v1.19.34 对照当前候选。HTTP CONNECT 入口下，候选和 Mihomo 分别完成 11/11 次 8 MiB 下载与 88/88 次短请求。0.1.3 的 11 次长请求均到达源站，客户端未收到正文，短请求为 88/88。200 ms RTT 无配置丢包时，候选和 Mihomo 的下载吞吐中位数分别为 1.788 和 1.794 MiB/s。在成功开始下载后施加两次 1.2 秒双向断流，候选恢复后首个成功短请求耗时 0.607–0.613 秒，Mihomo 为 0.607–0.610 秒。0.1.3 在断流触发前已结束长请求。

三个内核各通过 11 次上传与 88 次并发短请求。丢包上传核对采用单独的回执等待窗口，Mihomo 有一轮在客户端写完后，源站继续读取了 15.11 秒才收齐正文。200 ms RTT 无配置丢包时，候选与 Mihomo 的上传吞吐中位数分别为 1.789 与 1.793 MiB/s。叠加丢包的上传吞吐中位数为候选 0.591、0.1.3 为 0.854、Mihomo 为 0.419 MiB/s，三轮的观测范围有重叠，上传吞吐改善仍待验证。200 ms RTT 下并行短请求的首字节 P95，候选下载负载下为 1.675 秒，Mihomo 为 1.478 秒。 [逐轮数据与校验值](evidence/2026-12-05-shadowsocks-wan.json)

另通过 Linux 实际 TUN 设备，以两端独立命名空间的 veth 施加 200 ms RTT。路由表、TUN 接口收发计数及 Mihomo 对端转发记录均确认该路径。无丢包下载和短时断流下载各跑一次，候选与 Mihomo 都通过 8 MiB 校验，0.1.3 两次均未收到正文。断流上传各跑一次，三个内核的源站都收到完整 8 MiB，候选与 Mihomo 的客户端收到正确摘要，0.1.3 客户端在收到确认前断开。三种 TUN 负载下每个内核各 24 次并发短请求均通过。此处断流由 `netem` 施加，真机无线切网另作验收。

#### 短请求分段与加密缓冲

保持 200 ms RTT 和每方向 24 Mbit/s 重跑八组下载，记录本地 TCP 建连、CONNECT 响应、TLS 握手、首个 HTTP 响应及每批短请求开始时的整形队列。改动前候选和 Mihomo 均通过 8 次长下载及 64 次短请求。只取与长下载重叠的样本，首字节 P95 分别为 1.165 和 1.530 秒，范围分别为 0.629–1.697 和 0.707–1.548 秒，前次候选 P95 更高的顺序未稳定复现。Billow 在出站拨号后返回 CONNECT 成功，Mihomo 先回复再拨号。分段用于定位各内核自身的等待，客户端首字节用端到端时间比较。一批较慢的请求开始时，节点回程共享整形队列积压 1,847,080 字节。

Shadowsocks AEAD-2017 将每帧正文直接加密进复用的发送队列，非流式 UDP 也直接在输出缓冲中加密正文。macOS arm64 使用 AES-256-GCM 对内存传输交替测五轮。缓冲预热后封装 64 MiB 的分配和扩容次数从 40,960 次降为 0；5,000 条每条写入 1 KiB 的短连接从 220,000 次降为 105,000 次；50,000 个 1 KiB 数据报从 1,000,000 次降为 900,000 次。这项计数只覆盖编解码及缓冲路径。

以改动前的同版 Billow 和 Mihomo 交替对照，三个内核各完成十一轮 200 ms RTT 下载、四轮高 RTT 或叠加丢包上传，以及一轮 240 Mbit/s 下的 64 MiB 上传，全部通过源站或客户端摘要核对及并发短请求校验。八轮复测中，下载吞吐中位数分别为候选 1.751、改动前 1.776、Mihomo 1.776 MiB/s。候选与改动前的下载并行短请求首字节 P95 在三轮试采中分别为 1.608 和 0.965 秒，在八轮复测中分别为 1.342 和 1.535 秒。尾延迟的排序随轮次变化，丢包上传吞吐的观测范围也有重叠。 [分配计数、分段时延与真实对端对照](evidence/2026-12-05-shadowsocks-send-queue.json)

### 12-05 双栈直连 DNS 回退

本地 DNS 对可用地址族延迟 240 ms，超过配置的 100 ms `ipv6-timeout`。内置 `DIRECT` 和命名直连各发一次 HTTP CONNECT，再核对对端回显。macOS arm64 上较早解析出的地址拒绝连接。Rust 0.1.19 发布包的四次请求均在约 104–105 ms 返回 502。候选和 Mihomo v1.19.34 均完成四次转发，分别耗时 251–253 ms 和 248–256 ms。较早返回的 IPv4 地址可用而 AAAA 延迟 1 秒时，候选的两次请求在 103–104 ms 完成。另有集成用例把可用地址推迟到原拨号期限之后，确认请求返回 502。 [逐次 DNS 查询、转发结果和二进制哈希](evidence/2026-12-05-direct-dns-fallback.json)

Linux arm64 在隔离网络命名空间丢弃较早地址的 SYN。按 `rust-v0.1.19` 构建的基线四次均触及客户端 3 秒等待上限。候选四次均完成回显，耗时 243–248 ms。Mihomo 在 IPv4 答案迟到时两次均成功，在 IPv6 答案迟到时两次均触及等待上限。较早返回的 IPv4 地址可用时，三方均在 103–110 ms 内完成。 [Linux 逐次结果](evidence/2026-12-05-direct-dns-fallback.json)

现有 iOS 隧道回归用 40 ms 的 `ipv6-timeout` 和延迟 220 ms 的可用 AAAA，覆盖 Fake-IP 恢复域名、HTTP 嗅探改写和显式 IP。规则先在主 DNS 解析 IPv4，出站再通过专用 DNS 获得可用的 IPv6。三个请求均核对双向载荷，显式 IP 分支同时核对 DNS 计数未增加。 [隧道回归](../../native-kernel/crates/billow-kernel/tests/ios_tunnel.rs)

同一回归在 `rust-v0.1.19` 内核上等不到 IPv6 对端，候选的 40 项隧道测试全部通过。使用 QUIC 对端和 Country.mmdb 运行 macOS 上的 T22 DNS 对照，192 项均与 Mihomo 一致。 [DNS 对照结果](evidence/2026-12-05-direct-dns-fallback.json)

## Windows x64 实测基线

2026-11-29 12:31 开始，Windows `10.0.26300`，Intel i7-9700F，Node `v26.4.0`。采样机有常规后台负载。本工具在独立临时目录及回环端口逐个运行三个发布内核，和编译、差分任务错开。三个内核各三轮，54 次长传输和 270 次在载荷窗口内重叠的短请求均通过载荷及出口检查。27 次上传均记录到接收端载荷的块间停顿。九次出站中断均观测到截断、拒绝和恢复，27 次无效配置重载均保留旧出口。采样进程已全部退出。[v2 原始数据和二进制 SHA-256](evidence/windows-loopback-baseline-v2.json)

先前一轮的上传停顿取自短确认响应，短请求的重叠条件使用长请求的结束时刻。以下统计使用按载荷窗口重跑的 v2 数据。[v1 原始记录](evidence/windows-loopback-baseline.json)

| 指标 | Rust 0.1.3 | Rust 0.1.4 | Mihomo v1.19.34 |
| --- | ---: | ---: | ---: |
| 正常下载有效吞吐中位数，Mbit/s | 723.1 | 530.6 | 566.8 |
| 附加延迟下下载有效吞吐的中位数与范围，Mbit/s | 107.2（105.6–110.2） | 104.3（103.5–108.9） | 102.8（99.2–102.9） |
| 附加延迟下上传有效吞吐中位数，Mbit/s | 115.7 | 119.6 | 117.1 |
| 附加延迟上传最长块间停顿中位数，ms | 69.3 | 72.1 | 67.8 |
| 附加延迟下载时并行短请求 p95，ms | 339.3 | 373.1 | 377.8 |
| 断流恢复至首个成功请求中位数，ms | 251.1 | 249.0 | 238.1 |
| 大规则配置启动至首个成功请求中位数，ms | 114.8 | 243.3 | 112.3 |
| 大规则配置空闲工作集中位数，MiB | 23.03 | 23.08 | 34.15 |
| 进程峰值工作集的中位数，MiB | 38.46 | 38.63 | 46.91 |
| 切节点至首个成功请求中位数，ms | 11.4 | 12.5 | 43.4 |
| 合法重载至首个成功请求中位数，ms | 64.6 | 66.0 | 138.4 |

回环附加延迟下，两个 Rust 下载吞吐的观测范围重叠。对此路径评估吞吐优化时，先按同配置重复采样并锁定范围。以这三轮为例，候选正常下载中位数的保持线为两份 Rust 观测下限中的较高值 525.64 Mbit/s，附加延迟下载的改善线为两份 Rust 观测上限中的较高值 110.17 Mbit/s。使用原始精度计算，其他平台和网络条件各自采集。

两个 Rust 版的重载后活跃连接采样均为 0。Mihomo 第 2 轮重载后的三次采样均为 1，第 1 和第 3 轮均为 0。Rust 0.1.4 的三轮进程样本中，重载后最高空闲工作集较首个空闲值增加约 1.49–2.27 MiB。下一次 Windows 试采样可从 `--activity-ms 60000 --resource-interval-ms 5000 --cycles 20 --idle-ms 2000` 开始，取得约 12 个活跃期进程样本和 20 个重载后的空闲样本。以连接归零耗时、进程资源的波动区间和工作集是否继续增长为依据，确定正式长跑的时长和恢复阈值。当前活跃 CPU 区间不足以单独确定生产负载的 CPU 改善门槛。

## 交付核对

`node tool/kernel-performance/benchmark.mjs --verify` 默认读取 `tool/kernel-performance/evidence/delivery.json` 和 `tool/kernel-performance/evidence/candidate-build/candidate-builds.json`。两者可分别用 `--evidence <file>` 与 `--candidate-builds <file>` 指定，也可设置 `BILLOW_PERFORMANCE_EVIDENCE` 与 `BILLOW_PERFORMANCE_CANDIDATE_BUILDS`。默认清单及证据目录在 Git 忽略范围内，便于在最终候选提交形成后归档。

交付执行者先从各平台候选构建任务取得同一候选提交的构建清单和实际产物，再收集测量清单及原始场景。桌面产物是随包内核，Android 是 APK 中的 `libbillow_kernel.so`，iOS 是实际安装的 Packet Tunnel 扩展可执行文件。签名后上机的扩展按所测安装包的最终字节归档，同步保留构建或签名作业来源。交付时将构建方的产物及身份作为独立输入提供给核对命令。

候选构建清单 `format` 为 `billow-performance-candidate-builds-v1`，包含 `commit`、Rust 内核 `version` 和按 `windows`、`macos`、`linux`、`android`、`ios` 分键的 `platforms`。各平台记录 Cargo 风格的 `target`、归档内 `artifact` 相对路径、产物 `sha256` 及构建作业来源 `source`。候选采集只需要运行所在平台的一条记录。交付核对会读取并计算五平台实际产物的 SHA-256，再用这些构建身份比对原始候选测量。

清单的 `format` 为 `billow-performance-delivery-v2`，`commit` 为候选的完整 Git 提交，`platforms` 按 `windows`、`macos`、`linux`、`android`、`ios` 分键。各平台只提供以下核对输入。

- `sources` 为四个构建各自的原始观测文件。每项写 `path` 和 `sha256`，引用位于清单所在目录内。
- `goals` 按 `evidence.mjs` 的 `requiredChecks(platform)` 分键，值为 `maintain` 或 `improve`。目标根据基准数据及需求在候选测量前确定。保持项以两个 Rust 基线的观测波动区间约束，改善项要求候选中位数超过两份 Rust 基线的观察范围，Mihomo 作为对照记录。

每个原始观测文件 `format` 为 `billow-performance-observations-v1`。记录 `platform`、用于核对设备及测试环境一致性的 `environment`，以及 `engine` 的 `id`、`version`、`sha256` 和 `sourceRef`。引擎 ID 为 `rust-0.1.3`、`rust-0.1.4`、`mihomo`、`candidate`。Rust 基线的 `sourceRef` 为对应发布提交，桌面 Mihomo 为 `v1.19.34`，移动端 Mihomo 为仓库锁定的源码提交，候选为最终 Git 提交。候选另记录 `target`。其 `sourceRef` 和 `version` 须匹配实际检出及该提交中的 Rust 内核包版本，`target` 与 `sha256` 须对应候选构建清单的归档产物。同平台四份内核身份和哈希需要分别记录。

原始 `observations` 数组中，每条记录写 `scenario`、`round`、采集器生成的 `captureId`、ISO 采样时间 `capturedAt`、标识配置和网络负载的 `workload` 与 `metrics`。场景取 `requiredChecks(platform)` 中指标键最后一个点之前的部分，`metrics` 的字段取点之后的部分。各构建按同一场景和轮次提供至少三次独立观测。相同轮次须使用同一 `workload`，重复轮次、采集标识或同场景重复采样时间会被拒绝。成功率用 0 到 1 的比例，长跑内存增长量以零为下限。

- 候选的 `long-run` 每轮附 `duration-hours`、`idle-noise-bytes`、`expired-flows`、`expired-queues` 和 `unexpected-stops`。`failed-reload` 的各轮写 `status`、`before-exit`、`after-exit`、`after-request-verified`。用实际请求校验失败重载前后的出口。
- iOS 候选补充 `physical-footprint.startup`、`physical-footprint.locked-idle`、`physical-footprint.concurrent-forwarding`、`physical-footprint.reload`、`physical-footprint.network-switch`、`physical-footprint.repeated-recovery`。各场景记录真机的 `physical-device`、`instrument`（`Physical Footprint`）、`termination-count` 和字节 `peak-bytes`。同一物理设备完成六类采样，保留 Instruments 输出与系统终止原始材料供交付复核。

核对命令从原始观测取值并复算结果。缺少报告、平台、配对轮次、候选身份、校验匹配的原始引用或必要结果时返回非零。

## Rust Smart 双出口基线

Smart 的独立工作负载使用两个仅监听回环的 SOCKS5 出站和两个合成站点。每个出站将 TCP 流交给对应站点的 HTTP 接收器，UDP 报文送至独立的回环数据报接收器。目标端记录测试提交 ID 和实际叶子名，客户端验证回包 ID 或 1 MiB 响应的 SHA-256。每条 UDP 请求新建 association，发送带唯一问题名的有效 DNS A 查询，核对事务、问题与含出口标记的 A 响应；丢回包时保留服务端单次接收记录。两个节点的健康探测端点始终正常，A 的探测时延更短。每轮创建全新的内核及空状态目录。

1. 在原始内核提交的检出中执行已有构建命令，保留产物及 catalog。基线运行校验 catalog 中记录的 SHA-256 并执行同一份二进制快照。基线工具与候选构建可以来自不同检出。
2. 基线由固定健康出口 B 和 url-test 交替运行三个轮次。每轮使用相同的 15 个阶段和固定种子。保留逐请求数据、真实提交、握手尝试、阶段时间线、操作系统、CPU、构建 SHA 与 SHA-256。
3. 在相同机器、OS 和 Node 版本使用候选构建清单与已冻结的基线。工具各跑三轮 Smart 默认模式，以及设置 `BILLOW_SMART_DISABLE_BACKUP=1` 的相同 Smart 配置。后者应只关闭额外拨号，两个成员和学习机制保持可用。候选结果包含对照文件 SHA-256、全部失败和超时。超出预算时仍会保存结果，并以非零退出。

```sh
node tool/kernel-performance/candidate-build.mjs --out <原始构建目录>
node tool/kernel-performance/smart-baseline.mjs --catalog <原始构建目录>/candidate-builds.json --out <基线.json>
node tool/kernel-performance/smart-baseline.mjs --catalog <候选构建目录>/candidate-builds.json --baseline <基线.json> --out <候选.json>
node --test tool/kernel-performance/smart-baseline.test.mjs
```

2026-12-02 的 [macOS ARM64 原始对照](evidence/smart-loopback-baseline.json) 采自 `296c43e1194c2172d451736456515e4db8d587e7` 的锁定 release 构建。714 个业务请求覆盖同站并发、双站交叉、单出口慢首字节、慢大对象、同站共同慢、主线路受阻、全部出口失效、恢复、共享瓶颈并发、UDP 有效回包与丢回包。3 轮 url-test 在 A 阻塞时成功 0/24，固定 B 成功 24/24；UDP 丢 A 回包时分别为 0/12 和 12/12。hang-A 在 420 ms 后明确拒绝。独立的 hang-incumbent 阶段让刚才成功的实际出口永久不回应 SOCKS 握手；六个控制样本均触及客户端截止时间。候选 Smart 的三个轮次须各自用同一次客户端提交、源站收据及真实拨号时间线，证明备用在主路仍等待时已启动并成功接管。

- 正常请求成功率保持 100%。六个控制轮次的健康 P95 为 4.29–6.54 ms，据最大值加波动范围上取整冻结本机 P95 上限 9 ms。跨站、慢首字节与慢大对象的后半段分别取 url-test 轮次 P95 下界减轮间波动作为改善线，并验证两个站点各自偏好实际较快的出口。
- 每次请求最多新增一次备用拨号；共享瓶颈下同时发起 12 个客户端请求，原始峰值为 12，冻结在途握手峰值上限为 13。已执行两次的业务提交、无法和目标收据对应的客户端成功、全部失效时到达目标的提交均为零容忍。
- 每轮对健康端点尝试拨号的次数单独计数，包含没有得到应答的探测。固定出口为 0，三轮 url-test 各为 20，候选每轮至多 20 次。共同慢阶段后半段逐站计算相邻成功请求的换路数，沿用控制上界 0。UDP 丢回包阶段后半段按实际 B 出口收据和完整 DNS 回应计算恢复率，沿用固定健康出口三轮的下界 100%。
- 成功时延单列，`elapsedMs` 保留失败与超时。首个业务响应字节在客户端测量；持续大对象记录接收间隔和校验字节数。客户端截止时间 1200 ms，UDP 回包窗 180 ms。顺序 TCP 请求列出实际尝试过的出口；并发阶段用总拨号与在途峰值约束。
- 这些界限用于本机回环负载。跨设备重新冻结原版对照。已采集集成候选的桌面播放器、持续 UDP、真实 Linux TUN 路由及重复工作集资源数据。移动端 Wi-Fi/蜂窝切换、真实会议体验和 iOS 扩展峰值仍待真机测量。[集成候选报告](../../docs/testing/2026-12-03-rust-smart-policy.md)
