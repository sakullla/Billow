# Billow Rust 性能基线

`benchmark.mjs` 用相同的本地受控负载比较 Rust 0.1.3、Rust 0.1.4 和仓库锁定的 Mihomo。0.1.3 对应需求中的历史参照，0.1.4 对应此次开工版本。采样轮次轮换运行顺序。各内核单独运行，使用临时目录、随机回环端口与同一份逻辑配置。

## 采集回环对照

准备当前平台两个 Rust 发布版的 `billow-kernel` 执行文件，保留发布包来源以及包和内核校验值。也可使用两个 Git 标签按同样的 release 配置编译，`--origin` 记录所用来源。Mihomo 复用 `tool/kernel-compat/baseline.mjs` 的校验和缓存。可显式传 `--mihomo` 指定文件，采集会核对它的 SHA-256 与锁定二进制是否相同。

```sh
node tool/kernel-performance/benchmark.mjs --collect --rust-013 <runtime-0.1.3> --rust-014 <runtime-0.1.4> --origin "published release runtime" --out <results.json>
node --test tool/kernel-performance/benchmark.test.mjs
```

- 默认三轮，每轮每个内核分别经过基础配置和 20,000 条确定性域名规则的配置启动，并验证首个代理请求的出口和完整载荷。
- 内核混合端口接收 HTTP CONNECT 请求。实际出站是另一个本地 CONNECT 中继，按正常、60 ms 单向附加延迟，以及该延迟叠加最大 20 ms 方向内抖动运行。受控终点校验上传 SHA-256，客户端校验下载 SHA-256 和两侧路由标记。每种条件运行 8 MiB 上传、下载，并在过程中启动短请求。报表分开记录与长传输重叠的请求及其完成耗时。断流实验在传输首个载荷抵达后切断实际出站，中断期间发起失败探针，随后开启出站并测量首个成功请求。
- 进程样本覆盖首次成功请求后、带规则启动后、空闲、活跃期、活跃结束和每轮重载。记录 Windows 工作集及进程寿命内的峰值、私有字节、CPU 时间、线程、句柄和内核 `/connections` 的活跃连接计数。Linux 使用进程 RSS、CPU 时间和 `/proc` 的峰值，macOS 桌面用 `ps` 读 RSS 和 CPU 时间。关联活跃期的实际持续时间、完成请求数和已验证字节量后比较 CPU。
- 切换节点、无效配置更新和成功重载通过内核控制接口触发。记录接口状态、首个实际可用请求及其出口。启动样本是新内核进程，操作系统文件缓存会影响各轮表现。

环境、三个二进制的身份与哈希、负载配置、原始逐次样本、分布和失败计数写入同一份 JSON。`--rounds`、`--rules`、`--payload-mib`、`--delay-ms`、`--jitter-ms`、`--outage-ms`、`--activity-ms`、`--resource-interval-ms`、`--idle-ms` 和 `--cycles` 可调整。延长活跃采样时同步设定间隔并保留前后对等空闲样本。避免在编译、差分或其他持续高负载作业期间采集正式数据。追加 `--candidate <release-kernel> --commit <full-sha>` 在同一次运行里测候选。

### 证据覆盖范围

回环脚本的延迟加在实际出站字节流，系统 TCP 的拥塞窗口、包丢失和重传仍需在受控网络或网卡上测量。HTTP 流量基线只代表这个协议和入口。真实系统代理与 TUN/VPN、UDP、设备切网、休眠和 App 正常入口的操作时间需另取相应平台证据。生产规则集、真实持续在线及周期资源回收需加实际任务负载。iOS 真机的扩展峰值使用 `Physical Footprint`，复用 [设备验证入口](../ios/verify-device.md) 和 [内存测量场景](../../docs/testing/2026-11-23-ios-rust-extension-memory.md)。

## Windows x64 实测基线

2026-11-29 12:11 开始，Windows `10.0.26300`，Intel i7-9700F，Node `v26.4.0`。采样机有常规后台负载，包括用户运行中的 Billow Rust 应用和内核。本工具在独立临时目录及回环端口逐个运行三个发布内核，和编译、差分任务错开。三个内核各三轮，54 次长传输和 270 次重叠短请求均通过载荷及出口检查。九次出站中断均观测到截断、拒绝和恢复，27 次无效配置重载均保留旧出口。采样进程已全部退出。[原始数据和二进制 SHA-256](evidence/windows-loopback-baseline.json)

| 指标 | Rust 0.1.3 | Rust 0.1.4 | Mihomo v1.19.34 |
| --- | ---: | ---: | ---: |
| 正常下载有效吞吐中位数，Mbit/s | 408.0 | 795.7 | 870.1 |
| 附加延迟下下载有效吞吐的中位数与范围，Mbit/s | 107.8（104.2–124.6） | 110.5（107.5–156.9） | 115.7（104.3–144.8） |
| 附加延迟下上传有效吞吐中位数，Mbit/s | 119.5 | 109.8 | 114.1 |
| 附加延迟下载时并行短请求 p95，ms | 360.5 | 323.7 | 342.4 |
| 断流恢复至首个成功请求中位数，ms | 250.6 | 251.3 | 247.8 |
| 大规则配置启动至首个成功请求中位数，ms | 114.5 | 135.2 | 249.2 |
| 大规则配置空闲工作集中位数，MiB | 23.01 | 23.07 | 31.73 |
| 进程峰值工作集的中位数，MiB | 38.88 | 38.69 | 46.48 |
| 切节点至首个成功请求中位数，ms | 16.9 | 17.9 | 45.8 |
| 合法重载至首个成功请求中位数，ms | 93.8 | 94.7 | 140.4 |

回环附加延迟下，两个 Rust 下载吞吐的观测范围重叠。对此路径评估吞吐优化时，先按同配置重复采样并锁定范围。以这三轮为例，候选正常下载中位数的保持线为两份 Rust 观测下限中的较高值 789.68 Mbit/s，附加延迟下载的改善线为两份 Rust 观测上限中的较高值 156.91 Mbit/s。使用原始精度计算，其他平台和网络条件各自采集。

两个 Rust 版的三轮重载后活跃连接采样为 0，Mihomo 在相同空闲等待时各轮仍报告 1 条连接。Rust 0.1.4 的三轮进程样本中，重载后最高空闲工作集较首个空闲值增加约 1.66–2.16 MiB。下一次 Windows 试采样可从 `--activity-ms 60000 --resource-interval-ms 5000 --cycles 20 --idle-ms 2000` 开始，取得约 12 个活跃期进程样本和 20 个重载后的空闲样本。以连接归零耗时、进程资源的波动区间和工作集是否继续增长为依据，确定正式长跑的时长和恢复阈值。当前活跃 CPU 区间不足以单独确定生产负载的 CPU 改善门槛。

## 交付核对

`node tool/kernel-performance/benchmark.mjs --verify` 读取 `tool/kernel-performance/evidence/delivery.json`，也可用 `--evidence <file>` 提供其他路径。交付阶段使用最终候选在各平台取得的原始记录。缺少报告、平台、复测样本、候选身份、校验匹配的原始引用或必要结果时，命令返回非零。

交付 JSON 的 `format` 为 `billow-performance-delivery-v1`，`commit` 为候选的完整 Git 提交，`platforms` 按 `windows`、`macos`、`linux`、`android`、`ios` 分键。各平台记录以下字段。

- `environment` 记录设备、构建和网络条件及一致的负载。`engines` 按 `rust-0.1.3`、`rust-0.1.4`、`mihomo`、`candidate` 分键，含 `version` 和 `sha256`，候选另含 `commit`。
- `sources` 含原始报告或采样归档的 `path` 与 `sha256`。引用位于交付 JSON 所在目录内，另在原始报告里关联具体场景、引擎和重复轮次。
- `checks` 按 `evidence.mjs` 的 `requiredChecks(platform)` 分键。每项含 `goal`（`maintain` 或 `improve`）和 `values`，后者按四份引擎身份分键，每份包含至少三次非负观测值。成功率用 0 到 1 的比例，长跑内存增长量以零为下限。目标根据基准数据及需求在候选测量前确定。保持项以两个 Rust 基线的观测波动区间约束，改善项要求候选中位数超过两份 Rust 基线的观察范围，Mihomo 作为对照记录。
- `recovery` 含实际 `durationHours`、同空闲阶段的测量波动 `idleNoiseBytes`、已失效流的残留数 `expiredFlows`、已失效队列的残留数 `expiredQueues`、非预期停止数 `unexpectedStops` 和 `failedReloadPreserved`。iOS 另含 `physicalFootprint` 对象，记录 `physicalDevice`、`instrument`（`Physical Footprint`）、`terminationCount` 及 `peaks`。峰值按字节写入 `startup`、`locked-idle`、`concurrent-forwarding`、`reload`、`network-switch`、`repeated-recovery`。
