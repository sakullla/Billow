# iOS Rust 扩展内存与回收验证入口（R3/R4，T7 / T29）

- 状态：T29 于 2026-11-24 复核验证入口，2026-12-04 补取得真机短窗口样本如下。
- 需求：`docs/requirements/2026-11-20-native-rust-kernel.md` 的 R3（整个 VPN 系统扩展峰值 ≤ 40,000,000 字节，十进制）与 R4（重复使用后资源可回收、空闲基线稳定）。
- 本次环境（T29）：macOS 27.0 / Xcode 27.2 / iOS 27.2 SDK；模拟器 iPhone 18 Pro（iOS 27.0）已启动。`xcrun devicectl list devices` 显示 iPhone 15 Pro Max 与 iPad 均为 `unavailable`。
- T29 复核候选：`billow-kernel 0.1.0`，sha256 `c4467fe99d524635e079d79c09a7125bd58d7f76331af9a8c2698eab04d3400b`（T29-A3，2026-11-24，候选 `ec862c2`；A1/A2 的 `be00302e…`/`39df438` 为返修前候选）；模拟器 C ABI smoke 20/20、宿主源集 typecheck 与两个扩展的 simulator/device unsigned 构建均通过，但**仍没有真机峰值、系统终止或逐轮基线数字**。
- 模拟器 smoke 进程的 `peakRssBytes`（T29-A3 为 28,524,544；A1 为 28,491,776）是 smoke 二进制本身的读数，不是扩展峰值，不能作为 R3 依据。已执行的构建与 smoke 见 `tool/kernel-compat/evidence/t7-ios-ffi.md` 与 `tool/kernel-compat/evidence/t29-platform-matrix.md`。

## 2026-12-04 真机系统诊断

从 iPhone 15 Pro Max（iOS 27.0.1）经 CoreDevice 读取设备保留的系统报告。当时安装的是 TestFlight 0.1.17（19），能同时看到宿主 `Billow-Rust` 与扩展 `BillowRust` 进程。

| 设备时间 | 版本 | 系统结果 |
| --- | --- | --- |
| 11-29 09:32:47 | 0.1.3 | 启动 watchdog。宿主主线程在 `BillowMobileHost.handle` 同步等待，启动超过 20 秒。 |
| 11-29 18:50:27 | 0.1.5（4） | 退出 watchdog。宿主未在 5 秒内退出，主线程在等互斥锁。 |
| 11-30 08:35:50 | 0.1.6（7） | `PORT_SPACE`。宿主触及每进程 131,072 个 Mach 端口上限，触发栈在 NetworkExtension 查询会话信息时分配 XPC 回复端口。 |

设备保留的 5 份 Jetsam 报告没有把 Billow 宿主或 VPN 扩展列为被终止进程。11-29 和 12-01 的报告列出运行中的扩展，后者同时记录 `nesessionmanager` 因 `highwater` 被回收。设备报告无法将这条系统事件与一次具体的 Billow 断线关联。0.1.7 已限制状态通知触发的重复轮询，当前采集仍缺少新版宿主 Mach 端口数量的长期趋势。 [轮询修复](https://github.com/sakullla/Billow/commit/65f8d88475dabc99a93c71ed7b7e6052aab8733d)

23:40、23:43 和 23:58 的三次 Instruments Activity Monitor 录制分别保留 1.35 秒、1.02 秒和 1.00 秒，随后设备连接中断。采样期间未主动施加流量。首末窗口间隔约 18 分钟，宿主及扩展 PID 均相同。使用 `xctrace export` 取 `activity-monitor-process-live` 表中 Billow 两个进程的数值。

| 进程 | `Physical Footprint` 四次读数（字节） | Mach 端口数 |
| --- | --- | --- |
| `BillowRust` VPN 扩展 | 6,817,392 / 6,866,544 / 6,850,160 / 6,850,160 | 68 / 68 / 68 / 69 |
| `Billow-Rust` 宿主 | 15,976,264 / 15,976,264 / 15,976,264 / 15,976,264 | 212 / 212 / 212 / 212 |

12-05 在同一台 iPhone、同一 TestFlight 构建 0.1.17（19）上完成 46.35 秒的 Activity Monitor 录制。采样期间没有主动施加流量。VPN 扩展的 16 个样本为 6,637,168–6,686,320 字节、67–68 个 Mach 端口。宿主的两个样本均为 15,976,264 字节、212 个 Mach 端口。

12-05 更新到 TestFlight 0.1.18（20）后，在同一台 iPhone 分别于 10:59 和 11:05 录到 1.27 秒和 1.32 秒的样本。两次采样的宿主与 VPN 扩展 PID 均相同，采样期间没有主动施加测试流量。两次录制都因无线设备连接中断而提前结束。 [构建提交](https://github.com/sakullla/Billow/commit/061ef894cbbba0ac1fb2096d05854a3b8ff5fd9b)

| 时间 | VPN 扩展 Physical Footprint（字节） | 扩展 Mach 端口 | 宿主 Physical Footprint（字节） | 宿主 Mach 端口 |
| --- | --- | --- | --- | --- |
| 10:59 | 9,684,592 / 9,717,360 | 71 / 72 | 15,271,752 / 15,599,432 | 212 / 212 |
| 11:05 | 6,981,232 / 6,981,232 | 70 / 70 | 16,009,032 / 16,009,032 | 215 / 215 |

仍需取得启动、锁屏、并发转发、重载、切网及循环状态下的峰值与回收曲线，才能完成 40,000,000 字节的真机验收。

### 大订阅节点常驻内存

将 Hysteria2 Realm、VMess Mekya 和 MASQUE CONNECT-IP 的配置改为启用时分配，由配置快照共享。arm64 上每个 `Proxy` 从 840 字节降到 576 字节。以 `563b08e` 为基线，在同一台 Mac 上交替启动各构建五次，启动后等待 0.5 秒。下表取 Physical Footprint 中位数。混合配置均匀包含 Shadowsocks、VLESS REALITY、AnyTLS 和 Hysteria2，流量规则为 `DIRECT`，采样中已建立的出站连接或模拟器流数均为零。 [内核改动](https://github.com/sakullla/Billow/commit/c10f282)

| 配置 | macOS 调试 CLI（MiB） | iOS 模拟器 Rust C ABI（MiB） |
| --- | ---: | ---: |
| 仅 DIRECT | 8.59 → 8.58 | 4.55 → 4.53 |
| 500 个混合节点 | 11.50 → 11.10 | 5.19 → 4.88 |
| 10,000 个 Shadowsocks 节点 | 42.00 → 34.50 | 22.96 → 18.11 |
| 10,000 个混合节点 | 48.40 → 40.90 | 23.30 → 17.80 |

10,000 个混合节点的模拟器启动峰值中位数为 45,631,480 → 45,615,096 字节。常驻负担下降，启动峰值接近原值。该场景只运行优化构建的 iOS Rust C ABI，真机验收仍按 VPN 扩展统计。

对同一份 10,000 节点配置按加载阶段采样。块式 YAML 在设备预处理的第一次 YAML 解析前为 5,998,560 字节，解析结束时已记录到 45,402,104 字节峰值，随后写入 `config.rust.yaml` 和构建运行时的阶段均未抬高峰值。同一配置用 JSON 表示时，设备预处理仍走 YAML 解析，峰值为 45,615,096 字节。

### Apple Packet Tunnel 启动配置

Apple 宿主将可用 JSON 无损表示的 Rust 配置写成带版本注释的紧凑 JSON。旧配置和需要 YAML 表达的值继续走 YAML。新内核在设备预处理、启动及重载时直接将紧凑配置读入同一种配置树，避免构造 YAML 解析事件缓冲区。

在同一个 iPhone 17 模拟器和同一份优化构建的 Rust C ABI 上，交替运行上述 10,000 个混合节点的两种配置表示各五次。配置为 `MATCH,DIRECT`，每次启动后 TCP/UDP 流数均为零。下表为中位数。

| 配置 | 内核启动耗时 | 启动后 0.5 秒和 2 秒 Physical Footprint | 启动峰值 Physical Footprint |
| --- | ---: | ---: | ---: |
| 块式 YAML | 156.7 ms | 20,187,128 字节 | 45,385,720 字节 |
| 紧凑 JSON | 58.0 ms | 20,006,904 字节 | 29,673,440 字节 |

五次紧凑配置的峰值为 29,673,440–29,706,208 字节。启动后占用的区间与 YAML 重叠。另走 C ABI 完成启动、有效配置重载和损坏配置重载，控制接口确认节点列表随有效重载切换，损坏配置被拒绝后代次和列表保持上次有效结果。这里的测量覆盖模拟器内核进程，整个扩展的真机峰值、并发转发和长时间回收仍需实测。

### 10,000 节点在线重载

重载将解析出的 `Config` 直接移入下一代运行时，省去一份完整配置副本。旧运行时仍保留到新配置验证并成功安装。需要联网拉取 provider 时，启动下载所用的临时运行时和最终运行时共享同一份配置。

用同一模拟器和同一份 10,000 节点紧凑配置交替运行基线 `6eba15f` 和候选各五次。每个进程先启动，再有效重载一次，随后提交一次损坏配置。有效重载后代次升为 1，损坏配置被拒绝且代次保持为 1。进程截至有效重载的 Physical Footprint 峰值中位数由 **41,191,440 降到 34,670,584 字节**，候选五次范围为 34,260,984–34,998,288 字节。重载返回时的占用中位数为 20,219,920 → 20,285,432 字节。该实验未加入业务流量，真机仍需覆盖反复更新、并发转发和旧连接回收。

## 1. 被测对象与身份

| 项 | 值 |
| --- | --- |
| 扩展 target | `BillowRust`（`app.billow.client.rust`，packet-tunnel-provider） |
| 内核 archive | `src-tauri/gen/apple/Externals/arm64/device/rust/libapp.a`（`billow-kernel` staticlib，`--features ios-vpn`） |
| 内核版本串 | `billow_ios_vpn_version` → `billow-rust 0.1.0`（进程内以 `billow_ios_vpn_stats` 的 `version` 字段记录） |
| 引擎身份 | 控制接口 `/version` 与 `Kernel::identity()`（uuid/pid/version/config digest/listen） |
| 配置代次 | `billow_ios_vpn_stats` 的 `generation`、`reloads` |
| 进程 | 扩展进程名 `BillowRust`；PID 从 `xcrun devicectl device info processes` 或 Xcode 的 Debug Navigator 记录 |
| 配置 | `<AppGroup>/versions/<version>/config.yaml` 的 manifest 版本号与 SHA-256（`versions/<version>/manifest.json`） |

记录每次测量都必须带上：iPhone 型号、iOS 版本、App 构建号、manifest 版本、PID、`billow-rust 0.1.0`、当前配置代次。

## 2. 采样接口（按 2026-11-25 当前代码）

内核提供两条互补的采样路径：

1. **`billow_ios_vpn_stats` C ABI（扩展进程内）**
   - 头文件 `RustExtension/include/billow_ios_vpn.h`；扩展桥接层导出为 `billow_rust_kernel_stats`（`RustKernelBridge.c`），`BillowRustEngine.statsJSON()` 调用它。
   - 返回一个 JSON 对象，当前键：`running`、`version`、`generation`、`reloads`、`peakRssBytes`（`getrusage(RUSAGE_SELF).ru_maxrss`，Darwin 为字节）、`inPackets/inBytes/outPackets/outBytes`、`tcpOpened/tcpClosed/tcpRejected/tcpFlows/tcpFlowHigh`、`udpDatagrams/udpReplies/udpFlows/udpFlowHigh`、`dnsQueries/dnsFailures`、`invalidPackets/fragments/unsupportedProtocols/icmpDropped`、`droppedInbound/droppedEgress`、`queueHigh/queuedPackets`。
   - 扩展的 `RustTunnelProvider.handleAppMessage` 处理 `command == "status"` 时，把该对象放在回复的 `stats` 键下。
   - **Rust 侧解析（T26-A4）**：`src-tauri/src/ios_vpn.rs` 的 `IosStatus` 增加了可选 `stats`（`IosStats`，键名与内核 JSON 一致），`ios_vpn_status` 会把宿主 status 回复里的 `stats` 解码；单测覆盖了带 `stats`、不带 `stats`（Mihomo）与未知计数键三种回复。它只保证“宿主给什么就解码什么”，Swift/TS 的透传由 T7-A4 补齐（下一条）。
   - **宿主/TS 透传（T7-A4）**：扩展 `RustTunnelProvider` 的 `status` 回复、扩展写入的 `status/<engine>.json` 与宿主 `ios_vpn_status` 现在共用同一个 `ProviderStatus`：`Shared/BillowVPNError.swift` 增加可选 `stats`（`ProviderStats`，键名与 `billow_ios_vpn_stats` 的 camelCase JSON 完全一致），`ProviderSupport.encodeStatus/writeStatus` 统一编码，`BillowMobileBridge.statusDictionary` 输出 `stats`，`BillowRustEngine.status` 把 `statsJSON()` 解码进快照，前端 `IosVpnStatus` 增加 `stats: IosVpnStats | null`。两个扩展的 `status` 回复也改为同一 `ProviderStatus` 形状（此前回复只有 `ok/running/embedded/engineId`，宿主解码会失败），并为 `tool/ios/verify-host-sources.sh` 增加 `ProviderStatus` 编解码 smoke（`tool/ios/status-codec-smoke.swift`）。因此命令路径在代码上已闭合：扩展回复带 `stats` 时 `ios_vpn_status("rust").stats` 返回计数，`status/rust.json` 在启动/重载/停止/失败快照中携带当时计数。
   - 用途与限制：以上只是宿主代码与编解码 smoke，**没有真机采样**；`peakRssBytes` 只在扩展进程内可读且仍是 RSS 旁证，R3 判定以系统 `phys_footprint` 为准。Mihomo 与旧扩展没有 `stats`，返回 `null`；`status/rust.json` 是快照（启动/重载/停止时写），逐轮 R4 计数应以运行中的 `ios_vpn_status("rust").stats` 回复为准。
2. **系统指标 `phys_footprint`（判定 R3 的口径）**
   - 系统因内存压力终止扩展看的是该进程的 physical footprint，不是 RSS。
   - 采集：用 Instruments 的 **VM Tracker instrument**（它属于 instrument，不是 template）配合 `Allocations` 模板；`xctrace list templates` 中没有名为 `VM Tracker` 的模板。命令见 §4，在 Instruments 里读 `Physical Footprint` 峰值；或 Xcode Debug Navigator 的 Memory gauge（连接真机运行时）。
   - 用途：每个场景的峰值与 R3 比较。

不得用模拟器、宿主进程、`.appex` 体积或 `peakRssBytes` 冒充 `phys_footprint` 的 R3 数值。

## 3. 场景表（每项都必须单独记录峰值并提交原始 trace/状态 JSON）

| # | 场景 | 负载 | 采样点 | R3 判据 | R4 判据 |
| --- | --- | --- | --- | --- | --- |
| 1 | 启动与配置加载 | 真实用户配置（含 rules、proxy-groups、rule-providers、dns） | `startTunnel` 完成前 0.2 s 内每 100 ms；完成时 | 峰值 ≤ 40,000,000 | — |
| 2 | 锁屏空闲 | 隧道已连接 10 分钟，无流量 | 第 1/5/10 分钟 | 峰值 ≤ 40,000,000 | 空闲值平稳 |
| 3 | 并发连接与持续转发 | 8 条 TCP（HTTPS 下载/上传）+ 20 个 UDP 目标（含 DNS），持续 ≥ 60 s | 每 5 s | 峰值 ≤ 40,000,000 | 关闭后 `tcpFlows==0`、`queuedPackets==0` |
| 4 | 规则集更新 | 重载同一 `config.yaml` 20 次（含 rule-provider 更新） | 每次 reload 前后 | 任一瞬时峰值 ≤ 40,000,000 | `generation` 递增而空闲值不抬升；旧代次无残留 |
| 5 | 网络切换与重连 | Wi-Fi ↔ 蜂窝 各 5 次 | 切换后 10 s 内 | 峰值 ≤ 40,000,000 | 重连后连接/队列归零 |
| 6 | R4 循环 | 建连/关闭 ×50、reload ×20、断网重连 ×10，每轮回到等价空闲 | 每轮结束 | 每轮峰值 ≤ 40,000,000 | 末轮空闲与首轮空闲之差不超过测量噪声；连接列表与队列为 0 |

R4 列的 `tcpFlows/queuedPackets/generation` 来自扩展 status 回复的 `stats`。T7-A4 已把 `stats` 透传到 `ios_vpn_status("rust")` 和 `status/rust.json`（见 §2），所以有签名真机时可从宿主命令读取；本文仍没有真机逐轮数字，`peakRssBytes` 只作 RSS 旁证，R3 以 `phys_footprint` 为准。

系统终止检查：每个场景后在主机执行（注意 zsh 的 `log` 是内建命令，必须写 `/usr/bin/log`；`log collect` 的真机参数是 `--device-udid`）

```sh
xcrun devicectl device info processes --device <UDID> --search BillowRust
/usr/bin/log collect --device-udid <UDID> --last 30m --output t29-jetsam.logarchive
/usr/bin/log show --archive t29-jetsam.logarchive \
  --predicate 'eventMessage CONTAINS[c] "jetsam" AND eventMessage CONTAINS[c] "BillowRust"'
```

出现超预算、因内存压力被终止，或更新/重连后无法继续转发，即 R3 失败；已结束连接、已替换规则集或缓冲区持续累积、空闲基线逐轮抬升，即 R4 失败。

## 4. 复现命令

```sh
# 1) 构建两个平台的内核 archive（离线；Cargo.lock 为准）
node tool/ios/build-rust-kernel.mjs --platform all
node tool/ios/build-mihomo-ios.mjs --platform device        # BillowMihomo（对照扩展）
(cd src-tauri/gen/apple && xcodegen generate)

# 2) 宿主 + 双扩展（需要 Team 与已注册的 UDID/App Group）
npx tauri ios build --export-method debugging --ci
xcrun devicectl device install app --device <UDID> "<ipa 或 .app>"

# 3) 宿主准备资源并选择 rust 引擎（设置页或测试入口）
#    prepare(config.yaml + geo assets) -> setSelected(rust) -> connect
#    ios_vpn_status("rust") 返回身份/状态/错误与 stats（见 §2）

# 4) 真机 R3 采样：VM Tracker 是 instrument，不是 template
#    先用 devicectl 取 BillowRust 的 PID，再 attach；--attach 也接受进程名
xcrun devicectl device info processes --device <UDID> --search BillowRust
xcrun xctrace record --device <UDID> --template 'Allocations' --instrument 'VM Tracker' \
  --attach <BillowRust-PID> --time-limit 600s --output t29-scenario3.trace

# 5) 结构化计数：读 ios_vpn_status("rust").stats（宿主已透传）
#    status/rust.json 同样是 ProviderStatus+stats 快照；仍无真机实测数字。
```

无 Instruments 时的最小记录：`ios_vpn_status("rust").stats` JSON（含 `peakRssBytes`）+ 场景时间戳 + `generation`，并保留 `status/rust.json` 快照；需要扩展进程日志时再按 `tool/ios/verify-device.md` 第 6/7 步读取。有 Instruments 时以其 `Physical Footprint` 为 R3 数值，`peakRssBytes` 仅作旁证。

## 5. 设备要求

- 物理 iPhone（本次要求的 iPhone 15 Pro Max 或同级），iOS 版本与记录一致。
- Apple Developer Team：`packet-tunnel-provider` 能力 + App Group `group.app.billow.client` 已为 `app.billow.client`、`app.billow.client.mihomo`、`app.billow.client.rust` 注册。
- 受控流量目标：自建 TCP/UDP echo 与 DNS 解析器（记录服务端观测到的载荷），用于确认转发未中断。
- 每个场景的原始 trace、宿主 `ios_vpn_status` 返回的 status JSON（含 `stats`）、`status/rust.json` 快照、jetsam 查询输出，按 `<日期>-<场景>-<PID>.trace|json` 归档，并在本文件追加结果表。

## 6. 当前结论

- R3：**未验证**（无真机数字；T29 只重跑模拟器 smoke 与 unsigned 构建）。补证责任：具备 Apple Team、签名权限与物理 iPhone 的执行者；入口为本文件 §4 与 `tool/ios/verify-device.md`。
- R4：**未验证**（无逐轮基线）。T7-A4 已闭合宿主读取入口：`ProviderStatus`/`statusDictionary`/`writeStatus`/`IosVpnStatus` 都承载 `stats`，扩展 `status` 回复也改为与 status 文件相同的 `ProviderStatus` 形状，`ios_vpn_status("rust").stats` 在代码与编解码 smoke 上可取；仍未在物理 iPhone 上产生逐轮空闲/建连关闭/重载/断网重连数据，因此 R4 结论保持未验证，补证责任为具备签名与设备的执行者。
- 代码侧的输入已就绪：缓冲/队列上限见 `tool/kernel-compat/evidence/t7-ios-ffi.md` 的 Bounds 表；reload 会关闭全部流与关联并递增 `generation`；`stats` 暴露高水位与丢弃计数。
- 宿主设置入口与资源准备已接通（T7-A2）：设置 → 内核 → iOS 扩展可读取两个扩展、选择、准备当前配置、连接/断开/重载并显示错误码；`ios_vpn_prepare_active` 负责 staging，`ResourcesInstaller` 对同一版本同时保留 mihomo/rust manifest。
- T7-A3 修正：宿主 target 使用独立条件 `BILLOW_ENGINE_HOST`，`Shared/PacketPump.swift` 只在两个扩展 target 编译；`tool/ios/verify-host-sources.sh` 用真实源集同时 typecheck 宿主/两个扩展。准备后调用 `ios_vpn_prune`（保留新版本与运行中扩展报告的版本）避免 `versions/<hash>` 累积；扩展 `installed` 改为检查 Bundle/PlugIns 中的 `.appex`，未启动时设置页显示“已安装（未启动）”；staging 也会移除 `sniffer.enable: true`（本内核未实现嗅探，域名规则退化为目标 IP/DNS 结果）。
- T29 复核（2026-11-24）：A3 在候选 `ec862c2` 上重建 `billow-kernel 0.1.0`（sha256 `c4467fe9…`）与两个 iOS archive，模拟器 C ABI smoke 20/20、宿主/双扩展 typecheck、四个 unsigned 扩展构建均通过；物理设备仍 unavailable，**不能把模拟器结果当作 R3/R4**。
- T7-A4（2026-11-25）：Swift/TS 宿主 stats 透传落地（`ProviderStatus.stats`、统一 `encodeStatus/writeStatus`、`statusDictionary`、`IosVpnStatus.stats`），并把扩展 `status` 回复修正为与 status 文件相同的 `ProviderStatus` 形状；`tool/ios/verify-host-sources.sh` 增加 `ProviderStatus` 编解码 smoke。真机仍未连，R3/R4 不得据此判定通过。
- 下一步：在真机执行本表并附原始 trace/状态 JSON；结构化计数直接取 `ios_vpn_status("rust").stats` 与 `status/rust.json` 快照，`peakRssBytes` 仍只作 RSS 旁证。
