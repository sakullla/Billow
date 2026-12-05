# Billow Rust 原生 Smart 策略组需求

日期：2026-12-02

## 一屏摘要

- 桌面与移动端用户导入含 `type: smart` 的订阅后，内核依据真实流量为不同站点选路，冷启动即可联网（R1–R2）。
- 登录和支付需要稳定出口，视频和下载还需要持续传输质量；同站并发、单次抖动和手动测速均不应无故改变健康出口（R2–R3）。
- 主线路握手卡住时尽量救回当前连接。已有业务流维持出口，避免重复提交、重试风暴和意外直连（R1、R4）。
- UDP 区分有回包、静默和单向流。系统断网、切网、锁屏、唤醒和订阅换节点各自有恢复行为（R5–R6）。
- 用户可核对实际出口、换路原因并清空本地历史。按用户请求成功率、尾延迟、出口变化和移动端开销验收（R7–R8）。
- 首版采用本地统计；Smart 空组默认有界失败，直连须由配置明确允许（R1）。范围限 Billow Rust 的基础 Smart 配置与选路行为，算法参数和性能门槛按实测基线确定。

## 当前差距

前端已有“根据历史连接质量为不同站点自动挑选节点”的说明，Rust 加载器和回归用例仍把 `smart` 当作未知类型。运行时已有成员展开、组嵌套、主动探测和按组路径上报的拨号成败，但这些回调没有区分目标站点、最终成员和传输阶段。显式代理与 TUN 各自有真实拨号路径。现有域名哈希以最后两个标签近似站点边界，不能直接用于跨子域亲和。[前端文案](../../src/lib/format.ts) · [配置解析](../../native-kernel/crates/billow-kernel/src/config.rs) · [组运行时](../../native-kernel/crates/billow-kernel/src/groups.rs) · [现有拒绝用例](../../native-kernel/crates/billow-kernel/tests/groups.rs) · [显式代理](../../native-kernel/crates/billow-kernel/src/engine.rs) · [TUN 路由](../../native-kernel/crates/billow-kernel/src/tunnel/route.rs)

## 完整需求

### R1 按配置限定可用出口

从客户端导入、启动和重载包含 `type: smart` 的配置时，支持 `proxies`、`use`、现有成员包含与排除过滤、组嵌套、`disable-udp` 和基础健康检查字段（`url`、`interval`、`timeout`、`lazy`、`expected-status`）。规则仍先决定使用哪个组。只从当前成员中选择满足协议、网络和 UDP 能力的出口，尊重嵌套组的选择及显式拒绝。Smart 默认自动选路。配置声明 `uselightgbm: false`、`collectdata: false` 时可加载；显式要求未实现的 Smart 能力时，配置检查须指出组名、字段及影响，重载失败时沿用可用配置。

- **空组与故障分别验收。** 现有组会将缺省 `empty-fallback` 展开成可直连的 `COMPATIBLE`。本需求对新增 Smart 类型采用保守缺省：组展开为空且用户未指定回退时返回可诊断的失败。用户显式配置的空组回退仅在成员为空时生效。已配置的代理全部失败时按该组失败结束；规则或组明确允许的直连才可使用。通过代理端与目标端分别记录来源验证。
- **入口与更新。** 用内联、provider 过滤、父级 select 选中 Smart、Smart 包含子组及循环引用配置验证。成员变更后，新请求只能使用当前成员。显式拒绝、规则限制、禁用 UDP 和循环引用不因尝试备用出口而被绕开；原有组类型继续通过原测试。

### R2 按目标学习，并让同一站点的出口稳定

冷启动允许首个请求立即从合格候选中尝试，已有健康探测可辅助排序。用真实连接的目标、成员来源、实际叶子出口、传输类型和观测阶段更新近期历史。样本稀少或过期时减少其影响。有可靠记录后，优先选择最近对该站点成功的路径；在新目标、持续退化或恢复复查时有限探索。已有出口健康时，同站小幅波动或一批并发新连接应维持亲和。

- **双站交叉。** 测速端点始终成功，令 A 对甲快、B 对乙快。用受控时钟与可复现的候选探索顺序训练后，从两个出口验证甲、乙的后续请求分别优先走 A、B。让测速排名互换，确认稳定期内实际业务仍成功且没有仅由瞬时排名触发的切换。
- **登录与多租户。** 同时打开同站的多个首请求，验证登录、资源加载和提交在健康条件下保持一个叶子出口。按主机保留质量证据，按可注册域共享亲和，识别公共及私有后缀；测试 `a.example.co.uk`、`b.example.co.uk`、不同注册域及 `alice.github.io`、`bob.github.io` 的隔离。无可信域名时以真实目标 IP 独立记录；Fake-IP 恢复沿用现有映射规则。内核能保证的是节点选择，供应商自身轮换公网 IP 的情形单独记录。[Public Suffix List 的站点边界说明](https://publicsuffix.org/learn/)

### R3 区分握手快、业务可用和持续传输慢

分别观测建立代理通路、首次有效下行以及有足够样本的持续传输。成功握手后无数据不能直接认定业务成功。对相同目标、传输类型及可比负载比较表现。持续退化时，下次新连接可试另一个接近最优的候选。多个出口均慢后停止本轮探索，保留已试出口中表现较好的一个，待证据变化再评估。单站退化先影响该目标；只有跨目标一致的证据或明确的代理端连接失败，才扩大对节点的降权。

- **三种慢。** 分别让 A 到甲握手卡住、握手快但迟迟没有首个下行、首字节快但大对象持续限速。验证可区分阶段，后两类只影响后续适用连接。再让所有出口仅对甲限速，确认停止轮换、乙站维持可用；诊断如实显示多个出口均慢，保留原因未定位的可能。
- **样本边界。** 浏览器未发送业务数据便放弃的预连接、小对象、长连接空闲、单向上传、应用主动取消和正常思考时间不能直接算作线路故障。用受控客户端和服务端标明传输阶段。内核仅使用能观察的计时、字节和错误，视频卡顿、应用成功等端到端指标由验收客户端记录；无需解密用户内容。比较新建与复用通道时须注明样本阶段；缺少可测量的丢包样本时保留未知，不把既有劣化记录改为零。

### R4 在当前连接内有界换路，避免业务重放

主出口明确拨号失败，或握手显著慢于在当前网络上积累的可信历史时，在同一客户端连接和原总超时预算内尝试合格备用出口。样本不足时采用有界冷启动策略，常态拨号优先单路。确定胜者后取消并回收其余尝试，胜出的备用线路成为该站后续新连接的亲和出口。迟到的结果不能关闭胜者、恢复旧首选或污染节点信誉。重复失败的路径降低优先级，冷却后允许复查，新成功记录支持恢复。

- **支付与上传。** 用服务端计数的提交、半途断开的上传，以及携带应用早期数据的协议测试。仅在能确定业务数据尚未向任一候选发出时竞争拨号。数据可能已发出时将结果交给应用处理。同一笔提交在服务端至多执行一次，成功救回的请求无需客户端重发。
- **救回与过载。** 在过去快的 A 上挂起握手，同时开放 B；从同一个客户端请求观测 B 在原截止时间前接通。并发打开多个标签页、遇到共享瓶颈、全部失败、客户端取消、只有一个候选时，连接级及组级额外尝试均有明确上限。按相同故障时间线增加关闭备用拨号的对照。到达截止时间后无残留任务或连接，不重复尝试同一条无效路径来耗尽预算。恢复 A 后能再次选用它。
- **持续会话。** 正在播放、长下载、会议、SSH 会话和上传在后台评分、探测或新连接改走 B 时保持原出口。底层已中断或系统切网使原 socket 失效时，向应用提供真实结果，用 R6 验证后续恢复。

### R5 用有效回包验证 UDP，并保持会话出口

UDP 与 TCP 分开学习。UDP 以实际流为单位维持出口，支持 UDP 的成员才进入候选。对预期有响应的交互记录首次有效回包和持续双向收发；仅建立本地 association、成功发送一个包、或同节点 TCP 测速成功，都不足以证明 UDP 远端可用。协议不明或允许单向传输时，将缺少回包标为证据不足。对黑洞的识别影响后续流，不复制用户报文试探其他出口。

- 在支持的显式 SOCKS5 UDP 和 TUN 入口分别使用 UDP echo、受控 QUIC、单向流、仅丢回包的出口、同节点 TCP 正常以及禁用 UDP 的成员验收。一次 UDP 会话保持出口；客户端以新流重试时能避开已确认的坏路径。对端报文编号验证无代理引入的重复投递，稍后恢复的双向流可重新获得信誉。

### R6 在切网、休眠与订阅更新后恢复

Wi-Fi 与蜂窝互切、漫游、从睡眠恢复和系统明确离线时，将本地网络状态与远端失败分开。旧网的历史可辅助冷启动，但不能压过新网的有效观测。离线时停止无效探测；唤醒或恢复后优先服务首个用户请求。订阅同名节点更换服务器、端口或传输身份时重新评估。已删除成员、旧网络的迟到失败和失效配置的记录不能写到新成员上。

- 真机切换 Wi-Fi 和蜂窝，在新网络上反转两条线路的表现，记录网络实际可用到首个成功请求的耗时、额外探测与流量。先锁屏、断网、再恢复，确认断网期间的失败没有让所有节点长期不可用。桌面测睡眠唤醒及接口变化。系统没有明确通知时，用可观察证据表述不确定性。
- 切换到 IPv4-only 接入，使 IPv6-only 代理地址不可达，保留一个可达备选。再单独阻断一个加密 DNS 解析器。验证前者可在原预算内转向备选，后者按实际失败阶段诊断；其他可以正常解析的目标继续选路和学习。受平台限制的蜂窝接口不能作为暗中启用的备用路径。
- provider 刷新时覆盖同名不同源、改名、移除、临时空集和回滚。并发拨号期间更新配置，验证新请求和迟到反馈各归其代。当前隧道在切网时会清理连接与流，验收关注恢复后的首个业务成功，评分变动本身不得触发同样的清理。[隧道网络变更入口](../../native-kernel/crates/billow-kernel/src/tunnel/mod.rs)

### R7 让用户看懂一次选择，并能清除历史

现有连接及诊断入口应显示实际组选路链和叶子出口，可区分冷启动、同站亲和、持续退化、备用接管、复查恢复和候选耗尽。主动探测、真实业务成功、尚未取得样本分别展示。若组页面显示常用成员，应说明统计含义；打开页面和查看控制器状态不改变学习结果。默认使用本机有界历史，可跨正常重启恢复仍有效的记录，并可按配置清空；缓存损坏可重新冷启动。学习数据只保存在本机；学习记录不含完整 URL、凭据或业务负载。

- 让甲乙同时经不同出口，用客户端、连接视图和两个服务端记录三方核对。触发本地取消、缺样本、异步备用获胜、显式拒绝和无可用路径，诊断须能区分。清空后重启，过期、已删除和已清除的历史不重现。大量一次性访问、反复切网及订阅更新后，记录、文件和后台任务有界。

### R8 按用户任务、尾部延迟和成本判定效果

用同设备、同协议和端点的可重放场景，将 Smart 与 Billow Rust 现有 `url-test` 对照，另用固定健康节点标定环境噪声。分别记录冷启动/已学习、轻载/突发、正常路径/高 RTT 抖动/限速/黑洞/全断网。使用相同故障时间线、重复轮次和种子，报告总数、失败与超时、分位数及测量波动；既保存首个连接也保存后续连接。失败请求计入分母。验收前根据独立基线固定负载、样本量、额外拨号/探测预算及通过界限，避免看完候选结果再挑门槛。

| 用户任务 | 主要观测 | 通过条件 |
| --- | --- | --- |
| 登录、支付、同站多标签 | 从新客户端请求到成功的比例与耗时、同站叶子出口数、服务端提交次数 | 稳态同站保持亲和，申请一次只产生一次业务提交；健康网成功率与时延维持在事先确定的基线波动或容差内 |
| 浏览、视频起播/下载 | 首个有效下行 P50/P95、持续传输有效吞吐、播放端卡顿时长、同站换路次数 | 单路径持续变差后后续连接改善超过基线波动；共同限速收敛；评分变化导致已有流中断次数为零 |
| 故障和恢复 | 同一客户端连接被救回的比例、失败截止时间、首个可用请求耗时、额外尝试/原始请求 | 部分故障下收益超过基线波动，全坏时有界失败，未经配置直连次数为零 |
| 语音、会议、游戏类 UDP | 客户端报文到达率、回包间隔与尾延迟、会话出口变化、实际探测字节 | 静默黑洞可识别，健康和正常单向流不被误判，已有流不因评分变化迁移 |
| 移动与长跑 | 空闲/活跃 CPU、内存、额外流量、后台唤醒、并发拨号峰值、可测的耗电与回收 | 空闲成本及额外负载在基线预算内；长跑无持续增长；iOS 整个 VPN 扩展沿用真机 Physical Footprint 峰值 ≤ 40,000,000 字节的既有要求 |

Windows、macOS、Linux 验证各自可用的显式代理及 TUN 路径，Android VPN、iOS Packet Tunnel 需有真实宿主证据。桌面受控测试提供故障注入及服务端事实，真机补充切网、锁屏、恢复和资源开销。系统缺少某项观测时记录平台、缺项与替代测量，相关验收保持待验证。[既有跨平台需求与资源口径](2026-11-29-rust-kernel-parity-performance.md) · [iOS 真机测量入口](../testing/2026-11-23-ios-rust-extension-memory.md)

## 配置与产品边界

本轮交付 Rust 原生 Smart。ASN 优先、LightGBM 模型及下载、训练样本导出、OpenClash 专用控制 API、Surge 配置格式、跨线路逐包调度和业务数据重放均不列入交付。优先级参数存在同名异义：Surge 的系数乘延迟分，较小值优先；OpenClash Smart 示例用较大值提高权重。首版对显式的非中性 `policy-priority` 给出字段级不支持提示，不让订阅产生反向偏好。Smart 的组嵌套与回退按 R1 定义。Surge 的临时固定、规避成员等人机交互列为参考，首版保持 Billow 已展示的自动组行为。[Surge Smart 手册](https://manual.nssurge.com/policy-groups/smart.html) · [OpenClash Smart 配置](https://github.com/vernesong/OpenClash/releases/tag/mihomo) · [Billow 组操作能力](../../src-tauri/src/nodes.rs)

## 调研依据一：Surge 官方公告与版本演进

截至 2026-12-02，从官方 TestFlight 频道最新公开页沿 `before` 游标回溯至首条，共 24 页、462 条可见消息，编号 1–476，发布时间覆盖 2023-10-19 至 2026-12-01 UTC。以下索引列出正文或投票题直接涉及 Smart 的 42 条，并补充会影响解读的关联公告。14 个编号未单独成帖，其中 3 个属于相册，另 11 个逐个访问均显示找不到帖子。13 条纯媒体卡片中已查看 11 条照片/相册及 1 条短视频的抽帧；第 428 条视频仅能看到预览，完整内容未核实。公开索引无法重建不可访问消息。另核对官方知识库、手册、签名正式/Beta 更新源和可见的 iOS、tvOS 商店版本记录。版本归属以发布记录为准。[频道归档](https://t.me/s/SurgeTestFlightFeed) · [初次公开说明](https://community.nssurge.com/d/2536-smart-policy-group) · [官方知识库](https://kb.nssurge.com/surge-knowledge-base/zh/guidelines/smart-group)

| 公开公告 | 主题与对本需求的影响 |
| --- | --- |
| 2024-04-02 至 04-03 | 初版、诊断日志、地域内容无法判定、代理链、近优节点探索、首次评估、手动测速、命名和早期组嵌套限制。同站亲和曾因音乐 CDN 的大量子域加强。用于 R1–R3、R7；只把传输可达性用于判断网络，业务获准登录或解锁另由应用验证。[136](https://t.me/SurgeTestFlightFeed/136)、[137](https://t.me/SurgeTestFlightFeed/137)、[138](https://t.me/SurgeTestFlightFeed/138)、[140](https://t.me/SurgeTestFlightFeed/140)、[141](https://t.me/SurgeTestFlightFeed/141)、[142](https://t.me/SurgeTestFlightFeed/142)、[143](https://t.me/SurgeTestFlightFeed/143)、[144](https://t.me/SurgeTestFlightFeed/144)、[145](https://t.me/SurgeTestFlightFeed/145)、[146](https://t.me/SurgeTestFlightFeed/146)、[148](https://t.me/SurgeTestFlightFeed/148) |
| 2024-04-04 至 04-08 | 优先级语法变更、权重与使用标签、动态慢握手备援、惩罚衰减、有限探索、启动问题回访。151 给出历史均值 1.5 倍的例子；Billow 用“同一请求是否救回”及“花掉多少额外拨号”验收 R4。[149](https://t.me/SurgeTestFlightFeed/149)、[150](https://t.me/SurgeTestFlightFeed/150)、[151](https://t.me/SurgeTestFlightFeed/151)、[152](https://t.me/SurgeTestFlightFeed/152)、[153](https://t.me/SurgeTestFlightFeed/153)、[155](https://t.me/SurgeTestFlightFeed/155) |
| 2024-04-12 至 04-30 | 使用前评估、QUIC 丢包、链式出错、配置版本与迁移、正式发布预告、初始化标签和 Ponte 特例。169 明确允许 fallback 包含 Smart，修订 145 的早期限制。180 说明“最近常用”是时间窗口统计。R1、R5、R7 分别检验组合、传输证据和展示。[159](https://t.me/SurgeTestFlightFeed/159)、[161](https://t.me/SurgeTestFlightFeed/161)、[162](https://t.me/SurgeTestFlightFeed/162)、[163](https://t.me/SurgeTestFlightFeed/163)、[164](https://t.me/SurgeTestFlightFeed/164)、[169](https://t.me/SurgeTestFlightFeed/169)、[176](https://t.me/SurgeTestFlightFeed/176)、[180](https://t.me/SurgeTestFlightFeed/180)、[181](https://t.me/SurgeTestFlightFeed/181)、[184](https://t.me/SurgeTestFlightFeed/184) |
| 2024-05 至 2025-10 | 空组回退到 DIRECT、Smart 作为底层链时的动态切换与连接复用、订阅能力声明、产品回顾。R1 有意采用显式直连边界；R3、R7 的观测应标明链与复用上下文。[191](https://t.me/SurgeTestFlightFeed/191)、[272](https://t.me/SurgeTestFlightFeed/272)、[291](https://t.me/SurgeTestFlightFeed/291)、[334](https://t.me/SurgeTestFlightFeed/334) |
| 2026-08 至 10 | UDP 响应与静默失败参与选路；规则追踪、权重编辑、菜单及用量页改进。用于 R5、R7 确定协议区分和用户核对入口。[390](https://t.me/SurgeTestFlightFeed/390)、[393](https://t.me/SurgeTestFlightFeed/393)、[404](https://t.me/SurgeTestFlightFeed/404)、[410](https://t.me/SurgeTestFlightFeed/410)、[412](https://t.me/SurgeTestFlightFeed/412)、[422](https://t.me/SurgeTestFlightFeed/422) |
| 2026-11 | 临时避用测速正常但实际差的节点；IPv6-only 节点在 IPv4-only 网络上不可达、蜂窝备用受限、单个加密 DNS 异常；同站首次并发、备用胜出后的站点记忆、持续慢传输、无数据预连接和迟到回调；含 REJECT 的组误迁移。这些是 R1–R8 的可重放故障素材。[438](https://t.me/SurgeTestFlightFeed/438)、[446](https://t.me/SurgeTestFlightFeed/446)、[456](https://t.me/SurgeTestFlightFeed/456)、[465](https://t.me/SurgeTestFlightFeed/465)、[471](https://t.me/SurgeTestFlightFeed/471) |
| 关联公告 | 底层 TCP 正常但应用持续等待、配置迁移及恢复、休眠时探测、平台发布节奏、代理链测量、嵌套覆盖的实际路径和新版介绍。适用于 R1、R3、R4、R6、R7。[154](https://t.me/SurgeTestFlightFeed/154)、[165](https://t.me/SurgeTestFlightFeed/165)、[166](https://t.me/SurgeTestFlightFeed/166)、[168](https://t.me/SurgeTestFlightFeed/168)、[391](https://t.me/SurgeTestFlightFeed/391)、[396](https://t.me/SurgeTestFlightFeed/396)、[450](https://t.me/SurgeTestFlightFeed/450)、[464](https://t.me/SurgeTestFlightFeed/464) |

**正式发布与测试版。** Mac 5.7.0 引入 Smart，5.7.1、5.7.3、5.10.0 分别涉及初始化标签与 Ponte、空组、底层代理链。6.0 引入 UDP 选路及复用调整，6.7 提及算法调整，6.8 增加 UDP 响应/静默反馈，6.9.0/6.9.1 改进权重和解释显示，6.11 加入临时避用，6.12 改进切网和故障归因。iOS 从 5.11.0 引入，tvOS 5.11.0 发布后亦跟进 UDP 和使用量显示；可见 iOS/tvOS 商店历史已到 6.0.1。不同平台的具体版本独立核对。[Mac 5 历史](https://kb.nssurge.com/surge-knowledge-base/release-notes/surge-mac-legacy) · [Mac 6 说明](https://kb.nssurge.com/surge-knowledge-base/release-notes/surge-mac-6-release-note) · [Mac 正式签名更新源](https://nssurge.com/mac/latest/appcast-signed.xml) · [iOS 6 说明](https://nssurge.com/surge-ios-6/release-notes/) · [iOS 版本历史](https://apps.apple.com/us/app/surge-6/id1442620678) · [tvOS 版本历史](https://apps.apple.com/al/app/surge-6/id1442620678?platform=tv)

截止日 Mac 正式更新源为 6.12.0。Mac 6.13.0 属于 Beta；手册把同站并发亲和及慢传输改进也标为 iOS 6.1.0+。它给出的“首个 MB 与同站过去一天的表现比较”是候选观测手段，受足量下行、历史样本和传输方向限制。另一个例子是早期公告称测速用于初始化，后来的手册说明探测也影响评分。R2、R3 以真实业务可观察行为验收，既不固定上述窗口，也不要求还原私有算法。[Mac Beta 签名更新源](https://nssurge.com/mac/latest/appcast-signed-beta.xml) · [当前 Smart 手册](https://manual.nssurge.com/policy-groups/smart.html)

## 调研依据二：网络系统原始研究与协议边界

检索至 2026-12-02，按与公网路径观测、备用建连、移动尾延迟和应用体验的相关性选取原论文，并用 IETF 原文核对协议边界。实验对象从 IXP、CDN、云服务副本到双接口手机不等，表中单列可迁移的判断。任何论文或厂商的收益百分比都不作为 Billow 性能承诺。

| 原始来源与研究条件 | 对 Billow 的启示与适用边界 |
| --- | --- |
| LARS，SIGCOMM 2026。在大型互联网交换中心评估结合时延观测和选择性调整路径的原型。[IMDEA 论文记录](https://dspace.networks.imdea.org/handle/20.500.12761/2066?locale-attribute=en) | R2、R8 同时测路径改善与切换次数，验证只调整持续变差的目标。IXP 有路由服务器视角，端侧不能直接获知沿途拓扑或将其 BGP 决策移植为选路规则。 |
| HERMES，SIGCOMM 2026。结合多用户测速、路径数据和统计检验辨识公网退化的共同位置。[作者论文](https://github.com/m-lab/hermes/blob/main/docs/hermes-paper.pdf) | R3、R6 用“单站共慢”“单节点多站差”“本机离线”三种对照。单设备的多个节点也可能共享上游，能证明共同退化，通常不足以定位运营商或网站责任。 |
| Mortise，NSDI 2026。在仿真及生产 CDN 评估随网络状态调整 TCP 拥塞控制参数，分别衡量下载与视频体验。[USENIX 论文](https://www.usenix.org/conference/nsdi26/presentation/shen-yixin) | R3、R8 分开记录交互延迟、有效吞吐、下载完成和播放端卡顿。Billow 观察透明转发，真实应用体验由测试客户端测量。 |
| Lazy Eye Inspection，IMC 2025。以受控 DNS、建连时延检查多浏览器/系统的双栈竞速，展示解析阶段会改变实际回退结果。[作者论文](https://www.net.in.tum.de/fileadmin/bibtex/publications/papers/sattler2025happyeyeballs.pdf) | R4、R6 分别注入 DNS 卡住、代理服务器不可达与目标不可达，核对是否共享总截止时间、是否错误处罚全部节点。浏览器实现的等待时间仅供实验设计参考。 |
| STORM，USENIX ATC 2025。在变化的 Wi-Fi/5G 链路上测试多路径 QUIC 与媒体流，展示整体吞吐提高时仍可能出现长尾停顿。[USENIX 论文](https://www.usenix.org/conference/atc25/presentation/hu-liekun) | R5、R8 在真机测回包间隔、卡顿及移动流量。论文按包调度、可读取无线侧信号；Billow 以会话选出口，指标可以借鉴，调度层及收益不同。 |
| When to Hedge in Interactive Services，NSDI 2021。在云端副本环境研究冗余请求对尾延迟和拥塞的影响。[USENIX 论文](https://www.usenix.org/conference/nsdi21/presentation/primorac) | R4、R8 同时测试单出口独立故障和多出口共享瓶颈，记录救回率、峰值并发和新增工作量；纳入关闭备用拨号的对照。业务请求副本与只竞争连接建立的成本不同，需本地测量。 |

- RFC 8305 §5 规定地址族竞速应错开连接尝试并在胜出后清理其余连接。2026-11-27 的 Happy Eyeballs v3 `draft-06` 进一步讨论不同网络上下文的历史隔离；截止日它仍是工作草案。两者用于设计 R4、R6 的竞速、取消与切网测试，适用层级是地址/协议选择。[RFC 8305 §5](https://datatracker.ietf.org/doc/html/rfc8305#section-5) · [v3 草案 §9](https://datatracker.ietf.org/doc/html/draft-ietf-happy-happyeyeballs-v3-06#section-9)
- RFC 9110 §9.2.2 对代理自动重试非幂等 HTTP 请求明确设限。R4 对内核看不懂语义的不透明载荷采用统一边界：一旦业务数据可能已发出，停止替用户尝试其他出口。[RFC 9110 §9.2.2](https://datatracker.ietf.org/doc/html/rfc9110#section-9.2.2)

## 待实测项

基础 Smart 配置、保守空组缺省与会话连续性按上述条件验收。握手备用触发值、退化需持续多久、探索/冷却间隔、缓存寿命与容量、组级拨号预算、可接受的前后台开销需用 R8 的固定基线校准。没有足够真实样本时保留“未知”状态。本文交付需求及其依据，功能实现、现场基线、候选性能和移动端真机结果均待研发阶段验证。
