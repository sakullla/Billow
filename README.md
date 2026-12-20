<div align="center">

<img src="assets/icon-desktop.png" width="96" alt="Billow" />

# Billow

**轻量、原生、全平台五端一致的现代代理客户端**

桌面与移动统一体验 · 内置 **Mihomo** 与自研 **Billow Rust** 双内核发行版 · 开箱即用，亦为进阶玩家保留完整掌控力

[![Mihomo Release](https://img.shields.io/github/v/release/sakullla/Billow?label=Mihomo%20%E7%89%88&color=2563eb)](https://github.com/sakullla/Billow/releases/latest)
[![Rust Release](https://img.shields.io/github/v/release/sakullla/Billow?include_prereleases&filter=rust-v*&label=Billow%20Rust%20%E7%89%88&color=0ea5e9)](https://github.com/sakullla/Billow/releases)
[![Platforms](https://img.shields.io/badge/Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Android%20%7C%20iOS-334155)](#下载安装)
[![Downloads](https://img.shields.io/github/downloads/sakullla/Billow/total?color=10b981&label=%E6%80%BB%E4%B8%8B%E8%BD%BD%E9%87%8F)](https://github.com/sakullla/Billow/releases)
[![License](https://img.shields.io/github/license/sakullla/Billow?color=6366f1)](LICENSE)

<br />

<img src="docs/images/hero.webp" alt="Billow 桌面端与移动端首页" />

</div>

---

## 为什么选择 Billow

- **真正轻量，告别沉重套壳**：基于 Tauri 2 与 Rust 构建，不打包冗余的 Chromium 内核；桌面端安装包小、内存占用低，iOS Packet Tunnel 扩展严格控制内存占用以保障后台稳定驻留。
- **五端原生，不是简单缩放**：完整覆盖 **Windows、macOS、Linux、Android、iOS**。移动端按触控习惯独立打造底部导航、防误触长按抽屉与大屏自适应，桌面端提供托盘快捷切组、`⌘K / Ctrl+K` 命令面板与窗口驻留。
- **双内核发行版，按需选择**：同一套现代界面提供两条独立稳定渠道——生态成熟的 **Mihomo 版**，以及纯 Rust 自研内核的 **Billow Rust 版**（支持无锁规则命中统计、全平台轻量隧道与 Apple Packet Tunnel 调优）。
- **高频动作都在手边**：安装包内置内核与 GEO 数据，粘贴订阅即可一键连接；首页集中呈现连接状态、实时网速曲线、代理组、订阅余量与分步排障，日常切节点、测速无需反复跳转。
- **隐私友好，拒绝后台打扰**：节点密码、密钥与订阅凭据默认脱敏遮罩；剪贴板导入、流媒体解锁探测、DNS 对比与下载带宽测速均严格按需手动触发，无静默后台轮询。

---

## 核心特性一览

### 代理与节点管理

<img src="docs/images/proxies.webp" alt="Billow 代理页：分组测速、重测失败与多视图节点管理" />

- **高效测速与选优**：支持全部测速、单组测速、**按组重测失败节点**与一键选最快；支持隐藏超时节点、按默认/延迟/名称排序，以及卡片、紧凑、列表三种视图。
- **透明节点详情与安全分享**：无论是订阅节点、Provider 节点还是自建节点，都可查看完整参数、传输层与安全风险提示；支持生成分享链接与二维码，敏感凭据默认打码，确认后再明文展示。
- **自建节点与链式代理**：内置自建节点管理与多跳链式代理（自动检测循环引用），卡片直观呈现中转路径。
- **清爽策略视图**：自动策略组默认折叠隐藏（可按需开启展示），支持手动固定与一键恢复自动。

### 实时连接、规则诊断与覆写掌控

<img src="docs/images/diagnostics.webp" alt="Billow 深色模式：实时连接与规则命中统计" />

- **连接页一键写规则**：支持高达 10,000 条活动连接无截断搜索与过滤，按明细 / 应用 / 域名多维聚合；右键或菜单即可将任意连接一键写入可视化分流规则（自动判重），并支持将筛选结果导出为 CSV / JSON。
- **精准规则测试器与命中统计**：本地支持 GeoSite / GeoIP / MMDB / ASN、`RULE-SET`（`.mrs` 与文本）、正则、源 IP、网络类型与可选直连 DNS 辅助解析；Mihomo 与 Billow Rust 双内核均支持规则命中次数与最近命中时间展示。
- **可视化规则 + 全链路覆写预览**：不修改原订阅即可追加分流规则（支持前置 / 兜底前插入位置及 `RULE-SET` `no-resolve`），兼容 YAML 覆写与 JavaScript（ESM/CJS）覆写脚本；保存前可预览完整生效链路、阶段变更键、脚本日志与 Diff。
- **一站式网络诊断工具箱**：内置**分步连接排障**、**直连 vs 代理 DNS 并排对比**（含会话历史）、**9 项流媒体解锁多节点并发探测**（支持复制脱敏报告）、**7 天按小时流量趋势与 Insights 导出**，以及**按需有界下载带宽测速**。

### 跨平台接管、多订阅组合与安全同步

| 模块 | 能力亮点 |
| --- | --- |
| **📦 配置与本地聚合** | 支持订阅链接、拖拽 YAML、`billow://` 一键导入、按需剪贴板识别、age 加密订阅与**本地多订阅组合配置**（零外部 Sub-Store 依赖）；支持复制配置、导出 YAML、带风险确认的订阅二维码与**手动快照检查点** |
| **🔌 跨平台流量接管** | 桌面端支持系统代理、TUN 模式、局域网共享与**分应用 / 分进程分流**（排除或仅代理模式，自动防环路）；Linux 系统代理覆盖 GNOME / KDE / Cinnamon / MATE / XFCE 并提供 WM 环境变量指引；Apple Packet Tunnel 支持自定义排除路由、MTU 与 DNS 劫持 |
| **🌐 进阶 DNS 掌控** | 支持全局 DNS / Hosts 覆写影响预览与回滚，补齐 `fallback-filter`、`fake-ip-range6`、`proxy-server-nameserver-policy` 等高级字段 |
| **☁️ 加密备份与 WebDAV 同步** | 支持本地与 WebDAV 加密备份及跨设备自动同步；恢复与冲突处理提供 5 大分类结构化差异预览、**按分类选择恢复 / 合并**，且恢复前自动创建本地保护快照 |
| **⚡ 效率与外观** | `⌘K / Ctrl+K` 命令面板直达页面、工具与节点切换；托盘支持按组测速/选最快与快捷跳转；内置 6 套配色主题，支持浅色 / 深色与跟随系统，完整中英双语 |

### 原生移动端体验（iOS & Android）

<img src="docs/images/mobile.webp" alt="Billow 移动端：深色首页、代理测速与配置管理" />

- **专为单手操作打磨**：底部导航、弹出式面板与状态栏安全区完整适配；代理卡片支持防误触长按与轻操作抽屉，单手完成单节点测速、解锁探测、带宽测速、详情分享与收藏。
- **真·原生网络扩展**：Android 支持 VPN 接管与按应用分流；iOS 原生集成 Packet Tunnel 扩展，支持受信任 Wi-Fi 自动化（On-Demand）、Kill Switch 与低内存流式配置加载。

---

## 下载安装

前往 [GitHub Releases](https://github.com/sakullla/Billow/releases) 下载对应平台安装包。两个发行版独立更新、互不冲突：

- **Mihomo 版**：发布标签为 `v*`（[最新 Mihomo 版](https://github.com/sakullla/Billow/releases/latest)），安装包前缀为 `Billow_`
- **Billow Rust 版**：发布标签为 `rust-v*`，内置纯 Rust 自研代理内核，安装包前缀为 `Billow-Rust_`

| 平台 | Mihomo 版 | Billow Rust 版 | 说明 |
| --- | --- | --- | --- |
| **Windows 10 / 11（x64）** | `Billow_*_x64-setup.exe` | `Billow-Rust_*_x64-setup.exe` | 支持独立系统服务与 TUN 模式 |
| **macOS（Apple Silicon）** | `Billow_*_aarch64.dmg` | `Billow-Rust_*_aarch64.dmg` | 见下方首次打开说明 |
| **Linux（x64）** | `.AppImage` / `.deb` | `.AppImage` / `.deb` | 支持 GNOME/KDE/MATE/XFCE/Cinnamon |
| **Linux 服务端 / 软路由（x64 / arm64）** | `billow-server_*_linux_*.tar.gz` | `billow-server_*_linux_*.tar.gz` | 单二进制内置网页控制面板（静态 `musl`，支持 OpenWrt / Docker / systemd） |
| **Android 7.0+（arm64）** | `Billow_*_arm64.apk` | `Billow-Rust_*_arm64.apk` | 支持分应用 VPN 代理 |
| **iOS（arm64）** | `Billow_*_ios_arm64.ipa` | `Billow-Rust_*_ios_arm64.ipa` | 含 Packet Tunnel 扩展与 GEO 数据，需使用含 Network Extensions 与 App Group 的描述文件重签安装 |

> **macOS 提示“已损坏，无法打开”？**
> GitHub 直装版尚未经过 Apple 公证。将应用拖入「应用程序」后，在终端执行一次即可正常打开：
> ```bash
> # Mihomo 版
> xattr -dr com.apple.quarantine /Applications/Billow.app
>
> # Billow Rust 版
> xattr -dr com.apple.quarantine /Applications/Billow-Rust.app
> ```

---

## Linux / 软路由网页控制面板

无桌面环境的 **Linux 服务器、NAS、旁路由与 OpenWrt / iStoreOS 软路由** 可直接部署单二进制 `billow-server`（内置完整 Billow Web UI，支持 Mihomo `v1.19.35` 与 Billow Rust 双内核，默认开启局域网密码鉴权与 SSE 实时推送）：

```bash
# Linux / OpenWrt 一键安装（自动识别 x86_64/arm64 与 systemd/procd）
curl -fsSL https://raw.githubusercontent.com/sakullla/Billow/main/deploy/install-linux.sh | \
  sudo BILLOW_WEB_SECRET="your-strong-password" sh

# 或使用 Docker Compose 部署
cd deploy && BILLOW_WEB_SECRET="your-strong-password" docker compose up -d
```

安装后在浏览器访问 `http://<设备局域网IP>:9090`，启用配置后可在首页复制局域网代理地址。默认 Compose 无需 TUN 设备，使用 TUN 时请同时加载 `deploy/docker-compose.tun.yml`。详细部署、OpenWrt `procd` 配置、防火墙与静态 `musl` 编译说明请查看 [Linux / 软路由部署指南](docs/linux-router-web-panel.md)。

---

## 三步快速上手

1. **导入订阅**：打开「配置」页粘贴订阅链接、拖拽本地 YAML 文件，或通过 `billow://` 链接一键导入（也可将多个订阅合成为本地组合配置）。
2. **一键连接**：回到首页点击电源按钮即可接管流量；桌面端默认启用系统代理，需要接管全部应用或终端流量时可一键切换至 TUN 模式。
3. **优选节点**：在首页或「代理」页一键测速，选择低延迟节点或使用自动选优；遇到网络异常时直接运行「连接排障」定位原因。

<details>
<summary><b>机场 / 服务商如何接入一键导入链接</b></summary>

将订阅地址进行 URL 编码后拼接如下协议链接（兼容 `billow://` 与 `clash://`）：

```text
billow://install-config?url=<URL 编码后的订阅地址>&name=<可选名称>
```

用户点击后，Billow 会展示确认弹窗并脱敏预览链接，经用户确认后才写入配置。

</details>

---

## 常见问题

<details>
<summary><b>Mihomo 版和 Billow Rust 版该怎么选？</b></summary>

两者共享完全一致的前端界面、配置管理、可视化规则与诊断工具：
- 希望使用社区最广泛验证的 Mihomo 协议栈与高级特性，选 **Mihomo 版**；
- 偏好纯 Rust 原生自研内核、更轻量的内存占用（尤其是 iOS / macOS Packet Tunnel 场景），选 **Billow Rust 版**。

</details>

<details>
<summary><b>TUN 模式需要什么权限？</b></summary>

- **Windows**：仅后台内核服务以管理员权限运行（首次安装或修复弹出一次 UAC），Billow 主界面始终保持普通权限。
- **macOS**：首次开启 TUN 时授权一次管理员密码即可；App Store / TestFlight 版直接走系统原生 Packet Tunnel，无需提权。
- **Linux**：内核需要 root 或 `CAP_NET_ADMIN` 能力，例如执行 `sudo setcap cap_net_admin,cap_net_bind_service=+ep <内核路径>`。

</details>

<details>
<summary><b>切换节点后，正在进行的下载或通话会断开吗？</b></summary>

默认会断开该策略组下的旧连接，以便流量立即切换到新节点。若希望保持长连接不中断，可在「设置 › 节点与测速」中关闭「切换节点后重连」，之后仅新发起的连接会走新节点。

</details>

<details>
<summary><b>可视化规则和覆写会修改原订阅文件吗？</b></summary>

不会。可视化分流规则与覆写脚本独立存储，在生成运行配置时按链路叠加生效；原订阅内容始终保持纯净，随时可通过快照回退或关闭覆写。

</details>

---

## 从源码构建

需要 Node.js 20+、Rust 1.90+ 及对应平台的 [Tauri 2 环境依赖](https://v2.tauri.app/start/prerequisites/)：

```bash
npm install
npm run dev                                                    # 浏览器预览 UI（内置演示后端）
npm run tauri -- dev                                           # 启动原生桌面开发版
npm test                                                       # 运行前端单测
npm run build                                                  # 类型检查与前端构建
cargo test --manifest-path src-tauri/Cargo.toml --locked       # 运行 Tauri Rust 测试
cargo test --manifest-path billow-server/Cargo.toml --locked   # 运行 Web 服务端单测与端到端测试
cargo test --manifest-path native-kernel/Cargo.toml --locked   # 运行 Billow Rust 内核测试
```

浏览器预览支持在 URL 后追加 `?demo=ios`、`?demo=android` 预览移动端布局，或 `?demo=empty` 预览空状态引导。

## 致谢

- [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)：Mihomo 版代理内核与生态规范
- [Tauri](https://tauri.app) & [Vue 3](https://vuejs.org)：轻量跨平台原生应用框架

## 许可证

本项目基于 [GPL-3.0](LICENSE) 开源。
