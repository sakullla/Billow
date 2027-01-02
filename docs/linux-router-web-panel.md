# Billow Web Panel — Linux / 软路由部署指南

`billow-server` 是 Billow 的无界面服务端单二进制版本，内置 Billow Web 控制面板（Vue 3 SPA），支持部署在 **Linux 服务器、NAS、旁路由、OpenWrt / iStoreOS / Alpine 软路由** 上，通过局域网浏览器访问即可像桌面客户端一样管理订阅、切换节点、测速、编辑规则/覆写、查看实时连接与流量洞察。

---

## 核心特性

- **单二进制部署**：前端 Web UI 已编译内嵌到 `billow-server` 可执行文件中，无 Node.js / GTK / WebKit / 桌面环境依赖；发布包提供 `x86_64` 与 `aarch64` 静态 `musl` 二进制，兼容 Debian、Ubuntu、Arch、Alpine、OpenWrt、iStoreOS。
- **双内核支持**：Mihomo 版和 Rust 版发布包分别附带对应内核。Docker 镜像包含两种内核。两个可执行文件都可用时，可在「设置 → 内核与备份 → 内核引擎」切换。
- **默认开启局域网鉴权**：支持密码登录（`HttpOnly` 会话 Cookie）与 `Authorization: Bearer <secret>` 接口访问，内置按 IP 限流防爆破；首次启动若未设置密码，会自动生成 24 位强随机密码并保存到 `<data-dir>/server.json`（权限 `0600`）。
- **实时状态**：页面可见时轮询状态与网速，进入连接页才请求连接明细。SSE（`/api/events`）推送配置变化和任务进度。启用流量历史后，关闭浏览器仍会记录。
- **局域网共享与 TUN 旁路由**：默认开启内核 `allow-lan`，可选 `--auto-connect` 开机自动连接与 `--tun` 开启透明 TUN 接管。

---

## 方式一：Docker Compose 部署（推荐用于 Linux / NAS / PVE）

```bash
git clone https://github.com/sakullla/Billow.git
cd Billow/deploy

# 可选：自定义访问密码和端口（不填则首次启动自动生成随机密码）
export BILLOW_WEB_SECRET="replace-with-strong-password"
export BILLOW_WEB_LISTEN="0.0.0.0:9090"

docker compose up -d
```

留空密码时，首次启动会生成密码。日志只提示文件位置，可在主机上读取：

```bash
docker compose exec billow-server cat /var/lib/billow/server.json
```

浏览器打开 `http://<你的主机局域网IP>:9090`，输入访问密码即可进入 Billow 面板。

默认 Compose 只提供常规代理和面板。**升级已有 TUN 部署时**，请改用下面的命令保留设备映射和 `NET_ADMIN` 权限。宿主机须已提供 `/dev/net/tun`。容器使用主机网络，启用 TUN 会影响宿主机路由。

```bash
docker compose -f docker-compose.yml -f docker-compose.tun.yml up -d
```

## 首次连接与局域网共享

1. 在「配置」中添加订阅或本地 YAML，启用配置。内核开始监听后，首页显示连接状态。服务端不会修改桌面系统代理。
2. 首页开启「局域网共享」后，点击地址复制主机和端口。到「设置 → 网络与 DNS → 端口与局域网」查看二维码、设置代理认证和允许的设备。**面板密码只用于管理面板**，代理端口的访问控制需要单独配置。
3. 其他设备使用手动 HTTP 或 SOCKS5 代理，填入路由器的 LAN 地址和实际混合端口。默认端口为 `7890`。多网卡主机会优先使用通往面板客户端的接口，经过反向代理时请核对地址。
4. 关闭共享后，本机仍可使用代理。TUN 的路由接管由独立开关控制。作为旁路由时还需按拓扑设置客户端网关、转发与防火墙，本安装脚本不会替你更改这些配置。

---

## 方式二：Linux（Debian / Ubuntu / CentOS / Arch / Alpine）一键脚本

```bash
curl -fsSL https://raw.githubusercontent.com/sakullla/Billow/main/deploy/install-linux.sh | \
  sudo BILLOW_WEB_SECRET="your-strong-password" BILLOW_WEB_LISTEN="0.0.0.0:9090" sh
```

无法直连 GitHub 时，可通过 `BILLOW_GITHUB_MIRROR`（或 `--mirror`）指定镜像前缀，并内置压缩 GEO 数据库（首次启动自动解压到 `<data-dir>/runtime`，不依赖外网）：

```bash
curl -fsSL https://your-mirror.example/raw.githubusercontent.com/sakullla/Billow/main/deploy/install-linux.sh | \
  sudo BILLOW_GITHUB_MIRROR="https://your-mirror.example" BILLOW_WEB_SECRET="your-strong-password" sh
```

离线 / 内网软路由也可先下载 Release 压缩包，再本地安装：

```bash
sudo BILLOW_WEB_SECRET="your-strong-password" \
  sh deploy/install-linux.sh --tarball ./billow-server_0.1.99_linux_x86_64.tar.gz
```

常用服务管理命令（systemd）：

```bash
sudo systemctl status billow-server
sudo journalctl -u billow-server -f
sudo cat /var/lib/billow/server.json   # 仅使用自动生成的密码时
sudo nano /etc/billow/server.env   # 修改监听端口、密码、默认内核等
sudo systemctl restart billow-server
```

---

## 方式三：OpenWrt / iStoreOS 软路由部署（`procd`）

1. 用 root 在解压后的发布包目录中执行以下命令。只安装包内实际附带的内核。如果使用一键脚本安装，可跳过手动步骤。

```sh
mkdir -p /usr/local/bin
for bin in billow-server mihomo billow-kernel; do
  [ -f "$bin" ] || continue
  cp "$bin" "/usr/local/bin/$bin"
  chmod 755 "/usr/local/bin/$bin"
done
```

2. 安装 `procd` 启动脚本并写入配置文件：

```sh
mkdir -p /etc/billow/data
cp billow-server.init /etc/init.d/billow-server
chmod +x /etc/init.d/billow-server

umask 077
cat > /etc/billow/server.env <<'EOF'
BILLOW_WEB_LISTEN=0.0.0.0:9090
BILLOW_DATA_DIR=/etc/billow/data
BILLOW_AUTO_CONNECT=1
EOF
chmod 600 /etc/billow/server.env

/etc/init.d/billow-server enable
/etc/init.d/billow-server start
```

3. 使用 `logread -e billow-server` 查看运行日志，用 `cat /etc/billow/data/server.json` 查看首次生成的密码。

**旧版升级**会保留 `/etc/billow/server.env`。如果原数据位于临时目录 `/var/lib/billow`，请在重启设备前停止服务，复制整个目录的内容到持久存储，修改 `BILLOW_DATA_DIR`，然后启动服务。空间有限的软路由建议使用已挂载的外置存储，尤其是启用流量历史、快照和 GEO 数据时。

> **OpenWrt 防火墙提示**：如果局域网其他设备无法访问 `9090`（面板）或 `7890`（混合代理端口），请确认 OpenWrt 的 `lan` 区域允许 `INPUT` 放行；**切勿**将 `9090` 直接暴露到公网 WAN，如需远程访问请通过 WireGuard / Tailscale / Nginx HTTPS 反向代理。

---

## 命令行参数与环境变量

| CLI 参数 | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `-l, --listen <ADDR:PORT>` | `BILLOW_WEB_LISTEN` | `0.0.0.0:9090` | Web 面板监听地址与端口 |
| `-d, --data-dir <PATH>` | `BILLOW_DATA_DIR` | root: `/var/lib/billow`；普通用户: `~/.local/share/billow-server` | 配置、订阅、快照、流量统计持久化目录 |
| `-s, --secret <PASS>` | `BILLOW_WEB_SECRET` | 自动生成并写入 `server.json` | 面板登录密码 / Bearer Token |
| `--no-auth` | `BILLOW_WEB_NO_AUTH=1` | 关闭（默认启用鉴权） | 关闭登录验证（仅限受信任纯内网） |
| `-e, --engine <mihomo\|rust>` | `BILLOW_ENGINE` | 已保存或可用内核 | 启动时首选内核引擎 |
| `--mihomo-path <PATH>` | `BILLOW_MIHOMO_PATH` | 自动查找 | 显式指定 Mihomo 可执行文件路径 |
| `--rust-kernel-path <PATH>` | `BILLOW_RUST_KERNEL_PATH` | 自动查找 | 显式指定 `billow-kernel` 路径 |
| `--geo-dir <PATH>` | `BILLOW_GEO_DIR` | `<data-dir>/runtime` | GEO 数据库目录 |
| `--web-dir <PATH>` | `BILLOW_WEB_DIR` | 使用内嵌前端 | 使用外部静态前端目录覆盖内嵌包 |
| `--auto-connect` | `BILLOW_AUTO_CONNECT=1` | 关闭 | 启动时自动连接已激活的配置 |
| `--tun` | `BILLOW_TUN=1` | 关闭 | 启动时自动开启 TUN 模式（需 `CAP_NET_ADMIN` 与 `/dev/net/tun`） |
| `--allow-lan` / `--no-lan` | `BILLOW_ALLOW_LAN` | 开启 (`1`) | 是否自动开启代理内核的局域网共享 |

---

命令行参数优先于环境变量。未指定内核、LAN 或 TUN 时沿用面板设置，新数据目录默认开启 LAN 共享。设置 `BILLOW_ALLOW_LAN=0` 或 `--no-lan` 会在启动时关闭共享，`BILLOW_TUN=0` 会关闭启动时的 TUN。若希望面板中的选择在重启后继续生效，请移除旧配置中的固定值。安装脚本和 Compose 默认启用自动连接，直接运行二进制时需显式传入 `--auto-connect`。

## 从源码编译（含静态 `musl` 交叉编译）

```bash
# 1. 构建生产前端 dist/（billow-server 编译时会自动内嵌）
npm ci && npm run build

# 2. 编译本机版本
cargo build --release --manifest-path billow-server/Cargo.toml

# 3. 编译 Linux x86_64 静态 musl 版本（适用于 OpenWrt / Alpine / 任意 Linux）
rustup target add x86_64-unknown-linux-musl
cargo build --release --manifest-path billow-server/Cargo.toml --target x86_64-unknown-linux-musl

# 4. 可选：同时编译 Billow Rust 内核
cargo build --release --manifest-path native-kernel/Cargo.toml --target x86_64-unknown-linux-musl -p billow-kernel-cli --bin billow-kernel --features desktop-tun
```

---

## 与 Tailscale 共存

1. 在运行 Billow 的主机上连接 Tailscale。Docker 部署时，请先确认容器所在的网络命名空间能访问目标设备。浏览器登录 Tailscale 不会为服务器建立路由。
2. 在「设置 → 网络与 DNS → Tailscale」中选择「单台设备」，输入对端的 Tailscale IPv4。点击「应用规则」后，Billow 会在运行时给 TUN 增加一条 /32 排除路由。操作不会启用 TUN、修改防火墙或开放管理端口。
3. 需要访问多台设备时，可选择「整个网段」。这会排除 `100.64.0.0/10` 和 `fd7a:115c:a1e0::/48`，范围包括其他使用共享 IPv4 地址的网络，排除流量可能绕过 Kill Switch。遇到地址冲突时请选择单台设备。详见 [Tailscale 地址说明](https://tailscale.com/docs/concepts/ip-and-dns-addresses)。
4. 在服务器上运行引导中复制的 `tailscale ping` 命令，再用目标 IP 访问实际服务。若只有域名访问失败，请检查 [MagicDNS](https://tailscale.com/docs/features/magicdns)、系统 DNS 和 DNS 劫持设置。此功能不修改上游 DNS、自定义 PAC 或内核显式代理规则。
5. 点击「移除共存规则」可撤销。原有路由和订阅继承关系保持不变。要从远端管理面板，仍需单独配置监听地址、访问权限和身份验证。

## 局域网安全建议

1. 保持默认的密码鉴权开启；如需修改密码，更新 `/etc/billow/server.env` 中的 `BILLOW_WEB_SECRET` 或编辑 `<data-dir>/server.json` 后重启服务即可，旧会话 Cookie 会自动失效。
2. 面板提供**退出登录**按钮（桌面侧栏或手机「设置」首页顶部），在公共或共享浏览器使用后建议及时登出。
3. 自动化脚本可通过请求头 `Authorization: Bearer <secret>` 调用 `POST /api/rpc/<command>`。
