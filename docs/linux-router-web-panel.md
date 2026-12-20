# Billow Web Panel — Linux / 软路由部署指南

`billow-server` 是 Billow 的无界面服务端单二进制版本，内置完整的 Billow Web 控制面板（Vue 3 SPA）与完整后端管理能力，支持部署在 **Linux 服务器、NAS、旁路由、OpenWrt / iStoreOS / Alpine 软路由** 上，通过局域网浏览器访问即可像桌面客户端一样管理订阅、切换节点、测速、编辑规则/覆写、查看实时连接与流量洞察。

---

## 核心特性

- **单二进制部署**：前端 Web UI 已编译内嵌到 `billow-server` 可执行文件中，无 Node.js / GTK / WebKit / 桌面环境依赖；发布包提供 `x86_64` 与 `aarch64` 静态 `musl` 二进制，兼容 Debian、Ubuntu、Arch、Alpine、OpenWrt、iStoreOS。
- **双内核支持**：完整支持 **Mihomo（v1.19.35）** 与 **Billow Rust 内核**，可在 Web 面板中直接切换。
- **默认开启局域网鉴权**：支持密码登录（`HttpOnly` 会话 Cookie）与 `Authorization: Bearer <secret>` 接口访问，内置按 IP 限流防爆破；首次启动若未设置密码，会自动生成 24 位强随机密码并保存到 `<data-dir>/server.json`（权限 `0600`）。
- **实时状态推送**：基于 SSE（`/api/events`）自动同步连接状态、实时网速、服务探测、带宽测速、泄露检测与 GEO 更新进度。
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

查看启动日志（包含局域网访问地址与自动生成的初始密码）：

```bash
docker logs billow-server
```

浏览器打开 `http://<你的主机局域网IP>:9090`，输入访问密码即可进入 Billow 面板。

---

## 方式二：Linux（Debian / Ubuntu / CentOS / Arch / Alpine）一键脚本

```bash
curl -fsSL https://raw.githubusercontent.com/sakullla/Billow/main/deploy/install-linux.sh | \
  sudo BILLOW_WEB_SECRET="your-strong-password" BILLOW_WEB_LISTEN="0.0.0.0:9090" sh
```

离线 / 内网软路由也可先下载 Release 压缩包，再本地安装：

```bash
sudo BILLOW_WEB_SECRET="your-strong-password" \
  sh deploy/install-linux.sh --tarball ./billow-server_0.1.83_linux_x86_64.tar.gz
```

常用服务管理命令（systemd）：

```bash
sudo systemctl status billow-server
sudo journalctl -u billow-server -f
sudo nano /etc/billow/server.env   # 修改监听端口、密码、默认内核等
sudo systemctl restart billow-server
```

---

## 方式三：OpenWrt / iStoreOS 软路由部署（`procd`）

1. 从 GitHub Release 下载对应架构的静态 `musl` 包（`x86_64` 或 `aarch64`），解压到 `/usr/local/bin/`：
   - `/usr/local/bin/billow-server`
   - `/usr/local/bin/mihomo`（Mihomo `v1.19.35`）
   - `/usr/local/bin/billow-kernel`（可选，Billow Rust 内核）
2. 安装 `procd` 启动脚本并写入配置文件：

```sh
mkdir -p /etc/billow /var/lib/billow
cp deploy/openwrt/billow-server.init /etc/init.d/billow-server
chmod +x /etc/init.d/billow-server

cat > /etc/billow/server.env <<'EOF'
BILLOW_WEB_LISTEN=0.0.0.0:9090
BILLOW_WEB_SECRET=change-this-strong-password
BILLOW_ENGINE=mihomo
BILLOW_ALLOW_LAN=1
BILLOW_AUTO_CONNECT=1
BILLOW_TUN=0
EOF
chmod 600 /etc/billow/server.env

/etc/init.d/billow-server enable
/etc/init.d/billow-server start
```

3. 使用 `logread -e billow-server` 查看运行日志。

> **OpenWrt 防火墙提示**：如果局域网其他设备无法访问 `9090`（面板）或 `7890`（混合代理端口），请确认 OpenWrt 的 `lan` 区域允许 `INPUT` 放行；**切勿**将 `9090` 直接暴露到公网 WAN，如需远程访问请通过 WireGuard / Tailscale / Nginx HTTPS 反向代理。

---

## 命令行参数与环境变量

| CLI 参数 | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `-l, --listen <ADDR:PORT>` | `BILLOW_WEB_LISTEN` | `0.0.0.0:9090` | Web 面板监听地址与端口 |
| `-d, --data-dir <PATH>` | `BILLOW_DATA_DIR` | root: `/var/lib/billow`；普通用户: `~/.local/share/billow-server` | 配置、订阅、快照、流量统计持久化目录 |
| `-s, --secret <PASS>` | `BILLOW_WEB_SECRET` | 自动生成并写入 `server.json` | 面板登录密码 / Bearer Token |
| `--no-auth` | `BILLOW_WEB_NO_AUTH=1` | 关闭（默认启用鉴权） | 关闭登录验证（仅限受信任纯内网） |
| `-e, --engine <mihomo\|rust>` | `BILLOW_ENGINE` | `mihomo` | 启动时首选内核引擎 |
| `--mihomo-path <PATH>` | `BILLOW_MIHOMO_PATH` | 自动查找 | 显式指定 Mihomo 可执行文件路径 |
| `--rust-kernel-path <PATH>` | `BILLOW_RUST_KERNEL_PATH` | 自动查找 | 显式指定 `billow-kernel` 路径 |
| `--geo-dir <PATH>` | `BILLOW_GEO_DIR` | `<data-dir>/runtime` | GEO 数据库目录 |
| `--web-dir <PATH>` | `BILLOW_WEB_DIR` | 使用内嵌前端 | 使用外部静态前端目录覆盖内嵌包 |
| `--auto-connect` | `BILLOW_AUTO_CONNECT=1` | 关闭 | 启动时自动连接已激活的配置 |
| `--tun` | `BILLOW_TUN=1` | 关闭 | 启动时自动开启 TUN 模式（需 `CAP_NET_ADMIN` 与 `/dev/net/tun`） |
| `--allow-lan` / `--no-lan` | `BILLOW_ALLOW_LAN` | 开启 (`1`) | 是否自动开启代理内核的局域网共享 |

---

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
cargo build --release --manifest-path native-kernel/Cargo.toml --target x86_64-unknown-linux-musl -p billow-kernel --bin billow-kernel
```

---

## 局域网安全建议

1. 保持默认的密码鉴权开启；如需修改密码，更新 `/etc/billow/server.env` 中的 `BILLOW_WEB_SECRET` 或编辑 `<data-dir>/server.json` 后重启服务即可，旧会话 Cookie 会自动失效。
2. 面板提供**退出登录**按钮（位于「设置」页顶部），在公共或共享浏览器使用后建议及时登出。
3. 自动化脚本可通过请求头 `Authorization: Bearer <secret>` 调用 `POST /api/rpc/<command>`。
