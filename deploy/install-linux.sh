#!/bin/sh
# Billow Web Panel Server installer for Linux (Debian/Ubuntu/Alpine/Arch) & OpenWrt / iStoreOS
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/sakullla/Billow/main/deploy/install-linux.sh | sudo sh
#   sudo BILLOW_WEB_SECRET="your-strong-password" BILLOW_WEB_LISTEN="0.0.0.0:9090" sh install-linux.sh
#   sudo sh install-linux.sh --tarball ./billow-server_0.1.99_linux_x86_64.tar.gz

set -eu

REPO="${BILLOW_REPO:-sakullla/Billow}"
INSTALL_DIR="${BILLOW_INSTALL_DIR:-/usr/local/bin}"
DEFAULT_DATA_DIR="/var/lib/billow"
if [ -f /etc/rc.common ]; then
    DEFAULT_DATA_DIR="/etc/billow/data"
fi
DATA_DIR="${BILLOW_DATA_DIR:-$DEFAULT_DATA_DIR}"
ENV_DIR="/etc/billow"
ENV_FILE="${ENV_DIR}/server.env"
LISTEN="${BILLOW_WEB_LISTEN:-0.0.0.0:9090}"
SECRET="${BILLOW_WEB_SECRET:-}"
ENGINE="${BILLOW_ENGINE:-}"
AUTO_CONNECT="${BILLOW_AUTO_CONNECT:-1}"
ENABLE_TUN="${BILLOW_TUN:-}"
VERSION="${BILLOW_VERSION:-latest}"
GITHUB_MIRROR="${BILLOW_GITHUB_MIRROR:-}"
TARBALL_PATH=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --tarball) TARBALL_PATH="$2"; shift 2 ;;
        --version) VERSION="$2"; shift 2 ;;
        --mirror)  GITHUB_MIRROR="$2"; shift 2 ;;
        --listen)  LISTEN="$2"; shift 2 ;;
        --secret)  SECRET="$2"; shift 2 ;;
        --engine)  ENGINE="$2"; shift 2 ;;
        --help|-h)
            echo "Usage: $0 [--tarball <file.tar.gz>] [--version <vX.Y.Z|latest>] [--mirror <https://mirror>] [--listen 0.0.0.0:9090] [--secret <pass>] [--engine mihomo|rust]"
            exit 0
            ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run this installer as root (e.g. sudo sh $0)" >&2
    exit 1
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
    x86_64|amd64) ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
    *)
        echo "Unsupported architecture: $ARCH_RAW (supported: x86_64, aarch64)" >&2
        exit 1
        ;;
esac

have() { command -v "$1" >/dev/null 2>&1; }

download_file() {
    url="$1"
    out="$2"
    if have curl; then
        curl -fsSL "$url" -o "$out"
    elif have wget; then
        wget -qO "$out" "$url"
    else
        echo "Neither curl nor wget is available." >&2
        exit 1
    fi
}

rewrite_github_url() {
    url="$1"
    if [ -z "$GITHUB_MIRROR" ]; then
        printf '%s\n' "$url"
        return
    fi
    case "$GITHUB_MIRROR" in
        *://)
            case "$url" in
                "${GITHUB_MIRROR}"*) printf '%s\n' "$url" ;;
                *) printf '%s%s\n' "$GITHUB_MIRROR" "${url#https://}" ;;
            esac
            ;;
        *)
            prefix="${GITHUB_MIRROR%/}"
            case "$url" in
                "${prefix}/"*) printf '%s\n' "$url" ;;
                *) printf '%s/%s\n' "$prefix" "${url#https://}" ;;
            esac
            ;;
    esac
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [ -n "$TARBALL_PATH" ]; then
    if [ ! -f "$TARBALL_PATH" ]; then
        echo "Tarball not found: $TARBALL_PATH" >&2
        exit 1
    fi
    ARCHIVE="$TARBALL_PATH"
else
    if [ "$VERSION" = "latest" ]; then
        API_URL="$(rewrite_github_url "https://api.github.com/repos/${REPO}/releases/latest")"
        TAG="$(download_file "$API_URL" - | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
        if [ -z "$TAG" ]; then
            echo "Failed to resolve latest release tag from ${API_URL} (try passing --version vX.Y.Z)." >&2
            exit 1
        fi
    else
        TAG="$VERSION"
    fi
    VER_NUM="${TAG#v}"
    VER_NUM="${VER_NUM#rust-v}"
    ARCHIVE="${TMP_DIR}/billow-server.tar.gz"
    URL="$(rewrite_github_url "https://github.com/${REPO}/releases/download/${TAG}/billow-server_${VER_NUM}_linux_${ARCH}.tar.gz")"
    echo "Downloading ${URL}..."
    download_file "$URL" "$ARCHIVE"
fi

mkdir -p "$INSTALL_DIR" "$DATA_DIR" "$ENV_DIR"
tar -xzf "$ARCHIVE" -C "$TMP_DIR"

if [ ! -f "${TMP_DIR}/billow-server" ]; then
    echo "Archive does not contain billow-server binary." >&2
    exit 1
fi

# BusyBox builds may omit install. Replace a running binary by rename.
install_file() {
    staging="$(mktemp "${3}.XXXXXX")"
    cp "$2" "$staging"
    chmod "$1" "$staging"
    mv -f "$staging" "$3"
}

install_file 0755 "${TMP_DIR}/billow-server" "${INSTALL_DIR}/billow-server"
if [ -f "${TMP_DIR}/mihomo" ]; then
    install_file 0755 "${TMP_DIR}/mihomo" "${INSTALL_DIR}/mihomo"
fi
if [ -f "${TMP_DIR}/billow-kernel" ]; then
    install_file 0755 "${TMP_DIR}/billow-kernel" "${INSTALL_DIR}/billow-kernel"
fi
if [ -d "${TMP_DIR}/geo" ]; then
    mkdir -p "${DATA_DIR}/geo"
    for geo_file in "${TMP_DIR}/geo"/*; do
        [ -f "$geo_file" ] || continue
        install_file 0644 "$geo_file" "${DATA_DIR}/geo/$(basename "$geo_file")"
    done
fi

if [ ! -f "$ENV_FILE" ]; then
    umask 077
    cat > "$ENV_FILE" <<EOF
# Billow Web Panel Server configuration
BILLOW_WEB_LISTEN=${LISTEN}
BILLOW_DATA_DIR=${DATA_DIR}
BILLOW_AUTO_CONNECT=${AUTO_CONNECT}
EOF
    # Blank values leave engine selection and LAN/TUN preferences to the panel.
    if [ -n "$ENGINE" ]; then
        printf 'BILLOW_ENGINE=%s\n' "$ENGINE" >> "$ENV_FILE"
    fi
    if [ -n "${BILLOW_ALLOW_LAN:-}" ]; then
        printf 'BILLOW_ALLOW_LAN=%s\n' "$BILLOW_ALLOW_LAN" >> "$ENV_FILE"
    fi
    if [ -n "$ENABLE_TUN" ]; then
        printf 'BILLOW_TUN=%s\n' "$ENABLE_TUN" >> "$ENV_FILE"
    fi
    if [ -n "$SECRET" ]; then
        printf 'BILLOW_WEB_SECRET=%s\n' "$SECRET" >> "$ENV_FILE"
    fi
    chmod 0600 "$ENV_FILE"
    umask 022
else
    echo "Keeping existing settings from $ENV_FILE."
    saved_dir="$(sed -n 's/^BILLOW_DATA_DIR=//p' "$ENV_FILE" | tail -n 1)"
    saved_listen="$(sed -n 's/^BILLOW_WEB_LISTEN=//p' "$ENV_FILE" | tail -n 1)"
    DATA_DIR="${saved_dir:-$DATA_DIR}"
    LISTEN="${saved_listen:-$LISTEN}"
fi

if have systemctl && [ -d /run/systemd/system ]; then
    echo "Installing systemd service..."
    if [ -f "${TMP_DIR}/billow-server.service" ]; then
        install_file 0644 "${TMP_DIR}/billow-server.service" /etc/systemd/system/billow-server.service
    else
        cat > /etc/systemd/system/billow-server.service <<'EOF'
[Unit]
Description=Billow Headless Web Panel & Proxy Server
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/billow-server
EnvironmentFile=-/etc/billow/server.env
WorkingDirectory=/var/lib/billow
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
    fi
    systemctl daemon-reload
    systemctl enable billow-server
    systemctl restart billow-server
elif [ -f /etc/rc.common ] && [ -d /etc/init.d ]; then
    echo "Installing OpenWrt procd init service..."
    if [ -f "${TMP_DIR}/billow-server.init" ]; then
        install_file 0755 "${TMP_DIR}/billow-server.init" /etc/init.d/billow-server
    else
        echo "OpenWrt init script missing from archive." >&2
        exit 1
    fi
    if [ -x /etc/init.d/billow-server ]; then
        /etc/init.d/billow-server enable
        /etc/init.d/billow-server restart
    fi
else
    echo "No systemd or OpenWrt procd detected. Start manually with:"
    echo "  ${INSTALL_DIR}/billow-server --listen ${LISTEN} --data-dir ${DATA_DIR}"
fi

LAN_IP="$(ip route get 1.1.1.1 2>/dev/null | sed -n 's/.*src \([0-9.]*\).*/\1/p' | head -n 1 || true)"
[ -z "$LAN_IP" ] && LAN_IP="<this-host-ip>"
PORT="${LISTEN##*:}"

echo ""
echo "============================================================"
echo "  Billow Web Panel Server installed!"
echo "  LAN Panel : http://${LAN_IP}:${PORT}"
echo "  Config    : ${ENV_FILE}"
echo "  Data Dir  : ${DATA_DIR}"
if grep -q '^BILLOW_WEB_SECRET=.' "$ENV_FILE"; then
    echo "  Secret    : (configured via BILLOW_WEB_SECRET)"
else
    echo "  Secret    : auto-generated on first boot; check:"
    echo "              cat ${DATA_DIR}/server.json"
fi
echo "============================================================"
