# syntax=docker/dockerfile:1.7

# ── Stage 1: Build the Billow Vue 3 Web UI ───────────────────────────────────
FROM node:22-alpine AS web-builder
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY index.html tsconfig.json vite.config.ts ./
COPY src ./src
COPY public ./public
COPY tool ./tool
COPY src-tauri/desktop-kernel.json src-tauri/android-geo.json src-tauri/
ARG GITHUB_TOKEN=""
RUN npx vue-tsc --noEmit && npx vite build \
 && GITHUB_TOKEN="${GITHUB_TOKEN}" node -e "import('./tool/prepare_geo.mjs').then(m => m.prepareGeo(process.argv[1]))" /src/geo

# ── Stage 2: Build billow-server (with embedded dist/) + Billow Rust kernel ──
FROM rust:1.90-alpine AS rust-builder
RUN apk add --no-cache musl-dev linux-headers clang-dev pkgconfig
WORKDIR /src
COPY --from=web-builder /src/dist ./dist
COPY src-tauri/src ./src-tauri/src
COPY src-tauri/vendor ./src-tauri/vendor
COPY billow-server/Cargo.toml billow-server/Cargo.lock billow-server/build.rs ./billow-server/
COPY billow-server/src ./billow-server/src
COPY native-kernel/Cargo.toml native-kernel/Cargo.lock ./native-kernel/
COPY native-kernel/crates ./native-kernel/crates
COPY native-kernel/third_party ./native-kernel/third_party

RUN cargo build --release --locked --manifest-path billow-server/Cargo.toml \
 && cargo build --release --locked --manifest-path native-kernel/Cargo.toml -p billow-kernel-cli --bin billow-kernel --features desktop-tun

# ── Stage 3: Minimal Alpine runtime with Mihomo v1.19.35 + Billow Rust ───────
FROM alpine:3.21 AS runtime
ARG TARGETARCH
ARG MIHOMO_VERSION=v1.19.35

RUN apk add --no-cache ca-certificates tzdata iproute2 iptables curl gzip \
 && mkdir -p /var/lib/billow /usr/local/bin \
 && case "${TARGETARCH}" in \
      amd64) ASSET="mihomo-linux-amd64-${MIHOMO_VERSION}.gz"; SHA="1230ba33f77f9da3a79583a4ebaacf12c4fb61884a4e9f178e96ced3f685f72a" ;; \
      arm64) ASSET="mihomo-linux-arm64-${MIHOMO_VERSION}.gz"; SHA="c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94" ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
 && curl -fsSL "https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}/${ASSET}" -o /tmp/mihomo.gz \
 && echo "${SHA}  /tmp/mihomo.gz" | sha256sum -c - \
 && gzip -dc /tmp/mihomo.gz > /usr/local/bin/mihomo \
 && chmod +x /usr/local/bin/mihomo \
 && rm -f /tmp/mihomo.gz

COPY --from=rust-builder /src/billow-server/target/release/billow-server /usr/local/bin/billow-server
COPY --from=rust-builder /src/native-kernel/target/release/billow-kernel /usr/local/bin/billow-kernel
COPY --from=web-builder /src/geo /usr/local/share/billow/geo

ENV BILLOW_WEB_LISTEN=0.0.0.0:9090 \
    BILLOW_DATA_DIR=/var/lib/billow \
    BILLOW_MIHOMO_PATH=/usr/local/bin/mihomo \
    BILLOW_RUST_KERNEL_PATH=/usr/local/bin/billow-kernel

VOLUME ["/var/lib/billow"]
EXPOSE 9090 7890

ENTRYPOINT ["/usr/local/bin/billow-server"]
