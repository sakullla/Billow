#!/usr/bin/env bash
# Builds both macOS App Store Packet Tunnel components for embedding and signing.
set -euo pipefail
cd "$(dirname "$0")/../.."
root="$PWD"
ne="$root/src-tauri/gen/apple/network-extension"
out="$root/src-tauri/target/mac-packet-tunnel"
export MACOSX_DEPLOYMENT_TARGET=12.0
target=aarch64-apple-darwin
manifest="$root/native-kernel/Cargo.toml"

metadata=$(cargo metadata --manifest-path "$manifest" --no-deps --format-version 1)
kernel_version=$(node -p 'JSON.parse(require("fs").readFileSync(0)).packages.find(p => p.name === "billow-kernel").version' <<< "$metadata")
target_dir=$(node -p 'JSON.parse(require("fs").readFileSync(0)).target_directory' <<< "$metadata")
version=$(node -p 'require("./src-tauri/tauri.rust.mobile.conf.json").version')
archive="$target_dir/$target/release/libbillow_kernel.a"
cargo rustc --locked --manifest-path "$manifest" --package billow-kernel --lib --crate-type staticlib \
  --features ios-vpn --target "$target" --release
test -s "$archive"

mkdir -p "$out"
BILLOW_KERNEL_ARCHIVE="$archive" xcodegen generate --spec "$ne/macOS/project.yml" --project "$out"
xcodebuild -quiet -project "$out/BillowMacVPN.xcodeproj" -alltargets -configuration Release -sdk macosx \
  "SYMROOT=$out/build" "OBJROOT=$out/intermediates" "CONFIGURATION_BUILD_DIR=$out/products" \
  "BILLOW_NE_ROOT=$ne" "BILLOW_KERNEL_DIR=$(dirname "$archive")" "BILLOW_KERNEL_VERSION=$kernel_version" \
  "MARKETING_VERSION=${BILLOW_APP_VERSION:-$version}" "CURRENT_PROJECT_VERSION=${BILLOW_BUILD_NUMBER:-1}" \
  "BILLOW_APP_GROUP=${BILLOW_APP_GROUP:-group.app.billow.client}" build

python3 tool/ios/verify-macos-packet-tunnel.py "$out/products" \
  "${BILLOW_APP_VERSION:-$version}" "${BILLOW_BUILD_NUMBER:-1}" "${BILLOW_APP_GROUP:-group.app.billow.client}" "$kernel_version"
