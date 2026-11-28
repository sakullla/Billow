#!/usr/bin/env bash
set -euo pipefail

output=${1:?Expected an output IPA path}
root=src-tauri/gen/apple
edition=${BILLOW_EDITION:?Set BILLOW_EDITION to mihomo or rust}
config=()
case "$edition" in
  mihomo) host_id=app.billow.client; tunnel_name=BillowMihomo ;;
  rust) host_id=app.billow.client.rust; tunnel_name=BillowRust
    config=(--config src-tauri/tauri.rust.conf.json) ;;
  *) echo "Invalid iOS edition" >&2; exit 1 ;;
esac

scratch=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/billow-ios.XXXXXX")
cleanup() {
  rm -f "$root/project.release.json"
  rm -rf "$scratch"
}
trap cleanup EXIT

if [[ "$edition" == rust ]]; then
  node tool/ios/build-rust-kernel.mjs --platform device
  (cd "$root" && SRCROOT="$PWD" SDKROOT="$(xcrun --sdk iphoneos --show-sdk-path)" \
    sh network-extension/RustExtension/resolve-mihomo.sh)
else
  node tool/ios/build-mihomo-ios.mjs --platform device
fi
mkdir -p "$root/Externals/arm64/device" "$root/assets"
ruby tool/ios/configure-release-project.rb "$edition"
(cd "$root" && xcodegen generate --spec project.release.json)
touch "$scratch/build-start"
npm run tauri -- ios build ${config[@]+"${config[@]}"} --target aarch64 --no-sign --ci
find "$root/build" -type f -name '*.ipa' -newer "$scratch/build-start" > "$scratch/ipas"
[[ $(wc -l < "$scratch/ipas" | tr -d ' ') == 1 ]]
ipa=$(cat "$scratch/ipas")
ditto -x -k "$ipa" "$scratch/ipa"
apps=("$scratch/ipa/Payload/"*.app)
[[ ${#apps[@]} == 1 ]]
app=${apps[0]}
extensions=("$app/PlugIns/"*.appex)
[[ ${#extensions[@]} == 1 && "${extensions[0]##*/}" == "$tunnel_name.appex" ]]
tunnel=${extensions[0]}
plist=/usr/libexec/PlistBuddy
version=$($plist -c 'Print CFBundleShortVersionString' "$app/Info.plist")
[[ "$version" == "${RELEASE_VERSION:-$version}" ]]
[[ $($plist -c 'Print CFBundleShortVersionString' "$tunnel/Info.plist") == "$version" ]]
[[ $($plist -c 'Print CFBundleIdentifier' "$app/Info.plist") == "$host_id" ]]
[[ $($plist -c 'Print CFBundleIdentifier' "$tunnel/Info.plist") == "$host_id.$edition" ]]

# Preserve the signed entitlement metadata for tools that re-sign the app.
codesign --force --sign - --entitlements "$root/network-extension/${tunnel_name#Billow}Extension/$tunnel_name.entitlements" "$tunnel"
codesign --force --sign - --entitlements "$root/billow_iOS/billow_iOS.entitlements" "$app"
codesign --verify --deep --strict "$app"
ditto -c -k --keepParent "$scratch/ipa/Payload" "$scratch/Billow.ipa"
cp "$scratch/Billow.ipa" "$output"
