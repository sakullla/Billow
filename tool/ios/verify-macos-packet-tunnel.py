"""Check the built macOS extension and call the same two C exports as the Tauri host."""

import ctypes
import json
import platform
import plistlib
import subprocess
import sys
from pathlib import Path


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def inspect(tool, *args):
    return subprocess.check_output(["xcrun", tool, *args], text=True)


products, version, build, group, kernel_version = sys.argv[1:]
extension = Path(products) / "BillowRust.appex"
provider = extension / "Contents/MacOS/BillowRust"
bridge = Path(products) / "libBillowVPN.dylib"
metadata = plistlib.loads((extension / "Contents/Info.plist").read_bytes())
expected = {
    "CFBundleIdentifier": "app.billow.client.rust.rust",
    "CFBundleExecutable": "BillowRust",
    "CFBundlePackageType": "XPC!",
    "CFBundleShortVersionString": version,
    "CFBundleVersion": build,
    "LSMinimumSystemVersion": "12.0",
    "BillowAppGroup": group,
    "BillowKernelVersion": kernel_version,
    "NSExtension": {
        "NSExtensionPrincipalClass": "BillowRust.RustTunnelProvider",
        "NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel",
    },
}
for key, value in expected.items():
    require(metadata.get(key) == value, f"{extension}: unexpected {key}: {metadata.get(key)}")
for binary in (provider, bridge):
    require(inspect("lipo", "-archs", binary).strip() == "arm64", f"{binary}: expected ARM64")
    build_info = inspect("vtool", "-show-build", binary).split()
    for key, value in (("platform", "MACOS"), ("minos", "12.0")):
        require(build_info[build_info.index(key) + 1] == value, f"{binary}: unexpected {key}")

symbols = inspect("nm", provider)
for name in ("_billow_ios_vpn_start_batch", "_billow_ios_vpn_write", "_billow_ios_vpn_stats"):
    require(any(line.endswith(" " + name) and " T " in line.upper() for line in symbols.splitlines()),
            f"{provider}: missing linked kernel function {name}")
require(" U _NSExtensionMain" in symbols, f"{provider}: missing NetworkExtension entry point")
require(any("OBJC_CLASS_" in line and line.endswith("RustTunnelProvider") for line in symbols.splitlines()),
        f"{provider}: missing provider class")
require("@rpath/libBillowVPN.dylib" in inspect("otool", "-D", bridge), "unexpected bridge install name")

dylib = ctypes.CDLL(str(bridge.resolve()))
request = dylib.billow_mobile_request
request.argtypes = [ctypes.c_char_p]
request.restype = ctypes.c_void_p
release = dylib.billow_mobile_free
release.argtypes = [ctypes.c_void_p]
release.restype = None
def call_host(payload):
    pointer = request(json.dumps(payload).encode())
    require(pointer, "the host bridge returned a null pointer")
    try:
        return json.loads(ctypes.string_at(pointer))
    finally:
        release(pointer)


reply = call_host({})
require(reply.get("ok") is False and reply.get("error", {}).get("code") == 8,
        "the host bridge did not return its documented error envelope")
require(call_host({"command": "launchedAtLogin"}) == {"ok": True, "data": False},
        "a command line launch was mistaken for a system login")
if int(platform.mac_ver()[0].split(".")[0]) >= 13:
    status = call_host({"command": "loginItemStatus"})
    require(status.get("ok") and isinstance(status.get("data"), bool),
            "the host bridge did not report the system login item state")

print(f"{extension}\n{bridge}")
