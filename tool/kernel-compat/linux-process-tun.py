"""Check Linux TUN process rules using clients with two real user IDs."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

route_probe = Path(__file__).resolve().parents[1] / "kernel-performance/smart-linux-route.py"
route = runpy.run_path(str(route_probe))
control = runpy.run_path(str(Path(__file__).with_name("process-mode.py")))


def exercise(binary, mihomo):
    if {p.name for p in Path("/sys/class/net").iterdir()} != {"lo"}:
        raise RuntimeError("use a disposable Linux network namespace with only loopback")
    ip = route["ip"]
    ip("link", "add", "uplink", "type", "dummy")
    ip("addr", "add", "192.0.2.1/24", "dev", "uplink")
    ip("link", "set", "uplink", "up")
    ip("route", "replace", "default", "dev", "uplink")
    with ExitStack() as stack:
        endpoint = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), route["OriginProxy"]))
        endpoint.daemon_threads = True
        endpoint.receipts = []
        thread = threading.Thread(target=endpoint.serve_forever)
        thread.start()
        stack.callback(thread.join)
        stack.callback(endpoint.shutdown)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        exe = Path("/proc/self/exe").resolve()
        profile = {"mixed-port": 21987, "external-controller": "127.0.0.1:21988",
                   "find-process-mode": "strict",
                   "tun": {"enable": True, "device": "billow0", "auto-route": False,
                           "auto-detect-interface": False, "dns-hijack": []},
                   "proxies": [{"name": "local-exit", "type": "http", "server": "127.0.0.1",
                                "port": endpoint.server_address[1]}],
                   "rules": [f"AND,((PROCESS-NAME,{exe.name}),(PROCESS-PATH,{exe}),(UID,1000)),local-exit",
                             "MATCH,REJECT"]}
        config = root / "config.yaml"
        config.write_text(json.dumps(profile))
        args = ["-d", str(root), "-f", str(config)] if mihomo else [str(config), "--tun"]
        kernel = stack.enter_context(control["child"]([binary, *args]))
        deadline = time.monotonic() + 6
        while not Path("/sys/class/net/billow0").exists():
            if kernel.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("TUN did not start")
            time.sleep(0.05)
        ip("route", "replace", route["TARGET"] + "/32", "dev", "billow0")
        client = ("import runpy,sys; r=runpy.run_path(sys.argv[1]); "
                  "sys.exit(0 if r['request'](sys.argv[2]) else 1)")
        rows = []
        for uid, mode, succeeds in [(1000, "strict", True), (1001, "strict", False),
                                    (1000, "off", False), (1000, "always", True)]:
            assert control["api"](21988, "PATCH", "/configs", {"find-process-mode": mode})[0] == 204
            marker = f"{uid}-{mode}"
            proc = subprocess.run([sys.executable, "-c", client, str(route_probe), marker],
                                  user=uid, group=uid, extra_groups=[], capture_output=True, timeout=6)
            received = endpoint.receipts.count(marker)
            assert (proc.returncode == 0, received) == (succeeds, int(succeeds)), (marker, proc.returncode, received)
            rows.append({"uid": uid, "process": exe.name, "mode": mode, "originReceipts": received})
        return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--mihomo", action="store_true")
    args = parser.parse_args()
    print(json.dumps(exercise(args.binary, args.mihomo), indent=2))
