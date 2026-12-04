"""Compare desktop TUN route prefixes and a TCP connection inside an isolated Linux netns."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import tempfile
import threading
import time

route = runpy.run_path(str(Path(__file__).resolve().parents[1] / "kernel-performance/smart-linux-route.py"))
control = runpy.run_path(str(Path(__file__).with_name("process-mode.py")))


IPV6_TARGET = "2001:db8:3::4"


class DualStackOrigin(route["OriginProxy"]):
    connect_requests = route["OriginProxy"].connect_requests | {f"CONNECT [{IPV6_TARGET}]:8081 HTTP/1.1"}


def exercise(binary, mihomo):
    if {p.name for p in Path("/sys/class/net").iterdir()} != {"lo"}:
        raise RuntimeError("requires an isolated Linux network namespace with only loopback")
    ip = route["ip"]
    ip("link", "add", "uplink", "type", "dummy")
    ip("addr", "add", "192.0.2.1/24", "dev", "uplink")
    ip("-6", "addr", "add", "2001:db8:a::1/64", "dev", "uplink", "nodad")
    ip("link", "set", "uplink", "up")
    ip("route", "add", "default", "dev", "uplink")
    ip("-6", "route", "add", "default", "dev", "uplink")
    # Each spelling contributes independently. Mihomo classifies by the
    # actual prefix family even if a subscription uses the opposite key.
    prefixes = {
        "inet6-route-address": ["2001:db8:2::/120", "203.0.113.0/24"],
        "inet4-route-exclude-address": ["198.51.100.5/32"],
        "route-address": ["198.51.100.0/24", "2001:db8:1::/120"],
        "inet6-route-exclude-address": ["2001:db8:2::5/128"],
        "inet4-route-address": ["192.0.3.0/24", "198.51.100.0/24", "2001:db8:3::/120"],
        "route-exclude-address": ["192.0.3.5/32"],
    }
    expected = {
        "203.0.113.42": True, "198.51.100.4": True, "198.51.100.5": False,
        "192.0.3.4": True, "192.0.3.5": False, "192.0.4.1": False,
        "2001:db8:1::4": True, "2001:db8:2::4": True, "2001:db8:2::5": False,
        "2001:db8:3::4": True, "2001:db8:4::1": False,
    }
    with ExitStack() as stack:
        proxy = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), DualStackOrigin))
        proxy.daemon_threads = True
        proxy.receipts = []
        thread = threading.Thread(target=proxy.serve_forever)
        thread.start()
        stack.callback(thread.join)
        stack.callback(proxy.shutdown)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        port = 21988
        cfg = {"mixed-port": 21987, "external-controller": f"127.0.0.1:{port}", "ipv6": True,
               "tun": {"enable": True, "auto-route": True, "device": "billow0",
                       "auto-detect-interface": True, "dns-hijack": [], **prefixes},
               "proxies": [{"name": "exit", "type": "http", "server": "127.0.0.1", "port": proxy.server_address[1]}],
               "rules": ["MATCH,exit"]}
        config = root / "config.yaml"
        config.write_text(json.dumps(cfg))
        args = ["-d", str(root), "-f", str(config)] if mihomo else [str(config), "--tun"]
        kernel = stack.enter_context(control["child"]([binary, *args]))
        deadline = time.monotonic() + 8
        while "billow0" not in ip("route", "get", route["TARGET"]).split():
            if kernel.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("kernel did not install the requested IPv4 route")
            time.sleep(0.05)
        captured = {}
        for addr in expected:
            fields = ip("-6" if ":" in addr else "-4", "route", "get", addr).split()
            captured[addr] = fields[fields.index("dev") + 1] == "billow0"
        assert captured == expected, captured
        status, data = control["api"](port, "GET", "/configs")
        assert status == 200
        observed = {key: sorted(data["tun"].get(key, [])) for key in prefixes}
        assert observed == {key: sorted(values) for key, values in prefixes.items()}, observed
        assert route["request"]("route-alias") and proxy.receipts == ["route-alias"]
        assert route["request"]("ipv6-alias", IPV6_TARGET) and proxy.receipts.count("ipv6-alias") == 1
        reloads = []
        for exclude in (True, False):
            key = "inet4-route-exclude-address"
            cfg["tun"][key] = prefixes[key] + ([route["TARGET"] + "/32"] if exclude else [])
            status, detail = control["api"](port, "PUT", "/configs", {"payload": json.dumps(cfg)})
            assert status == 204, (status, detail)
            deadline = time.monotonic() + 4
            while True:
                is_tun = "billow0" in ip("route", "get", route["TARGET"]).split()
                if is_tun != exclude:
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError("kernel kept stale routes after reload")
                time.sleep(0.05)
            try:
                delivered = route["request"]("reload")
            except OSError:
                delivered = False
            assert delivered == is_tun and proxy.receipts.count("reload") == int(delivered)
            reloads.append({"status": status, "captured": is_tun, "delivered": delivered})
        cfg["tun"]["inet6-route-address"] = ["2001:db8::/129"]
        rejected, _ = control["api"](port, "PUT", "/configs", {"payload": json.dumps(cfg)})
        assert rejected == 400
        assert route["request"]("after-rejected-config") and proxy.receipts.count("after-rejected-config") == 1
        return {"captured": captured, "controller": observed, "reloads": reloads,
                "invalidReload": rejected, "origin": proxy.receipts}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--mihomo", action="store_true")
    args = parser.parse_args()
    print(json.dumps(exercise(args.binary, args.mihomo), indent=2))
