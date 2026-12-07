"""Exercise local and proxied connections under Linux TUN policy routing.

Run in a disposable Linux network namespace with only loopback, IPv6 enabled,
a TUN device and permission to create a second network namespace for the LAN peer.
"""
import argparse
import errno
from contextlib import ExitStack, contextmanager
import http.client
import http.server
import json
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

common = runpy.run_path(str(Path(__file__).with_name("tun-route-prefixes.py")))
route, control = common["route"], common["control"]
LAN4, LAN6 = "192.0.2.2", "2001:db8:a::2"
PUBLIC4, PUBLIC6 = route["TARGET"], common["IPV6_TARGET"]


def links():
    # Query the current network namespace. An inherited sysfs mount can still
    # show the host interfaces after unshare -n.
    return {link["ifname"]: link for link in json.loads(route["ip"]("-j", "link", "show"))}


class Peer(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        if self.path == "/source":
            self.wfile.write(str(self.client_address[0]).removeprefix("::ffff:").encode())
        else:
            self.wfile.write(b"physical")

    def log_message(self, *args):
        pass


class DualStackHTTP(http.server.HTTPServer):
    address_family = socket.AF_INET6


def request(target, source=None, path="/tunnel", timeout=3):
    with socket.create_connection((target, 8081), timeout=timeout,
                                  source_address=(source, 0) if source else None) as client:
        client.sendall(f"GET {path} HTTP/1.0\r\nHost: test.invalid\r\n\r\n".encode())
        with client.makefile("rb") as response:
            assert b"200 OK" in response.readline()
            route["read_headers"](response)
            return response.read().decode()


def dns_answer(target, tcp):
    # A record from the kernel's static hosts, addressed to the physical peer.
    # The peer serves HTTP only, so successful DNS requires the tunnel path.
    name = b"\x06policy\x07invalid\x00"
    query = struct.pack("!6H", 42, 0x100, 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1)
    family = socket.AF_INET6 if ":" in target else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.connect((target, 53))
        if tcp:
            sock.sendall(struct.pack("!H", len(query)) + query)
            with sock.makefile("rb") as stream:
                size, = struct.unpack("!H", stream.read(2))
                reply = stream.read(size)
        else:
            sock.sendall(query)
            reply = sock.recv(4096)
    txid, flags, _, answers, _, _ = struct.unpack_from("!6H", reply)
    assert txid == 42 and (flags & 0x800f) == 0x8000 and answers == 1, reply
    return socket.inet_ntoa(reply[-4:])


def wait_for(check, message):
    deadline = time.monotonic() + 5
    while not check():
        if time.monotonic() >= deadline:
            raise RuntimeError(message)
        time.sleep(0.05)


def snapshot():
    ip = route["ip"]
    return [(ip(family, "rule", "show"), ip(family, "route", "show", "table", "all"))
            for family in ("-4", "-6")]


class UdpPeer(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


class DualStackUDP(socketserver.UDPServer):
    address_family = socket.AF_INET6


def udp6_echo():
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.sendto(b"physical", (PUBLIC6, 8081))
        return sock.recv(16).decode()


@contextmanager
def sample_ipv6():
    """Keep opening sockets to the physical peer while the TUN is replaced."""
    counts = {"unreachable": 0, "physicalReplies": 0}
    ready, done = threading.Event(), threading.Event()
    errors = []

    def send():
        try:
            while not done.is_set():
                try:
                    assert udp6_echo() == "physical"
                    counts["physicalReplies"] += 1
                except OSError as error:
                    if error.errno != errno.ENETUNREACH:
                        raise
                    counts["unreachable"] += 1
                ready.set()
                done.wait(0.001)
        except Exception as error:
            errors.append(error)
            ready.set()

    sampler = threading.Thread(target=send)
    sampler.start()
    try:
        assert ready.wait(4) and counts["unreachable"] > 0, errors
        yield counts
    finally:
        done.set()
        sampler.join()
        if errors:
            raise errors[0]


def strict_case(binary, args, cfg, config, before, mihomo):
    controller = 21988
    cfg.update({"ipv6": False, "external-controller": f"127.0.0.1:{controller}"})
    cfg["tun"]["strict-route"] = True
    config.write_text(json.dumps(cfg))
    rows = {}

    def observe(fn):
        try:
            return fn()
        except OSError as error:
            if error.errno != errno.ENETUNREACH:
                raise
            return "unreachable"

    def wait_for_ipv4(expected):
        def ready():
            try:
                return request(PUBLIC4) == expected
            except (OSError, AssertionError):
                return False
        wait_for(ready, f"IPv4 peer did not return {expected} after reload")

    with control["child"]([binary, *args]) as kernel:
        def active():
            if kernel.poll() is not None:
                raise RuntimeError("TUN startup failed")
            return "9110:" in route["ip"]("rule", "show")
        wait_for(active, "IPv4 policy not installed")
        for state, changes in [
            ("strict", {}),
            ("relaxed", {"strict-route": False}),
            ("strictWithoutDetection", {"strict-route": True, "auto-detect-interface": False}),
            ("disabledTun", {"enable": False}),
            ("manualRoutes", {"enable": True, "auto-route": False}),
            ("dualStack", {"enable": True, "auto-route": True, "auto-detect-interface": True}),
            ("noTunIPv6Address", {"inet6-address": []}),
        ]:
            if changes:
                cfg["tun"].update(changes)
                if state == "dualStack":
                    cfg["ipv6"] = True
                status, detail = control["api"](controller, "PUT", "/configs", {"payload": json.dumps(cfg)})
                assert status == 204, (state, status, detail)
            expected6 = ("unreachable" if state in ("strict", "strictWithoutDetection", "noTunIPv6Address")
                         else "tunnel" if state == "dualStack" else "physical")
            expected4 = "physical" if state in ("manualRoutes", "disabledTun") else "tunnel"
            def outcome():
                return {
                    "tcp4": request(PUBLIC4), "tcp6": observe(lambda: request(PUBLIC6)),
                    "lan6": observe(lambda: request(LAN6)),
                    "bound6": observe(lambda: request(PUBLIC6, "2001:db8:a::1")),
                    # The controlled proxy supports TCP. UDP is tested on the physical path and when blocked.
                    **({"udp6": observe(udp6_echo)} if state != "dualStack" else {}),
                }
            wait_for_ipv4(expected4)
            row = outcome()
            assert row["tcp4"] == expected4 and row["tcp6"] == expected6, (state, row)
            physical = "unreachable" if expected6 == "unreachable" else "physical"
            assert row["lan6"] == row["bound6"] == row.get("udp6", physical) == physical, (state, row)
            rows[state] = row
        bad = {**cfg, "tun": {**cfg["tun"], "inet6-address": ["2001:db8::/129"]}}
        status, _ = control["api"](controller, "PUT", "/configs", {"payload": json.dumps(bad)})
        assert status == 400 and request(PUBLIC4) == "tunnel"
        assert observe(lambda: request(PUBLIC6)) == observe(udp6_echo) == "unreachable"
        rows["invalidReload"] = status
        with sample_ipv6() as counts:
            # Reuse the same priority, move it, then move it back.
            for mtu, priority in [(1410, 9100), (1450, 9300), (1430, 9100)]:
                cfg["tun"].update({"mtu": mtu, "iproute2-rule-index": priority})
                status, detail = control["api"](controller, "PUT", "/configs", {"payload": json.dumps(cfg)})
                assert status == 204, detail
                wait_for_ipv4("tunnel")
                assert observe(udp6_echo) == "unreachable"
            if not mihomo:
                # A syntactically valid replacement can still fail while installing
                # a new policy. The previous strict tunnel must be restored.
                ip = route["ip"]
                ip("-6", "rule", "add", "priority", "9200", "lookup", "3100")
                try:
                    collision = {**cfg, "tun": {**cfg["tun"], "iproute2-rule-index": 9200}}
                    status, _ = control["api"](controller, "PUT", "/configs", {"payload": json.dumps(collision)})
                    assert status >= 400 and "9200:" in ip("-6", "rule", "show")
                    assert request(PUBLIC4) == "tunnel"
                    assert observe(lambda: request(PUBLIC6)) == observe(udp6_echo) == "unreachable"
                finally:
                    ip("-6", "rule", "del", "priority", "9200", "lookup", "3100")
        rows["strictReloadTraffic"] = counts
        if not mihomo:
            assert counts["physicalReplies"] == 0, counts
    assert before == snapshot() and request(PUBLIC6) == udp6_echo() == "physical"
    rows["afterStop"] = "IPv6 TCP/UDP restored; rules and routes match initial state"
    if not mihomo:
        # Only the blocking rule's exact IPv6 priority is needed. A foreign
        # rule or table next to it must survive both startup and shutdown.
        ip = route["ip"]
        config.write_text(json.dumps(cfg))
        ip("-6", "route", "add", "2001:db8:123::/64", "dev", "uplink", "table", "2022")
        ip("-6", "rule", "add", "priority", "9101", "lookup", "2022")
        occupied = snapshot()
        with control["child"]([binary, *args]):
            wait_for(lambda: "unreachable" in ip("-6", "rule", "show"), "missing strict rule")
            assert observe(udp6_echo) == "unreachable"
        assert snapshot() == occupied
        ip("-6", "rule", "add", "priority", "9100", "lookup", "3100")
        collision = snapshot()
        denied = subprocess.run([binary, *args], capture_output=True, text=True, timeout=4)
        assert denied.returncode != 0 and "refusing to overwrite" in denied.stderr, denied.stderr
        assert snapshot() == collision and request(PUBLIC6) == udp6_echo() == "physical"
    return rows


def patch_case(binary, args, cfg, config, before, mihomo):
    controller = 21988
    cfg.update({"ipv6": False, "external-controller": f"127.0.0.1:{controller}"})
    cfg["tun"].update({"strict-route": False, "mtu": 1400})
    config.write_text(json.dumps(cfg))
    cases = [
        ("strict", {"enable": True, "strict-route": True}, "tunnel", "unreachable"),
        ("mtu", {"enable": True, "mtu": 1440}, "tunnel", "unreachable"),
        ("exclude", {"enable": True, "inet4-route-exclude-address": [PUBLIC4 + "/32"]}, "physical", "unreachable"),
        ("clearExclude", {"enable": True, "inet4-route-exclude-address": []}, "tunnel", "unreachable"),
        ("nullTun", None, "tunnel", "unreachable"),
        ("nullStrict", {"enable": True, "strict-route": None}, "tunnel", "unreachable"),
        ("invalid", {"enable": True, "strict-route": False, "route-address": ["192.0.2.1/33"]}, "tunnel", "unreachable"),
        ("omittedEnable", {"auto-route": True}, "physical", "physical"),
        ("resume", {"enable": True}, "tunnel", "unreachable"),
        ("relaxed", {"enable": True, "strict-route": False}, "tunnel", "physical"),
    ]
    rows = {}
    with control["child"]([binary, *args]):
        wait_for(lambda: "9110:" in route["ip"]("rule", "show"), "IPv4 TUN did not start")
        for label, patch, ipv4, ipv6 in cases:
            status, _ = control["api"](controller, "PATCH", "/configs", {"tun": patch})
            _, data = control["api"](controller, "GET", "/configs")
            tun = data["tun"]
            def reachable():
                try:
                    return request(PUBLIC4) == ipv4
                except (OSError, AssertionError):
                    return False
            wait_for(reachable, f"{label}: IPv4 did not use {ipv4}")
            try:
                v6 = udp6_echo()
            except OSError as error:
                if error.errno != errno.ENETUNREACH:
                    raise
                v6 = "unreachable"
            row = {"status": status, "enabled": tun["enable"], "strict": tun.get("strict-route", False),
                   "mtu": tun.get("mtu"), "ipv4": ipv4, "ipv6": v6, "device": tun["device"]}
            assert v6 == ipv6 and status == (400 if label == "invalid" else 204), (label, row)
            assert tun["enable"] == (label != "omittedEnable") and tun["device"] == "billow0", row
            assert row["mtu"] == (1400 if label == "strict" else 1440), row
            if tun["enable"]:
                assert links()["billow0"]["mtu"] == row["mtu"]
            rows[label] = row
        if not mihomo:
            api, ip = control["api"], route["ip"]
            status, detail = api(controller, "PATCH", "/configs", {"tun": {"enable": True, "strict-route": True}})
            assert status == 204, detail
            with sample_ipv6() as counts:
                for mtu, priority in [(1460, 9100), (1440, 9300)]:
                    change = {"enable": True, "mtu": mtu, "iproute2-rule-index": priority}
                    status, detail = api(controller, "PATCH", "/configs", {"tun": change})
                    assert status == 204, detail
                    assert request(PUBLIC4) == "tunnel"
                ip("-6", "rule", "add", "priority", "9200", "lookup", "3100")
                try:
                    _, prior = api(controller, "GET", "/configs")
                    status, _ = api(controller, "PATCH", "/configs", {
                        "mixed-port": 21989, "tun": {"enable": True, "iproute2-rule-index": 9200}
                    })
                    assert status == 400, status
                    _, restored = api(controller, "GET", "/configs")
                    assert restored["tun"] == prior["tun"] and restored["mixed-port"] == cfg["mixed-port"]
                    assert request(PUBLIC4) == "tunnel" and "9200:" in ip("-6", "rule", "show")
                    with socket.socket() as would_be_listener:
                        would_be_listener.bind(("127.0.0.1", 21989))
                finally:
                    ip("-6", "rule", "del", "priority", "9200", "lookup", "3100")
                ip("rule", "add", "priority", "9200", "lookup", "3100")
                try:
                    status, _ = api(controller, "PATCH", "/configs", {"tun": {
                        "enable": True, "strict-route": False, "iproute2-rule-index": 9200,
                    }})
                    assert status == 400, status
                    _, restored = api(controller, "GET", "/configs")
                    assert restored["tun"] == prior["tun"] and request(PUBLIC4) == "tunnel"
                finally:
                    ip("rule", "del", "priority", "9200", "lookup", "3100")
            assert counts["physicalReplies"] == 0, counts
            rows["strictPatchTraffic"] = counts
            cfg["ipv6"] = True
            cfg["tun"].update({"strict-route": True, "iproute2-rule-index": 9300})
            status, detail = api(controller, "PUT", "/configs", {"payload": json.dumps(cfg)})
            assert status == 204, detail
            assert request(PUBLIC6) == "tunnel"
            rows["dualStackReload"] = "IPv6 tunneled after replacing the strict IPv4-only device"
    after = snapshot()
    assert before == after, {"before": before, "after": after}
    return rows


def grpc_handover_peer(stack, mihomo, cfg, root, peer_command):
    port, uuid = 24443, "00112233-4455-6677-8899-aabbccddeeff"
    peer_config = root / "peer.yaml"
    peer_config.write_text(json.dumps({
        "listeners": [{"name": "grpc", "type": "vmess", "port": port, "listen": "0.0.0.0",
                       "users": [{"username": "test", "uuid": uuid, "alterId": 0}],
                       "grpc-service-name": "handover"}],
        "rules": ["MATCH,DIRECT"],
    }))
    peer = stack.enter_context(control["child"]([
        *peer_command, mihomo, "-d", str(root / "peer"), "-f", str(peer_config),
    ]))
    node = {"name": "exit", "type": "vmess", "server": PUBLIC4, "port": port,
            "uuid": uuid, "alterId": 0, "cipher": "auto", "network": "grpc",
            "grpc-opts": {"grpc-service-name": "handover"}}
    cfg.pop("tun")
    cfg.update({
        "profile": {"store-selected": False},
        "proxy-providers": {"subscription": {"type": "inline", "payload": [node]}},
        "proxy-groups": [{"name": "Proxy", "type": "select", "use": ["subscription"]}],
        "rules": ["MATCH,Proxy"],
    })

    def request_via(expected):
        if peer.poll() is not None:
            raise RuntimeError("Mihomo gRPC peer exited")
        client = http.client.HTTPConnection("127.0.0.1", cfg["mixed-port"], timeout=0.45)
        try:
            client.request("GET", "http://127.0.0.1:8081/handover", headers={"Connection": "close"})
            response = client.getresponse()
            if response.status != 200 or response.read(len(b"physical")) != b"physical":
                return False
        except (OSError, http.client.HTTPException):
            return False
        finally:
            client.close()
        sockets = subprocess.check_output([
            *peer_command, "ss", "-Hnt", "state", "established", f"sport = :{port}",
        ], text=True)
        return any(row.split()[-1].startswith((f"{expected}:", f"[::ffff:{expected}]:"))
                   for row in sockets.splitlines())

    return request_via


def handover_case(binary, args, cfg, config, peer_namespace, proxy_peer=None):
    second_host, second_peer = "198.51.100.1", "198.51.100.2"
    ip = route["ip"]
    peer_command = ["nsenter", "-t", str(peer_namespace), "-n", "--"]
    ip("link", "add", "backup", "type", "veth", "peer", "name", "backup-peer")
    ip("link", "set", "backup-peer", "netns", str(peer_namespace))
    for command in [
        ["link", "set", "backup-peer", "up"],
        ["addr", "add", second_peer + "/24", "dev", "backup-peer"],
    ]:
        subprocess.run([*peer_command, "ip", *command], check=True)
    ip("addr", "add", second_host + "/24", "dev", "backup")
    ip("link", "set", "backup", "up")

    cfg.update({"rules": ["MATCH,DIRECT"], "ipv6": False})
    cfg.pop("proxies")
    cfg.pop("dns")
    wait_for(lambda: not ip("-6", "addr", "show", "tentative"), "IPv6 link-local addresses are still tentative")
    before = snapshot()

    def request_via(expected):
        try:
            observed = request(PUBLIC4, path="/source", timeout=0.45)
        except OSError:
            return False
        return observed == expected

    receipts = []
    with ExitStack() as stack:
        if proxy_peer:
            request_via = grpc_handover_peer(stack, proxy_peer, cfg, config.parent, peer_command)
        config.write_text(json.dumps(cfg))
        kernel = stack.enter_context(control["child"]([binary, *args]))
        primary = "192.0.2.1"
        for interface, gateway, expected, lost in [
            ("uplink", LAN4, primary, None),
            ("backup", second_peer, second_host, primary),
            ("uplink", LAN4, primary, second_host),
        ]:
            ip("route", "replace", "default", "via", gateway, "dev", interface)
            if proxy_peer and lost:
                if expected == primary:
                    subprocess.run([*peer_command, "ip", "route", "del", "blackhole", f"{expected}/32"], check=True)
                subprocess.run([*peer_command, "ip", "route", "replace", "blackhole", f"{lost}/32"], check=True)
            started = time.monotonic()

            def ready():
                if kernel.poll() is not None:
                    raise RuntimeError("kernel exited during uplink handover")
                if not proxy_peer and "billow0" not in ip("route", "get", PUBLIC4).split():
                    return False
                return request_via(expected)

            wait_for(ready, f"traffic did not reach the peer from {expected}; received {receipts}")
            receipts.append({"uplink": interface, "peerSawSource": expected,
                             "elapsedMs": round((time.monotonic() - started) * 1000)})
    after = snapshot()
    assert after == before, {"before": before, "after": after, "receipts": receipts}
    return {"receipts": receipts, "routesRestored": True}


def exercise(binary, mihomo, strict=False, patch=False, handover=False, proxy_peer=None):
    if links().keys() != {"lo"}:
        raise RuntimeError("requires an isolated Linux network namespace with only loopback")
    ip = route["ip"]
    ip("link", "set", "dev", "lo", "up")
    with ExitStack() as stack:
        peer = stack.enter_context(control["child"](["unshare", "-n", "sleep", "120"]))
        peer_ns = Path(f"/proc/{peer.pid}/ns/net")
        wait_for(lambda: peer_ns.stat().st_ino != Path("/proc/self/ns/net").stat().st_ino, "peer netns")
        enter = ["nsenter", "-t", str(peer.pid), "-n", "--"]
        ip("link", "add", "uplink", "type", "veth", "peer", "name", "lan")
        ip("link", "set", "lan", "netns", str(peer.pid))
        for prefix, dev, v4, v6 in [([], "uplink", "192.0.2.1", "2001:db8:a::1"),
                                     (enter, "lan", LAN4, LAN6)]:
            for args in [["link", "set", dev, "up"], ["addr", "add", v4 + "/24", "dev", dev],
                         ["-6", "addr", "add", v6 + "/64", "dev", dev, "nodad"]]:
                subprocess.run([*prefix, "ip", *args], check=True)
        subprocess.run([*enter, "ip", "link", "set", "lo", "up"], check=True)
        subprocess.run([*enter, "ip", "addr", "add", PUBLIC4 + "/32", "dev", "lo"], check=True)
        subprocess.run([*enter, "ip", "-6", "addr", "add", PUBLIC6 + "/128", "dev", "lo", "nodad"], check=True)
        ip("route", "add", "default", "via", LAN4)
        ip("-6", "route", "add", "default", "via", LAN6)
        server = stack.enter_context(control["child"]([*enter, sys.executable, __file__, "--peer"]))
        def ready():
            if server.poll() is not None:
                raise RuntimeError("LAN server exited")
            try:
                return request(LAN4) == "physical"
            except OSError:
                return False
        wait_for(ready, "LAN server did not start")
        before = snapshot()
        proxy = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), common["DualStackOrigin"]))
        proxy.receipts = []
        thread = threading.Thread(target=proxy.serve_forever)
        thread.start()
        stack.callback(thread.join)
        stack.callback(proxy.shutdown)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        cfg = {"mixed-port": 21987, "ipv6": True, "tun": {"enable": True, "device": "billow0",
               "auto-route": True, "auto-detect-interface": True, "iproute2-rule-index": 9100,
               "dns-hijack": ["any:53", "tcp://any:53"]},
               "dns": {"enable": True, "enhanced-mode": "redir-host", "nameserver": ["127.0.0.1:5353"]},
               "hosts": {"policy.invalid": "203.0.113.9"},
               "proxies": [{"type": "http", "name": "exit", "server": "127.0.0.1", "port": proxy.server_address[1]}],
               "rules": ["MATCH,exit"]}
        config = root / "config.yaml"
        config.write_text(json.dumps(cfg))
        args = (["-d", str(root), "-f", str(config)] if mihomo
                else [str(config)] if proxy_peer else [str(config), "--tun"])
        if handover or proxy_peer:
            return handover_case(binary, args, cfg, config, peer.pid, proxy_peer)
        if patch:
            return patch_case(binary, args, cfg, config, before, mihomo)
        if strict:
            return strict_case(binary, args, cfg, config, before, mihomo)
        results = {}
        with control["child"]([binary, *args]) as kernel:
            def running():
                if kernel.poll() is not None:
                    raise RuntimeError("TUN kernel exited before installing its policy rules")
                return all("9110:" in ip(f, "rule", "show")
                           for f in ("-4", "-6")) and "billow0" in ip("route", "get", PUBLIC4).split()
            wait_for(running, "TUN routes not installed")
            for family, local, public, source, host in [
                ("-4", LAN4, PUBLIC4, "192.0.2.1", "/32"), ("-6", LAN6, PUBLIC6, "2001:db8:a::1", "/128")
            ]:
                def device(proto, port):
                    fields = ip(family, "route", "get", local, "ipproto", proto, "dport", port).split()
                    return fields[fields.index("dev") + 1]
                results[family] = {
                    "lanTcp": request(local), "publicTcp": request(public),
                    "boundTcp": request(public, source), "lanUdp53Device": device("17", "53"),
                    "lanTcp53Device": device("6", "53"), "lanUdp443Device": device("17", "443"),
                    "udpDnsAnswer": dns_answer(local, False), "tcpDnsAnswer": dns_answer(local, True),
                }
                ip(family, "route", "add", public + host, "via", local)
                results[family]["addedHostRoute"] = request(public)
                ip(family, "route", "del", public + host, "via", local)
                results[family]["removedHostRoute"] = request(public)
        results["rulesAndRoutesRestored"] = before == snapshot()
        results["proxyRequests"] = len(proxy.receipts)
        if not mihomo:
            # The Rust runner checks ownership before opening the TUN device.
            for family, priority in [("-4", "9101"), ("-6", "9110")]:
                ip(family, "rule", "add", "priority", priority, "lookup", "3100")
                occupied = snapshot()
                try:
                    denied = subprocess.run([binary, *args], capture_output=True, text=True, timeout=4)
                    assert denied.returncode != 0 and "refusing to overwrite" in denied.stderr, denied.stderr
                    assert snapshot() == occupied and "billow0" not in links()
                    assert request(LAN4) == request(LAN6) == "physical"
                finally:
                    ip(family, "rule", "del", "priority", priority, "lookup", "3100")
        return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?")
    parser.add_argument("--mihomo", action="store_true")
    parser.add_argument("--peer", action="store_true")
    scenarios = parser.add_mutually_exclusive_group()
    scenarios.add_argument("--strict", action="store_true")
    scenarios.add_argument("--patch", action="store_true")
    scenarios.add_argument("--handover", action="store_true")
    scenarios.add_argument("--proxy-handover", metavar="MIHOMO_PEER")
    args = parser.parse_args()
    if args.peer:
        with DualStackUDP(("::", 8081), UdpPeer) as udp, DualStackHTTP(("::", 8081), Peer) as server:
            threading.Thread(target=udp.serve_forever, daemon=True).start()
            server.serve_forever()
    else:
        result = exercise(args.binary, args.mihomo, args.strict, args.patch, args.handover, args.proxy_handover)
        print(json.dumps(result, indent=2))
        if args.strict or args.patch or args.handover or args.proxy_handover:
            sys.exit(0)
        for family in ("-4", "-6"):
            assert result[family] == {"lanTcp": "physical", "publicTcp": "tunnel", "boundTcp": "physical",
                "lanUdp53Device": "billow0", "lanTcp53Device": "billow0", "lanUdp443Device": "uplink",
                "addedHostRoute": "physical", "removedHostRoute": "tunnel",
                "udpDnsAnswer": "203.0.113.9", "tcpDnsAnswer": "203.0.113.9"}, result
        assert result["proxyRequests"] == 4 and result["rulesAndRoutesRestored"]
