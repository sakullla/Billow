"""Compare hosts: lan snapshots in a disposable Linux network namespace."""
import argparse
from contextlib import ExitStack
from ipaddress import ip_address
import json
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading

helpers = runpy.run_path(str(Path(__file__).with_name("dhcp-dns.py")))
ip, wait, logged_child = (helpers[name] for name in ("ip", "wait", "logged_child"))
api = helpers["control"]["api"]
CONTROLLER, DNS, MIXED = 21788, 21753, 21787


def next_name(packet, offset):
    while packet[offset]:
        size = packet[offset]
        if size & 0xC0 == 0xC0:
            return offset + 2
        assert size < 64
        offset += size + 1
    return offset + 1


def query(name, kind, timeout=2):
    encoded_name = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"
    packet = struct.pack("!6H", 763, 0x100, 1, 0, 0, 0) + encoded_name + struct.pack("!HH", kind, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, ("127.0.0.1", DNS))
        reply = sock.recv(8192)
    txid, flags, questions, count, _, _ = struct.unpack_from("!6H", reply)
    assert txid == 763 and questions == 1
    offset = next_name(reply, 12) + 4
    addresses = []
    for _ in range(count):
        offset = next_name(reply, offset)
        kind, cls, ttl, size = struct.unpack_from("!HHIH", reply, offset)
        offset += 10
        if kind in (1, 28) and cls == 1:
            addresses.append((str(ip_address(reply[offset:offset + size])), ttl))
        offset += size
    return {"rcode": flags & 15, "addresses": sorted(addresses)}


def snapshot():
    return {name: {record: query(name, kind) for kind, record in [(1, "A"), (28, "AAAA")]}
            for name in ["device.lan.test", "list.lan.test", "alias.lan.test", "literal.lan.test"]}


def wanted(ipv4, ipv6):
    return {"A": {"rcode": 0, "addresses": sorted((item, 10) for item in ipv4)},
            "AAAA": {"rcode": 0, "addresses": sorted((item, 10) for item in ipv6)}}


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        with self.request.makefile("rb") as incoming:
            if incoming.read(len(b"lan snapshot")) == b"lan snapshot":
                self.request.sendall(b"ok")


class DualStackOrigin(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


def verify_proxy(port):
    with socket.create_connection(("127.0.0.1", MIXED), timeout=5) as client:
        client.sendall(f"CONNECT device.lan.test:{port} HTTP/1.1\r\nHost: device.lan.test:{port}\r\n\r\n".encode())
        with client.makefile("rb") as reply:
            line = reply.readline()
            assert b" 200 " in line, line
            for header in reply:
                if header == b"\r\n":
                    break
            client.sendall(b"lan snapshot")
            assert reply.read(2) == b"ok"
    return "proxied TCP payload delivered"


def exercise(binary, mihomo):
    if {path.name for path in Path("/sys/class/net").iterdir()} != {"lo"}:
        raise RuntimeError("requires an isolated namespace with only loopback")
    ip("link", "set", "lo", "up")
    with ExitStack() as stack:
        temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        config = temp / "config.yaml"
        payload = {
            "mixed-port": MIXED,
            "external-controller": f"127.0.0.1:{CONTROLLER}",
            "ipv6": True,
            "hosts": {"device.lan.test": "lan", "list.lan.test": ["lan"],
                      "alias.lan.test": "device.lan.test", "literal.lan.test": "::ffff:198.51.100.55",
                      "ready.lan.test": "127.0.0.1"},
            "dns": {"enable": True, "listen": f"127.0.0.1:{DNS}", "ipv6": True,
                    "enhanced-mode": "fake-ip", "use-hosts": True,
                    "nameserver": ["rcode://server_failure"]},
            "rules": ["IP-CIDR,192.0.2.0/24,DIRECT,no-resolve", "IP-CIDR,198.51.100.5/32,DIRECT,no-resolve",
                      "IP-CIDR,203.0.113.7/32,DIRECT,no-resolve", "IP-CIDR6,2001:db8:a::2/128,DIRECT,no-resolve",
                      "MATCH,REJECT"],
        }
        config.write_text(json.dumps(payload))
        args = [binary, "-d", str(temp), "-f", str(config)] if mihomo else [binary, str(config)]
        check_flag = "-t" if mihomo else "--check"
        no_lan = subprocess.run([*args, check_flag], capture_output=True, text=True, timeout=6)
        assert no_lan.returncode != 0 and "lan" in (no_lan.stdout + no_lan.stderr), no_lan
        ip("link", "add", "lan-test", "type", "dummy")
        ip("link", "set", "lan-test", "up")
        ip("link", "add", "down-lan", "type", "dummy")
        additions = [
            ("-4", "lan-test", "192.0.2.10/24"),
            ("-4", "lan-test", "169.254.1.2/16"),
            ("-4", "down-lan", "203.0.113.7/32"),
            ("-4", "lo", "198.51.100.5/32"),
            ("-6", "lan-test", "2001:db8:a::2/64"),
            ("-6", "lan-test", "fe80::12/64"),
        ]
        for family, iface, address in additions:
            ip(family, "addr", "add", address, "dev", iface, *(["nodad"] if family == "-6" else []))
        kernel = stack.enter_context(logged_child(args, temp / "kernel.log"))
        wait(lambda: kernel.poll() is not None or api(CONTROLLER, "GET", "/version")[0] == 200, "controller not ready")
        assert kernel.poll() is None, (temp / "kernel.log").read_text()
        wait(lambda: query("ready.lan.test", 1, timeout=0.2)["addresses"] == [("127.0.0.1", 10)], "DNS not ready")
        initial = snapshot()
        ipv4 = ["192.0.2.10", "198.51.100.5", "203.0.113.7"]
        for name in ["device.lan.test", "list.lan.test", "alias.lan.test"]:
            assert initial[name] == wanted(ipv4, ["2001:db8:a::2"]), (name, initial)
        assert initial["literal.lan.test"] == wanted(["198.51.100.55"], []), initial

        origin = stack.enter_context(DualStackOrigin(("::", 0), Origin))
        thread = threading.Thread(target=origin.serve_forever)
        thread.start()
        stack.callback(thread.join)
        stack.callback(origin.shutdown)
        try:
            data_path = verify_proxy(origin.server_address[1])
        except (OSError, AssertionError) as error:
            raise RuntimeError((temp / "kernel.log").read_text()) from error

        ip("-4", "addr", "del", "192.0.2.10/24", "dev", "lan-test")
        ip("-4", "addr", "add", "192.0.2.11/24", "dev", "lan-test")
        assert snapshot() == initial
        status, detail = api(CONTROLLER, "PUT", "/configs?force=true", {"payload": json.dumps(payload)})
        assert status == 204, detail
        final = snapshot()
        updated = wanted(["192.0.2.11", "198.51.100.5", "203.0.113.7"], ["2001:db8:a::2"])
        assert all(rows == updated for name, rows in final.items() if name != "literal.lan.test"), final
        assert final["literal.lan.test"] == initial["literal.lan.test"]

        ip("-4", "addr", "del", "192.0.2.11/24", "dev", "lan-test")
        for family, iface, address in additions[1:]:
            ip(family, "addr", "del", address, "dev", iface)
        status, _ = api(CONTROLLER, "PUT", "/configs?force=true", {"payload": json.dumps(payload)})
        assert status == 400 and snapshot() == final
        return {"emptyConfigRejected": True, "beforeRenumber": initial, "renumberNeedsReload": True,
                "afterReload": final, "emptyReloadKeepsSnapshot": True, "direct": data_path}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--mihomo", action="store_true")
    args = parser.parse_args()
    print(json.dumps(exercise(args.binary, args.mihomo), indent=2))
