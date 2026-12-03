"""Compare DNS and HTTP(S) controller replies under Linux socket-mark routing rules."""

import argparse
from contextlib import contextmanager
import http.client
import json
from pathlib import Path
import runpy
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

control = runpy.run_path(str(Path(__file__).with_name("process-mode.py")))
SERVER = "192.0.2.1"
CLIENT = "192.0.2.2"
NETNS = "billow-dns-mark-peer"
OLD_MARK = 0x201
NEW_MARK = 0x80000202
TABLE = "201"


def ip(*args):
    subprocess.run(["ip", *args], check=True)


@contextmanager
def peer():
    ip("netns", "add", NETNS)
    try:
        ip("link", "add", "billow-dns", "type", "veth", "peer", "name", "dns-peer", "netns", NETNS)
        ip("addr", "add", f"{SERVER}/30", "dev", "billow-dns")
        ip("link", "set", "billow-dns", "up")
        ip("-n", NETNS, "addr", "add", f"{CLIENT}/30", "dev", "dns-peer")
        ip("-n", NETNS, "link", "set", "dns-peer", "up")
        ip("route", "add", "blackhole", f"{CLIENT}/32", "table", TABLE)
        try:
            yield
        finally:
            ip("route", "del", "blackhole", f"{CLIENT}/32", "table", TABLE)
    finally:
        ip("netns", "del", NETNS)


@contextmanager
def block_mark(mark):
    rule = ("pref", "100", "fwmark", hex(mark), "lookup", TABLE)
    ip("rule", "add", *rule)
    try:
        yield
    finally:
        ip("rule", "del", *rule)


def recv_exact(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        assert part, "incomplete DNS reply"
        data += part
    return data


def query(port, transport):
    request = struct.pack("!6H", 541, 0x100, 1, 0, 0, 0) + b"\x04mark\x04test\0\x00\x01\x00\x01"
    try:
        if transport in ("http", "https"):
            if transport == "https":
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                conn = http.client.HTTPSConnection(SERVER, port, timeout=0.45, context=context)
            else:
                conn = http.client.HTTPConnection(SERVER, port, timeout=0.45)
            try:
                conn.request("GET", "/version")
                response = conn.getresponse()
                assert response.status == 200 and json.loads(response.read())["version"]
                return "ok"
            finally:
                conn.close()
        kind = socket.SOCK_DGRAM if transport == "udp" else socket.SOCK_STREAM
        with socket.socket(socket.AF_INET, kind) as sock:
            sock.settimeout(0.45)
            sock.connect((SERVER, port))
            if transport == "udp":
                sock.send(request)
                response = sock.recv(4096)
            else:
                sock.sendall(struct.pack("!H", len(request)) + request)
                size = struct.unpack("!H", recv_exact(sock, 2))[0]
                response = recv_exact(sock, size)
    except TimeoutError:
        return "timeout"
    except ConnectionRefusedError:
        return "refused"
    txid, flags, _, count, _, _ = struct.unpack_from("!6H", response)
    assert (txid, flags & 15, count) == (541, 0, 1)
    return socket.inet_ntoa(response[-4:])


def query_peer(port, transport):
    return subprocess.check_output(
        ["ip", "netns", "exec", NETNS, sys.executable, __file__,
         "--query", str(port), transport],
        text=True,
    ).strip()


def run(binary, reference):
    controller, mixed, old_port, new_port = 19041, 19042, 19553, 19554
    tls_port = 19043

    def config(port, mark, address):
        signed_mark = mark if mark < 2**31 else mark - 2**32
        return f"""mixed-port: {mixed}
external-controller: 0.0.0.0:{controller}
external-controller-tls: {SERVER}:{tls_port}
external-controller-routing-mark: {signed_mark}
tls: {{certificate: {cert}, private-key: {key}}}
hosts: {{mark.test: {address}}}
dns:
  enable: true
  listen: {SERVER}:{port}
  listen-routing-mark: {signed_mark}
  nameserver: ['udp://127.0.0.1:9']
rules: ['MATCH,DIRECT']
"""

    def wait_listener(port, expected):
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            try:
                for transport in ("udp", "tcp"):
                    if query_peer(port, transport) != expected:
                        break
                else:
                    return
            except subprocess.CalledProcessError:
                pass
            time.sleep(0.1)
        raise RuntimeError(f"DNS listener {port} never answered with {expected}")

    def observe(port, mark):
        with block_mark(mark):
            return {
                "dns": {kind: query_peer(port, kind) for kind in ("udp", "tcp")},
                "controller": {
                    "http": query_peer(controller, "http"),
                    "https": query_peer(tls_port, "https"),
                },
            }

    def wait_controller():
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            if (query_peer(controller, "http"), query_peer(tls_port, "https")) == ("ok", "ok"):
                return
            time.sleep(0.1)
        raise RuntimeError("Controller HTTP and HTTPS did not answer /version")

    def reload(port, mark, address):
        status, _ = control["api"](
            controller, "PUT", "/configs?force=true",
            {"payload": config(port, mark, address)},
        )
        assert status == 204
        wait_listener(port, address)

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "config.yaml"
        cert, key = Path(tmp) / "cert.pem", Path(tmp) / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                        "-subj", "/CN=billow-mark-probe", "-keyout", key, "-out", cert],
                       check=True, stderr=subprocess.DEVNULL)
        path.write_text(config(old_port, OLD_MARK, "203.0.113.10"))
        command = [binary, "-d", tmp, "-f", str(path)] if reference else [binary, str(path)]
        with control["child"](command) as kernel:
            wait_listener(old_port, "203.0.113.10")
            wait_controller()
            rows = {"startup": observe(old_port, OLD_MARK)}
            reload(old_port, NEW_MARK, "203.0.113.11")
            rows["sameAddressOldMark"] = observe(old_port, OLD_MARK)
            rows["sameAddressNewMark"] = observe(old_port, NEW_MARK)
            reload(new_port, NEW_MARK, "203.0.113.12")
            rows["newAddressOldMark"] = observe(new_port, OLD_MARK)
            rows["newAddressNewMark"] = observe(new_port, NEW_MARK)
            assert kernel.poll() is None
        path.write_text(config(new_port, NEW_MARK, "203.0.113.12"))
        with control["child"](command) as kernel:
            wait_listener(new_port, "203.0.113.12")
            wait_controller()
            rows["restartOldMark"] = observe(new_port, OLD_MARK)
            rows["restartNewMark"] = observe(new_port, NEW_MARK)
            assert kernel.poll() is None
        return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--query", nargs=2, metavar=("PORT", "TRANSPORT"))
    parser.add_argument("--mihomo")
    parser.add_argument("--rust")
    args = parser.parse_args()
    if args.query:
        print(query(int(args.query[0]), args.query[1]))
        sys.exit()
    if not args.mihomo or not args.rust:
        parser.error("provide --mihomo and --rust")
    with peer():
        reference = run(args.mihomo, True)
        candidate = run(args.rust, False)
    print(json.dumps({"mihomo": reference, "rust": candidate}, indent=2))
    def both(dns, controller):
        return {"dns": {"udp": dns, "tcp": dns},
                "controller": {"http": controller, "https": controller}}

    assert reference == candidate == {
        "startup": both("timeout", "timeout"),
        "sameAddressOldMark": both("timeout", "timeout"),
        "sameAddressNewMark": both("203.0.113.11", "ok"),
        "newAddressOldMark": both("203.0.113.12", "timeout"),
        "newAddressNewMark": both("timeout", "ok"),
        "restartOldMark": both("203.0.113.12", "ok"),
        "restartNewMark": both("timeout", "timeout"),
    }
