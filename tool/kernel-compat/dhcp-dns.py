"""Exercise named-interface DHCP DNS with an isolated Ethernet peer."""
import argparse
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import sys
import tempfile
import time

control = runpy.run_path(str(Path(__file__).with_name("process-mode.py")))
COOKIE = b"\x63\x82\x53\x63"
IP = "203.0.113.53"


def ip(*args):
    return subprocess.check_output(["ip", *args], text=True)


def uplink_addresses():
    return json.loads(ip("-j", "-4", "addr", "show", "dev", "uplink"))[0]["addr_info"]


def query(port, name, timeout=7):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    data = struct.pack("!6H", 321, 0x100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(data, ("127.0.0.1", port))
        reply = sock.recv(4096)
    txid, flags, _, count, _, _ = struct.unpack_from("!6H", reply)
    assert txid == 321
    return {"rcode": flags & 15, "answer": socket.inet_ntoa(reply[-4:]) if count else None}


def dns_reply(data, truncate=False):
    offset = 12
    labels = []
    while size := data[offset]:
        labels.append(data[offset + 1:offset + size + 1].decode())
        offset += size + 1
    name = ".".join(labels)
    header = struct.pack("!6H", int.from_bytes(data[:2], "big"), 0x8380 if truncate else 0x8180,
                         1, 0 if truncate else 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(IP)
    return name, header + data[12:offset + 5] + (b"" if truncate else answer)


def event(location, **entry):
    with location.open("a") as output:
        output.write(json.dumps(entry) + "\n")


def fixture(role, directory):
    log = directory / f"{role}.jsonl"
    port = {"dhcp": 67, "udp": 53, "tcp": 53}[role]
    stream = role == "tcp"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(("" if role == "dhcp" else IP, port))
        if stream:
            sock.listen()
        (directory / f"{role}.ready").touch()
        while True:
            if stream:
                conn, source = sock.accept()
                with conn, conn.makefile("rb") as reader:
                    size = int.from_bytes(reader.read(2), "big")
                    name, reply = dns_reply(reader.read(size))
                    event(log, name=name, source=source[0])
                    conn.sendall(struct.pack("!H", len(reply)) + reply)
                continue
            data, source = sock.recvfrom(4096)
            if role == "udp":
                name, _ = dns_reply(data)
                _, reply = dns_reply(data, truncate=name.startswith("truncated"))
                event(log, name=name, source=source[0])
                sock.sendto(reply, source)
                continue
            assert source[1] == 68 and data[236:240] == COOKIE and data[0] == 1
            assert b"\x35\x01\x01" in data[240:]
            event(log, source=source[0])
            response = bytearray(data[:240])
            response[0] = 2
            response[16:20] = socket.inet_aton("203.0.113.80")
            response[20:24] = socket.inet_aton(IP)
            options = b"\x35\x01\x02\x36\x04" + socket.inet_aton(IP) + b"\x06\x04"
            wrong_id = bytearray(response)
            wrong_id[7] ^= 1
            for packet, resolver in [(wrong_id, "203.0.113.254"), (response, IP)]:
                message = packet + options + socket.inet_aton(resolver) + b"\xff"
                sock.sendto(message, ("255.255.255.255", 68))


def wait(action, note):
    deadline = time.monotonic() + 7
    while time.monotonic() < deadline:
        try:
            if action():
                return
        except OSError:
            pass
        time.sleep(0.03)
    raise RuntimeError(note)


@contextmanager
def logged_child(command, log):
    with log.open("w") as output, subprocess.Popen(command, stdout=output, stderr=output) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def peer_events(root, role):
    file = root / f"{role}.jsonl"
    return [json.loads(line) for line in file.read_text().splitlines()] if file.exists() else []


def exercise(binary, mihomo, non_default, renumber, tun):
    if {item.name for item in Path("/sys/class/net").iterdir()} != {"lo"}:
        raise RuntimeError("requires an isolated Linux network namespace with only loopback")
    with ExitStack() as stack:
        peer = stack.enter_context(control["child"](["unshare", "-n", "sleep", "90"]))
        ns = Path(f"/proc/{peer.pid}/ns/net")
        wait(lambda: ns.stat().st_ino != Path("/proc/self/ns/net").stat().st_ino, "peer namespace")
        enter = ["nsenter", "-t", str(peer.pid), "-n", "--"]
        ip("link", "add", "uplink", "type", "veth", "peer", "name", "lan")
        ip("link", "set", "lan", "netns", str(peer.pid))
        ip("link", "add", "defaultnet", "type", "dummy")
        ip("addr", "add", "198.51.100.1/24", "dev", "defaultnet")
        ip("link", "set", "defaultnet", "up")
        ip("addr", "add", "203.0.113.1/24", "dev", "uplink")
        ip("link", "set", "uplink", "up")
        ip("route", "add", "default", "dev", "defaultnet" if non_default else "uplink")
        initial_address = uplink_addresses()
        subprocess.run([*enter, "ip", "addr", "add", IP + "/24", "dev", "lan"], check=True)
        subprocess.run([*enter, "ip", "link", "set", "lan", "up"], check=True)
        subprocess.run([*enter, "ip", "route", "add", "255.255.255.255/32", "dev", "lan"], check=True)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        for role in ["dhcp", "udp", "tcp"]:
            proc = stack.enter_context(logged_child(
                [*enter, sys.executable, __file__, "--fixture", role, str(root)], root / f"{role}.log"))
            wait(lambda: (root / f"{role}.ready").is_file() or proc.poll() is not None, role)
            assert proc.poll() is None, role
        controller, dns = 21688, 21653
        cfg = {"mixed-port": 21687, "external-controller": f"127.0.0.1:{controller}", "log-level": "debug",
               "hosts": {"ready.probe.test": "127.0.0.1"},
               "dns": {"enable": True, "listen": f"127.0.0.1:{dns}", "enhanced-mode": "redir-host",
                       "nameserver": ["dhcp://uplink"]}, "rules": ["MATCH,DIRECT"]}
        if tun:
            cfg["ipv6"] = False
            cfg["tun"] = {"enable": True, "device": "billow0", "auto-route": True, "auto-detect-interface": True}
        config = root / "config.yaml"
        config.write_text(json.dumps(cfg))
        args = [binary, "-d", str(root), "-f", str(config)] if mihomo else [binary, str(config)]
        if tun and not mihomo:
            args.append("--tun")
        kernel = stack.enter_context(logged_child(args, root / "kernel.log"))
        wait(lambda: kernel.poll() is not None or control["api"](controller, "GET", "/version")[0] == 200,
             "controller did not start")
        assert kernel.poll() is None, (root / "kernel.log").read_text()
        if tun:
            wait(lambda: "9010:" in ip("rule", "show"), "TUN routes did not start")
        wait(lambda: query(dns, "ready.probe.test", timeout=0.2)["answer"] == "127.0.0.1", "DNS did not start")
        answers = {}
        try:
            if mihomo and non_default:
                reply = query(dns, "first.test")
                assert reply == {"rcode": 2, "answer": None} and not peer_events(root, "dhcp"), reply
                return {"nonDefaultInterface": reply, "peerReceivedDhcpDiscover": False}
            for name in ("first.test", "second.test", "truncated.test"):
                answers[name] = query(dns, name)
                assert answers[name] == {"rcode": 0, "answer": IP}, answers
        except (OSError, AssertionError) as error:
            logs = {file.name: file.read_text() for file in sorted(root.glob("*.log")) + sorted(root.glob("*.jsonl"))}
            raise RuntimeError((answers, logs)) from error
        events = {role: peer_events(root, role) for role in ("dhcp", "udp", "tcp")}
        assert len(events["dhcp"]) == 1 and len(events["udp"]) == 3 and len(events["tcp"]) == 1, events
        assert all(item["source"] == "203.0.113.1" for items in events.values() for item in items), events
        assert uplink_addresses() == initial_address
        result = {"answers": answers, "peer": events}
        if renumber:
            ip("addr", "del", "203.0.113.1/24", "dev", "uplink")
            ip("addr", "add", "203.0.113.5/24", "dev", "uplink")

            def recovered():
                reply = query(dns, "first.test")
                return reply == {"rcode": 0, "answer": IP} and peer_events(root, "udp")[-1]["source"] == "203.0.113.5"

            try:
                wait(recovered, "the cached name did not return to the renumbered interface")
            except RuntimeError as error:
                state = {role: peer_events(root, role) for role in ("dhcp", "udp", "tcp")}
                raise RuntimeError((state, uplink_addresses(), (root / "kernel.log").read_text())) from error
            dhcp, udp = peer_events(root, "dhcp"), peer_events(root, "udp")
            assert dhcp[-1]["source"] == "203.0.113.5", (dhcp, udp)
            result["afterRenumber"] = {"dhcp": dhcp[-1], "dns": udp[-1]}
            cfg["dns"]["nameserver"] = ["dhcp://missing", f"udp://{IP}#uplink"]
            status, detail = control["api"](controller, "PUT", "/configs", {"payload": json.dumps(cfg)})
            assert status == 204, detail
            alternate = query(dns, "alternate.test")
            assert alternate == {"rcode": 0, "answer": IP} and peer_events(root, "dhcp") == dhcp
            result["alternateResolverOnMissingInterface"] = alternate
        return result


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--fixture":
        fixture(sys.argv[2], Path(sys.argv[3]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("binary")
        parser.add_argument("--mihomo", action="store_true")
        parser.add_argument("--non-default", action="store_true")
        parser.add_argument("--renumber", action="store_true")
        parser.add_argument("--tun", action="store_true")
        args = parser.parse_args()
        print(json.dumps(exercise(args.binary, args.mihomo, args.non_default, args.renumber, args.tun), indent=2))
