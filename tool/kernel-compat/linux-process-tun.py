"""Check Linux TUN process rules using clients with two real user IDs."""
import argparse
from contextlib import ExitStack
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

route_probe = Path(__file__).resolve().parents[1] / "kernel-performance/smart-linux-route.py"
route = runpy.run_path(str(route_probe))
control = runpy.run_path(str(Path(__file__).with_name("process-mode.py")))


class UdpExit(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(3)
        version, count = self.rfile.read(2)
        assert version == 5 and 0 in self.rfile.read(count)
        self.wfile.write(b"\x05\x00")
        version, command, _, family = self.rfile.read(4)
        assert (version, command) == (5, 3)
        self.rfile.read({1: 4, 4: 16}[family] + 2)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
            relay.bind(("127.0.0.1", 0))
            relay.settimeout(0.2)
            self.wfile.write(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1")
                             + struct.pack("!H", relay.getsockname()[1]))
            header = b"\0\0\0\1" + socket.inet_aton(route["TARGET"]) + struct.pack("!H", 8082)
            while not self.server.stop.is_set():
                try:
                    packet, sender = relay.recvfrom(1500)
                except TimeoutError:
                    continue
                assert packet.startswith(header)
                self.server.receipts.append(packet[len(header):].decode())
                relay.sendto(packet, sender)


def udp_client(marker):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(0.7)
        client.connect((route["TARGET"], 8082))
        for n in range(4):
            payload = f"{marker}-{n}".encode()
            client.send(payload)
            if client.recv(256) != payload:
                return False
        return True


def exercise(binary, mihomo):
    if {p.name for p in Path("/sys/class/net").iterdir()} != {"lo"}:
        raise RuntimeError("use a disposable Linux network namespace with only loopback")
    ip = route["ip"]
    ip("link", "add", "uplink", "type", "dummy")
    ip("addr", "add", "192.0.2.1/24", "dev", "uplink")
    ip("link", "set", "uplink", "up")
    ip("route", "replace", "default", "dev", "uplink")
    with ExitStack() as stack:
        def server(handler):
            entry = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler))
            entry.daemon_threads = True
            entry.receipts = []
            entry.stop = threading.Event()
            thread = threading.Thread(target=entry.serve_forever)
            thread.start()
            stack.callback(thread.join)
            stack.callback(entry.shutdown)
            stack.callback(entry.stop.set)
            return entry

        endpoint = server(route["OriginProxy"])
        udp = server(UdpExit)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        exe = Path("/proc/self/exe").resolve()
        profile = {"mixed-port": 21987, "external-controller": "127.0.0.1:21988",
                   "find-process-mode": "strict",
                   "tun": {"enable": True, "device": "billow0", "auto-route": False,
                           "auto-detect-interface": False, "dns-hijack": []},
                   "proxies": [{"name": "local-exit", "type": "http", "server": "127.0.0.1",
                                "port": endpoint.server_address[1]},
                               {"name": "udp-exit", "type": "socks5", "server": "127.0.0.1",
                                "port": udp.server_address[1], "udp": True}],
                   "rules": [f"AND,((NETWORK,UDP),(PROCESS-NAME,{exe.name}),(PROCESS-PATH,{exe}),(UID,1000)),udp-exit",
                             f"AND,((NETWORK,TCP),(PROCESS-NAME,{exe.name}),(PROCESS-PATH,{exe}),(UID,1000)),local-exit",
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
            proc = subprocess.run([sys.executable, __file__, "--udp-client", marker],
                                  user=uid, group=uid, extra_groups=[], capture_output=True, timeout=6)
            echoes = [udp.receipts.count(f"{marker}-{n}") for n in range(4)]
            assert (proc.returncode == 0, echoes) == (succeeds, [int(succeeds)] * 4), (marker, echoes, proc.stderr)
            rows.append({"uid": uid, "process": exe.name, "mode": mode, "originReceipts": received,
                         "udpReceipts": echoes})
        return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--udp-client", action="store_true")
    parser.add_argument("--mihomo", action="store_true")
    args = parser.parse_args()
    if args.udp_client:
        sys.exit(0 if udp_client(args.binary) else 1)
    print(json.dumps(exercise(args.binary, args.mihomo), indent=2))
