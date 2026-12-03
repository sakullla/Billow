"""Replay Smart foreground requests across route changes inside an empty Linux netns."""

import argparse
import json
import pathlib
import socket
import socketserver
import subprocess
import tempfile
import threading
import time


TARGET = "203.0.113.42"
DEVICE = "billow0"


def ip(*args):
    return subprocess.check_output(["ip", *args], text=True).strip()


def read_headers(stream):
    while True:
        line = stream.readline(8192)
        if line in (b"", b"\r\n"):
            return


class OriginProxy(socketserver.StreamRequestHandler):
    connect_requests = {f"CONNECT {TARGET}:8081 HTTP/1.1"}

    def handle(self):
        self.connection.settimeout(3)
        first = self.rfile.readline(8192).decode().strip()
        if first not in self.connect_requests:
            return
        read_headers(self.rfile)
        self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        request = self.rfile.readline(8192).decode().split()
        if len(request) != 3 or request[0] != "GET":
            return
        read_headers(self.rfile)
        marker = request[1].strip("/")
        self.server.receipts.append(marker)
        body = marker.encode()
        self.wfile.write(f"HTTP/1.0 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)


def request(marker, target=TARGET):
    with socket.create_connection((target, 8081), timeout=0.7) as client:
        client.sendall(f"GET /{marker} HTTP/1.0\r\nHost: local.r8.test\r\n\r\n".encode())
        with client.makefile("rb") as response:
            status = response.readline()
            read_headers(response)
            return b"200 OK" in status and response.read() == marker.encode()


def exercise(state, change):
    if change:
        ip(*change)
    started = time.monotonic()
    attempts = []
    for attempt in range(14):
        marker = f"{state}-{attempt}"
        try:
            ok, error = request(marker), None
        except OSError as exc:
            ok, error = False, str(exc)
        elapsed = round(1000 * (time.monotonic() - started), 2)
        attempts.append({"id": marker, "ok": ok, "elapsedMs": elapsed, "error": error})
        if ok:
            break
        time.sleep(0.1)
    time.sleep(0.2)
    try:
        settled = request(state + "-settled")
    except OSError:
        settled = False
    return {
        "state": state, "default": ip("-4", "route", "show", "default"),
        "targetRoute": ip("route", "get", TARGET), "tries": attempts, "settled": settled,
    }


def measure(binary, policy):
    if {path.name for path in pathlib.Path("/sys/class/net").iterdir()} != {"lo"}:
        raise SystemExit("Run in an isolated network namespace with only loopback configured")
    for interface, address in [("uplinka", "192.0.2.1/24"), ("uplinkb", "192.0.3.1/24")]:
        ip("link", "add", interface, "type", "dummy")
        ip("addr", "add", address, "dev", interface)
        ip("link", "set", interface, "up")
    ip("route", "replace", "default", "dev", "uplinka")
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), OriginProxy) as endpoint:
        endpoint.daemon_threads = True
        endpoint.receipts = []
        threading.Thread(target=endpoint.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryFile() as log:
                config = pathlib.Path(directory) / "test.yaml"
                config.write_text(json.dumps({
                    "mixed-port": 21987, "allow-lan": False, "ipv6": False,
                    "tun": {"enable": True, "device": DEVICE, "auto-route": False,
                            "auto-detect-interface": False, "dns-hijack": []},
                    "proxies": [{"name": "local-exit", "type": "http", "server": "127.0.0.1",
                                 "port": endpoint.server_address[1]}],
                    "proxy-groups": [{"name": "route", "type": policy, "proxies": ["local-exit"]}],
                    "rules": ["MATCH,route"],
                }))
                kernel = subprocess.Popen([binary, str(config), "--tun"], stdout=log, stderr=log)
                try:
                    for _ in range(80):
                        if kernel.poll() is not None:
                            log.seek(0)
                            raise RuntimeError(log.read().decode(errors="replace")[-1000:])
                        if pathlib.Path("/sys/class/net", DEVICE).exists():
                            break
                        time.sleep(0.05)
                    ip("route", "replace", TARGET + "/32", "dev", DEVICE)
                    time.sleep(0.15)
                    cases = [exercise(name, change) for name, change in [
                        ("initial-a", ()),
                        ("changed-b", ("route", "replace", "default", "dev", "uplinkb")),
                        ("private-route-only", ("route", "del", "default")),
                        ("restored-a", ("route", "replace", "default", "dev", "uplinka")),
                    ]]
                finally:
                    if kernel.poll() is None:
                        kernel.terminate()
                    kernel.wait(timeout=5)
        finally:
            endpoint.shutdown()
    receipts = endpoint.receipts
    result = {"policy": policy, "cases": cases, "receipts": receipts, "unique": len(receipts) == len(set(receipts))}
    print(json.dumps(result, indent=2))
    expected = {attempt["id"] for case in cases for attempt in case["tries"] if attempt["ok"]}
    expected.update(case["state"] + "-settled" for case in cases if case["settled"])
    return (result["unique"] and expected == set(receipts)
            and all(case["settled"] and any(attempt["ok"] for attempt in case["tries"]) for case in cases))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("policy", choices=("select", "smart"))
    args = parser.parse_args()
    raise SystemExit(0 if measure(args.binary, args.policy) else 1)
