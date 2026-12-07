"""Compare long TLS-proxied transfers and simultaneous short HTTPS requests.

Run in a fresh Linux network namespace with only lo, for example with
sudo unshare -n python3 tls-wan.py CURRENT BASELINE MIHOMO > results.json.
The kernel arguments are standalone release binaries for the same host.
"""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import itertools
import json
import os
from pathlib import Path
import platform
import re
import socket
import ssl
import subprocess
import sys
import tempfile
from threading import Event, Thread
import time
import uuid

MIB = 1024 * 1024
BULK = 8 * MIB
SHORT = 1024
SHORT_WAVE_OFFSETS = (0, 0.7, 1.4, 2.1)
SHORT_REQUESTS_PER_WAVE = 2
UPLOAD_RESPONSE_TIMEOUT = 60
PEER_ADDRESS = "127.0.0.2"
PASSWORD = "local-anytls"
VLESS_ID = "9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68"
SHORT_ID = "0123456789abcdef"
PROFILES = {
    "local": ["delay", "1ms"],
    "high-rtt": ["delay", "100ms"],
    "loss": ["delay", "100ms", "20ms", "loss", "random", "0.2%"],
    "outage": ["delay", "100ms"],
}


class KernelExited(RuntimeError):
    pass


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def netem(band, condition):
    run("tc", "qdisc", "replace", "dev", "lo", "parent", f"1:{band}",
        "handle", f"{band}0:", "netem", "limit", "4096", *condition, "rate", "24mbit")


def shape(peer, profile):
    run("tc", "qdisc", "replace", "dev", "lo", "root", "handle", "1:",
        "prio", "bands", "3", "priomap", *(["0"] * 16))
    for band, port_field, address_field in [(2, "dst_port", "dst_ip"), (3, "src_port", "src_ip")]:
        netem(band, PROFILES[profile])
        run("tc", "filter", "add", "dev", "lo", "protocol", "ip",
            "parent", "1:", "pref", str(band), "flower", "ip_proto", "tcp",
            address_field, PEER_ADDRESS, port_field, str(peer), "flowid", f"1:{band}")


def counters():
    return [
        {key: row[key] for key in ("handle", "bytes", "packets", "drops", "backlog", "qlen")}
        for row in json.loads(run("tc", "-j", "-s", "qdisc", "show", "dev", "lo"))
        if row["kind"] == "netem"
    ]


@contextmanager
def child(command, directory, name, ready_port):
    with (directory / (name + ".log")).open("w+") as log:
        proc = subprocess.Popen(command, cwd=directory, stdout=log, stderr=log,
                                stdin=subprocess.DEVNULL)
        try:
            for _ in range(60):
                if proc.poll() is not None:
                    break
                try:
                    with socket.create_connection(("127.0.0.1", ready_port), 0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError(f"{name}: timed out waiting for {ready_port}")
            # Mihomo can bind the mixed port before resuming its tunnel.
            time.sleep(0.3)
            if proc.poll() is not None:
                log.seek(0)
                raise KernelExited(f"{name} exited {proc.returncode}: {log.read().strip()}")
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def write_config(work, config):
    path = work / "config.yaml"
    path.write_text(json.dumps(config))
    return str(path)


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        size_text, token = self.path.strip("/").split("/")
        size = int(size_text)
        self.server.receipts.add(token)
        self.send_response(200)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        try:
            self.wfile.write(memoryview(self.server.payload)[:size])
        except (ConnectionError, ssl.SSLError):
            pass

    def do_POST(self):
        size_text, token = self.path.strip("/").split("/")
        size = int(size_text)
        upload = self.server.uploads.get(token)
        if upload is None or self.headers.get("Content-Length") != size_text:
            self.send_error(400)
            return
        self.server.receipts.add(token)
        received = hashlib.sha256()
        last = time.monotonic()
        count = 0
        gap = 0
        try:
            while count < size:
                block = self.rfile.read(min(65536, size - count))
                if not block:
                    return
                now = time.monotonic()
                if count == 0:
                    upload["firstRead"] = now
                    upload["started"].set()
                gap = max(gap, now - last)
                last = now
                received.update(block)
                count += len(block)
                upload.update(receivedBytes=count, lastRead=now, maxBodyReadGapMs=gap * 1000)
            response = received.hexdigest().encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)
        except (ConnectionError, ssl.SSLError):
            pass

    def setup(self):
        self.request = self.server.tls.wrap_socket(self.request, server_side=True)
        self.connection = self.request
        super().setup()

    def log_message(self, *_args):
        pass


def request(origin, context, proxy, size, digest, started=None, upload=False):
    token = uuid.uuid4().hex
    address = f"127.0.0.1:{origin.server_port}"
    start = last = time.monotonic()
    count = 0
    received = hashlib.sha256()
    result = {"ttfbMs": None, "maxBodyReadGapMs": None, "status": None, "error": None}
    if upload:
        origin.uploads[token] = {"started": started, "receivedBytes": 0}
    try:
        with socket.create_connection(("127.0.0.1", proxy), timeout=12) as raw:
            result["proxyTcpReadyMs"] = (time.monotonic() - start) * 1000
            raw.sendall(f"CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n".encode())
            with http.client.HTTPResponse(raw, method="CONNECT") as reply:
                reply.begin()
                if reply.status != 200:
                    raise OSError(f"HTTP CONNECT status {reply.status}")
            result["tunnelReadyMs"] = (time.monotonic() - start) * 1000
            with context.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                result["originTlsReadyMs"] = (time.monotonic() - start) * 1000
                method = "POST" if upload else "GET"
                length = f"Content-Length: {size}\r\n" if upload else ""
                tls.sendall(f"{method} /{size}/{token} HTTP/1.1\r\nHost: {address}\r\n"
                            f"{length}Connection: close\r\n\r\n".encode())
                if upload:
                    payload = memoryview(origin.payload)[:size]
                    for offset in range(0, size, 65536):
                        tls.sendall(payload[offset:offset + 65536])
                    result["uploadWrittenMs"] = (time.monotonic() - start) * 1000
                    # The proxy can still have queued bytes when the client
                    # finishes sending. The response waits for the origin hash.
                    tls.settimeout(UPLOAD_RESPONSE_TIMEOUT)
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    last = time.monotonic()
                    result.update(ttfbMs=(last - start) * 1000, status=response.status)
                    if upload:
                        result["sha256"] = response.read(64).decode("ascii", errors="replace")
                    else:
                        max_gap = 0
                        while block := response.read(65536):
                            now = time.monotonic()
                            max_gap = max(max_gap, now - last)
                            last = now
                            received.update(block)
                            count += len(block)
                            if started:
                                started.set()
                        result["maxBodyReadGapMs"] = max_gap * 1000
    except (OSError, http.client.HTTPException) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        if not upload and result["status"] == 200 and isinstance(exc, http.client.IncompleteRead):
            received.update(exc.partial)
            count += len(exc.partial)
    if upload:
        receipt = origin.uploads.pop(token)
        count = receipt["receivedBytes"]
        delivered = result.get("sha256")
        result["maxBodyReadGapMs"] = receipt.get("maxBodyReadGapMs")
        first = receipt.get("firstRead")
        result["originFirstReadMs"] = (first - start) * 1000 if first is not None else None
        last_read = receipt.get("lastRead")
        result["originLastReadMs"] = (last_read - start) * 1000 if last_read is not None else None
    else:
        delivered = received.hexdigest()
    result.update(seconds=time.monotonic() - start, requestedBytes=size, receivedBytes=count,
                  sha256=delivered, originReceived=token in origin.receipts)
    result["verified"] = (result["error"] is None and result["status"] == 200 and size == count
                          and delivered == digest and result["originReceived"])
    return result


def resources(pid):
    status = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines())
    stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return {
        "rssBytes": int(status["VmRSS"].split()[0]) * 1024,
        "peakRssBytes": int(status["VmHWM"].split()[0]) * 1024,
        "cpuSeconds": (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK"),
        "openFds": len(list(Path(f"/proc/{pid}/fd").iterdir())),
    }


def measure(origin, context, mixed_port, profile, digest, pid, direction):
    first_body_read = Event()
    initial = resources(pid)
    workers = 1 + len(SHORT_WAVE_OFFSETS) * SHORT_REQUESTS_PER_WAVE
    with ThreadPoolExecutor(max_workers=workers) as pool:
        bulk = pool.submit(request, origin, context, mixed_port, BULK, digest[BULK],
                           first_body_read, upload=direction == "upload")
        while not bulk.done() and not first_body_read.wait(0.05):
            pass
        overlap = first_body_read.is_set() and not bulk.done()
        interrupted = profile == "outage" and overlap
        if interrupted:
            for band in (2, 3):
                netem(band, ["loss", "random", "100%"])
            time.sleep(1.2)
            for band in (2, 3):
                netem(band, PROFILES[profile])
        resumed = time.monotonic()
        launched = []
        short_queues = []
        # Keep the offered load on the same schedule when a request stalls.
        for offset in SHORT_WAVE_OFFSETS:
            time.sleep(max(0, resumed + offset - time.monotonic()))
            short_queues.append(counters())
            during_bulk = not bulk.done()
            elapsed = time.monotonic() - resumed
            for _ in range(SHORT_REQUESTS_PER_WAVE):
                future = pool.submit(request, origin, context, mixed_port, SHORT, digest[SHORT])
                launched.append((future, during_bulk, elapsed))
        short = [dict(future.result(), duringBulk=during_bulk, secondsFromRestore=elapsed)
                 for future, during_bulk, elapsed in launched]
        bulk_result = bulk.result()
    recovery = [row["secondsFromRestore"] + row["seconds"] for row in short if row["verified"]]
    for row in short:
        del row["secondsFromRestore"]
    time.sleep(0.5)
    return {"before": initial, "after": resources(pid), "bulk": bulk_result, "short": short,
            "outageApplied": interrupted,
            "secondsToFirstSuccessAfterRestore": min(recovery) if interrupted and recovery else None,
            "shortWaveQueues": short_queues, "shapedTraffic": counters()}


def endpoint_configs(peer_ports, cover, certificate, key):
    private = bytes([0x29]) * 32
    prefix = bytes.fromhex("302e020100300506032b656e04220420")
    public = subprocess.check_output(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=prefix + private)[-32:]

    def encode(raw):
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    reality, anytls = (peer_ports[name] for name in ("reality-vision", "anytls"))
    server_reality = {"dest": f"127.0.0.1:{cover}", "private-key": encode(private),
                      "server-names": ["cover.test"], "short-id": [SHORT_ID]}
    client_reality = {"public-key": encode(public), "short-id": SHORT_ID}
    listeners = [
        {"name": "reality-peer", "type": "vless", "listen": PEER_ADDRESS, "port": reality,
         "users": [{"username": "test", "uuid": VLESS_ID, "flow": "xtls-rprx-vision"}],
         "reality-config": server_reality},
        {"name": "anytls-peer", "type": "anytls", "listen": PEER_ADDRESS, "port": anytls,
         "users": {"test": PASSWORD}, "certificate": certificate.read_text(),
         "private-key": key.read_text()},
    ]
    nodes = {
        "reality-vision": {"name": "node", "type": "vless", "server": PEER_ADDRESS, "port": reality,
                           "uuid": VLESS_ID, "flow": "xtls-rprx-vision", "tls": True,
                           "servername": "cover.test", "client-fingerprint": "chrome",
                           "reality-opts": client_reality},
        "anytls": {"name": "node", "type": "anytls", "server": PEER_ADDRESS, "port": anytls,
                   "password": PASSWORD, "sni": "localhost", "skip-cert-verify": True},
    }
    if "trojan-reality" in peer_ports:
        trojan = peer_ports["trojan-reality"]
        listeners.append({"name": "trojan-peer", "type": "trojan", "listen": PEER_ADDRESS, "port": trojan,
                          "users": [{"password": PASSWORD}], "reality-config": server_reality})
        nodes["trojan-reality"] = {"name": "node", "type": "trojan", "server": PEER_ADDRESS, "port": trojan,
                                  "password": PASSWORD, "sni": "cover.test", "client-fingerprint": "chrome",
                                  "reality-opts": client_reality}
    if "shadowsocks" in peer_ports:
        shadowsocks = peer_ports["shadowsocks"]
        cipher = {"cipher": "aes-256-gcm", "password": PASSWORD}
        listeners.append({"name": "shadowsocks-peer", "type": "shadowsocks", "listen": PEER_ADDRESS,
                          "port": shadowsocks, **cipher})
        nodes["shadowsocks"] = {"name": "node", "type": "ss", "server": PEER_ADDRESS,
                                 "port": shadowsocks, **cipher}
    return listeners, nodes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("candidate", "baseline", "mihomo"):
        parser.add_argument(name, type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--outage-rounds", type=int, default=1)
    parser.add_argument("--profiles", nargs="+", choices=PROFILES, default=list(PROFILES))
    parser.add_argument("--protocols", nargs="+", choices=("reality-vision", "anytls", "trojan-reality", "shadowsocks"),
                        default=["reality-vision", "anytls"])
    parser.add_argument("--direction", choices=("download", "upload"), default="download")
    args = parser.parse_args()
    if (sys.platform != "linux"
            or [link["ifname"] for link in json.loads(run("ip", "-j", "link", "show"))] != ["lo"]
            or any(row["kind"] != "noqueue"
                   for row in json.loads(run("tc", "-j", "qdisc", "show", "dev", "lo")))):
        parser.error("use a fresh Linux network namespace with only an unshaped loopback interface")
    if args.rounds < 1 or args.outage_rounds < 1:
        parser.error("--rounds and --outage-rounds must be positive")
    run("ip", "link", "set", "dev", "lo", "mtu", "1500", "up")
    # The inbound carrier and the peer's connection to the origin must have
    # different source addresses for Mihomo's loopback detector.
    run("ip", "address", "add", f"{PEER_ADDRESS}/32", "dev", "lo")
    run("ethtool", "-K", "lo", "tso", "off", "gso", "off", "gro", "off")
    payload = hashlib.shake_256(b"billow-wan-2026-12-04").digest(BULK)
    digest = {size: hashlib.sha256(payload[:size]).hexdigest() for size in (SHORT, BULK)}
    engines = {name: getattr(args, name) for name in ("candidate", "baseline", "mihomo")}
    identity = {}
    for name, binary in engines.items():
        with binary.open("rb") as stream:
            identity[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    rows, unsupported = [], {}
    with tempfile.TemporaryDirectory(prefix="billow-tls-wan-") as tmp, ThreadingHTTPServer(
        ("127.0.0.1", 0), Origin
    ) as origin:
        work = Path(tmp)
        cert, key = work / "cert.pem", work / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:P-256", "-keyout", str(key), "-out", str(cert),
                        "-nodes", "-days", "1", "-subj", "/CN=cover.test", "-addext",
                        "subjectAltName=DNS:localhost,DNS:cover.test,IP:127.0.0.1"],
                       stderr=subprocess.DEVNULL, check=True)
        origin.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        origin.tls.minimum_version = ssl.TLSVersion.TLSv1_3
        origin.tls.load_cert_chain(cert, key)
        origin.payload, origin.receipts, origin.uploads = payload, set(), {}
        context = ssl.create_default_context(cafile=str(cert))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        thread = Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        try:
            measure_all(args, work, cert, key, origin, context, engines, digest, rows, unsupported)
        finally:
            origin.shutdown()
            thread.join()
    print(json.dumps({"platform": platform.platform(), "enginesSha256": identity,
                      "expectedPayloadSha256": digest, "profiles": PROFILES, "direction": args.direction,
                      "resetTcpMetricsBetweenTrials": True,
                      "unsupportedByBaseline": unsupported, "samples": rows}, indent=2))


def measure_all(args, work, cert, key, origin, context, engines, digest, rows, unsupported):
    def config(mixed, level, rules, **extra):
        return {"mixed-port": mixed, "log-level": level, "rules": rules, **extra}

    ports = {name: port() for name in dict.fromkeys(("reality-vision", "anytls", *args.protocols))}
    cover, peer_mixed, mixed = port(), port(), port()
    endpoints, nodes = endpoint_configs(ports, cover, cert, key)
    peer_home = work / "peer"
    peer_home.mkdir()
    peer_config = write_config(peer_home, config(peer_mixed, "info", ["MATCH,DIRECT"],
                                                  listeners=endpoints))
    receipt = re.compile(rb"\[TCP\].* --> 127\.0\.0\.1:" + str(origin.server_port).encode() + rb"\b")
    with child(["openssl", "s_server", "-accept", f"127.0.0.1:{cover}", "-tls1_3",
                "-alpn", "h2,http/1.1", "-quiet", "-cert", cert, "-key", key],
               work, "cover", cover), child(
        [args.mihomo, "-d", peer_home, "-f", peer_config], peer_home, "peer", peer_mixed
    ):
        cases = ((profile, protocol, round_no)
                 for profile, protocol in itertools.product(args.profiles, args.protocols)
                 for round_no in range(args.outage_rounds if profile == "outage" else args.rounds))
        for profile, protocol, round_no in cases:
            order = [engine for engine in engines if engine != "baseline" or protocol not in unsupported]
            for engine in order[round_no % len(order):] + order[:round_no % len(order)]:
                if engine == "baseline" and protocol in unsupported:
                    continue
                shape(ports[protocol], profile)
                try:
                    # All engines use the same peer addresses. Do not let the
                    # previous trial's TCP metrics seed the next engine's sockets.
                    run("ip", "tcp_metrics", "flush", "all")
                    with tempfile.TemporaryDirectory(dir=work) as temp:
                        home = Path(temp)
                        client_config = write_config(home, config(
                            mixed, "silent", ["MATCH,node"], proxies=[nodes[protocol]]))
                        command = [engines[engine], client_config]
                        if engine == "mihomo":
                            command = [args.mihomo, "-d", home, "-f", client_config]
                        with (peer_home / "peer.log").open("rb") as log:
                            log.seek(0, os.SEEK_END)
                            with child(command, home, "client", mixed) as proc:
                                outcome = measure(origin, context, mixed, profile, digest, proc.pid, args.direction)
                            outcome["peerForwardedConnections"] = len(receipt.findall(log.read()))
                except KernelExited as error:
                    if engine != "baseline" or "[unsupported]" not in str(error):
                        raise
                    unsupported[protocol] = str(error)
                    print(protocol, engine, error, file=sys.stderr, flush=True)
                    continue
                finally:
                    run("tc", "qdisc", "del", "dev", "lo", "root")
                if not all(row["packets"] for row in outcome["shapedTraffic"]):
                    raise RuntimeError(f"{profile} {protocol} {engine}: no shaped traffic: "
                                       f"{outcome['shapedTraffic']}, {outcome['bulk']}")
                rows.append(dict(outcome, network=profile, protocol=protocol,
                                 round=round_no + 1, engine=engine))
                print(profile, protocol, round_no + 1, engine, outcome["bulk"]["verified"],
                      sum(row["verified"] for row in outcome["short"]), file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
