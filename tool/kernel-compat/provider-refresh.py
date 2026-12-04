"""Observe periodic HTTP provider updates through the two engines' controllers."""
import argparse
import http.client
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def age_keygen(peer, keygen):
    lines = subprocess.check_output([peer, "age", keygen], text=True).splitlines()
    public = next(line.removeprefix("# public key: ") for line in lines if line.startswith("# public key: "))
    return lines[-1], public


def age_encrypt(peer, public, text):
    return subprocess.check_output([peer, "age", "encrypt", public, "-", "-"], input=text.encode())


def observe(kernel, mihomo, age_peer=None):
    counts = Counter()
    phase = "initial"
    lock = threading.Lock()
    age_bodies = {}
    marker = b"age-provider-route"

    class Provider(BaseHTTPRequestHandler):
        def do_GET(self):
            with lock:
                counts[self.path] += 1
                version = phase
            if version == "unavailable" or (version == "offline" and (not age_peer or self.path.endswith("rules"))):
                self.send_error(503)
                return
            if self.path.endswith("rules"):
                body = ("payload:\n  - one.example\n"
                        + ("  - two.example\n" if version == "next" else "")).encode()
            elif age_peer:
                body = age_bodies[version]
            else:
                body = f"proxies: [{{name: {version}, type: socks5, server: 127.0.0.1, port: 9}}]".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_CONNECT(self):
            if not age_peer or self.path != "age-provider.test:80":
                self.send_error(404)
                return
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.connection.settimeout(3)
            if not self.rfile.readline(4096).startswith(b"GET /check "):
                return
            for line in self.rfile:
                if line in (b"\r\n", b"\n"):
                    break
            self.wfile.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(marker)).encode()
                + b"\r\nConnection: close\r\n\r\n" + marker
            )

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Provider) as upstream, tempfile.TemporaryDirectory() as tmp:
        server = threading.Thread(target=upstream.serve_forever)
        server.start()
        try:
            controller = free_port()
            mixed = free_port()
            while mixed == controller:
                mixed = free_port()
            url = f"http://127.0.0.1:{upstream.server_port}"
            root = Path(tmp)
            config = root / "config.yaml"
            extra_key = extra_file = ""
            final_route = "DIRECT"
            local_env = os.environ.copy()
            if age_peer:
                classic_secret, classic_recipient = age_keygen(age_peer, "keygen")
                hybrid_secret, hybrid_recipient = age_keygen(age_peer, "keygen-pq")

                def nodes(name):
                    return f"proxies: [{{name: {name}, type: http, server: 127.0.0.1, port: {upstream.server_port}}}]"

                age_bodies["initial"] = age_encrypt(age_peer, classic_recipient, nodes("initial"))
                age_bodies["next"] = age_encrypt(age_peer, hybrid_recipient, nodes("next"))
                corrupt = age_bodies["next"].splitlines(keepends=True)
                corrupt[-2] = (b"B" if corrupt[-2].startswith(b"A") else b"A") + corrupt[-2][1:]
                age_bodies["offline"] = b"".join(corrupt)
                (root / "local.age").write_bytes(age_encrypt(age_peer, hybrid_recipient, nodes("local")))
                local_env["CLASH_AGE_SECRET_KEY"] = hybrid_secret
                extra_key = f", age-secret-key: {json.dumps(classic_secret)}"
                extra_file = "\n  local: {type: file, path: local.age}"
                final_route = "Selected"
            content = f"""mixed-port: {mixed}
external-controller: 127.0.0.1:{controller}
rule-providers:
  r: {{type: http, behavior: domain, url: {url}/rules, path: rules, interval: 1}}
  disabled: {{type: http, behavior: domain, url: {url}/disabled-rules, path: disabled, interval: 0}}
proxy-providers:
  p: {{type: http, url: {url}/nodes, path: nodes, interval: 1{extra_key}}}
  unset: {{type: http, url: {url}/unset-nodes, path: unset{extra_key}}}{extra_file}
proxy-groups:
  - {{name: Selected, type: select, use: [p]}}
rules: ['DST-PORT,{upstream.server_port},DIRECT', 'RULE-SET,r,REJECT', 'MATCH,{final_route}']
"""
            config.write_bytes(age_encrypt(age_peer, hybrid_recipient, content) if age_peer else content.encode())
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            def get(endpoint):
                with opener.open(f"http://127.0.0.1:{controller}/{endpoint}", timeout=1) as response:
                    return json.load(response)

            def snapshot():
                return [get("providers/rules")["providers"]["r"]["ruleCount"], get("proxies/Selected")["all"]]

            def route_works():
                client = http.client.HTTPConnection("127.0.0.1", mixed, timeout=3)
                try:
                    client.request("GET", "http://age-provider.test/check")
                    reply = client.getresponse()
                    return reply.status == 200 and reply.read() == marker
                finally:
                    client.close()

            def wait_for(process, expected):
                deadline = time.monotonic() + 10
                while process.poll() is None and time.monotonic() < deadline:
                    try:
                        if snapshot() == expected:
                            return
                    except (OSError, KeyError):
                        pass
                    time.sleep(0.05)
                raise RuntimeError(f"kernel failed to publish providers {expected}")

            args = ["-d", tmp, "-f", str(config)] if mihomo else [str(config)]
            command = [os.path.abspath(kernel), *args]
            process_options = dict(cwd=tmp, env=local_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            with subprocess.Popen(command, **process_options) as process:
                try:
                    wait_for(process, [1, ["initial"]])
                    if age_peer:
                        local_nodes = [row["name"] for row in get("providers/proxies/local")["proxies"]]
                        initial_route = route_works()
                        initial_cache = (root / "nodes").read_bytes() == age_bodies["initial"]
                    with lock:
                        phase = "offline"
                    time.sleep(2.25)
                    offline = snapshot()
                    if age_peer:
                        offline_route = route_works()
                        saved_on_error = (root / "nodes").read_bytes() == age_bodies["initial"]
                    with lock:
                        during_offline = dict(counts)
                        phase = "next"
                    start = time.monotonic()
                    while True:
                        next_state = snapshot()
                        if next_state == [2, ["next"]] or time.monotonic() - start > 3.5:
                            break
                        time.sleep(0.05)
                    def checked_at():
                        return [get("providers/rules")["providers"]["r"]["updatedAt"],
                                get("providers/proxies/p")["updatedAt"]]

                    before = checked_at()
                    deadline = time.monotonic() + 2.5
                    while True:
                        advanced = [a != b for a, b in zip(before, checked_at())]
                        if all(advanced) or time.monotonic() >= deadline:
                            break
                        time.sleep(0.05)
                    with lock:
                        result = dict(offline=offline, recovered=next_state, requestsAfterFailure=during_offline,
                                      unchangedPayloadAdvancedUpdatedAt=advanced, requestsTotal=dict(counts))
                    if age_peer:
                        result["age"] = {
                            "fileNodes": local_nodes,
                            "routesSucceeded": [initial_route, offline_route, route_works()],
                            "ciphertextCache": [initial_cache, saved_on_error,
                                                (root / "nodes").read_bytes() == age_bodies["next"]],
                        }
                finally:
                    process.terminate()
                    process.wait(timeout=10)
            if age_peer:
                with lock:
                    phase = "unavailable"
                with subprocess.Popen(command, **process_options) as process:
                    try:
                        wait_for(process, [2, ["next"]])
                        result["age"]["coldCacheRoute"] = route_works()
                    finally:
                        process.terminate()
                        process.wait(timeout=10)
            return result
        finally:
            upstream.shutdown()
            server.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel")
    parser.add_argument("--mihomo", action="store_true")
    parser.add_argument("--age-peer", metavar="MIHOMO")
    options = parser.parse_args()
    result = observe(options.kernel, options.mihomo, options.age_peer)
    print(json.dumps(result, indent=2))
    counts = result["requestsTotal"]
    assert result["offline"] == [1, ["initial"]] and result["recovered"] == [2, ["next"]]
    assert all(result["unchangedPayloadAdvancedUpdatedAt"])
    assert counts["/disabled-rules"] == counts["/unset-nodes"] == 1
    if options.age_peer:
        assert result["age"] == {"fileNodes": ["local"], "routesSucceeded": [True, True, True],
                                 "ciphertextCache": [True, True, True], "coldCacheRoute": True}
