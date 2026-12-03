"""Observe periodic HTTP provider updates through the two engines' controllers."""
import argparse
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


def observe(kernel, mihomo):
    counts = Counter()
    phase = "initial"
    lock = threading.Lock()

    class Provider(BaseHTTPRequestHandler):
        def do_GET(self):
            with lock:
                counts[self.path] += 1
                version = phase
            if version == "offline":
                self.send_error(503)
                return
            if self.path.endswith("rules"):
                body = "payload:\n  - one.example\n" + ("  - two.example\n" if version == "next" else "")
            else:
                body = f"proxies: [{{name: {version}, type: socks5, server: 127.0.0.1, port: 9}}]"
            body = body.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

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
            config = Path(tmp) / "config.yaml"
            config.write_text(f"""mixed-port: {mixed}
external-controller: 127.0.0.1:{controller}
rule-providers:
  r: {{type: http, behavior: domain, url: {url}/rules, path: rules, interval: 1}}
  disabled: {{type: http, behavior: domain, url: {url}/disabled-rules, path: disabled, interval: 0}}
proxy-providers:
  p: {{type: http, url: {url}/nodes, path: nodes, interval: 1}}
  unset: {{type: http, url: {url}/unset-nodes, path: unset}}
proxy-groups:
  - {{name: Selected, type: select, use: [p]}}
rules: ['RULE-SET,r,REJECT', 'MATCH,DIRECT']
""")
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            def get(endpoint):
                with opener.open(f"http://127.0.0.1:{controller}/{endpoint}", timeout=1) as response:
                    return json.load(response)

            def snapshot():
                return [get("providers/rules")["providers"]["r"]["ruleCount"], get("proxies/Selected")["all"]]

            args = ["-d", tmp, "-f", str(config)] if mihomo else [str(config)]
            with subprocess.Popen([os.path.abspath(kernel), *args], cwd=tmp,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
                try:
                    deadline = time.monotonic() + 10
                    while True:
                        try:
                            if snapshot() == [1, ["initial"]]:
                                break
                        except (OSError, KeyError):
                            pass
                        if process.poll() is not None or time.monotonic() >= deadline:
                            raise RuntimeError("kernel failed to publish initial providers")
                        time.sleep(0.05)
                    with lock:
                        phase = "offline"
                    time.sleep(2.25)
                    offline = snapshot()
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
                        return dict(offline=offline, recovered=next_state, requestsAfterFailure=during_offline,
                                    unchangedPayloadAdvancedUpdatedAt=advanced, requestsTotal=dict(counts))
                finally:
                    process.terminate()
                    process.wait(timeout=10)
        finally:
            upstream.shutdown()
            server.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel")
    parser.add_argument("--mihomo", action="store_true")
    options = parser.parse_args()
    result = observe(options.kernel, options.mihomo)
    print(json.dumps(result, indent=2))
    counts = result["requestsTotal"]
    assert result["offline"] == [1, ["initial"]] and result["recovered"] == [2, ["next"]]
    assert all(result["unchangedPayloadAdvancedUpdatedAt"])
    assert counts["/disabled-rules"] == counts["/unset-nodes"] == 1
