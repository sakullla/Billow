"""Compare a CLI configuration check against occupied ports and a live Unix controller."""

import argparse
from contextlib import closing
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import threading


class Subscription(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append(self.path)
        body = b"payload: ['+.test']" if self.path == "/rules" else b"proxies: [{name: node, type: socks5, server: 127.0.0.1, port: 9}]"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def check(binary, mihomo, directory, yaml, override=False):
    config = directory / "config.yaml"
    config.write_text(yaml)
    args = ["-d", directory, "-f", config, "-t"] if mihomo else [config, "--check"]
    if override:
        args += ["--port", "0"]
    result = subprocess.run([binary, *args], capture_output=True, text=True, timeout=15)
    return result.returncode


def listening_tcp():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    return listener


def probe(binary, mihomo):
    observations = {}
    with tempfile.TemporaryDirectory(dir="/tmp") as temp, closing(listening_tcp()) as busy:
        directory = Path(temp)
        with closing(listening_tcp()) as free:
            primary = free.getsockname()[1]
        port = busy.getsockname()[1]
        scenarios = {
            "mixed": f"mixed-port: {port}",
            "extra": f"mixed-port: {primary}\nlisteners: [{{name: extra, type: socks, listen: 127.0.0.1, port: {port}}}]",
            "dns": f"mixed-port: {primary}\ndns: {{enable: true, listen: '127.0.0.1:{port}', nameserver: [1.1.1.1]}}",
        }
        for name, yaml in scenarios.items():
            observations[name] = check(binary, mihomo, directory, yaml)
            if not mihomo:
                observations[name + "WithPort0"] = check(binary, False, directory, yaml, True)

        with ThreadingHTTPServer(("127.0.0.1", 0), Subscription) as http:
            http.requests = []
            thread = threading.Thread(target=http.serve_forever)
            thread.start()
            try:
                url = f"http://127.0.0.1:{http.server_port}"
                yaml = f"""mixed-port: {primary}
rule-providers: {{r: {{type: http, url: '{url}/rules', path: rules.yaml, behavior: domain}}}}
proxy-providers: {{p: {{type: http, url: '{url}/proxies', path: proxies.yaml}}}}
proxy-groups: [{{name: Group, type: select, use: [p]}}]
rules: ['RULE-SET,r,Group','MATCH,DIRECT']
"""
                observations["subscriptions"] = check(binary, mihomo, directory, yaml)
                observations["requests"] = sorted(http.requests)
                observations["providerCacheFiles"] = [
                    name for name in ("rules.yaml", "proxies.yaml") if (directory / name).exists()
                ]
            finally:
                http.shutdown()
                thread.join()

        path = str(directory / "control.sock")
        with closing(socket.socket(socket.AF_UNIX)) as active:
            active.bind(path)
            active.listen()
            active.settimeout(1)
            yaml = f"mixed-port: {primary}\nexternal-controller-unix: '{path}'\n"
            observations["unixCheck"] = check(binary, mihomo, directory, yaml)
            try:
                with closing(socket.socket(socket.AF_UNIX)) as client:
                    client.settimeout(1)
                    client.connect(path)
                    client.sendall(b"alive")
                    with closing(active.accept()[0]) as connection:
                        observations["originalUnixListenerReachable"] = connection.recv(5) == b"alive"
            except OSError:
                observations["originalUnixListenerReachable"] = False

        observations["invalidMode"] = check(binary, mihomo, directory, "mode: invalid-mode\n")
    return observations


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--mihomo", action="store_true")
    args = parser.parse_args()
    binary = args.binary.resolve()
    print(json.dumps({"sha256": sha256(binary.read_bytes()).hexdigest(),
                      "observations": probe(binary, args.mihomo)}, indent=2))
