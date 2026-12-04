"""Compare live find-process-mode against the owner of a real proxy connection."""

import argparse
from contextlib import ExitStack, contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sys
import subprocess
import tempfile
import time


def listener(stack):
    server = stack.enter_context(socket.socket())
    server.bind(("127.0.0.1", 0))
    server.listen()
    return server


def api(port, method, route, body=None):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        client.request(method, route, json.dumps(body) if body is not None else None)
        response = client.getresponse()
        data = response.read()
        return response.status, json.loads(data) if data else None
    finally:
        client.close()


@contextmanager
def child(command):
    proc = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def observe(stack, mixed, controller, server):
    port = server.getsockname()[1]
    command = [shutil.which("curl"), "--silent", "--max-time", "4", "--noproxy", "",
               "--proxytunnel", "--proxy", f"http://127.0.0.1:{mixed}", f"http://127.0.0.1:{port}/"]
    client = stack.enter_context(child(command))
    deadline = time.monotonic() + 5
    server.settimeout(0.05)
    while client.poll() is None and time.monotonic() < deadline:
        try:
            peer, _ = server.accept()
            break
        except TimeoutError:
            continue
    else:
        return "no-origin-request"
    stack.enter_context(peer)
    peer.settimeout(2)
    assert peer.recv(2048).startswith(b"GET ")
    while time.monotonic() < deadline:
        _, view = api(controller, "GET", "/connections")
        for row in view["connections"] or []:
            metadata = row["metadata"]
            if int(metadata["destinationPort"]) == port:
                return metadata.get("process") or "unidentified"
        time.sleep(0.02)
    raise RuntimeError("origin received the request but controller did not list it")


def compare(args):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        plain, filtered, forced, keep = (listener(stack) for _ in range(4))
        with ExitStack() as ports:
            mixed, controller, named = (listener(ports).getsockname()[1] for _ in range(3))
        owner_kind, _, regex = args.owner_rule.partition("-")
        owner_rule = "PROCESS-NAME,curl"
        if owner_kind == "path":
            owner_rule = "PROCESS-PATH," + str(Path(shutil.which("curl")).resolve())
        elif owner_kind == "uid":
            owner_rule = f"UID,{os.getuid()}"
        if regex:
            rule_type, value = owner_rule.split(",", 1)
            owner_rule = f"{rule_type}-REGEX,^(?={re.escape(value)}$).+$"
        yaml = (f"mixed-port: {mixed}\nexternal-controller: 127.0.0.1:{controller}\n"
                f"listeners: [{{name: fixed, type: mixed, listen: 127.0.0.1, port: {named}, proxy: DIRECT}}]\n"
                f"find-process-mode: strict\nrules: ['DST-PORT,{plain.getsockname()[1]},DIRECT',"
                f"'DST-PORT,{keep.getsockname()[1]},DIRECT','{owner_rule},DIRECT','MATCH,REJECT']\n")
        config = root / "config.yaml"
        config.write_text(yaml)
        startup = ["-d", str(root), "-f", str(config)] if args.mihomo else [str(config)]
        kernel = stack.enter_context(child([args.binary, *startup]))
        deadline = time.monotonic() + 8
        while kernel.poll() is None:
            try:
                api(controller, "GET", "/configs")
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        assert kernel.poll() is None
        # Carry bytes on one established connection through every PATCH.
        port = keep.getsockname()[1]
        tunnel = stack.enter_context(socket.create_connection(("127.0.0.1", mixed), timeout=3))
        tunnel.sendall(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
        stream = stack.enter_context(tunnel.makefile("rb"))
        assert b" 200 " in stream.readline()
        while stream.readline() not in (b"\r\n", b""):
            pass
        keep.settimeout(3)
        echo = stack.enter_context(keep.accept()[0])
        echo.settimeout(3)
        rows = []
        for value in ["initial", "OFF", "AlWaYs", "invalid", 2, None, "STRICT", "reload"]:
            if value == "initial":
                status = 200
            elif value == "reload":
                updated = yaml.replace("find-process-mode: strict", "find-process-mode: OfF")
                status, _ = api(controller, "PUT", "/configs", {"payload": updated})
            else:
                status, _ = api(controller, "PATCH", "/configs", {"find-process-mode": value})
                tunnel.sendall(b"q")
                assert echo.recv(1) == b"q"
                echo.sendall(b"a")
                assert stream.read(1) == b"a"
            _, state = api(controller, "GET", "/configs")
            with ExitStack() as clients:
                observations = [observe(clients, mixed, controller, server) for server in (plain, filtered)]
                observations.append(observe(clients, named, controller, forced))
            rows.append([value, status, state["find-process-mode"], *observations])
        return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--mihomo", action="store_true")
    parser.add_argument("--owner-rule", choices=["name", "path", "uid", "name-regex", "path-regex"], default="name")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    result = compare(args)
    print(json.dumps(result, indent=2))
    if args.verify:
        # A reference kernel may be unable to identify a process on this OS.
        # Calibrate its ability with a process rule before changing any settings.
        owner = result[0][4]
        if not args.mihomo and sys.platform in ("darwin", "linux") and not (args.owner_rule == "uid" and os.getuid() == 0):
            assert owner == "curl"
        assert owner in ("curl", "no-origin-request")
        if args.owner_rule == "uid" and os.getuid() == 0:
            assert owner == "no-origin-request"
            eager = "curl"
        else:
            eager = "curl" if owner == "curl" else "unidentified"
        assert result == [
            ["initial", 200, "strict", "unidentified", owner, "unidentified"],
            ["OFF", 204, "off", "unidentified", "no-origin-request", "unidentified"],
            ["AlWaYs", 204, "always", eager, owner, "unidentified"],
            ["invalid", 400, "always", eager, owner, "unidentified"],
            [2, 400, "always", eager, owner, "unidentified"],
            [None, 204, "always", eager, owner, "unidentified"],
            ["STRICT", 204, "strict", "unidentified", owner, "unidentified"],
            ["reload", 204, "off", "unidentified", "no-origin-request", "unidentified"],
        ]
