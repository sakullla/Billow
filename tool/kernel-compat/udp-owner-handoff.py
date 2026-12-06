"""Verify the source process reported for distinct UDP flows on one sender socket."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import tempfile
import time

tools = runpy.run_path(str(Path(__file__).with_name("process-mode.py")))


def check(binary):
    with ExitStack() as stack:
        origins = []
        for _ in range(4):
            origin = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            origin.bind(("127.0.0.1", 0))
            origin.settimeout(3)
            origins.append(origin)
        with ExitStack() as free:
            mixed, controller = (tools["listener"](free).getsockname()[1] for _ in range(2))
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        config = root / "profile.json"
        config.write_text(json.dumps({
            "mixed-port": mixed, "external-controller": f"127.0.0.1:{controller}",
            "find-process-mode": "always",
            "proxy-groups": [{"name": "local", "type": "smart", "proxies": ["DIRECT"]}],
            "rules": ["MATCH,local"],
        }))
        kernel = stack.enter_context(tools["child"]([binary, str(config)]))
        for _ in range(100):
            try:
                tools["api"](controller, "GET", "/configs")
                break
            except OSError:
                if kernel.poll() is not None:
                    raise RuntimeError("kernel exited before serving /configs")
                time.sleep(0.03)
        client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        client.connect(("127.0.0.1", mixed))
        rows = []

        def flow(index, send):
            origin = origins[index]
            port = origin.getsockname()[1]
            marker = f"owner-{index}".encode()
            send(b"\0\0\0\1\x7f\0\0\1" + struct.pack("!H", port) + marker)
            assert origin.recv(256) == marker
            status, result = tools["api"](controller, "GET", "/connections")
            assert status == 200
            metadata, = [row["metadata"] for row in result["connections"]
                         if int(row["metadata"]["destinationPort"]) == port]
            rows.append(metadata["processPath"])

        flow(0, client.send)
        # cat writes new datagrams to the inherited, still-connected socket. The
        # first payload has arrived before handoff and only cat retains the fd.
        child = subprocess.Popen(["/bin/cat"], stdin=subprocess.PIPE, stdout=client, bufsize=0)
        stack.callback(child.wait)
        stack.callback(child.stdin.close)
        client.close()
        flow(1, child.stdin.write)
        assert tools["api"](controller, "PATCH", "/configs", {"find-process-mode": "off"})[0] == 204
        flow(2, child.stdin.write)
        assert tools["api"](controller, "PATCH", "/configs", {"find-process-mode": "always"})[0] == 204
        flow(3, child.stdin.write)
        return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    rows = check(args.binary)
    print(json.dumps(rows))
    if args.verify:
        assert rows[0] and Path(rows[0]).resolve() != Path("/bin/cat").resolve()
        assert all(Path(rows[i]).resolve() == Path("/bin/cat").resolve() for i in (1, 3))
        assert not rows[2]
