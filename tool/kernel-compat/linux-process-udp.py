"""Exercise process and UID rules with real Linux SOCKS UDP payloads."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import socket
import tempfile
import threading

ports = runpy.run_path(str(Path(__file__).with_name("inbound-ports.py")))
process = runpy.run_path(str(Path(__file__).with_name("process-mode.py")))


def compare(binary, mihomo):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        destinations = []
        for _ in range(2):
            origin = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            origin.bind(("127.0.0.1", 0))
            destinations.append(origin.getsockname()[1])
            stop = threading.Event()
            worker = threading.Thread(target=ports["udp_echo"], args=(origin, stop))
            worker.start()
            stack.callback(worker.join)
            stack.callback(stop.set)
        with ExitStack() as reserved:
            mixed, controller = (process["listener"](reserved).getsockname()[1] for _ in range(2))
        profile = {"mixed-port": mixed, "external-controller": f"127.0.0.1:{controller}",
                   "find-process-mode": "strict", "rules": ["MATCH,DIRECT"]}
        config = root / "config.yaml"
        config.write_text(json.dumps(profile))
        args = ["-d", str(root), "-f", str(config)] if mihomo else [str(config)]
        kernel = stack.enter_context(process["child"]([binary, *args]))
        assert ports["ready"](kernel, controller)
        exe = Path("/proc/self/exe").resolve()
        result = []
        for rule, mode, passes in [
            (f"PROCESS-NAME,{exe.name}", "strict", True),
            (f"PROCESS-PATH,{exe}", "always", True),
            (f"UID,{os.getuid()}", "strict", os.getuid() != 0),
            (f"UID,{os.getuid() + 1}", "strict", False),
            (f"PROCESS-NAME,{exe.name}", "off", False),
        ]:
            profile.update({"rules": [rule + ",DIRECT", "MATCH,REJECT"], "find-process-mode": mode})
            status, _ = ports["api"](controller, "/configs", "PUT", {"payload": json.dumps(profile)})
            targets = [destinations[0], destinations[0], destinations[1], destinations[0]]
            replies = [ports["udp_replies"](mixed, targets, assoc) for assoc in (True, False)]
            result.append([rule, mode, status, *replies])
            if status != 204 or any(row != [passes] * len(targets) for row in replies):
                raise AssertionError(result)
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--mihomo", action="store_true")
    args = parser.parse_args()
    print(json.dumps(compare(args.binary, args.mihomo), indent=2))
