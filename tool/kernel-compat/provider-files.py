"""Observe local rule and proxy file updates without controller writes."""
import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def observe(binary, mihomo, simulator=None, reload_count=0, missing_at_start=False):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        rules = root / "rules.yaml"
        nodes = root / "nodes.yaml"
        config = root / "config.yaml"
        controller = port()
        mixed = port()
        while mixed == controller:
            mixed = port()

        def rule_data(n):
            return "payload:\n" + "".join(f"  - site-{i}.example\n" for i in range(n))

        def proxy_data(n):
            return f"proxies:\n  - {{name: node-{n}, type: socks5, server: 127.0.0.1, port: 9}}\n"

        def atomic_write(path, data):
            part = path.with_suffix(".tmp")
            part.write_text(data)
            part.replace(path)

        def target(n):
            return [n, [f"node-{n}"]]

        if not missing_at_start:
            rules.write_text(rule_data(1))
            nodes.write_text(proxy_data(1))
        config.write_text(f"""mixed-port: {mixed}
external-controller: 127.0.0.1:{controller}
rule-providers:
  r: {{type: file, behavior: domain, path: rules.yaml, interval: 0}}
proxy-providers:
  p: {{type: file, path: nodes.yaml}}
proxy-groups:
  - {{name: Selected, type: select, use: [p]}}
rules: ['RULE-SET,r,REJECT', 'MATCH,DIRECT']
""")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def get(resource):
            with opener.open(f"http://127.0.0.1:{controller}/{resource}", timeout=1) as reply:
                return json.load(reply)

        args = ["-d", tmp, "-f", str(config)] if mihomo else [str(config)]
        command = [str(Path(binary).resolve()), *args]
        if simulator:
            command = ["xcrun", "simctl", "spawn", "--standalone", simulator, *command]
        with subprocess.Popen(command, cwd=tmp, start_new_session=bool(simulator),
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
            try:
                def sample():
                    return [get("providers/rules")["providers"]["r"]["ruleCount"],
                            get("proxies/Selected")["all"]]

                def wait(n, limit=3):
                    started = time.monotonic()
                    last = None
                    while process.poll() is None:
                        try:
                            last = sample()
                        except (OSError, KeyError):
                            pass
                        elapsed = time.monotonic() - started
                        if last == target(n) or elapsed >= limit:
                            return {"state": last, "ms": round(1000 * elapsed)}
                        time.sleep(0.025)
                    raise RuntimeError("kernel stopped")

                initial_missing = None
                if missing_at_start:
                    deadline = time.monotonic() + 8
                    while process.poll() is None and time.monotonic() < deadline:
                        try:
                            initial_missing = [get("providers/rules")["providers"]["r"]["ruleCount"],
                                               get("providers/proxies/p")["proxies"]]
                            break
                        except (OSError, KeyError):
                            time.sleep(0.025)
                    if initial_missing != [0, []]:
                        raise RuntimeError(f"expected registered empty providers, observed {initial_missing}")
                    rules.write_text(rule_data(1))
                    nodes.write_text(proxy_data(1))
                if wait(1, 8)["state"] != target(1):
                    raise RuntimeError("initial providers unavailable")
                atomic_write(rules, rule_data(2))
                atomic_write(nodes, proxy_data(2))
                renamed = wait(2)
                # A torn YAML write must leave the last usable snapshots active.
                rules.write_text("payload: [")
                nodes.write_text("proxies: [")
                time.sleep(0.6)
                invalid = sample()
                rules.unlink()
                nodes.unlink()
                time.sleep(0.35)
                missing = sample()
                rules.write_text(rule_data(3))
                nodes.write_text(proxy_data(3))
                recreated = wait(3)
                rules.write_text(rule_data(4))
                nodes.write_text(proxy_data(4))
                written = wait(4)
                result = dict(atomicReplace=renamed, invalid=invalid, missing=missing,
                              recreated=recreated, inPlace=written)
                if missing_at_start:
                    result["initialMissing"] = initial_missing
                if reload_count:
                    # simctl runs the iOS binary as a child process. Measure
                    # the actual controller listener, not the launcher.
                    pid = str(process.pid)
                    if simulator:
                        pid = subprocess.check_output(["lsof", "-nP", "-t", f"-iTCP:{controller}",
                                                       "-sTCP:LISTEN"], text=True).strip()
                    def handles():
                        fds = subprocess.check_output(["lsof", "-nP", "-a", "-p", pid, "-Ff"],
                                                      text=True).splitlines()
                        threads = subprocess.check_output(["ps", "-M", "-p", pid], text=True)
                        rss = subprocess.check_output(["ps", "-p", pid, "-o", "rss="], text=True)
                        return {"fds": sum(line[1:].isdigit() for line in fds if line.startswith("f")),
                                "threads": len(threads.splitlines()) - 1, "rssKiB": int(rss)}
                    before = handles()
                    during = []
                    for number in range(1, reload_count + 1):
                        request = urllib.request.Request(
                            f"http://127.0.0.1:{controller}/configs?force=true",
                            method="PUT", data=json.dumps({"payload": config.read_text()}).encode(),
                            headers={"Content-Type": "application/json"})
                        with opener.open(request, timeout=5) as reply:
                            assert reply.status == 204
                        if number % 10 == 0:
                            during.append({"reloads": number, **handles()})
                    atomic_write(rules, rule_data(5))
                    atomic_write(nodes, proxy_data(5))
                    after_reload = wait(5)
                    time.sleep(1)
                    after_one_second = handles()
                    # Controller reloads use Tokio's blocking pool. Record its
                    # burst, then compare after the default 10 s idle timeout.
                    time.sleep(11)
                    result["reload"] = dict(count=reload_count, before=before,
                                            during=during, afterOneSecond=after_one_second, after=handles(),
                                            idleSeconds=12, update=after_reload)
                return result
            finally:
                if simulator:
                    try:
                        os.killpg(process.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                else:
                    process.terminate()
                process.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel")
    parser.add_argument("--mihomo", action="store_true")
    parser.add_argument("--ios-simulator", metavar="UDID")
    parser.add_argument("--missing-at-start", action="store_true")
    parser.add_argument("--reload-count", type=int, default=0,
                        help="Measure the kernel process descriptors and threads across reloads on an Apple host")
    args = parser.parse_args()
    if args.reload_count and (args.mihomo or sys.platform != "darwin"):
        parser.error("--reload-count needs a Rust process visible to macOS lsof")
    result = observe(args.kernel, args.mihomo, args.ios_simulator, args.reload_count, args.missing_at_start)
    print(json.dumps(result, indent=2))
    assert result["atomicReplace"]["state"] == result["invalid"] == result["missing"] == [2, ["node-2"]]
    assert result["recreated"]["state"] == [3, ["node-3"]]
    assert result["inPlace"]["state"] == [4, ["node-4"]]
    if args.reload_count:
        sample = result["reload"]
        assert sample["update"]["state"] == [5, ["node-5"]]
        assert sample["after"]["fds"] <= sample["before"]["fds"] + 2
        assert sample["after"]["threads"] <= sample["before"]["threads"] + 2
