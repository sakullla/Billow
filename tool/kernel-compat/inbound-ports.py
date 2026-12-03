"""Exercise configured proxy ports and live port changes on a local kernel process."""

import argparse
from contextlib import ExitStack, closing
import http.client
import json
import os
import signal
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import threading


def api(port, path, method="GET", body=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request(method, path, body=json.dumps(body) if body is not None else None)
        response = connection.getresponse()
        return response.status, json.loads(response.read() or b"null")
    finally:
        connection.close()


def ready(process, controller, timeout=3):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        try:
            if api(controller, "/version")[0] == 200:
                return True
        except OSError:
            pass
        time.sleep(0.025)
    raise TimeoutError("controller startup")


def tunnel(port, protocol, target):
    client = socket.create_connection(("127.0.0.1", port), timeout=0.6)
    try:
        reader = client.makefile("rb")
        with reader:
            if protocol == "http":
                client.sendall(f"CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\r\n".encode())
                if b" 200 " not in reader.readline(256):
                    raise ValueError("HTTP refused")
                while reader.readline(1024) not in (b"\r\n", b""):
                    pass
            else:
                client.sendall(bytes([5, 1, 0]))
                if reader.read(2) != bytes([5, 0]):
                    raise ValueError("SOCKS refused")
                client.sendall(bytes([5, 1, 0, 1, 127, 0, 0, 1]) + target.to_bytes(2, "big"))
                if reader.read(4) != bytes([5, 0, 0, 1]):
                    raise ValueError("SOCKS connect failed")
                reader.read(6)
        return client
    except BaseException:
        client.close()
        raise


def matrix(controller, ports, peer):
    target = peer.getsockname()[1]
    rows = {}
    for kind, port in ports.items():
        row = {}
        for protocol in ("http", "socks"):
            try:
                with tunnel(port, protocol, target) as client, closing(peer.accept()[0]) as remote:
                    remote.settimeout(1)
                    client.sendall(b"x")
                    assert remote.recv(1) == b"x"
                    _, data = api(controller, "/connections")
                    source = str(client.getsockname()[1])
                    row[protocol] = next(c["metadata"]["inboundName"] for c in data["connections"]
                                         if str(c["metadata"]["sourcePort"]) == source)
            except (OSError, ValueError):
                row[protocol] = False
        rows[kind] = row
    return rows


def udp_echo(target, stop):
    target.settimeout(0.1)
    while not stop.is_set():
        try:
            data, source = target.recvfrom(1500)
            target.sendto(data, source)
        except TimeoutError:
            pass


def udp_round_trip(port, origin, associate):
    try:
        with ExitStack() as stack:
            relay_port = port
            if associate:
                control = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=1))
                reader = stack.enter_context(control.makefile("rb"))
                control.sendall(bytes([5, 1, 0]))
                if reader.read(2) != bytes([5, 0]):
                    return False
                control.sendall(bytes([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]))
                status = reader.read(4)
                if status[:2] != bytes([5, 0]):
                    return False
                reader.read({1: 4, 4: 16}[status[3]])
                relay_port = int.from_bytes(reader.read(2), "big")
            client = stack.enter_context(closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)))
            client.settimeout(0.6)
            packet = bytes([0, 0, 0, 1, 127, 0, 0, 1]) + origin.to_bytes(2, "big") + b"udp-ping"
            client.sendto(packet, ("127.0.0.1", relay_port))
            reply, source = client.recvfrom(1500)
            return reply == packet and source == ("127.0.0.1", relay_port)
    except OSError:
        return False


def open_fds(pid):
    result = subprocess.run(["lsof", "-nP", "-a", "-p", str(pid), "-Ff"], capture_output=True, text=True, check=True)
    return sum(line[1:].isdigit() for line in result.stdout.splitlines() if line.startswith("f"))


def toggle_ports(controller, ports, pid, cycles, origin):
    def patch(value):
        code, detail = api(controller, "/configs", "PATCH", value)
        if code != 204:
            raise RuntimeError(f"port toggle returned {code}: {detail}")

    def sample():
        return {"fds": open_fds(pid), "rssKiB": int(subprocess.check_output(
            ["ps", "-p", str(pid), "-o", "rss="], text=True).strip())}

    closed = dict.fromkeys(ports, 0)
    patch(closed)
    time.sleep(0.2)
    before = sample()
    samples = []
    for i in range(cycles):
        patch(ports)
        for kind in ("mixed-port", "socks-port"):
            if not udp_round_trip(ports[kind], origin, False):
                raise RuntimeError(f"no UDP reply on {kind} at cycle {i + 1}")
        if i in (0, cycles // 2, cycles - 1):
            samples.append({"cycle": i + 1, **sample()})
        patch(closed)
    time.sleep(0.2)
    after = sample()
    patch(ports)
    return {"closedBefore": before, "active": samples, "closedAfter": after}


def udp_policies(controller, ports, origin):
    # The default mixed listener passes UDP to Mihomo's SOCKS receiver.
    # A named mixed listener keeps its own routing name.
    base = f"""mixed-port: {ports['mixed-port']}
socks-port: {ports['socks-port']}
external-controller: 127.0.0.1:{controller}
listeners: [{{name: Office, type: mixed, listen: 127.0.0.1, port: {ports['port']}, udp: true}}]
"""
    observed = {}
    for name in ["DEFAULT-SOCKS", "Office"]:
        yaml = base + f"rules: ['IN-NAME,{name},DIRECT','MATCH,REJECT']\n"
        status, response = api(controller, "/configs?force=true", "PUT", {"payload": yaml})
        if status != 204:
            raise RuntimeError(f"UDP routing config returned {status}: {response}")
        time.sleep(0.15)
        observed[name] = {
            label: udp_round_trip(port, origin, False)
            for label, port in [("mixed", ports["mixed-port"]), ("socks", ports["socks-port"]), ("named", ports["port"])]
        }
    return observed


def probe(binary, mihomo, cycles, simulator=None):
    report = {}
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        directory = Path(directory)
        peer = stack.enter_context(closing(socket.socket()))
        peer.bind(("127.0.0.1", 0))
        peer.listen()
        peer.settimeout(1)
        udp = stack.enter_context(closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)))
        udp.bind(("127.0.0.1", 0))
        stop = threading.Event()
        worker = threading.Thread(target=udp_echo, args=(udp, stop))
        worker.start()
        stack.callback(worker.join)
        stack.callback(stop.set)
        with ExitStack() as reserve:
            ports = {}
            for name in ("mixed-port", "port", "socks-port", "controller"):
                sock = reserve.enter_context(closing(socket.socket()))
                sock.bind(("127.0.0.1", 0))
                ports[name] = sock.getsockname()[1]
        controller = ports.pop("controller")
        for case, configured in [("all", ports), ("httpOnly", {"mixed-port": 0, "port": ports["port"]}),
                                 ("socksOnly", {"socks-port": ports["socks-port"]}), ("allZero", dict.fromkeys(ports, 0)),
                                 ("omitted", {})]:
            config = directory / "config.yaml"
            yaml = [f"{k}: {v}" for k, v in configured.items()] + [
                f"external-controller: 127.0.0.1:{controller}", "rules: ['MATCH,DIRECT']"]
            config.write_text("\n".join(yaml) + "\n")
            args = ["-d", directory, "-f", config] if mihomo else [config]
            command = [binary, *args]
            if simulator:
                command = ["xcrun", "simctl", "spawn", "--standalone", simulator, *command]
            process = subprocess.Popen(command, start_new_session=bool(simulator), cwd=directory,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                result = report[case] = {"ready": ready(process, controller, timeout=15 if simulator else 3)}
                if not result["ready"]:
                    continue
                # The reference exposes its controller before its data listeners.
                time.sleep(0.25)
                _, config = api(controller, "/configs")
                result["reported"] = {k: ("configured" if config[k] == port else config[k]) for k, port in ports.items()}
                if case != "omitted":
                    result["connections"] = matrix(controller, ports, peer)
                if case == "all":
                    result["udp"] = {
                        kind: {
                            "associate": udp_round_trip(ports[kind], udp.getsockname()[1], True),
                            "samePortDatagram": udp_round_trip(ports[kind], udp.getsockname()[1], False),
                        } for kind in ("mixed-port", "socks-port")
                    }
                    with tunnel(ports["mixed-port"], "http", peer.getsockname()[1]) as live, closing(peer.accept()[0]) as remote:
                        # Exchange the roles of two occupied ports and turn mixed off in one operation.
                        patch = {"mixed-port": 0, "socks-port": ports["port"], "port": ports["socks-port"]}
                        result["patchStatus"] = api(controller, "/configs", "PATCH", patch)[0]
                        time.sleep(0.1)
                        live.sendall(b"y")
                        remote.settimeout(1)
                        result["establishedConnectionSurvived"] = remote.recv(1) == b"y"
                        result["afterSwap"] = matrix(controller, ports, peer)
                if case == "all" and cycles:
                    pid = process.pid
                    if simulator:
                        pid = int(subprocess.check_output(["lsof", "-nP", "-t", f"-iTCP:{controller}",
                                                           "-sTCP:LISTEN"], text=True).strip())
                    result["udpPortToggles"] = toggle_ports(controller, ports, pid, cycles, udp.getsockname()[1])
                if case == "all":
                    result["udpRuleMatches"] = udp_policies(controller, ports, udp.getsockname()[1])
            finally:
                if simulator and process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                else:
                    process.terminate()
                process.wait(timeout=5)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--mihomo", action="store_true")
    parser.add_argument("--cycles", type=int, default=0, help="additional disable/enable cycles and lsof samples")
    parser.add_argument("--ios-simulator", metavar="UDID")
    args = parser.parse_args()
    print(json.dumps(probe(args.binary.resolve(), args.mihomo, args.cycles, args.ios_simulator), indent=2))
