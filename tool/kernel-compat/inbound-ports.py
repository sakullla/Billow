"""Exercise configured proxy ports and live port changes on a local kernel process."""

import argparse
from contextlib import ExitStack, closing
import http.client
import json
import os
import signal
import ssl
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


def tunnel(port, protocol, target, host="127.0.0.1", connect=socket.create_connection):
    client = connect((host, port), timeout=0.6)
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


def socks4_case(port, peer, controller, domain=False, user="tester"):
    target = peer.getsockname()[1].to_bytes(2, "big")
    address = bytes([0, 0, 0, 9]) if domain else socket.inet_aton("127.0.0.1")
    request = bytes([4, 1]) + target + address + user.encode() + bytes([0])
    if domain:
        request += b"origin.test\0"
    result = {"reply": None, "echo": False}
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1) as client, client.makefile("rb") as reader:
            client.sendall(request)
            reply = reader.read(8)
            if not reply:
                return result
            if len(reply) != 8 or reply[0] != 0 or reply[2:] != target + address:
                raise AssertionError(f"unexpected SOCKS4 reply {reply.hex()}")
            result["reply"] = reply[1]
            if reply[1] != 90:
                return result
            client.sendall(b"ping")
            with closing(peer.accept()[0]) as remote:
                remote.settimeout(1)
                with remote.makefile("rb") as origin:
                    if origin.read(4) != b"ping":
                        return result
                remote.sendall(b"pong")
                result["echo"] = reader.read(4) == b"pong"
                _, data = api(controller, "/connections")
                metadata = next(c["metadata"] for c in data["connections"]
                                if str(c["metadata"]["sourcePort"]) == str(client.getsockname()[1]))
                result["connection"] = {k: metadata[k] for k in ("type", "inboundName", "inboundUser")}
    except (OSError, EOFError):
        pass
    return result


def socks4_policies(controller, ports, peer):
    base = [f"{name}: {value}" for name, value in ports.items()]
    base += [f"external-controller: 127.0.0.1:{controller}", "hosts: {origin.test: 127.0.0.1}"]
    with closing(socket.socket()) as reserved:
        reserved.bind(("127.0.0.1", 0))
        named = reserved.getsockname()[1]
    result = {}
    for case, extra in [
        ("ports", ["rules: ['MATCH,DIRECT']"]),
        ("type4", ["rules: ['IN-TYPE,SOCKS4,DIRECT','MATCH,REJECT']"]),
        ("family", ["rules: ['IN-TYPE,SOCKS,DIRECT','MATCH,REJECT']"]),
        ("type5Only", ["rules: ['IN-TYPE,SOCKS5,DIRECT','MATCH,REJECT']"]),
        ("password", ["authentication: ['tester:secret']", "rules: ['MATCH,DIRECT']"]),
        ("userID", ["authentication: ['tester:']", "rules: ['IN-USER,tester,DIRECT','MATCH,REJECT']"]),
        ("missingPassword", [f"listeners: [{{name: Office, type: mixed, listen: 127.0.0.1, port: {named}, users: [{{username: tester}}]}}]"]),
        ("namedUser", [f"listeners: [{{name: Office, type: mixed, listen: 127.0.0.1, port: {named}, users: [{{username: tester, password: ''}}]}}]",
                       "rules: ['IN-USER,tester,DIRECT','MATCH,REJECT']"]),
        ("named", [f"listeners: [{{name: Office, type: socks, listen: 127.0.0.1, port: {named}}}]",
                   "rules: ['IN-NAME,Office,DIRECT','MATCH,REJECT']"]),
    ]:
        status, _ = api(controller, "/configs?force=true", "PUT", {"payload": "\n".join(base + extra) + "\n"})
        if status != 204:
            result[case] = {"reloadStatus": status}
            continue
        time.sleep(0.15)
        if case == "ports":
            result[case] = {kind: {proto: socks4_case(port, peer, controller, proto == "4a")
                                   for proto in ("4", "4a")} for kind, port in ports.items()}
        else:
            port = named if case in ("named", "namedUser", "missingPassword") else ports["socks-port"]
            result[case] = socks4_case(port, peer, controller, True)
    return result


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


def udp_replies(port, origins, associate, host="127.0.0.1", connect=socket.create_connection):
    replies = []
    try:
        with ExitStack() as stack:
            relay_port = port
            if associate:
                control = stack.enter_context(connect((host, port), timeout=1))
                reader = stack.enter_context(control.makefile("rb"))
                control.sendall(bytes([5, 1, 0]))
                if reader.read(2) != bytes([5, 0]):
                    return [False] * len(origins)
                control.sendall(bytes([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]))
                status = reader.read(4)
                if status[:2] != bytes([5, 0]):
                    return [False] * len(origins)
                reader.read({1: 4, 4: 16}[status[3]])
                relay_port = int.from_bytes(reader.read(2), "big")
            client = stack.enter_context(closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)))
            client.settimeout(0.6)
            for index, origin in enumerate(origins):
                marker = b"udp-ping" if len(origins) == 1 else f"udp-ping-{index}".encode()
                packet = bytes([0, 0, 0, 1, 127, 0, 0, 1]) + origin.to_bytes(2, "big") + marker
                client.sendto(packet, (host, relay_port))
                try:
                    reply, source = client.recvfrom(1500)
                    replies.append(reply == packet and source == (host, relay_port))
                except TimeoutError:
                    replies.append(False)
    except OSError:
        replies.extend([False] * (len(origins) - len(replies)))
    return replies


def udp_round_trip(port, origin, associate):
    return udp_replies(port, [origin], associate)[0]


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


def adjacent_ports(count):
    for _ in range(32):
        with ExitStack() as stack:
            first = stack.enter_context(closing(socket.socket()))
            first.bind(("127.0.0.1", 0))
            start = first.getsockname()[1]
            ports = range(start, start + count)
            if ports[-1] > 65535:
                continue
            try:
                for port in ports:
                    if port != start:
                        tcp = stack.enter_context(closing(socket.socket()))
                        tcp.bind(("127.0.0.1", port))
                    udp = stack.enter_context(closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)))
                    udp.bind(("127.0.0.1", port))
                return ports
            except OSError:
                continue
    raise RuntimeError("cannot reserve adjacent TCP and UDP ports")


def scoped_listener_policies(controller, mixed, peer, udp_origin):
    ports = adjacent_ports(4)
    port_list = f"{ports[1]}-{ports[0]},{ports[2]}/{ports[3]}"

    def reload(start, listener_rule="office", options="", mode="rule"):
        yaml = f"""mixed-port: {mixed}
external-controller: 127.0.0.1:{controller}
mode: {mode}
listeners:
  - {{name: Office, type: mixed, listen: 127.0.0.1, port: '{port_list}', udp: true, rule: {listener_rule}{options}}}
proxies:
  - {{name: Rename, type: rematch, target-rematch-name: renamed}}
  - {{name: Switch, type: rematch, target-sub-rule: final}}
sub-rules:
  office: {start}
  final: ['MATCH,DIRECT']
rules: ['MATCH,REJECT']
"""
        status, detail = api(controller, "/configs?force=true", "PUT", {"payload": yaml})
        if status != 204:
            raise RuntimeError(f"listener sub-rule reload returned {status}: {detail}")
        time.sleep(0.15)

    def tcp(port, protocol):
        try:
            with tunnel(port, protocol, peer.getsockname()[1]) as client, closing(peer.accept()[0]) as remote:
                remote.settimeout(1)
                client.sendall(b"x")
                assert remote.recv(1) == b"x"
                remote.sendall(b"y")
                assert client.recv(1) == b"y"
                _, data = api(controller, "/connections")
                source = str(client.getsockname()[1])
                metadata = next(c["metadata"] for c in data["connections"]
                                if str(c["metadata"]["sourcePort"]) == source)
                return {key: metadata[key] for key in ("inboundName", "specialRules", "rematchName")}
        except (OSError, ValueError):
            return False

    reload("['DST-PORT,1,REJECT']")
    report = {"implicitDirect": {
        "http": tcp(ports[0], "http"),
        "socks": tcp(ports[1], "socks"),
        "rawUdp": udp_round_trip(ports[2], udp_origin, False),
        "associatedUdp": udp_round_trip(ports[3], udp_origin, True),
    }}
    reload("['MATCH,DIRECT']", listener_rule="missing")
    report["unknownUsesGlobal"] = {
        "tcp": tcp(ports[0], "http"),
        "udp": udp_round_trip(ports[2], udp_origin, False),
    }
    reload("['MATCH,REJECT']", options=", proxy: DIRECT")
    report["explicitProxy"] = tcp(ports[0], "http")
    reload("['MATCH,REJECT']", mode="direct")
    report["directMode"] = tcp(ports[0], "http")
    reload("['REMATCH-NAME,renamed,DIRECT', 'MATCH,Rename']")
    report["renameRetainsScope"] = tcp(ports[0], "http")
    reload("['MATCH,Switch']")
    report["rematchSwitchesScope"] = tcp(ports[0], "http")
    return report


def kernel_pid(process, controller, simulator):
    if not simulator:
        return process.pid
    return int(subprocess.check_output(["lsof", "-nP", "-t", f"-iTCP:{controller}", "-sTCP:LISTEN"],
                                       text=True).strip())


def stop_during_handshake(process, pid, port):
    # A completed SOCKS5 method negotiation confirms that the kernel accepted
    # the connection and is waiting for the rest of the request.
    with socket.create_connection(("127.0.0.1", port), timeout=1) as client, client.makefile("rb") as reader:
        client.sendall(bytes([5, 1, 0]))
        if reader.read(2) != bytes([5, 0]):
            raise RuntimeError("SOCKS5 method negotiation failed")
        started = time.monotonic()
        os.kill(pid, signal.SIGTERM)
        status = process.wait(timeout=20)
        return {"exitStatus": status, "millisecondsAfterSignal": round(1000 * (time.monotonic() - started))}


def probe(binary, mihomo, cycles, simulator=None, measure_stop=False):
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
                    pid = kernel_pid(process, controller, simulator)
                    result["udpPortToggles"] = toggle_ports(controller, ports, pid, cycles, udp.getsockname()[1])
                if case == "all":
                    result["udpRuleMatches"] = udp_policies(controller, ports, udp.getsockname()[1])
                    result["socks4"] = socks4_policies(controller, ports, peer)
                    result["listenerSubRules"] = scoped_listener_policies(
                        controller, ports["mixed-port"], peer, udp.getsockname()[1])
                if case == "socksOnly" and measure_stop:
                    result["stopDuringHandshake"] = stop_during_handshake(
                        process, kernel_pid(process, controller, simulator), ports["socks-port"])
            finally:
                if simulator and process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                else:
                    process.terminate()
                process.wait(timeout=5)
    return report


def probe_listener_tls(binary, mihomo):
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        directory = Path(directory)

        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=directory, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=Billow Test CA", "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
                "-keyout", "ca.key", "-out", "ca.pem")
        for name, usage, serial in [("server", "serverAuth", "1"), ("client", "clientAuth", "2"),
                                    ("renewed", "serverAuth", "3")]:
            (directory / f"{name}.ext").write_text(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                f"extendedKeyUsage={usage}\nsubjectAltName=DNS:localhost\n"
                "authorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\n")
            openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
                    "-keyout", f"{name}.key", "-out", f"{name}.csr")
            openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                    "-set_serial", serial, "-days", "1", "-extfile", f"{name}.ext", "-out", f"{name}.pem")

        with ExitStack() as leases:
            ports = {}
            for name in ("controller", "http", "mixed", "socks"):
                sock = leases.enter_context(closing(socket.socket()))
                sock.bind(("127.0.0.1", 0))
                ports[name] = sock.getsockname()[1]
        config = directory / "config.yaml"
        config.write_text(f"mixed-port: 0\nexternal-controller: 127.0.0.1:{ports['controller']}\nlisteners:\n"
                          + "".join(
                              f"  - {{name: {kind}, type: {kind}, listen: 127.0.0.1, port: {ports[kind]}, "
                              "certificate: server.pem, private-key: server.key, client-auth-cert: ca.pem"
                              + (", udp: true" if kind == "socks" else "") + "}\n"
                              for kind in ("http", "mixed", "socks"))
                          + "rules: ['MATCH,DIRECT']\n")
        command = [binary, "-d", directory, "-f", config] if mihomo else [binary, config]
        process = subprocess.Popen(command, cwd=directory, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            if not ready(process, ports["controller"]):
                raise RuntimeError("TLS listener profile did not start")
            time.sleep(0.25)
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

            def connector(client_cert):
                context = ssl.create_default_context(cafile=directory / "ca.pem")
                if client_cert:
                    context.load_cert_chain(directory / "client.pem", directory / "client.key")

                def connect(address, timeout):
                    with socket.create_connection(address, timeout=timeout) as wire:
                        return context.wrap_socket(wire, server_hostname="localhost")

                return connect

            verified = connector(True)

            def relay(kind, protocol, connect):
                try:
                    with tunnel(ports[kind], protocol, peer.getsockname()[1], connect=connect) as client:
                        with closing(peer.accept()[0]) as remote:
                            remote.settimeout(1)
                            client.sendall(b"ping")
                            if remote.recv(4, socket.MSG_WAITALL) != b"ping":
                                return False
                            remote.sendall(b"pong")
                            with client.makefile("rb") as reply:
                                return reply.read(4) == b"pong"
                except (OSError, ValueError):
                    return False

            def forward_http():
                target = f"127.0.0.1:{peer.getsockname()[1]}"
                with verified(("127.0.0.1", ports["http"]), timeout=1) as client:
                    client.sendall(f"GET http://{target}/tls HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
                    with closing(peer.accept()[0]) as origin, origin.makefile("rb") as received:
                        origin.settimeout(1)
                        forwarded = received.readline(1024).startswith(b"GET /tls ")
                        while received.readline(1024) not in (b"\r\n", b""):
                            pass
                        origin.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody")
                    response = http.client.HTTPResponse(client)
                    response.begin()
                    return forwarded and response.status == 200 and response.read() == b"body"

            origin = udp.getsockname()[1]
            report = {
                "http": relay("http", "http", verified),
                "httpForward": forward_http(),
                "mixedHttp": relay("mixed", "http", verified),
                "mixedSocks": relay("mixed", "socks", verified),
                "socks": relay("socks", "socks", verified),
                "missingClientCertificate": relay("http", "http", connector(False)),
                "plaintext": relay("http", "http", socket.create_connection),
                "udpAssociate": udp_replies(ports["socks"], [origin], True, connect=verified)[0],
                "udpWithoutAssociate": udp_round_trip(ports["socks"], origin, False),
            }
            expected_cert = ssl.PEM_cert_to_DER_cert((directory / "renewed.pem").read_text())

            def observed_cert():
                with verified(("127.0.0.1", ports["http"]), timeout=1) as conn:
                    return conn.getpeercert(binary_form=True)

            original_cert = observed_cert()
            with tunnel(ports["http"], "http", peer.getsockname()[1], connect=verified) as live:
                with closing(peer.accept()[0]) as remote:
                    remote.settimeout(1)
                    os.replace(directory / "renewed.pem", directory / "server.pem")
                    report["mismatchedFileKeepsCertificate"] = True
                    for _ in range(4):
                        time.sleep(0.05)
                        report["mismatchedFileKeepsCertificate"] &= observed_cert() == original_cert
                    os.replace(directory / "renewed.key", directory / "server.key")
                    deadline = time.monotonic() + 5
                    while observed_cert() != expected_cert and time.monotonic() < deadline:
                        time.sleep(0.05)
                    report["certificateRotated"] = observed_cert() == expected_cert
                    live.sendall(b"keep")
                    report["existingTunnelSurvivedRotation"] = remote.recv(4, socket.MSG_WAITALL) == b"keep"
            return report
        finally:
            process.terminate()
            process.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--mihomo", action="store_true")
    parser.add_argument("--cycles", type=int, default=0, help="additional disable/enable cycles and lsof samples")
    parser.add_argument("--ios-simulator", metavar="UDID")
    parser.add_argument("--measure-stop", action="store_true", help="time a normal SIGTERM with a pending handshake")
    parser.add_argument("--listener-tls", action="store_true", help="run only the named TLS listener probe")
    args = parser.parse_args()
    if args.listener_tls:
        result = probe_listener_tls(args.binary.resolve(), args.mihomo)
    else:
        result = probe(args.binary.resolve(), args.mihomo, args.cycles, args.ios_simulator, args.measure_stop)
    print(json.dumps(result, indent=2))
