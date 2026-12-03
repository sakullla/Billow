"""Compare live IPv6 resolution, DNS listener replies, and established connections."""
import argparse
import asyncio
from contextlib import AsyncExitStack, closing, suppress
import json
import http.client
from pathlib import Path
import socket
import struct
import tempfile
from urllib.parse import urlencode


def port():
    with closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def question(name):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    return struct.pack("!6H", 42, 256, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", 28, 1)


class Upstream(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        end = data.index(0, 12) + 5
        aaaa = data[end - 4:end - 2] == b"\0\x1c"
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, "::1")
        header = data[:2] + struct.pack("!5H", 0x8180, 1, int(aaaa), 0, 0)
        self.transport.sendto(header + data[12:end] + (answer if aaaa else b""), addr)


class UdpEcho(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(data, addr)


async def udp_associate(mixed):
    reader, writer = await asyncio.open_connection("127.0.0.1", mixed)
    try:
        writer.write(bytes([5, 1, 0]))
        assert await reader.readexactly(2) == bytes([5, 0])
        writer.write(bytes([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]))
        reply = await reader.readexactly(4)
        assert reply[:3] == bytes([5, 0, 0])
        size = {1: 4, 4: 16}[reply[3]]
        await reader.readexactly(size)
        port = int.from_bytes(await reader.readexactly(2), "big")
        return writer, port
    except BaseException:
        writer.close()
        raise


async def udp_echo(sock, relay, host, peer):
    name = host.encode()
    address = bytes([3, len(name)]) + name
    packet = bytes(3) + address + peer.to_bytes(2, "big") + name
    loop = asyncio.get_running_loop()
    await loop.sock_sendto(sock, packet, ("127.0.0.1", relay))
    try:
        async with asyncio.timeout(0.5):
            while True:
                received, _ = await loop.sock_recvfrom(sock, 4096)
                if received.endswith(name):
                    return True
    except TimeoutError:
        return False


async def listener_has_aaaa(dns_port, name):
    loop = asyncio.get_running_loop()
    with closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as sock:
        sock.setblocking(False)
        await loop.sock_sendto(sock, question(name), ("127.0.0.1", dns_port))
        data, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 4096), 3)
        assert data[:2] == b"\0*" and data[3] & 15 == 0
        return int.from_bytes(data[6:8], "big") > 0


async def origin(reader, writer):
    try:
        while line := await reader.readline():
            if line.startswith(b"CONNECT "):
                await reader.readuntil(b"\r\n\r\n")
                writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
            elif line.startswith((b"HEAD ", b"GET ")):
                await reader.readuntil(b"\r\n\r\n")
                writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                break
            else:
                writer.write(line)
            await writer.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


async def open_tunnel(mixed, host, peer):
    reader, writer = await asyncio.open_connection("127.0.0.1", mixed)
    try:
        addr = f"{host}:{peer}"
        writer.write(f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode())
        header = await reader.readuntil(b"\r\n\r\n")
        if b" 200 " not in header.splitlines()[0]:
            raise ConnectionError("tunnel refused")
        return reader, writer
    except BaseException:
        writer.close()
        raise


async def echo(tunnel, marker):
    reader, writer = tunnel
    writer.write(marker)
    return await reader.readline() == marker


async def routed(mixed, host, peer):
    try:
        async with asyncio.timeout(3):
            tunnel = await open_tunnel(mixed, host, peer)
            try:
                return await echo(tunnel, b"new connection\n")
            finally:
                tunnel[1].close()
    except (TimeoutError, ConnectionError, asyncio.IncompleteReadError):
        return False


async def run(args, directory):
    async with AsyncExitStack() as stack:
        server = await asyncio.start_server(origin, "::1", 0)
        await stack.enter_async_context(server)
        peer = server.sockets[0].getsockname()[1]
        udp_peer, _ = await asyncio.get_running_loop().create_datagram_endpoint(UdpEcho, local_addr=("::1", 0))
        stack.callback(udp_peer.close)
        udp_port = udp_peer.get_extra_info("sockname")[1]
        upstream, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            Upstream, local_addr=("127.0.0.1", 0))
        stack.callback(upstream.close)
        nameserver = upstream.get_extra_info("sockname")[1]
        mixed, controller, dns_port = port(), port(), port()
        assert len({controller, dns_port, mixed, nameserver}) == 4
        profile = f"""mixed-port: {mixed}
external-controller: 127.0.0.1:{controller}
hosts: {{v6-hosts.test: "::1", named-hosts.test: "::1"}}
ipv6: true
dns:
  enable: true
  ipv6: true
  enhanced-mode: redir-host
  listen: 127.0.0.1:{dns_port}
  nameserver: ['udp://127.0.0.1:{nameserver}']
proxies:
  - {{name: local, type: direct}}
  - {{name: hop, type: http, server: v6-proxy.test, port: {peer}}}
rules: ['DOMAIN,named-hosts.test,local', 'DOMAIN-SUFFIX,hop.test,hop', 'MATCH,DIRECT']
"""
        path = Path(directory) / "profile.yaml"
        path.write_text(profile)
        command = [args.binary, "-d", directory, "-f", str(path)] if args.mihomo else [args.binary, str(path)]
        if args.ios_simulator:
            command = ["xcrun", "simctl", "spawn", "--standalone", args.ios_simulator, *command]
        proc = await asyncio.create_subprocess_exec(*command, stdout=asyncio.subprocess.DEVNULL,
                                                     stderr=asyncio.subprocess.DEVNULL)

        async def stop():
            if proc.returncode is None:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), 4)
                except TimeoutError:
                    proc.kill()
                    await proc.wait()
        stack.push_async_callback(stop)

        async def api(method="GET", body=None, path="/configs"):
            def request():
                conn = http.client.HTTPConnection("127.0.0.1", controller, timeout=4)
                try:
                    conn.request(method, path, json.dumps(body) if body is not None else None,
                                 {"Content-Type": "application/json"})
                    reply = conn.getresponse()
                    return reply.status, json.loads(reply.read() or b"null")
                finally:
                    conn.close()
            return await asyncio.to_thread(request)

        async def delay(host):
            query = urlencode({"url": f"http://{host}:{peer}/", "timeout": 1500})
            return (await api(path="/proxies/DIRECT/delay?" + query))[0] == 200

        async with asyncio.timeout(15):
            while True:
                if proc.returncode is not None:
                    raise RuntimeError(f"kernel exited {proc.returncode}")
                with suppress(ConnectionError):
                    if (await api())[0] == 200:
                        break
                await asyncio.sleep(0.03)
        async with asyncio.timeout(10):
            while not await routed(mixed, "ready.test", peer):
                await asyncio.sleep(0.05)
        existing = await asyncio.wait_for(open_tunnel(mixed, "keep.test", peer), 4)
        stack.callback(existing[1].close)
        control, relay = await udp_associate(mixed)
        stack.callback(control.close)
        udp_client = stack.enter_context(closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)))
        udp_client.setblocking(False)
        results = []
        for name, method, payload, expected_status, live, dns_v6 in [
            ("startup", "GET", None, 200, True, True),
            ("disable", "PATCH", {"ipv6": False}, 204, False, True),
            ("invalid", "PATCH", {"ipv6": "true"}, 400, False, True),
            ("null", "PATCH", {"ipv6": None}, 204, False, True),
            ("failedReload", "PUT", {"payload": "mode: invalid"}, 400, False, True),
            ("enable", "PATCH", {"ipv6": True}, 204, True, True),
            ("reloadOff", "PUT", {"payload": profile.replace("ipv6: true", "ipv6: false", 1)}, 204, False, False),
            ("enableAfterReload", "PATCH", {"ipv6": True}, 204, True, False),
        ]:
            status, _ = await api(method, payload)
            _, config = await api()
            if name == "reloadOff":
                control.close()
                control, relay = await udp_associate(mixed)
                stack.callback(control.close)
            udp = await udp_echo(udp_client, relay, name.lower() + ".udp.test", udp_port)
            # Reuse the direct destination to exercise warm AAAA cache entries.
            direct = await routed(mixed, "v6-origin.test", peer)
            literal = await routed(mixed, "[::1]", peer)
            hosted = await routed(mixed, "v6-hosts.test", peer)
            proxy = await routed(mixed, "remote.hop.test", peer)
            delay_ok = await delay("delay.test")
            named = await routed(mixed, "named-hosts.test", peer)
            delay_hosts = await delay("v6-hosts.test")
            dns_answer = await listener_has_aaaa(dns_port, name + ".test")
            # A full PUT may retire established connections on the reference.
            before_reload = name not in ("reloadOff", "enableAfterReload")
            kept = None
            if before_reload:
                kept = await asyncio.wait_for(echo(existing, (name + "\n").encode()), 2)
            result = dict(phase=name, status=status, setting=config["ipv6"], direct=direct, udp=udp,
                          named=named, delayHosts=delay_hosts, proxy=proxy, literal=literal, hosts=hosted, delay=delay_ok, dnsListenerAAAA=dns_answer, established=kept)
            results.append(result)
            if args.verify:
                assert status == expected_status and config["ipv6"] == live, result
                assert all(value == live for value in [direct, proxy, named, hosted, literal, udp, delay_ok]), result
                assert delay_hosts and dns_answer == dns_v6, result
                assert kept == (True if before_reload else None), result
        # With the kernel DNS disabled, data and health lookups must still use
        # the policy of this instance. A static host avoids dependence on the
        # machine's external resolver or its current network.
        without_dns = profile.replace("enable: true", "enable: false").replace("ipv6: true", "ipv6: false", 1)
        for name, method, payload, live in [
            ("systemResolverOff", "PUT", {"payload": without_dns}, False),
            ("systemResolverOn", "PATCH", {"ipv6": True}, True),
        ]:
            status, _ = await api(method, payload)
            _, config = await api()
            literal = await routed(mixed, "[::1]", peer)
            hosted = await routed(mixed, "v6-hosts.test", peer)
            named = await routed(mixed, "named-hosts.test", peer)
            delay_hosts = await delay("v6-hosts.test")
            result = dict(phase=name, status=status, setting=config["ipv6"], literal=literal,
                          hosts=hosted, named=named, delayHosts=delay_hosts)
            results.append(result)
            if args.verify:
                assert (status, config["ipv6"], literal, hosted, named, delay_hosts) == (204, live, live, live, live, True), result
        return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--mihomo", action="store_true")
    parser.add_argument("--ios-simulator")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="billow-ipv6-") as directory:
        print(json.dumps(asyncio.run(run(args, directory)), indent=2))
