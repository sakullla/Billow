"""Measure the child kernel with synthetic sites and local SOCKS5 peers."""

import argparse
import asyncio
import contextlib
import hashlib
import json
import os
import platform
import re
import socket
import tempfile
import time
from pathlib import Path

HOST = "127.0.0.1"
PER_CYCLE = 240
REPEAT_WINDOW = 2 * PER_CYCLE
QUIET_SECONDS = 6
IDLE_SECONDS = 12
HEALTH_SITE = "health.soak.test"


async def close(writer):
    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()


def spare_port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


async def wait_for_port(port, kernel):
    for _ in range(120):
        if kernel.returncode is not None:
            raise RuntimeError(f"kernel exited with status {kernel.returncode}")
        try:
            _, writer = await asyncio.open_connection(HOST, port)
        except OSError:
            await asyncio.sleep(0.05)
        else:
            await close(writer)
            return
    raise RuntimeError(f"kernel listener on port {port} did not start")


async def usage(pid):
    if platform.system() == "Linux":
        proc = Path(f"/proc/{pid}")
        fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
        stat = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        return {
            "rssBytes": int(fields["VmRSS"].split()[0]) * 1024,
            "cpuSecs": (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK"),
            "openFds": sum(1 for _ in (proc / "fd").iterdir()),
        }
    process = await asyncio.create_subprocess_exec(
        "ps", "-o", "rss=", "-o", "time=", "-p", str(pid), stdout=asyncio.subprocess.PIPE,
    )
    rss, cpu = (await process.communicate())[0].decode().split()
    elapsed = 0.0
    for field in cpu.split(":"):
        elapsed = elapsed * 60 + float(field)
    return {"rssBytes": int(rss) * 1024, "cpuSecs": elapsed}


async def open_connections(controller):
    async with asyncio.timeout(2):
        reader, writer = await asyncio.open_connection(HOST, controller)
        try:
            writer.write(b"GET /connections HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            await writer.drain()
            head = await reader.readuntil(b"\r\n\r\n")
            if b" 200 " not in head.split(b"\r\n", 1)[0]:
                raise RuntimeError("controller did not return connections")
            response = json.loads(await reader.read())
            return len(response["connections"] or [])
        finally:
            await close(writer)


async def submit(port, request_id, site_id):
    destination = (
        f"u{site_id}.s{site_id}.test" if site_id % 3 else f"login.s{site_id % 21}.test"
    )
    async with asyncio.timeout(2):
        reader, writer = await asyncio.open_connection(HOST, port)
        try:
            writer.write(
                f"GET http://{destination}/ HTTP/1.1\r\nHost: {destination}\r\n"
                f"X-Soak: {request_id}\r\nConnection: close\r\n\r\n".encode()
            )
            await writer.drain()
            head = await reader.readuntil(b"\r\n\r\n")
            if b"200 OK" not in head or await reader.read() != str(request_id).encode():
                raise ValueError("invalid reply")
        finally:
            await close(writer)


async def measure(binary, policy, output, extended):
    cycles, churn_cycles, interval = (60, 40, 0.04) if extended else (10, 10, 0.09)
    expected = cycles * PER_CYCLE
    receipts, exits, failures, health, samples = set(), {}, [], [], []
    duplicates = 0
    started = time.monotonic()

    async def proxy(name, reader, writer):
        nonlocal duplicates
        try:
            _, count = await reader.readexactly(2)
            await reader.readexactly(count)
            writer.write(bytes([5, 0]))
            await writer.drain()
            version, command, _, address_type = await reader.readexactly(4)
            if (version, command, address_type) != (5, 1, 3):
                return
            length = (await reader.readexactly(1))[0]
            destination = (await reader.readexactly(length)).decode()
            await reader.readexactly(2)
            if not destination.endswith(".test"):
                return
            if destination == HEALTH_SITE:
                await asyncio.sleep(0.001 if name == "A" else 0.03)
            writer.write(bytes([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]))
            await writer.drain()
            head = (await reader.readuntil(b"\r\n\r\n")).decode()
            if destination == HEALTH_SITE:
                health.append(time.monotonic() - started)
                writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            else:
                request_id = int(re.search(r"^X-Soak: (\d+)", head, re.M | re.I)[1])
                if request_id in receipts:
                    duplicates += 1
                receipts.add(request_id)
                exits[name] = exits.get(name, 0) + 1
                body = str(request_id).encode()
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                    .encode() + body
                )
            await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            await close(writer)

    async with contextlib.AsyncExitStack() as stack:
        peers = {}
        for name in "AB":
            server = await asyncio.start_server(
                lambda reader, writer, peer=name: proxy(peer, reader, writer), HOST, 0,
            )
            await stack.enter_async_context(server)
            peers[name] = server.sockets[0].getsockname()[1]

        folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="billow-soak-")))
        mixed, controller = spare_port(), spare_port()
        group, members = ("select", "[B]") if policy == "fixed" else (policy, "[A,B]")
        config = folder / "config.yaml"
        proxies = "".join(
            f"  - {{name: {name}, type: socks5, server: {HOST}, port: {port}}}\n"
            for name, port in peers.items()
        )
        config.write_text(
            f"mixed-port: {mixed}\nexternal-controller: {HOST}:{controller}\n"
            f"mode: rule\nproxies:\n{proxies}proxy-groups:\n"
            f"  - {{name: measured, type: {group}, proxies: {members}, "
            f"url: http://{HEALTH_SITE}/p, interval: 60, lazy: false}}\n"
            "rules:\n  - MATCH,measured\n"
        )
        kernel = await asyncio.create_subprocess_exec(
            binary, str(config), "--port", str(mixed), cwd=folder,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
        )

        async def sample(phase):
            files = [path for path in folder.rglob("*") if path.is_file() and path != config]
            size, rows = 0, 0
            for path in files:
                with contextlib.suppress(FileNotFoundError):
                    size += path.stat().st_size
                    if path.name == "history.json":
                        rows += len(json.loads(path.read_text())["rows"])
            samples.append({
                "phase": phase,
                "elapsed": round(time.monotonic() - started, 2),
                **await usage(kernel.pid),
                "openConnections": await open_connections(controller),
                "diskRows": rows,
                "stateBytes": size,
                "stateFiles": len(files),
            })

        try:
            await wait_for_port(mixed, kernel)
            await wait_for_port(controller, kernel)
            await sample("ready")
            await asyncio.sleep(IDLE_SECONDS)
            await sample("idle")
            for cycle in range(cycles):
                for request_id in range(cycle * PER_CYCLE, (cycle + 1) * PER_CYCLE):
                    site_id = request_id if cycle < churn_cycles else request_id % REPEAT_WINDOW
                    try:
                        await submit(mixed, request_id, site_id)
                    except (OSError, ValueError, asyncio.IncompleteReadError) as error:
                        failures.append([request_id, repr(error)])
                    await asyncio.sleep(interval)
                await sample("active")
                await asyncio.sleep(QUIET_SECONDS)
                await sample("quiet")
            await asyncio.sleep(IDLE_SECONDS)
            await sample("end")
        finally:
            if kernel.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    kernel.terminate()
            try:
                await asyncio.wait_for(kernel.wait(), 5)
            except TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    kernel.kill()
                await kernel.wait()
            output.write_text(json.dumps({
                "platform": platform.platform(),
                "policy": policy,
                "binarySha256": hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
                "fixtureSha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "workload": {
                    "cycles": cycles, "perCycle": PER_CYCLE, "interval": interval,
                    "expected": expected, "churnCycles": churn_cycles,
                    "repeatCycles": cycles - churn_cycles,
                    "churnUniqueDomains": churn_cycles * PER_CYCLE * 2 // 3,
                    "repeatWindowRequests": REPEAT_WINDOW if extended else 0,
                    "recurringSites": 7, "activePauseSecs": QUIET_SECONDS,
                    "initialFinalIdleSecs": IDLE_SECONDS,
                },
                "samples": samples, "failures": failures, "receipts": len(receipts),
                "duplicateIds": duplicates, "receiptsByExit": exits, "healthProbeTimes": health,
            }, indent=2))
    return not failures and duplicates == 0 and len(receipts) == expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("policy", choices=("smart", "url-test", "fixed"))
    parser.add_argument("output", type=Path)
    parser.add_argument("--extended", action="store_true", help="run 60 cycles including site churn and revisits")
    args = parser.parse_args()
    raise SystemExit(0 if asyncio.run(measure(args.binary, args.policy, args.output, args.extended)) else 1)
