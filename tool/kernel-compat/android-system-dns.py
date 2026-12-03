#!/usr/bin/env python3
"""Check that a live Billow VPN drops a cached system-DNS answer on a Wi-Fi handover.

Run on a disposable rooted ARM64 Android emulator with Billow connected, Wi-Fi
and mobile data enabled, Private DNS off and a profile with nameserver: [system].
Pass the guest port of dns.listen. Temporary DNS rules, Wi-Fi and Private DNS
settings are restored when the fixture exits.
The emulator must use the standard 10.0.2.3–10.0.2.6/fec0::3 DNS aliases and host loopback
alias 10.0.2.2. See evidence/2026-12-03-android-system-dns.json for the setup.
"""
import argparse
import contextlib
import json
import re
import shlex
import socket
import socketserver
import struct
import subprocess
import threading
import time
import uuid


def question(name, ident):
    labels = b''.join(bytes([len(label)]) + label.encode() for label in name.split('.'))
    return struct.pack('!6H', ident, 0x0100, 1, 0, 0, 0) + labels + b'\0\0\1\0\1'


class DnsPeer:
    def __init__(self, packet, validation_host, answer):
        self.question = packet[12:]
        self.validation = question(validation_host, 0)[12:]
        self.answer = answer
        self.receipts = 0

    def reply(self, raw):
        if len(raw) < 12:
            return b''
        # Resolver-generated requests can carry EDNS or randomize label case.
        offset = 12
        while offset < len(raw) and 0 < raw[offset] < 64:
            offset += raw[offset] + 1
        if offset + 5 > len(raw) or raw[offset] != 0:
            return b''
        asked = raw[12:offset + 5]
        matched = asked.lower() == self.question
        validation = asked.lower() == self.validation
        if matched:
            self.receipts += 1
        answer = self.answer if matched else '192.0.2.253'
        rr = (b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 300, 4)
              + socket.inet_aton(answer)) if matched or validation else b''
        header = struct.pack('!6H', int.from_bytes(raw[:2], 'big'),
                             0x8180 if rr else 0x8183, 1, int(bool(rr)), 0, 0)
        return header + asked + rr


class UdpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        raw, sock = self.request
        sock.sendto(self.server.peer.reply(raw), self.client_address)


class TcpHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        size = int.from_bytes(self.rfile.read(2), 'big')
        if size:
            reply = self.server.peer.reply(self.rfile.read(size))
            self.wfile.write(len(reply).to_bytes(2, 'big') + reply)


def ask(port, packet):
    with socket.create_connection(('127.0.0.1', port), timeout=2) as sock:
        sock.settimeout(9)
        sock.sendall(len(packet).to_bytes(2, 'big') + packet)
        with sock.makefile('rb') as reader:
            size = int.from_bytes(reader.read(2), 'big')
            reply = reader.read(size)
    if len(reply) < 12 or reply[:2] != packet[:2]:
        raise ValueError('unexpected DNS reply')
    rcode = reply[3] & 15
    if rcode:
        return f'RCODE {rcode}'
    if int.from_bytes(reply[6:8], 'big') != 1:
        raise ValueError('expected a single A answer')
    return socket.inet_ntoa(reply[-4:])


def private_dns_change(adb, port, packet, peer, validation_host):
    if adb('shell', 'settings', 'get', 'global', 'private_dns_mode') != 'off':
        raise RuntimeError('Start with Private DNS explicitly off on the test emulator.')
    previous_host = adb('shell', 'settings', 'get', 'global', 'private_dns_specifier')
    before = peer.receipts
    try:
        adb('shell', 'settings', 'put', 'global', 'private_dns_specifier', validation_host)
        adb('shell', 'settings', 'put', 'global', 'private_dns_mode', 'hostname')
        deadline = time.monotonic() + 25
        strict = None
        while time.monotonic() < deadline:
            strict = ask(port, packet)
            if strict == 'RCODE 2':
                break
            time.sleep(0.5)
        extra = peer.receipts - before
    finally:
        peer.answer = '192.0.2.83'
        adb('shell', 'settings', 'put', 'global', 'private_dns_mode', 'off')
        if previous_host == 'null':
            adb('shell', 'settings', 'delete', 'global', 'private_dns_specifier')
        else:
            adb('shell', 'settings', 'put', 'global', 'private_dns_specifier', shlex.quote(previous_host))
    deadline = time.monotonic() + 25
    recovered = None
    while time.monotonic() < deadline:
        recovered = ask(port, packet)
        if recovered == peer.answer:
            break
        time.sleep(0.5)
    return dict(strict=strict, extraPlaintextQueries=extra, recovered=recovered)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--serial', required=True)
    parser.add_argument('--adb', default='adb')
    parser.add_argument('--dns-port', type=int, required=True)
    parser.add_argument('--wifi-interface', default='wlan0')
    parser.add_argument('--mobile-interface', default='radio0')
    parser.add_argument('--private-dns', action='store_true',
                        help='switch Private DNS off → unreachable strict → off on Wi-Fi')
    args = parser.parse_args()

    def adb(*command):
        return subprocess.check_output([args.adb, '-s', args.serial, *command],
                                       text=True, timeout=12).strip()

    if adb('shell', 'getprop', 'ro.kernel.qemu') != '1' or adb('shell', 'id', '-u') != '0':
        raise RuntimeError('This fixture needs a disposable emulator running adb root.')
    for iface in [args.wifi_interface, args.mobile_interface]:
        if not re.fullmatch(r'[\w.-]+', iface):
            raise ValueError('invalid guest interface')
    if adb('shell', 'settings', 'get', 'global', 'wifi_on') != '1':
        raise RuntimeError('Enable emulator Wi-Fi before measuring the handover.')
    pid = adb('shell', 'pidof', 'libbillow_kernel.so')
    name = 'roam-' + uuid.uuid4().hex[:12] + '.billow.test'
    packet = question(name, 0xBD51)
    validation_host = 'dot-' + uuid.uuid4().hex[:12] + '.billow.test'
    with contextlib.ExitStack() as cleanup:
        peers = []
        for iface, answer in [(args.wifi_interface, '192.0.2.81'), (args.mobile_interface, '192.0.2.82')]:
            peer = DnsPeer(packet, validation_host, answer)
            peers.append(peer)
            for proto, server, handler in [('udp', socketserver.UDPServer, UdpHandler),
                                           ('tcp', socketserver.TCPServer, TcpHandler)]:
                listener = cleanup.enter_context(server(('127.0.0.1', 0), handler))
                listener.peer = peer
                threading.Thread(target=listener.serve_forever, daemon=True).start()
                cleanup.callback(listener.shutdown)
                for last_octet in range(3, 7):
                    rule = ['OUTPUT', '-o', iface, '-d', f'10.0.2.{last_octet}', '-p', proto,
                            '--dport', '53', '-j', 'DNAT', '--to-destination',
                            f'10.0.2.2:{listener.server_address[1]}']
                    adb('shell', 'iptables', '-w', '5', '-t', 'nat', '-I', *rule)
                    cleanup.callback(adb, 'shell', 'iptables', '-w', '5', '-t', 'nat', '-D', *rule)
        # Android may try the IPv6 emulator alias first. An immediate rejection
        # lets the platform exercise its own fallback to its configured IPv4 alias.
        for proto in ['udp', 'tcp']:
            rule = ['OUTPUT', '-d', 'fec0::3', '-p', proto, '--dport', '53', '-j', 'REJECT']
            adb('shell', 'ip6tables', '-w', '5', '-I', *rule)
            cleanup.callback(adb, 'shell', 'ip6tables', '-w', '5', '-D', *rule)

        port = int(adb('forward', 'tcp:0', f'tcp:{args.dns_port}'))
        cleanup.callback(adb, 'forward', '--remove', f'tcp:{port}')
        # Let any initial registration or preceding Wi-Fi reconnect debounce
        # finish before warming a record that must survive until this test acts.
        time.sleep(3)
        first = ask(port, packet)
        assert first == peers[0].answer and peers[0].receipts > 0, ('Wi-Fi baseline', first)
        wifi_receipts = peers[0].receipts
        assert ask(port, packet) == first and peers[0].receipts == wifi_receipts, 'cache was not warm'

        if args.private_dns:
            result = private_dns_change(adb, port, packet, peers[0], validation_host)
            result.update(name=name, first=first, pidBefore=pid,
                          pidAfter=adb('shell', 'pidof', 'libbillow_kernel.so'))
            print(json.dumps(result))
            assert result['strict'] == 'RCODE 2' and result['extraPlaintextQueries'] == 0
            assert result['recovered'] == peers[0].answer and result['pidAfter'] == pid
            return

        started = time.monotonic()
        cleanup.callback(adb, 'shell', 'svc', 'wifi', 'enable')
        adb('shell', 'svc', 'wifi', 'disable')
        observed = []
        while time.monotonic() - started < 25:
            try:
                answer = ask(port, packet)
            except (OSError, EOFError):
                answer = None
            observed.append(answer)
            if answer == peers[1].answer:
                break
            time.sleep(0.5)
        result = dict(name=name, first=first, observed=observed,
                      elapsedSeconds=round(time.monotonic() - started, 3),
                      wifiReceipts=peers[0].receipts, mobileReceipts=peers[1].receipts,
                      pidBefore=pid, pidAfter=adb('shell', 'pidof', 'libbillow_kernel.so'))
        print(json.dumps(result))
        assert observed[-1] == peers[1].answer and peers[1].receipts > 0
        assert result['pidBefore'] == result['pidAfter'], 'the kernel restarted'


if __name__ == '__main__':
    main()
