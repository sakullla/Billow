// Package mihomoios embeds the pinned MetaCubeX/mihomo v1.19.34 build
// (commit 0455d0d28c4526937380505153e65a843d8612e8, build tags with_gvisor,cmfa)
// as an iOS Go archive and drives it from the Billow Mihomo Packet Tunnel
// extension.
//
// NetworkExtension owns the IP interface. The Swift pump lends bare IP
// packets to GoMihomoReadIPPacket. The sing-tun gVisor stack attaches to
// gVisorTun.NewEndpoint and dispatches TCP/UDP/DNS through Mihomo's listener
// handlers. Replies return through the same instance's write callback.
package main

/*
#include <stdint.h>
#include <stdlib.h>

__attribute__((unused)) static int64_t billowMihomoCallWrite(uintptr_t fn, void *ctx, void *packet, uint32_t length) {
	return ((int64_t (*)(void *, void *, uint32_t))fn)(ctx, packet, length);
}

typedef int64_t (*billow_batch_write)(void *, const void *const *, const uint32_t *, uint32_t);

__attribute__((unused)) static int64_t billowMihomoCallBatch(uintptr_t fn, void *ctx, void **packets, uint32_t *lengths, uint32_t count) {
    return ((billow_batch_write)fn)(ctx, (const void *const *)packets, lengths, count);
}

__attribute__((unused)) static int64_t billowMihomoCallSingleBatch(uintptr_t fn, void *ctx, void *packet, uint32_t length) {
    const void *packets[] = {packet};
    return ((billow_batch_write)fn)(ctx, packets, &length, 1);
}

__attribute__((unused)) static int64_t billowMihomoCallCheck(uintptr_t fn, void *ctx) {
	return ((int64_t (*)(void *))fn)(ctx);
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/metacubex/gvisor/pkg/buffer"
	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/header"
	"github.com/metacubex/gvisor/pkg/tcpip/network/ipv4"
	"github.com/metacubex/gvisor/pkg/tcpip/network/ipv6"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/resolver"
	Cst "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/listener/sing"
	"github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
	singtun "github.com/metacubex/sing-tun"
)

// version is the mihomo release injected with -ldflags at link time.
var version = "devel"

const (
	mtu          = 9000
	tunName      = "utun-billow"
	inet4Address = "198.18.0.1/16"
	inet6Address = "fdfe:dcba:9876::1/126"
)

type instance struct {
	stack            singtun.Stack
	gTun             *gVisorTun
	closed           chan struct{}
	portMu           sync.RWMutex
	writeCB, checkCB C.uintptr_t
	batchWrites      bool
	ctx              unsafe.Pointer
}

func (in *instance) close() error {
	// Wait for any Swift callback that still borrows the provider.
	in.portMu.Lock()
	in.writeCB, in.checkCB, in.ctx = 0, 0, nil
	in.portMu.Unlock()
	close(in.closed)
	resolver.RemoveSystemDnsBlacklist(netip.MustParsePrefix(inet4Address).Addr().String())
	if in.stack != nil {
		return in.stack.Close()
	}
	return nil
}

func (in *instance) start() error {
	in.gTun = &gVisorTun{in: in}
	options := singtun.Options{
		Name: tunName, MTU: mtu,
		Inet4Address: []netip.Prefix{netip.MustParsePrefix(inet4Address)},
		Inet6Address: []netip.Prefix{netip.MustParsePrefix(inet6Address)},
	}
	base, err := sing.NewListenerHandler(sing.ListenerConfig{
		Tunnel:    tunnel.Tunnel,
		Type:      Cst.TUN,
		Additions: []inbound.Addition{inbound.WithInName("DEFAULT-TUN"), inbound.WithSpecialRules("")},
	})
	if err != nil {
		return err
	}
	handler := &sing_tun.ListenerHandler{
		ListenerHandler: base,
		DnsAddrPorts:    []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:53")},
		Inet4Address:    options.Inet4Address,
		Inet6Address:    options.Inet6Address,
	}
	in.stack, err = singtun.NewStack("gvisor", singtun.StackOptions{
		Context: context.Background(),
		Tun:     in.gTun, TunOptions: options,
		UDPTimeout: sing.UDPTimeout, ICMPTimeout: sing.ICMPTimeout,
		Handler: handler, Logger: log.SingLogger, InterfaceFinder: sing_tun.DefaultInterfaceFinder,
	})
	if err != nil {
		return err
	}
	return in.stack.Start()
}

func loadConfig() error {
	path := Cst.Path.Config()
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	cfg, err := executor.ParseWithBytes(data)
	if err != nil {
		return fmt.Errorf("parse config: %w", err)
	}
	// NetworkExtension has already supplied the device. A YAML tun.enable
	// setting must not open a second OS TUN.
	cfg.General.Tun.Enable = false
	executor.ApplyConfig(cfg, true)
	return nil
}

func fail(errOut **C.char, format string, args ...any) C.int {
	if errOut != nil {
		*errOut = C.CString(fmt.Sprintf(format, args...))
		return -1
	}
	return -3
}

var (
	currentMu sync.Mutex
	current   *instance
)

func getCurrent() *instance {
	currentMu.Lock()
	defer currentMu.Unlock()
	return current
}

// GoMihomoStart installs the Swift packet port (ctx is the opaque
// NEPacketTunnelProvider pointer), loads config.yaml from home (geo, rule and
// mmdb assets are installed by the host beforehand) and starts the gVisor
// stack. Returns 0 on success; otherwise *errOut holds a malloc'd message the
// caller must free.
//
//export GoMihomoStart
func GoMihomoStart(home *C.char, writeCB C.uintptr_t, checkNetworkCB C.uintptr_t, userCtx unsafe.Pointer, errOut **C.char) C.int {
	return start(home, writeCB, checkNetworkCB, userCtx, errOut, false)
}

//export GoMihomoStartBatch
func GoMihomoStartBatch(home *C.char, writeCB C.uintptr_t, checkNetworkCB C.uintptr_t, userCtx unsafe.Pointer, errOut **C.char) C.int {
	return start(home, writeCB, checkNetworkCB, userCtx, errOut, true)
}

func start(home *C.char, writeCB, checkNetworkCB C.uintptr_t, userCtx unsafe.Pointer, errOut **C.char, batchWrites bool) (rc C.int) {
	currentMu.Lock()
	defer currentMu.Unlock()
	defer func() {
		if r := recover(); r != nil {
			if current != nil {
				current.close()
				current = nil
			}
			rc = fail(errOut, "mihomo: panic: %v", r)
		}
	}()
	if current != nil {
		current.close()
		current = nil
	}
	if home == nil {
		return fail(errOut, "mihomo: empty home directory")
	}
	dir := C.GoString(home)
	if dir == "" {
		return fail(errOut, "mihomo: empty home directory")
	}
	if writeCB == 0 {
		return fail(errOut, "mihomo: missing write callback")
	}
	Cst.SetHomeDir(dir)
	Cst.SetConfig(filepath.Join(dir, "config.yaml"))
	if err := loadConfig(); err != nil {
		return fail(errOut, "mihomo: %v", err)
	}
	current = &instance{closed: make(chan struct{}), ctx: userCtx, writeCB: writeCB, checkCB: checkNetworkCB, batchWrites: batchWrites}
	if err := current.start(); err != nil {
		current.close()
		current = nil
		executor.Shutdown()
		return fail(errOut, "mihomo: start packetFlow stack: %v", err)
	}
	resolver.AddSystemDnsBlacklist(netip.MustParsePrefix(inet4Address).Addr().String())
	log.Infoln("[iOS] mihomo %s embedded, home=%s tun=packetFlow", version, dir)
	return 0
}

// GoMihomoVersion writes the embedded mihomo version into buf as a C string.
//
//export GoMihomoVersion
func GoMihomoVersion(buf *C.char, size C.int) C.int {
	if buf == nil || size <= 0 {
		return 0
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(buf)), int(size))
	n := copy(dst[:size-1], version)
	dst[n] = 0
	return C.int(n)
}

// GoMihomoReload re-parses config.yaml while keeping the stack (routes, TUN
// addresses and hijack rules stay in place); a failing parse keeps the old
// configuration.
//
//export GoMihomoReload
func GoMihomoReload(errOut **C.char) (rc C.int) {
	currentMu.Lock()
	defer currentMu.Unlock()
	defer func() {
		if r := recover(); r != nil {
			rc = fail(errOut, "mihomo: panic: %v", r)
		}
	}()
	if current == nil {
		return fail(errOut, "mihomo: not running")
	}
	if err := loadConfig(); err != nil {
		return fail(errOut, "mihomo: %v", err)
	}
	return 0
}

// GoMihomoNetworkChanged lets the extension report a path change. The engine
// answers 0 when the gVisor stack still routes (mihomo dials every proxy
// through the system default interface, which iOS re-selects after a Wi-Fi /
// cellular switch) and non-zero when the extension must restart the tunnel.
//
//export GoMihomoNetworkChanged
func GoMihomoNetworkChanged() C.int {
	in := getCurrent()
	if in == nil {
		return 1
	}
	// The device remains established. Fresh flows and DNS queries must use
	// the new uplink, while the device keeps its existing Fake-IP mappings.
	iface.FlushCache()
	resolver.ResetConnection()
	resolver.ClearCache()
	statistic.DefaultManager.Range(func(conn statistic.Tracker) bool {
		_ = conn.Close()
		return true
	})
	in.portMu.RLock()
	defer in.portMu.RUnlock()
	if in.writeCB == 0 {
		return 1
	}
	if in.checkCB == 0 {
		return 0
	}
	return C.int(C.billowMihomoCallCheck(in.checkCB, in.ctx))
}

// GoMihomoShutdown stops the stack and shuts down the embedded executor.
//
//export GoMihomoShutdown
func GoMihomoShutdown() {
	currentMu.Lock()
	defer currentMu.Unlock()
	in := current
	current = nil
	if in != nil {
		if err := in.close(); err != nil {
			log.Warnln("[iOS] close mihomo tun: %v", err)
		}
	}
	executor.Shutdown()
}

// GoMihomoReadPacket decodes one IP packet from Swift's packed
// [4-byte big-endian length][IP packet] record, injects it into the gVisor
// stack and returns the packet length, 0 when the record is malformed, or -1
// when no engine runs. Swift owns the readPackets pump; Go never holds
// NEPacketTunnelFlow structs.
//
//export GoMihomoReadPacket
func GoMihomoReadPacket(record unsafe.Pointer, size C.uint32_t) C.int {
	in := getCurrent()
	if in == nil {
		return -1
	}
	buf := unsafe.Slice((*byte)(record), int(size))
	if len(buf) < 4 {
		return 0
	}
	n := int(buf[0])<<24 | int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
	if n < 20 || 4+n > len(buf) {
		return 0
	}
	if err := in.gTun.deliver(buf[4 : 4+n]); err != nil {
		log.Debugln("[iOS] drop inbound packet: %v", err)
		return 0
	}
	return C.int(n)
}

// GoMihomoReadIPPacket borrows one bare packet from NetworkExtension.
// deliver copies the bytes into a gVisor-owned view before returning.
//
//export GoMihomoReadIPPacket
func GoMihomoReadIPPacket(packet unsafe.Pointer, size C.uint32_t) C.int {
	in := getCurrent()
	if in == nil {
		return -1
	}
	if packet == nil || size < 20 {
		return 0
	}
	if err := in.gTun.deliver(unsafe.Slice((*byte)(packet), int(size))); err != nil {
		log.Debugln("[iOS] drop inbound packet: %v", err)
		return 0
	}
	return C.int(size)
}

// GoMihomoWritePackets is called for every egress packet produced by the
// stack; returns 0 on success.
//
//export GoMihomoWritePackets
func GoMihomoWritePackets(packet unsafe.Pointer, length C.uint32_t) C.int {
	if length == 0 {
		return 0
	}
	in := getCurrent()
	if in == nil {
		return -1
	}
	return C.int(in.writePacket(packet, uint32(length)))
}

func (in *instance) writePacket(packet unsafe.Pointer, length uint32) int {
	in.portMu.RLock()
	defer in.portMu.RUnlock()
	if in.writeCB == 0 {
		return -1
	}
	if in.batchWrites {
		return int(C.billowMihomoCallSingleBatch(in.writeCB, in.ctx, packet, C.uint32_t(length)))
	}
	if C.billowMihomoCallWrite(in.writeCB, in.ctx, packet, C.uint32_t(length)) != 0 {
		return -1
	}
	return 0
}

// loopback carries TCP/UDP from a network the packet tunnel does not carry
// (T7 Rust data plane on its own tun). Accepted connections and packets enter
// the same mihomo tunnel as packetFlow traffic, so DNS hijack and rules are
// shared; connections are selected statistically by fraction.
var loopback = struct {
	mu       sync.Mutex
	listener net.Listener
	udp      *net.UDPConn
	addr     string
	fraction float64
	seq      atomic.Uint64
}{fraction: 1}

// GoMihomoLoopbackStart listens on addr ("host:port", port 0 picks one) for a
// fraction (0..1) of new connections and packets. An empty addr does nothing.
// Returns the bound port or -1.
//
//export GoMihomoLoopbackStart
func GoMihomoLoopbackStart(addr *C.char, fraction C.double) C.int {
	bind := C.GoString(addr)
	loopback.mu.Lock()
	if loopback.listener != nil {
		loopback.mu.Unlock()
		return -1
	}
	if bind == "" {
		loopback.mu.Unlock()
		return 0
	}
	ln, err := net.Listen("tcp", bind)
	if err != nil {
		loopback.mu.Unlock()
		log.Warnln("[iOS] loopback tcp listen %s: %v", bind, err)
		return -1
	}
	ua, err := net.ResolveUDPAddr("udp", ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		loopback.mu.Unlock()
		return -1
	}
	pc, err := net.ListenUDP("udp", ua)
	if err != nil {
		_ = ln.Close()
		loopback.mu.Unlock()
		log.Warnln("[iOS] loopback udp listen: %v", err)
		return -1
	}
	loopback.listener, loopback.udp = ln, pc
	loopback.addr = ln.Addr().String()
	loopback.fraction = float64(fraction)
	bound := C.int(ln.Addr().(*net.TCPAddr).Port)
	loopback.mu.Unlock()
	go acceptLoop(ln)
	go serveLoopUDP(pc)
	log.Infoln("[iOS] loopback listening on %s", ln.Addr())
	return bound
}

// GoMihomoLoopbackStop closes the loopback listeners; open connections finish.
//
//export GoMihomoLoopbackStop
func GoMihomoLoopbackStop() {
	loopback.mu.Lock()
	ln, pc := loopback.listener, loopback.udp
	loopback.listener, loopback.udp, loopback.addr = nil, nil, ""
	loopback.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	if pc != nil {
		_ = pc.Close()
	}
}

func loopbackSelected() bool {
	loopback.mu.Lock()
	f := loopback.fraction
	loopback.mu.Unlock()
	return f >= 1 || float64(loopback.seq.Add(1)%1000) < f*1000
}

func acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		if !loopbackSelected() {
			_ = conn.Close()
			continue
		}
		go handleLoopConn(conn)
	}
}

// handleLoopConn forwards a loopback TCP connection into the tunnel with the
// original peer address as inbound source so rules see it.
func handleLoopConn(conn net.Conn) {
	tunnel.Tunnel.HandleTCPConn(inbound.NewSocket(socks5.ParseAddr(conn.RemoteAddr().String()), conn, Cst.TUN))
}

func serveLoopUDP(pc *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, src, err := pc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if !loopbackSelected() {
			continue
		}
		local := *pc.LocalAddr().(*net.UDPAddr)
		localIP, _ := netip.AddrFromSlice(local.IP)
		srcIP, _ := netip.AddrFromSlice(src.IP)
		tunnel.Tunnel.HandleUDPPacket(loopUDPPacket{
			payload: append([]byte(nil), buf[:n]...),
			src:     *src,
			local:   local,
			pc:      pc,
		}, &Cst.Metadata{
			NetWork: Cst.UDP,
			Type:    Cst.TUN,
			SrcIP:   srcIP.Unmap(),
			SrcPort: uint16(src.Port),
			DstIP:   localIP.Unmap(),
			DstPort: uint16(local.Port),
		})
	}
}

// loopUDPPacket implements Cst.PacketAdapter for loopback datagrams; WriteBack
// sends the reply from the loopback socket to the original peer.
type loopUDPPacket struct {
	payload []byte
	src     net.UDPAddr
	local   net.UDPAddr
	pc      *net.UDPConn
}

func (p loopUDPPacket) Data() []byte { return p.payload }

func (p loopUDPPacket) WriteBack(b []byte, addr net.Addr) (int, error) {
	dst := net.Addr(&p.src)
	if addr != nil {
		dst = addr
	}
	return p.pc.WriteToUDP(b, dst.(*net.UDPAddr))
}

func (p loopUDPPacket) Drop() {}

func (p loopUDPPacket) LocalAddr() net.Addr { return &p.local }

func (p loopUDPPacket) Metadata() *Cst.Metadata {
	srcIP, _ := netip.AddrFromSlice(p.src.IP)
	localIP, _ := netip.AddrFromSlice(p.local.IP)
	return &Cst.Metadata{
		NetWork: Cst.UDP,
		Type:    Cst.TUN,
		SrcIP:   srcIP.Unmap(),
		SrcPort: uint16(p.src.Port),
		DstIP:   localIP.Unmap(),
		DstPort: uint16(p.local.Port),
	}
}

func (p loopUDPPacket) Key() string {
	ip, _ := netip.AddrFromSlice(p.src.IP)
	return netip.AddrPortFrom(ip.Unmap(), uint16(p.src.Port)).String()
}

var _ Cst.PacketAdapter = loopUDPPacket{}

// gVisorTun implements singtun.GVisorTun on the Swift packet port.
type gVisorTun struct {
	in *instance

	mu   sync.RWMutex
	disp stack.NetworkDispatcher
}

func (t *gVisorTun) Read([]byte) (int, error) {
	// Egress goes through the endpoint, not io.Reader. Block until shutdown so
	// any stack goroutine that calls Read does not spin.
	<-t.in.closed
	return 0, errors.New("mihomo: gVisorTun closed")
}

func (t *gVisorTun) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if t.in.writePacket(unsafe.Pointer(&p[0]), uint32(len(p))) != 0 {
		return 0, errors.New("packetFlow.writePackets failed")
	}
	return len(p), nil
}

func (t *gVisorTun) Close() error {
	t.mu.Lock()
	t.disp = nil
	t.mu.Unlock()
	return nil
}

func (t *gVisorTun) deliver(packet []byte) error {
	t.mu.RLock()
	defer t.mu.RUnlock()
	d := t.disp
	if d == nil {
		return errors.New("stack not attached")
	}
	if len(packet) < 20 {
		return errors.New("short packet")
	}
	var proto tcpip.NetworkProtocolNumber
	switch packet[0] >> 4 {
	case 4:
		proto = ipv4.ProtocolNumber
	case 6:
		proto = ipv6.ProtocolNumber
	default:
		return errors.New("not an IP packet")
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(packet),
	})
	d.DeliverNetworkPacket(proto, pkt)
	pkt.DecRef()
	return nil
}

func (t *gVisorTun) WritePacket(pkt *stack.PacketBuffer) (int, error) {
	view := pkt.ToView()
	defer view.Release()
	data := view.AsSlice()
	if len(data) == 0 {
		return 0, nil
	}
	if t.in.writePacket(unsafe.Pointer(&data[0]), uint32(len(data))) != 0 {
		return 0, errors.New("packetFlow.writePackets failed")
	}
	return len(data), nil
}

func (t *gVisorTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	return &packetEndpoint{tun: t}, stack.NICOptions{}, nil
}

// packetEndpoint is a headerless gVisor LinkEndpoint bridged to packetFlow.
type packetEndpoint struct {
	tun  *gVisorTun
	mu   sync.RWMutex
	disp stack.NetworkDispatcher
	mtu  uint32
}

func (e *packetEndpoint) Attach(d stack.NetworkDispatcher) {
	e.mu.Lock()
	e.disp = d
	e.mu.Unlock()
	e.tun.mu.Lock()
	e.tun.disp = d
	e.tun.mu.Unlock()
}

func (e *packetEndpoint) IsAttached() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.disp != nil
}

func (e *packetEndpoint) MTU() uint32 {
	if e.mtu == 0 {
		return mtu
	}
	return e.mtu
}

func (e *packetEndpoint) SetMTU(m uint32) { e.mtu = m }

func (e *packetEndpoint) MaxHeaderLength() uint16 { return 0 }

func (e *packetEndpoint) LinkAddress() tcpip.LinkAddress { return "" }

func (e *packetEndpoint) SetLinkAddress(tcpip.LinkAddress) {}

func (e *packetEndpoint) Capabilities() stack.LinkEndpointCapabilities { return 0 }

func (e *packetEndpoint) SetOnCloseAction(func()) {}

func (e *packetEndpoint) Wait() {}

func (e *packetEndpoint) Close() {
	e.mu.Lock()
	e.disp = nil
	e.mu.Unlock()
	e.tun.mu.Lock()
	e.tun.disp = nil
	e.tun.mu.Unlock()
}

func (e *packetEndpoint) ARPHardwareType() header.ARPHardwareType { return header.ARPHardwareNone }

// AddHeader/ParseHeader: headerless endpoint, the IP header stays in the buffer.
func (e *packetEndpoint) AddHeader(*stack.PacketBuffer) {}

func (e *packetEndpoint) ParseHeader(*stack.PacketBuffer) bool { return true }

func (e *packetEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	packets := pkts.AsSlice()
	if len(packets) == 1 || !e.tun.in.batchWrites {
		for i, pkt := range packets {
			if _, err := e.tun.WritePacket(pkt); err != nil {
				return i, &tcpip.ErrClosedForSend{}
			}
		}
		return len(packets), nil
	}
	const batchSize = 32
	for offset := 0; offset < len(packets); offset += batchSize {
		batch := packets[offset:min(offset+batchSize, len(packets))]
		if !e.tun.in.writeBatch(batch) {
			return offset, &tcpip.ErrClosedForSend{}
		}
	}
	return len(packets), nil
}

// Hold gVisor views and explicitly pin the Go byte arrays referenced by the
// descriptor array until Swift returns. No Go pointers escape the C call.
func (in *instance) writeBatch(packets []*stack.PacketBuffer) bool {
	var pinned runtime.Pinner
	defer pinned.Unpin()
	pointers := make([]unsafe.Pointer, 0, len(packets))
	lengths := make([]C.uint32_t, 0, len(packets))
	for _, pkt := range packets {
		view := pkt.ToView()
		defer view.Release()
		data := view.AsSlice()
		if len(data) == 0 {
			continue
		}
		pinned.Pin(&data[0])
		pointers = append(pointers, unsafe.Pointer(&data[0]))
		lengths = append(lengths, C.uint32_t(len(data)))
	}
	if len(pointers) == 0 {
		return true
	}
	in.portMu.RLock()
	defer in.portMu.RUnlock()
	return in.writeCB != 0 && C.billowMihomoCallBatch(
		in.writeCB, in.ctx, &pointers[0], &lengths[0], C.uint32_t(len(pointers))) == 0
}

var (
	_ singtun.Tun        = (*gVisorTun)(nil)
	_ singtun.GVisorTun  = (*gVisorTun)(nil)
	_ stack.LinkEndpoint = (*packetEndpoint)(nil)
)

// main exists only because -buildmode=c-archive requires a main package;
// the extension calls the //export functions instead.
func main() {}
