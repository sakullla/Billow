// Test-only map server, STUN responder and relay to the independent wireguard-go echo device.
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/tailscale/disco"
	tskey "github.com/metacubex/tailscale/types/key"
)

type testNetwork struct {
	mode              string
	backend           string
	maps              int
	port              chan int
	stunReady         chan int
	derpPort          int
	stunPort          int
	stunHits          int
	mu                sync.Mutex
	client, peer      string
	pending, link     string
	checked           bool
	endpoint          *net.UDPAddr
	discoSecret       tskey.DiscoPrivate
	clientDisco       tskey.DiscoPublic
	lanConn           *net.UDPConn
	reportedEndpoints []string
	wgCancel          context.CancelFunc
}

func stunServer(listen string, network *testNetwork) {
	addr, err := net.ResolveUDPAddr("udp4", listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "stun resolve:", err)
		os.Exit(1)
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "stun listen:", err)
		os.Exit(1)
	}
	defer conn.Close()
	network.stunReady <- conn.LocalAddr().(*net.UDPAddr).Port
	buf := make([]byte, 1024)
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 20 || binary.BigEndian.Uint16(buf[0:2]) != 0x0001 || binary.BigEndian.Uint32(buf[4:8]) != 0x2112a442 {
			continue
		}
		ip4 := from.IP.To4()
		if ip4 == nil {
			continue
		}
		resp := make([]byte, 32)
		binary.BigEndian.PutUint16(resp[0:2], 0x0101)
		binary.BigEndian.PutUint16(resp[2:4], 12)
		binary.BigEndian.PutUint32(resp[4:8], 0x2112a442)
		copy(resp[8:20], buf[8:20])
		// XOR-MAPPED-ADDRESS (0x0020)
		binary.BigEndian.PutUint16(resp[20:22], 0x0020)
		binary.BigEndian.PutUint16(resp[22:24], 8)
		resp[24] = 0
		resp[25] = 0x01
		binary.BigEndian.PutUint16(resp[26:28], uint16(from.Port)^0x2112)
		resp[28] = ip4[0] ^ 0x21
		resp[29] = ip4[1] ^ 0x12
		resp[30] = ip4[2] ^ 0xa4
		resp[31] = ip4[3] ^ 0x42
		network.mu.Lock()
		network.stunHits++
		network.mu.Unlock()
		_, _ = conn.WriteToUDP(resp, from)
	}
}

func (n *testNetwork) register(key string, replace bool) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.client != "" && !replace {
		return false
	}
	if n.wgCancel != nil {
		n.wgCancel()
		n.wgCancel = nil
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(key, "nodekey:"))
	if err != nil || len(raw) != 32 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	cmd := exec.CommandContext(ctx, os.Getenv("KC_WIREGUARD_PEER_BIN"), "-client-key", base64.StdEncoding.EncodeToString(raw))
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(), "KC_WG_EXIT_ON_EOF=1")
	pipe, _ := cmd.StdinPipe()
	go func() { <-ctx.Done(); pipe.Close() }()
	if cmd.Start() != nil {
		cancel()
		return false
	}
	go func() { cmd.Wait(); cancel() }()
	var port int
	var encoded string
	if _, err = fmt.Fscanf(bufio.NewReader(stdout), "READY %d %s", &port, &encoded); err != nil {
		cancel()
		return false
	}
	peer, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		cancel()
		return false
	}
	n.wgCancel = cancel
	n.endpoint = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	n.client = key
	n.peer = hex.EncodeToString(peer)
	return true
}

func (n *testNetwork) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeKey, Followup string
		DiscoKey          tskey.DiscoPublic
		Endpoints         []string
		Hostinfo          struct{ BackendLogID string }
		Auth              struct{ AuthKey string }
		Stream, OmitPeers bool
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		w.WriteHeader(400)
		return
	}
	n.mu.Lock()
	backend := req.Hostinfo.BackendLogID
	relogin := req.Auth.AuthKey == "tskey-relogin"
	if relogin {
		n.backend = backend
	} else if n.backend == "" && req.Auth.AuthKey != "tskey-invalid" {
		n.backend = backend
	}
	valid := len(backend) == 64 && (n.backend == "" || backend == n.backend)
	n.mu.Unlock()
	if !valid {
		w.WriteHeader(400)
		return
	}
	if r.URL.Path == "/machine/register" {
		n.mu.Lock()
		saved := n.client
		approved := false
		if saved == "" && req.Auth.AuthKey == "" {
			if n.pending == "" && req.Followup == "" {
				n.pending = req.NodeKey
				fmt.Fprintf(w, `{"AuthURL":%q}`, n.link)
				n.mu.Unlock()
				return
			}
			if req.NodeKey == n.pending && req.Followup == n.link {
				if !n.checked {
					n.checked = true
					fmt.Fprintf(w, `{"AuthURL":%q}`, n.link)
					n.mu.Unlock()
					return
				}
				approved = true
			}
		}
		n.mu.Unlock()
		ok := false
		if relogin {
			ok = n.register(req.NodeKey, true)
		} else if saved != "" {
			ok = req.Auth.AuthKey == "" && saved == req.NodeKey
		} else {
			ok = (approved || req.Auth.AuthKey == "tskey-test") && n.register(req.NodeKey, false)
		}
		fmt.Fprintf(w, `{"MachineAuthorized":%t}`, ok)
		return
	}
	n.mu.Lock()
	client, peer := n.client, n.peer
	n.mu.Unlock()
	if r.URL.Path != "/machine/map" || req.NodeKey != client || client == "" {
		w.WriteHeader(403)
		return
	}
	if req.OmitPeers {
		if len(req.Endpoints) > 0 {
			n.mu.Lock()
			n.reportedEndpoints = append([]string(nil), req.Endpoints...)
			n.mu.Unlock()
		}
		w.WriteHeader(200)
		return
	}
	if !req.Stream {
		w.WriteHeader(400)
		return
	}
	n.mu.Lock()
	n.maps++
	epoch := n.maps
	n.mu.Unlock()
	var extra string
	if n.mode != "tailnet" {
		lan, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil || req.DiscoKey.IsZero() {
			w.WriteHeader(400)
			return
		}
		defer lan.Close()
		secret := tskey.NewDisco()
		n.mu.Lock()
		n.discoSecret = secret
		n.clientDisco = req.DiscoKey
		n.lanConn = lan
		n.mu.Unlock()
		if n.mode == "tailnet-p2p" {
			// Omit initial Endpoints so the peer's UDP address must be learned via DERP CallMeMaybe.
			extra = fmt.Sprintf(`"DiscoKey":%q,"AllowedIPs":["100.64.0.1/32","10.99.0.0/24","0.0.0.0/0"],`, secret.Public().String())
		} else if n.mode == "tailnet-p2p-blocked" {
			extra = fmt.Sprintf(`"DiscoKey":%q,"Endpoints":[%q],"AllowedIPs":["100.64.0.1/32","10.99.0.0/24","0.0.0.0/0"],`, secret.Public().String(), lan.LocalAddr().String())
		} else {
			extra = fmt.Sprintf(`"DiscoKey":%q,"Endpoints":[%q],`, secret.Public().String(), lan.LocalAddr().String())
		}
		go n.direct(lan, secret, req.DiscoKey)
	}
	stunField := ""
	if n.stunPort > 0 {
		stunField = fmt.Sprintf(`,"STUNPort":%d`, n.stunPort)
	}
	msg := fmt.Sprintf(
		`{"Domain":"net.ts.net","DNSConfig":{"ExtraRecords":[{"Name":"map%d.net.ts.net","Value":"100.64.0.1"}]},"Node":{"Key":"%s","Name":"billow.net.ts.net.","HomeDERP":1,"Hostinfo":{"Hostname":"billow"},"Addresses":["10.13.13.2/32"]},"Peers":[{%s"ID":1,"Name":"echo.net.ts.net.","HomeDERP":1,"Key":"nodekey:%s","Addresses":["100.64.0.1/32"]}],"DERPMap":{"Regions":{"1":{"RegionID":1,"RegionCode":"lab","RegionName":"Controlled Lab","Nodes":[{"HostName":"127.0.0.1","DERPPort":%d%s}]}}},"padding":"%s"}`,
		epoch, client, extra, peer, n.derpPort, stunField, strings.Repeat("x", 100000),
	)
	binary.Write(w, binary.LittleEndian, uint32(len(msg)))
	w.(http.Flusher).Flush()
	w.Write([]byte(msg))
	w.(http.Flusher).Flush()
	<-r.Context().Done()
}

func (n *testNetwork) forward(conn net.Conn, client [32]byte) {
	n.mu.Lock()
	endpoint, peer, id := n.endpoint, n.peer, n.client
	n.mu.Unlock()
	if endpoint == nil || id != "nodekey:"+hex.EncodeToString(client[:]) {
		return
	}
	sock, err := net.DialUDP("udp", nil, endpoint)
	if err != nil {
		return
	}
	defer sock.Close()
	peerKeyBytes, _ := hex.DecodeString(peer)
	var writeMu sync.Mutex
	sendDerp := func(payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return writeFrame(conn, 0x05, append(append([]byte{}, peerKeyBytes...), payload...))
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			size, err := sock.Read(buf)
			if err != nil {
				return
			}
			if sendDerp(buf[:size]) != nil {
				return
			}
		}
	}()
	for {
		kind, body, err := readFrame(conn)
		if err != nil {
			return
		}
		if kind == 0x04 && len(body) > 32 && hex.EncodeToString(body[:32]) == peer {
			payload := body[32:]
			if len(payload) >= len(disco.Magic)+32 && string(payload[:len(disco.Magic)]) == disco.Magic {
				n.handleDerpDisco(payload, sendDerp)
				continue
			}
			if (n.mode == "tailnet-direct" || n.mode == "tailnet-p2p") && payload[0] == 4 {
				// The relay carries handshakes & Disco only. Data must use direct UDP.
				continue
			}
			sock.Write(payload)
		}
	}
}

func (n *testNetwork) handleDerpDisco(packet []byte, sendDerp func([]byte) error) {
	n.mu.Lock()
	secret := n.discoSecret
	clientDisco := n.clientDisco
	lan := n.lanConn
	node := n.client
	n.mu.Unlock()
	if clientDisco.IsZero() {
		return
	}
	header := clientDisco.AppendTo([]byte(disco.Magic))
	if len(packet) <= len(header) || string(packet[:len(header)]) != string(header) {
		return
	}
	shared := secret.Shared(clientDisco)
	raw, ok := shared.Open(packet[len(header):])
	if !ok {
		return
	}
	parsed, err := disco.Parse(raw)
	if err != nil {
		return
	}
	switch msg := parsed.(type) {
	case *disco.Ping:
		if msg.NodeKey.String() != node {
			return
		}
		pong := &disco.Pong{TxID: msg.TxID}
		reply := append(secret.Public().AppendTo([]byte(disco.Magic)), shared.Seal(pong.AppendMarshal(nil))...)
		_ = sendDerp(reply)
	case *disco.CallMeMaybe:
		if n.mode != "tailnet-p2p" || lan == nil || len(msg.MyNumber) == 0 {
			return
		}
		// Require that the client performed STUN discovery AND reported endpoints on /machine/map.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			n.mu.Lock()
			ready := n.stunHits > 0 && len(n.reportedEndpoints) > 0
			n.mu.Unlock()
			if ready {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		n.mu.Lock()
		ready := n.stunHits > 0 && len(n.reportedEndpoints) > 0
		n.mu.Unlock()
		if !ready {
			return
		}
		localAP := lan.LocalAddr().(*net.UDPAddr).AddrPort()
		cmm := &disco.CallMeMaybe{MyNumber: []netip.AddrPort{localAP}}
		reply := append(secret.Public().AppendTo([]byte(disco.Magic)), shared.Seal(cmm.AppendMarshal(nil))...)
		_ = sendDerp(reply)
	}
}

// Independently decode Rust Disco messages with the pinned Go implementation.
// Bridge only transport packets from the authenticated source to wireguard-go.
func (n *testNetwork) direct(lan *net.UDPConn, secret tskey.DiscoPrivate, client tskey.DiscoPublic) {
	n.mu.Lock()
	endpoint, node := n.endpoint, n.client
	n.mu.Unlock()
	wg, err := net.DialUDP("udp4", nil, endpoint)
	if err != nil {
		return
	}
	defer wg.Close()
	shared := secret.Shared(client)
	header := client.AppendTo([]byte(disco.Magic))
	var src *net.UDPAddr
	buf := make([]byte, 2048)
	for {
		size, addr, err := lan.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n.mode == "tailnet-p2p-blocked" {
			// Simulate symmetric NAT / UDP firewall blocking direct UDP.
			continue
		}
		packet := buf[:size]
		if len(packet) > len(header) && string(packet[:len(header)]) == string(header) {
			msg, ok := shared.Open(packet[len(header):])
			if !ok {
				continue
			}
			parsed, err := disco.Parse(msg)
			ping, ok := parsed.(*disco.Ping)
			if err != nil || !ok || ping.NodeKey.String() != node {
				continue
			}
			pong := &disco.Pong{TxID: ping.TxID, Src: addr.AddrPort()}
			if n.mode == "tailnet-wrong-pong" {
				pong.TxID[0] ^= 1
			}
			reply := append(secret.Public().AppendTo([]byte(disco.Magic)), shared.Seal(pong.AppendMarshal(nil))...)
			lan.WriteToUDP(reply, addr)
			if src == nil && (n.mode == "tailnet-direct" || n.mode == "tailnet-p2p") {
				src = addr
				go func(dest *net.UDPAddr) {
					data := make([]byte, 2048)
					for {
						count, err := wg.Read(data)
						if err != nil {
							return
						}
						lan.WriteToUDP(data[:count], dest)
					}
				}(src)
			}
		} else if src != nil && src.AddrPort() == addr.AddrPort() && size > 0 && packet[0] == 4 {
			wg.Write(packet)
		}
	}
}
