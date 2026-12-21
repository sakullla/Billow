// Test-only map server and relay to the independent wireguard-go echo device.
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
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/tailscale/disco"
	tskey "github.com/metacubex/tailscale/types/key"
)

type testNetwork struct {
	mode          string
	backend       string
	maps          int
	port          chan int
	derpPort      int
	mu            sync.Mutex
	client, peer  string
	pending, link string
	checked       bool
	endpoint      *net.UDPAddr
}

func (n *testNetwork) register(key string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.client != "" {
		return false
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
		return false
	}
	peer, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return false
	}
	n.endpoint = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	n.client = key
	n.peer = hex.EncodeToString(peer)
	return true
}

func (n *testNetwork) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeKey, Followup string
		DiscoKey          tskey.DiscoPublic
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
	if n.backend == "" && req.Auth.AuthKey != "tskey-invalid" {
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
		ok := (approved || req.Auth.AuthKey == "tskey-test") && n.register(req.NodeKey)
		if saved != "" {
			ok = req.Auth.AuthKey == "" && saved == req.NodeKey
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
		extra = fmt.Sprintf(`"DiscoKey":%q,"Endpoints":[%q],`, secret.Public().String(), lan.LocalAddr().String())
		go n.direct(lan, secret, req.DiscoKey)
	}
	msg := fmt.Sprintf(`{"DNSConfig":{"ExtraRecords":[{"Name":"map%d.net.ts.net","Value":"100.64.0.1"}]},"Node":{"Key":"%s","Addresses":["10.13.13.2/32"]},"Peers":[{%s"ID":1,"Name":"echo.net.ts.net.","HomeDERP":1,"Key":"nodekey:%s","Addresses":["100.64.0.1/32"]}],"DERPMap":{"Regions":{"1":{"Nodes":[{"HostName":"127.0.0.1","DERPPort":%d}]}}},"padding":"%s"}`, epoch, client, extra, peer, n.derpPort, strings.Repeat("x", 100000))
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
	go func() {
		buf := make([]byte, 2048)
		key, _ := hex.DecodeString(peer)
		for {
			size, err := sock.Read(buf)
			if err != nil {
				return
			}
			if writeFrame(conn, 0x05, append(key, buf[:size]...)) != nil {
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
			if n.mode == "tailnet-direct" && body[32] == 4 {
				// The relay carries handshakes only. TCP and UDP must use LAN.
				continue
			}
			sock.Write(body[32:])
		}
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
			if src == nil && n.mode == "tailnet-direct" {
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
