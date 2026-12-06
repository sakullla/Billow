// Loopback DoQ and HTTP/3 upstream for the T22 DNS differential tests.
package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/dns/dnsmessage"
)

var receipts *os.File

func answer(raw []byte, transport, sni, authority, remote string) ([]byte, string, error) {
	var m dnsmessage.Message
	if err := m.Unpack(raw); err != nil {
		return nil, "", err
	}
	if len(m.Questions) != 1 {
		return nil, "", fmt.Errorf("expected one question")
	}
	q := m.Questions[0]
	name := q.Name.String()
	if err := json.NewEncoder(receipts).Encode(map[string]any{"transport": transport, "sni": sni,
		"authority": authority, "remote": remote, "qname": name, "id": m.ID}); err != nil {
		return nil, "", err
	}
	// Keep both transports open long enough to observe duplicate submissions
	// independently of which handshake finishes first.
	if transport == "h3" && strings.HasPrefix(name, "parallel-") {
		time.Sleep(100 * time.Millisecond)
	}
	m.Response, m.RecursionAvailable = true, true
	m.Additionals = nil
	if name == "wrong-response-id.test." {
		m.ID = 1
	}
	if q.Type == dnsmessage.TypeA {
		ip := [4]byte{192, 0, 2, 53}
		if name == "upstream.probe.invalid." {
			ip = [4]byte{127, 0, 0, 1}
		}
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: ip},
		}}
	}
	reply, err := m.Pack()
	return reply, name, err
}

func serveDoQ(c *quic.Conn) {
	var warm atomic.Bool
	for {
		s, err := c.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go func() {
			defer s.Close()
			s.SetDeadline(time.Now().Add(5 * time.Second))
			var n uint16
			if binary.Read(s, binary.BigEndian, &n) != nil {
				return
			}
			raw := make([]byte, n)
			if _, err := io.ReadFull(s, raw); err != nil {
				return
			}
			reply, name, err := answer(raw, "doq", c.ConnectionState().TLS.ServerName, "", c.RemoteAddr().String())
			if err != nil {
				return
			}
			switch name {
			case "warm-carrier.test.":
				warm.Store(true)
			case "retire-carrier.test.":
				if warm.Swap(false) {
					_ = c.CloseWithError(0, "retiring this carrier")
					return
				}
			}
			binary.Write(s, binary.BigEndian, uint16(len(reply)))
			s.Write(reply)
		}()
	}
}

func serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Path != "/dns-query" {
		http.NotFound(w, r)
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	if err != nil {
		http.Error(w, "bad DNS encoding", http.StatusBadRequest)
		return
	}
	reply, _, err := answer(raw, "h3", r.TLS.ServerName, r.Host, r.RemoteAddr)
	if err != nil {
		http.Error(w, "bad DNS packet", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Content-Length", strconv.Itoa(len(reply)))
	w.Write(reply)
}

func main() {
	if len(os.Args) != 4 {
		log.Fatal("usage: dns-quic-peer CERT KEY RECEIPTS")
	}
	cert, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq", "h3"},
	}, nil)
	if err != nil {
		log.Fatal(err)
	}
	receipts, err = os.OpenFile(os.Args[3], os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(l.Addr().(*net.UDPAddr).Port)
	h3 := &http3.Server{Handler: http.HandlerFunc(serveHTTP)}
	for {
		conn, err := l.Accept(context.Background())
		if err != nil {
			log.Fatal(err)
		}
		if conn.ConnectionState().TLS.NegotiatedProtocol == "doq" {
			go serveDoQ(conn)
		} else {
			go h3.ServeQUICConn(conn)
		}
	}
}
