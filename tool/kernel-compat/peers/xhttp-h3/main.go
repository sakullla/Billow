// Loopback peer using Mihomo's XHTTP handler over its HTTP/3 stack. The
// normal Mihomo XHTTP listener only serves TCP. Forward the decoded stream
// to an unwrapped Mihomo VLESS listener.
package main

import (
	"context"
	"encoding/base64"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/metacubex/http"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/transport/jls"
	"github.com/metacubex/mihomo/transport/restls"
	"github.com/metacubex/mihomo/transport/shadowtls"
	"github.com/metacubex/mihomo/transport/xhttp"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
	utls "github.com/metacubex/utls"
)

func main() {
	if len(os.Args) != 5 && len(os.Args) != 7 && len(os.Args) != 9 && len(os.Args) != 11 {
		log.Fatal("usage: xhttp-h3 LISTEN VLESS_TARGET CERT KEY [REALITY_LISTEN REALITY_KEY [SHADOWTLS_LISTEN JLS_LISTEN [RESTLS13_LISTEN RESTLS12_LISTEN]]]")
	}
	addr, target, certFile, keyFile := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		log.Fatal(err)
	}
	options := xhttp.ServerOption{
		Config: xhttp.Config{Host: "xhttp.local", Path: "/data path", Mode: "auto"},
		ConnHandler: func(stream net.Conn) {
			defer stream.Close()
			upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
			if err != nil {
				log.Print(err)
				return
			}
			defer upstream.Close()
			go func() {
				io.Copy(upstream, stream)
				upstream.(*net.TCPConn).CloseWrite()
			}()
			io.Copy(stream, upstream)
		},
	}
	handler, err := xhttp.NewServerHandler(options)
	if err != nil {
		log.Fatal(err)
	}
	options.Path = "/tokenish"
	options.XPaddingBytes = "128"
	options.XPaddingObfsMode = true
	options.XPaddingMethod = "tokenish"
	options.XPaddingPlacement = "header"
	options.XPaddingHeader = "X-Padding"
	tokenish, err := xhttp.NewServerHandler(options)
	if err != nil {
		log.Fatal(err)
	}
	traced := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s %s", r.Proto, r.Method, r.RemoteAddr)
		if strings.HasPrefix(r.URL.Path, "/tokenish/") {
			tokenish.ServeHTTP(w, r)
			return
		}
		handler.ServeHTTP(w, r)
	})
	udp, err := net.ListenPacket("udp4", addr)
	if err != nil {
		log.Fatal(err)
	}
	tcp, err := net.Listen("tcp4", addr)
	if err != nil {
		log.Fatal(err)
	}
	h3 := http3.Server{Handler: traced, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	h12 := http.Server{Handler: traced, TLSConfig: &tls.Config{SessionTicketsDisabled: true}}
	go func() { log.Fatal(h12.ServeTLS(tcp, certFile, keyFile)) }()
	if len(os.Args) >= 7 {
		go serveReality(os.Args[5], os.Args[6], addr, traced)
	}
	if len(os.Args) >= 9 {
		go serveShadowTLS(os.Args[7], addr, traced)
		go serveJLS(os.Args[8], addr, traced)
	}
	if len(os.Args) == 11 {
		legacy, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			log.Fatal(err)
		}
		legacyCover := &http.Server{Handler: traced, TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
		}}
		go func() { log.Fatal(legacyCover.ServeTLS(legacy, certFile, keyFile)) }()
		go serveRestls("ResTLS13", os.Args[9], addr, "restls-upload-fixture", traced)
		go serveRestls("ResTLS12", os.Args[10], legacy.Addr().String(), "restls-download-fixture", traced)
	}
	log.Fatal(h3.Serve(udp))
}

// The separate REALITY leg shares the same XHTTP session table as HTTP/3.
func serveReality(addr, rawKey, cover string, handler http.Handler) {
	key, err := base64.RawURLEncoding.DecodeString(rawKey)
	if err != nil || len(key) != 32 {
		log.Fatal("invalid fixture REALITY key")
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	config := &utls.RealityConfig{
		Type:        "tcp",
		Dest:        cover,
		DialContext: dialer.DialContext,
		ServerNames: map[string]bool{"cover.test": true},
		PrivateKey:  key,
		ShortIds:    map[[8]byte]bool{{0xab, 0xcd}: true},
		Config:      utls.Config{SessionTicketsDisabled: true},
	}
	serveProtectedTCP("REALITY", addr, handler, func(ctx context.Context, conn net.Conn) (net.Conn, error) {
		return utls.RealityServer(ctx, conn, config)
	})
}

func serveShadowTLS(addr, cover string, handler http.Handler) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	handshake := shadowtls.HandshakeConfig{Server: cover, DialContext: dialer.DialContext}
	config, err := shadowtls.NewServerConfig(2, "shadow-tls-secret", nil, handshake, nil, false, shadowtls.WildcardSNIOff)
	if err != nil {
		log.Fatal(err)
	}
	serveProtectedTCP("ShadowTLS", addr, handler, func(ctx context.Context, conn net.Conn) (net.Conn, error) {
		return shadowtls.Server(ctx, conn, config)
	})
}

func serveJLS(addr, cover string, handler http.Handler) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	users := []jls.User{{Username: "jls-user", Password: "jls-shadow-secret"}}
	config, err := jls.NewServerConfig("cover.test", cover, users, []string{"h2", "http/1.1"}, 0, dialer.DialContext)
	if err != nil {
		log.Fatal(err)
	}
	serveProtectedTCP("JLS", addr, handler, func(ctx context.Context, conn net.Conn) (net.Conn, error) {
		return jls.Server(ctx, conn, config)
	})
}

func serveRestls(name, addr, cover, password string, handler http.Handler) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	config := &restls.ServerConfig{
		ServerHostname: cover,
		Password:       password,
		RestlsScript:   "350,400,800",
		DialContext:    dialer.DialContext,
	}
	serveProtectedTCP(name, addr, handler, func(ctx context.Context, conn net.Conn) (net.Conn, error) {
		return restls.Server(ctx, conn, config)
	})
}

func serveProtectedTCP(name, addr string, handler http.Handler, accept func(context.Context, net.Conn) (net.Conn, error)) {
	listener, err := net.Listen("tcp4", addr)
	if err != nil {
		log.Fatal(err)
	}
	protected := N.NewHandleContextListener(context.Background(), listener, accept,
		func(failure any) { log.Printf("%s fixture: %v", name, failure) })
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	server := http.Server{
		Protocols: protocols,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			log.Printf("%s %s %s", name, r.Proto, r.Method)
			handler.ServeHTTP(w, r)
		}),
	}
	log.Fatal(server.Serve(protected))
}
