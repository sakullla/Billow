// Loopback peer using Mihomo's XHTTP handler over its HTTP/3 stack. The
// normal Mihomo XHTTP listener only serves TCP. Forward the decoded stream
// to an unwrapped Mihomo VLESS listener.
package main

import (
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/transport/xhttp"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
)

func main() {
	if len(os.Args) != 5 {
		log.Fatal("usage: xhttp-h3 LISTEN VLESS_TARGET CERT KEY")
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
	h12 := http.Server{Handler: traced}
	go func() { log.Fatal(h12.ServeTLS(tcp, certFile, keyFile)) }()
	log.Fatal(h3.Serve(udp))
}
