// Loopback WebSocket front for a pinned Mihomo Shadowsocks listener.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"time"

	"github.com/metacubex/http"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/transport/vmess"
	"github.com/metacubex/smux"
)

func main() {
	if len(os.Args) != 6 {
		log.Fatal("usage: ss-websocket CLEAR_LISTEN TLS_LISTEN SS_BACKEND CERT KEY")
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		path := request.URL.Path
		switch path {
		case "/plain", "/plain escaped", "/gost", "/v2ray", "/raw", "/fast":
		default:
			http.NotFound(w, request)
			return
		}
		hasKey := request.Header.Get("Sec-WebSocket-Key") != ""
		early := request.Header.Get("Sec-WebSocket-Protocol") != ""
		log.Printf("path=%s host=%s marker=%s query=%s key=%t early=%t tls=%t",
			request.URL.EscapedPath(), request.Host, request.Header.Get("X-Test"),
			request.URL.RawQuery, hasKey, early, request.TLS != nil)
		if request.TLS != nil {
			log.Printf("tls sni=%s", request.TLS.ServerName)
		}
		if request.Method != "GET" || request.Header.Get("Upgrade") != "websocket" {
			http.Error(w, "bad upgrade", http.StatusBadRequest)
			return
		}
		if (path == "/raw" || path == "/fast") == hasKey {
			http.Error(w, "unexpected WebSocket framing", http.StatusBadRequest)
			return
		}
		var conn net.Conn
		var err error
		if path == "/fast" {
			conn, err = confirmAfterPayload(w)
		} else {
			conn, err = vmess.StreamUpgradedWebsocketConn(w, request)
		}
		if err != nil {
			log.Print(err)
			return
		}
		defer conn.Close()
		switch path {
		case "/gost":
			config := smux.DefaultConfig()
			config.KeepAliveDisabled = true
			session, err := smux.Server(conn, config)
			if err != nil {
				log.Print(err)
				return
			}
			defer session.Close()
			stream, err := session.AcceptStream()
			if err != nil {
				log.Print(err)
				return
			}
			defer stream.Close()
			log.Print("smux stream accepted")
			relay(stream)
		case "/v2ray":
			stream := &muxServer{Conn: conn}
			command, option, metadata, err := stream.frameHead()
			if err != nil || command != 1 || option != 0 ||
				!bytes.Equal(metadata, []byte{0, 0, 1, 0, 1, 0, 0, 1, 127, 0, 0, 1}) {
				log.Printf("invalid v2ray mux opening: %x %v", metadata, err)
				return
			}
			log.Print("v2ray mux stream accepted")
			relay(stream)
		default:
			relay(conn)
		}
	})
	clear, err := net.Listen("tcp4", os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	secure, err := net.Listen("tcp4", os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		server := http.Server{Handler: handler}
		log.Fatal(server.ServeTLS(secure, os.Args[4], os.Args[5]))
	}()
	server := http.Server{Handler: handler}
	log.Fatal(server.Serve(clear))
}

func confirmAfterPayload(w http.ResponseWriter) (net.Conn, error) {
	conn, reader, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return nil, err
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	// Unlike an ordinary 101, this makes the two fast-open directions observable.
	if _, err = reader.Reader.Peek(1); err == nil {
		_, err = reader.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n")
	}
	if err == nil {
		err = reader.Flush()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetReadDeadline(time.Time{})
	log.Print("raw payload received before upgrade confirmation")
	return N.WarpConnWithBioReader(conn, reader.Reader), nil
}

func relay(stream io.ReadWriter) {
	upstream, err := net.DialTimeout("tcp", os.Args[3], 3*time.Second)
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
}

type muxServer struct {
	net.Conn
	remaining int
}

func (s *muxServer) frameHead() (byte, byte, []byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(s.Conn, size[:]); err != nil {
		return 0, 0, nil, err
	}
	metadata := int(binary.BigEndian.Uint16(size[:]))
	if metadata < 4 || metadata > 512 {
		return 0, 0, nil, errors.New("bad v2ray mux metadata length")
	}
	head := make([]byte, metadata)
	if _, err := io.ReadFull(s.Conn, head); err != nil {
		return 0, 0, nil, err
	}
	if head[0] != 0 || head[1] != 0 {
		return 0, 0, nil, errors.New("unexpected v2ray mux ID")
	}
	return head[2], head[3], head, nil
}

func (s *muxServer) Read(out []byte) (int, error) {
	for s.remaining == 0 {
		command, option, _, err := s.frameHead()
		if err != nil {
			return 0, err
		}
		if command == 3 {
			return 0, io.EOF
		}
		if command != 2 || option != 1 {
			return 0, errors.New("unexpected v2ray mux data frame")
		}
		var size [2]byte
		if _, err := io.ReadFull(s.Conn, size[:]); err != nil {
			return 0, err
		}
		s.remaining = int(binary.BigEndian.Uint16(size[:]))
	}
	n, err := s.Conn.Read(out[:min(len(out), s.remaining)])
	s.remaining -= n
	return n, err
}

func (s *muxServer) Write(data []byte) (int, error) {
	for sent := 0; sent < len(data); {
		size := min(16384, len(data)-sent)
		frame := make([]byte, 8+size)
		copy(frame, []byte{0, 4, 0, 0, 2, 1})
		binary.BigEndian.PutUint16(frame[6:8], uint16(size))
		copy(frame[8:], data[sent:sent+size])
		n, err := s.Conn.Write(frame)
		if err != nil {
			return sent, err
		}
		if n != len(frame) {
			return sent, io.ErrShortWrite
		}
		sent += size
	}
	return len(data), nil
}
