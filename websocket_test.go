package proxify

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
	"golang.org/x/net/http/httpguts"
)

// upgradeEchoHandler answers an upgrade with 101 and then echoes every byte.
func upgradeEchoHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Real servers require both headers, as RFC 6455 section 4.2.1 does.
		if r.Header.Get("Upgrade") != "websocket" || !httpguts.HeaderValuesContainsToken(r.Header["Connection"], "upgrade") {
			http.Error(w, "not an upgrade request", http.StatusBadRequest)
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(conn, brw)
	})
}

func TestWebSocketUpgradeThroughProxy(t *testing.T) {
	plain := httptest.NewServer(upgradeEchoHandler())
	defer plain.Close()
	secure := httptest.NewTLSServer(upgradeEchoHandler())
	defer secure.Close()

	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)
	p, err := NewProxy(&Options{
		ListenAddrHTTP:          addr,
		ResponseDSL:             []string{"status_code == 101"},
		ResponseMatchReplaceDSL: []string{`replace(response, "x", "y")`},
		Verbosity:               types.VerbositySilent,
		OutputDirectory:         t.TempDir(),
		Elastic:                 &elastic.Options{},
		Kafka:                   &kafka.Options{},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.Run() }()
	waitListening(t, addr)

	t.Run("ws", func(t *testing.T) {
		conn := dialProxy(t, addr)
		assertUpgradeEcho(t, conn, plain.URL+"/ws", plain.Listener.Addr().String())
	})
	t.Run("wss", func(t *testing.T) {
		conn := dialProxy(t, addr)
		host := secure.Listener.Addr().String()
		_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT status = %d", res.StatusCode)
		}
		assertUpgradeEcho(t, tls.Client(conn, &tls.Config{InsecureSkipVerify: true}), "/ws", host)
	})
}

func dialProxy(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn
}

// assertUpgradeEcho sends an upgrade request on conn and checks that the 101
// arrives and that bytes are relayed both ways afterwards.
func assertUpgradeEcho(t *testing.T, conn net.Conn, target, host string) {
	t.Helper()
	_, _ = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n", target, host)
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("reading upgrade response: %v", err)
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", res.StatusCode)
	}
	for _, msg := range []string{"ping", "second message"} {
		if _, err := io.WriteString(conn, msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(br, got); err != nil {
			t.Fatalf("reading echo of %q: %v", msg, err)
		}
		if string(got) != msg {
			t.Fatalf("echo = %q, want %q", got, msg)
		}
	}
}
