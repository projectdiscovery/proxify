package proxify

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
)

func TestReverseMode(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Host+" "+r.URL.RequestURI())
	}))
	defer target.Close()
	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)
	p, err := NewProxy(&Options{
		ListenAddrHTTP:  addr,
		Reverse:         target.URL + "/api?key=1",
		Verbosity:       types.VerbositySilent,
		OutputDirectory: t.TempDir(),
		Elastic:         &elastic.Options{},
		Kafka:           &kafka.Options{},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Stopping drains the log writer before the output folder is removed.
	t.Cleanup(p.Stop)
	go func() { _ = p.Run() }()
	waitListening(t, addr)

	targetHost := target.Listener.Addr().String()
	want := targetHost + " /api/users?key=1&page=2"
	for _, tt := range []struct {
		name   string
		scheme string
	}{
		{"plain HTTP client", "http"},
		{"TLS client", "https"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &http.Client{
				Timeout: 5 * time.Second,
				Transport: &http.Transport{
					// The client reaches proxify directly; proxify presents a
					// certificate from its own CA.
					TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: "api.example.test"}, //nolint:gosec
					DisableKeepAlives: true,
				},
			}
			resp, err := client.Get(tt.scheme + "://" + addr + "/users?page=2")
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(body) != want {
				t.Fatalf("target saw %q, want %q", body, want)
			}
			if tt.scheme == "https" && resp.TLS.PeerCertificates[0].Subject.CommonName == "" {
				t.Fatal("proxify did not present a certificate")
			}
		})
	}
}

// Reverse mode keeps idle connections open; the first-byte timeout is only for
// transparent redirects.
func TestReverseModeKeepsIdleConnection(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	oldTimeout := sniffTimeout
	sniffTimeout = 50 * time.Millisecond
	t.Cleanup(func() { sniffTimeout = oldTimeout })
	addr := freeAddr(t)
	p, err := NewProxy(&Options{
		ListenAddrHTTP:  addr,
		Reverse:         target.URL,
		Verbosity:       types.VerbositySilent,
		OutputDirectory: t.TempDir(),
		Elastic:         &elastic.Options{},
		Kafka:           &kafka.Options{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Stop)
	go func() { _ = p.Run() }()
	waitListening(t, addr)

	conn := dialProxy(t, addr)
	time.Sleep(3 * sniffTimeout)
	_, _ = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body = %q, want ok", body)
	}
}

func TestParseReverseTarget(t *testing.T) {
	for raw, ok := range map[string]bool{
		"":                        true,
		"https://api.example.com": true,
		"http://10.0.0.1:8080/v1": true,
		"api.example.com":         false,
		"ftp://example.com":       false,
		"https://":                false,
	} {
		if _, err := parseReverseTarget(raw); (err == nil) != ok {
			t.Errorf("parseReverseTarget(%q) error = %v, want ok=%v", raw, err, ok)
		}
	}
}

func TestRewriteForReverse(t *testing.T) {
	target, _ := url.Parse("https://api.example.com/base/")
	req := httptest.NewRequest(http.MethodGet, "http://proxify.local/users?id=1", nil)
	rewriteForReverse(req, target)
	if got := req.URL.String(); got != "https://api.example.com/base/users?id=1" {
		t.Fatalf("URL = %s", got)
	}
	if req.Host != "api.example.com" {
		t.Fatalf("Host = %s", req.Host)
	}
}

// Reverse mode forwards to the target only: a client that names another host,
// with CONNECT or an absolute URI, must not turn the listener into an open proxy.
func TestReverseModeNeverReachesOtherHosts(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "target")
	}))
	defer target.Close()
	var otherHits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		_, _ = io.WriteString(w, "other")
	}))
	defer other.Close()
	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)
	p, err := NewProxy(&Options{
		ListenAddrHTTP:  addr,
		Reverse:         target.URL,
		Verbosity:       types.VerbositySilent,
		OutputDirectory: t.TempDir(),
		Elastic:         &elastic.Options{},
		Kafka:           &kafka.Options{},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Stopping drains the log writer before the output folder is removed.
	t.Cleanup(p.Stop)
	go func() { _ = p.Run() }()
	waitListening(t, addr)
	otherHost := other.Listener.Addr().String()

	readBody := func(t *testing.T, br *bufio.Reader) string {
		t.Helper()
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		body, _ := io.ReadAll(res.Body)
		return string(body)
	}

	t.Run("absolute URI", func(t *testing.T) {
		conn := dialProxy(t, addr)
		_, _ = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", otherHost, otherHost)
		if got := readBody(t, bufio.NewReader(conn)); got != "target" {
			t.Fatalf("body = %q, want target", got)
		}
	})
	t.Run("CONNECT", func(t *testing.T) {
		conn := dialProxy(t, addr)
		br := bufio.NewReader(conn)
		_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", otherHost, otherHost)
		if res, err := http.ReadResponse(br, nil); err == nil && res.StatusCode == http.StatusOK {
			_, _ = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", otherHost)
			if got := readBody(t, br); got != "target" {
				t.Fatalf("body through the tunnel = %q, want target", got)
			}
		}
	})
	if n := otherHits.Load(); n != 0 {
		t.Fatalf("a host other than the target was reached %d times", n)
	}
}
