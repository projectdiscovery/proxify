package proxify

import (
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
)

func TestRequestToOwnAddress(t *testing.T) {
	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	for _, listen := range []string{"127.0.0.1", "0.0.0.0", ""} {
		t.Run("listen on "+listen, func(t *testing.T) {
			_, port, err := net.SplitHostPort(freeAddr(t))
			if err != nil {
				t.Fatal(err)
			}
			p, err := NewProxy(&Options{
				ListenAddrHTTP:  net.JoinHostPort(listen, port),
				DNSMapping:      "self.test:127.0.0.1",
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
			proxyAddr := net.JoinHostPort("127.0.0.1", port)
			waitListening(t, proxyAddr)

			direct := &http.Transport{DisableKeepAlives: true}
			proxied := &http.Transport{DisableKeepAlives: true, Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddr})}
			get := func(transport *http.Transport, host string) (int, string) {
				t.Helper()
				resp, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get("http://" + net.JoinHostPort(host, port) + "/cacert")
				if err != nil {
					t.Fatalf("GET %s: %v", host, err)
				}
				defer func() { _ = resp.Body.Close() }()
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				return resp.StatusCode, string(body)
			}

			for name, transport := range map[string]*http.Transport{"direct": direct, "proxied": proxied} {
				for _, host := range []string{"127.0.0.1", "localhost"} {
					if status, body := get(transport, host); status != http.StatusOK || !strings.Contains(body, "BEGIN CERTIFICATE") {
						t.Errorf("%s %s = %d %q, want the CA certificate", name, host, status, body)
					}
				}
			}
			// Only the connection shows that this name is the proxy itself.
			if status, _ := get(proxied, "self.test"); status != http.StatusBadGateway {
				t.Errorf("self.test = %d, want %d", status, http.StatusBadGateway)
			}
		})
	}
}

func TestIsOwnAddr(t *testing.T) {
	for _, tt := range []struct {
		listen, host string
		want         bool
	}{
		{"127.0.0.1:8888", "localhost:8888", true},
		{"127.0.0.1:8888", "LOCALHOST:8888", true},
		{"127.0.0.1:8888", "127.0.0.1:8888", true},
		{"127.0.0.1:8888", "127.0.0.1:8080", false},
		{"127.0.0.1:8888", "localhost", false},
		{"127.0.0.1:8888", "[::1]:8888", false},
		{"127.0.0.1:8888", "example.com:8888", false},
		{"127.0.0.1:80", "localhost", true},
		{"[::1]:80", "[::1]", true},
		{"192.0.2.1:8888", "192.0.2.1:8888", true},
		{"192.0.2.1:8888", "localhost:8888", false},
		{"0.0.0.0:8888", "127.0.0.1:8888", true},
		{"[::]:8888", "localhost:8888", true},
		{"[::]:8888", "[::1]:8888", true},
		{"[::]:8888", "192.0.2.1:8888", false},
	} {
		addr, err := net.ResolveTCPAddr("tcp", tt.listen)
		if err != nil {
			t.Fatal(err)
		}
		p := &Proxy{listenTCP: addr}
		if got := p.isOwnAddr(tt.host); got != tt.want {
			t.Errorf("listening on %s: isOwnAddr(%q) = %t, want %t", tt.listen, tt.host, got, tt.want)
		}
	}
	if (&Proxy{}).isOwnAddr("localhost:8888") {
		t.Error("a proxy without a listener has no own address")
	}
}
