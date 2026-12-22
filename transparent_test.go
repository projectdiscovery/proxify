package proxify

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
)

func TestTransparentMode(t *testing.T) {
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "%s %s tls=%t", r.Host, r.URL.RequestURI(), r.TLS != nil)
	})
	plain := httptest.NewServer(echo)
	defer plain.Close()
	secure := httptest.NewTLSServer(echo)
	defer secure.Close()
	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)
	p, err := NewProxy(&Options{
		ListenAddrHTTP:  addr,
		Transparent:     true,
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

	// The client is not proxy-aware: every connection lands on proxify, as
	// it would after a firewall redirect, and proxify routes by Host or SNI.
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
			DisableKeepAlives: true,
		},
	}
	for _, tt := range []struct {
		name, url, want string
	}{
		{"plain HTTP", "http://localhost:" + port(plain.URL) + "/a?b=1", "localhost:" + port(plain.URL) + " /a?b=1 tls=false"},
		{"TLS", "https://localhost:" + port(secure.URL) + "/a?b=1", "localhost:" + port(secure.URL) + " /a?b=1 tls=true"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := client.Get(tt.url)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(body) != tt.want {
				t.Fatalf("target saw %q, want %q", body, tt.want)
			}
			if resp.TLS != nil && resp.TLS.PeerCertificates[0].Subject.CommonName != "localhost" {
				t.Fatalf("certificate for %q, want localhost", resp.TLS.PeerCertificates[0].Subject.CommonName)
			}
		})
	}
}

func port(rawURL string) string {
	return rawURL[strings.LastIndex(rawURL, ":")+1:]
}

func TestTransparentModeHonorsDomainLists(t *testing.T) {
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	})
	secure := httptest.NewTLSServer(echo)
	defer secure.Close()
	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	// Relayed TLS goes to the SNI name on transparentTLSPort; point it at the test server.
	defer func(p string) { transparentTLSPort = p }(transparentTLSPort)
	transparentTLSPort = port(secure.URL)

	for _, tt := range []struct {
		name        string
		passThrough []string
		inspect     []string
		relayed     bool
	}{
		{"passthrough match", []string{"localhost"}, nil, true},
		{"passthrough miss", []string{"other.example"}, nil, false},
		{"inspect match", nil, []string{"localhost"}, false},
		{"inspect miss", nil, []string{"other.example"}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			addr := freeAddr(t)
			p, err := NewProxy(&Options{
				ListenAddrHTTP:  addr,
				Transparent:     true,
				PassThrough:     tt.passThrough,
				Inspect:         tt.inspect,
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

			client := &http.Client{
				Timeout: 5 * time.Second,
				Transport: &http.Transport{
					DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
						return (&net.Dialer{}).DialContext(ctx, network, addr)
					},
					TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
					DisableKeepAlives: true,
				},
			}
			resp, err := client.Get("https://localhost:" + port(secure.URL) + "/")
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(body) != "ok" {
				t.Fatalf("body = %q, want ok", body)
			}
			if relayed := resp.TLS.PeerCertificates[0].Equal(secure.Certificate()); relayed != tt.relayed {
				t.Fatalf("relayed untouched = %t, want %t", relayed, tt.relayed)
			}
		})
	}
}
