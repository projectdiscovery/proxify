package proxify

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
