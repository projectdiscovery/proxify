package proxify

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
	"golang.org/x/net/proxy"
)

func TestSOCKS5ListenerTunnelsThroughHTTPListener(t *testing.T) {
	// HTTPS target: plain HTTP through the SOCKS5 listener needs
	// projectdiscovery/martian fixes that are not released yet.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	socksAddr := freeAddr(t)
	p, err := NewProxy(&Options{
		ListenAddrHTTP:   "127.0.0.1:0",
		ListenAddrSOCKS5: socksAddr,
		Verbosity:        types.VerbositySilent,
		OutputDirectory:  t.TempDir(),
		Elastic:          &elastic.Options{},
		Kafka:            &kafka.Options{},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Stopping drains the log writer before the output folder is removed.
	t.Cleanup(p.Stop)
	go func() { _ = p.Run() }()
	waitListening(t, socksAddr)

	dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{Dial: dialer.Dial, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:staticcheck
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body = %q", body)
	}
}

func TestLoopbackIfUnspecified(t *testing.T) {
	for in, want := range map[string]string{
		":8888":          "127.0.0.1:8888",
		"0.0.0.0:8888":   "127.0.0.1:8888",
		"[::]:8888":      "127.0.0.1:8888",
		"10.0.0.1:8888":  "10.0.0.1:8888",
		"localhost:8888": "localhost:8888",
	} {
		if got := loopbackIfUnspecified(in); got != want {
			t.Errorf("loopbackIfUnspecified(%q) = %q, want %q", in, got, want)
		}
	}
}
