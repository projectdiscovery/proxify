package proxify

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/martian/v3"
	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/proxify/pkg/logger"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
)

func TestRoundTripperNegotiatesHTTP2(t *testing.T) {
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto)
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	p := &Proxy{options: &Options{}}
	rt, err := p.getRoundTripper()
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, upstream.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "HTTP/2.0" {
		t.Fatalf("upstream saw %q, want HTTP/2.0", body)
	}
}

func TestProxyServesHTTP2UpstreamToHTTP1Client(t *testing.T) {
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			// flushing before the body is complete leaves the h2 response without a Content-Length
			w.(http.Flusher).Flush()
		}
		_, _ = io.WriteString(w, r.Proto)
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(t.TempDir(), "out.jsonl")
	l := logger.NewLogger(&logger.OptionsLogger{Elastic: &elastic.Options{}, Kafka: &kafka.Options{}, Verbosity: types.VerbositySilent, OutputFile: outPath, OutputFormat: "jsonl"})
	p := &Proxy{options: &Options{}, logger: l}
	rt, err := p.getRoundTripper()
	if err != nil {
		t.Fatal(err)
	}
	hp := martian.NewProxy()
	hp.SetRoundTripper(rt)
	hp.SetMITM(certs.GetMitMConfig())
	hp.SetRequestModifier(p)
	hp.SetResponseModifier(p)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = hp.Serve(listener) }()
	defer func() {
		_ = listener.Close()
		hp.Close()
		<-done
	}()

	proxyURL, err := url.Parse("http://" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	clientTransport := &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	defer clientTransport.CloseIdleConnections()
	client := &http.Client{Transport: clientTransport, Timeout: 5 * time.Second}
	// the streamed response comes first so the next request checks the connection is still usable
	for _, path := range []string{"/stream", "/"} {
		resp, err := client.Get(upstream.URL + path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if resp.Proto != "HTTP/1.1" {
			t.Errorf("%s: client response proto = %q, want HTTP/1.1", path, resp.Proto)
		}
		if string(body) != "HTTP/2.0" {
			t.Errorf("%s: upstream saw %q, want HTTP/2.0", path, body)
		}
	}

	l.Close()
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "HTTP/2.0 200") {
		t.Errorf("log does not record the HTTP/2 response: %s", data)
	}
}
