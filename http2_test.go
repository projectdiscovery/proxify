package proxify

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/martian/v3"
	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/proxify/pkg/logger"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
	"github.com/things-go/go-socks5"
)

func newTestDialer(t *testing.T, configure func(*fastdialer.Options)) *fastdialer.Dialer {
	t.Helper()
	opts := fastdialer.DefaultOptions
	opts.EnableFallback = true
	if configure != nil {
		configure(&opts)
	}
	dialer, err := fastdialer.NewDialer(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dialer.Close)
	return dialer
}

func TestRoundTripperNegotiatesHTTP2(t *testing.T) {
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto)
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	p := &Proxy{options: &Options{}, Dialer: newTestDialer(t, nil)}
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
	p := &Proxy{options: &Options{}, logger: l, Dialer: newTestDialer(t, nil)}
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

func TestRoundTripperSendsHopByHopHeadersOverHTTP1(t *testing.T) {
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto)
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	// minimal net/http forward proxy that tunnels CONNECT requests
	forward := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		dst, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		src, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			_ = dst.Close()
			return
		}
		// the server may already have buffered the first bytes the client sent after the 200
		go func() { _, _ = io.Copy(dst, brw.Reader); _ = dst.Close() }()
		_, _ = io.Copy(src, dst)
		_ = src.Close()
	}))
	defer forward.Close()

	httpProxyDialer, err := newHTTPProxyRoundRobinDialer(1, []string{forward.URL})
	if err != nil {
		t.Fatal(err)
	}
	socksListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = socksListener.Close() }()
	go func() { _ = socks5.NewServer().Serve(socksListener) }()
	socksDialer, err := newSOCKS5ProxyRoundRobinDialer(1, []string{"socks5://" + socksListener.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	proxies := map[string]*Proxy{
		"direct": {options: &Options{}, Dialer: newTestDialer(t, nil)},
		"upstream http proxy": {options: &Options{}, Dialer: newTestDialer(t, func(o *fastdialer.Options) {
			o.ProxyDialer = httpProxyDialer.proxyDialer()
		})},
		"upstream socks5 proxy": {options: &Options{}, Dialer: newTestDialer(t, func(o *fastdialer.Options) {
			o.ProxyDialer = socksDialer.proxyDialer()
		})},
	}
	cases := []struct {
		name   string
		header http.Header
		want   string
	}{
		{"plain", http.Header{}, "HTTP/2.0"},
		{"keep-alive", http.Header{"Connection": {"keep-alive"}}, "HTTP/2.0"},
		{"connection tokens", http.Header{"Connection": {"keep-alive, TE"}, "Te": {"trailers"}}, "HTTP/1.1"},
		{"repeated connection", http.Header{"Connection": {"keep-alive", "close"}}, "HTTP/1.1"},
		{"upgrade", http.Header{"Connection": {"Upgrade"}, "Upgrade": {"foo"}}, "HTTP/1.1"},
	}
	for pname, p := range proxies {
		rt, err := p.getRoundTripper()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range cases {
			req, err := http.NewRequest(http.MethodGet, upstream.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header = tc.header
			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Errorf("%s/%s: round trip: %v", pname, tc.name, err)
				continue
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Errorf("%s/%s: %v", pname, tc.name, err)
				continue
			}
			if resp.StatusCode != http.StatusOK || string(body) != tc.want {
				t.Errorf("%s/%s: got %d %q, want 200 %q", pname, tc.name, resp.StatusCode, body, tc.want)
			}
		}
	}
}

func TestRoundTripperDialsThroughProxyDialer(t *testing.T) {
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto)
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	p := &Proxy{options: &Options{}, Dialer: newTestDialer(t, func(o *fastdialer.Options) {
		o.Deny = []string{"127.0.0.1"}
	})}
	rt, err := p.getRoundTripper()
	if err != nil {
		t.Fatal(err)
	}
	// the plain request goes over the h2 transport, the upgrade one over the h1 transport
	for name, header := range map[string]http.Header{
		"h2": {},
		"h1": {"Connection": {"Upgrade"}, "Upgrade": {"foo"}},
	} {
		req, err := http.NewRequest(http.MethodGet, upstream.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = header
		resp, err := rt.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Errorf("%s: denied address was dialed", name)
		}
	}
}

func TestHTTP2ClientsAreIntercepted(t *testing.T) {
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello from upstream")
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)
	out := filepath.Join(t.TempDir(), "logs.jsonl")
	p, err := NewProxy(&Options{
		ListenAddrHTTP:          addr,
		Auth:                    "user:secret",
		ResponseMatchReplaceDSL: []string{`replace(response, "upstream", "proxify")`},
		Verbosity:               types.VerbositySilent,
		OutputDirectory:         t.TempDir(),
		OutputFile:              out,
		OutputFormat:            "jsonl",
		Elastic:                 &elastic.Options{},
		Kafka:                   &kafka.Options{},
	})
	if err != nil {
		t.Fatal(err)
	}
	stop := stopProxyOnCleanup(t, p)
	go func() { _ = p.Run() }()
	waitListening(t, addr)

	ca, err := certs.GetRawCA()
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.Bytes())
	tr := &http.Transport{
		// Credentials go on CONNECT only; streams rely on the connection.
		Proxy:             http.ProxyURL(&url.URL{Scheme: "http", User: url.UserPassword("user", "secret"), Host: addr}),
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		ForceAttemptHTTP2: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	for i := 0; i < 2; i++ {
		res, err := client.Get(upstream.URL + "/h2")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if res.ProtoMajor != 2 || res.StatusCode != http.StatusOK || string(body) != "hello from proxify" {
			t.Fatalf("got %s %d %q, want HTTP/2 200 with the rule applied", res.Proto, res.StatusCode, body)
		}
	}
	tr.CloseIdleConnections()
	time.Sleep(200 * time.Millisecond)
	stop()

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	logged := 0
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var record types.HTTPRequestResponseLog
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatalf("%v: %s", err, line)
		}
		if record.URL == upstream.URL+"/h2" && record.Response != nil {
			logged++
		}
	}
	if logged != 2 {
		t.Fatalf("logged %d HTTP/2 exchanges, want 2\n%s", logged, data)
	}
}

// A bidirectional stream, as gRPC uses: the client waits for each reply
// before sending more, so the request body is still open while the response
// is under way.
func TestHTTP2BidirectionalStream(t *testing.T) {
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		buf := make([]byte, 64)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				_, _ = w.Write(buf[:n])
				w.(http.Flusher).Flush()
			}
			if err != nil {
				return
			}
		}
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)
	p, err := NewProxy(&Options{
		ListenAddrHTTP:  addr,
		Verbosity:       types.VerbositySilent,
		OutputDirectory: t.TempDir(),
		OutputFile:      filepath.Join(t.TempDir(), "logs.jsonl"),
		OutputFormat:    "jsonl",
		Elastic:         &elastic.Options{},
		Kafka:           &kafka.Options{},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.Run() }()
	t.Cleanup(p.Stop)
	waitListening(t, addr)

	ca, err := certs.GetRawCA()
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.Bytes())
	tr := &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: addr}),
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		ForceAttemptHTTP2: true,
	}
	defer tr.CloseIdleConnections()

	body, send := io.Pipe()
	defer func() { _ = send.Close() }()
	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/stream", body)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		res *http.Response
		err error
	}
	started := make(chan result, 1)
	go func() {
		res, err := tr.RoundTrip(req)
		started <- result{res, err}
	}()
	go func() { _, _ = io.WriteString(send, "ping") }()

	var res *http.Response
	select {
	case r := <-started:
		if r.err != nil {
			t.Fatal(r.err)
		}
		res = r.res
	case <-time.After(5 * time.Second):
		t.Fatal("no response while the request body was still open")
	}
	defer func() { _ = res.Body.Close() }()
	got := make([]byte, 4)
	if _, err := io.ReadFull(res.Body, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo = %q, %v", got, err)
	}
	if _, err := io.WriteString(send, "pong"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(res.Body, got); err != nil || string(got) != "pong" {
		t.Fatalf("second echo = %q, %v", got, err)
	}
}
