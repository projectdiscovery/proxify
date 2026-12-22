package proxify

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/martian/v3"
	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/proxify/pkg/logger"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
	"github.com/things-go/go-socks5"
)

func stopProxyOnCleanup(t *testing.T, p *Proxy) func() {
	t.Helper()
	var once sync.Once
	stop := func() { once.Do(p.Stop) }
	t.Cleanup(stop)
	return stop
}

func TestStopProxyOnCleanupStopsLogger(t *testing.T) {
	p := &Proxy{logger: logger.NewLogger(&logger.OptionsLogger{
		OutputFolder: t.TempDir(),
		Elastic:      &elastic.Options{},
		Kafka:        &kafka.Options{},
	})}
	t.Cleanup(func() {
		stopped := true
		func() {
			defer func() {
				if recover() == nil {
					stopped = false
				}
			}()
			p.Stop()
		}()
		if !stopped {
			t.Fatal("stopProxyOnCleanup did not stop the logger on cleanup")
		}
	})
	stopProxyOnCleanup(t, p)
}

func TestProxyForwardsPOSTBody(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		name := "content-length"
		if chunked {
			name = "chunked"
		}
		t.Run(name, func(t *testing.T) {
			payload := strings.Repeat("POST payload\x00\r\n", 8192)
			prefixReceived := make(chan struct{}, 1)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				prefix := make([]byte, 1024)
				if _, err := io.ReadFull(r.Body, prefix); err != nil {
					t.Errorf("read upstream prefix: %v", err)
				}
				if chunked {
					prefixReceived <- struct{}{}
				}
				rest, err := io.ReadAll(r.Body)
				body := append(prefix, rest...)
				if err != nil {
					t.Errorf("read upstream body: %v", err)
				}
				if string(body) != payload {
					t.Errorf("upstream body differs: got %d bytes, want %d", len(body), len(payload))
				}
				if chunked {
					if len(r.TransferEncoding) != 1 || r.TransferEncoding[0] != "chunked" {
						t.Errorf("TransferEncoding = %v", r.TransferEncoding)
					}
				} else if r.ContentLength != int64(len(payload)) {
					t.Errorf("ContentLength = %d, want %d", r.ContentLength, len(payload))
				}
				_, _ = w.Write([]byte("complete response"))
			}))
			defer upstream.Close()
			l := logger.NewLogger(&logger.OptionsLogger{Elastic: &elastic.Options{}, Kafka: &kafka.Options{}, Verbosity: types.VerbositySilent})
			defer l.Close()
			p := &Proxy{options: &Options{}, logger: l}
			hp := martian.NewProxy()
			transport := &http.Transport{}
			defer transport.CloseIdleConnections()
			hp.SetRoundTripper(transport)
			hp.SetRequestModifier(p)
			hp.SetResponseModifier(p)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { defer close(done); _ = hp.Serve(listener) }()
			defer func() {
				if err := listener.Close(); err != nil {
					t.Errorf("Close: %v", err)
				}
				hp.Close()
				<-done
			}()
			proxyURL, err := url.Parse("http://" + listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			clientTransport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
			defer clientTransport.CloseIdleConnections()
			client := &http.Client{Transport: clientTransport, Timeout: 5 * time.Second}
			for i := 0; i < 3; i++ {
				req, err := http.NewRequest(http.MethodPost, upstream.URL, strings.NewReader(payload))
				if err != nil {
					t.Fatal(err)
				}
				var writeDone chan error
				if chunked {
					reader, writer := io.Pipe()
					req.Body = reader
					req.GetBody = nil
					req.ContentLength = -1
					writeDone = make(chan error, 1)
					go func() {
						_, err := io.WriteString(writer, payload[:1024])
						if err == nil {
							// The proxy must forward the prefix before the upload finishes.
							select {
							case <-prefixReceived:
								_, err = io.WriteString(writer, payload[1024:])
							case <-time.After(3 * time.Second):
								err = fmt.Errorf("upstream did not receive prefix before EOF")
							}
						}
						_ = writer.CloseWithError(err)
						writeDone <- err
					}()
				}
				resp, err := client.Do(req)
				if writeDone != nil {
					if writeErr := <-writeDone; writeErr != nil {
						t.Error(writeErr)
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				if err := resp.Body.Close(); err != nil {
					t.Errorf("Close: %v", err)
				}
				if err != nil {
					t.Fatal(err)
				}
				if string(body) != "complete response" {
					t.Fatalf("response body = %q", body)
				}
			}
		})
	}
}

func TestMatchReplaceRequestUpdatesFraming(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://example.test/", strings.NewReader("old"))
	req.Header.Set("Content-Length", "3")
	p := &Proxy{options: &Options{RequestMatchReplaceDSL: []string{`replace(replace(request, 'old', 'longer'), 'Content-Length: 3', 'Content-Length: 6')`}}}
	if err := p.MatchReplaceRequest(req); err != nil {
		t.Fatal(err)
	}
	if req.ContentLength != 6 {
		t.Fatalf("ContentLength = %d, want 6", req.ContentLength)
	}
	body, err := io.ReadAll(req.Body)
	if err := req.Body.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if err != nil || string(body) != "longer" {
		t.Fatalf("body = %q, %v", body, err)
	}
}

func TestMatchReplaceRequestNilBody(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://example.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := MatchReplaceRequest(req, []string{`replace(request, 'GET', 'POST')`}); err != nil {
		t.Fatal(err)
	}
	if req.Method != http.MethodPost {
		t.Fatalf("Method = %q, want POST", req.Method)
	}
}

func TestMatchReplaceRequestKeepsCustomHost(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://target.example.test/path", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "internal.example.test"
	req.RequestURI = req.URL.String()
	if err := MatchReplaceRequest(req, []string{`replace(request, '/path', '/v2')`}); err != nil {
		t.Fatal(err)
	}
	if req.Host != "internal.example.test" {
		t.Fatalf("Host = %q, want internal.example.test", req.Host)
	}
	if req.URL.Host != "target.example.test" || req.URL.Path != "/v2" {
		t.Fatalf("URL = %q, want http://target.example.test/v2", req.URL)
	}
}

func TestMatchReplaceRequestKeepsCustomHostOnCaseChange(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://target.example.test/api", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "internal.example.test"
	req.RequestURI = req.URL.String()
	if err := MatchReplaceRequest(req, []string{`replace(request, 'target.example.test', 'TARGET.example.test')`}); err != nil {
		t.Fatal(err)
	}
	if req.Host != "internal.example.test" {
		t.Fatalf("Host = %q, want internal.example.test", req.Host)
	}
	if req.URL.Host != "TARGET.example.test" || req.URL.Path != "/api" {
		t.Fatalf("URL = %q, want http://TARGET.example.test/api", req.URL)
	}
}

func TestMatchReplaceRequestOriginFormHostEdit(t *testing.T) {
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader("GET /path HTTP/1.1\r\nHost: old.example.test\r\n\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if err := MatchReplaceRequest(req, []string{`replace(request, 'Host: old.example.test', 'Host: new.example.test')`}); err != nil {
		t.Fatal(err)
	}
	if req.Host != "new.example.test" {
		t.Fatalf("Host = %q, want new.example.test", req.Host)
	}
}

func TestMatchReplaceResponseUpdatesFraming(t *testing.T) {
	resp := &http.Response{
		Status:        "200 OK",
		StatusCode:    http.StatusOK,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader("old")),
		ContentLength: 3,
	}
	resp.Header.Set("Content-Length", "3")
	p := &Proxy{options: &Options{ResponseMatchReplaceDSL: []string{`replace(replace(response, 'old', 'longer'), 'Content-Length: 3', 'Content-Length: 6')`}}}
	if err := p.MatchReplaceResponse(resp); err != nil {
		t.Fatal(err)
	}
	if resp.ContentLength != 6 {
		t.Fatalf("ContentLength = %d, want 6", resp.ContentLength)
	}
	body, err := io.ReadAll(resp.Body)
	if err := resp.Body.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if err != nil || string(body) != "longer" {
		t.Fatalf("body = %q, %v", body, err)
	}
}

func TestProxyForwardsPOSTBodyWithHAR(t *testing.T) {
	payload := strings.Repeat("HAR payload", 1024)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read upstream body: %v", err)
		}
		if string(got) != payload {
			t.Errorf("upstream body length = %d, want %d", len(got), len(payload))
		}
		_, _ = w.Write([]byte("complete response"))
	}))
	defer upstream.Close()
	harPath := filepath.Join(t.TempDir(), "traffic.har")
	l := logger.NewLogger(&logger.OptionsLogger{Elastic: &elastic.Options{}, Kafka: &kafka.Options{}, Verbosity: types.VerbositySilent, OutputHar: harPath})
	p := &Proxy{options: &Options{}, logger: l}
	hp := martian.NewProxy()
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	hp.SetRoundTripper(transport)
	hp.SetRequestModifier(p)
	hp.SetResponseModifier(p)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = hp.Serve(listener) }()
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		hp.Close()
		<-done
	}()
	proxyURL, err := url.Parse("http://" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	clientTransport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	defer clientTransport.CloseIdleConnections()
	client := &http.Client{Transport: clientTransport, Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodPost, upstream.URL, strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if closeErr := resp.Body.Close(); closeErr != nil {
		t.Errorf("Close: %v", closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "complete response" {
		t.Fatalf("response body = %q", body)
	}
	l.Close()
	data, err := os.ReadFile(harPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), payload[:32]) {
		t.Fatalf("HAR missing request body: %s", data)
	}
}

func waitLocalDNS(t *testing.T, p *Proxy) {
	t.Helper()
	go func() { _ = p.dnsServer.Run() }()
	host, port, err := net.SplitHostPort(p.dnsServer.Addr())
	if err != nil {
		t.Fatal(err)
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	target := net.JoinHostPort(host, port)
	req := new(dns.Msg)
	req.SetQuestion("ready.example.", dns.TypeA)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := dns.Exchange(req, target); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("DNS server at %s did not start", target)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestProxyDNSMapping(t *testing.T) {
	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	original := fastdialer.DefaultOptions
	fastdialer.DefaultOptions.MaxRetries = 1
	t.Cleanup(func() { fastdialer.DefaultOptions = original })
	for _, addr := range []string{"127.0.0.1:0", "127.0.0.2:0", "0.0.0.0:0", "[::1]:0", "[::]:0"} {
		t.Run(addr, func(t *testing.T) {
			probe, err := net.ListenPacket("udp", addr)
			if err != nil {
				t.Skipf("UDP listener unavailable: %v", err)
			}
			_ = probe.Close()
			p, err := NewProxy(&Options{
				ListenDNSAddr: addr,
				DNSMapping:    "proxify-mapping.test:192.0.2.123, proxify-v6.test:2001:db8::123, example.com:192.0.2.124, localhost:192.0.2.125",
				Elastic:       &elastic.Options{},
				Kafka:         &kafka.Options{},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer p.Stop()
			defer p.Dialer.Close()
			waitLocalDNS(t, p)
			data, err := p.Dialer.GetDNSData("proxify-mapping.test")
			if err != nil {
				t.Fatal(err)
			}
			if len(data.A) != 1 || data.A[0] != "192.0.2.123" {
				t.Fatalf("mapped A records = %v, want [192.0.2.123]", data.A)
			}
			data, err = p.Dialer.GetDNSData("proxify-v6.test")
			if err != nil {
				t.Fatal(err)
			}
			if len(data.AAAA) != 1 || data.AAAA[0] != "2001:db8::123" {
				t.Fatalf("mapped AAAA records = %v, want [2001:db8::123]", data.AAAA)
			}
			// A name the system resolvers can answer must still get the mapping.
			data, err = p.Dialer.GetDNSData("example.com")
			if err != nil {
				t.Fatal(err)
			}
			if len(data.A) != 1 || data.A[0] != "192.0.2.124" {
				t.Fatalf("mapped A records for a public name = %v, want [192.0.2.124]", data.A)
			}
			// A hosts file entry must not override the mapping either.
			data, err = p.Dialer.GetDNSData("localhost")
			if err != nil {
				t.Fatal(err)
			}
			if len(data.A) != 1 || data.A[0] != "192.0.2.125" {
				t.Fatalf("mapped A records for a hosts file name = %v, want [192.0.2.125]", data.A)
			}
		})
	}
}

func TestProxyDNSMappingWithoutListenAddr(t *testing.T) {
	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	original := fastdialer.DefaultOptions
	fastdialer.DefaultOptions.MaxRetries = 1
	t.Cleanup(func() { fastdialer.DefaultOptions = original })
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("UDP listener unavailable: %v", err)
	}
	_ = probe.Close()
	opts := &Options{
		DNSMapping: "example.com:192.0.2.124",
		Elastic:    &elastic.Options{},
		Kafka:      &kafka.Options{},
	}
	p, err := NewProxy(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	if p.dnsServer == nil {
		t.Fatal("DNS server was not created for -dns-mapping without -dns-addr")
	}
	defer p.Dialer.Close()
	if opts.ListenDNSAddr != "" {
		t.Fatalf("NewProxy changed caller's ListenDNSAddr to %q", opts.ListenDNSAddr)
	}
	if _, err := p.Dialer.GetDNSDataFromCache("localhost"); err == nil {
		t.Fatal("hosts file entry still overrides the DNS mapping")
	}
	waitLocalDNS(t, p)
	data, err := p.Dialer.GetDNSData("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(data.A) != 1 || data.A[0] != "192.0.2.124" {
		t.Fatalf("mapped A records = %v, want [192.0.2.124]", data.A)
	}
}

func TestProxyDNSMappingUsesFreePort(t *testing.T) {
	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	original := fastdialer.DefaultOptions
	fastdialer.DefaultOptions.MaxRetries = 1
	t.Cleanup(func() { fastdialer.DefaultOptions = original })
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("UDP listener unavailable: %v", err)
	}
	_ = probe.Close()
	first, err := NewProxy(&Options{
		DNSMapping: "one.example:192.0.2.126",
		Elastic:    &elastic.Options{},
		Kafka:      &kafka.Options{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Stop()
	defer first.Dialer.Close()
	second, err := NewProxy(&Options{
		DNSMapping: "two.example:192.0.2.127",
		Elastic:    &elastic.Options{},
		Kafka:      &kafka.Options{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Stop()
	defer second.Dialer.Close()
	if first.dnsServer.Addr() == second.dnsServer.Addr() {
		t.Fatalf("both mapping servers use %s", first.dnsServer.Addr())
	}
	waitLocalDNS(t, first)
	waitLocalDNS(t, second)
	data, err := first.Dialer.GetDNSData("one.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(data.A) != 1 || data.A[0] != "192.0.2.126" {
		t.Fatalf("first mapped A records = %v, want [192.0.2.126]", data.A)
	}
	data, err = second.Dialer.GetDNSData("two.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(data.A) != 1 || data.A[0] != "192.0.2.127" {
		t.Fatalf("second mapped A records = %v, want [192.0.2.127]", data.A)
	}
}

func TestMatchReplaceRequestUpdatesHost(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://old.example.test/path", nil)
	p := &Proxy{options: &Options{RequestMatchReplaceDSL: []string{`replace(request, 'old.example.test', 'new.example.test')`}}}
	if err := p.MatchReplaceRequest(req); err != nil {
		t.Fatal(err)
	}
	if req.Host != "new.example.test" {
		t.Errorf("Host = %q, want new.example.test", req.Host)
	}
	var wire strings.Builder
	if err := req.Write(&wire); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(wire.String(), "Host: new.example.test\r\n") {
		t.Errorf("serialized request still has the old Host: %s", wire.String())
	}
}

func TestMatchReplaceResponseUpdatesStatus(t *testing.T) {
	resp := &http.Response{
		Status: "200 OK", StatusCode: http.StatusOK,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: make(http.Header), Body: io.NopCloser(strings.NewReader("body")), ContentLength: 4,
	}
	p := &Proxy{options: &Options{ResponseMatchReplaceDSL: []string{`replace(response, '200 OK', '403 Forbidden')`}}}
	if err := p.MatchReplaceResponse(resp); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden || resp.Status != "403 Forbidden" {
		t.Errorf("status = %d %q, want 403 Forbidden", resp.StatusCode, resp.Status)
	}
	var wire strings.Builder
	if err := resp.Write(&wire); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(wire.String(), "HTTP/1.1 403 Forbidden\r\n") {
		t.Errorf("serialized response still has the old status: %s", wire.String())
	}
}

func TestSkipMITM(t *testing.T) {
	tests := []struct {
		name    string
		options Options
		host    string
		want    bool
	}{
		{"default intercepts", Options{}, "example.com:443", false},
		{"passthrough match", Options{PassThrough: []string{`example\.com`}}, "example.com:443", true},
		{"passthrough miss", Options{PassThrough: []string{`example\.com`}}, "other.test:443", false},
		{"inspect match", Options{Inspect: []string{`example\.com`}}, "api.example.com:443", false},
		{"inspect miss", Options{Inspect: []string{`example\.com`}}, "other.test:443", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Proxy{options: &tt.options}
			req := httptest.NewRequest(http.MethodConnect, "http://"+tt.host, nil)
			req.Host = tt.host
			if got := p.skipMITM(req); got != tt.want {
				t.Errorf("skipMITM(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}
}

func TestUpstreamSOCKS5ProxyURLAndBareHost(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("via-socks5"))
	}))
	defer upstream.Close()

	for _, tc := range []struct {
		name     string
		withAuth bool
		format   func(addr string) string
	}{
		{
			name:   "socks5 URL scheme",
			format: func(addr string) string { return "socks5://" + addr },
		},
		{
			name:     "socks5 URL scheme with credentials",
			withAuth: true,
			format:   func(addr string) string { return "socks5://alice:secret@" + addr },
		},
		{
			name:   "bare host port",
			format: func(addr string) string { return addr },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialed atomic.Int32
			opts := []socks5.Option{
				socks5.WithLogger(socks5.NewLogger(nil)),
				socks5.WithDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
					dialed.Add(1)
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				}),
			}
			if tc.withAuth {
				creds := socks5.StaticCredentials{"alice": "secret"}
				opts = append(opts, socks5.WithAuthMethods([]socks5.Authenticator{socks5.UserPassAuthenticator{Credentials: creds}}))
			}
			srv := socks5.NewServer(opts...)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			go func() { _ = srv.Serve(ln) }()

			proxyEntry := tc.format(ln.Addr().String())
			rrDialer, err := newSOCKS5ProxyRoundRobinDialer(1, []string{proxyEntry})
			if err != nil {
				t.Fatalf("newSOCKS5ProxyRoundRobinDialer failed: %v", err)
			}
			fdOpts := fastdialer.DefaultOptions
			fdOpts.ProxyDialer = rrDialer.proxyDialer()
			fd, err := fastdialer.NewDialer(fdOpts)
			if err != nil {
				t.Fatalf("fastdialer.NewDialer failed: %v", err)
			}
			defer fd.Close()
			p := &Proxy{
				options: &Options{UpstreamSOCKS5Proxies: []string{proxyEntry}},
				Dialer:  fd,
			}
			rt, err := p.getRoundTripper()
			if err != nil {
				t.Fatalf("getRoundTripper failed: %v", err)
			}
			if hrt, ok := rt.(*hopByHopRoundTripper); ok {
				defer hrt.h1.CloseIdleConnections()
				defer hrt.h2.CloseIdleConnections()
			}
			client := &http.Client{Transport: rt, Timeout: 5 * time.Second}
			resp, err := client.Get(upstream.URL)
			if err != nil {
				t.Fatalf("plain HTTP via upstream SOCKS5 failed: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if string(body) != "via-socks5" {
				t.Fatalf("got body %q, want via-socks5", body)
			}
			if dialed.Load() == 0 {
				t.Fatal("expected plain HTTP request to dial through SOCKS5 proxy")
			}

			u, _ := url.Parse(upstream.URL)
			conn, err := rrDialer.Dial("tcp", u.Host)
			if err != nil {
				t.Fatalf("round-robin dialer failed: %v", err)
			}
			_ = conn.Close()
		})
	}
}

func TestEvalFilterDSLNeverPanicsOnNonBool(t *testing.T) {
	m := map[string]interface{}{"body": "abc", "status_code": 200}
	for expr, want := range map[string]bool{
		"len(body)":                 false, // number, not a bool
		"body":                      false, // string
		"status_code == 200":        true,
		"status_code == 404":        false,
		"contains(body, 'b')":       true,
		"this is not valid dsl ((":  false,
		"undefined_variable == 'x'": false,
	} {
		got := false
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%q panicked: %v", expr, r)
				}
			}()
			got = evalFilterDSL("response", expr, m)
		}()
		if got != want {
			t.Errorf("%q = %v, want %v", expr, got, want)
		}
	}
}

func TestMatchReplaceRequestHonorsRewrittenHostHeader(t *testing.T) {
	p := &Proxy{options: &Options{RequestMatchReplaceDSL: []string{`replace(request, "Host: example.com", "Host: other.test")`}}}
	req, _ := http.NewRequest(http.MethodGet, "http://example.com/a", nil)
	req.Host = "example.com"
	req.RequestURI = ""
	req.Body = http.NoBody
	if err := p.MatchReplaceRequest(req); err != nil {
		t.Fatal(err)
	}
	if req.Host != "other.test" {
		t.Errorf("Host = %q, want other.test", req.Host)
	}
}

func TestMatchReplaceRequestKeepsSchemeAndHost(t *testing.T) {
	p := &Proxy{options: &Options{RequestMatchReplaceDSL: []string{`replace(request, "/old", "/new")`}}}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com:8443/old?x=1", nil)
	req.RequestURI = "/old?x=1"
	req.Body = http.NoBody
	if err := p.MatchReplaceRequest(req); err != nil {
		t.Fatal(err)
	}
	if got := req.URL.String(); got != "https://example.com:8443/new?x=1" {
		t.Errorf("URL = %q, want https://example.com:8443/new?x=1", got)
	}
}

func TestRoundTripperDoesNotAddAcceptEncoding(t *testing.T) {
	p := &Proxy{options: &Options{}}
	rt, err := p.getRoundTripper()
	if err != nil {
		t.Fatal(err)
	}
	// the round tripper splits HTTP/1 and HTTP/2; both must keep bodies as sent
	hop, ok := rt.(*hopByHopRoundTripper)
	if !ok {
		t.Fatalf("unexpected round tripper %T", rt)
	}
	if !hop.h1.DisableCompression || !hop.h2.DisableCompression {
		t.Errorf("both transports must set DisableCompression so absent Accept-Encoding stays absent")
	}
}
