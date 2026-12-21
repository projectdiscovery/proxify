package proxify

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"

	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
	"github.com/things-go/go-socks5"
)

// newUpstreamRotationProxy builds the proxy through NewProxy, so the upstream
// dialers come from the same path a -hp / -sp run takes.
func newUpstreamRotationProxy(t *testing.T, options *Options) *Proxy {
	t.Helper()
	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	options.Elastic = &elastic.Options{}
	options.Kafka = &kafka.Options{}
	options.Verbosity = types.VerbositySilent
	p, err := NewProxy(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.logger.Close)
	return p
}

// dialThroughUpstream opens six connections, which is two rounds of -c 3.
func dialThroughUpstream(t *testing.T, p *Proxy, order *[]int, mu *sync.Mutex) {
	t.Helper()
	for i := 0; i < 6; i++ {
		conn, err := p.Dialer.Dial(context.Background(), "tcp", "1.1.1.1:443")
		if err != nil {
			t.Fatalf("dial %d failed: %v", i, err)
		}
		_ = conn.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	want := []int{0, 0, 0, 1, 1, 1}
	if !reflect.DeepEqual(*order, want) {
		t.Errorf("upstream proxies used in order %v, want %v", *order, want)
	}
}

// -c is the number of requests proxify sends through one upstream HTTP proxy
// before it switches to the next one.
func TestUpstreamHTTPProxyHonorsRequestsNumber(t *testing.T) {
	var mu sync.Mutex
	var order []int
	var proxies []string
	for i := 0; i < 2; i++ {
		i := i
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			order = append(order, i)
			mu.Unlock()
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
			_ = rw.Flush()
		}))
		defer server.Close()
		proxies = append(proxies, server.URL)
	}

	p := newUpstreamRotationProxy(t, &Options{
		UpstreamHTTPProxies:         proxies,
		UpstreamProxyRequestsNumber: 3,
	})
	dialThroughUpstream(t, p, &order, &mu)
}

// Same rotation for the upstream SOCKS5 proxies.
func TestUpstreamSOCKS5ProxyHonorsRequestsNumber(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Close() }()
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	var mu sync.Mutex
	var order []int
	var proxies []string
	for i := 0; i < 2; i++ {
		i := i
		server := socks5.NewServer(
			socks5.WithLogger(socks5.NewLogger(log.New(io.Discard, "", 0))),
			socks5.WithDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
				mu.Lock()
				order = append(order, i)
				mu.Unlock()
				// count the connection, then reach a local target so the relay
				// in the test proxy does not fail
				return (&net.Dialer{}).DialContext(ctx, "tcp", target.Addr().String())
			}),
		)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() { _ = server.Serve(ln) }()
		proxies = append(proxies, "socks5://"+ln.Addr().String())
	}

	p := newUpstreamRotationProxy(t, &Options{
		UpstreamSOCKS5Proxies:       proxies,
		UpstreamProxyRequestsNumber: 3,
	})
	dialThroughUpstream(t, p, &order, &mu)
}

// An HTTP/2 target multiplexes requests over one connection, so -c has to
// count requests rather than dials.
func TestUpstreamRotationCountsHTTP2Requests(t *testing.T) {
	var mu sync.Mutex
	upstreamOf := map[string]int{} // tunnel source address -> upstream index
	var order []int

	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		order = append(order, upstreamOf[r.RemoteAddr])
		mu.Unlock()
		if r.ProtoMajor != 2 {
			t.Errorf("request reached the target over %s, want HTTP/2", r.Proto)
		}
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()

	var proxies []string
	for i := 0; i < 2; i++ {
		i := i
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			out, err := net.Dial("tcp", r.Host)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			upstreamOf[out.LocalAddr().String()] = i
			mu.Unlock()
			in, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
			_ = rw.Flush()
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			_, _ = io.Copy(in, out)
			_ = in.Close()
		}))
		defer server.Close()
		proxies = append(proxies, server.URL)
	}

	p := newUpstreamRotationProxy(t, &Options{
		UpstreamHTTPProxies:         proxies,
		UpstreamProxyRequestsNumber: 3,
	})
	rt, err := p.getRoundTripper()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		req, _ := http.NewRequest(http.MethodGet, target.URL, nil)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	mu.Lock()
	defer mu.Unlock()
	if want := []int{0, 0, 0, 1, 1, 1}; !reflect.DeepEqual(order, want) {
		t.Errorf("requests went through upstream proxies %v, want %v", order, want)
	}
}
