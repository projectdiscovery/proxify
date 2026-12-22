package proxify

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
)

// helloRecorder is an HTTPS server that keeps the last ClientHello it saw.
func helloRecorder(t *testing.T) (*httptest.Server, func() *tls.ClientHelloInfo) {
	t.Helper()
	hellos := make(chan *tls.ClientHelloInfo, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto)
	}))
	srv.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		select {
		case <-hellos:
		default:
		}
		hellos <- h
		return nil, nil
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, func() *tls.ClientHelloInfo { return <-hellos }
}

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func TestTLSImpersonate(t *testing.T) {
	const ja3Ciphers = "4865-4866-4867-49195-49199"
	for _, tt := range []struct {
		name  string
		value string
		check func(t *testing.T, h *tls.ClientHelloInfo)
	}{
		{"off", "", func(t *testing.T, h *tls.ClientHelloInfo) {
			if slices.ContainsFunc(h.CipherSuites, isGREASE) {
				t.Fatal("Go client hello carries GREASE")
			}
		}},
		{"chrome", "chrome", func(t *testing.T, h *tls.ClientHelloInfo) {
			if !slices.ContainsFunc(h.CipherSuites, isGREASE) {
				t.Fatalf("chrome hello has no GREASE cipher: %x", h.CipherSuites)
			}
			if !slices.Equal(h.SupportedProtos, []string{"http/1.1"}) {
				t.Fatalf("ALPN = %v, want [http/1.1]", h.SupportedProtos)
			}
		}},
		{"random", "random", nil},
		{"ja3", "771," + ja3Ciphers + ",0-23-65281-10-11-35-16-5-13-18-51-45-43,29-23-24,0", func(t *testing.T, h *tls.ClientHelloInfo) {
			want := []uint16{4865, 4866, 4867, 49195, 49199}
			if !slices.Equal(h.CipherSuites, want) {
				t.Fatalf("cipher suites = %v, want %v", h.CipherSuites, want)
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv, lastHello := helloRecorder(t)
			p := &Proxy{options: &Options{TLSImpersonate: tt.value}, Dialer: newTestDialer(t, nil)}
			rt, err := p.getRoundTripper()
			if err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if tt.value != "" && string(body) != "HTTP/1.1" {
				t.Fatalf("impersonated request used %s", body)
			}
			if tt.check != nil {
				tt.check(t, lastHello())
			}
		})
	}
}

func TestTLSImpersonateRejectsInvalidValue(t *testing.T) {
	p := &Proxy{options: &Options{TLSImpersonate: "firefox"}}
	if _, err := p.getRoundTripper(); err == nil {
		t.Fatal("invalid -tls-impersonate value was accepted")
	}
}

// connectProxy is an HTTP proxy that tunnels CONNECT and records the targets.
func connectProxy(t *testing.T) (addr string, targets func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		seen = append(seen, r.Host)
		mu.Unlock()
		dst, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			_ = dst.Close()
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { _, _ = io.Copy(dst, conn); _ = dst.Close() }()
		go func() { _, _ = io.Copy(conn, dst); _ = conn.Close() }()
	}))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

// The upstream proxy chain lives in the dialer, so the impersonated hello has
// to travel through the proxy tunnel and still reach the server unchanged.
func TestTLSImpersonateThroughUpstreamHTTPProxy(t *testing.T) {
	srv, lastHello := helloRecorder(t)
	proxyAddr, targets := connectProxy(t)
	upstream, err := newHTTPProxyRoundRobinDialer(1, []string{"http://" + proxyAddr})
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{
		options: &Options{TLSImpersonate: "chrome"},
		Dialer:  newTestDialer(t, func(o *fastdialer.Options) { o.ProxyDialer = upstream.proxyDialer() }),
	}
	rt, err := p.getRoundTripper()
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "HTTP/1.1" {
		t.Fatalf("impersonated request used %s", body)
	}
	if got := targets(); len(got) != 1 || got[0] != srv.Listener.Addr().String() {
		t.Fatalf("proxy tunnelled %v, want only %s", got, srv.Listener.Addr())
	}
	if h := lastHello(); !slices.ContainsFunc(h.CipherSuites, isGREASE) {
		t.Fatalf("hello through the proxy is not impersonated: %x", h.CipherSuites)
	}
}
