package proxify

import (
	"encoding/base64"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestNewHTTPProxyRoundRobinDialer(t *testing.T) {
	tests := []struct {
		name            string
		upstreamProxies []string
		shouldThrowErr  bool
	}{
		{
			name:            "empty",
			upstreamProxies: []string{},
			shouldThrowErr:  true,
		},
		{
			name:            "one",
			upstreamProxies: []string{"http://localhost:7777"},
			shouldThrowErr:  false,
		},
		{
			name:            "multiple",
			upstreamProxies: []string{"http://localhost:7777", "http://localhost:9999"},
			shouldThrowErr:  false,
		},
		{
			name:            "invalid",
			upstreamProxies: []string{"http://:invalid"},
			shouldThrowErr:  true,
		},
		{
			name:            "no scheme",
			upstreamProxies: []string{"localhost:7777"},
			shouldThrowErr:  false,
		},
		{
			name:            "no scheme ip",
			upstreamProxies: []string{"127.0.0.1:7777"},
			shouldThrowErr:  false,
		},
		{
			name:            "empty host",
			upstreamProxies: []string{"http://"},
			shouldThrowErr:  true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual, actualErr := newHTTPProxyRoundRobinDialer(1, test.upstreamProxies)
			if (actualErr != nil) != test.shouldThrowErr {
				t.Errorf("newHTTPProxyRoundRobinDialer() actualErr = %v, shouldThrowErr = %v", actualErr, test.shouldThrowErr)
				return
			}
			if !test.shouldThrowErr && actual == nil {
				t.Errorf("newHTTPProxyRoundRobinDialer() actual = %v, expected non-nil", actual)
			}
		})
	}
}

func TestHTTPProxyDialerDefaultPort(t *testing.T) {
	dialer, err := newHTTPProxyRoundRobinDialer(1, []string{"http://user:pass@proxy.example"})
	if err != nil {
		t.Fatal(err)
	}
	if got := dialer.dialers["http://user:pass@proxy.example"].(*httpProxyDialer).proxyURL.Host; got != "proxy.example:80" {
		t.Fatalf("proxy host = %q, want proxy.example:80", got)
	}
}

// An https upstream is dialed without TLS, so it must not get the plain-text
// port 80, where its credentials would go out in the clear.
func TestHTTPProxyDialerNoDefaultPortForHTTPS(t *testing.T) {
	dialer, err := newHTTPProxyRoundRobinDialer(1, []string{"https://user:pass@proxy.example"})
	if err != nil {
		t.Fatal(err)
	}
	if got := dialer.dialers["https://user:pass@proxy.example"].(*httpProxyDialer).proxyURL.Host; got != "proxy.example" {
		t.Fatalf("proxy host = %q, want proxy.example", got)
	}
}

func TestHTTPProxyDialerNoScheme(t *testing.T) {
	tests := []struct {
		input, name, host string
	}{
		{"localhost:7777", "http://localhost:7777", "localhost:7777"},
		{"127.0.0.1:7777", "http://127.0.0.1:7777", "127.0.0.1:7777"},
		{"proxy.example", "http://proxy.example", "proxy.example:80"},
	}
	for _, test := range tests {
		dialer, err := newHTTPProxyRoundRobinDialer(1, []string{test.input})
		if err != nil {
			t.Fatalf("%s: %v", test.input, err)
		}
		d, ok := dialer.dialers[test.name].(*httpProxyDialer)
		if !ok {
			t.Fatalf("%s: no dialer named %s", test.input, test.name)
		}
		if got := d.proxyURL.Host; got != test.host {
			t.Errorf("%s: proxy host = %q, want %q", test.input, got, test.host)
		}
	}
}

func TestNewSOCKS5ProxyRoundRobinDialer(t *testing.T) {
	tests := []struct {
		name            string
		upstreamProxies []string
		shouldThrowErr  bool
	}{
		{
			name:            "empty",
			upstreamProxies: []string{},
			shouldThrowErr:  true,
		},
		{
			name:            "one",
			upstreamProxies: []string{"socks5://localhost:10070"},
			shouldThrowErr:  false,
		},
		{
			name:            "multiple",
			upstreamProxies: []string{"socks5://localhost:10070", "socks5://localhost:10090"},
			shouldThrowErr:  false,
		},
		{
			name:            "invalid",
			upstreamProxies: []string{"socks5://:invalid"},
			shouldThrowErr:  true,
		},
		{
			name:            "auth",
			upstreamProxies: []string{"socks5://user:pass@localhost:10070"},
			shouldThrowErr:  false,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual, actualErr := newSOCKS5ProxyRoundRobinDialer(1, test.upstreamProxies)
			if (actualErr != nil) != test.shouldThrowErr {
				t.Errorf("newSOCKS5ProxyRoundRobinDialer() actualErr = %v, shouldThrowErr = %v", actualErr, test.shouldThrowErr)
				return
			}
			if !test.shouldThrowErr && actual == nil {
				t.Errorf("newSOCKS5ProxyRoundRobinDialer() actual = %v, expected non-nil", actual)
			}
		})
	}
}

func TestUpstreamRoundRobinDialerClampsRequestsNumber(t *testing.T) {
	alternating := []string{"http://a", "http://b", "http://a", "http://b", "http://a", "http://b"}
	single := []string{"http://a", "http://a", "http://a", "http://a", "http://a", "http://a"}
	tests := []struct {
		name     string
		requests int
		want     []string
	}{
		{"zero", 0, alternating},
		{"negative", -1, alternating},
		{"min int32", math.MinInt32, alternating},
		{"one", 1, alternating},
		{"max int32", math.MaxInt32, single},
	}
	if int64(math.MaxInt32)+1 <= int64(math.MaxInt) {
		above := int64(math.MaxInt32) + 1
		tests = append(tests, struct {
			name     string
			requests int
			want     []string
		}{"above int32", int(above), single})
	}
	if int64(1)<<32 <= int64(math.MaxInt) {
		wraps := int64(1) << 32
		tests = append(tests, struct {
			name     string
			requests int
			want     []string
		}{"wraps to zero", int(wraps), single})
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual, err := newHTTPProxyRoundRobinDialer(test.requests, []string{"http://a", "http://b"})
			if err != nil {
				t.Fatal(err)
			}
			httpTransport := actual.robin
			for i, want := range test.want {
				if got := httpTransport.Next(); got != want {
					t.Fatalf("http request %d: got %q, want %q", i+1, got, want)
				}
			}

			socksActual, err := newSOCKS5ProxyRoundRobinDialer(test.requests, []string{"socks5://a", "socks5://b"})
			if err != nil {
				t.Fatal(err)
			}
			socksTransport := socksActual.robin
			for i, want := range test.want {
				want = strings.Replace(want, "http://", "socks5://", 1)
				if got := socksTransport.Next(); got != want {
					t.Fatalf("socks5 request %d: got %q, want %q", i+1, got, want)
				}
			}
		})
	}
}

func TestHTTPProxyDialerCredentials(t *testing.T) {
	for _, credentials := range []struct {
		name string
		user *url.Userinfo
		want string
	}{
		{"plain", url.UserPassword("user", "pass"), "user:pass"},
		{"escaped password", url.UserPassword("user", "p@ss:word/%"), "user:p@ss:word/%"},
		{"escaped username", url.UserPassword("user@example.com", "pass"), "user@example.com:pass"},
		{"username only", url.User("user"), "user:"},
	} {
		t.Run(credentials.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				want := "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials.want))
				if got := r.Header.Get("Proxy-Authorization"); got != want {
					t.Errorf("Proxy-Authorization = %q, want %q", got, want)
					w.WriteHeader(http.StatusProxyAuthRequired)
					return
				}
				if r.Method != http.MethodConnect {
					t.Errorf("method = %s, want CONNECT", r.Method)
				}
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
			proxyURL := &url.URL{Scheme: "http", Host: strings.TrimPrefix(server.URL, "http://"), User: credentials.user}
			dialer, err := newHTTPProxyRoundRobinDialer(1, []string{proxyURL.String()})
			if err != nil {
				t.Fatal(err)
			}
			conn, err := dialer.Dial("tcp", "example.com:443")
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
		})
	}
}
