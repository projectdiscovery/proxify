package proxify

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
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

func TestToStringSlice(t *testing.T) {
	tests := []struct {
		name     string
		urls     []*url.URL
		expected []string
	}{
		{
			name:     "single",
			urls:     []*url.URL{{Scheme: "http", Host: "localhost:8080"}},
			expected: []string{"http://localhost:8080"},
		},
		{
			name: "multiple",
			urls: []*url.URL{
				{Scheme: "http", Host: "localhost:8080"},
				{Scheme: "socks5", User: url.UserPassword("user", "pass"), Host: "localhost:8081"},
			},
			expected: []string{"http://localhost:8080", "socks5://user:pass@localhost:8081"},
		},
		{
			name:     "empty",
			urls:     []*url.URL{},
			expected: []string{},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if actual := toStringSlice(test.urls); !reflect.DeepEqual(actual, test.expected) {
				t.Errorf("toStringSlice() actual = %v, expected = %v", actual, test.expected)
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
