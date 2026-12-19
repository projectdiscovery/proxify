package proxify

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/projectdiscovery/martian/v3"
	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/proxify/pkg/logger"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
	"golang.org/x/net/proxy"
)

func startAuthProxy(t *testing.T, auth string) string {
	t.Helper()
	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	creds, err := parseCredentials(auth)
	if err != nil {
		t.Fatal(err)
	}
	l := logger.NewLogger(&logger.OptionsLogger{Elastic: &elastic.Options{}, Kafka: &kafka.Options{}, Verbosity: types.VerbositySilent})
	t.Cleanup(l.Close)
	p := &Proxy{options: &Options{}, logger: l, auth: creds}
	hp := martian.NewProxy()
	hp.Miscellaneous.StripProxyHeaders = p.auth == nil
	hp.SetRoundTripper(&http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}})
	hp.SetMITM(certs.GetMitMConfig())
	hp.SetRequestModifier(p)
	hp.SetResponseModifier(p)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = hp.Serve(ln) }()
	t.Cleanup(func() { _ = ln.Close(); hp.Close() })
	return ln.Addr().String()
}

func TestListenerAuthHTTP(t *testing.T) {
	gotProxyAuth := make(chan string, 4)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProxyAuth <- r.Header.Get("Proxy-Authorization")
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	addr := startAuthProxy(t, "user:secret")

	for _, tt := range []struct {
		name     string
		userinfo *url.Userinfo
		want     int
	}{
		{"no credentials", nil, http.StatusProxyAuthRequired},
		{"wrong password", url.UserPassword("user", "nope"), http.StatusProxyAuthRequired},
		{"valid", url.UserPassword("user", "secret"), http.StatusOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			proxyURL := &url.URL{Scheme: "http", Host: addr, User: tt.userinfo}
			tr := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
			defer tr.CloseIdleConnections()
			resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tt.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.want)
			}
			if tt.want == http.StatusOK {
				if got := <-gotProxyAuth; got != "" {
					t.Errorf("upstream received Proxy-Authorization %q", got)
				}
			}
		})
	}
}

func TestListenerAuthCONNECT(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "secure ok")
	}))
	defer upstream.Close()
	addr := startAuthProxy(t, "user:secret")

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	req, _ := http.NewRequest(http.MethodConnect, "//"+upstream.Listener.Addr().String(), nil)
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("unauthenticated CONNECT status = %d, want 407", res.StatusCode)
	}

	proxyURL := &url.URL{Scheme: "http", Host: addr, User: url.UserPassword("user", "secret")}
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "secure ok" {
		t.Fatalf("authenticated MITM request = %d %q", resp.StatusCode, body)
	}
}

func TestListenerAuthSOCKS5(t *testing.T) {
	// HTTPS target: plain HTTP through the SOCKS5 listener needs
	// projectdiscovery/martian fixes that are not released yet.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	httpAddr := freeAddr(t)
	socksAddr := freeAddr(t)
	p, err := NewProxy(&Options{
		ListenAddrHTTP:   httpAddr,
		ListenAddrSOCKS5: socksAddr,
		Auth:             "user:secret",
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
	waitListening(t, httpAddr)

	for _, tt := range []struct {
		name string
		auth *proxy.Auth
		ok   bool
	}{
		{"no credentials", nil, false},
		{"valid", &proxy.Auth{User: "user", Password: "secret"}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dialer, err := proxy.SOCKS5("tcp", socksAddr, tt.auth, proxy.Direct)
			if err != nil {
				t.Fatal(err)
			}
			tr := &http.Transport{Dial: dialer.Dial, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:staticcheck
			defer tr.CloseIdleConnections()
			resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(upstream.URL)
			if !tt.ok {
				if err == nil {
					_ = resp.Body.Close()
					t.Fatal("SOCKS5 without credentials was accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(body) != "ok" {
				t.Fatalf("body = %q", body)
			}
		})
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func waitListening(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s did not start listening", addr)
}

func TestParseCredentials(t *testing.T) {
	for _, s := range []string{"nocolon", ":pass"} {
		if _, err := parseCredentials(s); err == nil {
			t.Errorf("parseCredentials(%q) accepted invalid input", s)
		}
	}
	c, err := parseCredentials("user:pa:ss")
	if err != nil || c.user != "user" || c.pass != "pa:ss" {
		t.Errorf("parseCredentials kept %+v, %v", c, err)
	}
}
