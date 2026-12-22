package proxify

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	rbtransport "github.com/projectdiscovery/roundrobin/transport"
	"golang.org/x/net/proxy"
)

func clampRequestsNumber(requestsNumber int) int {
	if requestsNumber < 1 {
		return 1
	}
	if requestsNumber > math.MaxInt32 {
		return math.MaxInt32
	}
	return requestsNumber
}

type httpProxyDialer struct {
	proxyURL *url.URL
	forward  proxy.Dialer
}

// Dial connects to the address using the HTTP proxy.
func (d *httpProxyDialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

// DialContext connects to the address using the HTTP proxy, giving up on the
// CONNECT exchange when ctx is done.
func (d *httpProxyDialer) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	var conn net.Conn
	var err error
	if cd, ok := d.forward.(proxy.ContextDialer); ok {
		conn, err = cd.DialContext(ctx, "tcp", d.proxyURL.Host)
	} else {
		conn, err = d.forward.Dial("tcp", d.proxyURL.Host)
	}
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	connectReq := &http.Request{
		Method: "CONNECT",
		URL:    &url.URL{Opaque: addr},
		Host:   addr,
		Header: make(http.Header),
	}
	if d.proxyURL.User != nil {
		password, _ := d.proxyURL.User.Password()
		userinfo := d.proxyURL.User.Username() + ":" + password
		encodedUserinfo := base64.StdEncoding.EncodeToString([]byte(userinfo))
		connectReq.Header.Set("Proxy-Authorization", "Basic "+encodedUserinfo)
	}

	if err := connectReq.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, connectReq)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("unexpected response from proxy: %s", resp.Status)
	}

	return conn, nil
}

// roundRobinDialer dials through upstream proxies in turn, switching after
// the configured number of requests.
type roundRobinDialer struct {
	dialers map[string]proxy.Dialer
	names   []string
	robin   *rbtransport.RoundTransport
}

func newRoundRobinDialer(requestsNumber int, names []string, dialers map[string]proxy.Dialer) (*roundRobinDialer, error) {
	robin, err := rbtransport.NewWithOptions(clampRequestsNumber(requestsNumber), names...)
	if err != nil {
		return nil, err
	}
	return &roundRobinDialer{dialers: dialers, names: names, robin: robin}, nil
}

// next returns the upstream proxy for the next request.
func (d *roundRobinDialer) next() string {
	return d.robin.Next()
}

// proxyDialer returns d in the form fastdialer takes.
func (d *roundRobinDialer) proxyDialer() *proxy.Dialer {
	var pd proxy.Dialer = d
	return &pd
}

type upstreamKey struct{}

// withUpstream pins the dials made with ctx to one upstream proxy, so a
// request that was already counted is not counted again by its dial.
func withUpstream(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, upstreamKey{}, name)
}

// Dial connects to the address through the next upstream proxy.
func (d *roundRobinDialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

// DialContext connects to the address through the upstream proxy pinned in
// ctx, or the next one when none is.
func (d *roundRobinDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	name, ok := ctx.Value(upstreamKey{}).(string)
	if !ok {
		name = d.next()
	}
	dialer, ok := d.dialers[name]
	if !ok {
		return nil, fmt.Errorf("no matching proxy dialer found")
	}
	if cd, ok := dialer.(proxy.ContextDialer); ok {
		return cd.DialContext(ctx, network, addr)
	}
	return dialer.Dial(network, addr)
}

func newHTTPProxyRoundRobinDialer(requestsNumber int, upstreamProxies []string) (*roundRobinDialer, error) {
	if len(upstreamProxies) == 0 {
		return nil, fmt.Errorf("proxy URLs cannot be empty")
	}

	names := make([]string, 0, len(upstreamProxies))
	dialers := make(map[string]proxy.Dialer)
	for _, proxyAddr := range upstreamProxies {
		normalized := proxyAddr
		if !strings.Contains(normalized, "://") {
			normalized = "http://" + normalized
		}
		proxyURL, err := url.Parse(normalized)
		if err != nil {
			return nil, err
		}
		if proxyURL.Host == "" {
			return nil, fmt.Errorf("invalid http proxy address %q", proxyAddr)
		}
		name := proxyURL.String()
		if proxyURL.Port() == "" && proxyURL.Scheme == "http" {
			proxyURL.Host = net.JoinHostPort(proxyURL.Hostname(), "80")
		}
		names = append(names, name)
		dialers[name] = &httpProxyDialer{proxyURL: proxyURL, forward: proxy.Direct}
	}
	return newRoundRobinDialer(requestsNumber, names, dialers)
}

func newSOCKS5Dialer(proxyAddr string) (proxy.Dialer, *url.URL, error) {
	normalized := proxyAddr
	if !strings.Contains(normalized, "://") {
		normalized = "socks5://" + normalized
	}
	proxyURL, err := url.Parse(normalized)
	if err != nil {
		return nil, nil, err
	}
	if proxyURL.Host == "" {
		return nil, nil, fmt.Errorf("invalid socks5 proxy address %q", proxyAddr)
	}
	dialer, err := proxy.FromURL(proxyURL, proxy.Direct)
	if err != nil {
		return nil, nil, err
	}
	return dialer, proxyURL, nil
}

func newSOCKS5ProxyRoundRobinDialer(requestsNumber int, upstreamProxies []string) (*roundRobinDialer, error) {
	if len(upstreamProxies) == 0 {
		return nil, fmt.Errorf("proxy URLs cannot be empty")
	}

	names := make([]string, 0, len(upstreamProxies))
	dialers := make(map[string]proxy.Dialer)
	for _, proxyAddr := range upstreamProxies {
		dialer, proxyURL, err := newSOCKS5Dialer(proxyAddr)
		if err != nil {
			return nil, err
		}
		names = append(names, proxyURL.String())
		dialers[proxyURL.String()] = dialer
	}
	return newRoundRobinDialer(requestsNumber, names, dialers)
}
