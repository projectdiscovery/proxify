package proxify

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/martian/v3"
	"github.com/projectdiscovery/proxify/pkg/logger"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
)

func TestRequestBlockDSL(t *testing.T) {
	testRequestBlockDSL(t, nil)
}

// A library response callback must still see the 403, not martian's empty 200.
func TestRequestBlockDSLResponseCallback(t *testing.T) {
	testRequestBlockDSL(t, func(*http.Response, *martian.Context) error { return nil })
}

func testRequestBlockDSL(t *testing.T, onResponse OnResponseFunc) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream")
	}))
	defer upstream.Close()

	l := logger.NewLogger(&logger.OptionsLogger{Elastic: &elastic.Options{}, Kafka: &kafka.Options{}, Verbosity: types.VerbositySilent})
	defer l.Close()
	p := &Proxy{options: &Options{RequestBlockDSL: []string{"contains(path, '/ads')", "method == 'DELETE'"}, OnResponseCallback: onResponse}, logger: l}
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
		_ = listener.Close()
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

	for _, tc := range []struct {
		method, path string
		status       int
		body         string
		hits         int32
	}{
		{http.MethodGet, "/ads/banner.js", http.StatusForbidden, "Blocked by proxify\n", 0},
		{http.MethodDelete, "/items/1", http.StatusForbidden, "Blocked by proxify\n", 0},
		{http.MethodGet, "/items/1", http.StatusOK, "upstream", 1},
	} {
		req, err := http.NewRequest(tc.method, upstream.URL+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != tc.status || string(body) != tc.body {
			t.Errorf("%s %s: got %d %q, want %d %q", tc.method, tc.path, resp.StatusCode, body, tc.status, tc.body)
		}
		if got := hits.Load(); got != tc.hits {
			t.Errorf("%s %s: upstream hits = %d, want %d", tc.method, tc.path, got, tc.hits)
		}
	}
}
