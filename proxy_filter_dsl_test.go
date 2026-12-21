package proxify

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/projectdiscovery/martian/v3"
	"github.com/projectdiscovery/proxify/pkg/logger"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
)

func newFilterTestProxy(t *testing.T, options *Options) *Proxy {
	t.Helper()
	p := &Proxy{
		options: options,
		logger: logger.NewLogger(&logger.OptionsLogger{
			OutputFolder: t.TempDir(),
			Elastic:      &elastic.Options{},
			Kafka:        &kafka.Options{},
		}),
	}
	t.Cleanup(p.Stop)
	return p
}

func newFilterTestRequest(t *testing.T) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	conn, peer := net.Pipe()
	t.Cleanup(func() {
		_ = conn.Close()
		_ = peer.Close()
	})
	_, remove, err := martian.TestContext(req, conn, bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn)))
	if err != nil {
		t.Fatalf("could not create the martian context: %s", err)
	}
	t.Cleanup(remove)
	return req
}

func TestNonBoolRequestFilterDSLDoesNotPanic(t *testing.T) {
	p := newFilterTestProxy(t, &Options{RequestDSL: []string{"md5(request)"}})
	req := newFilterTestRequest(t)
	// Close the body logged by ModifyRequest so the logger drains on cleanup.
	defer func() { _ = req.Body.Close() }()

	if err := p.ModifyRequest(req); err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
}

func TestNonBoolResponseFilterDSLDoesNotPanic(t *testing.T) {
	p := newFilterTestProxy(t, &Options{ResponseDSL: []string{"md5(response)"}})
	req := newFilterTestRequest(t)
	resp := &http.Response{StatusCode: 200, Header: http.Header{}, Request: req, ContentLength: 2, Body: io.NopCloser(strings.NewReader("ok"))}
	// Close the body logged by ModifyResponse so the logger drains on cleanup.
	defer func() { _ = resp.Body.Close() }()

	if err := p.ModifyResponse(resp); err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
}

func TestFilterTestProxyStopsLoggerOnCleanup(t *testing.T) {
	t.Run("proxy", func(t *testing.T) {
		var p *Proxy
		// Registered before newFilterTestProxy so it runs after the proxy cleanup.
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
				t.Fatal("newFilterTestProxy did not stop its logger on cleanup")
			}
		})
		p = newFilterTestProxy(t, &Options{})
	})
}

func TestMatchRequestDSLRejectsNonBoolResult(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	matched, err := MatchRequestDSL(req, []string{"len(body)"})
	if err == nil || !strings.Contains(err.Error(), "expected a boolean") {
		t.Fatalf("err = %v, want a non-boolean result error", err)
	}
	if matched {
		t.Fatal("a non-boolean result matched")
	}
}
