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
	return &Proxy{
		options: options,
		logger: logger.NewLogger(&logger.OptionsLogger{
			OutputFolder: t.TempDir(),
			Elastic:      &elastic.Options{},
			Kafka:        &kafka.Options{},
		}),
	}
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

	if err := p.ModifyRequest(req); err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
}

func TestNonBoolResponseFilterDSLDoesNotPanic(t *testing.T) {
	p := newFilterTestProxy(t, &Options{ResponseDSL: []string{"md5(response)"}})
	req := newFilterTestRequest(t)
	resp := &http.Response{StatusCode: 200, Header: http.Header{}, Request: req, ContentLength: 2, Body: io.NopCloser(strings.NewReader("ok"))}

	if err := p.ModifyResponse(resp); err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
}
