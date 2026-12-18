package proxify

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/martian/v3"

	"github.com/projectdiscovery/proxify/pkg/logger"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
)

func newDSLTestProxy(options *Options) *Proxy {
	l := logger.NewLogger(&logger.OptionsLogger{Elastic: &elastic.Options{}, Kafka: &kafka.Options{}})
	return &Proxy{options: options, logger: l}
}

// A -request-dsl expression that evaluates to a non-bool (a string, a
// number) must not panic the proxy; it counts as no match.
func TestModifyRequestToleratesNonBoolDSLResult(t *testing.T) {
	p := newDSLTestProxy(&Options{RequestDSL: []string{`'not-a-bool'`}})
	req, err := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, remove, err := martian.TestContext(req, nil, nil); err != nil {
		t.Fatal(err)
	} else {
		defer remove()
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("ModifyRequest panicked: %v", r)
		}
	}()
	if err := p.ModifyRequest(req); err != nil {
		t.Fatal(err)
	}
}

// Same for -response-dsl.
func TestModifyResponseToleratesNonBoolDSLResult(t *testing.T) {
	p := newDSLTestProxy(&Options{ResponseDSL: []string{`content_length`}})
	req, err := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, remove, err := martian.TestContext(req, nil, nil); err != nil {
		t.Fatal(err)
	} else {
		defer remove()
	}
	resp := &http.Response{
		StatusCode:    http.StatusOK,
		ContentLength: 5,
		Header:        http.Header{"Content-Length": {"5"}},
		Body:          http.NoBody,
		Request:       req,
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("ModifyResponse panicked: %v", r)
		}
	}()
	if err := p.ModifyResponse(resp); err != nil {
		t.Fatal(err)
	}
}
