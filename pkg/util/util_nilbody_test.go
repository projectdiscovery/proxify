package util

import (
	"net/http"
	"net/url"
	"testing"
)

// A client-style request (http.NewRequest with a nil body, as library callers
// build them) must not panic HTTPRequestToMap; a nil body maps to an empty body.
func TestHTTPRequestToMapNilBody(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://example.com/path?q=1", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if req.Body != nil {
		t.Fatalf("expected nil body on a client-style GET, got %v", req.Body)
	}

	m, err := HTTPRequestToMap(req)
	if err != nil {
		t.Fatalf("HTTPRequestToMap returned an error on a nil body: %v", err)
	}
	if got := m["body"]; got != "" {
		t.Fatalf("expected empty body, got %q", got)
	}
	if got := m["method"]; got != http.MethodGet {
		t.Fatalf("expected method GET, got %v", got)
	}
}

// The response side has the same shape: a response with no body must map to an
// empty body and a nil error rather than failing the DSL evaluation.
func TestHTTPResponseToMapNilBody(t *testing.T) {
	resp := &http.Response{
		StatusCode:    http.StatusNoContent,
		Header:        http.Header{"Content-Type": []string{"text/plain"}},
		ContentLength: 0,
	}

	m, err := HTTPResponseToMap(resp)
	if err != nil {
		t.Fatalf("HTTPResponseToMap returned an error on a nil body: %v", err)
	}
	if got := m["body"]; got != "" {
		t.Fatalf("expected empty body, got %q", got)
	}
	if got := m["status_code"]; got != http.StatusNoContent {
		t.Fatalf("expected status_code 204, got %v", got)
	}
}

func TestRequestResponseMapKeepNoBody(t *testing.T) {
	req := &http.Request{
		Method: http.MethodConnect,
		Host:   "example.com:443",
		URL:    &url.URL{Scheme: "http", Host: "example.com:443"},
		Header: http.Header{},
		Body:   http.NoBody,
	}
	if _, err := HTTPRequestToMap(req); err != nil {
		t.Fatal(err)
	}
	if req.Body != http.NoBody {
		t.Fatal("HTTPRequestToMap replaced http.NoBody on the request")
	}

	resp := &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}
	if _, err := HTTPResponseToMap(resp); err != nil {
		t.Fatal(err)
	}
	if resp.Body != http.NoBody {
		t.Fatal("HTTPResponseToMap replaced http.NoBody on the response")
	}
}
