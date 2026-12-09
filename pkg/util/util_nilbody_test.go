package util

import (
	"net/http"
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
