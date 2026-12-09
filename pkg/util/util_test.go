package util

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// A response header whose folded name collides with a canonical field
// (Content-Length, Status-Code) must not replace the numeric value the
// DSL sees: -response-dsl "content_length > 100" compares numbers.
func TestHTTPResponseToMapKeepsCanonicalFieldsNumeric(t *testing.T) {
	resp := &http.Response{
		StatusCode:    http.StatusOK,
		ContentLength: 5,
		Header: http.Header{
			"Content-Length": {"5"},
			"Status-Code":    {"junk"},
		},
		Body: io.NopCloser(strings.NewReader("hello")),
	}
	m, err := HTTPResponseToMap(resp)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := m["content_length"].(int64); !ok || got != 5 {
		t.Errorf("content_length = %v (%T), want int64(5)", m["content_length"], m["content_length"])
	}
	if got, ok := m["status_code"].(int); !ok || got != http.StatusOK {
		t.Errorf("status_code = %v (%T), want int(200)", m["status_code"], m["status_code"])
	}
}

// Same for the request map: a Host header or a header named "method" must
// not replace the canonical fields.
func TestHTTPRequestToMapKeepsCanonicalFields(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://example.com/path?q=1", strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Method", "POST")
	req.Header.Set("Body", "forged")
	m, err := HTTPRequestToMap(req)
	if err != nil {
		t.Fatal(err)
	}
	if got := m["method"]; got != http.MethodGet {
		t.Errorf("method = %v, want GET", got)
	}
	if got := m["body"]; got != "body" {
		t.Errorf("body = %v, want the request body", got)
	}
}
