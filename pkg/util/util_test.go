package util

import (
	"net/http"
	"strings"
	"testing"
)

func TestHTTPResponseToMapPeerHeadersDoNotReplaceComputedValues(t *testing.T) {
	resp := &http.Response{
		StatusCode:    200,
		ContentLength: 5,
		Header: http.Header{
			"Status-Code":    {"418"},
			"Content_length": {"0"},
			"X-Foo":          {"bar"},
		},
		Body: http.NoBody,
	}
	m, err := HTTPResponseToMap(resp)
	if err != nil {
		t.Fatal(err)
	}
	if got := m["status_code"]; got != 200 {
		t.Errorf("status_code = %#v, want 200", got)
	}
	if got := m["content_length"]; got != int64(5) {
		t.Errorf("content_length = %#v, want 5", got)
	}
	if got := m["x_foo"]; got != "bar" {
		t.Errorf("x_foo = %#v, want bar", got)
	}
}

func TestAllHeadersHasOneLinePerHeader(t *testing.T) {
	header := http.Header{"X-One": {"1"}, "X-Two": {"2", "3"}, "Content-Type": {"text/plain"}}
	want := "content_type: text/plain\nx_one: 1\nx_two: 2 3\n"

	req, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header = header
	req.Body = http.NoBody
	rm, err := HTTPRequestToMap(req)
	if err != nil {
		t.Fatal(err)
	}
	if got := rm["all_headers"]; got != want {
		t.Errorf("request all_headers = %q, want %q", got, want)
	}

	resp := &http.Response{StatusCode: 200, Header: header, Body: http.NoBody}
	sm, err := HTTPResponseToMap(resp)
	if err != nil {
		t.Fatal(err)
	}
	if got := sm["all_headers"]; got != want {
		t.Errorf("response all_headers = %q, want %q", got, want)
	}
	if strings.Contains(sm["all_headers"].(string), "text/plainx_one") {
		t.Error("headers run together")
	}
}

func TestRequestMapBuiltinsWinOverHeaders(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPost, "http://example.com/p?q=1", strings.NewReader("data"))
	req.Header.Set("Method", "DELETE")
	req.Header.Set("Body", "spoof")
	m, err := HTTPRequestToMap(req)
	if err != nil {
		t.Fatal(err)
	}
	if m["method"] != "POST" || m["body"] != "data" {
		t.Errorf("method=%v body=%v", m["method"], m["body"])
	}
}
