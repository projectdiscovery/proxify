package proxify

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestMatchReplaceRecomputesContentLength(t *testing.T) {
	for _, tt := range []struct{ name, from, to string }{
		{"longer", "proxify", "replayed body"},
		{"shorter", "authentication failed", "authentication ok"},
	} {
		t.Run("request "+tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://example.test/", strings.NewReader(tt.from))
			req.Header.Set("Content-Length", strconv.Itoa(len(tt.from)))
			p := &Proxy{options: &Options{RequestMatchReplaceDSL: []string{`replace(request, '` + tt.from + `', '` + tt.to + `')`}}}
			if err := p.MatchReplaceRequest(req); err != nil {
				t.Fatal(err)
			}
			assertBody(t, req.Body, req.ContentLength, tt.to)
		})
		t.Run("response "+tt.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
				Header:        make(http.Header),
				Body:          io.NopCloser(strings.NewReader(tt.from)),
				ContentLength: int64(len(tt.from)),
			}
			p := &Proxy{options: &Options{ResponseMatchReplaceDSL: []string{`replace(response, '` + tt.from + `', '` + tt.to + `')`}}}
			if err := p.MatchReplaceResponse(resp); err != nil {
				t.Fatal(err)
			}
			assertBody(t, resp.Body, resp.ContentLength, tt.to)
		})
	}
}

func assertBody(t *testing.T, body io.ReadCloser, length int64, want string) {
	t.Helper()
	got, err := io.ReadAll(body)
	_ = body.Close()
	if err != nil || string(got) != want {
		t.Fatalf("body = %q, %v; want %q", got, err, want)
	}
	if length != int64(len(want)) {
		t.Fatalf("ContentLength = %d, want %d", length, len(want))
	}
}

func TestMatchReplaceKeepsContentLengthSetByRule(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://example.test/", strings.NewReader("abcdef"))
	req.Header.Set("Content-Length", "6")
	p := &Proxy{options: &Options{RequestMatchReplaceDSL: []string{`replace(request, 'Content-Length: 6', 'Content-Length: 3')`}}}
	if err := p.MatchReplaceRequest(req); err != nil {
		t.Fatal(err)
	}
	assertBody(t, req.Body, req.ContentLength, "abc")
}

// TestMatchReplaceChunkedBody checks that a rule that changes the length of a
// chunked body rewrites the whole body, instead of leaving chunk sizes that no
// longer fit, which cut the request body short and made the response rule fail.
func TestMatchReplaceChunkedBody(t *testing.T) {
	t.Run("request", func(t *testing.T) {
		raw := "POST http://example.test/ HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\na=z\r\n2\r\nzz\r\n0\r\n\r\n"
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
		if err != nil {
			t.Fatal(err)
		}
		if err := MatchReplaceRequest(req, []string{`replace(request, 'zzz', 'a longer value')`}); err != nil {
			t.Fatal(err)
		}
		if len(req.TransferEncoding) != 0 {
			t.Fatalf("TransferEncoding = %v, want none", req.TransferEncoding)
		}
		assertBody(t, req.Body, req.ContentLength, "a=a longer value")
	})
	t.Run("response", func(t *testing.T) {
		raw := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nshort\r\n0\r\n\r\n"
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
		if err != nil {
			t.Fatal(err)
		}
		p := &Proxy{options: &Options{ResponseMatchReplaceDSL: []string{`replace(response, 'short', 'a much longer')`}}}
		if err := p.MatchReplaceResponse(resp); err != nil {
			t.Fatal(err)
		}
		assertBody(t, resp.Body, resp.ContentLength, "a much longer")
	})
}
