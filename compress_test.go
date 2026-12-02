package proxify

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

func compress(t *testing.T, encoding, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	var w io.WriteCloser
	switch encoding {
	case "gzip":
		w = gzip.NewWriter(&b)
	case "deflate":
		w = zlib.NewWriter(&b)
	case "br":
		w = brotli.NewWriter(&b)
	case "zstd":
		zw, err := zstd.NewWriter(&b)
		if err != nil {
			t.Fatal(err)
		}
		w = zw
	}
	if _, err := io.WriteString(w, s); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestResponseRulesSeeDecodedBody(t *testing.T) {
	for _, encoding := range []string{"gzip", "deflate", "br", "zstd"} {
		t.Run(encoding, func(t *testing.T) {
			body := compress(t, encoding, "authentication failed")
			resp := &http.Response{
				Status: "200 OK", StatusCode: http.StatusOK,
				Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
				Header:        http.Header{"Content-Encoding": {encoding}, "Content-Length": {"0"}},
				Body:          io.NopCloser(bytes.NewReader(body)),
				ContentLength: int64(len(body)),
			}
			p := &Proxy{options: &Options{
				ResponseDSL:             []string{`contains(response, 'authentication failed')`},
				ResponseMatchReplaceDSL: []string{`replace(response, 'failed', 'passed')`},
			}}
			p.decodeForResponseRules(resp)
			if err := p.MatchReplaceResponse(resp); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != "authentication passed" {
				t.Errorf("body = %q, want the rule applied to the decoded body", got)
			}
			if ce := resp.Header.Get("Content-Encoding"); ce != "" {
				t.Errorf("Content-Encoding = %q, want it removed with the decoded body", ce)
			}
			if resp.ContentLength != int64(len(got)) {
				t.Errorf("ContentLength = %d, want %d", resp.ContentLength, len(got))
			}
		})
	}
}

func TestResponseLeftEncodedWithoutRules(t *testing.T) {
	body := compress(t, "gzip", "hello")
	resp := &http.Response{Header: http.Header{"Content-Encoding": {"gzip"}}, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}
	p := &Proxy{options: &Options{}}
	p.decodeForResponseRules(resp)
	got, _ := io.ReadAll(resp.Body)
	if !bytes.Equal(got, body) || resp.Header.Get("Content-Encoding") != "gzip" {
		t.Error("response was decoded although no response rules are set")
	}
}

func TestResponseLeftAloneOnUnknownEncoding(t *testing.T) {
	resp := &http.Response{Header: http.Header{"Content-Encoding": {"compress"}}, Body: io.NopCloser(bytes.NewReader([]byte("raw"))), ContentLength: 3}
	p := &Proxy{options: &Options{ResponseMatchReplaceDSL: []string{`replace(response, 'a', 'b')`}}}
	p.decodeForResponseRules(resp)
	got, _ := io.ReadAll(resp.Body)
	if string(got) != "raw" || resp.Header.Get("Content-Encoding") != "compress" {
		t.Errorf("unknown encoding was modified: %q", got)
	}
}
