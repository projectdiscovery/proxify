package proxify

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"github.com/projectdiscovery/martian/v3"
	"github.com/projectdiscovery/proxify/pkg/logger"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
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

func TestProxyMatchReplaceChangesDecodedBodyLength(t *testing.T) {
	cases := []struct{ name, rule, want string }{
		{"longer", `replace(response, 'failed', 'passed with a much longer message')`, "authentication passed with a much longer message"},
		{"shorter", `replace(response, 'authentication failed', 'ok')`, "ok"},
	}
	for _, encoding := range []string{"gzip", "deflate", "br", "zstd"} {
		for _, tc := range cases {
			t.Run(encoding+"/"+tc.name, func(t *testing.T) {
				body := compress(t, encoding, "authentication failed")
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Encoding", encoding)
					w.Header().Set("Content-Length", strconv.Itoa(len(body)))
					_, _ = w.Write(body)
				}))
				defer upstream.Close()
				l := logger.NewLogger(&logger.OptionsLogger{Elastic: &elastic.Options{}, Kafka: &kafka.Options{}, Verbosity: types.VerbositySilent})
				defer l.Close()
				p := &Proxy{options: &Options{ResponseMatchReplaceDSL: []string{tc.rule}}, logger: l}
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
				resp, err := client.Get(upstream.URL)
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil {
					t.Fatalf("read body: %v (got %q)", err, got)
				}
				if string(got) != tc.want {
					t.Errorf("body = %q, want %q", got, tc.want)
				}
				if resp.ContentLength != int64(len(tc.want)) {
					t.Errorf("ContentLength = %d, want %d", resp.ContentLength, len(tc.want))
				}
				if ce := resp.Header.Get("Content-Encoding"); ce != "" {
					t.Errorf("Content-Encoding = %q, want it removed", ce)
				}
			})
		}
	}
}

func TestMatchReplaceResponseKeepsBodyOnError(t *testing.T) {
	resp := &http.Response{
		Status: "200 OK", StatusCode: http.StatusOK,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:        http.Header{"Content-Length": {"3"}},
		Body:          io.NopCloser(bytes.NewReader([]byte("old"))),
		ContentLength: 3,
	}
	p := &Proxy{options: &Options{ResponseMatchReplaceDSL: []string{`replace(response, 'Content-Length: 3', 'Transfer-Encoding: chunked')`}}}
	if err := p.MatchReplaceResponse(resp); err == nil {
		t.Fatal("expected an error for a broken chunked body")
	}
	if resp.Body == nil || resp.StatusCode != http.StatusOK {
		t.Fatal("response was changed although the rewrite failed")
	}
}

func TestDecodeBodyRejectsDecompressionBomb(t *testing.T) {
	// Compress a payload larger than maxDecodedBodySize (32 MiB) so a tiny wire
	// body expands past the cap and must leave the original response untouched.
	payload := make([]byte, maxDecodedBodySize+1)
	for _, encoding := range []string{"gzip", "deflate", "br", "zstd"} {
		t.Run(encoding, func(t *testing.T) {
			compressed := compress(t, encoding, string(payload))
			resp := &http.Response{
				Status: "200 OK", StatusCode: http.StatusOK,
				Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
				Header:        http.Header{"Content-Encoding": {encoding}, "Content-Length": {strconv.Itoa(len(compressed))}},
				Body:          io.NopCloser(bytes.NewReader(compressed)),
				ContentLength: int64(len(compressed)),
			}
			p := &Proxy{options: &Options{
				ResponseDSL: []string{`contains(response, 'x')`},
			}}
			p.decodeForResponseRules(resp)
			if resp.Header.Get("Content-Encoding") != encoding {
				t.Errorf("Content-Encoding = %q, want %q preserved when decoded body exceeds cap", resp.Header.Get("Content-Encoding"), encoding)
			}
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, compressed) {
				t.Errorf("body was modified (len=%d, want original compressed len=%d)", len(got), len(compressed))
			}
		})
	}
}
