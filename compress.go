package proxify

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// decodeForResponseRules decompresses the body when response DSL or
// match-replace rules are set, so they see the content rather than
// compressed bytes. The client then gets the decoded body without
// Content-Encoding. Unknown or broken encodings are left untouched.
func (p *Proxy) decodeForResponseRules(resp *http.Response) {
	if len(p.options.ResponseDSL) == 0 && len(p.options.ResponseMatchReplaceDSL) == 0 {
		return
	}
	if resp.Body == nil || resp.Body == http.NoBody {
		return
	}
	encoding := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	if encoding == "" || encoding == "identity" {
		return
	}

	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return
	}
	decoded, err := decodeBody(encoding, raw)
	if err != nil {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return
	}

	resp.Body = io.NopCloser(bytes.NewReader(decoded))
	resp.Header.Del("Content-Encoding")
	resp.ContentLength = int64(len(decoded))
	resp.Header.Set("Content-Length", strconv.Itoa(len(decoded)))
	resp.TransferEncoding = nil
	resp.Uncompressed = true
}

var errUnsupportedEncoding = errors.New("unsupported content encoding")

func decodeBody(encoding string, raw []byte) ([]byte, error) {
	var r io.Reader
	switch encoding {
	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		r = gr
	case "deflate":
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		r = zr
	case "br":
		r = brotli.NewReader(bytes.NewReader(raw))
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(raw), zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		r = zr
	default:
		return nil, errUnsupportedEncoding
	}
	return io.ReadAll(r)
}
