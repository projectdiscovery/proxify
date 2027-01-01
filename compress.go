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

	if resp.ContentLength > maxDecodedBodySize {
		return
	}
	origBody := resp.Body
	raw, err := io.ReadAll(io.LimitReader(origBody, maxDecodedBodySize+1))
	if int64(len(raw)) > maxDecodedBodySize {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(raw), origBody), origBody}
		return
	}
	_ = origBody.Close()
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

// maxDecodedBodySize caps how many bytes decodeBody will expand when response
// rules run, preventing compressed bombs from exhausting memory.
const maxDecodedBodySize = 32 << 20

var (
	errUnsupportedEncoding = errors.New("unsupported content encoding")
	errDecodedBodyTooLarge = errors.New("decoded response body exceeds limit")
)

func decodeBody(encoding string, raw []byte) ([]byte, error) {
	var r io.Reader
	switch encoding {
	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		defer func() { _ = gr.Close() }()
		r = gr
	case "deflate":
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		defer func() { _ = zr.Close() }()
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
	decoded, err := io.ReadAll(io.LimitReader(r, maxDecodedBodySize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(decoded)) > maxDecodedBodySize {
		return nil, errDecodedBodyTooLarge
	}
	return decoded, nil
}
