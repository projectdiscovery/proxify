package logger

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"strconv"

	"github.com/projectdiscovery/proxify/pkg/types"
)

// dedupe drops transactions whose request was already logged. It runs on the
// single AsyncWrite goroutine, which sees a request before its response.
type dedupe struct {
	seen map[[sha256.Size]byte]struct{}
	// dups holds the martian IDs of skipped requests, so their responses are
	// skipped too.
	dups map[string]struct{}
}

func newDedupe() *dedupe {
	return &dedupe{seen: map[[sha256.Size]byte]struct{}{}, dups: map[string]struct{}{}}
}

func (d *dedupe) skip(martianID string, data types.HTTPTransaction) bool {
	// Without an ID a response cannot be matched to its request.
	if martianID == "" || data.Request == nil {
		return false
	}
	if data.Response != nil {
		_, dup := d.dups[martianID]
		delete(d.dups, martianID)
		return dup
	}
	key := requestKey(data.Request)
	if _, dup := d.seen[key]; dup {
		d.dups[martianID] = struct{}{}
		return true
	}
	d.seen[key] = struct{}{}
	return false
}

// requestKey hashes the method, URL and body. Only the captured body prefix is
// available, so the declared length is hashed too.
func requestKey(req *http.Request) [sha256.Size]byte {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	h := sha256.New()
	for _, part := range []string{req.Method, req.URL.String(), strconv.FormatInt(req.ContentLength, 10)} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	h.Write(body)
	var key [sha256.Size]byte
	h.Sum(key[:0])
	return key
}
