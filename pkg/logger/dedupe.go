package logger

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
)

const maxDedupeEntries = 1 << 16

// dedupe drops transactions whose request was already logged. It runs on the
// single AsyncWrite goroutine, which sees a request before its response.
type dedupe struct {
	seen map[[sha256.Size]byte]struct{}
	// writerSeen tracks exchanges written to the structured writer, which only
	// logs responses that match its filters.
	writerSeen map[[sha256.Size]byte]struct{}
	// dups holds the martian IDs of skipped requests, so their responses are
	// skipped too.
	dups map[string]struct{}
}

func newDedupe() *dedupe {
	return &dedupe{
		seen:       map[[sha256.Size]byte]struct{}{},
		writerSeen: map[[sha256.Size]byte]struct{}{},
		dups:       map[string]struct{}{},
	}
}

func addSeenKey(seen map[[sha256.Size]byte]struct{}, key [sha256.Size]byte) {
	if len(seen) >= maxDedupeEntries {
		for k := range seen {
			delete(seen, k)
			break
		}
	}
	seen[key] = struct{}{}
}

func (d *dedupe) addSeen(key [sha256.Size]byte) {
	addSeenKey(d.seen, key)
}

func (d *dedupe) addWriterSeen(key [sha256.Size]byte) {
	addSeenKey(d.writerSeen, key)
}

func (d *dedupe) addDup(martianID string) {
	if len(d.dups) >= maxDedupeEntries {
		for k := range d.dups {
			delete(d.dups, k)
			break
		}
	}
	d.dups[martianID] = struct{}{}
}

func (d *dedupe) skipRequest(martianID string, req *http.Request) bool {
	// Without an ID a response cannot be matched to its request.
	if martianID == "" || req == nil {
		return false
	}
	key := requestKey(req)
	if _, dup := d.seen[key]; dup {
		d.addDup(martianID)
		return true
	}
	d.addSeen(key)
	return false
}

func (d *dedupe) skipResponse(martianID string) bool {
	if martianID == "" {
		return false
	}
	if _, dup := d.dups[martianID]; dup {
		delete(d.dups, martianID)
		return true
	}
	return false
}

func (d *dedupe) skipWriter(req *http.Request) bool {
	if req == nil {
		return false
	}
	key := requestKey(req)
	if _, seen := d.writerSeen[key]; seen {
		return true
	}
	d.addWriterSeen(key)
	return false
}

// requestKey hashes the method, host, URL and full body.
func requestKey(req *http.Request) [sha256.Size]byte {
	h := sha256.New()
	rawURL := ""
	if req.URL != nil {
		rawURL = req.URL.String()
	}
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	for _, part := range []string{req.Method, host, rawURL} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	if body, ok := req.Context().Value(requestBodyKey{}).(*bodyCapture); ok {
		sum := body.digest()
		h.Write(sum[:])
	} else {
		if req.Body != nil {
			b, _ := io.ReadAll(req.Body)
			req.Body = io.NopCloser(bytes.NewReader(b))
			h.Write(b)
		}
	}
	var key [sha256.Size]byte
	h.Sum(key[:0])
	return key
}
