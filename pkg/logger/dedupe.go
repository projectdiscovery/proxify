package logger

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"

	"github.com/projectdiscovery/proxify/pkg/types"
)

const maxDedupeEntries = 1 << 16

// dedupe drops transactions whose request was already logged. It runs on the
// single AsyncWrite goroutine, which sees a request before its response.
type dedupe struct {
	seen map[[sha256.Size]byte]struct{}
	// writerSeen tracks exchanges written to the structured writer, which only
	// logs responses that match its filters.
	writerSeen map[[sha256.Size]byte]struct{}
	// writerResolved records keys whose original response was filtered, so a
	// later matching duplicate can still reach the structured writer.
	writerResolved map[[sha256.Size]byte]struct{}
	// writerPending holds a matching duplicate response until the original
	// request's response settles which response the structured writer takes.
	writerPending map[[sha256.Size]byte]*types.HTTPRequestResponseLog
	// dups holds the martian IDs of skipped requests, so their responses are
	// skipped too.
	dups map[string]struct{}
}

func newDedupe() *dedupe {
	return &dedupe{
		seen:           map[[sha256.Size]byte]struct{}{},
		writerSeen:     map[[sha256.Size]byte]struct{}{},
		writerResolved: map[[sha256.Size]byte]struct{}{},
		writerPending:  map[[sha256.Size]byte]*types.HTTPRequestResponseLog{},
		dups:           map[string]struct{}{},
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

func (d *dedupe) writerResponse(req *http.Request, dup, filtered bool, record func() *types.HTTPRequestResponseLog) []*types.HTTPRequestResponseLog {
	if req == nil {
		return nil
	}
	key := requestKey(req)
	if filtered {
		if dup {
			return nil
		}
		addSeenKey(d.writerResolved, key)
		pending, ok := d.writerPending[key]
		if !ok {
			return nil
		}
		delete(d.writerPending, key)
		if _, seen := d.writerSeen[key]; seen {
			return nil
		}
		d.addWriterSeen(key)
		return []*types.HTTPRequestResponseLog{pending}
	}
	if _, seen := d.writerSeen[key]; seen {
		return nil
	}
	rec := record()
	if rec == nil || rec.Response == nil {
		return nil
	}
	if !dup {
		addSeenKey(d.writerResolved, key)
		delete(d.writerPending, key)
		d.addWriterSeen(key)
		return []*types.HTTPRequestResponseLog{rec}
	}
	if _, resolved := d.writerResolved[key]; resolved {
		d.addWriterSeen(key)
		return []*types.HTTPRequestResponseLog{rec}
	}
	if _, ok := d.writerPending[key]; !ok {
		if len(d.writerPending) >= maxDedupeEntries {
			d.addWriterSeen(key)
			return []*types.HTTPRequestResponseLog{rec}
		}
		d.writerPending[key] = rec
	}
	return nil
}

func (d *dedupe) flushWriter() []*types.HTTPRequestResponseLog {
	if len(d.writerPending) == 0 {
		return nil
	}
	records := make([]*types.HTTPRequestResponseLog, 0, len(d.writerPending))
	for key, rec := range d.writerPending {
		delete(d.writerPending, key)
		if _, seen := d.writerSeen[key]; seen {
			continue
		}
		d.addWriterSeen(key)
		records = append(records, rec)
	}
	return records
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
