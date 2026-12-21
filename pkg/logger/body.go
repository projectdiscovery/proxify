package logger

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
	"net/http"
	"sync"
	"time"
)

var (
	errCaptureTimeout = errors.New("body capture timed out")
	bodyCaptureWait   = 30 * time.Second
)

// bodyCapture observes forwarding reads. The logger only accesses data after done
// closes, so it never reads, replaces, or closes the live stream.
type bodyCapture struct {
	original        io.ReadCloser
	trailer         http.Header
	limit           int
	mu              sync.Mutex
	activeReads     int
	closed          bool
	complete        bool
	data            []byte
	err             error
	capturedTrailer http.Header
	done            chan struct{}
	hash            hash.Hash
	fullDone        chan struct{}
	fullSum         [sha256.Size]byte
	hashed          bool
	hashDone        func()
	queued          chan struct{}
	request         *requestState
}

func captureBody(body io.ReadCloser, trailer http.Header, limit int) *bodyCapture {
	return captureBodyHash(body, trailer, limit, false)
}

func captureBodyHash(body io.ReadCloser, trailer http.Header, limit int, withHash bool) *bodyCapture {
	c := &bodyCapture{original: body, trailer: trailer, limit: limit, done: make(chan struct{})}
	if withHash {
		c.hash = sha256.New()
		c.fullDone = make(chan struct{})
	}
	if body == nil || body == http.NoBody {
		c.original = http.NoBody
		c.finish(nil)
		c.finishHashLocked()
	}

	return c
}

func (c *bodyCapture) Read(p []byte) (int, error) {
	c.mu.Lock()
	c.activeReads++
	c.mu.Unlock()

	n, err := c.original.Read(p)

	c.mu.Lock()
	c.activeReads--

	if n > 0 && c.hash != nil {
		c.hash.Write(p[:n])
	}

	if !c.complete {
		size := n
		if c.limit > 0 && size > c.limit-len(c.data) {
			size = c.limit - len(c.data)
		}

		c.data = append(c.data, p[:size]...)
		if err != nil || c.closed || (c.limit > 0 && len(c.data) == c.limit) {
			c.finish(err)
		}
	}

	var newlyHashed bool
	if err != nil || c.closed {
		newlyHashed = c.finishHashLocked()
	}
	done := c.hashDone

	c.mu.Unlock()
	if newlyHashed && done != nil {
		done()
	}

	return n, err
}

func (c *bodyCapture) Close() error {
	// Close must unblock an active Read; never hold the capture lock around it.
	err := c.original.Close()

	c.mu.Lock()
	c.closed = true
	var newlyHashed bool
	if c.activeReads == 0 {
		c.finish(nil)
		newlyHashed = c.finishHashLocked()
	}
	done := c.hashDone
	c.mu.Unlock()
	if newlyHashed && done != nil {
		done()
	}

	return err
}

func (c *bodyCapture) finishHashLocked() bool {
	if c.hash == nil || c.hashed {
		return false
	}
	c.hashed = true
	c.hash.Sum(c.fullSum[:0])
	close(c.fullDone)
	return true
}

func (c *bodyCapture) setHashDone(fn func()) {
	c.mu.Lock()
	if c.hashed {
		c.mu.Unlock()
		if fn != nil {
			fn()
		}
		return
	}
	c.hashDone = fn
	c.mu.Unlock()
}

func (c *bodyCapture) stop() {
	c.mu.Lock()
	c.finish(nil)
	newlyHashed := c.finishHashLocked()
	done := c.hashDone
	c.mu.Unlock()
	if newlyHashed && done != nil {
		done()
	}
}

func (c *bodyCapture) digestUntil(stop <-chan struct{}) [sha256.Size]byte {
	if c.hash == nil {
		return [sha256.Size]byte{}
	}
	if stop == nil {
		<-c.fullDone
	} else {
		select {
		case <-c.fullDone:
		case <-stop:
			c.stop()
		}
	}

	c.mu.Lock()
	sum := c.fullSum
	c.mu.Unlock()
	return sum
}

func (c *bodyCapture) digest() [sha256.Size]byte {
	return c.digestUntil(nil)
}

// finish runs under mu, or during construction before the wrapper is published.
func (c *bodyCapture) finish(err error) {
	if c.complete {
		return
	}

	c.complete = true
	if err != io.EOF {
		c.err = err
	}

	// Trailer values are final only after the forwarding reader reaches EOF.
	if err == io.EOF {
		c.capturedTrailer = c.trailer.Clone()
	}

	close(c.done)
}

func (c *bodyCapture) snapshot() (io.ReadCloser, http.Header, error) {
	timer := time.NewTimer(bodyCaptureWait)
	defer timer.Stop()

	select {
	case <-c.done:
	case <-timer.C:
		c.mu.Lock()
		c.finish(errCaptureTimeout)
		c.mu.Unlock()
	}

	c.mu.Lock()
	data := append([]byte(nil), c.data...)
	trailer := c.capturedTrailer.Clone()
	err := c.err
	c.mu.Unlock()

	return io.NopCloser(bytes.NewReader(data)), trailer, err
}
