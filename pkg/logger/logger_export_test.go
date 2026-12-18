package logger

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
)

type captureStore struct {
	mu   sync.Mutex
	data []types.HTTPTransaction
}

func (c *captureStore) Save(d types.HTTPTransaction) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = append(c.data, d)
	return nil
}

func (c *captureStore) all() []types.HTTPTransaction {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]types.HTTPTransaction(nil), c.data...)
}

func newTestLogger(out string, verbosity types.Verbosity) *Logger {
	return NewLogger(&OptionsLogger{
		OutputFormat: "jsonl",
		OutputFile:   out,
		Verbosity:    verbosity,
		Elastic:      &elastic.Options{},
		Kafka:        &kafka.Options{},
	})
}

func waitFor(t *testing.T, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return cond()
}

// forward reads the request body to EOF the way the upstream transport does
// after the logger has captured it. The logger waits for that read before it
// stores the request, so a test must do the same.
func forward(t *testing.T, req *http.Request) {
	t.Helper()
	if _, err := io.Copy(io.Discard, req.Body); err != nil {
		t.Fatal(err)
	}
}

func postRequest(body string) *http.Request {
	return &http.Request{
		Method: "POST",
		Header: http.Header{"Content-Type": []string{"text/plain"}},
		Body:   io.NopCloser(strings.NewReader(body)),
		URL:    &url.URL{Scheme: "http", Host: "example.com", Path: "/"},
		Host:   "example.com",
		Proto:  "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		ContentLength: int64(len(body)),
	}
}

// The elasticsearch and kafka stores send DataString. It must carry the
// request and response text, not an empty payload.
func TestStoresReceiveRequestAndResponseText(t *testing.T) {
	l := newTestLogger(filepath.Join(t.TempDir(), "out.jsonl"), types.VerbosityDefault)
	defer l.Close()
	store := &captureStore{}
	l.Store = append(l.Store, store)

	req := postRequest("REQ_BODY_MARKER")
	if err := l.LogRequest(req, types.UserData{ID: "1", Host: "example.com"}); err != nil {
		t.Fatal(err)
	}
	forward(t, req)
	if !waitFor(t, func() bool { return len(store.all()) >= 1 }) {
		t.Fatal("store never received the request")
	}
	got := store.all()[0].DataString
	if !strings.Contains(got, "REQ_BODY_MARKER") {
		t.Fatalf("store payload for the request is %q, want the request text", got)
	}

	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/plain"}},
		Body:       io.NopCloser(strings.NewReader("RESP_BODY_MARKER")),
		Request:    req,
	}
	if err := l.LogResponse(resp, types.UserData{ID: "1", Host: "example.com", HasResponse: true}); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !waitFor(t, func() bool {
		for _, tx := range store.all() {
			if tx.Userdata.HasResponse && strings.Contains(tx.DataString, "RESP_BODY_MARKER") {
				return true
			}
		}
		return false
	}) {
		t.Fatalf("store never received the response text: %+v", store.all())
	}
}

// -vv prints the request body for debugging. That must not consume the body
// the structured output file records afterwards.
func TestVeryVerboseKeepsRequestBodyInOutput(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.jsonl")
	l := newTestLogger(out, types.VerbosityVeryVerbose)
	defer l.Close()

	req := postRequest("SECRET_BODY_123")
	// the proxy logs the request before its response, and the body is
	// captured on that first call
	if err := l.LogRequest(req, types.UserData{ID: "1", Host: "example.com"}); err != nil {
		t.Fatal(err)
	}
	forward(t, req)
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{},
		Body:       http.NoBody,
		Request:    req,
	}
	if err := l.LogResponse(resp, types.UserData{ID: "1", Host: "example.com", HasResponse: true}); err != nil {
		t.Fatal(err)
	}
	ok := waitFor(t, func() bool {
		data, _ := os.ReadFile(out)
		return strings.Contains(string(data), `"response"`)
	})
	data, _ := os.ReadFile(out)
	if !ok {
		t.Fatalf("no record written: %q", data)
	}
	if !strings.Contains(string(data), "SECRET_BODY_123") {
		t.Fatalf("request body missing from output under -vv: %q", data)
	}
}

// A queued request without a URL must not take the whole proxy down.
func TestMalformedQueuedRequestDoesNotPanic(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.jsonl")
	l := newTestLogger(out, types.VerbosityDefault)
	defer l.Close()

	bad := &http.Request{Method: "GET", Header: http.Header{}}
	_ = l.LogRequest(bad, types.UserData{ID: "bad", Host: "x"})
	// the logger must still process a good request afterwards
	store := &captureStore{}
	l.Store = append(l.Store, store)
	after := postRequest("AFTER")
	_ = l.LogRequest(after, types.UserData{ID: "2", Host: "example.com"})
	forward(t, after)
	if !waitFor(t, func() bool { return len(store.all()) >= 1 }) {
		t.Fatal("logger stopped processing after a malformed request")
	}
}

func TestLogResponseDoesNotDrainUncapturedRequestBody(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.jsonl")
	l := newTestLogger(out, types.VerbosityDefault)
	defer l.Close()

	body := &failingBody{}
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/plain"}},
		Body:       http.NoBody,
		Request: &http.Request{
			Method: "POST",
			Header: http.Header{},
			Body:   body,
			URL:    &url.URL{Scheme: "http", Host: "example.com", Path: "/"},
		},
	}
	if err := l.LogResponse(resp, types.UserData{ID: "1", Host: "example.com", HasResponse: true}); err != nil {
		t.Fatal(err)
	}
	if !waitFor(t, func() bool {
		data, _ := os.ReadFile(out)
		return strings.Contains(string(data), `"response"`)
	}) {
		data, _ := os.ReadFile(out)
		t.Fatalf("no record written: %q", data)
	}
	if body.read || body.closed {
		t.Fatalf("logger touched live request body: read=%t closed=%t", body.read, body.closed)
	}
}

func TestLogResponseWithNilRequestBodyWritesRecord(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.jsonl")
	l := newTestLogger(out, types.VerbosityDefault)
	defer l.Close()

	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/plain"}},
		Body:       http.NoBody,
		Request: &http.Request{
			Method: "GET",
			Header: http.Header{},
			URL:    &url.URL{Scheme: "http", Host: "example.com", Path: "/"},
		},
	}
	if err := l.LogResponse(resp, types.UserData{ID: "1", Host: "example.com", HasResponse: true}); err != nil {
		t.Fatal(err)
	}
	if !waitFor(t, func() bool {
		data, _ := os.ReadFile(out)
		return strings.Contains(string(data), `"response"`)
	}) {
		data, _ := os.ReadFile(out)
		t.Fatalf("no record written: %q", data)
	}
}

func TestVeryVerboseNilRequestBodyDoesNotPanic(t *testing.T) {
	l := &Logger{options: &OptionsLogger{Verbosity: types.VerbosityVeryVerbose}}
	l.debugLogRequest([]byte("GET / HTTP/1.1\r\n\r\n"), &http.Request{Method: "GET", Header: http.Header{}})
}
