package logger

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/martian/v3"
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

// LogRequest captures the body as the proxy forwards it. Reading the body to
// EOF lets the async writer snapshot it, as forwarding does.
func finishRequestBody(t *testing.T, req *http.Request) {
	t.Helper()
	if _, err := io.Copy(io.Discard, req.Body); err != nil {
		t.Fatal(err)
	}
	if err := req.Body.Close(); err != nil {
		t.Fatal(err)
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
	finishRequestBody(t, req)
	if !waitFor(t, func() bool { return len(store.all()) >= 1 }) {
		t.Fatal("store never received the request")
	}
	got := store.all()[0].DataString
	if !strings.Contains(got, "REQ_BODY_MARKER") {
		t.Fatalf("store payload for the request is %q, want the request text", got)
	}

	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader("RESP_BODY_MARKER")),
		Request:    req,
	}
	if err := l.LogResponse(resp, types.UserData{ID: "1", Host: "example.com", HasResponse: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if !waitFor(t, func() bool {
		for _, data := range store.all() {
			if data.Userdata.HasResponse && strings.Contains(data.DataString, "RESP_BODY_MARKER") {
				return true
			}
		}
		return false
	}) {
		t.Fatal("store never received the response text")
	}
}

type liveBody struct {
	data   string
	read   bool
	closed bool
}

func (b *liveBody) Read(p []byte) (int, error) {
	b.read = true
	if b.data == "" {
		return 0, io.EOF
	}
	n := copy(p, b.data)
	b.data = b.data[n:]
	return n, nil
}

func (b *liveBody) Close() error {
	b.closed = true
	return nil
}

// A response logged for a request that skipped LogRequest (OnRequestCallback)
// must not drain the live request body the transport owns.
func TestLogResponseLeavesUncapturedProxyRequestBodyAlone(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.jsonl")
	l := newTestLogger(out, types.VerbosityVeryVerbose)

	body := &liveBody{data: "live request body"}
	req := postRequest("")
	req.Body = body
	_, remove, err := martian.TestContext(req, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()

	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{},
		Body:       http.NoBody,
		Request:    req,
	}
	if err := l.LogResponse(resp, types.UserData{ID: "1", Host: "example.com", HasResponse: true}); err != nil {
		t.Fatal(err)
	}
	l.Close()

	if body.read || body.closed {
		t.Fatalf("logger consumed live request body: read=%t closed=%t", body.read, body.closed)
	}
}

// A response whose request has no body must not panic the async writer under -vv.
func TestLogResponseNilRequestBodyUnderVeryVerbose(t *testing.T) {
	for _, withContext := range []bool{false, true} {
		name := "no context"
		if withContext {
			name = "martian context"
		}
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out.jsonl")
			l := newTestLogger(out, types.VerbosityVeryVerbose)

			req := postRequest("")
			req.Body = nil
			if withContext {
				_, remove, err := martian.TestContext(req, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer remove()
			}

			resp := &http.Response{
				StatusCode: 200,
				Header:     http.Header{},
				Body:       http.NoBody,
				Request:    req,
			}
			if err := l.LogResponse(resp, types.UserData{ID: "1", Host: "example.com", HasResponse: true}); err != nil {
				t.Fatal(err)
			}
			if !waitFor(t, func() bool {
				data, _ := os.ReadFile(out)
				return strings.Contains(string(data), `"response"`)
			}) {
				t.Fatal("logger did not write the response")
			}
			l.Close()
		})
	}
}

// A queued request with no URL must not panic HAR logging before the guard.
func TestNilURLRequestWithHARDoesNotPanic(t *testing.T) {
	l := NewLogger(&OptionsLogger{
		OutputHar: filepath.Join(t.TempDir(), "traffic.har"),
		Elastic:   &elastic.Options{},
		Kafka:     &kafka.Options{},
	})
	req := &http.Request{Method: "GET", Header: http.Header{}}
	_, remove, err := martian.TestContext(req, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()

	if err := l.LogRequest(req, types.UserData{ID: "bad", Host: "x"}); err != nil {
		t.Fatal(err)
	}
	l.Close()
}

// -vv prints the request body for debugging. That must not consume the body
// the structured output file records afterwards.
func TestVeryVerboseKeepsRequestBodyInOutput(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.jsonl")
	l := newTestLogger(out, types.VerbosityVeryVerbose)
	defer l.Close()

	req := postRequest("SECRET_BODY_123")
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
	req := postRequest("AFTER")
	_ = l.LogRequest(req, types.UserData{ID: "2", Host: "example.com"})
	finishRequestBody(t, req)
	if !waitFor(t, func() bool { return len(store.all()) >= 1 }) {
		t.Fatal("logger stopped processing after a malformed request")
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

// A request is queued when it arrives and again with its response. The stores
// must get it once, or every log file holds the request twice.
func TestStoresReceiveEachRequestOnce(t *testing.T) {
	folder := t.TempDir()
	l := NewLogger(&OptionsLogger{OutputFolder: folder, MaxSize: 1 << 20})
	store := &captureStore{}
	l.Store = append(l.Store, store)

	req := postRequest("name=value")
	userdata := types.UserData{ID: "1", Host: "example.com"}
	if err := l.LogRequest(req, userdata); err != nil {
		t.Fatal(err)
	}
	finishRequestBody(t, req)
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Proto:      "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:        http.Header{},
		Body:          io.NopCloser(strings.NewReader("hello")),
		ContentLength: 5,
		Request:       req,
	}
	userdata.HasResponse = true
	if err := l.LogResponse(resp, userdata); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	l.Close()

	var saved []string
	for _, data := range store.all() {
		saved = append(saved, strings.SplitN(data.DataString, "\r\n", 2)[0])
	}
	if want := []string{"POST / HTTP/1.1", "HTTP/1.1 200 OK"}; !slices.Equal(saved, want) {
		t.Errorf("stored messages = %q, want %q", saved, want)
	}
	file, err := os.ReadFile(filepath.Join(folder, "example.com-1.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want := "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Type: text/plain\r\n\r\nname=value\n" +
		"\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello\n"
	if string(file) != want {
		t.Errorf("log file = %q, want %q", file, want)
	}
}

// With a request callback only the response is logged, so it has to bring the
// request.
func TestStoresReceiveRequestLoggedWithResponse(t *testing.T) {
	l := NewLogger(&OptionsLogger{MaxSize: 1 << 20})
	store := &captureStore{}
	l.Store = append(l.Store, store)
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Proto:      "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:  http.Header{},
		Body:    http.NoBody,
		Request: &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/"}, Host: "example.com", ProtoMajor: 1, ProtoMinor: 1},
	}
	if err := l.LogResponse(resp, types.UserData{ID: "1", Host: "example.com", HasResponse: true}); err != nil {
		t.Fatal(err)
	}
	l.Close()

	var saved []string
	for _, data := range store.all() {
		saved = append(saved, strings.SplitN(data.DataString, "\r\n", 2)[0])
	}
	if want := []string{"GET / HTTP/1.1", "HTTP/1.1 200 OK"}; !slices.Equal(saved, want) {
		t.Errorf("stored messages = %q, want %q", saved, want)
	}
}
