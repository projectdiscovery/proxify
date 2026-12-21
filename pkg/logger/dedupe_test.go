package logger

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/martian/v3"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
	"github.com/projectdiscovery/proxify/pkg/util"
)

func startExchange(t *testing.T, l *Logger, method, url, body string) (*http.Request, func()) {
	t.Helper()
	req := httptest.NewRequest(method, url, strings.NewReader(body))
	_, remove, err := martian.TestContext(req, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.LogRequest(req, types.UserData{}); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(req.Body)
	return req, remove
}

func finishExchange(t *testing.T, l *Logger, req *http.Request, status int, body string, match *bool) {
	t.Helper()
	resp := &http.Response{StatusCode: status, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: req}
	if err := l.LogResponse(resp, types.UserData{Match: match}); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
}

func logExchange(t *testing.T, l *Logger, method, url, body string) {
	t.Helper()
	logExchangeMatch(t, l, method, url, body, nil)
}

func logExchangeMatch(t *testing.T, l *Logger, method, url, body string, match *bool) {
	t.Helper()
	req, remove := startExchange(t, l, method, url, body)
	defer remove()
	finishExchange(t, l, req, http.StatusOK, "ok", match)
}

func TestDedupe(t *testing.T) {
	exchanges := []struct{ method, url, body string }{
		{http.MethodGet, "http://example.test/a", ""},
		{http.MethodGet, "http://example.test/a", ""},
		{http.MethodPost, "http://example.test/b", "x"},
		{http.MethodPost, "http://example.test/b", "y"},
		{http.MethodPost, "http://example.test/b", "x"},
		{http.MethodGet, "http://example.test/a?q=1", ""},
	}
	for _, tt := range []struct {
		dedupe bool
		want   int
	}{{false, 6}, {true, 4}} {
		out := filepath.Join(t.TempDir(), "out.jsonl")
		l := NewLogger(&OptionsLogger{
			Verbosity:    types.VerbositySilent,
			OutputFile:   out,
			OutputFormat: "jsonl",
			Dedupe:       tt.dedupe,
			Elastic:      &elastic.Options{},
			Kafka:        &kafka.Options{},
		})
		for _, e := range exchanges {
			logExchange(t, l, e.method, e.url, e.body)
		}
		l.Close()

		f, err := os.Open(out)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var rec types.HTTPRequestResponseLog
			if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
				t.Fatal(err)
			}
			got = append(got, rec.URL)
		}
		_ = f.Close()
		if len(got) != tt.want {
			t.Errorf("dedupe=%v logged %d exchanges %v, want %d", tt.dedupe, len(got), got, tt.want)
		}
	}
}

func newDedupeLogger(t *testing.T) (*Logger, string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out.jsonl")
	l := NewLogger(&OptionsLogger{
		Verbosity:    types.VerbositySilent,
		OutputFile:   out,
		OutputFormat: "jsonl",
		Dedupe:       true,
		Elastic:      &elastic.Options{},
		Kafka:        &kafka.Options{},
	})
	return l, out
}

func readLoggedRecords(t *testing.T, out string) []types.HTTPRequestResponseLog {
	t.Helper()
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var got []types.HTTPRequestResponseLog
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var rec types.HTTPRequestResponseLog
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatal(err)
		}
		got = append(got, rec)
	}
	return got
}

func readLoggedURLs(t *testing.T, out string) []string {
	t.Helper()
	var got []string
	for _, rec := range readLoggedRecords(t, out) {
		got = append(got, rec.URL)
	}
	return got
}

func TestDedupeFilteredExchangeNotSeen(t *testing.T) {
	l, out := newDedupeLogger(t)
	miss := false
	hit := true
	logExchangeMatch(t, l, http.MethodGet, "http://example.test/a", "", &miss)
	logExchangeMatch(t, l, http.MethodGet, "http://example.test/a", "", &hit)
	l.Close()
	got := readLoggedURLs(t, out)
	if len(got) != 1 {
		t.Fatalf("logged %d exchanges %v, want 1", len(got), got)
	}
}

func TestDedupeLongBodiesDiffer(t *testing.T) {
	l, out := newDedupeLogger(t)
	b1 := strings.Repeat("a", maxLoggedRequestBody) + "X"
	b2 := strings.Repeat("a", maxLoggedRequestBody) + "Y"
	logExchange(t, l, http.MethodPost, "http://example.test/b", b1)
	logExchange(t, l, http.MethodPost, "http://example.test/b", b2)
	l.Close()
	got := readLoggedURLs(t, out)
	if len(got) != 2 {
		t.Fatalf("logged %d exchanges %v, want 2", len(got), got)
	}
}

func TestDedupeKeyHostAndFraming(t *testing.T) {
	makeReq := func(host, body string, contentLength int64) *http.Request {
		return &http.Request{
			Method:        http.MethodPost,
			URL:           &url.URL{Path: "/a"},
			Host:          host,
			ContentLength: contentLength,
			Body:          io.NopCloser(strings.NewReader(body)),
		}
	}
	one := requestKey(makeReq("one.test", "abc", 3))
	two := requestKey(makeReq("two.test", "abc", 3))
	if one == two {
		t.Fatal("different hosts share a dedupe key")
	}
	chunked := requestKey(makeReq("one.test", "abc", -1))
	if one != chunked {
		t.Fatal("same body with different framing gets different keys")
	}
}

func TestDedupeStateBounded(t *testing.T) {
	d := newDedupe()
	for i := 0; i < maxDedupeEntries+10; i++ {
		req := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: fmt.Sprintf("/%d", i)}, Body: http.NoBody}
		if d.skipRequest(fmt.Sprintf("id-%d", i), req) {
			t.Fatalf("unexpected duplicate at %d", i)
		}
	}
	if len(d.seen) > maxDedupeEntries {
		t.Fatalf("seen has %d entries, want at most %d", len(d.seen), maxDedupeEntries)
	}

	dup := newDedupe()
	req := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/dup"}, Body: http.NoBody}
	if dup.skipRequest("seed", req) {
		t.Fatal("seed request marked duplicate")
	}
	for i := 0; i < maxDedupeEntries+10; i++ {
		if !dup.skipRequest(fmt.Sprintf("dup-%d", i), req) {
			t.Fatalf("expected duplicate at %d", i)
		}
	}
	if len(dup.dups) > maxDedupeEntries {
		t.Fatalf("dups has %d entries, want at most %d", len(dup.dups), maxDedupeEntries)
	}

	writer := newDedupe()
	for i := 0; i < maxDedupeEntries+10; i++ {
		req := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: fmt.Sprintf("/w/%d", i)}, Body: http.NoBody}
		records := writer.writerResponse(req, false, false, func() *types.HTTPRequestResponseLog {
			return &types.HTTPRequestResponseLog{Response: &types.HTTPResponse{}}
		})
		if len(records) != 1 {
			t.Fatalf("unexpected writer duplicate at %d", i)
		}
	}
	if len(writer.writerSeen) > maxDedupeEntries {
		t.Fatalf("writerSeen has %d entries, want at most %d", len(writer.writerSeen), maxDedupeEntries)
	}
}

type channelWriter struct {
	ch chan<- *types.HTTPRequestResponseLog
}

func (w *channelWriter) Write(data *types.HTTPRequestResponseLog) error {
	w.ch <- data
	return nil
}

func (*channelWriter) Close() error { return nil }

func TestDedupeSlowUploadDoesNotBlockWriter(t *testing.T) {
	written := make(chan *types.HTTPRequestResponseLog, 10)
	l := &Logger{
		options:    &OptionsLogger{Verbosity: types.VerbositySilent},
		asyncqueue: make(chan logTransaction, 100),
		sWriter:    &channelWriter{ch: written},
		dedupe:     newDedupe(),
		stop:       make(chan struct{}),
		writeDone:  make(chan struct{}),
	}
	go func() {
		defer close(l.writeDone)
		l.AsyncWrite()
	}()
	defer l.Close()

	reader, writer := io.Pipe()
	defer func() { _ = writer.Close() }()

	req := httptest.NewRequest(http.MethodPost, "http://example.test/slow", reader)
	_, remove, err := martian.TestContext(req, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	if err := l.LogRequest(req, types.UserData{}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = req.Body.Close() }()

	prefix := strings.Repeat("a", maxLoggedRequestBody+1)
	wrote := make(chan error, 1)
	go func() {
		_, err := writer.Write([]byte(prefix))
		wrote <- err
	}()
	got := make([]byte, len(prefix))
	if _, err := io.ReadFull(req.Body, got); err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}

	logExchange(t, l, http.MethodGet, "http://example.test/fast", "")
	select {
	case rec := <-written:
		if rec.URL != "http://example.test/fast" {
			t.Fatalf("logged %q while slow upload is open", rec.URL)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("slow upload blocked another log entry")
	}
}

func TestBodyCaptureDigestWaitsForFullBody(t *testing.T) {
	previous := bodyCaptureWait
	bodyCaptureWait = 20 * time.Millisecond
	defer func() { bodyCaptureWait = previous }()

	reader, writer := io.Pipe()
	defer func() { _ = writer.Close() }()
	capture := captureBodyHash(reader, nil, maxLoggedRequestBody, true)
	defer func() { _ = capture.Close() }()

	prefix := bytes.Repeat([]byte("a"), maxLoggedRequestBody+1)
	wrote := make(chan error, 1)
	go func() {
		_, err := writer.Write(prefix)
		wrote <- err
	}()
	got := make([]byte, len(prefix))
	if _, err := io.ReadFull(capture, got); err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}

	sums := make(chan [sha256.Size]byte, 1)
	go func() { sums <- capture.digest() }()
	select {
	case sum := <-sums:
		t.Fatalf("digest returned before EOF: %x", sum)
	case <-time.After(10 * bodyCaptureWait):
	}

	suffix := []byte("tail")
	go func() {
		_, err := writer.Write(suffix)
		if err == nil {
			err = writer.Close()
		}
		wrote <- err
	}()
	if _, err := io.Copy(io.Discard, capture); err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	sum := <-sums
	want := sha256.Sum256(append(append([]byte(nil), prefix...), suffix...))
	if sum != want {
		t.Fatalf("digest = %x, want %x", sum, want)
	}
}

func TestDedupeHashOnlyWhenEnabled(t *testing.T) {
	t.Run("off", func(t *testing.T) {
		l := &Logger{asyncqueue: make(chan logTransaction, 2)}
		req := httptest.NewRequest(http.MethodPost, "http://example.test/a", strings.NewReader("payload"))
		if err := l.LogRequest(req, types.UserData{}); err != nil {
			t.Fatal(err)
		}
		requestLog := <-l.asyncqueue
		if requestLog.requestBody.hash != nil {
			t.Fatal("request body hashed with dedupe off")
		}
		_, _ = io.ReadAll(req.Body)
		resp := &http.Response{StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok")), Request: req}
		if err := l.LogResponse(resp, types.UserData{}); err != nil {
			t.Fatal(err)
		}
		responseLog := <-l.asyncqueue
		if responseLog.responseBody.hash != nil {
			t.Fatal("response body hashed with dedupe off")
		}
		_, _ = io.ReadAll(resp.Body)
	})

	t.Run("on", func(t *testing.T) {
		l := &Logger{asyncqueue: make(chan logTransaction, 4), dedupe: newDedupe(), stop: make(chan struct{})}
		req := httptest.NewRequest(http.MethodPost, "http://example.test/a", strings.NewReader("payload"))
		if err := l.LogRequest(req, types.UserData{}); err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(req.Body)
		requestLog := <-l.asyncqueue
		if requestLog.requestBody.hash == nil {
			t.Fatal("request body not hashed with dedupe on")
		}
		resp := &http.Response{StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok")), Request: req}
		if err := l.LogResponse(resp, types.UserData{}); err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		responseLog := <-l.asyncqueue
		if responseLog.responseBody.hash != nil {
			t.Fatal("response body hashed with dedupe on")
		}
		l.pending.Wait()
		close(l.stop)
	})
}

func TestDedupeFilteredExchangeHAROnce(t *testing.T) {
	dir := t.TempDir()
	harPath := filepath.Join(dir, "traffic.har")
	l := NewLogger(&OptionsLogger{
		Verbosity:    types.VerbositySilent,
		OutputFile:   filepath.Join(dir, "out.jsonl"),
		OutputFormat: "jsonl",
		OutputHar:    harPath,
		Dedupe:       true,
		Elastic:      &elastic.Options{},
		Kafka:        &kafka.Options{},
	})
	miss := false
	logExchangeMatch(t, l, http.MethodGet, "http://example.test/a", "", &miss)
	logExchangeMatch(t, l, http.MethodGet, "http://example.test/a", "", &miss)
	l.Close()

	data, err := os.ReadFile(harPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Log struct {
			Entries []json.RawMessage `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Log.Entries) != 1 {
		t.Fatalf("logged %d HAR entries, want 1", len(doc.Log.Entries))
	}
}

type countingStore struct {
	responses int
}

func (s *countingStore) Save(data types.HTTPTransaction) error {
	if data.Userdata.HasResponse {
		s.responses++
	}
	return nil
}

func TestDedupeFilteredExchangeStoredOnce(t *testing.T) {
	l, _ := newDedupeLogger(t)
	store := &countingStore{}
	l.Store = append(l.Store, store)
	miss := false
	logExchangeMatch(t, l, http.MethodGet, "http://example.test/a", "", &miss)
	logExchangeMatch(t, l, http.MethodGet, "http://example.test/a", "", &miss)
	l.Close()
	if store.responses != 1 {
		t.Fatalf("stored %d responses, want 1", store.responses)
	}
}

func TestDedupeConcurrentFilteredExchangeLogged(t *testing.T) {
	l, out := newDedupeLogger(t)
	miss := false
	hit := true
	reqA, removeA := startExchange(t, l, http.MethodGet, "http://example.test/a", "")
	defer removeA()
	reqB, removeB := startExchange(t, l, http.MethodGet, "http://example.test/a", "")
	defer removeB()
	finishExchange(t, l, reqA, http.StatusInternalServerError, "slow", &miss)
	finishExchange(t, l, reqB, http.StatusOK, "ok", &hit)
	l.Close()

	records := readLoggedRecords(t, out)
	if len(records) != 1 {
		t.Fatalf("logged %d exchanges, want 1", len(records))
	}
	if records[0].Response == nil || records[0].Response.Body != "ok" {
		t.Fatalf("logged response = %+v, want matching response", records[0].Response)
	}
}

func TestDedupeOutOfOrderDuplicateResponse(t *testing.T) {
	l, out := newDedupeLogger(t)
	store := &captureStore{}
	l.Store = append(l.Store, store)
	reqA, removeA := startExchange(t, l, http.MethodGet, "http://example.test/a", "")
	defer removeA()
	reqB, removeB := startExchange(t, l, http.MethodGet, "http://example.test/a", "")
	defer removeB()
	finishExchange(t, l, reqB, http.StatusOK, "second", nil)
	finishExchange(t, l, reqA, http.StatusOK, "first", nil)
	l.Close()

	records := readLoggedRecords(t, out)
	if len(records) != 1 {
		t.Fatalf("logged %d exchanges, want 1", len(records))
	}
	if records[0].Response == nil || records[0].Response.Body != "first" {
		t.Fatalf("structured response = %+v, want first response", records[0].Response)
	}
	var stored string
	for _, data := range store.all() {
		if data.Userdata.HasResponse {
			stored = data.DataString
		}
	}
	if !strings.Contains(stored, "first") || strings.Contains(stored, "second") {
		t.Fatalf("stored response = %q, want first response", stored)
	}
}

func TestDedupeOutOfOrderFilteredResponse(t *testing.T) {
	l, out := newDedupeLogger(t)
	miss := false
	hit := true
	reqA, removeA := startExchange(t, l, http.MethodGet, "http://example.test/a", "")
	defer removeA()
	reqB, removeB := startExchange(t, l, http.MethodGet, "http://example.test/a", "")
	defer removeB()
	finishExchange(t, l, reqB, http.StatusOK, "ok", &hit)
	finishExchange(t, l, reqA, http.StatusInternalServerError, "slow", &miss)
	l.Close()

	records := readLoggedRecords(t, out)
	if len(records) != 1 {
		t.Fatalf("logged %d exchanges, want 1", len(records))
	}
	if records[0].Response == nil || records[0].Response.Body != "ok" {
		t.Fatalf("logged response = %+v, want matching duplicate response", records[0].Response)
	}
}

func TestDedupeRequestBackpressure(t *testing.T) {
	l := &Logger{
		options:    &OptionsLogger{Verbosity: types.VerbositySilent},
		asyncqueue: make(chan logTransaction, 1),
		dedupe:     newDedupe(),
		stop:       make(chan struct{}),
	}
	reqA := httptest.NewRequest(http.MethodPost, "http://example.test/a", strings.NewReader("a"))
	if err := l.LogRequest(reqA, types.UserData{}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(reqA.Body); err != nil {
		t.Fatal(err)
	}
	reqB := httptest.NewRequest(http.MethodPost, "http://example.test/b", strings.NewReader("b"))
	if err := l.LogRequest(reqB, types.UserData{}); err != nil {
		t.Fatal(err)
	}
	readDone := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(reqB.Body)
		readDone <- err
	}()

	completedEarly := false
	select {
	case err := <-readDone:
		completedEarly = true
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(100 * time.Millisecond):
	}

	<-l.asyncqueue
	if !completedEarly {
		select {
		case err := <-readDone:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("second request stayed blocked after queue drained")
		}
	}
	select {
	case <-l.asyncqueue:
	case <-time.After(3 * time.Second):
		t.Fatal("second request never reached the queue")
	}
	l.Close()
	if completedEarly {
		t.Fatal("second request body read completed without backpressure")
	}
}

func TestDedupeCloseStopsOpenUpload(t *testing.T) {
	previous := bodyCaptureWait
	bodyCaptureWait = time.Second
	defer func() { bodyCaptureWait = previous }()

	l, out := newDedupeLogger(t)
	reader, writer := io.Pipe()
	defer func() { _ = writer.Close() }()
	req := httptest.NewRequest(http.MethodPost, "http://example.test/upload", reader)
	_, remove, err := martian.TestContext(req, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	if err := l.LogRequest(req, types.UserData{}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = req.Body.Close() }()

	prefix := []byte("partial")
	wrote := make(chan error, 1)
	go func() {
		_, err := writer.Write(prefix)
		wrote <- err
	}()
	if _, err := io.ReadFull(req.Body, make([]byte, len(prefix))); err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}

	resp := &http.Response{
		StatusCode: http.StatusOK,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader("done")),
		Request:    req,
	}
	if err := l.LogResponse(resp, types.UserData{}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	l.Close()
	if elapsed := time.Since(start); elapsed >= bodyCaptureWait/2 {
		t.Fatalf("Close waited %s for the open upload", elapsed)
	}
	records := readLoggedRecords(t, out)
	if len(records) != 1 || records[0].Response == nil || records[0].Response.Body != "done" {
		t.Fatalf("logged records = %+v, want the response logged once", records)
	}
}

func TestDedupeEmptyBodyAfterRequestDSL(t *testing.T) {
	req := httptest.NewRequest(http.MethodConnect, "http://example.test:443", nil)
	req.Body = http.NoBody
	if _, err := util.HTTPRequestToMap(req); err != nil {
		t.Fatal(err)
	}
	l := &Logger{
		asyncqueue: make(chan logTransaction, 1),
		dedupe:     newDedupe(),
		stop:       make(chan struct{}),
	}
	if err := l.LogRequest(req, types.UserData{}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-l.asyncqueue:
	case <-time.After(time.Second):
		t.Fatal("request with an empty body was not queued promptly")
	}
	l.Close()
}
