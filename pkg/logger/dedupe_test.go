package logger

import (
	"bufio"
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

	"github.com/projectdiscovery/martian/v3"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
)

func logExchange(t *testing.T, l *Logger, method, url, body string) {
	t.Helper()
	logExchangeMatch(t, l, method, url, body, nil)
}

func logExchangeMatch(t *testing.T, l *Logger, method, url, body string, match *bool) {
	t.Helper()
	req := httptest.NewRequest(method, url, strings.NewReader(body))
	_, remove, err := martian.TestContext(req, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	if err := l.LogRequest(req, types.UserData{}); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(req.Body)
	resp := &http.Response{StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok")), Request: req}
	if err := l.LogResponse(resp, types.UserData{Match: match}); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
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

func readLoggedURLs(t *testing.T, out string) []string {
	t.Helper()
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var got []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var rec types.HTTPRequestResponseLog
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatal(err)
		}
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
		if d.skip(fmt.Sprintf("id-%d", i), types.HTTPTransaction{Request: req}, false) {
			t.Fatalf("unexpected duplicate at %d", i)
		}
	}
	if len(d.seen) > maxDedupeEntries {
		t.Fatalf("seen has %d entries, want at most %d", len(d.seen), maxDedupeEntries)
	}

	dup := newDedupe()
	req := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/dup"}, Body: http.NoBody}
	if dup.skip("seed", types.HTTPTransaction{Request: req}, false) {
		t.Fatal("seed request marked duplicate")
	}
	for i := 0; i < maxDedupeEntries+10; i++ {
		if !dup.skip(fmt.Sprintf("dup-%d", i), types.HTTPTransaction{Request: req}, false) {
			t.Fatalf("expected duplicate at %d", i)
		}
	}
	if len(dup.dups) > maxDedupeEntries {
		t.Fatalf("dups has %d entries, want at most %d", len(dup.dups), maxDedupeEntries)
	}
}
