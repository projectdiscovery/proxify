package logger

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
	if err := l.LogResponse(resp, types.UserData{}); err != nil {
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
