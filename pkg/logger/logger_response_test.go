package logger

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
)

// The queue is drained after martian has sent and closed the response body.
// The logged copy must still be readable, or every response is dropped and
// the structured output file stays empty.
func TestLogResponseSurvivesOriginalBodyClose(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.jsonl")
	l := NewLogger(&OptionsLogger{OutputFormat: "jsonl", OutputFile: out, Elastic: &elastic.Options{}, Kafka: &kafka.Options{}})
	defer l.Close()

	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/plain"}},
		Body:       io.NopCloser(strings.NewReader("hello body")),
		Request:    &http.Request{Method: "GET", Header: http.Header{}, Body: http.NoBody, URL: &url.URL{Scheme: "http", Host: "example.com", Path: "/"}},
	}
	if err := l.LogResponse(resp, types.UserData{ID: "1", Host: "example.com", HasResponse: true}); err != nil {
		t.Fatal(err)
	}
	// what martian does right after ModifyResponse returns
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(out)
		if strings.Contains(string(data), "hello body") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	data, _ := os.ReadFile(out)
	t.Fatalf("response missing from structured output: %q", data)
}
