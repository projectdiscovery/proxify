package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/proxify/pkg/types"
)

// jsonlRecord builds a log line the way proxify writes it.
func jsonlRecord(t *testing.T, req *http.Request) string {
	t.Helper()
	data, err := types.NewHttpRequestData(req)
	if err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(types.HTTPRequestResponseLog{URL: req.URL.String(), Request: data})
	if err != nil {
		t.Fatal(err)
	}
	return string(line)
}

func TestReplayJSONL(t *testing.T) {
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("X-Test")+" "+string(body))
		mu.Unlock()
		w.WriteHeader(http.StatusTeapot)
	}))
	defer srv.Close()

	get, _ := http.NewRequest(http.MethodGet, srv.URL+"/a?q=1", http.NoBody)
	get.Header.Set("X-Test", "one")
	post, _ := http.NewRequest(http.MethodPost, srv.URL+"/b", strings.NewReader("payload"))
	post.Header.Set("X-Test", "two")
	input := strings.Join([]string{
		jsonlRecord(t, get),
		"",
		`{"url":"http://response-only.invalid/"}`,
		jsonlRecord(t, post),
	}, "\n")

	var out bytes.Buffer
	if err := replayJSONL(strings.NewReader(input), srv.Client(), &out); err != nil {
		t.Fatal(err)
	}
	want := []string{"GET /a?q=1 one ", "POST /b two payload"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("server received %q, want %q", got, want)
	}
	// Counting the bare status would also match a port such as 41837.
	if lines := strings.Count(out.String(), "[418]"); lines != 2 {
		t.Fatalf("output %q, want two 418 lines", out.String())
	}
}

func TestReplayJSONLRejectsMalformedLine(t *testing.T) {
	err := replayJSONL(strings.NewReader("{not json"), http.DefaultClient, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Fatalf("err = %v, want a line 1 error", err)
	}
}
