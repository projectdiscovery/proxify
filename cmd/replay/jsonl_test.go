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
	if err := replayJSONL(strings.NewReader(input), srv.Client(), &out, requestRules{}); err != nil {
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
	err := replayJSONL(strings.NewReader("{not json"), http.DefaultClient, io.Discard, requestRules{})
	if err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Fatalf("err = %v, want a line 1 error", err)
	}
}

func TestReplayJSONLRules(t *testing.T) {
	var mu sync.Mutex
	var got []string
	record := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			got = append(got, name+" "+r.Method+" "+r.URL.RequestURI()+" "+string(body))
			mu.Unlock()
		}
	}
	captured := httptest.NewServer(record("captured"))
	defer captured.Close()
	other := httptest.NewServer(record("other"))
	defer other.Close()

	static, _ := http.NewRequest(http.MethodGet, captured.URL+"/static/app.js", http.NoBody)
	api, _ := http.NewRequest(http.MethodPost, captured.URL+"/api/users", strings.NewReader("role=user"))
	input := jsonlRecord(t, static) + "\n" + jsonlRecord(t, api)

	rules := requestRules{
		filter: []string{`contains(path, "/api/")`},
		matchReplace: []string{
			`replace(request, "role=user", "role=admin")`,
			// The request line is absolute, so a rule can send it elsewhere.
			`replace(request, "` + captured.Listener.Addr().String() + `", "` + other.Listener.Addr().String() + `")`,
		},
	}
	var out bytes.Buffer
	if err := replayJSONL(strings.NewReader(input), http.DefaultClient, &out, rules); err != nil {
		t.Fatal(err)
	}
	want := "other POST /api/users role=admin"
	if strings.Join(got, "|") != want {
		t.Fatalf("servers received %q, want %q", got, want)
	}
	if !strings.Contains(out.String(), other.URL+"/api/users") {
		t.Fatalf("output %q does not show the edited target", out.String())
	}
}

func TestReplayJSONLRejectsBadRule(t *testing.T) {
	var sent int
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sent++ }))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", http.NoBody)
	input := jsonlRecord(t, req)
	for _, rules := range []requestRules{
		{filter: []string{"nosuchfunc(path)"}},
		{matchReplace: []string{"replace(request,"}},
	} {
		if err := replayJSONL(strings.NewReader(input), srv.Client(), io.Discard, rules); err == nil {
			t.Errorf("%+v: replay accepted an invalid rule", rules)
		}
	}
	if sent != 0 {
		t.Fatalf("sent %d requests before rejecting the rules", sent)
	}
}

func TestReplayJSONLSkipsRequestsTheFilterCannotEvaluate(t *testing.T) {
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.URL.Path)
		mu.Unlock()
	}))
	defer srv.Close()

	var lines []string
	for _, path := range []string{"/with", "/without", "/with-again"} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, http.NoBody)
		if path != "/without" {
			req.Header.Set("Cookie", "session=1")
		}
		lines = append(lines, jsonlRecord(t, req))
	}
	rules := requestRules{filter: []string{`contains(cookie, "session=")`}}
	if err := replayJSONL(strings.NewReader(strings.Join(lines, "\n")), srv.Client(), io.Discard, rules); err != nil {
		t.Fatal(err)
	}
	if want := "/with|/with-again"; strings.Join(got, "|") != want {
		t.Fatalf("server received %q, want %q", got, want)
	}
}
