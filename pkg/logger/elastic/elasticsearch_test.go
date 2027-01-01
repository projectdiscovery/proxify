package elastic

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/projectdiscovery/proxify/pkg/types"
	"gopkg.in/yaml.v2"
)

func TestSaveUpsertsDocument(t *testing.T) {
	var gotPath string
	var gotBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		// The v8 client refuses servers that do not identify as Elasticsearch.
		w.Header().Set("X-Elastic-Product", "Elasticsearch")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":"created"}`))
	}))
	defer server.Close()

	c, err := New(&Options{Addr: strings.TrimPrefix(server.URL, "http://"), IndexName: "proxify"})
	if err != nil {
		t.Fatal(err)
	}
	err = c.Save(types.HTTPTransaction{Name: "id1", DataString: "GET / HTTP/1.1", Userdata: types.UserData{}})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/proxify/_update/id1" {
		t.Errorf("path = %q", gotPath)
	}
	doc, _ := gotBody["doc"].(map[string]any)
	if doc["request"] != "GET / HTTP/1.1" || gotBody["doc_as_upsert"] != true {
		t.Errorf("body = %v", gotBody)
	}
}

func TestCertificateVerification(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Elastic-Product", "Elasticsearch")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":"created"}`))
	}))
	defer server.Close()
	addr := strings.TrimPrefix(server.URL, "https://")

	for _, tt := range []struct {
		name   string
		config string
		ok     bool
	}{
		{"verified by default", "", false},
		{"insecure-skip-verify", "insecure-skip-verify: true", true},
		// Kept for existing configs, which rely on it turning verification off.
		{"deprecated ssl-verification", "ssl-verification: true", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := &Options{}
			if err := yaml.Unmarshal([]byte(tt.config), opts); err != nil {
				t.Fatal(err)
			}
			opts.Addr, opts.SSL, opts.IndexName = addr, true, "proxify"
			c, err := New(opts)
			if err != nil {
				t.Fatal(err)
			}
			err = c.Save(types.HTTPTransaction{Name: "id1", DataString: "GET / HTTP/1.1"})
			if tt.ok && err != nil {
				t.Fatalf("save failed: %v", err)
			}
			if !tt.ok && (err == nil || !strings.Contains(err.Error(), "certificate")) {
				t.Fatalf("save to a server with an untrusted certificate: %v, want a certificate error", err)
			}
		})
	}
}

func TestDeprecatedOptionIsNotWritten(t *testing.T) {
	out, err := yaml.Marshal(&Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "ssl-verification") || !strings.Contains(string(out), "insecure-skip-verify") {
		t.Fatalf("generated config:\n%s", out)
	}
}

type trackingReadCloser struct {
	*strings.Reader
	closed bool
}

func (t *trackingReadCloser) Close() error {
	t.closed = true
	return nil
}

type staticTransport struct {
	resp *http.Response
	err  error
}

func (s staticTransport) Perform(*http.Request) (*http.Response, error) {
	return s.resp, s.err
}

func TestSaveClosesBodyOnErrorStatus(t *testing.T) {
	body := &trackingReadCloser{Reader: strings.NewReader(`{"error":"boom"}`)}
	c, err := New(&Options{Addr: "127.0.0.1:9200", IndexName: "proxify"})
	if err != nil {
		t.Fatal(err)
	}
	c.esClient.Transport = staticTransport{resp: &http.Response{
		StatusCode: http.StatusInternalServerError,
		Status:     "500 Internal Server Error",
		Header:     http.Header{"X-Elastic-Product": {"Elasticsearch"}},
		Body:       body,
	}}
	if err := c.Save(types.HTTPTransaction{Name: "id1", DataString: "GET / HTTP/1.1"}); err == nil {
		t.Fatal("expected error for 500 response")
	}
	if !body.closed {
		t.Fatal("response body was not closed on HTTP error status")
	}
}
