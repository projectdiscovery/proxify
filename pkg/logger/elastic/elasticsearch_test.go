package elastic

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/projectdiscovery/proxify/pkg/types"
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
