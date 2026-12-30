package proxify

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/projectdiscovery/proxify/pkg/certs"
)

func TestPageIsServedFromAnyDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	mux, err := getProxifyServerMux()
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://proxify/"+path, nil))
		return rec
	}

	page := get("")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "<title>Proxify</title>") {
		t.Fatalf("GET / = %d %q", page.Code, page.Body)
	}
	// Everything the page loads or links to on this host has to be there too.
	links := regexp.MustCompile(`(?:src|href)="([^":]+)"`).FindAllStringSubmatch(page.Body.String(), -1)
	if len(links) == 0 {
		t.Fatal("no local links found in the page")
	}
	for _, link := range links {
		if rec := get(strings.TrimPrefix(link[1], "/")); rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Errorf("GET %s = %d with %d bytes", link[1], rec.Code, rec.Body.Len())
		}
	}
}
