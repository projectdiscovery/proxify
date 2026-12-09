package proxify

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/martian/v3"

	"github.com/projectdiscovery/proxify/pkg/logger"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
)

func newRedirectTestProxy() *Proxy {
	l := logger.NewLogger(&logger.OptionsLogger{Elastic: &elastic.Options{}, Kafka: &kafka.Options{}})
	return &Proxy{options: &Options{}, logger: l}
}

// A 301/302 to the same host must keep the connection open: a relative
// Location never leaves the host, and host names fold case.
func TestModifyResponseRedirectKeepsSameHostAlive(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		location  string
		wantClose bool
	}{
		{"absolute same host", http.StatusFound, "http://example.com/other", false},
		{"relative path stays", http.StatusMovedPermanently, "/other", false},
		{"relative query stays", http.StatusFound, "?page=2", false},
		{"host case folds", http.StatusFound, "http://EXAMPLE.com/other", false},
		{"different host closes", http.StatusFound, "http://other.example.net/", true},
		{"different port closes", http.StatusMovedPermanently, "http://example.com:8443/", true},
		{"ok status untouched", http.StatusOK, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newRedirectTestProxy()
			req, err := http.NewRequest(http.MethodGet, "http://example.com/", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, remove, err := martian.TestContext(req, nil, nil); err != nil {
				t.Fatal(err)
			} else {
				defer remove()
			}
			resp := &http.Response{
				StatusCode: tc.status,
				Header:     http.Header{},
				Body:       http.NoBody,
				Request:    req,
			}
			if tc.location != "" {
				resp.Header.Set("Location", tc.location)
			}
			if err := p.ModifyResponse(resp); err != nil {
				t.Fatal(err)
			}
			if resp.Close != tc.wantClose {
				t.Errorf("status %d location %q: Close = %v, want %v", tc.status, tc.location, resp.Close, tc.wantClose)
			}
		})
	}
}
