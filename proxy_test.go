package proxify

import (
	"net/http"
	"strings"
	"testing"
)

func TestEvalFilterDSLNeverPanicsOnNonBool(t *testing.T) {
	m := map[string]interface{}{"body": "abc", "status_code": 200}
	for expr, want := range map[string]bool{
		"len(body)":                 false, // number, not a bool
		"body":                      false, // string
		"status_code == 200":        true,
		"status_code == 404":        false,
		"contains(body, 'b')":       true,
		"this is not valid dsl ((":  false,
		"undefined_variable == 'x'": false,
	} {
		got := false
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%q panicked: %v", expr, r)
				}
			}()
			got = evalFilterDSL("response", expr, m)
		}()
		if got != want {
			t.Errorf("%q = %v, want %v", expr, got, want)
		}
	}
}

func TestRemoveBrEncoding(t *testing.T) {
	p := &Proxy{}
	for _, tc := range []struct {
		name   string
		header []string // nil means the header is absent
		want   string
		has    bool
	}{
		{"absent stays absent", nil, "", false},
		{"br removed", []string{"gzip, deflate, br"}, "gzip, deflate", true},
		{"br with q value removed", []string{"gzip;q=1.0, br;q=0.5"}, "gzip;q=1.0", true},
		{"uppercase br removed", []string{"gzip, BR"}, "gzip", true},
		{"only br becomes identity", []string{"br"}, "identity", true},
		{"brotli lookalike kept", []string{"gzip, brx"}, "gzip, brx", true},
		{"repeated header lines", []string{"gzip", "br, zstd"}, "gzip, zstd", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
			for _, v := range tc.header {
				req.Header.Add("Accept-Encoding", v)
			}
			p.removeBrEncoding(req)
			got, has := req.Header["Accept-Encoding"]
			if has != tc.has {
				t.Fatalf("header present = %v, want %v (%q)", has, tc.has, got)
			}
			if has && strings.Join(got, "|") != tc.want {
				t.Errorf("Accept-Encoding = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMatchReplaceRequestHonorsRewrittenHostHeader(t *testing.T) {
	p := &Proxy{options: &Options{RequestMatchReplaceDSL: []string{`replace(request, "Host: example.com", "Host: other.test")`}}}
	req, _ := http.NewRequest(http.MethodGet, "http://example.com/a", nil)
	req.Host = "example.com"
	req.RequestURI = ""
	req.Body = http.NoBody
	if err := p.MatchReplaceRequest(req); err != nil {
		t.Fatal(err)
	}
	if req.Host != "other.test" {
		t.Errorf("Host = %q, want other.test", req.Host)
	}
}

// Inside a MITM tunnel the request is dumped in origin-form; the rebuilt URL
// must keep the scheme and host the request arrived with.
func TestMatchReplaceRequestKeepsSchemeAndHost(t *testing.T) {
	p := &Proxy{options: &Options{RequestMatchReplaceDSL: []string{`replace(request, "/old", "/new")`}}}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com:8443/old?x=1", nil)
	req.RequestURI = "/old?x=1"
	req.Body = http.NoBody
	if err := p.MatchReplaceRequest(req); err != nil {
		t.Fatal(err)
	}
	if got := req.URL.String(); got != "https://example.com:8443/new?x=1" {
		t.Errorf("URL = %q, want https://example.com:8443/new?x=1", got)
	}
}

func TestRoundTripperDoesNotAddAcceptEncoding(t *testing.T) {
	p := &Proxy{options: &Options{}}
	rt, err := p.getRoundTripper()
	if err != nil {
		t.Fatal(err)
	}
	if tr, ok := rt.(*http.Transport); !ok || !tr.DisableCompression {
		t.Errorf("transport must set DisableCompression so absent Accept-Encoding stays absent")
	}
}
