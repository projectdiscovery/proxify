package yaml

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	goyaml "github.com/goccy/go-yaml"
	"github.com/projectdiscovery/proxify/pkg/types"
)

func TestCloseReportsFileFailure(t *testing.T) {
	w, err := NewYamlMultiDocWriter(filepath.Join(t.TempDir(), "log.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.f.Close(); err != nil {
		t.Fatal(err)
	}

	if err := w.Close(); err == nil {
		t.Fatal("expected an error closing a writer whose file is already closed, got nil")
	}
}

func TestWriteAndCloseValidTransaction(t *testing.T) {
	w, err := NewYamlMultiDocWriter(filepath.Join(t.TempDir(), "log.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write(&types.HTTPRequestResponseLog{URL: "http://example.com", Timestamp: "2026-12-01T00:00:00Z"}); err != nil {
		t.Fatalf("unexpected write error: %s", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("unexpected close error: %s", err)
	}
}

func TestWriteQuotesValuesThatLookLikeNumbers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.yaml")
	w, err := NewYamlMultiDocWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	values := []string{"08", "02138", "12:30:00", "1e3", "-1", ".5", "2026-12-01T00:00:00Z", "null", "~", "it's", "1'a"}
	header := map[string]string{}
	for i, v := range values {
		header[fmt.Sprintf("x-%d", i)] = v
	}
	raw := "HTTP/1.1 200 OK\n\nline1\n  08\n"
	if err := w.Write(&types.HTTPRequestResponseLog{
		Timestamp: "2026-12-01T00:00:00Z",
		Response:  &types.HTTPResponse{Header: header, Raw: raw},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range values {
		if v == "it's" {
			continue
		}
		want := fmt.Sprintf("x-%d: '%s'", i, strings.ReplaceAll(v, "'", "''"))
		if !strings.Contains(string(out), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(string(out), "timestamp: '2026-12-01T00:00:00Z'") || !strings.Contains(string(out), "raw: |") {
		t.Errorf("timestamp not quoted or raw not a literal block:\n%s", out)
	}

	var decoded types.HTTPRequestResponseLog
	if err := goyaml.Unmarshal(out, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Response.Raw != raw {
		t.Errorf("raw = %q, want %q", decoded.Response.Raw, raw)
	}
	for k, v := range header {
		if decoded.Response.Header[k] != v {
			t.Errorf("%s = %q, want %q", k, decoded.Response.Header[k], v)
		}
	}
}
