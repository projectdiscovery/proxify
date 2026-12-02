package yaml

import (
	"path/filepath"
	"testing"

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
