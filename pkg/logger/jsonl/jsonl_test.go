package jsonl

import (
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/proxify/pkg/types"
)

func TestWriteReportsFileFailure(t *testing.T) {
	w, err := NewJsonLinesWriter(filepath.Join(t.TempDir(), "log.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.f.Close(); err != nil {
		t.Fatal(err)
	}

	if err := w.Write(&types.HTTPRequestResponseLog{URL: "http://example.com"}); err == nil {
		t.Fatal("expected an error writing to a closed file, got nil")
	}
}

func TestWriteValidTransaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.jsonl")
	w, err := NewJsonLinesWriter(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := w.Write(&types.HTTPRequestResponseLog{URL: "http://example.com", Timestamp: "2026-12-01T00:00:00Z"}); err != nil {
		t.Fatalf("unexpected write error: %s", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}
