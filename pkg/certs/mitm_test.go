package certs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadCertsGeneratesCA(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() { cert, pkey = nil, nil })

	if err := LoadCerts(dir); err != nil {
		t.Fatalf("LoadCerts() error = %v", err)
	}
	if cert == nil || pkey == nil {
		t.Fatal("LoadCerts() succeeded but cert/pkey are nil")
	}
	for _, name := range []string{caCertName, caKeyName} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("expected %s to exist: %v", name, err)
		}
	}
}

func TestLoadCertsUnwritableDir(t *testing.T) {
	// generateCertificate must report write failures through its error
	// return instead of terminating the process with gologger.Fatal.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cert, pkey = nil, nil })

	if err := LoadCerts(dir); err == nil {
		t.Fatal("LoadCerts() error = nil, want a write failure")
	}
}
