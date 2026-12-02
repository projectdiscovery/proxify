package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadCACreatesMissingConfigDir(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "fresh", "proxify")

	if err := loadCA(configDir); err != nil {
		t.Fatalf("loadCA: %v", err)
	}
	for _, name := range []string{"cacert.pem", "cakey.pem"} {
		if _, err := os.Stat(filepath.Join(configDir, name)); err != nil {
			t.Fatalf("expected %s to be created: %v", name, err)
		}
	}
}
