package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateRejectsTransparentWithDomainLists(t *testing.T) {
	for name, options := range map[string]*Options{
		"passthrough": {Transparent: true, PassThrough: []string{"pinned.example.com"}},
		"inspect":     {Transparent: true, Inspect: []string{"api.example.com"}},
	} {
		err := options.validate()
		if err == nil || !strings.Contains(err.Error(), "-transparent") {
			t.Errorf("%s: err = %v, want a -transparent conflict", name, err)
		}
	}
	if err := (&Options{Transparent: true}).validate(); err != nil {
		t.Fatalf("-transparent alone: %v", err)
	}
}

func TestParseOptionsValidatesConfigFile(t *testing.T) {
	dir := t.TempDir()
	// A local config.yaml keeps ParseOptions from copying the one in the home directory.
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("silent: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "proxify.yaml")
	if err := os.WriteFile(cfg, []byte("inspect:\n  - api.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := os.Args
	t.Cleanup(func() { os.Args = args })
	os.Args = []string{"proxify", "-transparent", "-config", cfg, "-config-directory", dir, "-disable-update-check", "-silent"}

	if _, err := ParseOptions(); err == nil || !strings.Contains(err.Error(), "-transparent") {
		t.Fatalf("err = %v, want a -transparent conflict from the config file", err)
	}
}
