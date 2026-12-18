package file

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/proxify/pkg/types"
)

// A request Host becomes part of the log file name. A hostile host must not
// escape the output folder.
func TestSaveSanitizesTraversalInName(t *testing.T) {
	base := t.TempDir()
	folder := filepath.Join(base, "logs")
	outside := filepath.Join(base, "escape")
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}

	client, err := New(&Options{OutputFolder: folder})
	if err != nil {
		t.Fatal(err)
	}
	err = client.Save(types.HTTPTransaction{Name: "../escape/EVIL-1234", RawData: []byte("data")})
	if err != nil {
		t.Fatal(err)
	}

	matches, _ := filepath.Glob(filepath.Join(outside, "*"))
	if len(matches) > 0 {
		t.Fatalf("wrote outside the output folder: %v", matches)
	}
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected one log file inside the folder, got %d", len(entries))
	}
	name := entries[0].Name()
	if strings.Contains(name, "/") || strings.Contains(name, "..") {
		t.Fatalf("unsafe file name %q", name)
	}
	data, err := os.ReadFile(filepath.Join(folder, name))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "data" {
		t.Fatalf("log content = %q", data)
	}
}
