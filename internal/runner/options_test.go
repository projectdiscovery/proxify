package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateRejectsTransparentConflicts(t *testing.T) {
	for name, options := range map[string]*Options{
		"reverse": {Transparent: true, Reverse: "https://api.example.com"},
		"auth":    {Transparent: true, Auth: "user:pass"},
	} {
		err := options.validate()
		if err == nil || !strings.Contains(err.Error(), "-transparent") {
			t.Errorf("%s: err = %v, want a -transparent conflict", name, err)
		}
	}
	for name, options := range map[string]*Options{
		"alone":       {Transparent: true},
		"passthrough": {Transparent: true, PassThrough: []string{"pinned.example.com"}},
		"inspect":     {Transparent: true, Inspect: []string{"api.example.com"}},
	} {
		if err := options.validate(); err != nil {
			t.Errorf("-transparent %s: %v", name, err)
		}
	}
}

func TestValidateRejectsInvalidPatterns(t *testing.T) {
	for flag, options := range map[string]*Options{
		"-passthrough": {PassThrough: []string{"api.example.com", "*.example.com"}},
		"-inspect":     {Inspect: []string{"api.example.com", "*.example.com"}},
	} {
		err := options.validate()
		if err == nil || !strings.Contains(err.Error(), flag) || !strings.Contains(err.Error(), `"*.example.com"`) {
			t.Errorf("%s: err = %v, want one that names the flag and the pattern", flag, err)
		}
	}
	for _, pattern := range []string{"example.com", `.*\.example\.com`, `(.*\.)?google\.co.in.*`, `^api\.example\.com:443$`} {
		if err := (&Options{PassThrough: []string{pattern}}).validate(); err != nil {
			t.Errorf("-passthrough %s: %v", pattern, err)
		}
	}
}

func TestParseOptionsValidatesConfigFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("USERPROFILE", home)
	t.Setenv("AppData", filepath.Join(home, "AppData"))
	t.Setenv("LocalAppData", filepath.Join(home, "AppData", "Local"))
	dir := t.TempDir()
	// A local config.yaml keeps ParseOptions from copying the default one in the home directory.
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("silent: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "proxify.yaml")
	if err := os.WriteFile(cfg, []byte("auth: user:pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := os.Args
	t.Cleanup(func() { os.Args = args })
	os.Args = []string{"proxify", "-transparent", "-config", cfg, "-config-directory", dir, "-disable-update-check", "-silent"}

	if _, err := ParseOptions(); err == nil || !strings.Contains(err.Error(), "-transparent") {
		t.Fatalf("err = %v, want a -transparent conflict from the config file", err)
	}
}

func TestParseOptionsYAMLOutputKeepsDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("USERPROFILE", home)
	t.Setenv("AppData", filepath.Join(home, "AppData"))
	t.Setenv("LocalAppData", filepath.Join(home, "AppData", "Local"))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("silent: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := os.Args
	t.Cleanup(func() { os.Args = args })
	for output, want := range map[string]string{
		filepath.Join(dir, "jsonl", "traffic.jsonl"): filepath.Join(dir, "jsonl", "traffic.yaml"),
		filepath.Join(dir, "jsonl-capture.log"):      filepath.Join(dir, "jsonl-capture.log"),
	} {
		os.Args = []string{"proxify", "-o", output, "-of", "yaml", "-config-directory", dir, "-disable-update-check", "-silent"}

		options, err := ParseOptions()
		if err != nil {
			t.Fatal(err)
		}
		if options.OutputFile != want {
			t.Errorf("-o %s: OutputFile = %q, want %q", output, options.OutputFile, want)
		}
	}
}
