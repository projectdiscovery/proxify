package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestGenerateReplacesLongerSpec(t *testing.T) {
	t.Chdir(t.TempDir())
	// The second request has no id parameter, so id is no longer required and
	// the spec gets shorter.
	for logDir, uri := range map[string]string{"a": "/users?id=1", "b": "/users"} {
		require.NoError(t, os.Mkdir(logDir, 0o700))
		log := "GET " + uri + " HTTP/1.1\r\nHost: api.example.com\r\n\r\n" +
			"\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\": 1}\n"
		require.NoError(t, os.WriteFile(filepath.Join(logDir, "api.example.com-1.txt"), []byte(log), 0o600))
	}
	for _, logDir := range []string{"a", "b"} {
		generator := NewGenerator(&Options{logDir: logDir, outputSpec: "openapi.yaml", api: "api.example.com"})
		require.NoError(t, generator.Generate())

		want, err := yaml.Marshal(generator.Spec)
		require.NoError(t, err)
		got, err := os.ReadFile("openapi.yaml")
		require.NoError(t, err)
		require.Equal(t, string(want), string(got))
	}
}
