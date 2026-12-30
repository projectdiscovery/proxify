package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/projectdiscovery/proxify/pkg/swaggergen"
)

func TestGenerateReadsResponsesOfEveryHTTPVersion(t *testing.T) {
	for _, proto := range []string{"HTTP/1.0", "HTTP/1.1", "HTTP/2.0", "HTTP/3.0"} {
		t.Run(proto, func(t *testing.T) {
			logDir := t.TempDir()
			log := "GET /users HTTP/1.1\r\nHost: api.example.com\r\n\r\n" +
				"\n" + proto + " 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\": 1}\n"
			require.NoError(t, os.WriteFile(filepath.Join(logDir, "api.example.com-1.txt"), []byte(log), 0o600))

			outputSpec := filepath.Join(t.TempDir(), "openapi.yaml")
			require.NoError(t, NewGenerator(&Options{logDir: logDir, outputSpec: outputSpec, api: "api.example.com"}).Generate())

			data, err := os.ReadFile(outputSpec)
			require.NoError(t, err)
			var spec swaggergen.Spec
			require.NoError(t, yaml.Unmarshal(data, &spec))
			response := spec.Paths["/users"]["get"].Responses[200]
			require.NotNil(t, response, "the spec has no 200 response:\n%s", data)
			require.Equal(t, "number", response.Content["application/json"].Schema.Properties["id"].Type)
		})
	}
}
