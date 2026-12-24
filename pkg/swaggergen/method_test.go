package swaggergen

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSpecKeepsParametersOfEarlierRequests(t *testing.T) {
	spec := NewSpec("logs", "api.example.com")
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodPost, "/search?q=shoes&lang=en", strings.NewReader(`{"size": 1}`)),
		httptest.NewRequest(http.MethodPost, "/search?q=shoes&page=2", nil),
		httptest.NewRequest(http.MethodPost, "/search?q=hats&lang=en", nil),
	} {
		spec.AddPath(RequestResponse{Request: req})
	}

	required := map[string]bool{}
	for _, param := range spec.Paths["/search"]["post"].Parameters {
		require.NotContains(t, required, param.In+" "+param.Name)
		required[param.In+" "+param.Name] = param.Required
	}
	require.Equal(t, map[string]bool{
		"query q":    true,
		"query lang": false,
		"query page": false,
		"body body":  false,
	}, required)
}
