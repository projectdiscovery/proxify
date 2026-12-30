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
		if param.In == "body" {
			require.Equal(t, &Schema{Type: "object", Properties: map[string]*Schema{"size": {Type: "number"}}}, param.Schema)
		}
	}
	require.Equal(t, map[string]bool{
		"query q":    true,
		"query lang": false,
		"query page": false,
		"body body":  false,
	}, required)
}

func TestSpecMergesBodyFieldsOfEarlierRequests(t *testing.T) {
	spec := NewSpec("logs", "api.example.com")
	for _, body := range []string{`{"size": 1}`, `{"from": 2}`} {
		spec.AddPath(RequestResponse{Request: httptest.NewRequest(http.MethodPost, "/search", strings.NewReader(body))})
	}

	params := spec.Paths["/search"]["post"].Parameters
	require.Len(t, params, 1)
	require.True(t, params[0].Required)
	require.Equal(t, &Schema{Type: "object", Properties: map[string]*Schema{
		"size": {Type: "number"},
		"from": {Type: "number"},
	}}, params[0].Schema)
}

func TestUpdateMethodWithoutResponses(t *testing.T) {
	// A spec file has no responses for a method whose responses were not
	// logged, so decoding it leaves the map nil.
	method := &Method{}
	method.UpdateMethod(RequestResponse{
		Request:  httptest.NewRequest(http.MethodGet, "/search", nil),
		Response: &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody},
	})
	require.Contains(t, method.Responses, http.StatusOK)
}

func TestUpdateMethodWithResponseWithoutContent(t *testing.T) {
	// A hand-written spec can list a response with only a description, so
	// decoding it leaves the content map nil.
	method := &Method{Responses: map[int]*Response{http.StatusOK: {Description: "OK"}}}
	method.UpdateMethod(RequestResponse{
		Request: httptest.NewRequest(http.MethodGet, "/search", nil),
		Response: &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       http.NoBody,
		},
	})
	require.Equal(t, "OK", method.Responses[http.StatusOK].Description)
	require.Contains(t, method.Responses[http.StatusOK].Content, "application/json")
}
