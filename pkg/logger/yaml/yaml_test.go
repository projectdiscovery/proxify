package yaml

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	goyaml "github.com/goccy/go-yaml"
	"github.com/projectdiscovery/proxify/pkg/types"
	yamlv3 "gopkg.in/yaml.v3"
)

func TestCloseReportsFileFailure(t *testing.T) {
	w, err := NewYamlMultiDocWriter(filepath.Join(t.TempDir(), "log.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.f.Close(); err != nil {
		t.Fatal(err)
	}

	if err := w.Close(); err == nil {
		t.Fatal("expected an error closing a writer whose file is already closed, got nil")
	}
}

func TestWriteAndCloseValidTransaction(t *testing.T) {
	w, err := NewYamlMultiDocWriter(filepath.Join(t.TempDir(), "log.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write(&types.HTTPRequestResponseLog{URL: "http://example.com", Timestamp: "2026-12-01T00:00:00Z"}); err != nil {
		t.Fatalf("unexpected write error: %s", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("unexpected close error: %s", err)
	}
}

func TestWriteQuotesValuesThatLookLikeNumbers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.yaml")
	w, err := NewYamlMultiDocWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	values := []string{"08", "02138", "12:30:00", "1e3", "-1", ".5", "2026-12-01T00:00:00Z", "null", "~", "it's", "1'a", "? foo"}
	header := map[string]string{}
	for i, v := range values {
		header[fmt.Sprintf("x-%d", i)] = v
	}
	raw := "HTTP/1.1 200 OK\n\nline1\n  08\n"
	if err := w.Write(&types.HTTPRequestResponseLog{
		Timestamp: "2026-12-01T00:00:00Z",
		Response:  &types.HTTPResponse{Header: header, Raw: raw},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range values {
		if v == "it's" {
			continue
		}
		want := fmt.Sprintf("x-%d: '%s'", i, strings.ReplaceAll(v, "'", "''"))
		if !strings.Contains(string(out), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(string(out), "timestamp: '2026-12-01T00:00:00Z'") || !strings.Contains(string(out), "raw: |") {
		t.Errorf("timestamp not quoted or raw not a literal block:\n%s", out)
	}

	var decoded types.HTTPRequestResponseLog
	if err := goyaml.Unmarshal(out, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Response.Raw != raw {
		t.Errorf("raw = %q, want %q", decoded.Response.Raw, raw)
	}
	for k, v := range header {
		if decoded.Response.Header[k] != v {
			t.Errorf("%s = %q, want %q", k, decoded.Response.Header[k], v)
		}
	}
}

func TestWritePreservesDecodedControlCharacters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.yaml")
	w, err := NewYamlMultiDocWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	decoded := types.DecodedFields{
		"vt":       "1\v",
		"ff":       "1\f",
		"nel":      "1\u0085x",
		"nul":      "1\x00",
		"esc":      "1\u001b",
		"question": "? value",
	}
	header := map[string]string{
		"x-question":   "? foo",
		"x-vt":         "1\v",
		"x-letter-vt":  "abc\v",
		"x-letter-nel": "abc\u0085x",
	}
	if err := w.Write(&types.HTTPRequestResponseLog{
		URL:      "http://example.com",
		Response: &types.HTTPResponse{Header: header},
		GRPC: &types.GRPCMessage{
			Direction: "server",
			Length:    5,
			Decoded:   decoded,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var got types.HTTPRequestResponseLog
	if err := yamlv3.Unmarshal(out, &got); err != nil {
		t.Fatalf("yaml.v3 failed to parse output: %s\n%s", err, out)
	}
	if got.Response == nil {
		t.Fatal("response missing")
	}
	for k, want := range header {
		if got.Response.Header[k] != want {
			t.Errorf("response header %s = %q, want %q", k, got.Response.Header[k], want)
		}
	}
	if got.GRPC == nil {
		t.Fatal("grpc message missing")
	}
	for k, want := range decoded {
		if got.GRPC.Decoded[k] != want {
			t.Errorf("decoded %s = %q, want %q", k, got.GRPC.Decoded[k], want)
		}
	}
}

func TestWritePreservesControlCharactersInQuotedAndMultilineValues(t *testing.T) {
	cases := []string{
		"a#b\tc",
		"a#b\\tc",
		"a#\v",
		"1: \v",
		"x\n\v",
		"1\n\v",
		"a\r\nb\x00",
		"a\u0085b\nc",
		"plain\nline1\nline2",
	}
	for _, want := range cases {
		path := filepath.Join(t.TempDir(), "log.yaml")
		w, err := NewYamlMultiDocWriter(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Write(&types.HTTPRequestResponseLog{
			URL:      "http://example.com",
			Response: &types.HTTPResponse{Header: map[string]string{"x": want}},
		}); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		out, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var got types.HTTPRequestResponseLog
		if err := yamlv3.Unmarshal(out, &got); err != nil {
			t.Errorf("value %q: yaml.v3 failed to parse output: %s\n%s", want, err, out)
			continue
		}
		if got.Response == nil || got.Response.Header["x"] != want {
			t.Errorf("value %q: got %q\n%s", want, got.Response.Header["x"], out)
		}
	}
}

func TestWriteEscapesUnprintableValues(t *testing.T) {
	cases := []struct {
		value string
		exact bool
	}{
		{"a#b\xe9c", false},
		{"\xe9", false},
		{"1\xe9", false},
		{"a\xe9\nb", false},
		{"a\ufffeb", true},
		{"a\u2028b", true},
		{"1\u2029", true},
		{"a\rb", false},
		{"a\r\nb", false},
		{"\tx\ny", true},
		{"\n\tx\ny", true},
		{"x\n\ty", true},
		{" x\ny", true},
		{"\n  <html>\n</html>\n", true},
		{"x\n  y", true},
	}
	for _, c := range cases {
		path := filepath.Join(t.TempDir(), "log.yaml")
		w, err := NewYamlMultiDocWriter(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Write(&types.HTTPRequestResponseLog{
			URL:      "http://example.com",
			Response: &types.HTTPResponse{Header: map[string]string{"x": c.value}},
		}); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		out, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var got types.HTTPRequestResponseLog
		if err := yamlv3.Unmarshal(out, &got); err != nil {
			t.Errorf("value %q: yaml.v3 failed to parse output: %s\n%s", c.value, err, out)
			continue
		}
		if got.Response == nil {
			t.Errorf("value %q: response missing\n%s", c.value, out)
			continue
		}
		if c.exact && got.Response.Header["x"] != c.value {
			t.Errorf("value %q: got %q\n%s", c.value, got.Response.Header["x"], out)
		}
	}
}

func TestWriteKeepsCRLFRawAsLiteralBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.yaml")
	w, err := NewYamlMultiDocWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write(&types.HTTPRequestResponseLog{
		Request: &types.HTTPRequest{Raw: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "raw: |") {
		t.Errorf("CRLF raw request is not a literal block:\n%s", out)
	}
	var got types.HTTPRequestResponseLog
	if err := yamlv3.Unmarshal(out, &got); err != nil {
		t.Fatalf("yaml.v3 failed to parse output: %s\n%s", err, out)
	}
}

func TestWriteSeparatesDocuments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.yaml")
	w, err := NewYamlMultiDocWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	urls := []string{"http://example.com/one", "http://example.com/two"}
	for _, u := range urls {
		if err := w.Write(&types.HTTPRequestResponseLog{
			URL:       u,
			Timestamp: "2026-12-01T00:00:00Z",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	dec := yamlv3.NewDecoder(bytes.NewReader(out))
	for i, want := range urls {
		var got types.HTTPRequestResponseLog
		if err := dec.Decode(&got); err != nil {
			t.Fatalf("decode document %d: %s", i+1, err)
		}
		if got.URL != want {
			t.Errorf("document %d URL = %q, want %q", i+1, got.URL, want)
		}
	}
	var extra types.HTTPRequestResponseLog
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatalf("expected EOF after two documents, got %v", err)
	}
}
