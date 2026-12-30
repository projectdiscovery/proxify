package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseLogFile(t *testing.T) {
	const reply = "\nHTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello\n"
	cut := strings.Repeat("A", 4096)
	like := "\nHTTP/1.1 500 Oops\r\n\r\n"
	like += cut[len(like):]
	for _, tt := range []struct {
		name, file                   string
		url, host, requestBody, body string
	}{
		{
			name: "plain HTTP",
			file: "GET http://my-api.test:8080/users?id=7 HTTP/1.1\r\nAccept: */*\r\n\r\n" + reply,
			url:  "http://my-api.test:8080/users?id=7", host: "my-api.test:8080", body: "hello",
		},
		{
			name: "inside a tunnel",
			file: "GET /users?id=7 HTTP/2.0\r\nHost: my-api.test\r\n\r\n" + strings.Replace(reply, "HTTP/1.1", "HTTP/2.0", 1),
			url:  "http://my-api.test/users?id=7", host: "my-api.test", body: "hello",
		},
		{
			name: "request body",
			file: "POST /login HTTP/1.1\r\nHost: my-api.test\r\nContent-Length: 3\r\n\r\na=1\n" + reply,
			url:  "http://my-api.test/login", host: "my-api.test", requestBody: "a=1", body: "hello",
		},
		{
			name: "chunked request body",
			file: "POST /login HTTP/1.1\r\nHost: my-api.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\na=1\r\n0\r\n\r\n" + reply,
			url:  "http://my-api.test/login", host: "my-api.test", requestBody: "a=1", body: "hello",
		},
		{
			name: "HTTP/2 request body without a length",
			file: "POST /login HTTP/2.0\r\nHost: my-api.test\r\n\r\na=1\n" + reply,
			url:  "http://my-api.test/login", host: "my-api.test", requestBody: "a=1", body: "hello",
		},
		{
			name: "bodies cut when they were stored",
			file: "POST /up HTTP/1.1\r\nHost: my-api.test\r\nContent-Length: 9000\r\n\r\n" + cut + "\n\nHTTP/1.1 200 OK\r\nContent-Length: 9000\r\n\r\n" + cut + "\n",
			url:  "http://my-api.test/up", host: "my-api.test", requestBody: cut, body: cut,
		},
		{
			name: "request body cut by two bytes, with a line like a response",
			file: "POST /up HTTP/1.1\r\nHost: my-api.test\r\nContent-Length: 4098\r\n\r\n" + like + "\n" + reply,
			url:  "http://my-api.test/up", host: "my-api.test", requestBody: like, body: "hello",
		},
		{
			name: "response stored without its encodings",
			file: "GET / HTTP/1.1\r\nHost: my-api.test\r\n\r\n\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\nhello\n",
			url:  "http://my-api.test/", host: "my-api.test", body: "hello",
		},
		{
			name: "request stored twice by an earlier version",
			file: strings.Repeat("POST /login HTTP/2.0\r\nHost: my-api.test\r\n\r\na=1\n", 2) + reply,
			url:  "http://my-api.test/login", host: "my-api.test", requestBody: "a=1", body: "hello",
		},
		{
			name: "request body with a line like a response",
			file: "POST /login HTTP/1.1\r\nHost: my-api.test\r\nContent-Length: 28\r\n\r\na=1\nHTTP/1.1 500 Oops\r\n\r\nb=2\n" + reply,
			url:  "http://my-api.test/login", host: "my-api.test", requestBody: "a=1\nHTTP/1.1 500 Oops\r\n\r\nb=2", body: "hello",
		},
		{
			name: "HTTP/2 request body with a line like a response",
			file: "POST /login HTTP/2.0\r\nHost: my-api.test\r\n\r\na=1\nHTTP/1.1 500 Oops\nb=2\n" + reply,
			url:  "http://my-api.test/login", host: "my-api.test", requestBody: "a=1\nHTTP/1.1 500 Oops\nb=2", body: "hello",
		},
		{
			name: "request body with the request line in it",
			file: "POST / HTTP/1.1\r\nHost: my-api.test\r\nContent-Length: 39\r\n\r\nx\r\nPOST / HTTP/1.1\r\nHost: my-api.test\r\n" + reply,
			url:  "http://my-api.test/", host: "my-api.test", requestBody: "x\r\nPOST / HTTP/1.1\r\nHost: my-api.test\r\n", body: "hello",
		},
		{
			name: "bodies that end with a newline",
			file: "POST / HTTP/1.1\r\nHost: my-api.test\r\nContent-Length: 4\r\n\r\na=1\n\nHTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello\n",
			url:  "http://my-api.test/", host: "my-api.test", requestBody: "a=1\n", body: "hello\n",
		},
		{
			name: "GET stored twice by an earlier version",
			file: strings.Repeat("GET / HTTP/1.1\r\nHost: my-api.test\r\n\r\n", 2) + reply,
			url:  "http://my-api.test/", host: "my-api.test", body: "hello",
		},
		{
			name: "request stored twice with a length by an earlier version",
			file: strings.Repeat("POST / HTTP/1.1\r\nHost: my-api.test\r\nContent-Length: 3\r\n\r\na=1\n", 2) + reply,
			url:  "http://my-api.test/", host: "my-api.test", requestBody: "a=1", body: "hello",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			request, response, err := parseLogFile([]byte(tt.file))
			if err != nil {
				t.Fatal(err)
			}
			if request.URL.String() != tt.url || request.Host != tt.host || request.RequestURI != "" {
				t.Errorf("request goes to %s with host %s and URI %q, want %s with host %s", request.URL, request.Host, request.RequestURI, tt.url, tt.host)
			}
			if got := readAll(t, request.Body); got != tt.requestBody || request.ContentLength != int64(len(got)) {
				t.Errorf("request body = %d bytes, length %d, want %d bytes", len(got), request.ContentLength, len(tt.requestBody))
			}
			if got := readAll(t, response.Body); response.StatusCode != http.StatusOK || got != tt.body {
				t.Errorf("response = %d with %d bytes, want 200 with %d bytes", response.StatusCode, len(got), len(tt.body))
			}
			for _, name := range []string{"Content-Length", "Content-Encoding"} {
				if value := response.Header.Get(name); value != "" {
					t.Errorf("%s = %q does not describe the stored body", name, value)
				}
			}
		})
	}

	for name, file := range map[string]string{
		"no response": "GET / HTTP/1.1\r\nHost: my-api.test\r\n\r\n",
		"no request":  reply,
		"upgrade":     "GET /ws HTTP/1.1\r\nHost: my-api.test\r\nUpgrade: websocket\r\n\r\n\nHTTP/1.1 101 Switching Protocols\r\n\r\n",
		"no host":     "GET / HTTP/1.0\r\n\r\n" + reply,
	} {
		if _, _, err := parseLogFile([]byte(file)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}

	// proxify stores a body with an encoding it does not decode as it came.
	for _, encoding := range []string{"x-gzip", "gzip, br", "compress"} {
		file := "GET / HTTP/1.1\r\nHost: my-api.test\r\n\r\n\nHTTP/1.1 200 OK\r\nContent-Encoding: " + encoding + "\r\n\r\n\x1f\x8b\n"
		_, response, err := parseLogFile([]byte(file))
		if err != nil {
			t.Fatal(err)
		}
		if got := response.Header.Get("Content-Encoding"); got != encoding {
			t.Errorf("Content-Encoding = %q, want %q kept for the encoded body", got, encoding)
		}
	}
}

func readAll(t *testing.T, body io.Reader) string {
	t.Helper()
	data, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A folder also holds tunnels and files that cannot be replayed, and with a
// filter the response of a matching request is in a file of its own.
func TestVisitLogFolder(t *testing.T) {
	prevClient, prevResponses := httpclient, responses
	t.Cleanup(func() { httpclient, responses = prevClient, prevResponses })

	const request = "GET /%s HTTP/1.1\r\nHost: my-api.test\r\n\r\n"
	const reply = "\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello\n"
	folder := t.TempDir()
	for name, content := range map[string]string{
		"a.txt":       "CONNECT my-api.test:443 HTTP/1.1\r\nHost: my-api.test:443\r\n\r\n" + reply,
		"b.txt":       fmt.Sprintf(request, "matched"),
		"b.match.txt": reply,
		"c.txt":       fmt.Sprintf(request, "unanswered"),
		"d.txt":       fmt.Sprintf(request, "plain") + reply,
	} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	responses = make(map[string]*http.Response)
	var sent []string
	httpclient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		id := r.Header.Get("proxify")
		if r.Body != http.NoBody {
			t.Errorf("%s: an empty body would be sent in chunks", id)
		}
		sent = append(sent, id+" "+r.URL.String()+" "+readAll(t, responses[id].Body))
		// neither followed nor parsed
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"/50%off"}}, Body: http.NoBody}, nil
	})}
	if err := filepath.Walk(folder, visit()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"b http://my-api.test/matched hello", "d http://my-api.test/plain hello"}; !slices.Equal(sent, want) {
		t.Errorf("replayed %q, want %q", sent, want)
	}
}
