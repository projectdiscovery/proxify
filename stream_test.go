package proxify

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/projectdiscovery/martian/v3"
	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
)

func TestStreamingResponseReachesClientBeforeItEnds(t *testing.T) {
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = fmt.Fprint(w, "data: last\n\n")
	}))
	defer upstream.Close()
	defer close(release)

	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	// The proxy is still logging the stream when the test ends, so removing
	// its output directory can race with a late write.
	outDir, err := os.MkdirTemp("", "proxify-stream")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outDir) })
	addr := freeAddr(t)
	p, err := NewProxy(&Options{
		ListenAddrHTTP:  addr,
		Verbosity:       types.VerbositySilent,
		OutputDirectory: outDir,
		Elastic:         &elastic.Options{},
		Kafka:           &kafka.Options{},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Stopping drains the log writer before the output folder is removed.
	t.Cleanup(p.Stop)
	go func() { _ = p.Run() }()
	waitListening(t, addr)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	_, _ = fmt.Fprintf(conn, "GET %s/events HTTP/1.1\r\nHost: %s\r\n\r\n", upstream.URL, upstream.Listener.Addr())
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("response headers did not arrive while the stream was open: %v", err)
	}
	line, err := bufio.NewReader(res.Body).ReadString('\n')
	if err != nil {
		t.Fatalf("first event did not arrive while the stream was open: %v", err)
	}
	if line != "data: first\n" {
		t.Fatalf("first line = %q", line)
	}
}

func TestStreamingIsOffWhenResponseRulesNeedTheBody(t *testing.T) {
	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(*Options)
		stream bool
	}{
		{"no rules", func(*Options) {}, true},
		{"response dsl", func(o *Options) { o.ResponseDSL = []string{"status_code == 200"} }, false},
		{"response match replace", func(o *Options) { o.ResponseMatchReplaceDSL = []string{"replace(body, \"a\", \"b\")"} }, false},
		{"response callback", func(o *Options) {
			o.OnResponseCallback = func(*http.Response, *martian.Context) error { return nil }
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := &Options{
				ListenAddrHTTP:  freeAddr(t),
				Verbosity:       types.VerbositySilent,
				OutputDirectory: t.TempDir(),
				Elastic:         &elastic.Options{},
				Kafka:           &kafka.Options{},
			}
			tc.mutate(options)
			p, err := NewProxy(options)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Stop)
			if got := p.httpProxy.Miscellaneous.StreamChunkedResponses; got != tc.stream {
				t.Fatalf("StreamChunkedResponses = %v, want %v", got, tc.stream)
			}
		})
	}
}
