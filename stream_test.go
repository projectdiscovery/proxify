package proxify

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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
	addr := freeAddr(t)
	p, err := NewProxy(&Options{
		ListenAddrHTTP:  addr,
		Verbosity:       types.VerbositySilent,
		OutputDirectory: t.TempDir(),
		Elastic:         &elastic.Options{},
		Kafka:           &kafka.Options{},
	})
	if err != nil {
		t.Fatal(err)
	}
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
