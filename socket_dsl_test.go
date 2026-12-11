package proxify

import (
	"io"
	"net"
	"strings"
	"testing"
)

type socketTestWriter struct{ b strings.Builder }

func (w *socketTestWriter) Write(p []byte) (int, error) { return w.b.Write(p) }
func (w *socketTestWriter) Read([]byte) (int, error)    { return 0, io.EOF }

// A match-replace expression whose result is not raw bytes (here a string
// literal) must not panic the connection goroutine; the text form is used.
func TestPipeMatchReplaceDSLWithStringResult(t *testing.T) {
	client, server := net.Pipe()
	conn := &SocketConn{
		RequestMatchReplaceDSL: []string{"'replaced'"},
		errsig:                 make(chan bool, 1),
		lconn:                  client,
	}
	dst := &socketTestWriter{}
	go func() {
		_, _ = server.Write([]byte("original"))
		_ = server.Close()
	}()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("pipe panicked: %v", r)
		}
	}()
	conn.pipe(client, dst)
	if got := dst.b.String(); got != "replaced" {
		t.Errorf("dst = %q, want %q", got, "replaced")
	}
}
