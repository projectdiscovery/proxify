package proxify

import (
	"io"
	"net"
	"testing"
)

func TestSocketMatchReplaceDSLAcceptsStringResult(t *testing.T) {
	left, right := net.Pipe()
	defer func() { _ = left.Close() }()
	defer func() { _ = right.Close() }()

	conn := &SocketConn{
		lconn:                  left,
		rconn:                  right,
		RequestMatchReplaceDSL: []string{`replace(data, "a", "b")`},
		errsig:                 make(chan bool, 2),
	}
	go conn.pipe(conn.lconn, conn.rconn)

	if _, err := right.Write([]byte("aabb")); err != nil {
		t.Fatalf("could not write to the socket: %s", err)
	}
	buff := make([]byte, 4)
	if _, err := io.ReadFull(left, buff); err != nil {
		t.Fatalf("could not read the replaced data: %s", err)
	}
	if string(buff) != "bbbb" {
		t.Fatalf("expected replaced data %q, got %q", "bbbb", buff)
	}
}
