package proxify

import (
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"
)

func TestSniffTLSListener(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := newSniffTLSListener(raw, &tls.Config{}, sniffTimeout, nil)
	defer func() { _ = l.Close() }()
	addr := raw.Addr().String()

	silent := dialProxy(t, addr) // never speaks

	accept := func(t *testing.T) net.Conn {
		t.Helper()
		type result struct {
			conn net.Conn
			err  error
		}
		ch := make(chan result, 1)
		go func() {
			c, err := l.Accept()
			ch <- result{c, err}
		}()
		select {
		case r := <-ch:
			if r.err != nil {
				t.Fatal(r.err)
			}
			return r.conn
		case <-time.After(5 * time.Second):
			t.Fatal("Accept blocked behind a silent connection")
			return nil
		}
	}

	_, _ = dialProxy(t, addr).Write([]byte("G"))
	if _, ok := accept(t).(*tls.Conn); ok {
		t.Fatal("plain connection returned as TLS")
	}

	_, _ = dialProxy(t, addr).Write([]byte{tlsRecordHandshake})
	if _, ok := accept(t).(*tls.Conn); !ok {
		t.Fatal("TLS connection not returned as *tls.Conn")
	}

	_ = l.Close()
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want net.ErrClosed", err)
	}

	_ = silent.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := silent.Read(make([]byte, 1)); err == nil {
		t.Fatal("silent connection still open after Close")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("silent connection not closed promptly by Close")
	}
}

func TestSniffTLSListenerTimeout(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := newSniffTLSListener(raw, &tls.Config{}, 50*time.Millisecond, nil)
	defer func() { _ = l.Close() }()

	silent := dialProxy(t, raw.Addr().String())
	_ = silent.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := silent.Read(make([]byte, 1)); err == nil {
		t.Fatal("silent connection not dropped after timeout")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("silent connection not dropped by the sniff timeout")
	}
}
