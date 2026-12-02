package proxify

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestSocketConnConcurrentErrors(t *testing.T) {
	p := &SocketConn{errsig: make(chan bool)}
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); p.err("read: %v", io.EOF) }()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		go func() {
			for range p.errsig {
			}
		}()
		t.Fatal("error reporter blocked waiting for a shutdown receiver")
	}
	select {
	case <-p.errsig:
	default:
		t.Fatal("no shutdown signal")
	}
}

func TestSocketConnShutdownClosesBothDirections(t *testing.T) {
	left, client := net.Pipe()
	right, target := net.Pipe()
	defer func() { _ = left.Close() }()
	defer func() { _ = client.Close() }()
	defer func() { _ = right.Close() }()
	defer func() { _ = target.Close() }()
	p := &SocketConn{lconn: left, rconn: right, errsig: make(chan bool)}
	done := make(chan struct{})
	go func() { p.fullduplex(); close(done) }()
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("socket relay did not stop")
	}
	_ = target.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	_, err := target.Read(b[:])
	if err != io.EOF {
		t.Fatalf("target read = %v, want EOF", err)
	}
}

func TestSocketConnTransfersBeforeShutdown(t *testing.T) {
	left, client := net.Pipe()
	right, target := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = target.Close() }()
	p := &SocketConn{lconn: left, rconn: right, errsig: make(chan bool)}
	done := make(chan struct{})
	go func() { p.fullduplex(); close(done) }()
	for _, pair := range []struct{ from, to net.Conn }{{client, target}, {target, client}} {
		written := make(chan error, 1)
		go func() { _, err := pair.from.Write([]byte("data")); written <- err }()
		var got [4]byte
		if _, err := io.ReadFull(pair.to, got[:]); err != nil {
			t.Fatal(err)
		}
		if string(got[:]) != "data" {
			t.Fatalf("received %q", got)
		}
		if err := <-written; err != nil {
			t.Fatal(err)
		}
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("socket relay did not stop")
	}
	if p.sentBytes != 4 || p.receivedBytes != 4 {
		t.Errorf("transferred %d/%d bytes, want 4/4", p.sentBytes, p.receivedBytes)
	}
}
