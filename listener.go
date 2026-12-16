package proxify

import (
	"bufio"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"
)

// tlsRecordHandshake is the first byte of every TLS ClientHello record.
const tlsRecordHandshake = 0x16

// sniffTimeout bounds how long a connection may stay silent before its first
// byte; clients of both protocols speak first.
const sniffTimeout = 10 * time.Second

// sniffTLSListener serves TLS and plain HTTP on one port. Connections are
// sniffed in their own goroutines, so a slow client never blocks Accept, and
// TLS ones are returned as *tls.Conn: martian only marks requests HTTPS and
// records their TLS state for that type.
type sniffTLSListener struct {
	net.Listener
	config    *tls.Config
	accepted  chan accepted
	closed    chan struct{}
	closeOnce sync.Once
}

type accepted struct {
	conn net.Conn
	err  error
}

func newSniffTLSListener(l net.Listener, config *tls.Config) *sniffTLSListener {
	s := &sniffTLSListener{
		Listener: l,
		config:   config,
		accepted: make(chan accepted),
		closed:   make(chan struct{}),
	}
	go s.acceptLoop()
	return s
}

func (l *sniffTLSListener) Accept() (net.Conn, error) {
	select {
	case a := <-l.accepted:
		return a.conn, a.err
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *sniffTLSListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return l.Listener.Close()
}

// acceptLoop hands accept errors to the caller too, which keeps the server's
// own retry and shutdown handling.
func (l *sniffTLSListener) acceptLoop() {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			if !l.deliver(accepted{err: err}) || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go func() {
			if c := l.sniff(conn); c != nil && !l.deliver(accepted{conn: c}) {
				_ = c.Close()
			}
		}()
	}
}

func (l *sniffTLSListener) deliver(a accepted) bool {
	select {
	case l.accepted <- a:
		return true
	case <-l.closed:
		return false
	}
}

func (l *sniffTLSListener) sniff(conn net.Conn) net.Conn {
	_ = conn.SetReadDeadline(time.Now().Add(sniffTimeout))
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		_ = conn.Close()
		return nil
	}
	buffered := &bufferedConn{Conn: conn, r: br}
	if first[0] == tlsRecordHandshake {
		return tls.Server(buffered, l.config)
	}
	return buffered
}
