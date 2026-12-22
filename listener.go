package proxify

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// tlsRecordHandshake is the first byte of every TLS ClientHello record.
const tlsRecordHandshake = 0x16

// sniffTimeout bounds how long a connection may stay silent before its first
// byte in transparent mode; clients of both protocols speak first.
var sniffTimeout = 10 * time.Second

// sniffTLSListener serves TLS and plain HTTP on one port. Connections are
// sniffed in their own goroutines, so a slow client never blocks Accept, and
// TLS ones are returned as *tls.Conn: martian only marks requests HTTPS and
// records their TLS state for that type.
type sniffTLSListener struct {
	net.Listener
	config    *tls.Config
	timeout   time.Duration
	accepted  chan accepted
	closed    chan struct{}
	closeOnce sync.Once
	mu        sync.Mutex
	sniffing  map[net.Conn]struct{}

	// passthrough, when set, sees each TLS connection's SNI name first and
	// returns true when it takes the connection over instead of interception.
	passthrough func(conn net.Conn, serverName string) bool
}

type accepted struct {
	conn net.Conn
	err  error
}

func newSniffTLSListener(l net.Listener, config *tls.Config, timeout time.Duration, passthrough func(net.Conn, string) bool) *sniffTLSListener {
	s := &sniffTLSListener{
		Listener:    l,
		config:      config,
		timeout:     timeout,
		passthrough: passthrough,
		accepted:    make(chan accepted),
		closed:      make(chan struct{}),
		sniffing:    make(map[net.Conn]struct{}),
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
	l.closeOnce.Do(func() {
		l.mu.Lock()
		close(l.closed)
		for conn := range l.sniffing {
			_ = conn.Close()
		}
		l.mu.Unlock()
	})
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
		if !l.track(conn) {
			_ = conn.Close()
			return
		}
		go func() {
			c := l.sniff(conn)
			if c == nil {
				l.untrack(conn)
				return
			}
			if !l.deliver(accepted{conn: c}) {
				_ = c.Close()
			}
			l.untrack(conn)
		}()
	}
}

func (l *sniffTLSListener) track(conn net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	select {
	case <-l.closed:
		return false
	default:
		l.sniffing[conn] = struct{}{}
		return true
	}
}

func (l *sniffTLSListener) untrack(conn net.Conn) {
	l.mu.Lock()
	delete(l.sniffing, conn)
	l.mu.Unlock()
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
	if l.timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(l.timeout))
	}
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if l.timeout > 0 {
		_ = conn.SetReadDeadline(time.Time{})
	}
	if err != nil {
		_ = conn.Close()
		return nil
	}
	buffered := &bufferedConn{Conn: conn, r: br}
	if first[0] != tlsRecordHandshake {
		return buffered
	}
	if l.passthrough != nil {
		if l.timeout > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(l.timeout))
		}
		serverName, replay := peekServerName(buffered)
		if l.timeout > 0 {
			_ = conn.SetReadDeadline(time.Time{})
		}
		if serverName != "" && l.passthrough(replay, serverName) {
			return nil
		}
		buffered = replay
	}
	return tls.Server(buffered, l.config)
}

var errHelloRead = errors.New("client hello read")

// peekServerName reads the client's ClientHello, which may span several
// records, and returns its SNI name with a connection that replays every byte
// read so far.
func peekServerName(conn *bufferedConn) (string, *bufferedConn) {
	var read bytes.Buffer
	var serverName string
	peek := &helloConn{Conn: conn, r: io.TeeReader(conn, &read)}
	_ = tls.Server(peek, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			serverName = hello.ServerName
			return nil, errHelloRead
		},
	}).Handshake()
	return serverName, &bufferedConn{Conn: conn, r: bufio.NewReader(io.MultiReader(&read, conn))}
}

// helloConn reads through r and drops writes, so parsing a ClientHello never
// answers the client.
type helloConn struct {
	net.Conn
	r io.Reader
}

func (c *helloConn) Read(b []byte) (int, error)  { return c.r.Read(b) }
func (c *helloConn) Write(b []byte) (int, error) { return len(b), nil }
