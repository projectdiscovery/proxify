package proxify

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// parseReverseTarget validates the -reverse URL; an empty value disables the mode.
func parseReverseTarget(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, nil
	}
	target, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid -reverse URL: %w", err)
	}
	if (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		return nil, fmt.Errorf("invalid -reverse URL %q: want http(s)://host[:port][/path]", raw)
	}
	return target, nil
}

// rewriteForReverse points a request received in reverse mode at the target,
// keeping its path under the target's path and its query.
func rewriteForReverse(req *http.Request, target *url.URL) {
	req.URL.Scheme = target.Scheme
	req.URL.Host = target.Host
	req.URL.Path, req.URL.RawPath = joinURLPath(target, req.URL)
	if target.RawQuery != "" {
		if req.URL.RawQuery == "" {
			req.URL.RawQuery = target.RawQuery
		} else {
			req.URL.RawQuery = target.RawQuery + "&" + req.URL.RawQuery
		}
	}
	req.Host = target.Host
}

// joinURLPath follows net/http/httputil's ReverseProxy path joining.
func joinURLPath(a, b *url.URL) (path, rawpath string) {
	if a.RawPath == "" && b.RawPath == "" {
		return singleJoiningSlash(a.Path, b.Path), ""
	}
	apath, bpath := a.EscapedPath(), b.EscapedPath()
	aslash, bslash := strings.HasSuffix(apath, "/"), strings.HasPrefix(bpath, "/")
	switch {
	case aslash && bslash:
		return a.Path + b.Path[1:], apath + bpath[1:]
	case !aslash && !bslash:
		return a.Path + "/" + b.Path, apath + "/" + bpath
	}
	return a.Path + b.Path, apath + bpath
}

func singleJoiningSlash(a, b string) string {
	aslash, bslash := strings.HasSuffix(a, "/"), strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}

// sniffTLSListener serves TLS and plain HTTP on one port. Each connection
// decides on its first read, so a slow client never blocks Accept.
type sniffTLSListener struct {
	net.Listener
	config *tls.Config
}

func (l *sniffTLSListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &sniffConn{Conn: conn, config: l.config}, nil
}

type sniffConn struct {
	net.Conn
	config *tls.Config
	once   sync.Once
	active net.Conn
	err    error
}

// tlsRecordHandshake is the first byte of every TLS ClientHello record.
const tlsRecordHandshake = 0x16

func (c *sniffConn) sniff() {
	br := bufio.NewReader(c.Conn)
	first, err := br.Peek(1)
	if err != nil {
		c.err = err
		return
	}
	buffered := &bufferedConn{Conn: c.Conn, r: br}
	if first[0] == tlsRecordHandshake {
		c.active = tls.Server(buffered, c.config)
		return
	}
	c.active = buffered
}

func (c *sniffConn) Read(b []byte) (int, error) {
	c.once.Do(c.sniff)
	if c.active == nil {
		return 0, c.err
	}
	return c.active.Read(b)
}

func (c *sniffConn) Write(b []byte) (int, error) {
	c.once.Do(c.sniff)
	if c.active == nil {
		return 0, errors.Join(errors.New("connection closed before the first request"), c.err)
	}
	return c.active.Write(b)
}
