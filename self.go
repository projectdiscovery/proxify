package proxify

import (
	"errors"
	"net"
	"strconv"
	"strings"
)

var errSelfRequest = errors.New("the request leads back to this proxy")

// isOwnAddr reports whether host, taken from a request, is the address of the
// HTTP listener. A listener on every address is reached at any of the
// machine's addresses, and one on a loopback address as localhost too.
func (p *Proxy) isOwnAddr(host string) bool {
	if p.listenTCP == nil {
		return false
	}
	name, port, err := net.SplitHostPort(host)
	if err != nil {
		name, port = strings.Trim(host, "[]"), "80"
	}
	if port != strconv.Itoa(p.listenTCP.Port) {
		return false
	}
	if strings.EqualFold(name, "localhost") {
		return p.listenTCP.IP.IsLoopback() || p.listenTCP.IP.IsUnspecified()
	}
	ip := net.ParseIP(name)
	if ip == nil {
		return false
	}
	if !p.listenTCP.IP.IsUnspecified() {
		return ip.Equal(p.listenTCP.IP)
	}
	return ip.IsLoopback() || ip.IsUnspecified() || isInterfaceIP(ip)
}

func isInterfaceIP(ip net.IP) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// refuseSelf takes the result of a dial and fails when the connection leads
// back to the HTTP listener, which a host name can do as well. proxify would
// receive its own request and forward it again until it runs out of sockets.
func (p *Proxy) refuseSelf(conn net.Conn, err error) (net.Conn, error) {
	if err != nil {
		return nil, err
	}
	local, _ := conn.LocalAddr().(*net.TCPAddr)
	remote, _ := conn.RemoteAddr().(*net.TCPAddr)
	if p.listenTCP == nil || local == nil || remote == nil || remote.Port != p.listenTCP.Port {
		return conn, nil
	}
	own := remote.IP.Equal(p.listenTCP.IP)
	if p.listenTCP.IP.IsUnspecified() {
		// a connection to one of the machine's own addresses starts there too
		own = remote.IP.IsLoopback() || remote.IP.Equal(local.IP)
	}
	if !own {
		return conn, nil
	}
	_ = conn.Close()
	return nil, errSelfRequest
}
