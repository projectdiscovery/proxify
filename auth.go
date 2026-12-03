package proxify

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/martian/v3"
)

const authSessionKey = "proxify-authenticated"

type credentials struct {
	user, pass string
}

func parseCredentials(s string) (*credentials, error) {
	if s == "" {
		return nil, nil
	}
	user, pass, ok := strings.Cut(s, ":")
	if !ok || user == "" {
		return nil, errors.New("auth must be in username:password form")
	}
	return &credentials{user: user, pass: pass}, nil
}

func (c *credentials) valid(user, pass string) bool {
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(c.user)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(c.pass)) == 1
	return userOK && passOK
}

// authorize checks Proxy-Authorization once per client connection. Requests
// inside an intercepted CONNECT tunnel share the tunnel's session, and clients
// only send the header on the CONNECT itself.
func (p *Proxy) authorize(req *http.Request, ctx *martian.Context) bool {
	if p.auth == nil {
		return true
	}
	if ok, _ := ctx.Session().Get(authSessionKey); ok == true {
		return true
	}
	user, pass, ok := parseProxyAuthorization(req.Header.Get("Proxy-Authorization"))
	if !ok || !p.auth.valid(user, pass) {
		return false
	}
	ctx.Session().Set(authSessionKey, true)
	return true
}

func (p *Proxy) authUser() string {
	if p.auth == nil {
		return ""
	}
	return p.auth.user
}

func (p *Proxy) authPass() string {
	if p.auth == nil {
		return ""
	}
	return p.auth.pass
}

func parseProxyAuthorization(header string) (user, pass string, ok bool) {
	scheme, encoded, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", "", false
	}
	return strings.Cut(string(decoded), ":")
}

// stripProxyHeaders replaces martian's own stripping, which runs before
// modifiers and would hide Proxy-Authorization from authorize.
func stripProxyHeaders(h http.Header) {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "proxy-") {
			h.Del(k)
		}
	}
}

func (p *Proxy) rejectUnauthorized(ctx *martian.Context) error {
	conn, brw, err := ctx.Session().Hijack()
	if err != nil {
		return err
	}
	defer func() {
		_ = conn.Close()
	}()
	resp := &http.Response{
		StatusCode: http.StatusProxyAuthRequired,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{"Proxy-Authenticate": {`Basic realm="proxify"`}},
		Close:      true,
	}
	if err := resp.Write(brw); err != nil {
		return err
	}
	return brw.Flush()
}

// warnIfExposed flags listeners reachable from other hosts without auth,
// which would make proxify an open intercepting proxy.
func warnIfExposed(addr string, auth *credentials) {
	if addr == "" || auth != nil {
		return
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	if host == "localhost" {
		return
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return
	}
	gologger.Warning().Msgf("%s is reachable from other hosts without authentication; use -auth to require credentials", addr)
}
