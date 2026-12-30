package proxify

import (
	"bufio"
	"context"
	"crypto/tls"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/dsl"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/fastdialer/fastdialer/ja3/impersonate"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/martian/v3"
	martianlog "github.com/projectdiscovery/martian/v3/log"
	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/proxify/pkg/localdns"
	"github.com/projectdiscovery/proxify/pkg/logger"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
	"github.com/projectdiscovery/proxify/pkg/util"
	"github.com/projectdiscovery/utils/errkit"
	readerUtil "github.com/projectdiscovery/utils/reader"
	stringsutil "github.com/projectdiscovery/utils/strings"
	"github.com/things-go/go-socks5"
)

type OnRequestFunc func(req *http.Request, ctx *martian.Context) error
type OnResponseFunc func(resp *http.Response, ctx *martian.Context) error

// defaultMappingDNSAddr is the loopback listener used when a DNS mapping is
// configured without -dns-addr. Port 0 picks a free port.
const defaultMappingDNSAddr = "127.0.0.1:0"

type Options struct {
	DumpRequest                 bool
	DumpResponse                bool
	OutputJsonl                 bool
	MaxSize                     int
	Dedupe                      bool
	Verbosity                   types.Verbosity
	CertCacheSize               int
	Directory                   string
	ListenAddrHTTP              string
	ListenAddrSOCKS5            string
	OutputDirectory             string
	OutputFile                  string
	OutputFormat                string
	OutputHar                   string
	RequestDSL                  []string
	RequestBlockDSL             []string
	ResponseDSL                 []string
	UpstreamHTTPProxies         []string
	UpstreamSOCKS5Proxies       []string
	ListenDNSAddr               string
	DNSMapping                  string
	DNSFallbackResolver         string
	RequestMatchReplaceDSL      []string
	ResponseMatchReplaceDSL     []string
	OnRequestCallback           OnRequestFunc
	OnResponseCallback          OnResponseFunc
	Deny                        []string
	Allow                       []string
	PassThrough                 []string
	TLSImpersonate              string
	ClientCert                  string
	ClientKey                   string
	Reverse                     string
	Transparent                 bool
	Inspect                     []string
	Auth                        string
	UpstreamProxyRequestsNumber int
	Elastic                     *elastic.Options
	Kafka                       *kafka.Options
}

type Proxy struct {
	Dialer      *fastdialer.Dialer
	options     *Options
	logger      *logger.Logger
	httpProxy   *martian.Proxy
	socks5Proxy *socks5.Server
	dnsServer   *localdns.Server
	upstreams   *roundRobinDialer
	proxifyMux  *http.ServeMux // serve banner page and static files
	listenAddr  string
	listenTCP   *net.TCPAddr
	auth        *credentials
	reverse     *url.URL
}

func NewProxy(options *Options) (*Proxy, error) {
	auth, err := parseCredentials(options.Auth)
	if err != nil {
		return nil, err
	}
	warnIfExposed(options.ListenAddrHTTP, auth)
	warnIfExposed(options.ListenAddrSOCKS5, auth)

	switch options.Verbosity {
	case types.VerbositySilent:
		martianlog.SetLevel(martianlog.Silent)
	case types.VerbosityVerbose:
		martianlog.SetLevel(martianlog.Info)
	case types.VerbosityVeryVerbose:
		martianlog.SetLevel(martianlog.Debug)
	default:
		martianlog.SetLevel(martianlog.Error)
	}

	logger := logger.NewLogger(&logger.OptionsLogger{
		Verbosity:    options.Verbosity,
		OutputFile:   options.OutputFile,
		OutputFormat: options.OutputFormat,
		OutputFolder: options.OutputDirectory,
		OutputHar:    options.OutputHar,
		DumpRequest:  options.DumpRequest,
		DumpResponse: options.DumpResponse,
		MaxSize:      options.MaxSize,
		Dedupe:       options.Dedupe,
		Elastic:      options.Elastic,
		Kafka:        options.Kafka,
	})

	var tDNS *localdns.Server
	started := false
	defer func() {
		if tDNS != nil && !started {
			tDNS.Close()
		}
	}()

	fastdialerOptions := fastdialer.DefaultOptions
	fastdialerOptions.EnableFallback = true
	fastdialerOptions.Deny = options.Deny
	fastdialerOptions.Allow = options.Allow
	listenDNSAddr := options.ListenDNSAddr
	if listenDNSAddr == "" && options.DNSMapping != "" {
		listenDNSAddr = defaultMappingDNSAddr
	}
	if listenDNSAddr != "" {
		host, _, err := net.SplitHostPort(listenDNSAddr)
		if err != nil {
			return nil, err
		}
		switch host {
		case "", "0.0.0.0":
			host = "127.0.0.1"
		case "::":
			host = "::1"
		}
		tDNS, err = localdns.New(listenDNSAddr, options.DNSFallbackResolver, options.DNSMapping)
		if err != nil {
			return nil, err
		}
		_, port, err := net.SplitHostPort(tDNS.Addr())
		if err != nil {
			return nil, err
		}
		// System resolvers and the hosts file come first otherwise, and either
		// one that answers the name would bypass -dns-mapping.
		fastdialerOptions.ResolversFile = false
		fastdialerOptions.HostsFile = false
		fastdialerOptions.BaseResolvers = []string{net.JoinHostPort(host, port)}
	}

	var upstreams *roundRobinDialer
	if len(options.UpstreamHTTPProxies) > 0 {
		upstreams, err = newHTTPProxyRoundRobinDialer(options.UpstreamProxyRequestsNumber, options.UpstreamHTTPProxies)
		if err != nil {
			return nil, err
		}
	}
	if len(options.UpstreamSOCKS5Proxies) > 0 {
		upstreams, err = newSOCKS5ProxyRoundRobinDialer(options.UpstreamProxyRequestsNumber, options.UpstreamSOCKS5Proxies)
		if err != nil {
			return nil, err
		}
	}
	if upstreams != nil {
		fastdialerOptions.ProxyDialer = upstreams.proxyDialer()
	}

	dialer, err := fastdialer.NewDialer(fastdialerOptions)
	if err != nil {
		return nil, err
	}

	pMux, err := getProxifyServerMux()
	if err != nil {
		return nil, err
	}
	reverse, err := parseReverseTarget(options.Reverse)
	if err != nil {
		return nil, err
	}

	proxy := &Proxy{
		reverse:    reverse,
		logger:     logger,
		options:    options,
		Dialer:     dialer,
		dnsServer:  tDNS,
		upstreams:  upstreams,
		proxifyMux: pMux,
		auth:       auth,
	}

	if err := proxy.setupHTTPProxy(); err != nil {
		return nil, err
	}

	var socks5Proxy *socks5.Server
	if options.ListenAddrSOCKS5 != "" {
		socksOptions := []socks5.Option{socks5.WithDial(proxy.httpTunnelDialer)}
		if options.Verbosity <= types.VerbositySilent {
			socksOptions = append(socksOptions, socks5.WithLogger(socks5.NewLogger(log.New(io.Discard, "", log.Ltime|log.Lshortfile))))
		}
		if auth != nil {
			socksOptions = append(socksOptions, socks5.WithCredential(socks5.StaticCredentials{auth.user: auth.pass}))
		}
		socks5Proxy = socks5.NewServer(socksOptions...)
	}

	proxy.socks5Proxy = socks5Proxy

	started = true
	return proxy, nil
}

// ModifyRequest
func (p *Proxy) ModifyRequest(req *http.Request) error {
	ctx := martian.NewContext(req)
	// disable upgrading http connections to https by default
	ctx.Session().MarkInsecure()
	// setup passthrough and hijack here
	userData := types.UserData{
		ID:   ctx.ID(),
		Host: req.Host,
	}

	if !p.authorize(req, ctx) {
		return p.rejectUnauthorized(ctx)
	}
	if p.auth != nil {
		stripProxyHeaders(req.Header)
	}

	if p.reverse != nil {
		rewriteForReverse(req, p.reverse)
	} else if stringsutil.EqualFoldAny(req.Host, "proxify", "proxify:443", "proxify:80", p.listenAddr) || p.isOwnAddr(req.Host) {
		// hijack if this is true
		return p.hijackNServe(req, ctx)
	}

	// If callbacks are given use them (for library use cases)
	if p.options.OnRequestCallback != nil {
		return p.options.OnRequestCallback(req, ctx)
	}

	if len(p.options.RequestDSL) > 0 {
		matched, err := MatchRequestDSL(req, p.options.RequestDSL)
		if err != nil {
			gologger.Warning().Msgf("Could not evaluate request dsl: %s\n", err)
		}
		userData.Match = &matched
	}

	ctx.Set("user-data", userData)

	// CONNECT is left alone so a rule decides on the requests inside the tunnel.
	if req.Method != http.MethodConnect && p.blocks(req) {
		ctx.SkipRoundTrip()
		ctx.Set(blockedKey, true)
	}

	// perform match and replace
	if len(p.options.RequestMatchReplaceDSL) != 0 {
		_ = p.MatchReplaceRequest(req)
	}
	_ = p.logger.LogRequest(req, userData)
	req.Body = p.tapGRPC(req.Body, req.Header, req.URL.String(), "client", userData)
	return nil
}

// ModifyResponse
func (p *Proxy) ModifyResponse(resp *http.Response) error {
	ctx := martian.NewContext(resp.Request)
	var userData *types.UserData
	if w, ok := ctx.Get("user-data"); ok {
		if data, ok2 := w.(types.UserData); ok2 {
			userData = &data
		}
	}
	if userData == nil {
		gologger.Warning().Msgf("something went wrong got response without userData")
		// pass empty struct to avoid panic
		userData = &types.UserData{}
	}
	userData.HasResponse = true
	// HTTP/1.x clients need an HTTP/1.x response even when upstream answered
	// over HTTP/2. Deferred so the logs keep the protocol the server used.
	defer matchClientProto(resp)

	// if content-length is zero and remove header
	if resp.ContentLength == 0 {
		resp.Header.Del("Content-Length")
	}

	if blocked, _ := ctx.Get(blockedKey); blocked == true {
		blockResponse(resp)
	}

	// If callbacks are given use them (for library use cases)
	if p.options.OnResponseCallback != nil {
		return p.options.OnResponseCallback(resp, ctx)
	}

	// The body of an upgrade response is the live connection: reading it for
	// rules would block, and replacing it would break the relay.
	if resp.StatusCode == http.StatusSwitchingProtocols {
		_ = p.logger.LogResponse(resp, *userData)
		p.tapWebSocket(resp, *userData)
		return nil
	}

	p.decodeForResponseRules(resp)

	boolSlice := []bool{}
	for _, expr := range p.options.ResponseDSL {
		m, _ := util.HTTPResponseToMap(resp)
		boolSlice = append(boolSlice, evalFilterDSL("response", expr, m))
	}
	if len(boolSlice) > 0 {
		tmp := util.EvalBoolSlice(boolSlice)
		// finalize
		if userData.Match != nil {
			tmp = *userData.Match && tmp
		}
		userData.Match = &tmp
	}
	// perform match and replace
	if len(p.options.ResponseMatchReplaceDSL) != 0 {
		_ = p.MatchReplaceResponse(resp)
	}
	_ = p.logger.LogResponse(resp, *userData)
	if resp.Request != nil && resp.Request.URL != nil {
		resp.Body = p.tapGRPC(resp.Body, resp.Header, resp.Request.URL.String(), "server", *userData)
	}
	if resp.StatusCode == 301 || resp.StatusCode == 302 {
		// set connection close header
		// close connection if redirected to different host
		if loc, err := resp.Location(); err == nil {
			// host names are case-insensitive
			if strings.EqualFold(loc.Host, resp.Request.Host) {
				// if same host redirect do not close connection
				return nil
			}
		}
		resp.Close = true
	}
	return nil
}

func matchClientProto(resp *http.Response) {
	if resp.ProtoMajor < 2 || resp.Request == nil || resp.Request.ProtoMajor >= 2 {
		return
	}
	resp.Proto = resp.Request.Proto
	resp.ProtoMajor = resp.Request.ProtoMajor
	resp.ProtoMinor = resp.Request.ProtoMinor
	// h2 responses without a Content-Length have no framing in HTTP/1.1, so stream them chunked
	if resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 && resp.Request.ProtoAtLeast(1, 1) {
		resp.TransferEncoding = []string{"chunked"}
	}
}

// MatchReplaceRequest applies the -request-match-replace-dsl rules to req.
func (p *Proxy) MatchReplaceRequest(req *http.Request) error {
	return MatchReplaceRequest(req, p.options.RequestMatchReplaceDSL)
}

// MatchReplaceRequest rewrites req with match-replace DSL expressions, applied
// in order to its dump in the "request" variable.
func MatchReplaceRequest(req *http.Request, exprs []string) error {
	if err := unchunkRequest(req); err != nil {
		return err
	}
	// lazy mode - dump request
	reqdump, err := httputil.DumpRequest(req, true)
	if err != nil {
		return err
	}

	// lazy mode - ninja level - elaborate
	m := make(map[string]interface{})
	m["request"] = string(reqdump)
	for _, expr := range exprs {
		v, err := dsl.EvalExpr(expr, m)
		if err != nil {
			return err
		}
		m["request"] = fmt.Sprint(v)
	}

	reqbuffer := fitContentLength(string(reqdump), fmt.Sprint(m["request"]))
	// lazy mode - epic level - rebuild
	bf := bufio.NewReader(strings.NewReader(reqbuffer))
	requestNew, err := http.ReadRequest(bf)
	if err != nil {
		return err
	}
	// closes old body to allow memory reuse
	if req.Body != nil {
		_ = req.Body.Close()
	}

	// httputil.DumpRequest leaves out the Host header line when the request
	// line is absolute, and http.ReadRequest then takes Host from the URL.
	// Keep the request's Host when the rules did not change the URL's host.
	if req.Host != "" && req.URL != nil && req.URL.Host != "" && requestNew.URL != nil && strings.EqualFold(req.URL.Host, requestNew.URL.Host) {
		requestNew.Host = req.Host
	}

	// override original properties
	req.Method = requestNew.Method
	if requestNew.Host != "" {
		// ReadRequest moves the Host header into Host, so a rewritten Host
		// line only takes effect through this field.
		req.Host = requestNew.Host
	}
	req.Header = requestNew.Header
	req.Body = requestNew.Body
	req.ContentLength = requestNew.ContentLength
	req.TransferEncoding = requestNew.TransferEncoding
	req.Trailer = requestNew.Trailer
	req.GetBody = nil
	// A request read inside a MITM tunnel is dumped in origin-form, so the
	// rebuilt URL has no scheme or host. Keep the ones the request was
	// received with, or the round trip fails with "unsupported protocol scheme".
	if requestNew.URL.Scheme == "" {
		requestNew.URL.Scheme = req.URL.Scheme
	}
	if requestNew.URL.Host == "" {
		requestNew.URL.Host = req.URL.Host
	}
	req.URL = requestNew.URL

	return nil
}

// MatchRequestDSL reports whether req matches every request DSL expression.
func MatchRequestDSL(req *http.Request, exprs []string) (bool, error) {
	m, err := util.HTTPRequestToMap(req)
	if err != nil {
		return false, err
	}
	for _, expr := range exprs {
		matched, err := evalBoolDSL(expr, m)
		if err != nil || !matched {
			return false, err
		}
	}
	return true, nil
}

func evalBoolDSL(expr string, m map[string]interface{}) (bool, error) {
	v, err := dsl.EvalExpr(expr, m)
	if err != nil {
		return false, err
	}
	matched, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("%q returned %T, expected a boolean", expr, v)
	}
	return matched, nil
}

const blockedKey = "proxify-blocked"

// blocks reports whether req matches any -request-block-dsl expression. An
// expression that cannot be evaluated does not block, like the filter DSL.
func (p *Proxy) blocks(req *http.Request) bool {
	if len(p.options.RequestBlockDSL) == 0 {
		return false
	}
	m, err := util.HTTPRequestToMap(req)
	if err != nil {
		gologger.Warning().Msgf("Could not evaluate request block dsl: %s\n", err)
		return false
	}
	for _, expr := range p.options.RequestBlockDSL {
		matched, err := evalBoolDSL(expr, m)
		if err != nil {
			gologger.Warning().Msgf("Could not evaluate request block dsl: %s\n", err)
			continue
		}
		if matched {
			return true
		}
	}
	return false
}

// blockResponse turns the empty response martian returns for a skipped round
// trip into the answer for a blocked request.
func blockResponse(resp *http.Response) {
	const body = "Blocked by proxify\n"
	resp.StatusCode = http.StatusForbidden
	resp.Status = "403 Forbidden"
	resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.ContentLength = int64(len(body))
	resp.Body = io.NopCloser(strings.NewReader(body))
}

// MatchReplaceRequest strings or regex
func (p *Proxy) MatchReplaceResponse(resp *http.Response) error {
	if err := unchunkResponse(resp); err != nil {
		return err
	}
	// lazy mode - dump request
	respdump, err := httputil.DumpResponse(resp, true)
	if err != nil {
		return err
	}

	// lazy mode - ninja level - elaborate
	m := make(map[string]interface{})
	m["response"] = string(respdump)
	for _, expr := range p.options.ResponseMatchReplaceDSL {
		v, err := dsl.EvalExpr(expr, m)

		if err != nil {
			return err
		}
		m["response"] = fmt.Sprint(v)
	}

	respbuffer := fitContentLength(string(respdump), fmt.Sprint(m["response"]))
	// lazy mode - epic level - rebuild
	bf := bufio.NewReader(strings.NewReader(respbuffer))
	responseNew, err := http.ReadResponse(bf, resp.Request)
	if err != nil {
		return err
	}

	// the rules may change the body length, so frame the response on the
	// rewritten bytes rather than on the Content-Length from before the edit
	var body []byte
	if len(responseNew.TransferEncoding) > 0 {
		body, err = io.ReadAll(responseNew.Body)
	} else {
		body, err = io.ReadAll(bf)
	}
	if err != nil {
		return err
	}
	newBody, err := readerUtil.NewReusableReadCloser(body)
	if err != nil {
		return err
	}
	contentLength := int64(len(body))
	if resp.Request != nil && resp.Request.Method == http.MethodHead {
		// HEAD responses carry no body but keep the length they announce
		contentLength = responseNew.ContentLength
	}

	// closes old body to allow memory reuse
	_ = resp.Body.Close()
	resp.Status = responseNew.Status
	resp.StatusCode = responseNew.StatusCode
	resp.Header = responseNew.Header
	resp.Body = newBody
	resp.ContentLength = contentLength
	resp.TransferEncoding = nil
	resp.Trailer = responseNew.Trailer
	if resp.ContentLength == 0 {
		resp.Header.Del("Content-Length")
	} else if resp.ContentLength > 0 {
		resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	return nil
}

func (p *Proxy) Run() error {
	var wg sync.WaitGroup

	if p.dnsServer != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := p.dnsServer.Run(); err != nil {
				gologger.Warning().Msgf("Could not start dns server: %s\n", err)
			}
		}()
	}

	// http proxy
	if p.httpProxy != nil {
		p.httpProxy.TLSPassthroughFunc = p.skipMITM

		p.httpProxy.SetRequestModifier(p)
		p.httpProxy.SetResponseModifier(p)

		l, err := net.Listen("tcp", p.options.ListenAddrHTTP)
		if err != nil {
			gologger.Fatal().Msgf("failed to setup listener got %v", err)
		}
		// Set before the sniffing listener below, which accepts right away.
		p.listenAddr = l.Addr().String()
		p.listenTCP, _ = l.Addr().(*net.TCPAddr)
		if p.reverse != nil || p.options.Transparent {
			timeout := time.Duration(0)
			if p.options.Transparent {
				timeout = sniffTimeout
			}
			var passthrough func(net.Conn, string) bool
			if p.options.Transparent && (len(p.options.PassThrough) > 0 || len(p.options.Inspect) > 0) {
				passthrough = p.relayRedirectedTLS
			}
			l = newSniffTLSListener(l, certs.GetMitMConfig().TLS(), timeout, passthrough)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			gologger.Fatal().Msgf("%v", p.httpProxy.Serve(l))
		}()
	}

	// socks5 proxy
	if p.socks5Proxy != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()

			gologger.Fatal().Msgf("%v", p.socks5Proxy.ListenAndServe("tcp", p.options.ListenAddrSOCKS5))
		}()
	}

	wg.Wait()
	return nil
}

// skipMITM reports whether a CONNECT tunnel should be relayed without interception.
func (p *Proxy) skipMITM(req *http.Request) bool {
	return p.skipMITMHost(req.Host)
}

func (p *Proxy) skipMITMHost(hostport string) bool {
	if len(p.options.Inspect) > 0 {
		return !util.MatchAnyRegex(p.options.Inspect, hostport)
	}
	return util.MatchAnyRegex(p.options.PassThrough, hostport)
}

// transparentTLSPort is where redirected TLS that skips interception is sent:
// only the SNI name of the original destination is known.
var transparentTLSPort = "443"

// relayRedirectedTLS relays a redirected TLS connection to its SNI name
// untouched when -passthrough or -inspect says so, matching the name the way
// a CONNECT host:port is matched.
func (p *Proxy) relayRedirectedTLS(conn net.Conn, serverName string) bool {
	target := net.JoinHostPort(serverName, transparentTLSPort)
	if !p.skipMITMHost(target) {
		return false
	}
	go func() {
		defer func() { _ = conn.Close() }()
		upstream, err := p.refuseSelf(p.Dialer.Dial(context.Background(), "tcp", target))
		if err != nil {
			gologger.Warning().Msgf("Could not relay redirected TLS to %s: %s\n", target, err)
			return
		}
		defer func() { _ = upstream.Close() }()
		done := make(chan struct{}, 2)
		// A side that stops sending is half-closed toward the other, which
		// may still answer, as in a CONNECT passthrough tunnel.
		go func() { _, _ = io.Copy(upstream, conn); closeWrite(upstream); done <- struct{}{} }()
		go func() { _, _ = io.Copy(conn, upstream); closeWrite(conn); done <- struct{}{} }()
		<-done
		<-done
	}()
	return true
}

// closeWrite half-closes c when it supports it, and fully closes it otherwise.
func closeWrite(c net.Conn) {
	if b, ok := c.(*bufferedConn); ok {
		c = b.Conn
	}
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

func (p *Proxy) Stop() {
	if p.dnsServer != nil {
		p.dnsServer.Close()
	}
	p.logger.Close()
}

// setupHTTPProxy configures proxy with settings
func (p *Proxy) setupHTTPProxy() error {
	hp := martian.NewProxy()
	hp.Miscellaneous.SetH1ConnectionHeader = true
	hp.Miscellaneous.StripProxyHeaders = p.auth == nil
	rt, err := p.getRoundTripper()
	if err != nil {
		return errkit.Wrap(err, "failed to setup transport")
	}
	hp.SetRoundTripper(rt)
	dialContextFunc := func(ctx context.Context, a, b string) (net.Conn, error) {
		return p.refuseSelf(p.Dialer.Dial(ctx, a, b))
	}
	hp.SetDialContext(dialContextFunc)
	hp.SetMITM(certs.GetMitMConfig())
	hp.Miscellaneous.InterceptHTTP2 = true
	// Response rules and callbacks need the whole body, so only stream without them.
	hp.Miscellaneous.StreamChunkedResponses = len(p.options.ResponseDSL) == 0 &&
		len(p.options.ResponseMatchReplaceDSL) == 0 &&
		p.options.OnResponseCallback == nil
	p.httpProxy = hp
	return nil
}

// getRoundTripper returns RoundTripper configured with options
func (p *Proxy) getRoundTripper() (http.RoundTripper, error) {
	// martian only installs its dialer on a bare *http.Transport, so the dialer is set here;
	// it applies allow/deny rules, custom DNS and upstream proxy chaining
	roundtrip := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return p.refuseSelf(p.Dialer.Dial(ctx, network, addr))
		},
		ForceAttemptHTTP2: true,
		// Pass bodies through as the server sent them; do not add
		// Accept-Encoding for clients that did not send it.
		DisableCompression:  true,
		MaxIdleConnsPerHost: -1,
		MaxIdleConns:        0,
		MaxConnsPerHost:     0,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS10,
			InsecureSkipVerify: true,
		},
	}
	if p.options.ClientCert != "" {
		cert, err := tls.LoadX509KeyPair(p.options.ClientCert, p.options.ClientKey)
		if err != nil {
			return nil, errkit.Wrap(err, "could not load client certificate")
		}
		roundtrip.TLSClientConfig.Certificates = []tls.Certificate{cert}
	}
	mirror := isMirror(p.options.TLSImpersonate)
	if p.options.TLSImpersonate != "" && !mirror {
		strategy, identity, err := parseImpersonate(p.options.TLSImpersonate)
		if err != nil {
			return nil, err
		}
		// Go's transport only speaks HTTP/2 over *tls.Conn, so impersonated
		// connections offer http/1.1 alone; the ALPN value does not change JA3.
		roundtrip.ForceAttemptHTTP2 = false
		tlsConfig := roundtrip.TLSClientConfig.Clone()
		tlsConfig.NextProtos = []string{"http/1.1"}
		roundtrip.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return p.refuseSelf(p.Dialer.DialTLSWithConfigImpersonate(ctx, network, addr, tlsConfig, strategy, identity))
		}
	}
	// the h2 transport rejects hop-by-hop Connection and Upgrade headers, so such requests stay on HTTP/1.1
	h1 := roundtrip.Clone()
	h1.ForceAttemptHTTP2 = false
	h1.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	// Clone has already advertised h2 via ALPN in the copied TLS config
	h1.TLSClientConfig.NextProtos = nil
	rt := &hopByHopRoundTripper{h2: roundtrip, h1: h1}
	var next http.RoundTripper = rt
	if p.upstreams != nil {
		// An HTTP/2 connection carries many requests, so the upstream proxy is
		// picked per request, and each one gets its own connection pool.
		perUpstream := make(map[string]*hopByHopRoundTripper, len(p.upstreams.names))
		for _, name := range p.upstreams.names {
			perUpstream[name] = &hopByHopRoundTripper{h2: pinUpstream(roundtrip, name), h1: pinUpstream(h1, name)}
		}
		next = &upstreamRoundTripper{next: p.upstreams.next, transports: perUpstream}
	}
	if !mirror {
		return next, nil
	}
	base := h1.Clone()
	base.TLSClientConfig.NextProtos = []string{"http/1.1"}
	return newMirrorRoundTripper(base, next, func(ctx context.Context, network, addr string, config *tls.Config, identity *impersonate.Identity) (net.Conn, error) {
		return p.refuseSelf(p.Dialer.DialTLSWithConfigImpersonate(ctx, network, addr, config, impersonate.Custom, identity))
	})
}

// pinUpstream returns a copy of t whose connections all go through the named
// upstream proxy.
func pinUpstream(t *http.Transport, name string) *http.Transport {
	pinned := t.Clone()
	if dial := t.DialContext; dial != nil {
		pinned.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dial(withUpstream(ctx, name), network, addr)
		}
	}
	if dialTLS := t.DialTLSContext; dialTLS != nil {
		pinned.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialTLS(withUpstream(ctx, name), network, addr)
		}
	}
	return pinned
}

type upstreamRoundTripper struct {
	next       func() string
	transports map[string]*hopByHopRoundTripper
}

func (rt *upstreamRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return rt.transports[rt.next()].RoundTrip(req)
}

type hopByHopRoundTripper struct {
	h2 *http.Transport
	h1 *http.Transport
}

func (rt *hopByHopRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if needsHTTP1(req) {
		return rt.h1.RoundTrip(req)
	}
	return rt.h2.RoundTrip(req)
}

// needsHTTP1 reports whether req carries headers the h2 transport refuses to send
func needsHTTP1(req *http.Request) bool {
	if req.Header.Get("Upgrade") != "" {
		return true
	}
	conn := req.Header.Values("Connection")
	if len(conn) > 1 {
		return true
	}
	return len(conn) == 1 && !strings.EqualFold(conn[0], "close") && !strings.EqualFold(conn[0], "keep-alive")
}

// httpTunnelDialer routes SOCKS5 connections through the HTTP listener with
// CONNECT, so they get the same interception, rules and logging.
func (p *Proxy) httpTunnelDialer(ctx context.Context, _, addr string) (net.Conn, error) {
	if p.listenAddr == "" {
		return nil, errors.New("the SOCKS5 listener needs the HTTP listener")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", loopbackIfUnspecified(p.listenAddr))
	if err != nil {
		return nil, err
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: addr},
		Host:   addr,
		Header: make(http.Header),
	}
	if p.auth != nil {
		req.SetBasicAuth(p.auth.user, p.auth.pass)
		req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
		req.Header.Del("Authorization")
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("HTTP listener refused CONNECT to %s: %s", addr, resp.Status)
	}
	return &bufferedConn{Conn: conn, r: br}, nil
}

// loopbackIfUnspecified turns a wildcard listen address into one that can be
// dialed on every platform.
func loopbackIfUnspecified(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return addr
}

// bufferedConn keeps bytes read past the CONNECT response.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

func (p *Proxy) hijackNServe(req *http.Request, ctx *martian.Context) error {
	conn, brw, err := ctx.Session().Hijack()
	if err != nil {
		return err
	}
	defer func() {
		_ = conn.Close()
	}()
	rec := httptest.NewRecorder()
	p.proxifyMux.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Close = true
	if err := resp.Write(brw); err != nil {
		gologger.Warning().Msgf("failed to write response: %v", err)
	}
	if err := brw.Flush(); err != nil {
		gologger.Warning().Msgf("failed to flush buffer: %v", err)
	}
	return nil
}

// pageFiles holds the page served at http://proxify, so it is there wherever
// proxify runs.
//
//go:embed static/index.html static/coding.png static/pd-favicon.ico static/pd-logo.png static/proxify-logo-white.png
var pageFiles embed.FS

func getProxifyServerMux() (*http.ServeMux, error) {
	page, err := fs.Sub(pageFiles, "static")
	if err != nil {
		return nil, fmt.Errorf("failed to read the embedded page: %v", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/", http.FileServerFS(page))
	// download ca cert
	mux.HandleFunc("/cacert", func(w http.ResponseWriter, r *http.Request) {
		buffer, err := certs.GetRawCA()
		if err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			gologger.Warning().Msgf("failed to get raw CA: %v", err)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", "attachment; filename=\"proxify.pem\"")
		if _, err := w.Write(buffer.Bytes()); err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			gologger.Warning().Msgf("failed to write raw CA: %v", err)
			return
		}
	})
	return mux, nil
}

// evalFilterDSL evaluates a filter expression to a bool. An expression that
// fails, or that does not produce a bool (for example len(body)), does not
// match; it must never take the proxy down.
func evalFilterDSL(kind, expr string, m map[string]interface{}) bool {
	v, err := dsl.EvalExpr(expr, m)
	if err != nil {
		gologger.Warning().Msgf("Could not evaluate %s dsl: %s\n", kind, err)
		return false
	}
	matched, ok := v.(bool)
	if !ok {
		gologger.Warning().Msgf("The %s dsl %q returned %T, expected a boolean\n", kind, expr, v)
		return false
	}
	return matched
}
