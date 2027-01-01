package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/martian/v3"
	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/tinydns"
	fileutil "github.com/projectdiscovery/utils/file"
	permissionutil "github.com/projectdiscovery/utils/permission"
)

var (
	httpclient  *http.Client
	responses   map[string]*http.Response
	responsesMu sync.Mutex
)

type Options struct {
	DNSListenerAddress       string
	HTTPListenerAddress      string
	HTTPBurpAddress          string
	HTTPProxyListenerAddress string
	OutputFolder             string
	ConfigDir                string
	JSONL                    string
	Proxy                    string
	RequestDSL               []string
	RequestMatchReplaceDSL   []string
}

func main() {
	options := &Options{}
	homeDir, _ := os.UserHomeDir()
	flag.StringVar(&options.OutputFolder, "output", "db/", "Output Folder")
	flag.StringVar(&options.HTTPListenerAddress, "http-addr", ":80", "HTTP Server Listen Address")
	flag.StringVar(&options.HTTPBurpAddress, "burp-addr", "http://127.0.0.1:8080", "Burp HTTP Address")
	flag.StringVar(&options.DNSListenerAddress, "dns-addr", ":10000", "DNS UDP Server Listen Address")
	flag.StringVar(&options.HTTPProxyListenerAddress, "proxy-addr", ":8081", "HTTP Proxy Server Listen Address")
	flag.StringVar(&options.ConfigDir, "config-directory", filepath.Join(homeDir, ".config", "proxify"), "Directory holding the proxify CA")
	flag.StringVar(&options.JSONL, "jsonl", "", "Resend the requests in a proxify JSONL output file")
	flag.StringVar(&options.Proxy, "proxy", "", "Proxy for -jsonl requests, such as a proxify listener to apply its rules")
	flag.Func("request-dsl", "Only resend -jsonl requests matching this DSL expression (repeatable)", appendTo(&options.RequestDSL))
	flag.Func("request-match-replace-dsl", "Edit -jsonl requests with this match-replace DSL expression before sending (repeatable)", appendTo(&options.RequestMatchReplaceDSL))
	flag.Parse()

	if options.JSONL != "" {
		if err := runJSONL(options.JSONL, options.Proxy, requestRules{filter: options.RequestDSL, matchReplace: options.RequestMatchReplaceDSL}); err != nil {
			gologger.Fatal().Msgf("%s\n", err)
		}
		return
	}

	if err := loadCA(options.ConfigDir); err != nil {
		gologger.Fatal().Msgf("%s\n", err)
	}

	dialer, err := newDialer(options.DNSListenerAddress)
	if err != nil {
		gologger.Fatal().Msgf("%s\n", err)
	}

	responses = make(map[string]*http.Response)
	httpproxy := martian.NewProxy()
	httpServer, err := localResolver(options.HTTPListenerAddress)
	if err != nil {
		gologger.Fatal().Msgf("%s\n", err)
	}
	// The local HTTP server answers for every host and port.
	httpproxy.SetDialContext(func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.Dial(ctx, network, httpServer)
	})
	httpproxy.SetMITM(certs.GetMitMConfig())
	proxyListener, err := net.Listen("tcp", options.HTTPProxyListenerAddress)
	if err != nil {
		gologger.Fatal().Msgf("Could not listen on proxy address: %s\n", err)
	}
	go func() {
		if err := httpproxy.Serve(proxyListener); err != nil {
			gologger.Fatal().Msgf("Could not serve proxy: %s\n", err)
		}
	}()

	if _, err := startDNS(options.DNSListenerAddress); err != nil {
		gologger.Fatal().Msgf("Could not create dns server: %s\n", err)
	}

	// http server
	http.HandleFunc("/", serveStoredResponse)
	go func() {
		if err := http.ListenAndServe(options.HTTPListenerAddress, nil); err != nil {
			gologger.Fatal().Msgf("Could not listen and serve: %s\n", err)
		}
	}()

	// http client proxy
	proxyUrl, err := url.Parse(options.HTTPBurpAddress)
	if err != nil {
		log.Fatal(err)
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
		Proxy: http.ProxyURL(proxyUrl),
	}
	httpclient = &http.Client{Transport: transport}

	// process all requests
	root := options.OutputFolder
	err = filepath.Walk(root, visit())
	if err != nil {
		log.Fatal(err)
	}
}

func serveStoredResponse(w http.ResponseWriter, req *http.Request) {
	key := req.Header.Get("proxify")
	responsesMu.Lock()
	response, ok := responses[key]
	delete(responses, key)
	responsesMu.Unlock()
	if !ok || response == nil {
		http.Error(w, "replay response not found", http.StatusNotFound)
		return
	}
	if response.Body != nil {
		defer func() { _ = response.Body.Close() }()
	}

	maps.Copy(w.Header(), response.Header)
	w.WriteHeader(response.StatusCode)
	if response.Body != nil {
		_, _ = io.Copy(w, response.Body) //nolint
	}
}

func appendTo(values *[]string) func(string) error {
	return func(v string) error {
		*values = append(*values, v)
		return nil
	}
}

// newDialer resolves every name through the DNS server listening on dnsAddr.
func newDialer(dnsAddr string) (*fastdialer.Dialer, error) {
	resolver, err := localResolver(dnsAddr)
	if err != nil {
		return nil, err
	}
	opts := fastdialer.DefaultOptions
	opts.MaxRetries = 1
	// System resolvers and the hosts file come first otherwise, and either one
	// that answers the name would bypass the replay DNS server.
	opts.ResolversFile = false
	opts.HostsFile = false
	opts.BaseResolvers = []string{resolver}
	return fastdialer.NewDialer(opts)
}

// localResolver turns a listen address, which may leave the host out or use
// a wildcard, into one a client can send queries to.
func localResolver(listenAddr string) (string, error) {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "", err
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port), nil
}

// startDNS serves DNS on addr, answering 127.0.0.1 for every name so replayed
// requests reach the local HTTP server.
func startDNS(addr string) (*tinydns.TinyDNS, error) {
	server, err := tinydns.New(&tinydns.Options{
		ListenAddress: addr,
		Net:           "udp",
		DnsRecords: map[string]*tinydns.DnsRecord{
			"*": {A: []string{"127.0.0.1"}},
		},
	})
	if err != nil {
		return nil, err
	}
	go func() {
		if err := server.Run(); err != nil {
			gologger.Fatal().Msgf("Could not serve dns: %s\n", err)
		}
	}()
	return server, nil
}

// loadCA loads the proxify CA from configDir, creating the folder if needed
func loadCA(configDir string) error {
	_ = os.MkdirAll(configDir, permissionutil.ConfigFolderPermission)
	return certs.LoadCerts(configDir)
}

func visit() filepath.WalkFunc {
	return func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if info.IsDir() {
			return nil
		}

		if !strings.HasSuffix(path, ".txt") {
			return nil
		}

		name := strings.TrimSuffix(path, ".txt")
		if requestFile, ok := strings.CutSuffix(path, ".match.txt"); ok && fileutil.FileExists(requestFile+".txt") {
			// It holds the response to the request in that file.
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if match, err := os.ReadFile(name + ".match.txt"); err == nil {
			content = append(content, match...)
		}
		request, reply, err := parseLogFile(content)
		if err != nil {
			gologger.Error().Msgf("Could not replay %s: %s\n", path, err)
			return nil
		}
		if request.Method == http.MethodConnect {
			// The requests sent through the tunnel are in files of their own.
			return nil
		}
		id := filepath.Base(name)
		log.Println(request.URL, id)
		request.Header.Set("proxify", id)

		responsesMu.Lock()
		responses[id] = reply
		responsesMu.Unlock()
		// Without the client, which follows redirects: they were captured as
		// separate requests and replay on their own.
		resp, err := httpclient.Transport.RoundTrip(request)
		if err != nil {
			responsesMu.Lock()
			if stored, ok := responses[id]; ok {
				delete(responses, id)
				if stored != nil && stored.Body != nil {
					_ = stored.Body.Close()
				}
			}
			responsesMu.Unlock()
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return nil
	}
}

// maxStoredBody is where proxify cuts a request body that it stores.
const maxStoredBody = 4096

// responseStart matches the status line of a stored response.
var responseStart = regexp.MustCompile(`^HTTP/[0-9]\.[0-9] [0-9]{3}`)

// parseLogFile returns the request and response that proxify stored in a log
// file, with the request ready to be sent to the host it was captured for. A
// body that was cut when it was stored is replayed as far as it was kept.
func parseLogFile(content []byte) (*http.Request, *http.Response, error) {
	source := bytes.NewReader(content)
	reader := bufio.NewReader(source)
	offset := func() int { return len(content) - source.Len() - reader.Buffered() }

	request, err := http.ReadRequest(reader)
	if err != nil {
		return nil, nil, err
	}
	if request.Host == "" {
		return nil, nil, errors.New("the request has no host")
	}
	head := offset()
	declared := io.Reader(request.Body)
	if request.ContentLength > maxStoredBody {
		declared = io.LimitReader(declared, maxStoredBody)
	}
	body, err := io.ReadAll(declared)
	end := offset()
	if end < len(content) && content[end-1] != '\n' {
		// a stored message always ends with a newline
		end++
	}
	// Files of earlier versions hold the request twice.
	reply := bytes.TrimPrefix(content[end:], content[:end])
	reply = bytes.TrimPrefix(reply, []byte("\n"))
	if err != nil || !responseStart.Match(reply) {
		// The body belongs to an HTTP/2 request without a length, or was cut
		// further by -max-size.
		if body, reply = splitAtResponse(content, head); reply == nil {
			return nil, nil, errors.New("it has no response")
		}
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	if len(body) == 0 {
		// any other empty body is sent in chunks
		request.Body = http.NoBody
	}
	request.ContentLength = int64(len(body))
	request.TransferEncoding = nil
	// The client refuses a request with this set, and a request captured
	// inside a tunnel has no scheme and host in its URL. The local HTTP server
	// answers without TLS.
	request.RequestURI = ""
	request.URL.Scheme = "http"
	request.URL.Host = request.Host

	reader = bufio.NewReader(bytes.NewReader(reply))
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		return nil, nil, err
	}
	if response.StatusCode == http.StatusSwitchingProtocols {
		// It would stay open, with nothing to send on it.
		return nil, nil, errors.New("an upgraded connection cannot be replayed")
	}
	// The body is stored without chunks, decompressed and possibly cut, so the
	// headers do not describe it.
	if body, err = io.ReadAll(reader); err != nil {
		return nil, nil, err
	}
	if int64(len(body)) != response.ContentLength {
		body = bytes.TrimSuffix(body, []byte("\n"))
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	response.Header.Del("Content-Length")
	// proxify decodes only these, and stores any other encoding as it came.
	switch strings.ToLower(response.Header.Get("Content-Encoding")) {
	case "gzip", "deflate", "br", "zstd":
		response.Header.Del("Content-Encoding")
	}
	return request, response, nil
}

// splitAtResponse returns the request body that starts at head and the response
// after it, for a body whose length is not known.
func splitAtResponse(content []byte, head int) (body, reply []byte) {
	for i := head; ; {
		next := bytes.Index(content[i:], []byte("\nHTTP/"))
		if next < 0 {
			return nil, nil
		}
		stored := content[:i+next]
		i += next + 1
		if _, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(content[i:])), nil); err != nil {
			// a line of the body that only looks like a response
			continue
		}
		if half := len(stored) / 2; bytes.Equal(stored[:half], stored[half:]) {
			stored = stored[:half]
		}
		return bytes.TrimSuffix(stored[head:], []byte("\n")), content[i:]
	}
}
