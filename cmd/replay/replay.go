package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/martian/v3"
	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/tinydns"
	permissionutil "github.com/projectdiscovery/utils/permission"
)

var (
	httpclient *http.Client
	response   *http.Response
	responses  map[string]*http.Response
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
	httpproxy.SetDialContext(dialer.Dial)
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
	http.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		key := req.Header.Get("proxify")
		response := responses[key]
		delete(responses, key)

		for k, v := range response.Header {
			w.Header().Add(k, strings.Join(v, "; "))
		}
		w.WriteHeader(response.StatusCode)
		io.Copy(w, response.Body) //nolint
	})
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

		filename := filepath.Base(path)
		filename = strings.TrimSuffix(filename, ".txt")
		filename = strings.TrimSuffix(filename, ".match")

		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() {
			_ = file.Close()
		}()
		bf := bufio.NewReader(file)

		tokens := strings.Split(filename, "-")
		host := strings.Join(tokens[:len(tokens)-1], "")
		id := strings.Split(tokens[len(tokens)-1], ".")[0]
		log.Println(host, id)

		request, err := http.ReadRequest(bf)
		if err != nil {
			return err
		}
		request.Header.Add("proxify", id)
		response, err = http.ReadResponse(bf, request)
		if err != nil {
			return err
		}

		// We can't have this set. And it only contains "/pkg/net/http/" anyway
		request.RequestURI = ""

		// Since the req.URL will not have all the information set,
		// such as protocol scheme and host, we create a new URL
		u, err := url.Parse("http://" + host)
		if err != nil {
			return err
		}
		request.URL = u

		responses[id] = response
		resp, err := httpclient.Do(request)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return nil
	}
}
