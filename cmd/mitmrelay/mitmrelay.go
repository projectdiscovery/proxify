package main

import (
	"crypto/tls"
	"flag"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/proxify"
	"github.com/projectdiscovery/tinydns"
)

type Options struct {
	DNSListenerAddress      string
	HTTPListenerAddress     string
	HTTPProxy               string
	OutputFolder            string
	ServerTLS               bool
	ServerCert              string
	ServerKey               string
	ClientTLS               bool
	ClientCert              string
	ClientKey               string
	Protocol                string
	Relays                  Relays
	DNSFallbackResolver     string
	ListenDNSAddr           string
	DNSMapping              string
	Timeout                 int
	RequestMatchReplaceDSL  string
	ResponseMatchReplaceDSL string
}

func httpserver(addr string) error {
	// echo server
	http.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		io.Copy(w, req.Body) //nolint
	})

	return http.ListenAndServe(addr, nil)
}

// parseDNSMapping parses "domain:ip,domain:ip" pairs. The split happens at the
// first colon, so IPv6 addresses are accepted and become AAAA records. Spaces
// around entries are ignored and invalid entries are reported and skipped.
func parseDNSMapping(dnsMap string) map[string]*tinydns.DnsRecord {
	records := make(map[string]*tinydns.DnsRecord)
	for _, dnsitem := range strings.Split(dnsMap, ",") {
		dnsitem = strings.TrimSpace(dnsitem)
		if dnsitem == "" {
			continue
		}
		domain, address, ok := strings.Cut(dnsitem, ":")
		domain, address = strings.TrimSpace(domain), strings.TrimSpace(address)
		ip := net.ParseIP(address)
		if !ok || domain == "" || ip == nil {
			gologger.Warning().Msgf("Skipping invalid dns mapping %q, expected domain:ip\n", dnsitem)
			continue
		}
		record, exists := records[domain]
		if !exists {
			record = &tinydns.DnsRecord{}
			records[domain] = record
		}
		if ip.To4() != nil {
			record.A = append(record.A, address)
		} else {
			record.AAAA = append(record.AAAA, address)
		}
	}
	return records
}

// aRecords returns the A-only part of records. tinydns only answers mapped
// A queries, so domains without IPv4 addresses are left out and resolved
// upstream.
func aRecords(records map[string]*tinydns.DnsRecord) map[string]*tinydns.DnsRecord {
	aOnly := make(map[string]*tinydns.DnsRecord)
	for domain, record := range records {
		if len(record.A) > 0 {
			aOnly[domain] = &tinydns.DnsRecord{A: record.A}
		}
	}
	return aOnly
}

// aaaaReply answers an AAAA query for a mapped domain, or returns nil when
// the request should be handled by tinydns.
func aaaaReply(records map[string]*tinydns.DnsRecord, req *dns.Msg) *dns.Msg {
	if len(req.Question) != 1 || req.Question[0].Qtype != dns.TypeAAAA {
		return nil
	}
	question := req.Question[0]
	record, ok := records[strings.TrimSuffix(question.Name, ".")]
	if !ok || len(record.AAAA) == 0 {
		return nil
	}
	reply := new(dns.Msg)
	reply.SetReply(req)
	reply.Authoritative = true
	for _, address := range record.AAAA {
		reply.Answer = append(reply.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: question.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 3600},
			AAAA: net.ParseIP(address),
		})
	}
	return reply
}

func dnsserver(listenAddr, resolverAddr, dnsMap string) {
	domainsToAddresses := parseDNSMapping(dnsMap)
	tinydns, err := tinydns.New(&tinydns.Options{
		ListenAddress:   listenAddr,
		UpstreamServers: []string{resolverAddr},
		Net:             "udp",
		DnsRecords:      aRecords(domainsToAddresses),
	})
	if err != nil {
		gologger.Fatal().Msgf("Could not create dns server: %s\n", err)
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		if reply := aaaaReply(domainsToAddresses, req); reply != nil {
			_ = w.WriteMsg(reply)
			return
		}
		tinydns.ServeDNS(w, req)
	})
	server := &dns.Server{Addr: listenAddr, Net: "udp", Handler: handler}
	go func() {
		if err := server.ListenAndServe(); err != nil {
			gologger.Fatal().Msgf("%s\n", err)
		}
	}()
}

func main() {
	options := &Options{}
	flag.StringVar(&options.OutputFolder, "output", "logs/", "Output Folder")
	flag.StringVar(&options.HTTPListenerAddress, "http-addr", "127.0.0.1:49999", "HTTP Server Listen Address")
	flag.StringVar(&options.HTTPProxy, "proxy-addr", "", "HTTP Proxy Address")
	flag.BoolVar(&options.ServerTLS, "tls-server", false, "Client => Relay should use tls")
	flag.StringVar(&options.ServerCert, "server-cert", "", "Client => Relay Cert File")
	flag.StringVar(&options.ServerKey, "server-key", "", "Client => Relay Key File")
	flag.BoolVar(&options.ClientTLS, "tls-client", false, "Relay => Server should use tls")
	flag.StringVar(&options.ClientCert, "client-cert", "", "Relay => Server Cert File")
	flag.StringVar(&options.ClientKey, "client-key", "", "Relay => Server Key File")
	flag.StringVar(&options.DNSFallbackResolver, "resolver-addr", "", "Listen DNS Ip and port (ip:port)")
	flag.StringVar(&options.ListenDNSAddr, "dns-addr", ":5353", "Listen DNS Ip and port (ip:port)")
	flag.StringVar(&options.DNSMapping, "dns-mapping", "", "DNS A mapping (eg domain:ip,domain:ip,..)")
	flag.IntVar(&options.Timeout, "timeout", 180, "Connection Timeout In Seconds")
	flag.StringVar(&options.RequestMatchReplaceDSL, "request-match-replace-dsl", "", "Request Match-Replace DSL")
	flag.StringVar(&options.ResponseMatchReplaceDSL, "response-match-replace-dsl", "", "Request Match-Replace DSL")
	// Single protocol for now
	flag.StringVar(&options.Protocol, "protocol", "tcp", "tcp or udp")
	flag.Var(&options.Relays, "relay", "listen_ip:listen_port => destination_ip:destination_port")
	flag.Parse()

	var proxyOpts proxify.SocketProxyOptions

	// TLS Relay => Server
	proxyOpts.TLSClient = options.ClientTLS
	if options.ClientCert != "" && options.ClientKey != "" {
		cert, err := tls.LoadX509KeyPair(options.ClientCert, options.ClientKey)
		if err != nil {
			gologger.Fatal().Msgf("%s\n", err)
		}
		config := tls.Config{Certificates: []tls.Certificate{cert}, InsecureSkipVerify: true}
		proxyOpts.TLSClientConfig = &config
	}

	// TLS Client => Relay
	proxyOpts.TLSServer = options.ServerTLS
	if options.ServerCert != "" && options.ServerKey != "" {
		cert, err := tls.LoadX509KeyPair(options.ServerCert, options.ServerKey)
		if err != nil {
			gologger.Fatal().Msgf("%s\n", err)
		}
		config := tls.Config{Certificates: []tls.Certificate{cert}, InsecureSkipVerify: true}
		proxyOpts.TLSServerConfig = &config
	}
	proxyOpts.Protocol = options.Protocol
	proxyOpts.HTTPProxy = options.HTTPProxy
	proxyOpts.RequestMatchReplaceDSL = []string{options.RequestMatchReplaceDSL}
	proxyOpts.ResponseMatchReplaceDSL = []string{options.ResponseMatchReplaceDSL}

	if options.Timeout >= 0 {
		proxyOpts.Timeout = time.Duration(options.Timeout) * time.Second
	}

	go httpserver(options.HTTPListenerAddress)                                           //nolint
	go dnsserver(options.ListenDNSAddr, options.DNSFallbackResolver, options.DNSMapping) //nolint

	var wgproxies sync.WaitGroup

	for _, relay := range options.Relays {
		wgproxies.Add(1)
		go func(relay string) {
			defer wgproxies.Done()
			addresses := strings.Split(relay, "=>")
			if len(addresses) != 2 {
				gologger.Print().Msgf("[!] Skipping invalid relay %s", relay)
				return
			}
			ropts := proxyOpts.Clone()
			ropts.ListenAddress, ropts.RemoteAddress = strings.TrimSpace(addresses[0]), strings.TrimSpace(addresses[1])
			sproxy := proxify.NewSocketProxy(&ropts)
			gologger.Print().Msgf("[+] Relay listening on %s -> %s", ropts.ListenAddress, ropts.RemoteAddress)
			gologger.Print().Msgf("%s\n", sproxy.Run())
		}(relay)
	}

	wgproxies.Wait()
}

type Relays []string

func (r *Relays) String() string {
	return ""
}

func (r *Relays) Set(value string) error {
	*r = append(*r, value)
	return nil
}
