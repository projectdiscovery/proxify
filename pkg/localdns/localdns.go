// Package localdns serves the -dns-mapping records of proxify and mitmrelay
// and resolves every other name upstream.
package localdns

import (
	"net"
	"strings"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/tinydns"
)

// Server answers mapped names and forwards the rest to the upstream resolver.
type Server struct {
	records map[string]*tinydns.DnsRecord
	tiny    *tinydns.TinyDNS
	server  *dns.Server
	conn    net.PacketConn
}

// New builds a server for listenAddr from mapping, given as
// "domain:ip,domain:ip". IPv6 addresses become AAAA records.
func New(listenAddr, upstream, mapping string) (*Server, error) {
	records := parseMapping(mapping)
	conn, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	var upstreams []string
	if upstream != "" {
		upstreams = []string{upstream}
	}
	tiny, err := tinydns.New(&tinydns.Options{
		ListenAddress:   conn.LocalAddr().String(),
		UpstreamServers: upstreams,
		Net:             "udp",
		DnsRecords:      aRecords(records),
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	s := &Server{records: records, tiny: tiny, conn: conn}
	s.server = &dns.Server{PacketConn: conn, Handler: s}
	return s, nil
}

// Addr returns the bound listen address.
func (s *Server) Addr() string {
	return s.conn.LocalAddr().String()
}

// ServeDNS implements dns.Handler.
func (s *Server) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	if reply := aaaaReply(s.records, req); reply != nil {
		_ = w.WriteMsg(reply)
		return
	}
	if reply := aReply(s.records, req); reply != nil {
		_ = w.WriteMsg(reply)
		return
	}
	if len(req.Question) == 1 && req.Question[0].Qtype == dns.TypeAAAA {
		if _, ok := s.records[strings.ToLower(strings.TrimSuffix(req.Question[0].Name, "."))]; ok {
			reply := new(dns.Msg)
			reply.SetReply(req)
			reply.Authoritative = true
			_ = w.WriteMsg(reply)
			return
		}
	}
	s.tiny.ServeDNS(w, req)
}

// Run serves until Close.
func (s *Server) Run() error {
	return s.server.ActivateAndServe()
}

// Close stops the server.
func (s *Server) Close() {
	_ = s.server.Shutdown()
	_ = s.conn.Close()
	s.tiny.Close()
}

// parseMapping parses "domain:ip,domain:ip" pairs. The split happens at the
// first colon, so IPv6 addresses are accepted and become AAAA records. Spaces
// around entries are ignored and invalid entries are reported and skipped.
func parseMapping(dnsMap string) map[string]*tinydns.DnsRecord {
	records := make(map[string]*tinydns.DnsRecord)
	for _, dnsitem := range strings.Split(dnsMap, ",") {
		dnsitem = strings.TrimSpace(dnsitem)
		if dnsitem == "" {
			continue
		}
		domain, address, ok := strings.Cut(dnsitem, ":")
		domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
		address = strings.TrimSpace(address)
		if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
			inner := address[1 : len(address)-1]
			if parsed := net.ParseIP(inner); parsed != nil && parsed.To4() == nil {
				address = inner
			}
		}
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
// A queries, and AAAA answers are served by aaaaReply. Every mapped domain is
// kept, with an empty A list when it has no IPv4 address, so tinydns answers
// A queries for IPv6-only names with an empty authoritative reply instead of
// forwarding them upstream and leaking an unmapped IPv4 address.
func aRecords(records map[string]*tinydns.DnsRecord) map[string]*tinydns.DnsRecord {
	aOnly := make(map[string]*tinydns.DnsRecord, len(records))
	for domain, record := range records {
		aOnly[domain] = &tinydns.DnsRecord{A: record.A}
	}
	return aOnly
}

// aReply answers an A query for a mapped domain case-insensitively while
// preserving the original question name casing. For an IPv6-only mapped domain,
// record.A is empty so it returns an authoritative empty NOERROR reply instead
// of forwarding upstream.
func aReply(records map[string]*tinydns.DnsRecord, req *dns.Msg) *dns.Msg {
	if len(req.Question) != 1 || req.Question[0].Qtype != dns.TypeA {
		return nil
	}
	question := req.Question[0]
	record, ok := records[strings.ToLower(strings.TrimSuffix(question.Name, "."))]
	if !ok {
		return nil
	}
	reply := new(dns.Msg)
	reply.SetReply(req)
	reply.Authoritative = true
	for _, address := range record.A {
		reply.Answer = append(reply.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600},
			A:   net.ParseIP(address).To4(),
		})
	}
	return reply
}

// aaaaReply answers an AAAA query for a mapped domain, or returns nil when
// the request should be handled by tinydns.
func aaaaReply(records map[string]*tinydns.DnsRecord, req *dns.Msg) *dns.Msg {
	if len(req.Question) != 1 || req.Question[0].Qtype != dns.TypeAAAA {
		return nil
	}
	question := req.Question[0]
	record, ok := records[strings.ToLower(strings.TrimSuffix(question.Name, "."))]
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
