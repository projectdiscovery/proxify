package localdns

import (
	"net"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

func TestParseDNSMapping(t *testing.T) {
	records := parseMapping(" www.example.com:192.168.1.1 , v6.example.com:2001:db8::1,bad,x:notip,,multi.example.com:10.0.0.1,multi.example.com:10.0.0.2")
	if len(records) != 3 {
		t.Fatalf("got %d records, want 3: %v", len(records), records)
	}
	if got := records["www.example.com"].A; !reflect.DeepEqual(got, []string{"192.168.1.1"}) {
		t.Errorf("www A = %v", got)
	}
	v6 := records["v6.example.com"]
	if !reflect.DeepEqual(v6.AAAA, []string{"2001:db8::1"}) || len(v6.A) != 0 {
		t.Errorf("v6 record = %+v", v6)
	}
	if got := records["multi.example.com"].A; !reflect.DeepEqual(got, []string{"10.0.0.1", "10.0.0.2"}) {
		t.Errorf("multi A = %v", got)
	}
}

func TestARecordsKeepsIPv6OnlyDomains(t *testing.T) {
	records := parseMapping("v4.example.com:10.0.0.1,dual.example.com:10.0.0.2,dual.example.com:2001:db8::2,v6.example.com:2001:db8::1")
	aOnly := aRecords(records)
	if len(aOnly) != 3 {
		t.Fatalf("got %d records, want 3: %v", len(aOnly), aOnly)
	}
	v6, ok := aOnly["v6.example.com"]
	if !ok {
		t.Fatalf("ipv6-only domain must stay in the table so A queries are not forwarded")
	}
	if len(v6.A) != 0 || len(v6.AAAA) != 0 {
		t.Errorf("v6 record = %+v, want empty", v6)
	}
	dual := aOnly["dual.example.com"]
	if !reflect.DeepEqual(dual.A, []string{"10.0.0.2"}) || len(dual.AAAA) != 0 {
		t.Errorf("dual record = %+v", dual)
	}
}

func TestAAAAReply(t *testing.T) {
	records := parseMapping("v4.example.com:10.0.0.1,dual.example.com:10.0.0.2,dual.example.com:2001:db8::2,v6.example.com:2001:db8::1")

	for _, name := range []string{"v6.example.com", "dual.example.com"} {
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(name), dns.TypeAAAA)
		reply := aaaaReply(records, req)
		if reply == nil || len(reply.Answer) != 1 {
			t.Fatalf("%s: reply = %v", name, reply)
		}
		aaaa, ok := reply.Answer[0].(*dns.AAAA)
		if !ok || aaaa.Hdr.Rrtype != dns.TypeAAAA || !aaaa.AAAA.Equal(net.ParseIP(records[name].AAAA[0])) {
			t.Errorf("%s: answer = %v", name, reply.Answer[0])
		}
	}

	for _, q := range []struct {
		name  string
		qtype uint16
	}{
		{"v4.example.com", dns.TypeAAAA},
		{"unknown.example.com", dns.TypeAAAA},
		{"dual.example.com", dns.TypeA},
		{"v6.example.com", dns.TypeA},
	} {
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(q.name), q.qtype)
		if reply := aaaaReply(records, req); reply != nil {
			t.Errorf("%s %s: expected delegation, got %v", q.name, dns.TypeToString[q.qtype], reply)
		}
	}
}

type captureWriter struct {
	dns.ResponseWriter
	msgs []*dns.Msg
}

func (c *captureWriter) WriteMsg(m *dns.Msg) error {
	c.msgs = append(c.msgs, m)
	return nil
}

func TestServeDNSIPv6OnlyDoesNotForwardA(t *testing.T) {
	var upstreamHits atomic.Int32
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen for fake upstream: %v", err)
	}
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		upstreamHits.Add(1)
		reply := new(dns.Msg)
		reply.SetReply(req)
		reply.Answer = append(reply.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.50"),
		})
		_ = w.WriteMsg(reply)
	})}
	started := make(chan struct{})
	upstream.NotifyStartedFunc = func() { close(started) }
	go func() { _ = upstream.ActivateAndServe() }()
	<-started
	defer func() { _ = upstream.Shutdown() }()

	s, err := New("127.0.0.1:0", pc.LocalAddr().String(), "v6.example.com:2001:db8::1,v4.example.com:10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	query := func(name string, qtype uint16) *dns.Msg {
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(name), qtype)
		w := &captureWriter{}
		s.ServeDNS(w, req)
		if len(w.msgs) == 0 {
			t.Fatalf("%s %s: no reply", name, dns.TypeToString[qtype])
		}
		return w.msgs[0]
	}

	reply := query("v6.example.com", dns.TypeA)
	if reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 0 {
		t.Errorf("v6 A: rcode=%s answers=%v, want empty NOERROR", dns.RcodeToString[reply.Rcode], reply.Answer)
	}
	if n := upstreamHits.Load(); n != 0 {
		t.Errorf("v6 A query was forwarded upstream %d times", n)
	}

	reply = query("v6.example.com", dns.TypeAAAA)
	if len(reply.Answer) != 1 {
		t.Fatalf("v6 AAAA answers = %v", reply.Answer)
	}
	if aaaa, ok := reply.Answer[0].(*dns.AAAA); !ok || !aaaa.AAAA.Equal(net.ParseIP("2001:db8::1")) {
		t.Errorf("v6 AAAA answer = %v", reply.Answer[0])
	}

	reply = query("v4.example.com", dns.TypeA)
	if len(reply.Answer) != 1 {
		t.Fatalf("v4 A answers = %v", reply.Answer)
	}
	if a, ok := reply.Answer[0].(*dns.A); !ok || !a.A.Equal(net.ParseIP("10.0.0.1")) {
		t.Errorf("v4 A answer = %v", reply.Answer[0])
	}
	if n := upstreamHits.Load(); n != 0 {
		t.Errorf("mapped queries were forwarded upstream %d times", n)
	}

	reply = query("other.example.com", dns.TypeA)
	if len(reply.Answer) != 1 || upstreamHits.Load() != 1 {
		t.Errorf("unmapped A: answers=%v upstreamHits=%d, want forwarded once", reply.Answer, upstreamHits.Load())
	}
}

func TestParseMappingNormalizationAndBracketedIPv6(t *testing.T) {
	records := parseMapping("Example.COM.:192.0.2.1,V6.Example.COM.:[2001:db8::1],bad.example.com:[127.0.0.1]")
	if len(records) != 2 {
		t.Fatalf("got %d records, want 2: %v", len(records), records)
	}
	if got := records["example.com"].A; !reflect.DeepEqual(got, []string{"192.0.2.1"}) {
		t.Errorf("example.com A = %v, want [192.0.2.1]", got)
	}
	if got := records["v6.example.com"].AAAA; !reflect.DeepEqual(got, []string{"2001:db8::1"}) {
		t.Errorf("v6.example.com AAAA = %v, want [2001:db8::1]", got)
	}
	if _, ok := records["bad.example.com"]; ok {
		t.Errorf("bracketed IPv4 address should be rejected")
	}

	// Mixed-case AAAA query matches canonical key and preserves question name casing in reply.
	req := new(dns.Msg)
	req.SetQuestion("V6.EXAMPLE.COM.", dns.TypeAAAA)
	reply := aaaaReply(records, req)
	if reply == nil || len(reply.Answer) != 1 {
		t.Fatalf("mixed-case AAAA reply = %v", reply)
	}
	if reply.Answer[0].Header().Name != "V6.EXAMPLE.COM." {
		t.Errorf("reply name = %q, want %q", reply.Answer[0].Header().Name, "V6.EXAMPLE.COM.")
	}
}

func TestServeDNSMixedCaseAAAAAndA(t *testing.T) {
	var upstreamHits atomic.Int32
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen for fake upstream: %v", err)
	}
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		upstreamHits.Add(1)
		reply := new(dns.Msg)
		reply.SetReply(req)
		_ = w.WriteMsg(reply)
	})}
	started := make(chan struct{})
	upstream.NotifyStartedFunc = func() { close(started) }
	go func() { _ = upstream.ActivateAndServe() }()
	<-started
	defer func() { _ = upstream.Shutdown() }()

	s, err := New("127.0.0.1:0", pc.LocalAddr().String(), "V6.Example.COM.:[2001:db8::1],v4.example.com:10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	query := func(name string, qtype uint16) *dns.Msg {
		req := new(dns.Msg)
		req.SetQuestion(name, qtype)
		w := &captureWriter{}
		s.ServeDNS(w, req)
		if len(w.msgs) == 0 {
			t.Fatalf("%s %s: no reply", name, dns.TypeToString[qtype])
		}
		return w.msgs[0]
	}

	reply := query("V6.EXAMPLE.COM.", dns.TypeAAAA)
	if len(reply.Answer) != 1 || reply.Answer[0].Header().Name != "V6.EXAMPLE.COM." {
		t.Fatalf("mixed-case AAAA reply = %+v", reply.Answer)
	}
	if aaaa, ok := reply.Answer[0].(*dns.AAAA); !ok || !aaaa.AAAA.Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("mixed-case AAAA answer = %v", reply.Answer[0])
	}
	if n := upstreamHits.Load(); n != 0 {
		t.Errorf("mixed-case AAAA was forwarded upstream %d times", n)
	}

	replyV6A := query("V6.EXAMPLE.COM.", dns.TypeA)
	if !replyV6A.Authoritative || replyV6A.Rcode != dns.RcodeSuccess || len(replyV6A.Answer) != 0 {
		t.Fatalf("mixed-case IPv6-only A reply: auth=%v rcode=%s answers=%v", replyV6A.Authoritative, dns.RcodeToString[replyV6A.Rcode], replyV6A.Answer)
	}
	if n := upstreamHits.Load(); n != 0 {
		t.Errorf("mixed-case IPv6-only A was forwarded upstream %d times", n)
	}

	replyA := query("V4.EXAMPLE.COM.", dns.TypeA)
	if len(replyA.Answer) != 1 || replyA.Answer[0].Header().Name != "V4.EXAMPLE.COM." {
		t.Fatalf("mixed-case A reply = %+v", replyA.Answer)
	}
	if a, ok := replyA.Answer[0].(*dns.A); !ok || !a.A.Equal(net.ParseIP("10.0.0.1")) {
		t.Fatalf("mixed-case A answer = %v", replyA.Answer[0])
	}
	if n := upstreamHits.Load(); n != 0 {
		t.Errorf("mixed-case A was forwarded upstream %d times", n)
	}

	replyV4AAAA := query("V4.EXAMPLE.COM.", dns.TypeAAAA)
	if !replyV4AAAA.Authoritative || replyV4AAAA.Rcode != dns.RcodeSuccess || len(replyV4AAAA.Answer) != 0 {
		t.Fatalf("mixed-case IPv4-only AAAA reply: auth=%v rcode=%s answers=%v", replyV4AAAA.Authoritative, dns.RcodeToString[replyV4AAAA.Rcode], replyV4AAAA.Answer)
	}
	if n := upstreamHits.Load(); n != 0 {
		t.Errorf("mixed-case IPv4-only AAAA was forwarded upstream %d times", n)
	}
}
