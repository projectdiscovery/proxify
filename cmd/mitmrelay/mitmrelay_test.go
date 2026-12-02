package main

import (
	"net"
	"reflect"
	"testing"

	"github.com/miekg/dns"
)

func TestParseDNSMapping(t *testing.T) {
	records := parseDNSMapping(" www.example.com:192.168.1.1 , v6.example.com:2001:db8::1,bad,x:notip,,multi.example.com:10.0.0.1,multi.example.com:10.0.0.2")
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

func TestARecordsExcludesIPv6(t *testing.T) {
	records := parseDNSMapping("v4.example.com:10.0.0.1,dual.example.com:10.0.0.2,dual.example.com:2001:db8::2,v6.example.com:2001:db8::1")
	aOnly := aRecords(records)
	if len(aOnly) != 2 {
		t.Fatalf("got %d records, want 2: %v", len(aOnly), aOnly)
	}
	if _, ok := aOnly["v6.example.com"]; ok {
		t.Errorf("ipv6-only domain should not be in the A table")
	}
	dual := aOnly["dual.example.com"]
	if !reflect.DeepEqual(dual.A, []string{"10.0.0.2"}) || len(dual.AAAA) != 0 {
		t.Errorf("dual record = %+v", dual)
	}
}

func TestAAAAReply(t *testing.T) {
	records := parseDNSMapping("v4.example.com:10.0.0.1,dual.example.com:10.0.0.2,dual.example.com:2001:db8::2,v6.example.com:2001:db8::1")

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
