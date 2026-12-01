package main

import (
	"reflect"
	"testing"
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
