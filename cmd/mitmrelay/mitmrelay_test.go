package main

import "testing"

func TestHTTPServerURL(t *testing.T) {
	for addr, want := range map[string]string{
		"127.0.0.1:49999": "http://127.0.0.1:49999",
		"10.1.2.3:8080":   "http://10.1.2.3:8080",
		"localhost:8080":  "http://localhost:8080",
		":49999":          "http://127.0.0.1:49999",
		"0.0.0.0:49999":   "http://127.0.0.1:49999",
		"[::]:49999":      "http://127.0.0.1:49999",
		"[::1]:49999":     "http://[::1]:49999",
	} {
		if got, err := httpServerURL(addr); err != nil || got != want {
			t.Errorf("httpServerURL(%q) = %q, %v; want %q", addr, got, err, want)
		}
	}
	if _, err := httpServerURL("49999"); err == nil {
		t.Error("httpServerURL accepted an address without a port")
	}
}
