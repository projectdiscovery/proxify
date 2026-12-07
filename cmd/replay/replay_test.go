package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestLoadCACreatesMissingConfigDir(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "fresh", "proxify")

	if err := loadCA(configDir); err != nil {
		t.Fatalf("loadCA: %v", err)
	}
	for _, name := range []string{"cacert.pem", "cakey.pem"} {
		if _, err := os.Stat(filepath.Join(configDir, name)); err != nil {
			t.Fatalf("expected %s to be created: %v", name, err)
		}
	}
}

func TestDialerResolvesThroughDNSListener(t *testing.T) {
	for _, form := range []string{"127.0.0.1:%d", ":%d"} {
		t.Run(form, func(t *testing.T) {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := pc.LocalAddr().(*net.UDPAddr).Port
			_ = pc.Close()
			addr := fmt.Sprintf(form, port)

			server, err := startDNS(addr)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(server.Close)

			// The server starts in the background, and the dialer caches a failed
			// lookup, so wait until it answers before using the dialer.
			resolver, err := localResolver(addr)
			if err != nil {
				t.Fatal(err)
			}
			query := new(dns.Msg).SetQuestion("ready.example.", dns.TypeA)
			deadline := time.Now().Add(3 * time.Second)
			for {
				if _, err := dns.Exchange(query, resolver); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("DNS listener at %s did not start", addr)
				}
				time.Sleep(50 * time.Millisecond)
			}

			dialer, err := newDialer(addr)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(dialer.Close)
			data, err := dialer.GetDNSData("replayed.example")
			if err != nil || !slices.Contains(data.A, "127.0.0.1") {
				t.Fatalf("lookup through the DNS listener at %s: %v %v", addr, data, err)
			}
		})
	}
}
