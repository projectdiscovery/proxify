package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	for _, form := range []string{"127.0.0.1:%d", ":%d", "0.0.0.0:%d", "[::]:%d"} {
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
			// System DNS answers this name, so only the listener's answer proves
			// it is not bypassed; AAAA catches the other rotated resolver.
			data, err = dialer.GetDNSData("example.com")
			if err != nil || !slices.Equal(data.A, []string{"127.0.0.1"}) || len(data.AAAA) != 0 {
				t.Fatalf("public name bypassed the DNS listener at %s: %v %v", addr, data, err)
			}
		})
	}
}

func TestDialerIgnoresHostsFile(t *testing.T) {
	dialer, err := newDialer("127.0.0.1:10000")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dialer.Close)
	if _, err := dialer.GetDNSDataFromCache("localhost"); err == nil {
		t.Fatal("hosts file entry still shadows the replay DNS server")
	}
}

func TestLocalResolver(t *testing.T) {
	tests := map[string]string{
		"127.0.0.1:5353": "127.0.0.1:5353",
		"10.1.2.3:5353":  "10.1.2.3:5353",
		":5353":          "127.0.0.1:5353",
		"0.0.0.0:5353":   "127.0.0.1:5353",
		"[::]:5353":      "127.0.0.1:5353",
		"[::1]:5353":     "[::1]:5353",
	}
	for in, want := range tests {
		t.Run(in, func(t *testing.T) {
			got, err := localResolver(in)
			if err != nil || got != want {
				t.Fatalf("localResolver(%q) = %q, %v; want %q", in, got, err, want)
			}
		})
	}
	if _, err := localResolver("5353"); err == nil {
		t.Fatal("expected an error for an address without a port separator")
	}
}

type trackingBody struct {
	io.Reader
	read   atomic.Int64
	closed atomic.Bool
}

func (b *trackingBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.read.Add(int64(n))
	return n, err
}

func (b *trackingBody) Close() error {
	b.closed.Store(true)
	return nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestVisitDrainsAndClosesResponseBody(t *testing.T) {
	prevClient := httpclient
	prevResponses := responses
	t.Cleanup(func() {
		httpclient = prevClient
		responses = prevResponses
	})

	body := &trackingBody{Reader: strings.NewReader("replay response payload")}
	httpclient = &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Body:       body,
				Header:     make(http.Header),
			}, nil
		}),
	}
	responses = make(map[string]*http.Response)

	capturePath := filepath.Join(t.TempDir(), "example.com-1.txt")
	capture := "GET / HTTP/1.1\r\nHost: example.com\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	if err := os.WriteFile(capturePath, []byte(capture), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(capturePath)
	if err != nil {
		t.Fatal(err)
	}

	if err := visit()(capturePath, info, nil); err != nil {
		t.Fatalf("visit: %v", err)
	}
	if got := body.read.Load(); got != int64(len("replay response payload")) {
		t.Fatalf("expected response body to be drained (%d bytes), read %d", len("replay response payload"), got)
	}
	if !body.closed.Load() {
		t.Fatal("expected response body to be closed")
	}
}

func TestVisitDeletesResponseOnRoundTripError(t *testing.T) {
	prevClient := httpclient
	prevResponses := responses
	t.Cleanup(func() {
		httpclient = prevClient
		responses = prevResponses
	})

	httpclient = &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return nil, errors.New("upstream unreachable")
		}),
	}
	responses = make(map[string]*http.Response)

	capturePath := filepath.Join(t.TempDir(), "example.com-err.txt")
	capture := "GET / HTTP/1.1\r\nHost: example.com\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	if err := os.WriteFile(capturePath, []byte(capture), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(capturePath)
	if err != nil {
		t.Fatal(err)
	}

	if err := visit()(capturePath, info, nil); err == nil {
		t.Fatal("expected RoundTrip error")
	}
	if len(responses) != 0 {
		t.Fatalf("expected failed replay response to be evicted, got %d entries", len(responses))
	}
}

func TestServeStoredResponse(t *testing.T) {
	prevResponses := responses
	t.Cleanup(func() { responses = prevResponses })
	responses = make(map[string]*http.Response)

	// Missing header or unknown key must return 404 instead of panicking.
	rec := httptest.NewRecorder()
	serveStoredResponse(rec, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing key: got status %d, want 404", rec.Code)
	}

	body := &trackingBody{Reader: strings.NewReader("stored body")}
	responsesMu.Lock()
	responses["req-1"] = &http.Response{
		StatusCode: http.StatusCreated,
		Header:     http.Header{"X-Replay": {"yes"}},
		Body:       body,
	}
	responsesMu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header.Set("proxify", "req-1")
	rec = httptest.NewRecorder()
	serveStoredResponse(rec, req)
	if rec.Code != http.StatusCreated || rec.Header().Get("X-Replay") != "yes" || rec.Body.String() != "stored body" {
		t.Fatalf("first lookup: code=%d header=%q body=%q", rec.Code, rec.Header().Get("X-Replay"), rec.Body.String())
	}
	if !body.closed.Load() {
		t.Fatal("expected stored response body to be closed after serving")
	}

	// Second lookup for the same key must return 404 instead of panicking.
	rec = httptest.NewRecorder()
	serveStoredResponse(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("duplicate lookup: got status %d, want 404", rec.Code)
	}
}

func TestReplayResponsesConcurrentRace(t *testing.T) {
	prevClient := httpclient
	prevResponses := responses
	t.Cleanup(func() {
		httpclient = prevClient
		responses = prevResponses
	})

	responses = make(map[string]*http.Response)
	httpclient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			serveStoredResponse(rec, r)
			return rec.Result(), nil
		}),
	}

	dir := t.TempDir()
	capture := "GET / HTTP/1.1\r\nHost: example.com\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		path := filepath.Join(dir, fmt.Sprintf("req-%d.txt", i))
		if err := os.WriteFile(path, []byte(capture), 0o644); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func(p string, fi os.FileInfo) {
			defer wg.Done()
			if err := visit()(p, fi, nil); err != nil {
				t.Errorf("visit(%s): %v", p, err)
			}
		}(path, info)
	}
	wg.Wait()
}
