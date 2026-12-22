package proxify

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer/ja3/impersonate"
	"github.com/projectdiscovery/proxify/pkg/certs"
	"github.com/projectdiscovery/proxify/pkg/logger/elastic"
	"github.com/projectdiscovery/proxify/pkg/logger/kafka"
	"github.com/projectdiscovery/proxify/pkg/types"
	utls "github.com/refraction-networking/utls"
)

func helloRecord(t *testing.T, id utls.ClientHelloID) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()
	conn := utls.UClient(client, &utls.Config{ServerName: "example.com"}, id)
	if err := conn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState(): %v", err)
	}
	msg := conn.HandshakeState.Hello.Raw
	return append([]byte{22, 3, 1, byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

func helloKey(t *testing.T, id utls.ClientHelloID) string {
	t.Helper()
	spec, err := mirrorSpec(helloRecord(t, id))
	if err != nil {
		t.Fatalf("mirrorSpec(): %v", err)
	}
	key, err := fingerprintKey(spec)
	if err != nil {
		t.Fatalf("fingerprintKey(): %v", err)
	}
	return key
}

func TestFingerprintKeyIgnoresShuffledExtensions(t *testing.T) {
	chrome := helloKey(t, utls.HelloChrome_Auto)
	for range 20 {
		if got := helloKey(t, utls.HelloChrome_Auto); got != chrome {
			t.Fatal("two hellos from the same browser got different keys")
		}
	}
	if helloKey(t, utls.HelloFirefox_Auto) == chrome {
		t.Error("hellos from different browsers got the same key")
	}
}

// Safari and older Chrome send the padding extension, whose parsed form holds
// a func that JSON cannot encode.
func TestFingerprintKeyHandlesPadding(t *testing.T) {
	chrome := helloKey(t, utls.HelloChrome_Auto)
	for _, id := range []utls.ClientHelloID{utls.HelloSafari_16_0, utls.HelloIOS_14, utls.HelloChrome_83} {
		if helloKey(t, id) == chrome {
			t.Errorf("%s got the same key as %s", id.Str(), utls.HelloChrome_Auto.Str())
		}
	}
}

// A resumed hello carries the client's session tickets, which change on every
// connection, so they must not split one client across pools.
func TestFingerprintKeyIgnoresResumptionTickets(t *testing.T) {
	keyWith := func(ticket string) string {
		spec, err := mirrorSpec(helloRecord(t, utls.HelloChrome_Auto))
		if err != nil {
			t.Fatal(err)
		}
		spec.Extensions = append(spec.Extensions, &utls.FakePreSharedKeyExtension{
			Identities: []utls.PskIdentity{{Label: []byte(ticket), ObfuscatedTicketAge: uint32(len(ticket))}},
			Binders:    [][]byte{[]byte(ticket)},
		})
		key, err := fingerprintKey(spec)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	if keyWith("first ticket") != keyWith("second, longer ticket") {
		t.Error("two resumed hellos from one client got different keys")
	}
}

// firefoxHello dials conn with a Firefox ClientHello that offers only
// http/1.1, so the test can speak HTTP/1.1 over it.
func firefoxHello(t *testing.T, conn net.Conn, serverName string) *utls.UConn {
	t.Helper()
	spec, err := utls.UTLSIdToSpec(utls.HelloFirefox_Auto)
	if err != nil {
		t.Fatal(err)
	}
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
		}
	}
	uconn := utls.UClient(conn, &utls.Config{ServerName: serverName, InsecureSkipVerify: true}, utls.HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		t.Fatal(err)
	}
	if err := uconn.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	return uconn
}

func get(t *testing.T, conn net.Conn, host string) string {
	t.Helper()
	_, _ = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", host)
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	return string(body)
}

func TestTLSImpersonateMirror(t *testing.T) {
	srv, lastHello := helloRecorder(t)
	// A name rather than an IP, so the hello carries SNI on both legs.
	host := fmt.Sprintf("localhost:%d", srv.Listener.Addr().(*net.TCPAddr).Port)

	direct, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = direct.Close() })
	get(t, firefoxHello(t, direct, "localhost"), host)
	want := lastHello()

	if err := certs.LoadCerts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)
	p, err := NewProxy(&Options{
		ListenAddrHTTP:  addr,
		TLSImpersonate:  "mirror",
		Verbosity:       types.VerbositySilent,
		OutputDirectory: t.TempDir(),
		Elastic:         &elastic.Options{},
		Kafka:           &kafka.Options{},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.Run() }()
	t.Cleanup(p.Stop)
	waitListening(t, addr)

	conn := dialProxy(t, addr)
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v %v", res, err)
	}
	if got := get(t, firefoxHello(t, conn, "localhost"), host); got != "HTTP/1.1" {
		t.Fatalf("mirrored request used %q", got)
	}
	got := lastHello()

	if !slices.Equal(got.CipherSuites, want.CipherSuites) {
		t.Errorf("cipher suites = %v, want %v", got.CipherSuites, want.CipherSuites)
	}
	if !slices.Equal(got.SupportedCurves, want.SupportedCurves) {
		t.Errorf("curves = %v, want %v", got.SupportedCurves, want.SupportedCurves)
	}
	if g, w := slices.Sorted(slices.Values(got.Extensions)), slices.Sorted(slices.Values(want.Extensions)); !slices.Equal(g, w) {
		t.Errorf("extensions = %v, want %v", g, w)
	}

	plain := dialProxy(t, addr)
	_, _ = fmt.Fprintf(plain, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	if res, err := http.ReadResponse(bufio.NewReader(plain), nil); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v %v", res, err)
	}
	get(t, tls.Client(plain, &tls.Config{InsecureSkipVerify: true}), host)
	if slices.Equal(lastHello().CipherSuites, want.CipherSuites) {
		t.Error("a second client was sent upstream with the first client's fingerprint")
	}
}

// goHello returns the ClientHello record Go's own TLS client sends.
func goHello(t *testing.T, cfg *tls.Config) []byte {
	t.Helper()
	c, s := net.Pipe()
	defer func() { _ = c.Close() }()
	defer func() { _ = s.Close() }()
	go func() { _ = tls.Client(c, cfg).Handshake() }()
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(s, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(s, body); err != nil {
		t.Fatal(err)
	}
	return append(hdr, body...)
}

// Go offers the hybrid key share with P-384 and no X25519 share. Mirroring
// that hello has to complete the handshake when the server picks the hybrid
// group, which Go's own server does.
func TestMirrorGoClientHello(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	d := newTestDialer(t, nil)

	spec, err := mirrorSpec(goHello(t, &tls.Config{ServerName: "localhost"}))
	if err != nil {
		t.Fatal(err)
	}
	identity := impersonate.Identity(*spec)
	conn, err := d.DialTLSWithConfigImpersonate(context.Background(), "tcp", srv.Listener.Addr().String(),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}, impersonate.Custom, &identity)
	if err != nil {
		t.Fatalf("dial with a mirrored Go hello: %v", err)
	}
	_ = conn.Close()
}

// Hellos that already pair the hybrid share with X25519 keep their shares.
func TestMirrorSpecKeepsKeyShares(t *testing.T) {
	groups := func(id utls.ClientHelloID) []utls.CurveID {
		spec, err := mirrorSpec(helloRecord(t, id))
		if err != nil {
			t.Fatal(err)
		}
		for _, ext := range spec.Extensions {
			if ks, ok := ext.(*utls.KeyShareExtension); ok {
				var g []utls.CurveID
				for _, s := range ks.KeyShares {
					g = append(g, s.Group)
				}
				return g
			}
		}
		return nil
	}
	if got := groups(utls.HelloChrome_133); len(got) != 3 || got[1] != utls.X25519MLKEM768 || got[2] != utls.X25519 {
		t.Errorf("Chrome 133 key shares = %v", got)
	}
	if got := groups(utls.HelloFirefox_120); len(got) != 2 || got[0] != utls.X25519 {
		t.Errorf("Firefox 120 key shares = %v", got)
	}
}

// A server that only accepts P-384 asks for it with a HelloRetryRequest, and
// the mirrored Go hello still completes the handshake.
func TestMirrorGoClientHelloP384Server(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	d := newTestDialer(t, nil)

	spec, err := mirrorSpec(goHello(t, &tls.Config{ServerName: "localhost"}))
	if err != nil {
		t.Fatal(err)
	}
	identity := impersonate.Identity(*spec)
	conn, err := d.DialTLSWithConfigImpersonate(context.Background(), "tcp", srv.Listener.Addr().String(),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}, impersonate.Custom, &identity)
	if err != nil {
		t.Fatalf("dial with a mirrored Go hello to a P-384 server: %v", err)
	}
	_ = conn.Close()
}

func TestPairHybridShare(t *testing.T) {
	const grease = utls.CurveID(0x0a0a)
	for _, tt := range []struct {
		name   string
		curves []utls.CurveID
		shares []utls.CurveID
		want   []utls.CurveID
	}{
		{"hybrid and P-384", []utls.CurveID{utls.X25519MLKEM768, utls.CurveP384, utls.X25519},
			[]utls.CurveID{utls.X25519MLKEM768, utls.CurveP384},
			[]utls.CurveID{utls.X25519MLKEM768, utls.X25519}},
		{"P-256 ahead of the hybrid", []utls.CurveID{utls.X25519MLKEM768, utls.CurveP256, utls.X25519},
			[]utls.CurveID{utls.CurveP256, utls.X25519MLKEM768},
			[]utls.CurveID{utls.X25519, utls.X25519MLKEM768}},
		{"legacy hybrid with GREASE", []utls.CurveID{utls.X25519Kyber768Draft00, utls.CurveP256, utls.X25519},
			[]utls.CurveID{grease, utls.X25519Kyber768Draft00, utls.CurveP256},
			[]utls.CurveID{grease, utls.X25519Kyber768Draft00, utls.X25519}},
		{"hybrid alone", []utls.CurveID{utls.X25519MLKEM768, utls.X25519},
			[]utls.CurveID{utls.X25519MLKEM768},
			[]utls.CurveID{utls.X25519MLKEM768, utls.X25519}},
		{"already paired", []utls.CurveID{utls.X25519MLKEM768, utls.X25519, utls.CurveP256},
			[]utls.CurveID{utls.X25519MLKEM768, utls.X25519, utls.CurveP256},
			[]utls.CurveID{utls.X25519MLKEM768, utls.X25519, utls.CurveP256}},
		{"X25519 not offered", []utls.CurveID{utls.X25519MLKEM768, utls.CurveP384},
			[]utls.CurveID{utls.X25519MLKEM768, utls.CurveP384},
			[]utls.CurveID{utls.X25519MLKEM768, utls.CurveP384}},
		{"no hybrid", []utls.CurveID{utls.CurveP256, utls.X25519},
			[]utls.CurveID{utls.CurveP256},
			[]utls.CurveID{utls.CurveP256}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ks := &utls.KeyShareExtension{}
			for _, g := range tt.shares {
				ks.KeyShares = append(ks.KeyShares, utls.KeyShare{Group: g})
			}
			spec := &utls.ClientHelloSpec{Extensions: []utls.TLSExtension{&utls.SupportedCurvesExtension{Curves: tt.curves}, ks}}
			pairHybridShare(spec)
			var got []utls.CurveID
			for _, s := range ks.KeyShares {
				got = append(got, s.Group)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("key shares = %v, want %v", got, tt.want)
			}
		})
	}
}
