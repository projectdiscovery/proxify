package proxify

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"testing"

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
