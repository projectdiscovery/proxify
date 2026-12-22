package proxify

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"slices"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/projectdiscovery/fastdialer/fastdialer/ja3/impersonate"
	"github.com/projectdiscovery/martian/v3"
	"github.com/projectdiscovery/utils/errkit"
	utls "github.com/refraction-networking/utls"
)

// maxMirrorTransports bounds the upstream transports kept for distinct client
// fingerprints; the least recently used one is closed past it.
const maxMirrorTransports = 64

type mirrorDialer func(ctx context.Context, network, addr string, config *tls.Config, identity *impersonate.Identity) (net.Conn, error)

// mirrorRoundTripper sends each HTTPS request upstream with the ClientHello
// its client sent to the proxy. Transports are kept per fingerprint, so a
// connection dialed with one client's fingerprint never carries another's
// requests.
type mirrorRoundTripper struct {
	base       *http.Transport
	fallback   http.RoundTripper
	dial       mirrorDialer
	transports *lru.Cache[string, *http.Transport]
}

func newMirrorRoundTripper(base *http.Transport, fallback http.RoundTripper, dial mirrorDialer) (*mirrorRoundTripper, error) {
	transports, err := lru.NewWithEvict(maxMirrorTransports, func(_ string, t *http.Transport) {
		t.CloseIdleConnections()
	})
	if err != nil {
		return nil, err
	}
	return &mirrorRoundTripper{base: base, fallback: fallback, dial: dial, transports: transports}, nil
}

func (m *mirrorRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	hello := clientHello(req)
	if hello == nil || req.URL.Scheme != "https" {
		return m.fallback.RoundTrip(req)
	}
	spec, err := mirrorSpec(hello)
	if err != nil {
		// Sending the proxy's own fingerprint instead would defeat the option.
		return nil, errkit.Wrap(err, "could not mirror the client's TLS fingerprint")
	}
	key, err := fingerprintKey(spec)
	if err != nil {
		return nil, err
	}
	t, ok := m.transports.Get(key)
	if !ok {
		t = m.transportFor(spec)
		if prev, loaded, _ := m.transports.PeekOrAdd(key, t); loaded {
			t = prev
		}
	}
	return t.RoundTrip(req)
}

func (m *mirrorRoundTripper) transportFor(spec *utls.ClientHelloSpec) *http.Transport {
	identity := impersonate.Identity(*spec)
	t := m.base.Clone()
	tlsConfig := t.TLSClientConfig
	t.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return m.dial(ctx, network, addr, tlsConfig, &identity)
	}
	return t
}

func clientHello(req *http.Request) []byte {
	ctx := martian.NewContext(req)
	if ctx == nil || ctx.Session() == nil {
		return nil
	}
	return ctx.Session().ClientHello()
}

// mirrorSpec parses a ClientHello record into a spec to dial with. Values the
// client drew at random for its own connection are dropped, so utls draws
// fresh ones on every dial.
func mirrorSpec(hello []byte) (*utls.ClientHelloSpec, error) {
	spec, err := (&utls.Fingerprinter{AllowBluntMimicry: true}).RawClientHello(hello)
	if err != nil {
		return nil, err
	}
	for _, ext := range spec.Extensions {
		if ech, ok := ext.(*utls.GREASEEncryptedClientHelloExtension); ok {
			ech.EncapsulatedKey = nil
		}
	}
	return spec, nil
}

// fingerprintKey identifies a ClientHello by what it offers, ignoring the
// extension order, which some browsers shuffle on every connection.
func fingerprintKey(spec *utls.ClientHelloSpec) (string, error) {
	exts := make([]string, 0, len(spec.Extensions))
	for _, ext := range spec.Extensions {
		var v any = ext
		switch e := ext.(type) {
		case *utls.GREASEEncryptedClientHelloExtension:
			// The GREASE payload length is drawn per connection too.
			v = e.CandidateCipherSuites
		case *utls.UtlsPaddingExtension, *utls.FakePreSharedKeyExtension:
			// The padding holds a func, which JSON cannot encode, and its
			// length follows the hello's; a resumed hello's tickets differ
			// on every connection. Their presence is what identifies them.
			v = nil
		}
		b, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		exts = append(exts, fmt.Sprintf("%T%s", ext, b))
	}
	slices.Sort(exts)
	b, err := json.Marshal(struct {
		Ciphers     []uint16
		Compression []uint8
		Extensions  []string
	}{spec.CipherSuites, spec.CompressionMethods, exts})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return string(sum[:]), nil
}
