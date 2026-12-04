package proxify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeClientCert creates a CA and a client certificate it signs, writes the
// client pair as PEM files and returns their paths with the CA pool.
func writeClientCert(t *testing.T) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(ca)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "proxify client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "client.pem"), filepath.Join(dir, "client-key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, pool
}

func TestRoundTripperPresentsClientCertificate(t *testing.T) {
	certPath, keyPath, pool := writeClientCert(t)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.TLS.PeerCertificates[0].Subject.CommonName)
	}))
	upstream.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	upstream.StartTLS()
	defer upstream.Close()

	for _, tt := range []struct {
		name    string
		options Options
		wantErr bool
	}{
		{"without certificate", Options{}, true},
		{"with certificate", Options{ClientCert: certPath, ClientKey: keyPath}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := &Proxy{options: &tt.options, Dialer: newTestDialer(t, nil)}
			rt, err := p.getRoundTripper()
			if err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
			resp, err := rt.RoundTrip(req)
			if tt.wantErr {
				if err == nil {
					_ = resp.Body.Close()
					t.Fatal("server requiring mTLS accepted a client without a certificate")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(body) != "proxify client" {
				t.Fatalf("server saw client %q", body)
			}
		})
	}
}

func TestRoundTripperRejectsUnreadableClientCertificate(t *testing.T) {
	p := &Proxy{options: &Options{ClientCert: "missing.pem", ClientKey: "missing-key.pem"}}
	if _, err := p.getRoundTripper(); err == nil {
		t.Fatal("missing client certificate files were accepted")
	}
}

// An impersonated connection is dialed separately from the default transport
// path, so it has to carry the client certificate as well.
func TestImpersonatedRoundTripperPresentsClientCertificate(t *testing.T) {
	certPath, keyPath, pool := writeClientCert(t)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.TLS.PeerCertificates[0].Subject.CommonName)
	}))
	upstream.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	upstream.StartTLS()
	defer upstream.Close()

	p := &Proxy{
		options: &Options{ClientCert: certPath, ClientKey: keyPath, TLSImpersonate: "chrome"},
		Dialer:  newTestDialer(t, nil),
	}
	rt, err := p.getRoundTripper()
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "proxify client" {
		t.Fatalf("server saw client %q", body)
	}
}
