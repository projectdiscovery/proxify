package certs

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLoadCertsGeneratesCA(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() { cert, pkey = nil, nil })

	if err := LoadCerts(dir); err != nil {
		t.Fatalf("LoadCerts() error = %v", err)
	}
	if cert == nil || pkey == nil {
		t.Fatal("LoadCerts() succeeded but cert/pkey are nil")
	}
	for _, name := range []string{caCertName, caKeyName} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("expected %s to exist: %v", name, err)
		}
	}
}

func TestLoadCertsUnwritableDir(t *testing.T) {
	// generateCertificate must report write failures through its error
	// return instead of terminating the process with gologger.Fatal.
	if runtime.GOOS == "windows" {
		t.Skip("directory permissions are not enforced on windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	t.Cleanup(func() { cert, pkey = nil, nil })

	if err := LoadCerts(dir); err == nil {
		t.Fatal("LoadCerts() error = nil, want a write failure")
	}
}

// writeCA stores a self-signed CA with the given subject in dir and returns its
// certificate file.
func writeCA(t *testing.T, dir string, subject pkix.Name, notAfter time.Time) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return writeSignedCA(t, dir, subject, notAfter, key, key)
}

// writeSignedCA is writeCA for a CA with the given key, signed by signer.
func writeSignedCA(t *testing.T, dir string, subject pkix.Name, notAfter time.Time, key, signer *rsa.PrivateKey) []byte {
	t.Helper()
	t.Cleanup(func() { cert, pkey = nil, nil })
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               subject,
		NotBefore:             notAfter.AddDate(-1, 0, 0),
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	if cert, err = x509.ParseCertificate(raw); err != nil {
		t.Fatal(err)
	}
	pkey = key
	if err := SaveCAToFile(filepath.Join(dir, caCertName)); err != nil {
		t.Fatal(err)
	}
	if err := SaveKeyToFile(filepath.Join(dir, caKeyName)); err != nil {
		t.Fatal(err)
	}
	return readFile(t, dir, caCertName)
}

// proxifySubject is the subject of the CAs that proxify generates.
var proxifySubject = pkix.Name{CommonName: commonName, Organization: []string{organization}}

func readFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestLoadCertsReplacesExpiredCA(t *testing.T) {
	dir := t.TempDir()
	expired := writeCA(t, dir, proxifySubject, time.Now().Add(-time.Hour))

	if err := LoadCerts(dir); err != nil {
		t.Fatalf("LoadCerts() error = %v", err)
	}
	if time.Now().After(cert.NotAfter) {
		t.Fatalf("the CA in use expired on %s", cert.NotAfter)
	}
	fresh := readFile(t, dir, caCertName)
	if bytes.Equal(fresh, expired) {
		t.Fatal("the expired CA is still on disk")
	}

	// The next start uses the CA that was generated, so it is trusted once.
	if err := LoadCerts(dir); err != nil {
		t.Fatalf("second LoadCerts() error = %v", err)
	}
	if !bytes.Equal(readFile(t, dir, caCertName), fresh) {
		t.Fatal("the new CA was replaced again")
	}
}

// When one of the two files cannot be written, the new certificate must not end
// up next to the old key, because nothing would replace that pair later.
func TestLoadCertsFailedReplacement(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	for _, name := range []string{caCertName, caKeyName} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			expired := writeCA(t, dir, proxifySubject, time.Now().Add(-time.Hour))
			file := filepath.Join(dir, name)
			if err := os.Chmod(file, 0o400); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(file, 0o600) })

			if err := LoadCerts(dir); err == nil {
				t.Fatal("LoadCerts() error = nil, want a write failure")
			}
			if !bytes.Equal(readFile(t, dir, caCertName), expired) {
				t.Fatal("the certificate was replaced")
			}

			// The next start replaces both files once they are writable.
			if err := os.Chmod(file, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := LoadCerts(dir); err != nil {
				t.Fatalf("second LoadCerts() error = %v", err)
			}
			if err := readCertNKeyFromDisk(filepath.Join(dir, caCertName), filepath.Join(dir, caKeyName)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A valid certificate next to the key of another one fails every TLS handshake,
// so it has to be reported at the start.
func TestLoadCertsRejectsMismatchedKey(t *testing.T) {
	dir := t.TempDir()
	writeCA(t, dir, proxifySubject, time.Now().Add(time.Hour))
	otherKey := readFile(t, dir, caKeyName)
	want := writeCA(t, dir, proxifySubject, time.Now().Add(time.Hour))
	if err := os.WriteFile(filepath.Join(dir, caKeyName), otherKey, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := LoadCerts(dir); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Fatalf("LoadCerts() error = %v, want a key that does not belong to the certificate", err)
	}
	if !bytes.Equal(readFile(t, dir, caCertName), want) {
		t.Fatal("the certificate was replaced")
	}
}

func TestLoadCertsKeepsOtherCAs(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		dir := t.TempDir()
		want := writeCA(t, dir, pkix.Name{CommonName: "Example Corp CA"}, time.Now().Add(time.Hour))
		if err := LoadCerts(dir); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(readFile(t, dir, caCertName), want) {
			t.Fatal("a valid CA was replaced")
		}
	})
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	expired := []struct {
		name    string
		subject pkix.Name
		signer  *rsa.PrivateKey
	}{
		{"expired", pkix.Name{CommonName: "Example Corp CA"}, key},
		{"expired with the same organization", pkix.Name{CommonName: "Example Corp CA", Organization: []string{organization}}, key},
		{"expired with the same common name", pkix.Name{CommonName: commonName, Organization: []string{"Example Corp"}}, key},
		{"expired and issued by another CA", proxifySubject, issuer},
	}
	for _, tt := range expired {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			want := writeSignedCA(t, dir, tt.subject, time.Now().Add(-time.Hour), key, tt.signer)
			if err := LoadCerts(dir); err == nil || !strings.Contains(err.Error(), "expired") {
				t.Fatalf("LoadCerts() error = %v, want an expired certificate", err)
			}
			if !bytes.Equal(readFile(t, dir, caCertName), want) {
				t.Fatal("the user's own CA was replaced")
			}
		})
	}
	t.Run("malformed key", func(t *testing.T) {
		dir := t.TempDir()
		want := writeCA(t, dir, proxifySubject, time.Now().Add(time.Hour))
		if err := os.WriteFile(filepath.Join(dir, caKeyName), []byte("not a key"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := LoadCerts(dir); err == nil || !strings.Contains(err.Error(), dir) {
			t.Fatalf("LoadCerts() error = %v, want one that names the files", err)
		}
		if !bytes.Equal(readFile(t, dir, caCertName), want) {
			t.Fatal("the certificate was replaced")
		}
	})
}
