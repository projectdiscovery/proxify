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

// writeCA stores a CA named name in dir and returns its certificate file.
func writeCA(t *testing.T, dir, name string, notAfter time.Time) []byte {
	t.Helper()
	t.Cleanup(func() { cert, pkey = nil, nil })
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             notAfter.AddDate(-1, 0, 0),
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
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
	expired := writeCA(t, dir, commonName, time.Now().Add(-time.Hour))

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

func TestLoadCertsKeepsOtherCAs(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		dir := t.TempDir()
		want := writeCA(t, dir, "Example Corp CA", time.Now().Add(time.Hour))
		if err := LoadCerts(dir); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(readFile(t, dir, caCertName), want) {
			t.Fatal("a valid CA was replaced")
		}
	})
	t.Run("expired", func(t *testing.T) {
		dir := t.TempDir()
		want := writeCA(t, dir, "Example Corp CA", time.Now().Add(-time.Hour))
		if err := LoadCerts(dir); err == nil || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("LoadCerts() error = %v, want an expired certificate", err)
		}
		if !bytes.Equal(readFile(t, dir, caCertName), want) {
			t.Fatal("the user's own CA was replaced")
		}
	})
	t.Run("malformed key", func(t *testing.T) {
		dir := t.TempDir()
		want := writeCA(t, dir, commonName, time.Now().Add(time.Hour))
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
