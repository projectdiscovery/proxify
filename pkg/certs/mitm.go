package certs

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/martian/v3/mitm"
	fileutil "github.com/projectdiscovery/utils/file"
)

var (
	cert *x509.Certificate
	pkey *rsa.PrivateKey
)

var errExpired = errors.New("certificate has expired")

const (
	caKeyName     = "cakey.pem"
	caCertName    = "cacert.pem"
	commonName    = "Proxify CA"
	bits          = 2048
	organization  = "Proxify CA"
	country       = "US"
	province      = "CA"
	locality      = "San Francisco"
	streetAddress = "548 Market St"
	postalCode    = "94104"
)

// GetMitMConfig returns mitm config for martian
func GetMitMConfig() *mitm.Config {
	cfg, err := mitm.NewConfig(cert, pkey)
	if err != nil {
		gologger.Fatal().Msgf("failed to create mitm config")
	}
	return cfg
}

func SaveCAToFile(filename string) error {
	buffer, err := GetRawCA()
	if err != nil {
		return err
	}
	return os.WriteFile(filename, buffer.Bytes(), 0600)
}

func GetRawCA() (*bytes.Buffer, error) {
	buffer := &bytes.Buffer{}
	err := pem.Encode(buffer, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err != nil {
		return nil, err
	}
	return buffer, nil
}

func SaveKeyToFile(filename string) error {
	buffer := &bytes.Buffer{}
	err := pem.Encode(buffer, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(pkey)})
	if err != nil {
		return err
	}
	return os.WriteFile(filename, buffer.Bytes(), 0600)
}

// generateCertificate creates new certificate
func generateCertificate(certFile, keyFile string) error {
	var err error
	cert, pkey, err = mitm.NewAuthority(commonName, organization, time.Duration(24*365)*time.Hour)
	if err != nil {
		return fmt.Errorf("failed to generate CA Certificate: %w", err)
	}
	// The key is written first: if one of the two files is not writable, an
	// expired certificate stays, and the next start tries to replace both again.
	if err := SaveKeyToFile(keyFile); err != nil {
		return fmt.Errorf("failed to write private key to file: %w", err)
	}
	if err = SaveCAToFile(certFile); err != nil {
		return fmt.Errorf("failed to save certFile to disk: %w", err)
	}
	return nil
}

// isGeneratedCA reports whether proxify generated the CA itself. A CA that only
// shares its name, or that another CA issued, belongs to the user.
func isGeneratedCA(ca *x509.Certificate) bool {
	return ca.Subject.CommonName == commonName &&
		slices.Contains(ca.Subject.Organization, organization) &&
		ca.CheckSignatureFrom(ca) == nil
}

func readCertNKeyFromDisk(certFile, keyFile string) error {
	block, err := readPemFromDisk(certFile)
	if err != nil {
		return err
	}
	cert, err = x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	if time.Now().After(cert.NotAfter) {
		return errExpired
	}
	block, err = readPemFromDisk(keyFile)
	if err != nil {
		return err
	}
	pkey, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return err
	}
	if !pkey.PublicKey.Equal(cert.PublicKey) {
		return errors.New("the private key does not belong to the certificate")
	}
	return nil
}

func readPemFromDisk(filename string) (*pem.Block, error) {
	Bin, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(Bin)
	if block == nil {
		return nil, fmt.Errorf("failed to decode pem block got nil")
	}
	return block, nil
}

func LoadCerts(dir string) error {
	certFile := filepath.Join(dir, caCertName)
	keyFile := filepath.Join(dir, caKeyName)

	if !fileutil.FileExists(certFile) || !fileutil.FileExists(keyFile) {
		return generateCertificate(certFile, keyFile)
	}
	err := readCertNKeyFromDisk(certFile, keyFile)
	// Only a CA that proxify generated itself is replaced, never the user's own.
	if errors.Is(err, errExpired) && isGeneratedCA(cert) {
		// Info, because warnings are only shown with -v
		gologger.Info().Msgf("The CA certificate in %s expired on %s, generating a new one. It must be reinstalled wherever the old one was trusted.\n", certFile, cert.NotAfter.Format(time.DateOnly))
		return generateCertificate(certFile, keyFile)
	}
	if err != nil {
		return fmt.Errorf("could not load the CA from %s and %s: %w\nNote: remove both files to generate a new CA, which must then be reinstalled", certFile, keyFile, err)
	}
	if cert == nil || pkey == nil {
		return errors.New("something went wrong, cannot start proxify")
	}
	return nil
}
