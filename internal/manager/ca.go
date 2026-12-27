package manager

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	caValidity     = 20 * 365 * 24 * time.Hour
	probeValidity  = 365 * 24 * time.Hour
	serverValidity = 365 * 24 * time.Hour
	clockSkew      = 5 * time.Minute
)

// authority is the manager's private CA. It signs probe client
// certificates and the probe endpoint's server certificate.
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// loadCA reads the CA from dir, creating it on first start. ca-key.pem holds
// the key and its certificate, so one rename creates both; ca.pem is a copy
// for releases that read the certificate only there.
func loadCA(dir string) (*authority, error) {
	certPath := filepath.Join(dir, "ca.pem")
	ca, err := readOrCreateCA(dir, certPath, filepath.Join(dir, "ca-key.pem"))
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(certPath); errors.Is(err, os.ErrNotExist) {
		if err := writeFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})); err != nil {
			slog.Warn("copying the CA certificate", "err", err)
		}
	}
	return ca, nil
}

func readOrCreateCA(dir, certPath, keyPath string) (*authority, error) {
	certPEM, err1 := os.ReadFile(certPath)
	keyPEM, err2 := os.ReadFile(keyPath)
	if bytes.Contains(keyPEM, []byte("-----BEGIN CERTIFICATE-----")) {
		certPEM, err1 = keyPEM, nil
	}
	if err1 == nil && err2 == nil {
		c, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("CA files: %w", err)
		}
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			return nil, err
		}
		key, ok := c.PrivateKey.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s: want an ECDSA key", keyPath)
		}
		return &authority{leaf, key}, nil
	}
	// An older release interrupted on its first start left a key alone. It
	// had no state yet, so no probe trusts that CA.
	_, err3 := os.Stat(filepath.Join(dir, "state.json"))
	unused := err2 == nil && errors.Is(err3, os.ErrNotExist)
	if !errors.Is(err1, os.ErrNotExist) || !errors.Is(err2, os.ErrNotExist) && !unused {
		return nil, fmt.Errorf("CA files: %w", errors.Join(err1, err2))
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          randSerial(),
		Subject:               pkix.Name{CommonName: "omniel-manager CA"},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writeFile(keyPath, append(keyPEM, certPEM...)); err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return &authority{cert, key}, err
}

// signProbe signs a probe's CSR; the certificate names the probe in its CN.
func (a *authority) signProbe(csrDER []byte, name string) (*x509.Certificate, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("csr: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("csr: %w", err)
	}
	if csr.Subject.CommonName != name {
		return nil, fmt.Errorf("csr names %q, want %q", csr.Subject.CommonName, name)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: name, OrganizationalUnit: []string{"omniel probe"}},
		NotBefore:    now.Add(-clockSkew),
		NotAfter:     now.Add(probeValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, csr.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// serverCert issues a fresh certificate for the probe endpoint. Probes pin
// the CA, so it is reissued on every start with the configured names.
func (a *authority) serverCert(names []string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    now.Add(-clockSkew),
		NotAfter:     now.Add(serverValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	// The CA travels in the chain so a new probe can match its pin.
	return tls.Certificate{Certificate: [][]byte{der, a.cert.Raw}, PrivateKey: key}, nil
}

func (a *authority) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(a.cert)
	return p
}

func randSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}

func serialString(c *x509.Certificate) string { return hex.EncodeToString(c.SerialNumber.Bytes()) }

func writeFile(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
