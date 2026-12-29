package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// reservedName is the manager's global configuration scope, so no probe may
// use it as its name.
const reservedName = "global"

// nameRe keeps probe names usable as ClickHouse database suffixes and URL
// path segments.
var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,31}$`)

// ValidName reports whether name can identify a probe.
func ValidName(name string) bool { return name != reservedName && nameRe.MatchString(name) }

// defaultName derives a probe name from the host name.
func defaultName() string {
	h, _ := os.Hostname()
	return nameFromHost(h)
}

// nameFromHost shortens a name over 32 characters to its start and a hash of
// all of it, so hosts that differ only at the end keep distinct names.
func nameFromHost(h string) string {
	h, _, _ = strings.Cut(strings.ToLower(h), ".")
	b := []byte(h)
	for i, c := range b {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			b[i] = '_'
		}
	}
	name := strings.Trim(string(b), "_")
	if len(name) > 32 {
		sum := sha256.Sum256([]byte(h))
		name = name[:23] + "_" + hex.EncodeToString(sum[:4])
	}
	return name
}

// Fingerprint is the hex SHA-256 of a DER certificate, the form of ca_sha256.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// identity is the probe's key, its signed certificate and the manager CA,
// kept as PEM files in the state directory. key.pem holds the key and its
// certificate, so one rename replaces both; cert.pem is a copy for releases
// that read the certificate only there.
type identity struct {
	dir  string
	key  *ecdsa.PrivateKey
	cert *tls.Certificate
	ca   *x509.Certificate
}

func (id *identity) path(name string) string { return filepath.Join(id.dir, name) }

// load reads whatever exists; a missing file leaves its field nil.
func (id *identity) load() error {
	if b, err := os.ReadFile(id.path("ca.pem")); err == nil {
		if id.ca, err = parsePEMCert(b); err != nil {
			return fmt.Errorf("ca.pem: %w", err)
		}
	}
	keyPEM, err := os.ReadFile(id.path("key.pem"))
	if err != nil {
		return nil
	}
	certPEM := keyPEM
	if !bytes.Contains(keyPEM, []byte("-----BEGIN CERTIFICATE-----")) { // written by an older release
		if certPEM, err = os.ReadFile(id.path("cert.pem")); err != nil {
			return nil
		}
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("probe certificate: %w", err)
	}
	if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
		return err
	}
	id.cert, id.key = &c, c.PrivateKey.(*ecdsa.PrivateKey)
	return nil
}

// newCSR makes a fresh key and a request for name; the key is kept until
// the signed certificate is stored.
func newCSR(name string) (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := requestFor(name, key)
	return key, csr, err
}

// store writes key and certificate atomically.
func (id *identity) store(key *ecdsa.PrivateKey, certDER []byte) error {
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	if c.Leaf, err = x509.ParseCertificate(certDER); err != nil {
		return err
	}
	if err := writeFile(id.path("key.pem"), append(keyPEM, certPEM...)); err != nil {
		return err
	}
	if err := writeFile(id.path("cert.pem"), certPEM); err != nil {
		slog.Warn("copying the probe certificate", "err", err)
	}
	id.cert, id.key = &c, key
	return nil
}

func (id *identity) storeCA(ca *x509.Certificate) error {
	id.ca = ca
	return writeFile(id.path("ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
}

// enrollKeyFile holds the key of an unfinished enrollment. The manager
// answers a repeated request only for the key it already signed.
const enrollKeyFile = "enroll-key.pem"

// enrollCSR is newCSR with a key that outlives failed attempts and restarts.
func (id *identity) enrollCSR(name string) (*ecdsa.PrivateKey, []byte, error) {
	if b, err := os.ReadFile(id.path(enrollKeyFile)); err == nil {
		if key, err := parsePEMKey(b); err == nil {
			csr, err := requestFor(name, key)
			return key, csr, err
		}
	}
	key, csr, err := newCSR(name)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return key, csr, writeFile(id.path(enrollKeyFile), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

func requestFor(name string, key *ecdsa.PrivateKey) ([]byte, error) {
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
}

func writeFile(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func parsePEMCert(b []byte) (*x509.Certificate, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("no PEM certificate")
	}
	return x509.ParseCertificate(blk.Bytes)
}

func parsePEMKey(b []byte) (*ecdsa.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no PEM key")
	}
	return x509.ParseECPrivateKey(blk.Bytes)
}

// verifyPinned accepts a server whose chain contains the CA with the given
// fingerprint and whose leaf that CA signed for host. It records the CA.
func verifyPinned(pin, host string, found **x509.Certificate) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		for _, c := range cs.PeerCertificates {
			if !c.IsCA || !strings.EqualFold(Fingerprint(c.Raw), pin) {
				continue
			}
			roots := x509.NewCertPool()
			roots.AddCert(c)
			if _, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: host}); err != nil {
				return err
			}
			*found = c
			return nil
		}
		return errors.New("manager certificate chain does not contain the CA pinned by manager.ca_sha256")
	}
}
