package manager

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// A first start interrupted while creating the CA does not block the next.
func TestCAInterruptedCreation(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "ca.pem.tmp")
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	first, _ := loadCA(dir)
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	ca, err := loadCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first != nil && !first.cert.Equal(ca.cert) {
		t.Error("the CA changed between starts")
	}
	b, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if blk, _ := pem.Decode(b); blk == nil || string(blk.Bytes) != string(ca.cert.Raw) {
		t.Error("ca.pem does not hold the CA certificate")
	}
}

// A lone key without its certificate is replaced only before the manager
// has any state; afterwards probes may already trust the missing CA.
func TestCAKeyWithoutCertificate(t *testing.T) {
	ca, err := loadCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(ca.key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "ca-key.pem")
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	write := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(keyPath, keyPEM)
	write(filepath.Join(dir, "state.json"), []byte("{}"))
	if _, err := loadCA(dir); err == nil {
		t.Fatal("replaced the CA of a manager with state")
	}
	if err := os.Remove(filepath.Join(dir, "state.json")); err != nil {
		t.Fatal(err)
	}
	created, err := loadCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	again, err := loadCA(dir)
	if err != nil || !again.cert.Equal(created.cert) {
		t.Fatalf("reload: %v", err)
	}
}
