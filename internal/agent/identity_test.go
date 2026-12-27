package agent

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"os"
	"testing"
	"time"
)

func issue(t *testing.T, name string) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, _, err := newCSR(name)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{Subject: pkix.Name{CommonName: name}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, der
}

// Whichever file cannot be replaced, the state directory keeps a key and
// certificate that belong together.
func TestIdentityInterruptedStore(t *testing.T) {
	for file, want := range map[string]string{"key.pem": "old", "cert.pem": "new"} {
		t.Run(file, func(t *testing.T) {
			id := identity{dir: t.TempDir()}
			key, der := issue(t, "old")
			if err := id.store(key, der); err != nil {
				t.Fatal(err)
			}
			// A directory in place of the temporary file fails the write.
			if err := os.Mkdir(id.path(file+".tmp"), 0o700); err != nil {
				t.Fatal(err)
			}
			key, der = issue(t, "new")
			err := id.store(key, der)
			if (err == nil) != (want == "new") {
				t.Errorf("store = %v", err)
			}
			again := identity{dir: id.dir}
			if err := again.load(); err != nil {
				t.Fatal(err)
			}
			if again.cert == nil || again.cert.Leaf.Subject.CommonName != want || id.cert.Leaf.Subject.CommonName != want {
				t.Fatalf("want the %s certificate on disk and in use", want)
			}
		})
	}
}
