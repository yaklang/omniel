package agent

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"os"
	"strings"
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

func TestNameFromHost(t *testing.T) {
	long := strings.Repeat("a", 40)
	for host, want := range map[string]string{
		"Sensor-A.example.com":  "sensor_a",
		strings.Repeat("a", 32): strings.Repeat("a", 32),
		long + "-1":             "",
		long + "-2":             "",
	} {
		got := nameFromHost(host)
		if !ValidName(got) || want != "" && got != want {
			t.Errorf("nameFromHost(%q) = %q, want %q", host, got, want)
		}
	}
	if a, b := nameFromHost(long+"-1"), nameFromHost(long+"-2"); a == b {
		t.Errorf("two long host names share the probe name %q", a)
	}
}

func TestValidNameRejectsGlobal(t *testing.T) {
	if ValidName("global") {
		t.Fatal(`ValidName("global") = true, want false`)
	}
	for _, host := range []string{"global", "GLOBAL", "global.example.com"} {
		if got := nameFromHost(host); ValidName(got) {
			t.Errorf("ValidName(nameFromHost(%q)) = true (%q), want false", host, got)
		}
	}
	for _, ok := range []string{"global_1", "my_global"} {
		if !ValidName(ok) {
			t.Errorf("ValidName(%q) = false, want true", ok)
		}
	}
	_, err := New(Config{
		URL:      "https://127.0.0.1:8443",
		Name:     "global",
		Token:    strings.Repeat("t", 16),
		CASHA256: strings.Repeat("0", 64),
		StateDir: t.TempDir(),
	})
	if err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("New(name=global) err = %v, want reserved-name error", err)
	}
}
