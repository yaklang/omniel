package manager

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/agent"
)

// writeDueIdentity gives probe name a state directory whose certificate has
// passed two thirds of its life and enrolls it on m.
func writeDueIdentity(t *testing.T, m *Manager, name string) (dir, serial string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: randSerial(), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-3 * time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, m.ca.cert, &key.PublicKey, m.ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	for file, blk := range map[string]*pem.Block{
		"ca.pem":   {Type: "CERTIFICATE", Bytes: m.ca.cert.Raw},
		"cert.pem": {Type: "CERTIFICATE", Bytes: der},
		"key.pem":  {Type: "EC PRIVATE KEY", Bytes: keyDER},
	} {
		if err := writeFile(filepath.Join(dir, file), pem.EncodeToMemory(blk)); err != nil {
			t.Fatal(err)
		}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	serial = serialString(cert)
	m.mu.Lock()
	m.st.Probes[name] = &probeRecord{Name: name, Serials: []string{serial}, EnrolledAt: now, CertExpires: cert.NotAfter}
	m.mu.Unlock()
	return dir, serial
}

func TestAgentUsesRenewedCertificate(t *testing.T) {
	m, err := New(Config{StateDir: t.TempDir(), EnrollToken: testToken, TLSNames: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	tc, err := m.AgentTLS()
	if err != nil {
		t.Fatal(err)
	}
	dir, old := writeDueIdentity(t, m, "p1")
	var last atomic.Value // serial of the latest heartbeat
	last.Store("")
	h := m.AgentHandler()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == agent.PathHeartbeat {
			last.Store(serialString(r.TLS.PeerCertificates[0]))
		}
		h.ServeHTTP(w, r)
	}))
	srv.TLS, srv.EnableHTTP2 = tc, true
	srv.StartTLS()
	t.Cleanup(srv.Close)

	ag, err := agent.New(agent.Config{URL: srv.URL, Name: "p1", StateDir: dir, Heartbeat: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	// Open the connection with the old certificate, as a long-running probe has.
	if _, err := ag.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { ag.Run(ctx, &fakeNode{}); close(done) }()
	defer func() { cancel(); <-done }()

	eventually(t, "a heartbeat with the renewed certificate", func() bool {
		m.mu.Lock()
		current := m.st.Probes["p1"].Serials[0]
		m.mu.Unlock()
		return current != old && last.Load() == current
	})
}
