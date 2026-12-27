package manager

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/yaklang/omniel/internal/agent"
)

// A probe that did not receive or store its first certificate enrolls again,
// also after a restart, until it has used one.
func TestEnrollmentResumes(t *testing.T) {
	m, err := New(Config{StateDir: t.TempDir(), EnrollToken: testToken, TLSNames: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	var lose atomic.Bool // the enrollment response
	h := m.AgentHandler()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == agent.PathEnroll && lose.Load() {
			h.ServeHTTP(httptest.NewRecorder(), r)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		h.ServeHTTP(w, r)
	}))
	if srv.TLS, err = m.AgentTLS(); err != nil {
		t.Fatal(err)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	for _, restart := range []bool{false, true} {
		for _, failure := range []string{"response", "ca.pem", "cert.pem", "key.pem"} {
			name := "p_" + strings.ReplaceAll(failure, ".", "_")
			if restart {
				name += "_restart"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				open := func(dir string) *agent.Agent {
					t.Helper()
					ag, err := agent.New(agent.Config{URL: srv.URL, Name: name, Token: testToken, CASHA256: m.CAFingerprint(), StateDir: dir})
					if err != nil {
						t.Fatal(err)
					}
					return ag
				}
				blocker := filepath.Join(dir, failure+".tmp") // a directory here fails the write
				if failure == "response" {
					lose.Store(true)
				} else if err := os.Mkdir(blocker, 0o700); err != nil {
					t.Fatal(err)
				}
				ag := open(dir)
				for range 2 {
					if _, err := ag.Bootstrap(context.Background()); err == nil {
						t.Fatal("enrolled")
					}
				}
				if failure == "response" {
					lose.Store(false)
				} else if err := os.Remove(blocker); err != nil {
					t.Fatal(err)
				}

				// The name stays taken for a probe with another key.
				if _, err := open(t.TempDir()).Bootstrap(context.Background()); err == nil || !strings.Contains(err.Error(), "already enrolled") {
					t.Fatalf("enrollment with another key: %v", err)
				}
				if restart {
					ag = open(dir)
				}
				if _, err := ag.Bootstrap(context.Background()); err != nil {
					t.Fatal(err)
				}
				if _, err := open(dir).Bootstrap(context.Background()); err != nil {
					t.Fatalf("restart after enrollment: %v", err)
				}
			})
		}
	}
}

// The first use of a certificate ends the enrollment, also for its own key.
func TestEnrollmentEndsWithFirstUse(t *testing.T) {
	m, _, _ := startManager(t)
	csr := newCSR(t, "p1")
	enroll := func(want int) *httptest.ResponseRecorder {
		t.Helper()
		rec := probeDo(t, m, nil, agent.PathEnroll, agent.EnrollRequest{Token: testToken, Name: "p1", CSR: csr})
		if rec.Code != want {
			t.Fatalf("enroll = %d %s, want %d", rec.Code, rec.Body, want)
		}
		return rec
	}
	first := issuedCert(t, enroll(200))

	// A failed save leaves the first certificate in place.
	path := m.path
	m.path = filepath.Join(t.TempDir(), "missing", "state.json")
	enroll(500)
	m.path = path
	if got := m.st.Probes["p1"].Serials; len(got) != 1 || got[0] != serialString(first) {
		t.Fatalf("serials after a failed save: %v", got)
	}

	// Requests can overlap, so the certificate before the last also works.
	enroll(200)
	if rec := probeDo(t, m, first, agent.PathHeartbeat, agent.Heartbeat{}); rec.Code != 200 {
		t.Fatalf("heartbeat = %d", rec.Code)
	}
	enroll(409)
	st, err := loadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Probes["p1"].EnrollKey != "" {
		t.Error("the finished enrollment is still open in state.json")
	}
}

func newCSR(t *testing.T, name string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

func issuedCert(t *testing.T, rec *httptest.ResponseRecorder) *x509.Certificate {
	t.Helper()
	var resp agent.CertResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(resp.Cert)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
