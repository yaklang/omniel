package manager

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync"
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

// probeDo sends a probe request authenticated by cert.
func probeDo(t *testing.T, m *Manager, cert *x509.Certificate, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", path, bytes.NewReader(b))
	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}
	rec := httptest.NewRecorder()
	m.AgentHandler().ServeHTTP(rec, r)
	return rec
}

func TestRenewalReplacesCertificate(t *testing.T) {
	m, _, _ := startManager(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "p1"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	issued := func(rec *httptest.ResponseRecorder) *x509.Certificate {
		t.Helper()
		var resp agent.CertResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != 200 {
			t.Fatalf("no certificate: %d %s", rec.Code, rec.Body)
		}
		c, err := x509.ParseCertificate(resp.Cert)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	renew := func(c *x509.Certificate) *httptest.ResponseRecorder {
		return probeDo(t, m, c, agent.PathRenew, agent.RenewRequest{CSR: csr})
	}
	beat := func(what string, c *x509.Certificate, want int) {
		t.Helper()
		if rec := probeDo(t, m, c, agent.PathHeartbeat, agent.Heartbeat{}); rec.Code != want {
			t.Fatalf("heartbeat with %s certificate = %d, want %d", what, rec.Code, want)
		}
	}

	first := issued(probeDo(t, m, nil, agent.PathEnroll, agent.EnrollRequest{Token: testToken, Name: "p1", CSR: csr}))
	// A probe that never received the renewed certificate keeps working and
	// renews again.
	lost := issued(renew(first))
	beat("the first", first, 200)
	second := issued(renew(first))
	beat("the first", first, 200)
	beat("a superseded", lost, 403)

	// Using the renewed certificate retires the one it replaced for good.
	beat("the second", second, 200)
	beat("the first", first, 403)
	if rec := renew(first); rec.Code != 403 {
		t.Fatalf("renewal with a replaced certificate = %d", rec.Code)
	}
	beat("the second", second, 200)
	st, err := loadState(m.path)
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Probes["p1"].Serials; len(got) != 1 || got[0] != serialString(second) {
		t.Fatalf("persisted serials %v", got)
	}

	third := issued(renew(second))
	beat("the third", third, 200)
	beat("the second", second, 403)
}

func TestConcurrentRenewalDoesNotDiscardIssuedCertificate(t *testing.T) {
	t.Run("overlapped_read", func(t *testing.T) {
		m, _, _ := startManager(t)
		csr := newCSR(t, "p1")
		body, err := json.Marshal(agent.RenewRequest{CSR: csr})
		if err != nil {
			t.Fatal(err)
		}
		current := issuedCert(t, probeDo(t, m, nil, agent.PathEnroll, agent.EnrollRequest{Token: testToken, Name: "p1", CSR: csr}))
		if rec := probeDo(t, m, current, agent.PathHeartbeat, agent.Heartbeat{}); rec.Code != 200 {
			t.Fatalf("initial heartbeat = %d", rec.Code)
		}
		h := m.AgentHandler()

		for i := range 40 {
			pr, pw := io.Pipe()
			reqA := httptest.NewRequest(http.MethodPost, agent.PathRenew, pr)
			reqA.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{current}}}
			recA := httptest.NewRecorder()
			doneA := make(chan struct{})
			go func() {
				h.ServeHTTP(recA, reqA)
				close(doneA)
			}()
			// Unblocks once request A has entered readJSON.
			if _, err := pw.Write(body[:1]); err != nil {
				t.Fatalf("iter %d: write prefix: %v", i, err)
			}

			recB := probeDo(t, m, current, agent.PathRenew, agent.RenewRequest{CSR: csr})
			if recB.Code != http.StatusOK {
				t.Fatalf("iter %d: second renewal = %d %s", i, recB.Code, recB.Body)
			}
			certB := issuedCert(t, recB)

			if _, err := pw.Write(body[1:]); err != nil {
				t.Fatalf("iter %d: write rest: %v", i, err)
			}
			pw.Close()
			<-doneA

			if recA.Code != http.StatusConflict {
				t.Fatalf("iter %d: overlapped renewal = %d %s, want %d", i, recA.Code, recA.Body, http.StatusConflict)
			}
			if rec := probeDo(t, m, certB, agent.PathHeartbeat, agent.Heartbeat{}); rec.Code != http.StatusOK {
				t.Fatalf("iter %d: heartbeat with issued cert = %d %s, want 200", i, rec.Code, rec.Body)
			}
			current = certB
		}
	})

	t.Run("canceled_request", func(t *testing.T) {
		m, _, _ := startManager(t)
		csr := newCSR(t, "p1")
		body, err := json.Marshal(agent.RenewRequest{CSR: csr})
		if err != nil {
			t.Fatal(err)
		}
		first := issuedCert(t, probeDo(t, m, nil, agent.PathEnroll, agent.EnrollRequest{Token: testToken, Name: "p1", CSR: csr}))
		if rec := probeDo(t, m, first, agent.PathHeartbeat, agent.Heartbeat{}); rec.Code != 200 {
			t.Fatalf("initial heartbeat = %d", rec.Code)
		}

		ctx, cancel := context.WithCancel(context.Background())
		req := httptest.NewRequest(http.MethodPost, agent.PathRenew, bytes.NewReader(body)).WithContext(ctx)
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{first}}}
		cancel()
		rec := httptest.NewRecorder()
		m.AgentHandler().ServeHTTP(rec, req)

		m.mu.Lock()
		got := slices.Clone(m.st.Probes["p1"].Serials)
		m.mu.Unlock()
		if want := []string{serialString(first)}; !slices.Equal(got, want) {
			t.Fatalf("serials after canceled renewal = %v, want %v", got, want)
		}
	})

	t.Run("paused_after_auth", func(t *testing.T) {
		m, _, _ := startManager(t)
		csr := newCSR(t, "p1")
		body, err := json.Marshal(agent.RenewRequest{CSR: csr})
		if err != nil {
			t.Fatal(err)
		}
		current := issuedCert(t, probeDo(t, m, nil, agent.PathEnroll, agent.EnrollRequest{Token: testToken, Name: "p1", CSR: csr}))
		if rec := probeDo(t, m, current, agent.PathHeartbeat, agent.Heartbeat{}); rec.Code != 200 {
			t.Fatalf("initial heartbeat = %d", rec.Code)
		}

		for i := range 40 {
			entered := make(chan struct{})
			release := make(chan struct{})
			reqA := httptest.NewRequest(http.MethodPost, agent.PathRenew, bytes.NewReader(body))
			reqA.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{current}}}
			recA := httptest.NewRecorder()
			doneA := make(chan struct{})
			go func() {
				defer close(doneA)
				name, serial, before, ok := m.authProbe(recA, reqA)
				close(entered)
				if !ok {
					return
				}
				<-release
				m.renewAuthenticated(recA, reqA, name, serial, before)
			}()
			<-entered

			recB := probeDo(t, m, current, agent.PathRenew, agent.RenewRequest{CSR: csr})
			if recB.Code != http.StatusOK {
				close(release)
				<-doneA
				t.Fatalf("iter %d: second renewal = %d %s", i, recB.Code, recB.Body)
			}
			certB := issuedCert(t, recB)

			close(release)
			<-doneA

			if recA.Code != http.StatusConflict {
				t.Fatalf("iter %d: renewal paused after auth = %d %s, want %d", i, recA.Code, recA.Body, http.StatusConflict)
			}
			if rec := probeDo(t, m, certB, agent.PathHeartbeat, agent.Heartbeat{}); rec.Code != http.StatusOK {
				t.Fatalf("iter %d: heartbeat with issued cert = %d %s, want 200", i, rec.Code, rec.Body)
			}
			current = certB
		}
	})

	t.Run("parallel_burst", func(t *testing.T) {
		m, _, _ := startManager(t)
		csr := newCSR(t, "p1")
		body, err := json.Marshal(agent.RenewRequest{CSR: csr})
		if err != nil {
			t.Fatal(err)
		}
		current := issuedCert(t, probeDo(t, m, nil, agent.PathEnroll, agent.EnrollRequest{Token: testToken, Name: "p1", CSR: csr}))
		if rec := probeDo(t, m, current, agent.PathHeartbeat, agent.Heartbeat{}); rec.Code != 200 {
			t.Fatalf("initial heartbeat = %d", rec.Code)
		}
		h := m.AgentHandler()

		for i := range 40 {
			// Gate both requests at readJSON so both are provably in flight together.
			var (
				recs [2]*httptest.ResponseRecorder
				pws  [2]*io.PipeWriter
				wg   sync.WaitGroup
			)
			for j := range 2 {
				pr, pw := io.Pipe()
				pws[j] = pw
				recs[j] = httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, agent.PathRenew, pr)
				req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{current}}}
				wg.Add(1)
				go func(rec *httptest.ResponseRecorder, r *http.Request) {
					defer wg.Done()
					h.ServeHTTP(rec, r)
				}(recs[j], req)
				if _, err := pw.Write(body[:1]); err != nil {
					t.Fatalf("iter %d req %d: write prefix: %v", i, j, err)
				}
			}
			for j := range 2 {
				if _, err := pws[j].Write(body[1:]); err != nil {
					t.Fatalf("iter %d req %d: write rest: %v", i, j, err)
				}
				pws[j].Close()
			}
			wg.Wait()

			var okCerts []*x509.Certificate
			var conflicts int
			for _, rec := range recs {
				switch rec.Code {
				case http.StatusOK:
					okCerts = append(okCerts, issuedCert(t, rec))
				case http.StatusConflict:
					conflicts++
				default:
					t.Fatalf("iter %d: unexpected status %d %s", i, rec.Code, rec.Body)
				}
			}
			if len(okCerts) != 1 || conflicts != 1 {
				t.Fatalf("iter %d: got %d OK and %d Conflict, want 1 and 1", i, len(okCerts), conflicts)
			}
			if rec := probeDo(t, m, okCerts[0], agent.PathHeartbeat, agent.Heartbeat{}); rec.Code != http.StatusOK {
				t.Fatalf("iter %d: heartbeat with issued cert = %d %s, want 200", i, rec.Code, rec.Body)
			}
			current = okCerts[0]
		}
	})
}

func TestFailedRenewalKeepsCertificate(t *testing.T) {
	m, _, _ := startManager(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "p1"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	_, serial := writeDueIdentity(t, m, "p1")
	before := *m.st.Probes["p1"]
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "p1"}}
	var ok bool
	if cert.SerialNumber, ok = new(big.Int).SetString(serial, 16); !ok {
		t.Fatalf("serial %q", serial)
	}

	path := m.path
	m.path = filepath.Join(t.TempDir(), "missing", "state.json")
	for range 2 {
		if rec := probeDo(t, m, cert, agent.PathRenew, agent.RenewRequest{CSR: csr}); rec.Code != 500 {
			t.Fatalf("renewal without a writable state = %d %s", rec.Code, rec.Body)
		}
		if p := m.st.Probes["p1"]; !slices.Equal(p.Serials, before.Serials) || !p.CertExpires.Equal(before.CertExpires) {
			t.Fatalf("failed renewal changed the probe: %+v, want %+v", *p, before)
		}
	}
	m.path = path
	if rec := probeDo(t, m, cert, agent.PathRenew, agent.RenewRequest{CSR: csr}); rec.Code != 200 {
		t.Fatalf("renewal after the state is writable again = %d %s", rec.Code, rec.Body)
	}
}

func TestFailedRetireSaveKeepsStateConsistent(t *testing.T) {
	m, _, _ := startManager(t)
	csr := newCSR(t, "p1")
	first := issuedCert(t, probeDo(t, m, nil, agent.PathEnroll, agent.EnrollRequest{Token: testToken, Name: "p1", CSR: csr}))
	if rec := probeDo(t, m, first, agent.PathHeartbeat, agent.Heartbeat{}); rec.Code != 200 {
		t.Fatalf("initial heartbeat = %d", rec.Code)
	}
	second := issuedCert(t, probeDo(t, m, first, agent.PathRenew, agent.RenewRequest{CSR: csr}))

	path := m.path
	m.path = filepath.Join(t.TempDir(), "missing", "state.json")
	if rec := probeDo(t, m, second, agent.PathHeartbeat, agent.Heartbeat{}); rec.Code != 500 {
		t.Fatalf("heartbeat with unwritable state = %d %s, want 500", rec.Code, rec.Body)
	}
	wantBoth := []string{serialString(second), serialString(first)}
	if got := m.st.Probes["p1"].Serials; !slices.Equal(got, wantBoth) {
		t.Fatalf("in-memory serials after failed save = %v, want %v", got, wantBoth)
	}

	// Once state.json is writable again, the next request retires the old
	// certificate both in memory and on disk.
	m.path = path
	if rec := probeDo(t, m, second, agent.PathHeartbeat, agent.Heartbeat{}); rec.Code != 200 {
		t.Fatalf("heartbeat after state is writable = %d %s", rec.Code, rec.Body)
	}
	st, err := loadState(path)
	if err != nil {
		t.Fatal(err)
	}
	wantCurrent := []string{serialString(second)}
	if got := st.Probes["p1"].Serials; !slices.Equal(got, wantCurrent) {
		t.Fatalf("persisted serials after recovery = %v, want %v", got, wantCurrent)
	}
	restarted, err := New(m.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rec := probeDo(t, restarted, first, agent.PathHeartbeat, agent.Heartbeat{}); rec.Code != 403 {
		t.Fatalf("retired certificate after restart = %d, want 403", rec.Code)
	}
}
