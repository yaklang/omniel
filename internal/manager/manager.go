// Package manager is omniel-manager: it enrolls probes, tracks their
// heartbeats, keeps their versioned configuration, proxies PCAP retrieval
// to the probe holding the packets and queries every probe's logs through
// ClickHouse Merge tables.
package manager

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/yaklang/omniel/internal/agent"
)

// Config configures the manager. Zero values take the defaults in brackets.
type Config struct {
	StateDir     string        // CA, state.json [/var/lib/omniel-manager]
	EnrollToken  string        // pre-shared enrollment token, at least 16 characters
	TLSNames     []string      // names and IPs probes use to reach the probe endpoint
	AgentListen  string        // probe endpoint address, shown in the enrollment hint
	OfflineAfter time.Duration // a probe without heartbeat for this long is offline [30s]
	ClickHouse   ClickHouseConfig
}

// Manager holds the enrolled probes and their configuration.
type Manager struct {
	cfg   Config
	ca    *authority
	path  string // state.json
	fleet *fleet

	mu         sync.Mutex
	st         *state
	live       map[string]*liveProbe
	tasks      map[string]*task
	indicators []byte
	revision   *string
}

// liveProbe is what the manager knows about a probe since its own start.
type liveProbe struct {
	lastSeen    time.Time
	remoteAddr  string
	hb          *agent.Heartbeat
	alertsUntil *time.Time
	queue       chan *task
}

// New loads or creates the CA and the state in cfg.StateDir.
func New(cfg Config) (*Manager, error) {
	if cfg.StateDir == "" {
		cfg.StateDir = "/var/lib/omniel-manager"
	}
	if cfg.OfflineAfter <= 0 {
		cfg.OfflineAfter = 30 * time.Second
	}
	if len(cfg.EnrollToken) < 16 {
		return nil, errors.New("enroll token must be at least 16 characters")
	}
	if len(cfg.TLSNames) == 0 {
		return nil, errors.New("at least one TLS name is required")
	}
	cfg.ClickHouse.defaults()
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	ca, err := loadCA(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	m := &Manager{cfg: cfg, ca: ca, path: filepath.Join(cfg.StateDir, "state.json"),
		live: map[string]*liveProbe{}, tasks: map[string]*task{}}
	if m.st, err = loadState(m.path); err != nil {
		return nil, err
	}
	m.st.setProbePrefix(cfg.ClickHouse.ProbePrefix)
	if err := m.st.save(m.path); err != nil {
		return nil, err
	}
	m.fleet = newFleet(cfg.ClickHouse)
	return m, nil
}

// CAFingerprint is the value probes put in manager.ca_sha256.
func (m *Manager) CAFingerprint() string { return agent.Fingerprint(m.ca.cert.Raw) }

// Fleet returns the ClickHouse settings of the federated view.
func (m *Manager) Fleet() ClickHouseConfig { return m.cfg.ClickHouse }

// Run keeps the federated tables in step with the probe databases.
func (m *Manager) Run(ctx context.Context) {
	m.fleet.run(ctx)
}

// AgentTLS is the probe endpoint's TLS configuration: server certificate
// from the CA, client certificates verified when presented (enrollment
// comes without one).
func (m *Manager) AgentTLS() (*tls.Config, error) {
	cert, err := m.ca.serverCert(m.cfg.TLSNames)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    m.ca.pool(),
	}, nil
}

// AgentHandler serves the probe endpoint; mount it on the AgentTLS listener.
func (m *Manager) AgentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+agent.PathEnroll, m.handleEnroll)
	mux.HandleFunc("POST "+agent.PathRenew, m.handleRenew)
	mux.HandleFunc("POST "+agent.PathHeartbeat, m.probeOnly(m.handleHeartbeat))
	mux.HandleFunc("GET "+agent.PathIndicators, m.probeOnly(func(w http.ResponseWriter, _ *http.Request, _ string) {
		m.mu.Lock()
		data := m.indicators
		m.mu.Unlock()
		w.Header().Set("Content-Type", "text/csv")
		_, _ = w.Write(data)
	}))
	mux.HandleFunc("GET "+agent.PathConfig, m.probeOnly(m.handleConfig))
	mux.HandleFunc("GET "+agent.PathTasks, m.probeOnly(m.handlePoll))
	mux.HandleFunc("POST "+agent.PathTasks+"/{id}", m.probeOnly(m.handleTaskResult))
	return mux
}

// authProbe verifies the probe's client certificate, retires a replaced
// certificate once the probe presents the new one, and returns the probe name,
// presented certificate serial, and active serial observed in the same lock.
func (m *Manager) authProbe(w http.ResponseWriter, r *http.Request) (name, serial, active string, ok bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return "", "", "", false
	}
	c := r.TLS.VerifiedChains[0][0]
	name, serial = c.Subject.CommonName, serialString(c)
	m.mu.Lock()
	p := m.st.Probes[name]
	ok = p.accepts(serial)
	if ok {
		renewed := len(p.Serials) > 1 && p.Serials[0] == serial
		if renewed || p.EnrollKey != "" {
			prev := *p
			if renewed {
				// The probe holds its renewed certificate: retire the old one.
				p.Serials = p.Serials[:1]
			}
			p.EnrollKey = "" // the probe holds a certificate: enrollment is over
			if err := m.st.save(m.path); err != nil {
				*p = prev
				m.mu.Unlock()
				slog.Error("saving state", "err", err)
				writeError(w, http.StatusInternalServerError, err.Error())
				return "", "", "", false
			}
		}
		active = p.Serials[0]
	}
	m.mu.Unlock()
	if !ok {
		writeError(w, http.StatusForbidden, "certificate revoked or probe deleted on the manager")
		return "", "", "", false
	}
	return name, serial, active, true
}

// probeOnly admits requests whose verified client certificate is the
// current one of an enrolled probe, or the one it replaced until the probe
// first uses the current one.
func (m *Manager) probeOnly(h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name, _, _, ok := m.authProbe(w, r)
		if !ok {
			return
		}
		h(w, r, name)
	}
}

func (m *Manager) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req agent.EnrollRequest
	if !readJSON(w, r, &req) {
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.Token), []byte(m.cfg.EnrollToken)) != 1 {
		name := req.Name
		if !agent.ValidName(name) {
			name = "(invalid)"
		}
		slog.Warn("enrollment with a wrong token", "name", name, "remote", r.RemoteAddr)
		writeError(w, http.StatusUnauthorized, "wrong enrollment token")
		return
	}
	if req.Name == GlobalScope {
		writeError(w, http.StatusBadRequest, `probe name "global" is reserved`)
		return
	}
	if !agent.ValidName(req.Name) {
		writeError(w, http.StatusBadRequest, "invalid probe name")
		return
	}
	cert, err := m.ca.signProbe(req.CSR, req.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := &probeRecord{Name: req.Name, Serials: []string{serialString(cert)}, EnrolledAt: time.Now().UTC(),
		CertExpires: cert.NotAfter, EnrollKey: agent.Fingerprint(cert.RawSubjectPublicKeyInfo)}
	prev, enrolled := m.st.Probes[req.Name]
	if enrolled && prev.EnrollKey != p.EnrollKey {
		writeError(w, http.StatusConflict, "probe "+req.Name+" is already enrolled; delete it on the manager to enroll again")
		return
	}
	if enrolled { // the probe may not have received or stored the previous certificate
		p.Serials = append(p.Serials, prev.Serials[0])
	}
	m.st.Probes[req.Name] = p
	if err := m.st.save(m.path); err != nil {
		if enrolled {
			m.st.Probes[req.Name] = prev
		} else {
			delete(m.st.Probes, req.Name)
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	slog.Info("probe enrolled", "name", req.Name, "remote", r.RemoteAddr)
	writeJSON(w, http.StatusOK, agent.CertResponse{Cert: cert.Raw})
}

func (m *Manager) handleRenew(w http.ResponseWriter, r *http.Request) {
	name, serial, before, ok := m.authProbe(w, r)
	if !ok {
		return
	}
	m.renewAuthenticated(w, r, name, serial, before)
}

func (m *Manager) renewAuthenticated(w http.ResponseWriter, r *http.Request, name, serial, before string) {
	var req agent.RenewRequest
	if !readJSON(w, r, &req) {
		return
	}
	if r.Context().Err() != nil {
		return
	}
	cert, err := m.ca.signProbe(req.CSR, name)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.Context().Err() != nil {
		return
	}
	p := m.st.Probes[name]
	if !p.accepts(serial) { // deleted or replaced while the request was in flight
		writeError(w, http.StatusForbidden, "certificate revoked or probe deleted on the manager")
		return
	}
	if p.Serials[0] != before { // a concurrent renewal already updated the active serial
		writeError(w, http.StatusConflict, "certificate renewal superseded by a concurrent request")
		return
	}
	prev := *p
	p.Serials = []string{serialString(cert), serial}
	p.CertExpires = cert.NotAfter
	if err := m.st.save(m.path); err != nil {
		*p = prev
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	slog.Info("probe certificate renewed", "name", name, "expires", cert.NotAfter)
	writeJSON(w, http.StatusOK, agent.CertResponse{Cert: cert.Raw})
}

func (m *Manager) handleHeartbeat(w http.ResponseWriter, r *http.Request, name string) {
	var hb agent.Heartbeat
	if !readJSON(w, r, &hb) {
		return
	}
	m.mu.Lock()
	if m.st.Probes[name] == nil { // deleted while the request was in flight
		m.mu.Unlock()
		writeError(w, http.StatusForbidden, "probe deleted on the manager")
		return
	}
	lp := m.liveLocked(name)
	if lp.hb == nil || !lp.hb.StartedAt.Equal(hb.StartedAt) {
		// The probe (re)started and has created or migrated its tables.
		m.fleet.refresh()
	}
	// Keep delivery progress out of the admin heartbeat view.
	lp.alertsUntil, hb.AlertsUntil = hb.AlertsUntil, nil
	lp.lastSeen, lp.remoteAddr, lp.hb = time.Now(), r.RemoteAddr, &hb
	version := m.st.effective(name, m.fleet.database(name)).Version
	revision := m.revision
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, agent.HeartbeatResponse{ConfigVersion: version, Indicators: revision})
}

func (m *Manager) handleConfig(w http.ResponseWriter, _ *http.Request, name string) {
	m.mu.Lock()
	mc := m.st.effective(name, m.fleet.database(name))
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, mc)
}

func (m *Manager) liveLocked(name string) *liveProbe {
	lp := m.live[name]
	if lp == nil {
		lp = &liveProbe{queue: make(chan *task, maxProbeTasks)}
		m.live[name] = lp
	}
	return lp
}

func (m *Manager) online(lp *liveProbe) bool {
	return lp != nil && lp.hb != nil && time.Since(lp.lastSeen) < m.cfg.OfflineAfter
}

// ProbeAlertsUntil keeps the last known EVE progress across missed heartbeats.
// After a manager restart, preserve the replay position until the first report.
func (m *Manager) ProbeAlertsUntil() map[string]time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	until := make(map[string]time.Time)
	for name := range m.st.Probes {
		lp := m.live[name]
		if lp == nil || lp.hb == nil {
			until[name] = time.Time{}
		} else if lp.alertsUntil != nil {
			until[name] = *lp.alertsUntil
		}
	}
	return until
}

// PublishIndicators shares an immutable snapshot, never platform credentials.
func (m *Manager) PublishIndicators(data []byte) {
	var revision string
	if data != nil {
		sum := sha256.Sum256(data)
		revision = hex.EncodeToString(sum[:])
	}
	m.mu.Lock()
	m.indicators, m.revision = data, &revision
	m.mu.Unlock()
}
