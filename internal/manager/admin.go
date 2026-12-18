package manager

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/yaklang/omniel/internal/agent"
)

// ProbeView is a probe as the admin API shows it.
type ProbeView struct {
	Name           string               `json:"name"`
	Status         string               `json:"status"` // online, offline, never (no heartbeat since the manager started)
	EnrolledAt     time.Time            `json:"enrolled_at"`
	CertExpires    time.Time            `json:"cert_expires"`
	LastSeen       *time.Time           `json:"last_seen,omitempty"`
	RemoteAddr     string               `json:"remote_addr,omitempty"`
	Database       string               `json:"database"`
	DesiredVersion uint64               `json:"desired_version"`
	Heartbeat      *agent.Heartbeat     `json:"heartbeat,omitempty"`
	Config         *agent.ManagedConfig `json:"config,omitempty"` // effective, detail view only
}

// ScopeView is a configuration scope with its history (YAML omitted).
type ScopeView struct {
	Scope   string     `json:"scope"`
	Current Revision   `json:"current"`
	History []Revision `json:"history"` // newest first
}

// RegisterAdmin adds the fleet routes under /api/v1/fleet/ to mux.
func (m *Manager) RegisterAdmin(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/fleet/info", m.handleInfo)
	mux.HandleFunc("GET /api/v1/fleet/probes", m.handleProbes)
	mux.HandleFunc("GET /api/v1/fleet/probes/{name}", m.handleProbe)
	mux.HandleFunc("DELETE /api/v1/fleet/probes/{name}", m.handleDeleteProbe)
	mux.HandleFunc("GET /api/v1/fleet/config/{scope}", m.handleGetScope)
	mux.HandleFunc("GET /api/v1/fleet/config/{scope}/{rev}", m.handleGetRevision)
	mux.HandleFunc("PUT /api/v1/fleet/config/{scope}", m.handlePutScope)
}

func (m *Manager) handleInfo(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ca_sha256":    m.CAFingerprint(),
		"tls_names":    m.cfg.TLSNames,
		"agent_listen": m.cfg.AgentListen,
		"database":     m.cfg.ClickHouse.Database,
		"probe_prefix": m.cfg.ClickHouse.ProbePrefix,
	})
}

func (m *Manager) viewLocked(p *probeRecord) ProbeView {
	v := ProbeView{Name: p.Name, Status: "never", EnrolledAt: p.EnrolledAt, CertExpires: p.CertExpires,
		Database: m.fleet.database(p.Name), DesiredVersion: m.st.effective(p.Name, m.fleet.database(p.Name)).Version}
	if lp := m.live[p.Name]; lp != nil && lp.hb != nil {
		seen := lp.lastSeen.UTC()
		v.LastSeen, v.RemoteAddr, v.Heartbeat, v.Status = &seen, lp.remoteAddr, lp.hb, "offline"
		if m.online(lp) {
			v.Status = "online"
		}
	}
	return v
}

func (m *Manager) handleProbes(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	out := make([]ProbeView, 0, len(m.st.Probes))
	for _, p := range m.st.Probes {
		out = append(out, m.viewLocked(p))
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, http.StatusOK, out)
}

func (m *Manager) handleProbe(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.st.Probes[r.PathValue("name")]
	if p == nil {
		writeError(w, http.StatusNotFound, "unknown probe")
		return
	}
	v := m.viewLocked(p)
	mc := m.st.effective(p.Name, v.Database)
	v.Config = &mc
	writeJSON(w, http.StatusOK, v)
}

// handleDeleteProbe revokes the probe's certificate and drops its
// configuration scope. Its ClickHouse database and PCAPs stay.
func (m *Manager) handleDeleteProbe(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.st.Probes[name]
	if p == nil {
		writeError(w, http.StatusNotFound, "unknown probe")
		return
	}
	scope := m.st.Config[name]
	delete(m.st.Probes, name)
	delete(m.st.Config, name)
	if err := m.st.save(m.path); err != nil {
		m.st.Probes[name], m.st.Config[name] = p, scope
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	delete(m.live, name)
	slog.Info("probe deleted", "name", name)
	w.WriteHeader(http.StatusNoContent)
}

// scopeOK reports whether scope is global or an enrolled probe.
func (m *Manager) scopeOK(w http.ResponseWriter, scope string) bool {
	if scope == GlobalScope || m.st.Probes[scope] != nil {
		return true
	}
	writeError(w, http.StatusNotFound, "unknown configuration scope "+strconv.Quote(scope))
	return false
}

func (m *Manager) handleGetScope(w http.ResponseWriter, r *http.Request) {
	scope := r.PathValue("scope")
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.scopeOK(w, scope) {
		return
	}
	h := m.st.Config[scope]
	v := ScopeView{Scope: scope, Current: m.st.latest(scope), History: make([]Revision, 0, len(h))}
	for i := len(h) - 1; i >= 0; i-- {
		v.History = append(v.History, Revision{Revision: h[i].Revision, Note: h[i].Note, At: h[i].At})
	}
	writeJSON(w, http.StatusOK, v)
}

func (m *Manager) handleGetRevision(w http.ResponseWriter, r *http.Request) {
	scope := r.PathValue("scope")
	rev, _ := strconv.ParseUint(r.PathValue("rev"), 10, 64)
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.scopeOK(w, scope) {
		return
	}
	for _, h := range m.st.Config[scope] {
		if h.Revision == rev {
			writeJSON(w, http.StatusOK, h)
			return
		}
	}
	writeError(w, http.StatusNotFound, "unknown revision")
}

// handlePutScope saves a new revision; probes pick it up on their next
// heartbeat. Rolling back is saving an old revision's YAML again.
func (m *Manager) handlePutScope(w http.ResponseWriter, r *http.Request) {
	scope := r.PathValue("scope")
	var req struct {
		YAML string `json:"yaml"`
		Note string `json:"note"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if err := checkDoc(req.YAML); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.scopeOK(w, scope) {
		return
	}
	prev := m.st.Config[scope]
	rev := m.st.put(scope, req.YAML, req.Note)
	if err := m.st.save(m.path); err != nil {
		m.st.Config[scope] = prev
		m.st.LastRev--
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	slog.Info("configuration saved", "scope", scope, "revision", rev.Revision, "note", req.Note)
	writeJSON(w, http.StatusOK, rev)
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*maxYAMLBytes)).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
