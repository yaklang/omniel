package manager

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/yaklang/omniel/internal/agent"
)

// GlobalScope is the configuration scope every probe inherits; the other
// scopes are probe names.
const GlobalScope = "global"

const (
	maxHistory   = 50
	maxYAMLBytes = 1 << 20
)

// probeRecord is an enrolled probe.
type probeRecord struct {
	Name        string    `json:"name"`
	Serials     []string  `json:"serials"` // current certificate first, then the one it replaces until the probe uses it
	EnrolledAt  time.Time `json:"enrolled_at"`
	CertExpires time.Time `json:"cert_expires"`
	EnrollKey   string    `json:"enroll_key,omitempty"` // SHA-256 of the enrolled public key until the probe first uses a certificate
}

// accepts reports whether the certificate with this serial may act for the
// probe; p is nil for an unknown probe.
func (p *probeRecord) accepts(serial string) bool {
	return p != nil && slices.Contains(p.Serials, serial)
}

// Revision is one saved version of a configuration scope.
type Revision struct {
	Revision uint64    `json:"revision"`
	YAML     string    `json:"yaml,omitempty"`
	Note     string    `json:"note,omitempty"`
	At       time.Time `json:"at"`
}

// state is persisted as JSON in the state directory after every change.
// Revisions come from one counter, so a probe's effective version — the
// largest of its own, the global and the prefix revision — grows with every
// change that reaches it.
type state struct {
	Probes  map[string]*probeRecord `json:"probes"`
	Config  map[string][]Revision   `json:"config"` // scope → revisions, oldest first
	LastRev uint64                  `json:"last_revision"`

	ProbePrefix string `json:"probe_prefix,omitempty"` // the prefix the probes' databases were last assigned with
	PrefixRev   uint64 `json:"prefix_revision,omitempty"`
}

func loadState(path string) (*state, error) {
	s := &state{Probes: map[string]*probeRecord{}, Config: map[string][]Revision{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		// Revision 1 is empty: probes still get their database from it.
		s.LastRev = 1
		s.Config[GlobalScope] = []Revision{{Revision: 1, Note: "initial", At: time.Now().UTC()}}
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

func (s *state) save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, b)
}

func (s *state) latest(scope string) Revision {
	h := s.Config[scope]
	if len(h) == 0 {
		return Revision{}
	}
	return h[len(h)-1]
}

func (s *state) put(scope, doc, note string) Revision {
	s.LastRev++
	r := Revision{Revision: s.LastRev, YAML: doc, Note: note, At: time.Now().UTC()}
	h := append(s.Config[scope], r)
	if len(h) > maxHistory {
		h = h[len(h)-maxHistory:]
	}
	s.Config[scope] = h
	return r
}

// setProbePrefix records the prefix of the probe databases. Another one than
// before renames the database of every enrolled probe, so it takes a revision.
func (s *state) setProbePrefix(prefix string) {
	if s.ProbePrefix == prefix {
		return
	}
	s.ProbePrefix = prefix
	if len(s.Probes) > 0 {
		s.LastRev++
		s.PrefixRev = s.LastRev
	}
}

// checkDoc accepts a YAML mapping in omniel.yaml syntax. The probe checks
// the keys themselves; the manager owns the manager section and the
// ClickHouse database.
func checkDoc(doc string) error {
	if len(doc) > maxYAMLBytes {
		return errors.New("configuration larger than 1MiB")
	}
	m, err := parseDoc(doc)
	if err != nil {
		return err
	}
	if _, ok := m["manager"]; ok {
		return errors.New("the manager section is local to each probe")
	}
	if ch, ok := m["clickhouse"].(map[string]any); ok {
		if _, ok := ch["database"]; ok {
			return errors.New("clickhouse.database is assigned by the manager")
		}
	}
	return nil
}

func parseDoc(doc string) (map[string]any, error) {
	m := map[string]any{}
	if err := yaml.Unmarshal([]byte(doc), &m); err != nil {
		return nil, fmt.Errorf("yaml: %w", err)
	}
	if m == nil { // a null document
		m = map[string]any{}
	}
	return m, nil
}

// effective lays the probe scope over the global one and assigns the
// probe's ClickHouse database.
func (s *state) effective(name, database string) agent.ManagedConfig {
	g, p := s.latest(GlobalScope), s.latest(name)
	merged, _ := parseDoc(g.YAML)
	over, _ := parseDoc(p.YAML)
	merge(merged, over)
	merge(merged, map[string]any{"clickhouse": map[string]any{"database": database}})
	out, _ := yaml.Marshal(merged)
	return agent.ManagedConfig{Version: max(g.Revision, p.Revision, s.PrefixRev), YAML: string(out)}
}

// merge copies src into dst; nested mappings merge, anything else replaces.
func merge(dst, src map[string]any) {
	for k, v := range src {
		sm, ok1 := v.(map[string]any)
		dm, ok2 := dst[k].(map[string]any)
		if ok1 && ok2 {
			merge(dm, sm)
			continue
		}
		dst[k] = v
	}
}
