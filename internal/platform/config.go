package platform

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

type grant struct {
	Capabilities  []string
	IntegrationID string
	Token         string
	Scopes        []string
	ExpiresAt     time.Time
}

type config struct {
	PlatformURL string
	Name        string
	Group       struct{ ID, Name string }
	Grants      []grant
	LookupToken string
	Least       int
	Rules       map[string]string
	AlertsOnly  bool
	Disabled    bool
}

func (c config) grant(capability string) grant {
	for _, g := range c.Grants {
		if slices.Contains(g.Capabilities, capability) {
			return g
		}
	}
	return grant{}
}

func (c config) owner() string {
	id := c.grant("alerts").IntegrationID
	if strings.HasPrefix(id, "deployment:") {
		return digest(",", c.PlatformURL, "", strings.TrimPrefix(id, "deployment:"))
	}
	return digest(",", c.PlatformURL, c.Group.ID, id)
}

var errSettings = errors.New("对接配置不可用，请检查密钥并重新接入")
var errSave = errors.New("无法保存对接配置，请检查数据目录")
var errState = errors.New("无法读写上报记录，请检查数据目录")

// Each mounted credential locks its own capability at the deployment origin.
// An invalid override must not silently fall back to stored credentials.
func deployment() (config, bool, error) {
	raw, ok := os.LookupEnv("OMNIEL_OPENXDR_URL")
	if !ok {
		return config{}, false, nil
	}
	c := config{PlatformURL: raw, Least: 3}
	if least, ok := os.LookupEnv("OMNIEL_OPENXDR_LEAST"); ok {
		n, err := strconv.Atoi(least)
		if err != nil || n < 1 || n > 5 {
			return config{}, true, errSettings
		}
		c.Least = n
	}
	if only, ok := os.LookupEnv("OMNIEL_OPENXDR_ALERTS_ONLY"); ok {
		b, err := strconv.ParseBool(only)
		if err != nil {
			return config{}, true, errSettings
		}
		c.AlertsOnly = b
	}
	if rules, ok := os.LookupEnv("OMNIEL_OPENXDR_RULES"); ok {
		if json.Unmarshal([]byte(rules), &c.Rules) != nil || !validRules(c.Rules) {
			return config{}, true, errSettings
		}
	}
	if !origin(raw) {
		return config{}, true, errSettings
	}
	for _, pair := range [][2]string{{"alerts", "events:write"}, {"intel", "intel:read"}, {"lookup", ""}} {
		name := pair[0]
		path := os.Getenv("OMNIEL_OPENXDR_" + strings.ToUpper(name) + "_TOKEN_FILE")
		if path == "" {
			continue
		}
		b, err := os.ReadFile(path)
		token := strings.TrimSpace(string(b))
		if err != nil || token == "" || strings.ContainsAny(token, " \t\n\r") {
			return config{}, true, errSettings
		}
		if name == "lookup" {
			c.LookupToken = token
			continue
		}
		c.Grants = append(c.Grants, grant{Capabilities: []string{name}, Token: token, IntegrationID: "deployment:" + digest(",", "deployment", token), Scopes: []string{pair[1]}})
	}
	if len(c.Grants) == 0 && c.LookupToken == "" {
		return config{}, true, errSettings
	}
	for _, g := range c.Grants {
		if c.LookupToken == g.Token {
			return config{}, true, errSettings
		}
	}
	return c, true, nil
}

func save(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".link-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (s *Service) key(create bool) (cipher.AEAD, error) {
	path := os.Getenv("OMNIEL_LINK_KEY_FILE")
	local := path == ""
	if local {
		path = filepath.Join(s.dir, "link.key")
	}
	b, err := os.ReadFile(path)
	if local && create && errors.Is(err, os.ErrNotExist) {
		b = make([]byte, 32)
		if _, err = rand.Read(b); err != nil {
			return nil, err
		}
		if err = save(path, b); err != nil {
			return nil, err
		}
	}
	if err != nil || len(b) != 32 {
		return nil, errSettings
	}
	block, err := aes.NewCipher(b)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

type envelope struct{ Nonce, Data []byte }

func (s *Service) load() (config, error) {
	b, err := os.ReadFile(filepath.Join(s.dir, "link.json"))
	if errors.Is(err, os.ErrNotExist) {
		return config{}, nil
	}
	var e envelope
	var c config
	if err != nil || json.Unmarshal(b, &e) != nil {
		return config{}, errSettings
	}
	a, err := s.key(false)
	if err != nil || len(e.Nonce) != a.NonceSize() {
		return config{}, errSettings
	}
	plain, err := a.Open(nil, e.Nonce, e.Data, nil)
	if err != nil || json.Unmarshal(plain, &c) != nil || !origin(c.PlatformURL) {
		return config{}, errSettings
	}
	return c, nil
}

func (s *Service) persist(c config, a cipher.AEAD) error {
	plain, err := json.Marshal(c)
	if err != nil {
		return errSave
	}
	nonce := make([]byte, a.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return errSave
	}
	b, _ := json.Marshal(envelope{nonce, a.Seal(nil, nonce, plain, nil)})
	if save(filepath.Join(s.dir, "link.json"), b) != nil {
		return errSave
	}
	return nil
}

func validRules(rules map[string]string) bool {
	for k, v := range rules {
		if len(k) > 256 || !strings.Contains(k, ":") || controls.MatchString(k) {
			return false
		}
		switch v {
		case "ignore", "evidence", "1", "2", "3", "4", "5":
		default:
			return false
		}
	}
	return true
}

var scopeFor = map[string]string{"alerts": "events:write", "intel": "intel:read"}
var capabilityNames = map[string]string{"alerts": "告警上报", "intel": "情报接收", "lookup": "流量回查"}

func (c config) has(cap string) bool {
	if cap == "lookup" {
		return c.LookupToken != ""
	}
	return c.grant(cap).Token != ""
}

func (c config) capabilities() []string {
	var caps []string
	for _, cap := range []string{"alerts", "intel", "lookup"} {
		if c.has(cap) {
			caps = append(caps, cap)
		}
	}
	return caps
}

// Keep each remaining scope attached to its original identity, expiry and
// token. Never modify the active slices before the new settings are durable.
func (c config) without(replaced config) config {
	var retained []grant
	for _, g := range c.Grants {
		caps := g.Capabilities
		g.Capabilities = nil
		g.Scopes = nil
		for _, cap := range caps {
			if !replaced.has(cap) {
				g.Capabilities = append(g.Capabilities, cap)
				g.Scopes = append(g.Scopes, scopeFor[cap])
			}
		}
		if len(g.Capabilities) > 0 {
			retained = append(retained, g)
		}
	}
	c.Grants = retained
	if replaced.has("lookup") {
		c.LookupToken = ""
	}
	if replaced.has("alerts") {
		c.Least = 0
		c.Rules = nil
		c.AlertsOnly = false
	}
	return c
}

// Only grants in the validated response replace existing capabilities.
// A skipped lookup has no new token and leaves the old one intact.
func (next config) merge(old config) config {
	if old.Disabled || old.PlatformURL != next.PlatformURL || old.Group.ID != next.Group.ID {
		return next
	}
	rest := old.without(next)
	if !next.has("alerts") {
		next.Least, next.Rules, next.AlertsOnly = rest.Least, rest.Rules, rest.AlertsOnly
	}
	if !next.has("lookup") {
		next.LookupToken = rest.LookupToken
	}
	next.Grants = append(next.Grants, rest.Grants...)
	return next
}

func (s *Service) preflight(h header) error {
	if !s.managed {
		return nil
	}
	if s.override.PlatformURL != h.URL {
		return errors.New("请使用部署指定的 OpenXDR 地址")
	}
	for _, cap := range h.Capabilities {
		if s.override.has(cap) {
			return errors.New(capabilityNames[cap] + "由部署配置，请生成不含此项的码或移除部署变量")
		}
	}
	return nil
}

// Deployment credentials are only present in memory, never in link.json.
func (s *Service) effective(local config) config {
	if !s.managed {
		return local
	}
	c := s.override
	if local.Disabled || local.PlatformURL != c.PlatformURL {
		return c
	}
	c.Group, c.Name = local.Group, local.Name
	return c.merge(local)
}
