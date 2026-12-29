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
	return digest(",", c.PlatformURL, c.Group.ID, c.grant("alerts").IntegrationID)
}

var errSettings = errors.New("对接配置不可用，请检查密钥并重新接入")
var errSave = errors.New("无法保存对接配置，请检查数据目录")
var errState = errors.New("无法读写上报记录，请检查数据目录")

// A deployment may supply a complete manual configuration via mounted
// files. Never fall back to a previous identity if the override is broken.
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
		c.Grants = append(c.Grants, grant{Capabilities: []string{name}, Token: token, IntegrationID: digest(",", "deployment", token), Scopes: []string{pair[1]}})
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
