// Package auth puts local users, roles, sessions, API tokens, an audit log
// and HTTPS in front of the omniel API and web UI.
//
// Users live in <dir>/users.json, the audit log in <dir>/audit.log (JSON
// Lines). Handler wraps the API: /api/v1/auth/... is served here, every other
// /api/ request needs a session cookie or an API token whose role passes
// the policy in policy.go, and everything else (the web UI bundle) is public.
package auth

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"time"
)

// TLS modes.
const (
	TLSSelfSigned = "self-signed"
	TLSFiles      = "files"
	TLSOff        = "off"
)

// Config is the auth section of the omniel configuration.
type Config struct {
	Dir        string        `yaml:"dir"`
	TLS        string        `yaml:"tls"`
	TLSCert    string        `yaml:"tls_cert"`
	TLSKey     string        `yaml:"tls_key"`
	SessionTTL time.Duration `yaml:"session_ttl"`
	TrustProxy bool          `yaml:"trust_proxy"`
	// InitialAdminPassword is used only when no users exist yet.
	InitialAdminPassword string `yaml:"initial_admin_password"`
}

// InitialAdmin is the user created on first start.
const InitialAdmin = "admin"

func DefaultConfig() Config {
	return Config{Dir: "/var/lib/omniel/auth", TLS: TLSSelfSigned, SessionTTL: 12 * time.Hour}
}

// Validate checks the values without touching the file system.
func (c Config) Validate() error {
	var errs []error
	if c.Dir == "" {
		errs = append(errs, errors.New("auth.dir is required"))
	}
	switch c.TLS {
	case TLSSelfSigned, TLSOff:
	case TLSFiles:
		if c.TLSCert == "" || c.TLSKey == "" {
			errs = append(errs, errors.New("auth.tls: files needs auth.tls_cert and auth.tls_key"))
		}
	default:
		errs = append(errs, fmt.Errorf("auth.tls %q: want self-signed, files or off", c.TLS))
	}
	if c.SessionTTL <= 0 {
		errs = append(errs, errors.New("auth.session_ttl must be positive"))
	}
	if c.InitialAdminPassword != "" {
		if err := validPassword(c.InitialAdminPassword); err != nil {
			errs = append(errs, fmt.Errorf("auth.initial_admin_password: %w", err))
		}
	}
	return errors.Join(errs...)
}

// Service holds the user store, sessions, login throttling and audit log.
type Service struct {
	cfg      Config
	users    *userFile
	sessions *sessions
	limiter  *limiter
	audit    *auditLog
	tls      *tls.Config
	now      func() time.Time
}

// Open loads or initializes the auth directory. On first start it creates
// the admin user, logging a random password once unless
// cfg.InitialAdminPassword is set.
func Open(cfg Config) (*Service, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("auth.dir: %w", err)
	}
	s := &Service{cfg: cfg, sessions: newSessions(cfg.SessionTTL), limiter: newLimiter(), now: time.Now}
	var err error
	if s.users, err = loadUsers(filepath.Join(cfg.Dir, "users.json")); err != nil {
		return nil, fmt.Errorf("auth users: %w", err)
	}
	if err := s.initAdmin(); err != nil {
		return nil, fmt.Errorf("auth initial admin: %w", err)
	}
	switch cfg.TLS {
	case TLSSelfSigned:
		var cert tls.Certificate
		if cert, err = loadSelfSigned(cfg.Dir, s.now()); err != nil {
			return nil, fmt.Errorf("auth.tls self-signed certificate in %s: %w", cfg.Dir, err)
		}
		s.tls = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	case TLSFiles:
		var cert tls.Certificate
		if cert, err = tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey); err != nil {
			return nil, fmt.Errorf("auth.tls_cert/auth.tls_key: %w", err)
		}
		s.tls = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	if s.audit, err = openAudit(filepath.Join(cfg.Dir, "audit.log")); err != nil {
		return nil, fmt.Errorf("auth audit log: %w", err)
	}
	slog.Info("auth ready", "dir", cfg.Dir, "tls", cfg.TLS, "session_ttl", cfg.SessionTTL)
	return s, nil
}

func (s *Service) initAdmin() error {
	if !s.users.empty() {
		return nil
	}
	pw := s.cfg.InitialAdminPassword
	if pw == "" {
		pw = randomPassword()
		// The only place this password is ever shown.
		slog.Warn("created initial admin user, change its password after the first login",
			"user", InitialAdmin, "password", pw)
	}
	return s.users.update(func(users map[string]*userRecord) error {
		users[InitialAdmin] = &userRecord{Name: InitialAdmin, Role: RoleAdmin, Password: hashPassword(pw), CreatedNs: s.now().UnixNano()}
		return nil
	})
}

// Listener serves ln with TLS unless auth.tls is off.
func (s *Service) Listener(ln net.Listener) net.Listener {
	if s.tls == nil {
		return ln
	}
	return tls.NewListener(ln, s.tls)
}

func (s *Service) Close() error { return s.audit.close() }
