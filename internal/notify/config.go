// Package notify routes and delivers detection alerts to external channels
// (Feishu custom bot webhooks, generic HTTP webhooks, and RFC 5424 Syslog)
// with filtering, deduplication, rate limiting, bounded retries and
// non-blocking async delivery.
package notify

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"
	"gopkg.in/yaml.v3"

	"github.com/yaklang/omniel/internal/detect"
)

const (
	DefaultDedupWindow  = 60 * time.Second
	DefaultRateLimit    = 10.0
	DefaultQueueSize    = 4096
	DefaultRetryMax     = 3
	DefaultRetryBackoff = 500 * time.Millisecond
	DefaultTimeout      = 5 * time.Second
	DefaultSyslogFac    = 16 // local0
	DefaultSyslogApp    = "omniel"

	maxQueueSize     = 1 << 20 // each queue is allocated up front
	maxRetryBackoff  = 10 * time.Second
	maxDedupEntries  = 10000
	defaultCloseWait = 10 * time.Second
)

// Channel types.
const (
	ChannelFeishu  = "feishu"
	ChannelWebhook = "webhook"
	ChannelSyslog  = "syslog"
)

// Config configures the alert notification dispatcher.
type Config struct {
	Filter       FilterConfig    `yaml:"filter"`
	DedupWindow  time.Duration   `yaml:"dedup_window"`
	RateLimit    float64         `yaml:"rate_limit"`
	RateBurst    int             `yaml:"rate_burst"`
	QueueSize    int             `yaml:"queue_size"`
	RetryMax     int             `yaml:"retry_max"`
	RetryBackoff time.Duration   `yaml:"retry_backoff"`
	Timeout      time.Duration   `yaml:"timeout"`
	Channels     []ChannelConfig `yaml:"channels"`
}

// DefaultConfig returns the default notification configuration with no
// channels enabled.
func DefaultConfig() Config {
	return Config{
		DedupWindow:  DefaultDedupWindow,
		RateLimit:    DefaultRateLimit,
		QueueSize:    DefaultQueueSize,
		RetryMax:     DefaultRetryMax,
		RetryBackoff: DefaultRetryBackoff,
		Timeout:      DefaultTimeout,
	}
}

// Severity is a YAML-friendly alert severity threshold. Following Suricata
// and detect conventions, 1 is high, 2 is medium, 3 is low; 0 means unset.
type Severity uint8

func (s *Severity) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseSeverity(n.Value)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// ParseSeverity parses "high", "medium", "low" (case-insensitive) or "1".."3".
// Empty string and "0" return 0 (unset).
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "0":
		return 0, nil
	case "high", "1":
		return Severity(detect.SeverityHigh), nil
	case "medium", "med", "2":
		return Severity(detect.SeverityMedium), nil
	case "low", "3":
		return Severity(detect.SeverityLow), nil
	default:
		return 0, fmt.Errorf("invalid severity %q (use high, medium, low, or 1-3)", s)
	}
}

func (s Severity) String() string {
	return severityLabel(uint8(s))
}

func severityLabel(sev uint8) string {
	switch sev {
	case detect.SeverityHigh:
		return "high"
	case detect.SeverityMedium:
		return "medium"
	case detect.SeverityLow:
		return "low"
	case 0:
		return ""
	default:
		return strconv.Itoa(int(sev))
	}
}

// FilterConfig controls which alerts pass to the dispatcher or a channel.
// Zero values impose no restriction.
type FilterConfig struct {
	MinSeverity       Severity `yaml:"min_severity"`
	Sources           []string `yaml:"sources"`
	Signatures        []string `yaml:"signatures"`
	ExcludeSignatures []string `yaml:"exclude_signatures"`
	SignatureIDs      []uint64 `yaml:"signature_ids"`
}

// ChannelConfig configures one outbound notification target.
type ChannelConfig struct {
	Name   string       `yaml:"name"`
	Type   string       `yaml:"type"`
	Filter FilterConfig `yaml:"filter"`

	// Feishu and generic webhook options.
	URL     string            `yaml:"url"`
	Secret  string            `yaml:"secret"`
	Headers map[string]string `yaml:"headers"`

	// Syslog (RFC 5424) options.
	Address  string `yaml:"address"`
	Network  string `yaml:"network"`  // "udp" (default) or "tcp"
	Facility *int   `yaml:"facility"` // 0..23, default 16 (local0)
	AppName  string `yaml:"app_name"` // default "omniel"
	Hostname string `yaml:"hostname"` // default os.Hostname()
	Framing  string `yaml:"framing"`  // tcp only: "newline" (default) or "octet"
}

// Validate checks configuration syntax and constraints without performing
// any network I/O.
func (c Config) Validate() error {
	var errs []error
	if c.DedupWindow < 0 {
		errs = append(errs, fmt.Errorf("notify.dedup_window must be non-negative"))
	}
	if c.RateLimit < 0 {
		errs = append(errs, fmt.Errorf("notify.rate_limit must be non-negative"))
	}
	if c.RateBurst < 0 {
		errs = append(errs, fmt.Errorf("notify.rate_burst must be non-negative"))
	}
	if c.QueueSize < 0 {
		errs = append(errs, fmt.Errorf("notify.queue_size must be non-negative"))
	} else if c.QueueSize > maxQueueSize {
		errs = append(errs, fmt.Errorf("notify.queue_size must be at most %d", maxQueueSize))
	}
	if c.RetryMax < 0 {
		errs = append(errs, fmt.Errorf("notify.retry_max must be non-negative"))
	}
	if c.RetryBackoff < 0 {
		errs = append(errs, fmt.Errorf("notify.retry_backoff must be non-negative"))
	}
	if c.Timeout < 0 {
		errs = append(errs, fmt.Errorf("notify.timeout must be non-negative"))
	}
	if err := c.Filter.validate("notify.filter"); err != nil {
		errs = append(errs, err)
	}
	for i, ch := range c.Channels {
		prefix := fmt.Sprintf("notify.channels[%d]", i)
		if ch.Name != "" {
			prefix = fmt.Sprintf("notify.channels[%d](%s)", i, ch.Name)
		}
		if err := ch.validate(prefix); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (f FilterConfig) validate(prefix string) error {
	var errs []error
	if uint8(f.MinSeverity) > detect.SeverityLow {
		errs = append(errs, fmt.Errorf("%s.min_severity %d out of range", prefix, f.MinSeverity))
	}
	for _, s := range f.Signatures {
		if _, err := regexp.Compile(s); err != nil {
			errs = append(errs, fmt.Errorf("%s.signatures %q: %w", prefix, s, err))
		}
	}
	for _, s := range f.ExcludeSignatures {
		if _, err := regexp.Compile(s); err != nil {
			errs = append(errs, fmt.Errorf("%s.exclude_signatures %q: %w", prefix, s, err))
		}
	}
	return errors.Join(errs...)
}

func (ch ChannelConfig) validate(prefix string) error {
	var errs []error
	if err := ch.Filter.validate(prefix + ".filter"); err != nil {
		errs = append(errs, err)
	}
	switch typ := strings.ToLower(strings.TrimSpace(ch.Type)); typ {
	case ChannelFeishu, ChannelWebhook:
		if err := validateHTTPURL(ch.URL); err != nil {
			errs = append(errs, fmt.Errorf("%s.url: %w", prefix, err))
		}
		if typ != ChannelWebhook {
			break // feishu sends no custom headers
		}
		for k, v := range ch.Headers {
			if !httpguts.ValidHeaderFieldName(k) {
				errs = append(errs, fmt.Errorf("%s.headers: invalid name %q", prefix, k))
			} else if !httpguts.ValidHeaderFieldValue(v) { // may be a credential, not shown
				errs = append(errs, fmt.Errorf("%s.headers: invalid value for %q", prefix, k))
			}
		}
	case ChannelSyslog:
		network := strings.ToLower(strings.TrimSpace(ch.Network))
		switch network {
		case "udp", "tcp":
		case "":
			network = "udp"
		default:
			errs = append(errs, fmt.Errorf("%s.network %q: want udp or tcp", prefix, ch.Network))
			network = "udp"
		}
		if ch.Address == "" {
			errs = append(errs, fmt.Errorf("%s.address is required", prefix))
		} else if host, port, err := net.SplitHostPort(ch.Address); err != nil {
			errs = append(errs, fmt.Errorf("%s.address %q: %w", prefix, ch.Address, err))
		} else if host == "" {
			errs = append(errs, fmt.Errorf("%s.address %q: missing host", prefix, ch.Address))
		} else if err := validatePort(network, port); err != nil {
			errs = append(errs, fmt.Errorf("%s.address %q: %w", prefix, ch.Address, err))
		}
		if ch.Facility != nil && (*ch.Facility < 0 || *ch.Facility > 23) {
			errs = append(errs, fmt.Errorf("%s.facility %d: want 0..23", prefix, *ch.Facility))
		}
		switch strings.ToLower(strings.TrimSpace(ch.Framing)) {
		case "", "newline", "octet":
		default:
			errs = append(errs, fmt.Errorf("%s.framing %q: want newline or octet", prefix, ch.Framing))
		}
	default:
		errs = append(errs, fmt.Errorf("%s.type %q: want feishu, webhook, or syslog", prefix, ch.Type))
	}
	return errors.Join(errs...)
}

func validateHTTPURL(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scheme %q: want http or https", u.Scheme)
	}
	if u.Hostname() == "" { // u.Host may be a bare port
		return errors.New("missing host")
	}
	if u.Port() != "" { // else the scheme's port
		return validatePort("tcp", u.Port())
	}
	return nil
}

// validatePort resolves a port number or service name as dialing does.
func validatePort(network, port string) error {
	n, err := net.LookupPort(network, port)
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("port must be 1..65535")
	}
	return nil
}

func (c Config) withDefaults() Config {
	if c.QueueSize <= 0 {
		c.QueueSize = DefaultQueueSize
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.RetryBackoff <= 0 {
		c.RetryBackoff = DefaultRetryBackoff
	}
	return c
}
