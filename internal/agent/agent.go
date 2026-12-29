package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/yaklang/omniel/internal/pcapstore"
)

// Config is the manager section of omniel.yaml. An empty URL disables it.
type Config struct {
	URL       string        `yaml:"url"`       // https://manager:8443
	Name      string        `yaml:"name"`      // probe name, default from the host name
	Token     string        `yaml:"token"`     // enrollment token, or OMNIEL_ENROLL_TOKEN
	CASHA256  string        `yaml:"ca_sha256"` // pin of the manager CA, printed by omniel-manager
	StateDir  string        `yaml:"state_dir"` // key, certificates and cached config
	Heartbeat time.Duration `yaml:"heartbeat"`
}

// Defaults fills unset fields.
func (c *Config) Defaults() {
	if c.Name == "" {
		c.Name = defaultName()
	}
	if c.StateDir == "" {
		c.StateDir = "/var/lib/omniel/agent"
	}
	if c.Heartbeat <= 0 {
		c.Heartbeat = 10 * time.Second
	}
}

// Node is the probe as the agent sees it.
type Node interface {
	// Status reports everything but the Config section.
	Status(ctx context.Context) Heartbeat
	// Apply puts a new managed configuration into effect. It returns the
	// keys that need a restart; an error leaves the running config as it was.
	Apply(cfg ManagedConfig) (pendingRestart []string, err error)
	ExportPCAP(ctx context.Context, dst io.Writer, q pcapstore.Query) error
}

const (
	requestTimeout     = 15 * time.Second
	pollWait           = 30 * time.Second // the manager answers a poll within 25s
	retryDelay         = 5 * time.Second
	maxConcurrentTasks = 8
)

// Agent is a probe's connection to the manager.
type Agent struct {
	cfg  Config
	base *url.URL
	id   identity

	mu            sync.Mutex
	client        *http.Client // mTLS, nil until enrolled
	status        ConfigStatus
	tried         uint64 // last managed version fetched, applied or not
	kick          chan struct{}
	indicators    string
	retryRevision string
	retryAt       time.Time
	retryWait     time.Duration
}

// New loads the identity in cfg.StateDir, if any.
func New(cfg Config) (*Agent, error) {
	cfg.Defaults()
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("manager.url %q: want https://host:port", cfg.URL)
	}
	if !ValidName(cfg.Name) {
		return nil, fmt.Errorf("manager.name %q: want 1-32 of [a-z0-9_], starting with a letter or digit", cfg.Name)
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("manager.state_dir: %w", err)
	}
	a := &Agent{cfg: cfg, base: u, id: identity{dir: cfg.StateDir}, kick: make(chan struct{}, 1)}
	if err := a.id.load(); err != nil {
		return nil, fmt.Errorf("manager.state_dir: %w", err)
	}
	if a.id.cert != nil && a.id.ca != nil {
		a.client = a.mtlsClient()
	} else if cfg.Token == "" || cfg.CASHA256 == "" {
		return nil, errors.New("manager.token and manager.ca_sha256 are needed to enroll")
	}
	return a, nil
}

// Name is the probe name.
func (a *Agent) Name() string { return a.cfg.Name }

// Bootstrap enrolls if needed and fetches the managed configuration. When
// the manager is unreachable it returns the cached copy with the error.
func (a *Agent) Bootstrap(ctx context.Context) (ManagedConfig, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	err := a.ensureEnrolled(ctx)
	if err == nil {
		var mc ManagedConfig
		if mc, err = a.fetchConfig(ctx); err == nil {
			return mc, nil
		}
	}
	return a.readConfig("config.json"), err
}

// LastApplied returns the last managed configuration that the running node
// accepted, also with keys pending a restart, or that a node opened with.
// Version 0 means none.
func (a *Agent) LastApplied() ManagedConfig { return a.readConfig("applied.json") }

// LastStarted returns the last managed configuration the node opened with or
// that took effect without keys pending a restart. Version 0 means none did.
func (a *Agent) LastStarted() ManagedConfig { return a.readConfig("started.json") }

func (a *Agent) readConfig(file string) ManagedConfig {
	var mc ManagedConfig
	if b, err := os.ReadFile(a.id.path(file)); err == nil {
		json.Unmarshal(b, &mc)
	}
	return mc
}

func (a *Agent) writeConfig(file string, mc ManagedConfig) {
	b, _ := json.Marshal(mc)
	if err := writeFile(a.id.path(file), b); err != nil {
		slog.Warn("caching managed config", "err", err)
	}
}

// Retention returns the clickhouse.ttl_days the probe last started with in
// database, or false if it never did.
func (a *Agent) Retention(database string) (ttlDays int, ok bool) {
	ttlDays, ok = a.retentions()[database]
	return ttlDays, ok
}

// SaveRetention records that the node opened with ttlDays for database. Call
// it before the node stores anything there: tables whose TTL is still pending
// may hold logs from then on.
func (a *Agent) SaveRetention(database string, ttlDays int) error {
	all := a.retentions()
	if old, ok := all[database]; ok && old == ttlDays {
		return nil
	}
	all[database] = ttlDays
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return writeFile(a.id.path("retention.json"), b)
}

func (a *Agent) retentions() map[string]int {
	all := map[string]int{}
	if b, err := os.ReadFile(a.id.path("retention.json")); err == nil {
		json.Unmarshal(b, &all)
	}
	if all == nil { // null
		all = map[string]int{}
	}
	return all
}

// Applied records the outcome of applying cfg, reported in heartbeats.
func (a *Agent) Applied(cfg ManagedConfig, pending []string, err error) {
	if err == nil {
		a.writeConfig("applied.json", cfg)
		if len(pending) == 0 {
			a.writeConfig("started.json", cfg)
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tried = cfg.Version
	if err != nil {
		a.status.Error = fmt.Sprintf("version %d: %v", cfg.Version, err)
		return
	}
	a.status = ConfigStatus{Version: cfg.Version, PendingRestart: pending}
}

// Starting records that the probe is about to open with boot, where version 0
// is its local configuration. A non-nil err is why latest, the newest managed
// configuration, was given up. Accepted configurations cached before stay as
// they are until Started, so a start that fails cannot lose a working one.
func (a *Agent) Starting(latest, boot ManagedConfig, err error) {
	if err == nil && a.LastApplied().Version == 0 {
		a.writeConfig("applied.json", boot)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tried = latest.Version
	a.status = ConfigStatus{Version: boot.Version}
	if err != nil {
		a.status.Error = fmt.Sprintf("version %d: %v", latest.Version, err)
	}
}

// Started records that the node opened with boot. The cached configurations
// stay as they are when it opened with the local one.
func (a *Agent) Started(boot ManagedConfig) {
	if boot.Version != 0 {
		a.writeConfig("applied.json", boot)
		a.writeConfig("started.json", boot)
	}
}

// Run sends heartbeats, applies new managed configurations and answers
// tasks until ctx is done.
func (a *Agent) Run(ctx context.Context, node Node) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		a.pollTasks(ctx, node)
	}()
	defer wg.Wait()
	t := time.NewTicker(a.cfg.Heartbeat)
	defer t.Stop()
	var lastErr string
	for {
		err := a.beat(ctx, node)
		if msg := fmt.Sprint(err); err != nil && msg != lastErr && ctx.Err() == nil {
			slog.Warn("manager heartbeat failed", "url", a.cfg.URL, "err", err)
		} else if err == nil && lastErr != "" && lastErr != "<nil>" {
			slog.Info("manager reachable again", "url", a.cfg.URL)
		}
		lastErr = fmt.Sprint(err)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-a.kick:
		}
	}
}

func (a *Agent) beat(ctx context.Context, node Node) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	if err := a.ensureEnrolled(ctx); err != nil {
		return err
	}
	if err := a.renewIfDue(ctx); err != nil {
		slog.Warn("probe certificate renewal failed", "err", err)
	}
	hb := node.Status(ctx)
	a.mu.Lock()
	hb.Config = a.status
	tried := a.tried
	a.mu.Unlock()
	var resp HeartbeatResponse
	if err := a.call(ctx, http.MethodPost, PathHeartbeat, hb, &resp); err != nil {
		return err
	}
	if target, ok := node.(interface{ ReplaceIndicators([]byte) error }); ok {
		if err := a.updateIndicators(ctx, resp.Indicators, target.ReplaceIndicators); err != nil {
			slog.Warn("manager indicators unavailable")
		}
	}
	if resp.ConfigVersion == tried {
		return nil
	}
	mc, err := a.fetchConfig(ctx)
	if err != nil {
		return err
	}
	pending, err := node.Apply(mc)
	a.Applied(mc, pending, err)
	if err != nil {
		slog.Error("managed config rejected", "version", mc.Version, "err", err)
	} else {
		slog.Info("managed config applied", "version", mc.Version, "pending_restart", pending)
	}
	select { // report the outcome now rather than a heartbeat later
	case a.kick <- struct{}{}:
	default:
	}
	return nil
}

func (a *Agent) fetchConfig(ctx context.Context) (ManagedConfig, error) {
	var mc ManagedConfig
	if err := a.call(ctx, http.MethodGet, PathConfig, nil, &mc); err != nil {
		return mc, err
	}
	a.writeConfig("config.json", mc)
	return mc, nil
}

// ensureEnrolled presents the token and a CSR over a connection verified
// against the pinned CA, then switches to mTLS.
func (a *Agent) ensureEnrolled(ctx context.Context) error {
	a.mu.Lock()
	enrolled := a.client != nil
	a.mu.Unlock()
	if enrolled {
		return nil
	}
	key, csr, err := a.id.enrollCSR(a.cfg.Name)
	if err != nil {
		return err
	}
	var ca *x509.Certificate
	tc := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // replaced by the pin check below
		VerifyConnection:   verifyPinned(a.cfg.CASHA256, a.base.Hostname(), &ca),
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: tc}}
	defer c.CloseIdleConnections()
	var resp CertResponse
	req := EnrollRequest{Token: a.cfg.Token, Name: a.cfg.Name, CSR: csr}
	if err := doJSON(ctx, c, http.MethodPost, a.base.JoinPath(PathEnroll).String(), req, &resp); err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	if err := a.id.storeCA(ca); err != nil {
		return err
	}
	if err := a.id.store(key, resp.Cert); err != nil {
		return err
	}
	os.Remove(a.id.path(enrollKeyFile))
	slog.Info("enrolled with manager", "url", a.cfg.URL, "name", a.cfg.Name, "expires", a.id.cert.Leaf.NotAfter)
	a.mu.Lock()
	a.client = a.mtlsClient()
	a.mu.Unlock()
	return nil
}

// renewIfDue replaces the certificate once two thirds of its life are gone.
func (a *Agent) renewIfDue(ctx context.Context) error {
	leaf := a.id.cert.Leaf
	if time.Until(leaf.NotAfter) > leaf.NotAfter.Sub(leaf.NotBefore)/3 {
		return nil
	}
	key, csr, err := newCSR(a.cfg.Name)
	if err != nil {
		return err
	}
	var resp CertResponse
	if err := a.call(ctx, http.MethodPost, PathRenew, RenewRequest{CSR: csr}, &resp); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.id.store(key, resp.Cert); err != nil {
		return err
	}
	// An open connection keeps the certificate of its handshake, so the new
	// one needs new connections.
	old := a.client
	a.client = a.mtlsClient()
	old.CloseIdleConnections()
	return nil
}

func (a *Agent) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(a.id.ca)
	return p
}

func (a *Agent) mtlsClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    a.pool(),
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				a.mu.Lock()
				defer a.mu.Unlock()
				return a.id.cert, nil
			},
		},
	}}
}

// call does one JSON request over mTLS. A probe deleted on the manager gets
// 403 until its state directory is cleared and it enrolls again.
func (a *Agent) call(ctx context.Context, method, path string, in, out any) error {
	a.mu.Lock()
	c := a.client
	a.mu.Unlock()
	if c == nil {
		return errors.New("not enrolled")
	}
	return doJSON(ctx, c, method, a.base.JoinPath(path).String(), in, out)
}

type statusError struct {
	code int
	msg  string
}

func (e *statusError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.code, e.msg) }

func doJSON(ctx context.Context, c *http.Client, method, u string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		var e struct{ Error string }
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if json.Unmarshal(b, &e) != nil || e.Error == "" {
			e.Error = string(b)
		}
		return &statusError{resp.StatusCode, e.Error}
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// pollTasks long-polls the manager and runs tasks with bounded concurrency.
func (a *Agent) pollTasks(ctx context.Context, node Node) {
	sem := make(chan struct{}, maxConcurrentTasks)
	for ctx.Err() == nil {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		var t Task
		pctx, cancel := context.WithTimeout(ctx, pollWait)
		err := a.call(pctx, http.MethodGet, PathTasks, nil, &t)
		cancel()
		switch {
		case err != nil:
			<-sem
			select {
			case <-ctx.Done():
			case <-time.After(retryDelay):
			}
		case t.ID != "":
			go func(t Task) {
				defer func() { <-sem }()
				a.runTask(ctx, node, t)
			}(t)
		default:
			<-sem
		}
	}
}

// runTask streams the PCAP export as the request body. An error before the
// first byte goes back as HeaderError; a later one truncates the upload.
func (a *Agent) runTask(ctx context.Context, node Node, t Task) {
	tctx, cancel := context.WithCancel(ctx)
	pr, pw := io.Pipe()
	exportDone := make(chan struct{})
	go func() {
		defer close(exportDone)
		pw.CloseWithError(node.ExportPCAP(tctx, pw, t.PCAP))
	}()
	defer func() {
		cancel()
		pr.Close()
		<-exportDone
	}()
	br := bufio.NewReaderSize(pr, 64<<10)
	var body io.Reader = br
	class := ""
	if _, err := br.Peek(1); err != nil && err != io.EOF {
		class, body = errorClass(err), bytes.NewReader([]byte(err.Error()))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base.JoinPath(PathTasks, t.ID).String(), body)
	if err != nil {
		return
	}
	if class != "" {
		req.Header.Set(HeaderError, class)
	}
	a.mu.Lock()
	c := a.client
	a.mu.Unlock()
	if c == nil {
		return
	}
	resp, err := c.Do(req)
	if err != nil {
		slog.Warn("pcap task upload failed", "task", t.ID, "err", err)
		return
	}
	resp.Body.Close()
}

func errorClass(err error) string {
	switch {
	case errors.Is(err, pcapstore.ErrInvalidQuery):
		return ErrClassInvalid
	case errors.Is(err, pcapstore.ErrEvicted):
		return ErrClassEvicted
	case errors.Is(err, pcapstore.ErrMixedLinks):
		return ErrClassMixed
	}
	return ErrClassOther
}

// An old manager or one without a confirmed snapshot omits the revision.
// Only an explicit empty revision revokes the previous feed.
func (a *Agent) updateIndicators(ctx context.Context, revision *string, replace func([]byte) error) error {
	if revision == nil {
		return nil
	}
	if a.retryRevision != *revision {
		a.retryRevision = *revision
		a.retryWait = 0
		a.retryAt = time.Time{}
	}
	if a.indicators == *revision || time.Now().Before(a.retryAt) {
		return nil
	}
	if err := a.syncIndicators(ctx, *revision, replace); err != nil {
		a.retryWait = min(10*time.Minute, max(30*time.Second, 2*a.retryWait))
		a.retryAt = time.Now().Add(a.retryWait)
		return err
	}
	a.retryWait = 0
	a.retryAt = time.Time{}
	return nil
}

func (a *Agent) syncIndicators(ctx context.Context, revision string, replace func([]byte) error) error {
	var data []byte
	if revision != "" {
		a.mu.Lock()
		c := *a.client
		a.mu.Unlock()
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		req, err := http.NewRequestWithContext(ctx, "GET", a.base.JoinPath(PathIndicators).String(), nil)
		if err != nil {
			return err
		}
		res, err := c.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return errors.New("indicator request failed")
		}
		data, err = io.ReadAll(io.LimitReader(res.Body, (32<<20)+1))
		if err != nil || len(data) > 32<<20 || fmt.Sprintf("%x", sha256.Sum256(data)) != revision {
			return errors.New("incomplete indicator snapshot")
		}
	}
	if err := replace(data); err != nil {
		return err
	}
	a.indicators = revision
	return nil
}
