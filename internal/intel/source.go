package intel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/yaklang/omniel/internal/detect"
)

type Source struct {
	Name       string        `yaml:"name"`
	Path       string        `yaml:"path"`
	URL        string        `yaml:"url"`
	TokenFile  string        `yaml:"token_file"` // bearer token for url
	CAFile     string        `yaml:"ca_file"`    // CA to trust for url instead of the system's
	Format     string        `yaml:"format"`
	Type       string        `yaml:"type"`
	Interval   time.Duration `yaml:"interval"`
	Confidence int           `yaml:"confidence"`
	Tags       []string      `yaml:"tags"`
	Expires    time.Time     `yaml:"expires"`
}

func (s Source) validate() error {
	if s.Name == "" || (s.Path == "") == (s.URL == "") {
		return errors.New("need a name and exactly one of path or url")
	}
	if s.URL != "" {
		u, err := url.Parse(s.URL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("invalid HTTP(S) source URL")
		}
		if s.TokenFile != "" && u.Scheme != "https" && !loopback(u.Hostname()) {
			return errors.New("token_file needs an https URL, the token would travel in clear text")
		}
		if s.CAFile != "" && u.Scheme != "https" {
			return errors.New("ca_file needs an https URL")
		}
	} else if s.TokenFile != "" || s.CAFile != "" {
		return errors.New("token_file and ca_file need a url")
	}
	if s.Format != "" && s.Format != "text" && s.Format != "csv" && s.Format != "stix" {
		return errors.New("format must be text, csv or stix")
	}
	if s.Type != "" && (!knownType(s.Type) || s.Format == "stix") {
		return errors.New("invalid fixed type for this format")
	}
	if s.Interval < 0 || s.Confidence < 0 || s.Confidence > 100 {
		return errors.New("invalid interval or confidence")
	}
	return nil
}

func loopback(host string) bool {
	ip, err := netip.ParseAddr(host)
	return strings.EqualFold(host, "localhost") || err == nil && ip.Unmap().IsLoopback()
}

type feed struct {
	Source
	roots          *x509.CertPool // from CAFile, nil for the system's
	current        atomic.Pointer[index]
	sum            [sha256.Size]byte // content of the loaded local file
	etag, modified string
}

type Engine struct {
	feeds []*feed
	sink  detect.AlertSink
}

// New loads local feeds before capture. Run fetches remote feeds so a
// network outage cannot hold up sensor startup.
func New(sources []Source, sink detect.AlertSink) (*Engine, error) {
	if sink == nil {
		return nil, errors.New("intel: missing alert sink")
	}
	feeds, err := loadFeeds(sources, true)
	if err != nil {
		return nil, err
	}
	return &Engine{feeds: feeds, sink: sink}, nil
}

// ValidateSources checks the same files and settings as New without
// retaining indexes or fetching remote feeds.
func ValidateSources(sources []Source) error {
	_, err := loadFeeds(sources, false)
	return err
}

func loadFeeds(sources []Source, keep bool) ([]*feed, error) {
	var feeds []*feed
	names := make(map[string]bool)
	for n, s := range sources {
		if err := s.validate(); err != nil {
			return nil, fmt.Errorf("intel[%d]: %w", n, err)
		}
		if names[s.Name] {
			return nil, fmt.Errorf("intel: duplicate feed %q", s.Name)
		}
		names[s.Name] = true
		if s.Interval == 0 {
			s.Interval = 5 * time.Minute
		}
		s.Tags = slices.Clone(s.Tags)
		f := &feed{Source: s}
		if s.Path != "" {
			if err := f.loadLocal(keep); err != nil {
				return nil, fmt.Errorf("intel %s: %w", s.Name, err)
			}
		}
		if s.CAFile != "" {
			pem, err := os.ReadFile(s.CAFile)
			if err != nil {
				return nil, fmt.Errorf("intel %s: %w", s.Name, err)
			}
			f.roots = x509.NewCertPool()
			if !f.roots.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("intel %s: no certificate in %s", s.Name, s.CAFile)
			}
		}
		if keep {
			feeds = append(feeds, f)
		}
	}
	return feeds, nil
}

// Run refreshes sources independently until cancellation. Only the refresh
// goroutine owns a feed's validators. Readers see immutable indexes.
func (g *Engine) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, f := range g.feeds {
		if f.URL == "" && f.Path == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.run(ctx)
		}()
	}
	wg.Wait()
}

func (f *feed) run(ctx context.Context) {
	delay := f.Interval
	if f.URL != "" {
		delay = 0
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	client := f.client()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			var err error
			if f.Path != "" {
				err = f.local()
			} else {
				err = f.fetch(ctx, client)
			}
			if err != nil && ctx.Err() == nil {
				slog.Warn("intel refresh failed, keeping previous indicators", "source", f.Name, "err", err)
			}
			timer.Reset(f.Interval)
		}
	}
}

var errTokenRedirect = errors.New("redirect to another host or port, which must not see the token")

// client is newClient with the feed's own CA. With a token it stays on the
// configured scheme, host and port: net/http alone would hand the token to
// subdomains and other ports.
func (f *feed) client() *http.Client {
	u, _ := url.Parse(f.URL) // checked by validate, empty for a local feed
	c := newClient(u.Hostname())
	if f.roots != nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.TLSClientConfig = &tls.Config{RootCAs: f.roots}
		c.Transport = feedTransport{u.Hostname(), t}
	}
	if f.TokenFile != "" {
		check := c.CheckRedirect
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != u.Scheme || authority(req.URL.Host, u.Scheme) != authority(u.Host, u.Scheme) {
				return errTokenRedirect
			}
			return check(req, via)
		}
	}
	return c
}

var errInternalRedirect = errors.New("redirect to an internal address on another host")

// newClient fetches a feed from host. Redirects may not leave HTTPS, and
// may lead to another host only at a public address.
func newClient(host string) *http.Client {
	return &http.Client{Timeout: time.Minute, Transport: feedTransport{host, http.DefaultTransport}, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return errors.New("redirect from HTTPS to " + req.URL.Scheme)
		}
		// A proxy hides the address from publicTransport.
		ip, err := netip.ParseAddr(req.URL.Hostname())
		if err == nil && !strings.EqualFold(req.URL.Hostname(), host) && !public(ip) {
			return errInternalRedirect
		}
		return nil
	}}
}

// feedTransport reaches the configured host wherever it is, other hosts
// through publicTransport unless a proxy connects to them.
type feedTransport struct {
	host   string
	direct http.RoundTripper // for host
}

func (t feedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.EqualFold(req.URL.Hostname(), t.host) {
		return t.direct.RoundTrip(req)
	}
	proxy, err := http.ProxyFromEnvironment(req)
	if err != nil {
		return nil, err
	}
	if proxy != nil {
		return proxyRedirect(req, net.DefaultResolver.LookupNetIP, http.DefaultTransport)
	}
	return publicTransport.RoundTrip(req)
}

type lookupIPFunc func(context.Context, string, string) ([]netip.Addr, error)

// The proxy dials the destination, so check every local answer before forwarding.
func proxyRedirect(req *http.Request, lookup lookupIPFunc, next http.RoundTripper) (*http.Response, error) {
	addrs, err := lookup(req.Context(), "ip", req.URL.Hostname())
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, errInternalRedirect
	}
	for _, ip := range addrs {
		if !public(ip) {
			return nil, errInternalRedirect
		}
	}
	return next.RoundTrip(req)
}

// publicTransport checks addresses after name resolution.
var publicTransport = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: func(_, addr string, _ syscall.RawConn) error {
		if ap, err := netip.ParseAddrPort(addr); err != nil || !public(ap.Addr()) {
			return errInternalRedirect
		}
		return nil
	}}
	t.DialContext = d.DialContext
	return t
}()

var sharedNet = netip.MustParsePrefix("100.64.0.0/10") // RFC 6598

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedNet.Contains(ip)
}

func (f *feed) local() error { return f.loadLocal(true) }

func (f *feed) loadLocal(keep bool) error {
	file, err := os.Open(f.Path)
	if err != nil {
		return err
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return err
	}
	if [sha256.Size]byte(h.Sum(nil)) == f.sum {
		return nil
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	// Hash what is parsed, in case the file was written to in between.
	h.Reset()
	x, err := f.parse(io.TeeReader(file, h))
	if err != nil {
		return err
	}
	if keep {
		f.sum = [sha256.Size]byte(h.Sum(nil))
		f.publish(x)
	}
	return nil
}

// token reads the file on every request, so that a new token needs no restart.
func (f *feed) token() (string, error) {
	b, err := os.ReadFile(f.TokenFile)
	if err != nil {
		return "", err
	}
	token := string(bytes.TrimSpace(b))
	if token == "" || strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
		return "", fmt.Errorf("%s does not hold a single token", f.TokenFile)
	}
	return token, nil
}

func (f *feed) fetch(ctx context.Context, c *http.Client) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
	if err != nil {
		return errors.New("invalid feed request")
	}
	if f.TokenFile != "" {
		token, err := f.token()
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if f.etag != "" {
		req.Header.Set("If-None-Match", f.etag)
	}
	if f.modified != "" {
		req.Header.Set("If-Modified-Since", f.modified)
	}
	res, err := c.Do(req)
	if err != nil {
		// Avoid logging credentials in feed URLs.
		var u *url.Error
		if errors.As(err, &u) {
			return u.Err
		}
		return err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotModified && f.current.Load() != nil {
		return nil
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	body := &feedBody{Reader: res.Body}
	r := &io.LimitedReader{R: body, N: (256 << 20) + 1}
	x, err := f.parse(r)
	if err != nil {
		return err
	}
	if r.N == 0 {
		return errors.New("feed exceeds 256 MiB")
	}
	if old := f.current.Load(); old != nil && old.count > 0 && x.count == 0 && !body.content {
		return errors.New("blank response body")
	}
	f.etag, f.modified = res.Header.Get("ETag"), res.Header.Get("Last-Modified")
	f.publish(x)
	return nil
}

// feedBody notes whether a body has any printable ASCII. Without it, a body
// that parses to no indicators is blank: comments, headers and STIX need some.
type feedBody struct {
	io.Reader
	content bool
}

func (b *feedBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.content = b.content || bytes.ContainsFunc(p[:n], func(r rune) bool { return r > ' ' && r < 0x7f })
	return n, err
}

func (f *feed) publish(x *index) {
	f.current.Store(x)
	slog.Info("intel feed loaded", "source", f.Name, "indicators", x.count)
}

// LookupFileHash is for callers that have recovered complete files.
// Certificate and JA3 hashes have separate namespaces.
func (g *Engine) LookupFileHash(algorithm, digest string) []Indicator {
	algorithm = strings.ToLower(algorithm)
	switch algorithm {
	case "md5", "sha1", "sha256":
	default:
		return nil
	}
	digest = strings.ToLower(digest)
	now := time.Now()
	var hits []Indicator
	for _, f := range g.feeds {
		x := f.current.Load()
		if x == nil {
			continue
		}
		for e := x.hashes[algorithm][digest]; e != nil; e = e.next {
			if e.active(now) {
				i := e.Indicator
				i.Tags = slices.Clone(i.Tags)
				hits = append(hits, i)
			}
		}
	}
	return hits
}

// PlatformFeed is populated by the console or by the manager over mTLS.
// Its name is reserved so that a local feed cannot impersonate it.
type PlatformFeed struct{ f *feed }

const PlatformName = "openxdr"

func (g *Engine) AttachPlatform() *PlatformFeed {
	for _, f := range g.feeds {
		if f.Name == PlatformName {
			return nil
		}
	}
	f := &feed{Source: Source{Name: PlatformName, Format: "csv"}}
	g.feeds = append(g.feeds, f)
	return &PlatformFeed{f}
}

// Replace parses a complete snapshot before making it visible to capture.
// A nil snapshot removes the link without changing manually configured feeds.
func (p *PlatformFeed) Replace(data []byte) (int, error) {
	if p == nil {
		return 0, errors.New("platform feed name in use")
	}
	if data == nil {
		p.f.current.Store(nil)
		return 0, nil
	}
	if !bytes.HasPrefix(data, []byte("type,value,source,confidence,tags,expires\n")) {
		return 0, errors.New("invalid platform feed")
	}
	x := &index{limit: maxRemoteIndex}
	if err := x.readCSV(bytes.NewReader(data), Indicator{Feed: PlatformName}); err != nil {
		return 0, err
	}
	p.f.current.Store(x)
	return x.count, nil
}
