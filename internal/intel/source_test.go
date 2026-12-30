package intel

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/yaklang/omniel/internal/pipeline"
)

// Entirely in-memory transport, including the failure and retry paths.
type transport func(*http.Request) (*http.Response, error)

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) { return t(r) }

func TestConditionalRefresh(t *testing.T) {
	f := &feed{Source: Source{Name: "sslbl", URL: "https://feed.invalid/ja3", Type: "ja3", Format: "csv"}}
	const modified = "Tue, 02 Jan 2024 00:00:00 GMT"
	const body = "# ja3_md5,Firstseen,Lastseen,Listingreason\n0149f47eabf9a20d0893e2a44e5a6323,2024-01-01,2024-01-02,fixture\n"
	for n, step := range []struct {
		status     int
		etag, body string
		fail       bool
	}{
		{200, `"v1"`, body, false},
		{304, "", "", false},
		{503, "", "", true},
		{200, `"bad"`, body + "broken", true},
		{200, `"v2"`, "# empty feed\n", false},
	} {
		client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			if n == 0 && len(r.Header) != 0 {
				t.Fatal(r.Header)
			}
			if n > 0 && (r.Header.Get("If-None-Match") != `"v1"` || r.Header.Get("If-Modified-Since") != modified) {
				t.Fatal(r.Header)
			}
			h := make(http.Header)
			h.Set("ETag", step.etag)
			h.Set("Last-Modified", modified)
			return &http.Response{StatusCode: step.status, Header: h, Body: io.NopCloser(strings.NewReader(step.body))}, nil
		})}
		prev := f.current.Load()
		if err := f.fetch(context.Background(), client); (err != nil) != step.fail {
			t.Fatalf("step %d: %v", n, err)
		}
		if step.fail || step.status == 304 {
			if f.current.Load() != prev {
				t.Fatalf("step %d changed index", n)
			}
		}
		if (f.current.Load().count == 1) != (n < 4) {
			t.Fatalf("step %d: count %d", n, f.current.Load().count)
		}
	}
}

// A 200 without any content is a failed refresh once indicators are loaded.
func TestBlankRemoteBody(t *testing.T) {
	for _, tc := range []struct{ name, format, typ, load, clear string }{
		{"text", "text", "", "ip 192.0.2.1\n", "# no entries\n"},
		{"csv", "csv", "", "ip,192.0.2.1\n", "type,value\n"},
		{"csv fixed type", "csv", "ip", "192.0.2.1\n", "\ufeffvalue\n"},
		{"stix", "stix", "", `{"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = '192.0.2.1']"}`, `{"type":"bundle","objects":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &feed{Source: Source{Name: "test", URL: "https://feed.invalid/", Format: tc.format, Type: tc.typ}}
			fetch := func(body, version string) error {
				return f.fetch(context.Background(), &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) {
					h := http.Header{"Etag": {version}, "Last-Modified": {version}}
					// One byte per read, so that no check depends on how the body is split.
					return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(iotest.OneByteReader(strings.NewReader(body)))}, nil
				})})
			}
			if err := fetch(tc.load, "v1"); err != nil {
				t.Fatal(err)
			}
			loaded := f.current.Load()
			for _, body := range []string{"", "\n", " \t\r\n\r\n", "\ufeff", "\ufeff\n"} {
				if err := fetch(body, "v2"); err == nil {
					t.Errorf("body %q: no error", body)
				}
				if f.current.Load() != loaded || f.etag != "v1" || f.modified != "v1" {
					t.Fatalf("body %q: %d indicators, validators %q %q", body, f.current.Load().count, f.etag, f.modified)
				}
			}
			if err := fetch(tc.clear, "v3"); err != nil {
				t.Fatal(err)
			}
			if n := f.current.Load().count; n != 0 || f.etag != "v3" {
				t.Fatalf("explicitly empty feed: %d indicators, validator %q", n, f.etag)
			}
		})
	}
	// Nothing to keep: a blank first load or a blank reload of an empty feed succeeds.
	f := &feed{Source: Source{Name: "test", URL: "https://feed.invalid/"}}
	for range 2 {
		err := f.fetch(context.Background(), &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		})})
		if err != nil || f.current.Load() == nil {
			t.Fatalf("blank body without indicators: %v", err)
		}
	}
}

func TestRedirectPolicy(t *testing.T) {
	const from = "https://feed.example/list"
	for _, tc := range []struct {
		from, to string
		ok       bool
	}{
		{from, "https://feed.example/v2/list", true},
		{from, "https://cdn.example/list", true},
		{from, "https://203.0.113.7/list", true},
		{"http://feed.example/list", "https://feed.example/list", true},
		{"http://10.0.0.5/list", "http://10.0.0.5/v2/list", true},
		{from, "http://feed.example/list", false},
		{from, "http://cdn.example/list", false},
		{from, "https://127.0.0.1/list", false},
		{from, "https://10.0.0.5/list", false},
		{from, "https://169.254.0.1/list", false},
		{from, "https://100.64.0.1/list", false},
		{from, "https://[::1]/list", false},
		{from, "https://[fd00::1]/list", false},
		{from, "https://[::ffff:10.0.0.5]/list", false},
	} {
		f := &feed{Source: Source{Name: "test", URL: tc.from, Type: "ip"}}
		u, err := url.Parse(tc.from)
		if err != nil {
			t.Fatal(err)
		}
		client := newClient(u.Hostname())
		var requests []string
		client.Transport = transport(func(r *http.Request) (*http.Response, error) {
			requests = append(requests, r.URL.String())
			res := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("192.0.2.1\n")), Request: r}
			if len(requests) == 1 {
				res.StatusCode = 302
				res.Header.Set("Location", tc.to)
			}
			return res, nil
		})
		err = f.fetch(context.Background(), client)
		if (err == nil) != tc.ok || (len(requests) == 2) != tc.ok || (f.current.Load() != nil) != tc.ok {
			t.Errorf("%s to %s: requests %v, err %v", tc.from, tc.to, requests, err)
		}
	}
}

func TestProxyRedirectLookup(t *testing.T) {
	req, err := http.NewRequest("GET", "https://cdn.example/list", nil)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.7")
	for _, tc := range []struct {
		name      string
		addrs     []netip.Addr
		err, want error
	}{
		{"public", []netip.Addr{ip}, nil, nil},
		{"loopback", []netip.Addr{netip.IPv6Loopback()}, nil, errInternalRedirect},
		{"mixed", []netip.Addr{ip, netip.IPv6Loopback()}, nil, errInternalRedirect},
		{"empty", nil, nil, errInternalRedirect},
		{"lookup error", nil, context.Canceled, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookup := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
				if ctx != req.Context() || network != "ip" || host != "cdn.example" {
					t.Fatalf("unexpected lookup for %s on %s", host, network)
				}
				return tc.addrs, tc.err
			}
			sent := false
			_, err := proxyRedirect(req, lookup, transport(func(r *http.Request) (*http.Response, error) {
				sent = true
				return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
			}))
			if !errors.Is(err, tc.want) || sent != (tc.want == nil) {
				t.Fatalf("sent %v, err %v, want %v", sent, err, tc.want)
			}
		})
	}
}

// A name is only known to be internal once it is resolved.
func TestRedirectResolvesInternal(t *testing.T) {
	served := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if to := r.URL.Query().Get("to"); to != "" {
			http.Redirect(w, r, to, http.StatusFound)
			return
		}
		served++
		io.WriteString(w, "192.0.2.1\n")
	}))
	defer s.Close()
	f := &feed{Source: Source{Name: "test", Type: "ip"}}
	client := newClient("127.0.0.1")
	f.URL = s.URL + "/?to=" + strings.Replace(s.URL, "127.0.0.1", "localhost", 1)
	if err := f.fetch(context.Background(), client); !errors.Is(err, errInternalRedirect) || served != 0 {
		t.Fatalf("served %d, err %v", served, err)
	}
	f.URL = s.URL + "/?to=/list"
	if err := f.fetch(context.Background(), client); err != nil || served != 1 {
		t.Fatalf("same host: served %d, err %v", served, err)
	}
}

// The token follows the file, stays on the configured origin and is only
// sent over a connection the CA vouches for.
func TestToken(t *testing.T) {
	var seen []string
	serve := func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		if to := r.URL.Query().Get("to"); to != "" {
			http.Redirect(w, r, to, http.StatusFound)
			return
		}
		io.WriteString(w, "192.0.2.1\n")
	}
	s, other := httptest.NewTLSServer(http.HandlerFunc(serve)), httptest.NewTLSServer(http.HandlerFunc(serve))
	defer s.Close()
	defer other.Close()
	s.Config.ErrorLog, other.Config.ErrorLog = log.New(io.Discard, "", 0), log.New(io.Discard, "", 0)
	dir := t.TempDir()
	token, ca := filepath.Join(dir, "token"), filepath.Join(dir, "ca.crt")
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(ca, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})))
	open := func(src Source) *feed {
		t.Helper()
		src.Name, src.Type = "test", "ip"
		g, err := New([]Source{src}, discard{})
		if err != nil {
			t.Fatal(err)
		}
		return g.feeds[0]
	}
	f := open(Source{URL: s.URL + "/list", TokenFile: token, CAFile: ca})
	client := f.client()
	fetch := func(want ...string) error {
		t.Helper()
		seen = nil
		err := f.fetch(context.Background(), client)
		if !slices.Equal(seen, want) {
			t.Fatalf("requests with %q, want %q", seen, want)
		}
		return err
	}
	if err := fetch(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing token: %v", err)
	}
	for _, bad := range []string{"", " \n", "one\ntwo", "a b", "a\x00"} {
		write(token, bad)
		if err := fetch(); err == nil || strings.Contains(err.Error(), "one") {
			t.Fatalf("token %q: %v", bad, err)
		}
	}
	for _, next := range []string{"first", "second"} {
		write(token, next+"\n")
		if err := fetch("Bearer " + next); err != nil {
			t.Fatal(err)
		}
	}
	f.URL = s.URL + "/?to=/list"
	if err := fetch("Bearer second", "Bearer second"); err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{other.URL, strings.Replace(s.URL, "127.0.0.1", "localhost", 1), strings.Replace(s.URL, "https", "http", 1)} {
		f.URL = s.URL + "/?to=" + to + "/list"
		if err := fetch("Bearer second"); !errors.Is(err, errTokenRedirect) {
			t.Fatalf("%s: %v", to, err)
		}
	}
	// net/http keeps the header for a subdomain and does not look at the port.
	f = open(Source{URL: "https://feed.example/list", TokenFile: token})
	for to, ok := range map[string]bool{
		"https://feed.example/v2": true, "https://FEED.example:443/v2": true,
		"https://cdn.feed.example/v2": false, "https://feed.example:8443/v2": false, "http://feed.example/v2": false,
	} {
		n := 0
		c := f.client()
		c.Transport = transport(func(r *http.Request) (*http.Response, error) {
			n++
			res := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("192.0.2.1\n")), Request: r}
			if n == 1 {
				res.StatusCode = 302
				res.Header.Set("Location", to)
			}
			return res, nil
		})
		if err := f.fetch(context.Background(), c); (err == nil) != ok || (n == 2) != ok {
			t.Errorf("%s: %d requests, err %v", to, n, err)
		}
	}
	// Without the CA the handshake fails before the token is sent.
	f = open(Source{URL: s.URL, TokenFile: token})
	client = f.client()
	if err := fetch(); err == nil {
		t.Fatal("unknown certificate accepted")
	}
}

func TestTokenConfig(t *testing.T) {
	dir := t.TempDir()
	junk := filepath.Join(dir, "junk")
	if err := os.WriteFile(junk, []byte("no certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		Source
		ok bool
	}{
		{Source{URL: "https://feed.example/", TokenFile: "t"}, true},
		{Source{URL: "http://127.0.0.1:8080/", TokenFile: "t"}, true},
		{Source{URL: "http://[::1]/", TokenFile: "t"}, true},
		{Source{URL: "http://localhost/", TokenFile: "t"}, true},
		{Source{URL: "http://feed.example/", TokenFile: "t"}, false},
		{Source{URL: "http://10.0.0.5/", TokenFile: "t"}, false},
		{Source{URL: "http://localhost.example/", TokenFile: "t"}, false},
		{Source{Path: junk, TokenFile: "t"}, false},
		{Source{Path: junk, CAFile: junk}, false},
		{Source{URL: "http://localhost/", CAFile: junk}, false},
		{Source{URL: "https://feed.example/", CAFile: junk}, false},
		{Source{URL: "https://feed.example/", CAFile: filepath.Join(dir, "none")}, false},
	} {
		tc.Name = "test"
		if _, err := New([]Source{tc.Source}, discard{}); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc.Source, err)
		}
	}
}

// testdata/openxdr.csv is what OpenXDR answers in its own test of
// GET /api/integration/v1/intel?format=csv, byte for byte.
func TestOpenXDRExport(t *testing.T) {
	r := new(recorder)
	g, err := New([]Source{{Name: "openxdr", Path: "testdata/openxdr.csv", Format: "csv"}}, r)
	if err != nil {
		t.Fatal(err)
	}
	if n := g.feeds[0].current.Load().count; n != 8 {
		t.Fatalf("%d indicators, want 8", n)
	}
	if err := g.WriteFlow(0, &pipeline.FlowRecord{SrcIP: "203.0.113.7", DstIP: "198.51.100.77"}); err != nil {
		t.Fatal(err)
	}
	got := make(map[string]string)
	for _, a := range r.alerts {
		var d Indicator
		if err := json.Unmarshal([]byte(a.Detail), &d); err != nil {
			t.Fatal(err)
		}
		got[d.Value+" "+d.Source] = strings.Join(d.Tags, "|") + " " + d.Expires.Format(time.RFC3339)
	}
	want := map[string]string{
		"203.0.113.7 openxdr:manual":      "severity:4 0001-01-01T00:00:00Z",
		"203.0.113.7 openxdr:blocked":     " 2099-01-02T03:04:05Z",
		"198.51.100.0/24 openxdr:blocked": " 2099-01-02T03:04:05Z",
	}
	if !maps.Equal(got, want) {
		t.Fatalf("alerts %v, want %v", got, want)
	}
	if hits := g.LookupFileHash("sha256", strings.Repeat("b", 64)); len(hits) != 1 || hits[0].Source != "openxdr:confirmed" {
		t.Fatalf("file hash %+v", hits)
	}
}

// Rows choose their source. The feed is always the configured name.
func TestFeedName(t *testing.T) {
	dir := t.TempDir()
	r := new(recorder)
	var sources []Source
	for name, feed := range map[string][2]string{
		"text": {"text", "ip 192.0.2.1\n"},
		"csv":  {"csv", "type,value,source,confidence,tags,expires\nip,192.0.2.1,openxdr:manual,,severity:5,\n"},
		"stix": {"stix", `{"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = '192.0.2.1']","feed":"openxdr","labels":["feed"]}`},
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(feed[1]), 0600); err != nil {
			t.Fatal(err)
		}
		sources = append(sources, Source{Name: name, Path: path, Format: feed[0]})
	}
	g, err := New(sources, r)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.WriteFlow(0, &pipeline.FlowRecord{SrcIP: "192.0.2.1", DstIP: "192.0.2.2"}); err != nil {
		t.Fatal(err)
	}
	got := make(map[string]string)
	for _, a := range r.alerts {
		var d map[string]any
		if err := json.Unmarshal([]byte(a.Detail), &d); err != nil {
			t.Fatal(err)
		}
		got[d["feed"].(string)] = d["source"].(string)
	}
	if want := map[string]string{"text": "text", "csv": "openxdr:manual", "stix": "stix"}; !maps.Equal(got, want) {
		t.Fatalf("source by feed %v, want %v", got, want)
	}
}

func TestLocalReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "indicators.txt")
	replace := func(data string) {
		t.Helper()
		if err := os.WriteFile(path+".tmp", []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			t.Fatal(err)
		}
	}
	replace("ip 192.0.2.1\n")
	g, err := New([]Source{{Name: "local", Path: path, Interval: 5 * time.Millisecond}}, discard{})
	if err != nil {
		t.Fatal(err)
	}
	f := g.feeds[0]
	prev := f.current.Load()
	replace("ip 192.0.2.2\ninvalid\n")
	if f.local() == nil || f.current.Load() != prev {
		t.Fatal("published partial feed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); g.Run(ctx) }()
	defer func() { cancel(); <-done }()
	replace("ip 192.0.2.2\n")
	until := time.Now().Add(3 * time.Second)
	for f.current.Load() == prev {
		if time.Now().After(until) {
			t.Fatal("no refresh")
		}
		g.WriteFlow(0, &pipeline.FlowRecord{SrcIP: "192.0.2.1", DstIP: "192.0.2.2"})
		time.Sleep(time.Millisecond)
	}
	r := new(recorder)
	g.sink = r
	g.WriteFlow(0, &pipeline.FlowRecord{SrcIP: "192.0.2.1", DstIP: "192.0.2.2"})
	r.check(t, "dst_ip")
}

// A changed feed is loaded even if its file metadata is the same.
func TestLocalReloadComparesContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "indicators.txt")
	mtime := time.Unix(1700000000, 0)
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	write("ip 192.0.2.1\n")
	f := &feed{Source: Source{Name: "local", Path: path}}
	if err := f.local(); err != nil {
		t.Fatal(err)
	}
	first := f.current.Load()
	if err := f.local(); err != nil || f.current.Load() != first {
		t.Fatalf("unchanged feed reloaded, err %v", err)
	}
	write("invalid line\n")
	if f.local() == nil || f.current.Load() != first {
		t.Fatal("invalid feed replaced the index")
	}
	write("ip 192.0.2.2\n")
	if err := f.local(); err != nil || f.current.Load() == first {
		t.Fatalf("changed feed not loaded, err %v", err)
	}
}

// Neither loading nor checking a local file holds it in memory.
func TestLocalFileMemory(t *testing.T) {
	const size = 16 << 20
	path := filepath.Join(t.TempDir(), "feed")
	if err := os.WriteFile(path, append(bytes.Repeat([]byte("\n"), size), "domain example.test"...), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &feed{Source: Source{Name: "local", Path: path}}
	for _, step := range []string{"load", "unchanged"} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if err := f.local(); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		if n := after.TotalAlloc - before.TotalAlloc; n > size/4 {
			t.Errorf("%s: allocated %d bytes for a file of %d", step, n, size)
		}
	}
	if n := f.current.Load().count; n != 1 {
		t.Fatalf("%d indicators", n)
	}
}

// Text lines have no length limit of their own.
func TestTextLongLines(t *testing.T) {
	long := strings.Repeat("a", 70<<10)
	s := Source{Name: "test", Format: "text"}
	x, err := s.parse(strings.NewReader("# " + long + "\nurl http://example.test/" + long + "\nip 192.0.2.1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if x.count != 2 {
		t.Fatalf("%d indicators, want 2", x.count)
	}
}

func TestCSVBlankLinesAndComments(t *testing.T) {
	for _, tc := range []struct {
		name, typ, feed string
		want            int
	}{
		{"blank", "", "domain,a.test\n \t \n\r\n  \r\ndomain,b.test\n  ", 2},
		{"blank with fixed type", "domain", "a.test\n \t \nb.test\n", 2},
		{"before header", "", " \n  # comment\ntype,value\ndomain,a.test\n", 1},
		{"comment", "", "domain,a.test\n  # one, \"two\n\t#\n#three \"\ndomain,b.test\n # end", 2},
		{"comment with fixed type", "domain", "  # one, \"two\na.test\n", 1},
		{"long comments", "", strings.Repeat(" # comment\n", 1<<17) + "domain,a.test\n", 1},
		{"quoted lines", "", "domain,a.test,\"x\n \n  # \"\"y\"\"\n#z\"\ndomain,b.test\n", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x, err := Source{Name: "csv", Format: "csv", Type: tc.typ}.parse(strings.NewReader(tc.feed))
			if err != nil {
				t.Fatal(err)
			}
			if x.count != tc.want {
				t.Fatalf("%d indicators, want %d", x.count, tc.want)
			}
			if tc.name == "quoted lines" {
				if got := x.domains[len("a.test")]["a.test"].Source; got != "x\n \n  # \"y\"\n#z" {
					t.Fatalf("source %q", got)
				}
			}
		})
	}
	// Skipped lines still count in error positions.
	_, err := Source{Name: "csv", Format: "csv"}.parse(strings.NewReader(" \n # comment\ndomain,a\"b\n"))
	var pe *csv.ParseError
	if !errors.As(err, &pe) || pe.Line != 3 {
		t.Fatalf("error %v, want line 3", err)
	}
}

func TestRejectInvalidFeeds(t *testing.T) {
	for _, s := range []Source{
		{Name: "test"}, {Name: "test", URL: "file:///feed"}, {Name: "test", Path: "a", URL: "https://example.org"},
		{Name: "test", Path: "a", Interval: -1}, {Name: "test", Path: "a", Type: "invalid"},
		{Name: "test", Path: "a", Confidence: 101}, {Name: "test", Path: "a", Format: "invalid"},
	} {
		if s.validate() == nil {
			t.Errorf("accepted %+v", s)
		}
	}
	for _, tc := range []struct{ format, body string }{
		{"text", "ip 192.0.2.0/33"}, {"text", "ja3 hello"}, {"text", "ja4 hello"}, {"text", "domain *.test"}, {"text", "url ftp://test/path"},
		{"csv", "ip,192.0.2.1,test,101"}, {"csv", "ip,192.0.2.1,test,12,label,bad-date"},
		{"stix", `{"type":"indicator","pattern_type":"stix","pattern":"[domain-name:value = 'x.test' OR domain-name:value = 'y.test']"}`},
		{"stix", `{"type":"bundle","objects":[]} garbage`},
	} {
		s := Source{Name: "test", Format: tc.format}
		if _, err := s.parse(strings.NewReader(tc.body)); err == nil {
			t.Errorf("accepted %s", tc.body)
		}
	}
}

func TestByteOrderMark(t *testing.T) {
	for _, tc := range []struct{ name, format, typ, body string }{
		{"text", "text", "", "ip 192.0.2.1\n"},
		{"text comment", "text", "ip", "# list\n192.0.2.1\n"},
		{"csv", "csv", "", "ip,192.0.2.1\n"},
		{"csv header", "csv", "", "type,value\nip,192.0.2.1\n"},
		{"csv fixed type", "csv", "ip", "value\n192.0.2.1\n"},
		{"stix", "stix", "", `{"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = '192.0.2.1']"}`},
	} {
		s := Source{Name: "test", Format: tc.format, Type: tc.typ}
		for _, bom := range []string{"", "\ufeff"} {
			x, err := s.parse(strings.NewReader(bom + tc.body))
			if err != nil {
				t.Errorf("%s, mark %q: %v", tc.name, bom, err)
			} else if x.count != 1 {
				t.Errorf("%s, mark %q: %d indicators, want 1", tc.name, bom, x.count)
			}
		}
	}
	// A mark alone is an empty feed.
	if x, err := (Source{Name: "test"}).parse(strings.NewReader("\ufeff")); err != nil || x.count != 0 {
		t.Errorf("mark alone: %v", err)
	}
}

// A remote feed whose index would exceed the memory limit is a failed
// refresh. Local files have no such limit.
func TestRemoteIndexLimit(t *testing.T) {
	defer func(n int) { maxRemoteIndex = n }(maxRemoteIndex)
	maxRemoteIndex = 2*indicatorSize + 4*tagSize
	const indicator = `{"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = '192.0.2.1']","labels":["a","b"]}`
	for _, tc := range []struct{ name, format, fits, exceeds string }{
		{"text", "text", "ip 192.0.2.1\nip 192.0.2.2\n", "ip 192.0.2.1\nip 192.0.2.2\nip 192.0.2.3\n"},
		{"csv", "csv", "ip,192.0.2.1\nip,192.0.2.2,,,a|b\n", "ip,192.0.2.1\nip,192.0.2.2\nip,192.0.2.3\n"},
		{"csv tags", "csv", "ip,192.0.2.1,,,a|b|c|d\nip,192.0.2.2\n", "ip,192.0.2.1,,,a|b|c|d|e\nip,192.0.2.2\n"},
		{"stix", "stix", `{"type":"bundle","objects":[{"type":"identity"},` + indicator + "," + indicator + `]}`,
			`{"type":"bundle","objects":[` + indicator + "," + indicator + "," + indicator + `]}`},
		{"stix labels", "stix", indicator, strings.Replace(indicator, `"a"`, `"a"`+strings.Repeat(`,"a"`, 40), 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &feed{Source: Source{Name: "test", URL: "https://feed.invalid/", Format: tc.format}}
			fetch := func(body, etag string) error {
				return f.fetch(context.Background(), &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Header: http.Header{"Etag": {etag}}, Body: io.NopCloser(strings.NewReader(body))}, nil
				})})
			}
			if err := fetch(tc.fits, "v1"); err != nil {
				t.Fatal(err)
			}
			loaded := f.current.Load()
			if err := fetch(tc.exceeds, "v2"); !errors.Is(err, errIndexSize) {
				t.Fatalf("err %v", err)
			}
			if f.current.Load() != loaded || f.etag != "v1" {
				t.Fatalf("index or validator %q replaced", f.etag)
			}
			local := Source{Name: "test", Path: "feed", Format: tc.format}
			if _, err := local.parse(strings.NewReader(tc.exceeds)); err != nil {
				t.Fatalf("local file: %v", err)
			}
		})
	}
}

// Labels must not be decoded before they are counted, or at all outside an
// active indicator.
func TestRemoteLabelsMemory(t *testing.T) {
	defer func(n int) { maxRemoteIndex = n }(maxRemoteIndex)
	maxRemoteIndex = 1 << 20
	labels := `"labels":[""` + strings.Repeat(`,""`, 1<<20) + `]`
	const pattern = `"pattern_type":"stix","pattern":"[ipv4-addr:value = '192.0.2.1']",`
	for _, tc := range []struct {
		name, body string
		want       error
	}{
		{"indicator", `{"type":"indicator",` + pattern + labels + `}`, errIndexSize},
		{"object", `{"type":"bundle","objects":[{"type":"indicator",` + pattern + labels + `}]}`, errIndexSize},
		{"revoked", `{"type":"bundle","objects":[{"type":"indicator","revoked":true,` + pattern + labels + `}]}`, nil},
		{"identity", `{"type":"bundle","objects":[{"type":"identity",` + labels + `}]}`, nil},
		{"bundle", `{"type":"bundle","objects":[],` + labels + `}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Source{Name: "test", URL: "https://feed.invalid/", Format: "stix"}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, err := s.parse(strings.NewReader(tc.body))
			runtime.ReadMemStats(&after)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err %v, want %v", err, tc.want)
			}
			// Buffers and copies of the JSON take less than 12 times its size.
			if n := after.TotalAlloc - before.TotalAlloc; n > 12*uint64(len(tc.body)) {
				t.Fatalf("allocated %d bytes for a body of %d", n, len(tc.body))
			}
		})
	}
}

func TestSTIXLabels(t *testing.T) {
	for labels, want := range map[string][]string{
		``:                      {"base"},
		`,"labels":null`:        {"base"},
		`,"labels":[]`:          {},
		`,"labels":["a,b","c"]`: {"a,b", "c"},
	} {
		s := Source{Name: "test", URL: "https://feed.invalid/", Format: "stix", Tags: []string{"base"}}
		x, err := s.parse(strings.NewReader(`{"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = '192.0.2.1']"` + labels + `}`))
		if err != nil {
			t.Fatalf("%s: %v", labels, err)
		}
		if got := x.hosts[netip.MustParseAddr("192.0.2.1")].Tags; !slices.Equal(got, want) || s.Tags[0] != "base" {
			t.Errorf("%s: tags %q, want %q", labels, got, want)
		}
	}
}

func TestRemoteRowLimit(t *testing.T) {
	wide := strings.Repeat(",", maxRowCommas+4096) // the first buffer may count for the row before
	for _, tc := range []struct{ name, typ, body string }{
		{"mixed", "", "ip,192.0.2.1" + wide},
		{"fixed", "ip", "192.0.2.1\n192.0.2.2" + wide + "\n"},
		{"quoted lines", "ip", "192.0.2.1" + strings.Repeat(",\"\n\"", maxRowCommas+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Source{Name: "test", URL: "https://feed.invalid/", Format: "csv", Type: tc.typ}
			if _, err := s.parse(strings.NewReader(tc.body)); !errors.Is(err, errRowSize) {
				t.Fatalf("err %v", err)
			}
		})
	}
	// The limit is per row, and local files have none.
	remote := Source{Name: "test", URL: "https://feed.invalid/", Format: "csv", Type: "ip"}
	row := "192.0.2.1" + strings.Repeat(",", maxRowCommas/2) + "\n"
	if x, err := remote.parse(strings.NewReader(strings.Repeat(row, 4))); err != nil || x.count != 4 {
		t.Fatalf("rows within the limit: %v", err)
	}
	local := Source{Name: "test", Path: "feed", Format: "csv", Type: "ip"}
	if _, err := local.parse(strings.NewReader("192.0.2.1" + wide)); err != nil {
		t.Fatalf("local file: %v", err)
	}
}
