package intel

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
