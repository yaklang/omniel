package platform

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/api"
)

func TestInternalDeploymentPolicy(t *testing.T) {
	// Use synthetic endpoints from each address class. Never dial a network.
	for _, addr := range []netip.Addr{
		netip.AddrFrom4([4]byte{10, 0, 0, 1}), netip.AddrFrom4([4]byte{172, 16, 0, 1}),
		netip.AddrFrom4([4]byte{192, 168, 0, 1}), netip.AddrFrom4([4]byte{100, 64, 0, 1}),
		netip.AddrFrom16([16]byte{0xfd, 15: 1}),
	} {
		hp := netip.AddrPortFrom(addr, 443).String()
		if !origin("https://"+hp) || checkDestination("", hp, nil) != nil || public(addr) {
			t.Error("deployment policy changed traffic direction")
		}
	}
	for _, host := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "169.254.169.254", "::ffff:169.254.169.254", "fe80::1", "224.0.0.1", "ff02::1", "0.0.0.0", "::"} {
		hp := net.JoinHostPort(host, "443")
		if origin("https://"+hp) || checkDestination("", hp, nil) != errConnect {
			t.Errorf("accepted %s", host)
		}
	}
	if !public(ip("8.8.8.8")) || !origin("https://console") || origin("http://console") {
		t.Fatal("unexpected address classification")
	}
}

func TestConnectionErrorsAreUniform(t *testing.T) {
	ctx := context.Background()
	in := fakeSettings("ndr")
	p := &fakePlatform{t: t}
	s := New(t.TempDir(), "test", true, &memoryStore{}, nil, nil)
	s.client = fakeClient(t, p)
	tr := s.client.Transport.(*http.Transport)
	tr.TLSClientConfig.RootCAs = x509.NewCertPool()
	if _, _, err := s.exchange(ctx, in); err != errConnect || p.calls != 0 {
		t.Fatal("untrusted TLS peer was accepted or exposed")
	}
	for _, failure := range []error{&net.DNSError{Err: "FAKE DNS"}, context.DeadlineExceeded, errors.New("FAKE refused")} {
		tr.DialContext = func(context.Context, string, string) (net.Conn, error) { return nil, failure }
		if _, _, err := s.exchange(ctx, in); err != errConnect {
			t.Fatal("exposed a connection failure")
		}
	}
}

func codeFor(base string, caps ...string) settings {
	in := fakeSettings("ndr")
	raw, _ := json.Marshal(header{base, "ndr", caps})
	parts := strings.Split(in.Code, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString(raw)
	in.Code = strings.Join(parts, ".")
	in.URL = base
	if !slices.Contains(caps, "lookup") {
		in.LookupURL = ""
	}
	return in
}

func testGrant(token string, caps ...string) grant {
	g := grant{Token: token, IntegrationID: testGroup, ExpiresAt: time.Now().UTC().Add(time.Hour), Capabilities: caps}
	for _, cap := range caps {
		g.Scopes = append(g.Scopes, scopeFor[cap])
	}
	return g
}

func replyToLink(group, lookup string, grants ...grant) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res := object{"platformUrl": testOrigin, "group": object{"id": group}, "grants": grants}
		if lookup != "" {
			res["lookup"] = object{"status": lookup}
		}
		write(w, 200, res)
	})
}

func initialLink(t *testing.T, s *Service) {
	t.Helper()
	s.client = fakeClient(t, &fakePlatform{t: t})
	in := fakeSettings("ndr")
	in.Least = 4
	in.AlertsOnly = true
	in.Rules = map[string]string{"rule:1": "ignore"}
	if err := s.change(context.Background(), "link", in); err != nil {
		t.Fatal(err)
	}
}

func TestPartialRelink(t *testing.T) {
	for _, tc := range []struct {
		name, lookup string
		caps         []string
	}{
		{"alerts only", "", []string{"alerts"}},
		{"intel only", "", []string{"intel"}},
		{"both", "", []string{"alerts", "intel"}},
		{"lookup only", "pending", nil},
		{"lookup skipped", "skipped", nil},
		{"skipped with intel", "skipped", []string{"intel"}},
		{"replace all", "pending", []string{"intel", "alerts"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s := New(dir, "test", true, &memoryStore{}, nil, nil)
			initialLink(t, s)
			s.cur.Through = time.Now().UnixNano()
			s.cur.Seen["example"] = s.cur.Through
			if err := s.checkpoint(); err != nil {
				t.Fatal(err)
			}
			before := s.cfg
			caps := slices.Clone(tc.caps)
			if tc.lookup != "" {
				caps = append(caps, "lookup")
			}
			in := codeFor(testOrigin, caps...)
			if tc.lookup == "skipped" {
				in.LookupURL = ""
			}
			var grants []grant
			if len(tc.caps) > 0 {
				grants = []grant{testGrant("FAKE-new", tc.caps...)}
			}
			s.client = fakeClient(t, replyToLink(testGroup, tc.lookup, grants...))
			if err := s.change(context.Background(), "link", in); err != nil {
				t.Fatal(err)
			}
			for _, candidate := range []*Service{s, New(dir, "test", true, &memoryStore{}, nil, nil)} {
				got := candidate.cfg
				for _, cap := range []string{"alerts", "intel"} {
					want := fakeToken
					if slices.Contains(tc.caps, cap) {
						want = "FAKE-new"
					}
					g := got.grant(cap)
					if g.Token != want || !slices.Contains(g.Scopes, scopeFor[cap]) || len(g.Scopes) != len(g.Capabilities) {
						t.Fatalf("lost or stale %s scope", cap)
					}
					if len(tc.caps) == 1 && len(g.Scopes) != 1 {
						t.Fatal("superseded scope retained")
					}
				}
				if !slices.Contains(tc.caps, "alerts") && (got.Least != 4 || !got.AlertsOnly || got.Rules["rule:1"] != "ignore") {
					t.Fatal("lost alert settings")
				}
				if got.LookupToken == "" || (got.LookupToken != before.LookupToken) != (tc.lookup == "pending") {
					t.Fatal("incorrect lookup rotation")
				}
				if candidate.cur.Seen["example"] != s.cur.Through || candidate.cur.Through == 0 {
					t.Fatal("cursor reset")
				}
			}
		})
	}
}

func TestReplaceLinkBoundaries(t *testing.T) {
	for _, reason := range []string{"origin", "group", "disabled"} {
		t.Run(reason, func(t *testing.T) {
			dir := t.TempDir()
			s := New(dir, "test", true, &memoryStore{}, nil, nil)
			initialLink(t, s)
			group := testGroup
			switch reason {
			case "origin":
				old := s.local
				old.PlatformURL = "https://previous.example"
				if err := s.activate(old); err != nil {
					t.Fatal(err)
				}
			case "group":
				group = "00000000-0000-4000-8000-000000000002"
			case "disabled":
				if err := s.change(context.Background(), "disable", settings{}); err != nil {
					t.Fatal(err)
				}
				s = New(dir, "test", true, &memoryStore{}, nil, nil)
			}
			s.client = fakeClient(t, replyToLink(group, "", testGrant("FAKE-new", "intel")))
			if err := s.change(context.Background(), "link", codeFor(testOrigin, "intel")); err != nil {
				t.Fatal(err)
			}
			got := New(dir, "test", true, &memoryStore{}, nil, nil)
			if got.cfg.has("alerts") || got.lookup.Load() != nil || !got.cfg.has("intel") || got.cfg.Disabled || got.cfg.Rules != nil {
				t.Fatal("unrelated capabilities restored")
			}
		})
	}
}

func TestLockedGrantFiltering(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "manual")
	if err := os.WriteFile(file, []byte("FAKE-manual"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OMNIEL_OPENXDR_URL", testOrigin)
	t.Setenv("OMNIEL_OPENXDR_ALERTS_TOKEN_FILE", file)
	s := New(dir, "test", true, &memoryStore{}, nil, nil)
	var calls atomic.Int32
	response := replyToLink(testGroup, "", testGrant("FAKE-response", "alerts", "intel"))
	s.client = fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); response.ServeHTTP(w, r) }))
	if err := s.change(context.Background(), "link", codeFor(testOrigin, "alerts", "intel")); err == nil || !strings.Contains(err.Error(), "告警上报") || calls.Load() != 0 {
		t.Fatal("locked code reached exchange")
	}
	if err := s.change(context.Background(), "link", codeFor(testOrigin, "intel")); err != nil {
		t.Fatal(err)
	}
	saved, err := s.load()
	if err != nil || saved.has("alerts") || !saved.has("intel") || len(saved.Grants[0].Scopes) != 1 || s.status.Warning == "" {
		t.Fatal("unexpected locked grant saved or no warning")
	}
	for _, candidate := range []*Service{s, New(dir, "test", true, &memoryStore{}, nil, nil)} {
		if candidate.cfg.grant("alerts").Token != "FAKE-manual" || !candidate.status.Intel {
			t.Fatal("incorrect effective grant")
		}
	}
	if err := s.change(context.Background(), "disable", settings{}); err != nil || !s.status.Enabled || s.status.Intel || !s.status.Alerts {
		t.Fatal("deployment disabled by local change")
	}
}

func TestChangeInterruptsPendingBatch(t *testing.T) {
	for _, action := range []string{"disable", "settings"} {
		t.Run(action, func(t *testing.T) {
			dir := t.TempDir()
			store := &memoryStore{alerts: []api.Alert{{Type: "alert", Source: "rule", Signature: "example", SeverityNum: 1, TimestampNs: time.Now().Add(-time.Minute).UnixNano()}}}
			s := New(dir, "test", true, store, nil, nil)
			in := codeFor(testOrigin, "alerts")
			s.client = fakeClient(t, replyToLink(testGroup, "", testGrant(fakeToken, "alerts")))
			ctx := context.Background()
			if err := s.change(ctx, "link", in); err != nil {
				t.Fatal(err)
			}
			started := make(chan []byte, 1)
			release := make(chan struct{})
			defer close(release)
			s.client = fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				started <- b
				select {
				case <-r.Context().Done():
				case <-release:
				}
			}))
			var logs bytes.Buffer
			orig := slog.Default()
			defer slog.SetDefault(orig)
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			done := make(chan struct{})
			go func() { defer close(done); s.poll(ctx) }()
			var batch []byte
			select {
			case batch = <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("no request")
			}
			changeCtx, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			if err := s.change(changeCtx, action, settings{Least: 4}); err != nil {
				t.Fatal(err)
			}
			<-done
			if logs.Len() != 0 || s.status.Error != "" || s.status.Enabled != (action == "settings") {
				t.Fatal("interruption reported as fault or change ignored")
			}
			s = New(dir, "test", true, store, nil, nil)
			if action == "disable" {
				s.client = fakeClient(t, replyToLink(testGroup, "", testGrant(fakeToken, "alerts")))
				if err := s.change(ctx, "link", in); err != nil {
					t.Fatal(err)
				}
			}
			p := &fakePlatform{t: t}
			s.client = fakeClient(t, p)
			s.poll(ctx)
			s.poll(ctx)
			if len(p.batches) != 1 || !bytes.Equal(batch, p.batches[0]) {
				t.Fatal("pending batch lost, changed or resent twice")
			}
		})
	}
}

// Cover every nonempty combination, including old grants that were split
// by a previous rotation and are now being combined again.
func TestGrantCombinations(t *testing.T) {
	makeConfig := func(mask int, token string) config {
		c := config{PlatformURL: testOrigin}
		c.Group.ID = testGroup
		for i, cap := range []string{"alerts", "intel"} {
			if mask&(1<<i) != 0 {
				c.Grants = append(c.Grants, testGrant(token, cap))
			}
		}
		if mask&4 != 0 {
			c.LookupToken = token + "-lookup"
		}
		return c
	}
	for old := 1; old < 8; old++ {
		for next := 1; next < 8; next++ {
			for _, disabled := range []bool{false, true} {
				prev := makeConfig(old, "FAKE-old")
				prev.Disabled = disabled
				fresh := makeConfig(next, "FAKE-new")
				if next&3 == 3 {
					fresh.Grants = []grant{testGrant("FAKE-new", "alerts", "intel")}
				}
				got := fresh.merge(prev)
				for i, cap := range []string{"alerts", "intel", "lookup"} {
					want := fresh
					if next&(1<<i) == 0 && !disabled {
						want = prev
					}
					if cap == "lookup" {
						if got.LookupToken != want.LookupToken {
							t.Fatal("wrong lookup token")
						}
						continue
					}
					n := 0
					for _, g := range got.Grants {
						if slices.Contains(g.Capabilities, cap) {
							n++
						}
					}
					if n > 1 || got.grant(cap).Token != want.grant(cap).Token {
						t.Fatalf("old=%d next=%d disabled=%v capability=%s", old, next, disabled, cap)
					}
				}
			}
		}
	}
}
