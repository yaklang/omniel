package platform

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/intel"
)

const snapshotCSV = "type,value,source,confidence,tags,expires\n" +
	"sha256," + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + ",example,,,\n" +
	"ip,192.0.2.7,example,,,2000-01-01T00:00:00Z\n"

func TestSnapshotRestartDuringOutage(t *testing.T) {
	for _, fleet := range []bool{false, true} {
		t.Run(fmt.Sprintf("manager=%t", fleet), func(t *testing.T) {
			dir := t.TempDir()
			var sent []string
			var publish func([]byte)
			if fleet {
				publish = func(b []byte) { sent = append(sent, string(b)) }
			}
			var engine *intel.Engine
			open := func() *Service {
				engine = new(intel.Engine)
				return New(dir, "test", true, &memoryStore{}, engine.AttachPlatform(), publish)
			}
			ctx := context.Background()
			s := open()
			s.client = fakeClient(t, replyToLink(testGroup, "", testGrant(fakeToken, "intel")))
			if err := s.change(ctx, "link", codeFor(testOrigin, "intel")); err != nil {
				t.Fatal(err)
			}
			if len(sent) != 0 {
				t.Fatal("published before first snapshot")
			}
			s.client = fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(snapshotCSV)) }))
			s.poll(ctx)
			previous := s.status.Synced
			if fi, err := os.Stat(s.intelFile()); err != nil || fi.Mode().Perm() != 0600 {
				t.Fatal("missing or unsafe snapshot")
			}
			if b, err := os.ReadFile(s.intelFile()); err != nil || bytes.Contains(b, []byte(fakeToken)) {
				t.Fatal("invalid snapshot file")
			}
			sent = nil
			s = open()
			s.client = fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
			s.poll(ctx)
			matches := func() int { return len(engine.LookupFileHash("sha256", strings.Repeat("a", 64))) }
			if s.status.Error == "" || !previous.Equal(s.status.Synced) || s.status.Indicators != 1 || matches() != 1 {
				t.Fatal("lost the last active indicator")
			}
			if fleet && (len(sent) != 1 || !strings.Contains(sent[0], "sha256") || strings.Contains(sent[0], "2000-01-01")) {
				t.Fatal("unexpected restart publication")
			}
			if err := s.change(ctx, "disable", settings{}); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(s.intelFile()); !os.IsNotExist(err) || matches() != 0 || fleet && (len(sent) != 2 || sent[1] != "") {
				t.Fatal("snapshot survived disable")
			}
			s = open()
			if matches() != 0 || s.status.Enabled {
				t.Fatal("feed restored while disabled")
			}
		})
	}
}

func TestSnapshotBindingAndRevocation(t *testing.T) {
	for _, which := range []string{"platform", "group", "identity", "permission", "expiration"} {
		t.Run(which, func(t *testing.T) {
			dir := t.TempDir()
			s := New(dir, "test", true, &memoryStore{}, new(intel.Engine).AttachPlatform(), nil)
			initialLink(t, s)
			if err := s.pull(context.Background(), time.Now()); err != nil {
				t.Fatal(err)
			}
			c := s.cfg
			switch which {
			case "platform":
				c.PlatformURL = "https://other.example"
			case "group":
				c.Group.ID = "other"
			case "identity":
				c.Grants[0].IntegrationID = "other"
			case "expiration":
				c.Grants[0].ExpiresAt = time.Now().Add(-time.Minute)
			case "permission":
				s.client = fakeClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }))
				if s.pull(context.Background(), time.Now()) != errPermission {
					t.Fatal("authorization failure not reported")
				}
			}
			if which != "permission" {
				fresh := &Service{dir: dir, feed: new(intel.Engine).AttachPlatform()}
				if err := fresh.activate(c); err != nil {
					t.Fatal(err)
				}
				s = fresh
			}
			if _, err := os.Stat(s.intelFile()); !os.IsNotExist(err) || s.status.Indicators != 0 {
				t.Fatal("stale snapshot reused")
			}
		})
	}
}
