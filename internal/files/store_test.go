package files

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/yaklang/shark/pcaputil"
)

// Set OMNIEL_CLICKHOUSE (host:port of the native protocol) to run.
func TestStoreRoundTrip(t *testing.T) {
	addr := os.Getenv("OMNIEL_CLICKHOUSE")
	if addr == "" {
		t.Skip("OMNIEL_CLICKHOUSE not set")
	}
	ctx := context.Background()
	db := "omniel_test_files"
	s, err := OpenStore(ctx, StoreConfig{Addr: []string{addr}, Database: db, TTLDays: 30, FlushInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db)
		s.Close()
	})
	_, sha := hashes(pe)
	md5sum, _ := hashes(pe)
	t0 := time.Unix(1800000000, 0)
	exe := &pcaputil.File{Protocol: "http", Direction: "download", CommunityID: "1:abc", Transport: "tcp",
		Source: "203.0.113.80:80", Destination: "10.1.2.3:41000", Timestamp: t0, Filename: "tool.exe",
		URI: "/dl/tool.exe", Host: "files.example", MIME: "application/x-dosexec", DeclaredSize: -1,
		Size: int64(len(pe)), Complete: true, MD5: md5sum, SHA1: "x", SHA256: sha}
	smb := &pcaputil.File{Protocol: "smb2", Direction: "upload", CommunityID: "1:def", Transport: "tcp",
		Source: "[2001:db8::1]:50000", Destination: "[2001:db8::2]:445", Timestamp: t0.Add(time.Second),
		Filename: `share\doc.txt`, MIME: "text/plain", DeclaredSize: 5, Size: 3, Incomplete: "3 of 5 declared bytes"}
	s.WriteFile(newRow(exe, StorageStored))
	s.WriteFile(newRow(smb, StorageIncomplete))
	s.flush(ctx)
	if st := s.Stats(); st.Inserted != 2 {
		t.Fatalf("%+v", st)
	}

	cases := []struct {
		f    Filter
		want []string
	}{
		{Filter{}, []string{"1:def", "1:abc"}},
		{Filter{Query: sha}, []string{"1:abc"}},
		{Filter{Query: md5sum}, []string{"1:abc"}},
		{Filter{Query: "DOC.TXT"}, []string{"1:def"}},
		{Filter{Query: "files.example"}, []string{"1:abc"}},
		{Filter{IP: "10.1.2.3"}, []string{"1:abc"}},
		{Filter{IP: "2001:db8::2"}, []string{"1:def"}},
		{Filter{Protocol: "smb2"}, []string{"1:def"}},
		{Filter{MIME: "application/x-dosexec"}, []string{"1:abc"}},
		{Filter{Stored: true, Vault: []string{sha}}, []string{"1:abc"}},
		{Filter{CommunityID: "1:def"}, []string{"1:def"}},
	}
	for _, c := range cases {
		c.f.Limit = 10
		rows, total, err := s.List(ctx, c.f)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rows {
			got = append(got, r.CommunityID)
		}
		if total != len(c.want) || len(got) != len(c.want) || got[0] != c.want[0] {
			t.Errorf("%+v: %v (%d)", c.f, got, total)
		}
	}
	rows, _, _ := s.List(ctx, Filter{Query: sha, Limit: 1})
	if r := rows[0]; r.SrcIP.String() != "203.0.113.80" || !r.TS.Equal(t0) || r.DeclaredSize != -1 || !r.Complete || r.Storage != StorageStored {
		t.Errorf("%+v", r)
	}
	if _, _, err := s.List(ctx, Filter{IP: "nope"}); err == nil {
		t.Error("bad IP accepted")
	}

	v, _ := OpenVault(t.TempDir(), 1<<20)
	v.Put(sha, pe)
	h := Handler(s, v)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/files/detail?sha256="+sha, nil))
	var d DetailJSON
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &d) != nil || !d.Available || d.Total != 1 || d.Sightings[0].TsNs != t0.UnixNano() {
		t.Fatalf("detail %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/files?ip=bad", nil))
	if w.Code != 400 {
		t.Errorf("bad filter: %d", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/files?page=2305843009213693953&page_size=200", nil))
	var past pageJSON
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &past) != nil || len(past.Items) != 0 || past.Total != 2 {
		t.Errorf("page past the end: %d %s", w.Code, w.Body)
	}
}

// stored=1 lists exactly the rows whose content the vault still holds.
func TestStoredFilterFollowsVault(t *testing.T) {
	addr := os.Getenv("OMNIEL_CLICKHOUSE")
	if addr == "" {
		t.Skip("OMNIEL_CLICKHOUSE not set")
	}
	ctx := context.Background()
	db := "omniel_test_files_vault"
	s, err := OpenStore(ctx, StoreConfig{Addr: []string{addr}, Database: db, FlushInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db)
		s.Close()
	})
	v, err := OpenVault(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	list := func(v *Vault) (cids []string) {
		t.Helper()
		w := httptest.NewRecorder()
		Handler(s, v).ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/files?stored=1", nil))
		var p pageJSON
		if err := json.Unmarshal(w.Body.Bytes(), &p); w.Code != 200 || err != nil {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if p.Total != len(p.Items) {
			t.Errorf("total %d, %d items", p.Total, len(p.Items))
		}
		for _, r := range p.Items {
			cids = append(cids, r.CommunityID)
		}
		return cids
	}
	put := func(cid, content string) {
		t.Helper()
		_, sha := hashes([]byte(content))
		if _, err := v.Put(sha, []byte(content)); err != nil {
			t.Fatal(err)
		}
		s.WriteFile(&Row{TS: time.Unix(1800000000, 0), CommunityID: cid, SrcIP: netip.IPv6Unspecified(),
			DstIP: netip.IPv6Unspecified(), SHA256: sha, Storage: StorageStored})
		if err := s.flush(ctx); err != nil {
			t.Fatal(err)
		}
	}
	put("1:old", "0123456789")
	if got := list(v); !slices.Equal(got, []string{"1:old"}) {
		t.Errorf("before eviction: %v", got)
	}
	put("1:new", "9876543210") // evicts the first
	if got := list(v); !slices.Equal(got, []string{"1:new"}) {
		t.Errorf("after eviction: %v", got)
	}
	empty, err := OpenVault(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if got := list(empty); len(got) != 0 {
		t.Errorf("empty vault: %v", got)
	}
	if got := list(nil); len(got) != 0 {
		t.Errorf("storage off: %v", got)
	}
}
