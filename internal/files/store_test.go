package files

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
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

// lostReplyConn stores the first batches but reports their inserts as failed.
type lostReplyConn struct {
	driver.Conn
	lost, sends int
}

func (c *lostReplyConn) PrepareBatch(ctx context.Context, query string, opts ...driver.PrepareBatchOption) (driver.Batch, error) {
	b, err := c.Conn.PrepareBatch(ctx, query, opts...)
	return &lostReplyBatch{b, c}, err
}

type lostReplyBatch struct {
	driver.Batch
	conn *lostReplyConn
}

func (b *lostReplyBatch) Send() error {
	err := b.Batch.Send()
	if b.conn.sends++; err == nil && b.conn.sends <= b.conn.lost {
		return errors.New("connection reset")
	}
	return err
}

// A retried insert stores its rows once, also when more rows arrive before
// the retry and in tables created without a deduplication window. Separate
// batches with equal rows are all kept.
func TestRetriedInsertStoresRowsOnce(t *testing.T) {
	addr := os.Getenv("OMNIEL_CLICKHOUSE")
	if addr == "" {
		t.Skip("OMNIEL_CLICKHOUSE not set")
	}
	ctx := context.Background()
	const setting = ", non_replicated_deduplication_window = "
	for name, c := range map[string]struct{ old, new string }{
		"fresh":    {setting + "10000", setting + "10000"},
		"upgraded": {"", setting + "10000"},
		"custom":   {setting + "77", setting + "77"},
	} {
		t.Run(name, func(t *testing.T) {
			db := "omniel_test_files_retry_" + name
			conn, err := ch.Open(&ch.Options{Addr: []string{addr}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db)
				conn.Close()
			})
			stmts := []string{"DROP DATABASE IF EXISTS " + db}
			if name != "fresh" {
				ddl := DDL(db, 0)
				stmts = append(stmts, ddl[0], strings.Replace(ddl[1], setting+"10000", "", 1)+c.old)
			}
			for _, stmt := range stmts {
				if err := conn.Exec(ctx, stmt); err != nil {
					t.Fatal(err)
				}
			}
			s, err := OpenStore(ctx, StoreConfig{Addr: []string{addr}, Database: db, FlushInterval: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			var engine string
			if err := conn.QueryRow(ctx, "SELECT engine_full FROM system.tables WHERE database = ? AND name = 'files'", db).Scan(&engine); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(engine, c.new) {
				t.Errorf("engine %q, want %q", engine, c.new)
			}

			s.conn = &lostReplyConn{Conn: s.conn, lost: 2}
			// Two days make two partitions, each deduplicated on its own.
			write := func() {
				for _, ts := range []time.Time{time.Unix(1800000000, 0), time.Unix(1800000000-86400, 0)} {
					s.WriteFile(&Row{TS: ts, SrcIP: netip.IPv6Unspecified(), DstIP: netip.IPv6Unspecified()})
				}
			}
			for i, want := range []struct {
				failed bool
				rows   int
			}{{true, 2}, {true, 2}, {false, 6}, {false, 8}} {
				write()
				if err := s.flush(ctx); (err != nil) != want.failed {
					t.Fatalf("flush %d: %v", i, err)
				}
				if _, total, err := s.List(ctx, Filter{Limit: 1}); err != nil || total != want.rows {
					t.Fatalf("flush %d: %d rows stored, want %d (%v)", i, total, want.rows, err)
				}
			}
			if st := s.Stats(); st != (StoreStats{Inserted: 8}) {
				t.Errorf("stats %+v", st)
			}
		})
	}
}

// Every start sets the retention of an existing table, unless KeepTTL.
func TestOpenStoreSetsTTL(t *testing.T) {
	addr := os.Getenv("OMNIEL_CLICKHOUSE")
	if addr == "" {
		t.Skip("OMNIEL_CLICKHOUSE not set")
	}
	ctx := context.Background()
	const db = "omniel_test_files_ttl"
	conn, err := ch.Open(&ch.Options{Addr: []string{addr}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	drop := func() { conn.Exec(ctx, "DROP DATABASE IF EXISTS "+db) }
	drop()
	defer drop()
	for _, c := range []struct {
		days int
		keep bool
		want string // empty: no TTL
	}{{30, false, "(30)"}, {7, false, "(7)"}, {90, true, "(7)"}, {0, false, ""}, {90, true, ""}, {90, false, "(90)"}} {
		s, err := OpenStore(ctx, StoreConfig{Addr: []string{addr}, Database: db, TTLDays: c.days, KeepTTL: c.keep})
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		var engine string
		if err := conn.QueryRow(ctx, "SELECT engine_full FROM system.tables WHERE database = ? AND name = 'files'", db).Scan(&engine); err != nil {
			t.Fatal(err)
		}
		if c.want == "" && strings.Contains(engine, " TTL ") || !strings.Contains(engine, c.want) {
			t.Errorf("ttl_days %d, keep %v: %s", c.days, c.keep, engine)
		}
	}
}

type recordSelectConn struct {
	driver.Conn
	queries []string
	args    [][]any
}

func (c *recordSelectConn) Select(_ context.Context, dest any, query string, args ...any) error {
	c.queries = append(c.queries, query)
	c.args = append(c.args, slices.Clone(args))
	if out, ok := dest.(*[]struct {
		N uint64 `ch:"n"`
	}); ok {
		*out = []struct {
			N uint64 `ch:"n"`
		}{{N: 0}}
	}
	return nil
}

// A 32-, 40- or 64-hex query in list search matches both the corresponding
// hash column and filename/URI/host substrings.
func TestFilterWhereHexQuery(t *testing.T) {
	for _, c := range []struct {
		name string
		q    string
		col  string
	}{
		{"md5", "0123456789ABCDEF0123456789abcdef", "md5"},
		{"sha1", "0123456789abcdef0123456789abcdef01234567", "sha1"},
		{"sha256", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "sha256"},
	} {
		t.Run(c.name, func(t *testing.T) {
			where, args, err := (Filter{Query: c.q}).where()
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(where, c.col+" = ?") {
				t.Errorf("where %q missing %s match", where, c.col)
			}
			for _, field := range []string{"positionCaseInsensitive(filename, ?) > 0", "positionCaseInsensitive(uri, ?) > 0", "positionCaseInsensitive(host, ?) > 0"} {
				if !strings.Contains(where, field) {
					t.Errorf("where %q missing %s", where, field)
				}
			}
			wantArgs := []any{strings.ToLower(c.q), c.q, c.q, c.q}
			if !slices.Equal(args, wantArgs) {
				t.Errorf("args = %v, want %v", args, wantArgs)
			}
		})
	}
	t.Run("non-hash", func(t *testing.T) {
		where, args, err := (Filter{Query: "report.pdf"}).where()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(where, "md5") || strings.Contains(where, "sha1") || strings.Contains(where, "sha256") {
			t.Errorf("where %q should not query hash columns", where)
		}
		if !slices.Equal(args, []any{"report.pdf", "report.pdf", "report.pdf"}) {
			t.Errorf("args = %v", args)
		}
	})
}

// GET /api/v1/files/detail queries only sha256 = ?, never filename/URI/host.
func TestDetailUsesExactSHA256Filter(t *testing.T) {
	conn := &recordSelectConn{}
	s := &Store{conn: conn, db: "omniel"}
	hash := strings.Repeat("a", 64)
	w := httptest.NewRecorder()
	Handler(s, nil).ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/files/detail?sha256="+hash, nil))
	if w.Code != 404 {
		t.Fatalf("status = %d, want 404", w.Code)
	}
	if len(conn.queries) == 0 {
		t.Fatal("no queries recorded")
	}
	q := conn.queries[0]
	if !strings.Contains(q, "WHERE sha256 = ?") || strings.Contains(q, "filename") || strings.Contains(q, "md5") {
		t.Errorf("detail query = %q, want exact sha256 match only", q)
	}
	if len(conn.args[0]) != 1 || conn.args[0][0] != hash {
		t.Errorf("detail args = %v, want [%s]", conn.args[0], hash)
	}
}
