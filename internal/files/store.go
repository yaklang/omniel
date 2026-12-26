package files

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/ext"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/yaklang/shark/pcaputil"
)

// Row is one rebuilt file. src sends the bytes, dst receives them; the
// Community ID is the connection's, so it joins conn and the protocol logs.
type Row struct {
	TS           time.Time  `ch:"ts" json:"-"`
	CommunityID  string     `ch:"community_id" json:"community_id"`
	SrcIP        netip.Addr `ch:"src_ip" json:"src_ip"`
	SrcPort      uint16     `ch:"src_port" json:"src_port"`
	DstIP        netip.Addr `ch:"dst_ip" json:"dst_ip"`
	DstPort      uint16     `ch:"dst_port" json:"dst_port"`
	Transport    string     `ch:"transport" json:"transport"`
	Protocol     string     `ch:"protocol" json:"protocol"`
	Direction    string     `ch:"direction" json:"direction"` // upload: client to server
	Filename     string     `ch:"filename" json:"filename"`
	URI          string     `ch:"uri" json:"uri"`
	Host         string     `ch:"host" json:"host"`
	ContentType  string     `ch:"content_type" json:"content_type"` // declared by HTTP
	MIME         string     `ch:"mime" json:"mime"`                 // sniffed from the bytes
	DeclaredSize int64      `ch:"declared_size" json:"declared_size"`
	Size         int64      `ch:"size" json:"size"`
	Complete     bool       `ch:"complete" json:"complete"`
	Incomplete   string     `ch:"incomplete" json:"incomplete"`
	MD5          string     `ch:"md5" json:"md5"`
	SHA1         string     `ch:"sha1" json:"sha1"`
	SHA256       string     `ch:"sha256" json:"sha256"`
	Storage      string     `ch:"storage" json:"storage"`
}

func newRow(f *pcaputil.File, storage string) *Row {
	src, _ := netip.ParseAddrPort(f.Source)
	dst, _ := netip.ParseAddrPort(f.Destination)
	return &Row{
		TS: f.Timestamp.UTC(), CommunityID: f.CommunityID, Transport: f.Transport,
		SrcIP: addr(src.Addr()), SrcPort: src.Port(), DstIP: addr(dst.Addr()), DstPort: dst.Port(),
		Protocol: f.Protocol, Direction: f.Direction, Filename: f.Filename, URI: f.URI, Host: f.Host,
		ContentType: f.ContentType, MIME: f.MIME, DeclaredSize: f.DeclaredSize, Size: f.Size,
		Complete: f.Complete, Incomplete: f.Incomplete, MD5: f.MD5, SHA1: f.SHA1, SHA256: f.SHA256, Storage: storage,
	}
}

// addr stores IPv4 as ::ffff:a.b.c.d like the other tables.
func addr(a netip.Addr) netip.Addr {
	if !a.IsValid() {
		return netip.IPv6Unspecified()
	}
	return a
}

// DDL returns the statements creating the files table in db, laid out like
// the log tables of internal/sink/clickhouse. ttlDays 0 keeps rows forever.
func DDL(db string, ttlDays int) []string {
	ttl := ""
	if ttlDays > 0 {
		ttl = fmt.Sprintf("\nTTL toDateTime(ts) + INTERVAL %d DAY", ttlDays)
	}
	var idx []string
	for _, c := range []string{"community_id", "src_ip", "dst_ip", "md5", "sha1", "sha256"} {
		idx = append(idx, fmt.Sprintf("  INDEX idx_%s %s TYPE bloom_filter(0.01) GRANULARITY 4", c, c))
	}
	return []string{
		"CREATE DATABASE IF NOT EXISTS " + db,
		`CREATE TABLE IF NOT EXISTS ` + db + `.files (
  ts DateTime64(9, 'UTC') CODEC(Delta, ZSTD(1)),
  community_id String CODEC(ZSTD(1)),
  src_ip IPv6 CODEC(ZSTD(1)),
  src_port UInt16 CODEC(ZSTD(1)),
  dst_ip IPv6 CODEC(ZSTD(1)),
  dst_port UInt16 CODEC(ZSTD(1)),
  transport LowCardinality(String) CODEC(ZSTD(1)),
  protocol LowCardinality(String) CODEC(ZSTD(1)),
  direction LowCardinality(String) CODEC(ZSTD(1)),
  filename String CODEC(ZSTD(1)),
  uri String CODEC(ZSTD(1)),
  host String CODEC(ZSTD(1)),
  content_type LowCardinality(String) CODEC(ZSTD(1)),
  mime LowCardinality(String) CODEC(ZSTD(1)),
  declared_size Int64 CODEC(ZSTD(1)),
  size Int64 CODEC(ZSTD(1)),
  complete Bool CODEC(ZSTD(1)),
  incomplete String CODEC(ZSTD(1)),
  md5 String CODEC(ZSTD(1)),
  sha1 String CODEC(ZSTD(1)),
  sha256 String CODEC(ZSTD(1)),
  storage LowCardinality(String) CODEC(ZSTD(1)),
` + strings.Join(idx, ",\n") + `
) ENGINE = MergeTree
PARTITION BY toDate(ts)
ORDER BY (toStartOfHour(ts), mime, ts)` + ttl + `
SETTINGS ttl_only_drop_parts = 1`,
	}
}

// StoreConfig connects to ClickHouse. Zero values take the defaults in
// brackets.
type StoreConfig struct {
	Addr          []string // native protocol endpoints [127.0.0.1:9000]
	Database      string   // [omniel]
	Username      string   // [default]
	Password      string
	TTLDays       int
	FlushInterval time.Duration // [1s]
	MaxBuffered   int           // rows held while inserts fail [100000]
}

// closeTimeout bounds the retries of the last flush.
const closeTimeout = 30 * time.Second

// Store writes file rows in batches and serves the queries of the API.
type Store struct {
	conn     driver.Conn
	db       string
	interval time.Duration
	limit    int

	mu       sync.Mutex
	buf      []*Row
	stop     chan struct{}
	last     error // of the final flush, set before wg is done
	wg       sync.WaitGroup
	closed   sync.Once
	failed   atomic.Uint64
	dropped  atomic.Uint64
	inserted atomic.Uint64
}

// OpenStore connects, creates the table and starts flushing.
func OpenStore(ctx context.Context, cfg StoreConfig) (*Store, error) {
	if len(cfg.Addr) == 0 {
		cfg.Addr = []string{"127.0.0.1:9000"}
	}
	if cfg.Database == "" {
		cfg.Database = "omniel"
	}
	if cfg.Username == "" {
		cfg.Username = "default"
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = time.Second
	}
	if cfg.MaxBuffered <= 0 {
		cfg.MaxBuffered = 100000
	}
	conn, err := ch.Open(&ch.Options{
		Addr: cfg.Addr,
		Auth: ch.Auth{Database: "default", Username: cfg.Username, Password: cfg.Password},
	})
	if err != nil {
		return nil, err
	}
	for _, stmt := range DDL(cfg.Database, cfg.TTLDays) {
		if err := conn.Exec(ctx, stmt); err != nil {
			conn.Close()
			return nil, fmt.Errorf("files table: %w", err)
		}
	}
	return startStore(cfg, conn), nil
}

func startStore(cfg StoreConfig, conn driver.Conn) *Store {
	s := &Store{conn: conn, db: cfg.Database, interval: cfg.FlushInterval, limit: cfg.MaxBuffered, stop: make(chan struct{})}
	s.wg.Add(1)
	go s.run()
	return s
}

// WriteFile buffers r until the next flush. It is safe for concurrent use.
func (s *Store) WriteFile(r *Row) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.buf) >= s.limit {
		s.dropped.Add(1)
		return fmt.Errorf("files: %d rows buffered, dropping", len(s.buf))
	}
	s.buf = append(s.buf, r)
	return nil
}

func (s *Store) run() {
	defer s.wg.Done()
	t := time.NewTicker(s.interval)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			s.last = s.finalFlush()
			return
		case <-t.C:
			s.flush(context.Background())
		}
	}
}

// finalFlush tries the last flush three times like the log sink, then counts
// the remaining rows as failed.
func (s *Store) finalFlush() error {
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	err := s.flush(ctx)
	for attempt := 1; attempt < 3 && err != nil && ctx.Err() == nil; attempt++ {
		select {
		case <-time.After(time.Duration(attempt) * time.Second):
			err = s.flush(ctx)
		case <-ctx.Done():
		}
	}
	if err == nil {
		return nil
	}
	s.mu.Lock()
	lost := len(s.buf)
	s.buf = nil
	s.mu.Unlock()
	s.failed.Add(uint64(lost))
	return fmt.Errorf("files: %d rows not written: %w", lost, err)
}

// flush inserts the buffer; rows of a failed insert stay for the next one.
func (s *Store) flush(ctx context.Context) error {
	s.mu.Lock()
	rows := s.buf
	s.buf = nil
	s.mu.Unlock()
	if len(rows) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if err := s.insert(ctx, rows); err != nil {
		slog.Warn("files insert failed", "rows", len(rows), "err", err)
		s.mu.Lock()
		keep := min(len(rows), s.limit-len(s.buf))
		s.buf = append(rows[:keep:keep], s.buf...)
		s.mu.Unlock()
		s.failed.Add(uint64(len(rows) - keep))
		return err
	}
	s.inserted.Add(uint64(len(rows)))
	return nil
}

func (s *Store) insert(ctx context.Context, rows []*Row) error {
	b, err := s.conn.PrepareBatch(ctx, "INSERT INTO "+s.db+".files")
	if err != nil {
		return err
	}
	for _, r := range rows {
		if err := b.AppendStruct(r); err != nil {
			b.Abort()
			return err
		}
	}
	return b.Send()
}

// StoreStats are cumulative row counters.
type StoreStats struct {
	Inserted, Dropped, Failed uint64
}

func (s *Store) Stats() StoreStats {
	return StoreStats{s.inserted.Load(), s.dropped.Load(), s.failed.Load()}
}

// Close flushes the buffer, retrying a failed insert, and disconnects. It
// reports rows it could not write.
func (s *Store) Close() error {
	var err error
	s.closed.Do(func() {
		close(s.stop)
		s.wg.Wait()
		err = errors.Join(s.last, s.conn.Close())
	})
	return err
}

// ErrFilter marks an invalid filter value.
var ErrFilter = errors.New("invalid filter")

// Filter selects file rows. Zero values match everything.
type Filter struct {
	Query       string // substring of the file name, URI or host; or an exact hash
	Protocol    string
	MIME        string
	IP          string // either endpoint
	CommunityID string
	Stored      bool     // only rows whose content is in the vault
	Vault       []string // SHA-256 of the vault's contents, for Stored
	Limit       int
	Offset      int
}

func (f Filter) where() (string, []any, error) {
	var conds []string
	var args []any
	add := func(cond string, a ...any) {
		conds = append(conds, cond)
		args = append(args, a...)
	}
	if q := f.Query; q != "" {
		if h := strings.ToLower(q); isHex(h) && (len(h) == 32 || len(h) == 40 || len(h) == 64) {
			add("(md5 = ? OR sha1 = ? OR sha256 = ?)", h, h, h)
		} else {
			add("(positionCaseInsensitive(filename, ?) > 0 OR positionCaseInsensitive(uri, ?) > 0 OR positionCaseInsensitive(host, ?) > 0)", q, q, q)
		}
	}
	if f.Protocol != "" {
		add("protocol = ?", f.Protocol)
	}
	if f.MIME != "" {
		add("mime = ?", f.MIME)
	}
	if f.IP != "" {
		ip, err := netip.ParseAddr(f.IP)
		if err != nil {
			return "", nil, fmt.Errorf("%w: ip: %v", ErrFilter, err)
		}
		v6 := netip.AddrFrom16(ip.As16()).String()
		add("(src_ip = toIPv6(?) OR dst_ip = toIPv6(?))", v6, v6)
	}
	if f.CommunityID != "" {
		add("community_id = ?", f.CommunityID)
	}
	if f.Stored {
		add("sha256 IN vault")
	}
	if len(conds) == 0 {
		return "", nil, nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args, nil
}

func isHex(s string) bool {
	return strings.Trim(s, "0123456789abcdef") == ""
}

// withVault sends hashes along with the queries as the temporary table
// vault: they may be too many for the query text.
func withVault(ctx context.Context, hashes []string) (context.Context, error) {
	t, err := ext.NewTable("vault", ext.Column("sha256", "String"))
	if err != nil {
		return nil, err
	}
	for _, h := range hashes {
		if err := t.Append(h); err != nil {
			return nil, err
		}
	}
	return ch.Context(ctx, ch.WithExternalTable(t)), nil
}

// List returns one page of files, newest first, and the number matching f.
func (s *Store) List(ctx context.Context, f Filter) ([]Row, int, error) {
	where, args, err := f.where()
	if err != nil {
		return nil, 0, err
	}
	if f.Stored {
		if ctx, err = withVault(ctx, f.Vault); err != nil {
			return nil, 0, err
		}
	}
	var total []struct {
		N uint64 `ch:"n"`
	}
	if err := s.conn.Select(ctx, &total, "SELECT count() AS n FROM "+s.db+".files"+where, args...); err != nil {
		return nil, 0, err
	}
	var rows []Row
	q := "SELECT * FROM " + s.db + ".files" + where + " ORDER BY ts DESC LIMIT ? OFFSET ?"
	if err := s.conn.Select(ctx, &rows, q, append(args, f.Limit, f.Offset)...); err != nil {
		return nil, 0, err
	}
	for i := range rows {
		rows[i].SrcIP, rows[i].DstIP = rows[i].SrcIP.Unmap(), rows[i].DstIP.Unmap()
	}
	return rows, int(total[0].N), nil
}
