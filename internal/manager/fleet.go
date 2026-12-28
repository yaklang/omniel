package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yaklang/omniel/internal/api"
	"github.com/yaklang/omniel/internal/asset"
	"github.com/yaklang/omniel/internal/pcapstore"
	"github.com/yaklang/omniel/internal/schema"
	"github.com/yaklang/omniel/internal/sink/clickhouse"
)

// ClickHouseConfig points at the cluster every probe writes to. Each probe
// writes its own database, ProbePrefix + name, with the sink's unchanged
// schema; Database holds Merge tables over all of them, where the virtual
// column _database tells the probe apart.
type ClickHouseConfig struct {
	HTTP        string // [http://127.0.0.1:8123]
	Username    string // [default]
	Password    string
	Database    string // federated view [omniel_fleet]
	ProbePrefix string // probe databases [omniel_probe_]
}

func (c *ClickHouseConfig) defaults() {
	if c.HTTP == "" {
		c.HTTP = "http://127.0.0.1:8123"
	}
	if c.Username == "" {
		c.Username = "default"
	}
	if c.Database == "" {
		c.Database = "omniel_fleet"
	}
	if c.ProbePrefix == "" {
		c.ProbePrefix = "omniel_probe_"
	}
}

var identRe = regexp.MustCompile(`^[a-z0-9_]+$`)

// Validate rejects names that cannot be spliced into DDL.
func (c ClickHouseConfig) Validate() error {
	c.defaults()
	if !identRe.MatchString(c.Database) || !identRe.MatchString(c.ProbePrefix) {
		return fmt.Errorf("clickhouse database %q and probe prefix %q must be [a-z0-9_]", c.Database, c.ProbePrefix)
	}
	if strings.HasPrefix(c.Database, c.ProbePrefix) {
		return fmt.Errorf("clickhouse database %q must not start with the probe prefix %q", c.Database, c.ProbePrefix)
	}
	return nil
}

// Store is the API query backend over the federated view.
func (c ClickHouseConfig) Store() (*api.ClickHouseStore, error) {
	c.defaults()
	return api.NewClickHouseStore(api.ClickHouseConfig{
		Endpoint: c.HTTP, Username: c.Username, Password: c.Password,
		Schema: api.ClickHouseSchema{Database: c.Database, ProbePrefix: c.ProbePrefix},
	})
}

const fleetSync = time.Minute

type fleet struct {
	cfg    ClickHouseConfig
	client *http.Client
	kick   chan struct{}
}

func newFleet(cfg ClickHouseConfig) *fleet {
	return &fleet{cfg: cfg, client: &http.Client{Timeout: 30 * time.Second}, kick: make(chan struct{}, 1)}
}

// refresh asks run to sync now instead of at the next tick.
func (f *fleet) refresh() {
	select {
	case f.kick <- struct{}{}:
	default:
	}
}

func (f *fleet) database(probe string) string { return f.cfg.ProbePrefix + probe }

// run creates and refreshes the Merge tables every fleetSync and on
// refresh until ctx is done.
func (f *fleet) run(ctx context.Context) {
	t := time.NewTicker(fleetSync)
	defer t.Stop()
	var last string
	for {
		err := f.sync(ctx)
		if msg := fmt.Sprint(err); msg != last && ctx.Err() == nil {
			if err != nil {
				slog.Warn("fleet tables not synced", "clickhouse", f.cfg.HTTP, "err", err)
			}
			last = msg
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-f.kick:
		}
	}
}

// sync gives the federated database one Merge table per probe table, with
// the columns every probe database with that table has: reading a column that
// one of them lacks (a probe of an earlier release, or a removed one whose
// data is kept) fails the whole query.
// Tables the API reads but no probe has get the manager's own columns.
// Merge tables hold no data, so a stale one, also one over the databases of
// an earlier probe prefix, is simply replaced.
func (f *fleet) sync(ctx context.Context) error {
	c := f.cfg
	if _, err := f.query(ctx, "CREATE DATABASE IF NOT EXISTS "+c.Database, nil); err != nil {
		return err
	}
	out, err := f.query(ctx, `
SELECT table, database, groupArray([name, type]) AS cols
FROM (SELECT database, table, name, type FROM system.columns
      WHERE startsWith(database, {prefix:String}) OR database = {fleet:String}
      ORDER BY database, table, position)
GROUP BY database, table
ORDER BY table, database = {fleet:String} DESC, length(cols) DESC
FORMAT JSONEachRow`, map[string]string{"prefix": c.ProbePrefix, "fleet": c.Database})
	if err != nil {
		return err
	}
	// Tables over another probe prefix are replaced even with the same columns.
	names, err := f.query(ctx, `
SELECT name FROM system.tables
WHERE database = {fleet:String} AND position(engine_full, {prefix:String}) = 0
FORMAT TabSeparated`, map[string]string{"prefix": "'^" + c.ProbePrefix + "'", "fleet": c.Database})
	if err != nil {
		return err
	}
	stale := map[string]bool{}
	for _, table := range strings.Fields(string(names)) {
		stale[table] = true
	}
	type row struct {
		Table, Database string
		Cols            [][2]string
	}
	// Rows per table: the fleet's own first (if any), then probes by width.
	fleetCols, probeCols := map[string][][2]string{}, map[string][][2]string{}
	for _, line := range bytes.Split(bytes.TrimSpace(out), []byte("\n")) {
		var r row
		if len(line) == 0 || json.Unmarshal(line, &r) != nil {
			continue
		}
		if r.Database == c.Database {
			fleetCols[r.Table] = r.Cols
		} else if cols, ok := probeCols[r.Table]; ok {
			probeCols[r.Table] = commonCols(cols, r.Cols)
		} else {
			probeCols[r.Table] = r.Cols
		}
	}
	// The API reads these whether or not a probe has them yet.
	for _, t := range schema.Tables {
		if probeCols[t.Name] == nil {
			probeCols[t.Name] = clickhouse.Columns(t)
		}
	}
	for _, t := range asset.Tables {
		if probeCols[t.Name] == nil {
			probeCols[t.Name] = t.Columns
		}
	}
	for table, cols := range probeCols {
		if !stale[table] && sameCols(fleetCols[table], cols) {
			continue
		}
		if err := f.createMerge(ctx, table, cols); err != nil {
			return err
		}
	}
	return nil
}

// commonCols returns the columns of a whose name b has too.
func commonCols(a, b [][2]string) [][2]string {
	return slices.DeleteFunc(slices.Clone(a), func(col [2]string) bool {
		return !slices.ContainsFunc(b, func(c [2]string) bool { return c[0] == col[0] })
	})
}

func sameCols(a, b [][2]string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (f *fleet) createMerge(ctx context.Context, table string, cols [][2]string) error {
	if !identRe.MatchString(table) {
		return nil
	}
	var b strings.Builder
	for i, col := range cols {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "`%s` %s", strings.ReplaceAll(col[0], "`", ""), col[1])
	}
	c := f.cfg
	// Atomic: queries see the old table until the new one is in place.
	ddl := fmt.Sprintf("CREATE OR REPLACE TABLE %s.%s (%s) ENGINE = Merge(REGEXP('^%s'), '^%s$')", c.Database, table, b.String(), c.ProbePrefix, table)
	if _, err := f.query(ctx, ddl, nil); err != nil {
		return err
	}
	slog.Info("fleet table synced", "table", c.Database+"."+table, "columns", len(cols))
	return nil
}

// locate returns the probes that logged the flow in q's VLAN and time range,
// most recent first.
func (f *fleet) locate(ctx context.Context, communityID string, q pcapstore.Query) ([]string, error) {
	where := "community_id = {cid:String}"
	params := map[string]string{"cid": communityID}
	if q.VLAN != nil {
		where += " AND vlan = {vlan:UInt16}"
		params["vlan"] = fmt.Sprint(*q.VLAN)
	}
	if q.StartNs > 0 {
		where += " AND ts >= fromUnixTimestamp64Nano({start:Int64}) - INTERVAL 1 HOUR"
		params["start"] = fmt.Sprint(q.StartNs)
	}
	if q.EndNs > 0 {
		where += " AND ts <= fromUnixTimestamp64Nano({end:Int64})"
		params["end"] = fmt.Sprint(q.EndNs)
	}
	out, err := f.query(ctx, fmt.Sprintf(
		"SELECT _database FROM %s.conn WHERE %s GROUP BY _database ORDER BY max(ts) DESC FORMAT TabSeparated",
		f.cfg.Database, where), params)
	if err != nil {
		return nil, err
	}
	var probes []string
	for _, db := range strings.Fields(string(out)) {
		probes = append(probes, strings.TrimPrefix(db, f.cfg.ProbePrefix))
	}
	if len(probes) == 0 {
		return nil, fmt.Errorf("%w: no probe logged flow %s", api.ErrNotFound, communityID)
	}
	return probes, nil
}

func (f *fleet) query(ctx context.Context, sql string, params map[string]string) ([]byte, error) {
	u, err := url.Parse(f.cfg.HTTP)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	for k, v := range params {
		q.Set("param_"+k, v)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(sql))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-ClickHouse-User", f.cfg.Username)
	req.Header.Set("X-ClickHouse-Key", f.cfg.Password)
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("clickhouse: %s", strings.TrimSpace(string(body)))
	}
	return body, nil
}
