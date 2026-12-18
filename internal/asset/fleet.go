package asset

import (
	"context"
	"net/http"

	ch "github.com/ClickHouse/clickhouse-go/v2"
)

// Only query results carry the Merge table's virtual _database column.
// The collector and its inserts stay keyed by IP within one probe.
type HostRow struct {
	Host
	Database string `json:"_database"`
}

type ServiceRow struct {
	Service
	Database string `json:"_database"`
}

type queryRows func(context.Context, string, map[string]string, any) error

// FleetHandler serves the inventory over the manager's HTTP query backend.
func FleetHandler(db, probePrefix string, query queryRows) http.Handler {
	return Handler(&Store{db: db, probePrefix: probePrefix, query: query})
}

// sourceColumn extends the projection, sort order and host key on Merge tables.
func (s *Store) sourceColumn() string {
	if s.probePrefix != "" {
		return ", _database"
	}
	return ""
}

func (s *Store) selectRows(ctx context.Context, sql string, params map[string]string, dst any) error {
	if s.query == nil {
		return s.conn.Select(ch.Context(ctx, ch.WithParameters(params)), dst, sql)
	}
	// Decode DateTime64 directly into time.Time and counters into uint64.
	return s.query(ctx, sql+" SETTINGS date_time_output_format='iso', output_format_json_quote_64bit_integers=0 FORMAT JSONEachRow", params, dst)
}
