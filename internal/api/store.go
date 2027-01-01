package api

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/yaklang/omniel/internal/pcapstore"
)

var (
	// ErrNotFound indicates the requested flow or resource does not exist.
	ErrNotFound = errors.New("not found")
	// ErrInvalidQuery indicates a malformed query parameter.
	ErrInvalidQuery = errors.New("invalid query")
)

// Store is the read-only query backend for Omniel's API.
// ClickHouseStore implements it against ClickHouse; MockStore provides
// deterministic in-memory fixtures for standalone UI development and tests.
type Store interface {
	QueryFlows(ctx context.Context, f FlowFilter) (PageResult[Flow], error)
	GetFlow(ctx context.Context, communityID string) (*FlowDetail, error)
	QueryProtocols(ctx context.Context, f ProtocolFilter) (PageResult[ProtocolLog], error)
	QueryRequests(ctx context.Context, f RequestFilter) (RequestTotals, error)
	QueryAlerts(ctx context.Context, f AlertFilter) (AlertPageResult, error)
	QueryOverview(ctx context.Context, window time.Duration) (Overview, error)
	Health(ctx context.Context) error
}

// PCAPExporter streams a standard nanosecond libpcap matching q to dst.
// *pcapstore.Store implements this interface directly.
type PCAPExporter interface {
	Export(ctx context.Context, dst io.Writer, q pcapstore.Query) error
}

// StatsProvider optionally supplies live capture counters directly from
// internal/capture (bps, pps, drops, active flows) so the overview endpoint
// does not have to wait for ClickHouse flush intervals.
type StatsProvider interface {
	LiveSnapshot(ctx context.Context) (*LiveMetrics, error)
}
