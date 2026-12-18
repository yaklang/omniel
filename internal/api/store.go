package api

import (
	"context"
	"errors"
	"io"
	"time"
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
	QueryAlerts(ctx context.Context, f AlertFilter) (AlertPageResult, error)
	QueryOverview(ctx context.Context, window time.Duration) (Overview, error)
	Health(ctx context.Context) error
}

// PCAPQuery specifies which packets to extract from the block PCAP store.
// Either CommunityID or 5-tuple fields may be populated; StartNs/EndNs narrow
// the time-block scan when non-zero.
type PCAPQuery struct {
	CommunityID string
	SrcIP       string
	DstIP       string
	SrcPort     uint16
	DstPort     uint16
	Transport   string
	StartNs     int64
	EndNs       int64
}

// PCAPRetriever abstracts full-packet retrieval from internal/pcapstore.
// Implementations write a standard libpcap stream to w.
type PCAPRetriever interface {
	RetrievePCAP(ctx context.Context, q PCAPQuery, w io.Writer) error
}

// StatsProvider optionally supplies live capture counters directly from
// internal/capture (bps, pps, drops, active flows) so the overview endpoint
// does not have to wait for ClickHouse flush intervals.
type StatsProvider interface {
	LiveSnapshot(ctx context.Context) (*LiveMetrics, error)
}
