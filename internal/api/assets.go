package api

import (
	"net/http"

	"github.com/yaklang/omniel/internal/asset"
)

// AssetHandler reads the manager's Merge tables over the same HTTP
// connection as flows and protocol logs.
func (s *ClickHouseStore) AssetHandler() http.Handler {
	return asset.FleetHandler(s.schema.Database, s.schema.ProbePrefix, s.queryRows)
}
