package auth

import (
	"fmt"
	"net/http"
	"strings"
)

// Role is a user's access level. Each role includes the ones below it.
type Role string

const (
	RoleViewer  Role = "viewer"  // overview and alerts
	RoleAnalyst Role = "analyst" // + flow and protocol queries, PCAP download
	RoleAdmin   Role = "admin"   // + users, audit log, configuration
)

var roleRank = map[Role]int{RoleViewer: 1, RoleAnalyst: 2, RoleAdmin: 3}

func (r Role) valid() bool { return roleRank[r] > 0 }

func (r Role) allows(min Role) bool { return roleRank[r] >= roleRank[min] }

func parseRole(s string) (Role, error) {
	r := Role(s)
	if !r.valid() {
		return "", fmt.Errorf("role %q: want viewer, analyst or admin", s)
	}
	return r, nil
}

// rule grants a path and everything below it to min; audit names the
// audit action recorded for each request, empty for none.
type rule struct {
	method string
	path   string
	min    Role
	audit  string
}

// apiRules covers the routes of internal/api, most specific first.
// Unlisted /api/ routes default to analyst for GET and admin otherwise.
var apiRules = []rule{
	{http.MethodGet, "/api/v1/platform", RoleAdmin, ""},
	{http.MethodPost, "/api/v1/platform", RoleAdmin, "platform_update"},
	{http.MethodGet, "/api/v1/health", RoleViewer, ""},
	{http.MethodGet, "/api/v1/overview", RoleViewer, ""},
	{http.MethodGet, "/api/v1/alerts", RoleViewer, actionQuery},
	{http.MethodGet, "/api/v1/flows/pcap", RoleAnalyst, actionPCAP},
	{http.MethodGet, "/api/v1/flows", RoleAnalyst, actionQuery},
	{http.MethodGet, "/api/v1/protocols", RoleAnalyst, actionQuery},
	{http.MethodGet, "/api/v1/assets", RoleAnalyst, actionQuery},
	{http.MethodGet, "/api/v1/files/download", RoleAnalyst, actionFileDownload},
	{http.MethodGet, "/api/v1/files", RoleAnalyst, actionQuery},
	// omniel-manager: probe state and pushed configuration are admin only.
	{http.MethodGet, "/api/v1/fleet", RoleAdmin, actionQuery},
}

// policy returns the rule for a cleaned request path under /api/.
func policy(method, path string) rule {
	if method == http.MethodHead {
		method = http.MethodGet
	}
	for _, r := range apiRules {
		if r.method == method && (path == r.path || strings.HasPrefix(path, r.path+"/")) {
			return r
		}
	}
	if method == http.MethodGet {
		return rule{method, path, RoleAnalyst, ""}
	}
	return rule{method, path, RoleAdmin, ""}
}
