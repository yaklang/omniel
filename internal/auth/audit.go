package auth

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"sync"
)

// Audit actions.
const (
	actionLogin       = "login"
	actionLoginFailed = "login_failed"
	actionLoginLocked = "login_locked"
	actionLogout      = "logout"
	actionQuery       = "query"
	actionPCAP        = "pcap_download"
	actionDenied      = "access_denied"
	actionPassword    = "password_change"
	actionUserCreate  = "user_create"
	actionUserUpdate  = "user_update"
	actionUserDelete  = "user_delete"
	actionTokenCreate = "token_create"
	actionTokenDelete = "token_delete"
)

// actionFileDownload audits downloads of stored files (internal/files).
const actionFileDownload = "file_download"

const (
	auditFieldMax  = 512     // bytes kept of a user, target or detail
	auditTailBytes = 8 << 20 // how far back the API reads
)

// AuditEvent is one line of the audit log (JSON Lines, append-only).
type AuditEvent struct {
	TimeNs int64  `json:"ts_ns"`
	User   string `json:"user,omitempty"`
	Role   Role   `json:"role,omitempty"`
	Via    string `json:"via,omitempty"` // session or token:<id>
	IP     string `json:"ip"`
	Action string `json:"action"`
	Target string `json:"target,omitempty"` // path, user or token acted on
	Detail string `json:"detail,omitempty"` // query parameters, changed fields
	Status int    `json:"status"`           // HTTP status of the request
}

type auditLog struct {
	mu   sync.Mutex
	path string
	f    *os.File
}

func openAudit(path string) (*auditLog, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	return &auditLog{path: path, f: f}, nil
}

// write appends e as one write call. Failures are logged, not returned:
// the request already happened.
func (a *auditLog) write(e AuditEvent) {
	e.User, e.Target, e.Detail = clip(e.User, auditFieldMax), clip(e.Target, auditFieldMax), clip(e.Detail, auditFieldMax)
	line, _ := json.Marshal(e)
	line = append(line, '\n')
	a.mu.Lock()
	_, err := a.f.Write(line)
	a.mu.Unlock()
	if err != nil {
		slog.Error("audit log write failed", "path", a.path, "err", err, "action", e.Action, "user", e.User)
	}
}

// clip shortens s to n bytes, marking the cut with "…".
func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// tail returns up to limit newest events matching keep, newest first, from
// the last auditTailBytes of the file. Older history stays in the file.
func (a *auditLog) tail(limit int, keep func(*AuditEvent) bool) ([]AuditEvent, error) {
	f, err := os.Open(a.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	off := max(st.Size()-auditTailBytes, 0)
	buf := make([]byte, st.Size()-off)
	if _, err := f.ReadAt(buf, off); err != nil && err != io.EOF {
		return nil, err
	}
	if off > 0 { // drop the partial first line
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			buf = buf[i+1:]
		}
	}
	lines := bytes.Split(bytes.TrimRight(buf, "\n"), []byte{'\n'})
	out := []AuditEvent{}
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		var e AuditEvent
		if json.Unmarshal(lines[i], &e) == nil && keep(&e) {
			out = append(out, e)
		}
	}
	return out, nil
}

func (a *auditLog) close() error { return a.f.Close() }
