package files

import (
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// FileJSON is a file row as the API serves it.
type FileJSON struct {
	Row
	TsNs int64 `json:"ts_ns"`
}

type pageJSON struct {
	Items    []FileJSON `json:"items"`
	Total    int        `json:"total"`
	Page     int        `json:"page"`
	PageSize int        `json:"page_size"`
	// Vault reports whether content storage is enabled.
	Vault bool `json:"vault"`
}

// DetailJSON lists the sightings of one SHA-256.
type DetailJSON struct {
	SHA256    string     `json:"sha256"`
	Available bool       `json:"available"` // content can be downloaded
	Sightings []FileJSON `json:"sightings"`
	Total     int        `json:"total"`
}

const maxSightings = 200

// downloadWriteTimeout bounds how long one write of a download may block on a
// client that stopped reading.
var downloadWriteTimeout = 30 * time.Second

// Handler serves
//
//	GET /api/v1/files?q=&protocol=&mime=&ip=&community_id=&stored=1&page=&page_size=
//	GET /api/v1/files/detail?sha256=
//	GET /api/v1/files/download?sha256=
//
// vault may be nil when content storage is off. Access control and audit
// are internal/auth's.
func Handler(s *Store, v *Vault) http.Handler {
	h := &handler{s, v}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/files", h.list)
	mux.HandleFunc("GET /api/v1/files/detail", h.detail)
	mux.HandleFunc("GET /api/v1/files/download", h.download)
	return mux
}

type handler struct {
	store *Store
	vault *Vault
}

func (h *handler) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := positive(q.Get("page"), 1)
	size := min(positive(q.Get("page_size"), 25), 200)
	stored, _ := strconv.ParseBool(q.Get("stored"))
	f := Filter{
		Query:       strings.TrimSpace(q.Get("q")),
		Protocol:    strings.ToLower(strings.TrimSpace(q.Get("protocol"))),
		MIME:        strings.TrimSpace(q.Get("mime")),
		IP:          strings.TrimSpace(q.Get("ip")),
		CommunityID: strings.TrimSpace(q.Get("community_id")),
		Stored:      stored,
		Limit:       size,
		Offset:      min(page-1, math.MaxInt/size) * size, // no overflow
	}
	if stored {
		f.Vault = h.vault.Hashes()
	}
	rows, total, err := h.store.List(r.Context(), f)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pageJSON{Items: toJSON(rows), Total: total, Page: page, PageSize: size, Vault: h.vault != nil})
}

func (h *handler) detail(w http.ResponseWriter, r *http.Request) {
	hash := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sha256")))
	if !validSHA256(hash) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "sha256 must be 64 hex digits"})
		return
	}
	rows, total, err := h.store.List(r.Context(), Filter{SHA256: hash, Limit: maxSightings})
	if err != nil {
		writeError(w, err)
		return
	}
	if total == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not seen"})
		return
	}
	writeJSON(w, http.StatusOK, DetailJSON{SHA256: hash, Available: h.vault != nil && h.vault.Has(hash), Sightings: toJSON(rows), Total: total})
}

// download serves stored content as an opaque attachment, never with the
// file's own type: it may be malware or active content.
func (h *handler) download(w http.ResponseWriter, r *http.Request) {
	hash := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sha256")))
	if !validSHA256(hash) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "sha256 must be 64 hex digits"})
		return
	}
	if h.vault == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "file storage is disabled (files.store)"})
		return
	}
	f, err := h.vault.Open(hash)
	if errors.Is(err, fs.ErrNotExist) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "content not stored or already deleted"})
		return
	}
	if err != nil {
		writeError(w, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+hash+`.bin"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox")
	http.ServeContent(&deadlineWriter{w, http.NewResponseController(w)}, r, "", time.Time{}, f)
}

// deadlineWriter renews the write deadline before each write, so the server's
// WriteTimeout does not cut off a large download that is still moving.
type deadlineWriter struct {
	http.ResponseWriter
	rc *http.ResponseController
}

func (w *deadlineWriter) Write(b []byte) (int, error) {
	_ = w.rc.SetWriteDeadline(time.Now().Add(downloadWriteTimeout))
	return w.ResponseWriter.Write(b)
}

func toJSON(rows []Row) []FileJSON {
	out := make([]FileJSON, len(rows))
	for i, r := range rows {
		out[i] = FileJSON{Row: r, TsNs: r.TS.UnixNano()}
	}
	return out
}

func positive(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return def
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, err error) {
	code := http.StatusBadGateway
	if errors.Is(err, ErrFilter) {
		code = http.StatusBadRequest
	}
	writeJSON(w, code, map[string]string{"error": err.Error()})
}
