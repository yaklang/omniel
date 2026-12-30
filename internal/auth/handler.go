package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/yaklang/omniel/internal/api"
)

const (
	cookieName = "omniel_session"
	// csrfHeader must accompany every state-changing request made with the
	// session cookie (and logins). Cross-site pages cannot set it without a
	// CORS preflight, which this server never grants.
	csrfHeader  = "X-Requested-With"
	tokenPrefix = "omn_"
	maxBody     = 64 << 10
)

// hashSlots bounds concurrent password checks and changes: each takes
// argonMemory, and a login flood must not exhaust memory before throttling
// kicks in.
var hashSlots = make(chan struct{}, 4)

// hashInSlot is hashPassword for requests: it waits for a free hash slot.
func hashInSlot(pw string) string {
	hashSlots <- struct{}{}
	defer func() { <-hashSlots }()
	return hashPassword(pw)
}

type principal struct {
	user    string
	role    Role
	via     string // "session" or "token:<id>"
	session string
}

type principalKey struct{}

// UserFromContext returns the authenticated user and role of a request
// passed through Handler.
func UserFromContext(ctx context.Context) (user string, role Role, ok bool) {
	p, ok := ctx.Value(principalKey{}).(principal)
	return p.user, p.role, ok
}

// Handler serves the auth API under /api/v1/auth/ and guards every other
// /api/ route of next. Other paths (the web UI) pass through unauthenticated.
func (s *Service) Handler(next http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.Handle("POST /api/v1/auth/logout", s.require(RoleViewer, s.handleLogout))
	mux.Handle("GET /api/v1/auth/me", s.require(RoleViewer, s.handleMe))
	mux.Handle("POST /api/v1/auth/password", s.require(RoleViewer, s.handlePassword))
	mux.Handle("GET /api/v1/auth/tokens", s.require(RoleViewer, s.handleListTokens))
	mux.Handle("POST /api/v1/auth/tokens", s.require(RoleViewer, s.handleCreateToken))
	mux.Handle("DELETE /api/v1/auth/tokens/{id}", s.require(RoleViewer, s.handleDeleteOwnToken))
	mux.Handle("GET /api/v1/auth/users", s.require(RoleAdmin, s.handleListUsers))
	mux.Handle("POST /api/v1/auth/users", s.require(RoleAdmin, s.handleCreateUser))
	mux.Handle("PATCH /api/v1/auth/users/{name}", s.require(RoleAdmin, s.handleUpdateUser))
	mux.Handle("DELETE /api/v1/auth/users/{name}", s.require(RoleAdmin, s.handleDeleteUser))
	mux.Handle("DELETE /api/v1/auth/users/{name}/tokens/{id}", s.require(RoleAdmin, s.handleDeleteUserToken))
	mux.Handle("GET /api/v1/auth/audit", s.require(RoleAdmin, s.handleAudit))
	mux.HandleFunc("/api/v1/auth/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "unknown API endpoint")
	})
	mux.Handle("/api/", s.guard(next))
	mux.Handle("/", next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		mux.ServeHTTP(w, api.EscapeFlowID(r))
	})
}

// guard authorizes a request to next by policy and audits it. The mux
// has already cleaned the path, except for a raw Community ID.
func (s *Service) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rule := policy(r.Method, r.URL.Path)
		p, ok := s.authorize(w, r, rule.min)
		if !ok {
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, p))
		if rule.audit == "" {
			next.ServeHTTP(w, r)
			return
		}
		sw := &statusWriter{ResponseWriter: w}
		// Deferred: next aborts a failed download with a panic.
		detail := r.URL.RawQuery
		if rule.audit == "platform_update" {
			detail = ""
		}
		defer func() { s.record(r, p, rule.audit, r.URL.Path, detail, sw.code()) }()
		next.ServeHTTP(sw, r)
	})
}

func (s *Service) require(min Role, fn func(http.ResponseWriter, *http.Request, principal)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := s.authorize(w, r, min); ok {
			fn(w, r, p)
		}
	})
}

// authorize identifies the caller and checks min, writing 401 or 403 on
// failure. Denials of authenticated users are audited.
func (s *Service) authorize(w http.ResponseWriter, r *http.Request, min Role) (principal, bool) {
	p, err := s.authenticate(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return p, false
	}
	if p.session != "" && !safeMethod(r.Method) && r.Header.Get(csrfHeader) == "" {
		s.record(r, p, actionDenied, r.URL.Path, "missing "+csrfHeader, http.StatusForbidden)
		writeError(w, http.StatusForbidden, "missing "+csrfHeader+" header")
		return p, false
	}
	if !p.role.allows(min) {
		s.record(r, p, actionDenied, r.URL.Path, r.Method, http.StatusForbidden)
		writeError(w, http.StatusForbidden, fmt.Sprintf("requires role %s", min))
		return p, false
	}
	return p, true
}

var errUnauthenticated = errors.New("authentication required")

// authenticate accepts "Authorization: Bearer omn_..." or the session cookie.
// The role always comes from the current user record.
func (s *Service) authenticate(r *http.Request) (principal, error) {
	now := s.now()
	if h := r.Header.Get("Authorization"); h != "" {
		scheme, rest, ok := strings.Cut(h, " ")
		secret := strings.TrimLeft(rest, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(secret, tokenPrefix) {
			return principal{}, errors.New("unsupported Authorization header, use Bearer " + tokenPrefix + "...")
		}
		u, id, ok := s.users.byToken(secret, now)
		if !ok {
			return principal{}, errors.New("invalid or expired API token")
		}
		return principal{user: u.Name, role: u.Role, via: "token:" + id}, nil
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return principal{}, errUnauthenticated
	}
	name, ok := s.sessions.lookup(c.Value, now)
	if !ok {
		return principal{}, errors.New("session expired, log in again")
	}
	u, ok := s.users.get(name)
	if !ok {
		s.sessions.delete(c.Value)
		return principal{}, errUnauthenticated
	}
	return principal{user: u.Name, role: u.Role, via: "session", session: c.Value}, nil
}

type meResponse struct {
	User string `json:"user"`
	Role Role   `json:"role"`
	Via  string `json:"via"`
}

func (s *Service) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(csrfHeader) == "" {
		writeError(w, http.StatusForbidden, "missing "+csrfHeader+" header")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	u, status := s.checkCredentials(w, r, req.Username, req.Password, actionLogin)
	if status != http.StatusOK {
		return
	}
	now := s.now()
	id, exp := s.sessions.create(u.Name, now)
	// A change saved while the password was checked may have dropped the
	// user's sessions before this one existed.
	if cur, ok := s.users.get(u.Name); !ok || cur.Password != u.Password {
		s.sessions.delete(id)
		s.record(r, principal{user: u.Name}, actionLoginFailed, actionLogin, "", http.StatusUnauthorized)
		writeError(w, http.StatusUnauthorized, errBadCredentials.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: id, Path: "/", Expires: exp, MaxAge: int(exp.Sub(now).Seconds()),
		HttpOnly: true, Secure: s.secure(r), SameSite: http.SameSiteStrictMode,
	})
	p := principal{user: u.Name, role: u.Role, via: "session", session: id}
	s.record(r, p, actionLogin, "", "", http.StatusOK)
	writeJSON(w, http.StatusOK, meResponse{p.user, p.role, p.via})
}

// checkCredentials verifies a password under login throttling. On failure
// it writes the response and audits it; action names the attempt.
func (s *Service) checkCredentials(w http.ResponseWriter, r *http.Request, name, pw, action string) (userRecord, int) {
	now, ip := s.now(), s.clientIP(r)
	name = clip(name, maxNameLen) // a clipped name matches no user
	// The address counter survives a success: a known password must not
	// unlock guessing on other accounts.
	attempts := []attempt{{"user:" + name, userMaxFails, true}, {"ip:" + ip, ipMaxFails, false}}
	anon := principal{user: name}
	if key, d := s.limiter.begin(attempts, now); d > 0 {
		if s.limiter.firstRefusal(key, ip, now.Add(d), now) {
			s.record(r, anon, actionLoginLocked, action, "locked "+strings.SplitN(key, ":", 2)[0], http.StatusTooManyRequests)
		}
		w.Header().Set("Retry-After", strconv.Itoa(int(d.Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "too many failed attempts, try again later")
		return userRecord{}, http.StatusTooManyRequests
	}
	u, ok := s.users.get(name)
	hash := dummyHash
	if ok {
		hash = u.Password
	}
	hashSlots <- struct{}{}
	match := checkPassword(hash, pw)
	<-hashSlots
	failed := !match || !ok
	s.limiter.finish(attempts, failed, now)
	if failed {
		s.record(r, anon, actionLoginFailed, action, "", http.StatusUnauthorized)
		writeError(w, http.StatusUnauthorized, errBadCredentials.Error())
		return userRecord{}, http.StatusUnauthorized
	}
	return u, http.StatusOK
}

func (s *Service) handleLogout(w http.ResponseWriter, r *http.Request, p principal) {
	if p.session != "" {
		s.sessions.delete(p.session)
		http.SetCookie(w, &http.Cookie{
			Name: cookieName, Value: "", Path: "/", MaxAge: -1,
			HttpOnly: true, Secure: s.secure(r), SameSite: http.SameSiteStrictMode,
		})
	}
	s.record(r, p, actionLogout, "", "", http.StatusNoContent)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleMe(w http.ResponseWriter, _ *http.Request, p principal) {
	writeJSON(w, http.StatusOK, meResponse{p.user, p.role, p.via})
}

func (s *Service) handlePassword(w http.ResponseWriter, r *http.Request, p principal) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := validPassword(req.New); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	checked, status := s.checkCredentials(w, r, p.user, req.Current, actionPassword)
	if status != http.StatusOK {
		return
	}
	hash := hashInSlot(req.New) // outside update, which blocks every user lookup
	err := s.users.update(func(users map[string]*userRecord) error {
		u, ok := users[p.user]
		if !ok {
			return errNotFound
		}
		if u.Password != checked.Password {
			return errPasswordChanged
		}
		u.Password = hash
		return nil
	})
	if err != nil {
		s.writeUpdateError(w, err)
		return
	}
	s.sessions.dropUser(p.user, p.session)
	s.record(r, p, actionPassword, p.user, "", http.StatusNoContent)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleListTokens(w http.ResponseWriter, _ *http.Request, p principal) {
	for _, u := range s.users.list() {
		if u.Name == p.user {
			writeJSON(w, http.StatusOK, u.Tokens)
			return
		}
	}
	writeJSON(w, http.StatusOK, []Token{})
}

type newToken struct {
	Token
	Secret string `json:"token"` // shown only in this response
}

func (s *Service) handleCreateToken(w http.ResponseWriter, r *http.Request, p principal) {
	var req struct {
		Name        string `json:"name"`
		ExpiresDays int    `json:"expires_days"` // 0: never
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 64 || req.ExpiresDays < 0 || req.ExpiresDays > 3650 {
		writeError(w, http.StatusBadRequest, "token needs a name up to 64 bytes and expires_days between 0 and 3650")
		return
	}
	now := s.now()
	secret := tokenPrefix + base64.RawURLEncoding.EncodeToString(randomBytes(32))
	rec := tokenRecord{ID: fmt.Sprintf("%x", randomBytes(6)), Name: req.Name, Hash: tokenHash(secret), CreatedNs: now.UnixNano()}
	if req.ExpiresDays > 0 {
		rec.ExpiresNs = now.AddDate(0, 0, req.ExpiresDays).UnixNano()
	}
	err := s.users.update(func(users map[string]*userRecord) error {
		u, ok := users[p.user]
		if !ok {
			return errNotFound
		}
		u.Tokens = append(u.Tokens, rec)
		return nil
	})
	if err != nil {
		s.writeUpdateError(w, err)
		return
	}
	s.record(r, p, actionTokenCreate, p.user, rec.ID+" "+rec.Name, http.StatusCreated)
	writeJSON(w, http.StatusCreated, newToken{Token{rec.ID, rec.Name, rec.CreatedNs, rec.ExpiresNs}, secret})
}

func (s *Service) handleDeleteOwnToken(w http.ResponseWriter, r *http.Request, p principal) {
	s.deleteToken(w, r, p, p.user, r.PathValue("id"))
}

func (s *Service) handleDeleteUserToken(w http.ResponseWriter, r *http.Request, p principal) {
	s.deleteToken(w, r, p, r.PathValue("name"), r.PathValue("id"))
}

func (s *Service) deleteToken(w http.ResponseWriter, r *http.Request, p principal, user, id string) {
	err := s.users.update(func(users map[string]*userRecord) error {
		u, ok := users[user]
		if !ok {
			return errNotFound
		}
		for i, t := range u.Tokens {
			if t.ID == id {
				u.Tokens = append(u.Tokens[:i], u.Tokens[i+1:]...)
				return nil
			}
		}
		return errNotFound
	})
	if err != nil {
		s.writeUpdateError(w, err)
		return
	}
	s.record(r, p, actionTokenDelete, user, id, http.StatusNoContent)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleListUsers(w http.ResponseWriter, _ *http.Request, _ principal) {
	writeJSON(w, http.StatusOK, s.users.list())
}

func (s *Service) handleCreateUser(w http.ResponseWriter, r *http.Request, p principal) {
	var req struct {
		Name     string `json:"name"`
		Role     string `json:"role"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	role, err := parseRole(req.Role)
	if err == nil && !validName.MatchString(req.Name) {
		err = errors.New("user name must be 1 to 64 letters, digits, '.', '_' or '-'")
	}
	if err == nil && (req.Name == "." || req.Name == "..") {
		err = errors.New("user name cannot be '.' or '..'")
	}
	if err == nil {
		err = validPassword(req.Password)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rec := &userRecord{Name: req.Name, Role: role, Password: hashInSlot(req.Password), CreatedNs: s.now().UnixNano()}
	err = s.users.update(func(users map[string]*userRecord) error {
		if _, ok := users[req.Name]; ok {
			return errExists
		}
		users[req.Name] = rec
		return nil
	})
	if err != nil {
		s.writeUpdateError(w, err)
		return
	}
	s.record(r, p, actionUserCreate, req.Name, "role="+string(role), http.StatusCreated)
	writeJSON(w, http.StatusCreated, rec.view())
}

func (s *Service) handleUpdateUser(w http.ResponseWriter, r *http.Request, p principal) {
	name := r.PathValue("name")
	var req struct {
		Role     *string `json:"role"`
		Password *string `json:"password"`
		Disabled *bool   `json:"disabled"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	var changes []string
	var role Role
	var hash string
	if req.Role != nil {
		var err error
		if role, err = parseRole(*req.Role); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		changes = append(changes, "role="+string(role))
	}
	if req.Password != nil {
		if err := validPassword(*req.Password); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		hash = hashInSlot(*req.Password)
		changes = append(changes, "password")
	}
	if req.Disabled != nil {
		changes = append(changes, "disabled="+strconv.FormatBool(*req.Disabled))
	}
	var view User
	err := s.users.update(func(users map[string]*userRecord) error {
		u, ok := users[name]
		if !ok {
			return errNotFound
		}
		if role != "" {
			u.Role = role
		}
		if hash != "" {
			u.Password = hash
		}
		if req.Disabled != nil {
			u.Disabled = *req.Disabled
		}
		view = u.view()
		return nil
	})
	if err != nil {
		s.writeUpdateError(w, err)
		return
	}
	if hash != "" || view.Disabled {
		keep := ""
		if name == p.user && !view.Disabled {
			keep = p.session
		}
		s.sessions.dropUser(name, keep)
	}
	s.record(r, p, actionUserUpdate, name, strings.Join(changes, ","), http.StatusOK)
	writeJSON(w, http.StatusOK, view)
}

func (s *Service) handleDeleteUser(w http.ResponseWriter, r *http.Request, p principal) {
	name := r.PathValue("name")
	err := s.users.update(func(users map[string]*userRecord) error {
		if _, ok := users[name]; !ok {
			return errNotFound
		}
		delete(users, name)
		return nil
	})
	if err != nil {
		s.writeUpdateError(w, err)
		return
	}
	s.sessions.dropUser(name, "")
	s.record(r, p, actionUserDelete, name, "", http.StatusNoContent)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleAudit(w http.ResponseWriter, r *http.Request, _ principal) {
	q := r.URL.Query()
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit <= 0 {
		limit = 200
	}
	limit = min(limit, 2000)
	user, action := q.Get("user"), q.Get("action")
	events, err := s.audit.tail(limit, func(e *AuditEvent) bool {
		return (user == "" || e.User == user) && (action == "" || e.Action == action)
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *Service) writeUpdateError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, errExists), errors.Is(err, errLastAdmin), errors.Is(err, errPasswordChanged):
		writeError(w, http.StatusConflict, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

func (s *Service) record(r *http.Request, p principal, action, target, detail string, status int) {
	s.audit.write(AuditEvent{
		TimeNs: s.now().UnixNano(), User: p.user, Role: p.role, Via: p.via, IP: s.clientIP(r),
		Action: action, Target: target, Detail: detail, Status: status,
	})
}

// clientIP is the peer address, or with trust_proxy the address the
// proxy appended last to X-Forwarded-For, on the same line or on another.
// An entry that is not an IP address, with or without a port, is ignored.
func (s *Service) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		xff := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
		last := strings.TrimSpace(xff[strings.LastIndexByte(xff, ',')+1:])
		ip, err := netip.ParseAddr(last)
		if err != nil {
			ap, _ := netip.ParseAddrPort(last)
			ip = ap.Addr()
		}
		if ip.IsValid() {
			return ip.WithZone("").String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Service) secure(r *http.Request) bool {
	return r.TLS != nil || (s.cfg.TrustProxy && r.Header.Get("X-Forwarded-Proto") == "https")
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// statusWriter records the response status for the audit log.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) code() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}
