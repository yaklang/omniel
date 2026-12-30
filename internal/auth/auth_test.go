package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/yaklang/omniel/internal/api"
)

const adminPW = "admin-password-1"

type env struct {
	t     *testing.T
	s     *Service
	h     http.Handler
	clock time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	s, err := Open(Config{Dir: t.TempDir(), TLS: TLSOff, SessionTTL: time.Hour, InitialAdminPassword: adminPW})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	e := &env{t: t, s: s, clock: time.Unix(1_800_000_000, 0)}
	s.now = func() time.Time { return e.clock }
	web := fstest.MapFS{"index.html": {Data: []byte("<html></html>")}}
	e.h = s.Handler(api.NewServer(api.ServerConfig{WebFS: web}))
	return e
}

// cred is a session cookie value or an API token ("omn_...").
func (e *env) do(method, target, cred string, body any) *httptest.ResponseRecorder {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	r := httptest.NewRequest(method, target, rd)
	r.RemoteAddr = "192.0.2.10:40000"
	switch {
	case strings.HasPrefix(cred, tokenPrefix):
		r.Header.Set("Authorization", "Bearer "+cred)
	case cred != "":
		r.AddCookie(&http.Cookie{Name: cookieName, Value: cred})
		r.Header.Set(csrfHeader, "omniel")
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func (e *env) login(user, pw string) (string, int) {
	e.t.Helper()
	r := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{"username":"`+user+`","password":"`+pw+`"}`))
	r.RemoteAddr = "192.0.2.10:40000"
	r.Header.Set(csrfHeader, "omniel")
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName {
			if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
				e.t.Fatalf("cookie flags %+v", c)
			}
			return c.Value, w.Code
		}
	}
	return "", w.Code
}

func (e *env) mustLogin(user, pw string) string {
	e.t.Helper()
	c, code := e.login(user, pw)
	if code != http.StatusOK || c == "" {
		e.t.Fatalf("login %s: %d", user, code)
	}
	return c
}

func (e *env) addUser(admin, name string, role Role) string {
	e.t.Helper()
	pw := name + "-password-1"
	if w := e.do("POST", "/api/v1/auth/users", admin, map[string]string{"name": name, "role": string(role), "password": pw}); w.Code != http.StatusCreated {
		e.t.Fatalf("create %s: %d %s", name, w.Code, w.Body)
	}
	return e.mustLogin(name, pw)
}

func (e *env) auditActions() map[string][]AuditEvent {
	e.t.Helper()
	events, err := e.s.audit.tail(1000, func(*AuditEvent) bool { return true })
	if err != nil {
		e.t.Fatal(err)
	}
	m := map[string][]AuditEvent{}
	for _, ev := range events {
		m[ev.Action] = append(m[ev.Action], ev)
	}
	return m
}

func TestPermissionMatrix(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	analyst := e.addUser(admin, "ana", RoleAnalyst)
	viewer := e.addUser(admin, "vic", RoleViewer)

	var flows api.PageResult[api.Flow]
	if w := e.do("GET", "/api/v1/flows?page_size=1", admin, nil); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &flows) != nil || len(flows.Items) == 0 {
		t.Fatalf("flows: %d %s", w.Code, w.Body)
	}
	cid := url.QueryEscape(flows.Items[0].CommunityID)

	const (
		ok     = 0 // anything but 401/403
		denied = http.StatusForbidden
	)
	cases := []struct {
		method, path           string
		viewer, analyst, admin int
		anonymousAllowed       bool
	}{
		{"GET", "/api/v1/health", ok, ok, ok, false},
		{"GET", "/api/v1/overview", ok, ok, ok, false},
		{"GET", "/api/v1/alerts", ok, ok, ok, false},
		{"GET", "/api/v1/flows", denied, ok, ok, false},
		{"GET", "/api/v1/flows/detail?community_id=" + cid, denied, ok, ok, false},
		{"GET", "/api/v1/flows/" + url.PathEscape(flows.Items[0].CommunityID), denied, ok, ok, false},
		{"GET", "/api/v1/flows/pcap?community_id=" + cid, denied, ok, ok, false},
		{"HEAD", "/api/v1/flows/pcap?community_id=" + cid, denied, ok, ok, false},
		{"GET", "/api/v1/protocols", denied, ok, ok, false},
		{"GET", "/api/v1/files", denied, ok, ok, false},
		{"GET", "/api/v1/files/download?sha256=00", denied, ok, ok, false},
		{"GET", "/api/v1/not-yet-mapped", denied, ok, ok, false},
		{"POST", "/api/v1/not-yet-mapped", denied, denied, ok, false},
		{"GET", "/api/v1/auth/me", ok, ok, ok, false},
		{"GET", "/api/v1/auth/tokens", ok, ok, ok, false},
		{"GET", "/api/v1/auth/users", denied, denied, ok, false},
		{"POST", "/api/v1/auth/users", denied, denied, ok, false},
		{"PATCH", "/api/v1/auth/users/ana", denied, denied, ok, false},
		{"DELETE", "/api/v1/auth/users/nobody", denied, denied, ok, false},
		{"DELETE", "/api/v1/auth/users/ana/tokens/x", denied, denied, ok, false},
		{"GET", "/api/v1/auth/audit", denied, denied, ok, false},
		{"GET", "/", ok, ok, ok, true},
		{"GET", "/flows", ok, ok, ok, true},
	}
	for _, c := range cases {
		for _, who := range []struct {
			name, cred string
			want       int
		}{{"viewer", viewer, c.viewer}, {"analyst", analyst, c.analyst}, {"admin", admin, c.admin}} {
			got := e.do(c.method, c.path, who.cred, map[string]any{}).Code
			if who.want == ok && (got == 401 || got == 403) || who.want != ok && got != who.want {
				t.Errorf("%s %s as %s: %d, want %d", c.method, c.path, who.name, got, who.want)
			}
		}
		got := e.do(c.method, c.path, "", nil).Code
		if c.anonymousAllowed == (got == 401) {
			t.Errorf("%s %s anonymous: %d", c.method, c.path, got)
		}
	}

	// Each role's PCAP download outcome is audited; denials too.
	acts := e.auditActions()
	if n := len(acts[actionPCAP]); n != 4 {
		t.Errorf("pcap_download audited %d times, want 4 (GET+HEAD by analyst and admin)", n)
	}
	if ev := acts[actionPCAP][0]; ev.User != "admin" || ev.Detail != "community_id="+cid || ev.Status != 200 || ev.IP != "192.0.2.10" {
		t.Errorf("pcap audit %+v", ev)
	}
	if n := len(acts[actionFileDownload]); n != 2 {
		t.Errorf("file_download audited %d times, want 2", n)
	}
	if len(acts[actionDenied]) == 0 || len(acts[actionQuery]) == 0 {
		t.Errorf("audit actions %v", acts)
	}
}

func TestAssetQueryEvents(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	analyst := e.addUser(admin, "ana", RoleAnalyst)
	e.h = e.s.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for i, tc := range []struct{ path, query string }{
		{"/api/v1/assets", "service=443"},
		{"/api/v1/assets/detail", "ip=192.0.2.1"},
	} {
		if w := e.do("GET", tc.path+"?"+tc.query, analyst, nil); w.Code != http.StatusOK {
			t.Fatalf("%s: got %d, want 200", tc.path, w.Code)
		}
		events := e.auditActions()[actionQuery]
		if len(events) != i+1 || events[0].Target != tc.path || events[0].Detail != tc.query {
			t.Errorf("%s: query events %+v", tc.path, events)
		}
	}
}

func TestUncleanPathsCannotSkipPolicy(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	viewer := e.addUser(admin, "vic", RoleViewer)
	for _, p := range []string{
		"/api/v1/alerts/../flows/pcap?community_id=x",
		"/api/v1/overview/../../v1/flows",
		"//api/v1/flows",
		"/api/v1/alerts%2F..%2Fflows",
		"/api/v1/./flows",
	} {
		w := e.do("GET", p, viewer, nil)
		if w.Code == 200 {
			t.Errorf("viewer GET %s: 200 %s", p, w.Body)
		}
	}
}

func TestLoginThrottling(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < userMaxFails; i++ {
		if _, code := e.login("admin", "wrong-password"); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, code)
		}
	}
	if _, code := e.login("admin", adminPW); code != http.StatusTooManyRequests {
		t.Fatalf("locked account with right password: %d", code)
	}
	e.clock = e.clock.Add(lockDuration + time.Second)
	e.mustLogin("admin", adminPW)

	// Unknown users fail the same way and lock the client address.
	for i := 0; i < ipMaxFails; i++ {
		e.login("nobody"+string(rune('a'+i)), "wrong-password")
	}
	if _, code := e.login("admin", adminPW); code != http.StatusTooManyRequests {
		t.Fatalf("locked address: %d", code)
	}
	acts := e.auditActions()
	if len(acts[actionLoginFailed]) != userMaxFails+ipMaxFails || len(acts[actionLoginLocked]) != 2 || len(acts[actionLogin]) != 1 {
		t.Fatalf("audit %d failed, %d locked, %d ok", len(acts[actionLoginFailed]), len(acts[actionLoginLocked]), len(acts[actionLogin]))
	}
}

// loginAll sends one login per user name at the same time and counts the
// response codes.
func (e *env) loginAll(users []string, pw string) map[int]int {
	e.t.Helper()
	codes := make([]int, len(users))
	var wg sync.WaitGroup
	for i, u := range users {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, codes[i] = e.login(u, pw)
		}()
	}
	wg.Wait()
	n := map[int]int{}
	for _, c := range codes {
		n[c]++
	}
	return n
}

func TestLoginThrottlingCountsConcurrentAttempts(t *testing.T) {
	e := newEnv(t)
	var sameUser, manyUsers []string
	for range 2 * userMaxFails {
		sameUser = append(sameUser, "admin")
	}
	for i := range ipMaxFails + 5 {
		manyUsers = append(manyUsers, "nobody"+strconv.Itoa(i))
	}
	for round := range 30 {
		// Correct passwords are never refused, however many arrive at once.
		if n := e.loginAll(sameUser, adminPW); n[http.StatusOK] != len(sameUser) {
			t.Fatalf("round %d: right password: %v", round, n)
		}
		if n := e.loginAll(sameUser, "wrong-password"); n[http.StatusUnauthorized] != userMaxFails || n[http.StatusTooManyRequests] != len(sameUser)-userMaxFails {
			t.Fatalf("round %d: one user: %v", round, n)
		}
		e.clock = e.clock.Add(lockDuration + time.Second)
		if n := e.loginAll(manyUsers, "wrong-password"); n[http.StatusUnauthorized] != ipMaxFails || n[http.StatusTooManyRequests] != len(manyUsers)-ipMaxFails {
			t.Fatalf("round %d: one address: %v", round, n)
		}
		e.clock = e.clock.Add(lockDuration + time.Second)
	}
	for key, s := range e.s.limiter.m {
		if s.pending != 0 {
			t.Errorf("%s: %d attempts left pending", key, s.pending)
		}
	}
}

func TestLimiterStaysBelowCap(t *testing.T) {
	l, now := newLimiter(), time.Now()
	fail := func(key string, n int) {
		for range n {
			a := []attempt{{key, userMaxFails, true}}
			if k, _ := l.begin(a, now); k != "" {
				t.Fatalf("%s is locked", k)
			}
			l.finish(a, true, now)
		}
	}
	fail("user:locked", userMaxFails)
	pending := []attempt{{"user:pending", userMaxFails, true}}
	l.begin(pending, now)
	for i := range limiterCap + 500 {
		now = now.Add(time.Millisecond)
		fail("user:"+strconv.Itoa(i), 1)
		if len(l.m) > limiterCap {
			t.Fatalf("%d entries, cap %d", len(l.m), limiterCap)
		}
	}
	// The oldest failures made room, not the lock or the attempt under way.
	if l.m["user:0"] != nil || l.m["user:"+strconv.Itoa(limiterCap+499)] == nil {
		t.Error("newer failures evicted before older ones")
	}
	if key, _ := l.begin([]attempt{{"user:locked", userMaxFails, true}}, now); key == "" {
		t.Error("lock evicted")
	}
	l.finish(pending, true, now)
	if s := l.m["user:pending"]; s == nil || s.pending != 0 || s.fails != 1 {
		t.Errorf("attempt under way: %+v", s)
	}

	// Refusal marks are bounded too and never displace a lock.
	for i := range limiterCap + 500 {
		l.firstRefusal("user:locked", strconv.Itoa(i), now.Add(time.Minute), now)
	}
	if len(l.m) > limiterCap || l.m["user:locked"] == nil {
		t.Errorf("%d entries, lock kept: %v", len(l.m), l.m["user:locked"] != nil)
	}
	// With every key locked the oldest lock goes.
	l, now = newLimiter(), time.Now()
	for i := range limiterCap + 1 {
		now = now.Add(time.Millisecond)
		fail("user:"+strconv.Itoa(i), userMaxFails)
	}
	if len(l.m) != limiterCap || l.m["user:0"] != nil || l.m["user:1"] == nil {
		t.Errorf("%d locked entries", len(l.m))
	}
}

func TestAuditBoundsNames(t *testing.T) {
	e := newEnv(t)
	long := strings.Repeat("a", 1000)
	if _, code := e.login(long, "wrong-password"); code != http.StatusUnauthorized {
		t.Fatalf("login: %d", code)
	}
	if ev := e.auditActions()[actionLoginFailed][0]; ev.User != long[:maxNameLen]+"…" {
		t.Errorf("login user recorded with %d bytes", len(ev.User))
	}
	for key := range e.s.limiter.m {
		if len(key) > 2*maxNameLen {
			t.Errorf("limiter key of %d bytes", len(key))
		}
	}

	admin := e.mustLogin("admin", adminPW)
	viewer := e.addUser(admin, "vic", RoleViewer)
	e.do("GET", "/api/v1/"+long, viewer, nil)
	if ev := e.auditActions()[actionDenied][0]; ev.Target != ("/api/v1/" + long)[:auditFieldMax]+"…" {
		t.Errorf("target recorded with %d bytes", len(ev.Target))
	}
}

func TestLockoutAuditedOncePerAddress(t *testing.T) {
	e := newEnv(t)
	from := func(ip string) int {
		r := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"wrong-password"}`))
		r.RemoteAddr = ip + ":40000"
		r.Header.Set(csrfHeader, "omniel")
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		return w.Code
	}
	for lock := 1; lock <= 2; lock++ {
		for range userMaxFails {
			from("192.0.2.10")
		}
		e.clock = e.clock.Add(lockDuration / 2)
		for range 3 {
			for _, ip := range []string{"192.0.2.10", "192.0.2.11"} {
				if code := from(ip); code != http.StatusTooManyRequests {
					t.Fatalf("locked login: %d", code)
				}
			}
		}
		evs := e.auditActions()[actionLoginLocked]
		if len(evs) != 2*lock || evs[0].IP != "192.0.2.11" || evs[1].IP != "192.0.2.10" {
			t.Fatalf("lock %d: audit %+v", lock, evs)
		}
		e.clock = e.clock.Add(lockDuration/2 + time.Second)
	}
}

// With trust_proxy the client address is the last X-Forwarded-For entry if
// that is an IP address, else the peer address.
func TestClientIPBehindProxy(t *testing.T) {
	s := &Service{cfg: Config{TrustProxy: true}}
	for xff, want := range map[string]string{
		"":                             "192.0.2.10",
		"198.51.100.7":                 "198.51.100.7",
		"203.0.113.1, 198.51.100.7":    "198.51.100.7",
		"198.51.100.7:51000":           "198.51.100.7",
		"2001:DB8:0::1":                "2001:db8::1",
		"[2001:db8::1]:51000":          "2001:db8::1",
		"fe80::1%zone":                 "fe80::1",
		"unknown":                      "192.0.2.10",
		"198.51.100.7,":                "192.0.2.10",
		"198.51.100.7, not-an-address": "192.0.2.10",
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "192.0.2.10:40000"
		r.Header.Set("X-Forwarded-For", xff)
		if got := s.clientIP(r); got != want {
			t.Errorf("X-Forwarded-For %q: client %q, want %q", xff, got, want)
		}
	}
}

// A proxy may append its entry as another X-Forwarded-For line.
func TestClientIPForwardedLines(t *testing.T) {
	s := &Service{cfg: Config{TrustProxy: true}}
	for _, c := range []struct {
		lines []string
		want  string
	}{
		{nil, "192.0.2.10"},
		{[]string{"203.0.113.1", "198.51.100.7"}, "198.51.100.7"},
		{[]string{"203.0.113.1", "203.0.113.2, 198.51.100.7"}, "198.51.100.7"},
		{[]string{"203.0.113.1", "unknown"}, "192.0.2.10"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "192.0.2.10:40000"
		for _, l := range c.lines {
			r.Header.Add("X-Forwarded-For", l)
		}
		if got := s.clientIP(r); got != c.want {
			t.Errorf("X-Forwarded-For %q: client %q, want %q", c.lines, got, c.want)
		}
	}
}

func TestCSRFHeaderRequiredForCookies(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	body := `{"name":"x1","role":"viewer","password":"x1-password-1"}`
	r := httptest.NewRequest("POST", "/api/v1/auth/users", strings.NewReader(body))
	r.AddCookie(&http.Cookie{Name: cookieName, Value: admin})
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cookie POST without %s: %d", csrfHeader, w.Code)
	}
	r = httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"`+adminPW+`"}`))
	w = httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("login without %s: %d", csrfHeader, w.Code)
	}
}

func TestCreateUserRejectsDotSegments(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	for _, name := range []string{".", ".."} {
		body := map[string]string{"name": name, "role": "viewer", "password": "viewer-password"}
		if w := e.do("POST", "/api/v1/auth/users", admin, body); w.Code != http.StatusBadRequest {
			t.Errorf("create %q: got %d, want 400", name, w.Code)
		}
	}
	e.addUser(admin, "a.b", RoleViewer)
}

func TestUserChangesTakeEffect(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	ana := e.addUser(admin, "ana", RoleAnalyst)

	if w := e.do("PATCH", "/api/v1/auth/users/ana", admin, map[string]any{"role": "viewer"}); w.Code != 200 {
		t.Fatalf("demote: %d %s", w.Code, w.Body)
	}
	if code := e.do("GET", "/api/v1/flows", ana, nil).Code; code != http.StatusForbidden {
		t.Fatalf("demoted session reads flows: %d", code)
	}
	if w := e.do("PATCH", "/api/v1/auth/users/ana", admin, map[string]any{"disabled": true}); w.Code != 200 {
		t.Fatalf("disable: %d", w.Code)
	}
	if code := e.do("GET", "/api/v1/overview", ana, nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("disabled session: %d", code)
	}
	if _, code := e.login("ana", "ana-password-1"); code != http.StatusUnauthorized {
		t.Fatalf("disabled login: %d", code)
	}

	// The last enabled admin cannot lock itself out.
	for _, req := range []map[string]any{{"role": "analyst"}, {"disabled": true}} {
		if w := e.do("PATCH", "/api/v1/auth/users/admin", admin, req); w.Code != http.StatusConflict {
			t.Fatalf("last admin %v: %d", req, w.Code)
		}
	}
	if code := e.do("DELETE", "/api/v1/auth/users/admin", admin, nil).Code; code != http.StatusConflict {
		t.Fatalf("delete last admin: %d", code)
	}

	// A password change ends the user's other sessions, not the current one.
	other := e.mustLogin("admin", adminPW)
	if w := e.do("POST", "/api/v1/auth/password", admin, map[string]string{"current": adminPW, "new": "new-admin-password"}); w.Code != http.StatusNoContent {
		t.Fatalf("password: %d %s", w.Code, w.Body)
	}
	if code := e.do("GET", "/api/v1/auth/me", other, nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("other session after password change: %d", code)
	}
	if code := e.do("GET", "/api/v1/auth/me", admin, nil).Code; code != 200 {
		t.Fatalf("own session after password change: %d", code)
	}
	if code := e.do("POST", "/api/v1/auth/logout", admin, nil).Code; code != http.StatusNoContent {
		t.Fatalf("logout: %d", code)
	}
	if code := e.do("GET", "/api/v1/auth/me", admin, nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("after logout: %d", code)
	}
	e.mustLogin("admin", "new-admin-password")
}

// Disabling an account ends all its sessions, also the one used to do it.
func TestSelfDisableEndsSession(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	bob := e.addUser(admin, "bob", RoleAdmin)
	if w := e.do("PATCH", "/api/v1/auth/users/admin", admin, map[string]any{"disabled": true}); w.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", w.Code, w.Body)
	}
	if w := e.do("PATCH", "/api/v1/auth/users/admin", bob, map[string]any{"disabled": false}); w.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", w.Code, w.Body)
	}
	if code := e.do("GET", "/api/v1/auth/me", admin, nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("session from before the account was disabled: %d", code)
	}

	// Resetting one's own password keeps the current session.
	admin = e.mustLogin("admin", adminPW)
	if w := e.do("PATCH", "/api/v1/auth/users/admin", admin, map[string]any{"password": "new-admin-password"}); w.Code != http.StatusOK {
		t.Fatalf("password: %d %s", w.Code, w.Body)
	}
	if code := e.do("GET", "/api/v1/auth/me", admin, nil).Code; code != http.StatusOK {
		t.Fatalf("own session after password reset: %d", code)
	}
}

// duringPasswordCheck runs fn while the given requests, started by it, wait
// to verify a password they have looked up already.
func duringPasswordCheck(fn func(), requests ...func()) {
	for range cap(hashSlots) {
		hashSlots <- struct{}{}
	}
	var wg sync.WaitGroup
	for _, req := range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req()
		}()
	}
	time.Sleep(20 * time.Millisecond) // let them reach the wait
	fn()
	for range cap(hashSlots) {
		<-hashSlots
	}
	wg.Wait()
}

// resetPassword saves a reset as handleUpdateUser does, but without a hash
// slot, so it also works inside duringPasswordCheck.
func (e *env) resetPassword(name, pw string) {
	e.t.Helper()
	hash := hashPassword(pw)
	err := e.s.users.update(func(users map[string]*userRecord) error {
		users[name].Password = hash
		return nil
	})
	if err != nil {
		e.t.Fatal(err)
	}
	e.s.sessions.dropUser(name, "")
}

func TestPasswordResetEndsConcurrentLogin(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	e.addUser(admin, "vic", RoleViewer)
	pw := "vic-password-1"
	for round := range 30 {
		next := fmt.Sprintf("reset-password-%d", round)
		var cookie string
		var code int
		duringPasswordCheck(func() {
			e.resetPassword("vic", next)
		}, func() { cookie, code = e.login("vic", pw) })
		if code != http.StatusUnauthorized || cookie != "" {
			t.Fatalf("round %d: login with the replaced password %d", round, code)
		}
		for id, s := range e.s.sessions.m {
			if s.user == "vic" {
				t.Fatalf("round %d: session %s left", round, id)
			}
		}
		e.mustLogin("vic", next)
		pw = next
	}
}

func TestPasswordChangeKeepsConcurrentReset(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	vic := e.addUser(admin, "vic", RoleViewer)
	pw := "vic-password-1"
	for round := range 30 {
		next := fmt.Sprintf("reset-password-%d", round)
		var change int
		duringPasswordCheck(func() {
			e.resetPassword("vic", next)
		}, func() {
			change = e.do("POST", "/api/v1/auth/password", vic, map[string]string{"current": pw, "new": "own-password-1"}).Code
		})
		if change != http.StatusConflict {
			t.Fatalf("round %d: change %d", round, change)
		}
		vic = e.mustLogin("vic", next)
		pw = next
	}
}

func TestConcurrentPasswordChangesApplyOnce(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	vic := e.addUser(admin, "vic", RoleViewer)
	pw := "vic-password-1"
	for round := range 30 {
		var codes [2]int
		next := [2]string{fmt.Sprintf("first-password-%d", round), fmt.Sprintf("second-password-%d", round)}
		change := func(i int) func() {
			return func() {
				codes[i] = e.do("POST", "/api/v1/auth/password", vic, map[string]string{"current": pw, "new": next[i]}).Code
			}
		}
		duringPasswordCheck(func() {}, change(0), change(1))
		won := 0
		if codes[1] == http.StatusNoContent {
			won = 1
		}
		if codes[won] != http.StatusNoContent || codes[1-won] == http.StatusNoContent {
			t.Fatalf("round %d: %v", round, codes)
		}
		pw = next[won]
		vic = e.mustLogin("vic", pw)
	}
}

// saltReader calls fn whenever a password hash draws its salt.
type saltReader struct {
	io.Reader
	fn func()
}

func (r saltReader) Read(b []byte) (int, error) {
	if len(b) == argonSaltLen {
		r.fn()
	}
	return r.Reader.Read(b)
}

func TestPasswordChangeHashesOutsideUserLock(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	hashes, locked, slots := 0, false, 0
	orig := rand.Reader
	t.Cleanup(func() { rand.Reader = orig })
	rand.Reader = saltReader{orig, func() {
		hashes++
		slots = len(hashSlots)
		if !e.s.users.mu.TryRLock() {
			locked = true
			return
		}
		e.s.users.mu.RUnlock()
	}}
	code := e.do("POST", "/api/v1/auth/password", admin, map[string]string{"current": adminPW, "new": "admin-password-2"}).Code
	if code != http.StatusNoContent || hashes != 1 {
		t.Fatalf("change %d, %d hashes", code, hashes)
	}
	if locked {
		t.Error("user table locked while hashing")
	}
	if slots != 1 {
		t.Errorf("%d hash slots taken while hashing, want 1", slots)
	}
	e.mustLogin("admin", "admin-password-2")
}

func TestAdminPasswordHashesTakeSlot(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	var slots []int
	orig := rand.Reader
	t.Cleanup(func() { rand.Reader = orig })
	rand.Reader = saltReader{orig, func() { slots = append(slots, len(hashSlots)) }}
	create := e.do("POST", "/api/v1/auth/users", admin, map[string]string{"name": "vic", "role": "viewer", "password": "vic-password-1"}).Code
	reset := e.do("PATCH", "/api/v1/auth/users/vic", admin, map[string]string{"password": "vic-password-2"}).Code
	if create != http.StatusCreated || reset != http.StatusOK {
		t.Fatalf("create %d, reset %d", create, reset)
	}
	if !slices.Equal(slots, []int{1, 1}) {
		t.Errorf("hash slots taken while hashing %v, want [1 1]", slots)
	}
	if n := len(hashSlots); n != 0 {
		t.Errorf("%d hash slots still taken", n)
	}
	e.mustLogin("vic", "vic-password-2")
}

func TestAPITokens(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	ana := e.addUser(admin, "ana", RoleAnalyst)

	var tok newToken
	w := e.do("POST", "/api/v1/auth/tokens", ana, map[string]any{"name": "export script", "expires_days": 1})
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &tok) != nil || !strings.HasPrefix(tok.Secret, tokenPrefix) {
		t.Fatalf("create token: %d %s", w.Code, w.Body)
	}
	if code := e.do("GET", "/api/v1/flows", tok.Secret, nil).Code; code != 200 {
		t.Fatalf("token query: %d", code)
	}
	if code := e.do("GET", "/api/v1/auth/users", tok.Secret, nil).Code; code != http.StatusForbidden {
		t.Fatalf("analyst token on users: %d", code)
	}
	// Tokens need no CSRF header.
	r := httptest.NewRequest("POST", "/api/v1/auth/tokens", strings.NewReader(`{"name":"second"}`))
	r.Header.Set("Authorization", "Bearer "+tok.Secret)
	rw := httptest.NewRecorder()
	e.h.ServeHTTP(rw, r)
	if rw.Code != http.StatusCreated {
		t.Fatalf("token POST: %d %s", rw.Code, rw.Body)
	}

	stored, _ := os.ReadFile(filepath.Join(e.s.cfg.Dir, "users.json"))
	if bytes.Contains(stored, []byte(tok.Secret)) || bytes.Contains(stored, []byte(adminPW)) {
		t.Fatal("users.json holds a secret in clear")
	}

	e.clock = e.clock.Add(25 * time.Hour)
	if code := e.do("GET", "/api/v1/flows", tok.Secret, nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("expired token: %d", code)
	}
	e.clock = e.clock.Add(-25 * time.Hour)
	if code := e.do("DELETE", "/api/v1/auth/users/ana/tokens/"+tok.ID, admin, nil).Code; code != http.StatusNoContent {
		t.Fatalf("admin revokes token: %d", code)
	}
	if code := e.do("GET", "/api/v1/flows", tok.Secret, nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("revoked token: %d", code)
	}
	if code := e.do("GET", "/api/v1/flows", "omn_bogus", nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("bogus token: %d", code)
	}
}

func TestBearerHeaderSchemeAndSpaces(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	ana := e.addUser(admin, "ana", RoleAnalyst)

	var tok newToken
	w := e.do("POST", "/api/v1/auth/tokens", ana, map[string]any{"name": "bearer-case"})
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &tok) != nil {
		t.Fatalf("create token: %d %s", w.Code, w.Body)
	}

	for _, header := range []string{
		"Bearer " + tok.Secret,
		"bearer " + tok.Secret,
		"BEARER " + tok.Secret,
		"bEaReR " + tok.Secret,
		"Bearer  " + tok.Secret,
		"bearer   " + tok.Secret,
	} {
		r := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
		r.Header.Set("Authorization", header)
		rw := httptest.NewRecorder()
		e.h.ServeHTTP(rw, r)
		if rw.Code != http.StatusOK {
			t.Errorf("Authorization %q: got %d, want 200 (%s)", header, rw.Code, rw.Body)
		}
	}

	for _, header := range []string{
		"Bearer",
		"Bearer" + tok.Secret,
		"Bearer   ",
		"Bearer\t" + tok.Secret,
		"Basic " + tok.Secret,
		"Bearer not-a-token",
	} {
		r := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
		r.Header.Set("Authorization", header)
		rw := httptest.NewRecorder()
		e.h.ServeHTTP(rw, r)
		if rw.Code != http.StatusUnauthorized {
			t.Errorf("Authorization %q: got %d, want 401", header, rw.Code)
		}
	}
}

func TestAuditEndpoint(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	e.login("admin", "wrong-password")
	e.do("GET", "/api/v1/alerts?severity=high&q=beacon", admin, nil)
	e.addUser(admin, "vic", RoleViewer)

	var events []AuditEvent
	w := e.do("GET", "/api/v1/auth/audit?action=query", admin, nil)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &events) != nil || len(events) != 1 {
		t.Fatalf("audit: %d %s", w.Code, w.Body)
	}
	if ev := events[0]; ev.Target != "/api/v1/alerts" || ev.Detail != "severity=high&q=beacon" || ev.Role != RoleAdmin || ev.Via != "session" {
		t.Fatalf("query event %+v", ev)
	}
	w = e.do("GET", "/api/v1/auth/audit?limit=3", admin, nil)
	json.Unmarshal(w.Body.Bytes(), &events)
	if len(events) != 3 || events[0].Action != actionLogin || events[0].User != "vic" || events[1].Action != actionUserCreate {
		t.Fatalf("newest first: %+v", events)
	}
}

func TestAuditAfterPartialLine(t *testing.T) {
	for name, old := range map[string]string{
		"partial":    `{"ts_ns":1,"action":"lo`,
		"no newline": `{"ts_ns":1,"action":"logout"}`,
		"complete":   `{"ts_ns":1,"action":"logout"}` + "\n",
		"empty":      "",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.log")
			if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
				t.Fatal(err)
			}
			a, err := openAudit(path)
			if err != nil {
				t.Fatal(err)
			}
			defer a.close()
			a.write(AuditEvent{TimeNs: 2, Action: actionLogin})
			a.write(AuditEvent{TimeNs: 3, Action: actionQuery})
			var want []int64
			if json.Valid([]byte(old)) {
				want = []int64{3, 2, 1}
			} else {
				want = []int64{3, 2}
			}
			events, err := a.tail(10, func(*AuditEvent) bool { return true })
			if err != nil {
				t.Fatal(err)
			}
			var got []int64
			for _, e := range events {
				got = append(got, e.TimeNs)
			}
			if !slices.Equal(got, want) {
				t.Errorf("events %v, want %v", got, want)
			}
			if b, _ := os.ReadFile(path); bytes.HasPrefix(b, []byte("\n")) || bytes.Contains(b, []byte("\n\n")) {
				t.Errorf("empty line in %q", b)
			}
		})
	}
}

func TestAbortedDownloadIsAudited(t *testing.T) {
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	e.h = e.s.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		panic(http.ErrAbortHandler)
	}))
	func() {
		defer func() {
			if p := recover(); p != http.ErrAbortHandler {
				t.Errorf("recovered %v, want http.ErrAbortHandler", p)
			}
		}()
		e.do("GET", "/api/v1/flows/pcap?community_id=1:abc", admin, nil)
	}()
	if evs := e.auditActions()[actionPCAP]; len(evs) != 1 || evs[0].Status != http.StatusOK {
		t.Errorf("audit events %+v, want one with status 200", evs)
	}
}

func TestRestartKeepsUsers(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{Dir: dir, TLS: TLSOff, SessionTTL: time.Hour}
	s, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	first, _ := os.ReadFile(filepath.Join(dir, "users.json"))
	cfg.InitialAdminPassword = adminPW // ignored: users exist
	if s, err = Open(cfg); err != nil {
		t.Fatal(err)
	}
	s.Close()
	again, _ := os.ReadFile(filepath.Join(dir, "users.json"))
	if !bytes.Equal(first, again) || !bytes.Contains(first, []byte(`"role": "admin"`)) {
		t.Fatalf("users.json changed on restart:\n%s\n%s", first, again)
	}
}

func TestSelfSignedHTTPS(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{Dir: dir, TLS: TLSSelfSigned, SessionTTL: time.Hour, InitialAdminPassword: adminPW}
	s, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cert, _ := os.ReadFile(filepath.Join(dir, "tls.crt"))
	s2, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s2.Close()
	if again, _ := os.ReadFile(filepath.Join(dir, "tls.crt")); len(cert) == 0 || !bytes.Equal(cert, again) {
		t.Fatal("self-signed certificate not reused")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: s.Handler(api.NewServer(api.ServerConfig{}))}
	go srv.Serve(s.Listener(ln))
	defer srv.Close()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	req, _ := http.NewRequest("POST", "https://"+ln.Addr().String()+"/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"`+adminPW+`"}`))
	req.Header.Set(csrfHeader, "omniel")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || len(resp.Cookies()) != 1 || !resp.Cookies()[0].Secure {
		t.Fatalf("https login: %d %v", resp.StatusCode, resp.Cookies())
	}
	// Go's TLS server answers plain HTTP with a bare 400.
	if resp, err := http.Get("http://" + ln.Addr().String() + "/api/v1/health"); err == nil && resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("plain HTTP on the TLS listener: %d", resp.StatusCode)
	}
}

func TestSelfSignedReplacesPartialFiles(t *testing.T) {
	for _, name := range []string{"tls.crt", "tls.key"} {
		for _, half := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s half=%v", name, half), func(t *testing.T) {
				dir := t.TempDir()
				if _, err := loadSelfSigned(dir, time.Now()); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(dir, name)
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				size := 0
				if half {
					size = len(b) / 2
				}
				if err := os.Truncate(path, int64(size)); err != nil {
					t.Fatal(err)
				}
				first, err := loadSelfSigned(dir, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				again, err := loadSelfSigned(dir, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(first.Certificate[0], again.Certificate[0]) {
					t.Error("new certificate not reused")
				}
			})
		}
	}
}

func TestSelfSignedKeepsMismatchedPair(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadSelfSigned(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, key, err := selfSigned(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	keyPath, certPath := filepath.Join(dir, "tls.key"), filepath.Join(dir, "tls.crt")
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	cert, _ := os.ReadFile(certPath)
	if _, err := loadSelfSigned(dir, time.Now()); err == nil {
		t.Error("mismatched pair accepted")
	}
	keyAfter, _ := os.ReadFile(keyPath)
	certAfter, _ := os.ReadFile(certPath)
	if !bytes.Equal(key, keyAfter) || !bytes.Equal(cert, certAfter) {
		t.Error("complete files were replaced")
	}
}

func TestSelfSignedReplacesInvalidValidity(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name      string
		createdAt time.Time
	}{
		{"expired", now.AddDate(-11, 0, 0)},
		{"not yet valid", now.Add(24 * time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			oldCert, err := loadSelfSigned(dir, tc.createdAt)
			if err != nil {
				t.Fatal(err)
			}
			got, err := loadSelfSigned(dir, now)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(oldCert.Certificate[0], got.Certificate[0]) {
				t.Fatal("invalid self-signed certificate was reused")
			}
			leaf, err := x509.ParseCertificate(got.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
				t.Fatalf("regenerated certificate [%s, %s] not valid at %s", leaf.NotBefore, leaf.NotAfter, now)
			}
			again, err := loadSelfSigned(dir, now)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Certificate[0], again.Certificate[0]) {
				t.Error("regenerated certificate not reused")
			}
		})
	}

	// A start before the clock is set must not replace a good certificate.
	unset := t.TempDir()
	good, err := loadSelfSigned(unset, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, clock := range []time.Time{time.Unix(60, 0), clockFloor.Add(-time.Second), now} {
		got, err := loadSelfSigned(unset, clock)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(good.Certificate[0], got.Certificate[0]) {
			t.Fatalf("certificate replaced with the clock at %s", clock)
		}
	}

	// Open replaces an expired certificate so strict TLS clients can connect.
	dir := t.TempDir()
	if _, err := loadSelfSigned(dir, now.AddDate(-11, 0, 0)); err != nil {
		t.Fatal(err)
	}
	s, err := Open(Config{Dir: dir, TLS: TLSSelfSigned, SessionTTL: time.Hour, InitialAdminPassword: adminPW})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: s.Handler(api.NewServer(api.ServerConfig{}))}
	go srv.Serve(s.Listener(ln))
	defer srv.Close()

	certPEM, err := os.ReadFile(filepath.Join(dir, "tls.crt"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("append regenerated cert")
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	resp, err := client.Get("https://" + ln.Addr().String() + "/api/v1/health")
	if err != nil {
		t.Fatalf("https with regenerated certificate: %v", err)
	}
	resp.Body.Close()
}

func TestConfigValidation(t *testing.T) {
	for _, c := range []Config{
		{Dir: "", TLS: TLSOff, SessionTTL: time.Hour},
		{Dir: "x", TLS: "maybe", SessionTTL: time.Hour},
		{Dir: "x", TLS: TLSFiles, SessionTTL: time.Hour},
		{Dir: "x", TLS: TLSOff},
		{Dir: "x", TLS: TLSOff, SessionTTL: time.Hour, InitialAdminPassword: "short"},
	} {
		if c.Validate() == nil {
			t.Errorf("%+v accepted", c)
		}
	}
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPasswordHash(t *testing.T) {
	h := hashPassword("correct horse")
	if !checkPassword(h, "correct horse") || checkPassword(h, "correct horsE") || checkPassword("", "") || checkPassword("$argon2id$v=19$m=0,t=0,p=0$$", "") {
		t.Fatal("argon2id check")
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatal(h)
	}
	if randomPassword() == randomPassword() || validPassword(randomPassword()) != nil {
		t.Fatal("random password")
	}
}

func TestPasswordLengthCountsRunes(t *testing.T) {
	const r3 = "\u4e16" // 3-byte UTF-8 rune
	for _, tc := range []struct {
		name string
		pw   string
		ok   bool
	}{
		{"9 multibyte runes", strings.Repeat(r3, minPasswordLen-1), false},
		{"10 multibyte runes", strings.Repeat(r3, minPasswordLen), true},
		{"100 multibyte runes", strings.Repeat(r3, 100), true},
		{"256 multibyte runes", strings.Repeat(r3, maxPasswordLen), true},
		{"257 multibyte runes", strings.Repeat(r3, maxPasswordLen+1), false},
		{"256 ascii chars", strings.Repeat("a", maxPasswordLen), true},
		{"257 ascii chars", strings.Repeat("a", maxPasswordLen+1), false},
	} {
		err := validPassword(tc.pw)
		if (err == nil) != tc.ok {
			t.Errorf("%s: validPassword err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}

	pw100 := strings.Repeat(r3, 100)
	pw257 := strings.Repeat(r3, maxPasswordLen+1)
	if err := (Config{Dir: "x", TLS: TLSOff, SessionTTL: time.Hour, InitialAdminPassword: pw100}).Validate(); err != nil {
		t.Errorf("Validate 100-rune password: %v", err)
	}
	if err := (Config{Dir: "x", TLS: TLSOff, SessionTTL: time.Hour, InitialAdminPassword: pw257}).Validate(); err == nil {
		t.Error("Validate accepted 257-rune password")
	}

	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	if w := e.do("POST", "/api/v1/auth/users", admin, map[string]string{
		"name": "utf8user", "role": "viewer", "password": pw100,
	}); w.Code != http.StatusCreated {
		t.Fatalf("create user with 100-rune password: %d %s", w.Code, w.Body)
	}
	e.mustLogin("utf8user", pw100)
	if w := e.do("POST", "/api/v1/auth/users", admin, map[string]string{
		"name": "toolong", "role": "viewer", "password": pw257,
	}); w.Code != http.StatusBadRequest {
		t.Fatalf("create user with 257-rune password: %d, want 400", w.Code)
	}
}

// flowStore answers GetFlow for a single Community ID.
type flowStore struct {
	api.Store
	cid string
}

func (s flowStore) GetFlow(_ context.Context, cid string) (*api.FlowDetail, error) {
	if cid != s.cid {
		return nil, api.ErrNotFound
	}
	return &api.FlowDetail{Flow: api.Flow{CommunityID: cid}}, nil
}

func TestFlowDetailByPathThroughGuard(t *testing.T) {
	const cid = "1:IJTttw2CV+Tw//0fNiUY6OszzFI="
	e := newEnv(t)
	admin := e.mustLogin("admin", adminPW)
	analyst := e.addUser(admin, "ana", RoleAnalyst)
	viewer := e.addUser(admin, "vic", RoleViewer)
	// omniel-manager puts another mux between the guard and the API.
	mux := http.NewServeMux()
	mux.Handle("/", api.NewServer(api.ServerConfig{Store: flowStore{cid: cid}}))
	e.h = e.s.Handler(mux)
	for _, c := range []struct {
		cred string
		want int
	}{{"", http.StatusUnauthorized}, {viewer, http.StatusForbidden}, {analyst, http.StatusOK}} {
		if w := e.do("GET", "/api/v1/flows/"+cid, c.cred, nil); w.Code != c.want {
			t.Errorf("status %d, location %q, want %d", w.Code, w.Header().Get("Location"), c.want)
		}
	}
	if q := e.auditActions()[actionQuery]; len(q) != 1 || q[0].Target != "/api/v1/flows/"+cid {
		t.Errorf("audited queries %+v", q)
	}
}
