package platform

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Private deployments are common. Reject local-only and non-host targets
// both for literal origins and at the socket boundary after DNS resolution.
func destination(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsMulticast() && !a.IsUnspecified()
}

func checkDestination(_, addr string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || !destination(ap.Addr()) {
		return errConnect
	}
	return nil
}

var hostPattern = regexp.MustCompile("^[a-zA-Z0-9.:-]+$")

func origin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || raw != "https://"+u.Host || u.User != nil || !hostPattern.MatchString(u.Hostname()) || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if u.Port() != "" {
		port, e := strconv.Atoi(u.Port())
		if e != nil || port < 1 || port > 65535 {
			return false
		}
	}
	if a := ip(u.Hostname()); a.IsValid() {
		return destination(a)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	return host != "" && host != "localhost" && !strings.HasSuffix(host, ".localhost") && !strings.Contains(host, ":")
}

var errRound = errors.New("本轮同步时间已用完，下轮继续")
var errTimeout = errors.New("平台响应超时")
var errConnect = errors.New("无法连接平台，请检查地址和证书")
var errExpired = errors.New("平台令牌已过期或失效，请重新接入")
var errCode = errors.New("接入码无效或已过期")
var errResponse = errors.New("平台响应无效")
var errPermission = errors.New("平台未授权该操作")

// Direct connections only. Check the actual resolved address on each dial,
// including after a DNS change. No redirects, even during enrollment.
func client() (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if path := os.Getenv("OMNIEL_OPENXDR_CA_FILE"); path != "" {
		pem, err := os.ReadFile(path)
		tlsCfg.RootCAs = x509.NewCertPool()
		if err != nil || !tlsCfg.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errConnect
		}
	}
	d := net.Dialer{Timeout: 5 * time.Second, Control: checkDestination}
	return &http.Client{Transport: &http.Transport{DialContext: d.DialContext, TLSClientConfig: tlsCfg, IdleConnTimeout: 90 * time.Second},
		Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func (s *Service) request(ctx context.Context, base, path string, g grant, body []byte) (int, []byte, error) {
	if s.client == nil || !origin(base) {
		return 0, nil, errConnect
	}
	if path != "link" && (g.Token == "" || !g.ExpiresAt.IsZero() && !time.Now().Before(g.ExpiresAt)) {
		return 0, nil, errExpired
	}
	method, kind, limit := "POST", "application/json", 1<<20
	if body == nil {
		method = "GET"
		limit = 32 << 20
	}
	if path == "events" {
		kind = "application/x-ndjson"
	}
	req, err := http.NewRequestWithContext(ctx, method, base+"/api/integration/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, errConnect
	}
	if body != nil {
		req.Header.Set("Content-Type", kind)
	}
	if g.Token != "" {
		req.Header.Set("Authorization", "Bearer "+g.Token)
	}
	// A dial or TLS timeout must look like any other connection failure.
	var sent atomic.Bool
	trace := &httptrace.ClientTrace{WroteRequest: func(info httptrace.WroteRequestInfo) { sent.Store(info.Err == nil) }}
	res, err := s.client.Do(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	if err != nil {
		if sent.Load() && os.IsTimeout(err) {
			return 0, nil, errTimeout
		}
		return 0, nil, errConnect
	}
	defer res.Body.Close()
	code := res.StatusCode
	if code >= 300 && code < 400 {
		return code, nil, errConnect
	}
	switch code {
	case 401:
		if path == "link" {
			return code, nil, errCode
		}
		return code, nil, errExpired
	case 403:
		return code, nil, errPermission
	case 409:
		return code, nil, errors.New("该组已有同类对接")
	case 429:
		return code, nil, errors.New("平台请求过多，稍后重试")
	}
	expected := 200
	if path == "events" {
		expected = 202
	}
	if code != expected && !(path == "events" && (code == 400 || code == 413)) {
		return code, nil, fmt.Errorf("平台请求失败（HTTP %d）", code)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, int64(limit+1)))
	if err != nil {
		if os.IsTimeout(err) {
			return code, nil, errTimeout
		}
		return code, nil, errConnect
	}
	if len(b) > limit {
		return code, nil, errResponse
	}
	return code, b, nil
}

type header struct {
	URL          string   `json:"u"`
	Product      string   `json:"p"`
	Capabilities []string `json:"c"`
}

func parseCode(code string) (header, error) {
	parts := strings.Split(code, ".")
	var h header
	if len(parts) != 4 || parts[0] != "oxl1" || len(parts[2]) != 36 || uuid.Validate(parts[2]) != nil || strings.ContainsAny(code, "\r\n") {
		return h, errCode
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	secret, e := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil || e != nil || len(secret) != 32 || json.Unmarshal(raw, &h) != nil || h.Product != "ndr" || !origin(h.URL) {
		return header{}, errCode
	}
	return h, nil
}

func certificates(raw string) bool {
	data := bytes.TrimSpace([]byte(raw))
	for len(data) > 0 {
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return false
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		data = bytes.TrimSpace(rest)
	}
	return true
}

type settings struct {
	Code, URL, Name, LookupURL, LookupCA string
	Least                                int
	AlertsOnly                           bool
	Rules                                map[string]string
}

func (s *Service) exchange(ctx context.Context, in settings) (config, string, error) {
	h, err := parseCode(in.Code)
	if err != nil || h.URL != in.URL || strings.TrimSpace(in.Name) == "" || utf8.RuneCountInString(in.Name) > 100 {
		return config{}, "", errCode
	}
	if err := s.preflight(h); err != nil {
		return config{}, "", err
	}
	payload := object{"code": in.Code, "product": "ndr", "version": s.version, "name": in.Name}
	var token string
	if in.LookupURL != "" {
		if s.fleet || !s.tls || !slices.Contains(h.Capabilities, "lookup") || !origin(in.LookupURL) || !certificates(in.LookupCA) {
			return config{}, "", errors.New("请检查回查地址和证书")
		}
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return config{}, "", errSave
		}
		token = base64.RawURLEncoding.EncodeToString(secret)
		payload["lookup"] = object{"url": in.LookupURL, "token": token, "ca": in.LookupCA}
	}
	body, _ := json.Marshal(payload)
	_, data, err := s.request(ctx, h.URL, "link", grant{}, body)
	if err != nil {
		return config{}, "", err
	}
	var res struct {
		PlatformURL string
		Group       struct{ ID, Name string }
		Grants      []grant
		Lookup      struct{ Status string }
	}
	if json.Unmarshal(data, &res) != nil || res.PlatformURL != h.URL || uuid.Validate(res.Group.ID) != nil {
		return config{}, "", errResponse
	}
	c := config{PlatformURL: h.URL, Name: in.Name, Group: res.Group, Grants: res.Grants}
	seen := map[string]bool{}
	for _, g := range c.Grants {
		if uuid.Validate(g.IntegrationID) != nil || g.Token == "" || g.Token == token || g.Token == in.Code || strings.ContainsAny(g.Token, " \t\r\n") || !g.ExpiresAt.After(time.Now()) || len(g.Capabilities) == 0 {
			return config{}, "", errResponse
		}
		for _, cap := range g.Capabilities {
			scope := scopeFor[cap]
			if seen[cap] || scope == "" || !slices.Contains(g.Scopes, scope) {
				return config{}, "", errResponse
			}
			seen[cap] = true
		}
		for _, scope := range g.Scopes {
			if scope != "events:write" && scope != "intel:read" {
				return config{}, "", errResponse
			}
		}
	}
	if res.Lookup.Status == "pending" {
		if token == "" && !s.override.has("lookup") {
			return config{}, "", errResponse
		}
		c.LookupToken = token
	}
	// The unsigned preview may disagree with the platform record. Discard
	// deployment-owned capabilities even when they share a returned grant.
	var ignored []string
	for _, cap := range s.override.capabilities() {
		if c.has(cap) || cap == "lookup" && res.Lookup.Status != "" {
			ignored = append(ignored, capabilityNames[cap])
		}
	}
	if len(ignored) > 0 {
		warning := strings.Join(ignored, "、") + "由部署配置，已跳过，请在平台重新签发"
		c = c.without(s.override)
		if len(c.capabilities()) == 0 {
			return config{}, "", errors.New(warning)
		}
		return c, warning, nil
	}
	if len(c.Grants) == 0 && c.LookupToken == "" && res.Lookup.Status != "skipped" {
		return config{}, "", errResponse
	}
	return c, "", nil
}
