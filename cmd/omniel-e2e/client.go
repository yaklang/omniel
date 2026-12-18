package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"time"
)

// client is one API user: a session cookie or an API token.
type client struct {
	base  string
	hc    *http.Client
	token string
	csrf  bool // send X-Requested-With, as the web UI does
}

func newClient(base string) *client {
	jar, _ := cookiejar.New(nil)
	return &client{base: base, csrf: true, hc: &http.Client{
		Jar:     jar,
		Timeout: 30 * time.Second,
		// The sensors run with their self-signed certificate.
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}}
}

func (c *client) do(method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf {
		req.Header.Set("X-Requested-With", "omniel-e2e")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

// call expects status want and decodes the JSON body into out if set.
func (c *client) call(method, path string, body any, want int, out any) error {
	code, b, err := c.do(method, path, body)
	if err != nil {
		return err
	}
	if code != want {
		return fmt.Errorf("%s %s: status %d, want %d: %s", method, path, code, want, strings.TrimSpace(string(b[:min(len(b), 300)])))
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			return fmt.Errorf("%s %s: %w", method, path, err)
		}
	}
	return nil
}

func (c *client) get(path string, out any) error { return c.call("GET", path, nil, 200, out) }

func (c *client) login(user, pw string) error {
	var me struct {
		User string `json:"user"`
		Role string `json:"role"`
	}
	if err := c.call("POST", "/api/v1/auth/login", map[string]string{"username": user, "password": pw}, 200, &me); err != nil {
		return err
	}
	if me.User != user {
		return fmt.Errorf("logged in as %q, want %q", me.User, user)
	}
	return nil
}

// API payloads, only the fields the checks read.

type flow struct {
	CommunityID         string `json:"community_id"`
	Transport           string `json:"transport"`
	SrcIP               string `json:"src_ip"`
	DstIP               string `json:"dst_ip"`
	SrcPort             uint16 `json:"src_port"`
	DstPort             uint16 `json:"dst_port"`
	FirstSeenNs         int64  `json:"first_seen_ns"`
	LastSeenNs          int64  `json:"last_seen_ns"`
	TotalPackets        uint64 `json:"total_packets"`
	CloseReason         string `json:"close_reason"`
	ApplicationProtocol string `json:"application_protocol"`
	AlertCount          int    `json:"alert_count"`
}

type alert struct {
	CommunityID string `json:"community_id"`
	Source      string `json:"source"`
	SignatureID uint64 `json:"signature_id"`
	Signature   string `json:"signature"`
	SrcIP       string `json:"src_ip"`
	DstIP       string `json:"dst_ip"`
}

type page[T any] struct {
	Items []T `json:"items"`
	Total int `json:"total"`
}

type overview struct {
	Metrics struct {
		PPS          float64 `json:"pps"`
		ActiveFlows  uint64  `json:"active_flows"`
		TotalFlows   uint64  `json:"total_flows"`
		CaptureCores int     `json:"capture_cores"`
		AlertsTotal  int     `json:"alerts_total"`
	} `json:"metrics"`
	Protocols []struct {
		Protocol string `json:"protocol"`
	} `json:"protocols"`
	Error string `json:"error"`
}

type assetView struct {
	Probe     string    `json:"probe"`
	IP        string    `json:"ip"`
	Hostnames []string  `json:"hostnames"`
	MACs      []string  `json:"macs"`
	OS        string    `json:"os"`
	ICS       []string  `json:"ics"`
	Services  []service `json:"services"`

	OSSource string            `json:"os_source"`
	Domains  []string          `json:"domains"`
	Device   map[string]string `json:"device"`

	SubDevices []struct {
		Network uint16            `json:"network"`
		MAC     string            `json:"mac"`
		Device  map[string]string `json:"device"`
	} `json:"subdevices"`
}

type service struct {
	Transport string   `json:"transport"`
	Port      uint16   `json:"port"`
	Protocols []string `json:"protocols"`
	Software  []string `json:"software"`
}

type auditEvent struct {
	User   string `json:"user"`
	Action string `json:"action"`
	Target string `json:"target"`
	Status int    `json:"status"`
}
