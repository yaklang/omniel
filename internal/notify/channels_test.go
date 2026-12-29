package notify

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/detect"
	"github.com/yaklang/omniel/internal/pipeline"
)

func TestFeishuChannel(t *testing.T) {
	const secret = "test-feishu-secret-key"
	var (
		mu       sync.Mutex
		payloads []feishuPayload
		calls    atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("content-type = %q", ct)
		}
		var p feishuPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// Verify signature on server side just like Feishu does.
		ts, err := strconv.ParseInt(p.Timestamp, 10, 64)
		if err != nil || p.Sign != FeishuSign(secret, ts) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"code":19021,"msg":"sign match fail"}`))
			return
		}
		// Fail first call with Feishu rate-limit error to verify retry.
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"code":11232,"msg":"too many requests"}`))
			return
		}
		mu.Lock()
		payloads = append(payloads, p)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	defer srv.Close()

	cfg := Config{
		RetryMax:     2,
		RetryBackoff: 5 * time.Millisecond,
		Timeout:      2 * time.Second,
		Channels: []ChannelConfig{{
			Name:   "feishu-local",
			Type:   ChannelFeishu,
			URL:    srv.URL,
			Secret: secret,
		}},
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = d.WriteAlert(sampleAlert("OMNIEL SMB PsExec-style service pipe opened", detect.SeverityHigh, "10.1.1.50", "10.1.1.60"))
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(payloads) != 1 {
		t.Fatalf("received %d feishu payloads, want 1 (stats=%+v)", len(payloads), d.Stats())
	}
	p := payloads[0]
	if p.MsgType != "interactive" {
		t.Fatalf("msg_type = %q, want interactive", p.MsgType)
	}
	if p.Card.Header.Template != "red" {
		t.Fatalf("header template = %q, want red", p.Card.Header.Template)
	}
	if !strings.Contains(p.Card.Header.Title.Content, "[HIGH]") || !strings.Contains(p.Card.Header.Title.Content, "PsExec") {
		t.Fatalf("unexpected card title: %q", p.Card.Header.Title.Content)
	}
	if st := d.Stats(); st.Sent != 1 || st.Retried != 1 || st.Failed != 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}

	// Permanent Feishu signature mismatch (19021) must not retry.
	var badCalls atomic.Int32
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		badCalls.Add(1)
		_, _ = w.Write([]byte(`{"code":19021,"msg":"sign match fail"}`))
	}))
	defer badSrv.Close()
	d2, err := New(Config{
		RetryMax:     3,
		RetryBackoff: 5 * time.Millisecond,
		Timeout:      time.Second,
		Channels:     []ChannelConfig{{Name: "bad-sign", Type: ChannelFeishu, URL: badSrv.URL, Secret: "wrong"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = d2.WriteAlert(sampleAlert("BadSign", detect.SeverityMedium, "10.0.0.1", "10.0.0.2"))
	if err := d2.Close(); err != nil {
		t.Fatal(err)
	}
	if badCalls.Load() != 1 || d2.Stats().Retried != 0 || d2.Stats().Failed != 1 {
		t.Fatalf("expected 1 call without retry on 19021, calls=%d stats=%+v", badCalls.Load(), d2.Stats())
	}
}

func TestFeishuReply(t *testing.T) {
	pad := strings.Repeat("x", 8192)
	for _, tc := range []struct {
		name, reply string
		length      string // Content-Length when it differs from the reply
		wantSent    bool
	}{
		{name: "code", reply: `{"code":0,"msg":"success","data":{}}`, wantSent: true},
		{name: "legacy status code", reply: `{"Extra":null,"StatusCode":0,"StatusMessage":"success"}`, wantSent: true},
		{name: "long success", reply: `{"msg":"` + pad + `","code":0}`, wantSent: true},
		{name: "empty body", wantSent: true},
		{name: "long error", reply: `{"msg":"` + pad + `","code":11232}`},
		{name: "html page", reply: `<html><body>Bad Gateway</body></html>`},
		{name: "partial json", reply: `{"code":0,"msg":"succ`},
		{name: "connection cut", reply: `{"code":0}`, length: "100"},
		{name: "no result code", reply: `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				if tc.length != "" {
					w.Header().Set("Content-Length", tc.length)
				}
				_, _ = io.WriteString(w, tc.reply)
			}))
			defer srv.Close()
			d, err := New(Config{
				RetryMax:     1,
				RetryBackoff: time.Millisecond,
				Timeout:      2 * time.Second,
				Channels:     []ChannelConfig{{Name: "feishu", Type: ChannelFeishu, URL: srv.URL}},
			})
			if err != nil {
				t.Fatal(err)
			}
			_ = d.WriteAlert(sampleAlert("Reply", detect.SeverityHigh, "10.0.0.1", "10.0.0.2"))
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			wantCalls, wantSent, wantFailed := int32(2), uint64(0), uint64(1)
			if tc.wantSent {
				wantCalls, wantSent, wantFailed = 1, 1, 0
			}
			if st := d.Stats(); calls.Load() != wantCalls || st.Sent != wantSent || st.Failed != wantFailed {
				t.Errorf("calls %d, stats %+v, want sent %v", calls.Load(), st, tc.wantSent)
			}
		})
	}
}

func TestWebhookChannel(t *testing.T) {
	var (
		mu      sync.Mutex
		gotAuth string
		gotBody []Notification
		calls   atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "upstream busy", http.StatusServiceUnavailable)
			return
		}
		var n Notification
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotBody = append(gotBody, n)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	cfg := Config{
		RetryMax:     2,
		RetryBackoff: 5 * time.Millisecond,
		Timeout:      2 * time.Second,
		Channels: []ChannelConfig{{
			Name:    "wh-local",
			Type:    ChannelWebhook,
			URL:     srv.URL,
			Headers: map[string]string{"Authorization": "Bearer local-test-token"},
		}},
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = d.WriteAlert(sampleAlert("OMNIEL Cleartext credentials", detect.SeverityMedium, "10.2.0.1", "10.2.0.2"))
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer local-test-token" {
		t.Fatalf("Authorization header = %q", gotAuth)
	}
	if len(gotBody) != 1 || gotBody[0].Count != 1 || gotBody[0].Alert.Signature != "OMNIEL Cleartext credentials" {
		t.Fatalf("unexpected webhook payload: %+v", gotBody)
	}
	if st := d.Stats(); st.Sent != 1 || st.Retried != 1 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

func TestWebhookHostHeader(t *testing.T) {
	const host = "alerts.example.test"
	var target string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host {
			t.Errorf("%s: Host = %q, want %q", r.URL.Path, r.Host, host)
		}
		if r.URL.Path == "/" {
			http.Redirect(w, r, target, http.StatusTemporaryRedirect)
		}
	}))
	target = "http://" + srv.Listener.Addr().String() + "/new"
	srv.Start()
	defer srv.Close()
	client := newHTTPClient()
	defer client.CloseIdleConnections()
	s := newWebhookSender(ChannelConfig{URL: srv.URL, Headers: map[string]string{"hOsT": host}}, client)
	if err := s.Send(context.Background(), Notification{}); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPChannelRedirects(t *testing.T) {
	alert := sampleAlert("Redirected", detect.SeverityHigh, "10.0.0.1", "10.0.0.2")
	for _, typ := range []string{ChannelWebhook, ChannelFeishu} {
		for _, tc := range []struct {
			name     string
			status   int
			from, to string // the httptest certificate covers both names
			wantSent bool
		}{
			{"307 same host", http.StatusTemporaryRedirect, "https://127.0.0.1", "https://127.0.0.1", true},
			{"308 same port", http.StatusPermanentRedirect, "https://example.com:8443", "https://example.com:8443", true},
			{"307 explicit default", http.StatusTemporaryRedirect, "https://example.com", "https://example.com:443", true},
			{"307 different port", http.StatusTemporaryRedirect, "https://example.com:8443", "https://example.com:9443", false},
			{"308 different port", http.StatusPermanentRedirect, "https://example.com", "https://example.com:8443", false},
			{"308 nonstandard upgrade", http.StatusPermanentRedirect, "http://example.com", "https://example.com:8443", false},
			{"308 explicit upgrade", http.StatusPermanentRedirect, "http://example.com:80", "https://example.com:443", true},
			{"308 upgrade", http.StatusPermanentRedirect, "http://127.0.0.1", "https://127.0.0.1", true},
			{"301 same host", http.StatusMovedPermanently, "https://127.0.0.1", "https://127.0.0.1", false},
			{"302 same host", http.StatusFound, "https://127.0.0.1", "https://127.0.0.1", false},
			{"307 other host", http.StatusTemporaryRedirect, "https://127.0.0.1", "https://example.com", false},
			{"308 downgrade", http.StatusPermanentRedirect, "https://127.0.0.1", "http://127.0.0.1", false},
		} {
			t.Run(typ+" "+tc.name, func(t *testing.T) {
				var reached, delivered atomic.Int32
				h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/old" {
						http.Redirect(w, r, tc.to+"/new", tc.status)
						return
					}
					reached.Add(1)
					if body, _ := io.ReadAll(r.Body); r.Method == http.MethodPost && strings.Contains(string(body), "Redirected") {
						delivered.Add(1)
					}
				})
				plain, secure := httptest.NewServer(h), httptest.NewTLSServer(h)
				defer plain.Close()
				defer secure.Close()

				client := newHTTPClient()
				tr := secure.Client().Transport.(*http.Transport).Clone()
				tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
					_, port, _ := net.SplitHostPort(address)
					srv := secure
					if port == "80" {
						srv = plain
					}
					return new(net.Dialer).DialContext(ctx, network, srv.Listener.Addr().String())
				}
				client.Transport = tr
				defer client.CloseIdleConnections()
				s, err := buildSender(ChannelConfig{Type: typ, URL: tc.from + "/old"}, client)
				if err != nil {
					t.Fatal(err)
				}
				err = s.Send(context.Background(), singleNotification(*alert))
				if (err == nil) != tc.wantSent || (delivered.Load() == 1) != tc.wantSent {
					t.Errorf("err %v, delivered %d, want sent %v", err, delivered.Load(), tc.wantSent)
				}
				if !tc.wantSent && reached.Load() != 0 {
					t.Errorf("target reached %d times, want no request", reached.Load())
				}
			})
		}
	}
}

var rfc5424Pattern = regexp.MustCompile(`^<(\d+)>1 \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z \S+ omniel \d+ alert \[omniel@32473 [^\]]+\] .+$`)

func TestSyslogUDPChannel(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	msgCh := make(chan string, 4)
	go func() {
		buf := make([]byte, 8192)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			msgCh <- string(buf[:n])
		}
	}()

	fac := 16 // local0 -> PRI = 16*8 + 2 (Critical for High) = 130
	cfg := Config{
		Timeout: 2 * time.Second,
		Channels: []ChannelConfig{{
			Name:     "syslog-udp",
			Type:     ChannelSyslog,
			Address:  pc.LocalAddr().String(),
			Network:  "udp",
			Facility: &fac,
			AppName:  "omniel",
			Hostname: "sensor-01",
		}},
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a := sampleAlert("OMNIEL SMB\nInjected", detect.SeverityHigh, "10.1.1.9", "10.1.1.8")
	a.Category = `cat "quoted" [bracket]\slash`
	_ = d.WriteAlert(a)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case msg := <-msgCh:
		if !strings.HasPrefix(msg, "<130>1 ") {
			t.Fatalf("PRI mismatch, got: %s", msg)
		}
		if strings.Contains(msg, "\n") || strings.Contains(msg, "\r") {
			t.Fatalf("syslog message contains raw newline: %q", msg)
		}
		// Check RFC 5424 SD-PARAM escaping for \, ", and ].
		wantEscaped := `category="cat \"quoted\" [bracket\]\\slash"`
		if !strings.Contains(msg, wantEscaped) {
			t.Fatalf("SD escaping mismatch:\nwant substring: %s\ngot: %s", wantEscaped, msg)
		}
		if !strings.Contains(msg, `community_id="1:testcommunityid=="`) {
			t.Fatalf("missing community_id in syslog SD: %s", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for UDP syslog message")
	}
}

func TestSyslogTCPChannel(t *testing.T) {
	for _, framing := range []string{"newline", "octet"} {
		t.Run(framing, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			msgCh := make(chan string, 4)
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					go func(c net.Conn) {
						defer c.Close()
						br := bufio.NewReader(c)
						for {
							if framing == "octet" {
								lenStr, err := br.ReadString(' ')
								if err != nil {
									return
								}
								n, err := strconv.Atoi(strings.TrimSpace(lenStr))
								if err != nil {
									return
								}
								buf := make([]byte, n)
								if _, err := io.ReadFull(br, buf); err != nil {
									return
								}
								msgCh <- string(buf)
							} else {
								line, err := br.ReadString('\n')
								if err != nil {
									return
								}
								msgCh <- strings.TrimSuffix(line, "\n")
							}
						}
					}(conn)
				}
			}()

			cfg := Config{
				Timeout: 2 * time.Second,
				Channels: []ChannelConfig{{
					Name:    "syslog-tcp-" + framing,
					Type:    ChannelSyslog,
					Address: ln.Addr().String(),
					Network: "tcp",
					Framing: framing,
				}},
			}
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			_ = d.WriteAlert(sampleAlert("TCP Syslog Alert", detect.SeverityMedium, "10.3.1.1", "10.3.1.2"))
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}

			select {
			case msg := <-msgCh:
				// local0(16)*8 + warning(4) = 132
				if !strings.HasPrefix(msg, "<132>1 ") {
					t.Fatalf("unexpected PRI: %s", msg)
				}
				if !rfc5424Pattern.MatchString(msg) {
					t.Fatalf("message does not match RFC 5424 format: %s", msg)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for TCP syslog message")
			}
		})
	}
}

// A peer that stops reading does not hold up a canceled delivery, nor the
// ones queued behind it.
func TestSyslogTCPCloseDeadline(t *testing.T) {
	const timeout = 5 * time.Second
	s := newSyslogSender(ChannelConfig{Type: ChannelSyslog, Network: "tcp", Address: "127.0.0.1:0"})
	conn, peer := net.Pipe()
	defer peer.Close()
	s.conn = conn
	d, err := newDispatcher(Config{
		Channels: []ChannelConfig{{Type: ChannelSyslog}},
		Timeout:  timeout,
	}, []Sender{s}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		_ = d.WriteAlert(sampleAlert(fmt.Sprintf("stalled %d", i), detect.SeverityHigh, "10.3.1.1", "10.3.1.2"))
	}
	if _, err := peer.Read(make([]byte, 1)); err != nil { // the first write is now in flight
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := d.CloseContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want %v", err, context.DeadlineExceeded)
	}
	if took := time.Since(start); took > timeout/2 {
		t.Fatalf("close took %v", took)
	}
	if st := d.Stats(); st.Sent != 0 || st.Failed != 3 {
		t.Fatalf("stats %+v", st)
	}
}

// A connection left idle after a delivery stays usable, a canceled context
// sends nothing on it.
func TestSyslogTCPCanceledContext(t *testing.T) {
	s := newSyslogSender(ChannelConfig{Type: ChannelSyslog, Network: "tcp", Address: "127.0.0.1:0"})
	conn, peer := net.Pipe()
	defer peer.Close()
	s.conn = conn
	defer s.Close()
	go io.Copy(io.Discard, peer)
	n := Notification{Alert: *sampleAlert("cancel", detect.SeverityHigh, "10.3.1.1", "10.3.1.2"), Count: 1}
	for range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := s.Send(ctx, n)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Send(ctx, n); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want %v", err, context.Canceled)
	}
	if err := s.Send(context.Background(), n); err != nil {
		t.Fatal(err)
	}
}

func TestSyslogTCPReconnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var accepted atomic.Int32
	msgCh := make(chan string, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			n := accepted.Add(1)
			go func(c net.Conn, id int32) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					msgCh <- strings.TrimSuffix(line, "\n")
					if id == 1 {
						// Drop first connection immediately after reading first alert.
						return
					}
				}
			}(conn, n)
		}
	}()

	s := newSyslogSender(ChannelConfig{
		Type:    ChannelSyslog,
		Address: ln.Addr().String(),
		Network: "tcp",
		Framing: "newline",
	})
	defer s.Close()

	n1 := singleNotification(*sampleAlert("First", detect.SeverityHigh, "10.0.0.1", "10.0.0.2"))
	if err := sendWithRetry(context.Background(), s, n1, time.Second, 2, 10*time.Millisecond, nil); err != nil {
		t.Fatalf("first send failed: %v", err)
	}
	<-msgCh

	// Wait briefly for server to close the first connection so the next write hits EOF/RST and reconnects.
	time.Sleep(30 * time.Millisecond)
	n2 := singleNotification(*sampleAlert("AfterReconnect", detect.SeverityHigh, "10.0.0.1", "10.0.0.2"))
	if err := sendWithRetry(context.Background(), s, n2, time.Second, 2, 10*time.Millisecond, nil); err != nil {
		t.Fatalf("second send after server drop failed: %v", err)
	}
	select {
	case msg := <-msgCh:
		if !strings.Contains(msg, "AfterReconnect") {
			t.Fatalf("unexpected message: %s", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for message after reconnect")
	}
}

// TestEndToEndPipeline exercises both alert sources (detect.Engine built-in
// rules and detect.EveReader for Suricata) fanned out via TeeSink into a mock
// ClickHouse sink and a live Dispatcher backed by local Feishu, Webhook and
// Syslog servers.
func TestEndToEndPipeline(t *testing.T) {
	const feishuSecret = "e2e-feishu-secret"

	var (
		feishuMu   sync.Mutex
		feishuMsgs []feishuPayload
		whMu       sync.Mutex
		whMsgs     []Notification
	)
	feishuSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p feishuPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ts, err := strconv.ParseInt(p.Timestamp, 10, 64)
		if err != nil || p.Sign != FeishuSign(feishuSecret, ts) {
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}
		feishuMu.Lock()
		feishuMsgs = append(feishuMsgs, p)
		feishuMu.Unlock()
		_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	defer feishuSrv.Close()

	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n Notification
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		whMu.Lock()
		whMsgs = append(whMsgs, n)
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	var (
		syslogMu   sync.Mutex
		syslogMsgs []string
	)
	go func() {
		buf := make([]byte, 8192)
		for {
			n, _, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			syslogMu.Lock()
			syslogMsgs = append(syslogMsgs, string(buf[:n]))
			syslogMu.Unlock()
		}
	}()

	cfg := Config{
		DedupWindow:  200 * time.Millisecond,
		RateLimit:    100,
		QueueSize:    256,
		RetryMax:     2,
		RetryBackoff: 10 * time.Millisecond,
		Timeout:      2 * time.Second,
		Channels: []ChannelConfig{
			{
				Name:   "feishu-high",
				Type:   ChannelFeishu,
				URL:    feishuSrv.URL,
				Secret: feishuSecret,
				Filter: FilterConfig{MinSeverity: Severity(detect.SeverityHigh)},
			},
			{
				Name: "webhook-all",
				Type: ChannelWebhook,
				URL:  whSrv.URL,
			},
			{
				Name:    "syslog-all",
				Type:    ChannelSyslog,
				Address: udpConn.LocalAddr().String(),
				Network: "udp",
			},
		},
	}
	disp, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	mockCH := &recordingSink{}
	alertSink := TeeSink(mockCH, disp)

	// 1) Built-in detect.Engine rule: 9100008 (SeverityLow) via closed FlowRecord.
	engine := detect.NewEngine(alertSink, detect.BuiltinRules())
	flow := &pipeline.FlowRecord{
		LastSeenNs:          time.Date(2026, 12, 18, 12, 1, 0, 0, time.UTC).UnixNano(),
		CommunityID:         "1:flowrulecid==",
		Transport:           "tcp",
		ApplicationProtocol: "tls",
		SrcIP:               "10.1.1.40",
		SrcPort:             51000,
		DstIP:               "198.51.100.10",
		DstPort:             443,
		Bytes:               [2]uint64{2 << 30, 1024}, // > 1GiB triggers largeUpload rule
	}
	if err := engine.WriteFlow(0, flow); err != nil {
		t.Fatal(err)
	}

	// 2) Suricata EveReader: write 3 identical High alerts to trigger dedup aggregation (1 leading + 2 aggregated).
	evePath := filepath.Join(t.TempDir(), "eve.json")
	var eveLines strings.Builder
	for i := 0; i < 3; i++ {
		fmt.Fprintf(&eveLines,
			`{"timestamp":"2026-12-18T12:01:0%d.000000+0000","event_type":"alert","src_ip":"10.1.1.99","src_port":%d,"dest_ip":"10.1.1.5","dest_port":22,"proto":"TCP","app_proto":"ssh","community_id":"1:suri%d==","alert":{"action":"allowed","signature_id":2024001,"signature":"ET SCAN Potential SSH Scan","category":"Attempted Information Leak","severity":1}}`+"\n",
			i, 45000+i, i)
	}
	if err := os.WriteFile(evePath, []byte(eveLines.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	eveCtx, eveCancel := context.WithCancel(context.Background())
	reader := &detect.EveReader{Path: evePath, Poll: 10 * time.Millisecond, Sink: alertSink}
	eveDone := make(chan error, 1)
	go func() { eveDone <- reader.Run(eveCtx) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mockCH.mu.Lock()
		n := len(mockCH.alerts)
		mockCH.mu.Unlock()
		if n >= 4 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	eveCancel()
	<-eveDone

	// Close flushes remaining dedup aggregates and waits for all channels.
	if err := disp.Close(); err != nil {
		t.Fatal(err)
	}

	// ClickHouse receives every raw alert (1 builtin + 3 suricata = 4).
	mockCH.mu.Lock()
	chCount := len(mockCH.alerts)
	mockCH.mu.Unlock()
	if chCount != 4 {
		t.Fatalf("clickhouse received %d alerts, want 4", chCount)
	}

	// Feishu (min_severity=high) receives only the Suricata High alert (1 leading + 1 summary of 2).
	feishuMu.Lock()
	fCount := len(feishuMsgs)
	var fSummaryFound bool
	for _, p := range feishuMsgs {
		if strings.Contains(p.Card.Header.Title.Content, "(x2)") {
			fSummaryFound = true
		}
	}
	feishuMu.Unlock()
	if fCount != 2 || !fSummaryFound {
		t.Fatalf("feishu got %d messages (summary=%v), want 2 with (x2) summary", fCount, fSummaryFound)
	}

	// Webhook receives 1 builtin + 2 Suricata notifications (1 + aggregated 2) = 3, summing to 4 alerts.
	whMu.Lock()
	wLen := len(whMsgs)
	var wTotal int
	sources := map[string]bool{}
	for _, n := range whMsgs {
		wTotal += n.Count
		sources[n.Alert.Source] = true
	}
	whMu.Unlock()
	if wLen != 3 || wTotal != 4 || !sources[detect.SourceRule] || !sources[detect.SourceSuricata] {
		t.Fatalf("webhook got len=%d total=%d sources=%v, want len=3 total=4 both sources", wLen, wTotal, sources)
	}

	// Wait briefly for UDP kernel loopback delivery.
	udpDeadline := time.Now().Add(time.Second)
	for time.Now().Before(udpDeadline) {
		syslogMu.Lock()
		n := len(syslogMsgs)
		syslogMu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	syslogMu.Lock()
	sLen := len(syslogMsgs)
	syslogMu.Unlock()
	if sLen != 3 {
		t.Fatalf("syslog UDP received %d messages, want 3", sLen)
	}
}

func TestForwardedForNotifications(t *testing.T) {
	feishu := newFeishuSender(ChannelConfig{}, nil)
	syslog := newSyslogSender(ChannelConfig{Hostname: "sensor"})
	n := Notification{Alert: detect.Alert{SrcIP: "192.0.2.1", XFF: "198.51.100.7"}}

	card := feishu.buildPayload(n).Card
	if len(card.Elements) != 2 || card.Elements[1].Text == nil ||
		*card.Elements[1].Text != (feishuText{Tag: "plain_text", Content: "Forwarded For: 198.51.100.7"}) {
		t.Errorf("missing forwarded address in card: %+v", card.Elements)
	}
	msg := syslog.formatRFC5424(n)
	if !strings.Contains(msg, `src="192.0.2.1"`) || !strings.Contains(msg, `forwarded_for="198.51.100.7"`) {
		t.Errorf("missing source or forwarded address in %s", msg)
	}

	n.Alert.XFF = ""
	if len(feishu.buildPayload(n).Card.Elements) != 1 || strings.Contains(syslog.formatRFC5424(n), "forwarded_for") {
		t.Error("empty forwarded address should be omitted")
	}
}
