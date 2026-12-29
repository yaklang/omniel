package clickhouse

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/detect"
)

func appendEve(t *testing.T, path string, sid int) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// Two equal records are two alerts.
	line := fmt.Sprintf(`{"timestamp":"%s","event_type":"alert","src_ip":"192.0.2.1","dest_ip":"192.0.2.2","proto":"TCP","alert":{"signature_id":%d,"signature":"s","severity":1}}`+"\n",
		time.Now().UTC().Format("2006-01-02T15:04:05.000000-0700"), sid)
	if _, err := f.WriteString(line + line); err != nil {
		t.Fatal(err)
	}
}

// waitEve waits until the alerts 1 to n are stored, each exactly twice.
func waitEve(t *testing.T, s *Sink, n int) {
	t.Helper()
	var rows, sids uint64
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		err := s.conn.QueryRow(context.Background(), "SELECT count(), uniqExact(signature_id) FROM "+s.cfg.Database+".alerts").Scan(&rows, &sids)
		if err == nil && rows >= uint64(2*n) && sids == uint64(n) {
			break
		}
	}
	if rows != uint64(2*n) || sids != uint64(n) {
		t.Fatalf("%d rows of %d alerts, want %d of %d", rows, sids, 2*n, n)
	}
}

func followEve(t *testing.T, s *Sink, dir string) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	r := &detect.EveReader{Path: filepath.Join(dir, "eve.json"), Checkpoint: filepath.Join(dir, "eve.pos"), Poll: 5 * time.Millisecond, Sink: s}
	go func() { defer close(done); r.Run(ctx) }()
	return func() { cancel(); <-done }
}

// Every eve alert is stored once although the process is killed repeatedly.
func TestEveAlertsAcrossKills(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	cfg := Config{Addr: []string{addr}, Database: "omniel_test_eve_kill"}
	if dir := os.Getenv("OMNIEL_TEST_EVE_DIR"); dir != "" { // the process to kill
		s, err := New(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		followEve(t, s, dir)
		os.WriteFile(filepath.Join(dir, "ready"), nil, 0o644)
		select {}
	}
	s, err := New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.conn.Exec(ctx, "DROP DATABASE IF EXISTS "+cfg.Database); s.Close() })

	dir := t.TempDir()
	const rounds, perRound = 10, 20
	for round := range rounds {
		ready := filepath.Join(dir, "ready")
		os.Remove(ready)
		cmd := exec.Command(os.Args[0], "-test.run=^TestEveAlertsAcrossKills$")
		cmd.Env = append(os.Environ(), "OMNIEL_TEST_EVE_DIR="+dir)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
			if _, err := os.Stat(ready); err == nil {
				break
			}
			if time.Now().After(deadline) {
				cmd.Process.Kill()
				t.Fatal("reader not started")
			}
		}
		for i := range perRound {
			appendEve(t, filepath.Join(dir, "eve.json"), round*perRound+i+1)
			time.Sleep(time.Duration(round) * time.Millisecond / 2)
		}
		cmd.Process.Kill()
		cmd.Wait()
	}
	defer followEve(t, s, dir)()
	waitEve(t, s, rounds*perRound)
}

// gate forwards connections to ClickHouse while it is open.
type gate struct {
	net.Listener
	addr  string
	mu    sync.Mutex
	shut  bool
	conns []net.Conn
}

func (g *gate) run() {
	for {
		c, err := g.Accept()
		if err != nil {
			return
		}
		g.mu.Lock()
		up, err := net.Dial("tcp", g.addr)
		if g.shut || err != nil {
			c.Close()
			if err == nil {
				up.Close()
			}
			g.mu.Unlock()
			continue
		}
		g.conns = append(g.conns, c, up)
		g.mu.Unlock()
		go func() { io.Copy(up, c); up.Close() }()
		go func() { io.Copy(c, up); c.Close() }()
	}
}

func (g *gate) set(shut bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.shut = shut
	for _, c := range g.conns {
		c.Close()
	}
	g.conns = nil
}

// Eve alerts written while ClickHouse is away are stored when it is back.
func TestEveAlertsAcrossOutage(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	g := &gate{Listener: ln, addr: addr}
	go g.run()
	s, err := New(ctx, Config{Addr: []string{ln.Addr().String()}, Database: "omniel_test_eve_outage", FlushInterval: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.conn.Exec(ctx, "DROP DATABASE IF EXISTS "+s.cfg.Database); s.Close() })
	dir := t.TempDir()
	defer followEve(t, s, dir)()
	log := filepath.Join(dir, "eve.json")
	appendEve(t, log, 1)
	waitEve(t, s, 1)
	g.set(true)
	for sid := 2; sid <= 6; sid++ {
		appendEve(t, log, sid)
		time.Sleep(time.Second)
	}
	g.set(false)
	waitEve(t, s, 6)
}

// A repeated batch is stored once in every partition it covers, up to as many
// days as the eve reader puts into one.
func TestWriteAlertsOnce(t *testing.T) {
	addr := testAddr(t)
	ctx := context.Background()
	s, err := New(ctx, Config{Addr: []string{addr}, Database: "omniel_test_alert_batch"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.conn.Exec(ctx, "DROP DATABASE IF EXISTS "+s.cfg.Database); s.Close() })
	var batch []*detect.Alert
	for i := range 100 {
		a := &detect.Alert{TsNs: time.Now().AddDate(0, 0, -i).UnixNano(), Source: detect.SourceSuricata, Type: detect.TypeAlert}
		batch = append(batch, a, a)
	}
	for _, token := range []string{"a", "a", "b"} {
		if err := s.WriteAlerts(ctx, token, batch); err != nil {
			t.Fatal(err)
		}
	}
	var rows uint64
	if err := s.conn.QueryRow(ctx, "SELECT count() FROM "+s.cfg.Database+".alerts").Scan(&rows); err != nil || rows != 400 {
		t.Fatalf("%d rows, want 400, err %v", rows, err)
	}
}
