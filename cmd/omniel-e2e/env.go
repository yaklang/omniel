package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

// Offsets from -ports.
const (
	portCHNative = iota
	portCHHTTP
	portAPI
	portProbeAPI
	portManager
	portManagerAgent
	portHook
)

type env struct {
	o        options
	s        *suite
	cleanups []func() error // run in reverse
	sample   string
	tick     string
	flows    []sampleFlow
	hook     *hookServer
	adminPW  string
}

func (e *env) port(off int) string { return strconv.Itoa(e.o.portBase + off) }

func (e *env) addr(off int) string { return "127.0.0.1:" + e.port(off) }

func (e *env) path(name string) string { return filepath.Join(e.o.dir, name) }

func (e *env) vethA() string { a, _, _ := strings.Cut(e.o.veth, ":"); return a }

func (e *env) vethB() string { _, b, _ := strings.Cut(e.o.veth, ":"); return b }

func (e *env) cleanup() error {
	var errs []error
	for i := len(e.cleanups) - 1; i >= 0; i-- {
		errs = append(errs, e.cleanups[i]())
	}
	return errors.Join(errs...)
}

// onCleanup registers f to run at the end; with -keep only the ones
// marked always (stopping processes and the webhook receiver) run.
func (e *env) onCleanup(always bool, f func() error) {
	if e.o.keep && !always {
		return
	}
	e.cleanups = append(e.cleanups, f)
}

func (e *env) setup(ctx context.Context) error {
	e.adminPW = "E2e-" + randHex(8)
	step := func(name string, f func() error) error {
		t := time.Now()
		err := f()
		if err == nil {
			fmt.Printf("setup  %-40s %s\n", name, time.Since(t).Round(time.Millisecond))
		}
		return err
	}
	var err error
	if err = step("sample pcap", func() error {
		e.sample, e.tick = e.path("sample.pcap"), e.path("tick.pcap")
		if e.flows, err = writeSample(e.sample); err != nil {
			return err
		}
		return writeTick(e.tick)
	}); err != nil {
		return err
	}
	if err := step("clickhouse container", func() error { return e.startClickHouse(ctx) }); err != nil {
		return err
	}
	if err := step("veth "+e.o.veth, e.vethUp); err != nil {
		return err
	}
	return step("webhook receiver", func() error {
		h, err := startHook(e.addr(portHook))
		e.hook = h
		if err == nil {
			e.onCleanup(true, h.close)
		}
		return err
	})
}

func (e *env) startClickHouse(ctx context.Context) error {
	name := e.o.name + "-ch"
	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--name", name,
		"-p", e.addr(portCHNative)+":9000", "-p", e.addr(portCHHTTP)+":8123",
		"-e", "CLICKHOUSE_SKIP_USER_SETUP=1", e.o.image).CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker run: %w: %s", err, out)
	}
	e.onCleanup(false, func() error { return sh("docker", "rm", "-f", "-v", name) })
	return eventually(ctx, 60*time.Second, func() error {
		resp, err := http.Get("http://" + e.addr(portCHHTTP) + "/ping")
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("ping: %s", resp.Status)
		}
		return nil
	})
}

func (e *env) vethUp() error {
	a, b := e.vethA(), e.vethB()
	if _, err := os.Stat("/sys/class/net/" + a); err == nil {
		return fmt.Errorf("interface %s already exists", a)
	}
	if err := sh("ip", "link", "add", a, "type", "veth", "peer", "name", b); err != nil {
		return err
	}
	e.onCleanup(false, func() error { return sh("ip", "link", "del", a) })
	for _, ifc := range []string{a, b} {
		if err := sh("ip", "link", "set", ifc, "up"); err != nil {
			return err
		}
	}
	return nil
}

func (e *env) replay(ctx context.Context) error { return e.replayFile(ctx, e.sample) }

func (e *env) replayFile(ctx context.Context, pcap string) error {
	out, err := exec.CommandContext(ctx, "tcpreplay", "-q", "-t", "-i", e.vethA(), pcap).CombinedOutput()
	if err != nil {
		return fmt.Errorf("tcpreplay: %w: %s", err, out)
	}
	return nil
}

// probeConfig writes the example configuration with over merged into it
// (nested mappings merge, other values replace; a nil value deletes the
// key) and returns its path.
func (e *env) probeConfig(name string, over map[string]any) (string, error) {
	raw, err := os.ReadFile(e.o.example)
	if err != nil {
		return "", err
	}
	cfg := map[string]any{}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return "", fmt.Errorf("%s: %w", e.o.example, err)
	}
	merge(cfg, over)
	return e.writeYAML(name, cfg)
}

func (e *env) writeYAML(name string, v any) (string, error) {
	out, err := yaml.Marshal(v)
	if err != nil {
		return "", err
	}
	path := e.path(name)
	return path, os.WriteFile(path, out, 0o600)
}

func merge(dst, src map[string]any) {
	for k, v := range src {
		sub, ok := v.(map[string]any)
		cur, isMap := dst[k].(map[string]any)
		switch {
		case v == nil:
			delete(dst, k)
		case ok && isMap:
			merge(cur, sub)
		case ok:
			dst[k] = maps.Clone(sub)
		default:
			dst[k] = v
		}
	}
}

// proc is a started omniel or omniel-manager with its log file.
type proc struct {
	name string
	cmd  *exec.Cmd
	log  string
	done chan error
	err  error
}

func (e *env) start(name string, argv ...string) (*proc, error) {
	p := &proc{name: name, log: e.path(name + ".log"), done: make(chan error, 1)}
	f, err := os.Create(p.log)
	if err != nil {
		return nil, err
	}
	p.cmd = exec.Command(argv[0], argv[1:]...)
	p.cmd.Stdout, p.cmd.Stderr = f, f
	if err := p.cmd.Start(); err != nil {
		f.Close()
		return nil, err
	}
	go func() {
		p.done <- p.cmd.Wait()
		f.Close()
	}()
	e.onCleanup(true, func() error { p.stop(10 * time.Second); return nil })
	return p, nil
}

// running reports an error once the process has exited.
func (p *proc) running() error {
	select {
	case err := <-p.done:
		p.done <- err
		return fmt.Errorf("%s exited: %v (log %s: %s)", p.name, err, p.log, tail(p.log, 5))
	default:
		return nil
	}
}

// stop sends SIGTERM and waits, then kills. It returns the exit error.
func (p *proc) stop(timeout time.Duration) error {
	if p.cmd.ProcessState != nil {
		return p.err
	}
	p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case p.err = <-p.done:
	case <-time.After(timeout):
		p.cmd.Process.Kill()
		<-p.done
		p.err = fmt.Errorf("%s did not stop within %s, killed", p.name, timeout)
	}
	return p.err
}

func tail(path string, n int) string {
	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], " | ")
}

func sh(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// eventually retries f every 500ms until it succeeds or timeout passes.
func eventually(ctx context.Context, timeout time.Duration, f func() error) error {
	deadline := time.Now().Add(timeout)
	for {
		err := f()
		if err == nil || time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// suite prints one line per check and collects the failures.
type suite struct {
	phase  string
	failed []string
	issues []string // known issues seen
}

func (s *suite) check(name string, err error) bool {
	if err != nil {
		fmt.Printf("FAIL   %s: %s: %v\n", s.phase, name, err)
		s.failed = append(s.failed, s.phase+": "+name+": "+err.Error())
		return false
	}
	fmt.Printf("ok     %s: %s\n", s.phase, name)
	return true
}

// known reports a check that fails because of a known issue, without
// failing the run; it reads ok once the issue is fixed.
func (s *suite) known(name string, err error, issue string) {
	if err == nil {
		s.check(name, nil)
		return
	}
	fmt.Printf("KNOWN  %s: %s: %v (%s)\n", s.phase, name, err, issue)
	s.issues = append(s.issues, s.phase+": "+name+": "+issue)
}

// hookServer is the local webhook channel's receiver.
type hookServer struct {
	srv *http.Server
	mu  sync.Mutex
	got []notification
}

type notification struct {
	Alert struct {
		Source      string `json:"source"`
		SignatureID uint64 `json:"signature_id"`
		Signature   string `json:"signature"`
	} `json:"alert"`
	Count int `json:"count"`
}

func startHook(addr string) (*hookServer, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	h := &hookServer{}
	h.srv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n notification
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &n); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		h.mu.Lock()
		h.got = append(h.got, n)
		h.mu.Unlock()
	})}
	go h.srv.Serve(ln)
	return h, nil
}

func (h *hookServer) received() []notification {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]notification(nil), h.got...)
}

func (h *hookServer) close() error { return h.srv.Close() }
