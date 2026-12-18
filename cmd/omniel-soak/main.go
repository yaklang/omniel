// Command omniel-soak runs omniel under sustained replayed traffic and
// records how it holds up.
//
//	sudo omniel-soak -corpus DIR -pps 500000 -duration 60m -out DIR \
//	    -api http://127.0.0.1:8080 -clickhouse http://127.0.0.1:8123 -pcap-dir DIR \
//	    [-veth om10a:om10b] -- omniel -config soak.yaml
//
// It optionally creates a veth pair, starts the omniel command given after
// "--" (its config must set api.debug: true and capture the second veth end),
// waits for the API, then replays every pcap/pcapng in -corpus with
// tcpreplay --loop=0 --unique-ip at -pps (0: top speed) on the first end.
// Every -interval it samples the process (RSS, CPU), the Go runtime, capture
// and ClickHouse sink counters (/debug/vars), the ClickHouse tables
// (system.parts) and the PCAP directory, and appends one row to
// soak.csv. At the end it stops the replay, saves heap and goroutine
// profiles, stops omniel and writes summary.md. Needs root for the veth,
// tcpreplay and AF_PACKET.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type options struct {
	corpus     string
	pps        int
	duration   time.Duration
	interval   time.Duration
	warmup     time.Duration
	out        string
	api        string
	clickhouse string
	database   string
	pcapDir    string
	veth       string
	replay     string
	omniel     []string
}

func main() {
	var o options
	flag.StringVar(&o.corpus, "corpus", "", "directory of pcap/pcapng files to replay")
	flag.IntVar(&o.pps, "pps", 0, "replay rate in packets/s; 0 replays at top speed")
	flag.DurationVar(&o.duration, "duration", time.Hour, "replay time")
	flag.DurationVar(&o.interval, "interval", 10*time.Second, "sampling interval")
	flag.DurationVar(&o.warmup, "warmup", 5*time.Minute, "samples before this are left out of the summary")
	flag.StringVar(&o.out, "out", "", "new output directory")
	flag.StringVar(&o.api, "api", "http://127.0.0.1:8080", "omniel API base URL (api.listen with api.debug: true)")
	flag.StringVar(&o.clickhouse, "clickhouse", "http://127.0.0.1:8123", "ClickHouse HTTP URL; user:password@ in the URL for auth")
	flag.StringVar(&o.database, "database", "omniel", "ClickHouse database")
	flag.StringVar(&o.pcapDir, "pcap-dir", "", "omniel pcap.dir")
	flag.StringVar(&o.veth, "veth", "", "create the veth pair A:B (MTU 9000) and remove it afterwards; replay on A")
	flag.StringVar(&o.replay, "replay", "", "replay interface when -veth is not given")
	flag.Parse()
	o.omniel = flag.Args()
	if err := o.check(); err != nil {
		fmt.Fprintln(os.Stderr, "omniel-soak:", err)
		flag.Usage()
		os.Exit(2)
	}
	if err := run(o); err != nil {
		fmt.Fprintln(os.Stderr, "omniel-soak:", err)
		os.Exit(1)
	}
}

func (o *options) check() error {
	if a, _, ok := strings.Cut(o.veth, ":"); ok {
		o.replay = a
	}
	switch {
	case o.corpus == "" || o.out == "" || o.pcapDir == "":
		return errors.New("-corpus, -out and -pcap-dir are required")
	case o.replay == "":
		return errors.New("-veth or -replay is required")
	case len(o.omniel) == 0:
		return errors.New("the omniel command goes after --")
	case o.interval <= 0 || o.duration < o.interval:
		return errors.New("-duration must cover at least one -interval")
	}
	return nil
}

func run(o options) (err error) {
	files, err := corpusFiles(o.corpus)
	if err != nil {
		return err
	}
	if err := os.Mkdir(o.out, 0o755); err != nil {
		return err
	}
	defer chownToSudoUser(o.out)
	if o.veth != "" {
		a, b, _ := strings.Cut(o.veth, ":")
		if err := vethUp(a, b); err != nil {
			return err
		}
		defer func() { err = errors.Join(err, sh("ip", "link", "del", a)) }()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	om, err := start(filepath.Join(o.out, "omniel.log"), o.omniel...)
	if err != nil {
		return err
	}
	omDone := make(chan error, 1)
	go func() { omDone <- om.Wait() }()
	defer func() { err = errors.Join(err, stopProcess(om, omDone, time.Minute)) }()
	if err := waitReady(ctx, o.api, omDone); err != nil {
		return err
	}

	args := []string{"-i", o.replay, "-K", "--loop=0", "--unique-ip", "--stats=60"}
	if o.pps > 0 {
		args = append(args, "--pps="+strconv.Itoa(o.pps))
	} else {
		args = append(args, "-t")
	}
	tr, err := start(filepath.Join(o.out, "tcpreplay.log"), append([]string{"tcpreplay"}, append(args, files...)...)...)
	if err != nil {
		return err
	}
	trDone := make(chan error, 1)
	go func() { trDone <- tr.Wait() }()

	s, err := newSampler(o, om.Process.Pid)
	if err != nil {
		stopProcess(tr, trDone, 10*time.Second)
		return err
	}
	defer s.close()
	fmt.Printf("omniel pid %d, tcpreplay pid %d, %d files, sampling every %s for %s into %s\n",
		om.Process.Pid, tr.Process.Pid, len(files), o.interval, o.duration, o.out)

	err = s.loop(ctx, o.duration, omDone, trDone)
	err = errors.Join(err, stopProcess(tr, trDone, 10*time.Second))
	// One more sample after the ring drained, then profiles while omniel still runs.
	time.Sleep(o.interval)
	s.sample(time.Now())
	saveProfiles(o.api, o.out, "end")
	return errors.Join(err, s.writeSummary())
}

func corpusFiles(dir string) ([]string, error) {
	var files []string
	for _, pat := range []string{"*.pcap", "*.pcapng"} {
		m, err := filepath.Glob(filepath.Join(dir, pat))
		if err != nil {
			return nil, err
		}
		files = append(files, m...)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no pcap/pcapng files in %s", dir)
	}
	return files, nil
}

func vethUp(a, b string) error {
	if _, err := os.Stat("/sys/class/net/" + a); err == nil {
		return fmt.Errorf("interface %s already exists", a)
	}
	if err := sh("ip", "link", "add", a, "type", "veth", "peer", "name", b); err != nil {
		return err
	}
	for _, ifc := range []string{a, b} {
		if err := sh("ip", "link", "set", ifc, "mtu", "9000", "up"); err != nil {
			return errors.Join(err, sh("ip", "link", "del", a))
		}
	}
	return nil
}

func sh(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// start runs a command with stdout and stderr appended to logPath.
func start(logPath string, argv ...string) (*exec.Cmd, error) {
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	defer f.Close() // the child keeps its own descriptor
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("%s: %w", argv[0], err)
	}
	return cmd, nil
}

// stopProcess sends SIGINT and waits up to grace before killing. It returns
// nil if the process had already exited, whatever its status.
func stopProcess(cmd *exec.Cmd, done chan error, grace time.Duration) error {
	if err := cmd.Process.Signal(os.Interrupt); errors.Is(err, os.ErrProcessDone) {
		return nil
	}
	select {
	case err := <-done:
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.Exited() && exit.ExitCode() != 0 {
			return fmt.Errorf("%s exited with %d after interrupt", cmd.Path, exit.ExitCode())
		}
		return nil
	case <-time.After(grace):
		cmd.Process.Kill()
		<-done
		return fmt.Errorf("%s did not stop within %s, killed", cmd.Path, grace)
	}
}

func waitReady(ctx context.Context, api string, omDone chan error) error {
	deadline := time.After(time.Minute)
	for {
		if resp, err := http.Get(api + "/debug/vars"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			return fmt.Errorf("%s/debug/vars: %s (is api.debug on?)", api, resp.Status)
		}
		select {
		case err := <-omDone:
			omDone <- err
			return fmt.Errorf("omniel exited during startup: %v (see omniel.log)", err)
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline:
			return fmt.Errorf("omniel API %s not up after a minute", api)
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// saveProfiles keeps heap and goroutine profiles for go tool pprof -base.
func saveProfiles(api, out, tag string) {
	for name, path := range map[string]string{"heap": "/debug/pprof/heap", "goroutine": "/debug/pprof/goroutine?debug=1"} {
		resp, err := http.Get(api + path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "profile:", err)
			continue
		}
		f, err := os.Create(filepath.Join(out, name+"-"+tag+".pprof"))
		if err == nil {
			_, err = io.Copy(f, resp.Body)
			err = errors.Join(err, f.Close())
		}
		resp.Body.Close()
		if err != nil {
			fmt.Fprintln(os.Stderr, "profile:", err)
		}
	}
}

// chownToSudoUser hands the output to the user who ran sudo.
func chownToSudoUser(dir string) {
	uid, err1 := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, err2 := strconv.Atoi(os.Getenv("SUDO_GID"))
	if err1 != nil || err2 != nil {
		return
	}
	filepath.WalkDir(dir, func(p string, _ os.DirEntry, err error) error {
		if err == nil {
			os.Lchown(p, uid, gid)
		}
		return nil
	})
}
