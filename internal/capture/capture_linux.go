package capture

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/gopacket/gopacket/layers"
)

// DefaultFanoutID is the PACKET_FANOUT group ID omniel uses unless
// configured otherwise ("om" in ASCII). Groups are shared per network namespace: a
// Suricata on the same interface needs another cluster-id (its template
// default is 99), and two captures on different interfaces need different IDs.
const DefaultFanoutID = 0x6f6d

// MaxCores is the number of sockets the kernel accepts in one fanout group
// (PACKET_FANOUT_MAX).
const MaxCores = 256

// Config describes a live capture. Zero values select the defaults, except
// for FanoutID.
type Config struct {
	Interface    string
	Cores        int           // fanout members, default runtime.NumCPU() up to MaxCores
	FanoutID     uint16        // used as is: 0 is a valid group
	BlockSize    int           // ring block bytes, default 1 MiB
	Blocks       int           // ring blocks per core, default 64
	BlockTimeout time.Duration // retire partially filled blocks, default 10ms
	Promisc      bool
	BPF          string // tcpdump filter expression, empty captures everything
	Options
}

// Engine is a live AF_PACKET capture with one ring and one analyzer per core.
type Engine struct {
	iface   string
	rings   []*ring
	workers []*Worker
}

// Open creates every ring and analyzer. The rings accept no frame until all
// of them are in the fanout group: the kernel maps a flow to a core by the
// number of members, so a flow seen earlier could change cores. Afterwards
// frames queue in the rings immediately; call Run promptly.
func Open(cfg Config) (*Engine, error) {
	cfg = withDefaults(cfg)
	iface, err := net.InterfaceByName(cfg.Interface)
	if err != nil {
		return nil, err
	}
	link, err := interfaceLink(cfg.Interface)
	if err != nil {
		return nil, err
	}
	filter, err := compileBPFForInterface(cfg.Interface, link, cfg.BPF, true)
	if err != nil {
		return nil, err
	}
	e := &Engine{iface: cfg.Interface}
	rc := ringConfig{ifindex: iface.Index, link: link, blockSize: cfg.BlockSize, blocks: cfg.Blocks, blockTimeout: cfg.BlockTimeout, fanoutID: cfg.FanoutID, promisc: cfg.Promisc}
	for core := 0; core < cfg.Cores; core++ {
		w, err := NewWorker(core, cfg.Options)
		if err != nil {
			e.close()
			return nil, err
		}
		e.workers = append(e.workers, w)
		r, err := openRing(rc)
		if err != nil {
			e.close()
			return nil, fmt.Errorf("core %d: %w", core, err)
		}
		e.rings = append(e.rings, r)
	}
	for core, r := range e.rings {
		if err := r.setFilter(filter); err != nil {
			e.close()
			return nil, fmt.Errorf("core %d: BPF filter: %w", core, err)
		}
	}
	e.warnUserSpaceFilter()
	return e, nil
}

func withDefaults(c Config) Config {
	if c.Cores <= 0 {
		c.Cores = min(runtime.NumCPU(), MaxCores)
	}
	if c.BlockSize <= 0 {
		c.BlockSize = 1 << 20
	}
	if c.Blocks <= 0 {
		c.Blocks = 64
	}
	if c.BlockTimeout <= 0 {
		c.BlockTimeout = 10 * time.Millisecond
	}
	return c
}

// interfaceLink maps the ARPHRD type to the frame format the socket delivers.
func interfaceLink(name string) (layers.LinkType, error) {
	raw, err := os.ReadFile("/sys/class/net/" + name + "/type")
	if err != nil {
		return 0, err
	}
	switch t := strings.TrimSpace(string(raw)); t {
	case "1", "772": // ARPHRD_ETHER, ARPHRD_LOOPBACK
		return layers.LinkTypeEthernet, nil
	case "65534": // ARPHRD_NONE: tun, WireGuard
		return layers.LinkTypeRaw, nil
	default:
		return 0, fmt.Errorf("%s: unsupported ARPHRD type %s", name, t)
	}
}

// Run captures until ctx is done, drains ready blocks, then flushes every
// analyzer and releases the rings. Sinks are not closed. The Engine cannot be reused.
func (e *Engine) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make([]error, len(e.rings))
	var wg sync.WaitGroup
	for i := range e.rings {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = runCore(ctx, e.rings[i], e.workers[i])
			if errs[i] != nil {
				cancel()
			}
		}(i)
	}
	wg.Wait()
	return errors.Join(errs...)
}

func runCore(ctx context.Context, r *ring, w *Worker) error {
	var err error
	for err == nil && ctx.Err() == nil {
		var ready bool
		ready, err = r.wait(100)
		if ready {
			start := time.Now()
			r.walk(w.Feed)
			w.Busy(time.Since(start))
		}
		collectRingStats(r, w)
	}
	if err == nil {
		if stopErr := r.stopInput(); stopErr != nil {
			slog.Warn("stopping capture input", "core", w.core, "err", stopErr)
		}
		// Finish each block we start, but never wait for a partial block
		// or follow new arrivals if the filter could not be installed.
		start := time.Now()
		for left := r.readyBlocks(); left > 0; left-- {
			if time.Since(start) >= 5*time.Second {
				slog.Warn("capture drain timed out", "core", w.core, "remaining_blocks", left)
				break
			}
			r.walk(w.Feed)
		}
		w.Busy(time.Since(start))
	}
	collectRingStats(r, w)
	r.close()
	return errors.Join(err, w.Close())
}

func collectRingStats(r *ring, w *Worker) {
	drops, freezes, err := r.stats()
	if err != nil {
		return
	}
	w.c.drops.Add(drops)
	w.c.freezes.Add(freezes)
}

// Stats returns per-core counters; safe to call while Run is active.
func (e *Engine) Stats() []CoreStats {
	out := make([]CoreStats, len(e.workers))
	for i, w := range e.workers {
		out[i] = w.Stats()
	}
	return out
}

func (e *Engine) close() {
	for _, r := range e.rings {
		r.close()
	}
	for _, w := range e.workers {
		w.Close()
	}
}
