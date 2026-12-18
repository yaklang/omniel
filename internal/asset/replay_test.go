package asset

import (
	"bufio"
	"cmp"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/capture"
)

// replay feeds capture files through the production worker into c, one
// worker per file.
func replay(t testing.TB, c *Collector, paths ...string) {
	t.Helper()
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		src, link := packetSource(t, f)
		w, err := capture.NewWorker(0, capture.Options{Packets: c, Events: c, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
		if err != nil {
			t.Fatal(err)
		}
		for {
			data, ci, err := src.ReadPacketData()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			w.Feed(data, ci, link)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		f.Close()
	}
}

func packetSource(t testing.TB, f *os.File) (gopacket.PacketDataSource, layers.LinkType) {
	br := bufio.NewReader(f)
	magic, _ := br.Peek(4)
	if string(magic) == "\x0a\x0d\x0d\x0a" {
		r, err := pcapgo.NewNgReader(br, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			t.Fatal(err)
		}
		return r, r.LinkType()
	}
	r, err := pcapgo.NewReader(br)
	if err != nil {
		t.Fatal(err)
	}
	return r, r.LinkType()
}

// TestReplay prints the inventory built from the capture files matched by
// $OMNIEL_ASSET_PCAPS (comma-separated globs), e.g. shark's enterprise
// traffic corpus.
func TestReplay(t *testing.T) {
	var paths []string
	for _, g := range strings.Split(os.Getenv("OMNIEL_ASSET_PCAPS"), ",") {
		m, _ := filepath.Glob(g)
		paths = append(paths, m...)
	}
	if len(paths) == 0 {
		t.Skip("set OMNIEL_ASSET_PCAPS")
	}
	c := NewCollector(Config{})
	replay(t, c, paths...)
	hosts, svcs := c.Drain()
	byIP := map[string][]string{}
	for _, v := range svcs {
		byIP[v.IP.String()] = append(byIP[v.IP.String()], v.Transport+"/"+strconv.Itoa(int(v.Port))+" "+strings.Join(v.Protocols, ",")+" "+strings.Join(v.Software, " | "))
	}
	slices.SortFunc(hosts, func(a, b *Host) int { return a.IP.Compare(b.IP) })
	enc := json.NewEncoder(os.Stdout)
	for _, h := range hosts {
		if len(h.Hostnames)+len(h.MACs)+len(h.ICS)+len(h.Identity)+len(byIP[h.IP.String()]) == 0 && os.Getenv("OMNIEL_ASSET_ALL") == "" {
			continue
		}
		slices.Sort(byIP[h.IP.String()])
		enc.Encode(map[string]any{"ip": h.IP, "names": h.Hostnames, "macs": h.MACs, "os": osOf(h), "hints": h.OSHints, "identity": h.Identity,
			"ics": h.ICS, "vlans": h.VLANs, "flows": h.Flows, "services": byIP[h.IP.String()]})
	}
	subs := c.DrainSubDevices()
	slices.SortFunc(subs, func(a, b *SubDevice) int {
		return cmp.Or(a.IP.Compare(b.IP), cmp.Compare(a.Network, b.Network), cmp.Compare(a.MAC, b.MAC))
	})
	for _, d := range subs {
		j := subDeviceJSON(*d)
		enc.Encode(map[string]any{"router": d.IP, "network": d.Network, "mac": d.MAC, "device": j.Device})
	}
	t.Logf("%d files, %d hosts, %d services, %d subdevices, %d dropped", len(paths), len(hosts), len(svcs), len(subs), c.Dropped())
}

func osOf(h *Host) string {
	slices.Sort(h.OSHints)
	slices.Sort(h.Identity)
	os, src := GuessOS(h.OSHints, Claims(h.Identity))
	if src == "" {
		return os
	}
	return os + " <- " + src
}
