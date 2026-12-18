package files

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/pipeline"
)

type packet struct {
	data []byte
	ci   gopacket.CaptureInfo
}

type sample struct {
	name    string
	link    layers.LinkType
	packets []packet
	keys    []shark.CaptureOption // TLS secrets from <name>.keys
}

// samples loads the captures in $OMNIEL_FILES_SAMPLES; shark's
// trafficfixture exports them (see docs/files.md).
func samples(t testing.TB) []sample {
	dir := os.Getenv("OMNIEL_FILES_SAMPLES")
	if dir == "" {
		t.Skip("OMNIEL_FILES_SAMPLES not set")
	}
	paths, _ := filepath.Glob(filepath.Join(dir, "*.pcap*"))
	var out []sample
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		s := sample{name: strings.TrimSuffix(filepath.Base(p), filepath.Ext(p))}
		br := bufio.NewReader(f)
		var src gopacket.PacketDataSource
		if magic, _ := br.Peek(4); string(magic) == "\x0a\x0d\x0d\x0a" {
			r, err := pcapgo.NewNgReader(br, pcapgo.DefaultNgReaderOptions)
			if err != nil {
				t.Fatal(err)
			}
			src, s.link = r, r.LinkType()
		} else {
			r, err := pcapgo.NewReader(br)
			if err != nil {
				t.Fatal(err)
			}
			src, s.link = r, r.LinkType()
		}
		for {
			data, ci, err := src.ReadPacketData()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			s.packets = append(s.packets, packet{slices.Clone(data), ci})
		}
		f.Close()
		if text, err := os.ReadFile(filepath.Join(dir, s.name+".keys")); err == nil {
			keys, err := pcaputil.ParseTLSKeyLog(string(text))
			if err != nil {
				t.Fatal(err)
			}
			s.keys = []shark.CaptureOption{pcaputil.WithTLSSecrets(keys)}
		}
		out = append(out, s)
	}
	return out
}

func (s *sample) replay(t testing.TB, opts []shark.CaptureOption) {
	opts = append(append([]shark.CaptureOption{pcaputil.WithCaptureReplayClock()}, s.keys...), opts...)
	w, err := capture.NewWorker(0, capture.Options{Events: nopEvents{}, Shark: opts})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range s.packets {
		w.Feed(p.data, p.ci, s.link)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// Hashes from shark's TestFileExtractionMatchesTsharkExports.
var sampleFiles = map[string]string{
	"141b2190f51397dbd0dfde0e3904b264c91b6f81febc823ff0c33da980b69944": "PSEXESVC.exe",
	"31cf42b2a7c5c558f44cfc67684cc344c17d4946d3a1e0b2cecb8eb58173cb2f": "invest_20.dll",
	"3a6c984d7cb8267eb441c426e924aa9377358d4fd295243b3ca82bcd0a7bcee7": "yvu8zri.js",
	"1aa18752fca2f820ad64d1b830e0b84d8246fd7a5525dbc0c440df738cc9a7d4": "statehistoricalparks",
	"5b111ef9f2dbaf8e8870567dc8e2302efe2b0feb9d4ba62ce74c1039ab663523": "czx.jpg",
}

func TestSamples(t *testing.T) {
	all := samples(t)
	s := &sinks{}
	v, err := OpenVault(t.TempDir(), 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	r := NewRecorder(Options{Rows: s, Alerts: s, Vault: v, Policy: Policy{MaxFileSize: 16 << 20}})
	for _, smp := range all {
		smp.replay(t, r.CaptureOptions())
	}
	r.Close()
	seen := map[string]*Row{}
	storage := map[string]int{}
	for _, row := range s.rows {
		seen[row.SHA256] = row
		storage[row.Storage]++
		if row.CommunityID == "" {
			t.Errorf("no Community ID: %+v", row)
		}
	}
	for sha, name := range sampleFiles {
		row := seen[sha]
		if row == nil || row.Filename != name || !v.Has(sha) {
			t.Errorf("%s %s: %+v stored=%v", name, sha, row, v.Has(sha))
		}
	}
	var rule []string
	for _, a := range s.alerts {
		if a.SignatureID == RuleExecutableDownload {
			rule = append(rule, a.Detail)
		}
	}
	// Only the Dridex DLL comes from the internet; PsExec copies within the LAN.
	if len(rule) != 1 || !strings.Contains(rule[0], "invest_20.dll") {
		t.Errorf("executable rule: %q", rule)
	}
	n, used := v.Usage()
	t.Logf("%d samples, %d files, storage %v, vault %d files %d bytes, stats %+v", len(all), len(s.rows), storage, n, used, r.Stats())
}

// BenchmarkSamples compares the worker without file extraction (base),
// with hashes only (hashes) and with every complete file stored (store).
// The difference to base is the cost per packet.
func BenchmarkSamples(b *testing.B) {
	all := samples(b)
	packets := 0
	for _, s := range all {
		packets += len(s.packets)
	}
	run := func(b *testing.B, opts func() ([]shark.CaptureOption, func())) {
		for range b.N {
			o, done := opts()
			for i := range all {
				all[i].replay(b, o)
			}
			done()
		}
		b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*packets), "ns/pkt")
	}
	b.Run("base", func(b *testing.B) {
		run(b, func() ([]shark.CaptureOption, func()) { return nil, func() {} })
	})
	b.Run("hashes", func(b *testing.B) {
		run(b, func() ([]shark.CaptureOption, func()) {
			r := NewRecorder(Options{Rows: &sinks{}, Alerts: &sinks{}})
			return r.CaptureOptions(), func() { r.Close() }
		})
	})
	b.Run("store", func(b *testing.B) {
		run(b, func() ([]shark.CaptureOption, func()) {
			v, err := OpenVault(b.TempDir(), 1<<30)
			if err != nil {
				b.Fatal(err)
			}
			r := NewRecorder(Options{Rows: &sinks{}, Alerts: &sinks{}, Vault: v, Policy: Policy{MaxFileSize: 16 << 20}})
			return r.CaptureOptions(), func() { r.Close() }
		})
	})
}

// nopEvents enables events and flow records as in production.
type nopEvents struct{}

func (nopEvents) WriteEvent(int, *shark.Event) error        { return nil }
func (nopEvents) WriteFlow(int, *pipeline.FlowRecord) error { return nil }
func (nopEvents) Close() error                              { return nil }
