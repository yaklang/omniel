package schema

import (
	"os"
	"slices"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/pipeline"
)

type mapperSink struct{ m *Mapper }

func (s mapperSink) WriteEvent(_ int, e *shark.Event) error        { s.m.Event(e); return nil }
func (s mapperSink) WriteFlow(_ int, f *pipeline.FlowRecord) error { s.m.Flow(f); return nil }
func (s mapperSink) Close() error                                  { return nil }

// The same connection captured in two VLANs at once is two flows with a TLS
// row each, and flow and row agree on the VLAN.
func TestVLANsFromCapture(t *testing.T) {
	f, err := os.Open("testdata/tls13-sni.pcap")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	m, rows := collect()
	w, err := capture.NewWorker(0, capture.Options{Events: mapperSink{m}, Shark: []shark.CaptureOption{pcaputil.WithCaptureReplayClock()}})
	if err != nil {
		t.Fatal(err)
	}
	for {
		data, ci, err := r.ReadPacketData()
		if err != nil {
			break
		}
		for _, id := range []byte{10, 20} {
			tagged := slices.Concat(data[:12], []byte{0x81, 0, 0, id}, data[12:])
			w.Feed(tagged, gopacket.CaptureInfo{Timestamp: ci.Timestamp, CaptureLength: len(tagged), Length: len(tagged)}, r.LinkType())
		}
	}
	w.Close()
	m.Close()
	var got []string
	for _, row := range *rows {
		switch r := row.(type) {
		case *Conn:
			got = append(got, "conn "+(&pipeline.FlowRecord{VLAN: r.VLAN}).Encapsulation())
		case *TLS:
			if r.SNI != "omniel.test" || r.Cipher != 0x1302 {
				t.Errorf("incomplete handshake %+v", r)
			}
			got = append(got, "tls "+r.Encapsulation)
		}
	}
	slices.Sort(got)
	if want := []string{"conn /vlan:10", "conn /vlan:20", "tls /vlan:10", "tls /vlan:20"}; !slices.Equal(got, want) {
		t.Fatalf("rows %q, want %q", got, want)
	}
}
