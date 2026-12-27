package schema

import (
	"context"
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/yaklang/shark"
)

// TXT answers are their character-strings joined, CAA answers the property
// value, in dns and local_names alike.
func TestDNSTextAndCAAAnswersFromCapture(t *testing.T) {
	const name = "\x07example\x04test\x00"
	msg := []byte("\x00\x09\x84\x00\x00\x00\x00\x03\x00\x00\x00\x00") // response, 3 answers
	for _, rr := range []struct {
		typ   uint16
		rdata string
	}{
		{16, "\x07v=spf1 \x04-all"},
		{257, "\x00\x05issueca.example.test"},
		{1, "\xc0\x00\x02\x01"},
	} {
		msg = append(msg, name...)
		msg = binary.BigEndian.AppendUint16(msg, rr.typ)
		msg = append(msg, 0, 1, 0, 0, 0, 60)
		msg = binary.BigEndian.AppendUint16(msg, uint16(len(rr.rdata)))
		msg = append(msg, rr.rdata...)
	}
	m, rows := collect()
	if _, err := shark.Analyze(context.Background(), lanCapture(t,
		udp4(serverMAC, hostMAC, "192.0.2.53", "192.0.2.1", 53, 40000, gopacket.Payload(msg)),
		udp4(serverMAC, bcastMAC, "192.0.2.53", "224.0.0.251", 5353, 5353, gopacket.Payload(msg)),
	), func(e *shark.Event) error { m.Event(e); return nil }); err != nil {
		t.Fatal(err)
	}
	m.Close()
	if len(*rows) != 2 {
		t.Fatalf("got %d rows: %+v", len(*rows), *rows)
	}
	want := []string{"v=spf1 -all", "ca.example.test", "192.0.2.1"}
	if got := (*rows)[0].(*DNS).Answers; !reflect.DeepEqual(got, want) {
		t.Errorf("dns answers %q, want %q", got, want)
	}
	if got := (*rows)[1].(*LocalName).Answers; !reflect.DeepEqual(got, want) {
		t.Errorf("local_names answers %q, want %q", got, want)
	}
}
