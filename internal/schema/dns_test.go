package schema

import (
	"context"
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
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

// Queries sharing a TCP connection each fill one row with their own answer,
// even when the answers arrive in another order.
func TestDNSOverTCPFromCapture(t *testing.T) {
	message := func(id byte, flags, name, answer string) []byte {
		count := "\x00\x00"
		if answer != "" {
			count = "\x00\x01"
			answer = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + answer
		}
		msg := "\x00" + string(id) + flags + "\x00\x01" + count + "\x00\x00\x00\x00" + name + "\x00\x01\x00\x01" + answer
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)
	}
	const (
		query, response = "\x01\x00", "\x81\x80"
		a, b            = "\x01a\x04test\x00", "\x01b\x04test\x00"
	)
	queries := append(message(1, query, a, ""), message(2, query, b, "")...)
	first := message(2, response, b, "\xc0\x00\x02\x02")
	second := message(1, response, a, "\xc0\x00\x02\x01")
	m, rows := collect()
	if _, err := shark.Analyze(context.Background(), lanCapture(t,
		tcp4(0, 0, 0, true, nil), tcp4(1, 0, 1, true, nil), tcp4(0, 1, 1, false, nil),
		tcp4(0, 1, 1, false, queries),
		tcp4(1, 1, 1+len(queries), false, first[:20]), // one message in two segments
		tcp4(1, 21, 1+len(queries), false, append(first[20:len(first):len(first)], second...)),
	), func(e *shark.Event) error { m.Event(e); return nil }); err != nil {
		t.Fatal(err)
	}
	m.Close()
	if len(*rows) != 2 {
		t.Fatalf("got %d rows: %+v", len(*rows), *rows)
	}
	for i, want := range []DNS{
		{TransID: 2, Query: "b.test", Answers: []string{"192.0.2.2"}},
		{TransID: 1, Query: "a.test", Answers: []string{"192.0.2.1"}},
	} {
		r := (*rows)[i].(*DNS)
		if r.TransID != want.TransID || r.Query != want.Query || !reflect.DeepEqual(r.Answers, want.Answers) ||
			!r.Answered || !r.RD || !r.RA || r.RTTNs <= 0 || r.Transport != "tcp" ||
			r.SrcIP.String() != "192.0.2.1" || r.SrcPort != 40000 || r.DstPort != 53 {
			t.Errorf("row %d: %+v", i, r)
		}
	}
}

// tcp4 is a segment between client 192.0.2.1:40000 (dir 0) and server
// 192.0.2.53:53. An ack of 0 leaves the flag out.
func tcp4(dir, seq, ack int, syn bool, payload []byte) []gopacket.SerializableLayer {
	ips, ports := [2]string{"192.0.2.1", "192.0.2.53"}, [2]layers.TCPPort{40000, 53}
	f := udp4(hostMAC, serverMAC, ips[dir], ips[1-dir], 0, 0, gopacket.Payload(payload))
	ip := f[1].(*layers.IPv4)
	ip.Protocol = layers.IPProtocolTCP
	tcp := &layers.TCP{SrcPort: ports[dir], DstPort: ports[1-dir], Seq: uint32(seq), Ack: uint32(ack),
		SYN: syn, ACK: ack > 0, PSH: len(payload) > 0, Window: 65535}
	tcp.SetNetworkLayerForChecksum(ip)
	f[2] = tcp
	return f
}
