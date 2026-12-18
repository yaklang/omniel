package pcapstore

import (
	"encoding/base64"
	"net/netip"
	"testing"
	"time"
)

// Reference vectors from https://github.com/corelight/pycommunityid
func TestCommunityID(t *testing.T) {
	ip := netip.MustParseAddr
	for _, tc := range []struct {
		tuple Tuple
		id    string
	}{
		{flow, flowID},
		{Tuple{ip("192.168.0.89"), ip("192.168.0.1"), 8, 0, 1}, "1:X0snYXpgwiv9TZtqg64sgzUn6Dk="},
		{Tuple{ip("192.168.0.89"), ip("192.168.0.1"), 20, 0, 1}, "1:3o2RFccXzUgjl7zDpqmY7yJi8rI="},
		{Tuple{ip("fe80::200:86ff:fe05:80da"), ip("fe80::260:97ff:fe07:69ea"), 135, 0, 58}, "1:dGHyGvjMfljg6Bppwm3bg0LO8TY="},
	} {
		if got := tc.tuple.CommunityID(); got != tc.id {
			t.Errorf("%v: got %s, want %s", tc.tuple, got, tc.id)
		}
	}
}

func TestVLANIPv6(t *testing.T) {
	tuple := Tuple{netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("2001:db8::1"), 1234, 53, 17}
	d := make([]byte, 18+40+8+8)
	d[12], d[16], d[17] = 0x81, 0x86, 0xdd
	v6 := d[18:]
	v6[0], v6[5], v6[6], v6[40] = 0x60, 16, 44, 17
	copy(v6[8:], tuple.SrcIP.AsSlice())
	copy(v6[24:], tuple.DstIP.AsSlice())
	v6[48], v6[49], v6[51] = 4, 210, 53
	if id, ok := packetID(eth, d); !ok || id != tuple.id() {
		t.Fatal("missing IPv6 UDP flow")
	}
	v6[43] = 8
	for i := 0; i <= len(d); i++ {
		if _, ok := packetID(eth, d[:i]); ok {
			t.Fatalf("indexed fragment at length %d", i)
		}
	}
}

func TestPrefixCollision(t *testing.T) {
	s := openStore(t, Config{t.TempDir(), 1, time.Second, 1024, 1024})
	d := frame(64, false)
	must(t, s.WritePacket(0, info(1, len(d)), eth, d))
	must(t, s.Close())
	id := flow.id()
	id[len(id)-1] ^= 1
	exported(t, s, Query{CommunityID: "1:" + base64.StdEncoding.EncodeToString(id[:])})
}
