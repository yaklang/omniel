package intel

import (
	"net/netip"
	"testing"

	"github.com/yaklang/omniel/internal/pipeline"
)

func TestPrefixOverlap(t *testing.T) {
	list := []string{
		"192.0.2.128/25", "192.0.2.64/26", "192.0.2.0/24", "0.0.0.0/0", "192.0.2.255/32", "::ffff:192.0.2.0/120",
		"2001:db8:1::/48", "2001:db8::/47", "2001:db8:2::/48", "2001:db8::/32", "::/0", "::1/128", "2001:db8:1::/48",
	}
	x := new(index)
	for _, p := range list {
		if err := x.add(Indicator{Type: "cidr", Value: p, Source: "test"}); err != nil {
			t.Fatal(err)
		}
	}
	f := new(feed)
	f.current.Store(x)
	r := new(recorder)
	g := Engine{feeds: []*feed{f}, sink: r}
	for _, ip := range []string{"192.0.2.63", "192.0.2.64", "192.0.2.255", "192.0.3.0", "::1", "2001:db8:1::1", "2001:db8:2::", "2001:db9::"} {
		a := netip.MustParseAddr(ip)
		want := 0
		for _, s := range list {
			p := netip.MustParsePrefix(s)
			if p.Contains(a) || (a.Is4() && p.Addr().Is4In6() && p.Contains(netip.AddrFrom16(a.As16()))) {
				want++
			}
		}
		g.WriteFlow(0, &pipeline.FlowRecord{SrcIP: ip})
		if len(r.alerts) != want {
			t.Errorf("%s: %d hits, want %d", ip, len(r.alerts), want)
		}
		r.alerts = nil
	}
}
