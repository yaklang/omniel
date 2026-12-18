package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

const secondProbe = "e2e_second"

// Reuse the first probe's interface, fanout group and API port after it
// stops. The second probe inherits the global BPF from checkHotReload:
// both see the same TLS server but only the first saw its odd port.
func (e *env) checkFleetAssets(ctx context.Context, admin *client, token, ca string) {
	s := e.s
	probe := e.startManagedProbe(ctx, admin, secondProbe, token, ca)
	if probe == nil {
		return
	}
	if !s.check("tcpreplay on second probe", e.replay(ctx)) {
		return
	}
	users := e.checkAuth(ctx, admin.base)
	if users == nil {
		return
	}
	s.check("viewer cannot read fleet asset detail", users["viewer"].call("GET",
		"/api/v1/assets/detail?ip="+tlsServer.String()+"&probe="+probeName, nil, 403, nil))
	s.check("fleet assets by probe and service", eventually(ctx, idleTimeout+20*time.Second, func() error {
		return wantFleetAssets(users["analyst"])
	}))
	s.check("second probe stops cleanly", errors.Join(probe.stop(30*time.Second), logErrors(probe.log)))
}

func wantFleetAssets(c *client) error {
	list := "/api/v1/assets?net=" + tlsServer.String()
	detail := "/api/v1/assets/detail?ip=" + tlsServer.String()
	var both page[assetView]
	if err := c.get(list, &both); err != nil {
		return err
	}
	if both.Total != 2 || len(both.Items) != 2 || both.Items[0].Probe == both.Items[1].Probe {
		return fmt.Errorf("want one TLS server per probe, got %+v", both)
	}
	want := map[string][]uint16{probeName: {443, oddPort}, secondProbe: {443}}
	for _, a := range both.Items {
		filter := "&probe=" + a.Probe
		var one page[assetView]
		if err := c.get(list+filter, &one); err != nil {
			return err
		}
		if one.Total != 1 || len(one.Items) != 1 {
			return fmt.Errorf("%s: want one TLS server, got %+v", a.Probe, one)
		}
		var d assetView
		if err := c.get(detail+filter, &d); err != nil {
			return err
		}
		for _, row := range []assetView{a, one.Items[0], d} {
			var got []uint16
			for _, svc := range row.Services {
				got = append(got, svc.Port)
			}
			if row.IP != tlsServer.String() || row.Probe != a.Probe || want[a.Probe] == nil || !slices.Equal(got, want[a.Probe]) {
				return fmt.Errorf("%s: want %s ports %v, got %+v", a.Probe, tlsServer, want[a.Probe], row)
			}
		}
	}
	var latest assetView
	if err := c.get(detail, &latest); err != nil {
		return err
	}
	if latest.Probe != secondProbe {
		return fmt.Errorf("latest observation should be from %s, got %+v", secondProbe, latest)
	}
	var odd page[assetView]
	if err := c.get(fmt.Sprintf("%s&service=%d", list, oddPort), &odd); err != nil {
		return err
	}
	if odd.Total != 1 || len(odd.Items) != 1 || odd.Items[0].Probe != probeName {
		return fmt.Errorf("port %d should only match %s, got %+v", oddPort, probeName, odd)
	}
	// Each probe's sub-devices stay with its own copy of the router.
	for _, probe := range []string{probeName, secondProbe} {
		var r assetView
		if err := c.get("/api/v1/assets/detail?ip="+bacnetRtr.String()+"&probe="+probe, &r); err != nil {
			return err
		}
		if r.Probe != probe || len(r.SubDevices) != 2 || r.SubDevices[0].Device["model"] != "SYSC MLX" {
			return fmt.Errorf("%s: want the BACnet router with its 2 sub-devices, got %+v", probe, r)
		}
	}
	return c.call("GET", detail+"&probe=absent", nil, 404, nil)
}
