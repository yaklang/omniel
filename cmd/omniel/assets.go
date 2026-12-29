package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/yaklang/omniel/internal/asset"
	"github.com/yaklang/omniel/internal/pipeline"
)

// openAssets starts the asset inventory, fed with events like the other
// event sinks and with every frame for its TCP handshake reader.
func (n *node) openAssets(ctx context.Context) error {
	a, ch := n.cfg.Assets, n.cfg.ClickHouse
	if !a.Enabled {
		return nil
	}
	s, err := asset.New(ctx, asset.SinkConfig{
		Config: asset.Config{
			Cores: n.cfg.Capture.Cores, Networks: a.Networks, MaxHosts: a.MaxHosts,
			TrustedDHCPServers: a.TrustedDHCPServers, TrustedDHCPRelays: a.TrustedDHCPRelays,
		},
		Addr:          ch.Addr,
		Database:      ch.Database,
		Username:      ch.Username,
		Password:      ch.Password,
		TTLDays:       ch.TTLDays,
		KeepTTL:       n.keepTTL(),
		FlushInterval: a.FlushInterval,
	})
	if err != nil {
		return fmt.Errorf("assets: clickhouse %v: %w", ch.Addr, err)
	}
	n.assets = s
	n.events = append(n.events, s)
	return nil
}

// packets is the sink capture feeds frames to.
func (n *node) packets() pipeline.PacketSink {
	if n.assets == nil {
		return n.pcaps
	}
	return packetFanout{n.pcaps, n.assets}
}

// assetAPI serves /api/v1/assets, nil when the inventory is off.
func (n *node) assetAPI() http.Handler {
	if n.assets == nil {
		return nil
	}
	return asset.Handler(n.assets.Store)
}

// packetFanout hands every frame to each sink in order and returns the
// last error; it runs per packet, so it does not collect them.
type packetFanout []pipeline.PacketSink

func (f packetFanout) WritePacket(core int, ci gopacket.CaptureInfo, link layers.LinkType, data []byte) (err error) {
	for _, s := range f {
		if e := s.WritePacket(core, ci, link, data); e != nil {
			err = e
		}
	}
	return err
}

func (f packetFanout) Close() error {
	var errs []error
	for _, s := range f {
		errs = append(errs, s.Close())
	}
	return errors.Join(errs...)
}
