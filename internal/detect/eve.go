package detect

import (
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// eveTimeLayout is Suricata's eve.json timestamp, e.g.
// 2023-07-10T22:39:44.312419+0000.
const eveTimeLayout = "2006-01-02T15:04:05.999999999-0700"

type eveRecord struct {
	Timestamp   string `json:"timestamp"`
	EventType   string `json:"event_type"`
	SrcIP       string `json:"src_ip"`
	SrcPort     uint16 `json:"src_port"`
	DestIP      string `json:"dest_ip"`
	DestPort    uint16 `json:"dest_port"`
	Proto       string `json:"proto"`
	AppProto    string `json:"app_proto"`
	CommunityID string `json:"community_id"`
	VLAN        []int  `json:"vlan"` // outermost first; absent when untagged or not tracked
	Alert       *struct {
		Action      string `json:"action"`
		SignatureID uint64 `json:"signature_id"`
		Signature   string `json:"signature"`
		Category    string `json:"category"`
		Severity    uint8  `json:"severity"`
		XFF         string `json:"xff"`
	} `json:"alert"`
	Anomaly *struct {
		AppProto string `json:"app_proto"`
		Type     string `json:"type"`
		Event    string `json:"event"`
		Layer    string `json:"layer"`
	} `json:"anomaly"`
}

// ParseEve normalizes one eve.json line. It returns nil, nil for event
// types other than alert and anomaly.
func ParseEve(line []byte) (*Alert, error) {
	var r eveRecord
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, err
	}
	if r.EventType != TypeAlert && r.EventType != TypeAnomaly {
		return nil, nil
	}
	ts, err := time.Parse(eveTimeLayout, r.Timestamp)
	if err != nil {
		return nil, err
	}
	a := &Alert{
		TsNs:        ts.UnixNano(),
		CommunityID: r.CommunityID,
		Source:      SourceSuricata,
		Type:        r.EventType,
		Transport:   strings.ToLower(r.Proto),
		SrcIP:       r.SrcIP,
		SrcPort:     r.SrcPort,
		DstIP:       r.DestIP,
		DstPort:     r.DestPort,
		AppProto:    r.AppProto,
	}
	for _, id := range r.VLAN {
		a.Encapsulation += "/vlan:" + strconv.Itoa(id)
	}
	switch {
	case r.Alert != nil:
		a.SignatureID = r.Alert.SignatureID
		a.Signature = r.Alert.Signature
		a.Category = r.Alert.Category
		a.Severity = r.Alert.Severity
		if a.Severity == 0 {
			a.Severity = SeverityHigh // missing; the API also names 0 high
		}
		a.Action = r.Alert.Action
		if ip, err := netip.ParseAddr(r.Alert.XFF); err == nil {
			a.XFF = ip.Unmap().String()
		}
	case r.Anomaly != nil:
		a.Signature = r.Anomaly.Event
		a.Category = "anomaly/" + r.Anomaly.Type
		a.Severity = SeverityLow
		a.Detail = r.Anomaly.Layer
		if a.AppProto == "" {
			a.AppProto = r.Anomaly.AppProto
		}
	}
	return a, nil
}
