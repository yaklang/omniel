package detect

import (
	"net/netip"

	"github.com/yaklang/omniel/internal/pipeline"
	"github.com/yaklang/shark"
)

// Rule is a metadata detection. Exactly one of Event or Flow is set. Match
// functions return the evidence when the rule fires and must not keep e or f.
type Rule struct {
	ID        uint64
	Signature string
	Category  string
	Severity  uint8
	Protocols []string // shark protocols an Event rule inspects; nil means all
	Event     func(e *Event) (string, bool)
	Flow      func(f *pipeline.FlowRecord) (string, bool)
}

// Event is the shark event as rules see it.
type Event struct {
	*shark.Event
}

// Visit runs a rule body on the borrowed field tree (shark's VisitFields):
// the tree and its strings are only valid inside fn, so the evidence must
// be built there. A message without fields does not match.
func (e *Event) Visit(fn func(f map[string]any) (string, bool)) (detail string, ok bool) {
	e.VisitFields(func(f map[string]any) error {
		detail, ok = fn(f)
		return nil
	})
	return detail, ok
}

// visitDNS is Visit on the DNS message of a dns event.
func (e *Event) visitDNS(fn func(f map[string]any) (string, bool)) (detail string, ok bool) {
	pipeline.VisitDNS(e.Event, func(f map[string]any) { detail, ok = fn(f) })
	return detail, ok
}

// Engine runs rules over shark events and closed flows. It holds no
// per-flow state, so one Engine is shared by every capture core.
type Engine struct {
	sink    AlertSink
	byProto map[string][]*Rule
	any     []*Rule
	flow    []*Rule
}

var _ pipeline.EventSink = (*Engine)(nil)

// NewEngine indexes rules by protocol. Use BuiltinRules for the defaults.
func NewEngine(sink AlertSink, rules []Rule) *Engine {
	g := &Engine{sink: sink, byProto: map[string][]*Rule{}}
	for i := range rules {
		r := &rules[i]
		switch {
		case r.Flow != nil:
			g.flow = append(g.flow, r)
		case r.Protocols == nil:
			g.any = append(g.any, r)
		default:
			for _, p := range r.Protocols {
				g.byProto[p] = append(g.byProto[p], r)
			}
		}
	}
	return g
}

func (g *Engine) WriteEvent(_ int, se *shark.Event) error {
	rules := g.byProto[se.Protocol]
	if len(rules) == 0 && len(g.any) == 0 {
		return nil
	}
	e := &Event{Event: se}
	if err := g.matchEvent(rules, e); err != nil {
		return err
	}
	return g.matchEvent(g.any, e)
}

func (g *Engine) matchEvent(rules []*Rule, e *Event) error {
	for _, r := range rules {
		detail, ok := r.Event(e)
		if !ok {
			continue
		}
		src, _ := netip.ParseAddrPort(e.Source)
		dst, _ := netip.ParseAddrPort(e.Destination)
		a := r.alert(e.Timestamp.UnixNano(), detail)
		a.CommunityID = pipeline.CommunityID(e.Transport, src.Addr(), dst.Addr(), src.Port(), dst.Port())
		a.Transport, a.AppProto, a.Encapsulation = e.Transport, e.Protocol, pipeline.Encapsulation(e.Event)
		a.SrcIP, a.SrcPort = addrString(src), src.Port()
		a.DstIP, a.DstPort = addrString(dst), dst.Port()
		if err := g.sink.WriteAlert(a); err != nil {
			return err
		}
	}
	return nil
}

func (g *Engine) WriteFlow(_ int, f *pipeline.FlowRecord) error {
	for _, r := range g.flow {
		detail, ok := r.Flow(f)
		if !ok {
			continue
		}
		a := r.alert(f.LastSeenNs, detail)
		a.CommunityID, a.Transport, a.AppProto = f.CommunityID, f.Transport, f.ApplicationProtocol
		a.Encapsulation = f.Encapsulation()
		a.SrcIP, a.SrcPort, a.DstIP, a.DstPort = f.SrcIP, f.SrcPort, f.DstIP, f.DstPort
		if err := g.sink.WriteAlert(a); err != nil {
			return err
		}
	}
	return nil
}

func (g *Engine) Close() error { return nil }

func (r *Rule) alert(ts int64, detail string) *Alert {
	return &Alert{
		TsNs:        ts,
		Source:      SourceRule,
		Type:        TypeAlert,
		SignatureID: r.ID,
		Signature:   r.Signature,
		Category:    r.Category,
		Severity:    r.Severity,
		Detail:      detail,
	}
}

func addrString(ap netip.AddrPort) string {
	if !ap.IsValid() {
		return ""
	}
	return ap.Addr().Unmap().String()
}
