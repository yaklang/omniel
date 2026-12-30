package main

import (
	"errors"
	"testing"

	"github.com/yaklang/omniel/internal/pipeline"
	"github.com/yaklang/shark"
)

type fanoutSink struct {
	calls int
	err   error
}

func (s *fanoutSink) WriteEvent(int, *shark.Event) error {
	s.calls++
	return s.err
}

func (s *fanoutSink) WriteFlow(int, *pipeline.FlowRecord) error {
	s.calls++
	return s.err
}

func (*fanoutSink) Close() error { return nil }

type fanoutCloseSink struct {
	fanoutSink
	closed int
}

func (s *fanoutCloseSink) CloseTCPFlow(int, pipeline.TCPFlowClose) {
	s.closed++
}

func TestEventFanout(t *testing.T) {
	first, middle, last := &fanoutSink{}, &fanoutCloseSink{}, &fanoutSink{}
	f := eventFanout{first, middle, last}
	e, r := new(shark.Event), new(pipeline.FlowRecord)
	if n := testing.AllocsPerRun(100, func() {
		if f.WriteEvent(0, e) != nil || f.WriteFlow(0, r) != nil {
			t.Fatal("unexpected sink error")
		}
		f.CloseTCPFlow(0, pipeline.TCPFlowClose{TCPFlowID: 1})
	}); n != 0 {
		t.Fatalf("successful fanout allocated %g times", n)
	}
	if middle.closed == 0 {
		t.Fatal("CloseTCPFlow was not forwarded to TCPFlowCloseSink")
	}

	first.err, last.err = errors.New("first"), errors.New("last")
	before := middle.calls
	for _, err := range []error{f.WriteEvent(0, e), f.WriteFlow(0, r)} {
		if !errors.Is(err, first.err) || !errors.Is(err, last.err) {
			t.Errorf("missing sink error: %v", err)
		}
	}
	if middle.calls != before+2 {
		t.Fatal("skipped successful sink after an error")
	}
}

func BenchmarkEventFanout(b *testing.B) {
	f := eventFanout{&fanoutSink{}, &fanoutSink{}, &fanoutSink{}}
	b.Run("WriteEvent", func(b *testing.B) {
		e := new(shark.Event)
		b.ReportAllocs()
		for range b.N {
			if err := f.WriteEvent(0, e); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("WriteFlow", func(b *testing.B) {
		r := new(pipeline.FlowRecord)
		b.ReportAllocs()
		for range b.N {
			if err := f.WriteFlow(0, r); err != nil {
				b.Fatal(err)
			}
		}
	})
}
