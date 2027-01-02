package capture

import (
	"fmt"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

// judge applies filters in user space, to frames the kernel let through
// without the exact filter attached. It is immutable.
type judge struct {
	epochs []epoch // oldest first
	exact  bool    // the kernel applies the last epoch's filter by itself
}

// epoch is the time during which a filter was in effect, in Unix nanoseconds
// like frame timestamps. Epochs overlap while one filter replaces another.
type epoch struct {
	prog        []unix.SockFilter // nil accepts everything
	from, until int64             // 0 when unbounded
	done        time.Time         // when it was replaced; zero while in effect
	last        uint64            // last block that may hold its frames, once marked
	marked      bool
}

const (
	// judgeGrace is how long after a replacement the ring is inspected for
	// frames of the old filter. A frame the kernel is still handling when the
	// filter changes reaches the ring well within it. It is measured on the
	// monotonic clock.
	judgeGrace = time.Second
	// judgeEpochs bounds the filters remembered for frames still in the ring.
	// SetBPF waits for the reader rather than forget one too early.
	judgeEpochs = 256
)

// newJudge returns a judge for a ring that the kernel has filtered exactly so
// far, with prog since the given time. Unread frames from before that passed the
// filter of their time, whichever it was, so they are all accepted.
func newJudge(prog []unix.SockFilter, since time.Time) *judge {
	// A later time than now means that the wall clock was set back.
	from := min(since.UnixNano(), time.Now().UnixNano())
	return &judge{epochs: []epoch{{until: from, done: since}, {prog: prog, from: from}}, exact: true}
}

// start adds a filter that is about to be attached.
func (j *judge) start(prog []unix.SockFilter) *judge {
	epochs := append(slices.Clone(j.epochs), epoch{prog: prog, from: time.Now().UnixNano()})
	return &judge{epochs: epochs, exact: j.exact}
}

// finish ends the previous filter's epoch once the last one is attached.
func (j *judge) finish(exact bool) *judge {
	now := time.Now()
	epochs := slices.Clone(j.epochs)
	if n := len(epochs); n > 1 {
		epochs[n-2].until, epochs[n-2].done = now.UnixNano(), now
	}
	return &judge{epochs: epochs, exact: exact}
}

// resume returns j for use after a failed replacement. The filter still in
// effect starts a new epoch, so that frames which arrived while it was
// detached are checked however long they stay in the ring.
func (j *judge) resume() *judge {
	return j.start(j.epochs[len(j.epochs)-1].prog).finish(j.exact)
}

// settle forgets replaced filters once the reader is past every block that may
// hold their frames. walked is the last block read, filled reports the last
// one with frames in it. The result is nil when the kernel's filter is all that
// is needed; ok is false if nothing changes.
func (j *judge) settle(walked uint64, filled func() uint64) (settled *judge, ok bool) {
	epochs := j.epochs
	ripe := 0
	for ripe < len(epochs) && !epochs[ripe].done.IsZero() && time.Since(epochs[ripe].done) >= judgeGrace {
		ripe++
	}
	if ripe > 0 && !epochs[ripe-1].marked {
		epochs, ok = slices.Clone(epochs), true
		last := filled()
		for i := range epochs[:ripe] {
			if e := &epochs[i]; !e.marked {
				e.last, e.marked = last, true
			}
		}
	}
	n := 0
	for n < len(epochs) && epochs[n].marked && epochs[n].last <= walked {
		n++
	}
	if n > 0 {
		epochs, ok = slices.Clone(epochs[n:]), true
		epochs[0].from = 0
	}
	if !ok {
		return nil, false
	}
	if j.exact && len(epochs) == 1 {
		return nil, true
	}
	return &judge{epochs: epochs, exact: j.exact}, true
}

// accepts reports whether a filter in effect at ts accepts the frame. If the
// wall clock was set back so far that none was, the last one decides.
func (j *judge) accepts(ts int64, pkt []byte, wireLen uint32, tagged bool, tci uint16, pktType uint8) bool {
	covered := false
	for i := len(j.epochs) - 1; i >= 0; i-- {
		e := &j.epochs[i]
		if e.until != 0 && ts > e.until {
			break // so are all older ones
		}
		if ts < e.from {
			continue
		}
		covered = true
		if e.accepts(pkt, wireLen, tagged, tci, pktType) {
			return true
		}
	}
	return !covered && j.epochs[len(j.epochs)-1].accepts(pkt, wireLen, tagged, tci, pktType)
}

func (e *epoch) accepts(pkt []byte, wireLen uint32, tagged bool, tci uint16, pktType uint8) bool {
	return e.prog == nil || runBPF(e.prog, pkt, wireLen, tagged, tci, pktType)
}

// checkJudgeBPF reports an error if prog loads Linux ancillary data that
// runBPF does not implement.
func checkJudgeBPF(prog []unix.SockFilter) error {
	for _, in := range prog {
		class := in.Code & 0x07
		if (class == unix.BPF_LD || class == unix.BPF_LDX) && in.Code&0xe0 == unix.BPF_ABS && in.K >= skfADOff {
			switch in.K {
			case skfADPktType, skfADVlanTag, skfADVlanTagPresent:
			default:
				return fmt.Errorf("BPF filter uses unsupported ancillary load %#x for user-space evaluation", in.K)
			}
		}
	}
	return nil
}

// runBPF interprets a classic BPF program the way the kernel does and reports
// whether it accepts the frame, whose offloaded VLAN tag, if any, is tci and
// whose link-layer packet type (sll_pkttype) is pktType.
func runBPF(prog []unix.SockFilter, pkt []byte, wireLen uint32, tagged bool, tci uint16, pktType uint8) bool {
	var a, x uint32
	var m [unix.BPF_MEMWORDS]uint32
	load := func(code uint16, off uint32) (v uint32, ok bool) {
		size := uint32(4)
		switch code & 0x18 {
		case unix.BPF_H:
			size = 2
		case unix.BPF_B:
			size = 1
		}
		if uint64(off)+uint64(size) > uint64(len(pkt)) {
			return 0, false
		}
		for _, b := range pkt[off : off+size] {
			v = v<<8 | uint32(b)
		}
		return v, true
	}
	for pc := 0; pc < len(prog); pc++ {
		in := &prog[pc]
		src := in.K
		if in.Code&0x08 != 0 {
			src = x
		}
		switch in.Code & 0x07 {
		case unix.BPF_LD, unix.BPF_LDX:
			var v uint32
			ok := true
			switch in.Code & 0xe0 {
			case unix.BPF_IMM:
				v = in.K
			case unix.BPF_ABS:
				switch in.K {
				case skfADPktType:
					v = uint32(pktType)
				case skfADVlanTagPresent:
					if tagged {
						v = 1
					}
				case skfADVlanTag:
					v = uint32(tci)
				default:
					v, ok = load(in.Code, in.K)
				}
			case unix.BPF_IND:
				v, ok = load(in.Code, x+in.K)
			case unix.BPF_MEM:
				v = m[in.K%unix.BPF_MEMWORDS]
			case unix.BPF_LEN:
				v = wireLen
			case unix.BPF_MSH:
				v, ok = load(unix.BPF_B, in.K)
				v = v & 0xf * 4
			}
			if !ok {
				return false
			}
			if in.Code&0x07 == unix.BPF_LD {
				a = v
			} else {
				x = v
			}
		case unix.BPF_ST:
			m[in.K%unix.BPF_MEMWORDS] = a
		case unix.BPF_STX:
			m[in.K%unix.BPF_MEMWORDS] = x
		case unix.BPF_ALU:
			switch in.Code & 0xf0 {
			case unix.BPF_ADD:
				a += src
			case unix.BPF_SUB:
				a -= src
			case unix.BPF_MUL:
				a *= src
			case unix.BPF_DIV, unix.BPF_MOD:
				if src == 0 {
					return false
				}
				if in.Code&0xf0 == unix.BPF_DIV {
					a /= src
				} else {
					a %= src
				}
			case unix.BPF_AND:
				a &= src
			case unix.BPF_OR:
				a |= src
			case unix.BPF_XOR:
				a ^= src
			case unix.BPF_LSH:
				a <<= src & 31
			case unix.BPF_RSH:
				a >>= src & 31
			case unix.BPF_NEG:
				a = -a
			}
		case unix.BPF_JMP:
			var ok bool
			switch in.Code & 0xf0 {
			case unix.BPF_JA:
				pc += int(in.K)
				continue
			case unix.BPF_JEQ:
				ok = a == src
			case unix.BPF_JGT:
				ok = a > src
			case unix.BPF_JGE:
				ok = a >= src
			case unix.BPF_JSET:
				ok = a&src != 0
			}
			if ok {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case unix.BPF_RET:
			if in.Code&0x18 == unix.BPF_A {
				return a != 0
			}
			return in.K != 0
		case unix.BPF_MISC:
			if in.Code&0xf8 == unix.BPF_TXA {
				a = x
			} else {
				x = a
			}
		}
	}
	return false
}
