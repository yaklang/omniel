package capture

import (
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

// judge applies filters in user space, to frames the kernel let through
// without the exact filter attached. It is immutable.
type judge struct {
	epochs []epoch // oldest first
	exact  bool    // the kernel applies the last epoch's filter by itself
	at     time.Time
}

// epoch is the time during which a filter was in effect, in Unix nanoseconds
// like frame timestamps. Epochs overlap while one filter replaces another.
type epoch struct {
	prog        []unix.SockFilter // nil accepts everything
	from, until int64             // 0 when unbounded
}

const (
	// judgeHistory is how long replaced filters are remembered for frames
	// still in the ring. It is measured on the monotonic clock, so a step of
	// the wall clock cannot bring an old filter back for longer.
	judgeHistory = 10 * time.Second
	// judgeEpochs bounds the filters remembered within that time.
	judgeEpochs = 256
)

// start adds a filter that is about to be attached.
func (j *judge) start(prog []unix.SockFilter) *judge {
	now := time.Now()
	epochs := slices.Clone(j.epochs[max(0, len(j.epochs)-judgeEpochs+1):])
	epochs[0].from = 0
	return &judge{epochs: append(epochs, epoch{prog: prog, from: now.UnixNano()}), exact: j.exact, at: now}
}

// finish ends the previous filter's epoch once the last one is attached.
func (j *judge) finish(exact bool) *judge {
	now := time.Now()
	epochs := slices.Clone(j.epochs)
	if n := len(epochs); n > 1 {
		epochs[n-2].until = now.UnixNano()
	}
	return &judge{epochs: epochs, exact: exact, at: now}
}

// resume returns j for use after a failed replacement.
func (j *judge) resume() *judge {
	return &judge{epochs: j.epochs, exact: j.exact, at: time.Now()}
}

// settle forgets replaced filters after judgeHistory. The result is nil when
// the kernel's filter is all that is needed; ok is false if nothing changes.
func (j *judge) settle() (settled *judge, ok bool) {
	last := j.epochs[len(j.epochs)-1]
	if !j.exact && len(j.epochs) == 1 || time.Since(j.at) < judgeHistory {
		return nil, false
	}
	if j.exact {
		return nil, true
	}
	last.from = 0
	return &judge{epochs: []epoch{last}, at: j.at}, true
}

// accepts reports whether a filter in effect at ts accepts the frame. If the
// wall clock was set back so far that none was, the last one decides.
func (j *judge) accepts(ts int64, pkt []byte, wireLen uint32, tagged bool, tci uint16) bool {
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
		if e.accepts(pkt, wireLen, tagged, tci) {
			return true
		}
	}
	return !covered && j.epochs[len(j.epochs)-1].accepts(pkt, wireLen, tagged, tci)
}

func (e *epoch) accepts(pkt []byte, wireLen uint32, tagged bool, tci uint16) bool {
	return e.prog == nil || runBPF(e.prog, pkt, wireLen, tagged, tci)
}

// runBPF interprets a classic BPF program the way the kernel does and reports
// whether it accepts the frame, whose offloaded VLAN tag, if any, is tci.
func runBPF(prog []unix.SockFilter, pkt []byte, wireLen uint32, tagged bool, tci uint16) bool {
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
