package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"golang.org/x/sys/unix"
)

// ring is one AF_PACKET TPACKET_V3 socket in a fanout group. The kernel fills
// whole blocks; the reader walks a block and hands it back.
type ring struct {
	fd        int
	ifindex   int
	link      layers.LinkType
	mem       []byte
	blockSize int
	blocks    int
	next      int
	scratch   []byte                // frame with its offloaded VLAN tag restored
	fdMu      sync.Mutex            // close against SetBPF from another goroutine
	draining  bool                  // protected by fdMu
	filter    bpfFilter             // in effect, only touched by setFilter
	kernel    []unix.SockFilter     // attached for filter, only touched by setFilter
	exact     bool                  // kernel is all of filter, only touched by setFilter
	attached  time.Time             // when filter took effect, only touched by setFilter
	judge     atomic.Pointer[judge] // nil while the kernel filters exactly
	walked    atomic.Uint64         // sequence number of the last block read
}

type ringConfig struct {
	ifindex      int
	link         layers.LinkType
	blockSize    int
	blocks       int
	blockTimeout time.Duration
	fanoutID     uint16
	promisc      bool
}

// ErrFanout marks a failure to join the fanout group.
var ErrFanout = errors.New("PACKET_FANOUT")

const etherPAll = unix.ETH_P_ALL<<8&0xff00 | unix.ETH_P_ALL>>8 // network byte order

// ringFrame is the nominal frame size. V3 frames are variable length; it only
// has to divide the block.
const ringFrame = 2048

// CheckRing reports whether the kernel accepts a ring of this geometry; zero
// values select the defaults, as in Config.
func CheckRing(blockSize, blocks int) error {
	c := withDefaults(Config{BlockSize: blockSize, Blocks: blocks})
	if page := os.Getpagesize(); c.BlockSize%page != 0 || c.BlockSize > math.MaxInt32 {
		return fmt.Errorf("ring_block_size (%d) must be a multiple of the page size (%d) and below 2GiB", c.BlockSize, page)
	}
	if limit := math.MaxUint32 / (c.BlockSize / ringFrame); c.Blocks > limit {
		return fmt.Errorf("ring_blocks (%d) must be at most %d with this ring_block_size", c.Blocks, limit)
	}
	return nil
}

// openRing returns a ring in its fanout group that drops every frame until
// setFilter replaces the filter.
func openRing(c ringConfig) (*ring, error) {
	// Protocol 0 receives nothing until bind, after the ring is mapped.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	r := &ring{fd: fd, ifindex: c.ifindex, link: c.link, blockSize: c.blockSize, blocks: c.blocks}
	if err := r.setup(c); err != nil {
		r.close()
		return nil, err
	}
	return r, nil
}

func (r *ring) setup(c ringConfig) error {
	if err := unix.SetsockoptInt(r.fd, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V3); err != nil {
		return fmt.Errorf("PACKET_VERSION: %w", err)
	}
	req := unix.TpacketReq3{
		Block_size:     uint32(c.blockSize),
		Block_nr:       uint32(c.blocks),
		Frame_size:     ringFrame,
		Frame_nr:       uint32(c.blockSize / ringFrame * c.blocks),
		Retire_blk_tov: uint32(c.blockTimeout / time.Millisecond),
	}
	if err := unix.SetsockoptTpacketReq3(r.fd, unix.SOL_PACKET, unix.PACKET_RX_RING, &req); err != nil {
		return fmt.Errorf("PACKET_RX_RING: %w", err)
	}
	mem, err := unix.Mmap(r.fd, 0, c.blockSize*c.blocks, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
	if err != nil {
		return fmt.Errorf("mmap ring: %w", err)
	}
	r.mem = mem
	if err := r.setFilter(dropAll); err != nil {
		return fmt.Errorf("BPF filter: %w", err)
	}
	if err := unix.Bind(r.fd, &unix.SockaddrLinklayer{Protocol: etherPAll, Ifindex: c.ifindex}); err != nil {
		return fmt.Errorf("bind: %w", err)
	}
	// The kernel's FANOUT_HASH uses the symmetric flow hash, so both
	// directions of a flow reach the same socket.
	if err := unix.SetsockoptInt(r.fd, unix.SOL_PACKET, unix.PACKET_FANOUT, int(c.fanoutID)|unix.PACKET_FANOUT_HASH<<16); err != nil {
		return fmt.Errorf("%w: %w", ErrFanout, err)
	}
	if c.promisc {
		mreq := unix.PacketMreq{Ifindex: int32(c.ifindex), Type: unix.PACKET_MR_PROMISC}
		if err := unix.SetsockoptPacketMreq(r.fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq); err != nil {
			return fmt.Errorf("promisc: %w", err)
		}
	}
	return nil
}

// Block descriptor: version, offset_to_priv, then tpacket_hdr_v1.
const blockHdr = unsafe.Offsetof(unix.TpacketBlockDesc{}.Hdr)

// tpacket3SockaddrOffset is TPACKET_ALIGN(sizeof(struct tpacket3_hdr)), where
// the kernel places struct sockaddr_ll in each TPACKET_V3 frame.
const tpacket3SockaddrOffset = (unsafe.Sizeof(unix.Tpacket3Hdr{}) + 15) &^ 15

func (r *ring) header() *unix.TpacketHdrV1 {
	return r.headerAt(r.next)
}

func (r *ring) headerAt(i int) *unix.TpacketHdrV1 {
	return (*unix.TpacketHdrV1)(unsafe.Pointer(&r.mem[i*r.blockSize+int(blockHdr)]))
}

// stopInput leaves the user-space judge in place for frames already queued.
func (r *ring) stopInput() error {
	r.fdMu.Lock()
	defer r.fdMu.Unlock()
	r.draining = true
	return attachFilter(r.fd, dropAll.prog)
}

// readyBlocks counts only the contiguous backlog already owned by the reader.
func (r *ring) readyBlocks() int {
	for i := 0; i < r.blocks; i++ {
		h := r.headerAt((r.next + i) % r.blocks)
		if atomic.LoadUint32(&h.Block_status)&unix.TP_STATUS_USER == 0 {
			return i
		}
	}
	return r.blocks
}

// wait blocks until the next block belongs to user space. It reports false
// when timeout milliseconds pass first.
func (r *ring) wait(timeout int) (bool, error) {
	status := &r.header().Block_status
	for atomic.LoadUint32(status)&unix.TP_STATUS_USER == 0 {
		fds := []unix.PollFd{{Fd: int32(r.fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, timeout)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("poll: %w", err)
		}
		if events := fds[0].Revents; events&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return false, fmt.Errorf("poll: ring error (revents=%#x)", events)
		}
		if n == 0 {
			return false, nil
		}
	}
	return true, nil
}

// walk visits every frame of the ready block, then returns it to the kernel.
// Frames are only valid during visit.
func (r *ring) walk(visit func([]byte, gopacket.CaptureInfo, layers.LinkType)) {
	h := r.header()
	block := r.mem[r.next*r.blockSize : (r.next+1)*r.blockSize]
	off := int(h.Offset_to_first_pkt)
	r.settle()
	for i := uint32(0); i < h.Num_pkts; i++ {
		frameOff := off
		p := (*unix.Tpacket3Hdr)(unsafe.Pointer(&block[frameOff]))
		start := frameOff + int(p.Mac)
		data := block[start : start+int(p.Snaplen)]
		off += int(p.Next_offset)
		if j := r.judge.Load(); j != nil {
			sll := (*unix.RawSockaddrLinklayer)(unsafe.Pointer(&block[frameOff+int(tpacket3SockaddrOffset)]))
			tagged := p.Status&unix.TP_STATUS_VLAN_VALID != 0
			if !j.accepts(int64(p.Sec)*1e9+int64(p.Nsec), data, p.Len, tagged, uint16(p.Hv1.Vlan_tci), sll.Pkttype) {
				continue
			}
		}
		ci := gopacket.CaptureInfo{
			Timestamp:      time.Unix(int64(p.Sec), int64(p.Nsec)),
			CaptureLength:  len(data),
			Length:         int(p.Len),
			InterfaceIndex: r.ifindex,
		}
		if p.Status&unix.TP_STATUS_VLAN_VALID != 0 && r.link == layers.LinkTypeEthernet {
			data = r.restoreVLAN(data, p)
			ci.CaptureLength, ci.Length = len(data), ci.Length+4
		}
		visit(data, ci, r.link)
	}
	r.walked.Store(h.Seq_num)
	atomic.StoreUint32(&h.Block_status, unix.TP_STATUS_KERNEL)
	r.next = (r.next + 1) % r.blocks
}

// filled returns the sequence number of the last block with frames in it. The
// kernel numbers blocks from 1 as it opens them and may be filling one.
func (r *ring) filled() uint64 {
	var last uint64
	for off := int(blockHdr); off < len(r.mem); off += r.blockSize {
		h := (*unix.TpacketHdrV1)(unsafe.Pointer(&r.mem[off]))
		seq := atomic.LoadUint64(&h.Seq_num)
		if seq > 0 && atomic.LoadUint32(&h.Num_pkts) == 0 {
			seq--
		}
		last = max(last, seq)
	}
	return last
}

// settle drops the filters no unread frame needs any more. The ring must stay
// mapped meanwhile: call it from the reader or with fdMu held.
func (r *ring) settle() {
	if j := r.judge.Load(); j != nil {
		if settled, ok := j.settle(r.walked.Load(), r.filled); ok {
			r.judge.CompareAndSwap(j, settled)
		}
	}
}

// restoreVLAN puts back the 802.1Q tag the NIC stripped into packet metadata.
func (r *ring) restoreVLAN(data []byte, p *unix.Tpacket3Hdr) []byte {
	if len(data) < 12 {
		return data
	}
	if cap(r.scratch) < len(data)+4 {
		r.scratch = make([]byte, len(data)+4)
	}
	tpid := uint16(0x8100)
	if p.Status&unix.TP_STATUS_VLAN_TPID_VALID != 0 {
		tpid = p.Hv1.Vlan_tpid
	}
	out := r.scratch[:len(data)+4]
	copy(out, data[:12])
	binary.BigEndian.PutUint16(out[12:], tpid)
	binary.BigEndian.PutUint16(out[14:], uint16(p.Hv1.Vlan_tci))
	copy(out[16:], data[12:])
	return out
}

// stats returns kernel drops and queue freezes since the previous call.
func (r *ring) stats() (drops, freezes uint64, err error) {
	s, err := unix.GetsockoptTpacketStatsV3(r.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		return 0, 0, err
	}
	return uint64(s.Drops), uint64(s.Freeze_q_cnt), nil
}

func (r *ring) close() {
	r.fdMu.Lock()
	defer r.fdMu.Unlock()
	if r.mem != nil {
		unix.Munmap(r.mem)
		r.mem = nil
	}
	unix.Close(r.fd)
	r.fd = -1
}
