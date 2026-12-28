package pcapstore

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// Query selects one flow. Bounds are inclusive Unix nanoseconds, zero is open.
type Query struct {
	CommunityID    string
	Tuple          *Tuple
	StartNs, EndNs int64
	// VLAN keeps packets whose outermost VLAN ID is this one, 0 those
	// without a tag. Nil exports the flow from every VLAN.
	VLAN *uint16
}

var (
	ErrInvalidQuery = errors.New("pcapstore: invalid flow or time range")
	ErrMixedLinks   = errors.New("pcapstore: cannot mix link types in classic PCAP")
	ErrEvicted      = errors.New("pcapstore: block evicted during export")
)

func (q Query) id() (digest, error) {
	if q.EndNs != 0 && q.EndNs < q.StartNs {
		return digest{}, ErrInvalidQuery
	}
	if t := q.Tuple; t != nil {
		if q.CommunityID != "" || !t.SrcIP.IsValid() || t.SrcIP.BitLen() != t.DstIP.BitLen() {
			return digest{}, ErrInvalidQuery
		}
		return t.id(), nil
	}
	id, ok := parseCommunityID(q.CommunityID)
	if !ok {
		return digest{}, ErrInvalidQuery
	}
	return id, nil
}

type export struct {
	Query
	id      digest
	dst     io.Writer
	buf     []byte
	link    layers.LinkType
	started bool
}

// Export writes a time-ordered, nanosecond PCAP, including buffered packets.
// No matches produces a header-only Ethernet PCAP. A slow consumer never
// holds up capture. If rotation overtakes the reader it returns ErrEvicted.
func (s *Store) Export(ctx context.Context, dst io.Writer, q Query) error {
	id, err := q.id()
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	x := export{Query: q, id: id, dst: dst}
	s.mu.Lock()
	var blocks []*block
	for _, b := range s.blocks {
		if b.end >= q.StartNs && (q.EndNs == 0 || b.start <= q.EndNs) {
			blocks = append(blocks, b)
		}
	}
	s.mu.Unlock()
	slices.SortStableFunc(blocks, func(a, b *block) int { return cmp.Compare(a.start, b.start) })
	// Only overlapping windows can interleave. Keep references for one
	// such group at a time, never the complete flow's packet contents.
	for len(blocks) > 0 {
		n, end := 1, blocks[0].end
		for n < len(blocks) && blocks[n].start <= end {
			end = max(end, blocks[n].end)
			n++
		}
		if err = x.window(ctx, blocks[:n]); err != nil {
			return err
		}
		blocks = blocks[n:]
	}
	if !x.started {
		return pcapgo.NewWriterNanos(dst).WriteFileHeader(snaplen, layers.LinkTypeEthernet)
	}
	return nil
}

// match reports whether the frame belongs to the queried flow.
func (x *export) match(link layers.LinkType, frame []byte) bool {
	if id, ok := packetID(link, frame); !ok || id != x.id {
		return false
	}
	if x.VLAN == nil {
		return true
	}
	_, vlan, _ := network(link, frame)
	return vlan == *x.VLAN
}

// CopyVLAN copies src, a capture written by Export, to dst without the packets
// that Query.VLAN = &vlan leaves out.
func CopyVLAN(dst io.Writer, src io.Reader, vlan uint16) error {
	src = bufio.NewReaderSize(src, 64<<10)
	buf := make([]byte, fileHeader, 4<<10)
	if _, err := io.ReadFull(src, buf); err != nil {
		return fmt.Errorf("pcapstore: reading the capture header: %w", err)
	}
	if le.Uint32(buf) != magicNanos {
		return errors.New("pcapstore: not a nanosecond capture")
	}
	link := layers.LinkType(le.Uint32(buf[20:]))
	if _, err := dst.Write(buf); err != nil {
		return err
	}
	for {
		buf = buf[:recordHeader]
		if _, err := io.ReadFull(src, buf); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		size := le.Uint32(buf[8:])
		if size > snaplen {
			return errors.New("pcapstore: invalid record size")
		}
		buf = slices.Grow(buf, int(size))[:recordHeader+size]
		if _, err := io.ReadFull(src, buf[recordHeader:]); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
		if _, id, _ := network(link, buf[recordHeader:]); id != vlan {
			continue
		}
		if _, err := dst.Write(buf); err != nil {
			return err
		}
	}
}

type record struct {
	ts        int64
	src       io.ReaderAt
	off, size uint32
	link      layers.LinkType
}

func (x *export) window(ctx context.Context, blocks []*block) error {
	var records []record
	var header [recordHeader]byte
	for _, b := range blocks {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, offsets, tail, err := b.snapshot(prefix(x.id))
		if err != nil {
			return err
		}
		if f != nil {
			defer f.Close()
		}
		for _, off := range offsets {
			if err = ctx.Err(); err != nil {
				return err
			}
			if _, err = f.ReadAt(header[:], int64(off)); err != nil {
				return err
			}
			if le.Uint32(header[8:]) > snaplen {
				return errors.New("pcapstore: invalid record size")
			}
			records = x.collect(records, header[:], f, off, b.link)
		}
		r := bytes.NewReader(tail)
		for off := 0; off < len(tail); {
			n := recordHeader + int(le.Uint32(tail[off+8:]))
			if x.match(b.link, tail[off+recordHeader:off+n]) {
				records = x.collect(records, tail[off:], r, uint32(off), b.link)
			}
			off += n
		}
	}
	slices.SortStableFunc(records, func(a, b record) int { return cmp.Compare(a.ts, b.ts) })
	for _, rec := range records {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := x.emit(rec); err != nil {
			return err
		}
	}
	return nil
}

func (x *export) collect(records []record, h []byte, src io.ReaderAt, off uint32, link layers.LinkType) []record {
	ts := int64(le.Uint32(h))*1e9 + int64(le.Uint32(h[4:]))
	if ts < x.StartNs || (x.EndNs != 0 && ts > x.EndNs) {
		return records
	}
	return append(records, record{ts, src, off, recordHeader + le.Uint32(h[8:]), link})
}

func (x *export) emit(rec record) error {
	if uint32(cap(x.buf)) < rec.size {
		x.buf = make([]byte, rec.size)
	}
	data := x.buf[:rec.size]
	if _, err := rec.src.ReadAt(data, int64(rec.off)); err != nil {
		return err
	}
	if !x.match(rec.link, data[recordHeader:]) {
		return nil
	}
	if !x.started {
		if err := pcapgo.NewWriterNanos(x.dst).WriteFileHeader(snaplen, rec.link); err != nil {
			return err
		}
		x.started, x.link = true, rec.link
	}
	if x.link != rec.link {
		return ErrMixedLinks
	}
	_, err := x.dst.Write(data)
	return err
}

func (b *block) snapshot(key uint64) (*os.File, []uint32, []byte, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.retired.Load() {
		return nil, nil, nil, ErrEvicted
	}
	var offsets []uint32
	var tail []byte
	var err error
	if w := b.active; w != nil {
		w.readers.Add(1)
		batch := w.current.Load()
		tail = bytes.Clone(batch.buf[:batch.used.Load()])
		w.readers.Add(-1)
		for _, pair := range batch.index {
			if pair>>32 == key>>32 {
				offsets = append(offsets, uint32(pair))
			}
		}
	} else {
		offsets, err = b.lookup(key)
	}
	var f *os.File
	if len(offsets) > 0 && err == nil {
		f, err = os.Open(b.path)
	}
	return f, offsets, tail, err
}
