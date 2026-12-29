package pcapstore

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"slices"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// The sidecar stores start/end Unix nanos, then sorted (ID prefix, PCAP
// offset) pairs. Only open blocks keep their postings in RAM. Export
// verifies all 160 bits from the frame before returning a candidate.
const (
	indexHeader = 16
	entrySize   = 8
)

func prefix(id digest) uint64 { return uint64(binary.BigEndian.Uint32(id[:])) << 32 }

func addEntry(entries []uint64, link layers.LinkType, data []byte, offset uint32) []uint64 {
	if id, ok := packetID(link, data); ok {
		return append(entries, prefix(id)|uint64(offset))
	}
	return entries
}

func (b *block) save(entries []uint64) error {
	slices.Sort(entries)
	tmp := b.path + ".idx.tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	err = binary.Write(f, le, [2]int64{b.start, b.end})
	if err == nil {
		err = binary.Write(f, le, entries)
	}
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(tmp, b.path+".idx")
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// A block may exceed blockBytes if it was written with a larger setting.
func restore(path string, blockBytes int64) (*block, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	r, err := pcapgo.NewReader(f)
	if err != nil {
		return nil, err
	}
	if r.Snaplen() != snaplen {
		return nil, errors.New("unexpected PCAP snap length")
	}
	b := &block{path: path, link: r.LinkType()}
	idx, err := os.Open(path + ".idx")
	if os.IsNotExist(err) {
		return b, b.rebuild(r, blockBytes)
	}
	if err != nil {
		return nil, err
	}
	defer idx.Close()
	stat, err := idx.Stat()
	if err != nil {
		return nil, err
	}
	size := info.Size() + stat.Size()
	if size > math.MaxUint32 || (stat.Size()-indexHeader)%entrySize != 0 {
		return nil, errors.New("invalid index or block too large")
	}
	var bounds [2]int64
	if err = binary.Read(idx, le, &bounds); err != nil {
		return nil, err
	}
	b.start, b.end = bounds[0], bounds[1]
	b.size, b.excess = size, max(0, size-blockBytes)
	return b, nil
}

// After an interrupted write only complete records can be retained.
func (b *block) rebuild(r *pcapgo.Reader, blockBytes int64) error {
	var entries []uint64
	offset := int64(fileHeader)
	size := offset + indexHeader
	for {
		data, ci, err := r.ZeroCopyReadPacketData()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			if err = os.Truncate(b.path, offset); err != nil {
				return err
			}
			break
		}
		if err != nil {
			return err
		}
		if offset == fileHeader {
			b.start = ci.Timestamp.UnixNano()
		}
		b.start = min(b.start, ci.Timestamp.UnixNano())
		b.end = max(b.end, ci.Timestamp.UnixNano())
		entries = addEntry(entries, b.link, data, uint32(offset))
		offset += recordHeader + int64(len(data))
		size = offset + indexHeader + int64(len(entries))*entrySize
		if size > math.MaxUint32 {
			return errors.New("block too large")
		}
	}
	b.size, b.excess = size, max(0, size-blockBytes)
	return b.save(entries)
}

// Search the sorted sidecar without loading an entire block's index.
func (b *block) lookup(key uint64) ([]uint32, error) {
	f, err := os.Open(b.path + ".idx")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	lo, hi := int64(indexHeader), st.Size()
	var buf [4096]byte
	for hi-lo > int64(len(buf)) {
		mid := (lo + hi) / 2 &^ (entrySize - 1)
		if _, err = f.ReadAt(buf[:entrySize], mid); err != nil {
			return nil, err
		}
		if le.Uint64(buf[:]) < key {
			lo = mid + entrySize
		} else {
			hi = mid
		}
	}
	var offsets []uint32
	for lo < st.Size() {
		page := buf[:min(int64(len(buf)), st.Size()-lo)]
		if _, err = f.ReadAt(page, lo); err != nil {
			return nil, err
		}
		lo += int64(len(page))
		for len(page) >= entrySize {
			pair := le.Uint64(page)
			if pair>>32 > key>>32 {
				return offsets, nil
			}
			if pair >= key {
				offsets = append(offsets, uint32(pair))
			}
			page = page[entrySize:]
		}
	}
	return offsets, nil
}
