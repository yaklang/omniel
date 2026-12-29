// Package pcapstore retains captured frames in a bounded ring of nanosecond PCAPs.
package pcapstore

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

const (
	fileHeader   = 24
	recordHeader = 16
	magicNanos   = 0xa1b23c4d
	snaplen      = 256 << 10
	batchSize    = 128 << 10
)

// MinFrameBlockBytes is the smallest Config.BlockBytes with room for a frame
// of any size WritePacket accepts. A smaller block refuses larger frames.
const MinFrameBlockBytes = fileHeader + indexHeader + recordHeader + snaplen + entrySize

var le = binary.LittleEndian

type Config struct {
	Dir           string        // dedicated to a single Store
	Cores         int           // valid core IDs are [0, Cores)
	BlockDuration time.Duration // UTC-aligned capture time windows
	BlockBytes    int64         // maximum combined PCAP and index bytes of a new block, up to 4 GiB - 1
	MaxBytes      int64         // rounded down to whole blocks, shared by all cores
}

type Store struct {
	cfg      Config
	cores    []*writer
	closed   atomic.Bool
	closing  sync.Once
	mu       sync.Mutex // ring membership only
	blocks   []*block   // oldest creation first
	seq      uint64
	kept     int64 // limit while blocks beyond the capacity are kept, else 0
	closeErr error
}

type block struct {
	path       string
	link       layers.LinkType
	start, end int64        // inclusive
	size       int64        // PCAP and index bytes when Open found it, 0 for a new block
	excess     int64        // bytes beyond Config.BlockBytes
	mu         sync.RWMutex // seal, retire or snapshot a block
	active     *writer
	retired    atomic.Bool
}

// A batch publishes the index of the flushed prefix and the in-memory
// tail together. The sole writer appends beyond used, then advances it.
type batch struct {
	index []uint64
	buf   []byte
	used  atomic.Uint32
}

type blockFile interface {
	io.WriterAt
	io.Closer
}

type writer struct {
	*block
	file      blockFile
	remaining int64
	offset    uint32
	current   atomic.Pointer[batch]
	readers   atomic.Int32
	spare     []byte
}

// Open restores sealed indexes and rebuilds missing ones from the PCAPs. It
// removes PCAPs whose file header is incomplete and the oldest blocks beyond
// the capacity. A full disk evicts the oldest blocks as in WritePacket.
func Open(cfg Config) (*Store, error) { return open(cfg, false) }

// OpenKeeping is Open without evicting blocks beyond the capacity. Until Trim
// removes them, new blocks replace the oldest ones so that the store does not
// outgrow the bytes it was found with.
func OpenKeeping(cfg Config) (*Store, error) { return open(cfg, true) }

func open(cfg Config, keep bool) (*Store, error) {
	if cfg.Dir == "" || cfg.Cores <= 0 || cfg.BlockDuration <= 0 ||
		cfg.BlockBytes < fileHeader+indexHeader+recordHeader+entrySize ||
		cfg.BlockBytes > math.MaxUint32 || cfg.MaxBytes/cfg.BlockBytes < int64(cfg.Cores) {
		return nil, errors.New("pcapstore: invalid config (need at least one block per core)")
	}
	if err := os.MkdirAll(cfg.Dir, 0700); err != nil {
		return nil, err
	}
	s := &Store{cfg: cfg, cores: make([]*writer, cfg.Cores)}
	files, err := os.ReadDir(cfg.Dir)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		var seq uint64
		if _, err := fmt.Sscanf(f.Name(), "omniel-%020d.pcap", &seq); err != nil || f.Name() != blockName(seq) || !f.Type().IsRegular() {
			continue
		}
		path := filepath.Join(cfg.Dir, f.Name())
		info, err := f.Info()
		if err != nil {
			return nil, err
		}
		if info.Size() < fileHeader { // interrupted creation, holds no packets
			if err := (&block{path: path}).remove(); err != nil {
				return nil, err
			}
			continue
		}
		s.seq = seq
		s.blocks = append(s.blocks, &block{path: path})
	}
	if !keep {
		if err := s.trim(0); err != nil {
			return nil, err
		}
	}
	for i := 0; i < len(s.blocks); {
		path := s.blocks[i].path
		b, err := restore(path, cfg.BlockBytes)
		if err == nil {
			s.blocks[i] = b
			i++
			continue
		}
		if !s.reclaim(err, nil) {
			return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
		i = max(i-1, 0) // the oldest block, possibly this one, is gone
	}
	if keep {
		if s.used() > s.capacity() {
			var size int64
			for _, b := range s.blocks {
				size += b.size
			}
			s.kept = max(s.capacity(), size)
		}
		return s, nil
	}
	if err := s.trim(0); err != nil { // restored blocks may exceed BlockBytes
		return nil, err
	}
	return s, nil
}

func blockName(n uint64) string { return fmt.Sprintf("omniel-%020d.pcap", n) }

// WritePacket is serial per core, as required by pipeline.PacketSink.
// Appends and batch flushes use no mutex. Only block rotation coordinates cores.
// A full disk evicts the oldest blocks like a full ring does. A block that
// cannot be written for another reason is rotated out.
func (s *Store) WritePacket(core int, ci gopacket.CaptureInfo, link layers.LinkType, data []byte) error {
	if s.closed.Load() {
		return os.ErrClosed
	}
	if core < 0 || core >= len(s.cores) || ci.CaptureLength != len(data) || len(data) > snaplen ||
		ci.Length < len(data) || ci.Length > math.MaxUint32 || uint64(ci.Timestamp.Unix()) > math.MaxUint32 {
		return errors.New("pcapstore: invalid core, capture length or timestamp")
	}
	n := recordHeader + len(data)
	cost := int64(n + entrySize)
	if cost > s.cfg.BlockBytes-fileHeader-indexHeader {
		return errors.New("pcapstore: packet exceeds block capacity")
	}
	ts := ci.Timestamp.UnixNano()
	for {
		w := s.cores[core]
		if w != nil && !w.retired.Load() && w.remaining >= cost && w.link == link && ts >= w.start && ts <= w.end {
			err := w.append(ci, data)
			for s.reclaim(err, w.block) {
				err = w.append(ci, data)
			}
			if err == nil && !w.retired.Load() {
				return nil
			}
		}
		if w != nil {
			s.cores[core] = nil
			if err := s.seal(w); err != nil {
				return err
			}
		}
		next, err := s.create(ts, link, w)
		for s.reclaim(err, nil) {
			next, err = s.create(ts, link, w)
		}
		s.cores[core] = next
		if err != nil {
			return err
		}
	}
}

func (w *writer) append(ci gopacket.CaptureInfo, data []byte) error {
	n := recordHeader + len(data)
	b := w.current.Load()
	pos := int(b.used.Load())
	if pos+n > len(b.buf) {
		if err := w.flush(n); err != nil {
			return err
		}
		b = w.current.Load()
		pos = 0
	}
	rec := b.buf[pos : pos+n]
	le.PutUint32(rec, uint32(ci.Timestamp.Unix()))
	le.PutUint32(rec[4:], uint32(ci.Timestamp.Nanosecond()))
	le.PutUint32(rec[8:], uint32(len(data)))
	le.PutUint32(rec[12:], uint32(ci.Length))
	copy(rec[recordHeader:], data)
	w.remaining -= int64(n + entrySize)
	b.used.Store(uint32(pos + n))
	return nil
}

func (s *Store) create(ts int64, link layers.LinkType, w *writer) (*writer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	start := ts - ts%int64(s.cfg.BlockDuration)
	b := &block{path: filepath.Join(s.cfg.Dir, blockName(s.seq)), link: link, start: start, end: start + int64(s.cfg.BlockDuration) - 1}
	f, err := os.OpenFile(b.path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	err = pcapgo.NewWriterNanos(f).WriteFileHeader(snaplen, link)
	if err == nil {
		err = s.trim(1) // only once the new block exists
	}
	if err != nil {
		f.Close()
		os.Remove(b.path)
		return nil, err
	}
	// seal/remove has detached the previous block from this core. Reuse
	// its buffers and index allocation across rotations.
	if w == nil {
		w = &writer{}
		w.current.Store(&batch{
			buf:   make([]byte, min(batchSize, s.cfg.BlockBytes)),
			index: make([]uint64, 0, min(1<<16, s.cfg.BlockBytes/512)),
		})
	}
	pending := w.current.Load()
	pending.index = pending.index[:0]
	pending.used.Store(0)
	w.block, w.file = b, f
	w.remaining, w.offset = s.cfg.BlockBytes-fileHeader-indexHeader, fileHeader
	b.active = w
	s.blocks = append(s.blocks, b)
	return w, nil
}

// Trim evicts the blocks OpenKeeping kept beyond the capacity, oldest first.
// Writers wait for one removal at most. It stops early when ctx is done.
func (s *Store) Trim(ctx context.Context) error {
	for ctx.Err() == nil {
		if done, err := s.trimOne(); done || err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (s *Store) trimOne() (done bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kept == 0 || s.used() <= s.capacity() {
		s.kept = 0
		return true, nil
	}
	return false, s.evict(0)
}

// capacity is MaxBytes in whole blocks.
func (s *Store) capacity() int64 { return s.cfg.MaxBytes / s.cfg.BlockBytes * s.cfg.BlockBytes }

// used is what the blocks count towards the capacity.
func (s *Store) used() int64 {
	var n int64
	for _, b := range s.blocks {
		n += s.cfg.BlockBytes + b.excess
	}
	return n
}

// cost is what b counts towards the current limit: whole blocks, or the size
// found on disk while the limit is that of the kept blocks. Their number says
// little about bytes when they were written with another BlockBytes.
func (s *Store) cost(b *block) int64 {
	if s.kept != 0 && b.size != 0 {
		return b.size
	}
	return s.cfg.BlockBytes + b.excess
}

// trim evicts the oldest blocks until extra new ones fit into the limit.
// An idle core cannot pin an old block indefinitely.
func (s *Store) trim(extra int) error {
	free := s.capacity()
	if s.kept != 0 {
		free = s.kept
	}
	free -= int64(extra) * s.cfg.BlockBytes
	for _, b := range s.blocks {
		free -= s.cost(b)
	}
	for free < 0 {
		size := s.cost(s.blocks[0])
		if err := s.evict(0); err != nil {
			return err
		}
		free += size
	}
	return nil
}

// evict runs under s.mu.
func (s *Store) evict(i int) error {
	if err := s.blocks[i].remove(); err != nil {
		return err
	}
	s.blocks = slices.Delete(s.blocks, i, i+1)
	return nil
}

// reclaim evicts the oldest block other than keep if err means the disk is
// full. It reports whether the failed write is worth another try.
func (s *Store) reclaim(err error, keep *block) bool {
	if !errors.Is(err, syscall.ENOSPC) && !errors.Is(err, syscall.EDQUOT) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.IndexFunc(s.blocks, func(b *block) bool { return b != keep })
	return i >= 0 && s.evict(i) == nil
}

func (b *block) remove() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.retired.Store(true)
	if b.active != nil {
		err := b.active.file.Close()
		b.active = nil
		if err != nil && !errors.Is(err, os.ErrClosed) { // closed by a failed seal
			return err
		}
	}
	for _, path := range []string{b.path + ".idx.tmp", b.path + ".idx", b.path} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func (w *writer) flush(next int) error {
	b := w.current.Load()
	data := b.buf[:b.used.Load()]
	if _, err := w.file.WriteAt(data, int64(w.offset)); err != nil {
		return err
	}
	entries := b.index
	for len(data) > 0 {
		n := recordHeader + int(le.Uint32(data[8:]))
		entries = addEntry(entries, w.link, data[recordHeader:n], w.offset)
		w.offset += uint32(n)
		data = data[n:]
	}
	if next == 0 {
		b.index = entries // seal holds the exclusive block lock
		b.used.Store(0)
		return nil
	}
	if next > len(w.spare) {
		w.spare = make([]byte, max(batchSize, next))
	}
	w.current.Store(&batch{buf: w.spare, index: entries})
	// After publication new readers can only see the new batch. Reuse
	// the old buffer unless a reader may still be copying its tail.
	w.spare = nil
	if w.readers.Load() == 0 {
		w.spare = b.buf
	}
	return nil
}

func (s *Store) seal(w *writer) error {
	err := w.seal()
	for s.reclaim(err, w.block) {
		err = w.seal()
	}
	return err
}

// A block that fails to seal stays active, so exports keep reading its
// index and unflushed tail from memory until it is evicted. Its file stays
// open: sealing can be tried again.
func (w *writer) seal() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.retired.Load() {
		return nil
	}
	if err := w.flush(0); err != nil {
		return err
	}
	if err := w.save(w.current.Load().index); err != nil {
		return err
	}
	if err := w.file.Close(); err != nil && !errors.Is(err, os.ErrClosed) { // closed by a failed seal
		return err
	}
	w.active = nil
	return nil
}

// Close seals all blocks after capture has stopped, including those that
// failed to seal when they were rotated out. Export remains available.
func (s *Store) Close() error {
	s.closing.Do(func() {
		s.closed.Store(true)
		clear(s.cores)
		for _, b := range slices.Clone(s.blocks) { // seal may evict blocks
			if w := b.active; w != nil {
				s.closeErr = errors.Join(s.closeErr, s.seal(w))
			}
		}
	})
	return s.closeErr
}
