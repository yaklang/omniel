package detect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

// EveReader follows Suricata's eve.json and passes alerts and anomalies to
// Sink. It survives rename and copy-truncate rotation and resumes from
// Checkpoint after a restart. Delivery is at least once.
type EveReader struct {
	Path       string        // eve.json
	Checkpoint string        // position file; empty keeps no state
	Poll       time.Duration // wait at end of file; default 500ms
	Sink       AlertSink
}

// eveHeadSize covers the timestamp and flow of the first record.
const eveHeadSize = 256

// evePosition is a read position. Head holds the first bytes read from the
// file, up to eveHeadSize, and tells when the file was rewritten in place.
// ModTime is when the file was last written, as of the last read; files rotated
// later follow it.
type evePosition struct {
	Inode   uint64    `json:"inode"`
	Offset  int64     `json:"offset"`
	Head    []byte    `json:"head,omitempty"`
	ModTime time.Time `json:"mod_time,omitzero"`
}

type eveTail struct {
	f     *os.File
	br    *bufio.Reader
	pos   evePosition
	saved []byte // checkpoint content
}

// Run reads until ctx is done or the sink fails. A malformed line is skipped.
func (r *EveReader) Run(ctx context.Context) error {
	poll := r.Poll
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	t := &eveTail{}
	defer t.close()
	if err := r.resume(t); err != nil {
		return err
	}
	for {
		if err := r.drain(ctx, t); err != nil {
			return err
		}
		switched, err := r.follow(ctx, t)
		if err != nil {
			return err
		}
		if switched {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

// resume continues from the checkpoint. If eve.json was rotated while we
// were stopped, follow moves on from the old file.
func (r *EveReader) resume(t *eveTail) error {
	if b, err := os.ReadFile(r.Checkpoint); err == nil {
		_ = json.Unmarshal(b, &t.pos)
		t.saved = b
	}
	if t.pos.Inode == 0 {
		return r.reopen(t)
	}
	if fi, err := os.Stat(r.Checkpoint); err == nil && t.pos.ModTime.IsZero() {
		// Checkpoint written before ModTime existed.
		t.pos.ModTime = fi.ModTime()
	}
	return r.locate(t)
}

// locate opens the file that holds the position: its own or, after
// copy-truncate rotation, the copy. If both are gone, reading goes on with the
// next file.
func (r *EveReader) locate(t *eveTail) error {
	t.close()
	var found *os.File
	pos, size := t.pos, int64(-1)
	paths, _ := filepath.Glob(r.Path + "*")
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		fi, err := f.Stat()
		switch {
		case err != nil || !t.pos.startsIn(f):
		case inode(fi) == t.pos.Inode && fi.Size() >= t.pos.Offset:
			if t.pos.Offset == 0 && p == filepath.Clean(r.Path) {
				break // unread, so files rotated since come first
			}
			found.Close()
			t.open(f, t.pos)
			return nil
		// The most complete copy. It can miss lines read before the truncation.
		case inode(fi) != t.pos.Inode && len(t.pos.Head) > 0 && fi.Size() > size:
			f, found = found, f
			size = fi.Size()
			pos.Inode, pos.Offset = inode(fi), min(t.pos.Offset, size)
		}
		f.Close()
	}
	if found == nil {
		return r.reopen(t)
	}
	t.open(found, pos)
	return r.save(t)
}

// reopen starts the file after a position whose own file is gone: the oldest
// one rotated since, or eve.json. Without a position it starts eve.json. A
// missing eve.json is not an error.
func (r *EveReader) reopen(t *eveTail) error {
	t.close()
	files, err := r.newer(nil, t.pos.ModTime.Add(1))
	if err != nil || len(files) == 0 {
		return err
	}
	next := files[0]
	if t.pos.ModTime.IsZero() {
		next = files[len(files)-1]
	}
	for _, f := range files {
		if f != next {
			f.Close()
		}
	}
	t.open(next.File, evePosition{Inode: inode(next.info)})
	return r.save(t)
}

// drain delivers every complete line and checkpoints the new position. If the
// file was truncated since the last pass, it first finishes the copy.
func (r *EveReader) drain(ctx context.Context, t *eveTail) error {
	if t.f == nil {
		return nil
	}
	if !t.pos.in(t.f) {
		if err := r.locate(t); err != nil || t.f == nil {
			return err
		}
	}
	start := t.pos.Offset
	for ctx.Err() == nil {
		line, err := t.br.ReadBytes('\n')
		if err == io.EOF {
			// Leave a partial line for the next pass.
			if _, err := t.f.Seek(t.pos.Offset, io.SeekStart); err != nil {
				return err
			}
			t.br.Reset(t.f)
			break
		}
		if err != nil {
			return err
		}
		if a, err := ParseEve(line); err == nil && a != nil {
			if err := r.Sink.WriteAlert(a); err != nil {
				return err
			}
		}
		t.pos.Offset += int64(len(line))
		if n := eveHeadSize - len(t.pos.Head); n > 0 {
			t.pos.Head = append(t.pos.Head, line[:min(n, len(line))]...)
		}
	}
	if t.pos.Offset != start {
		if fi, err := t.f.Stat(); err == nil {
			t.pos.ModTime = fi.ModTime()
		}
	}
	return r.save(t)
}

// follow is called at end of file. After rotation it finishes the old file
// and every file rotated since, then switches to the new eve.json.
func (r *EveReader) follow(ctx context.Context, t *eveTail) (bool, error) {
	fi, err := os.Stat(r.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if t.f == nil {
		return true, r.reopen(t)
	}
	if inode(fi) == t.pos.Inode {
		return false, nil
	}
	cur, err := t.f.Stat()
	if err != nil {
		return false, err
	}
	files, err := r.newer(cur, cur.ModTime())
	if err != nil {
		return false, err
	}
	for i, f := range files {
		// Pick up lines written to the old file just before the rename.
		err := r.drain(ctx, t)
		if err == nil {
			err = ctx.Err() // the checkpoint stays on an unfinished file
		}
		if err != nil {
			for _, f := range files[i:] {
				f.Close()
			}
			return false, err
		}
		t.close()
		t.open(f.File, evePosition{Inode: inode(f.info)})
	}
	return len(files) > 0, r.save(t)
}

type eveFile struct {
	*os.File
	info fs.FileInfo
}

// newer opens the files that follow cur, which may be nil: the rotated ones
// written at since or later, oldest first, then eve.json. It returns none
// while eve.json is missing.
func (r *EveReader) newer(cur fs.FileInfo, since time.Time) ([]eveFile, error) {
	// Open eve.json before looking for rotated files, so that one rotated
	// in between is not missed.
	f, err := os.Open(r.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	last, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	skip := []fs.FileInfo{cur, last}
	// The checkpoint is JSON too and may be named like a rotated file.
	for _, p := range []string{r.Checkpoint, r.Checkpoint + ".tmp"} {
		if fi, err := os.Stat(p); err == nil {
			skip = append(skip, fi)
		}
	}
	var files []eveFile
	paths, _ := filepath.Glob(r.Path + "*")
	for _, p := range paths {
		if p == filepath.Clean(r.Path) {
			continue // if it is newer than last, the next call finds it
		}
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.ModTime().Before(since) {
			continue
		}
		old, err := os.Open(p)
		if err != nil {
			continue
		}
		fi, err = old.Stat()
		if err != nil || slices.ContainsFunc(skip, func(s fs.FileInfo) bool { return os.SameFile(fi, s) }) || !isEve(old) {
			old.Close()
			continue
		}
		files = append(files, eveFile{old, fi})
	}
	slices.SortStableFunc(files, func(a, b eveFile) int { return a.info.ModTime().Compare(b.info.ModTime()) })
	return append(files, eveFile{f, last}), nil
}

// isEve reports whether f starts with a JSON record, unlike a compressed file.
func isEve(f *os.File) bool {
	var b [1]byte
	_, err := f.ReadAt(b[:], 0)
	return err == nil && b[0] == '{'
}

func (r *EveReader) save(t *eveTail) error {
	if r.Checkpoint == "" {
		return nil
	}
	b, _ := json.Marshal(t.pos)
	if bytes.Equal(b, t.saved) {
		return nil
	}
	tmp := r.Checkpoint + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, r.Checkpoint); err != nil {
		return err
	}
	t.saved = b
	return nil
}

func (t *eveTail) open(f *os.File, pos evePosition) {
	if len(pos.Head) == 0 && pos.Offset > 0 {
		// Checkpoint written before Head existed.
		pos.Head = make([]byte, min(pos.Offset, eveHeadSize))
		n, _ := f.ReadAt(pos.Head, 0)
		pos.Head = pos.Head[:n]
	}
	fi, err := f.Stat()
	if err == nil && fi.Size() < pos.Offset {
		pos = evePosition{Inode: pos.Inode}
	}
	if _, err := f.Seek(pos.Offset, io.SeekStart); err != nil {
		pos = evePosition{Inode: pos.Inode}
	}
	if err == nil && pos.ModTime.IsZero() {
		pos.ModTime = fi.ModTime()
	}
	t.f, t.pos = f, pos
	if t.br == nil {
		t.br = bufio.NewReaderSize(f, 64<<10)
	} else {
		t.br.Reset(f)
	}
}

// in reports whether f still holds the position: it is not shorter and starts
// with the bytes read before.
func (p evePosition) in(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Size() >= p.Offset && p.startsIn(f)
}

// startsIn reports whether f starts with the bytes read before.
func (p evePosition) startsIn(f *os.File) bool {
	head := make([]byte, len(p.Head))
	n, _ := f.ReadAt(head, 0)
	return bytes.Equal(head[:n], p.Head)
}

func (t *eveTail) close() {
	if t.f != nil {
		t.f.Close()
		t.f = nil
	}
}

func inode(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}
