package detect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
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
type evePosition struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
	Head   []byte `json:"head,omitempty"`
}

type eveTail struct {
	f     *os.File
	br    *bufio.Reader
	pos   evePosition
	saved []byte // checkpoint content

	unsaved bool // the last checkpoint write failed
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
// were stopped, it opens the old file and follow moves on from there.
func (r *EveReader) resume(t *eveTail) error {
	var pos evePosition
	if b, err := os.ReadFile(r.Checkpoint); err == nil {
		_ = json.Unmarshal(b, &pos)
		t.saved = b
	}
	if pos.Inode != 0 {
		paths, _ := filepath.Glob(r.Path + "*")
		for _, p := range paths {
			f, ino, err := openInode(p)
			if err != nil {
				continue
			}
			if ino != pos.Inode {
				f.Close()
				continue
			}
			t.open(f, pos)
			return nil
		}
	}
	return r.reopen(t)
}

// reopen starts eve.json from the beginning. A missing file is not an error.
func (r *EveReader) reopen(t *eveTail) error {
	t.close()
	f, ino, err := openInode(r.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	t.open(f, evePosition{Inode: ino})
	return r.save(t)
}

// drain delivers every complete line and checkpoints the new position. It
// starts over if the file was truncated since the last pass.
func (r *EveReader) drain(ctx context.Context, t *eveTail) error {
	if t.f == nil {
		return nil
	}
	if err := t.checkTruncated(); err != nil {
		return err
	}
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
	if inode(fi) == t.pos.Inode {
		return false, nil
	}
	if t.f == nil {
		return true, r.reopen(t)
	}
	files, err := r.newer(t)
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

// newer opens the files that follow the current one: those rotated since,
// oldest first, then eve.json. It returns none while eve.json is missing.
func (r *EveReader) newer(t *eveTail) ([]eveFile, error) {
	cur, err := t.f.Stat()
	if err != nil {
		return nil, err
	}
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
		if err != nil || !fi.Mode().IsRegular() || fi.ModTime().Before(cur.ModTime()) {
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
	err := os.WriteFile(tmp, b, 0o644)
	if err == nil {
		err = os.Rename(tmp, r.Checkpoint)
	}
	if err != nil {
		// Reading goes on: the position stays in memory and the next call
		// tries again.
		if !t.unsaved {
			slog.Error("eve checkpoint not saved, reading on", "path", r.Checkpoint, "err", err)
		}
		t.unsaved = true
		return nil
	}
	t.saved, t.unsaved = b, false
	return nil
}

func (t *eveTail) open(f *os.File, pos evePosition) {
	if len(pos.Head) == 0 && pos.Offset > 0 {
		// Checkpoint written before Head existed.
		pos.Head = make([]byte, min(pos.Offset, eveHeadSize))
		n, _ := f.ReadAt(pos.Head, 0)
		pos.Head = pos.Head[:n]
	}
	if fi, err := f.Stat(); err == nil && fi.Size() < pos.Offset {
		pos = evePosition{Inode: pos.Inode}
	}
	if _, err := f.Seek(pos.Offset, io.SeekStart); err != nil {
		pos = evePosition{Inode: pos.Inode}
	}
	t.f, t.pos = f, pos
	if t.br == nil {
		t.br = bufio.NewReaderSize(f, 64<<10)
	} else {
		t.br.Reset(f)
	}
}

// checkTruncated rewinds when the file is shorter than the position or no
// longer starts with the bytes read before, as after copy-truncate rotation.
func (t *eveTail) checkTruncated() error {
	fi, err := t.f.Stat()
	if err != nil {
		return err
	}
	head := make([]byte, len(t.pos.Head))
	n, err := t.f.ReadAt(head, 0)
	if err != nil && err != io.EOF {
		return err
	}
	if fi.Size() >= t.pos.Offset && bytes.Equal(head[:n], t.pos.Head) {
		return nil
	}
	if _, err := t.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	t.br.Reset(t.f)
	t.pos = evePosition{Inode: t.pos.Inode}
	return nil
}

func (t *eveTail) close() {
	if t.f != nil {
		t.f.Close()
		t.f = nil
	}
}

func openInode(path string) (*os.File, uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, inode(fi), nil
}

func inode(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}
