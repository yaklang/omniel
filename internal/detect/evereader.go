package detect

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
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

type evePosition struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

type eveTail struct {
	f     *os.File
	br    *bufio.Reader
	pos   evePosition
	saved evePosition
}

// Run reads until ctx is done or the sink fails. A malformed line is skipped.
func (r *EveReader) Run(ctx context.Context) error {
	poll := r.Poll
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	t := &eveTail{}
	defer t.close()
	if err := r.resume(ctx, t); err != nil {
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
// were stopped, the rest of the old file is read first.
func (r *EveReader) resume(ctx context.Context, t *eveTail) error {
	var pos evePosition
	if b, err := os.ReadFile(r.Checkpoint); err == nil {
		_ = json.Unmarshal(b, &pos)
	}
	t.saved = pos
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
			if p == r.Path {
				return nil
			}
			if err := r.drain(ctx, t); err != nil {
				return err
			}
			t.close()
			break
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

// drain delivers every complete line and checkpoints the new position.
func (r *EveReader) drain(ctx context.Context, t *eveTail) error {
	if t.f == nil {
		return nil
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
	}
	return r.save(t)
}

// follow is called at end of file and switches to a new eve.json after
// rotation, or rewinds after truncation.
func (r *EveReader) follow(ctx context.Context, t *eveTail) (bool, error) {
	fi, err := os.Stat(r.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch {
	case inode(fi) != t.pos.Inode:
		// Pick up lines written to the old file just before the rename.
		if err := r.drain(ctx, t); err != nil {
			return false, err
		}
		return true, r.reopen(t)
	case fi.Size() < t.pos.Offset:
		if _, err := t.f.Seek(0, io.SeekStart); err != nil {
			return false, err
		}
		t.br.Reset(t.f)
		t.pos.Offset = 0
		return true, r.save(t)
	}
	return false, nil
}

func (r *EveReader) save(t *eveTail) error {
	if r.Checkpoint == "" || t.pos == t.saved {
		return nil
	}
	b, _ := json.Marshal(t.pos)
	tmp := r.Checkpoint + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, r.Checkpoint); err != nil {
		return err
	}
	t.saved = t.pos
	return nil
}

func (t *eveTail) open(f *os.File, pos evePosition) {
	if fi, err := f.Stat(); err == nil && fi.Size() < pos.Offset {
		pos.Offset = 0
	}
	if _, err := f.Seek(pos.Offset, io.SeekStart); err != nil {
		pos.Offset = 0
	}
	t.f, t.pos = f, pos
	if t.br == nil {
		t.br = bufio.NewReaderSize(f, 64<<10)
	} else {
		t.br.Reset(f)
	}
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
