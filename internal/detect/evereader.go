package detect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// EveReader follows Suricata's eve.json and passes alerts and anomalies to
// Sink. It survives rename and copy-truncate rotation and resumes from
// Checkpoint after a restart. Delivery is at least once.
//
// With a BatchSink the position only moves past alerts that are stored. While
// they cannot be, reading waits with at most one batch in memory. The
// checkpoint names the batch being stored, so that a restart repeats exactly
// that one and the sink can recognize it. If the checkpoint cannot be written,
// a restart may store alerts again.
type EveReader struct {
	Path       string        // eve.json
	Checkpoint string        // position file; empty keeps no state
	Poll       time.Duration // wait at end of file; default 500ms
	Sink       AlertSink

	caughtUp atomic.Int64 // Unix nanoseconds, see CaughtUp
}

// A batch ends at the end of the file or at one of these limits. ClickHouse
// refuses an insert into more than 100 partitions, which are days.
const (
	eveBatchAlerts = 1000
	eveBatchDays   = 100
)

const maxStoreRetry = 10 * time.Second

// eveHeadSize covers the timestamp and flow of the first record.
const eveHeadSize = 256

// evePosition is a read position. Head holds the first bytes read from the
// file, up to eveHeadSize, and tells when the file was rewritten in place.
// ModTime is when the file was last written, as of the last read; files rotated
// at that time or later follow it, except those in Done, which were read before.
// End is set while the alerts from Offset to End are being stored under Token.
type evePosition struct {
	Inode   uint64    `json:"inode"`
	Offset  int64     `json:"offset"`
	Head    []byte    `json:"head,omitempty"`
	ModTime time.Time `json:"mod_time,omitzero"`
	Done    []string  `json:"done,omitempty"` // eveID of each file
	End     int64     `json:"end,omitempty"`
	Token   string    `json:"token,omitempty"`
}

type eveTail struct {
	f     *os.File
	br    *bufio.Reader
	pos   evePosition
	saved []byte // checkpoint content

	unsaved bool // the last checkpoint write failed
}

// CaughtUp returns a time before which everything written to the log has been
// delivered: about now, unless the reader is behind. It is zero until the
// reader has caught up once. An eve.json that cannot be read does not count,
// unread rotated files do.
func (r *EveReader) CaughtUp() time.Time {
	if ns := r.caughtUp.Load(); ns != 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

func (r *EveReader) poll() time.Duration {
	if r.Poll > 0 {
		return r.Poll
	}
	return 500 * time.Millisecond
}

// Run reads until ctx is done or the sink fails. A malformed line is skipped.
// A BatchSink that fails is retried instead.
func (r *EveReader) Run(ctx context.Context) error {
	err := r.run(ctx)
	behind := errors.Is(err, errRotated) || errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)
	if ctx.Err() == nil && !behind {
		r.caughtUp.Store(time.Now().UnixNano())
	}
	return err
}

func (r *EveReader) run(ctx context.Context) error {
	t := &eveTail{}
	defer t.close()
	if err := r.resume(t); err != nil {
		return err
	}
	for {
		start := time.Now()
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
		if ctx.Err() == nil {
			r.caughtUp.Store(start.UnixNano())
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(r.poll()):
		}
	}
}

// resume continues from the checkpoint. If eve.json was rotated while we
// were stopped, follow moves on from the old file.
func (r *EveReader) resume(t *eveTail) error {
	if r.Checkpoint != "" {
		b, err := os.ReadFile(r.Checkpoint)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err // starting over would skip the rotated files
		}
		if err == nil {
			_ = json.Unmarshal(b, &t.pos)
			t.saved = b
		}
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
	var failed error
	pos, size := t.pos, int64(-1)
	paths, err := r.paths()
	if err != nil {
		return err
	}
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			if inode(fi) == t.pos.Inode || !t.pos.ignores(fi, err) {
				if p != filepath.Clean(r.Path) {
					err = rotatedError(err)
				}
				failed = err
			}
			continue
		}
		fi, err = f.Stat()
		switch {
		case err != nil || !t.pos.startsIn(f):
		case inode(fi) == t.pos.Inode && fi.Size() >= t.pos.Offset:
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
	if failed != nil {
		found.Close()
		return failed // it may be the file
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
	pos := t.pos
	// A copy that locate did not take has nothing left to read.
	pos.Done = append(slices.Clone(pos.Done), eveID(bytes.NewReader(pos.Head)))
	files, done, err := r.newer(nil, pos)
	if err != nil || files == nil {
		return err
	}
	f, err := files.oldest()
	if err == errMoved {
		return nil // follow tries again
	}
	if err != nil {
		return err
	}
	t.start(f, done)
	return r.save(t)
}

// unread moves from an eve.json of which nothing was read to the oldest file
// rotated since it was opened, if any. Copy-truncate rotation leaves no other
// trace in that case.
func (r *EveReader) unread(t *eveTail) (bool, error) {
	files, _, err := r.newer(nil, t.pos)
	if err != nil || files == nil {
		return false, err
	}
	if len(files.rotated) == 0 || inode(files.current.info) != t.pos.Inode {
		files.current.Close()
		return false, nil
	}
	f, err := files.oldest()
	if err == errMoved {
		return r.unread(t)
	}
	if err != nil {
		return false, err
	}
	t.close()
	t.start(f, t.pos.Done)
	return true, nil
}

// drain delivers every complete line and checkpoints the new position. If the
// file was truncated since the last pass, it first finishes the copy. If ctx
// ends, lines not yet stored are left for the next start.
func (r *EveReader) drain(ctx context.Context, t *eveTail) error {
	if t.f == nil {
		return nil
	}
	if !t.pos.in(t.f) {
		if err := r.locate(t); err != nil || t.f == nil {
			return err
		}
	}
	if t.pos.Offset == 0 && t.pos.End == 0 {
		// Fill the buffer before looking for a copy, so that none is made
		// unnoticed in between.
		_, empty := t.br.Peek(1)
		switched, err := r.unread(t)
		if err != nil {
			return err
		}
		if empty == io.EOF && !switched {
			return r.save(t)
		}
	}
	start, end := t.pos.Offset, t.pos.Offset
	sink, _ := r.Sink.(BatchSink)
	var batch []*Alert
	days := map[int64]bool{}
	for ctx.Err() == nil {
		line, err := t.br.ReadBytes('\n')
		if err == io.EOF {
			if len(batch) > 0 || t.pos.End > 0 {
				if err := r.store(ctx, t, sink, batch, end); err != nil {
					return err
				}
				if !t.pos.in(t.f) {
					return r.drain(ctx, t) // truncated while waiting
				}
			}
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
			if sink != nil {
				batch = append(batch, a)
				days[a.TsNs/int64(24*time.Hour)] = true
			} else if err := r.Sink.WriteAlert(a); err != nil {
				return err
			}
		}
		// Head may already cover a line that is read again.
		if n := int64(len(t.pos.Head)) - end; n >= 0 && n < int64(len(line)) && len(t.pos.Head) < eveHeadSize {
			t.pos.Head = append(t.pos.Head, line[n:min(eveHeadSize-end, int64(len(line)))]...)
		}
		end += int64(len(line))
		full := len(batch) >= eveBatchAlerts || len(days) >= eveBatchDays
		if t.pos.End > 0 {
			full = end >= t.pos.End // repeat the batch as it was
		}
		if full {
			if err := r.store(ctx, t, sink, batch, end); err != nil {
				return err
			}
			if !t.pos.in(t.f) {
				return r.drain(ctx, t) // truncated while waiting
			}
			batch = nil
			clear(days)
		} else if len(batch) == 0 && t.pos.End == 0 {
			t.pos.Offset = end
		}
	}
	if t.pos.Offset != start {
		if fi, err := t.f.Stat(); err == nil {
			t.pos.ModTime = fi.ModTime()
		}
	}
	return r.save(t)
}

// store moves the position to end once the alerts before it are stored. It
// retries until ctx is done.
func (r *EveReader) store(ctx context.Context, t *eveTail, sink BatchSink, batch []*Alert, end int64) error {
	if len(batch) > 0 && sink != nil {
		if t.pos.End == 0 {
			id := make([]byte, 16)
			rand.Read(id)
			t.pos.Token = hex.EncodeToString(id)
		}
		t.pos.End = end
		if err := r.save(t); err != nil {
			return err
		}
		failed := false
		for wait := r.poll(); ; wait = min(2*wait, maxStoreRetry) {
			err := sink.WriteAlerts(ctx, t.pos.Token, batch)
			if err == nil {
				break
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !failed {
				slog.Error("eve alerts not stored, retrying", "path", r.Path, "alerts", len(batch), "err", err)
			}
			failed = true
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
		if failed {
			slog.Info("eve alerts stored again", "path", r.Path)
		}
	}
	t.pos.Offset, t.pos.End, t.pos.Token = end, 0, ""
	return nil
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
	pos := t.pos
	pos.ModTime = cur.ModTime()
	files, done, err := r.newer(cur, pos)
	if err != nil {
		return false, err
	}
	if files == nil {
		return false, nil
	}
	defer func() {
		if t.f != files.current.File {
			files.current.Close()
		}
	}()
	for i := range len(files.rotated) + 1 {
		// Pick up lines written to the old file just before the rename, or
		// after it while waiting for the sink.
		var err error
		for at := int64(-1); err == nil && t.f != nil && t.pos.Offset != at; {
			at = t.pos.Offset
			err = r.drain(ctx, t)
		}
		if err == nil {
			err = ctx.Err() // the checkpoint stays on an unfinished file
		}
		f := files.current
		if err == nil && i < len(files.rotated) {
			f, err = files.rotated[i].open()
		}
		if err == errMoved {
			return true, r.save(t)
		}
		if err != nil {
			return false, err
		}
		done = append(done, eveID(t.f))
		t.close()
		t.start(f, done)
	}
	return true, r.save(t)
}

type eveFile struct {
	*os.File
	info fs.FileInfo
}

// eveFiles are the files that follow a position. Only current, which is
// eve.json, is open, so that any number of rotated files can wait.
type eveFiles struct {
	rotated []rotatedFile // oldest first
	current eveFile
}

type rotatedFile struct {
	path string
	info fs.FileInfo
}

// errRotated marks a rotated file that could not be read and may hold alerts.
var errRotated = errors.New("rotated eve log not read")

func rotatedError(err error) error { return fmt.Errorf("%w: %w", errRotated, err) }

// errMoved tells that a file is no longer where newer found it. Calling newer
// again finds its new name.
var errMoved = errors.New("rotated eve log moved")

func (r rotatedFile) open() (eveFile, error) {
	f, err := os.Open(r.path)
	if errors.Is(err, fs.ErrNotExist) {
		return eveFile{}, errMoved
	}
	if err != nil {
		return eveFile{}, rotatedError(err)
	}
	fi, err := f.Stat()
	if err == nil && !os.SameFile(fi, r.info) {
		f.Close()
		return eveFile{}, errMoved
	}
	if err != nil {
		f.Close()
		return eveFile{}, rotatedError(err)
	}
	return eveFile{f, fi}, nil
}

// oldest opens the first file to read and closes the others.
func (e *eveFiles) oldest() (eveFile, error) {
	if len(e.rotated) == 0 {
		return e.current, nil
	}
	e.current.Close()
	return e.rotated[0].open()
}

// paths lists eve.json and the files named after it.
func (r *EveReader) paths() ([]string, error) {
	path := filepath.Clean(r.Path)
	dir, base := filepath.Split(path)
	entries, err := os.ReadDir(filepath.Clean(dir))
	if errors.Is(err, fs.ErrPermission) {
		return []string{path}, nil // eve.json itself may still be readable
	}
	if err != nil {
		return nil, rotatedError(err)
	}
	var paths []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), base) {
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	return paths, nil
}

// ignores reports whether failing to open a file can be ignored: it is gone,
// or it is an archive that was not written after the position and access to it
// is denied.
func (p evePosition) ignores(fi fs.FileInfo, err error) bool {
	return errors.Is(err, fs.ErrNotExist) ||
		errors.Is(err, fs.ErrPermission) && (p.ModTime.IsZero() || !fi.ModTime().After(p.ModTime))
}

// newer finds the files that follow pos, except cur, which may be nil. It
// returns nil while eve.json is missing. Without a position only eve.json
// follows. done has the files read before that a position at the start of
// eve.json would otherwise take for newer ones.
func (r *EveReader) newer(cur fs.FileInfo, pos evePosition) (files *eveFiles, done []string, err error) {
	// Open eve.json before looking for rotated files, so that one rotated
	// in between is not missed.
	f, err := os.Open(r.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			f.Close()
		}
	}()
	last, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	// A late line can make cur newer than eve.json.
	first := pos.ModTime.IsZero()
	since := pos.ModTime
	if first || last.ModTime().Before(since) {
		since = last.ModTime()
	}
	skip := []fs.FileInfo{cur, last}
	// The checkpoint is JSON too and may be named like a rotated file.
	for _, p := range []string{r.Checkpoint, r.Checkpoint + ".tmp"} {
		if fi, err := os.Stat(p); err == nil {
			skip = append(skip, fi)
		}
	}
	paths, err := r.paths()
	if err != nil {
		return nil, nil, err
	}
	files = &eveFiles{current: eveFile{f, last}}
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
			if pos.ignores(fi, err) {
				continue
			}
			return nil, nil, rotatedError(err)
		}
		if fi, err = old.Stat(); err != nil {
			old.Close()
			return nil, nil, rotatedError(err)
		}
		id, eve := eveID(old), isEve(old) && !slices.ContainsFunc(skip, func(s fs.FileInfo) bool { return os.SameFile(fi, s) })
		old.Close()
		switch {
		case !eve:
		case slices.Contains(pos.Done, id) || fi.ModTime().Before(pos.ModTime):
			done = append(done, id)
		case id == eveID(f): // a copy of eve.json, which is not truncated yet
		case first:
			done = append(done, id)
		default:
			files.rotated = append(files.rotated, rotatedFile{p, fi})
		}
	}
	slices.SortStableFunc(files.rotated, func(a, b rotatedFile) int { return a.info.ModTime().Compare(b.info.ModTime()) })
	return files, done, nil
}

// isEve reports whether f starts with a JSON record, unlike a compressed file.
func isEve(f *os.File) bool {
	var b [1]byte
	_, err := f.ReadAt(b[:], 0)
	return err == nil && b[0] == '{'
}

// eveID identifies a file by its first line, up to eveHeadSize. Unlike the
// inode number it is not reused, and a copy has the same.
func eveID(f io.ReaderAt) string {
	head := make([]byte, eveHeadSize)
	n, _ := f.ReadAt(head, 0)
	line, _, _ := bytes.Cut(head[:n], []byte("\n"))
	h := fnv.New64a()
	h.Write(line)
	return fmt.Sprintf("%016x", h.Sum64())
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

// start opens f at its beginning.
func (t *eveTail) start(f eveFile, done []string) {
	t.open(f.File, evePosition{Inode: inode(f.info), ModTime: f.info.ModTime(), Done: slices.Clone(done)})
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
