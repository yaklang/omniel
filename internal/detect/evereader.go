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
// at that time or later follow it, except those in Done, which were read before
// or were unreadable already when reading first started.
// End is set while the alerts from Offset to End are being stored under Token.
type evePosition struct {
	Inode   uint64    `json:"inode"`
	Offset  int64     `json:"offset"`
	Head    []byte    `json:"head,omitempty"`
	ModTime time.Time `json:"mod_time,omitzero"`
	Done    []string  `json:"done,omitempty"` // eveID and fileKey of each file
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
// reader has caught up once. An eve.json that cannot be read does not count.
// Rotated files that were not read, or that cannot be ruled out, do.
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
	if ctx.Err() == nil && errors.Is(err, errLog) {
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
	var unreadable error // eve.json seems to be the file but cannot be opened
	pos, size := t.pos, int64(-1)
	paths, failed := r.paths()
	for _, p := range paths {
		fi, err := r.stat(p)
		if errors.Is(err, fs.ErrNotExist) || err == nil && !fi.Mode().IsRegular() {
			continue
		}
		if err != nil {
			failed = rotatedError(err)
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			own := inode(fi) == t.pos.Inode && fi.Size() >= t.pos.Offset
			switch {
			case errors.Is(err, fs.ErrNotExist):
			case !errors.Is(err, fs.ErrPermission):
				failed = rotatedError(err)
			case p == filepath.Clean(r.Path):
				if own {
					unreadable = err
				}
			case own || !compressed(p) && !t.pos.passed(fi):
				failed = rotatedError(err) // it may be the file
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
		return failed
	}
	if unreadable != nil && found != nil {
		found.Close()
		return rotatedError(unreadable) // the copy may hold unread lines
	}
	if unreadable != nil && (t.pos.Offset > 0 || len(t.pos.Head) > 0) {
		return logError(unreadable)
	}
	if found == nil {
		return r.reopen(t)
	}
	t.open(found, pos)
	return r.save(t)
}

// reopen starts the file after a position whose own file is gone: the oldest
// one rotated since, or eve.json. Without a position it starts eve.json. No
// file is open afterwards if there is none.
func (r *EveReader) reopen(t *eveTail) error {
	t.close()
	pos := t.pos
	// A copy that locate did not take has nothing left to read.
	pos.Done = append(slices.Clone(pos.Done), eveID(bytes.NewReader(pos.Head)))
	files, done, err := r.newer(nil, pos)
	if err != nil {
		return err
	}
	f, err := files.oldest()
	if err == errMoved {
		return r.reopen(t)
	}
	if err != nil || f.File == nil {
		return err
	}
	t.start(f, done)
	return r.save(t)
}

// unread moves from a file of which nothing was read to the oldest one rotated
// before it since it was opened, if any. Copy-truncate rotation leaves no other
// trace in that case. eve.json need not be readable again for that.
func (r *EveReader) unread(t *eveTail) (bool, error) {
	files, _, err := r.newer(nil, t.pos)
	if errors.Is(err, errUnlisted) {
		return false, nil // eve.json was not renamed, so go on with it
	}
	if err != nil {
		return false, err
	}
	files.current.Close()
	id := eveID(t.f)
	for _, f := range files.rotated {
		if inode(f.info) == t.pos.Inode {
			break // the file itself, so the others follow it
		}
		if f.id == id {
			continue // a copy of it that is not truncated yet
		}
		next, err := f.open()
		if err == errMoved {
			return r.unread(t)
		}
		if err != nil {
			return false, err
		}
		t.close()
		t.start(next, t.pos.Done)
		return true, nil
	}
	return false, nil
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
// and every file rotated since, then switches to the new eve.json. While that
// is missing or cannot be read, it stays on the last rotated file.
func (r *EveReader) follow(ctx context.Context, t *eveTail) (bool, error) {
	if t.f == nil {
		err := r.reopen(t)
		return t.f != nil, err
	}
	if fi, err := os.Stat(r.Path); err == nil && inode(fi) == t.pos.Inode {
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
	defer func() {
		if t.f != files.current.File {
			files.current.Close()
		}
	}()
	next := len(files.rotated)
	if files.current.File != nil {
		if os.SameFile(files.current.info, cur) {
			return false, nil // renamed back
		}
		next++
	}
	if next == 0 {
		return false, files.err
	}
	for i := range next {
		// Pick up lines written to the old file just before the rename, or
		// after it while waiting for the sink.
		var err error
		f := t.f
		for at := int64(-1); err == nil && t.f == f && t.pos.Offset != at; {
			at = t.pos.Offset
			err = r.drain(ctx, t)
		}
		if err == nil && t.f != f {
			return true, r.save(t) // drain moved on, maybe to one of files
		}
		if err == nil {
			err = ctx.Err() // the checkpoint stays on an unfinished file
		}
		to := files.current
		if err == nil && i < len(files.rotated) {
			to, err = files.rotated[i].open()
		}
		if err == errMoved {
			return true, r.save(t)
		}
		if err != nil {
			return false, err
		}
		done = append(done, eveID(t.f))
		if fi, err := t.f.Stat(); err == nil {
			done = append(done, fileKey(fi))
		}
		t.close()
		t.start(to, done)
	}
	return true, r.save(t)
}

type eveFile struct {
	*os.File
	info fs.FileInfo
}

// eveFiles are the files that follow a position. Only current, which is
// eve.json, is open, so that any number of rotated files can wait. It has no
// File while eve.json is missing or, with err set, cannot be read.
type eveFiles struct {
	rotated []rotatedFile // oldest first
	current eveFile
	err     error
}

type rotatedFile struct {
	path string
	info fs.FileInfo
	id   string // eveID
}

// errLog marks an eve.json that cannot be read while no rotated file is known
// to wait.
var errLog = errors.New("eve log not read")

func logError(err error) error { return fmt.Errorf("%w: %w", errLog, err) }

// errUnlisted tells that rotated files cannot be looked for.
var errUnlisted = errors.New("eve log directory not listed")

func rotatedError(err error) error { return fmt.Errorf("rotated eve log not read: %w", err) }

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
		return e.current, e.err
	}
	e.current.Close()
	return e.rotated[0].open()
}

// paths lists eve.json and the files named after it. If the directory cannot be
// listed, it returns eve.json along with the error.
func (r *EveReader) paths() ([]string, error) {
	path := filepath.Clean(r.Path)
	dir, base := filepath.Split(path)
	entries, err := os.ReadDir(filepath.Clean(dir))
	if errors.Is(err, fs.ErrPermission) {
		return []string{path}, fmt.Errorf("%w: %w", errUnlisted, err)
	}
	if err != nil {
		return []string{path}, rotatedError(err)
	}
	var paths []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), base) {
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	return paths, nil
}

// stat describes a file from paths. A symbolic link whose target cannot be
// reached does not exist for the reader, unless it is eve.json itself: nothing
// tells whether the target is a log, and it may never become accessible.
func (r *EveReader) stat(path string) (fs.FileInfo, error) {
	fi, err := os.Stat(path)
	if err != nil && path != filepath.Clean(r.Path) {
		if link, lerr := os.Lstat(path); lerr == nil && link.Mode()&fs.ModeSymlink != 0 {
			return nil, fs.ErrNotExist
		}
	}
	return fi, err
}

// compressed reports whether a rotated file is compressed, going by its name.
// Such files are never read.
func compressed(path string) bool {
	switch filepath.Ext(path) {
	case ".gz", ".bz2", ".xz", ".zst", ".lz4", ".lzma", ".Z", ".zip":
		return true
	}
	return false
}

// passed reports whether fi is known to come before the position without a look
// at its content.
func (p evePosition) passed(fi fs.FileInfo) bool {
	return fi.ModTime().Before(p.ModTime) || slices.Contains(p.Done, fileKey(fi))
}

// newer finds the files that follow pos, except cur, which may be nil. Without
// a position only eve.json follows. done has the files read before that a
// position at the start of eve.json would otherwise take for newer ones.
func (r *EveReader) newer(cur fs.FileInfo, pos evePosition) (files *eveFiles, done []string, err error) {
	files = &eveFiles{}
	defer func() {
		if err != nil {
			files.current.Close()
		}
	}()
	first := pos.ModTime.IsZero()
	since := pos.ModTime
	// Open eve.json before looking for rotated files, so that one rotated
	// in between is not missed.
	f, err := os.Open(r.Path)
	switch {
	case err == nil:
		files.current.File = f
		last, err := f.Stat()
		if err != nil {
			return files, nil, err
		}
		files.current.info = last
		// A late line can make cur newer than eve.json.
		if first || last.ModTime().Before(since) {
			since = last.ModTime()
		}
	case errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE):
		return files, nil, err
	case !errors.Is(err, fs.ErrNotExist):
		files.err = logError(err)
	}
	if first && f == nil {
		return files, nil, nil
	}
	skip := []fs.FileInfo{cur, files.current.info}
	// The checkpoint is JSON too and may be named like a rotated file.
	for _, p := range []string{r.Checkpoint, r.Checkpoint + ".tmp"} {
		if fi, err := os.Stat(p); err == nil {
			skip = append(skip, fi)
		}
	}
	skipped := func(fi fs.FileInfo) bool {
		return slices.ContainsFunc(skip, func(s fs.FileInfo) bool { return os.SameFile(fi, s) })
	}
	paths, err := r.paths()
	if err != nil && !(first && errors.Is(err, errUnlisted)) {
		return files, nil, err
	}
	for _, p := range paths {
		if p == filepath.Clean(r.Path) || compressed(p) {
			continue // if eve.json is newer than current, the next call finds it
		}
		fi, err := r.stat(p)
		if errors.Is(err, fs.ErrNotExist) || err != nil && first {
			continue
		}
		if err != nil {
			return files, nil, rotatedError(err)
		}
		if !fi.Mode().IsRegular() || fi.ModTime().Before(since) || skipped(fi) {
			continue
		}
		old, err := os.Open(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if errors.Is(err, fs.ErrPermission) && (first || pos.passed(fi)) {
			done = append(done, fileKey(fi))
			continue
		}
		if err != nil {
			return files, nil, rotatedError(err)
		}
		if fi, err = old.Stat(); err != nil {
			old.Close()
			return files, nil, rotatedError(err)
		}
		id, eve := eveID(old), isEve(old) && !skipped(fi)
		old.Close()
		switch {
		case !eve:
		case first || pos.passed(fi) || slices.Contains(pos.Done, id):
			done = append(done, id, fileKey(fi))
		case f != nil && id == eveID(f): // a copy of eve.json, which is not truncated yet
		default:
			files.rotated = append(files.rotated, rotatedFile{p, fi, id})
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

// fileKey identifies a file that cannot be read, as long as nothing is written
// to it.
func fileKey(fi fs.FileInfo) string {
	return fmt.Sprintf("%d-%d-%d", inode(fi), fi.ModTime().UnixNano(), fi.Size())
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
