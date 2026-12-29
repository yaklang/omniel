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

// maxEveIDLine caps the first-line bytes hashed by eveID.
const maxEveIDLine = 64 << 10

const eveCheckpointVersion = 1

type eveSkipped struct {
	Inode   uint64    `json:"inode"`
	ModTime time.Time `json:"mod_time"`
	Size    int64     `json:"size"`
}

func skippedOf(fi fs.FileInfo) eveSkipped {
	return eveSkipped{Inode: inode(fi), ModTime: fi.ModTime(), Size: fi.Size()}
}

// evePosition is a read position. Head holds the first bytes read from the
// file, up to eveHeadSize, and HeadID holds the full first-line eveID; together
// they tell when the file was rewritten in place. ModTime is when the file was
// last written, as of the last read; files rotated at that time or later follow
// it, except those in Done, which were read before, and pre-existing unreadable
// archives recorded in Skipped on first start. End is set while the alerts from
// Offset to End are being stored under Token.
type evePosition struct {
	Version int          `json:"version,omitempty"`
	Inode   uint64       `json:"inode"`
	Offset  int64        `json:"offset"`
	Head    []byte       `json:"head,omitempty"`
	HeadID  string       `json:"head_id,omitempty"`
	ModTime time.Time    `json:"mod_time,omitzero"`
	Done    []string     `json:"done,omitempty"`    // eveID of each file
	Skipped []eveSkipped `json:"skipped,omitempty"` // unreadable archives skipped on first start
	End     int64        `json:"end,omitempty"`
	Token   string       `json:"token,omitempty"`
}

func (p evePosition) isSkipped(fi fs.FileInfo) bool {
	ino, mod, sz := inode(fi), fi.ModTime(), fi.Size()
	return slices.ContainsFunc(p.Skipped, func(s eveSkipped) bool {
		return s.Inode == ino && s.Size == sz && s.ModTime.Equal(mod)
	})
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
// reader has caught up once. Errors leave the last confirmed time unchanged.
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
	return r.run(ctx)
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
	if t.pos.Version < eveCheckpointVersion {
		if err := r.migrateCheckpoint(t); err != nil {
			return err
		}
	}
	return r.locate(t)
}

// migrateCheckpoint upgrades a version-0 checkpoint whose Done list used
// 256-byte first-line hashes to full-line eveIDs for equal-mtime rotated files.
func (r *EveReader) migrateCheckpoint(t *eveTail) error {
	if len(t.pos.Done) == 0 {
		t.pos.Version = eveCheckpointVersion
		return nil
	}
	want := make(map[string]int, len(t.pos.Done))
	for _, id := range t.pos.Done {
		want[id]++
	}
	paths, err := r.matchingPaths()
	if err != nil {
		return err
	}
	var skip []fs.FileInfo
	for _, p := range []string{r.Checkpoint, r.Checkpoint + ".tmp"} {
		if fi, err := os.Stat(p); err == nil {
			skip = append(skip, fi)
		}
	}
	cleanPath := filepath.Clean(r.Path)
	migrated := make([]string, 0, len(t.pos.Done))
	for _, p := range paths {
		if p == cleanPath {
			continue
		}
		fi, err := os.Stat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() || !fi.ModTime().Equal(t.pos.ModTime) {
			continue
		}
		if inode(fi) == t.pos.Inode || t.pos.isSkipped(fi) {
			continue
		}
		if slices.ContainsFunc(skip, func(s fs.FileInfo) bool { return os.SameFile(fi, s) }) {
			continue
		}
		f, err := os.Open(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !isEve(f) {
			f.Close()
			continue
		}
		legacy := eveIDLegacy(f)
		full := eveID(f)
		f.Close()
		if want[legacy] > 0 {
			if !slices.Contains(migrated, full) {
				migrated = append(migrated, full)
				want[legacy]--
			}
		}
	}
	for _, id := range t.pos.Done {
		if want[id] > 0 {
			if !slices.Contains(migrated, id) {
				migrated = append(migrated, id)
			}
			want[id]--
		}
	}
	t.pos.Done = migrated
	t.pos.Version = eveCheckpointVersion
	return nil
}

// locate opens the file that holds the position: its own or, after
// copy-truncate rotation, the copy. If both are gone, reading goes on with the
// next file.
func (r *EveReader) locate(t *eveTail) error {
	t.close()
	var found *os.File
	var openErr error
	pos, size := t.pos, int64(-1)
	paths, err := r.matchingPaths()
	if err != nil {
		return err
	}
	for _, p := range paths {
		fi, err := os.Stat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			if found != nil {
				found.Close()
			}
			return err
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		if inode(fi) != t.pos.Inode && t.pos.isSkipped(fi) {
			continue
		}
		f, err := os.Open(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			if inode(fi) == t.pos.Inode {
				if found != nil {
					found.Close()
				}
				return err
			}
			if !fi.ModTime().Before(t.pos.ModTime) && openErr == nil {
				openErr = err
			}
			continue
		}
		fi, err = f.Stat()
		switch {
		case err != nil || !t.pos.startsIn(f):
		case inode(fi) == t.pos.Inode && fi.Size() >= t.pos.Offset:
			found.Close()
			t.open(f, t.pos)
			return r.save(t)
		// The most complete copy. It can miss lines read before the truncation.
		case inode(fi) != t.pos.Inode && len(t.pos.Head) > 0 && fi.Size() > size:
			f, found = found, f
			size = fi.Size()
			pos.Inode, pos.Offset = inode(fi), min(t.pos.Offset, size)
		}
		f.Close()
	}
	if openErr != nil {
		if found != nil {
			found.Close()
		}
		return openErr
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
	if pos.HeadID != "" {
		pos.Done = append(slices.Clone(pos.Done), pos.HeadID)
	} else if len(pos.Head) > 0 && (len(pos.Head) < eveHeadSize || bytes.Contains(pos.Head, []byte("\n"))) {
		pos.Done = append(slices.Clone(pos.Done), eveID(bytes.NewReader(pos.Head)))
	}
	skipRotated := t.pos.ModTime.IsZero()
	plan, err := r.planNewer(nil, pos, skipRotated)
	if err != nil || plan.current.File == nil {
		return err
	}
	if !skipRotated && len(plan.rotated) > 0 {
		next, err := openCandidate(plan.rotated[0])
		plan.current.Close()
		if err != nil {
			if errors.Is(err, errCandidateGone) {
				return nil
			}
			return err
		}
		t.start(next, plan.done, plan.skipped)
		return r.save(t)
	}
	t.start(plan.current, plan.done, plan.skipped)
	return r.save(t)
}

// unread moves from an eve.json of which nothing was read to the oldest file
// rotated since it was opened, if any. Copy-truncate rotation leaves no other
// trace in that case.
func (r *EveReader) unread(t *eveTail) (bool, error) {
	plan, err := r.planNewer(nil, t.pos, false)
	if err != nil {
		return false, err
	}
	if plan.current.File == nil {
		return false, nil
	}
	defer plan.current.Close()
	if len(plan.rotated) == 0 || inode(plan.current.info) != t.pos.Inode {
		return false, nil
	}
	next, err := openCandidate(plan.rotated[0])
	if err != nil {
		if errors.Is(err, errCandidateGone) {
			return false, nil
		}
		return false, err
	}
	t.close()
	t.start(next, t.pos.Done, plan.skipped)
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
		if end == 0 && t.pos.HeadID == "" {
			t.pos.HeadID = eveID(bytes.NewReader(line))
		}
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
	plan, err := r.planNewer(cur, pos, false)
	if err != nil || plan.current.File == nil {
		return false, err
	}
	done := plan.done
	switched := false
	finishCur := func() error {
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
		return err
	}
	for _, c := range plan.rotated {
		if err := finishCur(); err != nil {
			plan.current.Close()
			return switched, err
		}
		next, err := openCandidate(c)
		if err != nil {
			plan.current.Close()
			if errors.Is(err, errCandidateGone) {
				return true, r.save(t)
			}
			return switched, err
		}
		if t.f != nil {
			done = append(done, eveID(t.f))
		}
		t.close()
		t.start(next, done, plan.skipped)
		switched = true
	}
	if err := finishCur(); err != nil {
		plan.current.Close()
		return switched, err
	}
	if t.f != nil {
		done = append(done, eveID(t.f))
	}
	t.close()
	t.start(plan.current, done, plan.skipped)
	return true, r.save(t)
}

type eveFile struct {
	*os.File
	info fs.FileInfo
}

type eveCandidate struct {
	path  string
	inode uint64
}

type evePlan struct {
	rotated []eveCandidate // oldest first, opened one at a time by the caller
	current eveFile
	done    []string
	skipped []eveSkipped // unreadable archives skipped on first start
}

var errCandidateGone = errors.New("rotated eve file disappeared or changed")

func openCandidate(c eveCandidate) (eveFile, error) {
	f, err := os.Open(c.path)
	if errors.Is(err, fs.ErrNotExist) {
		return eveFile{}, errCandidateGone
	}
	if err != nil {
		return eveFile{}, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return eveFile{}, err
	}
	if inode(fi) != c.inode {
		f.Close()
		return eveFile{}, errCandidateGone
	}
	return eveFile{f, fi}, nil
}

// matchingPaths lists files in r.Path's directory whose name starts with
// filepath.Base(r.Path), propagating directory read errors such as EMFILE.
func (r *EveReader) matchingPaths() ([]string, error) {
	clean := filepath.Clean(r.Path)
	dir, base := filepath.Dir(clean), filepath.Base(clean)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(entries))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), base) {
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	return paths, nil
}

// planNewer finds the files that follow pos, except cur (which may be nil):
// the rotated ones, oldest first (kept closed until read), and the opened
// eve.json. It returns an empty plan while eve.json is missing. Candidate
// files are inspected one descriptor at a time and open/directory errors are
// returned so unreadable files are not skipped past the checkpoint. When
// skipRotated is true (first start without a checkpoint), archives older than
// eve.json are skipped without opening and unreadable pre-existing archives do
// not block startup.
func (r *EveReader) planNewer(cur fs.FileInfo, pos evePosition, skipRotated bool) (evePlan, error) {
	// Open eve.json before looking for rotated files, so that one rotated
	// in between is not missed.
	f, err := os.Open(r.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return evePlan{}, nil
	}
	if err != nil {
		return evePlan{}, err
	}
	last, err := f.Stat()
	if err != nil {
		f.Close()
		return evePlan{}, err
	}
	lastID := eveID(f)
	// A late line can make cur newer than eve.json. On first start, files
	// older than eve.json cannot be rotated since it was opened.
	since := pos.ModTime
	if skipRotated || last.ModTime().Before(since) {
		since = last.ModTime()
	}
	skip := []fs.FileInfo{cur, last}
	// The checkpoint is JSON too and may be named like a rotated file.
	for _, p := range []string{r.Checkpoint, r.Checkpoint + ".tmp"} {
		if fi, err := os.Stat(p); err == nil {
			skip = append(skip, fi)
		}
	}
	paths, err := r.matchingPaths()
	if err != nil {
		f.Close()
		return evePlan{}, err
	}
	type candidate struct {
		path string
		info fs.FileInfo
	}
	var candidates []candidate
	plan := evePlan{current: eveFile{f, last}}
	cleanPath := filepath.Clean(r.Path)
	for _, p := range paths {
		if p == cleanPath {
			continue // if it is newer than last, the next call finds it
		}
		fi, err := os.Stat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			f.Close()
			return evePlan{}, err
		}
		if !fi.Mode().IsRegular() || fi.ModTime().Before(since) {
			continue
		}
		if slices.ContainsFunc(skip, func(s fs.FileInfo) bool { return os.SameFile(fi, s) }) {
			continue
		}
		if pos.isSkipped(fi) {
			plan.skipped = append(plan.skipped, skippedOf(fi))
			continue
		}
		candidates = append(candidates, candidate{p, fi})
	}
	slices.SortStableFunc(candidates, func(a, b candidate) int {
		return a.info.ModTime().Compare(b.info.ModTime())
	})
	for _, c := range candidates {
		old, err := os.Open(c.path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			if skipRotated && errors.Is(err, fs.ErrPermission) {
				plan.skipped = append(plan.skipped, skippedOf(c.info))
				continue
			}
			f.Close()
			return evePlan{}, err
		}
		fi, err := old.Stat()
		if err != nil {
			old.Close()
			f.Close()
			return evePlan{}, err
		}
		if slices.ContainsFunc(skip, func(s fs.FileInfo) bool { return os.SameFile(fi, s) }) || !isEve(old) {
			old.Close()
			continue
		}
		id := eveID(old)
		old.Close()
		if slices.Contains(pos.Done, id) || fi.ModTime().Before(pos.ModTime) {
			plan.done = append(plan.done, id)
			continue
		}
		if id == lastID {
			continue // a copy of eve.json, which is not truncated yet
		}
		if skipRotated {
			plan.done = append(plan.done, id)
			continue
		}
		plan.rotated = append(plan.rotated, eveCandidate{path: c.path, inode: inode(fi)})
	}
	return plan, nil
}

// isEve reports whether f starts with a JSON record, unlike a compressed file.
func isEve(f *os.File) bool {
	var b [1]byte
	_, err := f.ReadAt(b[:], 0)
	return err == nil && b[0] == '{'
}

// eveID identifies a file by its first line, up to maxEveIDLine. Unlike the
// inode number it is not reused, and a copy has the same.
func eveID(f io.ReaderAt) string {
	h := fnv.New64a()
	var buf [4096]byte
	var off int64
	for off < maxEveIDLine {
		n, err := f.ReadAt(buf[:min(len(buf), maxEveIDLine-int(off))], off)
		if n > 0 {
			line, _, found := bytes.Cut(buf[:n], []byte("\n"))
			h.Write(line)
			if found {
				break
			}
			off += int64(n)
		}
		if err != nil {
			break
		}
	}
	return fmt.Sprintf("%016x", h.Sum64())
}

// eveIDLegacy computes the pre-version-1 first-line hash truncated to
// eveHeadSize bytes, used only when migrating legacy checkpoints.
func eveIDLegacy(f io.ReaderAt) string {
	var head [eveHeadSize]byte
	n, _ := f.ReadAt(head[:], 0)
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
func (t *eveTail) start(f eveFile, done []string, skipped []eveSkipped) {
	t.open(f.File, evePosition{
		Version: eveCheckpointVersion,
		Inode:   inode(f.info),
		ModTime: f.info.ModTime(),
		Done:    slices.Clone(done),
		Skipped: slices.Clone(skipped),
	})
}

func (t *eveTail) open(f *os.File, pos evePosition) {
	pos.Version = eveCheckpointVersion
	if len(pos.Head) == 0 && pos.Offset > 0 {
		// Checkpoint written before Head existed.
		pos.Head = make([]byte, min(pos.Offset, eveHeadSize))
		n, _ := f.ReadAt(pos.Head, 0)
		pos.Head = pos.Head[:n]
	}
	fi, err := f.Stat()
	if err == nil && fi.Size() < pos.Offset {
		pos = evePosition{Version: eveCheckpointVersion, Inode: pos.Inode, Skipped: slices.Clone(pos.Skipped)}
	}
	if _, err := f.Seek(pos.Offset, io.SeekStart); err != nil {
		pos = evePosition{Version: eveCheckpointVersion, Inode: pos.Inode, Skipped: slices.Clone(pos.Skipped)}
	}
	if err == nil && pos.ModTime.IsZero() {
		pos.ModTime = fi.ModTime()
	}
	if pos.HeadID == "" && (pos.Offset > 0 || pos.End > 0) {
		pos.HeadID = eveID(f)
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
	if !bytes.Equal(head[:n], p.Head) {
		return false
	}
	if p.HeadID != "" {
		return eveID(f) == p.HeadID
	}
	return true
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
