package files

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Vault keeps file contents under dir/<first two hex digits>/<sha256>, one
// copy per SHA-256. When the total passes maxBytes the oldest files are
// deleted first.
type Vault struct {
	dir      string
	maxBytes int64

	// write creates temporary files; tests replace it.
	write func(hash string, content []byte) (name string, written int64, err error)

	mu    sync.Mutex
	used  int64
	sizes map[string]int64
	order []string // stored hashes, oldest first
}

// OpenVault indexes the files already in dir, puts back files whose eviction
// was interrupted and removes leftovers of interrupted writes.
func OpenVault(dir string, maxBytes int64) (*Vault, error) {
	return OpenVaultWithRetention(dir, maxBytes, false)
}

// MaxBytes returns the effective capacity of the vault.
func (v *Vault) MaxBytes() int64 { return v.maxBytes }

// OpenVaultWithRetention raises the capacity to fit existing files when
// keepExisting is set.
func OpenVaultWithRetention(dir string, maxBytes int64, keepExisting bool) (*Vault, error) {
	if maxBytes <= 0 {
		return nil, errors.New("files: vault size must be positive")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// WalkDir does not follow a root that is a symbolic link.
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	v := &Vault{dir: dir, maxBytes: maxBytes, sizes: map[string]int64{}}
	v.write = v.writeTemp
	type found struct {
		hash string
		size int64
		mod  time.Time
	}
	var all []found
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name := d.Name()
		if hash, ok := strings.CutPrefix(name, evictedPrefix); ok && validSHA256(hash) && filepath.Dir(path) == v.subdir(hash) {
			if _, err := os.Lstat(v.path(hash)); errors.Is(err, fs.ErrNotExist) {
				if err := os.Rename(path, v.path(hash)); err != nil {
					slog.Warn("vault file not put back", "sha256", hash, "err", err)
					return nil
				}
				name, path = hash, v.path(hash)
			}
		}
		if strings.HasPrefix(name, ".tmp-") {
			// Not part of the index, so it may stay until the next start.
			if err := os.Remove(path); err != nil {
				slog.Warn("temporary vault file not removed", "err", err)
			}
			return nil
		}
		info, err := os.Lstat(path)
		if err != nil || !validSHA256(name) || filepath.Dir(path) != v.subdir(name) {
			return err
		}
		all = append(all, found{name, info.Size(), info.ModTime()})
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(all, func(a, b found) int { return a.mod.Compare(b.mod) })
	for _, f := range all {
		v.add(f.hash, f.size)
	}
	if keepExisting {
		v.maxBytes = max(v.maxBytes, v.used)
	} else if err := v.evict(0); err != nil {
		slog.Warn("file vault over its size limit", "dir", dir, "err", err)
	}
	return v, nil
}

func (v *Vault) subdir(hash string) string { return filepath.Join(v.dir, hash[:2]) }

func (v *Vault) path(hash string) string { return filepath.Join(v.subdir(hash), hash) }

func (v *Vault) add(hash string, size int64) {
	v.sizes[hash] = size
	v.order = append(v.order, hash)
	v.used += size
}

// evictedPrefix marks a file that is about to be deleted. Its name starts like
// a temporary file's, so it is never taken for stored content.
const evictedPrefix = ".tmp-evicted-"

// maxBackupBytes bounds the memory that holds files deleted to free disk space
// until the new file is in place. When more would have to go, Put fails.
const maxBackupBytes = 64 << 20

func (v *Vault) evictedPath(hash string) string {
	return filepath.Join(v.subdir(hash), evictedPrefix+hash)
}

// stage renames the oldest files out of the way until they add up to need
// bytes. Files that cannot be moved stay. The caller must discard or unstage
// the result, even when it is too small and stage fails.
func (v *Vault) stage(need int64) (staged []string, err error) {
	var freed int64
	var failed error
	for _, hash := range v.order {
		if freed >= need {
			break
		}
		fi, err := os.Lstat(v.path(hash))
		if err == nil && !fi.Mode().IsRegular() {
			err = fmt.Errorf("%s is not a regular file", v.path(hash))
		}
		if err == nil {
			err = os.Rename(v.path(hash), v.evictedPath(hash))
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			failed = err
			continue
		}
		staged = append(staged, hash)
		freed += v.sizes[hash]
	}
	if freed < need {
		return staged, fmt.Errorf("files: no room in the vault: %w", failed)
	}
	return staged, nil
}

// unstage moves staged files back.
func (v *Vault) unstage(staged []string) error {
	var errs []error
	for _, hash := range staged {
		if err := os.Rename(v.evictedPath(hash), v.path(hash)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// discard deletes staged files.
func (v *Vault) discard(staged []string) {
	for _, hash := range staged {
		if err := os.Remove(v.evictedPath(hash)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("evicted vault file not removed", "sha256", hash, "err", err)
		}
	}
	v.drop(staged)
}

// drop takes hashes, which must be in the order of v.order, out of the index.
func (v *Vault) drop(hashes []string) {
	kept := v.order[:0]
	i := 0
	for ; len(hashes) > 0; i++ {
		hash := v.order[i]
		if hash != hashes[0] {
			kept = append(kept, hash)
			continue
		}
		hashes = hashes[1:]
		v.used -= v.sizes[hash]
		delete(v.sizes, hash)
	}
	// Move the kept hashes up to the rest, without copying the rest.
	i -= len(kept)
	copy(v.order[i:], kept)
	v.order = v.order[i:]
}

// evict deletes the oldest files until size more bytes fit. Files it cannot
// delete stay stored; it fails when they leave too little room. It runs
// under mu, or before the vault is shared.
func (v *Vault) evict(size int64) error {
	staged, err := v.stage(v.used + size - v.maxBytes)
	v.discard(staged)
	return err
}

// backup is a deleted file that can be written again.
type backup struct {
	hash    string
	content []byte
	modTime time.Time
}

// freeDisk deletes the oldest files until need bytes of disk space are free or
// their contents exceed budget. It skips files that cannot be read back or
// deleted, and those being downloaded or linked elsewhere, which would keep
// their space. It runs under mu.
func (v *Vault) freeDisk(need, budget int64) (deleted []backup, err error) {
	var gone []string
	for _, hash := range v.order {
		if need <= 0 || v.sizes[hash] > budget {
			break
		}
		b, disk, rerr := v.removeIdle(hash)
		if errors.Is(rerr, fs.ErrNotExist) {
			gone = append(gone, hash)
			continue
		}
		if rerr != nil {
			err = rerr
			continue
		}
		gone = append(gone, hash)
		deleted = append(deleted, b)
		need -= disk
		budget -= int64(len(b.content))
	}
	v.drop(gone)
	return deleted, err
}

// removeIdle reads and deletes a file no download has open. It returns the
// disk space the file took.
func (v *Vault) removeIdle(hash string) (b backup, disk int64, err error) {
	f, err := os.Open(v.path(hash))
	if err != nil {
		return b, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return b, 0, err
	}
	if fi.Size() != v.sizes[hash] {
		return b, 0, fmt.Errorf("files: size of %s changed", hash)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); errors.Is(err, syscall.EWOULDBLOCK) {
		return b, 0, fmt.Errorf("files: %s is being read", hash)
	}
	disk = fi.Size()
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if st.Nlink > 1 {
			return b, 0, fmt.Errorf("files: %s has other links", hash)
		}
		disk = max(disk, st.Blocks*512)
	}
	content := make([]byte, fi.Size())
	if _, err := io.ReadFull(f, content); err != nil {
		return b, 0, err
	}
	if err := os.Remove(v.path(hash)); err != nil {
		return b, 0, err
	}
	return backup{hash, content, fi.ModTime()}, disk, nil
}

// restore writes deleted files again. order is the index before they were
// deleted. It runs under mu.
func (v *Vault) restore(order []string, deleted []backup) error {
	if len(deleted) == 0 {
		return nil
	}
	var errs []error
	for _, b := range deleted {
		tmp, _, err := v.writeTemp(b.hash, b.content)
		if err == nil {
			// The modification time orders the files after a restart.
			err = os.Chtimes(tmp, b.modTime, b.modTime)
			if err == nil {
				err = os.Rename(tmp, v.path(b.hash))
			}
			if err != nil {
				os.Remove(tmp)
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("files: %s not restored: %w", b.hash, err))
			continue
		}
		v.sizes[b.hash] = int64(len(b.content))
		v.used += int64(len(b.content))
	}
	v.order = slices.DeleteFunc(order, func(hash string) bool {
		_, ok := v.sizes[hash]
		return !ok
	})
	return errors.Join(errs...)
}

// checkTarget reports what would keep a file from being renamed to hash, before
// anything is deleted for it.
func (v *Vault) checkTarget(hash string) error {
	fi, err := os.Lstat(v.path(hash))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("files: %s is not a regular file", v.path(hash))
	}
	return err
}

// writeTemp writes content to a temporary file next to where hash is stored.
// When it fails, written tells how much fit.
func (v *Vault) writeTemp(hash string, content []byte) (name string, written int64, err error) {
	sub := v.subdir(hash)
	if err := os.MkdirAll(sub, 0o700); err != nil {
		return "", 0, err
	}
	tmp, err := os.CreateTemp(sub, ".tmp-*")
	if err != nil {
		return "", 0, err
	}
	n, err := tmp.Write(content)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp.Name())
		return "", int64(n), err
	}
	return tmp.Name(), int64(n), nil
}

func isNoSpace(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

// Put stores content as hash, which must be its SHA-256. It reports false
// when the vault already holds it. The oldest files make room, also when the
// disk is full; they are kept when the new file cannot be stored. Calls must
// not overlap.
func (v *Vault) Put(hash string, content []byte) (bool, error) {
	if !validSHA256(hash) {
		return false, fmt.Errorf("files: invalid SHA-256 %q", hash)
	}
	size := int64(len(content))
	if size > v.maxBytes {
		return false, fmt.Errorf("files: %d bytes exceed the vault size", len(content))
	}
	if v.Has(hash) {
		return false, nil
	}
	if err := v.checkTarget(hash); err != nil {
		return false, err
	}
	_, err := os.Lstat(v.subdir(hash))
	newDir := errors.Is(err, fs.ErrNotExist)
	var order []string
	var deleted []backup
	budget := int64(maxBackupBytes)
	tmp, written, err := v.write(hash, content)
	for isNoSpace(err) {
		if order == nil {
			order = v.Hashes()
		}
		need := int64(1) // unknown, so one file at a time
		if written > 0 && written < size {
			need = size - written
		}
		v.mu.Lock()
		more, ferr := v.freeDisk(need, budget)
		v.mu.Unlock()
		if len(more) == 0 {
			err = errors.Join(err, ferr)
			break
		}
		for _, b := range more {
			budget -= int64(len(b.content))
		}
		deleted = append(deleted, more...)
		tmp, written, err = v.write(hash, content)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err == nil {
		err = v.commit(tmp, hash, size)
	}
	if err != nil {
		if newDir {
			// It takes disk space that the deleted files need.
			os.Remove(v.subdir(hash))
		}
		return false, errors.Join(err, v.restore(order, deleted))
	}
	return true, nil
}

// commit moves tmp into place and deletes the files that no longer fit. If it
// fails, tmp is gone and every stored file is still there. It runs under mu.
func (v *Vault) commit(tmp, hash string, size int64) error {
	staged, err := v.stage(v.used + size - v.maxBytes)
	if err == nil {
		err = os.Rename(tmp, v.path(hash))
	}
	if err != nil {
		os.Remove(tmp)
		return errors.Join(err, v.unstage(staged))
	}
	v.discard(staged)
	v.add(hash, size)
	return nil
}

// Has reports whether the vault holds hash.
func (v *Vault) Has(hash string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	_, ok := v.sizes[hash]
	return ok
}

// Hashes returns the SHA-256 of every stored file, none when v is nil.
func (v *Vault) Hashes() []string {
	if v == nil {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return slices.Clone(v.order)
}

// Open returns the stored content of hash, fs.ErrNotExist when absent.
func (v *Vault) Open(hash string) (*os.File, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.sizes[hash]; !ok {
		return nil, fs.ErrNotExist
	}
	f, err := os.Open(v.path(hash))
	if err != nil {
		return nil, err
	}
	// Released on close. Without it freeDisk may delete the file while it is
	// open, which is safe but frees no space.
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	return f, nil
}

// Usage returns the stored files and their total size.
func (v *Vault) Usage() (files int, bytes int64) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.sizes), v.used
}

func validSHA256(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
