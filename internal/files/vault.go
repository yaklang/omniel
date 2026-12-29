package files

import (
	"encoding/hex"
	"errors"
	"fmt"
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

	// writeTempFn overrides temporary file creation in tests.
	writeTempFn func(hash string, content []byte) (string, error)

	mu    sync.Mutex
	used  int64
	sizes map[string]int64
	order []string // stored hashes, oldest first
}

// OpenVault indexes the files already in dir and removes leftovers of
// interrupted writes.
func OpenVault(dir string, maxBytes int64) (*Vault, error) {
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
		if strings.HasPrefix(name, ".tmp-") {
			// Not part of the index, so it may stay until the next start.
			if err := os.Remove(path); err != nil {
				slog.Warn("temporary vault file not removed", "err", err)
			}
			return nil
		}
		info, err := d.Info()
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
	if err := v.evict(0); err != nil {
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

const maxRollbackBytes = 64 << 20

type evictedFile struct {
	hash      string
	size      int64
	mode      fs.FileMode
	modTime   time.Time
	content   []byte
	afterHash string // last kept hash preceding this file in v.order, or ""
}

func diskBytes(fi fs.FileInfo, fallback int64) int64 {
	sz := fallback
	if fi != nil {
		if fi.Size() > sz {
			sz = fi.Size()
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Blocks > 0 {
			if blocks := st.Blocks * 512; blocks > sz {
				sz = blocks
			}
		}
	}
	return max(sz, 1)
}

// evictBytes deletes the oldest files until at least need bytes are freed or
// every stored file has been tried. Files it cannot delete stay stored. It runs
// under mu, or before the vault is shared.
func (v *Vault) evictBytes(need int64) (removed int, failed error) {
	if need <= 0 {
		return 0, nil
	}
	kept := v.order[:0]
	var freed int64
	tried := 0
	for ; freed < need && tried < len(v.order); tried++ {
		hash := v.order[tried]
		err := os.Remove(v.path(hash))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			kept, failed = append(kept, hash), err
			continue
		}
		sz := v.sizes[hash]
		v.used -= sz
		freed += sz
		removed++
		delete(v.sizes, hash)
	}
	// Move the kept files up to the untried ones, without copying those.
	tried -= len(kept)
	copy(v.order[tried:], kept)
	v.order = v.order[tried:]
	return removed, failed
}

// evictForSpace deletes the oldest files until at least need bytes of disk
// space are freed, every stored file has been tried, or the next file cannot
// be backed up within backupBudget. Files that cannot be backed up or deleted
// stay on disk and in the index. It runs under mu.
func (v *Vault) evictForSpace(need int64, backupBudget int64) (removed int, backed []evictedFile, failed error) {
	if need <= 0 {
		return 0, nil, nil
	}
	kept := v.order[:0]
	var freed, backedBytes int64
	tried := 0
	for ; freed < need && tried < len(v.order); tried++ {
		hash := v.order[tried]
		p := v.path(hash)
		sz := v.sizes[hash]
		fi, err := os.Stat(p)
		if errors.Is(err, fs.ErrNotExist) {
			v.used -= sz
			delete(v.sizes, hash)
			continue
		}
		if err != nil {
			failed = err
			break
		}
		if !fi.Mode().IsRegular() {
			failed = &os.PathError{Op: "read", Path: p, Err: syscall.EINVAL}
			break
		}
		if backedBytes+max(sz, fi.Size()) > backupBudget {
			break
		}
		data, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			v.used -= sz
			delete(v.sizes, hash)
			continue
		}
		if err != nil {
			failed = err
			break
		}
		if backedBytes+int64(len(data)) > backupBudget {
			break
		}
		err = os.Remove(p)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			kept, failed = append(kept, hash), err
			continue
		}
		if err == nil {
			var afterHash string
			if len(kept) > 0 {
				afterHash = kept[len(kept)-1]
			}
			backed = append(backed, evictedFile{
				hash:      hash,
				size:      sz,
				mode:      fi.Mode().Perm(),
				modTime:   fi.ModTime(),
				content:   data,
				afterHash: afterHash,
			})
			backedBytes += int64(len(data))
			freed += diskBytes(fi, sz)
			removed++
		}
		v.used -= sz
		delete(v.sizes, hash)
	}
	// Move the kept files up to the untried ones, without copying those.
	tried -= len(kept)
	copy(v.order[tried:], kept)
	v.order = v.order[tried:]
	return removed, backed, failed
}

// restoreEvicted writes backed-up files back to disk and restores them to the
// vault index in their original order. It runs under mu.
func (v *Vault) restoreEvicted(evicted []evictedFile) error {
	if len(evicted) == 0 {
		return nil
	}
	var errs []error
	restored := make([]evictedFile, 0, len(evicted))
	for _, e := range evicted {
		if err := os.MkdirAll(v.subdir(e.hash), 0o700); err != nil {
			errs = append(errs, err)
			continue
		}
		p := v.path(e.hash)
		perm := e.mode
		if perm == 0 {
			perm = 0o600
		}
		if err := os.WriteFile(p, e.content, perm); err != nil {
			os.Remove(p)
			errs = append(errs, err)
			continue
		}
		if !e.modTime.IsZero() {
			_ = os.Chtimes(p, e.modTime, e.modTime)
		}
		v.sizes[e.hash] = e.size
		v.used += e.size
		restored = append(restored, e)
	}
	if len(restored) > 0 {
		allFront := true
		for _, e := range restored {
			if e.afterHash != "" {
				allFront = false
				break
			}
		}
		if allFront {
			front := make([]string, len(restored))
			for i, e := range restored {
				front[i] = e.hash
			}
			v.order = append(front, v.order...)
		} else {
			for i := len(restored) - 1; i >= 0; i-- {
				e := restored[i]
				idx := 0
				if e.afterHash != "" {
					if pos := slices.Index(v.order, e.afterHash); pos >= 0 {
						idx = pos + 1
					}
				}
				v.order = slices.Insert(v.order, idx, e.hash)
			}
		}
	}
	return errors.Join(errs...)
}

// checkTarget verifies that the target path and its shard directory can hold
// a regular file before any eviction occurs.
func (v *Vault) checkTarget(hash string) error {
	sub := v.subdir(hash)
	if fi, err := os.Stat(sub); err == nil {
		if !fi.IsDir() {
			return &os.PathError{Op: "mkdir", Path: sub, Err: syscall.ENOTDIR}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	dst := v.path(hash)
	if fi, err := os.Lstat(dst); err == nil {
		if fi.IsDir() {
			return &os.PathError{Op: "rename", Path: dst, Err: syscall.EISDIR}
		}
		if !fi.Mode().IsRegular() {
			return &os.PathError{Op: "rename", Path: dst, Err: syscall.EEXIST}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// evict deletes the oldest files until size more bytes fit. Files it cannot
// delete stay stored; it fails when they leave too little room. It runs
// under mu, or before the vault is shared.
func (v *Vault) evict(size int64) error {
	need := v.used + size - v.maxBytes
	if need <= 0 {
		return nil
	}
	_, failed := v.evictBytes(need)
	if v.used+size > v.maxBytes {
		return fmt.Errorf("files: no room in the vault: %w", failed)
	}
	return nil
}

func (v *Vault) writeTemp(hash string, content []byte) (string, error) {
	if v.writeTempFn != nil {
		return v.writeTempFn(hash, content)
	}
	name, _, err := v.writeTempFile(hash, content)
	return name, err
}

func (v *Vault) writeTempProgress(hash string, content []byte) (string, int64, error) {
	if v.writeTempFn != nil {
		name, err := v.writeTempFn(hash, content)
		return name, 0, err
	}
	return v.writeTempFile(hash, content)
}

func (v *Vault) writeTempFile(hash string, content []byte) (string, int64, error) {
	sub := v.subdir(hash)
	if err := os.MkdirAll(sub, 0o700); err != nil {
		return "", 0, err
	}
	tmp, err := os.CreateTemp(sub, ".tmp-*")
	if err != nil {
		return "", 0, err
	}
	name := tmp.Name()
	n, err := tmp.Write(content)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(name)
		return "", int64(n), err
	}
	return name, int64(n), nil
}

func isNoSpace(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

// Put stores content as hash, which must be its SHA-256. It reports false
// when the vault already holds it. Calls must not overlap.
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
	var evicted []evictedFile
	var backedBytes int64
	var evictErr error
	tmpPath, written, err := v.writeTempProgress(hash, content)
	for isNoSpace(err) {
		need := int64(1)
		if written > 0 && written < size {
			need = size - written
		}
		v.mu.Lock()
		removed, backed, failed := v.evictForSpace(need, max(maxRollbackBytes-backedBytes, 0))
		v.mu.Unlock()
		for _, e := range backed {
			backedBytes += int64(len(e.content))
		}
		evicted = append(evicted, backed...)
		if removed == 0 {
			evictErr = failed
			break
		}
		tmpPath, written, err = v.writeTempProgress(hash, content)
	}
	if err != nil {
		var restoreErr error
		if len(evicted) > 0 {
			v.mu.Lock()
			restoreErr = v.restoreEvicted(evicted)
			v.mu.Unlock()
		}
		return false, errors.Join(err, evictErr, restoreErr)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := os.Rename(tmpPath, v.path(hash)); err != nil {
		os.Remove(tmpPath)
		return false, errors.Join(err, v.restoreEvicted(evicted))
	}
	if err := v.evict(size); err != nil {
		os.Remove(v.path(hash))
		return false, errors.Join(err, v.restoreEvicted(evicted))
	}
	v.add(hash, size)
	return true, nil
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
	if !validSHA256(hash) || !v.Has(hash) {
		return nil, fs.ErrNotExist
	}
	return os.Open(v.path(hash))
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
