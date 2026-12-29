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
	hash    string
	size    int64
	modTime time.Time
	content []byte
}

// evictBytes deletes the oldest files until at least need bytes are freed or
// every stored file has been tried. Files it cannot delete stay stored. It runs
// under mu, or before the vault is shared.
func (v *Vault) evictBytes(need int64) (removed int, failed error) {
	removed, _, failed = v.evictBytesBackup(need, 0)
	return removed, failed
}

// evictBytesBackup works like evictBytes and keeps up to backupBudget bytes of
// evicted file contents in memory so they can be restored if a commit fails.
func (v *Vault) evictBytesBackup(need int64, backupBudget int64) (removed int, backed []evictedFile, failed error) {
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
		var rec evictedFile
		var haveBackup bool
		if backupBudget > 0 && backedBytes+sz <= backupBudget {
			if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
				if data, err := os.ReadFile(p); err == nil {
					rec = evictedFile{hash: hash, size: sz, modTime: fi.ModTime(), content: data}
					haveBackup = true
				}
			}
		}
		err := os.Remove(p)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			kept, failed = append(kept, hash), err
			continue
		}
		if err == nil && haveBackup {
			backed = append(backed, rec)
			backedBytes += sz
		}
		v.used -= sz
		freed += sz
		removed++
		delete(v.sizes, hash)
	}
	// Move the kept files up to the untried ones, without copying those.
	tried -= len(kept)
	copy(v.order[tried:], kept)
	v.order = v.order[tried:]
	return removed, backed, failed
}

// restoreEvicted writes backed-up files back to disk and restores them to the
// front of the vault index. It runs under mu.
func (v *Vault) restoreEvicted(evicted []evictedFile) {
	if len(evicted) == 0 {
		return
	}
	restored := make([]string, 0, len(evicted))
	for _, e := range evicted {
		if err := os.MkdirAll(v.subdir(e.hash), 0o700); err != nil {
			continue
		}
		p := v.path(e.hash)
		if err := os.WriteFile(p, e.content, 0o600); err != nil {
			os.Remove(p)
			continue
		}
		if !e.modTime.IsZero() {
			_ = os.Chtimes(p, e.modTime, e.modTime)
		}
		v.sizes[e.hash] = e.size
		v.used += e.size
		restored = append(restored, e.hash)
	}
	if len(restored) > 0 {
		v.order = append(restored, v.order...)
	}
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
	sub := v.subdir(hash)
	if err := os.MkdirAll(sub, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(sub, ".tmp-*")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	_, err = tmp.Write(content)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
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
	tmpPath, err := v.writeTemp(hash, content)
	for isNoSpace(err) {
		v.mu.Lock()
		need := max(v.used+size-v.maxBytes, max(size, 1))
		removed, backed, _ := v.evictBytesBackup(need, max(maxRollbackBytes-backedBytes, 0))
		v.mu.Unlock()
		for _, e := range backed {
			backedBytes += e.size
		}
		evicted = append(evicted, backed...)
		if removed == 0 {
			break
		}
		tmpPath, err = v.writeTemp(hash, content)
	}
	if err != nil {
		if !isNoSpace(err) && len(evicted) > 0 {
			v.mu.Lock()
			v.restoreEvicted(evicted)
			v.mu.Unlock()
		}
		return false, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := os.Rename(tmpPath, v.path(hash)); err != nil {
		os.Remove(tmpPath)
		v.restoreEvicted(evicted)
		return false, err
	}
	if err := v.evict(size); err != nil {
		os.Remove(v.path(hash))
		v.restoreEvicted(evicted)
		return false, err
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
