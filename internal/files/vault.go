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
	"time"
)

// Vault keeps file contents under dir/<first two hex digits>/<sha256>, one
// copy per SHA-256. When the total passes maxBytes the oldest files are
// deleted first.
type Vault struct {
	dir      string
	maxBytes int64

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
	v.evict()
	return v, nil
}

func (v *Vault) subdir(hash string) string { return filepath.Join(v.dir, hash[:2]) }

func (v *Vault) path(hash string) string { return filepath.Join(v.subdir(hash), hash) }

func (v *Vault) add(hash string, size int64) {
	v.sizes[hash] = size
	v.order = append(v.order, hash)
	v.used += size
}

// evict runs under mu, or before the vault is shared.
func (v *Vault) evict() {
	for v.used > v.maxBytes && len(v.order) > 0 {
		hash := v.order[0]
		v.order = v.order[1:]
		v.used -= v.sizes[hash]
		delete(v.sizes, hash)
		os.Remove(v.path(hash))
	}
}

// Put stores content as hash, which must be its SHA-256. It reports false
// when the vault already holds it. Calls must not overlap.
func (v *Vault) Put(hash string, content []byte) (bool, error) {
	if !validSHA256(hash) {
		return false, fmt.Errorf("files: invalid SHA-256 %q", hash)
	}
	if int64(len(content)) > v.maxBytes {
		return false, fmt.Errorf("files: %d bytes exceed the vault size", len(content))
	}
	if v.Has(hash) {
		return false, nil
	}
	if err := os.MkdirAll(v.subdir(hash), 0o700); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(v.subdir(hash), ".tmp-*")
	if err != nil {
		return false, err
	}
	_, err = tmp.Write(content)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), v.path(hash))
	}
	if err != nil {
		os.Remove(tmp.Name())
		return false, err
	}
	v.mu.Lock()
	v.add(hash, int64(len(content)))
	v.evict()
	v.mu.Unlock()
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
