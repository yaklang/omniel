package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/yaklang/shark"

	"github.com/yaklang/omniel/internal/files"
)

// fileNode is the file extraction: rows, optional vault and recorder.
type fileNode struct {
	store    *files.Store
	vault    *files.Vault
	recorder *files.Recorder
}

// openFiles connects the files table and opens the vault. Call it after
// the intel engine and rules exist: the recorder alerts through them.
func (n *node) openFiles(ctx context.Context) error {
	f, ch := n.cfg.Files, n.cfg.ClickHouse
	if !f.Enabled {
		return nil
	}
	fn := &fileNode{}
	var err error
	if f.Store {
		if fn.vault, err = files.OpenVault(f.Dir, int64(f.MaxSize)); err != nil {
			return fmt.Errorf("files.dir: %w", err)
		}
	}
	fn.store, err = files.OpenStore(ctx, files.StoreConfig{
		Addr: ch.Addr, Database: ch.Database, Username: ch.Username, Password: ch.Password, TTLDays: ch.TTLDays,
	})
	if err != nil {
		return fmt.Errorf("files: clickhouse %v: %w", ch.Addr, err)
	}
	opt := files.Options{
		Rows:   fn.store,
		Vault:  fn.vault,
		Policy: files.Policy{MaxFileSize: int64(f.MaxFileSize), MIME: f.MIME, Protocols: f.Protocols},
		Alerts: n.alerts,
		Rules:  n.rules.on.Load,
	}
	if n.intel != nil {
		opt.Intel = n.intel
	}
	fn.recorder = files.NewRecorder(opt)
	n.files = fn
	return nil
}

// fileOptions are the shark options capture adds, nil when disabled.
func (n *node) fileOptions() []shark.CaptureOption {
	if n.files == nil {
		return nil
	}
	return n.files.recorder.CaptureOptions()
}

// filesAPI serves /api/v1/files, nil when extraction is off.
func (n *node) filesAPI() http.Handler {
	if n.files == nil {
		return nil
	}
	return files.Handler(n.files.store, n.files.vault)
}

func (f *fileNode) stats() any {
	if f == nil {
		return nil
	}
	return map[string]any{"recorder": f.recorder.Stats(), "rows": f.store.Stats()}
}

// close waits for queued files, then flushes their rows. Capture must have
// stopped, and the alert sink must still be open.
func (f *fileNode) close() error {
	if f == nil {
		return nil
	}
	return errors.Join(f.recorder.Close(), f.store.Close())
}
