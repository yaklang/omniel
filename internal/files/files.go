// Package files records the files shark rebuilds from HTTP, SMB2, FTP and
// TFTP: one row per file in the ClickHouse table files, optional content
// storage deduplicated by SHA-256, file-hash intelligence matches and the
// rule for executables downloaded from external hosts.
package files

import (
	"encoding/json"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/detect"
	"github.com/yaklang/omniel/internal/intel"
)

// Storage states recorded in files.storage.
const (
	StorageOff        = "off"        // content storage disabled
	StorageStored     = "stored"     // written to the vault
	StorageDuplicate  = "duplicate"  // the vault already held the content
	StoragePolicy     = "policy"     // protocol or MIME type not selected
	StorageIncomplete = "incomplete" // only complete files are stored
	StorageEmpty      = "empty"      // no bytes
	StorageTooLarge   = "too_large"  // above max_file_size or the largest HTTP message
	StorageNoBuffer   = "no_buffer"  // the capture core's buffers were full
	StorageBusy       = "busy"       // the storage queue was full
	StorageError      = "error"      // the write failed
)

// Policy selects the files whose content is stored.
type Policy struct {
	MaxFileSize int64
	// MIME lists sniffed types such as application/x-dosexec; an entry
	// ending in "/" selects a whole top-level type. Empty selects all.
	MIME []string
	// Protocols lists http, smb2, ftp or tftp. Empty selects all.
	Protocols []string
}

// reason returns "" when f is to be stored, otherwise the storage state.
func (p *Policy) reason(f *pcaputil.File) string {
	switch {
	case len(p.Protocols) > 0 && !slices.Contains(p.Protocols, f.Protocol):
		return StoragePolicy
	case !f.Complete:
		return StorageIncomplete
	case f.Size == 0:
		return StorageEmpty
	case f.Size > p.MaxFileSize || f.Content == nil && f.Protocol == "http" && f.Size > maxMessage-httpMaxHeader:
		return StorageTooLarge
	case f.ContentTruncated || f.Content == nil:
		return StorageNoBuffer
	case len(p.MIME) > 0 && !slices.ContainsFunc(p.MIME, func(m string) bool {
		return m == f.MIME || strings.HasSuffix(m, "/") && strings.HasPrefix(f.MIME, m)
	}):
		return StoragePolicy
	}
	return ""
}

// HashLookup finds file-hash indicators; *intel.Engine implements it.
type HashLookup interface {
	LookupFileHash(algorithm, digest string) []intel.Indicator
}

// RowSink receives file rows from several goroutines.
type RowSink interface {
	WriteFile(*Row) error
}

// Options wire a Recorder. Nil fields disable what they provide.
type Options struct {
	Rows   RowSink
	Vault  *Vault // nil keeps hashes only
	Policy Policy
	Intel  HashLookup
	Alerts detect.AlertSink
	// Rules reports whether built-in rules are on; nil means always.
	Rules func() bool
	// Queue bounds files waiting to be written to the vault [16].
	Queue int
}

// Stats are cumulative counters.
type Stats struct {
	Files, Stored, Duplicates, Busy, StoreErrors, RowErrors, Alerts uint64
}

// Recorder is the shark file callback. Files with content to store go
// through a queue to one writer goroutine so capture cores never wait for
// the disk; everything else is recorded on the calling core.
type Recorder struct {
	opt   Options
	queue chan *pcaputil.File
	done  chan struct{}
	once  sync.Once

	files, stored, duplicates, busy, storeErrors, rowErrors, alerts atomic.Uint64
}

// NewRecorder starts the vault writer when a vault is set.
func NewRecorder(opt Options) *Recorder {
	if opt.Queue <= 0 {
		opt.Queue = 16
	}
	r := &Recorder{opt: opt, done: make(chan struct{})}
	if opt.Vault == nil {
		close(r.done)
		return r
	}
	r.queue = make(chan *pcaputil.File, opt.Queue)
	go func() {
		defer close(r.done)
		for f := range r.queue {
			r.record(f, r.store(f))
		}
	}()
	return r
}

// Shark's bounds for one HTTP message or FTP file: its defaults, which are
// only raised, and the largest message it accepts. A TFTP file is always
// limited to 16 MiB.
const (
	defaultAssembly  = 16 << 20
	defaultBuffered  = 128 << 20
	maxMessage       = 64 << 20
	httpMessageExtra = 1 << 20 // header and chunk framing around a body
	httpMaxHeader    = 32 << 10
)

// CaptureOptions turn on shark's file extraction with this recorder. With a
// vault, files up to the policy's size fit shark's assembly limits as far as
// shark allows.
func (r *Recorder) CaptureOptions() []shark.CaptureOption {
	x := pcaputil.FileExtraction{}
	opts := []shark.CaptureOption{pcaputil.WithOnFile(r.Handle)}
	if r.opt.Vault != nil {
		size := r.opt.Policy.MaxFileSize
		x.MaxContentBytes = int(size)
		x.MaxBufferedBytes = max(64<<20, 2*size)
		message := int(min(max(size+httpMessageExtra, defaultAssembly), maxMessage))
		ftp := int(min(max(size, defaultAssembly), pcaputil.MaxFTPFileBytes))
		opts = append(opts,
			pcaputil.WithProtocolBudget(message, max(defaultBuffered, 4*message)),
			pcaputil.WithProtocolFTPFileAssembly(ftp))
	}
	return append(opts, pcaputil.WithFileExtraction(x))
}

// Handle records one file. Several cores call it concurrently.
func (r *Recorder) Handle(f *pcaputil.File) {
	r.files.Add(1)
	if r.opt.Vault == nil {
		r.record(f, StorageOff)
		return
	}
	if why := r.opt.Policy.reason(f); why != "" {
		r.record(f, why)
		return
	}
	select {
	case r.queue <- f:
	default:
		r.busy.Add(1)
		r.record(f, StorageBusy)
	}
}

func (r *Recorder) store(f *pcaputil.File) string {
	ok, err := r.opt.Vault.Put(f.SHA256, f.Content)
	switch {
	case err != nil:
		r.storeErrors.Add(1)
		slog.Warn("file store failed", "sha256", f.SHA256, "err", err)
		return StorageError
	case ok:
		r.stored.Add(1)
		return StorageStored
	}
	r.duplicates.Add(1)
	return StorageDuplicate
}

func (r *Recorder) record(f *pcaputil.File, storage string) {
	f.Content = nil
	row := newRow(f, storage)
	if r.opt.Rows != nil && r.opt.Rows.WriteFile(row) != nil {
		r.rowErrors.Add(1)
	}
	if r.opt.Alerts == nil {
		return
	}
	if r.opt.Intel != nil && f.Complete {
		r.matchIntel(f)
	}
	if r.opt.Rules == nil || r.opt.Rules() {
		if detail, ok := executableDownload(f); ok {
			r.alert(f, &detect.Alert{Source: detect.SourceRule, Type: detect.TypeAlert, SignatureID: RuleExecutableDownload,
				Signature: "OMNIEL Executable downloaded from external host", Category: "Executable download",
				Severity: detect.SeverityMedium, Detail: detail})
		}
	}
}

// Close waits for queued files. The capture must have stopped.
func (r *Recorder) Close() error {
	r.once.Do(func() {
		if r.queue != nil {
			close(r.queue)
		}
	})
	<-r.done
	return nil
}

func (r *Recorder) Stats() Stats {
	return Stats{
		Files: r.files.Load(), Stored: r.stored.Load(), Duplicates: r.duplicates.Load(), Busy: r.busy.Load(),
		StoreErrors: r.storeErrors.Load(), RowErrors: r.rowErrors.Load(), Alerts: r.alerts.Load(),
	}
}

// IntelFileHash ends the intel range (9200001-9200009). Local Suricata
// rules start at 9200010. The rule ID follows detect.BuiltinRules.
const (
	IntelFileHash          = 9200009
	RuleExecutableDownload = 9100009
)

var executableMIME = map[string]bool{
	"application/x-dosexec":     true,
	"application/x-elf":         true,
	"application/x-mach-binary": true,
}

// executableDownload matches PE, ELF and Mach-O files sent by an external
// host to an internal one, complete or not: the type comes from the first
// bytes.
func executableDownload(f *pcaputil.File) (string, bool) {
	if !executableMIME[f.MIME] {
		return "", false
	}
	src, err1 := netip.ParseAddrPort(f.Source)
	dst, err2 := netip.ParseAddrPort(f.Destination)
	if err1 != nil || err2 != nil || internal(src.Addr()) || !internal(dst.Addr()) {
		return "", false
	}
	return "protocol=" + f.Protocol + " file=" + name(f) + " mime=" + f.MIME + " sha256=" + f.SHA256, true
}

// internal matches detect's rule 9100008: private, loopback, link-local
// and other non-global addresses.
func internal(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || !a.IsGlobalUnicast()
}

func name(f *pcaputil.File) string {
	if f.Filename != "" {
		return f.Filename
	}
	return f.URI
}

// jsonDetail is the evidence of an intel match, shaped like internal/intel's.
func jsonDetail(ind intel.Indicator, field, observed, file string) (string, error) {
	b, err := json.Marshal(struct {
		intel.Indicator
		Field    string `json:"field"`
		Observed string `json:"observed"`
		File     string `json:"file"`
	}{ind, field, observed, file})
	return string(b), err
}

func (r *Recorder) matchIntel(f *pcaputil.File) {
	for _, h := range [...]struct{ alg, digest string }{{"md5", f.MD5}, {"sha1", f.SHA1}, {"sha256", f.SHA256}} {
		for _, ind := range r.opt.Intel.LookupFileHash(h.alg, h.digest) {
			detail, err := jsonDetail(ind, "file."+h.alg, h.digest, name(f))
			if err != nil {
				continue
			}
			r.alert(f, &detect.Alert{Source: detect.SourceIntel, Type: detect.TypeAlert, SignatureID: IntelFileHash,
				Signature: "OMNIEL intel " + h.alg + " match", Category: "Threat intelligence",
				Severity: detect.SeverityMedium, Detail: detail})
		}
	}
}

// alert fills the endpoints from the file: src sends the bytes.
func (r *Recorder) alert(f *pcaputil.File, a *detect.Alert) {
	a.TsNs, a.CommunityID, a.Transport, a.AppProto = f.Timestamp.UnixNano(), f.CommunityID, f.Transport, f.Protocol
	if src, err := netip.ParseAddrPort(f.Source); err == nil {
		a.SrcIP, a.SrcPort = src.Addr().Unmap().String(), src.Port()
	}
	if dst, err := netip.ParseAddrPort(f.Destination); err == nil {
		a.DstIP, a.DstPort = dst.Addr().Unmap().String(), dst.Port()
	}
	if r.opt.Alerts.WriteAlert(a) == nil {
		r.alerts.Add(1)
	}
}
