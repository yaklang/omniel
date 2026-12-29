package files

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/omniel/internal/capture"
	"github.com/yaklang/omniel/internal/detect"
	"github.com/yaklang/omniel/internal/intel"
)

type sinks struct {
	mu     sync.Mutex
	rows   []*Row
	alerts []*detect.Alert
}

func (s *sinks) WriteFile(r *Row) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows = append(s.rows, r)
	return nil
}

func (s *sinks) WriteAlert(a *detect.Alert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alerts = append(s.alerts, a)
	return nil
}

func (s *sinks) signatures() []uint64 {
	var ids []uint64
	for _, a := range s.alerts {
		ids = append(ids, a.SignatureID)
	}
	slices.Sort(ids)
	return ids
}

// pe is the body of the synthetic download: enough of a DOS header to be
// sniffed as application/x-dosexec.
var pe = append([]byte("MZ\x90\x00\x03\x00\x00\x00"), bytes.Repeat([]byte("omniel"), 300)...)

// replay feeds synthetic TCP connections through the production worker.
type replay struct {
	t  *testing.T
	w  *capture.Worker
	ts time.Time
}

func newReplay(t *testing.T, r *Recorder) *replay {
	t.Helper()
	opts := append([]shark.CaptureOption{pcaputil.WithCaptureReplayClock()}, r.CaptureOptions()...)
	w, err := capture.NewWorker(0, capture.Options{Shark: opts})
	if err != nil {
		t.Fatal(err)
	}
	return &replay{t: t, w: w, ts: time.Unix(1800000000, 0)}
}

func (r *replay) close() {
	r.t.Helper()
	if err := r.w.Close(); err != nil {
		r.t.Fatal(err)
	}
}

// connect opens a connection and returns its sender. Payloads are split
// into segments; the flags "FA" close one side.
func (r *replay) connect(client, server net.IP, clientPort, serverPort layers.TCPPort) func(fromClient bool, flags string, payload []byte) {
	seq := map[bool]uint32{true: 1000, false: 5000}
	segment := func(fromClient bool, flags string, payload []byte) {
		r.t.Helper()
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: client, DstIP: server}
		tcp := &layers.TCP{SrcPort: clientPort, DstPort: serverPort, Seq: seq[fromClient], Ack: seq[!fromClient], Window: 65535,
			SYN: flags == "S" || flags == "SA", ACK: flags != "S", PSH: len(payload) > 0, FIN: flags == "FA"}
		if !fromClient {
			ip.SrcIP, ip.DstIP = server, client
			tcp.SrcPort, tcp.DstPort = serverPort, clientPort
		}
		tcp.SetNetworkLayerForChecksum(ip)
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, ip, tcp, gopacket.Payload(payload)); err != nil {
			r.t.Fatal(err)
		}
		wire := buf.Bytes()
		r.w.Feed(wire, gopacket.CaptureInfo{Timestamp: r.ts, CaptureLength: len(wire), Length: len(wire)}, layers.LinkTypeRaw)
		r.ts = r.ts.Add(time.Millisecond)
		seq[fromClient] += uint32(len(payload))
		if tcp.SYN || tcp.FIN {
			seq[fromClient]++
		}
	}
	segment(true, "S", nil)
	segment(false, "SA", nil)
	segment(true, "A", nil)
	return func(fromClient bool, flags string, payload []byte) {
		r.t.Helper()
		const mss = 60000
		for len(payload) > mss {
			segment(fromClient, flags, payload[:mss])
			payload = payload[mss:]
		}
		segment(fromClient, flags, payload)
	}
}

// http feeds one GET of /tool.exe from server to client.
func (r *replay) http(client, server net.IP, body []byte) {
	r.t.Helper()
	send := r.connect(client, server, 41000, 80)
	send(true, "PA", []byte("GET /dl/tool.exe HTTP/1.1\r\nHost: files.example\r\n\r\n"))
	resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", len(body))
	send(false, "PA", append([]byte(resp), body...))
	send(true, "FA", nil)
	send(false, "FA", nil)
}

// ftp feeds one passive RETR of tool.exe from server to client.
func (r *replay) ftp(client, server net.IP, body []byte) {
	r.t.Helper()
	control := r.connect(client, server, 42000, 21)
	control(false, "PA", []byte("220 FTP server ready\r\n"))
	control(true, "PA", []byte("PASV\r\n"))
	s := server.To4()
	control(false, "PA", fmt.Appendf(nil, "227 Entering Passive Mode (%d,%d,%d,%d,200,1)\r\n", s[0], s[1], s[2], s[3]))
	control(true, "PA", []byte("RETR tool.exe\r\n"))
	data := r.connect(client, server, 42001, 200<<8+1)
	control(false, "PA", []byte("150 opening\r\n"))
	data(false, "PA", body)
	data(false, "FA", nil)
	data(true, "FA", nil)
	control(false, "PA", []byte("226 done\r\n"))
}

// replayDownload feeds one HTTP GET of /tool.exe from server to client.
func replayDownload(t *testing.T, r *Recorder, client, server net.IP) {
	t.Helper()
	p := newReplay(t, r)
	p.http(client, server, pe)
	p.close()
}

func hashes(b []byte) (string, string) {
	m, s := md5.Sum(b), sha256.Sum256(b)
	return hex.EncodeToString(m[:]), hex.EncodeToString(s[:])
}

func iocEngine(t *testing.T, s *sinks, lines string) *intel.Engine {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ioc.txt")
	if err := os.WriteFile(path, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := intel.New([]intel.Source{{Name: "lab", Path: path}}, s)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

var (
	lan      = net.IPv4(10, 1, 2, 3)
	internet = net.IPv4(203, 0, 113, 80) // TEST-NET-3 is global unicast to netip
)

func TestRecorderStoresAndAlerts(t *testing.T) {
	md5sum, sha := hashes(pe)
	s := &sinks{}
	v, err := OpenVault(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	r := NewRecorder(Options{Rows: s, Alerts: s, Vault: v, Policy: Policy{MaxFileSize: 1 << 20},
		Intel: iocEngine(t, s, "md5 "+md5sum+"\nsha256 "+sha+"\n")})
	replayDownload(t, r, lan, internet)
	replayDownload(t, r, lan, internet)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	if len(s.rows) != 2 {
		t.Fatalf("%d rows", len(s.rows))
	}
	got := s.rows[0]
	want := Row{
		TS: got.TS, CommunityID: got.CommunityID, Transport: "tcp", Protocol: "http", Direction: "download",
		SrcIP: got.SrcIP, SrcPort: 80, DstIP: got.DstIP, DstPort: 41000,
		Filename: "tool.exe", URI: "/dl/tool.exe", Host: "files.example", ContentType: "application/octet-stream",
		MIME: "application/x-dosexec", DeclaredSize: int64(len(pe)), Size: int64(len(pe)), Complete: true,
		MD5: md5sum, SHA1: got.SHA1, SHA256: sha, Storage: StorageStored,
	}
	if *got != want || got.SrcIP.String() != "203.0.113.80" || got.CommunityID == "" || len(got.SHA1) != 40 {
		t.Fatalf("row\n got %+v\nwant %+v", *got, want)
	}
	if s.rows[1].Storage != StorageDuplicate {
		t.Errorf("second download: %s", s.rows[1].Storage)
	}
	f, err := v.Open(sha)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if stored, _ := os.ReadFile(f.Name()); !bytes.Equal(stored, pe) {
		t.Error("stored content differs")
	}

	// Per download: the rule, then the md5 and sha256 indicators.
	if ids := s.signatures(); !slices.Equal(ids, []uint64{RuleExecutableDownload, RuleExecutableDownload, IntelFileHash, IntelFileHash, IntelFileHash, IntelFileHash}) {
		t.Fatalf("alerts %v", ids)
	}
	for _, a := range s.alerts {
		if a.CommunityID != got.CommunityID || a.SrcIP != "203.0.113.80" || a.DstIP != "10.1.2.3" || a.AppProto != "http" {
			t.Errorf("alert endpoints %+v", a)
		}
		if a.SignatureID == IntelFileHash && !strings.Contains(a.Detail, `"feed":"lab"`) {
			t.Errorf("no feed name in %s", a.Detail)
		}
		t.Log(a.Signature, a.Detail)
	}
	if st := r.Stats(); st.Files != 2 || st.Stored != 1 || st.Duplicates != 1 || st.Alerts != 6 {
		t.Errorf("stats %+v", st)
	}
}

// Files up to MaxFileSize are stored whatever carries them, larger ones are
// recorded without content.
func TestRecorderMaxFileSize(t *testing.T) {
	const mib = 1 << 20
	for _, c := range []struct {
		name  string
		limit int64
		size  int
		feed  func(p *replay, client, server net.IP, body []byte)
		want  string
	}{
		{"http at the default limit", 16 * mib, 16 * mib, (*replay).http, StorageStored},
		{"http above the default limit", 16 * mib, 16*mib + 1, (*replay).http, StorageTooLarge},
		{"http below a raised limit", 32 * mib, 17 * mib, (*replay).http, StorageStored},
		{"http above the largest message", 128 * mib, 64 * mib, (*replay).http, StorageTooLarge},
		{"http at the largest message", 128 * mib, 63 * mib, (*replay).http, StorageStored},
		{"ftp above a low limit", mib, 2 * mib, (*replay).ftp, StorageTooLarge},
		{"ftp below a raised limit", 32 * mib, 17 * mib, (*replay).ftp, StorageStored},
		{"ftp at the largest file", 128 * mib, 64 * mib, (*replay).ftp, StorageStored},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := &sinks{}
			v, err := OpenVault(t.TempDir(), 256*mib)
			if err != nil {
				t.Fatal(err)
			}
			r := NewRecorder(Options{Rows: s, Vault: v, Policy: Policy{MaxFileSize: c.limit}})
			p := newReplay(t, r)
			body := make([]byte, c.size)
			c.feed(p, lan, internet, body)
			p.close()
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			if len(s.rows) != 1 {
				t.Fatalf("%d rows", len(s.rows))
			}
			_, sha := hashes(body)
			if row := s.rows[0]; row.Storage != c.want || !row.Complete || row.Size != int64(c.size) || row.SHA256 != sha {
				t.Fatalf("got %+v, want %s", *row, c.want)
			}
			if v.Has(sha) != (c.want == StorageStored) {
				t.Fatalf("content stored: %v", v.Has(sha))
			}
		})
	}
}

// Downloads that together exceed the core's buffer lose content although each
// is below MaxFileSize; their rows say so and keep the hashes.
func TestRecorderBufferFull(t *testing.T) {
	const mib = 1 << 20
	s := &sinks{}
	v, err := OpenVault(t.TempDir(), 256*mib)
	if err != nil {
		t.Fatal(err)
	}
	r := NewRecorder(Options{Rows: s, Vault: v, Policy: Policy{MaxFileSize: 16 * mib}})
	p := newReplay(t, r)
	body := make([]byte, 10*mib)
	_, sha := hashes(body)
	var sends []func(bool, string, []byte)
	for i := range 14 {
		send := p.connect(lan, internet, layers.TCPPort(41000+i), 80)
		send(true, "PA", []byte("GET /dl/tool.exe HTTP/1.1\r\nHost: files.example\r\n\r\n"))
		send(false, "PA", fmt.Appendf(nil, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(body)))
		send(false, "PA", body[1:])
		sends = append(sends, send)
	}
	for _, send := range sends {
		send(false, "PA", body[:1])
	}
	p.close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, row := range s.rows {
		got[row.Storage]++
		if !row.Complete || row.Size != int64(len(body)) || row.SHA256 != sha {
			t.Errorf("row %+v", *row)
		}
	}
	if kept := got[StorageStored] + got[StorageDuplicate]; len(s.rows) != len(sends) || got[StorageStored] != 1 ||
		got[StorageNoBuffer] == 0 || kept+got[StorageNoBuffer] != len(sends) {
		t.Fatalf("storage states %v", got)
	}
}

func TestRecorderHashesOnly(t *testing.T) {
	s := &sinks{}
	r := NewRecorder(Options{Rows: s, Alerts: s, Rules: func() bool { return false }})
	if len(r.CaptureOptions()) != 2 {
		t.Fatal("capture options")
	}
	replayDownload(t, r, lan, internet)
	// Internal to internal and the reverse direction never fire the rule.
	r.opt.Rules = nil
	replayDownload(t, r, lan, net.IPv4(192, 168, 1, 1))
	replayDownload(t, r, internet, lan)
	r.Close()
	if len(s.rows) != 3 || len(s.alerts) != 0 {
		t.Fatalf("%d rows, alerts %v", len(s.rows), s.signatures())
	}
	for _, row := range s.rows {
		if row.Storage != StorageOff || row.SHA256 == "" {
			t.Errorf("%+v", row)
		}
	}
}

func TestPolicy(t *testing.T) {
	p := Policy{MaxFileSize: 100, MIME: []string{"application/x-dosexec", "image/"}, Protocols: []string{"http", "smb2"}}
	ok := pcaputil.File{Protocol: "http", Complete: true, Size: 10, Content: make([]byte, 10), MIME: "application/x-dosexec"}
	cases := []struct {
		edit func(*pcaputil.File)
		want string
	}{
		{func(*pcaputil.File) {}, ""},
		{func(f *pcaputil.File) { f.MIME = "image/png" }, ""},
		{func(f *pcaputil.File) { f.MIME = "text/html" }, StoragePolicy},
		{func(f *pcaputil.File) { f.Protocol = "ftp" }, StoragePolicy},
		{func(f *pcaputil.File) { f.Complete = false }, StorageIncomplete},
		{func(f *pcaputil.File) { f.Size, f.Content = 0, nil }, StorageEmpty},
		{func(f *pcaputil.File) { f.Size = 101 }, StorageTooLarge},
		{func(f *pcaputil.File) { f.Content, f.ContentTruncated = nil, true }, StorageNoBuffer},
	}
	for i, c := range cases {
		f := ok
		c.edit(&f)
		if got := p.reason(&f); got != c.want {
			t.Errorf("case %d: %q, want %q", i, got, c.want)
		}
	}
	if (&Policy{MaxFileSize: 100}).reason(&ok) != "" {
		t.Error("empty lists select everything")
	}
}

func TestVaultEvictsOldest(t *testing.T) {
	dir := t.TempDir()
	v, err := OpenVault(dir, 25)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for i := range 3 {
		b := bytes.Repeat([]byte{byte('a' + i)}, 10)
		_, sha := hashes(b)
		if ok, err := v.Put(sha, b); !ok || err != nil {
			t.Fatal(ok, err)
		}
		keys = append(keys, sha)
		// Distinct modification times order the files on reopen.
		os.Chtimes(v.path(sha), time.Now(), time.Unix(int64(1000+i), 0))
	}
	if v.Has(keys[0]) || !v.Has(keys[1]) || !v.Has(keys[2]) {
		t.Fatal("oldest not evicted")
	}
	if _, err := os.Stat(v.path(keys[0])); !os.IsNotExist(err) {
		t.Fatal("evicted file still on disk")
	}
	if ok, err := v.Put(keys[2], bytes.Repeat([]byte("c"), 10)); ok || err != nil {
		t.Fatal("duplicate stored again", err)
	}
	os.WriteFile(filepath.Join(dir, keys[1][:2], ".tmp-x"), nil, 0o600)

	// Reopening with less room keeps the newest file only.
	v, err = OpenVault(dir, 15)
	if err != nil {
		t.Fatal(err)
	}
	if n, used := v.Usage(); n != 1 || used != 10 || !v.Has(keys[2]) {
		t.Fatalf("reopened: %d files, %d bytes", n, used)
	}
	if _, err := os.Stat(filepath.Join(dir, keys[1][:2], ".tmp-x")); !os.IsNotExist(err) {
		t.Error("temporary file left")
	}
}

// A file that cannot be deleted stays indexed and counted.
func TestVaultEvictRemoveFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	v, err := OpenVault(dir, 25)
	if err != nil {
		t.Fatal(err)
	}
	content := func(i int) (string, []byte) {
		b := bytes.Repeat([]byte{byte('a' + i)}, 10)
		_, sha := hashes(b)
		return sha, b
	}
	put := func(i int) (string, error) {
		sha, b := content(i)
		_, err := v.Put(sha, b)
		return sha, err
	}
	lock := func(sha string) {
		sub := filepath.Dir(v.path(sha))
		if err := os.Chmod(sub, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(sub, 0o700) })
	}
	check := func(step string, files int, held ...string) {
		t.Helper()
		if n, used := v.Usage(); n != files || used != int64(10*files) {
			t.Fatalf("%s: %d files, %d bytes", step, n, used)
		}
		for _, sha := range held {
			f, err := v.Open(sha)
			if err != nil {
				t.Fatalf("%s: %v", step, err)
			}
			f.Close()
		}
	}

	a, err := put(0)
	if err != nil {
		t.Fatal(err)
	}
	lock(a)
	b, err := put(1)
	if err != nil {
		t.Fatal(err)
	}
	// The next oldest file makes room instead.
	c, err := put(2)
	if err != nil {
		t.Fatal(err)
	}
	check("a locked", 2, a, c)
	if v.Has(b) {
		t.Fatal("b not evicted")
	}

	// Without room the new file is refused and leaves nothing behind.
	lock(c)
	d, err := put(3)
	if err == nil {
		t.Fatal("stored beyond the size limit")
	}
	check("all locked", 2, a, c)
	if left, _ := os.ReadDir(filepath.Dir(v.path(d))); len(left) != 0 {
		t.Fatalf("left on disk: %v", left)
	}

	// Reopening counts what it could not delete.
	if v, err = OpenVault(dir, 15); err != nil {
		t.Fatal(err)
	}
	check("reopened", 2, a, c)

	// Once deletable, the files are evicted as usual.
	os.Chmod(filepath.Dir(v.path(a)), 0o700)
	os.Chmod(filepath.Dir(v.path(c)), 0o700)
	if _, err := put(3); err != nil {
		t.Fatal(err)
	}
	check("unlocked", 1, d)
}

// A file someone else deleted does not block eviction.
func TestVaultEvictMissingFile(t *testing.T) {
	v, err := OpenVault(t.TempDir(), 15)
	if err != nil {
		t.Fatal(err)
	}
	old, recent := []byte("0123456789"), []byte("abcdefghij")
	_, oldSHA := hashes(old)
	_, recentSHA := hashes(recent)
	if _, err := v.Put(oldSHA, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(v.path(oldSHA)); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Put(recentSHA, recent); err != nil {
		t.Fatal(err)
	}
	if n, used := v.Usage(); n != 1 || used != 10 || !v.Has(recentSHA) {
		t.Fatalf("%d files, %d bytes", n, used)
	}
}

// Making room must not copy the index, which can hold very many files.
func TestVaultEvictKeepsIndexInPlace(t *testing.T) {
	const files, puts = 100_000, 100
	for _, tc := range []struct {
		name     string
		maxBytes int64
		stuck    bool
	}{
		{"room left", files + puts, false},
		{"full", files, false},
		{"full, oldest cannot be deleted", files, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := OpenVault(t.TempDir(), tc.maxBytes)
			if err != nil {
				t.Fatal(err)
			}
			// Only the index matters: files missing on disk count as deleted.
			hash := func(i int) string { return fmt.Sprintf("%064x", i) }
			for i := range files {
				v.add(hash(i), 1)
			}
			if tc.stuck {
				// A directory that is not empty cannot be removed.
				if err := os.MkdirAll(filepath.Join(v.path(hash(0)), "x"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			for i := range puts {
				if err := v.evict(1); err != nil {
					t.Fatal(err)
				}
				v.add(hash(files+i), 1)
			}
			runtime.ReadMemStats(&after)
			// One copy of the index takes 1.6 MB; growing it may need a few.
			if n := after.TotalAlloc - before.TotalAlloc; n > 16<<20 {
				t.Fatalf("%d bytes allocated for %d files", n, puts)
			}
			if v.Has(hash(0)) != (tc.stuck || tc.maxBytes > files) {
				t.Fatal("wrong file evicted")
			}
			if n, used := v.Usage(); used != min(tc.maxBytes, files+puts) || n != int(used) || len(v.order) != n {
				t.Fatalf("%d files, %d bytes, %d in order", n, used, len(v.order))
			}
		})
	}
}

func TestVaultSymlinkedDir(t *testing.T) {
	link := filepath.Join(t.TempDir(), "files")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	old, recent := []byte("0123456789"), []byte("abcdefghij")
	_, oldSHA := hashes(old)
	_, recentSHA := hashes(recent)
	v, err := OpenVault(link, 15)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Put(oldSHA, old); err != nil {
		t.Fatal(err)
	}

	v, err = OpenVault(link, 15)
	if err != nil {
		t.Fatal(err)
	}
	if n, used := v.Usage(); n != 1 || used != 10 {
		t.Fatalf("reopened: %d files, %d bytes", n, used)
	}
	f, err := v.Open(oldSHA)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()

	// Files from before the restart count towards the size limit.
	if _, err := v.Put(recentSHA, recent); err != nil {
		t.Fatal(err)
	}
	if n, used := v.Usage(); n != 1 || used != 10 || !v.Has(recentSHA) {
		t.Fatalf("after eviction: %d files, %d bytes", n, used)
	}
	if _, err := os.Stat(filepath.Join(link, oldSHA[:2], oldSHA)); !os.IsNotExist(err) {
		t.Error("evicted file still on disk")
	}
}

// A leftover temporary file that cannot be deleted does not keep the vault
// from opening.
func TestVaultUndeletableTemporaryFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	v, err := OpenVault(dir, 100)
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("0123456789")
	_, sha := hashes(content)
	if _, err := v.Put(sha, content); err != nil {
		t.Fatal(err)
	}
	sub := v.subdir(sha)
	if err := os.WriteFile(filepath.Join(sub, ".tmp-x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(sub, 0o700) })

	v, err = OpenVault(dir, 100)
	if err != nil {
		t.Fatal(err)
	}
	if n, used := v.Usage(); n != 1 || used != 10 || !v.Has(sha) {
		t.Fatalf("reopened: %d files, %d bytes", n, used)
	}
}

// A failed rename does not evict existing files or leave temporary files behind.
func TestVaultPutRenameFailurePreservesExisting(t *testing.T) {
	dir := t.TempDir()
	v, err := OpenVault(dir, 25)
	if err != nil {
		t.Fatal(err)
	}
	a, b, c := bytes.Repeat([]byte("a"), 10), bytes.Repeat([]byte("b"), 10), bytes.Repeat([]byte("c"), 10)
	_, shaA := hashes(a)
	_, shaB := hashes(b)
	_, shaC := hashes(c)
	if _, err := v.Put(shaA, a); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Put(shaB, b); err != nil {
		t.Fatal(err)
	}
	// A non-empty directory at the target path makes Rename fail for any user.
	if err := os.MkdirAll(filepath.Join(v.path(shaC), "block"), 0o700); err != nil {
		t.Fatal(err)
	}
	if ok, err := v.Put(shaC, c); err == nil || ok {
		t.Fatalf("Put succeeded despite blocked target: ok=%v err=%v", ok, err)
	}
	if n, used := v.Usage(); n != 2 || used != 20 || !v.Has(shaA) || !v.Has(shaB) || v.Has(shaC) {
		t.Fatalf("after failed rename: %d files, %d bytes, hasA=%v hasB=%v hasC=%v", n, used, v.Has(shaA), v.Has(shaB), v.Has(shaC))
	}
	f, err := v.Open(shaA)
	if err != nil {
		t.Fatalf("existing oldest file missing after failed rename: %v", err)
	}
	f.Close()
	entries, err := os.ReadDir(v.subdir(shaC))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("leftover temporary file %s", e.Name())
		}
	}
}

// Temporary write failures due to ENOSPC or EDQUOT evict the oldest files and retry.
func TestVaultPutEvictsOnNoSpace(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"enospc", syscall.ENOSPC},
		{"edquot", syscall.EDQUOT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := OpenVault(t.TempDir(), 25)
			if err != nil {
				t.Fatal(err)
			}
			a, b, c := bytes.Repeat([]byte("a"), 10), bytes.Repeat([]byte("b"), 10), bytes.Repeat([]byte("c"), 10)
			_, shaA := hashes(a)
			_, shaB := hashes(b)
			_, shaC := hashes(c)
			if _, err := v.Put(shaA, a); err != nil {
				t.Fatal(err)
			}
			if _, err := v.Put(shaB, b); err != nil {
				t.Fatal(err)
			}

			// Simulate a disk that has room for 20 bytes total: writing c fails
			// until at least 10 bytes are evicted.
			attempts := 0
			v.writeTempFn = func(hash string, content []byte) (string, error) {
				attempts++
				_, used := v.Usage()
				if used+int64(len(content)) > 20 {
					return "", &os.PathError{Op: "write", Path: hash, Err: tc.err}
				}
				v.writeTempFn = nil
				return v.writeTemp(hash, content)
			}

			ok, err := v.Put(shaC, c)
			if err != nil || !ok {
				t.Fatalf("Put after eviction: ok=%v err=%v", ok, err)
			}
			if attempts != 2 {
				t.Fatalf("write attempts = %d, want 2", attempts)
			}
			if n, used := v.Usage(); n != 2 || used != 20 || v.Has(shaA) || !v.Has(shaB) || !v.Has(shaC) {
				t.Fatalf("state: %d files, %d bytes, hasA=%v hasB=%v hasC=%v", n, used, v.Has(shaA), v.Has(shaB), v.Has(shaC))
			}
			if _, err := os.Stat(v.path(shaA)); !os.IsNotExist(err) {
				t.Fatalf("evicted file still on disk: %v", err)
			}
			f, err := v.Open(shaC)
			if err != nil {
				t.Fatalf("stored file unreadable: %v", err)
			}
			f.Close()
		})
	}

	t.Run("stops when nothing left to evict", func(t *testing.T) {
		v, err := OpenVault(t.TempDir(), 25)
		if err != nil {
			t.Fatal(err)
		}
		a, b := bytes.Repeat([]byte("a"), 10), bytes.Repeat([]byte("b"), 10)
		_, shaA := hashes(a)
		_, shaB := hashes(b)
		if _, err := v.Put(shaA, a); err != nil {
			t.Fatal(err)
		}
		attempts := 0
		v.writeTempFn = func(hash string, content []byte) (string, error) {
			attempts++
			return "", &os.PathError{Op: "write", Path: hash, Err: syscall.ENOSPC}
		}
		ok, err := v.Put(shaB, b)
		if !errors.Is(err, syscall.ENOSPC) || ok {
			t.Fatalf("got ok=%v err=%v, want ENOSPC", ok, err)
		}
		if attempts != 2 {
			t.Fatalf("attempts = %d, want 2", attempts)
		}
		if n, used := v.Usage(); n != 1 || used != 10 || !v.Has(shaA) || v.Has(shaB) {
			t.Fatalf("state: %d files, %d bytes, hasA=%v hasB=%v", n, used, v.Has(shaA), v.Has(shaB))
		}
		if got, err := os.ReadFile(v.path(shaA)); err != nil || !bytes.Equal(got, a) {
			t.Fatalf("existing file not restored after ENOSPC: err=%v len=%d", err, len(got))
		}
	})

	t.Run("evicts only needed space and restores all on final no-space", func(t *testing.T) {
		dir := t.TempDir()
		v, err := OpenVault(dir, 64<<10)
		if err != nil {
			t.Fatal(err)
		}
		a := bytes.Repeat([]byte("a"), 8<<10)
		b := bytes.Repeat([]byte("b"), 8<<10)
		c := bytes.Repeat([]byte("c"), 16<<10)
		d := bytes.Repeat([]byte("d"), 32<<10)
		_, shaA := hashes(a)
		_, shaB := hashes(b)
		_, shaC := hashes(c)
		_, shaD := hashes(d)
		if _, err := v.Put(shaA, a); err != nil {
			t.Fatal(err)
		}
		if _, err := v.Put(shaB, b); err != nil {
			t.Fatal(err)
		}

		// Disk budget for vault is 24 KiB (16 KiB used + 8 KiB free).
		diskCap := int64(24 << 10)
		v.writeTempFn = func(hash string, content []byte) (string, error) {
			_, used := v.Usage()
			if used+int64(len(content)) > diskCap {
				return "", &os.PathError{Op: "write", Path: hash, Err: syscall.ENOSPC}
			}
			p, _, err := v.writeTempFile(hash, content)
			return p, err
		}

		// Writing 32 KiB cannot fit even if all 16 KiB are evicted: must fail
		// and restore both a and b.
		if ok, err := v.Put(shaD, d); !errors.Is(err, syscall.ENOSPC) || ok {
			t.Fatalf("Put 32KiB: ok=%v err=%v, want ENOSPC", ok, err)
		}
		if n, used := v.Usage(); n != 2 || used != 16<<10 || !v.Has(shaA) || !v.Has(shaB) {
			t.Fatalf("after failed 32KiB put: %d files, %d bytes", n, used)
		}
		reopened, err := OpenVault(dir, 64<<10)
		if err != nil {
			t.Fatal(err)
		}
		if n, used := reopened.Usage(); n != 2 || used != 16<<10 || !reopened.Has(shaA) || !reopened.Has(shaB) {
			t.Fatalf("reopened after failed 32KiB put: %d files, %d bytes", n, used)
		}

		// Writing 16 KiB only needs 8 KiB freed: must evict only a, keeping b.
		if ok, err := v.Put(shaC, c); err != nil || !ok {
			t.Fatalf("Put 16KiB: ok=%v err=%v", ok, err)
		}
		if n, used := v.Usage(); n != 2 || used != 24<<10 || v.Has(shaA) || !v.Has(shaB) || !v.Has(shaC) {
			t.Fatalf("after 16KiB put: %d files, %d bytes, hasA=%v hasB=%v hasC=%v", n, used, v.Has(shaA), v.Has(shaB), v.Has(shaC))
		}
	})

	t.Run("stops evicting when rollback budget is exceeded", func(t *testing.T) {
		dir := t.TempDir()
		v, err := OpenVault(dir, 100<<20)
		if err != nil {
			t.Fatal(err)
		}
		const chunk = 13 << 20
		var shas []string
		for i := range 5 {
			buf := bytes.Repeat([]byte{byte('1' + i)}, chunk)
			_, sha := hashes(buf)
			if _, err := v.Put(sha, buf); err != nil {
				t.Fatal(err)
			}
			shas = append(shas, sha)
		}
		c := bytes.Repeat([]byte("z"), chunk)
		_, shaC := hashes(c)

		// Fail with ENOSPC while more than 13 MiB remains used, forcing eviction
		// attempts up to the 64 MiB rollback budget; the 5th file must not be
		// deleted without backup and the 4 evicted files must be restored.
		v.writeTempFn = func(hash string, content []byte) (string, error) {
			_, used := v.Usage()
			if used > 0 {
				return "", &os.PathError{Op: "write", Path: hash, Err: syscall.ENOSPC}
			}
			v.writeTempFn = nil
			tmp, err := v.writeTemp(hash, content)
			if err != nil {
				return "", err
			}
			if err := os.MkdirAll(filepath.Join(v.path(hash), "block"), 0o700); err != nil {
				t.Fatal(err)
			}
			return tmp, nil
		}
		if ok, err := v.Put(shaC, c); err == nil || ok {
			t.Fatalf("Put succeeded unexpectedly: ok=%v err=%v", ok, err)
		}
		if n, used := v.Usage(); n != 5 || used != 5*chunk {
			t.Fatalf("after rollback budget stop: %d files, %d bytes, want 5 files", n, used)
		}
		for i, sha := range shas {
			if !v.Has(sha) {
				t.Fatalf("file %d missing from index", i)
			}
			if fi, err := os.Stat(v.path(sha)); err != nil || fi.Size() != chunk {
				t.Fatalf("file %d missing on disk: err=%v fi=%v", i, err, fi)
			}
		}
	})

	t.Run("stops evicting when existing file is unreadable", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores file permissions")
		}
		dir := t.TempDir()
		v, err := OpenVault(dir, 64<<10)
		if err != nil {
			t.Fatal(err)
		}
		a := bytes.Repeat([]byte("a"), 1024)
		b := bytes.Repeat([]byte("b"), 1024)
		_, shaA := hashes(a)
		_, shaB := hashes(b)
		if _, err := v.Put(shaA, a); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(v.path(shaA), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(v.path(shaA), 0o600) })

		v.writeTempFn = func(hash string, content []byte) (string, error) {
			return "", &os.PathError{Op: "write", Path: hash, Err: syscall.ENOSPC}
		}
		if ok, err := v.Put(shaB, b); !errors.Is(err, syscall.ENOSPC) || ok {
			t.Fatalf("Put with unreadable old file: ok=%v err=%v", ok, err)
		}
		if n, used := v.Usage(); n != 1 || used != 1024 || !v.Has(shaA) {
			t.Fatalf("unreadable file evicted: %d files, %d bytes, hasA=%v", n, used, v.Has(shaA))
		}
		if _, err := os.Stat(v.path(shaA)); err != nil {
			t.Fatalf("unreadable file removed from disk: %v", err)
		}
	})

	t.Run("returns restore error when rollback write fails", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		dir := t.TempDir()
		v, err := OpenVault(dir, 64<<10)
		if err != nil {
			t.Fatal(err)
		}
		a := bytes.Repeat([]byte("a"), 32<<10)
		b := bytes.Repeat([]byte("b"), 32<<10)
		c := bytes.Repeat([]byte("c"), 32<<10)
		_, shaA := hashes(a)
		_, shaB := hashes(b)
		_, shaC := hashes(c)
		if _, err := v.Put(shaA, a); err != nil {
			t.Fatal(err)
		}
		if _, err := v.Put(shaB, b); err != nil {
			t.Fatal(err)
		}
		subA := v.subdir(shaA)
		t.Cleanup(func() { _ = os.Chmod(subA, 0o700) })

		v.writeTempFn = func(hash string, content []byte) (string, error) {
			_, used := v.Usage()
			if used+int64(len(content)) > 64<<10 {
				return "", &os.PathError{Op: "write", Path: hash, Err: syscall.ENOSPC}
			}
			v.writeTempFn = nil
			tmp, err := v.writeTemp(hash, content)
			if err != nil {
				return "", err
			}
			// Block both rename of c and restoring a.
			if err := os.MkdirAll(filepath.Join(v.path(hash), "block"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(subA, 0o500); err != nil {
				t.Fatal(err)
			}
			return tmp, nil
		}
		ok, err := v.Put(shaC, c)
		if ok || err == nil {
			t.Fatalf("Put succeeded despite rename and restore failure: ok=%v err=%v", ok, err)
		}
		if !errors.Is(err, os.ErrPermission) {
			t.Fatalf("Put err = %v, want restore permission error included", err)
		}
	})

	t.Run("target conflict before eviction preserves existing files", func(t *testing.T) {
		v, err := OpenVault(t.TempDir(), 64<<10)
		if err != nil {
			t.Fatal(err)
		}
		a := bytes.Repeat([]byte("a"), 32<<10)
		b := bytes.Repeat([]byte("b"), 32<<10)
		c := bytes.Repeat([]byte("c"), 32<<10)
		_, shaA := hashes(a)
		_, shaB := hashes(b)
		_, shaC := hashes(c)
		if _, err := v.Put(shaA, a); err != nil {
			t.Fatal(err)
		}
		if _, err := v.Put(shaB, b); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(v.path(shaC), "block"), 0o700); err != nil {
			t.Fatal(err)
		}
		v.writeTempFn = func(hash string, content []byte) (string, error) {
			_, used := v.Usage()
			if used+int64(len(content)) > 64<<10 {
				return "", &os.PathError{Op: "write", Path: hash, Err: syscall.ENOSPC}
			}
			v.writeTempFn = nil
			return v.writeTemp(hash, content)
		}
		if ok, err := v.Put(shaC, c); err == nil || ok {
			t.Fatalf("Put succeeded despite blocked target: ok=%v err=%v", ok, err)
		}
		if n, used := v.Usage(); n != 2 || used != 64<<10 || !v.Has(shaA) || !v.Has(shaB) || v.Has(shaC) {
			t.Fatalf("after conflict on full disk: %d files, %d bytes, hasA=%v hasB=%v hasC=%v", n, used, v.Has(shaA), v.Has(shaB), v.Has(shaC))
		}
		if got, err := os.ReadFile(v.path(shaA)); err != nil || !bytes.Equal(got, a) {
			t.Fatalf("oldest file lost or corrupted: err=%v len=%d", err, len(got))
		}
	})

	t.Run("rename failure after no-space eviction restores evicted files", func(t *testing.T) {
		v, err := OpenVault(t.TempDir(), 64<<10)
		if err != nil {
			t.Fatal(err)
		}
		a := bytes.Repeat([]byte("a"), 32<<10)
		b := bytes.Repeat([]byte("b"), 32<<10)
		c := bytes.Repeat([]byte("c"), 32<<10)
		_, shaA := hashes(a)
		_, shaB := hashes(b)
		_, shaC := hashes(c)
		if _, err := v.Put(shaA, a); err != nil {
			t.Fatal(err)
		}
		if _, err := v.Put(shaB, b); err != nil {
			t.Fatal(err)
		}
		// Simulate disk full during initial write, then a target directory
		// appearing right after the retry write succeeds so os.Rename fails.
		v.writeTempFn = func(hash string, content []byte) (string, error) {
			_, used := v.Usage()
			if used+int64(len(content)) > 64<<10 {
				return "", &os.PathError{Op: "write", Path: hash, Err: syscall.ENOSPC}
			}
			v.writeTempFn = nil
			tmp, err := v.writeTemp(hash, content)
			if err != nil {
				return "", err
			}
			if err := os.MkdirAll(filepath.Join(v.path(hash), "block"), 0o700); err != nil {
				t.Fatal(err)
			}
			return tmp, nil
		}
		if ok, err := v.Put(shaC, c); err == nil || ok {
			t.Fatalf("Put succeeded despite rename failure: ok=%v err=%v", ok, err)
		}
		if n, used := v.Usage(); n != 2 || used != 64<<10 || !v.Has(shaA) || !v.Has(shaB) || v.Has(shaC) {
			t.Fatalf("after rename failure: %d files, %d bytes, hasA=%v hasB=%v hasC=%v", n, used, v.Has(shaA), v.Has(shaB), v.Has(shaC))
		}
		if got, err := os.ReadFile(v.path(shaA)); err != nil || !bytes.Equal(got, a) {
			t.Fatalf("evicted file not restored: err=%v len=%d", err, len(got))
		}
		if order := v.Hashes(); !slices.Equal(order, []string{shaA, shaB}) {
			t.Fatalf("restored order = %v, want [%s %s]", order, shaA, shaB)
		}
	})
}

func TestDownload(t *testing.T) {
	v, err := OpenVault(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	_, sha := hashes(pe)
	v.Put(sha, pe)
	get := func(h http.Handler, query string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/files/download?"+query, nil))
		return w
	}
	h := Handler(nil, v)
	w := get(h, "sha256="+sha)
	if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), pe) || w.Header().Get("Content-Type") != "application/octet-stream" ||
		w.Header().Get("Content-Disposition") != `attachment; filename="`+sha+`.bin"` {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	_, missing := hashes([]byte("x"))
	for _, c := range []struct {
		h     http.Handler
		query string
		code  int
	}{{h, "sha256=../../etc/passwd", 400}, {h, "sha256=" + missing, 404}, {Handler(nil, nil), "sha256=" + sha, 404}} {
		if w := get(c.h, c.query); w.Code != c.code {
			t.Errorf("%s: %d, want %d", c.query, w.Code, c.code)
		}
	}
}
