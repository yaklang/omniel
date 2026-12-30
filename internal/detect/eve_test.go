package detect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/pipeline"
)

// A reverse proxy names its client in X-Forwarded-For; the header is free text.
func TestParseEveForwardedFor(t *testing.T) {
	for xff, want := range map[string]string{
		"203.0.113.7": "203.0.113.7", "2001:db8::5": "2001:db8::5", "::ffff:203.0.113.7": "203.0.113.7", "<script>": "", "": "",
	} {
		a, err := ParseEve(fmt.Appendf(nil, `{"timestamp":"2026-12-27T20:05:41.043135+0000","event_type":"alert","proto":"TCP","alert":{"signature_id":9200001,"xff":%q}}`, xff))
		if err != nil || a.XFF != want {
			t.Errorf("%q: %q, %v, want %q", xff, a.XFF, err, want)
		}
	}
}

func TestParseEve(t *testing.T) {
	data, err := os.ReadFile("testdata/eve.json")
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	var got []*Alert
	for _, l := range lines {
		a, err := ParseEve(l)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, a)
	}
	redline := Alert{TsNs: 1689028790753113000, CommunityID: "1:AYi9bfHijzNEzoqJWHkeWLpMpdg=", Source: SourceSuricata, Type: TypeAlert,
		SignatureID: 2046045, Signature: "ET MALWARE [ANY.RUN] RedLine Stealer/MetaStealer Family Related (MC-NMF Authorization)",
		Category: "A Network Trojan was detected", Severity: SeverityHigh, Transport: "tcp",
		SrcIP: "10.7.10.47", SrcPort: 49744, DstIP: "194.26.135.119", DstPort: 12432, Action: "allowed"}
	if *got[0] != redline {
		t.Errorf("alert: %+v", *got[0])
	}
	if got[1].AppProto != "dns" || got[1].Transport != "udp" || got[1].Severity != SeverityMedium {
		t.Errorf("dns alert: %+v", *got[1])
	}
	if got[2].SignatureID != 2200121 || got[2].CommunityID != "" || got[2].SrcIP != "" {
		t.Errorf("decoder alert: %+v", *got[2])
	}
	if a := got[3]; a.Type != TypeAnomaly || a.Signature != "stream.pkt_broken_ack" || a.Category != "anomaly/stream" || a.Severity != SeverityLow {
		t.Errorf("stream anomaly: %+v", *a)
	}
	if a := got[4]; a.Signature != "INVALID_RECORD_TYPE" || a.AppProto != "tls" || a.Detail != "proto_parser" {
		t.Errorf("applayer anomaly: %+v", *a)
	}
	if got[5] != nil {
		t.Errorf("stats record: %+v", *got[5])
	}
	// Our Community ID must match Suricata's for the same flow.
	for _, a := range got[:5] {
		if a.SrcPort == 0 {
			continue
		}
		src, dst := netip.MustParseAddr(a.SrcIP), netip.MustParseAddr(a.DstIP)
		if id := pipeline.CommunityID(a.Transport, src, dst, a.SrcPort, a.DstPort); id != a.CommunityID {
			t.Errorf("community id %s, suricata %s", id, a.CommunityID)
		}
	}
	tagged, err := ParseEve([]byte(`{"event_type":"alert","timestamp":"2023-07-10T22:39:50.753113+0000","vlan":[10,20],"alert":{}}`))
	if err != nil || tagged.Encapsulation != "/vlan:10/vlan:20" || got[0].Encapsulation != "" {
		t.Errorf("vlan alert: %+v %v", tagged, err)
	}
	if _, err := ParseEve([]byte(`{"event_type":"alert","timestamp":"bad"}`)); err == nil {
		t.Error("bad timestamp accepted")
	}
}

// An alert without a severity is high like in the API; others keep theirs.
func TestParseEveAlertWithoutSeverity(t *testing.T) {
	for fields, want := range map[string]uint8{
		`"alert":{}`:               SeverityHigh,
		`"alert":{"severity":0}`:   SeverityHigh,
		`"alert":{"severity":2}`:   SeverityMedium,
		`"alert":{"severity":255}`: 255,
	} {
		a, err := ParseEve([]byte(`{"event_type":"alert","timestamp":"2023-07-10T22:39:50.753113+0000",` + fields + `}`))
		if err != nil || a.Severity != want {
			t.Errorf("%s: %+v %v, want severity %d", fields, a, err, want)
		}
	}
}

func eveLine(sid int) string {
	return fmt.Sprintf(`{"timestamp":"2023-07-10T22:39:50.753113+0000","event_type":"alert","src_ip":"10.0.0.1","src_port":1,"dest_ip":"10.0.0.2","dest_port":2,"proto":"TCP","alert":{"signature_id":%d,"signature":"s","severity":1}}`+"\n", sid)
}

type eveHarness struct {
	t      *testing.T
	dir    string
	path   string
	sink   *alerts
	cancel context.CancelFunc
	done   chan error
}

func newEveHarness(t *testing.T) *eveHarness {
	dir := t.TempDir()
	return &eveHarness{t: t, dir: dir, path: filepath.Join(dir, "eve.json"), sink: &alerts{}}
}

func (h *eveHarness) start() {
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel, h.done = cancel, make(chan error, 1)
	r := &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Poll: 2 * time.Millisecond, Sink: h.sink}
	go func() { h.done <- r.Run(ctx) }()
}

func (h *eveHarness) stop() {
	h.cancel()
	<-h.done
}

func (h *eveHarness) write(path string, flag int, s string) {
	h.t.Helper()
	f, err := os.OpenFile(path, flag|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		h.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		h.t.Fatal(err)
	}
}

func (h *eveHarness) append(s string) { h.write(h.path, os.O_APPEND, s) }

// waitSIDs waits until exactly these signature IDs have arrived, in order.
func (h *eveHarness) waitSIDs(want ...int) {
	h.t.Helper()
	var got []int
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		got = got[:0]
		for _, a := range h.sink.snapshot() {
			got = append(got, int(a.SignatureID))
		}
		if fmt.Sprint(got) == fmt.Sprint(want) {
			return
		}
	}
	h.t.Fatalf("got sids %v, want %v", got, want)
}

// waitRewritten waits until the alerts after the first n end with all of want,
// in order. Delivery is at least once: a pass that overlaps the rewrite may
// deliver some of want before the file is read again from the top.
func (h *eveHarness) waitRewritten(n int, want ...int) {
	h.t.Helper()
	var got []int
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		got = got[:0]
		for _, a := range h.sink.snapshot()[n:] {
			got = append(got, int(a.SignatureID))
		}
		replayed := len(got) - len(want)
		if replayed >= 0 && slices.Equal(got[replayed:], want) &&
			!slices.ContainsFunc(got[:replayed], func(sid int) bool { return !slices.Contains(want, sid) }) {
			return
		}
	}
	h.t.Fatalf("got sids %v after the first %d, want %v", got, n, want)
}

func (h *eveHarness) waitOffset(off int64) {
	h.t.Helper()
	var pos evePosition
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		b, _ := os.ReadFile(filepath.Join(h.dir, "eve.pos"))
		if json.Unmarshal(b, &pos) == nil && pos.Offset == off {
			return
		}
	}
	h.t.Fatalf("checkpoint offset %d, want %d", pos.Offset, off)
}

func TestEveReaderFollow(t *testing.T) {
	h := newEveHarness(t)
	h.start() // before eve.json exists
	partial := eveLine(3)
	h.append(eveLine(1) + eveLine(2) + partial[:20])
	h.waitSIDs(1, 2)
	h.append(partial[20:])
	h.waitSIDs(1, 2, 3)

	// Rename rotation, with a straggler written to the old file.
	if err := os.Rename(h.path, h.path+".1"); err != nil {
		t.Fatal(err)
	}
	h.write(h.path+".1", os.O_APPEND, eveLine(4))
	h.append(eveLine(5))
	h.waitSIDs(1, 2, 3, 4, 5)

	// Copy-truncate rotation.
	if err := os.Truncate(h.path, 0); err != nil {
		t.Fatal(err)
	}
	h.waitOffset(0)
	h.append(eveLine(6))
	h.waitSIDs(1, 2, 3, 4, 5, 6)
	h.stop()
}

func TestEveReaderResume(t *testing.T) {
	h := newEveHarness(t)
	h.append(eveLine(1))
	h.start()
	h.waitSIDs(1)
	h.stop()

	// Written while stopped, then rotated away before the restart.
	h.append(eveLine(2))
	if err := os.Rename(h.path, h.path+".1"); err != nil {
		t.Fatal(err)
	}
	h.append(eveLine(3))
	h.start()
	h.waitSIDs(1, 2, 3)
	h.stop()

	// A plain restart neither repeats nor skips.
	h.append(eveLine(4))
	h.start()
	h.waitSIDs(1, 2, 3, 4)
	h.stop()
}

// rotate shifts eve.json to .1 and .1 to .2. Every file gets a distinct
// modification time, which the clock alone does not ensure in a fast test.
func (h *eveHarness) rotate(at time.Time) {
	h.t.Helper()
	if err := os.Chtimes(h.path, at, at); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Rename(h.path+".1", h.path+".2"); err != nil && !os.IsNotExist(err) {
		h.t.Fatal(err)
	}
	if err := os.Rename(h.path, h.path+".1"); err != nil {
		h.t.Fatal(err)
	}
}

// Every file rotated while stopped is read, oldest first. Files older than
// the checkpoint and files that hold no records are not.
func TestEveReaderResumeAfterRotations(t *testing.T) {
	h := newEveHarness(t)
	base := time.Now().Add(-time.Hour)
	h.append(eveLine(1))
	h.start()
	h.waitSIDs(1)
	h.stop()

	h.write(h.path+".old", 0, eveLine(100))
	if err := os.Chtimes(h.path+".old", base.Add(-time.Hour), base.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(h.path+".d", 0o755); err != nil {
		t.Fatal(err)
	}
	h.append(eveLine(2))
	h.rotate(base)
	h.append(eveLine(3))
	h.rotate(base.Add(time.Minute))
	h.append(eveLine(4))
	h.start()
	h.waitSIDs(1, 2, 3, 4)
	h.stop()

	h.append(eveLine(5))
	h.start()
	h.waitSIDs(1, 2, 3, 4, 5)
	h.stop()
}

// The checkpoint's file can be gone after several rotations, and its inode
// number taken by a newer file. Reading goes on with the oldest file rotated
// since, not with older ones.
func TestEveReaderResumeFileGone(t *testing.T) {
	for name, edit := range map[string]func(h *eveHarness, pos map[string]any){
		"deleted": func(*eveHarness, map[string]any) {},
		"inode reused": func(h *eveHarness, pos map[string]any) {
			fi, err := os.Stat(h.path)
			if err != nil {
				h.t.Fatal(err)
			}
			pos["inode"] = inode(fi)
		},
		"checkpoint without mod_time": func(_ *eveHarness, pos map[string]any) { delete(pos, "mod_time") },
	} {
		t.Run(name, func(t *testing.T) {
			h := newEveHarness(t)
			base := time.Now().Add(time.Hour)
			h.write(h.path+".old", 0, eveLine(100))
			if err := os.Chtimes(h.path+".old", base, base.Add(-2*time.Hour)); err != nil {
				t.Fatal(err)
			}
			h.append(eveLine(1))
			h.start()
			h.waitSIDs(1)
			h.stop()

			h.rotate(base)
			h.append(eveLine(2))
			h.rotate(base.Add(time.Minute))
			h.append(eveLine(3))
			if err := os.Rename(h.path+".1", h.path+".3"); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(h.path + ".2"); err != nil {
				t.Fatal(err)
			}
			h.append(eveLine(4))
			h.editCheckpoint(func(pos map[string]any) { edit(h, pos) })
			h.start()
			h.waitSIDs(1, 2, 3, 4)
			h.stop()
		})
	}
}

// The same when eve.json itself appears only after the start.
func TestEveReaderResumeFileGoneBeforeLog(t *testing.T) {
	h := newEveHarness(t)
	h.append(eveLine(1))
	h.start()
	h.waitSIDs(1)
	h.stop()
	if err := os.Remove(h.path); err != nil {
		t.Fatal(err)
	}
	h.append(eveLine(2))
	h.rotate(time.Now().Add(time.Hour))

	r := &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Sink: h.sink}
	tail := &eveTail{}
	defer tail.close()
	if err := r.resume(tail); err != nil {
		t.Fatal(err)
	}
	if err := r.drain(context.Background(), tail); err != nil {
		t.Fatal(err)
	}
	h.waitSIDs(1, 2)
	h.append(eveLine(3))
	if switched, err := r.follow(context.Background(), tail); err != nil || !switched {
		t.Fatalf("switched %v, err %v", switched, err)
	}
	if err := r.drain(context.Background(), tail); err != nil {
		t.Fatal(err)
	}
	h.waitSIDs(1, 2, 3)
}

// editCheckpoint changes the saved position of a stopped reader.
func (h *eveHarness) editCheckpoint(edit func(pos map[string]any)) {
	h.t.Helper()
	path := filepath.Join(h.dir, "eve.pos")
	b, err := os.ReadFile(path)
	if err != nil {
		h.t.Fatal(err)
	}
	var pos map[string]any
	if err := json.Unmarshal(b, &pos); err != nil {
		h.t.Fatal(err)
	}
	edit(pos)
	if b, err = json.Marshal(pos); err != nil {
		h.t.Fatal(err)
	}
	h.write(path, os.O_TRUNC, string(b))
}

// Two rotations between polls lose nothing either.
func TestEveReaderFollowRotations(t *testing.T) {
	h := newEveHarness(t)
	base := time.Now().Add(-time.Hour)
	h.append(eveLine(1))
	r := &EveReader{Path: h.path, Sink: h.sink}
	tail := &eveTail{}
	defer tail.close()
	if err := r.reopen(tail); err != nil {
		t.Fatal(err)
	}
	h.append(eveLine(2))
	h.rotate(base)
	h.append(eveLine(3))
	h.rotate(base.Add(time.Minute))
	h.append(eveLine(4))
	if switched, err := r.follow(context.Background(), tail); err != nil || !switched {
		t.Fatalf("switched %v, err %v", switched, err)
	}
	if err := r.drain(context.Background(), tail); err != nil {
		t.Fatal(err)
	}
	h.waitSIDs(1, 2, 3, 4)
}

// A stop while catching up leaves the checkpoint on the file being read.
func TestEveReaderStopDuringCatchUp(t *testing.T) {
	h := newEveHarness(t)
	base := time.Now().Add(-time.Hour)
	h.append(eveLine(1))
	h.start()
	h.waitSIDs(1)
	h.stop()
	h.rotate(base)
	h.append(eveLine(2) + eveLine(3))
	h.rotate(base.Add(time.Minute))
	h.append(eveLine(4))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Sink: sinkFunc(func(a *Alert) error {
		cancel() // after the first line
		return h.sink.WriteAlert(a)
	})}
	if err := r.Run(ctx); err != context.Canceled {
		t.Fatal(err)
	}
	h.waitSIDs(1, 2)
	h.start()
	h.waitSIDs(1, 2, 3, 4)
	h.stop()
}

// While the checkpoint cannot be written, reading goes on from the position in
// memory, across rotation too. The next write that succeeds catches up.
func TestEveReaderCheckpointNotWritable(t *testing.T) {
	h := newEveHarness(t)
	blocked := filepath.Join(h.dir, "eve.pos.tmp") // a directory fails the write, for root too
	if err := os.Mkdir(blocked, 0o755); err != nil {
		t.Fatal(err)
	}
	h.append(eveLine(1))
	h.start()
	h.waitSIDs(1)
	h.append(eveLine(2))
	h.waitSIDs(1, 2)
	h.rotate(time.Now().Add(-time.Hour))
	h.append(eveLine(3) + eveLine(4))
	h.waitSIDs(1, 2, 3, 4)

	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	h.waitOffset(int64(2 * len(eveLine(3))))
	h.stop()
	h.append(eveLine(5))
	h.start()
	h.waitSIDs(1, 2, 3, 4, 5)
	h.stop()
}

// A checkpoint named like a rotated file is not read as one, which would move
// the checkpoint off the unfinished file.
func TestEveReaderCheckpointNextToLog(t *testing.T) {
	h := newEveHarness(t)
	checkpoint := h.path + ".pos"
	// run reads until the alert stop, at which the sink returns err.
	run := func(stop int64, err error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		r := &EveReader{Path: h.path, Checkpoint: checkpoint, Poll: 2 * time.Millisecond, Sink: sinkFunc(func(a *Alert) error {
			if int64(a.SignatureID) == stop {
				cancel()
				if err != nil {
					return err
				}
			}
			return h.sink.WriteAlert(a)
		})}
		want := err
		if want == nil {
			want = context.Canceled
		}
		if got := r.Run(ctx); got != want {
			t.Fatalf("run: %v, want %v", got, want)
		}
	}
	h.append(eveLine(1))
	run(1, nil)
	saved, err := os.ReadFile(checkpoint)
	if err != nil {
		t.Fatal(err)
	}

	// Both state files sort between the two rotated files.
	h.rotate(time.Now().Add(-time.Hour))
	h.append(eveLine(2))
	h.rotate(time.Now().Add(time.Hour))
	h.append(eveLine(3))
	h.write(checkpoint+".tmp", 0, string(saved)) // left by a crash
	run(2, errors.New("sink failed"))
	if b, err := os.ReadFile(checkpoint); err != nil || !bytes.Equal(b, saved) {
		t.Fatalf("checkpoint %s, want %s, err %v", b, saved, err)
	}
	run(3, nil)
	h.waitSIDs(1, 2, 3)
}

// A copy-truncated file can outgrow the old offset before the next poll.
func TestEveReaderRewrittenPastOffset(t *testing.T) {
	h := newEveHarness(t)
	h.append(eveLine(1))
	h.start()
	h.waitSIDs(1)
	h.waitOffset(int64(len(eveLine(1))))
	h.write(h.path, os.O_TRUNC, eveLine(2)+eveLine(3)+eveLine(4))
	h.waitRewritten(1, 2, 3, 4)
	h.stop()

	// The same while stopped.
	n := len(h.sink.snapshot())
	h.write(h.path, os.O_TRUNC, eveLine(5)+eveLine(6)+eveLine(7)+eveLine(8))
	h.start()
	h.waitRewritten(n, 5, 6, 7, 8)
	h.stop()
}

// copyTruncate rotates eve.json to a copy last written at the given time and
// empties it.
func (h *eveHarness) copyTruncate(to string, at time.Time) {
	h.t.Helper()
	b, err := os.ReadFile(h.path)
	if err != nil {
		h.t.Fatal(err)
	}
	h.write(to, os.O_TRUNC, string(b))
	if err := os.Chtimes(to, at, at); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Truncate(h.path, 0); err != nil {
		h.t.Fatal(err)
	}
}

// Lines that copy-truncate rotation moved to the copy before they were read
// come from there, whether the reader was stopped or running.
func TestEveReaderCopyTruncateUnread(t *testing.T) {
	h := newEveHarness(t)
	h.append(eveLine(1))
	h.start()
	h.waitSIDs(1)
	h.stop()
	h.append(eveLine(2))
	h.write(h.path+".part", 0, eveLine(1)) // an incomplete copy
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(h.path+".part", past, past); err != nil {
		t.Fatal(err)
	}
	h.copyTruncate(h.path+".1", past.Add(time.Minute))
	h.append(eveLine(3))
	h.start()
	h.waitSIDs(1, 2, 3)
	h.stop()

	r := &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Sink: h.sink}
	tail := &eveTail{}
	defer tail.close()
	if err := r.resume(tail); err != nil {
		t.Fatal(err)
	}
	h.append(eveLine(4))
	h.copyTruncate(h.path+".2", past.Add(2*time.Minute))
	h.append(eveLine(5) + eveLine(6))
	for range 2 {
		if err := r.drain(context.Background(), tail); err != nil {
			t.Fatal(err)
		}
		if _, err := r.follow(context.Background(), tail); err != nil {
			t.Fatal(err)
		}
	}
	h.waitSIDs(1, 2, 3, 4, 5, 6)
}

// Lines read between the copy and the truncation are not in the copy, and
// nothing is read twice.
func TestEveReaderCopyTruncateRead(t *testing.T) {
	h := newEveHarness(t)
	h.append(eveLine(1))
	h.write(h.path+".1", 0, eveLine(1))
	h.append(eveLine(2))
	h.start()
	h.waitSIDs(1, 2)
	h.stop()
	h.write(h.path, os.O_TRUNC, eveLine(3))
	h.start()
	h.waitSIDs(1, 2, 3)
	h.stop()
}

// A checkpoint at the start of eve.json does not hide the copy.
func TestEveReaderCopyTruncateNothingRead(t *testing.T) {
	h := newEveHarness(t)
	h.append("")
	h.start()
	h.waitOffset(0)
	h.stop()
	h.append(eveLine(1))
	h.copyTruncate(h.path+".1", time.Now().Add(time.Hour))
	h.append(eveLine(2))
	h.start()
	h.waitSIDs(1, 2)
	h.stop()
}

// The same while running: the copy is found although no byte of eve.json was
// read before the truncation, both at the first start and after a rotation.
func TestEveReaderCopyTruncateNothingReadRunning(t *testing.T) {
	h := newEveHarness(t)
	h.write(h.path+".old", 0, eveLine(100)) // from before the first start
	h.append("")
	r := &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Sink: h.sink}
	tail := &eveTail{}
	defer tail.close()
	if err := r.resume(tail); err != nil {
		t.Fatal(err)
	}
	poll := func() {
		t.Helper()
		for switched := true; switched; {
			if err := r.drain(context.Background(), tail); err != nil {
				t.Fatal(err)
			}
			var err error
			if switched, err = r.follow(context.Background(), tail); err != nil {
				t.Fatal(err)
			}
		}
	}
	poll()
	h.append(eveLine(1))
	h.copyTruncate(h.path+".1", time.Now())
	h.append(eveLine(2))
	poll()
	h.waitSIDs(1, 2)

	// Two rotations between polls, after eve.json was found empty.
	h.append(eveLine(3))
	h.copyTruncate(h.path+".2", time.Now())
	poll()
	h.append(eveLine(4))
	h.copyTruncate(h.path+".3", time.Now())
	h.append(eveLine(5))
	h.copyTruncate(h.path+".4", time.Now().Add(time.Second))
	h.append(eveLine(6))
	poll()
	h.waitSIDs(1, 2, 3, 4, 5, 6)
}

// A copy still being written is left alone: its lines come from eve.json, and
// from the copy only after the truncation.
func TestEveReaderCopyInProgress(t *testing.T) {
	h := newEveHarness(t)
	h.append("")
	r := &EveReader{Path: h.path, Sink: h.sink}
	tail := &eveTail{}
	defer tail.close()
	if err := r.resume(tail); err != nil {
		t.Fatal(err)
	}
	h.append(eveLine(1) + eveLine(2))
	h.write(h.path+".1", 0, eveLine(1))
	if err := r.drain(context.Background(), tail); err != nil {
		t.Fatal(err)
	}
	h.waitSIDs(1, 2)
	h.append(eveLine(3))
	h.copyTruncate(h.path+".1", time.Now())
	h.append(eveLine(4))
	for range 2 {
		if err := r.drain(context.Background(), tail); err != nil {
			t.Fatal(err)
		}
		if _, err := r.follow(context.Background(), tail); err != nil {
			t.Fatal(err)
		}
	}
	h.waitSIDs(1, 2, 3, 4)
}

// Files written within one tick of the file system clock have equal
// modification times. None is skipped, and those read are not read again while
// the new eve.json is empty, even if a late line makes them newer.
func TestEveReaderEqualModTimes(t *testing.T) {
	at := time.Now().Add(-time.Hour).Truncate(time.Second)
	t.Run("file gone", func(t *testing.T) {
		h := newEveHarness(t)
		h.append(eveLine(1))
		if err := os.Chtimes(h.path, at, at); err != nil {
			t.Fatal(err)
		}
		h.start()
		h.waitSIDs(1)
		h.stop()
		h.rotate(at)
		h.append(eveLine(2))
		h.rotate(at)
		if err := os.Remove(h.path + ".2"); err != nil {
			t.Fatal(err)
		}
		h.append(eveLine(3))
		h.start()
		h.waitSIDs(1, 2, 3)
		h.stop()
	})
	t.Run("nothing read", func(t *testing.T) {
		h := newEveHarness(t)
		h.append("")
		if err := os.Chtimes(h.path, at, at); err != nil {
			t.Fatal(err)
		}
		h.start()
		h.waitOffset(0)
		h.stop()
		h.append(eveLine(1))
		h.copyTruncate(h.path+".1", at)
		h.append(eveLine(2))
		h.start()
		h.waitSIDs(1, 2)
		h.stop()
	})
	t.Run("already read", func(t *testing.T) {
		h := newEveHarness(t)
		h.append(eveLine(1))
		h.start()
		h.waitSIDs(1)
		h.stop()
		h.rotate(at)
		h.append(eveLine(2))
		h.rotate(at)
		h.append("")
		if err := os.Chtimes(h.path, at, at); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			h.start()
			h.waitSIDs(1, 2)
			h.waitOffset(0)
			time.Sleep(20 * time.Millisecond) // several polls
			h.stop()
			h.write(h.path+".1", os.O_APPEND, "{}\n")
		}
		h.append(eveLine(3))
		h.start()
		h.waitSIDs(1, 2, 3)
		h.stop()
	})
}

// Rotations at the pace of the real clock, without setting any times.
func TestEveReaderRotationsRealClock(t *testing.T) {
	rename := func(h *eveHarness, from, to string) {
		h.t.Helper()
		if err := os.Rename(h.path+from, h.path+to); err != nil {
			h.t.Fatal(err)
		}
	}
	t.Run("file gone", func(t *testing.T) {
		h := newEveHarness(t)
		h.append(eveLine(1))
		h.start()
		h.waitSIDs(1)
		h.stop()
		rename(h, "", ".2")
		h.append(eveLine(2))
		rename(h, "", ".1")
		h.append(eveLine(3))
		if err := os.Remove(h.path + ".2"); err != nil {
			t.Fatal(err)
		}
		h.start()
		h.waitSIDs(1, 2, 3)
		h.stop()
	})
	t.Run("nothing read", func(t *testing.T) {
		h := newEveHarness(t)
		h.append("")
		h.start()
		h.waitOffset(0)
		h.append(eveLine(1))
		h.write(h.path+".1", 0, eveLine(1))
		h.write(h.path, os.O_TRUNC, eveLine(2))
		// The running reader may deliver line 1 before the truncation.
		h.waitSIDs(1, 2)
		h.stop()
	})
}

type sinkFunc func(*Alert) error

func (f sinkFunc) WriteAlert(a *Alert) error { return f(a) }

// A rewrite in the middle of a pass repeats lines but loses none.
func TestEveReaderRewrittenDuringPass(t *testing.T) {
	h := newEveHarness(t)
	h.append(eveLine(1))
	r := &EveReader{Path: h.path, Sink: sinkFunc(func(a *Alert) error {
		if a.SignatureID == 1 {
			h.write(h.path, os.O_TRUNC, eveLine(2)+eveLine(3)+eveLine(4))
		}
		return h.sink.WriteAlert(a)
	})}
	tail := &eveTail{}
	defer tail.close()
	if err := r.reopen(tail); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := r.drain(context.Background(), tail); err != nil {
			t.Fatal(err)
		}
	}
	h.waitRewritten(1, 2, 3, 4)
}

// Checkpoints without a head resume at their offset and gain one.
func TestEveReaderResumeWithoutHead(t *testing.T) {
	h := newEveHarness(t)
	h.append(eveLine(1) + eveLine(2))
	fi, err := os.Stat(h.path)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := fmt.Sprintf(`{"inode":%d,"offset":%d}`, inode(fi), len(eveLine(1)))
	h.write(filepath.Join(h.dir, "eve.pos"), os.O_TRUNC, checkpoint)
	h.start()
	h.waitSIDs(2)
	h.waitOffset(fi.Size())
	h.write(h.path, os.O_TRUNC, eveLine(3)+eveLine(4)+eveLine(5))
	h.waitRewritten(1, 3, 4, 5)
	h.stop()
}

// A file that was shorter than a checkpoint without a head when opened can
// outgrow the old offset before the first pass.
func TestEveReaderResumeShorterWithoutHead(t *testing.T) {
	for _, before := range []string{"", eveLine(2)} {
		h := newEveHarness(t)
		h.append(before)
		f, err := os.Open(h.path)
		if err != nil {
			t.Fatal(err)
		}
		fi, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		tail := &eveTail{}
		defer tail.close()
		tail.open(f, evePosition{Inode: inode(fi), Offset: int64(2 * len(eveLine(1)))})
		h.write(h.path, os.O_TRUNC, eveLine(2)+eveLine(3)+eveLine(4))
		if err := (&EveReader{Path: h.path, Sink: h.sink}).drain(context.Background(), tail); err != nil {
			t.Fatal(err)
		}
		h.waitSIDs(2, 3, 4)
	}
}

// batchDB stores batches like ClickHouse: once per token. before and after
// run around the insert, and an error from either is the caller's.
type batchDB struct {
	alerts
	tokens        map[string]bool
	largest       int
	before, after func() error
}

func (d *batchDB) WriteAlerts(ctx context.Context, token string, batch []*Alert) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.before != nil {
		if err := d.before(); err != nil {
			return err
		}
	}
	if !d.tokens[token] {
		if d.tokens == nil {
			d.tokens = map[string]bool{}
		}
		d.tokens[token] = true
		d.largest = max(d.largest, len(batch))
		for _, a := range batch {
			_ = d.WriteAlert(a)
		}
	}
	if d.after != nil {
		return d.after()
	}
	return nil
}

func (h *eveHarness) batchReader(db *batchDB) *EveReader {
	h.sink = &db.alerts
	return &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Poll: time.Millisecond, Sink: db}
}

// read runs a new reader until it has caught up.
func (h *eveHarness) read(db *batchDB) {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r := h.batchReader(db)
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	for r.CaughtUp().IsZero() && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if ctx.Err() != nil {
		h.t.Error("not caught up")
	}
	cancel()
	<-done
}

// A process that ends around an insert leaves neither a gap nor a repeat,
// wherever the log went meanwhile. Equal records stay separate alerts.
func TestEveReaderEndsDuringInsert(t *testing.T) {
	rotations := map[string]func(*eveHarness){
		"none":   func(*eveHarness) {},
		"rename": func(h *eveHarness) { h.rotate(time.Now()) },
		"copy": func(h *eveHarness) {
			b, err := os.ReadFile(h.path)
			if err != nil {
				h.t.Fatal(err)
			}
			h.write(h.path+".1", 0, string(b))
			if err := os.Truncate(h.path, 0); err != nil {
				h.t.Fatal(err)
			}
		},
	}
	logs := []struct {
		name  string
		read  string // before the batch
		batch []int
		want  []int
	}{
		{"first", "", []int{2, 2, 3}, []int{2, 2, 3}},
		{"later", eveLine(1), []int{2, 2, 3}, []int{1, 2, 2, 3}},
		// Shorter than eveHeadSize.
		{"short", "", []int{2}, []int{2}},
		{"short later", `{"event_type":"stats"}` + "\n", []int{2}, []int{2}},
	}
	for name, rotate := range rotations {
		for _, log := range logs {
			for _, stored := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/stored=%v", name, log.name, stored), func(t *testing.T) {
					h := newEveHarness(t)
					db := &batchDB{}
					if log.read != "" {
						h.append(log.read)
						h.read(db)
					}
					for _, sid := range log.batch {
						h.append(eveLine(sid))
					}
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					end := func() error { cancel(); return errors.New("ended") }
					if stored {
						db.after = end
					} else {
						db.before = end
					}
					if err := h.batchReader(db).Run(ctx); err != context.Canceled {
						t.Fatal(err)
					}
					db.before, db.after = nil, nil

					// Unlike the lines before it from the first bytes on.
					h.append(strings.Replace(eveLine(4), "2023-07-10", "2023-07-11", 1))
					rotate(h)
					h.append(eveLine(5))
					h.read(db)
					h.read(db)
					h.waitSIDs(append(slices.Clone(log.want), 4, 5)...)
				})
			}
		}
	}
}

// While alerts cannot be stored the reader waits, and is not caught up.
func TestEveReaderWaitsForStorage(t *testing.T) {
	for _, checkpoint := range []bool{true, false} {
		t.Run(fmt.Sprintf("checkpoint=%v", checkpoint), func(t *testing.T) {
			h := newEveHarness(t)
			fails := 0
			var r *EveReader
			db := &batchDB{before: func() error {
				if fails++; fails > 5 {
					return nil
				}
				if !r.CaughtUp().IsZero() {
					t.Error("caught up with alerts not stored")
				}
				h.append(eveLine(10 + fails))
				return errors.New("unavailable")
			}}
			r = h.batchReader(db)
			if !checkpoint {
				r.Checkpoint = ""
			}
			h.append(eveLine(1) + eveLine(2))
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- r.Run(ctx) }()
			h.waitSIDs(1, 2, 11, 12, 13, 14, 15)
			cancel()
			<-done
			if r.CaughtUp().IsZero() {
				t.Error("not caught up")
			}
		})
	}
}

// Batches are bounded in alerts and days, and one of many is repeated as it was.
func TestEveReaderBatchLimits(t *testing.T) {
	h := newEveHarness(t)
	var log strings.Builder
	var want []int
	for i := range 2*eveBatchAlerts + 500 {
		want = append(want, i+1)
		log.WriteString(eveLine(i + 1))
	}
	h.append(log.String())
	db := &batchDB{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db.after = func() error {
		if len(db.tokens) == 2 {
			cancel()
			return errors.New("ended")
		}
		return nil
	}
	if err := h.batchReader(db).Run(ctx); err != context.Canceled {
		t.Fatal(err)
	}
	db.after = nil
	h.append(eveLine(9999))
	h.read(db)
	h.waitSIDs(append(want, 9999)...)
	if db.largest != eveBatchAlerts {
		t.Errorf("largest batch %d, want %d", db.largest, eveBatchAlerts)
	}

	h = newEveHarness(t)
	day := time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range eveBatchDays + 1 {
		h.append(strings.Replace(eveLine(i+1), "2023-07-10", day.AddDate(0, 0, i).Format(time.DateOnly), 1))
	}
	db = &batchDB{}
	h.read(db)
	if len(db.tokens) != 2 || db.largest != eveBatchDays {
		t.Errorf("%d batches, largest %d", len(db.tokens), db.largest)
	}
}

// The log may be rotated while the reader waits for storage.
func TestEveReaderRotatedWhileWaiting(t *testing.T) {
	for _, copied := range []bool{false, true} {
		t.Run(fmt.Sprintf("copied=%v", copied), func(t *testing.T) {
			h := newEveHarness(t)
			var log strings.Builder
			var want []int
			for i := range eveBatchAlerts + 500 {
				want = append(want, i+1)
				log.WriteString(eveLine(i + 1))
			}
			h.append(log.String())
			var next strings.Builder // longer than the log before it
			for i := range 2 * eveBatchAlerts {
				want = append(want, 5001+i)
				next.WriteString(eveLine(5001 + i))
			}
			calls := 0
			db := &batchDB{before: func() error {
				calls++
				switch {
				case calls == 1 && copied:
					h.write(h.path+".1", 0, log.String())
					if err := os.Truncate(h.path, 0); err != nil {
						t.Fatal(err)
					}
					h.append(next.String())
				case calls == 1:
					h.rotate(time.Now())
					h.append(next.String())
				case !copied && (calls == 3 || calls == 5): // late lines in the old file
					h.write(h.path+".1", os.O_APPEND, eveLine(1500+calls))
				default:
					return nil
				}
				return errors.New("unavailable")
			}}
			if !copied {
				want = slices.Insert(want, eveBatchAlerts+500, 1503, 1505)
			}
			h.read(db)
			h.waitSIDs(want...)
		})
	}
}

// The same with a batch that ends at the end of the file, and with the copy of
// the log gone by the time it is stored. The file rotated after it is still
// read, although eve.json is newer.
func TestEveReaderCopyTruncatedTwiceWhileWaiting(t *testing.T) {
	h := newEveHarness(t)
	now := time.Now()
	h.append(eveLine(1) + eveLine(2))
	if err := os.Chtimes(h.path, now.Add(-time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	calls := 0
	db := &batchDB{before: func() error {
		if calls++; calls > 1 {
			return nil
		}
		h.copyTruncate(h.path+".1", now.Add(-30*time.Minute))
		h.append(eveLine(3))
		h.copyTruncate(h.path+".1", now.Add(-10*time.Minute)) // replaces the first copy
		h.append(eveLine(4))
		return errors.New("unavailable")
	}}
	h.read(db)
	h.read(db)
	h.waitSIDs(1, 2, 3, 4)
}

// Many rotated files are read sequentially without holding a descriptor per file.
func TestEveReaderManyRotationsLowFDLimit(t *testing.T) {
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("/proc/self/fd unavailable:", err)
	}
	var orig syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &orig); err != nil {
		t.Skip("getrlimit unavailable:", err)
	}

	h := newEveHarness(t)
	base := time.Now().Add(-2 * time.Hour)
	h.append(eveLine(1))
	if err := os.Chtimes(h.path, base, base); err != nil {
		t.Fatal(err)
	}
	h.start()
	h.waitSIDs(1)
	h.stop()

	if err := os.Rename(h.path, h.path+".0"); err != nil {
		t.Fatal(err)
	}
	const rotated = 40
	want := []int{1}
	for i := 1; i <= rotated; i++ {
		p := fmt.Sprintf("%s.%03d", h.path, i)
		h.write(p, os.O_TRUNC, eveLine(i+1))
		mt := base.Add(time.Duration(i) * time.Second)
		if err := os.Chtimes(p, mt, mt); err != nil {
			t.Fatal(err)
		}
		want = append(want, i+1)
	}
	h.append(eveLine(rotated + 2))
	mt := base.Add(time.Duration(rotated+1) * time.Second)
	if err := os.Chtimes(h.path, mt, mt); err != nil {
		t.Fatal(err)
	}
	want = append(want, rotated+2)

	low := orig
	low.Cur = uint64(len(fds) + 15)
	if low.Cur >= orig.Cur {
		t.Skip("current RLIMIT_NOFILE is already low")
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &low); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &orig) })

	h.start()
	defer h.stop()
	h.waitSIDs(want...)
}

// A rotated file that temporarily cannot be opened is not skipped past the checkpoint.
func TestEveReaderUnreadableRotatedFilePreserved(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	h := newEveHarness(t)
	base := time.Now().Add(-time.Hour)
	h.append(eveLine(1))
	h.start()
	h.waitSIDs(1)
	h.stop()

	h.rotate(base)
	h.append(eveLine(2))
	h.rotate(base.Add(time.Minute))
	h.append(eveLine(3))

	unreadable := h.path + ".1"
	if err := os.Chmod(unreadable, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o644) })

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	r := &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Poll: 2 * time.Millisecond, Sink: h.sink}
	if err := r.Run(ctx); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Run err = %v, want open error for unreadable rotated file", err)
	}

	if err := os.Chmod(unreadable, 0o644); err != nil {
		t.Fatal(err)
	}
	h.start()
	defer h.stop()
	h.waitSIDs(1, 2, 3)
}

// When only one descriptor remains, opening eve.json succeeds while reading
// the directory fails with EMFILE. Both follow and locate must return the
// error and keep the checkpoint instead of skipping rotated files.
func TestEveReaderDirectoryReadFDLimitPreservesCheckpoint(t *testing.T) {
	var orig syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &orig); err != nil {
		t.Skip("getrlimit unavailable:", err)
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("/proc/self/fd unavailable:", err)
	}
	low := orig
	low.Cur = uint64(len(fds) + 32)
	if low.Cur >= orig.Cur {
		t.Skip("current RLIMIT_NOFILE is already low")
	}

	h := newEveHarness(t)
	base := time.Now().Add(-time.Hour)
	h.append(eveLine(1))
	if err := os.Chtimes(h.path, base, base); err != nil {
		t.Fatal(err)
	}
	h.start()
	h.waitSIDs(1)
	h.stop()

	r := &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Poll: 2 * time.Millisecond, Sink: h.sink}
	tail := &eveTail{}
	defer tail.close()
	if err := r.resume(tail); err != nil {
		t.Fatal(err)
	}

	h.rotate(base)
	h.append(eveLine(2))
	h.rotate(base.Add(time.Minute))
	h.append(eveLine(3))
	if err := os.Chtimes(h.path, base.Add(2*time.Minute), base.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(h.path, h.path+".0"); err != nil {
		t.Fatal(err)
	}
	h.append(eveLine(4))
	if err := os.Chtimes(h.path, base.Add(3*time.Minute), base.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}

	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &low); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &orig) }()

	// Exhaust descriptors until EMFILE, then free exactly one so os.Open(r.Path)
	// succeeds while directory enumeration fails.
	var held []*os.File
	releaseAll := func() {
		for _, f := range held {
			f.Close()
		}
		held = nil
	}
	defer releaseAll()
	for {
		f, err := os.Open(os.DevNull)
		if err != nil {
			break
		}
		held = append(held, f)
	}
	if len(held) == 0 {
		t.Fatal("failed to reserve any descriptors")
	}
	held[len(held)-1].Close()
	held = held[:len(held)-1]

	if _, err := r.follow(context.Background(), tail); err == nil {
		t.Fatal("follow succeeded despite EMFILE during directory enumeration")
	}

	// Exhaust the remaining descriptor after closing tail so locate hits EMFILE
	// when reading the directory, and verify it propagates the error without
	// advancing the checkpoint.
	tail.close()
	for {
		f, err := os.Open(os.DevNull)
		if err != nil {
			break
		}
		held = append(held, f)
	}
	if err := r.locate(tail); err == nil {
		t.Fatal("locate succeeded despite EMFILE during directory enumeration")
	}

	releaseAll()
	_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &orig)

	h.start()
	h.waitSIDs(1, 2, 3, 4)
	h.stop()
}

// Files read in one pass are told apart by path, even if they start alike.
func TestEveReaderSharedPrefixIndependentFiles(t *testing.T) {
	data, err := os.ReadFile("testdata/eve.json")
	if err != nil {
		t.Fatal(err)
	}
	sample, _, ok := bytes.Cut(data, []byte("\n"))
	if !ok {
		t.Fatal("missing newline in testdata/eve.json")
	}
	longLine := func(sid int) string {
		s := strings.Replace(string(sample), `"signature_id":2046045`, fmt.Sprintf(`"signature_id":%d`, sid), 1)
		if !strings.Contains(s, fmt.Sprintf(`"signature_id":%d`, sid)) {
			t.Fatal("sample did not contain expected signature_id")
		}
		return s + "\n"
	}
	if longLine(1)[:eveHeadSize] != longLine(3)[:eveHeadSize] {
		t.Fatal("test lines do not share the first eveHeadSize bytes")
	}

	t.Run("single catch-up", func(t *testing.T) {
		h := newEveHarness(t)
		base := time.Now().Add(-time.Hour)
		h.append(longLine(1))
		if err := os.Chtimes(h.path, base, base); err != nil {
			t.Fatal(err)
		}
		h.start()
		h.waitSIDs(1)
		h.stop()

		h.rotate(base)
		h.append(eveLine(2))
		h.rotate(base.Add(time.Minute))
		h.append(longLine(3))
		if err := os.Chtimes(h.path, base.Add(2*time.Minute), base.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(h.path, h.path+".0"); err != nil {
			t.Fatal(err)
		}
		h.append(eveLine(4))
		if err := os.Chtimes(h.path, base.Add(3*time.Minute), base.Add(3*time.Minute)); err != nil {
			t.Fatal(err)
		}

		h.start()
		h.waitSIDs(1, 2, 3, 4)
		h.stop()
	})
}

// First start without a checkpoint skips pre-existing archives even when they
// are unreadable, and still reads alerts from the current eve.json.
func TestEveReaderFirstStartSkipsUnreadableArchive(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	for _, sameTime := range []bool{false, true} {
		name := "older archive"
		if sameTime {
			name = "same mtime archive"
		}
		t.Run(name, func(t *testing.T) {
			h := newEveHarness(t)
			now := time.Now()
			archive := h.path + ".1.gz"
			h.write(archive, os.O_TRUNC, "\x1f\x8b\x08\x00unreadable")
			h.append(eveLine(1))
			if sameTime {
				if err := os.Chtimes(archive, now, now); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(h.path, now, now); err != nil {
					t.Fatal(err)
				}
			} else {
				old := now.Add(-time.Hour)
				if err := os.Chtimes(archive, old, old); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(h.path, now, now); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(archive, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(archive, 0o644) })

			h.start()
			h.waitSIDs(1)
			// Rotate eve.json with the same mtime; follow and restarts must
			// continue skipping the unreadable pre-existing archive.
			h.rotate(now)
			h.append(eveLine(2))
			if err := os.Chtimes(h.path, now, now); err != nil {
				t.Fatal(err)
			}
			h.waitSIDs(1, 2)
			h.stop()

			for i := range 2 {
				h.rotate(now)
				h.append(eveLine(3 + i))
				if err := os.Chtimes(h.path, now, now); err != nil {
					t.Fatal(err)
				}
				h.start()
				want := []int{1, 2, 3}
				if i == 1 {
					want = append(want, 4)
				}
				h.waitSIDs(want...)
				h.stop()
			}

			// A newly rotated log that becomes unreadable after startup must
			// still fail rather than being treated as a skipped archive.
			h.rotate(now)
			h.append(eveLine(5))
			h.rotate(now.Add(time.Minute))
			h.append(eveLine(6))
			if err := os.Chtimes(h.path, now.Add(2*time.Minute), now.Add(2*time.Minute)); err != nil {
				t.Fatal(err)
			}
			newRotated := h.path + ".1"
			if err := os.Chmod(newRotated, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(newRotated, 0o644) })
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			r := &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Poll: 2 * time.Millisecond, Sink: h.sink}
			if err := r.Run(ctx); err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Run err = %v, want permission error for newly rotated unreadable log", err)
			}
			if err := os.Chmod(newRotated, 0o644); err != nil {
				t.Fatal(err)
			}
			h.start()
			h.waitSIDs(1, 2, 3, 4, 5, 6)
			h.stop()
		})
	}
}

// Failing to open a rotated log must not advance CaughtUp, or reporting windows
// would move past alerts that have not yet been stored.
func TestEveReaderUnreadableRotatedDoesNotAdvanceCaughtUp(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	h := newEveHarness(t)
	base := time.Now().Add(-2 * time.Hour)
	h.append(eveLine(1))
	if err := os.Chtimes(h.path, base, base); err != nil {
		t.Fatal(err)
	}
	r := &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Poll: 2 * time.Millisecond, Sink: h.sink}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	h.waitSIDs(1)
	for r.CaughtUp().IsZero() {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	before := r.CaughtUp()

	h.rotate(base)
	h.append(eveLine(2))
	h.rotate(base.Add(time.Hour))
	h.append(eveLine(3))

	unreadable := h.path + ".1"
	if err := os.Chmod(unreadable, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o644) })

	// Same reader instance keeps its previous CaughtUp on error.
	runCtx, runCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer runCancel()
	if err := r.Run(runCtx); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Run err = %v, want open error", err)
	}
	if got := r.CaughtUp(); !got.Equal(before) {
		t.Fatalf("CaughtUp advanced on error: got %v, want %v", got, before)
	}

	// A fresh reader instance stays zero on error.
	fresh := &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Poll: 2 * time.Millisecond, Sink: h.sink}
	freshCtx, freshCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer freshCancel()
	if err := fresh.Run(freshCtx); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("fresh Run err = %v, want open error", err)
	}
	if got := fresh.CaughtUp(); !got.IsZero() {
		t.Fatalf("fresh CaughtUp advanced on error: got %v, want zero", got)
	}

	// Once readable again, all alerts are delivered and CaughtUp advances.
	if err := os.Chmod(unreadable, 0o644); err != nil {
		t.Fatal(err)
	}
	recCtx, recCancel := context.WithCancel(context.Background())
	recDone := make(chan error, 1)
	go func() { recDone <- r.Run(recCtx) }()
	h.waitSIDs(1, 2, 3)
	for !r.CaughtUp().After(before) {
		time.Sleep(time.Millisecond)
	}
	recCancel()
	<-recDone
}

// While eve.json itself cannot be read, reporting of other alerts goes on.
func TestEveReaderUnreadableLogCaughtUp(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	for _, resumed := range []bool{false, true} {
		t.Run(fmt.Sprintf("resumed=%v", resumed), func(t *testing.T) {
			h := newEveHarness(t)
			h.append(eveLine(1))
			if resumed {
				h.start()
				h.waitSIDs(1)
				h.stop()
			}
			if err := os.Chmod(h.path, 0); err != nil {
				t.Fatal(err)
			}
			r := &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Sink: h.sink}
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			if err := r.Run(ctx); !errors.Is(err, os.ErrPermission) {
				t.Fatalf("Run err = %v, want permission error", err)
			}
			if r.CaughtUp().IsZero() {
				t.Fatal("CaughtUp is zero")
			}
		})
	}
}

// A checkpoint that cannot be read is not replaced.
func TestEveReaderUnreadableCheckpoint(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	h := newEveHarness(t)
	base := time.Now().Add(-time.Hour)
	h.append(eveLine(1))
	h.start()
	h.waitSIDs(1)
	h.stop()
	h.append(eveLine(2))
	h.rotate(base)
	h.append(eveLine(3))

	checkpoint := filepath.Join(h.dir, "eve.pos")
	if err := os.Chmod(checkpoint, 0); err != nil {
		t.Fatal(err)
	}
	r := &EveReader{Path: h.path, Checkpoint: checkpoint, Sink: h.sink}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := r.Run(ctx); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Run err = %v, want permission error", err)
	}
	if err := os.Chmod(checkpoint, 0o644); err != nil {
		t.Fatal(err)
	}
	h.start()
	defer h.stop()
	h.waitSIDs(1, 2, 3)
}

// The log is followed in a directory that cannot be listed.
func TestEveReaderUnlistableDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	h := newEveHarness(t)
	h.append(eveLine(1))
	if err := os.Chmod(h.dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(h.dir, 0o700) })
	h.start()
	h.waitSIDs(1)
	h.stop()
	h.append(eveLine(2))
	h.start()
	defer h.stop()
	h.waitSIDs(1, 2)
}

// setMode changes the mode of path until the test ends.
func (h *eveHarness) setMode(path string, mode os.FileMode) {
	h.t.Helper()
	if os.Geteuid() == 0 {
		h.t.Skip("root ignores file permissions")
	}
	fi, err := os.Stat(path)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { os.Chmod(path, fi.Mode()) })
}

// fails runs a new reader that must stop with a permission error, and reports
// whether it had caught up.
func (h *eveHarness) fails() bool {
	h.t.Helper()
	r := &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Poll: 2 * time.Millisecond, Sink: h.sink}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := r.Run(ctx); !errors.Is(err, os.ErrPermission) {
		h.t.Fatalf("Run err = %v, want permission error", err)
	}
	return !r.CaughtUp().IsZero()
}

// After rotation, files that cannot be ruled out as unread keep the checkpoint
// and CaughtUp where they are.
func TestEveReaderRotatedNotRuledOut(t *testing.T) {
	for name, block := range map[string]func(h *eveHarness) (path string, mode os.FileMode){
		"same time":  func(h *eveHarness) (string, os.FileMode) { return h.path + ".1", 0 },
		"directory":  func(h *eveHarness) (string, os.FileMode) { return h.dir, 0o300 },
		"checkpoint": func(h *eveHarness) (string, os.FileMode) { return filepath.Join(h.dir, "eve.pos"), 0 },
	} {
		t.Run(name, func(t *testing.T) {
			h := newEveHarness(t)
			at := time.Now().Add(-time.Hour)
			h.append(eveLine(1))
			if err := os.Chtimes(h.path, at, at); err != nil {
				t.Fatal(err)
			}
			h.start()
			h.waitSIDs(1)
			h.stop()
			h.rotate(at)
			h.append(eveLine(2))
			h.rotate(at)
			h.append(eveLine(3))

			path, mode := block(h)
			h.setMode(path, mode)
			for range 2 {
				if h.fails() {
					t.Fatal("caught up")
				}
			}
			h.waitSIDs(1)
			if err := os.Chmod(path, 0o700); err != nil {
				t.Fatal(err)
			}
			h.start()
			defer h.stop()
			h.waitSIDs(1, 2, 3)
		})
	}
}

// Files that were unreadable before the first start, and compressed ones, do
// not hold back eve.json, whatever their time.
func TestEveReaderUnreadableArchives(t *testing.T) {
	for _, suffix := range []string{".1.gz", ".old"} {
		for _, after := range []time.Duration{0, time.Second, time.Hour} {
			t.Run(fmt.Sprintf("%s/%v", suffix, after), func(t *testing.T) {
				h := newEveHarness(t)
				h.write(h.path+suffix, 0, eveLine(100))
				h.append(eveLine(1))
				fi, err := os.Stat(h.path)
				if err != nil {
					t.Fatal(err)
				}
				at := fi.ModTime().Add(after)
				if err := os.Chtimes(h.path+suffix, at, at); err != nil {
					t.Fatal(err)
				}
				h.setMode(h.path+suffix, 0)
				h.start()
				h.waitSIDs(1)
				h.stop()
				h.append(eveLine(2))
				h.start()
				h.waitSIDs(1, 2)
				h.rotate(time.Now())
				h.append(eveLine(3))
				h.waitSIDs(1, 2, 3)
				h.stop()
				h.append(eveLine(4))
				h.start()
				defer h.stop()
				h.waitSIDs(1, 2, 3, 4)
			})
		}
	}
}

// A rotated file that was read before may become unreadable.
func TestEveReaderReadFileBecomesUnreadable(t *testing.T) {
	h := newEveHarness(t)
	at := time.Now().Add(-time.Hour)
	h.append(eveLine(1))
	h.start()
	h.waitSIDs(1)
	h.rotate(at)
	h.write(h.path+".new", 0, eveLine(2))
	if err := os.Chtimes(h.path+".new", at, at); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(h.path+".new", h.path); err != nil {
		t.Fatal(err)
	}
	h.waitSIDs(1, 2)
	h.stop()
	h.setMode(h.path+".1", 0)
	h.start()
	defer h.stop()
	h.append(eveLine(3))
	h.waitSIDs(1, 2, 3)
}

// While eve.json is missing or unreadable after rotation, the rotated files are
// read, and only then has the reader caught up.
func TestEveReaderRotatedWithoutLog(t *testing.T) {
	for _, missing := range []bool{true, false} {
		for _, running := range []bool{true, false} {
			t.Run(fmt.Sprintf("missing=%v/running=%v", missing, running), func(t *testing.T) {
				h := newEveHarness(t)
				base := time.Now().Add(-time.Hour)
				h.append(eveLine(1))
				if err := os.Chtimes(h.path, base, base); err != nil {
					t.Fatal(err)
				}
				var r *EveReader
				r = &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Sink: sinkFunc(func(a *Alert) error {
					if a.SignatureID > 1 && !r.CaughtUp().IsZero() {
						t.Errorf("caught up before alert %d", a.SignatureID)
					}
					return h.sink.WriteAlert(a)
				})}
				tail := &eveTail{}
				defer tail.close()
				ctx := context.Background()
				if err := r.resume(tail); err != nil {
					t.Fatal(err)
				}
				if err := r.drain(ctx, tail); err != nil {
					t.Fatal(err)
				}
				h.rotate(base)
				h.append(eveLine(2))
				h.rotate(base.Add(time.Minute))
				if !missing {
					h.append(eveLine(3))
					h.setMode(h.path, 0)
				}
				if running {
					for {
						switched, err := r.follow(ctx, tail)
						if !switched {
							if missing && err != nil || !missing && !errors.Is(err, errLog) {
								t.Fatalf("follow: %v", err)
							}
							break
						}
						if err := r.drain(ctx, tail); err != nil {
							t.Fatal(err)
						}
					}
				} else {
					runCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
					defer cancel()
					err := r.Run(runCtx)
					if missing != errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("Run: %v", err)
					}
					if r.CaughtUp().IsZero() {
						t.Fatal("not caught up")
					}
				}
				h.waitSIDs(1, 2)
				if missing {
					h.append(eveLine(3))
				} else if err := os.Chmod(h.path, 0o644); err != nil {
					t.Fatal(err)
				}
				tail.close()
				h.start()
				defer h.stop()
				h.waitSIDs(1, 2, 3)
			})
		}
	}
}

// A symbolic link whose target cannot be reached does not hold back eve.json,
// whether it was there before the first start or appeared later.
func TestEveReaderUnreachableLink(t *testing.T) {
	for _, target := range []string{"no access", "loop"} {
		for _, before := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/before=%v", target, before), func(t *testing.T) {
				h := newEveHarness(t)
				link := func() {
					to := h.path + ".old"
					if target == "no access" {
						dir := t.TempDir()
						to = filepath.Join(dir, "eve.json")
						h.write(to, 0, eveLine(100))
						h.setMode(dir, 0)
					}
					if err := os.Symlink(to, h.path+".old"); err != nil {
						t.Fatal(err)
					}
				}
				if before {
					link()
				}
				h.append(eveLine(1))
				h.start()
				h.waitSIDs(1)
				if !before {
					link()
				}
				h.rotate(time.Now())
				h.append(eveLine(2))
				h.waitSIDs(1, 2)
				h.stop()
				h.append(eveLine(3))
				h.start()
				defer h.stop()
				h.waitSIDs(1, 2, 3)
			})
		}
	}
}

// An eve.json that was empty, then copied and truncated, and can no longer be
// opened does not hide the copy, whether the reader was running or stopped.
func TestEveReaderCopyTruncateThenUnreadable(t *testing.T) {
	for _, running := range []bool{true, false} {
		t.Run(fmt.Sprintf("running=%v", running), func(t *testing.T) {
			h := newEveHarness(t)
			h.append(eveLine(1))
			r := &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Sink: h.sink}
			tail := &eveTail{}
			defer func() { tail.close() }()
			ctx := context.Background()
			pass := func() error {
				for {
					if err := r.drain(ctx, tail); err != nil {
						return err
					}
					if switched, err := r.follow(ctx, tail); !switched {
						return err
					}
				}
			}
			if err := r.resume(tail); err != nil {
				t.Fatal(err)
			}
			if err := pass(); err != nil {
				t.Fatal(err)
			}
			h.rotate(time.Now())
			h.append("")
			if err := pass(); err != nil {
				t.Fatal(err)
			}
			h.waitSIDs(1)

			h.append(eveLine(2))
			h.copyTruncate(h.path+".copy", time.Now().Add(time.Second))
			h.append(eveLine(3))
			h.setMode(h.path, 0)
			if running {
				if err := pass(); !errors.Is(err, errLog) {
					t.Fatalf("pass: %v, want errLog", err)
				}
			} else if !h.fails() {
				t.Fatal("not caught up after the copy")
			}
			h.waitSIDs(1, 2)

			if err := os.Chmod(h.path, 0o644); err != nil {
				t.Fatal(err)
			}
			h.append(eveLine(4))
			tail.close()
			h.start()
			defer h.stop()
			h.waitSIDs(1, 2, 3, 4)
		})
	}
}

// A copy that is not truncated yet is left alone while eve.json cannot be
// opened again: its lines come from the file that is still open.
func TestEveReaderCopyInProgressUnreadable(t *testing.T) {
	h := newEveHarness(t)
	h.append("")
	r := &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Sink: h.sink}
	tail := &eveTail{}
	defer tail.close()
	if err := r.resume(tail); err != nil {
		t.Fatal(err)
	}
	h.append(eveLine(1))
	h.write(h.path+".copy", 0, eveLine(1))
	h.setMode(h.path, 0)
	for range 2 {
		if err := r.drain(context.Background(), tail); err != nil {
			t.Fatal(err)
		}
		if _, err := r.follow(context.Background(), tail); err != nil {
			t.Fatal(err)
		}
	}
	h.waitSIDs(1)
}

// While eve.json cannot be opened, a longer copy of what was read may hold
// unread lines, so the reader has not caught up.
func TestEveReaderUnreadableLogWithCopy(t *testing.T) {
	h := newEveHarness(t)
	h.append(eveLine(1))
	h.start()
	h.waitSIDs(1)
	h.stop()
	h.append(eveLine(2))
	h.copyTruncate(h.path+".1", time.Now())
	h.append(eveLine(3) + eveLine(4))
	h.setMode(h.path, 0)
	if h.fails() {
		t.Fatal("caught up")
	}
	if err := os.Chmod(h.path, 0o644); err != nil {
		t.Fatal(err)
	}
	h.start()
	defer h.stop()
	h.waitSIDs(1, 2, 3, 4)
}

// A copy made before anything was read is found even if the truncated file was
// renamed as well before the next pass.
func TestEveReaderCopyTruncateThenRename(t *testing.T) {
	h := newEveHarness(t)
	h.append("")
	h.start()
	h.waitOffset(0)
	h.stop()
	base := time.Now().Add(time.Hour)
	h.append(eveLine(1))
	h.copyTruncate(h.path+".copy", base)
	h.append(eveLine(2))
	h.rotate(base.Add(time.Minute))
	h.append(eveLine(3))
	at := base.Add(2 * time.Minute)
	if err := os.Chtimes(h.path, at, at); err != nil {
		t.Fatal(err)
	}
	h.start()
	defer h.stop()
	h.waitSIDs(1, 2, 3)
}

// The reader is on an empty eve.json that is rotated twice before follow runs.
// The file in between is read once.
func TestEveReaderRotatedTwiceBeforeFollow(t *testing.T) {
	h := newEveHarness(t)
	h.append("")
	r := &EveReader{Path: h.path, Checkpoint: filepath.Join(h.dir, "eve.pos"), Sink: h.sink}
	tail := &eveTail{}
	defer tail.close()
	if err := r.resume(tail); err != nil {
		t.Fatal(err)
	}
	if err := r.drain(context.Background(), tail); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	h.rotate(now.Add(time.Second)) // still empty
	h.append(eveLine(1))
	h.rotate(now.Add(2 * time.Second))
	h.append(eveLine(2))
	if err := os.Chtimes(h.path, now.Add(3*time.Second), now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	for switched := true; switched; {
		var err error
		if switched, err = r.follow(context.Background(), tail); err != nil {
			t.Fatal(err)
		}
		if err := r.drain(context.Background(), tail); err != nil {
			t.Fatal(err)
		}
	}
	h.waitSIDs(1, 2)
}
