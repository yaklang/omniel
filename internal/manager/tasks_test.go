package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/yaklang/omniel/internal/agent"
	"github.com/yaklang/omniel/internal/pcapstore"
)

// stalledNode sends a few bytes of an export once started, then nothing until
// released.
type stalledNode struct {
	fakeNode
	asked   chan struct{}
	start   chan struct{}
	release chan struct{}
}

func (n *stalledNode) ExportPCAP(_ context.Context, dst io.Writer, _ pcapstore.Query) error {
	close(n.asked)
	<-n.start
	if _, err := io.WriteString(dst, "pcap"); err != nil {
		return err
	}
	<-n.release
	return nil
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// deadlineWriter counts the read deadlines a handler sets.
type deadlineWriter struct {
	http.ResponseWriter
	set *atomic.Int32
}

func (w deadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w deadlineWriter) SetReadDeadline(d time.Time) error {
	w.set.Add(1)
	return http.NewResponseController(w.ResponseWriter).SetReadDeadline(d)
}

// upload is a finished task result request.
type upload struct {
	proto     string
	deadlines int32
	released  <-chan struct{} // closed once its HTTP/1.1 connection is idle or closed
}

type connKey struct{}

// startUploads runs probe p1 with node against a new manager and reports each
// task result request.
func startUploads(t *testing.T, http2 bool, node agent.Node) (*Manager, chan upload) {
	t.Helper()
	m, err := New(Config{StateDir: t.TempDir(), EnrollToken: testToken, TLSNames: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	h := m.AgentHandler()
	uploads := make(chan upload, 1)
	var busy sync.Map // connection of an upload -> its released channel
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, agent.PathTasks+"/") {
			h.ServeHTTP(w, r)
			return
		}
		released := make(chan struct{})
		busy.Store(r.Context().Value(connKey{}), released)
		var set atomic.Int32
		h.ServeHTTP(deadlineWriter{w, &set}, r)
		uploads <- upload{r.Proto, set.Load(), released}
	}))
	srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, connKey{}, c)
	}
	srv.Config.ConnState = func(c net.Conn, state http.ConnState) {
		if state != http.StateIdle && state != http.StateClosed {
			return
		}
		if released, ok := busy.LoadAndDelete(c); ok {
			close(released.(chan struct{}))
		}
	}
	if srv.TLS, err = m.AgentTLS(); err != nil {
		t.Fatal(err)
	}
	srv.EnableHTTP2 = http2
	srv.StartTLS()
	t.Cleanup(srv.Close)

	ag, err := newAgent(t, srv.URL, "p1", testToken, m.CAFingerprint())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if _, err := ag.Bootstrap(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { ag.Run(ctx, node); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	eventually(t, "heartbeat", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.online(m.live["p1"])
	})
	return m, uploads
}

// An export that ends early ends on both sides while the probe's upload
// stalls, and leaves no connection behind that waits for the rest.
func TestExportEndsDuringStalledUpload(t *testing.T) {
	errWrite := errors.New("client gone")
	for _, tc := range []struct {
		name  string
		early bool // cancel before the upload starts
		write error
		want  error
	}{
		{name: "canceled", want: context.Canceled},
		{name: "canceled before the upload", early: true, want: context.Canceled},
		{name: "write error", write: errWrite, want: errWrite},
	} {
		for proto, http2 := range map[string]bool{"HTTP/1.1": false, "HTTP/2.0": true} {
			t.Run(tc.name+" "+proto, func(t *testing.T) {
				node := &stalledNode{asked: make(chan struct{}), start: make(chan struct{}), release: make(chan struct{})}
				m, uploads := startUploads(t, http2, node)
				defer close(node.release)

				ctx, stop := context.WithCancel(context.Background())
				defer stop()
				wrote := make(chan struct{}, 1)
				result := make(chan error, 1)
				go func() {
					result <- m.ExportFrom(ctx, "p1", writerFunc(func(p []byte) (int, error) {
						wrote <- struct{}{}
						return len(p), tc.write
					}), pcapstore.Query{CommunityID: "1:x"})
				}()
				wait := time.After(10 * time.Second)
				receive := func(what string, c <-chan struct{}) {
					t.Helper()
					select {
					case <-c:
					case <-wait:
						t.Fatalf("no %s", what)
					}
				}
				receive("task", node.asked)
				if !tc.early {
					close(node.start)
					receive("upload", wrote)
				}
				if tc.write == nil {
					stop()
				}
				select {
				case err := <-result:
					if !errors.Is(err, tc.want) {
						t.Errorf("export = %v, want %v", err, tc.want)
					}
				case <-wait:
					t.Fatal("export still running")
				}
				if tc.early {
					close(node.start)
				}
				select {
				case u := <-uploads:
					if u.proto != proto {
						t.Errorf("upload used %s", u.proto)
					}
					if !http2 { // HTTP/2 shares the connection with the task poll
						receive("release of the upload's connection", u.released)
					}
				case <-wait:
					t.Fatal("upload request still running")
				}
				m.mu.Lock()
				left := len(m.tasks)
				m.mu.Unlock()
				if left != 0 {
					t.Errorf("%d tasks left", left)
				}
			})
		}
	}
}

// An upload that was read to its end is not aborted.
func TestExportCompleteKeepsConnection(t *testing.T) {
	node := &fakeNode{pcap: []byte("pcap")}
	m, uploads := startUploads(t, false, node)
	for i := range 40 {
		if i == 20 {
			node.mu.Lock()
			node.err = pcapstore.ErrEvicted
			node.mu.Unlock()
		}
		err := m.ExportFrom(context.Background(), "p1", io.Discard, pcapstore.Query{CommunityID: "1:x"})
		if i < 20 && err != nil || i >= 20 && !errors.Is(err, pcapstore.ErrEvicted) {
			t.Fatalf("export %d = %v", i, err)
		}
		if u := <-uploads; u.deadlines != 0 {
			t.Fatalf("export %d: complete upload aborted", i)
		}
	}
}

// storeNode exports from a real store like a probe of a release whose queries
// had no VLAN yet.
type storeNode struct {
	fakeNode
	store *pcapstore.Store
}

func (n *storeNode) ExportPCAP(ctx context.Context, dst io.Writer, q pcapstore.Query) error {
	q.VLAN = nil
	return n.store.Export(ctx, dst, q)
}

// The VLAN filter holds even if the probe does not know it.
func TestExportVLANFromEarlierProbe(t *testing.T) {
	store, err := pcapstore.Open(pcapstore.Config{Dir: t.TempDir(), Cores: 1, BlockDuration: time.Minute, BlockBytes: 1 << 20, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	flow := pcapstore.Tuple{SrcIP: netip.MustParseAddr("192.0.2.1"), DstIP: netip.MustParseAddr("192.0.2.2"), SrcPort: 5000, DstPort: 53, Protocol: 17}
	frames := map[uint16][]byte{}
	for i, vlan := range []uint16{0, 10, 20} {
		ls := []gopacket.SerializableLayer{&layers.Ethernet{SrcMAC: make([]byte, 6), DstMAC: make([]byte, 6), EthernetType: layers.EthernetTypeIPv4}}
		if vlan != 0 {
			ls[0].(*layers.Ethernet).EthernetType = layers.EthernetTypeDot1Q
			ls = append(ls, &layers.Dot1Q{VLANIdentifier: vlan, Type: layers.EthernetTypeIPv4})
		}
		ls = append(ls, &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: flow.SrcIP.AsSlice(), DstIP: flow.DstIP.AsSlice()},
			&layers.UDP{SrcPort: 5000, DstPort: 53})
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, ls...); err != nil {
			t.Fatal(err)
		}
		d := buf.Bytes()
		frames[vlan] = d
		if err := store.WritePacket(0, gopacket.CaptureInfo{Timestamp: time.Unix(1700000000+int64(i), 5), CaptureLength: len(d), Length: len(d)}, layers.LinkTypeEthernet, d); err != nil {
			t.Fatal(err)
		}
	}
	m, uploads := startUploads(t, false, &storeNode{store: store})
	export := func(vlan *uint16) [][]byte {
		t.Helper()
		var out bytes.Buffer
		if err := m.ExportFrom(context.Background(), "p1", &out, pcapstore.Query{CommunityID: flow.CommunityID(), VLAN: vlan}); err != nil {
			t.Fatal(err)
		}
		if u := <-uploads; u.deadlines != 0 {
			t.Error("complete upload aborted")
		}
		r, err := pcapgo.NewReader(&out)
		if err != nil {
			t.Fatal(err)
		}
		var got [][]byte
		for {
			d, _, err := r.ReadPacketData()
			if err == io.EOF {
				return got
			}
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, d)
		}
	}
	if got := export(nil); len(got) != len(frames) {
		t.Errorf("without a VLAN: %d packets, want %d", len(got), len(frames))
	}
	for vlan, want := range frames {
		if got := export(&vlan); len(got) != 1 || !bytes.Equal(got[0], want) {
			t.Errorf("VLAN %d: got packets % x, want % x", vlan, got, want)
		}
	}
	other := uint16(30)
	if got := export(&other); len(got) != 0 {
		t.Errorf("VLAN %d: %d packets", other, len(got))
	}
}

// The exporter can return before the handler starts to wait for it.
func TestTaskResultAfterExporterReturned(t *testing.T) {
	m := &Manager{tasks: map[string]*task{}}
	for range 50 {
		gone := make(chan struct{})
		tk := &task{probe: "p1", result: make(chan taskResult), gone: gone}
		m.tasks["1"] = tk
		r := httptest.NewRequest(http.MethodPost, agent.PathTasks+"/1", nil)
		r.SetPathValue("id", "1")
		var set atomic.Int32
		handled := make(chan struct{})
		go func() {
			m.handleTaskResult(deadlineWriter{httptest.NewRecorder(), &set}, r, "p1")
			close(handled)
		}()
		time.Sleep(time.Millisecond) // the handler blocks on result
		res := <-tk.result
		res.done <- true
		close(res.done)
		close(gone)
		<-handled
		if set.Load() != 0 {
			t.Fatal("complete upload aborted")
		}
	}
}

func TestLiveSnapshotSumsActiveFlows(t *testing.T) {
	probe := func(seen time.Time, heartbeat string) *liveProbe {
		hb := new(agent.Heartbeat)
		if err := json.Unmarshal([]byte(heartbeat), hb); err != nil {
			t.Fatal(err)
		}
		return &liveProbe{hb: hb, lastSeen: seen}
	}
	now := time.Now()
	m := &Manager{cfg: Config{OfflineAfter: time.Minute}, live: map[string]*liveProbe{
		"east":    probe(now, `{"cores":[{"core":0,"flows":10,"active":3},{"core":1,"flows":20,"active":4}]}`),
		"west":    probe(now, `{"cores":[{"core":0,"flows":30,"active":5}]}`),
		"offline": probe(now.Add(-time.Hour), `{"cores":[{"core":0,"flows":40,"active":6}]}`),
	}}
	got, err := m.LiveSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveFlows != 12 || got.TotalFlows != 60 {
		t.Fatalf("active flows %d, total flows %d, want 12 and 60", got.ActiveFlows, got.TotalFlows)
	}
}

type blockingExportNode struct {
	fakeNode
	started  chan struct{}
	release  chan struct{}
	inFlight atomic.Int32
	peak     atomic.Int32
}

func (n *blockingExportNode) ExportPCAP(ctx context.Context, dst io.Writer, _ pcapstore.Query) error {
	cur := n.inFlight.Add(1)
	for {
		p := n.peak.Load()
		if cur <= p || n.peak.CompareAndSwap(p, cur) {
			break
		}
	}
	defer n.inFlight.Add(-1)
	select {
	case n.started <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-n.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	_, err := io.WriteString(dst, "pcap")
	return err
}

func TestExportLimitsInFlightPerProbe(t *testing.T) {
	node := &blockingExportNode{
		started: make(chan struct{}, 32),
		release: make(chan struct{}),
	}
	m, uploads := startUploads(t, true, node)
	drainStop := make(chan struct{})
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		for {
			select {
			case <-uploads:
			case <-drainStop:
				return
			}
		}
	}()
	t.Cleanup(func() {
		close(drainStop)
		<-drainDone
	})

	const limit = maxProbeTasks
	firstErrs := make(chan error, limit)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for range limit {
		go func() {
			firstErrs <- m.ExportFrom(ctx, "p1", io.Discard, pcapstore.Query{CommunityID: "1:x"})
		}()
	}

	wait := time.After(10 * time.Second)
	for i := range limit {
		select {
		case <-node.started:
		case <-wait:
			t.Fatalf("only %d of %d exports started on probe", i, limit)
		}
	}

	// All slots are now in flight on the probe and the poll queue is empty.
	// Additional exports for the same probe must be rejected immediately.
	const extra = 8
	extraCtx, extraCancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer extraCancel()
	var extraWG sync.WaitGroup
	extraErrs := make(chan error, extra)
	for range extra {
		extraWG.Add(1)
		go func() {
			defer extraWG.Done()
			extraErrs <- m.ExportFrom(extraCtx, "p1", io.Discard, pcapstore.Query{CommunityID: "1:x"})
		}()
	}
	extraWG.Wait()
	close(extraErrs)

	rejected := 0
	for err := range extraErrs {
		if err != nil && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
			rejected++
		}
	}

	m.mu.Lock()
	activeTasks := len(m.tasks)
	m.mu.Unlock()
	peak := node.peak.Load()

	close(node.release)
	for range limit {
		if err := <-firstErrs; err != nil {
			t.Errorf("initial export failed: %v", err)
		}
	}

	if rejected != extra {
		t.Fatalf("rejected %d of %d excess exports, peak_in_flight=%d active_tasks=%d", rejected, extra, peak, activeTasks)
	}
	if peak > limit {
		t.Fatalf("peak in-flight exports on probe = %d, want <= %d", peak, limit)
	}
	if activeTasks > limit {
		t.Fatalf("manager active tasks = %d, want <= %d", activeTasks, limit)
	}

	// After the in-flight exports finish, new requests succeed again.
	if err := m.ExportFrom(context.Background(), "p1", io.Discard, pcapstore.Query{CommunityID: "1:x"}); err != nil {
		t.Fatalf("export after release failed: %v", err)
	}
}
