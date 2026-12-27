package manager

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yaklang/omniel/internal/pcapstore"
)

// stalledNode sends a few bytes of an export, then nothing until released.
type stalledNode struct {
	fakeNode
	release chan struct{}
}

func (n *stalledNode) ExportPCAP(_ context.Context, dst io.Writer, _ pcapstore.Query) error {
	if _, err := io.WriteString(dst, "pcap"); err != nil {
		return err
	}
	<-n.release
	return nil
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// Canceling an export ends it on both sides while the probe's upload stalls.
func TestExportCanceledDuringStalledUpload(t *testing.T) {
	for name, http2 := range map[string]bool{"HTTP/1.1": false, "HTTP/2": true} {
		t.Run(name, func(t *testing.T) {
			m, err := New(Config{StateDir: t.TempDir(), EnrollToken: testToken, TLSNames: []string{"127.0.0.1"}})
			if err != nil {
				t.Fatal(err)
			}
			h := m.AgentHandler()
			uploaded := make(chan string, 1) // protocol of the finished upload request
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.ServeHTTP(w, r)
				if r.Method == http.MethodPost && r.PathValue("id") != "" {
					uploaded <- r.Proto
				}
			}))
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
			defer cancel()
			if _, err := ag.Bootstrap(ctx); err != nil {
				t.Fatal(err)
			}
			node := &stalledNode{release: make(chan struct{})}
			done := make(chan struct{})
			go func() { ag.Run(ctx, node); close(done) }()
			defer func() { close(node.release); cancel(); <-done }()
			eventually(t, "heartbeat", func() bool {
				m.mu.Lock()
				defer m.mu.Unlock()
				return m.online(m.live["p1"])
			})

			export, stop := context.WithCancel(ctx)
			defer stop()
			started := make(chan struct{}, 1)
			result := make(chan error, 1)
			go func() {
				result <- m.ExportFrom(export, "p1", writerFunc(func(p []byte) (int, error) {
					started <- struct{}{}
					return len(p), nil
				}), pcapstore.Query{CommunityID: "1:x"})
			}()
			wait := time.After(10 * time.Second)
			select {
			case <-started:
			case err := <-result:
				t.Fatalf("export = %v before the upload started", err)
			case <-wait:
				t.Fatal("no upload")
			}
			stop()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("export = %v, want %v", err, context.Canceled)
				}
			case <-wait:
				t.Fatal("export still running after its cancellation")
			}
			select {
			case proto := <-uploaded:
				if (proto == "HTTP/2.0") != http2 {
					t.Errorf("upload used %s", proto)
				}
			case <-wait:
				t.Fatal("upload request still running")
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if len(m.tasks) != 0 {
				t.Errorf("%d tasks left", len(m.tasks))
			}
		})
	}
}
