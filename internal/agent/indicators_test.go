package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIndicatorHeartbeatCompatibility(t *testing.T) {
	a := Agent{indicators: "old"}
	var updates int
	apply := func(b []byte) error {
		updates++
		if b != nil {
			t.Fatal("expected a removal")
		}
		return nil
	}
	for i, raw := range []string{`{"config_version":1}`, `{"config_version":1,"indicators":""}`} {
		var response HeartbeatResponse
		if err := json.Unmarshal([]byte(raw), &response); err != nil {
			t.Fatal(err)
		}
		if err := a.updateIndicators(context.Background(), response.Indicators, apply); err != nil {
			t.Fatal(err)
		}
		if updates != i {
			t.Fatal("absent and empty indicator revisions were conflated")
		}
		data, _ := json.Marshal(response)
		if strings.Contains(string(data), "indicators") != (i == 1) {
			t.Fatal("wrong heartbeat encoding")
		}
		var legacy struct {
			ConfigVersion uint64 `json:"config_version"`
		}
		if json.Unmarshal(data, &legacy) != nil || legacy.ConfigVersion != 1 {
			t.Fatal("legacy heartbeat broken")
		}
	}
}
func TestIndicatorRetries(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("new"))
	}))
	defer srv.Close()
	base, _ := url.Parse(srv.URL)
	a := Agent{client: srv.Client(), base: base, indicators: "current"}
	var applied string
	try := func(rev string) error {
		return a.updateIndicators(context.Background(), &rev, func(b []byte) error { applied = string(b); return nil })
	}
	for i := 0; i < 8; i++ {
		a.retryAt = time.Time{}
		if try("missing") == nil || try("missing") != nil || requests.Load() != int32(i+1) || a.indicators != "current" || a.retryWait != min(10*time.Minute, 30*time.Second<<i) {
			t.Fatal("unexpected retry schedule")
		}
	}
	rev := fmt.Sprintf("%x", sha256.Sum256([]byte("new")))
	if try(rev) != nil || try(rev) != nil || applied != "new" || requests.Load() != 9 || a.retryWait != 0 {
		t.Fatal("new revision blocked or downloaded twice")
	}
}
