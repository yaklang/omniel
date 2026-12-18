package debugvars

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHandler(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	srv := httptest.NewServer(Handler(next, map[string]func() any{"answer": func() any { return 42 }}))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/debug/vars")
	if err != nil {
		t.Fatal(err)
	}
	var vars struct {
		Answer     int
		Goroutines int
		Memstats   struct{ HeapAlloc uint64 }
	}
	err = json.NewDecoder(resp.Body).Decode(&vars)
	resp.Body.Close()
	if err != nil || vars.Answer != 42 || vars.Goroutines == 0 || vars.Memstats.HeapAlloc == 0 {
		t.Fatalf("vars %+v, err %v", vars, err)
	}
	for path, want := range map[string]int{"/debug/pprof/": 200, "/api/v1/health": http.StatusTeapot} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: status %d, want %d", path, resp.StatusCode, want)
		}
	}
}
