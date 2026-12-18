package web_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/yaklang/omniel/internal/api"
	"github.com/yaklang/omniel/web"
)

func TestEmbeddedDistFSServesSPA(t *testing.T) {
	fsys, err := web.DistFS()
	if err != nil {
		t.Fatalf("DistFS: %v", err)
	}
	srv := api.NewServer(api.ServerConfig{WebFS: fsys})

	// Root returns index.html
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "<title>Omniel") {
		t.Fatalf("unexpected index.html: %q", rec.Body.String())
	}

	// Client route falls back to index.html
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/flows", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `<div id="root">`) {
		t.Fatalf("SPA fallback for /flows failed: status=%d", rec.Code)
	}
}
