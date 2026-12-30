package main

import (
	"net/http"
	"testing"
)

func TestAdminServerTimeouts(t *testing.T) {
	srv := newAdminServer(http.NotFoundHandler())
	if srv.ReadHeaderTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Fatalf("admin server timeouts not set: readHeader=%v write=%v idle=%v",
			srv.ReadHeaderTimeout, srv.WriteTimeout, srv.IdleTimeout)
	}
}
