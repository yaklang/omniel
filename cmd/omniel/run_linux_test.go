package main

import (
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A capture interface that is down fails the startup check by name. Needs
// CAP_SYS_ADMIN and CAP_NET_ADMIN; run with sudo.
func TestCheckInterfaceDown(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for a network namespace")
	}
	// The thread stays locked, so it ends with the test and takes the
	// namespace along.
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	// lo starts down in a new namespace.
	err := checkInterface("lo")
	if err == nil || !strings.Contains(err.Error(), `capture.interface "lo"`) || !strings.Contains(err.Error(), "down") {
		t.Errorf("interface down: got %v", err)
	}
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("ip link set lo up: %v %s", err, out)
	}
	if err := checkInterface("lo"); err != nil {
		t.Errorf("interface up: %v", err)
	}
}

func TestAPIServerTimeouts(t *testing.T) {
	srv := newAPIServer(http.NotFoundHandler())
	if srv.ReadHeaderTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Fatalf("api server timeouts not set: readHeader=%v write=%v idle=%v",
			srv.ReadHeaderTimeout, srv.WriteTimeout, srv.IdleTimeout)
	}
	dbg := newDebugServer("127.0.0.1:6060", http.NotFoundHandler())
	if dbg.ReadHeaderTimeout <= 0 || dbg.IdleTimeout <= 0 {
		t.Fatalf("debug server timeouts not set: readHeader=%v idle=%v",
			dbg.ReadHeaderTimeout, dbg.IdleTimeout)
	}
}
