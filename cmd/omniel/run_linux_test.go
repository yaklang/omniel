package main

import (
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
