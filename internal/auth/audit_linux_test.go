package auth

import (
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
)

func TestAuditAfterShortWrite(t *testing.T) {
	a, err := openAudit(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer a.close()

	// A file size limit cuts the first event after 10 bytes.
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	var orig syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &orig); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 10, Max: orig.Max}); err != nil {
		t.Fatal(err)
	}
	a.write(AuditEvent{TimeNs: 1, Action: actionLogin})
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &orig); err != nil {
		t.Fatal(err)
	}
	if st, err := a.f.Stat(); err != nil || st.Size() != 10 {
		t.Fatalf("log after the short write: %v, %v", st, err)
	}

	a.write(AuditEvent{TimeNs: 2, Action: actionLogin})
	events, err := a.tail(10, func(*AuditEvent) bool { return true })
	if err != nil || len(events) != 1 || events[0].TimeNs != 2 {
		t.Fatalf("events %+v, %v, want the second one", events, err)
	}
}
