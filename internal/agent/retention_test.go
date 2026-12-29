package agent

import (
	"os"
	"testing"
)

func TestRetention(t *testing.T) {
	a := &Agent{id: identity{dir: t.TempDir()}}
	want := func(db string, days int, ok bool) {
		t.Helper()
		if d, o := a.Retention(db); d != days || o != ok {
			t.Errorf("%s: %d, %v, want %d, %v", db, d, o, days, ok)
		}
	}
	save := func(db string, days int) {
		t.Helper()
		if err := a.SaveRetention(db, days); err != nil {
			t.Fatal(err)
		}
	}
	want("a", 0, false)
	save("a", 365)
	save("b", 0) // keeps data forever
	want("a", 365, true)
	want("b", 0, true)
	save("a", 30)
	want("a", 30, true)
	want("b", 0, true)

	// An unreadable record counts as none and is replaced.
	for _, bad := range []string{"null", "{"} {
		if err := os.WriteFile(a.id.path("retention.json"), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		want("a", 0, false)
		save("a", 7)
		want("a", 7, true)
	}
}
