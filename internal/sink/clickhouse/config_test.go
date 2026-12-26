package clickhouse

import (
	"context"
	"strings"
	"testing"
)

func TestNewRejectsNegativeTTL(t *testing.T) {
	_, err := New(context.Background(), Config{Addr: []string{"127.0.0.1:1"}, TTLDays: -1})
	if err == nil || !strings.Contains(err.Error(), "TTLDays") {
		t.Fatalf("err %v", err)
	}
}
