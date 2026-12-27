package clickhouse

import (
	"context"
	"strings"
	"testing"
)

func TestNewRejectsTTLOutOfRange(t *testing.T) {
	for _, days := range []int{-1, 10001} {
		_, err := New(context.Background(), Config{Addr: []string{"127.0.0.1:1"}, TTLDays: days})
		if err == nil || !strings.Contains(err.Error(), "TTLDays") {
			t.Errorf("%d days: err %v", days, err)
		}
	}
}
