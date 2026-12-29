package manager

import (
	"context"
	"testing"
	"time"
)

type indicatorNode struct {
	*fakeNode
	snapshots chan string
}

func (n *indicatorNode) ReplaceIndicators(data []byte) error {
	n.snapshots <- string(data)
	return nil
}

func TestIndicatorsFollowManagerOverMTLS(t *testing.T) {
	m, url, _ := startManager(t)
	ag, err := newAgent(t, url, "test", testToken, m.CAFingerprint())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mc, err := ag.Bootstrap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ag.Applied(mc, nil, nil)
	node := &indicatorNode{&fakeNode{}, make(chan string, 3)}
	done := make(chan struct{})
	go func() { defer close(done); ag.Run(ctx, node) }()
	defer func() { cancel(); <-done }()
	for _, want := range []string{"test snapshot", "replacement", ""} {
		var data []byte
		if want != "" {
			data = []byte(want)
		}
		m.PublishIndicators(data)
		select {
		case got := <-node.snapshots:
			if got != want {
				t.Fatal("wrong snapshot")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no snapshot")
		}
	}
}
