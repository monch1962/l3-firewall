package syncer

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// ── R108.2: Start() idempotency — proven, not asserted by prose ──────────
//
// R9.1 and R12.5 documented "multiple Start() calls leak watchers" and were
// later annotated FIXED, but both tests only called t.Log and could never
// fail: a log-only test cannot detect the regression it names. This is the
// real assertion of the property those rounds claimed — startOnce (R12) must
// make exactly ONE watcher and ONE initial load run regardless of how many
// times Start is entered.

// startCountingEtcdClient counts the calls that startOnce must collapse.
type startCountingEtcdClient struct {
	getCalls   atomic.Int32
	watchCalls atomic.Int32
}

func (c *startCountingEtcdClient) Get(context.Context, string, ...clientv3.OpOption) (*clientv3.GetResponse, error) {
	c.getCalls.Add(1)
	return nil, nil // empty policy: loadCurrent returns "" without a reload
}

func (c *startCountingEtcdClient) Watch(context.Context, string, ...clientv3.OpOption) clientv3.WatchChan {
	c.watchCalls.Add(1)
	return nil // nil channel: the watch loop blocks on stopCh, delivering nothing
}

func (c *startCountingEtcdClient) Close() error { return nil }

// assertStartIdempotent is shared by the historical R9.1 and R12.5 tests (so
// the claim lives in exactly one place) and by the R108 canonical test.
func assertStartIdempotent(t *testing.T) {
	t.Helper()
	c := &startCountingEtcdClient{}
	var updates atomic.Int32
	s := &Syncer{
		key:      "/test/policy",
		timeout:  100 * time.Millisecond,
		stopCh:   make(chan struct{}),
		onUpdate: func(string) error { updates.Add(1); return nil },
	}
	s.setClient(c)
	for i := 0; i < 5; i++ {
		s.Start(context.Background())
	}
	// Let the single watch goroutine reach cli.Watch before closing.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && c.watchCalls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	_ = s.Close()

	if got := c.getCalls.Load(); got != 1 {
		t.Errorf("loadCurrent ran %d times across 5 Start() calls; startOnce must make it exactly 1", got)
	}
	if got := c.watchCalls.Load(); got != 1 {
		t.Errorf("watch() started %d times across 5 Start() calls (duplicate watcher/goroutine leak); want exactly 1", got)
	}
	if got := updates.Load(); got != 0 {
		t.Errorf("onUpdate ran %d times for an empty Get; want 0", got)
	}
}

func TestAttack_StartIdempotentSingleWatcher(t *testing.T) {
	assertStartIdempotent(t)
}
