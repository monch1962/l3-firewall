// Red-team security hardening Round 101 — the etcd policy plane's RESYNC
// surface: the two warnings the R98/R99 throttling sweep left unthrottled, and
// the one state the whole plane cannot report (a policy etcd holds but the
// firewall never applied).
//
// R98 hardened the policy plane's log surface, R99 finished the per-event loop
// inside watch(). Both rounds worked site by site. loadCurrent — the function
// watch() calls on EVERY reconnect (syncer.go:966) — was partly covered: the
// Get error, the "unchanged" trace and the reload-failure warning are throttled
// by a constant site key, but its two remaining warning paths are not:
//
//	Get succeeds with no Kv      → "initial Get response missing key/value"
//	Get succeeds, value too big  → "initial policy exceeds max size, skipping"
//
// Both are reachable once per reconnect, and the reconnect rate is floor-ed at
// watchReconnectDelay (100 ms). A compromised/hostile etcd (the R51/R52 threat
// model) that terminates every watch is therefore ~10 of these lines per
// second for the life of the process — from a response the firewall's operator
// did not choose. The absent-key case does not even need a hostile peer: an
// etcd that is healthy but has not had the policy key created yet (the normal
// state before an operator's first push) is exactly `Kvs == []`.
//
// R101 then covers the state the plane could not express: R61's dedupe keys on
// lastPolicy = last ATTEMPTED content, so a DISTINCT policy that fails to load
// is never retried, and every later resync reads it, dedupe-skips it, and (at
// the default log level) says nothing — a Debug-only "initial policy
// unchanged". The firewall silently keeps enforcing the policy applied BEFORE
// the failed one. That is the R40.4 silently-degraded-control class on the
// control that governs every packet: during an incident the operator pushes
// block-everything, the load fails once, and from then on the process looks
// identical to a healthy one that is running that policy.
package syncer

import (
	"context"
	"errors"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// resyncSyncer drives exactly what watch() does per reconnect: one
// loadCurrent call with a stub Get. onUpdate is the policy sink.
func resyncSyncer(t *testing.T, getFn func(context.Context) (*clientv3.GetResponse, error), onUpdate func(string) error) *Syncer {
	t.Helper()
	client := &phaseEtcdClient{
		getFn: func(ctx context.Context, _ string, _ ...clientv3.OpOption) (*clientv3.GetResponse, error) {
			return getFn(ctx)
		},
	}
	return &Syncer{
		client:   client,
		key:      "/test/key",
		timeout:  time.Second,
		stopCh:   make(chan struct{}),
		onUpdate: onUpdate,
	}
}

// ── R101.1: an absent policy key must not log once per reconnect ───────────
// A successful Get with no Kvs is the ordinary "the operator has not created
// the key yet" state, and it is also what a hostile etcd returns while it
// cancels every watch. Pre-fix: one line per reconnect, ~10/s forever.
func TestAttack_ResyncMissingKVWarningMustBeThrottled(t *testing.T) {
	sink := installR97Sink(t)
	s := resyncSyncer(t, func(context.Context) (*clientv3.GetResponse, error) {
		return &clientv3.GetResponse{}, nil // key absent: Kvs is empty, no error
	}, func(string) error { return nil })

	const reconnects = 50
	for i := 0; i < reconnects; i++ {
		s.loadCurrent(context.Background())
	}

	lines := sink.count("missing key/value")
	if lines == 0 {
		t.Fatalf("the absent-key state was never reported — it must stay visible once (log: %v)", sink.all())
	}
	if lines > 2 {
		t.Errorf("%d \"missing key/value\" lines for %d reconnects — a healthy etcd without the policy key, plus a watch that keeps terminating, writes one line per reconnect (~10/s at watchReconnectDelay) for the life of the process; throttle by the constant site key like the sibling warnings in the same function", lines, reconnects)
	}
}

// ── R101.2: an oversized policy in etcd must not log once per reconnect ────
// Same reachability as R101.1, with the size chosen by whoever owns the policy
// channel (a compromised etcd, or a MITM on a plaintext one).
func TestAttack_ResyncOversizePolicyWarningMustBeThrottled(t *testing.T) {
	sink := installR97Sink(t)
	huge := makeHugePolicy()
	s := resyncSyncer(t, func(context.Context) (*clientv3.GetResponse, error) {
		return getResponse("/test/key", huge), nil
	}, func(string) error { return nil })

	const reconnects = 50
	for i := 0; i < reconnects; i++ {
		s.loadCurrent(context.Background())
	}

	lines := sink.count("exceeds max size")
	if lines == 0 {
		t.Fatalf("the oversized-policy state was never reported — it must stay visible once (log: %v)", sink.all())
	}
	if lines > 2 {
		t.Errorf("%d \"exceeds max size\" lines for %d reconnects — the size is chosen by the policy channel's owner and the reconnect rate by the same attacker; throttle by the constant site key", lines, reconnects)
	}
}

// ── R101.3: a policy that failed to load must not vanish on resync ─────────
// etcd holds "B"; the callback rejects it. Pre-fix the firewall keeps
// enforcing the previously applied policy and every resync is silent at the
// default log level (Debug-only "initial policy unchanged"). Dedupe must
// survive (one compile per distinct content — the R61 CPU bound), but the
// divergence must be observable.
func TestAttack_FailedPolicyLoadMustBeObservableOnResync(t *testing.T) {
	sink := installR97Sink(t)
	const badPolicy = "package l3_firewall\n\nthis is not rego"
	calls := 0
	s := resyncSyncer(t, func(context.Context) (*clientv3.GetResponse, error) {
		return getResponse("/test/key", badPolicy), nil
	}, func(string) error {
		calls++
		return errors.New("rego_parse_error: unexpected identifier")
	})

	s.loadCurrent(context.Background())
	s.loadCurrent(context.Background()) // the reconnect resync
	s.loadCurrent(context.Background())

	if calls != 1 {
		t.Errorf("the rejected policy was compiled %d times — R61's dedupe (one compile per distinct content, bounded against a hostile stream) must be preserved", calls)
	}
	if n := sink.count("STALE"); n == 0 {
		t.Errorf("nothing said the firewall is enforcing a policy other than the one etcd holds: the load failed once, lastPolicy advanced anyway, and every resync dedupe-skips it silently. An operator cannot tell this process from one that applied the policy (log: %v)", sink.all())
	}
}

// makeHugePolicy returns a policy one byte over maxPolicySize without
// allocating a fresh 10 MB string per call site.
func makeHugePolicy() string {
	return string(make([]byte, maxPolicySize+1))
}

// ── R101.4: the healthy path must stay silent (no over-reporting) ──────────
// The divergence warning is only sound if it does not fire when the policy WAS
// applied: a warning that also fires on the healthy steady state trains the
// operator to ignore the one that matters (R88.3's posture). Also pins R61: the
// resync of already-applied content must not recompile.
func TestAttack_AppliedPolicyMustNotReportStale(t *testing.T) {
	sink := installR97Sink(t)
	const policy = "package l3_firewall\n\nallow := true\n"
	calls := 0
	s := resyncSyncer(t, func(context.Context) (*clientv3.GetResponse, error) {
		return getResponse("/test/key", policy), nil
	}, func(string) error {
		calls++
		return nil
	})

	for i := 0; i < 5; i++ {
		s.loadCurrent(context.Background())
	}

	if calls != 1 {
		t.Errorf("the applied policy was compiled %d times across 5 resyncs — R61's dedupe regressed", calls)
	}
	if n := sink.count("STALE"); n != 0 {
		t.Errorf("the divergence warning fired %d times while etcd's policy WAS applied: %v", n, sink.find("STALE"))
	}
}
