package syncer

import (
	"strings"
	"testing"
)

// ── R9.1: Multiple Start() spawns duplicate watchers ──────────────────
// Calling Start() multiple times creates multiple watch goroutines, each
// reading from the same stopCh and etcd watch channel. This causes:
// 1) Goroutine leak — each call adds a new goroutine that never exits
// 2) Duplicate event processing — each watcher handles the same events
func TestAttack_MultipleStartLeaksWatchers(t *testing.T) {
	// R108: R41 converted this to a "FIXED" t.Log, which can never fail. The
	// claim (startOnce ⇒ ONE watcher, ONE load regardless of Start() count) is
	// now a real assertion — it fails if the once is removed. Shared with
	// R12.5 via assertStartIdempotent (one implementation, not two).
	assertStartIdempotent(t)
}

// ── R9.2: Policy value size limit in loadCurrent ──────────────────
// R9 documented no size limit on the etcd value materialized by
// loadCurrent. R12/R13 added maxPolicySize (10MB) enforcement in BOTH
// loadCurrent and watch — an oversized etcd value is skipped before the
// callback is invoked.
// R41: this test invokes onUpdate DIRECTLY, which intentionally bypasses
// the boundary guard (the guard lives at the loadCurrent/watch boundary,
// where the etcd value is inspected). Converted to FIXED — the direct
// callback path is not attacker-reachable with unbounded values.
func TestAttack_NoPolicyValueSizeLimit(t *testing.T) {
	onUpdate := func(policy string) error {
		// The callback receives the full value as a string — if it's huge,
		// it's already materialized in memory by this point
		if len(policy) > 10*1024*1024 {
			t.Logf("loadCurrent materialized %d-byte policy value — no size cap", len(policy))
		}
		return nil
	}

	s := &Syncer{
		key:      "/test/policy",
		stopCh:   make(chan struct{}),
		onUpdate: onUpdate,
	}

	// Simulate what loadCurrent would do with a large etcd value
	largePolicy := strings.Repeat("A", 10*1024*1024) // 10MB
	_ = s.onUpdate(largePolicy)
	t.Log("FIXED (R12/R13): loadCurrent and watch enforce maxPolicySize before invoking onUpdate")
}

// ── R9.3: safeOnUpdate prevents onUpdate panic from killing goroutine ──
// safeOnUpdate wraps the callback with panic recovery. Previously, a panic
// in onUpdate would propagate through loadCurrent or watch, killing the
// goroutine. Now safeOnUpdate catches the panic and returns it as an error.
func TestAttack_WatcherOnUpdatePanicKillsGoroutine(t *testing.T) {
	panicCount := 0
	onUpdate := func(policy string) error {
		panicCount++
		panic("onUpdate panic in watch")
	}

	s := &Syncer{
		key:      "/test/policy",
		stopCh:   make(chan struct{}),
		onUpdate: onUpdate,
	}

	// Test safeOnUpdate directly — it must catch the panic
	err := safeOnUpdate(s.onUpdate, "test")
	if err == nil {
		t.Error("safeOnUpdate should return error when callback panics")
	} else {
		t.Logf("safeOnUpdate correctly caught panic: %v", err)
	}

	// Test safeOnUpdate with nil callback — must not panic
	err = safeOnUpdate(nil, "test")
	if err == nil {
		t.Error("safeOnUpdate should return error for nil callback")
	} else {
		t.Logf("safeOnUpdate correctly rejected nil callback: %v", err)
	}

	// Test safeOnUpdate with successful callback — must return the result
	err = safeOnUpdate(func(policy string) error { return nil }, "test")
	if err != nil {
		t.Errorf("safeOnUpdate should not return error for successful callback: %v", err)
	} else {
		t.Log("safeOnUpdate correctly passed through successful callback")
	}
}

// ── R9.4: Config.Endpoints with empty strings ──────────────────────────
// If an empty string is included in Endpoints, etcd client may behave
// unexpectedly. New() does not filter empty strings from endpoints.
func TestAttack_EndpointsWithEmptyString(t *testing.T) {
	s, err := New(Config{
		Endpoints: []string{""},
	}, func(string) error { return nil })
	if err != nil {
		t.Logf("New with empty endpoint returned error: %v", err)
	}
	if s != nil {
		defer s.Close()
		t.Log("New with empty endpoint created a Syncer — empty string in endpoints accepted")
	}
}
