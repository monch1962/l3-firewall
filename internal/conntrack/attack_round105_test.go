package conntrack

import "testing"

// ── R105: the lone key-space accessor that skipped normalizeIP ──────────────
//
// Every public method in this package that takes a source-IP STRING and maps it
// into the flows / srcFlowCount / srcPorts / newConns key spaces calls
// normalizeIP() first — LookupOrCreate, UpdateTCPState, Delete, RecordDestPort,
// GetRecentDestPorts and NewConnectionRate. GetSrcFlowCount did NOT. Add/
// Contains/Remove across a shared key space must apply the SAME transform
// (the R40.5 / R41 Add-Contains-Remove consistency rule, restated for the
// srcFlowCount map in R39/R40): an IPv4-mapped alias ("::ffff:10.0.0.1")
// therefore queried a key the writer never stored, returning 0 for a source
// that actually owns flows.
//
// No production caller passes an alias today (engine.go reads flow counts for
// nothing but tests), so this is LATENT — but it is a public accessor on a
// security component, and the next consumer (an /admin/conntrack diagnostic, a
// per-source-limit monitor) that accepts a peer- or operator-supplied IP would
// silently under-report the count of a source it is flow-limiting. Fixing it
// costs one normalizeIP call and makes the six accessors provably consistent.
func TestAttack_GetSrcFlowCount_NormalizesIPv4MappedAlias(t *testing.T) {
	tbl := NewTable(DefaultConfig())
	if f := tbl.LookupOrCreate("10.0.0.1", "10.0.0.2", "TCP", 1234, 80); f == nil {
		t.Fatal("setup: LookupOrCreate returned nil (per-source limit unexpectedly hit)")
	}

	if c := tbl.GetSrcFlowCount("10.0.0.1"); c != 1 {
		t.Fatalf("GetSrcFlowCount(%q) = %d, want 1", "10.0.0.1", c)
	}
	if c := tbl.GetSrcFlowCount("::ffff:10.0.0.1"); c != 1 {
		t.Errorf("GetSrcFlowCount(%q) = %d, want 1 — the IPv4-mapped alias resolved to a different map key than LookupOrCreate stored (missing normalizeIP; R40.5/R41 class)",
			"::ffff:10.0.0.1", c)
	}
}

// ── R105 companion: the diagnostic must agree with the CONTROL it reports on ─
//
// GetSrcFlowCount is the observable form of the per-source flow limit
// (MaxFlowsPerSrcIP): it is how an operator or an admin/monitoring surface
// answers "is this source at its cap?". If the count is queried with the
// mapped alias of a source that is genuinely being flow-limited, an
// under-report (0) makes a real, active per-source DoS look like a source with
// no flows — the R82/R82.2 "a dropped/undercounted control must be observable"
// doctrine applied to the flow-limit counters. This test pins the invariant:
// both spellings of one source report the same count, and that count matches
// the number of flows the limit enforcement is actually holding.
func TestAttack_FlowLimitDiagnostic_AgreesAcrossAliasForms(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxFlowsPerSrcIP = 2
	tbl := NewTable(cfg)

	// Two flows from one source, the second addressed via the mapped alias —
	// both must land in the same srcFlowCount key space.
	if f := tbl.LookupOrCreate("10.0.0.1", "10.0.0.2", "TCP", 1111, 80); f == nil {
		t.Fatal("setup: first flow unexpectedly blocked")
	}
	if f := tbl.LookupOrCreate("::ffff:10.0.0.1", "10.0.0.3", "TCP", 2222, 80); f == nil {
		t.Fatal("setup: second flow unexpectedly blocked (alias must share the per-source budget)")
	}
	// The per-source cap is now reached: a third flow must be refused.
	if f := tbl.LookupOrCreate("10.0.0.1", "10.0.0.4", "TCP", 3333, 80); f != nil {
		t.Fatal("per-source flow limit did not fire at the configured cap")
	}

	// The diagnostic must report the true (capped) count for BOTH spellings,
	// proving it agrees with the control that just blocked the third flow.
	for _, spelling := range []string{"10.0.0.1", "::ffff:10.0.0.1"} {
		if c := tbl.GetSrcFlowCount(spelling); c != 2 {
			t.Errorf("GetSrcFlowCount(%q) = %d, want 2 (the per-source cap it mirrors); an alias under-report hides an active flow-limit event",
				spelling, c)
		}
	}
}
