// Red-team security hardening Round 106 — ARP table eviction is attacker-driven
package l2filter

import (
	"testing"
)

// ── R106.1: an ARP flood must not erase a learned binding ───────────────
// The ARP-spoof detector is a LEARNING table: an IP that is not in the table
// is trusted and recorded. Its only defensive memory is the existing binding,
// so whatever can delete a binding can defeat the detector. Pre-R106 the cap
// path evicted an ARBITRARY existing entry to make room for every new one
// (`for k := range f.arpTable { delete(f.arpTable, k); break }`), which makes
// that deletion attacker-driven: an attacker on the L2 segment sends ARP for
// distinct source IPs until the victim's binding is gone, then sends a
// spoofed ARP for the victim's IP — which is now LEARNED rather than flagged.
//
// MaxARPEntries:1 makes the arbitrary eviction deterministic (learning one new
// binding removes the only existing one) so the bypass is reproducible in a
// unit test instead of depending on Go's randomised map iteration order.
func TestAttack_ARPFloodMustNotEraseLearnedBinding(t *testing.T) {
	const (
		victimIP  = "10.0.0.10"
		victimMAC = "aa:bb:cc:dd:ee:10"
		spoofMAC  = "de:ad:be:ef:00:99"
	)
	f := NewFilter(Config{EnableDHCPCheck: true, MaxARPEntries: 1})
	if !f.RecordDHCP(victimIP, victimMAC) {
		t.Fatalf("RecordDHCP(%q) refused a valid binding", victimIP)
	}

	// The attacker sends one ARP for a different IP. Before R106 this alone
	// evicted the victim's binding at cap=1.
	f.CheckARP("10.0.0.99", "de:ad:be:ef:00:99")

	// The victim's own binding must still be there, so the spoof is DETECTED.
	ok, reason := f.CheckARP(victimIP, spoofMAC)
	if ok {
		t.Errorf("spoofed ARP for %s was ALLOWED (reason=%q) — the attacker evicted the learned binding with one cheap ARP packet, converting 'detect spoof' into 'learn spoof'", victimIP, reason)
	}
}

// ── R106.2: a full table must not silently drop the authoritative update ──
// RecordDHCP is the DHCP-snooping path: its input is authoritative. An
// existing key must still be UPDATED when the table is full (that is a value
// replacement, not growth), while a NEW key at capacity must be refused
// honestly (the bool is the caller's only signal that the binding was not
// recorded — R82.2's honest-count doctrine).
func TestAttack_FullARPTableRefusesNewBindingHonestly(t *testing.T) {
	const (
		ipA  = "10.0.0.20"
		macA = "aa:bb:cc:dd:ee:20"
		ipB  = "10.0.0.21"
		macB = "aa:bb:cc:dd:ee:21"
	)
	f := NewFilter(Config{EnableDHCPCheck: true, MaxARPEntries: 1})
	if !f.RecordDHCP(ipA, macA) {
		t.Fatalf("RecordDHCP(%q) refused the first binding", ipA)
	}

	// A different spelling of the SAME key must be an update, not an eviction
	// (normalizeMAC/normalizeIPKey canonicalise it onto the same entry).
	if !f.RecordDHCP(ipA, "AA-BB-CC-DD-EE-20") {
		t.Errorf("RecordDHCP refused to UPDATE an existing binding when the table was full")
	}

	// A genuinely new key at capacity must be refused, and must NOT have
	// displaced the binding that was already there.
	if f.RecordDHCP(ipB, macB) {
		t.Errorf("RecordDHCP reported the new binding %s as recorded while the table was at capacity — a refused learn must return false so the caller can report it", ipB)
	}
	if ok, reason := f.CheckARP(ipA, "de:ad:be:ef:00:99"); ok {
		t.Errorf("adding a new binding at capacity deleted %s's binding (reason=%q) — an attacker-paced ARP flood can erase every learned binding", ipA, reason)
	}
}

// ── R106.3: an unknown host is never blocked by a full table ────────────
// The fix must not trade a detection bypass for a false-block: learning mode
// allows an unknown IP, and it must keep allowing it when the table is full
// (nothing can be proven about an IP the firewall has never seen).
func TestAttack_FullARPTableStillAllowsUnknownHost(t *testing.T) {
	f := NewFilter(Config{EnableARPCheck: true, MaxARPEntries: 1})
	f.RecordDHCP("10.0.0.30", "aa:bb:cc:dd:ee:30")

	ok, reason := f.CheckARP("10.0.0.31", "aa:bb:cc:dd:ee:31")
	if !ok {
		t.Errorf("unknown host 10.0.0.31 was blocked because the ARP table was full (reason=%q) — a full table must stop LEARNING, not start dropping traffic", reason)
	}
	// And the binding that was already known is still protected.
	if ok, _ := f.CheckARP("10.0.0.30", "de:ad:be:ef:00:30"); ok {
		t.Errorf("the known binding for 10.0.0.30 was evicted by the refused learn")
	}
}
