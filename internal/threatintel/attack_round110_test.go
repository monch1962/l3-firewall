// Red-team security hardening Round 110 — deny-plane index differential.
//
// R89 replaced threatintel's per-packet linear scan with a bucketed index
// (one bucket per prefix length per family) and R108 pinned the result to
// net.IPNet.Contains with a FIXED table of shapes. This is the broad form of
// that oracle: every prefix length in both families, the whole IPv4-mapped
// prefix range, randomized networks, and randomized query addresses. The
// invariant is the one that matters operationally —
//
//	Blocklist.Contains(q) == OR over stored entries (entry.Contains(q))
//
// A mismatch in either direction is a control defect: a stored network the
// lookup cannot see is a DEAD DENY RULE (silent fail-open on the deny plane),
// and a match outside every stored network is a FALSE BLOCK of benign traffic
// (the R82.1 whole-family class). Remove() is checked for the mirror reason:
// an entry Add stored but Remove cannot delete is an un-revocable block.
package threatintel

import (
	"fmt"
	"math/rand"
	"net"
	"testing"
)

// TestAttack_BucketedIndexMatchesLinearReference is a differential oracle over
// a deterministic corpus: if a future change to bucketFor/matchNets/fold
// misplaces a prefix, this fails instead of silently dropping (or inventing)
// a deny.
func TestAttack_BucketedIndexMatchesLinearReference(t *testing.T) {
	rng := rand.New(rand.NewSource(110))
	type entry struct {
		raw string
		net *net.IPNet
	}
	var candidates []entry
	add := func(raw string) {
		_, n, err := net.ParseCIDR(raw)
		if err != nil {
			return
		}
		if wholeFamilyNet(n) {
			return // deliberately rejected by Add (R82); not a candidate
		}
		candidates = append(candidates, entry{raw, n})
	}

	// Every prefix length, both families (a bucket exists for each).
	for ones := 1; ones <= 32; ones++ {
		ip := net.IPv4(byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)))
		add(fmt.Sprintf("%s/%d", ip.String(), ones))
	}
	for ones := 1; ones <= 128; ones++ {
		b := make(net.IP, 16)
		rng.Read(b)
		add(fmt.Sprintf("%s/%d", net.IP(b).String(), ones))
	}
	// The whole IPv4-mapped prefix range — the shapes whose canonical form is
	// a v4 network with prefix (ones-96) (R82/R108).
	for ones := 96; ones <= 128; ones++ {
		ip := net.IPv4(byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)), 0)
		add(fmt.Sprintf("::ffff:%s/%d", ip.String(), ones))
	}
	// Random networks on both families.
	for i := 0; i < 400; i++ {
		ones := 1 + rng.Intn(32)
		ip := net.IPv4(byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)))
		if rng.Intn(2) == 1 {
			ones = 1 + rng.Intn(128)
			b := make(net.IP, 16)
			rng.Read(b)
			ip = net.IP(b)
		}
		add(fmt.Sprintf("%s/%d", ip.String(), ones))
	}

	bl := NewBlocklist()
	stored := make([]entry, 0, len(candidates))
	for _, e := range candidates {
		before := bl.Len()
		if bl.Add(e.raw) {
			stored = append(stored, e)
			if got := bl.Len(); got != before+1 {
				t.Fatalf("Add(%q) reported stored but Len went %d -> %d", e.raw, before, got)
			}
		}
	}
	if len(stored) < 500 {
		t.Fatalf("only %d networks stored; the corpus is not exercising the index", len(stored))
	}

	check := func(q net.IP) {
		want := false
		for _, e := range stored {
			if e.net.Contains(q) {
				want = true
				break
			}
		}
		if got := bl.Contains(q.String()); got != want {
			t.Fatalf("Contains(%s) = %v, linear reference says %v — the bucketed index is not "+
				"semantically identical to net.IPNet.Contains (a %s)", q, got, want,
				map[bool]string{true: "dead deny rule", false: "false block"}[want])
		}
	}
	for _, e := range stored {
		check(e.net.IP) // the network address itself
		inc := make(net.IP, len(e.net.IP))
		copy(inc, e.net.IP)
		inc[len(inc)-1]++
		check(inc) // first address after the network
	}
	for i := 0; i < 20000; i++ {
		if rng.Intn(2) == 0 {
			check(net.IPv4(byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256))))
			continue
		}
		b := make(net.IP, 16)
		rng.Read(b)
		check(net.IP(b))
	}
}

// TestAttack_EveryStoredNetworkIsRemovable pins the mirror direction: Remove
// must undo Add for every shape the index accepts (the R41/R99 Add/Remove
// consistency rule), or an entry an operator or feed revoked keeps blocking.
func TestAttack_EveryStoredNetworkIsRemovable(t *testing.T) {
	// Distinct networks only: two spellings of the SAME network (10.0.0.0/24
	// and ::ffff:10.0.0.0/120 canonicalise alike) are deliberately deduped by
	// Add, which is pinned separately below.
	shapes := []string{
		"10.0.0.0/24", "::ffff:10.9.0.0/120", "10.1.2.3/32", "::ffff:10.1.2.4/128",
		"2001:db8::/32", "2001:db8::1/128", "::/1", "0.0.0.0/1", "::fffe:0:0/95",
	}
	// Each shape is exercised in ISOLATION: overlapping entries (0.0.0.0/1
	// contains every 10/8 address) would make a shared-list assertion pass or
	// fail for the wrong reason.
	for _, s := range shapes {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatalf("fixture %q does not parse: %v", s, err)
		}
		query := n.IP.String()
		bl := NewBlocklist()
		if !bl.Add(s) {
			t.Fatalf("Add(%q) was refused; the fixture must be storable", s)
		}
		if !bl.Contains(query) {
			t.Fatalf("%q: its own network address is not matched right after Add", s)
		}
		bl.Remove(s)
		if bl.Contains(query) {
			t.Errorf("Remove(%q) left its own network address matched — an un-revocable deny entry", s)
		}
		if got := bl.Len(); got != 0 {
			t.Errorf("Len() = %d after adding and removing only %q", got, s)
		}
	}

	// A second spelling of an already-stored network is the same packet set:
	// Add must report "not new" and must not grow the list (R82.2's honest
	// count, R45's canonical dedup).
	bl := NewBlocklist()
	for _, s := range shapes {
		if !bl.Add(s) {
			t.Fatalf("Add(%q) was refused", s)
		}
	}
	for _, dup := range []string{"10.0.0.0/24", "::ffff:10.0.0.0/120"} {
		before := bl.Len()
		if bl.Add(dup) {
			t.Errorf("Add(%q) reported a NEW entry for a network already stored", dup)
		}
		if got := bl.Len(); got != before {
			t.Errorf("Add(%q) grew Len() %d -> %d", dup, before, got)
		}
	}
	if got, want := bl.Len(), len(shapes); got != want {
		t.Fatalf("Len() = %d after %d distinct Adds", got, want)
	}
	for _, s := range shapes {
		bl.Remove(s)
	}
	if got := bl.Len(); got != 0 {
		t.Errorf("Len() = %d after removing every entry", got)
	}
}
