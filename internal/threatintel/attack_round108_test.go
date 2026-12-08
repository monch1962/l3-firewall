package threatintel

import (
	"net"
	"testing"
)

// ── R108.1: Blocklist.Contains vs net.IPNet.Contains differential oracle ──
//
// Contains() is a bucketed re-implementation of net.IPNet.Contains (R89):
// membership is one masked probe per occupied prefix length. Add() decides
// WHICH bucket (address family + prefix length) and which masked key an entry
// lands in. A divergence between that placement and Go's own Contains
// semantics is silent and dangerous in BOTH directions:
//
//   - the entry is stored but never matched — a dead deny rule, a false
//     NEGATIVE on the threat-intel plane (a blocklisted host passes);
//   - the entry matches addresses outside its CIDR — a false BLOCK (the R79/
//     R82 whole-family shape) from a single feed line.
//
// Hand-picked Add/Contains pairs (R41, R82, R89 tests) cannot detect a new
// edge case. This asserts the invariant directly: for every stored CIDR and
// every probe address, Blocklist.Contains(ip) == ipnet.Contains(ip), across
// the address-family edge shapes — mapped IPv6, /1 halves, /31, /32, the
// whole-family /96 that is refused, and pure-v6 prefixes probed with a v4
// alias (which must NOT match).
func TestAttack_BlocklistContainsMatchesGoNetContains(t *testing.T) {
	cidrs := []string{
		"0.0.0.0/1", "128.0.0.0/1",
		"10.0.0.0/8", "10.0.0.1/32", "10.0.0.0/31",
		"192.168.0.0/16", "172.16.0.0/12",
		"::ffff:10.0.0.0/104", // a mapped entry that names a v4 /8
		"::ffff:1.2.3.4/128",  // a mapped single host
		"::ffff:0:0/96",       // whole-family: refused, must match nothing
		"2001:db8::/32", "::1/128", "fe80::/10",
	}
	probes := []string{
		"0.0.0.0", "1.2.3.4", "10.0.0.1", "10.255.255.255", "11.0.0.1",
		"127.0.0.1", "128.0.0.1", "172.16.5.5", "192.168.1.1", "255.255.255.255",
		"::ffff:10.0.0.1", "::ffff:1.2.3.4", "::ffff:11.0.0.1",
		"2001:db8::1", "::1", "fe80::1", "::2",
	}
	for _, c := range cidrs {
		_, ipnet, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatalf("ParseCIDR(%q): %v", c, err)
		}
		bl := NewBlocklist()
		stored := bl.Add(c)
		for _, p := range probes {
			pip := net.ParseIP(p)
			if pip == nil {
				t.Fatalf("bad probe address %q", p)
			}
			// The oracle: a refused entry (whole-family) can match nothing;
			// a stored entry must match exactly what Go's net.IPNet says.
			want := stored && ipnet.Contains(pip)
			if got := bl.Contains(p); got != want {
				t.Errorf("cidr %q (stored=%v) probe %q: Blocklist.Contains=%v, want %v (net.IPNet.Contains=%v)",
					c, stored, p, got, want, ipnet.Contains(pip))
			}
		}
	}
}
