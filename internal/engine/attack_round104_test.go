package engine

import (
	"os"
	"strings"
	"testing"

	"github.com/google/gopacket/layers"

	"github.com/monch1962/l3-firewall/internal/conntrack"
	"github.com/monch1962/l3-firewall/internal/opa"
	"github.com/monch1962/l3-firewall/internal/ratelimit"
)

// ── R104: carrier as an evasion wrapper, end to end ─────────────────────────
//
// The parser-side facts are tested in internal/packet; these tests prove the
// whole chain — packet → opa.BuildInput → the SHIPPED l3.rego — blocks what the
// operator asked it to.

// r104ShippedPolicy loads the shipped policy with one operator setting changed
// and asserts the substitution actually happened (a policy rename must not turn
// these tests into vacuous passes).
func r104ShippedPolicy(t *testing.T, old, new string) *opa.EmbeddedEvaluator {
	t.Helper()
	src, err := os.ReadFile("../../opa-policies/l3.rego")
	if err != nil {
		t.Fatalf("reading shipped policy: %v", err)
	}
	if !strings.Contains(string(src), old) {
		t.Fatalf("shipped policy no longer contains %q — this test would be vacuous", old)
	}
	ev, err := opa.NewEmbedded(opa.EmbedConfig{Policy: strings.Replace(string(src), old, new, 1)})
	if err != nil {
		t.Fatalf("NewEmbedded: %v", err)
	}
	return ev
}

func r104Engine(t *testing.T, ev *opa.EmbeddedEvaluator) *Engine {
	t.Helper()
	return New(ev, conntrack.NewTable(conntrack.DefaultConfig()),
		ratelimit.NewLimiter(0, 0),
		false, false, nil, nil, nil, nil, nil, "", nil)
}

// r104IPv4 builds a 20-byte IPv4 header carrying payload, with the default
// addresses and protocol.
func r104IPv4(t *testing.T, proto layers.IPProtocol, payload []byte) []byte {
	t.Helper()
	return r102EncapIPv4(t, proto, payload)
}

// r104IPv4Frag builds an IPv4 header with the given fragment offset/MF.
func r104IPv4Frag(t *testing.T, proto layers.IPProtocol, off uint16, mf bool, payload []byte) []byte {
	t.Helper()
	h := make([]byte, 20)
	h[0] = 0x45
	h[2] = byte((20 + len(payload)) >> 8)
	h[3] = byte(20 + len(payload))
	h[4], h[5] = 0x10, 0x92 // id 4242
	fo := off
	if mf {
		fo |= 0x2000
	}
	h[6] = byte(fo >> 8)
	h[7] = byte(fo)
	h[8] = 64
	h[9] = byte(proto)
	copy(h[12:16], []byte{203, 0, 113, 9})
	copy(h[16:20], []byte{198, 51, 100, 7})
	return append(h, payload...)
}

// TestAttack_TunneledNonFirstFragmentEvadesFragmentRule: an operator who turned
// on enable_fragment ("fragmentation is not expected — drop non-first
// fragments") still received them inside an IPIP carrier, because the carrier
// erased the inner fragment state before the policy saw it. Together with a
// first fragment carrying a benign header, that is the classic overlap/tiny-
// fragment IDS evasion, which RULE 11 exists to stop.
func TestAttack_TunneledNonFirstFragmentEvadesFragmentRule(t *testing.T) {
	eng := r104Engine(t, r104ShippedPolicy(t,
		"enable_fragment := false", "enable_fragment := true"))

	// Inner non-first fragment (offset 8), carried in IPIP. Protocol-only
	// payload: no L4 header is on the wire for a continuation fragment.
	innerFrag := r104IPv4Frag(t, layers.IPProtocolTCP, 8, false, make([]byte, 32))
	carried := r103IPIP(t, innerFrag)

	res := r102Evaluate(t, eng, carried)
	if res.Allowed {
		t.Fatalf("non-first IP fragment ALLOWED inside IPIP (reason %q) with enable_fragment=true — "+
			"the carrier launders fragment.is_fragment/offset, so RULE 11 never fires for tunneled traffic", res.Reason)
	}
	if !strings.Contains(res.Reason, "fragment") {
		t.Errorf("blocked for an incidental reason %q, not the fragment rule", res.Reason)
	}
}

// TestAttack_PlainNonFirstFragmentStillBlocked is the control: the same policy
// already blocked a plain non-first fragment, proving the knob was on and only
// the carrier path was inert.
func TestAttack_PlainNonFirstFragmentStillBlocked(t *testing.T) {
	eng := r104Engine(t, r104ShippedPolicy(t,
		"enable_fragment := false", "enable_fragment := true"))

	plainFrag := r104IPv4Frag(t, layers.IPProtocolTCP, 8, false, make([]byte, 32))
	res := r102Evaluate(t, eng, plainFrag)
	if res.Allowed {
		t.Fatalf("plain non-first fragment allowed — the fragment control itself is broken (reason %q)", res.Reason)
	}
}

// TestAttack_NestedCarrierBlockedProtocolStillMatches: "forbid GRE outright"
// (blocked_protocols {"IP-47"}) must survive the attacker wrapping the GRE
// packet in an IPIP header.
func TestAttack_NestedCarrierBlockedProtocolStillMatches(t *testing.T) {
	eng := r104Engine(t, r104ShippedPolicy(t,
		`blocked_protocols := {}`, `blocked_protocols := {"IP-47"}`))

	// IPIP -> IPv4(proto GRE) -> GRE -> IPv4 -> TCP/443. Port 443 is allowed
	// by the shipped port rules, so ONLY the carrier block can deny this.
	gre := r102GREHeader(0, 0x0800, r104IPv4(t, layers.IPProtocolTCP, r102TCPHeader(40000, 443, 0x02)))
	middle := r104IPv4(t, layers.IPProtocolGRE, gre)
	carried := r103IPIP(t, middle)

	res := r102Evaluate(t, eng, carried)
	if res.Allowed {
		t.Fatalf("GRE inside IPIP ALLOWED (reason %q) with blocked_protocols={\"IP-47\"} — "+
			"RULE 9 only sees the outermost carrier, so one prepended IPIP header defeats a carrier block", res.Reason)
	}
	if !strings.Contains(res.Reason, "blocked protocol") {
		t.Errorf("blocked for an incidental reason %q, not the protocol block", res.Reason)
	}
}

// TestAttack_BareCarrierBlockStillMatches is the regression guard: the
// single-level carrier block that R102 introduced must keep working.
func TestAttack_BareCarrierBlockStillMatches(t *testing.T) {
	eng := r104Engine(t, r104ShippedPolicy(t,
		`blocked_protocols := {}`, `blocked_protocols := {"IP-47"}`))

	gre := r102GREHeader(0, 0x0800, r104IPv4(t, layers.IPProtocolTCP, r102TCPHeader(40000, 443, 0x02)))
	bare := r104IPv4(t, layers.IPProtocolGRE, gre)

	res := r102Evaluate(t, eng, bare)
	if res.Allowed {
		t.Fatalf("bare GRE allowed with blocked_protocols={\"IP-47\"} (reason %q)", res.Reason)
	}
}

// TestAttack_BenignNestedTunnelStillFlows is the false-block guard: a nested
// tunnel carrying ordinary traffic must not be denied when no carrier is
// blocklisted (the default posture).
func TestAttack_BenignNestedTunnelStillFlows(t *testing.T) {
	eng := r104Engine(t, r104ShippedPolicy(t,
		"enable_fragment := false", "enable_fragment := true"))

	gre := r102GREHeader(0, 0x0800, r104IPv4(t, layers.IPProtocolTCP, r102TCPHeader(40000, 443, 0x02)))
	middle := r104IPv4(t, layers.IPProtocolGRE, gre)
	carried := r103IPIP(t, middle)

	if res := r102Evaluate(t, eng, carried); !res.Allowed {
		t.Fatalf("benign GRE-in-IPIP to port 443 BLOCKED (reason %q) — the carrier-chain rule must not deny unlisted carriers", res.Reason)
	}
}
