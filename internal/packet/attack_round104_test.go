package packet

import (
	"testing"

	"github.com/google/gopacket/layers"
)

// ── R104: the carrier as an evasion wrapper ─────────────────────────────────
//
// R102 judged the inner L4 and R103 reported the inner L3 identity, but a
// carrier still LAUNDERED two facts about the packet it carries:
//
//  1. the inner packet's FRAGMENT state. mergeInnerPacket copied the ports and
//     flags but not Fragment.IsFragment/Offset, so an inner NON-FIRST fragment
//     reached the policy as a complete, unfragmented datagram. RULE 11
//     (fragment attack) gates on is_fragment && offset > 0 — an operator who
//     turned that control on to stop overlap/tiny-fragment evasion had it
//     silently inert for anything arriving inside IPIP/GRE.
//
//  2. every carrier level but the OUTERMOST. RULE 9 checks
//     `object.get(input.packet, "outer_protocol", "")`, which is the outermost
//     header only, so "forbid GRE outright" ({"IP-47"}) was defeated by
//     prepending one IPIP header: the GRE vanished from every field except
//     `encapsulation`, which RULE 9 never consults.
//
// Both are the R81/R103 label-propagation class: the parser learns a fact, the
// consumer of the OLD field never sees it.

// r104InnerTCP builds an inner IPv4 datagram carrying a TCP segment to dstPort.
func r104InnerTCP(t *testing.T, dstPort uint16) []byte {
	t.Helper()
	return r102IPv4(t, layers.IPProtocolTCP, r102TCP(40000, dstPort, 0x02))
}

// TestAttack_EncapsulatedNonFirstFragmentLaundersFragmentFlags is the core R104
// finding: a non-first IP fragment delivered inside a carrier is reported as an
// unfragmented packet, so RULE 11 cannot see it.
func TestAttack_EncapsulatedNonFirstFragmentLaundersFragmentFlags(t *testing.T) {
	// Inner non-first fragment: offset 8 (8*8 = 64 bytes into the datagram).
	innerFrag := r102IPv4Frag(t, layers.IPProtocolTCP, 8, false, make([]byte, 32))
	carried := r102IPv4(t, layers.IPProtocolIPv4, innerFrag)

	pi, err := ParsePacket(carried)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	if !pi.EncapsulationJudged {
		t.Fatalf("carrier not judged (encapsulated=%v judged=%v)", pi.Encapsulated, pi.EncapsulationJudged)
	}
	if !pi.Fragment.IsFragment {
		t.Error("inner non-first fragment reported as is_fragment=false: RULE 11 (fragment attack) is inert for tunneled traffic")
	}
	if pi.Fragment.Offset == 0 {
		t.Errorf("inner fragment offset laundered to 0 (want 8): RULE 11 gates on offset > 0, so the fragment-attack control is bypassed by one carrier header")
	}

	// Reference: the same fragment without a carrier is reported correctly.
	plain, err := ParsePacket(innerFrag)
	if err != nil {
		t.Fatalf("ParsePacket(plain): %v", err)
	}
	if !plain.Fragment.IsFragment || plain.Fragment.Offset == 0 {
		t.Fatalf("plain non-first fragment misparsed (frag=%+v) — probe is not measuring what it thinks", plain.Fragment)
	}
}

// TestAttack_EncapsulatedFirstFragmentKeepsMoreFragments is the companion fact:
// the first fragment of a fragmented datagram carries MF, and losing it makes
// the packet look complete.
func TestAttack_EncapsulatedFirstFragmentKeepsMoreFragments(t *testing.T) {
	innerFirst := r104InnerTCP(t, 443)
	// Set MF on the inner datagram.
	innerFirst[6] |= 0x20
	carried := r102IPv4(t, layers.IPProtocolIPv4, innerFirst)

	pi, err := ParsePacket(carried)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	if !pi.Fragment.IsFragment || !pi.Fragment.MoreFragments {
		t.Errorf("inner first fragment lost its MF flag (frag=%+v): the datagram is reported complete", pi.Fragment)
	}
	// The complete L4 header of a first fragment must still be judged, so the
	// ordinary port rules keep working (false-block guard for the fix).
	if pi.DstPort != 443 {
		t.Errorf("inner first fragment lost its destination port (got %d)", pi.DstPort)
	}
}

// TestAttack_NestedCarrierHidesMiddleCarrierProtocol: blocking a carrier
// protocol must survive wrapping it in another carrier.
func TestAttack_NestedCarrierHidesMiddleCarrierProtocol(t *testing.T) {
	inner := r104InnerTCP(t, 443)
	gre := r102GRE(0, greProtoIPv4, inner)
	// inner IPv4 header whose protocol is GRE, carried by IPIP.
	middle := r102IPv4(t, layers.IPProtocolGRE, gre)
	carried := r102IPv4(t, layers.IPProtocolIPv4, middle)

	pi, err := ParsePacket(carried)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	if !pi.EncapsulationJudged {
		t.Fatalf("nested carrier not judged: %+v", pi)
	}
	if pi.OuterProtocol != "IP-4" {
		t.Fatalf("outer_protocol = %q, want IP-4 (the outermost carrier)", pi.OuterProtocol)
	}
	// The GRE hop must be discoverable by the policy under the SAME name
	// blocked_protocols uses for a bare GRE packet ("IP-47").
	want := []string{"IP-4", "IP-47"}
	if len(pi.EncapsulationChain) != len(want) {
		t.Fatalf("encapsulation_chain = %v, want %v — a middle carrier is invisible to RULE 9", pi.EncapsulationChain, want)
	}
	for i := range want {
		if pi.EncapsulationChain[i] != want[i] {
			t.Errorf("encapsulation_chain[%d] = %q, want %q (outermost first)", i, pi.EncapsulationChain[i], want[i])
		}
	}
}

// TestAttack_SingleCarrierChainNamesTheSameProtocolAsABarePacket guards the
// vocabulary: RULE 9's blocked_protocols is keyed on protocolName output, so the
// chain must use that spelling (a bare GRE packet reports protocol "IP-47").
func TestAttack_SingleCarrierChainNamesTheSameProtocolAsABarePacket(t *testing.T) {
	gre := r102GRE(0, greProtoIPv4, r104InnerTCP(t, 443))
	bare := r102IPv4(t, layers.IPProtocolGRE, gre)

	pi, err := ParsePacket(bare)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	if len(pi.EncapsulationChain) != 1 || pi.EncapsulationChain[0] != "IP-47" {
		t.Fatalf("encapsulation_chain = %v, want [IP-47] (same spelling as blocked_protocols and outer_protocol)", pi.EncapsulationChain)
	}
	if pi.OuterProtocol != "IP-47" {
		t.Fatalf("outer_protocol = %q, want IP-47", pi.OuterProtocol)
	}
}

// TestAttack_PlainPacketHasNoCarrierChain is the false-positive guard: an
// ordinary packet must not grow a carrier chain (RULE 9 must not start blocking
// plain traffic).
func TestAttack_PlainPacketHasNoCarrierChain(t *testing.T) {
	pi, err := ParsePacket(r104InnerTCP(t, 443))
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	if len(pi.EncapsulationChain) != 0 {
		t.Fatalf("plain packet reported carrier chain %v", pi.EncapsulationChain)
	}
	if pi.Encapsulated {
		t.Fatal("plain packet reported encapsulated")
	}
}
