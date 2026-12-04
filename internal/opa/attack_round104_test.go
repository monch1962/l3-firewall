package opa

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/monch1962/l3-firewall/internal/packet"
)

// ── R104: the policy input's effective address ──────────────────────────────
//
// R103 taught the ENGINE to judge the inner address and patched the two shipped
// allowlist rules to look at inner_src_ip. But the input document itself had no
// single "the address the destination will see" key: src_ip is the carrier
// endpoint, and a policy author (shipped or operator-written) has to remember an
// `object.get(input.packet, "inner_src_ip", "")` conditional for every rule.
// The obvious rule — the one every example writes — keys on src_ip and silently
// judges the tunnel, not the sender.
//
// effective_src_ip/effective_dst_ip are ALWAYS emitted (never omitted): a Rego
// rule comparing an absent key is undefined, not false, so an omitted field
// would silently disable the rule it gates (the R102 Encapsulated/Judged
// lesson).

func r104Build(pi *packet.PacketInfo) *Input {
	return BuildInput(pi, 0, 0, false, "", 0, 0, 0, nil, 1, 0)
}

// TestAttack_EffectiveAddressIsTheDeliveredInnerSource: for a judged carrier
// the effective address is the INNER one; the carrier endpoint stays in src_ip
// for logs and forensics.
func TestAttack_EffectiveAddressIsTheDeliveredInnerSource(t *testing.T) {
	in := r104Build(&packet.PacketInfo{
		SrcIP: "192.0.2.1", DstIP: "198.51.100.7", Protocol: "TCP",
		Encapsulated: true, EncapsulationJudged: true,
		Encapsulation: "IPv4-in-IPv4", OuterProtocol: "IP-4",
		InnerSrcIP: "203.0.113.66", InnerDstIP: "10.0.0.5",
	})
	if in.Packet.EffectiveSrcIP != "203.0.113.66" {
		t.Errorf("effective_src_ip = %q, want the delivered inner source 203.0.113.66", in.Packet.EffectiveSrcIP)
	}
	if in.Packet.EffectiveDstIP != "10.0.0.5" {
		t.Errorf("effective_dst_ip = %q, want the delivered inner destination 10.0.0.5", in.Packet.EffectiveDstIP)
	}
	if in.Packet.SrcIP != "192.0.2.1" || in.Packet.DstIP != "198.51.100.7" {
		t.Errorf("carrier endpoints must stay in src_ip/dst_ip for forensics, got %q/%q", in.Packet.SrcIP, in.Packet.DstIP)
	}
}

// TestAttack_EffectiveAddressDefaultsToThePacketAddress is the false-block
// guard: a plain packet's effective address is its own.
func TestAttack_EffectiveAddressDefaultsToThePacketAddress(t *testing.T) {
	in := r104Build(&packet.PacketInfo{
		SrcIP: "10.1.2.3", DstIP: "10.1.2.4", Protocol: "TCP",
	})
	if in.Packet.EffectiveSrcIP != "10.1.2.3" || in.Packet.EffectiveDstIP != "10.1.2.4" {
		t.Errorf("plain packet effective = %q/%q, want 10.1.2.3/10.1.2.4",
			in.Packet.EffectiveSrcIP, in.Packet.EffectiveDstIP)
	}
}

// TestAttack_EffectiveAddressKeyIsAlwaysPresent: the KEY must always be in the
// document, even for a degenerate packet. A Rego rule comparing an absent key is
// undefined (the rule does not fire = fail-open); an empty value is defined and
// simply matches no subnet (fail-closed). This is the same trap R102 hit with
// encapsulated/encapsulation_judged.
func TestAttack_EffectiveAddressKeyIsAlwaysPresent(t *testing.T) {
	in := r104Build(&packet.PacketInfo{Protocol: "TCP"})
	raw, err := json.Marshal(in.Packet)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, key := range []string{`"effective_src_ip"`, `"effective_dst_ip"`} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("input JSON omits %s (%s): a rule keyed on it goes undefined and fails open", key, raw)
		}
	}
}

// TestAttack_CarrierChainReachesThePolicyInput: the multi-level carrier list the
// parser builds must survive into the OPA input, or RULE 9 cannot block a
// middle carrier.
func TestAttack_CarrierChainReachesThePolicyInput(t *testing.T) {
	in := r104Build(&packet.PacketInfo{
		SrcIP: "192.0.2.1", DstIP: "198.51.100.7", Protocol: "TCP",
		Encapsulated: true, EncapsulationJudged: true,
		Encapsulation: "GRE", OuterProtocol: "IP-4",
		EncapsulationChain: []string{"IP-4", "IP-47"},
	})
	if len(in.Packet.EncapsulationChain) != 2 || in.Packet.EncapsulationChain[1] != "IP-47" {
		t.Fatalf("encapsulation_chain = %v, want [IP-4 IP-47]", in.Packet.EncapsulationChain)
	}
}
