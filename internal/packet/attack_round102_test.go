package packet

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
)

// ── R102: the encapsulation plane ────────────────────────────────────────────
//
// R79 (IPv6 extension headers), R80 (IPv4 fragmentation) and R92 (extension
// headers missing from the walk map) all fixed the SAME class: ONE wrapper
// attacker-prepended to a packet hid the L4 header from every policy rule while
// the destination stripped the wrapper and processed the segment.
//
// R102 is that class one plane out. The wrapper is a CARRIER PROTOCOL whose
// payload is a whole inner IP datagram (IPIP 4, 6in4/v6-in-v6 41, GRE 47) or an
// opaque tunnel transport (ESP 50, IPComp 108, EtherIP 97, L2TP 115). The
// firewall sees only the outer header, so protocol/ports/flags are "IP-4" and
// 0/0/false — every port, flag, ICMP-type and state rule is inert — while the
// decapsulating host delivers the unchanged inner segment. Measured on this
// host pre-fix: IPIP carrying a TCP SYN to blocked port 22 was ALLOWED
// (protocol "IP-4", dst_port 0) where the bare SYN was blocked "blocked port
// 22 (TCP)".
//
// The same plane carried a second, independent defect: gopacket decodes a
// nested/extension-header chain RECURSIVELY, so the per-packet cost was
// attacker-controlled — measured 4.29 ms for one 8000-hop IPv6 chain (2380x
// the 1.8 us baseline) and 580 us for a 3000-deep IPIP nest, on the NFQUEUE
// receive goroutine. That is the R58/R96 availability shape: the queue
// overflows and the kernel drops ALL traffic.
//
// The fixes are both structural: hand gopacket ONLY the fixed L3 header (the
// policy reads its L4 fields from the raw bytes anyway — R79/R80 doctrine), and
// judge ONE level of inner packet inside a bounded nesting/hop budget, with the
// unjudgeable residue left to the shipped policy's fail-closed rules (RULE 11c
// opaque encapsulation, RULE 11d unresolved chain).

// r102IPv4 builds a 20-byte IPv4 header carrying payload.
func r102IPv4(t *testing.T, proto layers.IPProtocol, payload []byte) []byte {
	t.Helper()
	h := make([]byte, 20)
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(20+len(payload)))
	h[8] = 64
	h[9] = byte(proto)
	copy(h[12:16], net.ParseIP("203.0.113.9").To4())
	copy(h[16:20], net.ParseIP("198.51.100.7").To4())
	return append(h, payload...)
}

// r102IPv4Frag builds an IPv4 header with the given fragment offset/MF.
func r102IPv4Frag(t *testing.T, proto layers.IPProtocol, off uint16, mf bool, payload []byte) []byte {
	t.Helper()
	h := make([]byte, 20)
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(h[4:6], 4242)
	fo := off
	if mf {
		fo |= 0x2000
	}
	binary.BigEndian.PutUint16(h[6:8], fo)
	h[8] = 64
	h[9] = byte(proto)
	copy(h[12:16], net.ParseIP("203.0.113.9").To4())
	copy(h[16:20], net.ParseIP("198.51.100.7").To4())
	return append(h, payload...)
}

// r102IPv6 builds a 40-byte IPv6 header carrying payload.
func r102IPv6(t *testing.T, next layers.IPProtocol, payload []byte) []byte {
	t.Helper()
	h := make([]byte, 40)
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:6], uint16(len(payload)))
	h[6] = byte(next)
	h[7] = 64
	copy(h[8:24], net.ParseIP("2001:db8::1").To16())
	copy(h[24:40], net.ParseIP("2001:db8::2").To16())
	return append(h, payload...)
}

// r102TCP builds a 20-byte TCP header.
func r102TCP(srcPort, dstPort uint16, flagByte byte) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h[0:2], srcPort)
	binary.BigEndian.PutUint16(h[2:4], dstPort)
	h[13] = flagByte
	return h
}

// r102GRE builds a GRE header with the given flags/protocol-type word.
func r102GRE(flags uint16, protoType uint16, inner []byte) []byte {
	h := make([]byte, 4)
	binary.BigEndian.PutUint16(h[0:2], flags)
	binary.BigEndian.PutUint16(h[2:4], protoType)
	return append(h, inner...)
}

// r102IPv6Chain builds an IPv6 packet with n HopByHop headers ending in TCP/22.
func r102IPv6Chain(t *testing.T, n int) []byte {
	t.Helper()
	ext := make([]byte, n*8)
	for i := 0; i < n; i++ {
		if i == n-1 {
			ext[i*8] = byte(layers.IPProtocolTCP)
		} else {
			ext[i*8] = byte(layers.IPProtocolIPv6HopByHop)
		}
		ext[i*8+1] = 0 // Hdr Ext Len: 8 bytes
	}
	return r102IPv6(t, layers.IPProtocolIPv6HopByHop, append(ext, r102TCP(40000, 22, 0x02)...))
}

// TestAttack_EncapsulatedCarrierIdentified: every carrier protocol is reported
// as encapsulated. Pre-fix all of these parsed as "IP-<n>" with no marker.
func TestAttack_EncapsulatedCarrierIdentified(t *testing.T) {
	inner := r102IPv4(t, layers.IPProtocolTCP, r102TCP(40000, 22, 0x02))
	inner6 := r102IPv6(t, layers.IPProtocolTCP, r102TCP(40000, 22, 0x02))

	cases := []struct {
		name    string
		raw     []byte
		carrier string
		judged  bool
		outer   string
	}{
		{"ipip", r102IPv4(t, layers.IPProtocolIPv4, inner), "IPv4-in-IPv4", true, "IP-4"},
		{"6in4", r102IPv4(t, layers.IPProtocol(41), inner6), "IPv6-in-IP", true, "IP-41"},
		{"gre", r102IPv4(t, layers.IPProtocolGRE, r102GRE(0, 0x0800, inner)), "GRE", true, "IP-47"},
		{"v6_in_v6", r102IPv6(t, layers.IPProtocol(41), inner6), "IPv6-in-IP", true, "IP-41"},
		{"esp", r102IPv4(t, layers.IPProtocolESP, make([]byte, 24)), "ESP", false, "IP-50"},
		{"etherip", r102IPv4(t, layers.IPProtocol(97), make([]byte, 24)), "EtherIP", false, "IP-97"},
		{"l2tp", r102IPv4(t, layers.IPProtocol(115), make([]byte, 24)), "L2TP", false, "IP-115"},
		{"ipcomp", r102IPv4(t, layers.IPProtocol(108), make([]byte, 24)), "IPComp", false, "IP-108"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pi, err := ParsePacket(tc.raw)
			if err != nil {
				t.Fatalf("ParsePacket: %v", err)
			}
			if !pi.Encapsulated {
				t.Fatalf("carrier %s reported NOT encapsulated (protocol %q): every L4-keyed "+
					"policy rule is inert for it while the destination decapsulates", tc.name, pi.Protocol)
			}
			if pi.Encapsulation != tc.carrier {
				t.Errorf("Encapsulation = %q, want %q", pi.Encapsulation, tc.carrier)
			}
			if pi.EncapsulationJudged != tc.judged {
				t.Errorf("EncapsulationJudged = %v, want %v", pi.EncapsulationJudged, tc.judged)
			}
			// R92's contract: the CARRIER stays nameable so RULE 9's
			// blocked_protocols can block it. It moves to outer_protocol when
			// Protocol reports the judged inner L4.
			if pi.OuterProtocol != tc.outer {
				t.Errorf("OuterProtocol = %q, want %q — an operator's carrier blocklist "+
					"must keep matching", pi.OuterProtocol, tc.outer)
			}
		})
	}
}

// TestAttack_JudgedInnerExposesBlockedPort: the inner L4 header — the bytes the
// decapsulating host acts on — is what the policy must judge.
func TestAttack_JudgedInnerExposesBlockedPort(t *testing.T) {
	inner := r102IPv4(t, layers.IPProtocolTCP, r102TCP(40000, 22, 0x02))
	inner6 := r102IPv6(t, layers.IPProtocolTCP, r102TCP(40000, 22, 0x02))

	cases := map[string][]byte{
		"ipip":     r102IPv4(t, layers.IPProtocolIPv4, inner),
		"6in4":     r102IPv4(t, layers.IPProtocol(41), inner6),
		"gre":      r102IPv4(t, layers.IPProtocolGRE, r102GRE(0, 0x0800, inner)),
		"v6_in_v6": r102IPv6(t, layers.IPProtocol(41), inner6),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			pi, err := ParsePacket(raw)
			if err != nil {
				t.Fatalf("ParsePacket: %v", err)
			}
			if pi.Protocol != "TCP" {
				t.Fatalf("protocol = %q, want TCP — the inner L4 protocol the destination processes", pi.Protocol)
			}
			if pi.DstPort != 22 {
				t.Errorf("dst_port = %d, want 22 — the inner (blocked) port", pi.DstPort)
			}
			if !pi.TCPFlags.SYN {
				t.Error("inner SYN flag not reported — deny_syn_flood/protocol-anomaly rules key on it")
			}
		})
	}
}

// TestAttack_BenignEncapsulationStillJudged is the false-block guard at the
// parser level: the fix must expose the inner fields, not deny every tunnel.
func TestAttack_BenignEncapsulationStillJudged(t *testing.T) {
	inner := r102IPv4(t, layers.IPProtocolTCP, r102TCP(40000, 443, 0x02))
	pi, err := ParsePacket(r102IPv4(t, layers.IPProtocolIPv4, inner))
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	if !pi.Encapsulated || !pi.EncapsulationJudged {
		t.Fatalf("benign IPIP packet not judged (encapsulated=%v judged=%v)", pi.Encapsulated, pi.EncapsulationJudged)
	}
	if pi.Protocol != "TCP" || pi.DstPort != 443 {
		t.Errorf("inner flow reported as %q/%d, want TCP/443", pi.Protocol, pi.DstPort)
	}
}

// TestAttack_GREFieldVariants: GRE's variable optional fields must be consumed
// correctly, and the shapes this parser cannot resolve must be reported
// unjudged (the policy then fails closed) rather than mis-read.
func TestAttack_GREFieldVariants(t *testing.T) {
	inner := r102IPv4(t, layers.IPProtocolTCP, r102TCP(40000, 22, 0x02))

	t.Run("checksum_key_seq", func(t *testing.T) {
		// C|K|S set: 4 bytes checksum/reserved + 4 key + 4 sequence.
		body := make([]byte, 12)
		raw := r102IPv4(t, layers.IPProtocolGRE, r102GRE(0xB000, 0x0800, append(body, inner...)))
		pi, err := ParsePacket(raw)
		if err != nil {
			t.Fatalf("ParsePacket: %v", err)
		}
		if !pi.EncapsulationJudged || pi.DstPort != 22 {
			t.Errorf("GRE with C+K+S: judged=%v dst_port=%d, want true/22 (the inner header sits "+
				"after the optional fields)", pi.EncapsulationJudged, pi.DstPort)
		}
	})

	t.Run("routing_present_is_unjudged", func(t *testing.T) {
		// R set: variable routing fields follow — the parser must not guess.
		raw := r102IPv4(t, layers.IPProtocolGRE, r102GRE(0x4000, 0x0800, inner))
		pi, err := ParsePacket(raw)
		if err != nil {
			t.Fatalf("ParsePacket: %v", err)
		}
		if !pi.Encapsulated {
			t.Fatal("GRE with routing fields not marked encapsulated")
		}
		if pi.EncapsulationJudged {
			t.Error("GRE with R set reported JUDGED: the routing fields are variable and the inner " +
				"header offset was guessed — the policy would judge bytes the destination never sees")
		}
	})

	t.Run("transparent_bridging_is_unjudged", func(t *testing.T) {
		raw := r102IPv4(t, layers.IPProtocolGRE, r102GRE(0, 0x6558, inner))
		pi, err := ParsePacket(raw)
		if err != nil {
			t.Fatalf("ParsePacket: %v", err)
		}
		if pi.EncapsulationJudged {
			t.Error("GRE TEB (protocol type 0x6558, an Ethernet frame) reported JUDGED")
		}
	})

	t.Run("truncated_gre_header_is_unjudged", func(t *testing.T) {
		raw := r102IPv4(t, layers.IPProtocolGRE, []byte{0x00, 0x00})
		pi, err := ParsePacket(raw)
		if err != nil {
			t.Fatalf("ParsePacket: %v", err)
		}
		if !pi.Encapsulated || pi.EncapsulationJudged {
			t.Errorf("truncated GRE: encapsulated=%v judged=%v, want true/false",
				pi.Encapsulated, pi.EncapsulationJudged)
		}
	})
}

// TestAttack_TruncatedInnerHeaderNotJudged: a carrier whose inner IP header is
// not on the wire must report unjudged, never fabricated ports.
func TestAttack_TruncatedInnerHeaderNotJudged(t *testing.T) {
	for _, proto := range []layers.IPProtocol{layers.IPProtocolIPv4, layers.IPProtocol(41)} {
		raw := r102IPv4(t, proto, make([]byte, 8))
		pi, err := ParsePacket(raw)
		if err != nil {
			t.Fatalf("ParsePacket: %v", err)
		}
		if !pi.Encapsulated {
			t.Errorf("proto %d: not marked encapsulated", proto)
		}
		if pi.EncapsulationJudged || pi.DstPort != 0 || pi.Protocol == "TCP" {
			t.Errorf("proto %d: truncated inner header reported judged=%v proto=%q dst_port=%d — "+
				"ports must never be fabricated from a short buffer",
				proto, pi.EncapsulationJudged, pi.Protocol, pi.DstPort)
		}
	}
}

// TestAttack_InnerTinyFragmentPropagatesIncomplete: an encapsulated tiny first
// fragment is as uninspectable as a bare one, so the incompleteness fact must
// survive encapsulation (RULE 11b then fails closed).
func TestAttack_InnerTinyFragmentPropagatesIncomplete(t *testing.T) {
	tiny := r102IPv4Frag(t, layers.IPProtocolTCP, 0, true, r102TCP(40000, 22, 0x02)[:8])
	raw := r102IPv4(t, layers.IPProtocolIPv4, tiny)
	pi, err := ParsePacket(raw)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	if !pi.Encapsulated {
		t.Fatal("not marked encapsulated")
	}
	if !pi.Fragment.L4Incomplete {
		t.Error("inner tiny fragment did not propagate fragment.l4_incomplete — the policy has " +
			"no way to fail closed on an inner L4 header that is not fully on the wire")
	}
}

// TestAttack_NestedEncapsulationCostBounded: nested carriers used to make the
// per-packet parse cost attacker-controlled (gopacket recurses through every
// nested IP header). The budget is expressed as a RATIO to the depth-1 parse so
// it is machine-independent; pre-fix depth 3000 measured ~580x.
func TestAttack_NestedEncapsulationCostBounded(t *testing.T) {
	build := func(depth int) []byte {
		var payload []byte = r102TCP(40000, 22, 0x02)
		for i := 0; i < depth; i++ {
			payload = r102IPv4(t, layers.IPProtocolIPv4, payload)
		}
		return payload
	}
	deep := build(3000)
	if len(deep) > 65535 {
		t.Fatalf("test packet too large: %d", len(deep))
	}
	shallow := build(1)

	perParse := func(raw []byte) time.Duration {
		const iters = 300
		start := time.Now()
		for i := 0; i < iters; i++ {
			if _, err := ParsePacket(raw); err != nil {
				t.Fatalf("ParsePacket: %v", err)
			}
		}
		return time.Since(start) / iters
	}
	base := perParse(shallow)
	deepCost := perParse(deep)
	t.Logf("parse depth1=%v depth3000=%v ratio=%.1fx", base, deepCost, float64(deepCost)/float64(base))
	if ratio := float64(deepCost) / float64(base); ratio > 20 {
		t.Errorf("3000-deep IPIP nest costs %.0fx a depth-1 parse (%v vs %v): the nesting budget "+
			"did not bound gopacket's recursive decode — a nested-header flood converts this into "+
			"an NFQUEUE outage", ratio, deepCost, base)
	}

	pi, err := ParsePacket(deep)
	if err != nil {
		t.Fatalf("ParsePacket(deep): %v", err)
	}
	if !pi.Encapsulated {
		t.Error("deep nest not marked encapsulated")
	}
	if pi.EncapsulationJudged {
		t.Error("deep nest reported JUDGED past the nesting budget — ports would come from bytes " +
			"beyond the level the parser claims to understand")
	}
}

// TestAttack_IPv6ChainBombBounded: an 8000-hop extension-header chain cost
// 4.29 ms per packet pre-fix (gopacket decodes every hop). Bounded as a ratio.
func TestAttack_IPv6ChainBombBounded(t *testing.T) {
	bomb := r102IPv6Chain(t, 8000)
	if len(bomb) > 65535 {
		t.Fatalf("test packet too large: %d", len(bomb))
	}
	benign := r102IPv6Chain(t, 1)

	perParse := func(raw []byte) time.Duration {
		const iters = 300
		start := time.Now()
		for i := 0; i < iters; i++ {
			if _, err := ParsePacket(raw); err != nil {
				t.Fatalf("ParsePacket: %v", err)
			}
		}
		return time.Since(start) / iters
	}
	base := perParse(benign)
	bombCost := perParse(bomb)
	t.Logf("parse 1hop=%v 8000hop=%v ratio=%.1fx", base, bombCost, float64(bombCost)/float64(base))
	if ratio := float64(bombCost) / float64(base); ratio > 20 {
		t.Errorf("8000-hop chain costs %.0fx a 1-hop parse (%v vs %v): attacker-controlled "+
			"per-packet cost on the NFQUEUE receive goroutine", ratio, bombCost, base)
	}

	pi, err := ParsePacket(bomb)
	if err != nil {
		t.Fatalf("ParsePacket(bomb): %v", err)
	}
	if !pi.ExtChainUnresolved {
		t.Error("8000-hop chain not reported unresolved — the policy cannot fail closed on it " +
			"(and its L4 fields are unavailable to every port rule)")
	}
	if len(pi.IPv6ExtHeaders) > 8 {
		t.Errorf("reported %d extension-header names, want <= 8 (the list is informational and "+
			"unbounded growth is pure allocation per packet)", len(pi.IPv6ExtHeaders))
	}
}

// TestAttack_ShortChainStillResolved: the hop budget must not break legitimate
// chains (HopByHop + Fragment + AH + TCP is the realistic maximum).
func TestAttack_ShortChainStillResolved(t *testing.T) {
	for _, n := range []int{1, 2, 4, 8} {
		pi, err := ParsePacket(r102IPv6Chain(t, n))
		if err != nil {
			t.Fatalf("n=%d: ParsePacket: %v", n, err)
		}
		if pi.ExtChainUnresolved {
			t.Errorf("n=%d: legitimate chain reported unresolved", n)
		}
		if pi.Protocol != "TCP" || pi.DstPort != 22 {
			t.Errorf("n=%d: resolved to %q/%d, want TCP/22", n, pi.Protocol, pi.DstPort)
		}
	}
}

// TestAttack_PlainPacketsKeepTheirSizeAndFields: decoding only the fixed header
// with gopacket must not change PacketSize or the ordinary fields.
func TestAttack_PlainPacketsKeepTheirSizeAndFields(t *testing.T) {
	raw := r102IPv4(t, layers.IPProtocolTCP, r102TCP(40000, 443, 0x02))
	pi, err := ParsePacket(raw)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	if pi.PacketSize != len(raw) {
		t.Errorf("PacketSize = %d, want %d", pi.PacketSize, len(raw))
	}
	if pi.SrcIP != "203.0.113.9" || pi.DstIP != "198.51.100.7" {
		t.Errorf("addresses = %s -> %s", pi.SrcIP, pi.DstIP)
	}
	if pi.Encapsulated || pi.EncapsulationJudged || pi.ExtChainUnresolved {
		t.Errorf("plain packet flagged as encapsulated=%v judged=%v unresolved=%v",
			pi.Encapsulated, pi.EncapsulationJudged, pi.ExtChainUnresolved)
	}
}
