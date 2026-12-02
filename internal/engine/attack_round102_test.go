package engine

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket/layers"

	"github.com/monch1962/l3-firewall/internal/packet"
)

// ── R102: the encapsulation plane at the ENGINE level ────────────────────────
//
// These assertions go through the REAL production path — packet.ParsePacket
// then Engine.evaluatePacket with the shipped deny-override policy — and assert
// the deny REASON, which distinguishes "blocked by the rule that matters" from
// "blocked by accident" (a rate rule would otherwise mask a dead port rule).
//
// Measured pre-fix on this host (normal packet spacing, so no flood rule fires):
//
//	plain  IPv4+TCP SYN -> 22            : allowed=false reason="blocked port 22 (TCP)"
//	IPIP   (proto 4)  carrying that SYN  : allowed=true  reason=""
//	6in4   (proto 41) carrying that SYN  : allowed=true  reason=""
//	GRE    (proto 47) carrying that SYN  : allowed=true  reason=""
//	v6-in-v6 (41)     carrying that SYN  : allowed=true  reason=""
//	ESP    (proto 50)                    : allowed=true  reason=""
//
// The packet-spacing rule matters (R96): a tight loop over the same source trips
// the shipped per-port/per-IP rate rules and every assertion would pass for the
// wrong reason. r102Spacing is applied before each evaluation.

const r102Spacing = 80 * time.Millisecond

func r102EncapIPv4(t *testing.T, proto layers.IPProtocol, payload []byte) []byte {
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

func r102EncapIPv6(t *testing.T, next layers.IPProtocol, payload []byte) []byte {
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

func r102TCPHeader(srcPort, dstPort uint16, flagByte byte) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h[0:2], srcPort)
	binary.BigEndian.PutUint16(h[2:4], dstPort)
	h[13] = flagByte
	return h
}

func r102GREHeader(flags, protoType uint16, inner []byte) []byte {
	h := make([]byte, 4)
	binary.BigEndian.PutUint16(h[0:2], flags)
	binary.BigEndian.PutUint16(h[2:4], protoType)
	return append(h, inner...)
}

func r102IPv6HopChain(t *testing.T, hops int) []byte {
	t.Helper()
	ext := make([]byte, hops*8)
	for i := 0; i < hops; i++ {
		if i == hops-1 {
			ext[i*8] = byte(layers.IPProtocolTCP)
		} else {
			ext[i*8] = byte(layers.IPProtocolIPv6HopByHop)
		}
		ext[i*8+1] = 0
	}
	return r102EncapIPv6(t, layers.IPProtocolIPv6HopByHop, append(ext, r102TCPHeader(40000, 22, 0x02)...))
}

// r102Evaluate parses raw and evaluates it with spacing so the shipped rate
// rules cannot answer for the rule under test.
func r102Evaluate(t *testing.T, eng *Engine, raw []byte) *struct {
	Allowed bool
	Reason  string
} {
	t.Helper()
	time.Sleep(r102Spacing)
	pi, err := packet.ParsePacket(raw)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	res := eng.evaluatePacket(pi, len(raw))
	return &struct {
		Allowed bool
		Reason  string
	}{res.Allowed, res.Reason}
}

// TestAttack_EncapsulatedSynBypassesBlockedPort is the core R102 finding: the
// SAME TCP SYN to blocked port 22 is blocked bare and was ALLOWED behind one
// carrier header, while the destination decapsulates and delivers the segment.
func TestAttack_EncapsulatedSynBypassesBlockedPort(t *testing.T) {
	segment := r102TCPHeader(40000, 22, 0x02)
	inner4 := r102EncapIPv4(t, layers.IPProtocolTCP, segment)
	inner6 := r102EncapIPv6(t, layers.IPProtocolTCP, segment)

	// Control: bare SYN, blocked by the PORT rule.
	eng := newPolicyEngine(t)
	control := r102Evaluate(t, eng, r102EncapIPv4(t, layers.IPProtocolTCP, segment))
	if control.Allowed {
		t.Fatalf("control: bare TCP SYN -> 22 ALLOWED (reason %q)", control.Reason)
	}
	if control.Reason != "blocked port 22 (TCP)" {
		t.Fatalf("control reason = %q, want %q", control.Reason, "blocked port 22 (TCP)")
	}

	cases := map[string][]byte{
		"ipip":     r102EncapIPv4(t, layers.IPProtocolIPv4, inner4),
		"6in4":     r102EncapIPv4(t, layers.IPProtocol(41), inner6),
		"gre":      r102EncapIPv4(t, layers.IPProtocolGRE, r102GREHeader(0, 0x0800, inner4)),
		"v6_in_v6": r102EncapIPv6(t, layers.IPProtocol(41), inner6),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			eng := newPolicyEngine(t)
			res := r102Evaluate(t, eng, raw)
			if res.Allowed {
				t.Fatalf("%s: TCP SYN -> blocked port 22 ALLOWED inside a carrier (reason %q) — "+
					"the decapsulating host delivers the segment and every L4-keyed deny rule "+
					"was inert for the outer packet", name, res.Reason)
			}
			if res.Reason != "blocked port 22 (TCP)" {
				t.Errorf("%s: reason = %q, want %q (blocked for the PORT, not incidentally)",
					name, res.Reason, "blocked port 22 (TCP)")
			}
		})
	}
}

// TestAttack_EncapsulatedEchoRequestBlocked proves the ICMP type rule sees the
// INNER packet too: blocked_icmp_types = {8} is enabled by default.
func TestAttack_EncapsulatedEchoRequestBlocked(t *testing.T) {
	echo := []byte{8, 0, 0, 0}
	inner := r102EncapIPv4(t, layers.IPProtocolICMPv4, echo)
	eng := newPolicyEngine(t)
	res := r102Evaluate(t, eng, r102EncapIPv4(t, layers.IPProtocolIPv4, inner))
	if res.Allowed {
		t.Fatalf("ICMP echo request inside IPIP ALLOWED (reason %q) — blocked_icmp_types = {8} "+
			"can never fire for an encapsulated packet pre-R102", res.Reason)
	}
	if res.Reason != "blocked ICMP type=8 code=0" {
		t.Errorf("reason = %q, want %q", res.Reason, "blocked ICMP type=8 code=0")
	}
}

// TestAttack_OpaqueEncapsulationDeniedFailClosed: what the parser cannot judge
// — encrypted ESP, frame-carrying EtherIP/L2TP — must be denied by default,
// because no L4 rule can see it (RULE 11c).
func TestAttack_OpaqueEncapsulationDeniedFailClosed(t *testing.T) {
	cases := map[string][]byte{
		"esp":     r102EncapIPv4(t, layers.IPProtocolESP, make([]byte, 32)),
		"etherip": r102EncapIPv4(t, layers.IPProtocol(97), make([]byte, 32)),
		"l2tp":    r102EncapIPv4(t, layers.IPProtocol(115), make([]byte, 32)),
		"ipcomp":  r102EncapIPv4(t, layers.IPProtocol(108), make([]byte, 32)),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			eng := newPolicyEngine(t)
			res := r102Evaluate(t, eng, raw)
			if res.Allowed {
				t.Fatalf("%s: opaque carrier ALLOWED (reason %q) — its payload is invisible to "+
					"every L4 rule and passes by default", name, res.Reason)
			}
			want := map[string]string{
				"esp":     "uninspectable encapsulation: ESP (inner L4 not judged)",
				"etherip": "uninspectable encapsulation: EtherIP (inner L4 not judged)",
				"l2tp":    "uninspectable encapsulation: L2TP (inner L4 not judged)",
				"ipcomp":  "uninspectable encapsulation: IPComp (inner L4 not judged)",
			}[name]
			if res.Reason != want {
				t.Errorf("%s: reason = %q, want %q", name, res.Reason, want)
			}
		})
	}
}

// TestAttack_EncapsulatedBenignTrafficAllowed is the false-block guard: a tunnel
// carrying traffic to a permitted port must keep flowing through the shipped
// default policy, and a GRE tunnel to a permitted port must not trip RULE 11c
// (the inner packet WAS judged).
func TestAttack_EncapsulatedBenignTrafficAllowed(t *testing.T) {
	inner := r102EncapIPv4(t, layers.IPProtocolTCP, r102TCPHeader(40000, 443, 0x02))
	cases := map[string][]byte{
		"ipip": r102EncapIPv4(t, layers.IPProtocolIPv4, inner),
		"gre":  r102EncapIPv4(t, layers.IPProtocolGRE, r102GREHeader(0, 0x0800, inner)),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			eng := newPolicyEngine(t)
			res := r102Evaluate(t, eng, raw)
			if !res.Allowed {
				t.Errorf("%s: benign encapsulated traffic to port 443 BLOCKED (reason %q) — "+
					"the deny-override contract must hold for legitimate tunnels", name, res.Reason)
			}
		})
	}
}

// TestAttack_IPv6ChainBombDenied: a next-header chain past the walk budget
// resolves to no L4 header, so the packet is denied fail-closed (RULE 11d) —
// and, since the parse is bounded, the flood cannot convert into an outage.
func TestAttack_IPv6ChainBombDenied(t *testing.T) {
	bomb := r102IPv6HopChain(t, 8000)
	eng := newPolicyEngine(t)
	res := r102Evaluate(t, eng, bomb)
	if res.Allowed {
		t.Fatalf("8000-hop extension-header chain ALLOWED (reason %q): no L4 rule can judge it", res.Reason)
	}
	if want := "unresolved IPv6 extension-header chain: exceeds the hop budget, no L4 header judged"; res.Reason != want {
		t.Errorf("reason = %q, want %q", res.Reason, want)
	}

	// Per-packet cost must stay in the same order as a normal packet: the
	// pre-fix path paid 4.29 ms/parse at this chain length.
	time.Sleep(r102Spacing)
	pi, err := packet.ParsePacket(bomb)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	start := time.Now()
	for i := 0; i < 200; i++ {
		_, _ = packet.ParsePacket(bomb)
	}
	perParse := time.Since(start) / 200
	t.Logf("8000-hop parse cost after fix: %v per packet", perParse)
	if perParse > 200*time.Microsecond {
		t.Errorf("8000-hop chain still costs %v per parse: the walk/hop budget did not bound "+
			"the attacker-controlled cost", perParse)
	}
	_ = pi
}

// TestAttack_InnerTinyFragmentDenied: an encapsulated tiny first fragment is as
// uninspectable as a bare one — the incompleteness fact propagates through the
// carrier and RULE 11b fails closed.
func TestAttack_InnerTinyFragmentDenied(t *testing.T) {
	tiny := make([]byte, 20)
	tiny[0] = 0x45
	binary.BigEndian.PutUint16(tiny[2:4], uint16(20+8))
	binary.BigEndian.PutUint16(tiny[6:8], 0x2000) // MF, offset 0
	tiny[8] = 64
	tiny[9] = byte(layers.IPProtocolTCP)
	copy(tiny[12:16], net.ParseIP("10.1.2.3").To4())
	copy(tiny[16:20], net.ParseIP("10.9.8.7").To4())
	tiny = append(tiny, r102TCPHeader(40000, 22, 0x02)[:8]...)

	eng := newPolicyEngine(t)
	res := r102Evaluate(t, eng, r102EncapIPv4(t, layers.IPProtocolIPv4, tiny))
	if res.Allowed {
		t.Fatalf("encapsulated RFC 1858 tiny fragment ALLOWED (reason %q)", res.Reason)
	}
	if want := "uninspectable fragment: incomplete L4 header (RFC 1858 tiny fragment)"; res.Reason != want {
		t.Errorf("reason = %q, want %q", res.Reason, want)
	}
}
