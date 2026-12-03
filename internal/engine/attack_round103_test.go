package engine

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/gopacket/layers"

	"github.com/monch1962/l3-firewall/internal/audit"
	"github.com/monch1962/l3-firewall/internal/conntrack"
	"github.com/monch1962/l3-firewall/internal/geoip"
	"github.com/monch1962/l3-firewall/internal/opa"
	"github.com/monch1962/l3-firewall/internal/packet"
	"github.com/monch1962/l3-firewall/internal/ratelimit"
	"github.com/monch1962/l3-firewall/internal/threatintel"
)

// ── R103: the encapsulated INNER L3 identity ────────────────────────────────
//
// R102 taught the parser to judge the inner packet's L4 header, because the
// decapsulating host strips the carrier and delivers the inner segment. It
// stopped at L4: the inner SOURCE/DEST ADDRESSES were never reported, so every
// address-keyed control still judged the tunnel endpoints.
//
// That leaves the R102 class one field further out: the destination accepts a
// segment from the blocklisted inner address while the blocklist sees a clean
// outer sender, and connection tracking folds every host behind one tunnel into
// a single 5-tuple (outer src/dst + inner ports), so per-source limits and the
// TCP state machine judge one host's traffic using another host's flow.

// r103IPIP builds an IPv4-in-IPv4 carrier: raw inner datagram inside an outer
// IPv4 header whose source is the tunnel endpoint.
func r103IPIP(t *testing.T, inner []byte) []byte {
	t.Helper()
	return r102EncapIPv4(t, layers.IPProtocolIPv4, inner)
}

// r103InnerTCP builds an inner IPv4+TCP datagram with a chosen source address.
func r103InnerTCP(t *testing.T, src, dst string, srcPort, dstPort uint16, flagByte byte) []byte {
	t.Helper()
	segment := r102TCPHeader(srcPort, dstPort, flagByte)
	ip := r102EncapIPv4(t, layers.IPProtocolTCP, segment)
	copy(ip[12:16], net.ParseIP(src).To4())
	copy(ip[16:20], net.ParseIP(dst).To4())
	return ip
}

// TestAttack_EncapsulatedBlockedInnerSourceEvadesBlocklist is the core R103
// finding: a source the operator has blocklisted is delivered inside a carrier
// while the blocklist reports the sender clean, because it only ever sees the
// tunnel endpoint.
func TestAttack_EncapsulatedBlockedInnerSourceEvadesBlocklist(t *testing.T) {
	bl := threatintel.NewBlocklist()
	if !bl.Add("198.51.100.66") {
		t.Fatal("failed to seed blocklist")
	}

	eng := New(shippedPolicyEval(t), conntrack.NewTable(conntrack.DefaultConfig()),
		ratelimit.NewLimiter(0, 0),
		false /* failClosed — production default */, false, nil, nil, nil, bl, nil, "", nil)

	// Port 443 so the shipped policy would allow the payload if the source
	// check misses: the assertion can only pass for the blocklist reason.
	inner := r103InnerTCP(t, "198.51.100.66", "10.0.0.5", 40000, 443, 0x02)
	raw := r103IPIP(t, inner)

	res := r102Evaluate(t, eng, raw)
	if res.Allowed {
		t.Fatalf("blocklisted inner source 198.51.100.66 ALLOWED inside IPIP (reason %q) — "+
			"the decapsulating host delivers a segment from the blocked address while the "+
			"blocklist only sees the clean tunnel endpoint 203.0.113.9", res.Reason)
	}
	if want := "source IP in threat intelligence blocklist"; res.Reason != want {
		t.Errorf("reason = %q, want %q (blocked for the blocklist, not incidentally)",
			res.Reason, want)
	}
}

// TestAttack_EncapsulatedBenignInnerSourceAllowed is the false-block guard: a
// carrier whose inner source is NOT blocklisted must keep flowing, so the fix
// does not blackhole tunnels wholesale.
func TestAttack_EncapsulatedBenignInnerSourceAllowed(t *testing.T) {
	bl := threatintel.NewBlocklist()
	bl.Add("198.51.100.66")

	eng := New(shippedPolicyEval(t), conntrack.NewTable(conntrack.DefaultConfig()),
		ratelimit.NewLimiter(0, 0),
		false, false, nil, nil, nil, bl, nil, "", nil)

	inner := r103InnerTCP(t, "10.0.0.1", "10.0.0.5", 40000, 443, 0x02)
	res := r102Evaluate(t, eng, r103IPIP(t, inner))
	if !res.Allowed {
		t.Errorf("benign encapsulated traffic ALLOWED pre-R103 but BLOCKED now (reason %q) — "+
			"the inner-source check must not deny traffic whose effective source is clean",
			res.Reason)
	}
}

// TestAttack_TunnelFlowsShareOneConntrackEntry proves the state-plane half:
// two DIFFERENT inner hosts behind one tunnel, using the same ports, collapse
// into one conntrack entry because the key is built from the outer addresses.
// Their TCP state machine, per-source flow limit and new-connection rate are
// then one shared object.
func TestAttack_TunnelFlowsShareOneConntrackEntry(t *testing.T) {
	eng := newTestEngine(t)

	hostA := r103IPIP(t, r103InnerTCP(t, "10.0.0.1", "10.0.0.9", 40000, 443, 0x02))
	hostB := r103IPIP(t, r103InnerTCP(t, "10.0.0.3", "10.0.0.9", 40000, 443, 0x02))

	for _, raw := range [][]byte{hostA, hostB} {
		pi, err := packet.ParsePacket(raw)
		if err != nil {
			t.Fatalf("ParsePacket: %v", err)
		}
		eng.evaluatePacket(pi, len(raw))
	}

	if got := eng.ConntrackLen(); got != 2 {
		t.Errorf("conntrack entries = %d, want 2 — two distinct inner sources behind the "+
			"same tunnel endpoint must not share one flow (per-source flow limits and the "+
			"TCP state machine would judge one host's packets as another host's)", got)
	}
}

// TestAttack_InnerL3IdentityIsReported pins the parser contract the engine
// relies on: a judged inner packet reports the INNER addresses, while the
// carrier endpoints stay available for logging.
func TestAttack_InnerL3IdentityIsReported(t *testing.T) {
	raw := r103IPIP(t, r103InnerTCP(t, "198.51.100.66", "10.0.0.5", 40000, 443, 0x02))
	pi, err := packet.ParsePacket(raw)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	if pi.InnerSrcIP != "198.51.100.66" {
		t.Errorf("InnerSrcIP = %q, want %q", pi.InnerSrcIP, "198.51.100.66")
	}
	if pi.InnerDstIP != "10.0.0.5" {
		t.Errorf("InnerDstIP = %q, want %q", pi.InnerDstIP, "10.0.0.5")
	}
	if pi.SrcIP != "203.0.113.9" {
		t.Errorf("SrcIP = %q, want the carrier endpoint %q (outer must stay available "+
			"for logs/forensics)", pi.SrcIP, "203.0.113.9")
	}
}

// R103 geoIPPolicy blocks a source country explicitly so the assertion can
// distinguish "blocked for the country" from "blocked by another rule".
const r103GeoPolicy = `package l3_firewall
import rego.v1
default allow := true
deny_geo if { input.geo.src_country == "US" }
allow := false if { deny_geo }
reason := "blocked source country: US" if { deny_geo }
`

// TestAttack_EncapsulatedBlockedCountryEvadesGeoIP is the GeoIP half of the
// same class: the country lookup runs on the carrier endpoint, so a source in a
// blocked country arrives inside a tunnel from a permitted country.
func TestAttack_EncapsulatedBlockedCountryEvadesGeoIP(t *testing.T) {
	eval, err := opa.NewEmbedded(opa.EmbedConfig{Policy: r103GeoPolicy})
	if err != nil {
		t.Fatalf("NewEmbedded: %v", err)
	}
	// geoip.NewReader refuses a path containing "..", so resolve the committed
	// test database to an absolute, cleaned path first.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	reader, err := geoip.NewReader(filepath.Join(wd, "..", "geoip", "testdata", "country-test.mmdb"))
	if err != nil {
		t.Fatalf("geoip.NewReader: %v", err)
	}
	eng := New(eval, conntrack.NewTable(conntrack.DefaultConfig()),
		ratelimit.NewLimiter(0, 0), false, false, nil, nil, reader, nil, nil, "", nil)

	// Outer 1.1.1.1 → GB; inner 8.8.8.8 → US (the committed test DB).
	inner := r103InnerTCP(t, "8.8.8.8", "10.0.0.5", 40000, 443, 0x02)
	outer := r102EncapIPv4(t, layers.IPProtocolIPv4, inner)
	copy(outer[12:16], net.ParseIP("1.1.1.1").To4())

	res := r102Evaluate(t, eng, outer)
	if res.Allowed {
		t.Fatalf("source in blocked country US ALLOWED inside IPIP (reason %q) — the "+
			"GeoIP lookup judged the GB tunnel endpoint 1.1.1.1, not the delivered "+
			"inner source 8.8.8.8", res.Reason)
	}
	if want := "blocked source country: US"; res.Reason != want {
		t.Errorf("reason = %q, want %q", res.Reason, want)
	}
}

// TestAttack_AuditTrailNamesTheDeliveredInnerSource: the block record must not
// say "blocked 203.0.113.9" (the clean tunnel endpoint) when the host actually
// stopped was 198.51.100.66; the audit file is the forensic evidence, so both
// facts are recorded.
func TestAttack_AuditTrailNamesTheDeliveredInnerSource(t *testing.T) {
	dir := t.TempDir()
	al, err := audit.NewLogger(audit.Config{Path: filepath.Join(dir, "audit.log")})
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	defer al.Close()

	bl := threatintel.NewBlocklist()
	bl.Add("198.51.100.66")
	eng := New(shippedPolicyEval(t), conntrack.NewTable(conntrack.DefaultConfig()),
		ratelimit.NewLimiter(0, 0), false, false, al, nil, nil, bl, nil, "", nil)

	inner := r103InnerTCP(t, "198.51.100.66", "10.0.0.5", 40000, 443, 0x02)
	if res := r102Evaluate(t, eng, r103IPIP(t, inner)); res.Allowed {
		t.Fatalf("control: blocklisted inner source ALLOWED (reason %q)", res.Reason)
	}

	b, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatalf("reading audit log: %v", err)
	}
	line := string(b)
	if !strings.Contains(line, `"inner_src_ip":"198.51.100.66"`) {
		t.Errorf("audit record does not name the delivered inner source: %s", line)
	}
	if !strings.Contains(line, `"src_ip":"203.0.113.9"`) {
		t.Errorf("audit record dropped the carrier endpoint: %s", line)
	}
}

// TestAttack_TunnelHostsShareOneRateBucket: the per-IP rate limit keyed on the
// carrier endpoint means one abusive host inside a tunnel exhausts the budget
// for every other host behind it (a false-block DoS the sender chooses), and
// the limit itself is not per-source at all.
func TestAttack_TunnelHostsShareOneRateBucket(t *testing.T) {
	eval, err := opa.NewEmbedded(opa.EmbedConfig{Policy: testPolicy})
	if err != nil {
		t.Fatalf("NewEmbedded: %v", err)
	}
	eng := New(eval, conntrack.NewTable(conntrack.DefaultConfig()),
		ratelimit.NewLimiter(1 /* pps */, 0), false, false, nil, nil, nil, nil, nil, "", nil)

	flood := r103IPIP(t, r103InnerTCP(t, "10.0.0.1", "10.0.0.9", 40000, 443, 0x02))
	pi, err := packet.ParsePacket(flood)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	for i := 0; i < 50; i++ {
		eng.evaluatePacket(pi, len(flood))
	}

	// A different host behind the SAME tunnel endpoint sends its FIRST packet.
	// Its own rate is 1 pps; the abusive host's bucket must not answer for it.
	fresh := r103IPIP(t, r103InnerTCP(t, "10.0.0.3", "10.0.0.9", 40001, 443, 0x02))
	piB, err := packet.ParsePacket(fresh)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	if res := eng.evaluatePacket(piB, len(fresh)); !res.Allowed {
		t.Errorf("a quiet inner host's first packet was BLOCKED (reason %q) because the "+
			"per-IP rate bucket is keyed on the shared tunnel endpoint", res.Reason)
	}
}
