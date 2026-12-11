// Red-team security hardening Round 111 — the engine's evidence plane.
//
// Two gaps in what an incident record actually contains, both on paths that
// run per packet on the NFQUEUE verdict goroutine:
//
//  1. The two UNINSPECTABLE branches (nil payload, parse error) drop the packet
//     fail-closed and stop there: no pcap capture, no audit event, no entry in
//     /admin/blocks. A malformed L3 packet is the cheapest thing an attacker
//     can send — it is the exact shape of every crafted-packet class this
//     project has hardened (R79/R80/R92/R102/R104) — and it leaves NO forensic
//     artifact, only a counter under a constant reason. The evidence plane
//     covers the traffic the attacker wants inspected, not the traffic he
//     chooses to make uninspectable.
//
//  2. --opa-audit-only hands the policy's reason to the log stream and the
//     audit trail UNBOUNDED. The enforcing sibling in the same function
//     truncates result.Reason (R3) before it is used, so the bound exists on
//     one branch and not the other — the R107/R109 sibling-propagation class.
//     The policy channel accepts 10 MB of attacker-controlled Rego (R98), so a
//     single oversized literal reason writes a multi-megabyte log line and a
//     multi-megabyte audit record for EVERY would-be block.
package engine

import (
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/florianl/go-nfqueue"
	"github.com/monch1962/l3-firewall/internal/audit"
	"github.com/monch1962/l3-firewall/internal/conntrack"
	"github.com/monch1962/l3-firewall/internal/opa"
	"github.com/monch1962/l3-firewall/internal/ratelimit"
)

// round111PcapWriter counts captured packets so a test can prove whether the
// evidence plane saw a packet at all.
type round111PcapWriter struct {
	mu     sync.Mutex
	blocks int
	bytes  int
}

func (w *round111PcapWriter) WriteBlock(raw []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.blocks++
	w.bytes += len(raw)
	return nil
}

func (w *round111PcapWriter) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.blocks
}

// round111Evaluator denies with a reason of attacker-chosen size, modelling a
// policy loaded from the etcd channel (10 MB of Rego is accepted, R98).
type round111Evaluator struct{ reason string }

func (e *round111Evaluator) Evaluate(*opa.Input) (*opa.Result, error) {
	return &opa.Result{Allowed: false, Reason: e.reason}, nil
}

// round111Engine builds an engine with a real audit logger so the test can read
// the trail the firewall actually wrote.
func round111Engine(t *testing.T, pw PcapWriter, ev opa.Evaluator, auditOnly bool, auditPath string) *Engine {
	t.Helper()
	al, err := audit.NewLogger(audit.Config{Path: auditPath})
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	t.Cleanup(func() { al.Close() })
	return New(ev, conntrack.NewTable(conntrack.DefaultConfig()),
		ratelimit.NewLimiter(0, 0),
		true, auditOnly, al, nil, nil, nil, pw, "", nil)
}

// readTrail returns the audit log's contents.
func readTrail(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading audit trail: %v", err)
	}
	return string(data)
}

// ── R111.1: a packet the parser cannot read must still be recorded ──────
// The attacker sends bytes chosen to make parsing fail (here: IP version 0).
// The packet is DROPPED (fail-closed, R40) — but a drop with no capture and no
// audit record is a block the operator can never investigate.
func TestAttack_UninspectablePacketLeavesEvidence(t *testing.T) {
	dir := t.TempDir()
	trail := filepath.Join(dir, "audit.log")
	pw := &round111PcapWriter{}
	eng := round111Engine(t, pw, nil, false, trail)

	garbage := []byte{0x00, 0x01, 0x02, 0x03} // version nibble 0 → unsupported
	id := uint32(1)
	if got := eng.packetHandler(nfqueue.Attribute{Payload: &garbage, PacketID: &id}); got != 1 {
		t.Fatalf("verdict = %d (want 1 = DROP): an unparseable packet must fail closed", got)
	}

	if pw.count() != 1 {
		t.Errorf("pcap captures = %d for an unparseable blocked packet (want 1): the packet the "+
			"attacker chose to make uninspectable is never captured", pw.count())
	}
	got := readTrail(t, trail)
	if !strings.Contains(got, "unparseable packet") {
		t.Errorf("audit trail does not record the unparseable block; got %q", got)
	}

	blocks := eng.RecentBlocks()
	if len(blocks) != 1 || !strings.Contains(blocks[0].Reason, "unparseable packet") {
		t.Errorf("/admin/blocks does not list the unparseable block (entries=%d): %+v", len(blocks), blocks)
	}
}

// ── R111.1b: a nil-payload drop is evidence too ────────────────────────
// Nothing to capture (there are no bytes), but the block itself happened and
// must appear in the audit trail and the admin view.
func TestAttack_NilPayloadBlockLeavesEvidence(t *testing.T) {
	dir := t.TempDir()
	trail := filepath.Join(dir, "audit.log")
	pw := &round111PcapWriter{}
	eng := round111Engine(t, pw, nil, false, trail)

	id := uint32(2)
	if got := eng.packetHandler(nfqueue.Attribute{PacketID: &id}); got != 1 {
		t.Fatalf("verdict = %d (want 1 = DROP)", got)
	}
	if pw.count() != 0 {
		t.Errorf("pcap captures = %d for a nil payload (want 0 — there are no bytes to capture)", pw.count())
	}
	got := readTrail(t, trail)
	if !strings.Contains(got, "nil payload") {
		t.Errorf("audit trail does not record the nil-payload block; got %q", got)
	}
	if blocks := eng.RecentBlocks(); len(blocks) != 1 {
		t.Errorf("/admin/blocks entries = %d (want 1)", len(blocks))
	}
}

// ── R111.2: the audit-only branch must bound a policy-supplied reason ──
// The enforcing branch truncates the reason before use (R3); this one did not,
// so a 1 MiB reason from the policy channel wrote a 1 MiB slog line AND a
// 1 MiB audit record for every would-be block — on the verdict goroutine, for
// the life of the incident.
func TestAttack_AuditOnlyReasonBounded(t *testing.T) {
	h := &attrHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(h))
	defer slog.SetDefault(prev)

	dir := t.TempDir()
	trail := filepath.Join(dir, "audit.log")
	reason := strings.Repeat("A", 1<<20) + "TAILMARKER"
	eng := round111Engine(t, nil, &round111Evaluator{reason: reason}, true, trail)

	raw := buildTestTCPPacket(net.ParseIP("10.0.0.1"), net.ParseIP("8.8.8.8"), 12345, 22, true, false, false, false)
	id := uint32(3)
	if got := eng.packetHandler(nfqueue.Attribute{Payload: &raw, PacketID: &id}); got != 0 {
		t.Fatalf("verdict = %d (want 0 = ACCEPT): audit-only mode lets the packet through", got)
	}

	trailText := readTrail(t, trail)
	if trailText == "" {
		t.Fatal("audit-only mode wrote no audit event")
	}
	for _, line := range strings.Split(strings.TrimRight(trailText, "\n"), "\n") {
		if len(line) > 8<<10 {
			t.Errorf("audit record is %d bytes for a %d-byte policy reason: the audit-only branch "+
				"hands the policy's reason to the trail unbounded (the enforcing sibling truncates it)",
				len(line), len(reason))
		}
	}
	lines := h.matching("[AUDIT] would block")
	if len(lines) == 0 {
		t.Fatal("audit-only mode logged no would-block line")
	}
	for _, l := range lines {
		if len(l) > 8<<10 {
			t.Errorf("would-block log line is %d bytes — the policy reason reached the log stream unbounded", len(l))
		}
		if strings.Contains(l, "TAILMARKER") {
			t.Error("the unbounded tail of the policy reason reached the log line")
		}
	}
}

// ── R111.2b: the enforcing sibling keeps its bound (regression) ────────
func TestAttack_EnforcingReasonStaysBounded(t *testing.T) {
	dir := t.TempDir()
	trail := filepath.Join(dir, "audit.log")
	eng := round111Engine(t, nil, &round111Evaluator{reason: strings.Repeat("B", 1<<20)}, false, trail)

	raw := buildTestTCPPacket(net.ParseIP("10.0.0.1"), net.ParseIP("8.8.8.8"), 12345, 22, true, false, false, false)
	id := uint32(4)
	if got := eng.packetHandler(nfqueue.Attribute{Payload: &raw, PacketID: &id}); got != 1 {
		t.Fatalf("verdict = %d (want 1 = DROP)", got)
	}
	for _, line := range strings.Split(strings.TrimRight(readTrail(t, trail), "\n"), "\n") {
		if len(line) > 8<<10 {
			t.Errorf("enforcing-path audit record is %d bytes (want a bounded reason)", len(line))
		}
	}
}
