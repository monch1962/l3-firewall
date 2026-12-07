// Red-team security hardening Round 107 (engine integration point) — the audit
// write failure is logged once per PACKET.
//
// R96.3 established the rule for the evidence plane: a persistent pcap write
// failure must not produce one log line per BLOCKED packet (a full structured
// line per packet on the receive goroutine is ~83k lines/s at the throughput
// ceiling, and it buries the one actionable warning). It fixed exactly one
// caller — `packetHandler`'s pcap branch — and left the audit branch next to it
// untouched: `logAudit` is called for EVERY packet (allow and block) and logs
// `audit log write failed` unconditionally. Any persistent audit failure (a
// refused rotation, a replaced log directory, a full disk, a closed descriptor)
// is therefore a per-PACKET log flood — a strictly wider reach than the pcap
// case R96 fixed.
package engine

import (
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/florianl/go-nfqueue"
	"github.com/monch1962/l3-firewall/internal/audit"
	"github.com/monch1962/l3-firewall/internal/conntrack"
	"github.com/monch1962/l3-firewall/internal/ratelimit"
)

// ── R107.4: a persistent audit write failure must not log per packet ────────
func TestAttack_AuditFailureLogsOnEveryPacket(t *testing.T) {
	h := &recordHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(h))
	defer slog.SetDefault(prev)

	parent := t.TempDir()
	dir := filepath.Join(parent, "logs")
	logPath := filepath.Join(dir, "audit.log")
	al, err := audit.NewLogger(audit.Config{Path: logPath, MaxSizeMB: 1, MaxBackups: 2})
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	defer al.Close()

	// The standing R42/R64 model: write access to the log directory's parent
	// (/tmp/l3-firewall's parent is world-writable /tmp). Renaming the dir and
	// planting a symlink at its path refuses every later rotation while the
	// already-open descriptor keeps accepting events.
	real := dir + ".real"
	if err := os.Rename(dir, real); err != nil {
		t.Fatalf("renaming audit dir aside: %v", err)
	}
	if err := os.Symlink(real, dir); err != nil {
		t.Fatalf("planting directory symlink: %v", err)
	}

	eng := New(nil, conntrack.NewTable(conntrack.DefaultConfig()),
		ratelimit.NewLimiter(0, 0),
		false /*failClosed*/, false, al, nil, nil, nil, nil, "", nil)

	raw := buildTestTCPPacket(net.ParseIP("10.0.0.1"), net.ParseIP("8.8.8.8"), 12345, 443,
		true, false, false, false)
	id := uint32(1)
	attr := nfqueue.Attribute{Payload: &raw, PacketID: &id}

	// Each allowed packet writes one audit event (~200 bytes), so ~5200
	// packets cross the 1MB rotation threshold; the rest of the loop runs in
	// the refused-rotation state.
	const n = 9000
	for i := 0; i < n; i++ {
		if got := eng.packetHandler(attr); got != 0 {
			t.Fatalf("setup: packet %d was dropped, want the allow path so logAudit runs", i)
		}
	}

	if got := h.count("audit log write failed"); got == 0 {
		t.Fatal("the audit write failure was never reported: a silent discard is the R10 regression")
	} else if got > 2 {
		t.Errorf("one persistent audit failure produced %d \"audit log write failed\" lines for %d "+
			"packets, want at most 2: logAudit runs for EVERY packet on the NFQUEUE receive goroutine, "+
			"so this is a per-packet log flood (the R96.3 pcap class, whose sibling branch was fixed "+
			"and this one was not)", got, n)
	}
}
