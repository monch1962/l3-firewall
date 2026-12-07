// Red-team security hardening Round 107 (audit plane) — the rotation RETRY rate.
//
// R91 closed the dead-trail half of a failed audit rotation: every failure past
// the close re-opens the live path (`recoverLocked`), so events keep landing.
// The retry-RATE half was never bounded. `Log` re-checks the size threshold on
// every event and increments `l.size` even when the rotation failed, so any
// failure that does NOT end in a successful `recoverLocked` — the R64
// directory-symlink refusal (which returns BEFORE the close), or a re-open that
// itself fails — leaves the logger above the threshold with nothing to reset it.
// From then on EVERY event re-enters `rotateLocked`: a full path-component walk
// (Lstat per component) plus fmt.Errorf allocation, per event, on the NFQUEUE
// receive goroutine where `Engine.logAudit` calls this function for every
// packet. That is exactly the R96.1 finding in capture (a REFUSED create turning
// a once-per-N path into a per-packet path: measured 29 µs/packet) — capture got
// the bounded retry; the audit plane did not.
package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// plantDirSymlinkSwap replaces dir with a symlink to the renamed original —
// the R64 trigger: an attacker with write access to the audit log's PARENT
// (the default /tmp/l3-firewall lives in world-writable /tmp) renames the log
// directory and plants a symlink at its path. The already-open descriptor
// stays valid, so events keep landing; every subsequent rotation is refused.
func plantDirSymlinkSwap(t *testing.T, dir string) {
	t.Helper()
	real := dir + ".real"
	if err := os.Rename(dir, real); err != nil {
		t.Fatalf("renaming audit dir aside: %v", err)
	}
	if err := os.Symlink(real, dir); err != nil {
		t.Fatalf("planting directory symlink: %v", err)
	}
}

// restoreDirSymlinkSwap undoes plantDirSymlinkSwap (the operator/attacker puts
// the real directory back), so a test can prove rotation recovers.
func restoreDirSymlinkSwap(t *testing.T, dir string) {
	t.Helper()
	if err := os.Remove(dir); err != nil { // the planted symlink
		t.Fatalf("removing planted symlink: %v", err)
	}
	if err := os.Rename(dir+".real", dir); err != nil {
		t.Fatalf("restoring audit dir: %v", err)
	}
}

// ── R107.1: a refused rotation must not be re-attempted on every event ──────
// Attacker swaps the audit directory for a symlink (the R64 model) after the
// logger is open. The trail keeps working (R64/R91), but the rotation path must
// be attempted at a bounded rate, not once per audited event: at the firewall's
// ~83k pps ceiling `logAudit` runs per packet, so a per-event retry is a
// per-packet syscall burst on the goroutine that must deliver verdicts.
func TestAttack_RefusedRotationRetriedOnEveryEvent(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "l3-firewall")
	logPath := filepath.Join(dir, "audit.log")
	l, err := NewLogger(Config{Path: logPath, MaxSizeMB: 1, MaxBackups: 2})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer l.Close()

	plantDirSymlinkSwap(t, dir)

	// Flood past the 1MB rotation threshold (the R64/R91 construction).
	ev := AuditEvent{Type: "packet_block", Reason: strings.Repeat("A", 1000)}
	var firstErr error
	for i := 0; i < 1200 && firstErr == nil; i++ {
		firstErr = l.Log(ev)
	}
	if firstErr == nil {
		t.Fatal("setup: no rotation failure was produced by the directory swap")
	}

	attemptsAtFailure := l.rotateAttempts
	const extra = 500
	for i := 0; i < extra; i++ {
		_ = l.Log(ev)
	}
	if got := l.rotateAttempts - attemptsAtFailure; got > 2 {
		t.Errorf("a refused rotation was re-attempted %d times for %d events in the same failed state, "+
			"want at most 2 (one attempt per retry window): Log runs per packet on the NFQUEUE "+
			"receive goroutine, so this is a per-packet path-component walk plus error allocation "+
			"for the life of the failure — the R96.1 refused-create class, never applied to audit",
			got, extra)
	}
	if l.rotateAttempts == 0 {
		t.Error("no rotation was attempted at all: the size threshold must still be enforced")
	}
}

// ── R107.2: the bounded retry must still self-heal ──────────────────────────
// A floor on attempts must not become a permanent backoff: once the directory
// is real again, the next attempt outside the window rotates normally, or the
// live file grows past MaxSizeMB forever and retention freezes.
func TestAttack_RefusedRotationRecoversWhenDirectoryIsRestored(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "l3-firewall")
	logPath := filepath.Join(dir, "audit.log")
	l, err := NewLogger(Config{Path: logPath, MaxSizeMB: 1, MaxBackups: 2})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer l.Close()
	// Shorten the window so the test does not sleep a production second.
	l.retryInterval = 5 * time.Millisecond

	plantDirSymlinkSwap(t, dir)
	ev := AuditEvent{Type: "packet_block", Reason: strings.Repeat("B", 1000)}
	var failed bool
	for i := 0; i < 1200 && !failed; i++ {
		failed = l.Log(ev) != nil
	}
	if !failed {
		t.Fatal("setup: rotation did not fail while the directory was a symlink")
	}

	restoreDirSymlinkSwap(t, dir)
	time.Sleep(10 * time.Millisecond) // past the retry window

	before := l.rotateAttempts
	if err := l.Log(ev); err != nil {
		t.Errorf("rotation did not recover after the directory was restored: %v "+
			"(a bounded retry must not freeze retention)", err)
	}
	if l.rotateAttempts == before {
		t.Error("no rotation attempt ran after the retry window elapsed — retention is permanently frozen")
	}
}

// ── R107.3: the failure must stay reported ─────────────────────────────────
// Bounding the retry rate must not silence it: the first refusal is a non-nil
// error, and the in-window signal is a CONSTANT text so a caller that dedupes
// by error text (Engine.logAudit) keeps exactly one actionable line per window.
func TestAttack_RefusedRotationIsStillReported(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "l3-firewall")
	logPath := filepath.Join(dir, "audit.log")
	l, err := NewLogger(Config{Path: logPath, MaxSizeMB: 1, MaxBackups: 2})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer l.Close()

	plantDirSymlinkSwap(t, dir)
	ev := AuditEvent{Type: "packet_block", Reason: strings.Repeat("C", 1000)}
	var firstErr error
	for i := 0; i < 1200 && firstErr == nil; i++ {
		firstErr = l.Log(ev)
	}
	if firstErr == nil {
		t.Fatal("the refused rotation was not reported to the caller at all")
	}
	var texts []string
	for i := 0; i < 10; i++ {
		if err := l.Log(ev); err != nil {
			texts = append(texts, err.Error())
		}
	}
	if len(texts) == 0 {
		t.Fatal("events inside the retry window reported no error at all: the failure became silent")
	}
	for i, s := range texts {
		if s != texts[0] {
			t.Errorf("in-window error text changed between calls (%d: %.60q vs %.60q): a caller that "+
				"dedupes by error text would log every event", i, s, texts[0])
		}
	}
}
