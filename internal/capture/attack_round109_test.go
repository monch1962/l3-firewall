// Red-team security hardening Round 109 — capture retention ordering:
// a name the firewall never created must not displace forensic evidence.
//
// cleanupLocked's mechanism 2 (the bounded directory scan) removes
// len(matches)-MaxFiles files from the FRONT of the sorted match set. R96.2
// made that sort numeric so the OLDEST own capture is removed, but its
// comparator put every name that is NOT a rotation name (rotationIndex ok ==
// false) LAST:
//
//	case oki != okj:
//		return oki // ours first
//
// "ours first" means ours are removed first — so a planted
// blocked_<anything>.pcap is counted toward the retention window (it matches
// the cleanup prefix/suffix filter) and outlives every real capture. Measured
// pre-fix in this file's first test: three planted names deleted the entire
// own-capture window except the file the rotation had just opened.
//
// The audit logger's sibling implementation (audit.sortOldestFirst, R106)
// made the opposite — and correct — choice for exactly this reason: "names
// that are NOT this firewall's own rotation shape come FIRST (removed before
// any real backup, so a planted name in the attacker-writable log directory
// cannot consume a retention slot and push evidence out of the window)".
// The pcap directory is the same attacker-writable store (the R42/R45/R55
// threat model), so this round propagates that policy to the capture key
// space, and additionally treats a rotation index the current run has NOT
// reached (index > curFileN, or the never-created index 0) as not-ours: a
// planted blocked_99999.pcap is otherwise indistinguishable from the newest
// capture and survives forever.
package capture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// plantCaptureNames writes files with the given base names into dir.
func plantCaptureNames(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("planted"), 0o644); err != nil {
			t.Fatalf("planting %s: %v", name, err)
		}
	}
}

// countOwnCaptures returns the number of blocked_*.pcap files in dir.
func countOwnCaptures(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "blocked_") && strings.HasSuffix(e.Name(), ".pcap") {
			n++
		}
	}
	return n
}

// ── R109.1: a planted name must be removed BEFORE any real capture ──────
// RED (pre-fix): the planted names sort last, so the removal loop deletes the
// firewall's own oldest captures and keeps the planted files — the attacker's
// names displace the evidence of the very incident being captured.
func TestAttack_PlantedCaptureNameCannotDisplaceEvidence(t *testing.T) {
	dir := t.TempDir()
	w, err := NewWriter(Config{Dir: dir, MaxFiles: 3, MaxPackets: 1})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	defer w.Close()

	// Three real captures (each WriteBlock rotates: MaxPackets=1).
	for i := 0; i < 3; i++ {
		if err := w.WriteBlock([]byte("packet-bytes")); err != nil {
			t.Fatalf("WriteBlock %d: %v", i, err)
		}
	}
	// Attacker with write access to --pcap-dir plants names that match the
	// cleanup filter but are not rotation names (no numeric index). They are
	// counted toward the MaxFiles window by cleanupLocked's `matches` slice.
	planted := []string{"blocked_alpha.pcap", "blocked_beta.pcap", "blocked_gamma.pcap"}
	plantCaptureNames(t, dir, planted...)

	// The next rotation runs cleanup with 3 own + 3 planted = 6 matches,
	// MaxFiles=3, so three files are removed.
	if err := w.WriteBlock([]byte("packet-bytes")); err != nil {
		t.Fatalf("rotating WriteBlock: %v", err)
	}

	// The three own captures that were inside the window must still exist.
	for _, idx := range []int{2, 3, 4} {
		name := rotationName(idx)
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("R109 RED: own capture %s was deleted while planted names were kept — "+
				"retention removes from the front of the sorted match set and the pre-fix comparator "+
				"put non-rotation names LAST, so a planted name outlives every real capture "+
				"(the audit logger's sortOldestFirst has the opposite, correct policy)", name)
		}
	}
	// And the planted names must be the ones removed.
	for _, name := range planted {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Errorf("planted name %s survived cleanup while own captures were removed: "+
				"the retention order is attacker-gameable", name)
		}
	}
	if n := countOwnCaptures(t, dir); n > w.cfg.MaxFiles {
		t.Errorf("retention kept %d files, want at most %d", n, w.cfg.MaxFiles)
	}
}

// ── R109.2: a rotation-shaped name above the current run's index ────────
// A planted blocked_99999.pcap parses as a rotation index, so a comparator
// that only checks "parses" keeps it as the NEWEST file forever: with enough
// such names the own window can never retain anything. This run creates
// indices sequentially from 1, so any index above curFileN was not created by
// this run and must not consume a retention slot ahead of real evidence.
func TestAttack_PlantedFutureIndexCannotDisplaceEvidence(t *testing.T) {
	dir := t.TempDir()
	w, err := NewWriter(Config{Dir: dir, MaxFiles: 3, MaxPackets: 1})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	defer w.Close()

	for i := 0; i < 3; i++ {
		if err := w.WriteBlock([]byte("packet-bytes")); err != nil {
			t.Fatalf("WriteBlock %d: %v", i, err)
		}
	}
	// High indices — well above this run's window (1..3), which is what a
	// prior-run file would look like too; either way it is not evidence of
	// the current incident and must be pruned before own captures.
	planted := []string{rotationName(99997), rotationName(99998), rotationName(99999)}
	plantCaptureNames(t, dir, planted...)

	if err := w.WriteBlock([]byte("packet-bytes")); err != nil {
		t.Fatalf("rotating WriteBlock: %v", err)
	}

	for _, idx := range []int{2, 3, 4} {
		name := rotationName(idx)
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("R109 RED: own capture %s was deleted while a planted FUTURE index survived — "+
				"a name the current run never created must not outrank real evidence", name)
		}
	}
	for _, name := range planted {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Errorf("planted future index %s survived cleanup while own captures were removed", name)
		}
	}
	if n := countOwnCaptures(t, dir); n > w.cfg.MaxFiles {
		t.Errorf("retention kept %d files, want at most %d", n, w.cfg.MaxFiles)
	}
}

// ── R109.3: regression — the own window still rotates by numeric index ──
// The fix must not change the documented behaviour for a directory the
// firewall owns: with only own files present, the oldest index is the one
// removed and the newest MaxFiles survive (R69/R96 contract).
func TestAttack_OwnRetentionStillRemovesOldestByIndex(t *testing.T) {
	dir := t.TempDir()
	w, err := NewWriter(Config{Dir: dir, MaxFiles: 2, MaxPackets: 1})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	defer w.Close()

	for i := 0; i < 6; i++ {
		if err := w.WriteBlock([]byte("packet-bytes")); err != nil {
			t.Fatalf("WriteBlock %d: %v", i, err)
		}
		if _, err := os.Stat(filepath.Join(dir, rotationName(i+1))); err != nil {
			t.Errorf("current rotation file %s missing after its own rotation's cleanup: %v",
				rotationName(i+1), err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, rotationName(4))); err == nil {
		t.Errorf("stale capture %s survived retention (MaxFiles=2, newest are 5 and 6)", rotationName(4))
	}
	if n := countOwnCaptures(t, dir); n != 2 {
		t.Errorf("retention kept %d own captures, want exactly %d", n, w.cfg.MaxFiles)
	}
}
