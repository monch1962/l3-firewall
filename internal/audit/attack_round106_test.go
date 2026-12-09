// Red-team security hardening Round 106 — audit retention inverts at the
// same-second uniquifier (.10 sorts before .2)
package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// ── R106.4: retention must keep the NEWEST backups when rotation names share
// a timestamp ────────────────────────────────────────────────────────────
//
// A rotation's backup name is `audit.log.<UTC yyyymmddThhmmssZ>` — ONE-SECOND
// resolution — so every further rotation inside the same second appends a
// uniquifier: .1, .2, ... .10 (R91's anti-pre-plant uniquifier). cleanupLocked
// then sorts the matches with sort.Strings and removes from the front, and
// lexicographically ".10" < ".2": past nine same-second rotations the removal
// loop deletes the NEWEST backups and keeps OLDER ones — retention inverted on
// the sort key, the exact R96.2 harm (capture's `%05d` names, numerically
// ordered only to 99999) sitting unnoticed in the audit plane.
//
// The trigger is attacker-paced and configurable, not exotic: MaxSizeMB is an
// operator flag with a minimum of 1, and a blocked-packet flood writes one
// audit line per packet (~180 bytes), so 1MB rotations complete in well under
// a second — >10 of them per second under a flood. That is precisely when the
// audit trail matters.
//
// The test drives cleanupLocked directly with a synthetic name set because the
// backup name is generated from time.Now() inside nextRotatedPath and cannot be
// injected; cleanupLocked is the function rotateLocked runs immediately after
// creating the new backup, so this exercises the production retention code on a
// deterministic directory.
func TestAttack_CleanupSameSecondUniquifiersKeepNewest(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")

	l, err := NewLogger(Config{Path: logPath, MaxBackups: 3})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer l.Close()

	// Eleven backups from ONE second: the base name plus .1 .. .10, exactly
	// what eleven rotations inside a second produce.
	const ts = "20261207T090000Z"
	names := []string{"audit.log." + ts}
	for i := 1; i <= 10; i++ {
		names = append(names, fmt.Sprintf("audit.log.%s.%d", ts, i))
	}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("backup"), 0o600); err != nil {
			t.Fatalf("planting %s: %v", name, err)
		}
	}

	l.cleanupLocked()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var kept []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "audit.log.") {
			kept = append(kept, e.Name())
		}
	}
	sort.Strings(kept)

	// MaxBackups=3, 11 matches: the three NEWEST chronologically must survive
	// — .10, .9 and .8. (Ordering key is (timestamp, uniquifier), so within one
	// second the numeric suffix decides.)
	want := []string{
		"audit.log." + ts + ".10",
		"audit.log." + ts + ".8",
		"audit.log." + ts + ".9",
	}
	sort.Strings(want)

	if len(kept) != len(want) {
		t.Fatalf("retention kept %d backups, want %d: %v", len(kept), len(want), kept)
	}
	for i := range want {
		if kept[i] != want[i] {
			t.Fatalf("retention kept %v, want the three NEWEST %v — the removal loop sorted the names as strings, so \".10\" sorted before \".2\" and the newest backups were deleted (retention inverted)", kept, want)
		}
	}
}

// ── R106.5: the cross-second ordering R72 established must not regress ──
// Different seconds are the ordinary case; the fix must keep deleting the
// OLDEST regardless of how many entries a rotation produced in each second.
func TestAttack_CleanupMixedSecondOrderingKeepsNewest(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")

	l, err := NewLogger(Config{Path: logPath, MaxBackups: 2})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer l.Close()

	// Three seconds, two rotations each (base + .1).
	planted := []string{
		"audit.log.20260101T000000Z",
		"audit.log.20260101T000000Z.1",
		"audit.log.20260102T000000Z",
		"audit.log.20260102T000000Z.1",
		"audit.log.20260103T000000Z",
		"audit.log.20260103T000000Z.1",
	}
	for _, name := range planted {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("backup"), 0o600); err != nil {
			t.Fatalf("planting %s: %v", name, err)
		}
	}

	l.cleanupLocked()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var kept []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "audit.log.") {
			kept = append(kept, e.Name())
		}
	}
	sort.Strings(kept)

	want := []string{
		"audit.log.20260103T000000Z",
		"audit.log.20260103T000000Z.1",
	}
	sort.Strings(want)
	if len(kept) != len(want) {
		t.Fatalf("retention kept %d backups, want %d: %v", len(kept), len(want), kept)
	}
	for i := range want {
		if kept[i] != want[i] {
			t.Fatalf("retention kept %v, want the two newest %v", kept, want)
		}
	}
}

// ── R106.6: a foreign file in the log directory must never cause a real
// backup to be lost ──────────────────────────────────────────────────────
// The directory is attacker-writable (the default /tmp/l3-firewall), so the
// ordering key must not be gameable by planting a name. This pins the
// invariant sortOldestFirst implements: a name that is not the firewall's own
// rotation shape is removed FIRST (it is not evidence), so the newest real
// backups survive whatever else is in the directory. (R109 corrected this
// comment — it previously said "sorts LAST, after every real one", the
// opposite of both the code and its own expectation below: with a foreign
// name sorted last, "20260102" would be deleted and the foreign name kept.)
func TestAttack_CleanupForeignNameCannotDisplaceBackup(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")

	l, err := NewLogger(Config{Path: logPath, MaxBackups: 2})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer l.Close()

	planted := []string{
		// Sorts first lexicographically ("0" < "2"), so a string sort deletes
		// this instead of a real — and then a real backup is removed next.
		"audit.log.00000000T000000Z",
		"audit.log.20260101T000000Z",
		"audit.log.20260102T000000Z",
		"audit.log.20260103T000000Z",
	}
	for _, name := range planted {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("backup"), 0o600); err != nil {
			t.Fatalf("planting %s: %v", name, err)
		}
	}

	l.cleanupLocked()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	kept := map[string]bool{}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "audit.log.") {
			kept[e.Name()] = true
		}
	}
	for _, want := range []string{"audit.log.20260102T000000Z", "audit.log.20260103T000000Z"} {
		if !kept[want] {
			t.Errorf("real backup %s was deleted while a foreign name was kept: surviving=%v — the retention order is attacker-gameable", want, kept)
		}
	}
}
