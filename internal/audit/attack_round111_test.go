// Red-team security hardening Round 111 — the audit log's size contract.
//
// `Log` decides when to rotate on `l.size`, and `l.size` was incremented by
// len(fmt.Sprintf("%+v\n", e)) — the Go struct printed with no field names —
// while the bytes that actually reach the file are the JSON encoding of the
// same event. The two are not the same length: JSON carries every field name
// (~110 bytes per record) and ESCAPES the values, so a control byte costs 6
// bytes (`\u0001`), a quote or backslash 2, and `<`, `>`, `&` 6 (encoding/json
// HTML-escapes by default).
//
// MaxSizeMB is therefore not the disk bound it documents. With ordinary
// traffic the file overshoots by ~2.5x; with an attacker-influenced reason the
// escaping multiplies the overshoot, and the reason is policy-supplied (R98:
// the policy channel accepts 10 MB of attacker-controlled Rego). The bound
// must be measured on the bytes the logger WROTE, not on a different rendering
// of the same value — the R96.2/R93 "measure the thing you actually store"
// rule.
package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// dirSizes returns the size of every file in dir.
func dirSizes(t *testing.T, dir string) map[string]int64 {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading %s: %v", dir, err)
	}
	out := make(map[string]int64, len(entries))
	for _, e := range entries {
		fi, err := e.Info()
		if err != nil {
			t.Fatalf("stat %s: %v", e.Name(), err)
		}
		out[e.Name()] = fi.Size()
	}
	return out
}

// ── R111.3: the rotation trigger must measure the bytes it writes ───────
// One megabyte is the smallest configurable bound. An event whose reason is
// 1 KiB of control bytes is ~1.1 KiB as `%+v` and ~6.2 KiB as JSON, so the
// pre-fix logger let the live file reach ~6 MB before rotating — six times the
// documented cap, on every generation, while the operator sized the volume from
// the flag's value.
func TestAttack_LogSizeBoundMeasuresBytesWritten(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	lg, err := NewLogger(Config{Path: path, MaxSizeMB: 1, MaxBackups: 2})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer lg.Close()

	// An attacker-influenced reason: the policy channel is 10 MB of Rego (R98),
	// and control bytes are the cheapest way to widen the %+v → JSON gap.
	ev := AuditEvent{
		Type:       "packet_block",
		TraceID:    "deadbeef",
		SrcIP:      "203.0.113.9",
		DstIP:      "198.51.100.5",
		Protocol:   "TCP",
		SrcPort:    40000,
		DstPort:    22,
		PacketSize: 60,
		Reason:     strings.Repeat("\x01", 1024),
	}
	encoded, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("measuring one encoded event: %v", err)
	}
	perEvent := int64(len(encoded)) + 1 // Encoder terminates each record with '\n'

	const events = 3000 // comfortably past the 1 MB bound at either size
	for i := 0; i < events; i++ {
		if err := lg.Log(ev); err != nil {
			t.Fatalf("Log(%d): %v", i, err)
		}
	}

	var biggest int64
	var biggestName string
	for name, size := range dirSizes(t, dir) {
		if size > biggest {
			biggest, biggestName = size, name
		}
	}
	// The contract: a file may exceed the cap only by the single record that
	// crossed it (records are indivisible).
	budget := int64(1<<20) + perEvent
	if biggest > budget {
		t.Errorf("largest audit file %q is %d bytes for a 1 MB (1048576 B) MaxSizeMB with %d-byte "+
			"records (budget %d): the rotation trigger measures the %%+v rendering, not the JSON it "+
			"writes, so the documented disk bound is overshot ~%dx",
			biggestName, biggest, perEvent, budget, biggest/budget)
	}
}

// ── R111.3b: the accounting still rotates, and the trail stays readable ─
// The fix must not disable rotation, drop records or corrupt the JSON-lines
// format a SIEM consumes.
func TestAttack_LogSizeBoundKeepsTheTrailReadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	lg, err := NewLogger(Config{Path: path, MaxSizeMB: 1, MaxBackups: 3})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer lg.Close()

	ev := AuditEvent{Type: "packet_block", SrcIP: "203.0.113.9", DstIP: "198.51.100.5", Reason: "blocked port 22 (TCP)"}
	const events = 20000 // ~2.5 MB of records: at least two rotations
	for i := 0; i < events; i++ {
		if err := lg.Log(ev); err != nil {
			t.Fatalf("Log(%d): %v", i, err)
		}
	}
	sizes := dirSizes(t, dir)
	if len(sizes) < 2 {
		t.Fatalf("only %d file(s) in the log directory after %d events: rotation did not run", len(sizes), events)
	}
	// Every backup line must still be one complete JSON object per line.
	for name := range sizes {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("reading %s: %v", name, err)
		}
		var decoded AuditEvent
		for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
			if err := json.Unmarshal([]byte(line), &decoded); err != nil {
				t.Fatalf("%s contains a record that is not one JSON object per line: %v (%q)", name, err, line)
			}
		}
	}
}
