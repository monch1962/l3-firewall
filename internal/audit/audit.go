// Package audit provides structured JSON audit logging with automatic file rotation.
//
// Use cases:
//   - SIEM integration via newline-delimited JSON
//   - Compliance audit trail for firewall events
//   - Forensic analysis of blocked/allowed traffic
package audit

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/monch1962/l3-firewall/internal/securepath"
)

// Default values for the audit logger configuration.
const (
	DefaultMaxSizeMB  = 100  // 100MB per file
	DefaultMaxBackups = 5    // keep 5 rotated files
	DefaultDirMode    = 0755 // directory permissions
)

// openAuditFile opens the audit log file with the R15 hardened pattern:
// O_NONBLOCK prevents blocking on FIFO/named pipes (startup DoS via an
// attacker-influenced --audit-log path), and the file type is checked via
// f.Stat() on the already-opened fd — no TOCTOU between a Stat and an Open.
// On Linux O_NONBLOCK has no effect on regular file writes, so normal
// append logging is unaffected.
//
// O_NOFOLLOW (R43) rejects a symlink planted at the log path: without it,
// O_CREATE|O_WRONLY|O_APPEND follows the link, and f.Stat() on the opened
// fd reports the TARGET's mode (regular), passing the R38 regular-file
// check — turning every audit append into an arbitrary-file write as the
// firewall's UID (R42 class: persist .tmp and capture rotation were fixed,
// audit was missed). Default path /tmp/l3-firewall/audit.log is
// attacker-writable.
func openAuditFile(path string) (*os.File, error) {
	// R90: mode is 0600 forced on the opened descriptor via
	// securepath.OpenOwnerOnly, not 0644 via a raw OpenFile. The audit trail
	// records src_ip/dst_ip/ports/reason for every block, the default path
	// (/tmp/l3-firewall/audit.log) sits under world-traversable /tmp, and
	// world-read needs no write access — so none of the symlink/FIFO
	// hardening below protects the contents. R89 centralised this class in
	// securepath for persist's state file and capture's pcap; audit is the
	// third store of the same evidence and was missed.
	//
	// O_APPEND (never O_TRUNC): the audit log is append-only evidence, so
	// the helper takes the access flags rather than imposing create-or-
	// truncate. It also adds O_NOFOLLOW (R43) and O_NONBLOCK (R15).
	f, err := securepath.OpenOwnerOnly(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("audit log path is not a regular file: %s", path)
	}
	return f, nil
}

// AuditEvent represents a single structured audit log entry.
type AuditEvent struct {
	Timestamp  time.Time `json:"timestamp"`
	Type       string    `json:"type"`                  // "packet_allow", "packet_block", "rate_limit", etc.
	TraceID    string    `json:"trace_id,omitempty"`    // correlation ID
	SrcIP      string    `json:"src_ip,omitempty"`      // source IP address
	DstIP      string    `json:"dst_ip,omitempty"`      // destination IP address
	Protocol   string    `json:"protocol,omitempty"`    // IP protocol
	SrcPort    uint16    `json:"src_port,omitempty"`    // source port
	DstPort    uint16    `json:"dst_port,omitempty"`    // destination port
	PacketSize int       `json:"packet_size,omitempty"` // packet size in bytes
	Reason     string    `json:"reason,omitempty"`      // why the action was taken
	// InnerSrcIP is the delivered source when an encapsulation carrier was
	// judged (R103). SrcIP then carries the tunnel endpoint, so the evidence
	// names both without losing which host was actually blocked.
	InnerSrcIP string `json:"inner_src_ip,omitempty"`
}

// Config controls the audit logger behaviour.
type Config struct {
	Path       string // path to the audit log file (default: /var/log/l3-firewall/audit.log)
	MaxSizeMB  int    // max file size in MB before rotation (default: 100)
	MaxBackups int    // max rotated files to keep (default: 5)
}

// Logger writes structured JSON audit events to a rotating file.
type Logger struct {
	mu     sync.Mutex
	file   *os.File
	cfg    Config
	size   int64 // current file size in bytes
	closed bool

	// Bounded rotation retry (R107). `size` is incremented even when a
	// rotation fails, and only a SUCCESSFUL rotate/recover resets it, so any
	// failure that ends outside that path leaves the logger above the
	// threshold: Log would then re-enter the rotation on every event. These
	// fields floor the attempt rate. retryInterval is a field rather than the
	// constant so tests can shorten it; production always uses
	// rotateRetryInterval. Guarded by mu like the rest of the logger.
	retryInterval  time.Duration
	nextRotateTry  time.Time // earliest time another attempt may run
	lastRotateErr  error     // cause reported (via Unwrap) while the window is closed
	rotateAttempts int       // total rotation attempts
}

// rotateRetryInterval floors the rate of rotation ATTEMPTS after a failure
// (R107). Rotation is designed as a once-per-MaxSizeMB event, but a refused
// rotation (the R64 directory-symlink swap, or a re-open that itself fails)
// does not reset `size`, so without a floor the NEXT audited event re-enters the
// whole path (a path-component symlink walk, close, rename, open) and fails
// again — per event, and Engine.logAudit calls this for every packet on the
// NFQUEUE receive goroutine. Measured pre-fix at ~1.3 µs/event of walk plus a
// per-packet warning line from the engine. This is the R96.1 capture finding on
// the audit plane: capture was given a bounded retry, audit was not. One attempt
// per interval keeps retention self-healing (once the directory is real again
// the next attempt succeeds) while bounding a persistent failure to one attempt
// per second.
const rotateRetryInterval = time.Second

// NewLogger creates a new audit logger. If Config.Path is empty, a default is used.
// The default path is relative to avoid requiring root permissions for creation.
func NewLogger(cfg Config) (*Logger, error) {
	if cfg.Path == "" {
		cfg.Path = "/tmp/l3-firewall/audit.log"
	}
	// Reject path traversal (..): filepath.Dir below strips a ".."
	// component before securepath.RejectSymlinkComponents can reject it,
	// but the raw cfg.Path is what openAuditFile opens — the kernel
	// resolves a symlink planted at a component before the ".." and every
	// audit append lands outside the checked directory as the firewall's
	// UID (R57; persist R13 pattern — the ".." class must be rejected at
	// every file-writing consumer, not only persist).
	if strings.Contains(cfg.Path, "..") {
		return nil, fmt.Errorf("path traversal rejected: %s", cfg.Path)
	}
	if cfg.MaxSizeMB <= 0 {
		cfg.MaxSizeMB = DefaultMaxSizeMB
	}
	if cfg.MaxBackups <= 0 {
		cfg.MaxBackups = DefaultMaxBackups
	}

	// Ensure the directory exists
	dir := filepath.Dir(cfg.Path)
	if err := os.MkdirAll(dir, DefaultDirMode); err != nil {
		return nil, fmt.Errorf("creating audit log directory %s: %w", dir, err)
	}
	// Reject symlinks at any directory component of the log path: R43's
	// O_NOFOLLOW in openAuditFile only protects the FINAL component, but a
	// symlink planted at the DIRECTORY path (default /tmp/l3-firewall is
	// attacker-writable) is followed by the kernel — every audit append
	// resolves into the attacker-chosen directory as the firewall's UID
	// (R45 — directory symlink write-through).
	if err := securepath.RejectSymlinkComponents(dir); err != nil {
		return nil, err
	}

	// Open the log file for append (FIFO-hardened — see openAuditFile)
	file, err := openAuditFile(cfg.Path)
	if err != nil {
		return nil, fmt.Errorf("opening audit log %s: %w", cfg.Path, err)
	}

	// Get current file size
	fi, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("stating audit log %s: %w", cfg.Path, err)
	}

	return &Logger{
		file:          file,
		cfg:           cfg,
		size:          fi.Size(),
		retryInterval: rotateRetryInterval,
	}, nil
}

// Log writes an audit event to the log file. It is safe for concurrent use.
// If the file has exceeded the configured size, it rotates the log first.
func (l *Logger) Log(e AuditEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return fmt.Errorf("audit logger is closed")
	}

	// Check if rotation is needed. A rotation failure is reported AFTER the
	// event is written (R91): the pre-R91 code returned immediately, so the
	// event that hit the threshold was dropped even when the failure was
	// recoverable. recoverLocked leaves an appendable descriptor behind, so
	// the evidence always lands; the caller still gets the error so the
	// failed retention is visible (once per window, not per event).
	var rotErr error
	if l.size >= int64(l.cfg.MaxSizeMB)*1024*1024 {
		rotErr = l.rotateLocked()
	}

	// Encode and write the event.
	//
	// R111: the bytes that reach the file are the JSON encoding, so `l.size` is
	// incremented by exactly those bytes. It used to be incremented by
	// len(fmt.Sprintf("%+v\n", e)) — the struct printed with no field names —
	// while json.Encoder wrote a longer document (every field name, and every
	// value ESCAPED: a control byte costs 6 bytes as `\u0001`, `<`/`>`/`&` 6 as
	// a Unicode escape, a quote or backslash 2). MaxSizeMB was therefore not
	// the disk bound it documents: measured with a 1 KiB control-byte reason
	// and MaxSizeMB=1, the live file reached 5,504,583 bytes before rotating
	// (5.2x the cap), and the policy channel supplies the reason (R98 — 10 MB of
	// attacker-controlled Rego). Measuring the bytes actually written is the
	// R93/R96.2 rule: never count a different rendering of the value you store.
	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encoding audit event: %w", err)
	}
	line = append(line, '\n') // one JSON object per line, as json.Encoder wrote it
	if _, err := l.file.Write(line); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}

	l.size += int64(len(line))
	return rotErr
}

// maxRotatedNameAttempts bounds how many alternative names a single rotation
// will try before declaring the rename impossible (R91). The rotated name has
// one-second resolution, so an attacker with write access to the log directory
// (the DEFAULT /tmp/l3-firewall is world-writable) can pre-create a directory
// at the names a rotation is about to pick; rename(2) onto an existing
// directory fails with EISDIR. A bounded number of uniquifiers
// (audit.log.<ts>, audit.log.<ts>.1, ...) makes that pre-plant a losing game
// without turning a hostile directory into an unbounded syscall loop.
const maxRotatedNameAttempts = 100

// rotatedTimeLayout is the one definition of a rotated backup name's timestamp
// component: UTC, one-second resolution, fixed width so the suffix is the only
// variable part. Shared by nextRotatedPath (which writes the name) and
// rotationOrderKey (which reads it back) — R106, the R96.2 lesson that the
// producer and the ordering key of a rotation name must be one definition.
const rotatedTimeLayout = "20060102T150405Z"

// nextRotatedPath returns the path this rotation will rename the live log to.
//
// R91: the name is not used blindly. It has one-second resolution
// (audit.log.<UTC yyyymmddThhmmssZ>), so an attacker with write access to the
// log directory — the DEFAULT /tmp/l3-firewall is world-writable — can
// pre-create a DIRECTORY at the names a rotation is about to pick. rename(2)
// onto an existing directory fails with EISDIR, which used to hit
// rotateLocked's post-close failure path and permanently disable audit
// logging. A bounded run of uniquifiers (audit.log.<ts>.1, .2, ...) makes the
// pre-plant lose: the rotation simply picks a free name and the trail (and its
// retention) continue. It also removes the silent same-second overwrite, where
// rename replaced an existing backup — the only copy of the events that
// triggered that rotation.
//
// When every candidate is occupied the plain name is returned so the rename
// fails loudly and rotateLocked's recovery path keeps appending to the live
// file (the trail is never sacrificed for retention).
//
// Must be called with l.mu held (or from a single-goroutine context).
func nextRotatedPath(base string) string {
	ts := time.Now().UTC().Format(rotatedTimeLayout)
	base = fmt.Sprintf("%s.%s", base, ts)
	if _, err := os.Lstat(base); os.IsNotExist(err) {
		return base
	}
	for attempt := 1; attempt < maxRotatedNameAttempts; attempt++ {
		candidate := fmt.Sprintf("%s.%d", base, attempt)
		if _, err := os.Lstat(candidate); os.IsNotExist(err) {
			return candidate
		}
	}
	return base
}

// recoverLocked re-establishes an appendable descriptor after a rotation that
// failed AFTER l.file.Close() (R91).
//
// Every failure past the close used to leave the Logger holding a closed
// descriptor with l.closed == false: every later Log returned "file already
// closed" for the life of the process and the audit trail was dead — the harm
// R64 documented for the directory-symlink trigger ("permanently destroying the
// audit trail") while only that one trigger was guarded. Re-opening the live
// path (append mode, O_NOFOLLOW/O_NONBLOCK/0600 via openAuditFile) keeps the
// evidence plane alive whatever the cause: a planted rotated-name directory
// (EISDIR), a cross-device/full filesystem, or a permissions change.
//
// l.size is reset so the next rotation attempt waits for another full window
// instead of paying close/rename/re-open on every subsequent event — the
// post-failure file may therefore exceed MaxSizeMB by up to one window, the
// same tolerance the size estimate already has. The caller reports the error
// (one actionable warning per window, not the per-event flood R64 described)
// while the event that triggered it is still written.
//
// Must be called with l.mu held.
func (l *Logger) recoverLocked(cause error) error {
	f, err := openAuditFile(l.cfg.Path)
	if err != nil {
		return fmt.Errorf("%w (re-opening the audit trail also failed, so audit logging is disabled until restart: %v)", cause, err)
	}
	l.file = f
	l.size = 0
	slog.Warn("audit log rotation failed — continuing to append to the live log (evidence kept, retention degraded)",
		"path", l.cfg.Path, "error", cause)
	return cause
}

// retryError is returned while the rotation retry window is closed (R107): the
// last attempt is known to have failed, so this event issues no syscalls at all.
// The message is deliberately CONSTANT — Engine.logAudit dedupes by error text,
// so a per-event-varying string would re-open the per-packet log flood this fix
// exists to bound. The underlying failure is available through Unwrap.
type retryError struct {
	cause    error
	attempts int
}

func (e *retryError) Error() string {
	return "audit log rotation is failing and will be retried; events are still appended to the live log"
}

func (e *retryError) Unwrap() error { return e.cause }

// rotateLocked rotates under a bounded failure backoff (R107). While the window
// is closed the call issues no syscalls and returns the constant retryError, so
// a persistent failure costs one attempt per interval instead of one per audited
// event (Engine.logAudit calls this path for every packet).
// Must be called with l.mu held.
func (l *Logger) rotateLocked() error {
	if time.Now().Before(l.nextRotateTry) {
		return &retryError{cause: l.lastRotateErr, attempts: l.rotateAttempts}
	}
	l.rotateAttempts++
	if err := l.rotateOnceLocked(); err != nil {
		l.lastRotateErr = err
		l.nextRotateTry = time.Now().Add(l.retryInterval)
		return err
	}
	l.lastRotateErr = nil
	l.nextRotateTry = time.Time{}
	return nil
}

// rotateOnceLocked performs one rotation attempt: renames the current file and
// opens a new one. Must be called with l.mu held (reached through rotateLocked,
// which owns the retry gate).
func (l *Logger) rotateOnceLocked() error {
	// Re-verify the log directory on EVERY rotation (R64). R45's walk
	// runs once at NewLogger, but rotations re-resolve the log path
	// fresh (os.Rename, openAuditFile, cleanup scan): the DEFAULT dir
	// /tmp/l3-firewall sits in world-writable /tmp, so any local user
	// can rename it and plant a symlink to an arbitrary writable
	// directory at any time during the run — the next rotation then
	// renames/creates/appends/deletes audit.log* files in that directory
	// as the firewall's UID, or (without a pre-placed victim file) fails
	// the rename AFTER the real fd is closed and permanently destroys
	// the audit trail. Mirror persist.SaveState's per-call check;
	// rotation runs once per MaxSizeMB of events, not per event. Must
	// run BEFORE l.file.Close() so a rejected path leaves the logger's
	// real fd intact.
	if err := securepath.RejectSymlinkComponents(filepath.Dir(l.cfg.Path)); err != nil {
		return err
	}
	// Close current file. From here on the live descriptor is gone, so every
	// failure MUST run through recoverLocked (R91): a closed descriptor with
	// l.closed == false means every later Log fails and the trail is dead.
	if err := l.file.Close(); err != nil {
		return l.recoverLocked(fmt.Errorf("closing current audit log: %w", err))
	}

	// Rename with timestamp suffix (R91: uniquified, see nextRotatedPath —
	// a planted directory at the predictable name must not be able to block
	// rotation, and a same-second rotation must not overwrite a backup).
	rotatedPath := nextRotatedPath(l.cfg.Path)
	if err := os.Rename(l.cfg.Path, rotatedPath); err != nil {
		return l.recoverLocked(fmt.Errorf("renaming audit log: %w", err))
	}

	// Open new file (FIFO-hardened — see openAuditFile)
	file, err := openAuditFile(l.cfg.Path)
	if err != nil {
		return l.recoverLocked(fmt.Errorf("opening new audit log: %w", err))
	}

	l.file = file
	l.size = 0

	// Cleanup old backups (keep only MaxBackups most recent)
	l.cleanupLocked()

	return nil
}

// maxCleanupEntries bounds the number of directory entries examined per
// rotation (R63). The pre-R63 cleanup read the ENTIRE log directory via
// os.ReadDir: an attacker with write access to the log directory (the
// DEFAULT /tmp/l3-firewall is attacker-writable) plants a large number
// of files, and every rotation (audit.Log runs on the packet hot path)
// pays an O(N) allocation + syscall burst. Readdirnames in one bounded
// chunk caps both memory and syscalls per rotation regardless of
// directory contents; leftover stale backups beyond the window are
// pruned on subsequent rotations (each rotation removes the oldest
// matches first, so cleanup converges).
const maxCleanupEntries = 4096

// rotationOrderKey parses one rotated backup path ("<base>.<ts>" or
// "<base>.<ts>.<n>") into the chronological key retention orders by: the
// timestamp and, within the same second, the numeric uniquifier.
//
// R106: the backup name has ONE-SECOND resolution, so every further rotation
// inside the same second appends a uniquifier (.1, .2, … .10) and the names no
// longer sort chronologically as strings — ".10" < ".2". Retaining on the
// string therefore deleted the NEWEST backups past nine same-second rotations.
// ok is false for anything that is not this firewall's own rotation name, so a
// planted name can never displace a real backup from the retention window.
func rotationOrderKey(base, path string) (ts time.Time, uniq int, ok bool) {
	name := filepath.Base(path)
	if !strings.HasPrefix(name, base+".") {
		return time.Time{}, 0, false
	}
	rest := strings.TrimPrefix(name, base+".")
	tsPart := rest
	if i := strings.LastIndex(rest, "."); i > 0 {
		if n, err := strconv.Atoi(rest[i+1:]); err == nil {
			tsPart, uniq = rest[:i], n
		}
	}
	ts, err := time.Parse(rotatedTimeLayout, tsPart)
	if err != nil {
		return time.Time{}, 0, false
	}
	return ts, uniq, true
}

// sortOldestFirst orders rotated backups for the retention removal loop, which
// deletes from the front: names that are NOT this firewall's own rotation shape
// come FIRST (removed before any real backup, so a planted name in the
// attacker-writable log directory cannot consume a retention slot and push
// evidence out of the window), then the real backups OLDEST-first by
// (timestamp, uniquifier).
//
// Residual, for honesty (the capture plane's sibling finding, R109): a name in
// the exact rotation shape carrying a FUTURE timestamp parses as one of ours
// and therefore sorts newest, so it can hold a retention slot for as long as
// the clock never reaches it. It is not distinguishable from a real backup
// without guessing at clock skew (an NTP step backwards would make a genuine
// backup look future-dated, and removing that is the R69 harm), so it stays a
// documented residual rather than a predicate; the standing threat model
// already gives that attacker write access to the directory, where unlinking
// the backups is strictly easier.
func sortOldestFirst(base string, paths []string) {
	sort.Slice(paths, func(i, j int) bool {
		ti, ni, oki := rotationOrderKey(base, paths[i])
		tj, nj, okj := rotationOrderKey(base, paths[j])
		switch {
		case oki && okj:
			if !ti.Equal(tj) {
				return ti.Before(tj)
			}
			return ni < nj
		case oki != okj:
			return !oki // a foreign name is removed first
		default:
			return paths[i] < paths[j]
		}
	})
}

// cleanupLocked removes old rotated files, keeping only the newest MaxBackups.
// Must be called with l.mu held.
func (l *Logger) cleanupLocked() {
	dir := filepath.Dir(l.cfg.Path)
	base := filepath.Base(l.cfg.Path)
	prefix := base + "."

	// Bounded scan (R63): open the directory and read at most
	// maxCleanupEntries names — os.ReadDir (pre-R63) buffered every
	// entry, so a directory stuffed with attacker files forced an O(N)
	// allocation + scan on every rotation (hot-path DoS).
	// O_NONBLOCK (the R15 pattern): a FIFO swapped in at the directory
	// path would block the plain open forever; with O_NONBLOCK it fails
	// immediately with ENXIO. Directories are unaffected.
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return
	}
	names, _ := f.Readdirnames(maxCleanupEntries)
	f.Close()

	var matches []string
	for _, name := range names {
		if strings.HasPrefix(name, prefix) {
			matches = append(matches, filepath.Join(dir, name))
		}
	}
	if len(matches) <= l.cfg.MaxBackups {
		return
	}

	// Sort BEFORE removal (R72): Readdirnames returns DIRECTORY order —
	// reverse-creation on tmpfs, hash order on ext4 — NOT sorted order
	// as the pre-R72 comment claimed (the R69 finding, which fixed the
	// identical unsorted-front removal in capture.cleanupLocked but was
	// never applied to the audit path). rotateLocked renames the current
	// audit.log to a fresh timestamped backup BEFORE cleanup runs, so on
	// reverse-creation order the fresh backup is matches[0] and the
	// pre-R72 removal loop deleted it first — the newest rotated audit
	// history (the only copy of the events that triggered the rotation)
	// was destroyed at its moment of creation, every rotation, while the
	// OLDEST backups survived forever (retention inverted and frozen).
	// The rotated names (audit.log.<UTC yyyymmddThhmmssZ>) are
	// fixed-width and sort lexicographically = chronologically, so after
	// sorting the removal targets exactly the oldest backups and the
	// newest MaxBackups (including the just-rotated file) survive — the
	// documented "keep only MaxBackups most recent" contract.
	//
	// R106: sorting the NAME is only chronological while the name carries no
	// uniquifier. The timestamp has one-second resolution, so the rotations
	// after the first inside a second are named .1 … .10 and ".10" sorts
	// before ".2" — past nine same-second rotations the removal loop deleted
	// the NEWEST backups and kept older ones (the R96.2 capture defect on the
	// audit plane). Order by the PARSED (timestamp, uniquifier) instead.
	sortOldestFirst(base, matches)
	// Remove oldest (first in sorted list) until we're under limit
	toRemove := len(matches) - l.cfg.MaxBackups
	for i := 0; i < toRemove && i < len(matches); i++ {
		os.Remove(matches[i])
	}
}

// Close closes the audit log file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	return l.file.Close()
}
