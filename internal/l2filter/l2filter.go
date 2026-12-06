// Package l2filter provides Layer 2 security: MAC address filtering,
// ARP spoofing detection, and DHCP snooping.
package l2filter

import (
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
)

// Config controls L2 filtering behaviour.
type Config struct {
	AllowedMACs     []string // MAC addresses allowed to send traffic (empty = allow all)
	BlockedMACs     []string // MAC addresses blocked (empty = none blocked)
	EnableARPCheck  bool     // enable ARP spoofing detection
	EnableDHCPCheck bool     // enable DHCP snooping
	MaxARPEntries   int      // max entries in ARP table (0 = default 65536)
}

// defaultMaxARPEntries prevents unbounded ARP table growth from memory
// exhaustion attacks where an attacker sends many unique IP→MAC bindings.
const defaultMaxARPEntries = 65536

// Filter provides MAC-based access control and L2 attack detection.
type Filter struct {
	mu          sync.RWMutex
	cfg         Config
	allowedMACs map[string]bool   // normalized MAC -> true
	blockedMACs map[string]bool   // normalized MAC -> true
	arpTable    map[string]string // IP -> MAC binding (from DHCP snooping)
	maxARP      int               // max ARP table entries (from cfg, with default)
	capWarned   bool              // the "table full, learning stopped" warning has fired
}

// NewFilter creates an L2 filter.
func NewFilter(cfg Config) *Filter {
	maxARP := cfg.MaxARPEntries
	if maxARP <= 0 {
		maxARP = defaultMaxARPEntries
	}
	f := &Filter{
		cfg:         cfg,
		allowedMACs: make(map[string]bool),
		blockedMACs: make(map[string]bool),
		arpTable:    make(map[string]string),
		maxARP:      maxARP,
	}
	for _, m := range cfg.AllowedMACs {
		f.allowedMACs[normalizeMAC(m)] = true
	}
	for _, m := range cfg.BlockedMACs {
		f.blockedMACs[normalizeMAC(m)] = true
	}
	return f
}

// normalizeMAC normalizes a MAC address to lowercase with no separators
// or Unicode whitespace. Strips all Unicode whitespace characters (spaces,
// NBSP, thin space, ideographic space, etc.) to prevent bypass attacks.
func normalizeMAC(mac string) string {
	// Strip all characters that are not valid hex digits (0-9, a-f, A-F) or
	// known MAC separators (:, -, ., space). This catches zero-width format
	// characters (U+200B, U+FEFF, U+200C, etc.) and any other non-standard
	// Unicode characters that would bypass the existing normalization.
	mac = strings.Map(func(r rune) rune {
		switch {
		case (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F'):
			return r
		case r == ':' || r == '-' || r == '.' || r == ' ':
			return r
		default:
			return -1 // drop this character
		}
	}, mac)

	// Replace separators and lowercase
	replacer := strings.NewReplacer(":", "", "-", "", ".", "", " ", "")
	result := replacer.Replace(strings.ToLower(mac))
	// Strip remaining Unicode whitespace characters (NBSP, thin space, etc.)
	// that are not caught by the ASCII-space replacement
	cleaned := strings.Fields(result)
	return strings.Join(cleaned, "")
}

// normalizeIPKey canonicalizes an IP string for use as an arpTable key.
// IPv4-mapped IPv6 addresses (::ffff:x.x.x.x) are converted to bare IPv4
// form so both encodings of the same IP share ONE table entry (R41).
// Without this, an attacker reusing the mapped alias of a learned binding
// bypasses ARP-spoof detection (the alias key misses the binding stored
// under the bare form and re-enters learning mode) and doubles per-IP
// table usage, halving the effective MaxARPEntries budget. Unparseable
// strings are returned unchanged to preserve prior keying behavior.
func normalizeIPKey(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if ip4 := parsed.To4(); ip4 != nil {
		return ip4.String()
	}
	return parsed.String()
}

// MACAllowed checks if a source MAC is allowed. If AllowedMACs is empty, all are
// allowed unless the MAC is in BlockedMACs.
func (f *Filter) MACAllowed(srcMAC string) (bool, string) {
	if f == nil {
		return true, ""
	}
	f.mu.RLock()
	defer f.mu.RUnlock()

	norm := normalizeMAC(srcMAC)

	// Check blocked list first
	if f.blockedMACs[norm] {
		return false, fmt.Sprintf("blocked MAC: %s", srcMAC)
	}

	// If allowlist is empty, all are allowed (including empty MAC)
	if len(f.allowedMACs) == 0 {
		return true, ""
	}

	// If allowlist is set, empty MAC is denied
	if norm == "" {
		return false, "empty MAC not in allowlist"
	}

	// Check allowlist
	if !f.allowedMACs[norm] {
		return false, fmt.Sprintf("MAC not in allowlist: %s", srcMAC)
	}

	return true, ""
}

// learnLocked records key→mac when the table has room and REFUSES when it is
// full. It returns whether the binding is stored.
//
// R106: the pre-R106 cap path deleted an ARBITRARY existing entry
// (`for k := range f.arpTable { delete(f.arpTable, k); break }`) to make room
// for every new binding. An ARP-spoof detector is a learning table — its only
// defensive memory is the existing binding — so an eviction policy driven by
// whoever can add entries is a bypass: an attacker on the L2 segment sends ARP
// for distinct source IPs until the victim's binding has been deleted, then
// sends a spoofed ARP for the victim's IP, which is now LEARNED instead of
// flagged. Deleting the binding is the attack, so the fix is to stop
// deleting: at capacity a new binding is refused and every established
// binding keeps being verified. `maxARP` is far larger than a segment's host
// count (default 65536), so a full table means an operator-sized mistake or an
// attack — both of which the once-per-process warning reports.
//
// Updating an EXISTING key is always allowed: it replaces a value (no growth)
// and RecordDHCP's DHCP-snooping input is authoritative.
//
// Must be called with f.mu held.
func (f *Filter) learnLocked(key, norm string) bool {
	if _, exists := f.arpTable[key]; exists {
		f.arpTable[key] = norm
		return true
	}
	if len(f.arpTable) >= f.maxARP {
		if !f.capWarned {
			f.capWarned = true
			slog.Warn("l2filter: ARP table is full — new IP→MAC bindings are no longer learned, so ARP-spoof detection now covers only the bindings already recorded; raise MaxARPEntries if this segment is legitimately larger",
				"cap", f.maxARP)
		}
		return false
	}
	f.arpTable[key] = norm
	return true
}

// RecordDHCP snoops a DHCP ACK to build an IP→MAC binding.
// Returns true if the binding was recorded or updated.
// The ARP table is capped at maxARP entries to prevent memory exhaustion; at
// capacity a NEW binding is refused (returning false, so the caller can report
// it) rather than deleting an existing one (R106).
// MACs that normalize to empty (e.g. "!!!", separators only) and empty IPs
// are rejected: storing "" as a binding makes every subsequent CheckARP
// from the LEGITIMATE host fail its binding comparison ("" != realMAC)
// and flag the victim as an ARP spoofer — an attacker poisons the ARP
// table with an empty binding and DoS's the victim with false spoofing
// alarms (R45 — DHCP empty-MAC binding poisoning).
func (f *Filter) RecordDHCP(ip, mac string) bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	norm := normalizeMAC(mac)
	key := normalizeIPKey(ip)
	if norm == "" || key == "" {
		return false
	}
	return f.learnLocked(key, norm)
}

// CheckARP verifies that the given IP→MAC binding matches our known table.
// If the IP is not in the table, it's recorded (learning mode) unless the
// table is full — in which case the packet is still ALLOWED (nothing can be
// proven about an IP the firewall has never seen) but the binding is not
// stored and no existing binding is deleted (R106).
// Returns (allowed, reason).
func (f *Filter) CheckARP(ip, mac string) (bool, string) {
	if f == nil {
		return true, ""
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	norm := normalizeMAC(mac)
	if norm == "" || ip == "" {
		return true, ""
	}
	key := normalizeIPKey(ip)

	knownMAC, exists := f.arpTable[key]
	if !exists {
		// Learning mode: allow the unknown host, and record the binding when
		// there is room. A full table must stop LEARNING, not start dropping
		// traffic and not delete a binding another host depends on.
		f.learnLocked(key, norm)
		return true, ""
	}

	if knownMAC != norm {
		return false, fmt.Sprintf("ARP spoofing detected: IP %s changed from %s to %s", ip, knownMAC, mac)
	}

	return true, ""
}
