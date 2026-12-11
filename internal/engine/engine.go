// Package engine implements the firewall evaluation pipeline that ties together
// packet parsing, connection tracking, rate limiting, and OPA policy evaluation.
//
// Architecture per packet:
//
//	raw bytes → gopacket parse → conntrack lookup → rate track →
//	build OPA input → OPA eval → NF_ACCEPT or NF_DROP
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/monch1962/l3-firewall/internal/alert"
	"github.com/monch1962/l3-firewall/internal/audit"
	"github.com/monch1962/l3-firewall/internal/conntrack"
	"github.com/monch1962/l3-firewall/internal/geoip"
	"github.com/monch1962/l3-firewall/internal/l2filter"
	"github.com/monch1962/l3-firewall/internal/opa"
	"github.com/monch1962/l3-firewall/internal/packet"
	"github.com/monch1962/l3-firewall/internal/persist"
	"github.com/monch1962/l3-firewall/internal/ratelimit"
	"github.com/monch1962/l3-firewall/internal/redact"
	"github.com/monch1962/l3-firewall/internal/threatintel"

	"github.com/florianl/go-nfqueue"
	"github.com/mdlayher/netlink"
)

// PcapWriter is the interface for writing blocked packets to pcap files.
// Using an interface allows tests to mock capture failures and panics.
// production.NewWriter returns a *capture.Writer which implements this.
type PcapWriter interface {
	WriteBlock(raw []byte) error
}

const maxRecentBlocks = 100
const maxBlockStatsReasons = 256
const maxReasonLength = 1024

// traceIDLength is the number of random bytes used for a trace identifier.
const traceIDLength = 4

// newTraceID returns a short hex trace identifier for correlating log entries.
func newTraceID() string {
	b := make([]byte, traceIDLength)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand.Read cannot fail on supported platforms (it only
		// returns an error for interface compatibility); treat failure
		// as fatal since trace IDs are required for log correlation.
		panic(fmt.Sprintf("crypto/rand: %v", err))
	}
	return hex.EncodeToString(b)
}

// BlockLogEntry records a single blocked packet with metadata.
type BlockLogEntry struct {
	Timestamp  time.Time `json:"timestamp"`
	SrcIP      string    `json:"src_ip"`
	DstIP      string    `json:"dst_ip"`
	Protocol   string    `json:"protocol"`
	SrcPort    uint16    `json:"src_port"`
	DstPort    uint16    `json:"dst_port"`
	Reason     string    `json:"reason"`
	PacketSize int       `json:"packet_size"`
	TraceID    string    `json:"trace_id"`
	// InnerSrcIP is the effective source when an encapsulation carrier was
	// judged (R103); SrcIP then holds the carrier endpoint.
	InnerSrcIP string `json:"inner_src_ip,omitempty"`
}

// Engine is the core firewall evaluation pipeline.
type Engine struct {
	eval        opa.Evaluator
	conntrack   *conntrack.Table
	ratelimit   *ratelimit.Limiter
	auditOnly   bool
	failClosed  bool
	auditLogger *audit.Logger          // nil = no audit logging
	alertRouter *alert.Router          // nil = no alerts
	geoipReader *geoip.Reader          // nil = no GeoIP lookups
	threatIntel *threatintel.Blocklist // nil = no threat intel blocking
	pcapWriter  PcapWriter             // nil = no pcap capture
	// metrics reports every decision to the observability endpoint (R86).
	// nil = no sink configured (feature not wired).
	metrics   MetricsSink
	statePath string           // path for persisting state (empty = no persistence)
	l2Filter  *l2filter.Filter // nil = no L2 filtering

	// Stats counters. Atomics: incremented on the go-nfqueue callback
	// goroutine (NFQUEUE hot path) and read on the admin API HTTP
	// goroutine (Stats/Running) — plain fields would be a data race
	// (R50, R46 policyVersions class: unauthenticated admin API makes
	// it remotely triggerable).
	packetsProcessed atomic.Int64
	packetsAllowed   atomic.Int64
	packetsBlocked   atomic.Int64

	// Per-reason block counters for aggregation. Keys are FOLDED reason
	// strings (blockStatKey), not raw ones: several deny reasons embed
	// attacker-controlled numbers, and a raw key space lets an attacker fill
	// the cap and silently blind the per-reason view (R93).
	blockStatsMu     sync.RWMutex
	blockStats       map[string]int64
	blockStatsWarned bool // one-shot: the cap was reached, new reasons dropped

	// Recent blocks ring buffer
	recentMu     sync.RWMutex
	recentBlocks []BlockLogEntry

	// pcap and audit failure reporting (R96.3/R107). Both writers run on the
	// NFQUEUE receive goroutine, and both are called on the packet path —
	// pcapWriter for every BLOCKED packet, auditLogger for EVERY packet — so a
	// persistent failure of either would otherwise log one structured line per
	// packet: ~83k lines/s at the firewall's throughput ceiling, on the
	// goroutine that must deliver verdicts, and the operator's shipper sees a
	// wall of identical lines instead of one actionable warning. The gate logs
	// the first occurrence of a distinct failure text immediately, suppresses
	// repeats of the same text for errLogInterval, and re-arms on success (so a
	// recurrence after recovery is reported again). One implementation for both
	// branches: R96.3 fixed the pcap branch only and the audit branch beside it
	// kept flooding.
	pcapErrGate  errGate
	auditErrGate errGate

	// Recovered-panic reporting (R110). A panic in either recover site is
	// deterministic for a given packet shape, so an unthrottled log line is a
	// PER-PACKET line on the verdict goroutine — measured: 300 lines for 300
	// blocked packets with a panicking writer, and one 1 MiB line when the
	// panic value carries the buffer. R96.3/R107 closed the pcap and audit
	// error logs and R98 bounded the syncer's panic value; these are the two
	// engine sites the same rule had not reached. One gate per SITE, each keyed
	// on its CONSTANT site text (R98: keying on the panic value would re-open
	// the flood, because a value that varies per packet would look like a
	// change every time).
	panicHandlerGate errGate
	panicEvalGate    errGate

	// NFQUEUE lifecycle
	lifecycleMu sync.RWMutex // guards ctx/cancel (Run vs Stop, R50)
	ctx         context.Context
	cancel      context.CancelFunc
	running     atomic.Bool
	// started records that the operator asked this engine to filter (Run was
	// entered). It is what lets the control plane tell "not started yet" from
	// "started and no longer filtering" (R95): `running` alone reports false
	// in both cases, so /admin/health could not distinguish a startup window
	// from a dead receive loop.
	started atomic.Bool
}

// MetricsSink is the minimal decision-reporting surface the engine needs.
// It lives in the CONSUMER package (R10 doctrine) so *metrics.Metrics
// satisfies it implicitly without the engine importing the producer, and so
// tests can record decisions with a local fake.
type MetricsSink interface {
	ObservePacket(protocol string)
	ObserveAllowed(protocol string)
	ObserveBlocked(reason string)
	ObserveAuditBlock(reason string)
}

// WithMetrics attaches a decision-reporting sink (R86). Chainable like
// admin.WithAllowedHosts so existing New() callers are unaffected.
func (e *Engine) WithMetrics(s MetricsSink) *Engine {
	e.metrics = s
	return e
}

// New creates a firewall engine with the given components.
// Pass nil for auditLogger or alertRouter to disable those features.
func New(eval opa.Evaluator, ct *conntrack.Table, rl *ratelimit.Limiter, failClosed, auditOnly bool, al *audit.Logger, ar *alert.Router, gr *geoip.Reader, ti *threatintel.Blocklist, pw PcapWriter, stateFile string, l2 *l2filter.Filter) *Engine {
	return &Engine{
		eval:         eval,
		conntrack:    ct,
		ratelimit:    rl,
		failClosed:   failClosed,
		auditOnly:    auditOnly,
		auditLogger:  al,
		alertRouter:  ar,
		geoipReader:  gr,
		threatIntel:  ti,
		pcapWriter:   pw,
		statePath:    stateFile,
		l2Filter:     l2,
		recentBlocks: make([]BlockLogEntry, 0, maxRecentBlocks),
		blockStats:   make(map[string]int64),
	}
}

// Stats holds current packet counters.
type Stats struct {
	PacketsProcessed int64
	PacketsAllowed   int64
	PacketsBlocked   int64
}

func (e *Engine) Stats() Stats {
	return Stats{
		PacketsProcessed: e.packetsProcessed.Load(),
		PacketsAllowed:   e.packetsAllowed.Load(),
		PacketsBlocked:   e.packetsBlocked.Load(),
	}
}

// Running returns whether the engine is actively running (NFQUEUE connected).
func (e *Engine) Running() bool {
	return e.running.Load()
}

// Started returns whether the engine has been asked to filter (Run was
// entered), regardless of whether it is still filtering now (R95). The pair
// (Started, Running) is the control plane's only way to distinguish a
// startup window — where the admin API is intentionally already serving —
// from the failure state this round exists to surface: an engine that was
// started and has stopped inspecting packets.
func (e *Engine) Started() bool {
	return e.started.Load()
}

// ConntrackLen returns the number of flows currently tracked. This is the
// LIVE table size — the same fact /metrics publishes through
// l3_firewall_conntrack_entries — as opposed to Stats().Created, the
// cumulative number of flows ever created (R95).
func (e *Engine) ConntrackLen() int {
	return e.conntrack.Len()
}

// ConntrackStats returns the connection tracking stats.
func (e *Engine) ConntrackStats() conntrack.Stats {
	return e.conntrack.Stats()
}

// BlockStats returns a copy of the per-reason block counters.
func (e *Engine) BlockStats() map[string]int64 {
	e.blockStatsMu.RLock()
	defer e.blockStatsMu.RUnlock()
	result := make(map[string]int64, len(e.blockStats))
	for k, v := range e.blockStats {
		result[k] = v
	}
	return result
}

// RecentBlocks returns a copy of the recent blocked packet log.
func (e *Engine) RecentBlocks() []BlockLogEntry {
	e.recentMu.RLock()
	defer e.recentMu.RUnlock()
	if len(e.recentBlocks) == 0 {
		return nil
	}
	result := make([]BlockLogEntry, len(e.recentBlocks))
	copy(result, e.recentBlocks)
	return result
}

// blockStatKey folds a deny reason into the aggregation key used by
// /admin/block-stats and by the persisted state file (R93).
//
// It mirrors metrics.sanitiseLabel's reason folding (control bytes → space,
// runs of digits → '#', length cap) for one reason: a reason is not a constant
// — several production deny reasons embed values the ATTACKER controls. The
// per-IP rate-limit reason prints the measured pps/bps, which the attacker
// paces, so 256 distinct keys ("per-IP rate limit exceeded: 1234 pps / 567 bps")
// are trivially generated. The map is capped at maxBlockStatsReasons to bound
// memory, so before this fold the attacker filled the cap and every NEW reason
// was silently dropped: the operator's per-reason view froze exactly when an
// incident was producing new deny reasons (threat intel, OPA policy), which is
// the R40.4 silently-degraded-control class on an observability surface. The
// Prometheus surface already folded the same strings, so the two views of one
// event disagreed — the R86 lesson applied to cardinality.
//
// Folding costs the numeric detail in the AGGREGATE only: recentBlocks and the
// per-packet log lines keep the exact reason, which is where forensic
// precision belongs.
func blockStatKey(reason string) string {
	if len(reason) > maxReasonLength {
		reason = reason[:maxReasonLength]
	}
	var b strings.Builder
	b.Grow(len(reason))
	prevDigit := false
	for _, r := range reason {
		switch {
		case r >= '0' && r <= '9':
			if !prevDigit {
				b.WriteByte('#')
			}
			prevDigit = true
		case r < 0x20 || r == 0x7f:
			// Control byte (CR/LF/TAB/NUL) — never meaningful in an aggregate
			// key and would otherwise make one reason look like several.
			b.WriteByte(' ')
			prevDigit = false
		default:
			prevDigit = false
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// boundReason clamps a reason to maxReasonLength BYTES at the one place a
// policy-supplied value enters the engine (R111).
//
// The cap existed, but only on the enforcing branch: it was applied to
// result.Reason just before the block was counted, so the audit-only sibling
// in the same function handed the policy's reason to slog and to the audit
// trail unbounded — measured at 1,048,659 bytes in the log line and
// 1,048,796 bytes in the audit record for a 1 MiB policy reason, per would-be
// block, on the verdict goroutine. The policy channel accepts 10 MB of
// attacker-controlled Rego (R98), so "the policy author decides how much text
// each packet writes" is an attacker-controlled write amplification on the
// evidence plane.
//
// Applying it HERE — once, when the evaluation result arrives — means every
// consumer (counters, metrics label, recentBlocks, slog, audit, the returned
// Result) inherits the bound, and no future branch can forget it. recordBlock
// keeps its own cap as defence in depth for callers that build a reason
// themselves.
func boundReason(reason string) string {
	if len(reason) > maxReasonLength {
		return reason[:maxReasonLength]
	}
	return reason
}

// recordBlock appends a block log entry and increments the per-reason counter.
// Long reason strings are truncated to maxReasonLength to prevent memory bloat.
func (e *Engine) recordBlock(pi *packet.PacketInfo, reason, traceID string) {
	e.recentMu.Lock()
	defer e.recentMu.Unlock()

	// Truncate long reason strings
	reason = boundReason(reason)

	entry := BlockLogEntry{
		Timestamp:  time.Now(),
		SrcIP:      pi.SrcIP,
		DstIP:      pi.DstIP,
		Protocol:   pi.Protocol,
		SrcPort:    pi.SrcPort,
		DstPort:    pi.DstPort,
		Reason:     reason,
		PacketSize: pi.PacketSize,
		TraceID:    traceID,
		InnerSrcIP: pi.InnerSrcIP,
	}
	if len(e.recentBlocks) >= maxRecentBlocks {
		e.recentBlocks = e.recentBlocks[1:]
	}
	e.recentBlocks = append(e.recentBlocks, entry)

	// Per-reason counter, keyed on the FOLDED reason (R93) and capped to
	// prevent memory exhaustion.
	key := blockStatKey(reason)
	e.blockStatsMu.Lock()
	if _, known := e.blockStats[key]; known || len(e.blockStats) < maxBlockStatsReasons {
		e.blockStats[key]++
	} else if !e.blockStatsWarned {
		// A dropped control must be observable (R82/R82.2 doctrine): with
		// folding this should be unreachable in practice, so if it does fire
		// the operator needs to know the aggregate view is now incomplete.
		e.blockStatsWarned = true
		slog.Warn("block stats reason cap reached — new deny reasons are not counted in /admin/block-stats",
			"cap", maxBlockStatsReasons, "reason", key)
	}
	e.blockStatsMu.Unlock()
}

// ── R86: single place where a decision advances BOTH observability surfaces ─
//
// The engine keeps two views of the same event: the atomic counters behind
// /admin/stats and the Prometheus sink behind /metrics. Advancing them at the
// same call site is what makes it impossible for the two to disagree — the
// exact failure this round fixed (the panic path counted a DROP as allowed in
// one surface and never reported it in the other).

func (e *Engine) countProcessed(protocol string) {
	e.packetsProcessed.Add(1)
	if e.metrics != nil {
		e.metrics.ObservePacket(protocol)
	}
}

func (e *Engine) countAllowed(protocol string) {
	e.packetsAllowed.Add(1)
	if e.metrics != nil {
		e.metrics.ObserveAllowed(protocol)
	}
}

func (e *Engine) countBlocked(reason string) {
	e.packetsBlocked.Add(1)
	if e.metrics != nil {
		e.metrics.ObserveBlocked(reason)
	}
}

// countAuditBlock reports a would-be block that --opa-audit-only let through.
// It deliberately does not touch packetsBlocked: the packet WAS allowed, and
// the audit series is the signal that a policy would have blocked it.
func (e *Engine) countAuditBlock(reason string) {
	if e.metrics != nil {
		e.metrics.ObserveAuditBlock(reason)
	}
}

// logAudit writes a structured audit event if the audit logger is configured.
//
// A write failure is reported through the shared per-text gate (R107): logAudit
// runs for EVERY packet, so an unthrottled warning here is a per-packet log line
// on the NFQUEUE receive goroutine. A successful write re-arms reporting, so a
// failure recurring after recovery is reported again.
func (e *Engine) logAudit(eventType, traceID string, pi *packet.PacketInfo, reason string) {
	if e.auditLogger == nil {
		return
	}
	if err := e.auditLogger.Log(audit.AuditEvent{
		Timestamp:  time.Now(),
		Type:       eventType,
		TraceID:    traceID,
		SrcIP:      pi.SrcIP,
		DstIP:      pi.DstIP,
		Protocol:   pi.Protocol,
		SrcPort:    pi.SrcPort,
		DstPort:    pi.DstPort,
		PacketSize: pi.PacketSize,
		Reason:     reason,
		InnerSrcIP: pi.InnerSrcIP,
	}); err != nil {
		e.logAuditWriteError(err)
	} else {
		e.auditErrGate.clear()
	}
}

// fireAlert dispatches an alert via the alert router if configured.
func (e *Engine) fireAlert(alertType alert.AlertType, message string) {
	if e.alertRouter != nil {
		e.alertRouter.Send(alert.AlertEvent{
			Type:      alertType,
			Message:   message,
			Source:    "engine",
			Timestamp: time.Now(),
		})
	}
}

// effectiveEndpoints returns the addresses that describe the traffic actually
// DELIVERED, which is what connection tracking and the blocklist must judge.
//
// For a plain packet they are the packet's own addresses. For an encapsulation
// carrier whose inner L3 header was resolved (R102/R103), they are the
// innermost packet's: the decapsulating host strips the carrier and processes
// the inner datagram, so keying state or a reputation lookup on the tunnel
// endpoint lets a blocked source arrive inside a clean tunnel and folds every
// host behind one tunnel into a single flow.
func effectiveEndpoints(pi *packet.PacketInfo) (src, dst string) {
	if pi.InnerSrcIP != "" {
		return pi.InnerSrcIP, pi.InnerDstIP
	}
	return pi.SrcIP, pi.DstIP
}

// evaluatePacket runs the full firewall evaluation pipeline on a parsed packet.
// Returns the OPA result (Allowed + Reason). Panics are recovered and
// returned as blocked results (fail-closed).
func (e *Engine) evaluatePacket(pi *packet.PacketInfo, packetSize int) (result *opa.Result) {
	defer func() {
		if rec := recover(); rec != nil {
			// The packet is dropped by the caller (Allowed=false), so it must
			// be counted as a block — see R86.7 for the sibling bug in
			// packetHandler's recover, which counted the same drop as allowed.
			// packetsProcessed is NOT incremented here: it was already counted
			// at the top of this function and the pre-R86 code double-counted.
			reason := fmt.Sprintf("internal error: %v", rec)
			e.countBlocked(reason)
			result = &opa.Result{Allowed: false, Reason: reason}
			// R110: a deterministic panic is a PER-PACKET event, and the panic
			// value is arbitrary (it can carry the buffer being processed), so
			// this site gets the same two controls as the syncer's recover:
			// bound the value, and throttle by the CONSTANT site key (R98).
			if e.panicEvalGate.shouldLog("panic in evaluatePacket") {
				slog.Error("panic in evaluatePacket",
					"panic", redact.Truncate(fmt.Sprintf("%v", rec), maxPanicLogText))
			}
		}
	}()

	e.countProcessed(pi.Protocol)

	tid := newTraceID()

	// The addresses the delivered traffic carries. Connection tracking, the
	// per-source rate/flow limits and the threat-intel lookup all judge these
	// (R103): inside a judged carrier they are the INNER packet's addresses,
	// which is what the decapsulating host processes. pi.SrcIP/DstIP keep the
	// carrier endpoints for logging and forensics.
	srcIP, dstIP := effectiveEndpoints(pi)

	// 1. Connection tracking with TCP state machine
	//
	// arrival carries the flow's state BEFORE this packet's flags are applied
	// (R94): that is the value the policy must judge. Reading flow.Established
	// / flow.TCPState here instead reported the aftermath of the decision —
	// a RST clears Established, so every reset reached OPA as
	// `established: false` and deny_state_violation denied every teardown.
	var flow *conntrack.Flow
	var arrival conntrack.ConnState
	var flowLimited bool
	if pi.Protocol == "TCP" {
		flow, arrival = e.conntrack.UpdateTCPState(srcIP, dstIP, pi.Protocol,
			pi.SrcPort, pi.DstPort,
			pi.TCPFlags.SYN, pi.TCPFlags.ACK, pi.TCPFlags.RST, pi.TCPFlags.FIN)
		if flow == nil {
			flowLimited = true
		}
	} else {
		flow = e.conntrack.LookupOrCreate(srcIP, dstIP, pi.Protocol, pi.SrcPort, pi.DstPort)
		if flow == nil {
			flowLimited = true
		}
		// Non-TCP flows are never established: they have no handshake. Report
		// the flow's own (always false) value so the fact stays uniform. Guard
		// the nil (per-source flow limit exceeded) case — the block below
		// returns before the value is used.
		if flow != nil {
			arrival = conntrack.ConnState{Established: flow.Established, TCPState: flow.TCPState}
		}
	}

	// Connection limit exceeded — block immediately
	if flowLimited {
		e.countBlocked("connection limit exceeded for source IP")
		reason := "connection limit exceeded for source IP"
		slog.Warn("blocked", "reason", reason, "src", srcIP, "outer_src", pi.SrcIP, "dst", dstIP,
			"protocol", pi.Protocol, "port", pi.DstPort, "trace_id", tid)
		e.recordBlock(pi, reason, tid)
		e.logAudit("packet_block", tid, pi, reason)
		e.fireAlert(alert.AlertConnLimit, reason+" src="+srcIP)
		return &opa.Result{Allowed: false, Reason: reason}
	}

	// Track destination port for scan detection
	if pi.Protocol == "TCP" || pi.Protocol == "UDP" {
		e.conntrack.RecordDestPort(srcIP, pi.DstPort)
	}

	// 3. L2 filtering — MAC address check
	if e.l2Filter != nil {
		if ok, reason := e.l2Filter.MACAllowed(pi.SrcMAC); !ok {
			e.countBlocked(reason)
			slog.Warn("blocked", "reason", reason, "src", pi.SrcIP, "mac", pi.SrcMAC,
				"protocol", pi.Protocol, "trace_id", tid)
			e.recordBlock(pi, reason, tid)
			e.logAudit("packet_block", tid, pi, reason)
			return &opa.Result{Allowed: false, Reason: reason}
		}
	}

	// 4. Rate tracking — per-IP and per-destination-port. R103: keyed on the
	// EFFECTIVE source, so one host behind a tunnel cannot exhaust (or hide
	// inside) another's per-source budget.
	pps, bps := e.ratelimit.Allow(srcIP, packetSize)
	portPPS, portBPS := e.ratelimit.AllowPort(srcIP, pi.DstPort, packetSize)

	// 4a. Enforce the configured per-IP rate limits (--rate-limit-pps/-bps).
	// The flags previously only populated Limiter fields that nothing ever
	// read — the operator's limit was silently ignored and only OPA's
	// hardcoded policy threshold applied (R40.4). Mirror the connection-limit
	// block: hard deny regardless of audit-only mode.
	if e.ratelimit.ExceedsLimit(pps, bps) {
		reason := fmt.Sprintf("per-IP rate limit exceeded: %.0f pps / %.0f bps", pps, bps)
		e.countBlocked(reason)
		slog.Warn("blocked", "reason", reason, "src", srcIP, "outer_src", pi.SrcIP, "dst", dstIP,
			"protocol", pi.Protocol, "port", pi.DstPort, "trace_id", tid)
		e.recordBlock(pi, reason, tid)
		e.logAudit("packet_block", tid, pi, reason)
		return &opa.Result{Allowed: false, Reason: reason}
	}

	// New connections/sec from THIS source (per-IP attribution, R77). The
	// pre-R77 NewConnectionRate() summed a table-global timestamp slice —
	// every packet from every source carried the aggregate new-conn rate
	// (BuildInput documents the field as "from this source"; the policy
	// deny_new_conn_rate is a per-IP limit), and the 10000-entry cap aliased
	// sustained floods at exactly 1000.0 so the rule could never fire.
	newConnRate := e.conntrack.NewConnectionRate(srcIP)

	// 3. Get recent ports for port scan detection
	recentPorts := e.conntrack.GetRecentDestPorts(srcIP)

	// 4. Build OPA input
	tcpState := ""
	if pi.Protocol == "TCP" {
		tcpState = arrival.TCPState.String()
	}
	input := opa.BuildInput(pi, pps, bps, arrival.Established, tcpState,
		portPPS, portBPS, newConnRate, recentPorts, flow.Packets, flow.AgeMs())

	// 5. Threat intel check (if blocklist is configured). R103: the lookup
	// judges the EFFECTIVE source — the inner address of a judged carrier —
	// so a blocklisted host cannot arrive inside a clean tunnel endpoint.
	if e.threatIntel != nil && e.threatIntel.Contains(srcIP) {
		reason := "source IP in threat intelligence blocklist"
		e.countBlocked(reason)
		slog.Warn("blocked", "reason", reason, "src", srcIP, "outer_src", pi.SrcIP, "dst", dstIP,
			"protocol", pi.Protocol, "port", pi.DstPort, "trace_id", tid)
		e.recordBlock(pi, reason, tid)
		e.logAudit("packet_block", tid, pi, reason)
		return &opa.Result{Allowed: false, Reason: reason}
	}

	// 6. GeoIP lookup (if GeoIP database is configured). R103: reputation
	// geography is a property of the delivered source (the inner address of a
	// judged carrier), not the tunnel endpoint, for the same reason the
	// threat-intel lookup is.
	if e.geoipReader != nil {
		input.Geo = opa.GeoInfo{
			SrcCountry: e.geoipReader.LookupCountry(srcIP),
			DstCountry: e.geoipReader.LookupCountry(dstIP),
		}
	}

	// 6. OPA evaluation
	if e.eval == nil {
		if e.failClosed {
			reason := "evaluator unavailable — blocked for safety"
			e.countBlocked(reason)
			slog.Warn("blocked", "reason", reason, "src", pi.SrcIP, "dst", pi.DstIP,
				"protocol", pi.Protocol, "port", pi.DstPort, "trace_id", tid)
			e.recordBlock(pi, reason, tid)
			e.logAudit("packet_block", tid, pi, reason)
			return &opa.Result{Allowed: false, Reason: reason}
		}
		e.countAllowed(pi.Protocol)
		e.logAudit("packet_allow", tid, pi, "")
		return &opa.Result{Allowed: true}
	}

	result, err := e.eval.Evaluate(input)
	if err != nil {
		// A policy EVALUATION error is not "OPA unreachable": it is a
		// decision the policy failed to produce for THIS input, and that
		// input is attacker-controlled — one crafted packet can force one
		// (R78: the shipped policy's conflicting deny_reason complete rules
		// made every two-rule packet raise eval_conflict_error, and the
		// error was converted to an allow). Undecidable input must fail
		// closed, exactly like unparseable packets (R40.3) and nil payloads
		// (R49): the block is unconditional, not gated on --opa-fail-closed.
		// That flag still governs the evaluator-not-configured branch above,
		// where no decision was ever submitted. Allowing on an eval error
		// meant any policy defect (or a malicious hot-reloaded policy) turned
		// the firewall into allow-all for packets an attacker could craft.
		reason := boundReason(fmt.Sprintf("OPA error: %v — blocked for safety", err))
		e.countBlocked(reason)
		slog.Warn("blocked", "reason", reason, "src", pi.SrcIP, "dst", pi.DstIP,
			"protocol", pi.Protocol, "port", pi.DstPort, "trace_id", tid)
		e.recordBlock(pi, reason, tid)
		e.logAudit("packet_block", tid, pi, reason)
		e.fireAlert(alert.AlertOPAError, reason)
		return &opa.Result{Allowed: false, Reason: reason}
	}

	// R111: bound the policy-supplied reason ONCE, on arrival, so EVERY
	// consumer inherits the cap — the returned Result, the atomic counter and
	// its metrics label, recentBlocks, the per-packet log line and the audit
	// record. The cap used to be applied only on the enforcing branch below,
	// which left the audit-only sibling writing the reason unbounded (measured:
	// a 1 MiB policy reason → a 1,048,796-byte audit record and a
	// 1,048,659-byte log line per would-be block).
	result.Reason = boundReason(result.Reason)

	// 6. Audit-only mode overrides blocks (but still logs them)
	if !result.Allowed && e.auditOnly {
		slog.Warn("[AUDIT] would block", "reason", result.Reason, "src", pi.SrcIP,
			"dst", pi.DstIP, "protocol", pi.Protocol, "port", pi.DstPort)
		e.countAllowed(pi.Protocol)
		e.countAuditBlock(result.Reason)
		e.logAudit("audit_block", tid, pi, result.Reason)
		return &opa.Result{Allowed: true}
	}

	// record the packet's own verdict; the reason was already bounded on arrival
	// (R111), so the aggregate key, the log line and the audit record all carry
	// the same text.
	if result.Allowed {
		e.countAllowed(pi.Protocol)
		e.logAudit("packet_allow", tid, pi, "")
	} else {
		e.countBlocked(result.Reason)
		slog.Warn("blocked", "reason", result.Reason, "src", pi.SrcIP, "dst", pi.DstIP,
			"protocol", pi.Protocol, "port", pi.DstPort, "trace_id", tid)
		e.recordBlock(pi, result.Reason, tid)
		e.logAudit("packet_block", tid, pi, result.Reason)
	}

	return result
}

// packetHandler is the NFQUEUE callback with panic recovery.
// Uses named return so that a panic in post-decision cleanup (e.g.,
// pcap WriteBlock) still returns 1 (NF_DROP / block) instead of
// the zero value 0 (NF_ACCEPT / allow), preventing fail-open bypass.
func (e *Engine) packetHandler(attr nfqueue.Attribute) (ret int) {
	defer func() {
		if rec := recover(); rec != nil {
			// The verdict below is NF_DROP (fail-closed). The decision
			// counters are NOT touched here: the packet's decision was already
			// recorded by evaluatePacket, and pre-R86 this recover incremented
			// packetsProcessed (double count) and packetsAllowed — reporting a
			// DROP as allowed traffic in the very counters an operator watches
			// for "the firewall is blocking" (R86.7).
			// R110: same contract as the evaluation site — a panic here is
			// deterministic per packet shape (R10's modelled panicking writer),
			// so one unbounded line per blocked packet is the R96.3/R107
			// log-flood class on the verdict goroutine.
			if e.panicHandlerGate.shouldLog("panic recovered in packet handler") {
				slog.Error("panic recovered in packet handler",
					"panic", redact.Truncate(fmt.Sprintf("%v", rec), maxPanicLogText))
			}
			ret = 1 // fail-closed: blocked packets stay blocked on panic
		}
	}()

	if attr.Payload == nil {
		// A packet with no payload is the most uninspectable case of all — it
		// cannot be policy-checked, so it must be dropped like any other
		// unparseable packet. R40 made parse errors fail-closed (ret=1) but
		// left this nil-payload branch returning 0 (NF_ACCEPT): an
		// uninspectable packet silently passed every policy layer (R49 —
		// nil-payload fail-open sibling).
		//
		// R111: the drop is recorded like every other block — trace id, audit
		// event and a recentBlocks entry. Nothing is captured (there are no
		// bytes), but "we dropped a packet and have no record of it" is the
		// evidence-plane fail-open R110 documented on the pcap content: the
		// attacker chooses which of his packets leave a trace.
		reason := "nil payload — nothing to inspect"
		tid := newTraceID()
		e.countProcessed("")
		e.countBlocked(reason)
		slog.Warn("packet with nil payload dropped (fail-closed): nothing to inspect", "trace_id", tid)
		e.recordBlock(&packet.PacketInfo{}, reason, tid)
		e.logAudit("packet_block", tid, &packet.PacketInfo{}, reason)
		return 1
	}

	pi, err := packet.ParsePacket(*attr.Payload)
	if err != nil {
		// Fail-closed: an unparseable packet cannot be policy-checked, so it
		// must be dropped, not passed. Round 10 made panics in this path
		// fail-closed (ret=1) but parse errors still returned 0 (NF_ACCEPT),
		// silently bypassing every policy layer for malformed/truncated
		// packets (R40.3).
		//
		// R111: this is the cheapest packet an attacker can send, and it is
		// exactly the shape of every crafted-packet attack this project has
		// hardened (IPv6 extension headers R79, IPv4 fragments R80, AH R92,
		// carriers R102/R104). It used to leave NO forensic artifact — no
		// pcap record, no audit event, no /admin/blocks entry — so the one
		// traffic class an operator most needs to reconstruct was the one the
		// evidence plane skipped. The payload IS captured here (the bytes are
		// on the wire, and pcap decodes them regardless of whether the
		// firewall's parser understood them), the audit record carries the
		// size, and the reason is the same constant the counter uses.
		reason := "unparseable packet — dropped"
		tid := newTraceID()
		pi := &packet.PacketInfo{PacketSize: len(*attr.Payload)}
		e.countProcessed("")
		e.countBlocked(reason)
		slog.Warn("unparseable packet dropped (fail-closed)",
			"error", redact.Truncate(err.Error(), maxPanicLogText),
			"packet_size", len(*attr.Payload), "trace_id", tid)
		e.captureBlocked(*attr.Payload)
		e.recordBlock(pi, reason, tid)
		e.logAudit("packet_block", tid, pi, reason)
		return 1
	}

	result := e.evaluatePacket(pi, len(*attr.Payload))
	if result.Allowed {
		return 0
	}
	// Capture blocked packet to pcap if enabled
	e.captureBlocked(*attr.Payload)
	return 1
}

// captureBlocked writes a blocked packet to the pcap evidence plane and reports
// a persistent failure through the shared per-text gate (R96.3).
//
// One implementation for every block path (R111): the evaluated block and the
// two uninspectable drops. Before this, the pcap write lived inline on the
// evaluated path only, so "which blocked packets are captured" depended on
// which branch dropped them.
func (e *Engine) captureBlocked(raw []byte) {
	if e.pcapWriter == nil {
		return
	}
	if err := e.pcapWriter.WriteBlock(raw); err != nil {
		e.logPcapWriteError(err)
		return
	}
	e.clearPcapWriteError()
}

// verdictSender is the minimal kernel-verdict surface the queue hook
// needs. *nfqueue.Nfqueue satisfies it implicitly; tests inject a fake
// recording what the firewall actually delivers (R49).
type verdictSender interface {
	SetVerdict(id uint32, verdict int) error
}

// handleQueuePacket is the go-nfqueue hook body, extracted from Run()
// so the verdict-delivery contract is testable (R49).
//
// go-nfqueue v1.3.2 contract (verified in the library's own integration
// tests and ExampleNfqueue_RegisterWithErrorFunc): the hook MUST call
// nf.SetVerdict(*attr.PacketID, verdict) itself — the hook's return value
// is RECEIVE-LOOP CONTROL, not a verdict (`if ret := fn(m); ret != 0 {
// return }` stops the socketCallback loop). Before R49 the hook returned
// the 0/1 decision without ever sending a verdict: the kernel was never
// told to accept/drop anything (queue saturated → all traffic dropped),
// and the first blocked packet (ret=1) killed the receive loop. R49 fixes
// both: every decision is delivered via SetVerdict, and the loop only
// stops when a verdict genuinely cannot be delivered.
func (e *Engine) handleQueuePacket(nf verdictSender, attr nfqueue.Attribute) int {
	if attr.PacketID == nil {
		// A verdict cannot be delivered without the packet ID. Stop the
		// receive loop (library contract: non-zero stops) — and record that
		// the firewall has stopped filtering (R95): the queue keeps no
		// listener after the stop, so every packet is dropped and the
		// self-report must say so.
		e.stopFiltering("nfqueue: attribute missing PacketID — cannot deliver verdict")
		return 1
	}

	decision := e.packetHandler(attr)

	verdict := nfqueue.NfAccept
	if decision != 0 {
		verdict = nfqueue.NfDrop
	}
	if err := nf.SetVerdict(*attr.PacketID, verdict); err != nil {
		// R95: a verdict-delivery failure (ENOBUFS on the netlink socket
		// under memory pressure, or a packet id the kernel no longer
		// honours) stops the receive loop. That is attacker-reachable — a
		// packet flood is what produces ENOBUFS — and used to leave
		// Running()==true forever, so a flood could permanently convert the
		// firewall into a non-filtering process that reports itself healthy.
		e.stopFiltering(fmt.Sprintf("nfqueue: failed to send verdict for packet %d: %v", *attr.PacketID, err))
		return 1
	}
	return 0 // keep the receive loop alive
}

// errLogInterval bounds how often the SAME evidence-plane failure text may be
// logged (R96.3). Long enough that a sustained outage is one line per window in
// an operator's log stream, short enough that the outage is never stale.
const errLogInterval = 10 * time.Second

// maxPanicLogText bounds a recovered panic value before it becomes a log
// attribute (R110). A panic value is arbitrary — a library panic routinely
// carries the buffer or document it was processing — and R98 established the
// rule on the syncer's recover path while the engine's two sites echoed it
// whole (measured: a 1 MiB panic value produced a 1,048,616-byte log line).
// Matches the syncer's maxLogErrorText.
const maxPanicLogText = 2048

// errGate suppresses repeats of the same error TEXT for a window.
//
// The first occurrence of a distinct text is reported immediately; the same text
// is then suppressed for the window; a CHANGED text is reported immediately, so
// a transition from one outage mode to another stays visible (R96.3). clear()
// re-arms reporting after a success so a recurrence is not silently swallowed.
//
// A single implementation serves every per-packet failure reporter (pcap and
// audit): the guard class belongs in one place, or a later consumer inherits
// only part of it (R107 — R96.3 fixed the pcap branch and the audit branch
// beside it kept logging one line per packet).
type errGate struct {
	mu     sync.Mutex
	window time.Duration // 0 = errLogInterval
	text   string
	at     time.Time
	active atomic.Bool // fast path: false on a healthy hot path
}

// shouldLog reports whether text must be logged now, and records it.
func (g *errGate) shouldLog(text string) bool {
	window := g.window
	if window <= 0 {
		window = errLogInterval
	}
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if text == g.text && now.Sub(g.at) < window {
		return false
	}
	g.text = text
	g.at = now
	g.active.Store(true)
	return true
}

// clear re-arms reporting after a successful write. The atomic fast path keeps
// the healthy hot path free of a mutex acquisition: the lock is taken only
// while a failure is latched.
func (g *errGate) clear() {
	if !g.active.Load() {
		return
	}
	g.mu.Lock()
	g.text = ""
	g.at = time.Time{}
	g.active.Store(false)
	g.mu.Unlock()
}

// logPcapWriteError reports a pcap write failure without turning a persistent
// one into a per-packet log flood (R96.3).
func (e *Engine) logPcapWriteError(err error) {
	if e.pcapErrGate.shouldLog(err.Error()) {
		slog.Warn("pcap write failed", "error", err.Error())
	}
}

// clearPcapWriteError re-arms pcap failure reporting after a successful write
// (R96.3), so a failure that recurs after recovery is reported again instead of
// being suppressed for the rest of the process's life.
func (e *Engine) clearPcapWriteError() { e.pcapErrGate.clear() }

// logAuditWriteError reports an audit write failure without turning a
// persistent one into a per-packet log flood (R107).
//
// logAudit is called for EVERY packet — allow and block — so an unthrottled
// warning here is a per-PACKET line on the NFQUEUE receive goroutine: the exact
// harm R96.3 fixed one branch over for pcap, where the failure is at least
// limited to blocked packets. The audit logger bounds its own rotation ATTEMPTS
// (R107 in internal/audit), and the error it returns while the window is closed
// has a constant text, so this gate reports the outage once per window instead
// of once per packet.
func (e *Engine) logAuditWriteError(err error) {
	if e.auditErrGate.shouldLog(err.Error()) {
		slog.Warn("audit log write failed", "error", err.Error())
	}
}

// saveState persists the engine's block stats to a JSON file.
func (e *Engine) saveState() {
	if e.statePath == "" {
		return
	}
	e.blockStatsMu.RLock()
	stats := make(map[string]int64, len(e.blockStats))
	for k, v := range e.blockStats {
		stats[k] = v
	}
	e.blockStatsMu.RUnlock()
	if err := persist.SaveState(e.statePath, &persist.EngineState{BlockStats: stats}); err != nil {
		slog.Warn("failed to persist state", "path", e.statePath, "error", err)
	}
}

// restoreState loads previously persisted state into the engine.
func (e *Engine) restoreState() {
	if e.statePath == "" {
		return
	}
	state, err := persist.LoadState(e.statePath)
	if err != nil {
		slog.Warn("failed to load persisted state", "path", e.statePath, "error", err)
		return
	}
	if state == nil || len(state.BlockStats) == 0 {
		return
	}
	e.blockStatsMu.Lock()
	for k, v := range state.BlockStats {
		// Fold on the way in (R93): a state file written by an older build (or
		// one an attacker influenced) carries raw keys, and a map restored
		// already full of them drops every new reason from the first packet
		// after startup. Accumulating rather than assigning also merges the
		// folded duplicates correctly.
		key := blockStatKey(k)
		if _, known := e.blockStats[key]; known || len(e.blockStats) < maxBlockStatsReasons {
			e.blockStats[key] += v
		}
	}
	e.blockStatsMu.Unlock()
	slog.Info("restored block stats from state file", "count", len(state.BlockStats))
}

// setLifecycle records the run context/cancel func so Stop() can
// cancel the NFQUEUE loop. Guarded by lifecycleMu: Run() assigns on
// the main goroutine while the signal-handler goroutine may call
// Stop() concurrently — a plain field would race (R50).
func (e *Engine) setLifecycle(ctx context.Context, cancel context.CancelFunc) {
	e.lifecycleMu.Lock()
	e.ctx = ctx
	e.cancel = cancel
	e.lifecycleMu.Unlock()
}

// stopFiltering records that the NFQUEUE receive loop is about to return.
//
// R95: go-nfqueue's socketCallback returns on a non-zero hook/error-func
// result, and its deferred unbind removes the queue handler — netfilter then
// has no listener, so every queued packet is dropped. That is a total outage,
// and before this round the engine kept reporting Running()==true for the
// life of the process: /admin/health answered {"status":"ok"} and no
// supervisor ever restarted the firewall. Clearing `running` here is what
// makes the self-report match the state, and the log line says what happened
// so the outage is visible in the log stream as well as on the probe.
func (e *Engine) stopFiltering(reason string) {
	e.running.Store(false)
	slog.Error("firewall is NO LONGER FILTERING: "+reason+
		" — the NFQUEUE receive loop stopped and the queue has no listener, so the kernel drops every queued packet; "+
		"/admin/health now reports degraded (503) and the process needs a restart",
		"engine_started", e.started.Load())
}

// handleReceiveError is the go-nfqueue error function body, extracted from
// Run() so the receive-loop stop decision is testable without a kernel queue.
//
// The library's contract (v1.3.2 socketCallback): a non-zero return STOPS the
// receive loop and the deferred unbind removes the queue handler, after which
// netfilter has no listener and drops every queued packet. A transient
// netlink error (read timeout) must therefore keep processing, and a
// non-transient one must stop — and, R95, must leave the engine's own state
// saying so (Running()), or a stopped loop is indistinguishable from a healthy
// one through /admin/health.
func (e *Engine) handleReceiveError(err error) int {
	// Mirror the error semantics of the deprecated nf.Register:
	// transient netlink errors (timeouts) continue processing,
	// everything else stops the receive loop.
	if opError, ok := err.(*netlink.OpError); ok {
		if opError.Timeout() || opError.Temporary() {
			return 0
		}
	}
	e.stopFiltering(fmt.Sprintf("nfqueue receive error: %v", err))
	return 1
}

// Run starts the NFQUEUE listener on the given queue number.
func (e *Engine) Run(queueNum uint16) error {
	// Record that the operator asked this engine to filter BEFORE any
	// fallible step (R95): from here on, "not running" means the firewall
	// stopped, not that it has not started yet — the distinction
	// /admin/health needs to report a degraded posture instead of "ok".
	e.started.Store(true)

	// Restore state from previous run
	e.restoreState()

	ctx, cancel := context.WithCancel(context.Background())
	e.setLifecycle(ctx, cancel)

	cfg := nfqueue.Config{
		NfQueue:      queueNum,
		MaxPacketLen: 65535,
		MaxQueueLen:  1024,
		Copymode:     nfqueue.NfQnlCopyPacket,
	}

	nf, err := nfqueue.Open(&cfg)
	if err != nil {
		cancel()
		return fmt.Errorf("opening NFQUEUE %d: %w", queueNum, err)
	}

	e.running.Store(true)

	if err := nf.RegisterWithErrorFunc(ctx, func(attr nfqueue.Attribute) int {
		// The hook return value is receive-loop control, NOT the verdict
		// (go-nfqueue v1.3.2): handleQueuePacket delivers the decision to
		// the kernel via SetVerdict and returns 0 to keep the loop alive
		// (R49 — before the fix the kernel was never verdicted and the
		// first blocked packet terminated the receive loop).
		return e.handleQueuePacket(nf, attr)
	}, e.handleReceiveError); err != nil {
		nf.Close()
		e.running.Store(false)
		cancel()
		return fmt.Errorf("registering NFQUEUE handler: %w", err)
	}

	go func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				e.saveState()
				return
			case <-ticker.C:
				e.conntrack.Expire()
				e.ratelimit.Cleanup(5 * time.Minute)
				e.saveState()
			}
		}
	}()

	<-ctx.Done()
	nf.Close()
	e.running.Store(false)
	return nil
}

// Stop gracefully shuts down the NFQUEUE listener.
func (e *Engine) Stop() {
	e.lifecycleMu.RLock()
	cancel := e.cancel
	e.lifecycleMu.RUnlock()
	if cancel != nil {
		cancel()
	}
}
