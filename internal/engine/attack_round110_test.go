// Red-team security hardening Round 110 — the panic-recovery log path.
//
// R10 modelled a panic in post-decision cleanup (a panicking PcapWriter) and
// made the engine fail CLOSED on it. R96.3/R107 then bounded the pcap and audit
// *error* logs to once per window, and R98 bounded the syncer's recovered panic
// value — but the engine's two recover sites kept both defects: one line per
// packet, echoing the panic value whole. A panic value is arbitrary (a library
// panic can carry the buffer it was processing), and a panic that is
// deterministic for one packet shape is inherently per-packet — exactly the
// log-flood class R96.3/R107 measured at ~83k lines/s on the verdict goroutine.
package engine

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/florianl/go-nfqueue"
	"github.com/monch1962/l3-firewall/internal/conntrack"
	"github.com/monch1962/l3-firewall/internal/opa"
	"github.com/monch1962/l3-firewall/internal/ratelimit"
)

// attrHandler records every rendered log line INCLUDING attribute values, so a
// test can measure how much attacker-influenced text reached the log stream.
type attrHandler struct {
	mu    sync.Mutex
	lines []string
}

func (h *attrHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *attrHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool {
		b.WriteString(" ")
		b.WriteString(a.Key)
		b.WriteString("=")
		b.WriteString(fmt.Sprintf("%v", a.Value.Any()))
		return true
	})
	h.mu.Lock()
	h.lines = append(h.lines, b.String())
	h.mu.Unlock()
	return nil
}
func (h *attrHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *attrHandler) WithGroup(string) slog.Handler      { return h }

func (h *attrHandler) matching(sub string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, l := range h.lines {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return out
}

// hugePanicWriter panics with a 1 MiB value — the shape a library panic takes
// when it carries the buffer it was processing.
type hugePanicWriter struct{ payload string }

func (w *hugePanicWriter) WriteBlock([]byte) error { panic(w.payload) }

// panickingEvaluator panics on every evaluation, modelling a panic inside the
// evaluation pipeline (the second recover site).
type panickingEvaluator struct{ payload string }

func (p *panickingEvaluator) Evaluate(*opa.Input) (*opa.Result, error) { panic(p.payload) }

func newPanicTestEngine(pw PcapWriter, ev opa.Evaluator) *Engine {
	return New(ev, conntrack.NewTable(conntrack.DefaultConfig()),
		ratelimit.NewLimiter(0, 0),
		true, false, nil, nil, nil, nil, pw, "", nil)
}

// ── R110.2a: a persistent pcap panic logs once per window, not per packet ──
func TestAttack_PersistentPcapPanicLogsOncePerWindow(t *testing.T) {
	h := &attrHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(h))
	defer slog.SetDefault(prev)

	eng := newPanicTestEngine(&panicPcapWriter{}, nil)
	raw := buildTestTCPPacket(net.ParseIP("10.0.0.1"), net.ParseIP("8.8.8.8"), 12345, 22, true, false, false, false)
	id := uint32(1)
	attr := nfqueue.Attribute{Payload: &raw, PacketID: &id}

	const packets = 300
	for i := 0; i < packets; i++ {
		if got := eng.packetHandler(attr); got != 1 {
			t.Fatalf("packetHandler verdict = %d (want 1 = DROP): a panic must stay fail-closed", got)
		}
	}

	lines := h.matching("panic recovered in packet handler")
	if len(lines) == 0 {
		t.Fatal("the panic was never logged — the recovery must stay visible")
	}
	if len(lines) > 2 {
		t.Errorf("%d 'panic recovered' lines for %d blocked packets: a persistent panic floods the log "+
			"stream on the verdict goroutine (want at most 2: first occurrence, then one per window)", len(lines), packets)
	}
}

// ── R110.2b: the recovered panic value must be bounded before it is logged ──
func TestAttack_PanicValueBoundedInLog(t *testing.T) {
	h := &attrHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(h))
	defer slog.SetDefault(prev)

	payload := strings.Repeat("A", 1<<20) // 1 MiB panic value
	eng := newPanicTestEngine(&hugePanicWriter{payload: payload}, nil)
	raw := buildTestTCPPacket(net.ParseIP("10.0.0.1"), net.ParseIP("8.8.8.8"), 12345, 22, true, false, false, false)
	id := uint32(1)
	attr := nfqueue.Attribute{Payload: &raw, PacketID: &id}
	eng.packetHandler(attr)

	lines := h.matching("panic recovered in packet handler")
	if len(lines) == 0 {
		t.Fatal("the panic was never logged — the recovery must stay visible")
	}
	for _, l := range lines {
		if len(l) > 8<<10 {
			t.Errorf("panic log line is %d bytes — the panic value reached the log stream unbounded "+
				"(a library panic can carry a whole buffer)", len(l))
		}
	}
	if !strings.Contains(strings.Join(lines, "\n"), "bytes]") {
		t.Errorf("bounded panic line carries no size marker; got %q", lines[0][:min(len(lines[0]), 200)])
	}
}

// ── R110.2c: the evaluation-pipeline recover site has the same contract ──
func TestAttack_PersistentEvaluatePanicLogsOncePerWindow(t *testing.T) {
	h := &attrHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(h))
	defer slog.SetDefault(prev)

	eng := newPanicTestEngine(nil, &panickingEvaluator{payload: "boom in the evaluator"})
	raw := buildTestTCPPacket(net.ParseIP("10.0.0.1"), net.ParseIP("8.8.8.8"), 12345, 22, true, false, false, false)
	id := uint32(1)
	attr := nfqueue.Attribute{Payload: &raw, PacketID: &id}

	const packets = 300
	for i := 0; i < packets; i++ {
		if got := eng.packetHandler(attr); got != 1 {
			t.Fatalf("packetHandler verdict = %d (want 1 = DROP): an evaluation panic must stay fail-closed", got)
		}
	}

	lines := h.matching("panic in evaluatePacket")
	if len(lines) == 0 {
		t.Fatal("the evaluation panic was never logged — the recovery must stay visible")
	}
	if len(lines) > 2 {
		t.Errorf("%d 'panic in evaluatePacket' lines for %d packets: a deterministic evaluation panic "+
			"floods the log stream (want at most 2)", len(lines), packets)
	}
}
