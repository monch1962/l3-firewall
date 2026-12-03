package opa

import (
	"time"

	"github.com/monch1962/l3-firewall/internal/packet"
)

// PacketInfo mirrors the packet fields fed into OPA evaluation.
// Uses packet.TCPFlags and packet.FragmentInfo directly (DRY — avoids duplicating
// identical type definitions from the packet package).
type PacketInfo struct {
	SrcIP      string              `json:"src_ip"`
	DstIP      string              `json:"dst_ip"`
	Protocol   string              `json:"protocol"`
	SrcPort    uint16              `json:"src_port"`
	DstPort    uint16              `json:"dst_port"`
	TCPFlags   packet.TCPFlags     `json:"tcp_flags"`
	ICMPType   *uint8              `json:"icmp_type"`
	ICMPCode   *uint8              `json:"icmp_code"`
	Fragment   packet.FragmentInfo `json:"fragment"`
	PacketSize int                 `json:"packet_size"`

	// R102 encapsulation plane. Encapsulated/EncapsulationJudged are always
	// emitted (a Rego rule comparing an absent key is undefined, not false, so
	// an omitted field would silently disable the rule it gates). Protocol
	// above carries the inner L4 when the inner packet was judged;
	// OuterProtocol preserves the carrier name RULE 9's blocked_protocols
	// matches.
	Encapsulated        bool   `json:"encapsulated"`
	Encapsulation       string `json:"encapsulation"`
	OuterProtocol       string `json:"outer_protocol,omitempty"`
	EncapsulationJudged bool   `json:"encapsulation_judged"`
	// ExtChainUnresolved reports an IPv6 next-header chain past the walk
	// budget: no L4 fields were resolved, so RULE 11d denies fail-closed.
	ExtChainUnresolved bool `json:"ext_chain_unresolved"`
	// R103: the innermost packet's addresses when an encapsulation carrier was
	// judged. src_ip/dst_ip remain the carrier endpoints; these are the
	// addresses the decapsulating host delivers, and thus what the blocklist
	// and connection tracking judge. Omitted on a plain packet.
	InnerSrcIP string `json:"inner_src_ip,omitempty"`
	InnerDstIP string `json:"inner_dst_ip,omitempty"`
}

// ConnectionInfo holds connection tracking state for OPA input.
type ConnectionInfo struct {
	Established   bool     `json:"established"`
	TCPState      string   `json:"tcp_state"`
	PacketsInFlow int64    `json:"packets_in_flow"`
	AgeMs         int64    `json:"age_ms"`
	RecentPorts   []uint16 `json:"recent_ports"`
}

// RateInfo holds per-source rate tracking for OPA input.
type RateInfo struct {
	SrcIPpps       float64 `json:"src_ip_pps"`
	SrcIPbps       float64 `json:"src_ip_bps"`
	SrcPortPPS     float64 `json:"src_port_pps"`      // PPS to a specific destination port
	SrcPortBPS     float64 `json:"src_port_bps"`      // BPS to a specific destination port
	NewConnsPerSec float64 `json:"new_conns_per_sec"` // New connections/sec from this source
}

// TimeInfo holds current UTC time fields for time-based policy evaluation.
type TimeInfo struct {
	UtcHour int `json:"utc_hour"` // 0-23, current hour in UTC
	UtcDay  int `json:"utc_day"`  // 0=Sunday, 6=Saturday
}

// GeoInfo holds GeoIP country information for the packet's endpoints.
type GeoInfo struct {
	SrcCountry string `json:"src_country,omitempty"` // ISO 3166-1 alpha-2
	DstCountry string `json:"dst_country,omitempty"` // ISO 3166-1 alpha-2
}

// Input is the complete OPA input document.
type Input struct {
	Packet     PacketInfo     `json:"packet"`
	Connection ConnectionInfo `json:"connection"`
	Rate       RateInfo       `json:"rate"`
	Time       TimeInfo       `json:"time"`
	Geo        GeoInfo        `json:"geo,omitempty"`
}

// BuildInput constructs the OPA input from parsed packet info, rate data,
// connection state, TCP state string, per-port rate, new connection rate,
// recent destination ports for port-scan detection, and the flow's REAL packet
// count and age.
//
// flowPackets and flowAgeMs are connection-tracking facts, not decoration:
// ConnectionInfo documents both fields and opa-policies/l3.rego advertises them
// in its input contract (line 9). R92: pre-fix this builder hardcoded
// PacketsInFlow to 1 and never set AgeMs (always 0), so any policy rule keyed
// on either — "block flows with packets_in_flow > N", "block flows older than
// age_ms" — was silently dead, the R76/R77 dead-input class (R76 noticed the
// two fields and never fixed them). They are parameters rather than constants
// so a caller cannot forget them and cannot re-introduce the fiction.
func BuildInput(pi *packet.PacketInfo, pps, bps float64, established bool, tcpState string,
	portPPS, portBPS, newConnRate float64, recentPorts []uint16,
	flowPackets, flowAgeMs int64) *Input {
	now := time.Now().UTC()
	input := &Input{
		Packet: PacketInfo{
			SrcIP:      pi.SrcIP,
			DstIP:      pi.DstIP,
			Protocol:   pi.Protocol,
			SrcPort:    pi.SrcPort,
			DstPort:    pi.DstPort,
			TCPFlags:   pi.TCPFlags,
			ICMPType:   pi.ICMPType,
			ICMPCode:   pi.ICMPCode,
			Fragment:   pi.Fragment,
			PacketSize: pi.PacketSize,

			Encapsulated:        pi.Encapsulated,
			Encapsulation:       pi.Encapsulation,
			OuterProtocol:       pi.OuterProtocol,
			EncapsulationJudged: pi.EncapsulationJudged,
			ExtChainUnresolved:  pi.ExtChainUnresolved,
			InnerSrcIP:          pi.InnerSrcIP,
			InnerDstIP:          pi.InnerDstIP,
		},
		Connection: ConnectionInfo{
			Established:   established,
			TCPState:      tcpState,
			PacketsInFlow: flowPackets,
			AgeMs:         flowAgeMs,
		},
		Rate: RateInfo{
			SrcIPpps:       pps,
			SrcIPbps:       bps,
			SrcPortPPS:     portPPS,
			SrcPortBPS:     portBPS,
			NewConnsPerSec: newConnRate,
		},
		Time: TimeInfo{
			UtcHour: now.Hour(),
			UtcDay:  int(now.Weekday()),
		},
	}

	if len(recentPorts) > 0 {
		input.Connection.RecentPorts = make([]uint16, len(recentPorts))
		copy(input.Connection.RecentPorts, recentPorts)
	}

	return input
}
