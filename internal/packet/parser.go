// Package packet provides L3/L4 packet header parsing using gopacket.
package packet

import (
	"encoding/binary"
	"fmt"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// TCPFlags represents the TCP control flags present in a packet.
type TCPFlags struct {
	SYN bool `json:"syn"`
	ACK bool `json:"ack"`
	RST bool `json:"rst"`
	FIN bool `json:"fin"`
}

// FragmentInfo holds IP fragmentation information.
type FragmentInfo struct {
	IsFragment    bool `json:"is_fragment"`
	MoreFragments bool `json:"more_fragments"`
	Offset        int  `json:"offset"` // fragment offset in 8-byte units
	// L4Incomplete reports a packet that MUST carry an L4 header but does not
	// (R80): a first fragment (offset 0) short of its protocol's minimum
	// header size, at either address family. No L4-keyed rule can judge such a
	// packet — it has no ports, flags or ICMP type on the wire — while the
	// destination reassembles the datagram and processes the segment (the
	// classic RFC 1858 tiny-fragment firewall evasion). The shipped policy
	// denies it (fail-closed on input that cannot be judged, the R40.3/R49
	// doctrine for uninspectable packets).
	//
	// Always false for a NON-first fragment (offset > 0): an L4 header is not
	// expected on the wire there — the datagram's FIRST fragment carries it and
	// is judged there. Marking continuation fragments would deny every
	// legitimate fragmented datagram.
	L4Incomplete bool `json:"l4_incomplete"`
}

// IPv6ExtHeaderType is a string representation of an IPv6 extension header.
type IPv6ExtHeaderType string

// PacketInfo holds all parsed fields from a single L3/L4 packet.
type PacketInfo struct {
	SrcMAC         string              `json:"src_mac,omitempty"` // source MAC address
	DstMAC         string              `json:"dst_mac,omitempty"` // destination MAC address
	SrcIP          string              `json:"src_ip"`
	DstIP          string              `json:"dst_ip"`
	Protocol       string              `json:"protocol"` // "TCP", "UDP", "ICMP", "ICMPv6", "IP-<n>"
	SrcPort        uint16              `json:"src_port"` // 0 for non-TCP/UDP
	DstPort        uint16              `json:"dst_port"` // 0 for non-TCP/UDP
	TCPFlags       TCPFlags            `json:"tcp_flags"`
	ICMPType       *uint8              `json:"icmp_type"` // nil for non-ICMP
	ICMPCode       *uint8              `json:"icmp_code"` // nil for non-ICMP
	Fragment       FragmentInfo        `json:"fragment"`
	PacketSize     int                 `json:"packet_size"`
	IPv6ExtHeaders []IPv6ExtHeaderType `json:"ipv6_ext_headers"`

	// Encapsulated reports that this packet's payload is ANOTHER IP datagram
	// (or an opaque tunnel transport) rather than an L4 header (R102).
	//
	// The firewall inspects the OUTER header at NFQUEUE, but the decapsulating
	// host/router strips the carrier and processes the INNER packet: the port,
	// flag, ICMP-type and state rules are all keyed on fields the outer header
	// does not carry, so a carrier protocol was a fail-open wrapper — one
	// prepended IPIP/GRE/6in4 header made a blocked port 22 SYN pass every
	// L4-keyed deny rule (the R79/R80/R92 wrapper class, one plane out).
	Encapsulated bool `json:"encapsulated"`
	// OuterProtocol is the carrier protocol name whenever the packet is
	// encapsulated ("IP-4", "IP-41", "IP-47", "IP-50", ...) — the name RULE 9's
	// `blocked_protocols` matches, preserved from R92 so an operator's
	// carrier blocklist keeps working when Protocol reports the inner L4
	// (omitted on a plain packet, where Protocol IS the outer protocol).
	OuterProtocol string `json:"outer_protocol,omitempty"`
	// Encapsulation names the innermost carrier reached ("IPv4-in-IPv4",
	// "IPv6-in-IP", "GRE", "ESP", "EtherIP", "IPComp", "L2TP"). Empty when the
	// packet is not encapsulated — always emitted so the policy sees a defined
	// value.
	Encapsulation string `json:"encapsulation"`
	// EncapsulationJudged reports whether the INNER packet's L4 header was
	// read — Protocol/SrcPort/DstPort/TCPFlags/ICMPType/ICMPCode then describe
	// the inner packet, which is what the destination processes, so the
	// ordinary L4 rules judge it. False when the carrier is opaque (ESP,
	// IPComp, EtherIP, L2TP), the inner header is truncated/malformed, the
	// inner packet is itself a carrier beyond the nesting budget, or GRE
	// carries routing fields/protocols this parser cannot resolve — the
	// shipped policy denies that state fail-closed (RULE 11c).
	EncapsulationJudged bool `json:"encapsulation_judged"`
	// ExtChainUnresolved reports an IPv6 next-header chain that exceeded
	// maxIPv6ChainHops without reaching an L4 terminator (R102). The chain
	// walk is attacker-priced, so it is bounded; a chain past the budget has
	// no L4 fields this parser reports, so the shipped policy denies it
	// fail-closed (RULE 11d).
	ExtChainUnresolved bool `json:"ext_chain_unresolved"`
	// InnerSrcIP/InnerDstIP are the addresses of the INNERMOST packet when
	// this packet is an encapsulation carrier whose inner L3 header was
	// resolved (R103). The decapsulating host delivers the inner packet, so
	// the blocklist and connection tracking judge these addresses; SrcIP/
	// DstIP keep the carrier endpoints for logs and forensics. Empty on a
	// plain packet or when the carrier is opaque/unjudged.
	InnerSrcIP string `json:"inner_src_ip,omitempty"`
	InnerDstIP string `json:"inner_dst_ip,omitempty"`
	// EncapsulationChain lists every carrier protocol hop this packet
	// traversed, OUTERMOST first, named by protocolName (the same vocabulary
	// blocked_protocols uses: a bare GRE packet reports protocol "IP-47").
	//
	// R104: RULE 9's carrier block originally matched only OuterProtocol, the
	// OUTERMOST header, so "forbid GRE outright" was defeated by prepending one
	// IPIP header — the GRE survived only in Encapsulation (the INNERMOST
	// name), which RULE 9 never consulted. Recording every hop closes that:
	// the policy can block any level of a nested chain.
	EncapsulationChain []string `json:"encapsulation_chain,omitempty"`
}

// ParsePacket decodes a raw IP packet (IPv4 or IPv6) and returns parsed fields.
// Returns an error if the packet is too short or cannot be decoded.
func ParsePacket(raw []byte) (*PacketInfo, error) {
	return parsePacketDepth(raw, 0)
}

// parsePacketDepth is ParsePacket with an encapsulation-nesting depth.
//
// depth > 0 means the call is judging an INNER packet carried by a tunnel
// protocol (R102). The budget bounds both the attacker-controlled work and the
// recursion: past maxEncapsulationDepth the inner packet is reported as
// encapsulated-but-unjudged, which the shipped policy denies fail-closed
// (RULE 11c) — the same posture RULE 11b takes for an L4 header that is not on
// the wire.
func parsePacketDepth(raw []byte, depth int) (*PacketInfo, error) {
	if len(raw) < 1 {
		return nil, fmt.Errorf("packet too short: %d bytes", len(raw))
	}

	// Detect IP version from the first nibble of the raw packet.
	version := raw[0] >> 4

	switch version {
	case 4:
		return parseIPv4PacketDepth(raw, depth)
	case 6:
		return parseIPv6PacketDepth(raw, depth)
	default:
		return nil, fmt.Errorf("unsupported IP version: %d", version)
	}
}

func parseIPv4PacketDepth(raw []byte, depth int) (*PacketInfo, error) {
	if len(raw) < 20 {
		return nil, fmt.Errorf("IPv4 packet too short: %d bytes", len(raw))
	}

	// Decode ONLY the IP header with gopacket (R102). gopacket recursively
	// decodes whatever the protocol number points at, so handing it the whole
	// packet let an attacker choose how much work this parser does: a
	// 3000-deep IPv4-in-IPv4 nest measured 580 us per packet (vs 1 us baseline)
	// purely inside gopacket's decoder, on the NFQUEUE receive goroutine. Every
	// field we take from the layer (addresses, protocol, IHL, fragment
	// offset/flags) lives in the header; the L4 fields were already read from
	// the raw bytes below (R79/R80 doctrine). The slice length is IHL*4 so a
	// legitimate packet carrying IP options still decodes.
	hdrLen := int(raw[0]&0x0f) * 4
	if hdrLen < ipv4HeaderLen || hdrLen > len(raw) {
		hdrLen = ipv4HeaderLen
	}
	packet := gopacket.NewPacket(raw[:hdrLen], layers.LayerTypeIPv4, gopacket.Default)
	if packet == nil {
		return nil, fmt.Errorf("failed to decode IPv4 packet")
	}

	ipv4Layer := packet.Layer(layers.LayerTypeIPv4)
	if ipv4Layer == nil {
		return nil, fmt.Errorf("no IPv4 layer found")
	}
	ipv4, ok := ipv4Layer.(*layers.IPv4)
	if !ok {
		return nil, fmt.Errorf("failed to cast IPv4 layer")
	}

	srcMAC, dstMAC := extractMAC(packet)

	info := &PacketInfo{
		SrcMAC:     srcMAC,
		DstMAC:     dstMAC,
		SrcIP:      ipv4.SrcIP.String(),
		DstIP:      ipv4.DstIP.String(),
		PacketSize: len(raw),
		Fragment: FragmentInfo{
			IsFragment:    ipv4.FragOffset > 0 || ipv4.Flags&layers.IPv4MoreFragments != 0,
			MoreFragments: ipv4.Flags&layers.IPv4MoreFragments != 0,
			Offset:        int(ipv4.FragOffset),
		},
	}

	// Populate L4 fields from the RAW bytes at IHL*4 — the offset the
	// destination's reassembled datagram carries its L4 header at.
	//
	// R80: the pre-R80 path used gopacket's DECODED layers (populateL4), and
	// gopacket refuses to decode the L4 layer of ANY fragmented IPv4 packet
	// (MF set or offset > 0). A FIRST fragment (offset 0, MF set) whose
	// payload begins with a complete TCP header was therefore reported as
	// protocol "TCP" with src_port/dst_port 0 and every flag false: every
	// L4-keyed rule (blocked_ports, source-port filtering, SYN flood, port
	// scan, protocol anomaly, state violation, ICMP type/code) went inert
	// while the destination reassembled the datagram and delivered the
	// unchanged segment — the R79.2 class on the IPv4 plane, which R79 fixed
	// for IPv6 only. Reading the bytes the kernel acts on, at the same offset
	// the IPv6 chain walk resolves to behind a Fragment header with offset 0,
	// makes the two planes judge a fragmented packet identically.
	//
	// A NON-first fragment (offset > 0) carries only continuation data — no
	// L4 header is on the wire — so it keeps the protocol-only contract and is
	// NOT marked L4Incomplete: the datagram's first fragment is where the
	// header is judged, and marking continuations would deny every legitimate
	// fragmented datagram.
	if ipv4.FragOffset > 0 {
		info.Protocol = protocolName(ipv4.Protocol)
		return info, nil
	}
	// A malformed IHL (< 5) puts the L4 offset INSIDE the IP header, where
	// reading "ports" would fabricate them out of the IP header's own bytes
	// (measured pre-R80: gopacket rejected the layer, so the fields stayed
	// zero). Such a packet is uninspectable — the kernel drops it — so report
	// the protocol name only and mark it incomplete rather than inventing
	// evidence.
	l4Off := int(ipv4.IHL) * 4
	if l4Off < ipv4HeaderLen {
		info.Protocol = protocolName(ipv4.Protocol)
		info.Fragment.L4Incomplete = true
		return info, nil
	}
	// R92: walk AH (protocol 51). AH is valid on IPv4 as well as IPv6 (RFC
	// 4302 covers both), it is NOT encryption — the TCP/UDP header behind it
	// is in the clear — and it is the one IP-protocol header carrying a length
	// field before the L4 header. Pre-R92 it was reported as protocol "IP-51"
	// with ports 0 and every flag false, so ONE prepended AH made blocked_ports
	// and every other L4-keyed rule inert while a destination holding the SA
	// stripped the header and delivered the unchanged segment. IPv4 has no
	// HopByHop/Routing/DestOpt chain, so AH is the only hop to walk here (the
	// IPv6 walk in walkIPv6HeaderChain handles the same header inside a chain).
	l4Off, proto := skipAuthHeaders(raw, l4Off, ipv4.Protocol)
	populateL4FromBytes(info, raw, l4Off, proto, depth)
	return info, nil
}

// skipAuthHeaders advances off past every AH (RFC 4302) header that starts
// there and returns the resulting L4 offset and protocol.
//
// It returns off = -1 (the populateL4FromBytes "no L4 header on the wire"
// signal) when an AH header is itself truncated — the destination's IPsec
// layer rejects such a packet, so there is nothing to judge and nothing to
// fabricate.
func skipAuthHeaders(raw []byte, off int, proto layers.IPProtocol) (int, layers.IPProtocol) {
	for proto == layers.IPProtocolAH {
		if off+2 > len(raw) {
			return -1, proto
		}
		next := layers.IPProtocol(raw[off])
		off += authHeaderLen(raw[off+1])
		proto = next
	}
	return off, proto
}

// extHeaderTypes maps IPv6 extension-header protocol numbers to their name and
// length rule. The protocol-number key space is deliberate: the walk below reads
// the chain from the raw bytes, so it must map an on-the-wire protocol number
// (not a gopacket layer type) to a name.
//
// R92: the map originally carried only the four RFC 8200 extension headers R79
// enumerated, and the walk TREATS A MISSING ENTRY AS THE L4 TERMINATOR. AH (51)
// is an extension-header-shaped protocol with its own length field that hides a
// cleartext L4 header, so its absence made ONE prepended AH report protocol
// "IP-51" with ports 0 and every flag false — the R79.2 fail-open, one header
// shape over. Mobility (135), HIP (139) and Shim6 (140) use the same RFC 8200
// length convention and are included for the same reason.
var extHeaderTypes = map[layers.IPProtocol]extHeader{
	layers.IPProtocolIPv6HopByHop:    {"HopByHop", hdrExtLen8},
	layers.IPProtocolIPv6Routing:     {"Routing", hdrExtLen8},
	layers.IPProtocolIPv6Fragment:    {"Fragment", hdrExtLen8}, // length unused: fixed 8 bytes
	layers.IPProtocolIPv6Destination: {"Destination", hdrExtLen8},
	layers.IPProtocolAH:              {"AH", authHeaderLen},
	protoMobility:                    {"Mobility", hdrExtLen8},
	protoHIP:                         {"HIP", hdrExtLen8},
	protoShim6:                       {"Shim6", hdrExtLen8},
}

// Extension-header protocol numbers with no gopacket constant.
const (
	protoMobility layers.IPProtocol = 135 // RFC 6275
	protoHIP      layers.IPProtocol = 139 // RFC 7401
	protoShim6    layers.IPProtocol = 140 // RFC 5533
)

// maxEncapsulationDepth bounds how many nested carriers are judged (R102).
//
// Each level costs one header decode, so the budget is what keeps a nested
// tunnel from becoming an attacker-priced parse (measured pre-fix: a
// 3000-deep IPIP nest cost 580 us per packet inside gopacket's recursive
// decoder). Four levels covers every real deployment (IPIP inside GRE inside
// ... is already exotic); deeper nesting is reported encapsulated-but-unjudged
// and the shipped policy denies it fail-closed.
const maxEncapsulationDepth = 4

// maxIPv6ChainHops bounds the IPv6 next-header walk (R102). RFC 8200 expects
// each extension header at most once, and a realistic chain (HopByHop,
// Destination, Fragment, AH, Mobility/HIP/Shim6) is under ten hops. gopacket
// decodes every hop eagerly, so an unbounded chain was an attacker-priced parse
// (measured pre-fix: 4.29 ms for one 8000-hop packet, 2380x the baseline).
// Past the budget the chain is reported unresolved and the shipped policy
// denies it fail-closed (RULE 11d).
const maxIPv6ChainHops = 16

// maxReportedExtHeaders caps the informational extension-header name list
// (R102). Nothing in the policy reads it, and a per-hop string append is pure
// allocation on a per-packet path, so the list reports the first few hops.
const maxReportedExtHeaders = 8

// encapsulationCarriers maps an IP protocol number to the carrier name for
// protocols whose payload is ANOTHER IP datagram, or a tunnel transport this
// parser cannot read (R102).
//
// A carrier is a wrapper that hides the L4 header the way R79's IPv6 extension
// headers and R80's IP fragments did: the firewall sees only the outer header
// (protocol "IP-4", ports 0, flags false — every L4-keyed rule inert) while the
// decapsulating host strips the carrier and processes the inner segment. The
// set is enumerated rather than inferred because "unknown protocol number 41"
// was exactly what made the gap invisible (R92's lesson: the SET is the attack
// surface).
var encapsulationCarriers = map[layers.IPProtocol]string{
	layers.IPProtocolIPv4:  "IPv4-in-IPv4", // RFC 2003 (IPIP)
	layers.IPProtocol(41):  "IPv6-in-IP",   // 6in4 (RFC 4213) / IPv6-in-IPv6 (RFC 2473)
	layers.IPProtocolGRE:   "GRE",          // RFC 2784/2890, PPTP (RFC 2637)
	layers.IPProtocolESP:   "ESP",          // RFC 4303 — encrypted, uninspectable
	layers.IPProtocol(108): "IPComp",       // RFC 3173 — compressed, uninspectable
	layers.IPProtocol(97):  "EtherIP",      // RFC 3378 — carries an Ethernet frame
	layers.IPProtocol(115): "L2TP",         // RFC 3931 — carries a PPP session
}

// GRE header flags (RFC 2784 §2.1, RFC 2890 §2).
const (
	greChecksumPresent = 0x8000 // C: checksum + reserved (4 bytes)
	greRoutingPresent  = 0x4000 // R: source route entries (variable length)
	greKeyPresent      = 0x2000 // K: key (4 bytes)
	greSeqPresent      = 0x1000 // S: sequence number (4 bytes)
	greVersionMask     = 0x0007
	greProtoIPv4       = 0x0800
	greProtoIPv6       = 0x86DD
)

// extHeader is one extension-header shape: its policy-facing name and the rule
// that turns its second byte (Hdr Ext Len / AH Payload Len) into a total size.
type extHeader struct {
	name        string
	lengthBytes func(secondByte byte) int
}

// hdrExtLen8 is the RFC 8200 extension-header length: Hdr Ext Len counts 8-octet
// units NOT including the first 8 octets, so total = (len+1)*8 (>= 8).
func hdrExtLen8(b byte) int { return (int(b) + 1) * 8 }

// authHeaderLen is the RFC 4302 §2.2 AH length: the Payload Len field counts
// 32-bit words MINUS 2, so total = (len+2)*4 (12 bytes for a bare AH, up to 44
// with a 32-byte ICV, >= 8). It is deliberately NOT hdrExtLen8 — using the
// RFC 8200 formula here would land the L4 reader 12 bytes into the TCP header
// on a 20-byte AH and report ports 0 or garbage.
func authHeaderLen(b byte) int { return (int(b) + 2) * 4 }

const (
	// ipv4HeaderLen is the minimum IPv4 header size, i.e. IHL == 5.
	ipv4HeaderLen = 20
	// ipv6HeaderLen is the fixed IPv6 header size (RFC 8200 §3).
	ipv6HeaderLen = 40
	// ipv6FragmentHeaderLen is the fixed Fragment extension header size
	// (RFC 8200 §4.5) — it has no Hdr Ext Len field.
	ipv6FragmentHeaderLen = 8
	// Minimum L4 header sizes used before reading port/flag/type fields.
	tcpMinHeaderLen = 20
	udpHeaderLen    = 8
	// icmpMinHeaderLen is the ICMPv4/ICMPv6 minimum (type + code + checksum).
	icmpMinHeaderLen = 4
)

// ipv6HeaderChain is the result of following an IPv6 packet's next-header chain
// from the outer header to the encapsulated L4 protocol.
type ipv6HeaderChain struct {
	// L4Proto is the encapsulated L4 protocol — the protocol the policy keys on.
	L4Proto layers.IPProtocol
	// L4Offset is the byte offset of the L4 header, or -1 when the packet
	// carries no L4 header on the wire (non-first fragment, truncated or
	// extension-only chain). Without an L4 header there are no ports, flags or
	// ICMP type/code to report.
	L4Offset int
	// ExtHeaders names the extension headers traversed, outermost first, up to
	// maxReportedExtHeaders (R102 — the list is informational and the policy
	// never reads it, so its growth must not be attacker-priced).
	ExtHeaders []IPv6ExtHeaderType
	// Unresolved reports that the chain exceeded maxIPv6ChainHops without
	// reaching an L4 terminator (R102). No L4 header can then be reported, so
	// the shipped policy denies the packet fail-closed (RULE 11d).
	Unresolved bool
	// Fragment reports the fragment header state (zero value when the chain
	// carried no fragment header).
	Fragment FragmentInfo
}

// walkIPv6HeaderChain follows the IPv6 next-header chain and reports the L4
// protocol, its byte offset, the names of the extension headers traversed and
// the fragment state.
//
// It reads the RAW packet bytes instead of the decoded gopacket layers for two
// independent reasons, both of which are fail-open bypasses when ignored:
//
//  1. None of the four IPv6 extension-header layer types (*layers.IPv6HopByHop,
//     *layers.IPv6Routing, *layers.IPv6Destination, *layers.IPv6Fragment)
//     implements NextLayerType(). The pre-R79 walk asserted
//     `layer.(interface{ NextLayerType() gopacket.LayerType })`, which NEVER
//     succeeded: ipv6ProtoFromLayer was unreachable dead code and the L4
//     protocol stayed at ipv6.NextHeader — the extension header's OWN protocol
//     number (0/43/44/60). populateL4 then took its default branch.
//  2. gopacket does not decode the L4 layer behind every extension header
//     either: behind a Routing header (or a Fragment header) the decoded layer
//     set stops at the extension header, so even a correctly resolved protocol
//     would yield ports 0 and no flags from the layer lookup.
//
// Together those made ONE attacker-prepended extension header hide the L4
// header from every policy layer: a TCP SYN to blocked port 22 was reported as
// protocol "IP-0"/"IP-43"/"IP-44"/"IP-60" with SrcPort=DstPort=0 and all flags
// false, while the destination kernel strips the extension header and delivers
// the unchanged segment — every L4-keyed deny rule (blocked_ports, source-port
// filtering, SYN flood, port scan, protocol anomaly, state violation) went
// inert (R79.2).
//
// Per RFC 8200 the first byte of every extension header is its Next Header
// field, the second byte of HopByHop/Routing/Destination Options is Hdr Ext Len
// (total header size = (len+1)*8), and the Fragment header is a fixed 8 bytes
// whose Fragment Offset/More-Fragments live in bytes 2-3. Each hop advances by
// at least 8 bytes, so the walk always terminates.
func walkIPv6HeaderChain(raw []byte, first layers.IPProtocol) ipv6HeaderChain {
	chain := ipv6HeaderChain{L4Proto: first, L4Offset: -1, ExtHeaders: []IPv6ExtHeaderType{}}
	proto := first
	off := ipv6HeaderLen
	hops := 0

	for {
		ext, ok := extHeaderTypes[proto]
		if !ok {
			// L4 (or unrecognized) protocol terminator.
			chain.L4Proto = proto
			// R92: set the offset even when it is at/after the end of the
			// packet. populateL4FromBytes then reports "protocol known, header
			// absent" and marks L4Incomplete for a protocol that MUST carry an
			// L4 header (RULE 11b fails closed). Pre-R92 the offset was
			// withheld here (-1), which silently meant "no header expected".
			chain.L4Offset = off
			return chain
		}
		// R102: the hop budget. Every hop is work an attacker chooses, so a
		// chain that does not terminate within the budget is reported
		// unresolved (no L4 fields) and the policy fails closed. Withholding
		// the offset is deliberate: there is no trustworthy L4 offset.
		if hops >= maxIPv6ChainHops {
			chain.L4Proto = proto
			chain.Unresolved = true
			return chain
		}
		hops++
		if off >= len(raw) {
			// Truncated chain: the declared extension header is not on the
			// wire, so neither this firewall nor the destination can process
			// it. Report the declared protocol and no L4 fields.
			chain.L4Proto = proto
			return chain
		}
		if len(chain.ExtHeaders) < maxReportedExtHeaders {
			chain.ExtHeaders = append(chain.ExtHeaders, IPv6ExtHeaderType(ext.name))
		}

		next := layers.IPProtocol(raw[off])
		if proto == layers.IPProtocolIPv6Fragment {
			if off+ipv6FragmentHeaderLen > len(raw) {
				chain.L4Proto = proto
				return chain
			}
			flagsOffset := binary.BigEndian.Uint16(raw[off+2 : off+4])
			chain.Fragment = FragmentInfo{
				IsFragment:    true,
				MoreFragments: flagsOffset&1 == 1,
				Offset:        int(flagsOffset >> 3),
			}
			if chain.Fragment.Offset > 0 {
				// Non-first fragment: the remaining bytes are continuation
				// data, not an L4 header. Reading "ports" out of them would
				// invent evidence the destination never sees (and could block
				// or allow on payload bytes), so report the protocol only —
				// the same contract the IPv4 non-first-fragment path has.
				chain.L4Proto = next
				return chain
			}
			proto = next
			off += ipv6FragmentHeaderLen
			continue
		}
		if off+2 > len(raw) {
			chain.L4Proto = proto
			return chain
		}
		hlen := ext.lengthBytes(raw[off+1])
		proto = next
		off += hlen
	}
}

// populateL4FromBytes fills the L4 fields the policy keys on — protocol name,
// ports, TCP flags, ICMP type/code — directly from the packet bytes at off (the
// offset walkIPv6HeaderChain resolved, or IHL*4 for IPv4 since R80).
//
// It is the ONLY L4 population path for both address families: gopacket's
// decoded layers cannot be trusted for this job. For IPv6, gopacket does not
// decode the L4 layer behind an extension header; for IPv4, gopacket refuses to
// decode the L4 layer of ANY fragmented packet — including a FIRST fragment
// (offset 0, MF set) whose payload begins with the L4 header the destination
// reassembles and the kernel acts on (R79 and R80 respectively).
//
// off < 0, or a packet too short to hold the protocol's minimum header, sets
// the protocol name and leaves the remaining fields zero — the honest "no L4
// header on the wire" report. When a header IS expected at off but does not fit
// (off >= 0), Fragment.L4Incomplete is set so the policy can fail closed on a
// packet no L4-keyed rule can judge (R80: the RFC 1858 tiny-fragment evasion —
// the destination still reassembles and processes the segment). Partial fields
// are never reported: an incomplete header yields zeros, not invented ports.
func populateL4FromBytes(info *PacketInfo, raw []byte, off int, proto layers.IPProtocol, depth int) {
	info.Protocol = protocolName(proto)
	if off < 0 {
		// No L4 header is on the wire at all (non-first fragment, or a
		// truncated chain): nothing to report and nothing to expect.
		return
	}
	switch proto {
	case layers.IPProtocolTCP:
		if off+tcpMinHeaderLen > len(raw) {
			info.Fragment.L4Incomplete = true
			return
		}
		info.SrcPort = binary.BigEndian.Uint16(raw[off : off+2])
		info.DstPort = binary.BigEndian.Uint16(raw[off+2 : off+4])
		flags := raw[off+13]
		info.TCPFlags = TCPFlags{
			SYN: flags&0x02 != 0,
			ACK: flags&0x10 != 0,
			RST: flags&0x04 != 0,
			FIN: flags&0x01 != 0,
		}

	case layers.IPProtocolUDP:
		if off+udpHeaderLen > len(raw) {
			info.Fragment.L4Incomplete = true
			return
		}
		info.SrcPort = binary.BigEndian.Uint16(raw[off : off+2])
		info.DstPort = binary.BigEndian.Uint16(raw[off+2 : off+4])

	case layers.IPProtocolICMPv4, layers.IPProtocolICMPv6:
		// ICMPv6 is named separately from IPv4 "ICMP" so the shipped policy's
		// ICMP rules (keyed on protocol == "ICMP", thresholds tuned for IPv4
		// and for traffic such as NDP/router advertisements that IPv6 needs)
		// do not silently start policing ICMPv6 (R79).
		if off+icmpMinHeaderLen > len(raw) {
			info.Fragment.L4Incomplete = true
			return
		}
		t, c := raw[off], raw[off+1]
		info.ICMPType = &t
		info.ICMPCode = &c

	default:
		// R102: carrier protocols. The payload is another IP datagram (or an
		// opaque tunnel transport) rather than an L4 header, so the ordinary
		// rules have no fields to key on. Report the carrier and, where the
		// inner packet is in the clear, judge ITS L4 header — the bytes the
		// decapsulating host acts on.
		if name, ok := encapsulationCarriers[proto]; ok {
			info.Encapsulated = true
			info.Encapsulation = name
			info.OuterProtocol = info.Protocol
			// R104: record THIS hop before judging the inner packet, so the
			// chain is ordered outermost → innermost and a nested carrier's
			// hops are appended after it by mergeInnerPacket.
			info.EncapsulationChain = append(info.EncapsulationChain, protocolName(proto))
			info.EncapsulationJudged = judgeEncapsulatedInner(info, raw, off, proto, depth)
			if !info.EncapsulationJudged {
				// Nothing inner was resolved: Protocol keeps the carrier name
				// (RULE 9 blocklists a carrier by name) and no L4 field is
				// fabricated.
				info.Protocol = protocolName(proto)
			}
		}
	}
}

// judgeEncapsulatedInner reads ONE level of the inner packet carried by proto
// at off and fills info's L4 fields from it (R102). It reports whether the
// inner L4 shape was resolved.
//
// Returning false is the honest "the policy cannot judge this" answer: the
// carrier is opaque (ESP/IPComp/EtherIP/L2TP), the inner header is truncated or
// malformed, the nesting budget is exhausted, or GRE carries routing fields
// whose length is variable. The shipped policy denies that state fail-closed.
func judgeEncapsulatedInner(info *PacketInfo, raw []byte, off int, proto layers.IPProtocol, depth int) bool {
	if off < 0 || off >= len(raw) || depth >= maxEncapsulationDepth {
		return false
	}
	switch proto {
	case layers.IPProtocolIPv4, layers.IPProtocol(41):
		inner, err := parsePacketDepth(raw[off:], depth+1)
		if err != nil || inner == nil {
			return false
		}
		return mergeInnerPacket(info, inner)
	case layers.IPProtocolGRE:
		return judgeGREInner(info, raw[off:], depth)
	}
	return false
}

// judgeGREInner walks the GRE header (RFC 2784 §2.1, RFC 2890 §2) to the inner
// packet and judges it. GRE's optional fields are length-prefixed by flags this
// parser must honour exactly — reading the inner header at a fixed offset would
// report ports from the key/sequence bytes (the R92 authHeaderLen lesson:
// a wrong length formula FABRICATES fields rather than zeroing them).
func judgeGREInner(info *PacketInfo, b []byte, depth int) bool {
	if len(b) < 4 {
		return false
	}
	flags := binary.BigEndian.Uint16(b[0:2])
	protoType := binary.BigEndian.Uint16(b[2:4])
	// A source-routed GRE header (R bit) carries a variable number of SREs;
	// the inner header cannot be located without parsing them, so report
	// unjudged rather than guess.
	if flags&greRoutingPresent != 0 {
		return false
	}
	hlen := 4
	switch flags & greVersionMask {
	case 0: // GRE v0 (RFC 2784/2890)
		if flags&greChecksumPresent != 0 {
			hlen += 4
		}
		if flags&greKeyPresent != 0 {
			hlen += 4
		}
		if flags&greSeqPresent != 0 {
			hlen += 4
		}
	case 1: // PPTP GRE (RFC 2637): payload length + call ID
		hlen = 8
	default:
		return false
	}
	if hlen >= len(b) {
		return false
	}
	switch protoType {
	case greProtoIPv4, greProtoIPv6:
		inner, err := parsePacketDepth(b[hlen:], depth+1)
		if err != nil || inner == nil {
			return false
		}
		return mergeInnerPacket(info, inner)
	}
	return false
}

// mergeInnerPacket copies the inner packet's policy-facing fields onto the
// outer PacketInfo and reports whether the inner L4 shape was resolved (R102).
//
// A judged inner packet reports the protocol/ports/flags/ICMP type the
// destination will process, so every L4-keyed rule applies to the traffic that
// actually arrives. An inner packet that is itself a carrier propagates the
// innermost carrier name and its judgement. Incompleteness facts (a tiny inner
// fragment, an unresolved inner IPv6 chain) are OR-ed onto the outer packet so
// the existing fail-closed rules still see them.
func mergeInnerPacket(info *PacketInfo, inner *PacketInfo) bool {
	info.Protocol = inner.Protocol
	info.SrcPort = inner.SrcPort
	info.DstPort = inner.DstPort
	info.TCPFlags = inner.TCPFlags
	info.ICMPType = inner.ICMPType
	info.ICMPCode = inner.ICMPCode
	// R103: propagate the INNERMOST L3 identity, not just the L4 fields. The
	// decapsulating host delivers the inner datagram, so the blocklist, the
	// anti-spoofing allowlist and connection tracking must judge its
	// addresses; the outer ones stay in SrcIP/DstIP for logs and forensics.
	// A nested carrier that was itself judged has already set its own
	// InnerSrcIP, so prefer that (deepest) value.
	if inner.InnerSrcIP != "" {
		info.InnerSrcIP, info.InnerDstIP = inner.InnerSrcIP, inner.InnerDstIP
	} else {
		info.InnerSrcIP, info.InnerDstIP = inner.SrcIP, inner.DstIP
	}
	if inner.Fragment.L4Incomplete {
		info.Fragment.L4Incomplete = true
	}
	// R104: propagate the inner packet's FRAGMENT state. R102/R103 copied the
	// ports and flags but not these three fields, so a non-first fragment
	// delivered inside a carrier reached the policy as a complete, unfragmented
	// datagram: RULE 11 (fragment attack) gates on is_fragment && offset > 0 and
	// never fired, making the operator's enable_fragment control inert for
	// tunneled traffic (the overlap/tiny-fragment evasion RULE 11 exists to
	// stop). OR the booleans so an outer fragment fact is never erased, and take
	// the inner offset when it is the one that is non-zero.
	info.Fragment.IsFragment = info.Fragment.IsFragment || inner.Fragment.IsFragment
	info.Fragment.MoreFragments = info.Fragment.MoreFragments || inner.Fragment.MoreFragments
	if inner.Fragment.Offset > 0 {
		info.Fragment.Offset = inner.Fragment.Offset
	}
	// R104: append every carrier hop the inner packet traversed, so a middle
	// carrier in a nested chain stays visible to RULE 9's blocked_protocols.
	info.EncapsulationChain = append(info.EncapsulationChain, inner.EncapsulationChain...)
	if inner.ExtChainUnresolved {
		info.ExtChainUnresolved = true
	}
	if inner.Encapsulated {
		info.Encapsulation = inner.Encapsulation
		return inner.EncapsulationJudged
	}
	return true
}

// protocolName maps an IP protocol number to the policy-facing protocol name
// without reading any L4 bytes — the naming half of populateL4FromBytes, for
// packets that carry no readable L4 header (non-first fragments and truncated
// chains). The switch is deliberately identical to populateL4FromBytes's so a
// packet's protocol name never depends on whether its L4 header was readable.
func protocolName(proto layers.IPProtocol) string {
	switch proto {
	case layers.IPProtocolTCP:
		return "TCP"
	case layers.IPProtocolUDP:
		return "UDP"
	case layers.IPProtocolICMPv4:
		return "ICMP"
	case layers.IPProtocolICMPv6:
		return "ICMPv6"
	default:
		return fmt.Sprintf("IP-%d", proto)
	}
}

func parseIPv6PacketDepth(raw []byte, depth int) (*PacketInfo, error) {
	if len(raw) < 40 {
		return nil, fmt.Errorf("IPv6 packet too short: %d bytes", len(raw))
	}

	// Decode ONLY the fixed 40-byte header with gopacket (R102). gopacket
	// decodes every extension header behind an IPv6 packet eagerly, so handing
	// it the whole packet let an attacker choose this parser's cost: an
	// 8000-hop chain measured 4.29 ms per packet (2380x the 1.8 us baseline)
	// entirely inside NewPacket, on the NFQUEUE receive goroutine. The header
	// alone carries every field taken from the layer (addresses, next header);
	// the chain itself is walked below from the raw bytes, which is also what
	// R79 established as the only trustworthy source for it.
	packet := gopacket.NewPacket(raw[:ipv6HeaderLen], layers.LayerTypeIPv6, gopacket.Default)
	if packet == nil {
		return nil, fmt.Errorf("failed to decode IPv6 packet")
	}

	ipv6Layer := packet.Layer(layers.LayerTypeIPv6)
	if ipv6Layer == nil {
		return nil, fmt.Errorf("no IPv6 layer found")
	}
	ipv6, ok := ipv6Layer.(*layers.IPv6)
	if !ok {
		return nil, fmt.Errorf("failed to cast IPv6 layer")
	}

	// Resolve the L4 protocol, its offset and the extension-header chain from
	// the raw bytes — the protocol and ports the policy must judge, not the
	// outer next-header field.
	chain := walkIPv6HeaderChain(raw, ipv6.NextHeader)

	// Extract MAC addresses from ethernet layer
	srcMAC, dstMAC := extractMAC(packet)

	info := &PacketInfo{
		SrcMAC:             srcMAC,
		DstMAC:             dstMAC,
		SrcIP:              ipv6.SrcIP.String(),
		DstIP:              ipv6.DstIP.String(),
		PacketSize:         len(raw),
		IPv6ExtHeaders:     chain.ExtHeaders,
		Fragment:           chain.Fragment,
		ExtChainUnresolved: chain.Unresolved,
	}

	populateL4FromBytes(info, raw, chain.L4Offset, chain.L4Proto, depth)
	return info, nil
}

// extractMAC returns the source and destination MAC addresses from the ethernet layer.
func extractMAC(packet gopacket.Packet) (srcMAC, dstMAC string) {
	ethLayer := packet.Layer(layers.LayerTypeEthernet)
	if ethLayer == nil {
		return "", ""
	}
	eth, ok := ethLayer.(*layers.Ethernet)
	if !ok {
		return "", ""
	}
	return eth.SrcMAC.String(), eth.DstMAC.String()
}
