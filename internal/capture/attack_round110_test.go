// Red-team security hardening Round 110 — the capture evidence plane.
//
// R89/R93/R109 hardened the pcap rotation file as an OBJECT: its permissions,
// its link count, and the retention ordering that decides which captures
// survive. None of them checked that the bytes inside are READABLE EVIDENCE.
package capture

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// buildL3IPv4SYN builds the shape engine.packetHandler actually hands to
// WriteBlock: a bare L3 IPv4 + TCP SYN. NFQUEUE delivers the L3 payload, so
// raw[0]>>4 is the IP version (the same contract internal/packet.ParsePacket
// reads), and there is NO Ethernet header in front of it.
func buildL3IPv4SYN() []byte {
	ip := make([]byte, 20)
	ip[0] = 0x45 // version 4, IHL 5
	binary.BigEndian.PutUint16(ip[2:4], 40)
	ip[8] = 64
	ip[9] = 6 // TCP
	copy(ip[12:16], []byte{203, 0, 113, 9})
	copy(ip[16:20], []byte{198, 51, 100, 5})
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], 40000)
	binary.BigEndian.PutUint16(tcp[2:4], 22)
	tcp[12] = 0x50
	tcp[13] = 0x02 // SYN
	return append(ip, tcp...)
}

// buildL3IPv6SYN builds the same shape on the other address family.
func buildL3IPv6SYN() []byte {
	ip6 := make([]byte, 40)
	ip6[0] = 0x60 // version 6
	binary.BigEndian.PutUint16(ip6[4:6], 20)
	ip6[6] = 6 // TCP
	ip6[7] = 64
	copy(ip6[8:24], mustIP6("2001:db8::1"))
	copy(ip6[24:40], mustIP6("2001:db8::2"))
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], 40000)
	binary.BigEndian.PutUint16(tcp[2:4], 22)
	tcp[12] = 0x50
	tcp[13] = 0x02 // SYN
	return append(ip6, tcp...)
}

func mustIP6(s string) []byte {
	ip := net.ParseIP(s)
	if ip == nil {
		panic("bad fixture address: " + s)
	}
	return ip.To16()
}

// writeCaptureAndReopen writes one blocked packet and returns the parsed first
// record together with the link type the FILE declares.
func writeCaptureAndReopen(t *testing.T, raw []byte) (declared layers.LinkType, data []byte) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "pcaps")
	w, err := NewWriter(Config{Dir: dir, MaxPackets: 100, MaxFiles: 10})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	if err := w.WriteBlock(raw); err != nil {
		t.Fatalf("WriteBlock: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	f, err := os.Open(filepath.Join(dir, rotationName(1)))
	if err != nil {
		t.Fatalf("open capture: %v", err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatalf("pcapgo.NewReader: %v", err)
	}
	data, _, err = r.ReadPacketData()
	if err != nil {
		t.Fatalf("ReadPacketData: %v", err)
	}
	return r.LinkType(), data
}

// ── R110.1: the capture file must decode under its OWN declared link type ──
//
// The package exists to produce forensic evidence of blocked packets. The file
// header declared LinkTypeEthernet, but WriteBlock receives the NFQUEUE payload
// — a bare L3 IP packet. A reader that trusts the declaration therefore consumes
// the first 14 bytes of the IP header as an Ethernet header: the IPv4/IPv6 layer
// is never found (gopacket records a decode error), the "destination MAC" is
// fabricated from the IP header bytes, and the "EtherType" is whatever the
// source address happens to contain. The evidence of the attack is unreadable,
// and a naive consumer misattributes every field — an evidence-plane fail-open
// in the artifact the firewall produces specifically so an incident can be
// reconstructed.
func TestAttack_CaptureEvidenceDecodesUnderDeclaredLinkType(t *testing.T) {
	cases := []struct {
		name  string
		raw   []byte
		want  gopacket.LayerType
		srcIP string
		dstIP string
	}{
		{"ipv4 L3 SYN", buildL3IPv4SYN(), layers.LayerTypeIPv4, "203.0.113.9", "198.51.100.5"},
		{"ipv6 L3 SYN", buildL3IPv6SYN(), layers.LayerTypeIPv6, "2001:db8::1", "2001:db8::2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			declared, data := writeCaptureAndReopen(t, tc.raw)
			pkt := gopacket.NewPacket(data, declared, gopacket.Default)
			l := pkt.Layer(tc.want)
			if l == nil {
				t.Fatalf("capture %s: declared link type %v does not decode the record — no %v layer found "+
					"(error layer: %v). The evidence of the blocked packet cannot be read or attributed",
					tc.name, declared, tc.want, pkt.ErrorLayer() != nil)
			}
			// Attribution: the addresses the analyst will read must be the ones
			// the firewall recorded, not header bytes reinterpreted as L2.
			var gotSrc, gotDst string
			switch v := l.(type) {
			case *layers.IPv4:
				gotSrc, gotDst = v.SrcIP.String(), v.DstIP.String()
			case *layers.IPv6:
				gotSrc, gotDst = v.SrcIP.String(), v.DstIP.String()
			}
			if gotSrc != tc.srcIP || gotDst != tc.dstIP {
				t.Errorf("capture %s: decoded endpoints %s -> %s (want %s -> %s)",
					tc.name, gotSrc, gotDst, tc.srcIP, tc.dstIP)
			}
			tcp, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
			if !ok {
				t.Fatalf("capture %s: no TCP layer in the decoded evidence", tc.name)
			}
			if tcp.DstPort != 22 || !tcp.SYN {
				t.Errorf("capture %s: decoded dst_port=%d SYN=%v (want 22/true)", tc.name, tcp.DstPort, tcp.SYN)
			}
		})
	}
}
