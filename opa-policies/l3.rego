# l3-firewall — L3 firewall Rego policies
#
# Configuration is embedded directly in this file as policy constants.
# To change configuration: edit this file, then hot-reload or restart.
# Tests: opa test opa-policies/ -v
#
# Input structure:
#   input.packet       — parsed packet headers (src_ip, dst_ip, protocol, ports, flags, fragment)
#                        — when a carrier protocol was judged, protocol/ports/flags/icmp_* describe
#                          the INNER packet and inner_src_ip/inner_dst_ip carry its addresses
#                          (R102/R103); src_ip/dst_ip remain the carrier endpoints for logging
#   input.connection   — connection state (established, tcp_state, packets_in_flow, age_ms, recent_ports)
#                        — every field is populated from conntrack by opa.BuildInput; packets_in_flow
#                        and age_ms are the flow's REAL values, never constants (R92), and
#                        established/tcp_state are the flow's state when the packet ARRIVED, before
#                        its own flags were applied (R94) — a RST is judged on the connection it
#                        tears down, and a handshake-less packet cannot report itself established
#   input.rate         — per-source rate info (src_ip_pps, src_ip_bps, src_port_pps, new_conns_per_sec)
#   input.time         — current UTC time (utc_hour 0-23, utc_day 0=Sun 6=Sat)
#   input.geo          — GeoIP country info (src_country, dst_country — ISO 3166-1 alpha-2)

package l3_firewall

import rego.v1

# =============================================================================
# CONFIGURATION — policy constants (edit to reconfigure)
# =============================================================================

# Network filtering
# allowed_subnets is an anti-spoofing ALLOWLIST (RULE 1/RULE 5): a packet whose
# source or destination is NOT in the set is denied. It must therefore carry a
# wildcard for EVERY address family the firewall sees. net.cidr_contains() is
# family-strict — an IPv4 CIDR never contains an IPv6 address — so an IPv4-only
# wildcard makes ip_in_subnets() false for every IPv6 packet and RULE 1/RULE 5
# deny 100% of IPv6 traffic as "IP spoofing detected" (R79.1: the shipped
# default silently dropped every IPv6 packet, violating the deny-override
# "traffic passes by default" contract for a whole address family).
# A v4-only list is still honored as written: IPv6 then stays fail-CLOSED
# (an unlisted family is denied), which is the safe reading of a deliberate
# restriction — but the shipped default means "allow everything", so it must
# name both families.
allowed_subnets := {"0.0.0.0/0", "::/0"}     # Authorized source/destination subnets
blocked_ports := {22, 23, 3389, 5900, 5901} # Blocked TCP/UDP ports
blocked_protocols := {}                      # Blocked IP protocols (e.g. {"ICMP"})

# ICMP control
# RULE 7 must cover BOTH families the parser classifies: IPv4 ICMP is protocol
# "ICMP", IPv6 ICMP is protocol "ICMPv6" (R79). The type/code sets are
# per-family because the type spaces differ (echo request is 8 on v4, 128 on
# v6), and keeping them separate means an operator's v4 tuning is never applied
# to IPv6 plumbing such as NDP/router advertisements. The v6 sets default to the
# direct twins of the v4 defaults so "block ping" means the same thing on both
# families.
blocked_icmp_types := {8}                    # Blocked ICMP types (8 = Echo Request)
blocked_icmp_codes := {}                     # Blocked ICMP codes
blocked_icmpv6_types := {128}                # Blocked ICMPv6 types (128 = Echo Request) — R81
blocked_icmpv6_codes := {}                   # Blocked ICMPv6 codes — R81

# Rate limits
syn_rate_per_second := 100                   # SYN flood threshold (packets/sec)
icmp_rate_per_second := 10                   # ICMP flood threshold (packets/sec)
icmpv6_rate_per_second := 100                # ICMPv6 flood threshold (packets/sec) — R81
max_packets_per_second := 10000              # Per-IP rate limit (packets/sec)
max_port_pps := 500                          # Per-destination-port rate limit (packets/sec)
max_new_connections_per_second := 1000       # Per-IP new connection rate limit

# Detection toggles
enable_ip_spoofing := true
enable_port_scan := true
enable_syn_flood := true
enable_stateful := true
enable_fragment := false                     # Off by default; enable if fragmentation is not expected
enable_encapsulation := false                # Off by default; opaque tunnels (ESP/IPComp/EtherIP/L2TP) and unjudgeable inner packets are DENIED — enable only if such tunnels are expected
enable_ingress_egress := true

# Port scan detection
port_scan_threshold := 20

# GeoIP country filtering
# Block traffic from specific source countries (ISO 3166-1 alpha-2 codes)
# Requires --geoip-db pointing to a MaxMind .mmdb database
blocked_src_countries := {"KP"}  # North Korea

# Only allow traffic from specific source countries (empty = allow all)
allowed_src_countries := {}       # e.g. {"US", "CA", "GB"}

# Only allow traffic to specific destination countries (empty = allow all)
allowed_dst_countries := {}       # e.g. {"US"}

# Time-based access schedule rules
# Each rule: {ports: set(number), days: set(number), start_hour: number, end_hour: number, effect: "deny"|"allow"}
#   ports — destination ports this rule applies to
#   days — days of week (0=Sunday, 6=Saturday), empty means all days
#   start_hour — inclusive hour (0-23 UTC)
#   end_hour — exclusive hour (0-23 UTC)
#   effect — "deny" to block during the window, "allow" to allow only during the window
time_based_rules := [
    # Example: block SSH on weekdays outside 9-5
    # {"ports": {22}, "days": {1, 2, 3, 4, 5}, "start_hour": 9, "end_hour": 17, "effect": "deny"},
]

# =============================================================================
# DEFAULT: allow all traffic
# =============================================================================

default allow := true

# =============================================================================
# RULE 1: IP Spoofing — source IP not in allowed subnets
# =============================================================================

deny_ip_spoofing if {
    enable_ip_spoofing == true
    # R104: judge the address the destination will actually see. R103 exposed the
    # inner address as a SECOND key (inner_src_ip) and patched only this rule and
    # RULE 5 to consult it — every other policy rule, shipped or operator-written,
    # still judged the carrier endpoint. effective_src_ip is always emitted by
    # opa.BuildInput; the object.get fallback keeps hand-written inputs (and
    # pre-R104 snapshots) working unchanged.
    src_ip := object.get(input.packet, "effective_src_ip", input.packet.src_ip)
    not ip_in_subnets(src_ip, allowed_subnets)
}

allow := false if { deny_ip_spoofing }
deny_reasons contains "IP spoofing detected" if { deny_ip_spoofing }

# =============================================================================
# RULE 2: Port Scanning — rapid connections to multiple ports
# =============================================================================

deny_port_scan if {
    enable_port_scan == true
    input.connection.packets_in_flow == 1
    input.packet.tcp_flags.syn == true
    input.packet.tcp_flags.ack == false
    count(input.connection.recent_ports) >= port_scan_threshold
}

allow := false if { deny_port_scan }
deny_reasons contains "port scan detected" if { deny_port_scan }

# =============================================================================
# RULE 3: SYN Flood — rate of SYN-only packets exceeds threshold
# =============================================================================

deny_syn_flood if {
    enable_syn_flood == true
    input.packet.protocol == "TCP"
    input.packet.tcp_flags.syn == true
    input.packet.tcp_flags.ack == false
    input.rate.src_ip_pps > syn_rate_per_second
}

allow := false if { deny_syn_flood }
deny_reasons contains "SYN flood detected" if { deny_syn_flood }

# =============================================================================
# RULE 4: Protocol Anomaly — invalid flag combinations
# =============================================================================

deny_protocol_anomaly if {
    input.packet.protocol == "TCP"
    invalid_tcp_flags(input.packet.tcp_flags)
}

allow := false if { deny_protocol_anomaly }
deny_reasons contains "protocol anomaly detected" if { deny_protocol_anomaly }

invalid_tcp_flags(flags) if { flags.syn == true; flags.rst == true }
invalid_tcp_flags(flags) if { flags.fin == true; flags.rst == true }
invalid_tcp_flags(flags) if { flags.syn == true; flags.fin == true }

# =============================================================================
# RULE 5: Ingress/Egress Filtering — dest IP not in allowed subnets
# =============================================================================

deny_ingress_egress if {
    enable_ingress_egress == true
    # R104: the INNER destination of a judged carrier is what the decapsulating
    # host forwards to; effective_dst_ip names it (and falls back to dst_ip).
    dst_ip := object.get(input.packet, "effective_dst_ip", input.packet.dst_ip)
    not ip_in_subnets(dst_ip, allowed_subnets)
}

allow := false if { deny_ingress_egress }
deny_reasons contains "ingress/egress filtering blocked" if { deny_ingress_egress }

# =============================================================================
# RULE 6: Port Control — block specific ports (with range support)
# =============================================================================

deny_blocked_port if { input.packet.protocol == "TCP"; port_in_ranges(input.packet.dst_port, blocked_ports) }
allow := false if { deny_blocked_port }

deny_blocked_port if { input.packet.protocol == "UDP"; port_in_ranges(input.packet.dst_port, blocked_ports) }
allow := false if { deny_blocked_port }

deny_reasons contains sprintf("blocked port %v (%s)", [input.packet.dst_port, input.packet.protocol]) if { deny_blocked_port }

# =============================================================================
# RULE 7: ICMP Control — block specific ICMP types/codes, rate-limit floods
# =============================================================================

deny_icmp if { input.packet.protocol == "ICMP"; blocked_icmp_types[input.packet.icmp_type] }
allow := false if { deny_icmp }

deny_icmp if { input.packet.protocol == "ICMP"; blocked_icmp_codes[input.packet.icmp_code] }
allow := false if { deny_icmp }

deny_reasons contains sprintf("blocked ICMP type=%v code=%v", [input.packet.icmp_type, input.packet.icmp_code]) if { deny_icmp }

deny_icmp_flood if { input.packet.protocol == "ICMP"; input.rate.src_ip_pps > icmp_rate_per_second }
allow := false if { deny_icmp_flood }
deny_reasons contains "ICMP flood detected" if { deny_icmp_flood }

# R81 — the ICMPv6 half of RULE 7. R79 gave internal/packet an "ICMPv6"
# protocol name with icmp_type/icmp_code populated, but the two rule bodies
# above test protocol == "ICMP" literally, so an ICMPv6 packet could never match
# either one: "block echo request" was unimplementable for v6 (even listing 128
# in blocked_icmp_types had no effect) and the ICMP flood control did not exist
# on the v6 family — the destination still answers the echo and still absorbs
# the flood. The v6 rules are separate so their deny reasons stay unambiguous
# and so v4 operator tuning is never applied to v6 plumbing (NDP type 133-137
# and RA 134 are not in the default v6 set). The v6 flood threshold is 10x the
# v4 one: legitimate neighbour-discovery bursts must not be policed by a
# number tuned for IPv4 ping floods, while a real ICMPv6 flood is thousands of
# packets per second.
deny_icmpv6 if { input.packet.protocol == "ICMPv6"; blocked_icmpv6_types[input.packet.icmp_type] }
allow := false if { deny_icmpv6 }

deny_icmpv6 if { input.packet.protocol == "ICMPv6"; blocked_icmpv6_codes[input.packet.icmp_code] }
allow := false if { deny_icmpv6 }

deny_reasons contains sprintf("blocked ICMPv6 type=%v code=%v", [input.packet.icmp_type, input.packet.icmp_code]) if { deny_icmpv6 }

deny_icmpv6_flood if { input.packet.protocol == "ICMPv6"; input.rate.src_ip_pps > icmpv6_rate_per_second }
allow := false if { deny_icmpv6_flood }
deny_reasons contains "ICMPv6 flood detected" if { deny_icmpv6_flood }

# =============================================================================
# RULE 8: Connection State Violation — RST to non-existent flow
# =============================================================================
# input.connection.established is the flow's state when the packet ARRIVED
# (R94): the engine feeds conntrack's pre-transition snapshot, so the RST that
# closes an ESTABLISHED connection is judged on the connection it tears down
# (established=true → allowed) while a RST to a flow the firewall never saw
# complete a handshake is denied. Before R94 the engine reported the flow AFTER
# applying the RST — which clears Established — so this rule denied EVERY TCP
# reset, including legitimate teardowns, while its name claimed otherwise.

deny_state_violation if {
    enable_stateful == true
    input.packet.protocol == "TCP"
    input.packet.tcp_flags.rst == true
    input.connection.established == false
}

allow := false if { deny_state_violation }
deny_reasons contains "connection state violation: RST to non-existent flow" if { deny_state_violation }

# =============================================================================
# RULE 9: Protocol Blocking
# =============================================================================

deny_blocked_protocol if { blocked_protocols[input.packet.protocol] }
# R102: an ENCAPSULATED packet reports the inner L4 in `protocol` (so the port,
# flag and ICMP rules judge what the destination will process), while the
# CARRIER name moves to `outer_protocol`. A carrier blocklist entry — e.g.
# {"IP-47"} to forbid GRE outright — must keep matching.
#
# R104: `outer_protocol` is only the OUTERMOST header, so that check was
# defeated by prepending one IPIP header — "forbid GRE outright" let
# IPIP(GRE(...)) through because the GRE survived only in `encapsulation`
# (the INNERMOST name), which this rule never consulted. The parser now reports
# every hop in `encapsulation_chain`, so a carrier is blocked at ANY nesting
# level, under the same protocolName spelling blocked_protocols already uses
# ("IP-47" for GRE, matching what a bare GRE packet reports).
#
# blocked_protocol_hits is the single definition of "which blocked-protocol
# entries this packet matches" — the deny rule and the reason both consume it,
# so the reason names the protocol that was ACTUALLY blocked instead of always
# echoing the outermost carrier.
blocked_protocol_hits contains p if {
    blocked_protocols[p]
    p == input.packet.protocol
}
blocked_protocol_hits contains p if {
    blocked_protocols[p]
    p == object.get(input.packet, "outer_protocol", "")
}
blocked_protocol_hits contains p if {
    some hop in object.get(input.packet, "encapsulation_chain", [])
    blocked_protocols[p]
    p == hop
}

deny_blocked_protocol if { count(blocked_protocol_hits) > 0 }
allow := false if { deny_blocked_protocol }
deny_reasons contains sprintf("blocked protocol %v", [p]) if { some p in blocked_protocol_hits }

# =============================================================================
# RULE 10: Traffic Rate Limit — per-IP packets/sec budget
# =============================================================================

deny_traffic_rate if { input.rate.src_ip_pps > max_packets_per_second }
allow := false if { deny_traffic_rate }
deny_reasons contains sprintf("rate limit exceeded: %v pps", [input.rate.src_ip_pps]) if { deny_traffic_rate }

# =============================================================================
# RULE 11: Fragment Attack — non-zero-offset IP fragments
# =============================================================================

deny_fragment_attack if {
    enable_fragment == true
    input.packet.fragment.is_fragment == true
    input.packet.fragment.offset > 0
}

allow := false if { deny_fragment_attack }
deny_reasons contains sprintf("fragment attack: offset=%v", [input.packet.fragment.offset]) if { deny_fragment_attack }

# =============================================================================
# RULE 11b: Uninspectable fragment — L4 header not (fully) on the wire
# =============================================================================

# A packet whose L4 header is not fully on the wire cannot be judged by ANY
# L4-keyed rule: it carries no ports, no flags and no ICMP type, so
# deny_blocked_port, deny_source_port, deny_syn_flood, deny_port_scan,
# deny_protocol_anomaly, deny_state_violation and deny_icmp are all inert —
# while the DESTINATION reassembles the datagram and processes the segment.
# internal/packet reports that condition as `fragment.l4_incomplete` on both
# address families (R80), and this rule drops the packet: the fail-closed
# doctrine already applied to unparseable packets (engine packetHandler) and to
# undecidable OPA input (R78). Leaving it to "allow" made every port and flag
# rule evadeable by sending the segment as two IP fragments whose first
# fragment stops short of the 20-byte TCP header (RFC 1858 tiny fragment) —
# and, on the IPv4 plane alone, even a first fragment carrying the COMPLETE
# header was reported with zero ports before the R80 parser fix.
#
# Deliberately NOT gated on enable_fragment: a control an attacker evades by
# splitting the segment at byte 4 is not a control. Legitimate fragmented
# traffic carries the COMPLETE L4 header in its FIRST fragment (fragmentation
# is 8-byte aligned and the minimum MTU leaves room for a 20-byte TCP header),
# so this rule does not touch it — a complete-header first fragment is judged
# by the ordinary L4 rules, and continuation fragments (offset > 0) are never
# marked incomplete.
deny_incomplete_fragment if {
    input.packet.fragment.l4_incomplete == true
}

allow := false if { deny_incomplete_fragment }
deny_reasons contains "uninspectable fragment: incomplete L4 header (RFC 1858 tiny fragment)" if { deny_incomplete_fragment }

# =============================================================================
# RULE 11c: Uninspectable encapsulation — carrier present, inner L4 not judged
# =============================================================================

# A carrier protocol (IPIP, 6in4/IPv6-in-IPv6, GRE, ESP, IPComp, EtherIP, L2TP)
# carries ANOTHER packet rather than an L4 header. internal/packet judges ONE
# level of the inner packet where it is in the clear (R102): the inner protocol,
# ports, flags and ICMP type then populate input.packet and the ordinary L4 rules
# judge exactly what the decapsulating host will process. What CANNOT be judged
# is reported as encapsulated=true with encapsulation_judged=false:
#
#   * opaque transports — ESP (encrypted), IPComp (compressed), EtherIP/L2TP
#     (frame/session payloads);
#   * an inner header that is truncated, malformed, itself a carrier past the
#     nesting budget, or a GRE header with source-routing entries.
#
# Pre-R102 every one of these was reported as "IP-<n>" with ports 0 and allowed
# by default: ONE prepended IPIP/GRE header made a blocked-port SYN pass every
# L4-keyed deny rule while the destination decapsulated and delivered it
# (measured: the same SYN to port 22 blocked bare, allowed behind IPIP). Denying
# here is the same fail-closed doctrine as RULE 11b, and the knob makes the
# choice explicit: an operator running IPsec/tunnels sets
# enable_encapsulation := true, accepting that those bytes are not inspected.
deny_uninspectable_encapsulation if {
    enable_encapsulation == false
    input.packet.encapsulated == true
    input.packet.encapsulation_judged != true
}

allow := false if { deny_uninspectable_encapsulation }
deny_reasons contains sprintf("uninspectable encapsulation: %v (inner L4 not judged)", [input.packet.encapsulation]) if { deny_uninspectable_encapsulation }

# =============================================================================
# RULE 11d: Unresolved IPv6 extension-header chain (R102)
# =============================================================================

# internal/packet bounds the next-header walk (maxIPv6ChainHops) because every
# hop is work the sender chooses — gopacket used to decode each one eagerly, and
# an 8000-hop packet measured 4.29 ms per parse on the NFQUEUE receive goroutine
# (2380x the baseline: a header-chain flood is an outage, the R58/R96 shape). A
# chain past the budget resolves to no trustworthy L4 offset, so no port, flag
# or ICMP rule can judge the packet; it is denied fail-closed, deliberately NOT
# gated on a knob (an attacker chooses the chain length, not the operator).
deny_unresolved_ext_chain if {
    input.packet.ext_chain_unresolved == true
}

allow := false if { deny_unresolved_ext_chain }
deny_reasons contains "unresolved IPv6 extension-header chain: exceeds the hop budget, no L4 header judged" if { deny_unresolved_ext_chain }

# =============================================================================
# RULE 12: Source Port Filtering — block traffic from specific source ports
# =============================================================================

deny_source_port if { input.packet.protocol == "TCP"; port_in_ranges(input.packet.src_port, blocked_ports) }
allow := false if { deny_source_port }
deny_reasons contains sprintf("blocked source port %v (TCP)", [input.packet.src_port]) if { deny_source_port }

deny_source_port if { input.packet.protocol == "UDP"; port_in_ranges(input.packet.src_port, blocked_ports) }
allow := false if { deny_source_port }
deny_reasons contains sprintf("blocked source port %v (UDP)", [input.packet.src_port]) if { deny_source_port }

# =============================================================================
# RULE 13: New Connection Rate Limit
# =============================================================================

deny_new_conn_rate if { input.rate.new_conns_per_sec > max_new_connections_per_second }
allow := false if { deny_new_conn_rate }
deny_reasons contains sprintf("new connection rate exceeded: %v/sec", [input.rate.new_conns_per_sec]) if { deny_new_conn_rate }

# =============================================================================
# RULE 14: Per-Port Rate Limit — too much traffic to a specific dst port
# =============================================================================

deny_port_rate if { input.rate.src_port_pps > max_port_pps }
allow := false if { deny_port_rate }
deny_reasons contains sprintf("per-port rate limit: %v pps to port %v", [input.rate.src_port_pps, input.packet.dst_port]) if { deny_port_rate }

# =============================================================================
# RULE 16: GeoIP Country Blocking — block by source/destination country
# =============================================================================

# Block traffic from blocked countries
deny_geoip_blocked_src if {
    count(blocked_src_countries) > 0
    input.geo.src_country == blocked_src_countries[_]
}

allow := false if { deny_geoip_blocked_src }
deny_reasons contains sprintf("blocked source country: %v", [input.geo.src_country]) if { deny_geoip_blocked_src }

# Only allow traffic from allowed countries (if any are specified)
deny_geoip_src_not_allowed if {
    count(allowed_src_countries) > 0
    input.geo.src_country != ""
    not allowed_src_countries[input.geo.src_country]
}

allow := false if { deny_geoip_src_not_allowed }
deny_reasons contains sprintf("source country %v not in allowed list", [input.geo.src_country]) if { deny_geoip_src_not_allowed }

# Only allow traffic to allowed destination countries (if any are specified)
deny_geoip_dst_not_allowed if {
    count(allowed_dst_countries) > 0
    input.geo.dst_country != ""
    not allowed_dst_countries[input.geo.dst_country]
}

allow := false if { deny_geoip_dst_not_allowed }
deny_reasons contains sprintf("destination country %v not in allowed list", [input.geo.dst_country]) if { deny_geoip_dst_not_allowed }

# =============================================================================
# RULE 15: Time-Based Access Control — schedule-based port allow/deny
# =============================================================================

# Helper: check if current time matches a rule's schedule
time_based_matches(rule) if {
    # Check day of week (empty days = all days)
    count(rule.days) == 0
}
time_based_matches(rule) if {
    rule.days[input.time.utc_day]
}

# Helper: check if current hour is within the rule's window
time_based_in_window(rule) if {
    input.time.utc_hour >= rule.start_hour
    input.time.utc_hour < rule.end_hour
}

# Deny rule for time-based blocks (effect = "deny")
deny_time_based if {
    some rule in time_based_rules
    rule.effect == "deny"
    port_in_ranges(input.packet.dst_port, rule.ports)
    time_based_matches(rule)
    time_based_in_window(rule)
}

allow := false if { deny_time_based }

deny_reasons contains sprintf("time-based block: port=%v during restricted hours (UTC %v:00-%v:00)", [
    input.packet.dst_port, rule.start_hour, rule.end_hour
]) if {
    some rule in time_based_rules
    rule.effect == "deny"
    port_in_ranges(input.packet.dst_port, rule.ports)
    time_based_matches(rule)
    time_based_in_window(rule)
}

# Allow rule for time-based exceptions (effect = "allow")
# When an "allow" rule matches, the default allow is reversed — block outside the window
deny_time_based_outside_window if {
    some rule in time_based_rules
    rule.effect == "allow"
    port_in_ranges(input.packet.dst_port, rule.ports)
    time_based_matches(rule)
    not time_based_in_window(rule)
}

allow := false if { deny_time_based_outside_window }

deny_reasons contains sprintf("time-based block outside window: port=%v (only allowed UTC %v:00-%v:00)", [
    input.packet.dst_port, rule.start_hour, rule.end_hour
]) if {
    some rule in time_based_rules
    rule.effect == "allow"
    port_in_ranges(input.packet.dst_port, rule.ports)
    time_based_matches(rule)
    not time_based_in_window(rule)
}

# =============================================================================
# HELPERS
# =============================================================================

# CIDR subnet matching — supports "10.0.0.0/8" and exact IPs
ip_in_subnets(ip, subnets) if {
    some cidr in subnets
    contains(cidr, "/")
    net.cidr_contains(cidr, ip)
}
ip_in_subnets(ip, subnets) if { subnets[ip] }

# Port range matching — supports "8000-9000" and single ports
port_in_ranges(port, ranges) if {
    some r in ranges
    contains(r, "-")
    parts := split(r, "-")
    lower := to_number(parts[0])
    upper := to_number(parts[1])
    port >= lower
    port <= upper
}
port_in_ranges(port, ranges) if { ranges[port] }

# =============================================================================
# RESULT — single deterministic reason string from the matching deny rules
# =============================================================================
#
# deny_reasons is a PARTIAL SET on purpose: several deny rules can match the
# same packet (a fast SYN scan trips deny_port_scan AND deny_syn_flood; a
# stealth probe to a blocked port trips deny_blocked_port AND
# deny_protocol_anomaly; an ICMP flood trips deny_icmp AND deny_icmp_flood).
#
# It MUST NOT be spelled as one complete rule per condition
# (`deny_reason := "..." if { ... }` repeated): Rego forbids a complete rule
# from producing multiple outputs, so when two bodies are true evaluation
# fails with
#   eval_conflict_error: complete rules must not produce multiple outputs.
# The engine queries the whole document (data.l3_firewall) and that document
# includes `reason`, which reads deny_reason — so the conflict aborts the
# ENTIRE packet decision. Engine.evaluatePacket then treats the error as
# allow when --opa-fail-closed is at its default (false), i.e. a single
# crafted packet that matches two deny rules bypassed every deny rule in the
# shipped policy (R78). A partial set has no such failure mode: any number of
# conditions may contribute, and the document always evaluates.
#
# deny_reason stays a single complete rule with exactly ONE body, so it can
# never conflict, and reports the lexicographically first matched reason
# (stable for a given packet, so the log/reason is deterministic).
deny_reason := sorted[0] if {
    sorted := sort(deny_reasons)
    count(sorted) > 0
}

reason := deny_reason if { deny_reason != "" }
