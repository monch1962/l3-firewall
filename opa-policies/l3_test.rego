package l3_firewall

import rego.v1

# =============================================================================
# DEFAULT ALLOW TEST
# =============================================================================

test_default_allow if { allow }

# =============================================================================
# RULE 1: CIDR SUBNET MATCHING
# =============================================================================

test_ip_in_subnets_cidr_match if { ip_in_subnets("10.0.1.100", {"10.0.0.0/8"}) }
test_ip_in_subnets_cidr_no_match if { not ip_in_subnets("10.0.1.100", {"192.168.0.0/16"}) }
test_ip_in_subnets_exact_ip if { ip_in_subnets("10.0.0.1", {"10.0.0.1"}) }
test_ip_in_subnets_exact_no_match if { not ip_in_subnets("10.0.0.2", {"10.0.0.1"}) }
test_ip_in_subnets_multiple if { ip_in_subnets("10.0.1.100", {"192.168.0.0/16", "10.0.0.0/8"}) }
test_ip_in_subnets_v6_loopback if { ip_in_subnets("::1", {"::1/128"}) }

# =============================================================================
# RULE 1: IP SPOOFING
# =============================================================================
# Default allowed_subnets is {"0.0.0.0/0"} which matches everything, so 1.2.3.4 is allowed.
# Override allowed_subnets to test blocking.

test_ip_spoofing_allowed if { allow with input.packet as {"src_ip": "10.0.1.100"} }
test_ip_spoofing_blocked if {
    not allow with allowed_subnets as {"10.0.0.0/8"}
        with input.packet as {"src_ip": "1.2.3.4"}
}
test_ip_spoofing_deny_reason if {
    deny_reason == "IP spoofing detected"
        with allowed_subnets as {"10.0.0.0/8"}
        with input.packet as {"src_ip": "1.2.3.4"}
}

# =============================================================================
# RULE 2: PORT SCAN
# =============================================================================

test_port_scan_allowed_low_ports if {
    allow with input.packet as {"tcp_flags": {"syn": true, "ack": false}}
        with input.connection as {"packets_in_flow": 1, "recent_ports": [22, 23]}
}
test_port_scan_blocked_when_exceeds if {
    not allow with input.packet as {"tcp_flags": {"syn": true, "ack": false}}
        with input.connection as {"packets_in_flow": 1, "recent_ports": [22, 23, 25, 80, 443, 8080, 3306, 5432, 6379, 27017, 587, 993, 995, 8443, 9000, 9090, 10000, 11211, 27018, 27019]}
}

# =============================================================================
# RULE 3: SYN FLOOD
# =============================================================================

test_syn_flood_allowed_low_rate if {
    allow with input.packet as {"protocol": "TCP", "tcp_flags": {"syn": true, "ack": false}}
        with input.rate as {"src_ip_pps": 5}
}
test_syn_flood_blocked_high_rate if {
    not allow with input.packet as {"protocol": "TCP", "tcp_flags": {"syn": true, "ack": false}}
        with input.rate as {"src_ip_pps": 200}
}

# =============================================================================
# RULE 4: PROTOCOL ANOMALY
# =============================================================================

test_protocol_anomaly_syn_rst if { not allow with input.packet as {"protocol": "TCP", "tcp_flags": {"syn": true, "rst": true}} }
test_protocol_anomaly_fin_rst if { not allow with input.packet as {"protocol": "TCP", "tcp_flags": {"fin": true, "rst": true}} }
test_protocol_anomaly_syn_fin if { not allow with input.packet as {"protocol": "TCP", "tcp_flags": {"syn": true, "fin": true}} }
test_protocol_anomaly_normal_syn if { allow with input.packet as {"protocol": "TCP", "tcp_flags": {"syn": true, "ack": false, "rst": false, "fin": false}} }

# =============================================================================
# RULE 5: INGRESS/EGRESS FILTERING
# =============================================================================
# Default allowed_subnets is {"0.0.0.0/0"} which allows everything.
# Override to test blocking.

test_ingress_egress_allowed if {
    allow with input.packet as {"src_ip": "10.0.1.100", "dst_ip": "10.0.2.50"}
}
test_ingress_egress_blocked if {
    not allow with allowed_subnets as {"10.0.0.0/8"}
        with input.packet as {"src_ip": "10.0.1.100", "dst_ip": "1.2.3.4"}
}

# =============================================================================
# RULE 6: PORT CONTROL
# =============================================================================
# Default blocked_ports contains {22, 23, 3389, 5900, 5901}

test_port_control_blocked_tcp_22 if { not allow with input.packet as {"protocol": "TCP", "dst_port": 22} }
test_port_control_blocked_udp_23 if { not allow with input.packet as {"protocol": "UDP", "dst_port": 23} }
test_port_control_blocked_tcp_3389 if { not allow with input.packet as {"protocol": "TCP", "dst_port": 3389} }
test_port_control_allowed_https if { allow with input.packet as {"protocol": "TCP", "dst_port": 443} }

test_port_control_deny_reason_tcp if {
    allow == false with input.packet as {"protocol": "TCP", "dst_port": 22}
    deny_reason == "blocked port 22 (TCP)" with input.packet as {"protocol": "TCP", "dst_port": 22}
}
test_port_control_deny_reason_udp if {
    allow == false with input.packet as {"protocol": "UDP", "dst_port": 23}
    deny_reason == "blocked port 23 (UDP)" with input.packet as {"protocol": "UDP", "dst_port": 23}
}

# =============================================================================
# RULE 7: ICMP CONTROL
# =============================================================================
# Default blocked_icmp_types contains {8}

test_icmp_control_echo_request_blocked if { not allow with input.packet as {"protocol": "ICMP", "icmp_type": 8, "icmp_code": 0} }
test_icmp_control_echo_reply_allowed if { allow with input.packet as {"protocol": "ICMP", "icmp_type": 0, "icmp_code": 0} }
test_icmp_control_deny_reason_type if {
    allow == false with input.packet as {"protocol": "ICMP", "icmp_type": 8, "icmp_code": 0}
    deny_reason == "blocked ICMP type=8 code=0" with input.packet as {"protocol": "ICMP", "icmp_type": 8, "icmp_code": 0}
}

# =============================================================================
# RULE 8: CONNECTION STATE VIOLATION
# =============================================================================

test_state_violation_rst_no_flow if {
    not allow with input.packet as {"protocol": "TCP", "tcp_flags": {"rst": true}}
        with input.connection as {"established": false}
}
test_state_violation_rst_established_ok if {
    allow with input.packet as {"protocol": "TCP", "tcp_flags": {"rst": true}}
        with input.connection as {"established": true}
}

# =============================================================================
# RULE 9: PROTOCOL BLOCKING
# =============================================================================

test_protocol_blocking_icmp_blocked if {
    not allow with blocked_protocols as {"ICMP"}
        with input.packet as {"protocol": "ICMP"}
}
test_protocol_blocking_tcp_allowed if {
    allow with blocked_protocols as {"ICMP"}
        with input.packet as {"protocol": "TCP", "dst_port": 443}
}

# =============================================================================
# RULE 10: TRAFFIC RATE LIMIT
# =============================================================================

test_traffic_rate_allowed_low_pps if { allow with input.rate as {"src_ip_pps": 100} }
test_traffic_rate_blocked_high_pps if { not allow with input.rate as {"src_ip_pps": 99999} }
test_traffic_rate_deny_reason if {
    deny_reason == "rate limit exceeded: 99999 pps" with input.rate as {"src_ip_pps": 99999}
}

# =============================================================================
# RULE 11: FRAGMENT ATTACK
# =============================================================================
# Default enable_fragment is false.

test_fragment_attack_nonzero_offset_blocked if {
    not allow with enable_fragment as true
        with input.packet as {"protocol": "TCP", "dst_port": 80, "fragment": {"is_fragment": true, "offset": 100, "more_fragments": true}}
}
test_fragment_attack_zero_offset_allowed if {
    allow with enable_fragment as true
        with input.packet as {"protocol": "TCP", "dst_port": 80, "fragment": {"is_fragment": true, "offset": 0, "more_fragments": true}}
}
test_fragment_attack_disabled if {
    allow with input.packet as {"protocol": "TCP", "dst_port": 80, "fragment": {"is_fragment": true, "offset": 100, "more_fragments": true}}
}

# =============================================================================
# RULE 11b: UNINSPECTABLE FRAGMENT (RFC 1858 tiny fragment) — R80
# =============================================================================
# internal/packet sets fragment.l4_incomplete when a packet must carry an L4
# header but does not (a first fragment short of its protocol's minimum header
# size). No L4-keyed rule can judge such a packet, while the destination
# reassembles the datagram and processes the segment — so it is denied
# fail-closed, with the reason visible in the log and the deny_reason document.

test_incomplete_fragment_blocked if {
    not allow with input.packet as {
        "protocol": "TCP", "dst_port": 0, "fragment": {
            "is_fragment": true, "offset": 0, "more_fragments": true, "l4_incomplete": true,
        },
    }
}
test_incomplete_fragment_reason if {
    deny_reason == "uninspectable fragment: incomplete L4 header (RFC 1858 tiny fragment)" with input.packet as {
        "protocol": "TCP", "dst_port": 0, "fragment": {
            "is_fragment": true, "offset": 0, "more_fragments": true, "l4_incomplete": true,
        },
    }
}
# A first fragment carrying its COMPLETE L4 header is judged by the ordinary
# port rules instead: it must NOT be dropped by the incompleteness rule, and a
# benign port has to stay allowed (legitimate fragmented traffic keeps working).
test_complete_header_fragment_not_marked_incomplete if {
    allow with input.packet as {
        "protocol": "TCP", "dst_port": 443, "fragment": {
            "is_fragment": true, "offset": 0, "more_fragments": true, "l4_incomplete": false,
        },
    }
}
test_complete_header_fragment_blocked_port_still_denied if {
    not allow with input.packet as {
        "protocol": "TCP", "dst_port": 22, "fragment": {
            "is_fragment": true, "offset": 0, "more_fragments": true, "l4_incomplete": false,
        },
    }
}
# A continuation fragment (offset > 0) is never marked incomplete: the header
# is judged in the datagram's first fragment.
test_continuation_fragment_not_blocked_by_incompleteness_rule if {
    allow with input.packet as {
        "protocol": "TCP", "dst_port": 443, "fragment": {
            "is_fragment": true, "offset": 5, "more_fragments": false, "l4_incomplete": false,
        },
    }
}
# Absent field (pre-R80 input shape) must not change any existing decision.
test_incomplete_fragment_absent_field_allows if {
    allow with input.packet as {
        "protocol": "TCP", "dst_port": 443, "fragment": {"is_fragment": true, "offset": 0, "more_fragments": true},
    }
}

# =============================================================================
# PORT RANGES
# =============================================================================

test_port_range_single_port_blocked if {
    not allow with blocked_ports as {22, "8000-9000"}
        with input.packet as {"protocol": "TCP", "dst_port": 22}
}
test_port_range_lower_bound_blocked if {
    not allow with blocked_ports as {22, "8000-9000"}
        with input.packet as {"protocol": "TCP", "dst_port": 8000}
}
test_port_range_upper_bound_blocked if {
    not allow with blocked_ports as {22, "8000-9000"}
        with input.packet as {"protocol": "TCP", "dst_port": 9000}
}
test_port_range_midpoint_blocked if {
    not allow with blocked_ports as {22, "8000-9000"}
        with input.packet as {"protocol": "TCP", "dst_port": 8500}
}
test_port_range_outside_allowed if {
    allow with blocked_ports as {22, "8000-9000"}
        with input.packet as {"protocol": "TCP", "dst_port": 9090}
}
test_port_range_below_allowed if {
    allow with blocked_ports as {22, "8000-9000"}
        with input.packet as {"protocol": "TCP", "dst_port": 21}
}

# =============================================================================
# RULE 12: SOURCE PORT FILTERING
# =============================================================================

test_source_port_blocked_tcp if {
    not allow with blocked_ports as {31337}
        with input.packet as {"protocol": "TCP", "src_port": 31337, "dst_port": 443}
}
test_source_port_allowed_normal if {
    allow with blocked_ports as {31337}
        with input.packet as {"protocol": "TCP", "src_port": 44001, "dst_port": 443}
}

# =============================================================================
# RULE 13: NEW CONNECTION RATE LIMIT
# =============================================================================

test_new_conn_rate_under_limit if { allow with input.rate as {"new_conns_per_sec": 50} }
test_new_conn_rate_over_limit if { not allow with input.rate as {"new_conns_per_sec": 2000} }

# =============================================================================
# RULE 14: PER-PORT RATE LIMIT
# =============================================================================

test_per_port_rate_under_limit if {
    allow with input.rate as {"src_port_pps": 50}
        with input.packet as {"protocol": "TCP", "dst_port": 80}
}
test_per_port_rate_over_limit if {
    not allow with input.rate as {"src_port_pps": 1000}
        with input.packet as {"protocol": "TCP", "dst_port": 80}
}

# =============================================================================
# COMBINED TESTS
# =============================================================================

test_combined_ssh_blocked if {
    not allow with input.packet as {"src_ip": "10.0.1.100", "protocol": "TCP", "dst_port": 22}
}

# =============================================================================
# RULE 15: TIME-BASED ACCESS CONTROL
# =============================================================================
# All tests override blocked_ports to {} to isolate from port control rules.

test_time_based_default_empty_rules_no_block if {
    allow with blocked_ports as {}
        with input.packet as {"protocol": "TCP", "dst_port": 22}
        with input.time as {"utc_hour": 3, "utc_day": 3}
}

test_time_based_deny_within_window if {
    not allow with time_based_rules as [{"ports": {22}, "days": {3}, "start_hour": 0, "end_hour": 23, "effect": "deny"}]
        with blocked_ports as {}
        with input.packet as {"protocol": "TCP", "dst_port": 22}
        with input.time as {"utc_hour": 14, "utc_day": 3}
}

test_time_based_deny_outside_window if {
    allow with time_based_rules as [{"ports": {22}, "days": {3}, "start_hour": 9, "end_hour": 17, "effect": "deny"}]
        with blocked_ports as {}
        with input.packet as {"protocol": "TCP", "dst_port": 22}
        with input.time as {"utc_hour": 20, "utc_day": 3}
}

test_time_based_deny_wrong_day_allowed if {
    allow with time_based_rules as [{"ports": {22}, "days": {1}, "start_hour": 0, "end_hour": 23, "effect": "deny"}]
        with blocked_ports as {}
        with input.packet as {"protocol": "TCP", "dst_port": 22}
        with input.time as {"utc_hour": 14, "utc_day": 3}
}

test_time_based_deny_wrong_port_allowed if {
    allow with time_based_rules as [{"ports": {22}, "days": {3}, "start_hour": 0, "end_hour": 23, "effect": "deny"}]
        with blocked_ports as {}
        with input.packet as {"protocol": "TCP", "dst_port": 443}
        with input.time as {"utc_hour": 14, "utc_day": 3}
}

test_time_based_deny_reason if {
    deny_reason == "time-based block: port=22 during restricted hours (UTC 0:00-23:00)"
        with time_based_rules as [{"ports": {22}, "days": {3}, "start_hour": 0, "end_hour": 23, "effect": "deny"}]
        with blocked_ports as {}
        with input.packet as {"protocol": "TCP", "dst_port": 22}
        with input.time as {"utc_hour": 14, "utc_day": 3}
}

test_time_based_allow_within_window if {
    allow with time_based_rules as [{"ports": {443}, "days": {3}, "start_hour": 9, "end_hour": 17, "effect": "allow"}]
        with blocked_ports as {}
        with input.packet as {"protocol": "TCP", "dst_port": 443}
        with input.time as {"utc_hour": 12, "utc_day": 3}
}

test_time_based_allow_outside_window_blocked if {
    not allow with time_based_rules as [{"ports": {443}, "days": {3}, "start_hour": 9, "end_hour": 17, "effect": "allow"}]
        with blocked_ports as {}
        with input.packet as {"protocol": "TCP", "dst_port": 443}
        with input.time as {"utc_hour": 20, "utc_day": 3}
}

test_time_based_allow_reason_outside_window if {
    deny_reason == "time-based block outside window: port=443 (only allowed UTC 9:00-17:00)"
        with time_based_rules as [{"ports": {443}, "days": {3}, "start_hour": 9, "end_hour": 17, "effect": "allow"}]
        with blocked_ports as {}
        with input.packet as {"protocol": "TCP", "dst_port": 443}
        with input.time as {"utc_hour": 20, "utc_day": 3}
}

test_time_based_deny_all_days_empty_set if {
    not allow with time_based_rules as [{"ports": {22}, "days": {}, "start_hour": 0, "end_hour": 23, "effect": "deny"}]
        with blocked_ports as {}
        with input.packet as {"protocol": "TCP", "dst_port": 22}
        with input.time as {"utc_hour": 14, "utc_day": 0}
}

test_time_based_deny_multiple_ports if {
    not allow with time_based_rules as [{"ports": {22, 23, 3389}, "days": {3}, "start_hour": 0, "end_hour": 23, "effect": "deny"}]
        with blocked_ports as {}
        with input.packet as {"protocol": "TCP", "dst_port": 23}
        with input.time as {"utc_hour": 14, "utc_day": 3}
}

test_time_based_deny_start_hour_edge_case if {
    not allow with time_based_rules as [{"ports": {22}, "days": {3}, "start_hour": 9, "end_hour": 17, "effect": "deny"}]
        with blocked_ports as {}
        with input.packet as {"protocol": "TCP", "dst_port": 22}
        with input.time as {"utc_hour": 9, "utc_day": 3}
}

test_time_based_deny_end_hour_edge_case if {
    allow with time_based_rules as [{"ports": {22}, "days": {3}, "start_hour": 9, "end_hour": 17, "effect": "deny"}]
        with blocked_ports as {}
        with input.packet as {"protocol": "TCP", "dst_port": 22}
        with input.time as {"utc_hour": 17, "utc_day": 3}
}

# =============================================================================
# RULE 16: GEOIP COUNTRY BLOCKING
# =============================================================================

test_geoip_blocked_src_default_kp if {
    not allow with input.geo as {"src_country": "KP", "dst_country": ""}
}

test_geoip_blocked_src_override_empty if {
    allow with blocked_src_countries as {}
        with input.geo as {"src_country": "KP", "dst_country": ""}
}

test_geoip_blocked_src_us_allowed if {
    allow with input.geo as {"src_country": "US", "dst_country": ""}
}

test_geoip_allowed_src_list_blocked if {
    not allow with allowed_src_countries as {"US", "CA"}
        with input.geo as {"src_country": "CN", "dst_country": ""}
}

test_geoip_allowed_src_list_allowed if {
    allow with allowed_src_countries as {"US", "CA"}
        with input.geo as {"src_country": "US", "dst_country": ""}
}

test_geoip_allowed_src_empty_not_blocked if {
    allow with allowed_src_countries as {"US", "CA"}
        with input.geo as {"src_country": "", "dst_country": ""}
}

test_geoip_allowed_dst_list_blocked if {
    not allow with allowed_dst_countries as {"US"}
        with input.geo as {"src_country": "", "dst_country": "CN"}
}

test_geoip_allowed_dst_list_allowed if {
    allow with allowed_dst_countries as {"US"}
        with input.geo as {"src_country": "", "dst_country": "US"}
}

test_geoip_blocked_src_reason if {
    deny_reason == "blocked source country: KP"
        with input.geo as {"src_country": "KP", "dst_country": ""}
}

test_geoip_allowed_src_reason if {
    deny_reason == "source country CN not in allowed list"
        with allowed_src_countries as {"US", "CA"}
        with input.geo as {"src_country": "CN", "dst_country": ""}
}

test_geoip_allowed_dst_reason if {
    deny_reason == "destination country CN not in allowed list"
        with allowed_dst_countries as {"US"}
        with input.geo as {"src_country": "", "dst_country": "CN"}
}

# =============================================================================
# R78: OVERLAPPING DENY RULES MUST NOT CONFLICT
# =============================================================================
# Several deny rules can match the same packet. deny_reasons is a partial set
# so all of them may contribute and the decision document still evaluates.
# Spelling them as repeated complete rules (`deny_reason := "..." if {...}`)
# makes OPA raise `eval_conflict_error: complete rules must not produce
# multiple outputs` for the WHOLE data.l3_firewall document as soon as two
# bodies are true — and the engine's default (non-fail-closed) error path
# turned that into an ALLOW, i.e. a two-rule packet bypassed every deny rule.
# These tests pin the conflict-free behavior for the overlapping cases an
# attacker can craft.

# Stealth probe: blocked port 22 AND invalid SYN+RST flags.
test_overlapping_blocked_port_and_anomaly_denies if {
    allow == false with input.packet as {"protocol": "TCP", "dst_port": 22, "tcp_flags": {"syn": true, "rst": true}}
}

test_overlapping_blocked_port_and_anomaly_both_reasons_match if {
    count(deny_reasons) == 2 with input.packet as {"protocol": "TCP", "dst_port": 22, "tcp_flags": {"syn": true, "rst": true}}
}

test_overlapping_blocked_port_and_anomaly_reason_is_single_string if {
    reason == "blocked port 22 (TCP)" with input.packet as {"protocol": "TCP", "dst_port": 22, "tcp_flags": {"syn": true, "rst": true}}
}

# Fast SYN scan: port-scan AND SYN-flood thresholds crossed by the same packet.
test_overlapping_port_scan_and_syn_flood_denies if {
    allow == false
        with input.packet as {"protocol": "TCP", "dst_port": 443, "tcp_flags": {"syn": true, "ack": false}}
        with input.connection as {"packets_in_flow": 1, "recent_ports": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]}
        with input.rate as {"src_ip_pps": 500}
}

test_overlapping_port_scan_and_syn_flood_reason_is_deterministic if {
    # sort() picks the lexicographically first matched reason ("SYN ..." < "port ...").
    reason == "SYN flood detected"
        with input.packet as {"protocol": "TCP", "dst_port": 443, "tcp_flags": {"syn": true, "ack": false}}
        with input.connection as {"packets_in_flow": 1, "recent_ports": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]}
        with input.rate as {"src_ip_pps": 500}
}

# ICMP echo flood: denied type 8 AND the ICMP flood rate threshold.
test_overlapping_icmp_type_and_flood_denies if {
    allow == false
        with input.packet as {"protocol": "ICMP", "icmp_type": 8, "icmp_code": 0}
        with input.rate as {"src_ip_pps": 50}
}

test_overlapping_icmp_type_and_flood_both_reasons_match if {
    count(deny_reasons) == 2
        with input.packet as {"protocol": "ICMP", "icmp_type": 8, "icmp_code": 0}
        with input.rate as {"src_ip_pps": 50}
}

# No deny rule matches: the partial set is empty and reason is undefined
# (the engine leaves its Reason field empty), never an error.
test_no_deny_rule_means_no_reason if {
    allow
    not deny_reason
        with input.packet as {"protocol": "TCP", "dst_port": 443, "tcp_flags": {"syn": true, "ack": false}}
}

# =============================================================================
# R79: IPv6 ADDRESS-FAMILY COVERAGE
# =============================================================================
# allowed_subnets defaulted to {"0.0.0.0/0"} — an IPv4-only wildcard.
# net.cidr_contains() is family-strict, so no IPv6 address is ever contained in
# an IPv4 CIDR: ip_in_subnets("2001:db8::1", {"0.0.0.0/0"}) is false. RULE 1
# (deny_ip_spoofing) and RULE 5 (deny_ingress_egress) are both enabled by
# default and both fire on that false, so EVERY IPv6 packet — benign TCP, UDP,
# ICMPv6, the lot — was denied with deny_reason == "IP spoofing detected".
# The deny-override model's documented contract ("traffic passes by default")
# was violated for an entire address family, and internal/packet parses IPv6
# (including extension headers), so the firewall silently dropped 100% of IPv6
# traffic in its shipped configuration.
#
# The default allowlist must therefore carry a wildcard for BOTH families.
# The helper itself is NOT made family-tolerant on purpose: an operator who
# configures a v4-only allowlist is keeping IPv6 fail-CLOSED (unlisted family
# = denied), which is the safe reading of an explicit restriction. Only the
# shipped default — whose intent is "allow everything" — was wrong.

test_ip_in_subnets_v6_wildcard if { ip_in_subnets("2001:db8::1", {"::/0"}) }

# A benign IPv6 packet must pass with the shipped default configuration.
test_default_allows_benign_ipv6_tcp if {
    allow with input.packet as {"protocol": "TCP", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "dst_port": 80, "tcp_flags": {"syn": true, "ack": false}}
}
test_default_allows_benign_ipv6_udp if {
    allow with input.packet as {"protocol": "UDP", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "dst_port": 53}
}
# R81: this test used to send an ICMPv6 ECHO REQUEST (type 128) and assert it
# was allowed — R79 documented that the policy's ICMP rules were IPv4-keyed, so
# ICMPv6 was visible to the parser but unpoliced. R81 makes RULE 7
# family-complete: a v6 echo request is now denied (the v6 twin of blocked
# IPv4 type 8), while genuine IPv6 plumbing stays allowed. Neighbour
# solicitation (type 135) is the benign-ICMPv6 case that must keep flowing.
test_default_allows_benign_ipv6_icmpv6 if {
    allow with input.packet as {"protocol": "ICMPv6", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "icmp_type": 135, "icmp_code": 0}
}
test_default_ipv6_traffic_produces_no_deny_reason if {
    allow
    not deny_reason
        with input.packet as {"protocol": "TCP", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "dst_port": 80, "tcp_flags": {"syn": true, "ack": false}}
}

# The R79 fix must not blind the deny rules that DO apply to IPv6: a SYN to a
# blocked port from an IPv6 source is still denied — and now for the right
# reason (pre-fix the packet was denied as "IP spoofing detected", which masked
# the port rule entirely).
test_ipv6_blocked_port_denied_for_the_port_reason if {
    allow == false
        with input.packet as {"protocol": "TCP", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "dst_port": 22, "tcp_flags": {"syn": true, "ack": false}}
    deny_reason == "blocked port 22 (TCP)"
        with input.packet as {"protocol": "TCP", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "dst_port": 22, "tcp_flags": {"syn": true, "ack": false}}
}
test_ipv6_udp_blocked_port_denied if {
    allow == false
        with input.packet as {"protocol": "UDP", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "dst_port": 3389}
}

# An IPv6 allowlist still enforces IPv6 source authorization (anti-spoofing on
# the v6 side, the RULE 1 contract applied to a v6 prefix).
test_ipv6_source_outside_v6_allowlist_denied if {
    allow == false
        with allowed_subnets as {"2001:db8::/32"}
        with input.packet as {"protocol": "TCP", "src_ip": "2001:dead::1", "dst_ip": "2001:db8::2", "dst_port": 80, "tcp_flags": {"syn": true, "ack": false}}
}
test_ipv6_source_inside_v6_allowlist_allowed if {
    allow
        with allowed_subnets as {"2001:db8::/32"}
        with input.packet as {"protocol": "TCP", "src_ip": "2001:db8::9", "dst_ip": "2001:db8::2", "dst_port": 80, "tcp_flags": {"syn": true, "ack": false}}
}

# A v4-only operator allowlist keeps IPv6 fail-closed (documented semantics —
# the helper is deliberately family-strict, only the shipped default changed).
test_v4_only_allowlist_keeps_ipv6_denied if {
    not allow
        with allowed_subnets as {"10.0.0.0/8"}
        with input.packet as {"protocol": "TCP", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "dst_port": 80, "tcp_flags": {"syn": true, "ack": false}}
}

# Regression: the IPv4 default path is unchanged.
test_default_allows_benign_ipv4_tcp if {
    allow with input.packet as {"protocol": "TCP", "src_ip": "10.0.1.100", "dst_ip": "10.0.2.50", "dst_port": 80, "tcp_flags": {"syn": true, "ack": false}}
}
test_default_allows_benign_ipv4_udp if {
    allow with input.packet as {"protocol": "UDP", "src_ip": "10.0.1.100", "dst_ip": "10.0.2.50", "dst_port": 53}
}
test_ipv4_blocked_port_still_denied if {
    allow == false with input.packet as {"protocol": "TCP", "src_ip": "10.0.1.100", "dst_ip": "10.0.2.50", "dst_port": 22, "tcp_flags": {"syn": true, "ack": false}}
}

# =============================================================================
# R81 — RULE 7 is family-complete: the ICMP controls must police ICMPv6 too
# =============================================================================
# R79 taught internal/packet to classify ICMPv6 as protocol "ICMPv6" and to
# populate icmp_type/icmp_code, but RULE 7's two bodies were keyed on
# protocol == "ICMP" — so a v6 echo request could never match blocked_icmp_types
# (even if an operator listed 128) and the flood control did not exist for the
# v6 family at all. The v6 type set defaults to {128} (echo request, the twin of
# IPv4 type 8) and the v6 flood threshold is 10x the IPv4 one so legitimate
# neighbour-discovery bursts are not policed by IPv4-tuned numbers.

test_icmpv6_echo_request_blocked if {
    not allow with input.packet as {"protocol": "ICMPv6", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "icmp_type": 128, "icmp_code": 0}
}
test_icmpv6_echo_request_deny_reason if {
    allow == false with input.packet as {"protocol": "ICMPv6", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "icmp_type": 128, "icmp_code": 0}
    deny_reason == "blocked ICMPv6 type=128 code=0" with input.packet as {"protocol": "ICMPv6", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "icmp_type": 128, "icmp_code": 0}
}
test_icmpv6_echo_reply_allowed if {
    allow with input.packet as {"protocol": "ICMPv6", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "icmp_type": 129, "icmp_code": 0}
}
test_icmpv6_neighbor_solicitation_allowed if {
    allow with input.packet as {"protocol": "ICMPv6", "src_ip": "fe80::1", "dst_ip": "ff02::1:ff00:2", "icmp_type": 135, "icmp_code": 0}
}
test_icmpv6_router_advertisement_allowed_by_default if {
    allow with input.packet as {"protocol": "ICMPv6", "src_ip": "fe80::1", "dst_ip": "ff02::1", "icmp_type": 134, "icmp_code": 0}
}
test_icmpv6_type_set_is_operator_extendable if {
    not allow
        with blocked_icmpv6_types as {128, 136}
        with input.packet as {"protocol": "ICMPv6", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "icmp_type": 136, "icmp_code": 0}
}
test_icmpv6_flood_blocked if {
    not allow
        with input.rate as {"src_ip_pps": 500}
        with input.packet as {"protocol": "ICMPv6", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "icmp_type": 129, "icmp_code": 0}
}
test_icmpv6_flood_deny_reason if {
    allow == false
        with input.rate as {"src_ip_pps": 500}
        with input.packet as {"protocol": "ICMPv6", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "icmp_type": 129, "icmp_code": 0}
    deny_reason == "ICMPv6 flood detected"
        with input.rate as {"src_ip_pps": 500}
        with input.packet as {"protocol": "ICMPv6", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "icmp_type": 129, "icmp_code": 0}
}
# The v6 threshold is deliberately higher than the IPv4 one: NDP/MLD bursts are
# legitimate, an ICMP flood is thousands of packets per second.
test_icmpv6_below_v6_flood_threshold_allowed if {
    allow
        with input.rate as {"src_ip_pps": 50}
        with input.packet as {"protocol": "ICMPv6", "src_ip": "2001:db8::1", "dst_ip": "2001:db8::2", "icmp_type": 129, "icmp_code": 0}
}
# Regressions: the IPv4 arm of RULE 7 is unchanged.
test_icmpv4_echo_request_still_blocked_r81 if {
    allow == false with input.packet as {"protocol": "ICMP", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "icmp_type": 8, "icmp_code": 0}
}
test_icmpv4_flood_still_blocked_r81 if {
    allow == false
        with input.rate as {"src_ip_pps": 200}
        with input.packet as {"protocol": "ICMP", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "icmp_type": 0, "icmp_code": 0}
}

# =============================================================================
# RULE 11c/11d: ENCAPSULATION PLANE — R102
# =============================================================================
# One prepended carrier header (IPIP/GRE/6in4/ESP/...) used to hide the L4
# header from every rule: input.packet was reported as "IP-4" with dst_port 0,
# so a blocked-port SYN passed. internal/packet now judges one level of the
# inner packet where it is in the clear (protocol/ports/flags then describe the
# INNER packet the destination processes) and reports what it could not judge.

# A judged inner packet is judged by the ORDINARY rules — the port block applies
# to the inner port, which is what the decapsulating host delivers.
test_encapsulated_inner_blocked_port_blocked if {
    not allow with input.packet as {
        "protocol": "TCP", "dst_port": 22, "src_port": 40000,
        "outer_protocol": "IP-4", "encapsulated": true,
        "encapsulation": "IPv4-in-IPv4", "encapsulation_judged": true,
        "tcp_flags": {"syn": true, "ack": false},
    }
}
test_encapsulated_inner_blocked_port_reason if {
    deny_reason == "blocked port 22 (TCP)" with input.packet as {
        "protocol": "TCP", "dst_port": 22, "src_port": 40000,
        "outer_protocol": "IP-4", "encapsulated": true,
        "encapsulation": "IPv4-in-IPv4", "encapsulation_judged": true,
        "tcp_flags": {"syn": true, "ack": false},
    }
}
# False-block guard: a judged inner flow to a benign port keeps flowing.
test_encapsulated_inner_benign_port_allowed if {
    allow with input.packet as {
        "protocol": "TCP", "dst_port": 443, "src_port": 40000,
        "outer_protocol": "IP-4", "encapsulated": true,
        "encapsulation": "IPv4-in-IPv4", "encapsulation_judged": true,
        "tcp_flags": {"syn": true, "ack": false},
    }
}

# An OPAQUE carrier (ESP encrypted, EtherIP/L2TP frame payload, or an inner
# header the parser could not resolve) cannot be judged by any L4 rule and is
# denied fail-closed by default.
test_opaque_encapsulation_blocked if {
    not allow with input.packet as {
        "protocol": "IP-50", "dst_port": 0,
        "outer_protocol": "IP-50", "encapsulated": true,
        "encapsulation": "ESP", "encapsulation_judged": false,
    }
}
test_opaque_encapsulation_reason if {
    deny_reason == "uninspectable encapsulation: ESP (inner L4 not judged)" with input.packet as {
        "protocol": "IP-50", "dst_port": 0,
        "outer_protocol": "IP-50", "encapsulated": true,
        "encapsulation": "ESP", "encapsulation_judged": false,
    }
}
# The knob is the operator's explicit acceptance that those bytes are not
# inspected — it must actually restore the pre-R102 behaviour when set.
test_opaque_encapsulation_allowed_when_enabled if {
    allow with enable_encapsulation as true
        with input.packet as {
            "protocol": "IP-50", "dst_port": 0,
            "outer_protocol": "IP-50", "encapsulated": true,
            "encapsulation": "ESP", "encapsulation_judged": false,
        }
}
# A plain packet (fields present and false) must not trip either rule.
test_plain_packet_not_affected_by_encapsulation_rule if {
    allow with input.packet as {
        "protocol": "TCP", "dst_port": 443,
        "encapsulated": false, "encapsulation": "",
        "encapsulation_judged": false, "ext_chain_unresolved": false,
    }
}

# R92's contract survives: the CARRIER name is still blockable by name, even
# though `protocol` now reports the inner L4.
test_carrier_blocklist_matches_outer_protocol if {
    not allow with blocked_protocols as {"IP-47"}
        with input.packet as {
            "protocol": "TCP", "dst_port": 443, "src_port": 40000,
            "outer_protocol": "IP-47", "encapsulated": true,
            "encapsulation": "GRE", "encapsulation_judged": true,
            "tcp_flags": {"syn": true, "ack": false},
        }
}
test_carrier_blocklist_reason_names_the_carrier if {
    deny_reason == "blocked protocol IP-47" with blocked_protocols as {"IP-47"}
        with input.packet as {
            "protocol": "TCP", "dst_port": 443, "src_port": 40000,
            "outer_protocol": "IP-47", "encapsulated": true,
            "encapsulation": "GRE", "encapsulation_judged": true,
            "tcp_flags": {"syn": true, "ack": false},
        }
}

# RULE 11d: a next-header chain past the hop budget resolves to no L4 fields and
# is denied fail-closed, with no knob (the attacker chooses the chain length).
test_unresolved_ext_chain_blocked if {
    not allow with input.packet as {
        "protocol": "IP-0", "dst_port": 0,
        "encapsulated": false, "encapsulation": "",
        "encapsulation_judged": false, "ext_chain_unresolved": true,
    }
}
test_unresolved_ext_chain_reason if {
    deny_reason == "unresolved IPv6 extension-header chain: exceeds the hop budget, no L4 header judged" with input.packet as {
        "protocol": "IP-0", "dst_port": 0,
        "encapsulated": false, "encapsulation": "",
        "encapsulation_judged": false, "ext_chain_unresolved": true,
    }
}

# =============================================================================
# R103: the inner L3 identity of a judged encapsulation carrier
# =============================================================================

# The blocklisted/blocked INNER source is what the decapsulating host delivers.
# With a restricted allowlist, an inner source outside it is spoofed traffic the
# outer check cannot see.
test_inner_source_outside_allowed_subnets_denied if {
    not allow with input.packet as {
        "protocol": "TCP", "src_ip": "10.9.9.9", "dst_ip": "10.0.0.5",
        "src_port": 40000, "dst_port": 443,
        "inner_src_ip": "203.0.113.50", "inner_dst_ip": "10.0.0.5",
        "effective_src_ip": "203.0.113.50", "effective_dst_ip": "10.0.0.5",
        "outer_protocol": "IP-4", "encapsulated": true,
        "encapsulation": "IPv4-in-IPv4", "encapsulation_judged": true,
        "tcp_flags": {"syn": true, "ack": false},
    } with allowed_subnets as {"10.0.0.0/8"}
}

test_inner_source_outside_allowed_subnets_reason if {
    deny_reasons["IP spoofing detected"] with input.packet as {
        "protocol": "TCP", "src_ip": "10.9.9.9", "dst_ip": "10.0.0.5",
        "src_port": 40000, "dst_port": 443,
        "inner_src_ip": "203.0.113.50", "inner_dst_ip": "10.0.0.5",
        "effective_src_ip": "203.0.113.50", "effective_dst_ip": "10.0.0.5",
        "outer_protocol": "IP-4", "encapsulated": true,
        "encapsulation": "IPv4-in-IPv4", "encapsulation_judged": true,
        "tcp_flags": {"syn": true, "ack": false},
    } with allowed_subnets as {"10.0.0.0/8"}
}

# False-block guard: an inner source inside the allowlist keeps flowing.
test_inner_source_inside_allowed_subnets_allowed if {
    allow with input.packet as {
        "protocol": "TCP", "src_ip": "10.9.9.9", "dst_ip": "10.0.0.5",
        "src_port": 40000, "dst_port": 443,
        "inner_src_ip": "10.1.2.3", "inner_dst_ip": "10.0.0.5",
        "effective_src_ip": "10.1.2.3", "effective_dst_ip": "10.0.0.5",
        "outer_protocol": "IP-4", "encapsulated": true,
        "encapsulation": "IPv4-in-IPv4", "encapsulation_judged": true,
        "tcp_flags": {"syn": true, "ack": false},
    } with allowed_subnets as {"10.0.0.0/8"}
}

# RULE 5 mirrors RULE 1 on the inner destination.
test_inner_destination_outside_allowed_subnets_denied if {
    not allow with input.packet as {
        "protocol": "TCP", "src_ip": "10.9.9.9", "dst_ip": "10.0.0.5",
        "src_port": 40000, "dst_port": 443,
        "inner_src_ip": "10.1.2.3", "inner_dst_ip": "8.8.8.8",
        "effective_src_ip": "10.1.2.3", "effective_dst_ip": "8.8.8.8",
        "outer_protocol": "IP-4", "encapsulated": true,
        "encapsulation": "IPv4-in-IPv4", "encapsulation_judged": true,
        "tcp_flags": {"syn": true, "ack": false},
    } with allowed_subnets as {"10.0.0.0/8"}
}

# Regression: a plain packet has no inner keys and the rules stay inert.
test_plain_packet_unaffected_by_inner_address_rules if {
    allow with input.packet as {
        "protocol": "TCP", "src_ip": "10.9.9.9", "dst_ip": "10.0.0.5",
        "src_port": 40000, "dst_port": 443,
        "encapsulated": false, "encapsulation": "",
        "encapsulation_judged": false, "ext_chain_unresolved": false,
        "tcp_flags": {"syn": true, "ack": false},
    } with allowed_subnets as {"10.0.0.0/8"}
}

# =============================================================================
# R104: the carrier must not launder what it carries
# =============================================================================
# Two facts the parser copies onto the outer packet decided whether the shipped
# controls fired: the inner packet's FRAGMENT state and every CARRIER level.
# R102/R103 copied neither completely, so an operator's enable_fragment control
# and their carrier blocklist were both inert for tunneled traffic.

# RULE 11 must fire on a fragment delivered inside a carrier. Pre-R104 the
# carrier reported is_fragment=false/offset=0 and this packet was allowed.
test_tunneled_non_first_fragment_denied if {
    not allow with input.packet as {
        "protocol": "TCP", "src_ip": "203.0.113.9", "dst_ip": "198.51.100.7",
        "src_port": 40000, "dst_port": 443,
        "encapsulated": true, "encapsulation": "IPv4-in-IPv4",
        "outer_protocol": "IP-4", "encapsulation_judged": true,
        "fragment": {"is_fragment": true, "offset": 8, "l4_incomplete": false},
    } with enable_fragment as true
}

# False-block guard: a complete, unfragmented datagram inside the same carrier
# must still pass (the fix must not turn "fragment attack" into "deny tunnels").
test_tunneled_unfragmented_datagram_allowed if {
    allow with input.packet as {
        "protocol": "TCP", "src_ip": "203.0.113.9", "dst_ip": "198.51.100.7",
        "src_port": 40000, "dst_port": 443,
        "encapsulated": true, "encapsulation": "IPv4-in-IPv4",
        "outer_protocol": "IP-4", "encapsulation_judged": true,
        "fragment": {"is_fragment": false, "offset": 0, "l4_incomplete": false},
    } with enable_fragment as true
}

# RULE 9 must block a carrier at ANY nesting level. "forbid GRE outright" was
# defeated by prepending one IPIP header: outer_protocol reported the IPIP hop
# and the GRE survived only in `encapsulation`, which RULE 9 never consulted.
test_nested_carrier_protocol_denied if {
    not allow with input.packet as {
        "protocol": "TCP", "src_ip": "203.0.113.9", "dst_ip": "198.51.100.7",
        "dst_port": 443, "outer_protocol": "IP-4",
        "encapsulated": true, "encapsulation": "GRE", "encapsulation_judged": true,
        "encapsulation_chain": ["IP-4", "IP-47"],
        "tcp_flags": {"syn": true, "ack": false},
    } with blocked_protocols as {"IP-47"}
}

test_nested_carrier_protocol_deny_reason if {
    deny_reasons["blocked protocol IP-47"] with input.packet as {
        "protocol": "TCP", "src_ip": "203.0.113.9", "dst_ip": "198.51.100.7",
        "dst_port": 443, "outer_protocol": "IP-4",
        "encapsulated": true, "encapsulation": "GRE", "encapsulation_judged": true,
        "encapsulation_chain": ["IP-4", "IP-47"],
        "tcp_flags": {"syn": true, "ack": false},
    } with blocked_protocols as {"IP-47"}
}

# False-block guard: an unlisted nested chain keeps flowing.
test_nested_carrier_unlisted_allowed if {
    allow with input.packet as {
        "protocol": "TCP", "src_ip": "203.0.113.9", "dst_ip": "198.51.100.7",
        "dst_port": 443, "outer_protocol": "IP-4",
        "encapsulated": true, "encapsulation": "GRE", "encapsulation_judged": true,
        "encapsulation_chain": ["IP-4", "IP-47"],
        "tcp_flags": {"syn": true, "ack": false},
    } with blocked_protocols as {"IP-50"}
}

# RULE 9's single-level control (R102) must keep working unchanged.
test_bare_carrier_protocol_still_denied if {
    not allow with input.packet as {
        "protocol": "TCP", "src_ip": "203.0.113.9", "dst_ip": "198.51.100.7",
        "dst_port": 443, "outer_protocol": "IP-47",
        "encapsulated": true, "encapsulation": "GRE", "encapsulation_judged": true,
        "encapsulation_chain": ["IP-47"],
        "tcp_flags": {"syn": true, "ack": false},
    } with blocked_protocols as {"IP-47"}
}

# A plain packet carries no chain, so RULE 9 must not start blocking it.
test_plain_packet_has_no_carrier_chain_to_match if {
    allow with input.packet as {
        "protocol": "TCP", "src_ip": "203.0.113.9", "dst_ip": "198.51.100.7",
        "dst_port": 443, "tcp_flags": {"syn": true, "ack": false},
    } with blocked_protocols as {"IP-47"}
}

# R104: the effective address is the ONE key a policy author should use. A rule
# written the obvious way judges the delivered address, not the tunnel endpoint.
test_effective_source_outside_allowlist_denied if {
    not allow with input.packet as {
        "protocol": "TCP", "src_ip": "10.9.9.9", "dst_ip": "10.0.0.5",
        "src_port": 40000, "dst_port": 443,
        "effective_src_ip": "203.0.113.50", "effective_dst_ip": "10.0.0.5",
        "tcp_flags": {"syn": true, "ack": false},
    } with allowed_subnets as {"10.0.0.0/8"}
}

test_effective_destination_outside_allowlist_denied if {
    not allow with input.packet as {
        "protocol": "TCP", "src_ip": "10.9.9.9", "dst_ip": "10.0.0.5",
        "src_port": 40000, "dst_port": 443,
        "effective_src_ip": "10.1.2.3", "effective_dst_ip": "8.8.8.8",
        "tcp_flags": {"syn": true, "ack": false},
    } with allowed_subnets as {"10.0.0.0/8"}
}

# Backward compatibility: an input that predates effective_* (or an
# operator-authored test fixture) still falls back to src_ip/dst_ip.
test_missing_effective_key_falls_back_to_packet_address if {
    not allow with input.packet as {
        "protocol": "TCP", "src_ip": "1.2.3.4", "dst_ip": "10.0.0.5",
        "src_port": 40000, "dst_port": 443,
        "tcp_flags": {"syn": true, "ack": false},
    } with allowed_subnets as {"10.0.0.0/8"}
}
