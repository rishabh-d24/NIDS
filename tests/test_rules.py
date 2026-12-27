"""Detector tests with hand-made packets (no Scapy, no network)."""

from nids.packet import ACK, ARP_REPLY, ARP_REQUEST, RST, SYN, PacketInfo
from nids.rules import (
    ArpSpoofDetector,
    Cooldown,
    IcmpFloodDetector,
    PortScanDetector,
    SynFloodDetector,
    WindowCounter,
    WindowDistinct,
)


def tcp(ts, src, dst, dport, flags=SYN, sport=40000):
    return PacketInfo(ts=ts, proto="tcp", src_ip=src, dst_ip=dst, src_port=sport,
                      dst_port=dport, tcp_flags=flags, ip_version=4)


def udp(ts, src, sport, dst, dport):
    return PacketInfo(ts=ts, proto="udp", src_ip=src, dst_ip=dst, src_port=sport,
                      dst_port=dport, ip_version=4)


def ping(ts, src, dst, icmp_type=8, version=4):
    return PacketInfo(ts=ts, proto="icmp", src_ip=src, dst_ip=dst, icmp_type=icmp_type,
                      ip_version=version)


def arp(ts, ip, mac, op=ARP_REPLY):
    return PacketInfo(ts=ts, proto="arp", src_ip=ip, dst_ip="10.0.0.10", arp_op=op, src_mac=mac)


def run(detector, packets):
    alerts = []
    for p in packets:
        alerts.extend(detector.process(p))
    return alerts


# --- helpers ---------------------------------------------------------------

def test_window_counter_drops_old_events():
    c = WindowCounter(window=1.5)
    assert c.add("k", 0.0) == 1
    assert c.add("k", 1.0) == 2
    assert c.add("k", 2.0) == 2  # the event at 0.0 is older than 2.0 - 1.5
    c.prune(10.0)
    assert len(c) == 0


def test_window_distinct_counts_values_once_and_refreshes_them():
    d = WindowDistinct(window=10)
    assert d.add("k", 1, 0.0) == 1
    assert d.add("k", 1, 1.0) == 1
    assert d.add("k", 2, 2.0) == 2
    assert d.add("k", 1, 9.0) == 2  # value 1 was refreshed at 9.0
    assert d.add("k", 3, 11.5) == 3  # value 2 (seen at 2.0) is still inside 1.5..11.5
    assert d.add("k", 4, 12.5) == 3  # now value 2 has expired; 1 (9.0), 3 and 4 remain
    d.prune(100.0)
    assert len(d) == 0


def test_cooldown():
    c = Cooldown(60)
    assert c.ready("k", 0)
    assert not c.ready("k", 59.9)
    assert c.ready("k", 60)
    assert c.ready("other", 1)


# --- port scan -------------------------------------------------------------

def test_port_scan_alerts_at_threshold_and_only_once():
    det = PortScanDetector(threshold=25, window_seconds=10)
    probes = [tcp(port * 0.01, "10.0.0.66", "10.0.0.10", port) for port in range(1, 101)]
    alerts = run(det, probes[:24])
    assert alerts == []
    alerts = run(det, probes[24:])
    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule == "port_scan"
    assert (a.src_ip, a.dst_ip) == ("10.0.0.66", "10.0.0.10")
    assert a.details["distinct_ports"] == 25


def test_port_scan_alerts_again_after_cooldown():
    det = PortScanDetector(threshold=25, window_seconds=10, cooldown_seconds=60)
    first = [tcp(0 + i * 0.01, "10.0.0.66", "10.0.0.10", 1000 + i) for i in range(30)]
    second = [tcp(100 + i * 0.01, "10.0.0.66", "10.0.0.10", 2000 + i) for i in range(30)]
    assert len(run(det, first)) == 1
    assert len(run(det, second)) == 1


def test_slow_scan_below_rate_is_not_flagged():
    det = PortScanDetector(threshold=25, window_seconds=10)
    probes = [tcp(i * 1.0, "10.0.0.66", "10.0.0.10", 1 + i) for i in range(100)]
    assert run(det, probes) == []  # at most 11 ports in any 10 s


def test_replies_and_resets_are_not_probes():
    det = PortScanDetector(threshold=25)
    syn_acks = [tcp(i * 0.01, "10.0.0.10", "10.0.0.66", 1 + i, flags=SYN | ACK) for i in range(50)]
    resets = [tcp(i * 0.01, "10.0.0.10", "10.0.0.66", 1 + i, flags=RST) for i in range(50)]
    assert run(det, syn_acks + resets) == []


def test_fin_null_and_xmas_probes_count():
    det = PortScanDetector(threshold=25)
    probes = [tcp(i * 0.01, "10.0.0.66", "10.0.0.10", 1 + i, flags=flags)
              for i, flags in enumerate([0x01, 0x00, 0x29] * 10)]  # FIN, NULL, FIN+PSH+URG
    assert len(run(det, probes)) == 1


def test_scan_is_counted_per_pair_of_hosts():
    det = PortScanDetector(threshold=25)
    a = [tcp(i * 0.01, "10.0.0.66", "10.0.0.10", 1 + i) for i in range(20)]
    b = [tcp(i * 0.01, "10.0.0.77", "10.0.0.10", 1 + i) for i in range(20)]
    assert run(det, a + b) == []


def test_dns_answers_to_many_ports_are_not_a_scan():
    det = PortScanDetector(threshold=25)
    packets = []
    for i in range(40):
        packets.append(udp(i * 0.1, "10.0.0.10", 50000 + i, "10.0.0.1", 53))
        packets.append(udp(i * 0.1 + 0.01, "10.0.0.1", 53, "10.0.0.10", 50000 + i))
    assert run(det, packets) == []


def test_unsolicited_udp_to_many_ports_is_a_scan():
    det = PortScanDetector(threshold=25)
    packets = [udp(i * 0.01, "10.0.0.66", 61000, "10.0.0.10", 1 + i) for i in range(30)]
    assert len(run(det, packets)) == 1


# --- SYN flood -------------------------------------------------------------

def test_syn_flood():
    det = SynFloodDetector(threshold=200, window_seconds=5)
    syns = [tcp(i * 0.01, f"203.0.113.{i % 50 + 1}", "10.0.0.10", 80, sport=1024 + i)
            for i in range(250)]
    assert run(det, syns[:199]) == []
    alerts = run(det, syns[199:])
    assert len(alerts) == 1
    assert alerts[0].details["syn_count"] == 200
    assert alerts[0].details["distinct_sources"] == 50
    assert alerts[0].src_ip is None  # many sources: no single source to name


def test_syn_ack_is_not_counted_as_syn():
    det = SynFloodDetector(threshold=10)
    packets = [tcp(i * 0.01, "10.0.0.10", "192.0.2.1", 443, flags=SYN | ACK) for i in range(50)]
    assert run(det, packets) == []


def own_dns_retries(src, dst, n=250):
    """This computer's own DNS connection attempts to its router, nobody answering, so
    each SYN is sent three times (what set the rule off in a live capture on 2026-12-27)."""
    return [PacketInfo(ts=i * 0.01, proto="tcp", src_ip=src, dst_ip=dst, src_port=50000 + i // 3,
                       dst_port=53, tcp_flags=SYN, ip_version=6 if ":" in src else 4)
            for i in range(n)]


def test_own_connection_attempts_count_when_no_addresses_are_given():
    det = SynFloodDetector(threshold=200, window_seconds=5)  # as in `read`
    alerts = run(det, own_dns_retries("10.0.0.10", "10.0.0.1"))
    assert len(alerts) == 1 and alerts[0].src_ip == "10.0.0.10"


def test_syn_flood_does_not_count_this_computers_own_connection_attempts():
    det = SynFloodDetector(threshold=200, window_seconds=5,
                           ignore_sources={"10.0.0.10", "fd00::10"})
    packets = own_dns_retries("10.0.0.10", "10.0.0.1") + own_dns_retries("fd00::10", "fd00::1")
    assert run(det, packets) == []
    assert det.ignored == 500
    assert det.notes() == ["SYN flood rule: 500 connection attempts sent by this computer "
                           "were not counted"]


def test_one_skipped_attempt_is_reported_in_the_singular():
    det = SynFloodDetector(ignore_sources={"10.0.0.10"})
    run(det, own_dns_retries("10.0.0.10", "10.0.0.1", n=1))
    assert det.notes() == ["SYN flood rule: 1 connection attempt sent by this computer "
                           "was not counted"]


def test_syn_flood_against_this_computer_is_still_caught():
    det = SynFloodDetector(threshold=200, window_seconds=5, ignore_sources={"10.0.0.10"})
    syns = [tcp(i * 0.01, f"203.0.113.{i % 50 + 1}", "10.0.0.10", 80, sport=1024 + i)
            for i in range(250)]
    alerts = run(det, syns)
    assert len(alerts) == 1 and alerts[0].dst_ip == "10.0.0.10"
    assert det.ignored == 0 and det.notes() == []


def test_only_the_own_share_of_a_mixed_burst_is_skipped():
    det = SynFloodDetector(threshold=200, window_seconds=5, ignore_sources={"10.0.0.10"})
    own = own_dns_retries("10.0.0.10", "10.0.0.1", n=150)
    others = [tcp(i * 0.01, "10.0.0.66", "10.0.0.1", 53, sport=2000 + i) for i in range(199)]
    assert run(det, own + others) == []  # 199 from others, under the threshold
    assert len(run(det, [tcp(1.99, "10.0.0.66", "10.0.0.1", 53, sport=3000)])) == 1


# --- ICMP flood ------------------------------------------------------------

def test_icmp_flood_counts_echo_requests_only():
    det = IcmpFloodDetector(threshold=100, window_seconds=5)
    replies = [ping(i * 0.01, "10.0.0.10", "10.0.0.66", icmp_type=0) for i in range(200)]
    assert run(det, replies) == []
    requests = [ping(i * 0.01, "10.0.0.66", "10.0.0.10") for i in range(150)]
    alerts = run(det, requests)
    assert len(alerts) == 1
    assert alerts[0].src_ip == "10.0.0.66"


def test_icmpv6_echo_requests_count():
    det = IcmpFloodDetector(threshold=100)
    requests = [ping(i * 0.01, "fe80::66", "fe80::10", icmp_type=128, version=6)
                for i in range(100)]
    assert len(run(det, requests)) == 1


# --- ARP spoofing ----------------------------------------------------------

def test_arp_mac_change_alerts_once_per_cooldown():
    det = ArpSpoofDetector(cooldown_seconds=60)
    assert run(det, [arp(0, "10.0.0.1", "02:00:00:00:00:01")]) == []
    assert run(det, [arp(1, "10.0.0.1", "02:00:00:00:00:01")]) == []
    alerts = run(det, [arp(2, "10.0.0.1", "02:00:00:00:00:66")])
    assert len(alerts) == 1
    assert alerts[0].details == {"previous_mac": "02:00:00:00:00:01",
                                 "new_mac": "02:00:00:00:00:66"}
    assert run(det, [arp(3, "10.0.0.1", "02:00:00:00:00:01")]) == []  # within cooldown


def test_arp_requests_also_teach_the_table_and_case_is_ignored():
    det = ArpSpoofDetector()
    assert run(det, [arp(0, "10.0.0.5", "02:AA:00:00:00:05", op=ARP_REQUEST)]) == []
    assert run(det, [arp(1, "10.0.0.5", "02:aa:00:00:00:05")]) == []


def test_arp_probes_from_0_0_0_0_are_ignored():
    det = ArpSpoofDetector()
    packets = [arp(0, "0.0.0.0", "02:00:00:00:00:01", op=ARP_REQUEST),
               arp(1, "0.0.0.0", "02:00:00:00:00:02", op=ARP_REQUEST)]
    assert run(det, packets) == []
