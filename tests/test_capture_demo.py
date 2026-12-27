"""Scapy conversion, pcap reading and the demo capture (no network, no Npcap needed)."""

import json

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

import nids.capture
from nids.capture import from_scapy, own_addresses, read_pcap
from nids.cli import main
from nids.engine import Engine
from nids.config import Config
from nids.demo import INTRUDER_IP, LAPTOP_IP, ROUTER_IP, write_demo_pcap
from nids.packet import ACK, SYN


def captured(pkt, ts=100.0):
    """Turn a hand-built packet into bytes and back, as if it had been captured."""
    p = Ether(bytes(pkt))
    p.time = ts
    return p


ETH = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")


def test_tcp():
    info = from_scapy(captured(ETH / IP(src="10.0.0.1", dst="10.0.0.2")
                               / TCP(sport=1234, dport=80, flags="SA")))
    assert (info.proto, info.src_port, info.dst_port) == ("tcp", 1234, 80)
    assert info.tcp_flags == SYN | ACK
    assert info.ts == 100.0 and info.ip_version == 4
    assert info.length == 40  # IP header 20 + TCP header 20; the Ethernet padding is not counted


def test_ipv6_length_is_header_plus_payload():
    info = from_scapy(captured(ETH / IPv6(src="fe80::1", dst="fe80::2") / UDP() / Raw(b"x" * 10)))
    assert info.length == 40 + 8 + 10
    assert info.payload_len == 10


def test_payload_length_ignores_headers_options_and_padding():
    from scapy.packet import Padding

    padded = from_scapy(captured(ETH / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(flags="A")
                                 / Padding(b"\x00" * 6)))
    assert (padded.length, padded.payload_len) == (40, 0)
    with_options = from_scapy(captured(
        ETH / IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(flags="PA", options=[("NOP", None), ("NOP", None), ("Timestamp", (1, 2))])
        / Raw(b"abc")))
    assert with_options.payload_len == 3
    udp = from_scapy(captured(ETH / IP(src="10.0.0.1", dst="10.0.0.2") / UDP() / Raw(b"x" * 10)))
    assert udp.payload_len == 10
    tcp6 = from_scapy(captured(ETH / IPv6(src="fe80::1", dst="fe80::2") / TCP() / Raw(b"hello")))
    assert tcp6.payload_len == 5
    ping = from_scapy(captured(ETH / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(type=3, code=1)))
    assert (ping.payload_len, ping.icmp_code) == (0, 1)


def test_cli_cic_flow_format_on_the_demo(tmp_path, capsys):
    import csv

    from nids.cicflows import COLUMNS as CIC_COLUMNS

    pcap = tmp_path / "demo.pcap"
    flows_file = tmp_path / "flows_cic.csv"
    write_demo_pcap(str(pcap))
    assert main(["read", str(pcap), "--no-alerts", "--quiet", "--flows", str(flows_file),
                 "--flow-format", "cic"]) == 0
    with flows_file.open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    assert reader.fieldnames == CIC_COLUMNS
    # 40 DNS + 30 HTTPS + 2 ping conversations + 1 QUIC + 100 scan probes; the
    # 300 flood SYNs are one-packet flows and are not written.
    assert len(rows) == 173
    out = capsys.readouterr().out
    assert "One-packet flows not written (as in CIC-IDS2017): 300" in out
    # Writing CIC rows into a basic-format file is refused.
    basic = tmp_path / "flows_basic.csv"
    assert main(["read", str(pcap), "--no-alerts", "--quiet", "--flows", str(basic)]) == 0
    assert main(["read", str(pcap), "--no-alerts", "--quiet", "--flows", str(basic),
                 "--flow-format", "cic"]) == 2


def test_udp():
    info = from_scapy(captured(ETH / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=5, dport=53)))
    assert (info.proto, info.src_port, info.dst_port) == ("udp", 5, 53)


def test_icmp_echo():
    info = from_scapy(captured(ETH / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(type=8)))
    assert info.proto == "icmp" and info.is_echo_request


def test_icmp_error_quoting_tcp_is_icmp_not_tcp():
    pkt = (ETH / IP(src="10.0.0.2", dst="10.0.0.1") / ICMP(type=3, code=3)
           / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=9999, flags="S"))
    info = from_scapy(captured(pkt))
    assert info.proto == "icmp" and info.icmp_type == 3
    assert not info.is_tcp_probe


def test_arp():
    pkt = ETH / ARP(op=2, hwsrc="02:AA:00:00:00:01", psrc="10.0.0.1", pdst="10.0.0.2")
    info = from_scapy(captured(pkt))
    assert (info.proto, info.arp_op, info.src_ip) == ("arp", 2, "10.0.0.1")
    assert info.src_mac == "02:aa:00:00:00:01"


def test_ipv6_tcp_and_ping():
    tcp6 = from_scapy(captured(ETH / IPv6(src="fe80::1", dst="fe80::2") / TCP(dport=22)))
    assert (tcp6.proto, tcp6.ip_version, tcp6.dst_port) == ("tcp", 6, 22)
    ping6 = from_scapy(captured(ETH / IPv6(src="fe80::1", dst="fe80::2") / ICMPv6EchoRequest()))
    assert ping6.proto == "icmp" and ping6.is_echo_request


def test_non_ip_frames_are_skipped():
    assert from_scapy(captured(Ether(type=0x88CC) / Raw(b"lldp"))) is None


def test_read_pcap_round_trip(tmp_path):
    path = tmp_path / "two.pcap"
    a = ETH / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=80)
    b = ETH / IP(src="10.0.0.2", dst="10.0.0.1") / UDP(dport=53)
    a.time, b.time = 1.0, 2.0
    wrpcap(str(path), [a, b])
    infos = list(read_pcap(str(path)))
    assert [(i.proto, i.ts) for i in infos] == [("tcp", 1.0), ("udp", 2.0)]


def test_demo_capture_gives_one_alert_of_each_kind(tmp_path):
    path = tmp_path / "demo.pcap"
    write_demo_pcap(str(path))
    engine = Engine.from_config(Config())
    alerts = [a for info in read_pcap(str(path)) for a in engine.process(info)]

    by_rule = {a.rule: a for a in alerts}
    assert sorted(by_rule) == ["arp_spoof", "icmp_flood", "port_scan", "syn_flood"]
    assert len(alerts) == 4
    assert (by_rule["port_scan"].src_ip, by_rule["port_scan"].dst_ip) == (INTRUDER_IP, LAPTOP_IP)
    assert by_rule["syn_flood"].dst_ip == LAPTOP_IP
    assert by_rule["icmp_flood"].src_ip == INTRUDER_IP
    assert by_rule["arp_spoof"].src_ip == ROUTER_IP


def test_full_demo_gives_exactly_one_alert_per_attack(tmp_path):
    from collections import Counter

    from nids.demo import FULL_DEMO_ATTACKS, FULL_DEMO_SECONDS, START_TS, write_full_demo_pcap

    path = tmp_path / "full.pcap"
    write_full_demo_pcap(str(path))
    infos = list(read_pcap(str(path)))
    assert infos[-1].ts - START_TS < FULL_DEMO_SECONDS
    engine = Engine.from_config(Config())
    alerts = [a for info in infos for a in engine.process(info)]

    # Every attack trips its rule within a few seconds, and the 10 minutes of normal
    # traffic trip nothing.
    expected = sorted((offset, rule) for offset, rule, _attack in FULL_DEMO_ATTACKS)
    got = [(a.ts - START_TS, a.rule) for a in alerts]
    assert len(got) == len(expected) == 16
    for (t, rule), (offset, expected_rule) in zip(got, expected):
        assert rule == expected_rule and 0 <= t - offset < 6
    assert Counter(a.rule for a in alerts) == {"port_scan": 6, "syn_flood": 5, "icmp_flood": 3,
                                                "arp_spoof": 2}
    assert len({a.src_ip for a in alerts}) >= 6  # several attackers for the dashboard


def test_short_demo_is_unchanged_by_the_full_one():
    """The short demo's packets stay as they were (other tests and the README count on them)."""
    from nids.demo import build_demo_packets

    pkts = build_demo_packets()
    assert len(pkts) == 1157
    assert float(pkts[0].time) == 1767225600.4 and abs(float(pkts[-1].time) - 1767225654.0) < 1e-6


def test_cli_demo_full(tmp_path, capsys):
    pcap = tmp_path / "full.pcap"
    alerts_file = tmp_path / "alerts.jsonl"
    assert main(["demo", "--full", "--out", str(pcap)]) == 0
    assert "(10 minutes, 16 attacks)" in capsys.readouterr().out
    assert main(["read", str(pcap), "--alerts", str(alerts_file), "--quiet"]) == 0
    assert "Alerts: 16" in capsys.readouterr().out
    assert len(alerts_file.read_text(encoding="utf-8").splitlines()) == 16


def test_cli_read_writes_alerts_file(tmp_path, capsys):
    pcap = tmp_path / "demo.pcap"
    alerts_file = tmp_path / "alerts.jsonl"
    assert main(["demo", "--out", str(pcap)]) == 0
    assert main(["read", str(pcap), "--alerts", str(alerts_file), "--quiet"]) == 0
    records = [json.loads(line) for line in alerts_file.read_text(encoding="utf-8").splitlines()]
    assert sorted(r["rule"] for r in records) == ["arp_spoof", "icmp_flood", "port_scan",
                                                  "syn_flood"]
    assert "Alerts: 4" in capsys.readouterr().out


def test_cli_read_writes_flows_file(tmp_path):
    import csv
    from collections import Counter

    pcap = tmp_path / "demo.pcap"
    flows_file = tmp_path / "flows.csv"
    write_demo_pcap(str(pcap))
    assert main(["read", str(pcap), "--no-alerts", "--quiet", "--flows", str(flows_file)]) == 0
    assert not (tmp_path / "alerts.jsonl").exists()
    with flows_file.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    # 40 DNS + 30 HTTPS + 2 ping conversations + 1 QUIC + 100 scan probes + 300 flood SYNs
    assert len(rows) == 473
    reasons = Counter(r["end_reason"] for r in rows)
    assert reasons["rst"] == 100  # each scan probe got a reset
    assert reasons["fin"] == 30  # each HTTPS connection closed normally
    https = [r for r in rows if r["dst_port"] == "443" and r["proto"] == "tcp"]
    assert {(r["fwd_packets"], r["bwd_packets"]) for r in https} == {("5", "3")}


def test_cli_read_missing_or_bad_file(tmp_path):
    assert main(["read", str(tmp_path / "missing.pcap"), "--alerts", ""]) == 2
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"this is not a capture file")
    assert main(["read", str(bad), "--alerts", ""]) == 2


def test_live_path_with_a_stand_in_for_scapy_sniff(tmp_path, monkeypatch, capsys):
    """The live command, fed the demo packets instead of a network card (no Npcap needed)."""
    import scapy.sendrecv
    from scapy.utils import rdpcap

    pcap = tmp_path / "demo.pcap"
    write_demo_pcap(str(pcap))
    packets = rdpcap(str(pcap))
    seen = {}

    def fake_sniff(**kwargs):
        seen.update(kwargs)
        for pkt in packets:
            kwargs["prn"](pkt)

    monkeypatch.setattr(scapy.sendrecv, "sniff", fake_sniff)
    # This computer's addresses: none of the demo's, so the demo gives its usual 4 alerts.
    monkeypatch.setattr(nids.capture, "own_addresses", lambda: frozenset({"192.0.2.250"}))
    flows = tmp_path / "flows_live.csv"
    assert main(["live", "--duration", "2.5", "--no-alerts", "--quiet", "--flows", str(flows),
                 "--flow-format", "cic"]) == 0
    assert seen["timeout"] == 2.5 and seen["store"] is False
    out = capsys.readouterr().out
    assert "Alerts: 4" in out and "Flows written: 173" in out
    assert "connection attempts sent by this computer are not counted (addresses found: 1)" in out


def own_syn_packets(n=250):
    """This computer (10.0.0.10) trying its router's DNS port again and again, unanswered."""
    packets = []
    for i in range(n):
        pkt = captured(ETH / IP(src="10.0.0.10", dst="10.0.0.1")
                       / TCP(sport=50000 + i // 3, dport=53, flags="S"), ts=100.0 + i * 0.01)
        packets.append(pkt)
    return packets


def live_run(monkeypatch, capsys, packets, *args, own=frozenset({"10.0.0.10"})):
    import scapy.sendrecv

    def fake_sniff(**kwargs):
        for pkt in packets:
            kwargs["prn"](pkt)

    monkeypatch.setattr(scapy.sendrecv, "sniff", fake_sniff)
    monkeypatch.setattr(nids.capture, "own_addresses", lambda: own)
    assert main(["live", "--no-alerts", "--quiet", *args]) == 0
    return capsys.readouterr()


def test_live_does_not_count_this_computers_own_connection_attempts(monkeypatch, capsys):
    out = live_run(monkeypatch, capsys, own_syn_packets()).out
    assert "Alerts: 0" in out
    assert "SYN flood rule: 250 connection attempts sent by this computer were not counted" in out


def test_live_counts_them_when_the_setting_is_off(tmp_path, monkeypatch, capsys):
    config = tmp_path / "config.toml"
    config.write_text("[syn_flood]\nignore_own_traffic = false\n", encoding="utf-8")
    out = live_run(monkeypatch, capsys, own_syn_packets(), "--config", str(config)).out
    assert "Alerts: 1 (syn_flood 1)" in out
    assert "not counted" not in out


def test_live_warns_when_it_cannot_find_this_computers_addresses(monkeypatch, capsys):
    result = live_run(monkeypatch, capsys, own_syn_packets(), own=frozenset())
    assert "Alerts: 1 (syn_flood 1)" in result.out
    assert "could not read this computer's addresses" in result.err


def test_read_counts_every_connection_attempt(tmp_path, monkeypatch, capsys):
    # A file may come from another computer: `read` never looks up this computer's addresses.
    monkeypatch.setattr(nids.capture, "own_addresses", lambda: frozenset({"10.0.0.10"}))
    pcap = tmp_path / "own.pcap"
    wrpcap(str(pcap), own_syn_packets())
    assert main(["read", str(pcap), "--alerts", "", "--quiet"]) == 0
    assert "Alerts: 1 (syn_flood 1)" in capsys.readouterr().out


class FakeIface:
    def __init__(self, v4=(), v6=()):
        self.ips = {4: list(v4), 6: list(v6)}


def test_own_addresses_from_interface_list():
    interfaces = [FakeIface(v4=["10.0.0.10", "0.0.0.0"], v6=["fe80::10%12", "FD00:0:0:0:0:0:0:10"]),
                  FakeIface(v4=["127.0.0.1"], v6=["::1", "::"]),
                  FakeIface(v4=["not an address"]),
                  object()]  # an interface without addresses
    assert own_addresses(interfaces) == {"10.0.0.10", "fe80::10", "fd00::10", "127.0.0.1", "::1"}


def test_own_addresses_on_this_machine_are_well_formed():
    import ipaddress

    for address in own_addresses():  # whatever this machine has; may be empty
        ip = ipaddress.ip_address(address)
        assert ip.compressed == address and not ip.is_unspecified


def test_live_duration_must_be_positive():
    import pytest

    with pytest.raises(SystemExit):
        main(["live", "--duration", "0"])