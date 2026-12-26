"""Flow builder tests with hand-made packets."""

import csv
import math

import pytest

from nids.flows import COLUMNS, FlowTable, FlowWriter, RunningStats
from nids.packet import ACK, FIN, PSH, RST, SYN, PacketInfo

LAPTOP, SERVER = "10.0.0.10", "192.0.2.10"


def tcp(ts, src, sport, dst, dport, flags, length=60):
    return PacketInfo(ts=ts, proto="tcp", src_ip=src, dst_ip=dst, src_port=sport,
                      dst_port=dport, tcp_flags=flags, ip_version=4, length=length)


def out(ts, flags, length=60, sport=40000):
    return tcp(ts, LAPTOP, sport, SERVER, 443, flags, length)


def back(ts, flags, length=60, dport=40000):
    return tcp(ts, SERVER, 443, LAPTOP, dport, flags, length)


def feed(table, packets):
    ended = []
    for p in packets:
        ended += table.process(p)
    return ended


def https_connection(t=0.0, sport=40000):
    return [
        out(t, SYN, sport=sport),
        back(t + 0.02, SYN | ACK, dport=sport),
        out(t + 0.03, ACK, sport=sport),
        out(t + 0.04, PSH | ACK, 260, sport=sport),
        back(t + 0.08, PSH | ACK, 860, dport=sport),
        out(t + 0.10, FIN | ACK, sport=sport),
        back(t + 0.12, FIN | ACK, dport=sport),
        out(t + 0.13, ACK, sport=sport),
    ]


def test_running_stats():
    s = RunningStats()
    assert s.summary() == (0.0, 0.0, 0.0, 0.0)
    for x in [100, 200, 300]:
        s.add(x)
    mn, mx, mean, std = s.summary()
    assert (mn, mx, mean) == (100, 300, 200)
    assert std == pytest.approx(math.sqrt(20000 / 3))


def test_tcp_connection_is_one_flow_with_both_directions():
    table = FlowTable()
    assert feed(table, https_connection()) == []  # waits for the last ACKs after FIN
    (flow,) = table.flush_all()
    r = flow.record()
    assert (r["src_ip"], r["src_port"], r["dst_ip"], r["dst_port"]) == (LAPTOP, 40000, SERVER, 443)
    assert (r["fwd_packets"], r["bwd_packets"]) == (5, 3)
    assert (r["fwd_bytes"], r["bwd_bytes"]) == (60 * 4 + 260, 60 * 2 + 860)
    assert r["fwd_len_max"] == 260 and r["bwd_len_max"] == 860
    assert r["duration"] == pytest.approx(0.13)
    assert r["end_reason"] == "fin"
    assert (r["syn_count"], r["fin_count"], r["psh_count"], r["ack_count"]) == (2, 2, 2, 7)
    assert r["down_up_ratio"] == pytest.approx(3 / 5)
    assert r["flow_iat_max"] == pytest.approx(0.04)


def test_finished_connection_ends_after_fin_wait():
    table = FlowTable(fin_wait=2.0)
    feed(table, https_connection())
    # Any later packet moves time on; the sweep then ends the finished flow.
    ended = feed(table, [out(5.0, SYN, sport=41000)])
    assert [f.end_reason for f in ended] == ["fin"]
    assert len(table) == 1


def test_port_reuse_after_fin_starts_a_new_flow():
    table = FlowTable(fin_wait=2.0)
    feed(table, https_connection())
    ended = feed(table, [out(0.5, SYN)])  # same ports again, within fin_wait
    assert [f.end_reason for f in ended] == ["fin"]
    assert len(table) == 1


def test_rst_ends_the_flow_at_once():
    table = FlowTable()
    ended = feed(table, [tcp(0, "10.0.0.66", 61000, LAPTOP, 22, SYN),
                         tcp(0.001, LAPTOP, 22, "10.0.0.66", 61000, RST | ACK)])
    assert len(ended) == 1
    r = ended[0].record()
    assert r["end_reason"] == "rst"
    assert (r["src_ip"], r["dst_port"], r["fwd_packets"], r["bwd_packets"]) == \
        ("10.0.0.66", 22, 1, 1)
    assert len(table) == 0


def test_idle_timeout_splits_flows():
    table = FlowTable(idle_timeout=60)
    ended = feed(table, [out(0, ACK), out(100, ACK)])
    assert [f.end_reason for f in ended] == ["idle"]
    assert len(table) == 1


def test_idle_flows_are_swept_while_other_traffic_continues():
    table = FlowTable(idle_timeout=60, sweep_every=1.0)
    feed(table, [out(0, ACK, sport=1)])
    ended = feed(table, [out(30 + i, ACK, sport=2) for i in range(40)])
    assert [(f.src_port, f.end_reason) for f in ended] == [(1, "idle")]


def test_active_timeout_cuts_long_flows():
    table = FlowTable(idle_timeout=60, active_timeout=300)
    ended = feed(table, [out(10.0 * i, ACK) for i in range(41)])  # 0..400 s, one every 10 s
    assert [f.end_reason for f in ended] == ["active_timeout"]
    assert ended[0].record()["fwd_packets"] == 31  # 0..300 s


def test_udp_and_icmp_flows():
    table = FlowTable()
    packets = [
        PacketInfo(ts=0, proto="udp", src_ip=LAPTOP, dst_ip="10.0.0.1", src_port=50000,
                   dst_port=53, length=58),
        PacketInfo(ts=0.01, proto="udp", src_ip="10.0.0.1", dst_ip=LAPTOP, src_port=53,
                   dst_port=50000, length=88),
        PacketInfo(ts=1, proto="icmp", src_ip=LAPTOP, dst_ip="10.0.0.1", icmp_type=8, length=84),
        PacketInfo(ts=1.01, proto="icmp", src_ip="10.0.0.1", dst_ip=LAPTOP, icmp_type=0,
                   length=84),
        PacketInfo(ts=2, proto="arp", src_ip="10.0.0.1", dst_ip=LAPTOP, arp_op=2,
                   src_mac="02:00:00:00:00:01"),
    ]
    feed(table, packets)
    rows = sorted((f.record() for f in table.flush_all()), key=lambda r: r["proto"])
    assert [(r["proto"], r["fwd_packets"], r["bwd_packets"]) for r in rows] == \
        [("icmp", 1, 1), ("udp", 1, 1)]
    assert rows[0]["src_port"] is None
    assert rows[1]["bytes_per_s"] == pytest.approx((58 + 88) / 0.01)


def test_single_packet_flow_has_zero_rates():
    table = FlowTable()
    feed(table, [out(0, SYN)])
    (flow,) = table.flush_all()
    r = flow.record()
    assert (r["duration"], r["bytes_per_s"], r["packets_per_s"]) == (0, 0.0, 0.0)
    assert r["end_reason"] == "end_of_capture"


def test_record_has_every_column():
    table = FlowTable()
    feed(table, https_connection())
    (flow,) = table.flush_all()
    assert list(flow.record()) == COLUMNS


def test_flow_writer_appends_and_refuses_other_files(tmp_path):
    path = tmp_path / "flows.csv"
    for run in range(2):
        table = FlowTable()
        feed(table, https_connection(t=run * 10.0))
        with FlowWriter(path) as w:
            w.write(table.flush_all())
        assert w.count == 1
    with path.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 2 and rows[0]["fwd_packets"] == "5"

    other = tmp_path / "other.csv"
    other.write_text("a,b\n1,2\n", encoding="utf-8")
    with pytest.raises(ValueError):
        FlowWriter(other)
