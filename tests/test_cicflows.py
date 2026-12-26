"""CIC-style flows: rules and feature values, checked against hand calculations."""

import math
import statistics as st
from pathlib import Path

import pytest

from nids.cicflows import COLUMNS, DATASET_COLUMNS, FEATURE_COLUMNS, CicFlowTable
from nids.packet import ACK, FIN, PSH, RST, SYN, PacketInfo

C, S = "10.0.0.10", "192.0.2.10"  # client, server
REAL_CSV = Path(__file__).resolve().parent.parent / "data" / "cicids2017_improved" / "monday.csv"


def tcp(t, src, dst, flags, payload=0, sport=40000, dport=443):
    if src == S:
        sport, dport = dport, sport
    return PacketInfo(ts=t, proto="tcp", src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport,
                      tcp_flags=flags, ip_version=4, payload_len=payload, length=40 + payload)


def udp(t, src, dst, sport=50000, dport=53, payload=30):
    if src != C:
        sport, dport = dport, sport
    return PacketInfo(ts=t, proto="udp", src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport,
                      ip_version=4, payload_len=payload, length=28 + payload)


def icmp(t, src, dst, icmp_type, code=0):
    return PacketInfo(ts=t, proto="icmp", src_ip=src, dst_ip=dst, icmp_type=icmp_type,
                      icmp_code=code, ip_version=4, length=84)


def feed(table, packets):
    ended = []
    for p in packets:
        ended += table.process(p)
    return ended


T0 = 1000.0
CONNECTION = [  # (seconds after T0, packet)
    (0.000, lambda t: tcp(t, C, S, SYN)),
    (0.020, lambda t: tcp(t, S, C, SYN | ACK)),
    (0.030, lambda t: tcp(t, C, S, ACK)),
    (0.040, lambda t: tcp(t, C, S, PSH | ACK, 200)),
    (0.080, lambda t: tcp(t, S, C, PSH | ACK, 800)),
    (0.100, lambda t: tcp(t, C, S, FIN | ACK)),
    (0.120, lambda t: tcp(t, S, C, FIN | ACK)),
    (0.130, lambda t: tcp(t, C, S, ACK)),
]


def connection(t0=T0):
    return [make(t0 + dt) for dt, make in CONNECTION]


def test_tcp_connection_features_match_hand_calculation():
    table = CicFlowTable()
    assert feed(table, connection()) == []  # ready to end, but written only at a SYN or the end
    (flow,) = table.flush_all()
    r = flow.record()

    fwd, bwd = [0, 0, 200, 0, 0], [0, 800, 0]
    every = [0, 0, 0, 200, 800, 0, 0, 0]
    flow_iat = [20000, 10000, 10000, 40000, 20000, 20000, 10000]
    fwd_iat, bwd_iat = [30000, 10000, 60000, 30000], [60000, 40000]
    seconds = 0.13

    assert (r["Src IP"], r["Src Port"], r["Dst IP"], r["Dst Port"], r["Protocol"]) == \
        (C, 40000, S, 443, 6)
    assert r["Flow Duration"] == 130000
    assert (r["Total Fwd Packet"], r["Total Bwd packets"]) == (5, 3)
    assert (r["Total Length of Fwd Packet"], r["Total Length of Bwd Packet"]) == (200, 800)
    assert r["Fwd Packet Length Std"] == pytest.approx(st.stdev(fwd))
    assert r["Bwd Packet Length Std"] == pytest.approx(st.stdev(bwd))
    assert (r["Bwd Packet Length Max"], r["Bwd Packet Length Min"]) == (800, 0)
    assert r["Flow Bytes/s"] == pytest.approx(1000 / seconds)
    assert r["Flow Packets/s"] == pytest.approx(8 / seconds)
    assert r["Fwd Packets/s"] == pytest.approx(5 / seconds)
    assert r["Bwd Packets/s"] == pytest.approx(3 / seconds)
    assert r["Flow IAT Mean"] == pytest.approx(st.mean(flow_iat))
    assert r["Flow IAT Std"] == pytest.approx(st.stdev(flow_iat))
    assert (r["Flow IAT Max"], r["Flow IAT Min"]) == (40000, 10000)
    assert r["Fwd IAT Total"] == sum(fwd_iat)
    assert r["Fwd IAT Std"] == pytest.approx(st.stdev(fwd_iat))
    assert r["Bwd IAT Total"] == sum(bwd_iat)
    assert r["Bwd IAT Mean"] == pytest.approx(st.mean(bwd_iat))
    assert r["Packet Length Mean"] == pytest.approx(st.mean(every))
    assert r["Packet Length Std"] == pytest.approx(st.stdev(every))
    assert r["Packet Length Variance"] == pytest.approx(st.variance(every))
    assert r["Average Packet Size"] == r["Packet Length Mean"]
    assert (r["SYN Flag Count"], r["ACK Flag Count"], r["FIN Flag Count"],
            r["PSH Flag Count"], r["RST Flag Count"]) == (2, 7, 2, 2, 0)
    assert (r["Fwd PSH Flags"], r["Bwd PSH Flags"]) == (1, 1)
    assert r["Down/Up Ratio"] == pytest.approx(3 / 5)


def test_record_has_the_dataset_names():
    table = CicFlowTable()
    feed(table, connection())
    (flow,) = table.flush_all()
    assert list(flow.record()) == COLUMNS
    assert len(DATASET_COLUMNS) == 91
    assert set(COLUMNS) <= set(DATASET_COLUMNS)
    assert len(FEATURE_COLUMNS) == 50


@pytest.mark.skipif(not REAL_CSV.exists(), reason="dataset not downloaded")
def test_dataset_columns_match_the_real_file():
    with REAL_CSV.open(encoding="utf-8") as f:
        header = f.readline().rstrip("\r\n").split(",")
    assert header == DATASET_COLUMNS


def test_packets_after_the_end_handshake_join_until_a_new_syn():
    table = CicFlowTable()
    packets = connection() + [tcp(T0 + 0.2, S, C, ACK)]  # a late ACK
    assert feed(table, packets) == []
    ended = feed(table, [tcp(T0 + 0.5, C, S, SYN)])  # the client reuses its port
    assert [f.packets for f in ended] == [9]
    assert table.flush_all() == []  # the new flow has one packet: not written
    assert table.skipped_single == 1


def test_rst_makes_the_flow_ready_but_later_packets_still_join():
    table = CicFlowTable()
    feed(table, [tcp(0, C, S, SYN, dport=22), tcp(0.001, S, C, RST | ACK, dport=22),
                 tcp(0.002, C, S, ACK, dport=22)])
    (flow,) = table.flush_all()
    r = flow.record()
    assert (r["Total Fwd Packet"], r["Total Bwd packets"]) == (2, 1)
    assert (r["RST Flag Count"], r["Bwd RST Flags"], r["Fwd RST Flags"]) == (1, 1, 0)


def test_timeout_counts_from_the_flow_start_and_keeps_the_direction():
    table = CicFlowTable()
    feed(table, [tcp(0, C, S, ACK), tcp(1, S, C, ACK)])
    ended = feed(table, [tcp(121, S, C, ACK)])  # 121 s after the start, from the server
    assert [f.packets for f in ended] == [2]
    feed(table, [tcp(122, C, S, ACK)])
    (flow,) = table.flush_all()
    r = flow.record()
    assert r["Src IP"] == C  # still the client, although the server sent the first packet
    assert (r["Total Fwd Packet"], r["Total Bwd packets"]) == (1, 1)


def test_no_idle_timeout():
    table = CicFlowTable()
    assert feed(table, [tcp(0, C, S, ACK), tcp(100, C, S, ACK)]) == []  # 100 s gap, one flow
    (flow,) = table.flush_all()
    assert flow.record()["Flow Duration"] == 100_000_000


def test_udp_after_a_long_gap_starts_from_the_new_packet():
    table = CicFlowTable()
    feed(table, [udp(0, C, S), udp(0.01, S, C)])
    ended = feed(table, [udp(200, S, C), udp(200.5, C, S)])
    assert [f.packets for f in ended] == [2]
    (flow,) = table.flush_all()
    assert flow.record()["Src IP"] == S  # the gap was over 120 s: direction from the packet


def test_udp_without_a_gap_keeps_the_direction_after_the_timeout():
    table = CicFlowTable()
    ended = feed(table, [udp(10.0 * i, C if i % 2 == 0 else S, S if i % 2 == 0 else C)
                         for i in range(14)])  # 0..130 s, one packet every 10 s
    assert [f.packets for f in ended] == [13]  # 0..120 s
    feed(table, [udp(135, S, C)])
    (flow,) = table.flush_all()
    assert flow.record()["Src IP"] == C


def test_syn_ack_first_is_turned_round():
    table = CicFlowTable()
    feed(table, [tcp(0, S, C, SYN | ACK), tcp(0.01, C, S, ACK)])
    (flow,) = table.flush_all()
    r = flow.record()
    assert (r["Src IP"], r["Src Port"], r["Dst Port"]) == (C, 40000, 443)
    assert (r["Total Fwd Packet"], r["Total Bwd packets"]) == (1, 1)


def test_single_packet_flows_are_not_written():
    table = CicFlowTable()
    feed(table, [tcp(0, C, S, SYN)])
    assert table.flush_all() == []
    assert table.skipped_single == 1


def test_zero_duration_gives_inf_rates():
    table = CicFlowTable()
    feed(table, [tcp(5.0, C, S, SYN), tcp(5.0, S, C, RST | ACK)])
    (flow,) = table.flush_all()
    r = flow.record()
    assert r["Flow Duration"] == 0
    assert math.isinf(r["Flow Bytes/s"]) and math.isinf(r["Flow Packets/s"])
    assert r["Fwd Packets/s"] == 0.0


def test_icmp_flows_split_only_when_type_and_code_both_change():
    table = CicFlowTable()
    feed(table, [icmp(0, C, "10.0.0.1", 8), icmp(0.01, "10.0.0.1", C, 0)])  # code 0 both
    ended = feed(table, [icmp(1, "10.0.0.1", C, 3, code=3)])  # unreachable: both differ
    assert [f.packets for f in ended] == [2]
    r = ended[0].record()
    assert (r["Protocol"], r["Src Port"], r["Dst Port"]) == (1, 0, 0)
    assert r["Total Length of Fwd Packet"] == 0


def test_live_sweep_writes_old_flows_and_remembers_their_direction():
    table = CicFlowTable(sweep_every_s=1.0)
    feed(table, [tcp(0, C, S, ACK), tcp(1, S, C, ACK)])
    other = [tcp(125 + i, C, "192.0.2.99", ACK, sport=41000) for i in range(3)]
    ended = feed(table, other)
    assert [(f.src_ip, f.dst_ip, f.packets) for f in ended] == [(C, S, 2)]
    feed(table, [tcp(130, S, C, ACK), tcp(131, C, S, ACK)])  # the same connection continues
    flows = {f.dst_ip: f.record() for f in table.flush_all()}
    assert flows[S]["Src IP"] == C
    assert (flows[S]["Total Fwd Packet"], flows[S]["Total Bwd packets"]) == (1, 1)
