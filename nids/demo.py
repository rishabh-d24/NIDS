"""A synthetic capture file for trying the detector without a network.

Every packet here is made up and only written to a file; nothing is sent.
Addresses come from private (10.0.0.0/24) and documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), so they belong to no one.

Timeline (seconds from the start):
  0-60   normal traffic: ARP, DNS lookups, HTTPS connections, a few pings, QUIC
  20-22  port scan of the laptop from 10.0.0.66
  30-32  SYN flood against the laptop's port 80 from many addresses
  40-42  ping flood against the laptop from 10.0.0.66
  50-54  10.0.0.66 claims to be the router (ARP spoofing)

With the default thresholds, reading this file gives one alert of each kind
and none for the normal traffic.
"""

from __future__ import annotations

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap

START_TS = 1767225600.0  # 2026-01-01 00:00:00 UTC; any fixed time would do

LAPTOP_IP, LAPTOP_MAC = "10.0.0.10", "02:00:00:00:00:10"
ROUTER_IP, ROUTER_MAC = "10.0.0.1", "02:00:00:00:00:01"
INTRUDER_IP, INTRUDER_MAC = "10.0.0.66", "02:00:00:00:00:66"
WEB_SERVER = "192.0.2.10"
QUIC_SERVER = "198.51.100.20"


def _at(pkt: Packet, ts: float) -> Packet:
    pkt.time = ts
    return pkt


def _ip(src: str, dst: str, src_mac: str, dst_mac: str) -> Packet:
    return Ether(src=src_mac, dst=dst_mac) / IP(src=src, dst=dst)


def _out(dst: str) -> Packet:
    """Laptop -> somewhere through the router."""
    return _ip(LAPTOP_IP, dst, LAPTOP_MAC, ROUTER_MAC)


def _in(src: str) -> Packet:
    """Somewhere -> laptop through the router."""
    return _ip(src, LAPTOP_IP, ROUTER_MAC, LAPTOP_MAC)


def normal_traffic(t0: float) -> list[Packet]:
    pkts: list[Packet] = []
    # The laptop asks for the router's MAC and gets the real answer.
    pkts.append(_at(Ether(src=LAPTOP_MAC, dst="ff:ff:ff:ff:ff:ff")
                    / ARP(op=1, hwsrc=LAPTOP_MAC, psrc=LAPTOP_IP, pdst=ROUTER_IP), t0 + 0.4))
    pkts.append(_at(Ether(src=ROUTER_MAC, dst=LAPTOP_MAC)
                    / ARP(op=2, hwsrc=ROUTER_MAC, psrc=ROUTER_IP,
                          hwdst=LAPTOP_MAC, pdst=LAPTOP_IP), t0 + 0.41))

    # 40 DNS lookups in 8 s, each from a new source port. The answers go to 40
    # different ports on the laptop, which must not look like a port scan.
    for i in range(40):
        t = t0 + 1 + i * 0.2
        sport = 50000 + i
        pkts.append(_at(_out(ROUTER_IP) / UDP(sport=sport, dport=53) / Raw(b"q" * 30), t))
        pkts.append(_at(_in(ROUTER_IP) / UDP(sport=53, dport=sport) / Raw(b"a" * 60), t + 0.01))

    # 30 short HTTPS connections to one web server.
    for i in range(30):
        t = t0 + 2 + i * 1.5
        sport = 40000 + i
        out = _out(WEB_SERVER)
        back = _in(WEB_SERVER)
        pkts += [
            _at(out / TCP(sport=sport, dport=443, flags="S", seq=1000), t),
            _at(back / TCP(sport=443, dport=sport, flags="SA", seq=5000, ack=1001), t + 0.02),
            _at(out / TCP(sport=sport, dport=443, flags="A", seq=1001, ack=5001), t + 0.03),
            _at(out / TCP(sport=sport, dport=443, flags="PA", seq=1001, ack=5001)
                / Raw(b"x" * 200), t + 0.04),
            _at(back / TCP(sport=443, dport=sport, flags="PA", seq=5001, ack=1201)
                / Raw(b"y" * 800), t + 0.08),
            _at(out / TCP(sport=sport, dport=443, flags="FA", seq=1201, ack=5801), t + 0.10),
            _at(back / TCP(sport=443, dport=sport, flags="FA", seq=5801, ack=1202), t + 0.12),
            _at(out / TCP(sport=sport, dport=443, flags="A", seq=1202, ack=5802), t + 0.13),
        ]

    # Five pings to the router, one per second.
    for i in range(5):
        t = t0 + 5 + i
        pkts.append(_at(_ip(LAPTOP_IP, ROUTER_IP, LAPTOP_MAC, ROUTER_MAC)
                        / ICMP(type=8, id=1, seq=i), t))
        pkts.append(_at(_ip(ROUTER_IP, LAPTOP_IP, ROUTER_MAC, LAPTOP_MAC)
                        / ICMP(type=0, id=1, seq=i), t + 0.005))

    # A QUIC (UDP) conversation with one server.
    for i in range(10):
        t = t0 + 10 + i * 0.5
        pkts.append(_at(_out(QUIC_SERVER) / UDP(sport=55555, dport=443) / Raw(b"c" * 100), t))
        pkts.append(_at(_in(QUIC_SERVER) / UDP(sport=443, dport=55555) / Raw(b"s" * 900), t + 0.03))
    return pkts


def port_scan(t0: float) -> list[Packet]:
    """10.0.0.66 tries TCP ports 1-100 on the laptop in 2 s; every port answers "closed"."""
    pkts: list[Packet] = []
    for i, port in enumerate(range(1, 101)):
        t = t0 + i * 0.02
        pkts.append(_at(_ip(INTRUDER_IP, LAPTOP_IP, INTRUDER_MAC, LAPTOP_MAC)
                        / TCP(sport=61000, dport=port, flags="S", seq=7), t))
        pkts.append(_at(_ip(LAPTOP_IP, INTRUDER_IP, LAPTOP_MAC, INTRUDER_MAC)
                        / TCP(sport=port, dport=61000, flags="RA", seq=0, ack=8), t + 0.001))
    return pkts


def syn_flood(t0: float) -> list[Packet]:
    """300 connection attempts to the laptop's port 80 in 2 s from 250 addresses."""
    pkts: list[Packet] = []
    for i in range(300):
        src = f"203.0.113.{i % 250 + 1}"
        pkts.append(_at(_in(src) / TCP(sport=1024 + i, dport=80, flags="S", seq=i),
                        t0 + i * (2.0 / 300)))
    return pkts


def ping_flood(t0: float) -> list[Packet]:
    """150 pings to the laptop in 1.5 s from 10.0.0.66, each answered."""
    pkts: list[Packet] = []
    for i in range(150):
        t = t0 + i * 0.01
        pkts.append(_at(_ip(INTRUDER_IP, LAPTOP_IP, INTRUDER_MAC, LAPTOP_MAC)
                        / ICMP(type=8, id=9, seq=i) / Raw(b"p" * 56), t))
        pkts.append(_at(_ip(LAPTOP_IP, INTRUDER_IP, LAPTOP_MAC, INTRUDER_MAC)
                        / ICMP(type=0, id=9, seq=i) / Raw(b"p" * 56), t + 0.001))
    return pkts


def arp_spoof(t0: float) -> list[Packet]:
    """10.0.0.66 tells the laptop five times that the router's IP is at its own MAC."""
    return [
        _at(Ether(src=INTRUDER_MAC, dst=LAPTOP_MAC)
            / ARP(op=2, hwsrc=INTRUDER_MAC, psrc=ROUTER_IP, hwdst=LAPTOP_MAC, pdst=LAPTOP_IP),
            t0 + i)
        for i in range(5)
    ]


def build_demo_packets(start_ts: float = START_TS) -> list[Packet]:
    pkts = (normal_traffic(start_ts) + port_scan(start_ts + 20) + syn_flood(start_ts + 30)
            + ping_flood(start_ts + 40) + arp_spoof(start_ts + 50))
    pkts.sort(key=lambda p: float(p.time))
    return pkts


def write_demo_pcap(path: str, start_ts: float = START_TS) -> int:
    pkts = build_demo_packets(start_ts)
    wrpcap(path, pkts)
    return len(pkts)
