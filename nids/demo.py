"""Synthetic capture files for trying the detector without a network.

Every packet here is made up and only written to a file; nothing is sent.
Addresses come from private (10.0.0.0/24) and documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), so they belong to no one.

The short demo (`python -m nids demo`), in seconds from the start:
  0-60   normal traffic: ARP, DNS lookups, HTTPS connections, a few pings, QUIC
  20-22  port scan of the laptop from 10.0.0.66
  30-32  SYN flood against the laptop's port 80 from many addresses
  40-42  ping flood against the laptop from 10.0.0.66
  50-54  10.0.0.66 claims to be the router (ARP spoofing)
With the default thresholds, reading it gives one alert of each kind and none
for the normal traffic.

The full demo (`python -m nids demo --full`) is busier, for the dashboard:
10 minutes of normal traffic and the 16 attacks in FULL_DEMO_ATTACKS, from
several addresses, two of them at the same time as another attack.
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

# Only in the full demo.
INTRUDER2_IP, INTRUDER2_MAC = "10.0.0.77", "02:00:00:00:00:77"
INTRUDER3_IP, INTRUDER3_MAC = "10.0.0.88", "02:00:00:00:00:88"
NAS_IP, NAS_MAC = "10.0.0.20", "02:00:00:00:00:20"  # another device at home (SSH)
WEB_SERVER2 = "192.0.2.20"
HTTP_SERVER = "192.0.2.30"
NTP_SERVER = "198.51.100.123"
SCANNER_IP = "198.51.100.66"   # scanners on the internet: their packets come through the router
SCANNER2_IP = "198.51.100.77"
FULL_DEMO_SECONDS = 600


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


def _from(src_ip: str, src_mac: str | None) -> Packet:
    """src -> laptop: from a device on the home network (its MAC), or through the router (None)."""
    return _ip(src_ip, LAPTOP_IP, src_mac, LAPTOP_MAC) if src_mac else _in(src_ip)


def _to(dst_ip: str, dst_mac: str | None) -> Packet:
    """Laptop -> dst: to a device on the home network (its MAC), or through the router (None)."""
    return _ip(LAPTOP_IP, dst_ip, LAPTOP_MAC, dst_mac) if dst_mac else _out(dst_ip)


def _tcp_session(t: float, server: str, dport: int, sport: int, server_mac: str | None = None,
                 request: int = 200, response: int = 800) -> list[Packet]:
    """One short TCP connection from the laptop: handshake, request, response, close."""
    out = _to(server, server_mac)
    back = _from(server, server_mac)
    return [
        _at(out / TCP(sport=sport, dport=dport, flags="S", seq=1000), t),
        _at(back / TCP(sport=dport, dport=sport, flags="SA", seq=5000, ack=1001), t + 0.02),
        _at(out / TCP(sport=sport, dport=dport, flags="A", seq=1001, ack=5001), t + 0.03),
        _at(out / TCP(sport=sport, dport=dport, flags="PA", seq=1001, ack=5001)
            / Raw(b"x" * request), t + 0.04),
        _at(back / TCP(sport=dport, dport=sport, flags="PA", seq=5001, ack=1001 + request)
            / Raw(b"y" * response), t + 0.08),
        _at(out / TCP(sport=sport, dport=dport, flags="FA", seq=1001 + request,
                      ack=5001 + response), t + 0.10),
        _at(back / TCP(sport=dport, dport=sport, flags="FA", seq=5001 + response,
                       ack=1002 + request), t + 0.12),
        _at(out / TCP(sport=sport, dport=dport, flags="A", seq=1002 + request,
                      ack=5002 + response), t + 0.13),
    ]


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
        pkts += _tcp_session(t0 + 2 + i * 1.5, WEB_SERVER, 443, 40000 + i)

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


def port_scan(t0: float, src_ip: str = INTRUDER_IP, src_mac: str | None = INTRUDER_MAC,
              ports: range = range(1, 101), proto: str = "tcp",
              answered: bool = True) -> list[Packet]:
    """src_ip tries each port on the laptop, 50 a second (by default 10.0.0.66, TCP ports
    1-100, every one answering "closed"). UDP probes and unanswered TCP probes get no reply,
    as behind a firewall."""
    pkts: list[Packet] = []
    for i, port in enumerate(ports):
        t = t0 + i * 0.02
        if proto == "udp":
            pkts.append(_at(_from(src_ip, src_mac) / UDP(sport=61000, dport=port) / Raw(b"u" * 8), t))
            continue
        pkts.append(_at(_from(src_ip, src_mac) / TCP(sport=61000, dport=port, flags="S", seq=7), t))
        if answered:
            pkts.append(_at(_to(src_ip, src_mac) / TCP(sport=port, dport=61000, flags="RA", seq=0, ack=8),
                            t + 0.001))
    return pkts


def syn_flood(t0: float, dport: int = 80) -> list[Packet]:
    """300 connection attempts to one port on the laptop in 2 s from 250 addresses."""
    pkts: list[Packet] = []
    for i in range(300):
        src = f"203.0.113.{i % 250 + 1}"
        pkts.append(_at(_in(src) / TCP(sport=1024 + i, dport=dport, flags="S", seq=i),
                        t0 + i * (2.0 / 300)))
    return pkts


def ping_flood(t0: float, sources: tuple = ((INTRUDER_IP, INTRUDER_MAC),)) -> list[Packet]:
    """150 pings to the laptop in 1.5 s, each answered; by default all from 10.0.0.66.
    sources: (address, MAC) pairs, MAC None for addresses behind the router; they take turns."""
    pkts: list[Packet] = []
    for i in range(150):
        t = t0 + i * 0.01
        src_ip, src_mac = sources[i % len(sources)]
        pkts.append(_at(_from(src_ip, src_mac) / ICMP(type=8, id=9, seq=i) / Raw(b"p" * 56), t))
        pkts.append(_at(_to(src_ip, src_mac) / ICMP(type=0, id=9, seq=i) / Raw(b"p" * 56), t + 0.001))
    return pkts


def arp_spoof(t0: float, attacker_mac: str = INTRUDER_MAC, claimed_ip: str = ROUTER_IP) -> list[Packet]:
    """attacker_mac tells the laptop five times that claimed_ip is at its own MAC
    (by default 10.0.0.66 claims the router's IP)."""
    return [
        _at(Ether(src=attacker_mac, dst=LAPTOP_MAC)
            / ARP(op=2, hwsrc=attacker_mac, psrc=claimed_ip, hwdst=LAPTOP_MAC, pdst=LAPTOP_IP),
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


# --- the full demo ------------------------------------------------------------------------------

def background_minute(t0: float, k: int) -> list[Packet]:
    """Minute k (0-9) of everyday traffic: DNS, HTTPS to two servers, a web page over HTTP,
    the clock (NTP), a QUIC conversation, two pings to the router, and now and then SSH to
    another device at home. Source ports differ every minute, as they would."""
    pkts: list[Packet] = []
    for i in range(8):
        t = t0 + 2 + i * 6
        sport = 50000 + k * 10 + i
        pkts.append(_at(_out(ROUTER_IP) / UDP(sport=sport, dport=53) / Raw(b"q" * 30), t))
        pkts.append(_at(_in(ROUTER_IP) / UDP(sport=53, dport=sport) / Raw(b"a" * 60), t + 0.01))
    for i in range(6):
        pkts += _tcp_session(t0 + 3 + i * 9, WEB_SERVER, 443, 40000 + k * 10 + i)
    for i in range(2):
        pkts += _tcp_session(t0 + 20 + i * 20, WEB_SERVER2, 443, 41000 + k * 10 + i,
                             request=300, response=1400)
    pkts += _tcp_session(t0 + 33, HTTP_SERVER, 80, 42000 + k, request=150, response=1200)
    pkts.append(_at(_out(NTP_SERVER) / UDP(sport=123, dport=123) / Raw(b"n" * 48), t0 + 15))
    pkts.append(_at(_in(NTP_SERVER) / UDP(sport=123, dport=123) / Raw(b"n" * 48), t0 + 15.05))
    for i in range(6):
        t = t0 + 40 + i * 0.5
        pkts.append(_at(_out(QUIC_SERVER) / UDP(sport=55000 + k, dport=443) / Raw(b"c" * 100), t))
        pkts.append(_at(_in(QUIC_SERVER) / UDP(sport=443, dport=55000 + k) / Raw(b"s" * 900), t + 0.03))
    for i in range(2):
        t = t0 + 50 + i
        pkts.append(_at(_ip(LAPTOP_IP, ROUTER_IP, LAPTOP_MAC, ROUTER_MAC)
                        / ICMP(type=8, id=1, seq=k * 2 + i), t))
        pkts.append(_at(_ip(ROUTER_IP, LAPTOP_IP, ROUTER_MAC, LAPTOP_MAC)
                        / ICMP(type=0, id=1, seq=k * 2 + i), t + 0.005))
    if k % 3 == 1:
        pkts += _tcp_session(t0 + 27, NAS_IP, 22, 43000 + k, server_mac=NAS_MAC,
                             request=120, response=600)
    return pkts


def _home_arp(t0: float) -> list[Packet]:
    """At the start the laptop learns the real MACs of the router and of the device at home."""
    return [
        _at(Ether(src=LAPTOP_MAC, dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, hwsrc=LAPTOP_MAC, psrc=LAPTOP_IP, pdst=ROUTER_IP), t0 + 0.4),
        _at(Ether(src=ROUTER_MAC, dst=LAPTOP_MAC)
            / ARP(op=2, hwsrc=ROUTER_MAC, psrc=ROUTER_IP, hwdst=LAPTOP_MAC, pdst=LAPTOP_IP), t0 + 0.41),
        _at(Ether(src=LAPTOP_MAC, dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, hwsrc=LAPTOP_MAC, psrc=LAPTOP_IP, pdst=NAS_IP), t0 + 0.6),
        _at(Ether(src=NAS_MAC, dst=LAPTOP_MAC)
            / ARP(op=2, hwsrc=NAS_MAC, psrc=NAS_IP, hwdst=LAPTOP_MAC, pdst=LAPTOP_IP), t0 + 0.61),
    ]


_INTERNET = tuple((f"203.0.113.{i}", None) for i in range(1, 31))  # a ping flood from 30 addresses

# (seconds from the start, rule it should trip, the attack). Each repeat of a rule for the
# same address pair or target is at least 60 s after the last (the rules' cooldown).
FULL_DEMO_ATTACKS = [
    (30, "port_scan", lambda t: port_scan(t)),
    (75, "icmp_flood", lambda t: ping_flood(t, ((INTRUDER2_IP, INTRUDER2_MAC),))),
    (110, "syn_flood", lambda t: syn_flood(t, 80)),
    (150, "port_scan", lambda t: port_scan(t, SCANNER_IP, None, answered=False)),
    (200, "arp_spoof", lambda t: arp_spoof(t)),
    (240, "port_scan", lambda t: port_scan(t, INTRUDER3_IP, INTRUDER3_MAC, range(1000, 1100), "udp")),
    (270, "icmp_flood", lambda t: ping_flood(t)),
    (320, "syn_flood", lambda t: syn_flood(t, 443)),
    (361, "port_scan", lambda t: port_scan(t, INTRUDER2_IP, INTRUDER2_MAC)),
    (365, "syn_flood", lambda t: syn_flood(t, 22)),
    (420, "syn_flood", lambda t: syn_flood(t, 80)),
    (450, "arp_spoof", lambda t: arp_spoof(t, INTRUDER3_MAC, NAS_IP)),
    (480, "port_scan", lambda t: port_scan(t, ports=range(1000, 1100))),
    (521, "icmp_flood", lambda t: ping_flood(t, _INTERNET)),
    (525, "port_scan", lambda t: port_scan(t, SCANNER2_IP, None, range(20, 120), answered=False)),
    (575, "syn_flood", lambda t: syn_flood(t, 8080)),
]


def build_full_demo_packets(start_ts: float = START_TS) -> list[Packet]:
    pkts = _home_arp(start_ts)
    for k in range(FULL_DEMO_SECONDS // 60):
        pkts += background_minute(start_ts + 60 * k, k)
    for offset, _rule, attack in FULL_DEMO_ATTACKS:
        pkts += attack(start_ts + offset)
    pkts.sort(key=lambda p: float(p.time))
    return pkts


def write_full_demo_pcap(path: str, start_ts: float = START_TS) -> int:
    pkts = build_full_demo_packets(start_ts)
    wrpcap(path, pkts)
    return len(pkts)
