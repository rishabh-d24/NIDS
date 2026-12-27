"""Reading packets with Scapy: live from a network interface, or from a pcap file.

Live capture on Windows needs Npcap (https://npcap.com); a terminal opened as
Administrator only if Npcap was installed in admin-only mode. Reading pcap
files needs neither.

This module only listens. It never sends packets.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Iterable, Iterator

from scapy.config import conf
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP
from scapy.packet import Packet
from scapy.utils import PcapReader

from nids.packet import ICMP_ECHO_REQUEST_V6, PacketInfo


def from_scapy(pkt: Packet) -> PacketInfo | None:
    """Turn a Scapy packet into a PacketInfo, or None if it is not IP or ARP."""
    ts = float(pkt.time)

    if ARP in pkt:
        arp = pkt[ARP]
        return PacketInfo(ts=ts, proto="arp", src_ip=arp.psrc, dst_ip=arp.pdst,
                          arp_op=int(arp.op), src_mac=str(arp.hwsrc).lower(), length=len(pkt))

    if IP in pkt:
        ip, version = pkt[IP], 4
        # The header's total-length field; len(ip) would also count Ethernet padding.
        length = int(ip.len) if ip.len is not None else len(ip)
    elif IPv6 in pkt:
        ip, version = pkt[IPv6], 6
        length = 40 + int(ip.plen) if ip.plen is not None else len(ip)
    else:
        return None

    common = dict(ts=ts, src_ip=ip.src, dst_ip=ip.dst, ip_version=version, length=length)
    # Note: Scapy decodes the copy of a TCP/UDP header inside an ICMP error
    # message as TCPerror/UDPerror, which `TCP in pkt` does not match.
    if TCP in pkt:
        tcp = pkt[TCP]
        header = int(tcp.dataofs) * 4 if tcp.dataofs is not None else 20
        return PacketInfo(proto="tcp", src_port=int(tcp.sport), dst_port=int(tcp.dport),
                          tcp_flags=int(tcp.flags),
                          payload_len=_l4_payload(ip, version, tcp, header), **common)
    if UDP in pkt:
        udp = pkt[UDP]
        return PacketInfo(proto="udp", src_port=int(udp.sport), dst_port=int(udp.dport),
                          payload_len=_l4_payload(ip, version, udp, 8), **common)
    if version == 4 and ICMP in pkt:
        icmp = pkt[ICMP]
        return PacketInfo(proto="icmp", icmp_type=int(icmp.type), icmp_code=int(icmp.code),
                          **common)
    if version == 6 and ICMPv6EchoRequest in pkt:
        return PacketInfo(proto="icmp", icmp_type=ICMP_ECHO_REQUEST_V6, icmp_code=0, **common)
    return PacketInfo(proto="other", **common)


def _l4_payload(ip: Packet, version: int, l4: Packet, header_len: int) -> int:
    """Bytes after the TCP/UDP header, without Ethernet padding."""
    if version == 4 and ip.len is not None and ip.ihl is not None:
        n = int(ip.len) - int(ip.ihl) * 4 - header_len
    else:
        # IPv6 frames are never short enough to be padded, so the layer's length is exact.
        n = len(l4) - header_len
    return max(0, n)


def read_pcap(path: str) -> Iterator[PacketInfo]:
    """Yield the IP and ARP packets of a .pcap or .pcapng file, in file order."""
    with PcapReader(path) as reader:
        for pkt in reader:
            info = from_scapy(pkt)
            if info is not None:
                yield info


def sniff_live(handle: Callable[[PacketInfo], None], iface: str | None = None,
               bpf_filter: str | None = None, count: int = 0,
               duration: float | None = None) -> None:
    """Capture packets until Ctrl+C, `count` packets or `duration` seconds; pass each to `handle`."""
    from scapy.sendrecv import sniff

    def on_packet(pkt: Packet) -> None:
        info = from_scapy(pkt)
        if info is not None:
            handle(info)

    sniff(iface=iface, filter=bpf_filter, prn=on_packet, store=False, count=count,
          timeout=duration)


def own_addresses(interfaces: Iterable | None = None) -> frozenset[str]:
    """This computer's IP addresses (IPv4 and IPv6), from Scapy's list of interfaces.

    Read when a live capture starts; an address the computer gets later (for
    example on another Wi-Fi network) is not in it. Addresses are in the
    compressed form Scapy uses for packet addresses, without a "%zone" suffix;
    unspecified addresses (0.0.0.0, ::) are left out. `interfaces` is for tests:
    objects with an `ips` mapping {4: [...], 6: [...]}, like Scapy's.
    """
    if interfaces is None:
        interfaces = conf.ifaces.values() if conf.ifaces else ()
    found = set()
    for iface in interfaces:
        ips = getattr(iface, "ips", None) or {}
        for version in (4, 6):
            for text in ips.get(version, ()):
                try:
                    ip = ipaddress.ip_address(str(text).split("%")[0])
                except ValueError:
                    continue
                if not ip.is_unspecified:
                    found.add(ip.compressed)
    return frozenset(found)


def list_interfaces() -> str:
    """A table of the network interfaces Scapy can see."""
    return conf.ifaces.show(print_result=False)
