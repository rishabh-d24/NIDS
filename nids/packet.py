"""The plain packet record that the detectors read.

The detectors never touch Scapy. `nids.capture` turns each Scapy packet into a
`PacketInfo`, so the rules are easy to test with hand-made records.
"""

from __future__ import annotations

from dataclasses import dataclass

# TCP flag bits
FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10
URG = 0x20

ICMP_ECHO_REQUEST_V4 = 8
ICMP_ECHO_REQUEST_V6 = 128

ARP_REQUEST = 1  # "who-has"
ARP_REPLY = 2  # "is-at"


@dataclass(frozen=True, slots=True)
class PacketInfo:
    ts: float  # capture time, seconds since 1970 (Unix time)
    proto: str  # "tcp", "udp", "icmp", "arp" or "other"
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: int = 0
    icmp_type: int | None = None
    arp_op: int | None = None
    src_mac: str | None = None  # filled for ARP: the sender's hardware address
    ip_version: int | None = None
    # Bytes of the IP packet (IP header + everything after it), so the number is
    # the same on Wi-Fi and Ethernet. For ARP: the whole frame.
    length: int = 0
    # Bytes after the TCP or UDP header (0 for ICMP and other protocols); the
    # packet length CICFlowMeter uses. Ethernet padding is not counted.
    payload_len: int = 0
    icmp_code: int | None = None

    @property
    def has_syn(self) -> bool:
        return self.proto == "tcp" and bool(self.tcp_flags & SYN)

    @property
    def has_ack(self) -> bool:
        return self.proto == "tcp" and bool(self.tcp_flags & ACK)

    @property
    def is_tcp_probe(self) -> bool:
        """A TCP packet that opens or probes a connection: no ACK and no RST.

        This covers a normal connection attempt (SYN) and the FIN, NULL and
        Xmas probes some port scanners send. Replies always carry ACK or RST.
        """
        return self.proto == "tcp" and not self.tcp_flags & (ACK | RST)

    @property
    def is_syn(self) -> bool:
        """A connection attempt: SYN set, ACK not set."""
        return self.proto == "tcp" and bool(self.tcp_flags & SYN) and not self.tcp_flags & ACK

    @property
    def is_echo_request(self) -> bool:
        """A ping (ICMP echo request), IPv4 or IPv6."""
        if self.proto != "icmp":
            return False
        if self.ip_version == 6:
            return self.icmp_type == ICMP_ECHO_REQUEST_V6
        return self.icmp_type == ICMP_ECHO_REQUEST_V4
