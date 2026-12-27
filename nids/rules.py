"""Rule-based detectors.

Each detector looks at one packet at a time, keeps a little state in sliding
time windows, and returns a list of alerts (usually empty).

The thresholds are simple on purpose. They catch noisy attacks (nmap scans,
floods, ARP spoofing on a home network) and will miss slow or careful ones.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Hashable, Iterable

from nids.alerts import Alert
from nids.packet import ARP_REPLY, ARP_REQUEST, PacketInfo

# --------------------------------------------------------------------------
# Sliding-window helpers
# --------------------------------------------------------------------------


class WindowCounter:
    """Counts events per key within the last `window` seconds."""

    def __init__(self, window: float):
        self.window = window
        self._events: dict[Hashable, deque[float]] = {}

    def add(self, key: Hashable, ts: float) -> int:
        """Record one event and return how many events the key has in the window."""
        events = self._events.setdefault(key, deque())
        events.append(ts)
        self._drop_old(events, ts)
        return len(events)

    def _drop_old(self, events: deque[float], now: float) -> None:
        cutoff = now - self.window
        while events and events[0] < cutoff:
            events.popleft()

    def prune(self, now: float) -> None:
        """Forget keys with no events left in the window (keeps memory small)."""
        for key in list(self._events):
            events = self._events[key]
            self._drop_old(events, now)
            if not events:
                del self._events[key]

    def __len__(self) -> int:
        return len(self._events)


class WindowDistinct:
    """Counts distinct values per key within the last `window` seconds.

    Each key keeps its values in order of when they were last seen, so old
    values can be dropped from the front cheaply.
    """

    def __init__(self, window: float):
        self.window = window
        self._seen: dict[Hashable, OrderedDict[Hashable, float]] = {}

    def add(self, key: Hashable, value: Hashable, ts: float) -> int:
        """Record a value and return how many distinct values the key has in the window."""
        values = self._seen.setdefault(key, OrderedDict())
        values[value] = ts
        values.move_to_end(value)
        self._drop_old(values, ts)
        return len(values)

    def count(self, key: Hashable) -> int:
        return len(self._seen.get(key, ()))

    def _drop_old(self, values: OrderedDict[Hashable, float], now: float) -> None:
        cutoff = now - self.window
        while values:
            oldest_ts = next(iter(values.values()))
            if oldest_ts >= cutoff:
                break
            values.popitem(last=False)

    def prune(self, now: float) -> None:
        for key in list(self._seen):
            values = self._seen[key]
            self._drop_old(values, now)
            if not values:
                del self._seen[key]

    def __len__(self) -> int:
        return len(self._seen)


class Cooldown:
    """Stops the same alert from repeating for every packet of an attack."""

    def __init__(self, seconds: float):
        self.seconds = seconds
        self._last: dict[Hashable, float] = {}

    def ready(self, key: Hashable, ts: float) -> bool:
        """True if this key may alert now (and starts its quiet period)."""
        last = self._last.get(key)
        if last is not None and ts - last < self.seconds:
            return False
        self._last[key] = ts
        return True

    def prune(self, now: float) -> None:
        for key in list(self._last):
            if now - self._last[key] >= self.seconds:
                del self._last[key]


# --------------------------------------------------------------------------
# Detectors
# --------------------------------------------------------------------------


class Detector:
    name = "detector"

    def process(self, p: PacketInfo) -> list[Alert]:
        raise NotImplementedError

    def prune(self, now: float) -> None:
        """Drop state that has aged out of every window."""

    def notes(self) -> list[str]:
        """Extra lines for the summary at the end of a run (usually none)."""
        return []


class PortScanDetector(Detector):
    """One host probing many different ports on another host in a short time.

    Counts TCP probes (SYN, FIN, NULL, Xmas: no ACK, no RST) and UDP packets
    that are not replies. A UDP packet is a reply when the opposite direction
    was seen recently; without this check, the answers from your DNS server
    (sent to many different ports on your laptop) would look like a scan.
    """

    name = "port_scan"

    def __init__(self, threshold: int = 25, window_seconds: float = 10.0,
                 cooldown_seconds: float = 60.0):
        self.threshold = threshold
        self.window = window_seconds
        self._ports = WindowDistinct(window_seconds)
        self._cooldown = Cooldown(cooldown_seconds)
        # UDP conversations seen recently, to recognise replies.
        self._udp_recent: OrderedDict[tuple, float] = OrderedDict()
        self._udp_ttl = max(60.0, window_seconds)

    def _is_udp_reply(self, p: PacketInfo) -> bool:
        forward = (p.src_ip, p.src_port, p.dst_ip, p.dst_port)
        reverse = (p.dst_ip, p.dst_port, p.src_ip, p.src_port)
        is_reply = reverse in self._udp_recent
        self._udp_recent[forward] = p.ts
        self._udp_recent.move_to_end(forward)
        return is_reply

    def process(self, p: PacketInfo) -> list[Alert]:
        if p.src_ip is None or p.dst_ip is None or p.dst_port is None:
            return []
        if p.proto == "tcp":
            if not p.is_tcp_probe:
                return []
        elif p.proto == "udp":
            if self._is_udp_reply(p):
                return []
        else:
            return []

        pair = (p.src_ip, p.dst_ip)
        distinct = self._ports.add(pair, (p.proto, p.dst_port), p.ts)
        if distinct >= self.threshold and self._cooldown.ready(pair, p.ts):
            return [Alert(
                ts=p.ts, rule=self.name, severity="medium",
                message=(f"{p.src_ip} probed {distinct} different ports on {p.dst_ip} "
                         f"within {self.window:g} s"),
                src_ip=p.src_ip, dst_ip=p.dst_ip,
                details={"distinct_ports": distinct, "window_seconds": self.window},
            )]
        return []

    def prune(self, now: float) -> None:
        self._ports.prune(now)
        self._cooldown.prune(now)
        cutoff = now - self._udp_ttl
        while self._udp_recent:
            oldest_ts = next(iter(self._udp_recent.values()))
            if oldest_ts >= cutoff:
                break
            self._udp_recent.popitem(last=False)


class SynFloodDetector(Detector):
    """Very many connection attempts (TCP SYN) to one IP and port.

    This only counts SYNs. It does not check whether the handshakes were
    completed, so a very busy server could also trigger it.

    SYNs sent from an address in `ignore_sources` are not counted. Live
    capture passes this computer's own addresses: connection attempts the
    computer makes itself are not a flood against it. (On 2026-12-27 a burst
    of unanswered DNS connection attempts from the laptop to two addresses on
    its home network, each SYN sent again and again, set this rule off.)
    """

    name = "syn_flood"

    def __init__(self, threshold: int = 200, window_seconds: float = 5.0,
                 cooldown_seconds: float = 60.0, ignore_sources: Iterable[str] = ()):
        self.threshold = threshold
        self.window = window_seconds
        self.ignore_sources = frozenset(ignore_sources)
        self.ignored = 0  # SYNs not counted because they came from ignore_sources
        self._syns = WindowCounter(window_seconds)
        self._sources = WindowDistinct(window_seconds)
        self._cooldown = Cooldown(cooldown_seconds)

    def process(self, p: PacketInfo) -> list[Alert]:
        if not p.is_syn or p.dst_ip is None or p.dst_port is None:
            return []
        if p.src_ip in self.ignore_sources:
            self.ignored += 1
            return []
        target = (p.dst_ip, p.dst_port)
        count = self._syns.add(target, p.ts)
        sources = self._sources.add(target, p.src_ip, p.ts)
        if count >= self.threshold and self._cooldown.ready(target, p.ts):
            return [Alert(
                ts=p.ts, rule=self.name, severity="high",
                message=(f"{count} connection attempts to {p.dst_ip}:{p.dst_port} "
                         f"within {self.window:g} s from {sources} source address(es)"),
                src_ip=p.src_ip if sources == 1 else None, dst_ip=p.dst_ip,
                details={"syn_count": count, "distinct_sources": sources,
                         "dst_port": p.dst_port, "window_seconds": self.window},
            )]
        return []

    def prune(self, now: float) -> None:
        self._syns.prune(now)
        self._sources.prune(now)
        self._cooldown.prune(now)

    def notes(self) -> list[str]:
        if not self.ignored:
            return []
        n = self.ignored
        if n == 1:
            return ["SYN flood rule: 1 connection attempt sent by this computer was not counted"]
        return [f"SYN flood rule: {n} connection attempts sent by this computer were not counted"]


class IcmpFloodDetector(Detector):
    """Very many pings (ICMP echo requests) to one IP."""

    name = "icmp_flood"

    def __init__(self, threshold: int = 100, window_seconds: float = 5.0,
                 cooldown_seconds: float = 60.0):
        self.threshold = threshold
        self.window = window_seconds
        self._pings = WindowCounter(window_seconds)
        self._sources = WindowDistinct(window_seconds)
        self._cooldown = Cooldown(cooldown_seconds)

    def process(self, p: PacketInfo) -> list[Alert]:
        if not p.is_echo_request or p.dst_ip is None:
            return []
        count = self._pings.add(p.dst_ip, p.ts)
        sources = self._sources.add(p.dst_ip, p.src_ip, p.ts)
        if count >= self.threshold and self._cooldown.ready(p.dst_ip, p.ts):
            return [Alert(
                ts=p.ts, rule=self.name, severity="medium",
                message=(f"{count} pings to {p.dst_ip} within {self.window:g} s "
                         f"from {sources} source address(es)"),
                src_ip=p.src_ip if sources == 1 else None, dst_ip=p.dst_ip,
                details={"echo_requests": count, "distinct_sources": sources,
                         "window_seconds": self.window},
            )]
        return []

    def prune(self, now: float) -> None:
        self._pings.prune(now)
        self._sources.prune(now)
        self._cooldown.prune(now)


class ArpSpoofDetector(Detector):
    """An IP address that suddenly answers from a different MAC address.

    On a home network this is the classic sign of ARP spoofing (someone
    pretending to be your router). It can also happen for harmless reasons:
    a device that got a new IP from DHCP, or a router that was replaced.
    """

    name = "arp_spoof"
    _IGNORED_IPS = {"0.0.0.0"}  # ARP probes (RFC 5227) use 0.0.0.0 as the sender
    _IGNORED_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}

    def __init__(self, cooldown_seconds: float = 60.0):
        self._ip_to_mac: dict[str, str] = {}
        self._cooldown = Cooldown(cooldown_seconds)

    def process(self, p: PacketInfo) -> list[Alert]:
        if p.proto != "arp" or p.arp_op not in (ARP_REQUEST, ARP_REPLY):
            return []
        ip, mac = p.src_ip, (p.src_mac or "").lower()
        if not ip or ip in self._IGNORED_IPS or not mac or mac in self._IGNORED_MACS:
            return []
        known = self._ip_to_mac.get(ip)
        self._ip_to_mac[ip] = mac
        if known is not None and known != mac and self._cooldown.ready(ip, p.ts):
            return [Alert(
                ts=p.ts, rule=self.name, severity="high",
                message=f"{ip} changed from MAC {known} to {mac}",
                src_ip=ip, dst_ip=p.dst_ip,
                details={"previous_mac": known, "new_mac": mac},
            )]
        return []

    def prune(self, now: float) -> None:
        # The IP-to-MAC table is kept for the whole run; it is small on a home network.
        self._cooldown.prune(now)
