"""Flows and features computed the way the CIC-IDS2017 dataset computes them.

The corrected CIC-IDS2017 (see docs/DATASET_CICIDS2017.md) was made with a
fixed version of the CICFlowMeter tool. A model trained on it only works on
our live traffic if every feature here means exactly what it means there.
The rules below follow that tool's source code (FlowGenerator.addPacket and
BasicFlow) and, where code and data disagree, the data:

  - A flow is the packets of one 5-tuple (IP addresses, ports, protocol), in
    both directions. Ports are 0 for ICMP and other protocols.
  - The first packet's source is the flow's source, except that a flow whose
    first packet is SYN+ACK is turned round (the client is the source).
    Later packets are forward when their source IP equals the flow's.
  - Lengths are TCP/UDP payload bytes (0 for ICMP); times are microseconds;
    standard deviations and variances are sample ones (n - 1).
  - A flow ends when a packet arrives more than 120 s after the flow STARTED
    (there is no idle timeout), or when a SYN arrives after the flow became
    "ready to end" (a RST, or a FIN from each side followed by an ACK).
    Packets after "ready to end" that carry no SYN still join the flow.
    The packet that ends a flow starts the next one. After a plain timeout
    the next flow keeps the old flow's source and destination.
  - ICMP: a new flow starts when both the type and the code differ from the
    flow's first packet.
  - The data contains no flow with fewer than 2 packets, so those are not
    written (they are counted in `skipped_single`).
  - Rates are inf when the duration is 0, as in the data.

Not reproduced: the tool reads IPv4 only by default; we also build IPv6
flows (the training data has none). Features we do not compute (header
lengths, bulk, subflow, active/idle, window sizes) are left out.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from nids.alerts import local_datetime
from nids.flows import RunningStats
from nids.packet import ACK, FIN, PSH, RST, SYN, URG, PacketInfo

FLOW_TIMEOUT_US = 120_000_000  # 120 s, the tool's default
PROTO_NUMBERS = {"tcp": 6, "udp": 17, "icmp": 1, "other": 0}

ID_COLUMNS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp"]
FEATURE_COLUMNS = [
    "Flow Duration",
    "Total Fwd Packet", "Total Bwd packets",
    "Total Length of Fwd Packet", "Total Length of Bwd Packet",
    "Fwd Packet Length Max", "Fwd Packet Length Min",
    "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min",
    "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    "Fwd RST Flags", "Bwd RST Flags",
    "Fwd Packets/s", "Bwd Packets/s",
    "Packet Length Min", "Packet Length Max", "Packet Length Mean",
    "Packet Length Std", "Packet Length Variance",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count",
    "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "Down/Up Ratio", "Average Packet Size",
]
COLUMNS = ID_COLUMNS + FEATURE_COLUMNS

# The 91 column names of the corrected CIC-IDS2017 CSV files, as read from
# their header line on 2026-12-26 (names only, no data).
DATASET_COLUMNS = [
    "id", "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp",
    "Flow Duration", "Total Fwd Packet", "Total Bwd packets", "Total Length of Fwd Packet",
    "Total Length of Bwd Packet", "Fwd Packet Length Max", "Fwd Packet Length Min",
    "Fwd Packet Length Mean", "Fwd Packet Length Std", "Bwd Packet Length Max",
    "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max",
    "Flow IAT Min", "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max",
    "Fwd IAT Min", "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max",
    "Bwd IAT Min", "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    "Fwd RST Flags", "Bwd RST Flags", "Fwd Header Length", "Bwd Header Length",
    "Fwd Packets/s", "Bwd Packets/s", "Packet Length Min", "Packet Length Max",
    "Packet Length Mean", "Packet Length Std", "Packet Length Variance", "FIN Flag Count",
    "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "CWR Flag Count", "ECE Flag Count", "Down/Up Ratio", "Average Packet Size",
    "Fwd Segment Size Avg", "Bwd Segment Size Avg", "Fwd Bytes/Bulk Avg",
    "Fwd Packet/Bulk Avg", "Fwd Bulk Rate Avg", "Bwd Bytes/Bulk Avg", "Bwd Packet/Bulk Avg",
    "Bwd Bulk Rate Avg", "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets",
    "Subflow Bwd Bytes", "FWD Init Win Bytes", "Bwd Init Win Bytes", "Fwd Act Data Pkts",
    "Fwd Seg Size Min", "Active Mean", "Active Std", "Active Max", "Active Min", "Idle Mean",
    "Idle Std", "Idle Max", "Idle Min", "ICMP Code", "ICMP Type", "Total TCP Flow Time",
    "Label", "Attempted Category",
]

# TCP connection-end states (FlowGenerator's TcpFlowState)
FIRST_FIN, SECOND_FIN, READY = "first_fin", "second_fin", "ready"


def _summary(s: RunningStats) -> tuple[float, float, float, float]:
    """(max, min, mean, sample std), all 0 when empty."""
    if s.n == 0:
        return 0.0, 0.0, 0.0, 0.0
    return s.max, s.min, s.mean, s.sample_std


@dataclass
class CicFlow:
    proto: str
    ip_version: int | None
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    start_us: int
    last_us: int
    icmp_type: int | None = None
    icmp_code: int | None = None
    state: str | None = None
    fwd_len: RunningStats = field(default_factory=RunningStats)
    bwd_len: RunningStats = field(default_factory=RunningStats)
    all_len: RunningStats = field(default_factory=RunningStats)
    flow_iat: RunningStats = field(default_factory=RunningStats)
    fwd_iat: RunningStats = field(default_factory=RunningStats)
    bwd_iat: RunningStats = field(default_factory=RunningStats)
    flags: dict = field(default_factory=lambda: dict.fromkeys(
        ["FIN", "SYN", "RST", "PSH", "ACK", "URG"], 0))
    dir_flags: dict = field(default_factory=lambda: dict.fromkeys(
        ["fwd_fin", "bwd_fin", "fwd_psh", "bwd_psh", "fwd_urg", "bwd_urg",
         "fwd_rst", "bwd_rst"], 0))
    _fwd_last_us: int | None = None
    _bwd_last_us: int | None = None

    @classmethod
    def create(cls, p: PacketInfo, ts_us: int, src_ip: str, src_port: int,
               dst_ip: str, dst_port: int) -> CicFlow:
        flow = cls(proto=p.proto, ip_version=p.ip_version, src_ip=src_ip, src_port=src_port,
                   dst_ip=dst_ip, dst_port=dst_port, start_us=ts_us, last_us=ts_us,
                   icmp_type=p.icmp_type, icmp_code=p.icmp_code)
        flow.add(p, ts_us, first=True)
        return flow

    @property
    def packets(self) -> int:
        return self.fwd_len.n + self.bwd_len.n

    def add(self, p: PacketInfo, ts_us: int, first: bool = False) -> None:
        forward = p.src_ip == self.src_ip  # the tool compares IP addresses only
        size = p.payload_len
        if forward:
            if self._fwd_last_us is not None:
                self.fwd_iat.add(ts_us - self._fwd_last_us)
            self._fwd_last_us = ts_us
            self.fwd_len.add(size)
        else:
            if self._bwd_last_us is not None:
                self.bwd_iat.add(ts_us - self._bwd_last_us)
            self._bwd_last_us = ts_us
            self.bwd_len.add(size)
        self.all_len.add(size)
        if not first:
            self.flow_iat.add(ts_us - self.last_us)
        self.last_us = ts_us

        if p.proto == "tcp":
            side = "fwd" if forward else "bwd"
            for name, bit in (("FIN", FIN), ("SYN", SYN), ("RST", RST), ("PSH", PSH),
                              ("ACK", ACK), ("URG", URG)):
                if p.tcp_flags & bit:
                    self.flags[name] += 1
            for name, bit in (("fin", FIN), ("psh", PSH), ("urg", URG), ("rst", RST)):
                if p.tcp_flags & bit:
                    self.dir_flags[f"{side}_{name}"] += 1

    def record(self) -> dict:
        """One row with the dataset's column names (see COLUMNS)."""
        duration = self.last_us - self.start_us
        seconds = duration / 1_000_000
        fwd_bytes, bwd_bytes = self.fwd_len.total, self.bwd_len.total
        fmax, fmin, fmean, fstd = _summary(self.fwd_len)
        bmax, bmin, bmean, bstd = _summary(self.bwd_len)
        amax, amin, amean, astd = _summary(self.all_len)
        imax, imin, imean, istd = _summary(self.flow_iat)
        fimax, fimin, fimean, fistd = _summary(self.fwd_iat)
        bimax, bimin, bimean, bistd = _summary(self.bwd_iat)
        if self.proto == "icmp" and self.ip_version == 6:
            proto_number = 58
        else:
            proto_number = PROTO_NUMBERS.get(self.proto, 0)
        row = {
            "Src IP": self.src_ip, "Src Port": self.src_port,
            "Dst IP": self.dst_ip, "Dst Port": self.dst_port,
            "Protocol": proto_number,
            "Timestamp": local_datetime(self.start_us / 1_000_000)
                         .strftime("%Y-%m-%d %H:%M:%S.%f"),
            "Flow Duration": duration,
            "Total Fwd Packet": self.fwd_len.n, "Total Bwd packets": self.bwd_len.n,
            "Total Length of Fwd Packet": fwd_bytes, "Total Length of Bwd Packet": bwd_bytes,
            "Fwd Packet Length Max": fmax, "Fwd Packet Length Min": fmin,
            "Fwd Packet Length Mean": fmean, "Fwd Packet Length Std": fstd,
            "Bwd Packet Length Max": bmax, "Bwd Packet Length Min": bmin,
            "Bwd Packet Length Mean": bmean, "Bwd Packet Length Std": bstd,
            "Flow Bytes/s": (fwd_bytes + bwd_bytes) / seconds if duration > 0 else math.inf,
            "Flow Packets/s": self.packets / seconds if duration > 0 else math.inf,
            "Flow IAT Mean": imean, "Flow IAT Std": istd,
            "Flow IAT Max": imax, "Flow IAT Min": imin,
            "Fwd IAT Total": self.fwd_iat.total, "Fwd IAT Mean": fimean, "Fwd IAT Std": fistd,
            "Fwd IAT Max": fimax, "Fwd IAT Min": fimin,
            "Bwd IAT Total": self.bwd_iat.total, "Bwd IAT Mean": bimean, "Bwd IAT Std": bistd,
            "Bwd IAT Max": bimax, "Bwd IAT Min": bimin,
            "Fwd PSH Flags": self.dir_flags["fwd_psh"], "Bwd PSH Flags": self.dir_flags["bwd_psh"],
            "Fwd URG Flags": self.dir_flags["fwd_urg"], "Bwd URG Flags": self.dir_flags["bwd_urg"],
            "Fwd RST Flags": self.dir_flags["fwd_rst"], "Bwd RST Flags": self.dir_flags["bwd_rst"],
            "Fwd Packets/s": self.fwd_len.n / seconds if duration > 0 else 0.0,
            "Bwd Packets/s": self.bwd_len.n / seconds if duration > 0 else 0.0,
            "Packet Length Min": amin, "Packet Length Max": amax,
            "Packet Length Mean": amean, "Packet Length Std": astd,
            "Packet Length Variance": self.all_len.sample_var,
            "FIN Flag Count": self.flags["FIN"], "SYN Flag Count": self.flags["SYN"],
            "RST Flag Count": self.flags["RST"], "PSH Flag Count": self.flags["PSH"],
            "ACK Flag Count": self.flags["ACK"], "URG Flag Count": self.flags["URG"],
            "Down/Up Ratio": self.bwd_len.n / self.fwd_len.n if self.fwd_len.n else 0.0,
            "Average Packet Size": amean,
        }
        return row


def _port(port: int | None) -> int:
    return port if port is not None else 0


def _key(p: PacketInfo) -> tuple:
    a = (p.src_ip, _port(p.src_port))
    b = (p.dst_ip, _port(p.dst_port))
    return (p.proto,) + (a + b if a <= b else b + a)


class CicFlowTable:
    """Builds CIC-style flows; returns each finished flow with 2 or more packets.

    For a capture file, call process() for every packet and flush_all() at the
    end; that reproduces the tool's rules. For live capture, also pass
    `sweep_every_s`: flows older than the 120 s timeout are then written
    without waiting for their next packet (the tool would write the same
    values at that next packet), and their source and destination are
    remembered for `ghost_ttl_s` so a later packet continues in the same
    direction, as the tool does.
    """

    def __init__(self, timeout_us: int = FLOW_TIMEOUT_US, min_packets: int = 2,
                 sweep_every_s: float | None = None, ghost_ttl_s: float = 600.0):
        self.timeout_us = timeout_us
        self.min_packets = min_packets
        self.sweep_every_us = None if sweep_every_s is None else round(sweep_every_s * 1e6)
        self.ghost_ttl_us = round(ghost_ttl_s * 1e6)
        self.skipped_single = 0
        self._flows: dict[tuple, CicFlow] = {}
        self._ghosts: dict[tuple, CicFlow] = {}
        self._last_sweep_us: int | None = None

    def __len__(self) -> int:
        return len(self._flows)

    def _emit(self, flow: CicFlow) -> list[CicFlow]:
        if flow.packets >= self.min_packets:
            return [flow]
        self.skipped_single += 1
        return []

    @staticmethod
    def _new_from_packet(p: PacketInfo, ts_us: int) -> CicFlow:
        if p.has_syn and p.has_ack:  # SYN+ACK first: the client is the source
            return CicFlow.create(p, ts_us, p.dst_ip, _port(p.dst_port),
                                  p.src_ip, _port(p.src_port))
        return CicFlow.create(p, ts_us, p.src_ip, _port(p.src_port),
                              p.dst_ip, _port(p.dst_port))

    def _restart(self, old: CicFlow, p: PacketInfo, ts_us: int) -> CicFlow:
        """The flow that starts with `p` after `old` ended (FlowGenerator rules)."""
        udp_gap = old.proto == "udp" and ts_us - old.last_us > self.timeout_us
        if (old.state == READY and p.has_syn) or udp_gap or p.proto not in ("tcp", "udp"):
            return self._new_from_packet(p, ts_us)
        # A plain timeout: same connection, so keep its source and destination.
        return CicFlow.create(p, ts_us, old.src_ip, old.src_port, old.dst_ip, old.dst_port)

    def process(self, p: PacketInfo) -> list[CicFlow]:
        if p.proto == "arp" or p.src_ip is None or p.dst_ip is None:
            return []
        ts_us = round(p.ts * 1_000_000)
        key = _key(p)
        ended: list[CicFlow] = []
        flow = self._flows.get(key)

        if flow is None:
            ghost = self._ghosts.pop(key, None)
            self._flows[key] = (self._restart(ghost, p, ts_us) if ghost is not None
                                else self._new_from_packet(p, ts_us))
        elif ts_us - flow.start_us > self.timeout_us or (flow.state == READY and p.has_syn):
            del self._flows[key]
            ended += self._emit(flow)
            self._flows[key] = self._restart(flow, p, ts_us)
        elif p.proto == "tcp" and p.tcp_flags & FIN:
            flow.add(p, ts_us)
            if flow.state is None:
                flow.state = FIRST_FIN
            elif flow.state == FIRST_FIN and flow.dir_flags["fwd_fin"] and flow.dir_flags["bwd_fin"]:
                flow.state = SECOND_FIN
        elif p.proto == "tcp" and p.tcp_flags & RST:
            flow.add(p, ts_us)
            flow.state = READY
        elif p.proto == "tcp" and p.tcp_flags & ACK:
            flow.add(p, ts_us)
            if flow.state == SECOND_FIN:
                flow.state = READY
        elif flow.proto == "icmp" and (flow.icmp_code != p.icmp_code
                                       and flow.icmp_type != p.icmp_type):
            del self._flows[key]
            ended += self._emit(flow)
            self._flows[key] = CicFlow.create(p, ts_us, p.src_ip, _port(p.src_port),
                                              p.dst_ip, _port(p.dst_port))
        else:
            flow.add(p, ts_us)

        if self.sweep_every_us is not None:
            if self._last_sweep_us is None:
                self._last_sweep_us = ts_us
            elif ts_us - self._last_sweep_us >= self.sweep_every_us:
                ended += self.sweep(ts_us)
                self._last_sweep_us = ts_us
        return ended

    def sweep(self, now_us: int) -> list[CicFlow]:
        """Write flows that the next packet would end by timeout anyway."""
        ended: list[CicFlow] = []
        for key, flow in list(self._flows.items()):
            if now_us - flow.start_us > self.timeout_us:
                del self._flows[key]
                ended += self._emit(flow)
                self._ghosts[key] = flow
        for key, ghost in list(self._ghosts.items()):
            if now_us - ghost.last_us > self.ghost_ttl_us:
                del self._ghosts[key]
        return ended

    def flush_all(self) -> list[CicFlow]:
        """Write every open flow (end of the capture)."""
        ended: list[CicFlow] = []
        for flow in self._flows.values():
            ended += self._emit(flow)
        self._flows.clear()
        self._ghosts.clear()
        return ended
