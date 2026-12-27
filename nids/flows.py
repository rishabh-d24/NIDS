"""Group packets into flows (conversations) and compute features for each flow.

A flow is every packet between two endpoints (IP address + port) with one
protocol, in both directions. The host that sent the first packet is the
flow's source: its packets are the "forward" direction, the other side's
packets are "backward". ICMP and other protocols without ports are grouped by
the two IP addresses alone.

A flow ends when:
  - it has been idle for `idle_timeout` seconds ("idle"),
  - it has lasted `active_timeout` seconds; a long download is cut into
    pieces ("active_timeout"),
  - TCP: a RST is seen ("rst"), or both sides have sent FIN and the
    connection then goes quiet for `fin_wait` seconds ("fin"),
  - the capture ends ("end_of_capture").

These features are the input for the machine-learning step. Their names and
meanings are defined here (see FEATURE_COLUMNS); a model trained on another
tool's features only works on live traffic if each feature means the same.
"""

from __future__ import annotations

import csv
import math
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from nids.alerts import time_text
from nids.packet import ACK, FIN, PSH, RST, SYN, URG, PacketInfo


@dataclass
class RunningStats:
    """Count, min, max, mean and standard deviation without storing the values."""

    n: int = 0
    mean: float = 0.0
    _m2: float = 0.0
    min: float = math.inf
    max: float = -math.inf
    total: float = 0.0

    def add(self, x: float) -> None:
        # Welford's method: numerically stable mean and variance in one pass.
        self.n += 1
        self.total += x
        delta = x - self.mean
        self.mean += delta / self.n
        self._m2 += delta * (x - self.mean)
        self.min = min(self.min, x)
        self.max = max(self.max, x)

    @property
    def std(self) -> float:
        """Population standard deviation; 0 for fewer than two values."""
        return math.sqrt(self._m2 / self.n) if self.n > 1 else 0.0

    @property
    def sample_var(self) -> float:
        """Sample variance (divides by n - 1); 0 for fewer than two values."""
        return max(0.0, self._m2 / (self.n - 1)) if self.n > 1 else 0.0

    @property
    def sample_std(self) -> float:
        return math.sqrt(self.sample_var)

    def summary(self) -> tuple[float, float, float, float]:
        """(min, max, mean, std), all 0 when there were no values."""
        if self.n == 0:
            return 0.0, 0.0, 0.0, 0.0
        return self.min, self.max, self.mean, self.std


# Columns of a flow record, in order. The first block identifies the flow;
# the rest are features a model may use.
ID_COLUMNS = [
    "start_time", "start_ts", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "end_reason",
]
FEATURE_COLUMNS = [
    "duration",
    "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes",
    "fwd_len_min", "fwd_len_max", "fwd_len_mean", "fwd_len_std",
    "bwd_len_min", "bwd_len_max", "bwd_len_mean", "bwd_len_std",
    "flow_iat_min", "flow_iat_max", "flow_iat_mean", "flow_iat_std",
    "fwd_iat_mean", "fwd_iat_std", "bwd_iat_mean", "bwd_iat_std",
    "bytes_per_s", "packets_per_s", "down_up_ratio",
    "syn_count", "fin_count", "rst_count", "psh_count", "ack_count", "urg_count",
]
COLUMNS = ID_COLUMNS + FEATURE_COLUMNS

_FLAG_BITS = {"syn": SYN, "fin": FIN, "rst": RST, "psh": PSH, "ack": ACK, "urg": URG}


@dataclass
class Flow:
    proto: str
    src_ip: str
    src_port: int | None
    dst_ip: str
    dst_port: int | None
    start_ts: float
    last_ts: float
    fwd_len: RunningStats = field(default_factory=RunningStats)
    bwd_len: RunningStats = field(default_factory=RunningStats)
    flow_iat: RunningStats = field(default_factory=RunningStats)
    fwd_iat: RunningStats = field(default_factory=RunningStats)
    bwd_iat: RunningStats = field(default_factory=RunningStats)
    flags: dict[str, int] = field(default_factory=lambda: dict.fromkeys(_FLAG_BITS, 0))
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    fwd_fin: bool = False
    bwd_fin: bool = False
    end_reason: str = ""
    _last_fwd_ts: float | None = None
    _last_bwd_ts: float | None = None

    @classmethod
    def start(cls, p: PacketInfo) -> Flow:
        return cls(proto=p.proto, src_ip=p.src_ip, src_port=p.src_port,
                   dst_ip=p.dst_ip, dst_port=p.dst_port, start_ts=p.ts, last_ts=p.ts)

    def is_forward(self, p: PacketInfo) -> bool:
        return (p.src_ip, p.src_port) == (self.src_ip, self.src_port)

    @property
    def packets(self) -> int:
        return self.fwd_len.n + self.bwd_len.n

    @property
    def closing(self) -> bool:
        """Both sides have sent FIN: only the last ACKs are still expected."""
        return self.fwd_fin and self.bwd_fin

    def add(self, p: PacketInfo) -> None:
        forward = self.is_forward(p)
        if self.packets > 0:
            self.flow_iat.add(max(0.0, p.ts - self.last_ts))
        if forward:
            if self._last_fwd_ts is not None:
                self.fwd_iat.add(max(0.0, p.ts - self._last_fwd_ts))
            self._last_fwd_ts = p.ts
            self.fwd_len.add(p.length)
            self.fwd_bytes += p.length
        else:
            if self._last_bwd_ts is not None:
                self.bwd_iat.add(max(0.0, p.ts - self._last_bwd_ts))
            self._last_bwd_ts = p.ts
            self.bwd_len.add(p.length)
            self.bwd_bytes += p.length
        self.last_ts = max(self.last_ts, p.ts)

        if p.proto == "tcp":
            for name, bit in _FLAG_BITS.items():
                if p.tcp_flags & bit:
                    self.flags[name] += 1
            if p.tcp_flags & FIN:
                if forward:
                    self.fwd_fin = True
                else:
                    self.bwd_fin = True

    def record(self) -> dict:
        """The flow as one row: identifiers, then features (see COLUMNS)."""
        duration = self.last_ts - self.start_ts
        fwd_bytes, bwd_bytes = self.fwd_bytes, self.bwd_bytes
        fmin, fmax, fmean, fstd = self.fwd_len.summary()
        bmin, bmax, bmean, bstd = self.bwd_len.summary()
        imin, imax, imean, istd = self.flow_iat.summary()
        row = {
            "start_time": time_text(self.start_ts, timespec="milliseconds"),
            "start_ts": self.start_ts,
            "src_ip": self.src_ip, "src_port": self.src_port,
            "dst_ip": self.dst_ip, "dst_port": self.dst_port,
            "proto": self.proto, "end_reason": self.end_reason,
            "duration": duration,
            "fwd_packets": self.fwd_len.n, "bwd_packets": self.bwd_len.n,
            "fwd_bytes": fwd_bytes, "bwd_bytes": bwd_bytes,
            "fwd_len_min": fmin, "fwd_len_max": fmax, "fwd_len_mean": fmean, "fwd_len_std": fstd,
            "bwd_len_min": bmin, "bwd_len_max": bmax, "bwd_len_mean": bmean, "bwd_len_std": bstd,
            "flow_iat_min": imin, "flow_iat_max": imax,
            "flow_iat_mean": imean, "flow_iat_std": istd,
            "fwd_iat_mean": self.fwd_iat.summary()[2], "fwd_iat_std": self.fwd_iat.summary()[3],
            "bwd_iat_mean": self.bwd_iat.summary()[2], "bwd_iat_std": self.bwd_iat.summary()[3],
            # Rates are 0 for single-packet flows (duration 0) rather than infinite.
            "bytes_per_s": (fwd_bytes + bwd_bytes) / duration if duration > 0 else 0.0,
            "packets_per_s": self.packets / duration if duration > 0 else 0.0,
            "down_up_ratio": self.bwd_len.n / self.fwd_len.n if self.fwd_len.n else 0.0,
        }
        for name in _FLAG_BITS:
            row[f"{name}_count"] = self.flags[name]
        return row


def flow_key(p: PacketInfo) -> tuple:
    """The same key for both directions of a conversation."""
    a = (p.src_ip, p.src_port if p.src_port is not None else -1)
    b = (p.dst_ip, p.dst_port if p.dst_port is not None else -1)
    return (p.proto,) + (a + b if a <= b else b + a)


class FlowTable:
    """Keeps the open flows and returns each flow once it has ended."""

    def __init__(self, idle_timeout: float = 60.0, active_timeout: float = 300.0,
                 fin_wait: float = 2.0, sweep_every: float = 1.0):
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.fin_wait = fin_wait
        self.sweep_every = sweep_every
        self._flows: dict[tuple, Flow] = {}
        self._last_sweep: float | None = None

    def __len__(self) -> int:
        return len(self._flows)

    def _end_reason(self, flow: Flow, now: float, new_syn: bool = False) -> str | None:
        """Why the flow should end before a packet at `now` is added, or None."""
        if flow.closing and (new_syn or now - flow.last_ts > self.fin_wait):
            return "fin"
        if now - flow.last_ts > self.idle_timeout:
            return "idle"
        if now - flow.start_ts > self.active_timeout:
            return "active_timeout"
        return None

    def _close(self, key: tuple, reason: str) -> Flow:
        flow = self._flows.pop(key)
        flow.end_reason = reason
        return flow

    def process(self, p: PacketInfo) -> list[Flow]:
        """Add a packet; return the flows that ended (often none)."""
        if p.proto == "arp" or p.src_ip is None or p.dst_ip is None:
            return []
        ended: list[Flow] = []
        key = flow_key(p)
        flow = self._flows.get(key)
        if flow is not None:
            reason = self._end_reason(flow, p.ts, new_syn=p.is_syn)
            if reason is not None:
                ended.append(self._close(key, reason))
                flow = None
        if flow is None:
            flow = self._flows[key] = Flow.start(p)
        flow.add(p)
        if p.proto == "tcp" and p.tcp_flags & RST:
            ended.append(self._close(key, "rst"))

        if self._last_sweep is None:
            self._last_sweep = p.ts
        elif p.ts - self._last_sweep >= self.sweep_every:
            ended.extend(self.sweep(p.ts))
            self._last_sweep = p.ts
        return ended

    def sweep(self, now: float) -> list[Flow]:
        """End every flow that has timed out by `now`."""
        ended = []
        for key, flow in list(self._flows.items()):
            reason = self._end_reason(flow, now)
            if reason is not None:
                ended.append(self._close(key, reason))
        return ended

    def flush_all(self) -> list[Flow]:
        """End every open flow (call this when the capture stops)."""
        ended = []
        for key, flow in list(self._flows.items()):
            ended.append(self._close(key, "fin" if flow.closing else "end_of_capture"))
        return ended


class FlowWriter:
    """Appends flow records to a CSV file; the header is written once.

    Flow files contain IP addresses, so keep them out of git (.gitignore
    covers flows*.csv and data/).
    """

    def __init__(self, path: str | Path, columns: list[str] | None = None):
        self.path = Path(path)
        self.count = 0
        self.columns = list(columns or COLUMNS)
        header = ",".join(self.columns)
        has_rows = self.path.exists() and self.path.stat().st_size > 0
        if has_rows:
            with self.path.open(encoding="utf-8", newline="") as f:
                first_line = f.readline().rstrip("\r\n")
            if first_line != header:
                raise ValueError(f"{self.path} already exists with other columns; "
                                 "choose a new file name")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file = self.path.open("a", encoding="utf-8", newline="")
        self._writer = csv.DictWriter(self._file, fieldnames=self.columns)
        if not has_rows:
            self._writer.writeheader()
            self._file.flush()

    def write(self, flows: Iterable) -> None:
        """Write each flow's record(); any object with a record() method works.

        Flushed at once, so other programs (the dashboard) see the rows during `live`.
        """
        before = self.count
        for flow in flows:
            row = {k: round(v, 6) if isinstance(v, float) else v
                   for k, v in flow.record().items()}
            self._writer.writerow(row)
            self.count += 1
        if self.count != before:
            self._file.flush()

    def close(self) -> None:
        if not self._file.closed:
            self._file.close()

    def __enter__(self) -> FlowWriter:
        return self

    def __exit__(self, *exc) -> None:
        self.close()
