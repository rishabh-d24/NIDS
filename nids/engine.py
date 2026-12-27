"""Runs every detector on each packet."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from nids.alerts import Alert
from nids.config import Config
from nids.packet import PacketInfo
from nids.rules import (
    ArpSpoofDetector,
    Detector,
    IcmpFloodDetector,
    PortScanDetector,
    SynFloodDetector,
)

PRUNE_EVERY_SECONDS = 30.0


def build_detectors(config: Config, own_addresses: Iterable[str] = ()) -> list[Detector]:
    """`own_addresses`: this computer's IP addresses (live capture only; see SynFloodDetector)."""
    syn = config.syn_flood
    return [
        PortScanDetector(**vars(config.port_scan)),
        SynFloodDetector(threshold=syn.threshold, window_seconds=syn.window_seconds,
                         cooldown_seconds=syn.cooldown_seconds,
                         ignore_sources=own_addresses if syn.ignore_own_traffic else ()),
        IcmpFloodDetector(**vars(config.icmp_flood)),
        ArpSpoofDetector(**vars(config.arp_spoof)),
    ]


class Engine:
    def __init__(self, detectors: list[Detector]):
        self.detectors = detectors
        self.packets_by_proto: Counter[str] = Counter()
        self.alerts_by_rule: Counter[str] = Counter()
        self._last_prune: float | None = None

    @classmethod
    def from_config(cls, config: Config, own_addresses: Iterable[str] = ()) -> Engine:
        return cls(build_detectors(config, own_addresses))

    def process(self, p: PacketInfo) -> list[Alert]:
        self.packets_by_proto[p.proto] += 1
        alerts: list[Alert] = []
        for detector in self.detectors:
            alerts.extend(detector.process(p))
        for alert in alerts:
            self.alerts_by_rule[alert.rule] += 1

        if self._last_prune is None:
            self._last_prune = p.ts
        elif p.ts - self._last_prune >= PRUNE_EVERY_SECONDS:
            for detector in self.detectors:
                detector.prune(p.ts)
            self._last_prune = p.ts
        return alerts

    def summary(self) -> str:
        total = sum(self.packets_by_proto.values())
        protos = ", ".join(f"{k} {v}" for k, v in sorted(self.packets_by_proto.items()))
        lines = [f"Packets analysed: {total}" + (f" ({protos})" if protos else "")]
        if self.alerts_by_rule:
            rules = ", ".join(f"{k} {v}" for k, v in sorted(self.alerts_by_rule.items()))
            lines.append(f"Alerts: {sum(self.alerts_by_rule.values())} ({rules})")
        else:
            lines.append("Alerts: 0")
        for detector in self.detectors:
            lines.extend(detector.notes())
        return "\n".join(lines)
