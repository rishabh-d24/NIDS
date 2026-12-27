"""Detector settings: defaults, plus optional overrides from a TOML file."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, fields, replace
from pathlib import Path


@dataclass(frozen=True)
class PortScanConfig:
    threshold: int = 25
    window_seconds: float = 10.0
    cooldown_seconds: float = 60.0


@dataclass(frozen=True)
class SynFloodConfig:
    threshold: int = 200
    window_seconds: float = 5.0
    cooldown_seconds: float = 60.0
    # Live capture: do not count connection attempts sent by this computer itself.
    ignore_own_traffic: bool = True


@dataclass(frozen=True)
class IcmpFloodConfig:
    threshold: int = 100
    window_seconds: float = 5.0
    cooldown_seconds: float = 60.0


@dataclass(frozen=True)
class ArpSpoofConfig:
    cooldown_seconds: float = 60.0


@dataclass(frozen=True)
class Config:
    port_scan: PortScanConfig = field(default_factory=PortScanConfig)
    syn_flood: SynFloodConfig = field(default_factory=SynFloodConfig)
    icmp_flood: IcmpFloodConfig = field(default_factory=IcmpFloodConfig)
    arp_spoof: ArpSpoofConfig = field(default_factory=ArpSpoofConfig)


class ConfigError(ValueError):
    pass


def load_config(path: str | Path | None) -> Config:
    """Read a TOML file (see config.example.toml). No path means the defaults."""
    config = Config()
    if path is None:
        return config
    with open(path, "rb") as f:
        data = tomllib.load(f)

    sections = {f.name: f for f in fields(Config)}
    for section, values in data.items():
        if section not in sections:
            raise ConfigError(f"unknown section [{section}] in {path}")
        if not isinstance(values, dict):
            raise ConfigError(f"[{section}] in {path} must be a table of settings")
        current = getattr(config, section)
        allowed = {f.name: f for f in fields(current)}
        for key, value in values.items():
            if key not in allowed:
                raise ConfigError(f"unknown setting '{key}' in [{section}] of {path}")
            if isinstance(allowed[key].default, bool):
                if not isinstance(value, bool):
                    raise ConfigError(f"[{section}] {key} must be true or false, got {value!r}")
                continue
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
                raise ConfigError(f"[{section}] {key} must be a positive number, got {value!r}")
            if key == "threshold" and not isinstance(value, int):
                raise ConfigError(f"[{section}] threshold must be a whole number, got {value!r}")
        config = replace(config, **{section: replace(current, **values)})
    return config
