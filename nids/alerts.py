"""Alerts: what a detector reports, and where it goes."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TextIO


def local_datetime(ts: float) -> datetime:
    """Unix time in the computer's time zone (UTC if that fails).

    On Windows, converting times close to 1970 to local time can raise OSError.
    """
    utc = datetime.fromtimestamp(ts, tz=timezone.utc)
    try:
        return utc.astimezone()
    except (OSError, OverflowError, ValueError):
        return utc


def time_text(ts: float, timespec: str = "seconds") -> str:
    """Unix time as ISO 8601 in the computer's time zone (UTC if that fails)."""
    return local_datetime(ts).isoformat(timespec=timespec)


@dataclass(frozen=True)
class Alert:
    ts: float  # time of the packet that triggered the alert (Unix time)
    rule: str  # e.g. "port_scan"
    severity: str  # "low", "medium" or "high"
    message: str  # one line for a person to read
    src_ip: str | None = None
    dst_ip: str | None = None
    details: dict = field(default_factory=dict)

    @property
    def time_text(self) -> str:
        return time_text(self.ts)

    def to_json(self) -> str:
        record = {"time": self.time_text, **asdict(self)}
        return json.dumps(record, sort_keys=False)


class AlertSink:
    """Prints each alert and appends it to a JSON-lines file (one alert per line)."""

    def __init__(self, path: str | Path | None, console: TextIO | None = None):
        self.path = Path(path) if path else None
        self.console = console
        self._file = None
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._file = self.path.open("a", encoding="utf-8")

    def emit(self, alert: Alert) -> None:
        if self.console is not None:
            print(f"[{alert.time_text}] {alert.severity.upper():6} {alert.rule}: {alert.message}",
                  file=self.console, flush=True)
        if self._file is not None:
            self._file.write(alert.to_json() + "\n")
            self._file.flush()

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None

    def __enter__(self) -> AlertSink:
        return self

    def __exit__(self, *exc) -> None:
        self.close()
