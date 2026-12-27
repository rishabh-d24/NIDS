"""A local web dashboard: the alerts file (and optionally a flows file) as charts and a table.

    python -m nids dashboard --alerts alerts.jsonl --flows flows.csv

The server listens on 127.0.0.1 only, so nothing outside this computer can
open it, and it answers only requests addressed to 127.0.0.1 or localhost.
It reads the files again whenever they change, so it can run next to `live`.
It needs no extra packages: the page (nids/dashboard_static) draws its own
charts and loads nothing from the internet.
"""

from __future__ import annotations

import csv
import json
import math
import sys
import threading
from collections import Counter
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from nids.alerts import local_datetime

HOST = "127.0.0.1"
DEFAULT_PORT = 8050
REFRESH_SECONDS = 5
LATEST_ALERTS = 500  # rows sent to the alerts table, newest first
TOP_N = 10
MAX_BUCKETS = 60  # time intervals on the "alerts over time" chart
BUCKET_SECONDS = (1, 5, 10, 30, 60, 300, 600, 1800, 3600, 3 * 3600, 6 * 3600, 86400, 7 * 86400)
RULE_ORDER = ("port_scan", "syn_flood", "icmp_flood", "arp_spoof", "ml_flow")
SEVERITIES = ("high", "medium", "low")
CIC_PROTOCOLS = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6", "0": "other"}

STATIC_DIR = Path(__file__).with_name("dashboard_static")
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
}
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
}


# --- reading the files -------------------------------------------------------------------

def read_alerts(path: str | Path) -> tuple[list[dict], int]:
    """Alerts from a JSON-lines file, and the number of lines that could not be read."""
    alerts: list[dict] = []
    bad = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                bad += 1
                continue
            ts = alert.get("ts") if isinstance(alert, dict) else None
            if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts):
                bad += 1
                continue
            alerts.append(alert)
    return alerts, bad


def _text(value) -> str:
    return "" if value is None else str(value)


def rule_order(rules) -> list[str]:
    """The built-in rules in a fixed order (so each keeps its colour), then any others."""
    present = set(rules)
    return [r for r in RULE_ORDER if r in present] + sorted(present - set(RULE_ORDER))


def bucket_seconds(span: float) -> int:
    """The smallest interval that shows `span` seconds in at most MAX_BUCKETS columns."""
    for size in BUCKET_SECONDS:
        if math.floor(span / size) + 2 <= MAX_BUCKETS:
            return size
    return BUCKET_SECONDS[-1]


def bucket_text(size: int) -> str:
    for unit, name in ((7 * 86400, "week"), (86400, "day"), (3600, "h"), (60, "min")):
        if size >= unit and size % unit == 0:
            n = size // unit
            if name in ("week", "day"):
                return f"{n} {name}" + ("s" if n > 1 else "")
            return f"{n} {name}"
    return f"{size} s"


def timeline(alerts: list[dict], rules: list[str]) -> dict:
    """Alert counts per rule in equal time intervals, empty intervals included.

    `alerts` must be sorted by time. Intervals of an hour or more start on the
    hour in local time (also in time zones with a half-hour offset).
    """
    if not alerts:
        return {"bucket_seconds": None, "bucket_text": "", "buckets": []}
    first, last = alerts[0]["ts"], alerts[-1]["ts"]
    size = bucket_seconds(last - first)
    offset = local_datetime(first).utcoffset()
    offset_s = offset.total_seconds() if offset else 0.0

    def index(ts: float) -> int:
        return math.floor((ts + offset_s) / size)

    i0 = index(first)
    counts = [Counter() for _ in range(index(last) - i0 + 1)]
    for alert in alerts:
        counts[index(alert["ts"]) - i0][_text(alert.get("rule")) or "unknown"] += 1

    short = "%H:%M:%S" if size < 60 else ("%H:%M" if size < 86400 else "%Y-%m-%d")
    buckets = []
    for k, c in enumerate(counts):
        start = (i0 + k) * size - offset_s
        dt = local_datetime(start)
        buckets.append({
            "start": start,
            "label": dt.strftime(short),
            "title": dt.strftime(TIME_FORMAT) + f" (+{bucket_text(size)})",
            "counts": {r: c.get(r, 0) for r in rules},
            "total": sum(c.values()),
        })
    return {"bucket_seconds": size, "bucket_text": bucket_text(size), "buckets": buckets}


TIME_FORMAT = "%Y-%m-%d %H:%M:%S"  # local time, as the alerts file's "time" field


def time_range(first_ts: float, last_ts: float) -> str:
    """'2026-01-01 05:30:20 to 05:30:50' (the date again only if it changes)."""
    first, last = local_datetime(first_ts), local_datetime(last_ts)
    if first.strftime(TIME_FORMAT) == last.strftime(TIME_FORMAT):
        return first.strftime(TIME_FORMAT)
    end = last.strftime("%H:%M:%S" if first.date() == last.date() else TIME_FORMAT)
    return f"{first.strftime(TIME_FORMAT)} to {end}"


MANY_SOURCES = "(many addresses)"
NO_SOURCE = "(no address)"


def _from_many(alert: dict) -> bool:
    """A flood from several addresses: the rules then leave src_ip empty and count them."""
    details = alert.get("details")
    n = details.get("distinct_sources") if isinstance(details, dict) else None
    return isinstance(n, int) and not isinstance(n, bool) and n > 1


def source_name(alert: dict) -> str:
    return _text(alert.get("src_ip")) or (MANY_SOURCES if _from_many(alert) else NO_SOURCE)


def alert_row(alert: dict) -> dict:
    return {
        "time": local_datetime(alert["ts"]).strftime(TIME_FORMAT),
        "rule": _text(alert.get("rule")) or "unknown",
        "severity": _text(alert.get("severity")).lower(),
        "message": _text(alert.get("message")),
        "src_ip": _text(alert.get("src_ip")) or (MANY_SOURCES if _from_many(alert) else ""),
        "dst_ip": _text(alert.get("dst_ip")),
    }


def summarize_alerts(alerts: list[dict]) -> dict:
    """Everything the page shows about the alerts."""
    alerts = sorted(alerts, key=lambda a: a["ts"])
    by_rule = Counter(_text(a.get("rule")) or "unknown" for a in alerts)
    severity = Counter(_text(a.get("severity")).lower() for a in alerts)
    sources = Counter(source_name(a) for a in alerts)
    rules = rule_order(by_rule)
    return {
        "total": len(alerts),
        "by_severity": {s: severity.get(s, 0) for s in SEVERITIES},
        "rules": rules,
        "by_rule": [{"name": r, "count": by_rule[r]} for r in rules],
        "top_sources": [{"name": n, "count": c} for n, c in sources.most_common(TOP_N)],
        "timeline": timeline(alerts, rules),
        "latest": [alert_row(a) for a in reversed(alerts[-LATEST_ALERTS:])],
        "time_range": time_range(alerts[0]["ts"], alerts[-1]["ts"]) if alerts else None,
    }


def summarize_flows(path: str | Path) -> dict:
    """Counts from a flows CSV written by --flows (basic or cic format)."""
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        header = reader.fieldnames or []
        if not header:  # just created by --flows, no header yet
            return {"format": None, "total": 0, "by_protocol": [], "top_ports": []}
        if "proto" in header and "dst_port" in header:
            fmt, proto_col, port_col = "basic", "proto", "dst_port"
        elif "Protocol" in header and "Dst Port" in header:
            fmt, proto_col, port_col = "cic", "Protocol", "Dst Port"
        else:
            raise ValueError("not a flows file from this project (no protocol and port columns)")
        count = 0
        protocols: Counter = Counter()
        ports: Counter = Counter()
        for row in reader:
            count += 1
            proto = _text(row.get(proto_col)).strip()
            if fmt == "cic":
                proto = CIC_PROTOCOLS.get(proto, proto)
            proto = proto or "?"
            protocols[proto] += 1
            port = _text(row.get(port_col)).strip()
            if proto in ("tcp", "udp") and port:
                ports[f"{proto}/{port}"] += 1
    return {
        "format": fmt,
        "total": count,
        "by_protocol": [{"name": n, "count": c} for n, c in protocols.most_common()],
        "top_ports": [{"name": n, "count": c} for n, c in ports.most_common(TOP_N)],
    }


class _Cached:
    """Runs `loader(path)` again only when the file's size or modification time changes."""

    def __init__(self, loader: Callable):
        self.loader = loader
        self.key = None
        self.value = None

    def get(self, path: Path):
        stat = path.stat()  # FileNotFoundError if missing
        key = (stat.st_mtime_ns, stat.st_size)
        if key != self.key:
            self.value = self.loader(path)
            self.key = key
        return key, self.value


class Dashboard:
    """The data behind the page, read from the files on each request (cached)."""

    def __init__(self, alerts_path: str | Path, flows_path: str | Path | None = None):
        self.alerts_path = Path(alerts_path)
        self.flows_path = Path(flows_path) if flows_path else None
        self._alerts = _Cached(lambda p: self._alerts_summary(p))
        self._flows = _Cached(summarize_flows)
        self._lock = threading.Lock()

    @staticmethod
    def _alerts_summary(path: Path) -> dict:
        alerts, bad = read_alerts(path)
        return {**summarize_alerts(alerts), "bad_lines": bad}

    def data(self) -> dict:
        with self._lock:
            alerts = {"file": str(self.alerts_path), "exists": False, "error": None,
                      "bad_lines": 0, **summarize_alerts([])}
            version = []
            try:
                key, summary = self._alerts.get(self.alerts_path)
                alerts.update(summary, exists=True)
                version.append(key)
            except FileNotFoundError:
                version.append(None)
            except (OSError, ValueError) as e:
                alerts.update(exists=True, error=str(e))
                version.append("error")

            flows = None
            if self.flows_path is not None:
                flows = {"file": str(self.flows_path), "exists": False, "error": None,
                         "format": None, "total": 0, "by_protocol": [], "top_ports": []}
                try:
                    key, summary = self._flows.get(self.flows_path)
                    flows.update(summary, exists=True)
                    version.append(key)
                except FileNotFoundError:
                    version.append(None)
                except (OSError, ValueError, csv.Error) as e:
                    flows.update(exists=True, error=str(e))
                    version.append("error")

            return {"refresh_seconds": REFRESH_SECONDS, "version": json.dumps(version),
                    "alerts": alerts, "flows": flows}


# --- the web server ------------------------------------------------------------------------

def _make_handler(dashboard: Dashboard) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "nids-dashboard"
        sys_version = ""

        def log_message(self, format, *args) -> None:  # noqa: A002 (name from the base class)
            pass  # no line per request on the console

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for name, value in SECURITY_HEADERS.items():
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self) -> None:
            # Answer only requests addressed to this computer by name (protects
            # against DNS rebinding: a web page that renames its server to 127.0.0.1).
            host = (self.headers.get("Host") or "").strip().lower()
            if host not in self.server.allowed_hosts:
                self._send(403, b"Forbidden: open the address the dashboard printed.\n",
                           "text/plain; charset=utf-8")
                return
            path = self.path.split("?", 1)[0]
            if path == "/api/data":
                body = json.dumps(dashboard.data()).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif path in STATIC_FILES:
                name, content_type = STATIC_FILES[path]
                self._send(200, (STATIC_DIR / name).read_bytes(), content_type)
            else:
                self._send(404, b"Not found\n", "text/plain; charset=utf-8")

        do_HEAD = do_GET

    return Handler


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows, SO_REUSEADDR would let this server bind to a port another program is
    # already listening on (and take some of its connections); elsewhere it is harmless.
    allow_reuse_address = sys.platform != "win32"


def make_server(alerts_path: str | Path, flows_path: str | Path | None = None,
                port: int = DEFAULT_PORT) -> ThreadingHTTPServer:
    """A dashboard server on 127.0.0.1 (port 0: any free port). Call serve_forever()."""
    server = _Server((HOST, port), _make_handler(Dashboard(alerts_path, flows_path)))
    actual = server.server_address[1]
    server.allowed_hosts = {f"127.0.0.1:{actual}", f"localhost:{actual}"}
    return server


def serve(alerts_path: str | Path, flows_path: str | Path | None = None,
          port: int = DEFAULT_PORT) -> int:
    try:
        server = make_server(alerts_path, flows_path, port)
    except OSError as e:
        print(f"Could not start the dashboard on port {port}: {e}\n"
              f"Is it already running? Or try another port, e.g. --port {port + 1}")
        return 2
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"Dashboard: {url}  (only this computer can open it; Ctrl+C to stop)")
    print(f"Alerts file: {alerts_path}" + ("" if Path(alerts_path).exists() else " (not there yet)"))
    if flows_path:
        print(f"Flows file: {flows_path}" + ("" if Path(flows_path).exists() else " (not there yet)"))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
