"""The dashboard: summaries of the alerts and flows files, and the local web server."""

import http.client
import json
import threading
from pathlib import Path

import pytest

from nids import cicflows, dashboard, flows
from nids.alerts import Alert
from nids.cli import main
from nids.demo import write_demo_pcap


def alert(ts, rule="port_scan", severity="medium", src="10.0.0.9", dst="10.0.0.2"):
    return json.loads(Alert(ts=ts, rule=rule, severity=severity, message=f"{rule} at {ts}",
                            src_ip=src, dst_ip=dst).to_json())


def write_alerts(path, alerts, extra_lines=()):
    with open(path, "w", encoding="utf-8") as f:
        for a in alerts:
            f.write(json.dumps(a) + "\n")
        for line in extra_lines:
            f.write(line + "\n")


# --- summaries -----------------------------------------------------------------------------

def test_read_alerts_skips_bad_lines(tmp_path):
    path = tmp_path / "alerts.jsonl"
    write_alerts(path, [alert(100.0)],
                 ["not json", '{"rule": "x"}', '{"ts": "soon"}', '{"ts": true}', "[1, 2]", ""])
    alerts, bad = dashboard.read_alerts(path)
    assert len(alerts) == 1 and bad == 5


def test_summary_counts_order_and_latest():
    alerts = [alert(1000.0 + i, rule="ml_flow", severity="high") for i in range(3)]
    alerts += [alert(1010.0, rule="port_scan", src="10.0.0.7"),
               alert(1020.0, rule="custom_rule", severity="low", src=None)]
    s = dashboard.summarize_alerts(list(reversed(alerts)))  # file order does not matter
    assert s["total"] == 5
    assert s["by_severity"] == {"high": 3, "medium": 1, "low": 1}
    # Built-in rules in their fixed order first (each keeps its colour), then others.
    assert s["rules"] == ["port_scan", "ml_flow", "custom_rule"]
    assert s["by_rule"] == [{"name": "port_scan", "count": 1}, {"name": "ml_flow", "count": 3},
                            {"name": "custom_rule", "count": 1}]
    assert s["top_sources"][0] == {"name": "10.0.0.9", "count": 3}
    assert {"name": "(no address)", "count": 1} in s["top_sources"]
    assert [r["message"] for r in s["latest"]][:2] == ["custom_rule at 1020.0", "port_scan at 1010.0"]
    assert s["latest"][0]["time"] == alerts[-1]["time"][:19].replace("T", " ")
    assert s["time_range"].startswith(alerts[0]["time"][:19].replace("T", " ") + " to ")


def test_floods_from_many_addresses_are_named_so():
    flood = alert(10.0, rule="syn_flood", src=None)
    flood["details"] = {"distinct_sources": 200}
    single = alert(11.0, rule="syn_flood", src=None)
    single["details"] = {"distinct_sources": True}  # not a count: stays "(no address)"
    s = dashboard.summarize_alerts([flood, single, alert(12.0, src="10.0.0.5")])
    assert {"name": "(many addresses)", "count": 1} in s["top_sources"]
    assert {"name": "(no address)", "count": 1} in s["top_sources"]
    assert [r["src_ip"] for r in s["latest"]] == ["10.0.0.5", "", "(many addresses)"]


def test_latest_is_limited(monkeypatch):
    monkeypatch.setattr(dashboard, "LATEST_ALERTS", 3)
    s = dashboard.summarize_alerts([alert(float(i)) for i in range(10)])
    assert s["total"] == 10
    assert [r["message"] for r in s["latest"]] == ["port_scan at 9.0", "port_scan at 8.0",
                                                   "port_scan at 7.0"]


def test_empty_summary():
    s = dashboard.summarize_alerts([])
    assert s["total"] == 0 and s["rules"] == [] and s["timeline"]["buckets"] == []
    assert s["time_range"] is None


def test_time_range_text():
    t0 = 1_767_225_620.0  # a time well away from 1970 (local times close to it can fail on Windows)
    first = dashboard.local_datetime(t0).strftime(dashboard.TIME_FORMAT)
    assert dashboard.time_range(t0, t0) == first
    assert dashboard.time_range(t0, t0 + 30) == first + " to " + \
        dashboard.local_datetime(t0 + 30).strftime("%H:%M:%S")
    later = dashboard.time_range(t0, t0 + 3 * 86400)
    assert later.endswith(dashboard.local_datetime(t0 + 3 * 86400).strftime(dashboard.TIME_FORMAT))


@pytest.mark.parametrize("span, size", [(0, 1), (58, 1), (59, 5), (3000, 60), (5000, 300),
                                        (86400, 1800), (10 * 86400, 21600), (400 * 86400, 604800)])
def test_bucket_size(span, size):
    assert dashboard.bucket_seconds(span) == size


def test_bucket_text():
    assert [dashboard.bucket_text(s) for s in (1, 30, 60, 300, 3600, 10800, 86400, 604800)] == \
        ["1 s", "30 s", "1 min", "5 min", "1 h", "3 h", "1 day", "1 week"]


def test_timeline_fills_empty_intervals():
    # 0 s, 1 s and 9 s: 1-second intervals, 10 of them, the empty ones included.
    alerts = [alert(5000.0), alert(5001.2, rule="syn_flood"), alert(5001.9), alert(5009.5)]
    tl = dashboard.timeline(alerts, ["port_scan", "syn_flood"])
    assert tl["bucket_seconds"] == 1 and tl["bucket_text"] == "1 s"
    assert len(tl["buckets"]) == 10
    assert [b["total"] for b in tl["buckets"]] == [1, 2, 0, 0, 0, 0, 0, 0, 0, 1]
    assert tl["buckets"][1]["counts"] == {"port_scan": 1, "syn_flood": 1}
    assert sum(b["total"] for b in tl["buckets"]) == len(alerts)
    starts = [b["start"] for b in tl["buckets"]]
    assert all(b - a == 1 for a, b in zip(starts, starts[1:]))


def test_timeline_never_more_than_max_buckets():
    alerts = [alert(1_700_000_000.0 + i * 977.0) for i in range(200)]  # about 54 hours
    tl = dashboard.timeline(alerts, ["port_scan"])
    assert len(tl["buckets"]) <= dashboard.MAX_BUCKETS
    assert sum(b["total"] for b in tl["buckets"]) == 200


def test_flows_summary_basic_and_cic(tmp_path):
    basic = tmp_path / "flows.csv"
    rows = [{"proto": "tcp", "dst_port": 443}, {"proto": "tcp", "dst_port": 443},
            {"proto": "udp", "dst_port": 53}, {"proto": "icmp", "dst_port": ""}]
    write_csv(basic, flows.COLUMNS, rows)
    s = dashboard.summarize_flows(basic)
    assert s["format"] == "basic" and s["total"] == 4
    assert s["by_protocol"] == [{"name": "tcp", "count": 2}, {"name": "udp", "count": 1},
                                {"name": "icmp", "count": 1}]
    assert s["top_ports"] == [{"name": "tcp/443", "count": 2}, {"name": "udp/53", "count": 1}]

    cic = tmp_path / "flows_cic.csv"
    write_csv(cic, cicflows.COLUMNS, [{"Protocol": 6, "Dst Port": 22}, {"Protocol": 17, "Dst Port": 53},
                                      {"Protocol": 58, "Dst Port": 0}])
    s = dashboard.summarize_flows(cic)
    assert s["format"] == "cic" and s["total"] == 3
    assert [d["name"] for d in s["by_protocol"]] == ["tcp", "udp", "icmpv6"]
    assert s["top_ports"] == [{"name": "tcp/22", "count": 1}, {"name": "udp/53", "count": 1}]


def test_flows_summary_of_a_file_without_header_yet(tmp_path):
    empty = tmp_path / "flows.csv"
    empty.write_text("", encoding="utf-8")  # as a capture leaves it before its first write
    assert dashboard.summarize_flows(empty) == {"format": None, "total": 0, "by_protocol": [],
                                                "top_ports": []}
    data = dashboard.Dashboard(tmp_path / "a.jsonl", empty).data()
    assert data["flows"]["exists"] is True and data["flows"]["error"] is None


def test_flow_writer_rows_are_visible_before_close(tmp_path):
    """The dashboard reads the flows file while `live` is still writing it."""
    path = tmp_path / "flows.csv"

    class Row:
        def record(self):
            return {"proto": "udp", "dst_port": 53}

    writer = flows.FlowWriter(path)
    try:
        assert path.read_text(encoding="utf-8").startswith("start_time,")  # header flushed
        writer.write([Row(), Row()])
        assert dashboard.summarize_flows(path)["total"] == 2  # rows flushed, file still open
    finally:
        writer.close()


def test_flows_summary_rejects_other_csv(tmp_path):
    other = tmp_path / "other.csv"
    other.write_text("a,b\n1,2\n", encoding="utf-8")
    with pytest.raises(ValueError):
        dashboard.summarize_flows(other)


def write_csv(path, columns, rows):
    import csv
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def test_dashboard_data_missing_files_and_reload(tmp_path):
    path = tmp_path / "alerts.jsonl"
    d = dashboard.Dashboard(path, tmp_path / "flows.csv")
    data = d.data()
    assert data["alerts"]["exists"] is False and data["alerts"]["total"] == 0
    assert data["flows"]["exists"] is False
    first_version = data["version"]

    write_alerts(path, [alert(10.0)])
    data = d.data()
    assert data["alerts"]["exists"] is True and data["alerts"]["total"] == 1
    assert data["version"] != first_version

    with open(path, "a", encoding="utf-8") as f:  # the file grows, as during `live`
        f.write(json.dumps(alert(11.0)) + "\n")
    assert d.data()["alerts"]["total"] == 2


def test_dashboard_data_without_flows_and_bad_flows(tmp_path):
    assert dashboard.Dashboard(tmp_path / "a.jsonl").data()["flows"] is None
    bad = tmp_path / "bad.csv"
    bad.write_text("x\n1\n", encoding="utf-8")
    data = dashboard.Dashboard(tmp_path / "a.jsonl", bad).data()
    assert data["flows"]["exists"] is True and "not a flows file" in data["flows"]["error"]


def test_demo_capture_end_to_end(tmp_path, capsys):
    pcap = tmp_path / "demo.pcap"
    write_demo_pcap(str(pcap))
    alerts_path = tmp_path / "alerts.jsonl"
    flows_path = tmp_path / "flows.csv"
    assert main(["read", str(pcap), "--quiet", "--alerts", str(alerts_path),
                 "--flows", str(flows_path)]) == 0
    data = dashboard.Dashboard(alerts_path, flows_path).data()
    assert data["alerts"]["total"] == 4
    assert data["alerts"]["rules"] == ["port_scan", "syn_flood", "icmp_flood", "arp_spoof"]
    assert data["flows"]["format"] == "basic" and data["flows"]["total"] > 0
    json.dumps(data, allow_nan=False)  # what the server sends must be valid JSON


# --- the web server ------------------------------------------------------------------------

@pytest.fixture
def server(tmp_path):
    path = tmp_path / "alerts.jsonl"
    write_alerts(path, [alert(100.0), alert(101.0, rule="syn_flood", severity="high")])
    srv = dashboard.make_server(path, None, port=0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def request(srv, path, method="GET", host=None):
    port = srv.server_address[1]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.putrequest(method, path, skip_host=True)
    conn.putheader("Host", host or f"127.0.0.1:{port}")
    conn.endheaders()
    response = conn.getresponse()
    body = response.read()
    conn.close()
    return response, body


def test_server_listens_on_this_computer_only(server):
    assert server.server_address[0] == "127.0.0.1"


def test_server_page_and_static_files(server):
    response, body = request(server, "/")
    assert response.status == 200
    assert response.getheader("Content-Type").startswith("text/html")
    assert "script-src 'self'" in response.getheader("Content-Security-Policy")
    assert response.getheader("X-Content-Type-Options") == "nosniff"
    assert b"/app.js" in body and b"/app.css" in body
    for path, kind in (("/app.js", "text/javascript"), ("/app.css", "text/css")):
        response, body = request(server, path)
        assert response.status == 200 and response.getheader("Content-Type").startswith(kind)
        assert len(body) > 1000


def test_server_data(server):
    response, body = request(server, "/api/data?t=1")
    assert response.status == 200 and response.getheader("Content-Type").startswith("application/json")
    data = json.loads(body)
    assert data["alerts"]["total"] == 2 and data["alerts"]["by_severity"]["high"] == 1
    assert data["refresh_seconds"] == dashboard.REFRESH_SECONDS


def test_server_localhost_name_works(server):
    response, _ = request(server, "/", host=f"localhost:{server.server_address[1]}")
    assert response.status == 200


def test_server_refuses_other_host_names(server):
    # A web page that renames its own server to 127.0.0.1 (DNS rebinding) sends its own name.
    response, body = request(server, "/api/data", host="attacker.example:8050")
    assert response.status == 403 and b"alerts" not in body


def test_server_unknown_paths_and_methods(server):
    assert request(server, "/../nids/dashboard.py")[0].status == 404
    assert request(server, "/app.js/../../secret")[0].status == 404
    assert request(server, "/api/data", method="POST")[0].status == 501


def test_static_files_exist():
    for name, _ in dashboard.STATIC_FILES.values():
        assert (dashboard.STATIC_DIR / name).is_file()


def test_page_loads_nothing_from_the_internet():
    for name in ("index.html", "app.js", "app.css"):
        text = (dashboard.STATIC_DIR / name).read_text(encoding="utf-8")
        assert "https://" not in text
        assert "http://" not in text.replace("http://www.w3.org/2000/svg", "")


# --- command line --------------------------------------------------------------------------

def test_cli_port_must_be_valid():
    with pytest.raises(SystemExit):
        main(["dashboard", "--port", "70000"])
    with pytest.raises(SystemExit):
        main(["dashboard", "--port", "web"])


def test_cli_dashboard_reports_a_busy_port(tmp_path, capsys):
    srv = dashboard.make_server(tmp_path / "a.jsonl", None, port=0)
    try:
        port = srv.server_address[1]
        assert main(["dashboard", "--alerts", str(tmp_path / "a.jsonl"), "--port", str(port)]) == 2
        assert "Could not start the dashboard" in capsys.readouterr().out
    finally:
        srv.server_close()


def test_cli_dashboard_serves_until_ctrl_c(tmp_path, monkeypatch, capsys):
    def interrupted(self, poll_interval=0.5):
        raise KeyboardInterrupt

    monkeypatch.setattr(dashboard.ThreadingHTTPServer, "serve_forever", interrupted)
    assert main(["dashboard", "--alerts", str(tmp_path / "a.jsonl"), "--port", "0"]) == 0
    out = capsys.readouterr().out
    assert "Dashboard: http://127.0.0.1:" in out and "(not there yet)" in out
    assert Path(tmp_path / "a.jsonl").exists() is False  # the dashboard only reads
