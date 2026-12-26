import pytest

from nids.config import Config, ConfigError, load_config
from nids.engine import Engine
from nids.packet import SYN, PacketInfo


def write(tmp_path, text):
    path = tmp_path / "config.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_defaults_without_a_file():
    assert load_config(None) == Config()


def test_example_config_matches_the_defaults():
    assert load_config("config.example.toml") == Config()


def test_override_one_setting(tmp_path):
    config = load_config(write(tmp_path, "[port_scan]\nthreshold = 10\n"))
    assert config.port_scan.threshold == 10
    assert config.port_scan.window_seconds == Config().port_scan.window_seconds
    assert config.syn_flood == Config().syn_flood


@pytest.mark.parametrize("text", [
    "[no_such_rule]\nthreshold = 1\n",
    "[port_scan]\nthreshhold = 10\n",
    "[port_scan]\nthreshold = -1\n",
    "[port_scan]\nthreshold = 2.5\n",
    "[port_scan]\nwindow_seconds = true\n",
    "port_scan = 3\n",
])
def test_bad_config_is_refused(tmp_path, text):
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, text))


def test_engine_uses_config_and_counts():
    config = load_config(None)
    engine = Engine.from_config(config)
    alerts = []
    for i in range(30):
        p = PacketInfo(ts=i * 0.01, proto="tcp", src_ip="10.0.0.66", dst_ip="10.0.0.10",
                       src_port=61000, dst_port=1 + i, tcp_flags=SYN, ip_version=4)
        alerts += engine.process(p)
    assert [a.rule for a in alerts] == ["port_scan"]
    assert engine.packets_by_proto["tcp"] == 30
    assert "Alerts: 1 (port_scan 1)" in engine.summary()


def test_engine_prunes_state_over_long_runs():
    engine = Engine.from_config(Config())
    # One connection attempt per second to a new port for 10 minutes.
    for i in range(600):
        engine.process(PacketInfo(ts=float(i), proto="tcp", src_ip="10.0.0.10",
                                  dst_ip="192.0.2.1", src_port=40000, dst_port=1000 + i,
                                  tcp_flags=SYN, ip_version=4))
    port_scan = engine.detectors[0]
    # Only the last window's worth of ports is kept, not all 600.
    assert port_scan._ports.count(("10.0.0.10", "192.0.2.1")) <= 11
    syn_flood = engine.detectors[1]
    assert len(syn_flood._syns) <= 40  # keys older than the window were pruned
