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
    "[syn_flood]\nignore_own_traffic = 1\n",
    "[syn_flood]\nignore_own_traffic = \"no\"\n",
    "[port_scan]\nignore_own_traffic = false\n",
])
def test_bad_config_is_refused(tmp_path, text):
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, text))


def test_syn_flood_own_traffic_setting(tmp_path):
    assert Config().syn_flood.ignore_own_traffic is True
    config = load_config(write(tmp_path, "[syn_flood]\nignore_own_traffic = false\n"))
    assert config.syn_flood.ignore_own_traffic is False
    assert config.syn_flood.threshold == Config().syn_flood.threshold


def own_syns(n=250):
    """This computer (10.0.0.10) trying to reach its router's DNS port again and again."""
    return [PacketInfo(ts=i * 0.01, proto="tcp", src_ip="10.0.0.10", dst_ip="10.0.0.1",
                       src_port=50000 + i, dst_port=53, tcp_flags=SYN, ip_version=4)
            for i in range(n)]


def rules_fired(engine, packets):
    return [a.rule for p in packets for a in engine.process(p)]


def test_engine_skips_own_connection_attempts_only_when_asked(tmp_path):
    engine = Engine.from_config(Config(), own_addresses={"10.0.0.10"})
    assert rules_fired(engine, own_syns()) == []
    assert ("SYN flood rule: 250 connection attempts sent by this computer were not counted"
            in engine.summary())

    counting = load_config(write(tmp_path, "[syn_flood]\nignore_own_traffic = false\n"))
    engine = Engine.from_config(counting, own_addresses={"10.0.0.10"})
    assert rules_fired(engine, own_syns()) == ["syn_flood"]
    assert "not counted" not in engine.summary()

    # Without addresses (as in `read`), every connection attempt counts.
    assert rules_fired(Engine.from_config(Config()), own_syns()) == ["syn_flood"]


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
