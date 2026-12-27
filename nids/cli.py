"""Command line: python -m nids interfaces | demo | live | read FILE | train | dashboard"""

from __future__ import annotations

import argparse
import sys
from contextlib import ExitStack

from nids import __version__
from nids.alerts import AlertSink
from nids.config import ConfigError, load_config
from nids.engine import Engine
from nids.flows import FlowTable, FlowWriter

NPCAP_HELP = (
    "Live capture did not start. On Windows you need:\n"
    "  1. Npcap installed (https://npcap.com; the Wireshark installer includes it)\n"
    "  2. this terminal opened as Administrator, if Npcap was installed with\n"
    "     'Restrict Npcap driver's access to Administrators only'\n"
    "  3. a valid interface name (see: python -m nids interfaces)"
)


def _threshold(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not 0 < value <= 1:
        raise argparse.ArgumentTypeError("must be above 0 and at most 1")
    return value


def _positive_seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if value <= 0:
        raise argparse.ArgumentTypeError("must be more than 0")
    return value


def _port(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a whole number: {text!r}") from None
    if not 0 <= value <= 65535:
        raise argparse.ArgumentTypeError("must be from 0 to 65535 (0: any free port)")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m nids",
        description="A small network intrusion detection system for your own laptop.",
    )
    parser.add_argument("--version", action="version", version=f"nids {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("interfaces", help="list the network interfaces you can capture on")

    demo = sub.add_parser("demo", help="write a synthetic capture file with example attacks "
                                       "(nothing is sent on the network)")
    demo.add_argument("--out", default="demo.pcap", help="file to write (default: demo.pcap)")
    demo.add_argument("--full", action="store_true",
                      help="a longer, busier capture for the dashboard: 10 minutes of normal "
                           "traffic and 16 attacks from several addresses (default: 1 minute, "
                           "one attack of each kind)")

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--config", help="TOML file with thresholds (see config.example.toml)")
        p.add_argument("--alerts", default="alerts.jsonl",
                       help="file to append alerts to, one JSON object per line "
                            "(default: alerts.jsonl)")
        p.add_argument("--no-alerts", dest="alerts", action="store_const", const="",
                       help="do not write an alerts file")
        p.add_argument("--quiet", action="store_true", help="do not print alerts as they happen")
        p.add_argument("--flows", metavar="FILE",
                       help="also write one CSV row per flow (connection) with its features; "
                            "appends if FILE exists")
        p.add_argument("--flow-format", choices=["basic", "cic"], default="basic",
                       help="'basic': this project's 30 features; 'cic': the CIC-IDS2017 "
                            "features and column names, for the machine-learning model "
                            "(default: basic)")
        p.add_argument("--ml", action="store_true",
                       help="also score every flow with the trained model and raise ml_flow "
                            "alerts (train it first: python -m nids train)")
        p.add_argument("--model", metavar="FILE",
                       help="model file to use with --ml (default: "
                            "models/cicids2017_hgb_time.joblib); implies --ml. Only load "
                            "files you made yourself")
        p.add_argument("--ml-threshold", type=_threshold, metavar="P",
                       help="flag a flow when the model's attack probability is at least P "
                            "(0 < P <= 1; default 0.9); implies --ml")

    live = sub.add_parser("live", help="watch live traffic (needs Npcap)")
    live.add_argument("--iface", help="interface, e.g. 'Wi-Fi' or 'Ethernet', or a name from "
                                      "'python -m nids interfaces' (default: Scapy's choice)")
    live.add_argument("--filter", dest="bpf_filter",
                      help="capture filter in BPF syntax, e.g. 'tcp or arp'")
    live.add_argument("--count", type=int, default=0,
                      help="stop after this many packets (default: run until Ctrl+C)")
    live.add_argument("--duration", type=_positive_seconds, metavar="SECONDS",
                      help="stop after this many seconds (default: run until Ctrl+C)")
    add_common(live)

    read = sub.add_parser("read", help="analyse a saved .pcap or .pcapng file")
    read.add_argument("file", help="path to the capture file")
    add_common(read)

    sub.add_parser("train", add_help=False,
                   help="train the flow classifier on CIC-IDS2017 (see 'train --help')")

    dash = sub.add_parser("dashboard", help="show the alerts (and flows) in your web browser; "
                                            "only this computer can open it")
    dash.add_argument("--alerts", default="alerts.jsonl",
                      help="alerts file to show (default: alerts.jsonl)")
    dash.add_argument("--flows", metavar="FILE", help="also show a flows file (--flows output)")
    dash.add_argument("--port", type=_port, default=8050,
                      help="port on 127.0.0.1 (default: 8050)")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ["train"]:
        from nids.train import main as train_main  # needs pandas and scikit-learn
        return train_main(argv[1:])
    args = build_parser().parse_args(argv)

    if args.command == "interfaces":
        from nids.capture import list_interfaces
        print(list_interfaces())
        return 0

    if args.command == "dashboard":
        from nids.dashboard import serve
        return serve(args.alerts, args.flows, args.port)

    if args.command == "demo":
        from nids.demo import write_demo_pcap, write_full_demo_pcap
        count = (write_full_demo_pcap if args.full else write_demo_pcap)(args.out)
        kind = "10 minutes, 16 attacks" if args.full else "1 minute, 4 attacks"
        print(f"Wrote {count} synthetic packets ({kind}) to {args.out}")
        print(f"Now try: python -m nids read {args.out}")
        return 0

    try:
        config = load_config(args.config)
    except (OSError, ConfigError) as e:
        print(f"Config error: {e}", file=sys.stderr)
        return 2

    live = args.command == "live"
    own = frozenset()
    if live and config.syn_flood.ignore_own_traffic:
        # Only live capture knows which addresses are "this computer"; a file may come
        # from anywhere, so `read` counts every connection attempt.
        from nids.capture import own_addresses
        try:
            own = own_addresses()
        except Exception:  # Scapy may be unable to list interfaces (for example without Npcap)
            own = frozenset()
        if own:
            print(f"SYN flood rule: connection attempts sent by this computer are not counted "
                  f"(addresses found: {len(own)}).", flush=True)
        else:
            print("Warning: could not read this computer's addresses, so the SYN flood rule "
                  "also counts its own connection attempts.", file=sys.stderr)

    engine = Engine.from_config(config, own_addresses=own)
    console = None if args.quiet else sys.stdout
    # Live: end flows that reached the 120 s timeout without waiting for their next packet.
    sweep = 5.0 if live else None
    flow_table = None
    flow_columns = None
    if args.flows and args.flow_format == "cic":
        from nids import cicflows
        flow_table = cicflows.CicFlowTable(sweep_every_s=sweep)
        flow_columns = cicflows.COLUMNS
    elif args.flows:
        flow_table = FlowTable()

    ml = None
    ml_table = None  # the CIC flow table whose flows go to the model
    if args.ml or args.model or args.ml_threshold:
        from nids import cicflows, ml as ml_module
        try:
            bundle = ml_module.load_model(args.model or ml_module.DEFAULT_MODEL)
        except ml_module.ModelError as e:
            print(f"Model error: {e}", file=sys.stderr)
            return 2
        for warning in bundle["warnings"]:
            print(f"Warning: {warning}", file=sys.stderr)
        ml = ml_module.MlDetector(bundle, threshold=args.ml_threshold or ml_module.DEFAULT_THRESHOLD,
                                  batch_size=1 if live else ml_module.READ_BATCH)
        ml_table = flow_table if args.flow_format == "cic" and flow_table is not None \
            else cicflows.CicFlowTable(sweep_every_s=sweep)

    # Each flow table once (with --flows --flow-format cic, the model reads the same table).
    tables = [t for t in (flow_table, ml_table) if t is not None]
    if ml_table is not None and ml_table is flow_table:
        tables = [flow_table]

    with ExitStack() as stack:
        sink = stack.enter_context(AlertSink(args.alerts or None, console=console))
        flow_writer = None
        if args.flows:
            try:
                flow_writer = stack.enter_context(FlowWriter(args.flows, columns=flow_columns))
            except (OSError, ValueError) as e:
                print(f"Flows file error: {e}", file=sys.stderr)
                return 2

        def finished_flows(flows, table) -> None:
            if table is flow_table:
                flow_writer.write(flows)
            if table is ml_table:
                for alert in ml.add(flows):
                    sink.emit(alert)

        def handle(info) -> None:
            for alert in engine.process(info):
                sink.emit(alert)
            for table in tables:
                finished_flows(table.process(info), table)

        if args.command == "read":
            from scapy.error import Scapy_Exception

            from nids.capture import read_pcap
            try:
                for info in read_pcap(args.file):
                    handle(info)
            except (OSError, Scapy_Exception) as e:
                print(f"Could not read {args.file}: {e}", file=sys.stderr)
                return 2

        elif args.command == "live":
            from nids.capture import sniff_live
            print("Watching traffic. Press Ctrl+C to stop.", flush=True)
            try:
                sniff_live(handle, iface=args.iface, bpf_filter=args.bpf_filter, count=args.count,
                           duration=args.duration)
            except KeyboardInterrupt:
                pass
            except Exception as e:  # Scapy raises several types when capture is impossible
                print(f"{NPCAP_HELP}\n\nError from Scapy: {e}", file=sys.stderr)
                return 2

        for table in tables:
            finished_flows(table.flush_all(), table)
        if ml is not None:
            for alert in ml.flush():
                sink.emit(alert)

    print(engine.summary())
    if ml is not None:
        print(ml.summary())
    if args.alerts:
        print(f"Alerts file: {args.alerts}")
    if flow_writer is not None:
        print(f"Flows written: {flow_writer.count} to {args.flows}")
        skipped = getattr(flow_table, "skipped_single", 0)
        if skipped:
            print(f"One-packet flows not written (as in CIC-IDS2017): {skipped}")
    return 0
