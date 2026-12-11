"""CLI: run the honeypot, or analyse its log."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import modbus
from .analyze import analyze, read_interactions
from .report import markdown


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="ics-honeynet",
                                description="Low-interaction Modbus honeypot + analysis.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the Modbus honeypot")
    s.add_argument("--host", default="0.0.0.0")
    s.add_argument("--port", type=int, default=5020)
    s.add_argument("--log", type=Path, default=Path("interactions.jsonl"))

    an = sub.add_parser("analyze", help="analyse a captured interaction log")
    an.add_argument("--log", type=Path, required=True)
    an.add_argument("--report-out", type=Path)

    args = p.parse_args(argv)

    if args.cmd == "serve":
        try:
            modbus.serve(args.host, args.port, args.log)
        except KeyboardInterrupt:
            print("\nstopping")
        return 0

    if args.cmd == "analyze":
        interactions = read_interactions(args.log)
        result = analyze(interactions)
        report = markdown(result)
        if args.report_out:
            args.report_out.write_text(report, encoding="utf-8")
            print(f"report -> {args.report_out}", file=sys.stderr)
        else:
            print(report)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
