"""Command-line interface — `python -m movesentry`.

Usage:
    python -m movesentry audit ./my-move-project --out report.md
    python -m movesentry audit ./my-move-project --out report.md --gate high
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from movesentry import __version__
from movesentry.auditor import Auditor, AuditorConfig
from movesentry.report import Severity
from movesentry.scanner import MoveScanner


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="movesentry",
        description="AI-powered Sui Move smart contract auditor",
    )
    p.add_argument("--version", action="version", version=f"movesentry {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("audit", help="Audit a Move project")
    a.add_argument("project", help="path to Move project root (containing Move.toml)")
    a.add_argument("--out", "-o", default="movesentry-report.md",
                   help="markdown report output path")
    a.add_argument("--json-out", default=None,
                   help="optional JSON report output path")
    a.add_argument("--include-tests", action="store_true",
                   help="also audit test modules")
    a.add_argument("--gate", choices=[s.value for s in Severity], default=None,
                   help="exit non-zero if any finding is at or above this severity")
    a.add_argument("--model", default=None, help="override the LLM model")
    a.add_argument("--base-url", default=None, help="override the API base URL")
    a.add_argument("--log-dir", default=None, help="dump LLM raw responses here")
    a.add_argument("-v", "--verbose", action="count", default=0)

    s = sub.add_parser("scan", help="Scan modules without calling the LLM (free)")
    s.add_argument("project")
    s.add_argument("--include-tests", action="store_true")
    s.add_argument("-v", "--verbose", action="count", default=0)
    return p


def _setup_logging(verbosity: int) -> None:
    level = logging.WARNING
    if verbosity == 1:
        level = logging.INFO
    elif verbosity >= 2:
        level = logging.DEBUG
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def _cmd_audit(args: argparse.Namespace) -> int:
    scanner = MoveScanner(args.project)
    scan = scanner.scan(include_tests=args.include_tests)
    if not scan.modules:
        print("No .move modules found under sources/. Nothing to audit.", file=sys.stderr)
        return 2
    print(f"Scanned {len(scan.modules)} module(s), {scan.total_lines} lines.")

    cfg = AuditorConfig.from_env()
    if args.model:
        cfg.model = args.model
    if args.base_url:
        cfg.base_url = args.base_url.rstrip("/")
    if args.log_dir:
        cfg.request_log_dir = Path(args.log_dir)

    auditor = Auditor(cfg)
    report = auditor.audit_project(scan)
    md_path = report.write_markdown(args.out)
    print(f"Wrote markdown report to {md_path}")
    if args.json_out:
        json_path = report.write_json(args.json_out)
        print(f"Wrote JSON report to {json_path}")

    counts = report.summary_counts()
    print("Summary:", " ".join(f"{k}={v}" for k, v in counts.items()))

    if args.gate:
        passes, reason = report.gate_status(fail_at=Severity(args.gate))
        if not passes:
            print(f"GATE FAIL: {reason}", file=sys.stderr)
            return 1
        print(f"GATE PASS: {reason}")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    scanner = MoveScanner(args.project)
    scan = scanner.scan(include_tests=args.include_tests)
    print(f"Project: {scan.package_name} v{scan.package_version}")
    print(f"Modules: {len(scan.modules)}")
    print(f"Total lines: {scan.total_lines}")
    print(f"Estimated tokens: ~{scan.total_tokens}")
    for m in scan.modules:
        print(f"  - {m.fqn}  ({m.line_count} lines, "
              f"{len(m.public_functions)} pub fn, "
              f"{len(m.entry_functions)} entry fn)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    _setup_logging(getattr(args, "verbose", 0))
    if args.cmd == "audit":
        return _cmd_audit(args)
    if args.cmd == "scan":
        return _cmd_scan(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
