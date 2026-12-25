"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from loghound import __version__
from loghound.analyzer import AnalysisError, analyze_paths
from loghound.config import ConfigError, default_rules_text, load_config
from loghound.models import Severity
from loghound.parsers import FORMATS
from loghound.reporting import render_html, render_json, render_terminal

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

SEVERITIES = [s.name.lower() for s in Severity]


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loghound",
        description="Sniff out brute-force logins, scans, attack payloads and error spikes in your logs.",
    )
    parser.add_argument("--version", action="version", version=f"loghound {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    analyze = sub.add_parser("analyze", help="analyze one or more log files", description="Analyze log files.")
    analyze.add_argument("paths", nargs="+", metavar="PATH", help="log files (.gz is fine); use - for stdin")
    analyze.add_argument(
        "-f", "--format", default="auto", choices=["auto", *FORMATS], help="log format (default: detect per file)"
    )
    analyze.add_argument("-c", "--config", metavar="FILE", help="TOML file overriding the default rules")
    analyze.add_argument("--json", metavar="FILE", help="write a JSON report (- for stdout)")
    analyze.add_argument("--html", metavar="FILE", help="write a self-contained HTML report")
    analyze.add_argument(
        "--min-severity",
        type=_severity,
        default=Severity.INFO,
        metavar="LEVEL",
        help=f"hide findings below LEVEL ({', '.join(SEVERITIES)})",
    )
    analyze.add_argument(
        "--fail-on",
        type=_severity,
        default=None,
        metavar="LEVEL",
        help="exit with status 1 when a finding at LEVEL or above exists (useful in CI or cron)",
    )
    analyze.add_argument("--year", type=int, help="year in which a log without years starts (default: the latest fit)")
    analyze.add_argument("-v", "--verbose", action="store_true", help="show evidence lines in the terminal output")
    analyze.add_argument("-q", "--quiet", action="store_true", help="no terminal summary")
    color = analyze.add_mutually_exclusive_group()
    color.add_argument("--color", dest="color", action="store_const", const=True, default=None, help="force color")
    color.add_argument("--no-color", dest="color", action="store_const", const=False, help="disable color")

    sub.add_parser("rules", help="print the default rules file (a starting point for --config)")
    return parser


def _write(path: str, content: str) -> None:
    if path == "-":
        sys.stdout.write(content)
        return
    target = Path(path)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    except OSError as exc:
        raise AnalysisError(f"cannot write {path}: {exc.strerror or exc}") from exc


def run_analyze(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    report = analyze_paths(args.paths, config, fmt=args.format, year=args.year).filtered(args.min_severity)

    if not args.quiet and args.json != "-":
        render_terminal(report, color=args.color, verbose=args.verbose)
    if args.json:
        _write(args.json, render_json(report))
    if args.html:
        _write(args.html, render_html(report))
        if not args.quiet and args.json != "-":
            print(f"HTML report written to {args.html}")

    highest = report.highest_severity()
    if args.fail_on is not None and highest is not None and highest >= args.fail_on:
        return EXIT_FINDINGS
    return EXIT_OK


def _safe_streams() -> None:
    """Never crash on a console that cannot encode a character found in a log line."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")


def main(argv: Sequence[str] | None = None) -> int:
    _safe_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return EXIT_ERROR
    if args.command == "rules":
        sys.stdout.write(default_rules_text())
        return EXIT_OK
    try:
        return run_analyze(args)
    except (AnalysisError, ConfigError) as exc:
        print(f"loghound: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:  # pragma: no cover - interactive only
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
