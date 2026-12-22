"""Human-readable terminal summary."""

from __future__ import annotations

import os
import shutil
import sys
import textwrap
from typing import TextIO

from loghound.analyzer import Report
from loghound.models import Severity

_COLORS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[1;33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[37m",
}
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RESET = "\033[0m"


def use_color(stream: TextIO, requested: bool | None = None) -> bool:
    """Color when asked, otherwise only on a TTY and when NO_COLOR is unset."""
    if requested is not None:
        return requested
    if os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


class _Style:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def __call__(self, text: str, code: str) -> str:
        return f"{code}{text}{_RESET}" if self.enabled else text

    def severity(self, severity: Severity) -> str:
        label = f" {severity.name:<8} "
        return self(label, _COLORS[severity]) if self.enabled else f"[{severity.name}]".ljust(11)


def _fmt_time(value: object) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else "-"  # type: ignore[attr-defined]


def render_terminal(
    report: Report, stream: TextIO | None = None, color: bool | None = None, verbose: bool = False
) -> None:
    out = stream or sys.stdout
    style = _Style(use_color(out, color))
    width = max(60, min(shutil.get_terminal_size((100, 24)).columns, 120))
    write = out.write

    write(style("loghound report", _BOLD) + "\n")
    write(style("=" * 15, _DIM) + "\n")
    for f in report.files:
        extra = f", {f.malformed} unparsed" if f.malformed else ""
        write(f"  {f.path}  ({f.format}, {f.lines} lines, {f.events} events{extra})\n")
    if report.start and report.end:
        write(f"  Time range: {_fmt_time(report.start)} -> {_fmt_time(report.end)} UTC\n")

    counts = report.severity_counts()
    summary = "  ".join(f"{name}: {n}" for name, n in counts.items() if n)
    write(f"\n{style('Findings', _BOLD)}: {len(report.findings)}" + (f"   ({summary})" if summary else "") + "\n\n")

    if not report.findings:
        write("  Nothing suspicious found with the current rules.\n")
    indent = " " * 13
    for finding in report.findings:
        write(f"{style.severity(finding.severity)}  {style(finding.title, _BOLD)}\n")
        for line in textwrap.wrap(finding.description, width=width - len(indent)):
            write(f"{indent}{line}\n")
        when = f"{_fmt_time(finding.first_seen)} -> {_fmt_time(finding.last_seen)}"
        write(style(f"{indent}rule={finding.rule}  events={finding.count}  {when}", _DIM) + "\n")
        if verbose:
            for item in finding.evidence:
                write(style(f"{indent}  {item.location}: ", _DIM) + item.line[: width - 20] + "\n")
        write("\n")

    if report.top_ips:
        write(style("Most active IPs", _BOLD) + "\n")
        for ip, n in report.top_ips[:5]:
            write(f"  {ip:<40} {n:>7} events\n")
