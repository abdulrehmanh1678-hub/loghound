"""Glue: read log files, parse them, run detectors and build a report."""

from __future__ import annotations

import gzip
import io
import itertools
import sys
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from loghound import __version__
from loghound.config import Config
from loghound.detectors import run_detectors
from loghound.models import Finding, LogEvent, Severity
from loghound.parsers import FORMATS, AccessLogParser, JSONLogParser, Parser, SSHParser, detect_format


class AnalysisError(Exception):
    """Raised for problems with the input (unreadable file, unknown format...)."""


@dataclass(slots=True)
class FileSummary:
    path: str
    format: str
    lines: int
    events: int
    skipped: int
    malformed: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "format": self.format,
            "lines": self.lines,
            "events": self.events,
            "skipped": self.skipped,
            "malformed": self.malformed,
        }


@dataclass(slots=True)
class Report:
    files: list[FileSummary]
    findings: list[Finding]
    events: int
    start: datetime | None
    end: datetime | None
    top_ips: list[tuple[str, int]]
    generated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    version: str = __version__

    def severity_counts(self) -> dict[str, int]:
        counts = Counter(f.severity for f in self.findings)
        return {str(s): counts.get(s, 0) for s in sorted(Severity, reverse=True)}

    def highest_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    def filtered(self, min_severity: Severity) -> Report:
        """A copy of the report keeping only findings at or above ``min_severity``."""
        return Report(
            files=self.files,
            findings=[f for f in self.findings if f.severity >= min_severity],
            events=self.events,
            start=self.start,
            end=self.end,
            top_ips=self.top_ips,
            generated_at=self.generated_at,
            version=self.version,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "loghound",
            "version": self.version,
            "generated_at": self.generated_at.isoformat(),
            "summary": {
                "files": len(self.files),
                "events": self.events,
                "findings": len(self.findings),
                "by_severity": self.severity_counts(),
                "start": self.start.isoformat() if self.start else None,
                "end": self.end.isoformat() if self.end else None,
            },
            "files": [f.to_dict() for f in self.files],
            "top_ips": [{"ip": ip, "events": n} for ip, n in self.top_ips],
            "findings": [f.to_dict() for f in self.findings],
        }


def make_parser(fmt: str, config: Config, year: int | None = None) -> Parser:
    if fmt == "ssh":
        return SSHParser(year=year)
    if fmt == "access":
        return AccessLogParser()
    if fmt == "json":
        return JSONLogParser(
            fields=config.json.fields,
            failed_actions=config.json.failed_actions,
            accepted_actions=config.json.accepted_actions,
        )
    raise AnalysisError(f"unknown format {fmt!r} (expected one of: auto, {', '.join(FORMATS)})")


def _open(path: str) -> IO[str]:
    if path == "-":
        return io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
    file = Path(path)
    try:
        if file.suffix == ".gz":
            return gzip.open(file, "rt", encoding="utf-8", errors="replace")
        return file.open("r", encoding="utf-8", errors="replace")
    except OSError as exc:
        raise AnalysisError(f"cannot read {path}: {exc.strerror or exc}") from exc


def parse_lines(
    lines: Iterable[str], name: str, fmt: str, config: Config, year: int | None = None
) -> tuple[list[LogEvent], FileSummary]:
    """Parse an iterable of lines. ``fmt`` may be ``auto``."""
    iterator: Iterator[str] = iter(lines)
    if fmt == "auto":
        head = list(itertools.islice(iterator, 50))
        detected = detect_format(head)
        if detected is None:
            raise AnalysisError(f"{name}: could not detect the log format; pass --format")
        fmt = detected
        iterator = itertools.chain(head, iterator)
    parser = make_parser(fmt, config, year)
    try:
        events = list(parser.parse(iterator, file=name))
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        raise AnalysisError(f"cannot read {name}: {exc}") from exc
    stats = parser.stats
    return events, FileSummary(name, fmt, stats.lines, stats.events, stats.skipped, stats.malformed)


def analyze_events(events: Sequence[LogEvent], files: list[FileSummary], config: Config) -> Report:
    ordered = sorted(events, key=lambda e: (e.timestamp is None, e.timestamp or datetime.min.replace(tzinfo=UTC)))
    stamps = [e.timestamp for e in ordered if e.timestamp is not None]
    top_ips = Counter(e.ip for e in ordered if e.ip).most_common(10)
    return Report(
        files=files,
        findings=run_detectors(ordered, config),
        events=len(ordered),
        start=min(stamps) if stamps else None,
        end=max(stamps) if stamps else None,
        top_ips=top_ips,
    )


def analyze_paths(paths: Sequence[str], config: Config, fmt: str = "auto", year: int | None = None) -> Report:
    """Analyze one or more log files (``-`` reads standard input)."""
    all_events: list[LogEvent] = []
    files: list[FileSummary] = []
    for path in paths:
        with _open(path) as handle:
            events, summary = parse_lines(handle, "<stdin>" if path == "-" else path, fmt, config, year)
        all_events.extend(events)
        files.append(summary)
    return analyze_events(all_events, files, config)
