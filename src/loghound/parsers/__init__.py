"""Log parsers and format auto-detection."""

from __future__ import annotations

from collections.abc import Iterable

from loghound.parsers.access import AccessLogParser
from loghound.parsers.base import Parser, ParseStats
from loghound.parsers.jsonlog import JSONLogParser
from loghound.parsers.ssh import SSHParser

FORMATS = ("ssh", "access", "json")

__all__ = [
    "FORMATS",
    "AccessLogParser",
    "JSONLogParser",
    "ParseStats",
    "Parser",
    "SSHParser",
    "detect_format",
]


def detect_format(sample: Iterable[str], max_lines: int = 50) -> str | None:
    """Guess the format of a log from its first lines.

    Returns the format whose parser recognizes the most sample lines, or
    ``None`` if nothing matched.
    """
    candidates: dict[str, Parser] = {
        "json": JSONLogParser(),
        "access": AccessLogParser(),
        "ssh": SSHParser(),
    }
    scores = dict.fromkeys(candidates, 0)
    seen = 0
    for raw in sample:
        line = raw.strip()
        if not line:
            continue
        seen += 1
        for name, parser in candidates.items():
            if parser.matches(line):
                scores[name] += 1
        if seen >= max_lines:
            break
    best = max(scores, key=lambda name: scores[name])
    return best if scores[best] > 0 else None
