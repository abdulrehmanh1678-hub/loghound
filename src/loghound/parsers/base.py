"""Parser interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from itertools import repeat

from loghound.models import LogEvent


@dataclass(slots=True)
class ParseStats:
    lines: int = 0
    events: int = 0
    skipped: int = 0
    """Lines that were valid for the format but carried nothing of interest."""
    malformed: int = 0
    """Lines that could not be parsed at all."""


class Parser(ABC):
    """Turns raw lines into :class:`LogEvent` objects."""

    name: str = ""

    def __init__(self) -> None:
        self.stats = ParseStats()

    @abstractmethod
    def matches(self, line: str) -> bool:
        """Cheap check used for format auto-detection."""

    @abstractmethod
    def parse_line(self, line: str, line_no: int, file: str) -> LogEvent | None:
        """Parse one line. Return ``None`` for lines that should be ignored.

        Implementations should update ``self.stats.skipped`` or
        ``self.stats.malformed`` when they return ``None``.
        """

    def parse(self, lines: Iterable[str], file: str = "<stdin>") -> Iterator[LogEvent]:
        for line_no, raw in enumerate(lines, start=1):
            line = raw.rstrip("\r\n")
            if not line.strip():
                continue
            self.stats.lines += 1
            event = self.parse_line(line, line_no, file)
            if event is not None:
                self.stats.events += event.times
                yield from repeat(event, event.times)
