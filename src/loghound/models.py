"""Core data structures shared by parsers, detectors and reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Finding severity, ordered so that comparisons work naturally."""

    INFO = 10
    LOW = 20
    MEDIUM = 30
    HIGH = 40
    CRITICAL = 50

    @classmethod
    def parse(cls, value: str | Severity) -> Severity:
        """Parse a severity name such as ``"high"`` (case-insensitive)."""
        if isinstance(value, Severity):
            return value
        try:
            return cls[str(value).strip().upper()]
        except KeyError:
            names = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (expected one of: {names})") from None

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(slots=True)
class LogEvent:
    """A single normalized log record.

    Every parser produces ``LogEvent`` objects so that detectors never need to
    know which log format a record came from. Fields that a format does not
    carry are left as ``None``.
    """

    source: str
    """Parser that produced the event: ``ssh``, ``access`` or ``json``."""
    raw: str
    line_no: int
    file: str = "<stdin>"
    timestamp: datetime | None = None
    ip: str | None = None
    user: str | None = None
    action: str | None = None
    """Normalized action, e.g. ``failed``, ``accepted``, ``invalid_user``, ``probe``."""
    method: str | None = None
    path: str | None = None
    status: int | None = None
    user_agent: str | None = None
    dst_port: int | None = None
    level: str | None = None
    message: str | None = None
    times: int = 1
    """How often it happened, when one line stands for several of the same."""

    @property
    def location(self) -> str:
        return f"{self.file}:{self.line_no}"

    @property
    def is_error(self) -> bool:
        """True for server-side errors (HTTP 5xx or error-level JSON records)."""
        if self.status is not None and self.status >= 500:
            return True
        return self.level is not None and self.level.lower() in {"error", "critical", "fatal", "crit", "emerg", "alert"}


@dataclass(slots=True)
class Evidence:
    location: str
    line: str

    def to_dict(self) -> dict[str, str]:
        return {"location": self.location, "line": self.line}


@dataclass(slots=True)
class Finding:
    """Something a detector thinks a human should look at."""

    rule: str
    severity: Severity
    title: str
    description: str
    ip: str | None = None
    count: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    evidence: list[Evidence] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def sort_key(self) -> tuple[int, float, str, str]:
        ts = self.first_seen.timestamp() if self.first_seen else float("inf")
        return (-int(self.severity), ts, self.rule, self.ip or "")

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": str(self.severity),
            "title": self.title,
            "description": self.description,
            "ip": self.ip,
            "count": self.count,
            "first_seen": _iso(self.first_seen),
            "last_seen": _iso(self.last_seen),
            "details": self.details,
            "evidence": [e.to_dict() for e in self.evidence],
        }


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def to_utc(value: datetime) -> datetime:
    """Return an aware UTC datetime. Naive values are assumed to already be UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)
