"""Parser for OpenSSH server messages in syslog / auth.log files."""

from __future__ import annotations

import re
from datetime import UTC, datetime

from loghound.models import LogEvent, to_utc
from loghound.parsers.base import Parser

# "Dec 22 10:15:01 web01 sshd[1234]: message"
_BSD_SYSLOG = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w.\-/]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)
# "2026-12-22T10:15:01.123456+00:00 web01 sshd[1234]: message"
_ISO_SYSLOG = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w.\-/]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)

# Since OpenSSH 9.8 (July 2024) a program of its own handles each connection, and since 10.0 another one the login.
_SSHD = {"sshd", "sshd-session", "sshd-auth"}

# rsyslog can fold the same message from one process into "message repeated 5 times: [ Failed password ...]".
_REPEATED = re.compile(r"^message repeated (?P<times>\d{1,9}) times: \[ ?(?P<msg>.*)\]$")
_MOST_REPEATS = 10_000  # a damaged or forged number must not fill the memory

_IP = r"(?P<ip>[0-9a-fA-F:.]+)"
_PORT = r"(?: port (?P<port>\d+))?"

# Order matters: the first matching pattern wins.
_MESSAGES: list[tuple[str, re.Pattern[str]]] = [
    ("failed", re.compile(rf"^Failed (?P<authmethod>\S+) for invalid user (?P<user>.*?) from {_IP}{_PORT}")),
    ("failed", re.compile(rf"^Failed (?P<authmethod>\S+) for (?P<user>.*?) from {_IP}{_PORT}")),
    ("accepted", re.compile(rf"^Accepted (?P<authmethod>\S+) for (?P<user>.*?) from {_IP}{_PORT}")),
    ("invalid_user", re.compile(rf"^Invalid user (?P<user>.*?) from {_IP}{_PORT}")),
    (
        "failed",
        re.compile(
            rf"^error: maximum authentication attempts exceeded for (?:invalid user )?(?P<user>.*?) from {_IP}{_PORT}"
        ),
    ),
    ("probe", re.compile(rf"^Did not receive identification string from {_IP}{_PORT}")),
    ("probe", re.compile(rf"^banner exchange: Connection from {_IP}{_PORT}: invalid format")),
    ("probe", re.compile(rf"^Unable to negotiate with {_IP}{_PORT}")),
    (
        "closed",
        re.compile(rf"^Connection (?:closed|reset) by (?:(?:authenticating|invalid) user (?P<user>\S+) )?{_IP}{_PORT}"),
    ),
    (
        "disconnected",
        re.compile(rf"^Disconnected from (?:(?:authenticating|invalid) user (?P<user>\S+) )?{_IP}{_PORT}"),
    ),
]

_MONTH_NAMES = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_MONTHS = {name: number for number, name in enumerate(_MONTH_NAMES, start=1)}


class SSHParser(Parser):
    """Extracts authentication events from ``sshd`` lines.

    Classic syslog timestamps carry no year, so the parser uses ``year``
    (default: the current year).
    """

    name = "ssh"

    def __init__(self, year: int | None = None) -> None:
        super().__init__()
        self.year = year or datetime.now(UTC).year

    def matches(self, line: str) -> bool:
        head = _BSD_SYSLOG.match(line) or _ISO_SYSLOG.match(line)
        return bool(head and head.group("proc").rsplit("/", 1)[-1] in _SSHD)

    def parse_line(self, line: str, line_no: int, file: str) -> LogEvent | None:
        head = _BSD_SYSLOG.match(line) or _ISO_SYSLOG.match(line)
        if head is None:
            self.stats.malformed += 1
            return None
        if head.group("proc").rsplit("/", 1)[-1] not in _SSHD:
            self.stats.skipped += 1  # sudo, cron, systemd ... live in auth.log too
            return None

        timestamp = self._timestamp(head)
        if timestamp is None:
            self.stats.malformed += 1
            return None

        msg, times = head.group("msg"), 1
        if repeated := _REPEATED.match(msg):
            msg, times = repeated.group("msg"), min(int(repeated.group("times")), _MOST_REPEATS)
        for action, pattern in _MESSAGES:
            m = pattern.match(msg)
            if m is None:
                continue
            groups = m.groupdict()
            return LogEvent(
                source=self.name,
                raw=line,
                line_no=line_no,
                file=file,
                timestamp=timestamp,
                ip=groups.get("ip"),
                user=groups.get("user") or None,
                action=action,
                message=msg,
                times=times,
            )
        self.stats.skipped += 1
        return None

    def _timestamp(self, head: re.Match[str]) -> datetime | None:
        groups = head.groupdict()
        try:
            if groups.get("iso"):
                return to_utc(datetime.fromisoformat(groups["iso"].replace("Z", "+00:00")))
            month = _MONTHS[groups["month"]]
            hour, minute, second = (int(p) for p in groups["time"].split(":"))
            return datetime(self.year, month, int(groups["day"]), hour, minute, second, tzinfo=UTC)
        except (KeyError, ValueError):
            return None
