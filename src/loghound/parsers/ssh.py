"""Parser for OpenSSH server messages in syslog / auth.log files."""

from __future__ import annotations

import re
from calendar import isleap
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta

from loghound.models import LogEvent, to_utc
from loghound.parsers.base import Parser

# "Dec 22 10:15:01 web01 sshd[1234]: message"
_BSD_SYSLOG = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w.\-/]+)(?:\(pam_unix\))?(?:\[\d+\])?:\s*(?P<msg>.*)$"
)
# "2026-12-22T10:15:01.123456+00:00 web01 sshd[1234]: message"
_ISO_SYSLOG = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w.\-/]+)(?:\(pam_unix\))?(?:\[\d+\])?:\s*(?P<msg>.*)$"
)

# Since OpenSSH 9.8 (July 2024) a program of its own handles each connection, and since 10.0 another one the login.
_SSHD = {"sshd", "sshd-session", "sshd-auth"}

# rsyslog can fold the same message from one process into "message repeated 5 times: [ Failed password ...]".
_REPEATED = re.compile(r"^message repeated (?P<times>\d{1,9}) times: \[ ?(?P<msg>.*)\]$")
_MOST_REPEATS = 10_000  # a damaged or forged number must not fill the memory

_IP = r"(?P<ip>[0-9a-fA-F:.]+)"
_PORT = r"(?: port (?P<port>\d+))?"

# What the login library (PAM) writes about a failed login. The remote host can be a name instead of an address.
_PAM_FAILURE = re.compile(
    r"^(?:pam_\w+\(sshd:auth\): |PAM (?P<times>\d{1,9}) more )?authentication failures?; .*\brhost=(?P<ip>[^\s=]+)"
    r"(?:\s+user=(?P<user>\S+))?\s*$"
)

# Order matters: the first matching pattern wins.
_MESSAGES: list[tuple[str, re.Pattern[str]]] = [
    # A client opens with "none" to ask which ways to log in there are. That is no attempt yet.
    ("asked", re.compile(rf"^Failed none for (?:invalid user )?(?P<user>.*?) from {_IP}{_PORT}")),
    ("failed", re.compile(rf"^Failed (?P<authmethod>\S+) for invalid user (?P<user>.*?) from {_IP}{_PORT}")),
    ("failed", re.compile(rf"^Failed (?P<authmethod>\S+) for (?P<user>.*?) from {_IP}{_PORT}")),
    ("failed_pam", _PAM_FAILURE),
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

    Classic syslog timestamps carry no year. Given ``year``, that is the year
    of the first line, and a step from December to January starts the next one.
    Otherwise each line gets the latest year that doesn't put it in the future.
    """

    name = "ssh"

    def __init__(self, year: int | None = None, now: datetime | None = None) -> None:
        super().__init__()
        self.year = year
        # A server's clock or time zone can be ahead of this computer's.
        self._latest = (now or datetime.now(UTC)) + timedelta(days=1)
        self._month = 0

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
            if groups.get("times"):
                times = min(int(groups["times"]), _MOST_REPEATS)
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

    def parse(self, lines: Iterable[str], file: str = "<stdin>") -> Iterator[LogEvent]:
        """Use PAM's lines only in a log that has none of sshd's own about failures.

        Most servers write both for the same attempt. On one that is set to log errors only, or that keeps sshd's
        lines in another file, PAM's are all there is.
        """
        from_pam: list[LogEvent] = []
        sshd_tells = False
        for event in super().parse(lines, file):
            if event.action == "failed_pam":
                from_pam.append(event)
                continue
            sshd_tells = sshd_tells or event.action == "failed"
            yield event
        if sshd_tells:
            self.stats.events -= len(from_pam)
            self.stats.skipped += len({event.line_no for event in from_pam})
            return
        for event in from_pam:
            event.action = "failed"
            yield event

    def _timestamp(self, head: re.Match[str]) -> datetime | None:
        groups = head.groupdict()
        try:
            if groups.get("iso"):
                return to_utc(datetime.fromisoformat(groups["iso"].replace("Z", "+00:00")))
            month = _MONTHS[groups["month"]]
            hour, minute, second = (int(p) for p in groups["time"].split(":"))
            day = int(groups["day"])
            if self.year is not None:
                # A busy log can write the last seconds of a year after the first of the next, so this goes both ways.
                self.year += {(12, 1): 1, (1, 12): -1}.get((self._month, month), 0)
                self._month = month
                return datetime(self.year, month, day, hour, minute, second, tzinfo=UTC)
            # Eight years back there has always been a 29 February.
            for year in range(self._latest.year, self._latest.year - 9, -1):
                if (month, day) == (2, 29) and not isleap(year):
                    continue
                stamp = datetime(year, month, day, hour, minute, second, tzinfo=UTC)
                if stamp <= self._latest:
                    return stamp
            return None
        except (KeyError, ValueError):
            return None
