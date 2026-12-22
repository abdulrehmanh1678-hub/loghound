"""Parser for Apache / Nginx access logs (Common and Combined Log Format)."""

from __future__ import annotations

import re
from datetime import datetime

from loghound.models import LogEvent, to_utc
from loghound.parsers.base import Parser

_QUOTED = r'"(?P<{name}>(?:[^"\\]|\\.)*)"'

_ACCESS = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+"
    + _QUOTED.format(name="request")
    + r"\s+(?P<status>\d{3})\s+(?P<size>\S+)"
    + r"(?:\s+"
    + _QUOTED.format(name="referer")
    + r"\s+"
    + _QUOTED.format(name="ua")
    + r")?"
)

_TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"
_ESCAPES = re.compile(r"\\x([0-9a-fA-F]{2})|\\(.)")


def _unescape(value: str) -> str:
    """Undo the escaping Apache (``\\"``) and Nginx (``\\x22``) apply to quoted fields."""

    def repl(m: re.Match[str]) -> str:
        if m.group(1):
            return chr(int(m.group(1), 16))
        return m.group(2)

    return _ESCAPES.sub(repl, value)


class AccessLogParser(Parser):
    name = "access"

    def matches(self, line: str) -> bool:
        return _ACCESS.match(line) is not None

    def parse_line(self, line: str, line_no: int, file: str) -> LogEvent | None:
        m = _ACCESS.match(line)
        if m is None:
            self.stats.malformed += 1
            return None
        try:
            timestamp = to_utc(datetime.strptime(m.group("time"), _TIME_FORMAT))
        except ValueError:
            self.stats.malformed += 1
            return None

        method = path = None
        request = _unescape(m.group("request"))
        parts = request.split(" ")
        if len(parts) >= 2 and parts[0].isalpha() and parts[0].isupper():
            method, path = parts[0], parts[1]
        elif request not in ("", "-"):
            # Binary junk such as TLS handshakes sent to a plain-HTTP port.
            path = request

        ua = m.group("ua")
        user = m.group("user")
        return LogEvent(
            source=self.name,
            raw=line,
            line_no=line_no,
            file=file,
            timestamp=timestamp,
            ip=m.group("ip"),
            user=None if user == "-" else user,
            method=method,
            path=path,
            status=int(m.group("status")),
            user_agent=None if ua is None else _unescape(ua),
        )
