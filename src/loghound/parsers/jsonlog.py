"""Parser for JSON Lines logs (one JSON object per line).

Structured logs differ wildly between applications, so each normalized field
is looked up through a list of candidate keys. Dotted keys reach into nested
objects, which covers formats such as Elastic Common Schema
(``source.ip``, ``http.response.status_code``).
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from loghound.models import LogEvent, to_utc
from loghound.parsers.base import Parser

DEFAULT_FIELDS: dict[str, list[str]] = {
    "timestamp": ["timestamp", "@timestamp", "time", "ts", "datetime"],
    "ip": ["ip", "src_ip", "source_ip", "client_ip", "remote_addr", "remote_ip", "source.ip", "client.ip"],
    "user": ["user", "username", "user_name", "user.name"],
    "action": ["action", "event", "event_type", "event.action"],
    "method": ["method", "http_method", "request_method", "http.request.method"],
    "path": ["path", "url", "uri", "request_path", "url.path"],
    "status": ["status", "status_code", "response_code", "http_status", "http.response.status_code"],
    "user_agent": ["user_agent", "ua", "http_user_agent", "user_agent.original"],
    "dst_port": ["dst_port", "dest_port", "destination_port", "destination.port"],
    "level": ["level", "severity", "log_level", "loglevel", "log.level"],
    "message": ["message", "msg"],
}

DEFAULT_FAILED_ACTIONS = [
    "failed",
    "login_failed",
    "failed_login",
    "auth_failed",
    "auth_failure",
    "authentication_failure",
]
DEFAULT_ACCEPTED_ACTIONS = ["accepted", "login", "login_success", "auth_success", "authentication_success"]


def _lookup(record: Mapping[str, Any], key: str) -> Any:
    if key in record:
        return record[key]
    current: Any = record
    for part in key.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def _parse_timestamp(value: Any) -> datetime | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        seconds = value / 1000 if value > 1e11 else value  # epoch milliseconds vs seconds
        try:
            return datetime.fromtimestamp(seconds, tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            return to_utc(datetime.fromisoformat(text))
        except ValueError:
            return None
    return None


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_str(value: Any) -> str | None:
    if value is None or isinstance(value, Mapping | list):
        return None
    text = str(value)
    return text or None


class JSONLogParser(Parser):
    name = "json"

    def __init__(
        self,
        fields: Mapping[str, Sequence[str]] | None = None,
        failed_actions: Sequence[str] | None = None,
        accepted_actions: Sequence[str] | None = None,
    ) -> None:
        super().__init__()
        self.fields = {key: list(aliases) for key, aliases in DEFAULT_FIELDS.items()}
        for key, aliases in (fields or {}).items():
            # User-supplied keys are tried first, then the defaults.
            self.fields[key] = list(aliases) + [a for a in self.fields.get(key, []) if a not in aliases]
        self.failed_actions = {a.lower() for a in (failed_actions or DEFAULT_FAILED_ACTIONS)}
        self.accepted_actions = {a.lower() for a in (accepted_actions or DEFAULT_ACCEPTED_ACTIONS)}

    def matches(self, line: str) -> bool:
        stripped = line.lstrip()
        if not stripped.startswith("{"):
            return False
        try:
            return isinstance(json.loads(stripped), dict)
        except ValueError:
            return False

    def _get(self, record: Mapping[str, Any], field: str) -> Any:
        for key in self.fields.get(field, []):
            value = _lookup(record, key)
            # Skip objects: "user": {"name": ...} should fall through to "user.name".
            if value is not None and not isinstance(value, Mapping | list):
                return value
        return None

    def parse_line(self, line: str, line_no: int, file: str) -> LogEvent | None:
        try:
            record = json.loads(line)
        except ValueError:
            self.stats.malformed += 1
            return None
        if not isinstance(record, dict):
            self.stats.malformed += 1
            return None

        action = _as_str(self._get(record, "action"))
        if action is not None:
            lowered = action.lower()
            if lowered in self.failed_actions:
                action = "failed"
            elif lowered in self.accepted_actions:
                action = "accepted"

        return LogEvent(
            source=self.name,
            raw=line,
            line_no=line_no,
            file=file,
            timestamp=_parse_timestamp(self._get(record, "timestamp")),
            ip=_as_str(self._get(record, "ip")),
            user=_as_str(self._get(record, "user")),
            action=action,
            method=_as_str(self._get(record, "method")),
            path=_as_str(self._get(record, "path")),
            status=_as_int(self._get(record, "status")),
            user_agent=_as_str(self._get(record, "user_agent")),
            dst_port=_as_int(self._get(record, "dst_port")),
            level=_as_str(self._get(record, "level")),
            message=_as_str(self._get(record, "message")),
        )
