"""Helpers shared by detectors."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Hashable, Iterable, Sequence
from datetime import datetime, timedelta

from loghound.config import Config
from loghound.models import Evidence, LogEvent

MAX_EVIDENCE = 5
MAX_EVIDENCE_CHARS = 400


def evidence(events: Iterable[LogEvent], limit: int = MAX_EVIDENCE) -> list[Evidence]:
    result: list[Evidence] = []
    before = None
    for event in events:
        if event is before:
            continue  # one line that stands for several events
        before = event
        line = event.raw if len(event.raw) <= MAX_EVIDENCE_CHARS else event.raw[: MAX_EVIDENCE_CHARS - 1] + "…"
        result.append(Evidence(location=event.location, line=line))
        if len(result) >= limit:
            break
    return result


def group_by_ip(
    events: Iterable[LogEvent], config: Config, predicate: Callable[[LogEvent], bool]
) -> dict[str, list[LogEvent]]:
    """Group events that satisfy ``predicate`` by source IP, skipping allowlisted IPs."""
    groups: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.ip and predicate(event) and not config.is_allowlisted(event.ip):
            groups[event.ip].append(event)
    return groups


def time_span(events: Sequence[LogEvent]) -> tuple[datetime | None, datetime | None]:
    stamps = [e.timestamp for e in events if e.timestamp is not None]
    if not stamps:
        return None, None
    return min(stamps), max(stamps)


def peak_count(events: Sequence[LogEvent], window: timedelta) -> int:
    """Largest number of events falling inside any window of length ``window``.

    Events without a timestamp cannot be placed in time; if no event has one,
    the total count is returned instead.
    """
    stamps = sorted(e.timestamp for e in events if e.timestamp is not None)
    if not stamps:
        return len(events)
    best = start = 0
    for end, ts in enumerate(stamps):
        while ts - stamps[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def peak_distinct(events: Sequence[LogEvent], window: timedelta, key: Callable[[LogEvent], Hashable]) -> int:
    """Largest number of distinct ``key`` values seen inside any window."""
    timed = sorted(((e.timestamp, key(e)) for e in events if e.timestamp is not None), key=lambda item: item[0])
    if not timed:
        return len({key(e) for e in events})
    counts: Counter[Hashable] = Counter()
    best = start = 0
    for ts, value in timed:
        counts[value] += 1
        while ts - timed[start][0] > window:
            old = timed[start][1]
            counts[old] -= 1
            if counts[old] == 0:
                del counts[old]
            start += 1
        best = max(best, len(counts))
    return best


def plural(count: int, word: str, suffix: str = "s") -> str:
    """``plural(1, "request")`` -> ``"1 request"``, ``plural(3, "request")`` -> ``"3 requests"``."""
    return f"{count} {word}{'' if count == 1 else suffix}"


def top(values: Iterable[Hashable], limit: int = 10) -> list[str]:
    return [str(value) for value, _ in Counter(values).most_common(limit)]
