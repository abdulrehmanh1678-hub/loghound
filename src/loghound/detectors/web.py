"""Web detectors: suspicious user agents and attack payloads in requests."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from urllib.parse import unquote_plus

from loghound.config import Config, Pattern
from loghound.detectors.common import evidence, plural, time_span
from loghound.models import Finding, LogEvent, Severity


def _best_match(text: str, patterns: Sequence[Pattern]) -> Pattern | None:
    best = None
    for pattern in patterns:
        if pattern.regex.search(text) and (best is None or pattern.severity > best.severity):
            best = pattern
    return best


def detect_suspicious_user_agents(events: Sequence[LogEvent], config: Config) -> list[Finding]:
    rule = config.suspicious_user_agent
    if not rule.enabled:
        return []
    groups: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    severities: dict[str, Severity] = {}
    for event in events:
        if not event.ip or config.is_allowlisted(event.ip):
            continue
        ua = event.user_agent
        if ua is None:
            # The access parser sets an empty string / "-" only when the field exists.
            continue
        if ua.strip() in ("", "-"):
            if rule.flag_empty:
                groups[(event.ip, "empty user agent")].append(event)
                severities["empty user agent"] = rule.empty_severity
            continue
        match = _best_match(ua, rule.patterns)
        if match is not None:
            groups[(event.ip, match.name)].append(event)
            severities[match.name] = match.severity

    findings = []
    for (ip, name), hits in groups.items():
        first, last = time_span(hits)
        agents = sorted({e.user_agent or "" for e in hits})
        if name == "empty user agent":
            description = f"{plural(len(hits), 'request')} sent without a User-Agent header."
        else:
            shown = agents[0] if len(agents) == 1 else f"{len(agents)} variants"
            description = f"{plural(len(hits), 'request')} with a user agent matching '{name}': {shown}."
        findings.append(
            Finding(
                rule="suspicious_user_agent",
                severity=severities[name],
                title=f"Suspicious user agent ({name}) from {ip}",
                description=description,
                ip=ip,
                count=len(hits),
                first_seen=first,
                last_seen=last,
                evidence=evidence(hits),
                details={"match": name, "user_agents": agents[:10]},
            )
        )
    return findings


def _request_texts(event: LogEvent) -> list[str]:
    texts = []
    if event.path:
        texts.append(event.path)
        decoded = unquote_plus(event.path)
        if decoded != event.path:
            texts.append(decoded)
    if event.user_agent:
        texts.append(event.user_agent)
    return texts


def detect_suspicious_requests(events: Sequence[LogEvent], config: Config) -> list[Finding]:
    rule = config.suspicious_request
    if not rule.enabled:
        return []
    groups: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    severities: dict[str, Severity] = {}
    for event in events:
        if not event.ip or config.is_allowlisted(event.ip):
            continue
        texts = _request_texts(event)
        if not texts:
            continue
        for pattern in rule.patterns:
            if any(pattern.regex.search(text) for text in texts):
                groups[(event.ip, pattern.name)].append(event)
                severities[pattern.name] = pattern.severity

    findings = []
    for (ip, name), hits in groups.items():
        first, last = time_span(hits)
        paths = sorted({e.path for e in hits if e.path})
        statuses = sorted({e.status for e in hits if e.status is not None})
        answered = [s for s in statuses if 200 <= s < 300]
        note = (
            f" Some were answered with {', '.join(map(str, answered))}: check whether they succeeded."
            if answered
            else ""
        )
        findings.append(
            Finding(
                rule="suspicious_request",
                severity=severities[name],
                title=f"Possible {name} attempt from {ip}",
                description=f"{plural(len(hits), 'request')} matching the '{name}' pattern.{note}",
                ip=ip,
                count=len(hits),
                first_seen=first,
                last_seen=last,
                evidence=evidence(hits),
                details={"match": name, "sample_paths": paths[:10], "statuses": statuses},
            )
        )
    return findings
