"""Authentication detectors: brute force, compromise, user enumeration, SSH probes."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta

from loghound.config import Config
from loghound.detectors.common import evidence, group_by_ip, peak_count, time_span, top
from loghound.models import Finding, LogEvent


def is_failed_login(event: LogEvent, config: Config) -> bool:
    if event.action == "failed":
        return True
    rule = config.brute_force
    if event.status is not None and event.status in rule.http_failure_statuses and event.path:
        path = event.path.lower()
        return any(marker in path for marker in rule.http_login_paths)
    return False


def _is_invalid_user(event: LogEvent) -> bool:
    if event.action == "invalid_user":
        return True
    return event.action == "failed" and event.message is not None and "invalid user" in event.message.lower()


def detect_brute_force(events: Sequence[LogEvent], config: Config) -> list[Finding]:
    rule = config.brute_force
    if not rule.enabled:
        return []
    window = timedelta(seconds=rule.window_seconds)
    findings = []
    for ip, failures in group_by_ip(events, config, lambda e: is_failed_login(e, config)).items():
        peak = peak_count(failures, window)
        if peak < rule.threshold:
            continue
        first, last = time_span(failures)
        users = top((e.user for e in failures if e.user), limit=10)
        targets = ", ".join(users[:5]) if users else "unknown accounts"
        findings.append(
            Finding(
                rule="brute_force",
                severity=rule.severity,
                title=f"Brute-force login attempts from {ip}",
                description=(
                    f"{len(failures)} failed logins, up to {peak} within {rule.window_seconds}s "
                    f"(threshold {rule.threshold}). Targeted: {targets}."
                ),
                ip=ip,
                count=len(failures),
                first_seen=first,
                last_seen=last,
                evidence=evidence(failures),
                details={
                    "peak_in_window": peak,
                    "window_seconds": rule.window_seconds,
                    "users": users,
                    "sources": sorted({e.source for e in failures}),
                },
            )
        )
    return findings


def detect_success_after_bruteforce(
    events: Sequence[LogEvent], config: Config, brute_force: Sequence[Finding]
) -> list[Finding]:
    rule = config.success_after_bruteforce
    if not rule.enabled or not brute_force:
        return []
    attackers = {f.ip: f for f in brute_force if f.ip}
    findings = []
    for ip, logins in group_by_ip(events, config, lambda e: e.action == "accepted" and e.ip in attackers).items():
        attack = attackers[ip]
        started = attack.first_seen
        successes = [e for e in logins if started is None or e.timestamp is None or e.timestamp >= started]
        if not successes:
            continue
        first, last = time_span(successes)
        users = top((e.user for e in successes if e.user), limit=10)
        findings.append(
            Finding(
                rule="success_after_bruteforce",
                severity=rule.severity,
                title=f"Successful login from brute-forcing IP {ip}",
                description=(
                    f"{ip} logged in successfully as {', '.join(users) or 'an unknown user'} after "
                    f"{attack.count} failed attempts. Treat the account as possibly compromised."
                ),
                ip=ip,
                count=len(successes),
                first_seen=first,
                last_seen=last,
                evidence=evidence(successes),
                details={"users": users, "failed_attempts": attack.count},
            )
        )
    return findings


def detect_user_enumeration(events: Sequence[LogEvent], config: Config) -> list[Finding]:
    rule = config.user_enumeration
    if not rule.enabled:
        return []
    findings = []
    for ip, attempts in group_by_ip(events, config, _is_invalid_user).items():
        users = {e.user for e in attempts if e.user}
        if len(users) < rule.threshold:
            continue
        first, last = time_span(attempts)
        sample = top((e.user for e in attempts if e.user), limit=15)
        findings.append(
            Finding(
                rule="user_enumeration",
                severity=rule.severity,
                title=f"Username enumeration from {ip}",
                description=f"{len(users)} different non-existent user names tried, e.g. {', '.join(sample[:6])}.",
                ip=ip,
                count=len(attempts),
                first_seen=first,
                last_seen=last,
                evidence=evidence(attempts),
                details={"distinct_users": len(users), "users": sample},
            )
        )
    return findings


def detect_ssh_probe(events: Sequence[LogEvent], config: Config) -> list[Finding]:
    rule = config.ssh_probe
    if not rule.enabled:
        return []
    findings = []
    for ip, probes in group_by_ip(events, config, lambda e: e.action == "probe").items():
        if len(probes) < rule.threshold:
            continue
        first, last = time_span(probes)
        findings.append(
            Finding(
                rule="ssh_probe",
                severity=rule.severity,
                title=f"SSH probing from {ip}",
                description=f"{len(probes)} connections that never completed the SSH handshake (typical of scanners).",
                ip=ip,
                count=len(probes),
                first_seen=first,
                last_seen=last,
                evidence=evidence(probes),
            )
        )
    return findings
