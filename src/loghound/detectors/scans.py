"""Scan detectors: port scans (firewall-style logs) and web path scans."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta

from loghound.config import Config
from loghound.detectors.common import evidence, group_by_ip, peak_distinct, time_span
from loghound.models import Finding, LogEvent


def detect_port_scan(events: Sequence[LogEvent], config: Config) -> list[Finding]:
    rule = config.port_scan
    if not rule.enabled:
        return []
    window = timedelta(seconds=rule.window_seconds)
    findings = []
    for ip, hits in group_by_ip(events, config, lambda e: e.dst_port is not None).items():
        peak = peak_distinct(hits, window, key=lambda e: e.dst_port)
        if peak < rule.threshold:
            continue
        ports = sorted({e.dst_port for e in hits if e.dst_port is not None})
        first, last = time_span(hits)
        shown = ", ".join(map(str, ports[:12])) + (" …" if len(ports) > 12 else "")
        findings.append(
            Finding(
                rule="port_scan",
                severity=rule.severity,
                title=f"Port scan from {ip}",
                description=(
                    f"{len(ports)} distinct destination ports, up to {peak} within {rule.window_seconds}s "
                    f"(threshold {rule.threshold}). Ports: {shown}."
                ),
                ip=ip,
                count=len(hits),
                first_seen=first,
                last_seen=last,
                evidence=evidence(hits),
                details={"distinct_ports": len(ports), "peak_in_window": peak, "ports": ports[:100]},
            )
        )
    return findings


def detect_path_scan(events: Sequence[LogEvent], config: Config) -> list[Finding]:
    rule = config.path_scan
    if not rule.enabled:
        return []
    statuses = set(rule.statuses)
    window = timedelta(seconds=rule.window_seconds)
    findings = []
    matching = group_by_ip(events, config, lambda e: e.status in statuses and e.path is not None)
    for ip, hits in matching.items():
        peak = peak_distinct(hits, window, key=lambda e: e.path)
        if peak < rule.threshold:
            continue
        paths = sorted({e.path for e in hits if e.path})
        first, last = time_span(hits)
        findings.append(
            Finding(
                rule="path_scan",
                severity=rule.severity,
                title=f"Web path scan from {ip}",
                description=(
                    f"{len(paths)} distinct paths answered with {'/'.join(map(str, sorted(statuses)))}, "
                    f"up to {peak} within {rule.window_seconds}s (threshold {rule.threshold})."
                ),
                ip=ip,
                count=len(hits),
                first_seen=first,
                last_seen=last,
                evidence=evidence(hits),
                details={"distinct_paths": len(paths), "peak_in_window": peak, "sample_paths": paths[:20]},
            )
        )
    return findings
