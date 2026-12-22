"""Error spike detection."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Sequence
from datetime import timedelta

from loghound.config import Config
from loghound.detectors.common import evidence, top
from loghound.models import Finding, LogEvent


def _median_with_zeros(values: list[int], zeros: int) -> float:
    """Median of ``values`` plus ``zeros`` implicit zero entries."""
    ordered = sorted(values)
    total = len(ordered) + zeros
    if total == 0:
        return 0.0

    def at(index: int) -> int:
        return 0 if index < zeros else ordered[index - zeros]

    mid = total // 2
    if total % 2:
        return float(at(mid))
    return (at(mid - 1) + at(mid)) / 2


def detect_error_spikes(events: Sequence[LogEvent], config: Config) -> list[Finding]:
    rule = config.error_spike
    if not rule.enabled:
        return []
    stamped = [e for e in events if e.timestamp is not None]
    errors = [e for e in stamped if e.is_error]
    if not errors:
        return []

    origin = min(e.timestamp for e in stamped)  # type: ignore[type-var]
    end = max(e.timestamp for e in stamped)  # type: ignore[type-var]
    size = rule.bucket_seconds
    total_buckets = int((end - origin).total_seconds() // size) + 1

    buckets: dict[int, list[LogEvent]] = defaultdict(list)
    for event in errors:
        assert event.timestamp is not None
        buckets[int((event.timestamp - origin).total_seconds() // size)].append(event)

    counts = {index: len(items) for index, items in buckets.items()}
    median = _median_with_zeros(list(counts.values()), total_buckets - len(counts))
    baseline = max(median, 1.0)
    limit = max(float(rule.min_count), rule.multiplier * baseline)
    spiking = sorted(index for index, count in counts.items() if count >= limit)

    # Merge consecutive spike buckets into one finding.
    runs: list[list[int]] = []
    for index in spiking:
        if runs and index == runs[-1][-1] + 1:
            runs[-1].append(index)
        else:
            runs.append([index])

    findings = []
    for run in runs:
        hits = [e for index in run for e in buckets[index]]
        peak = max(counts[index] for index in run)
        start = origin + timedelta(seconds=run[0] * size)
        stop = origin + timedelta(seconds=(run[-1] + 1) * size)
        kinds = Counter(str(e.status) if e.status is not None else (e.level or "error").lower() for e in hits)
        kinds_text = ", ".join(f"{kind} x{n}" for kind, n in kinds.most_common(4))
        findings.append(
            Finding(
                rule="error_spike",
                severity=rule.severity,
                title=f"Error spike: {len(hits)} errors in {int((stop - start).total_seconds())}s",
                description=(
                    f"Up to {peak} errors per {size}s against a typical {median:g}. Most common: {kinds_text}."
                ),
                count=len(hits),
                first_seen=min(e.timestamp for e in hits if e.timestamp),
                last_seen=max(e.timestamp for e in hits if e.timestamp),
                evidence=evidence(hits),
                details={
                    "bucket_seconds": size,
                    "peak_per_bucket": peak,
                    "median_per_bucket": median,
                    "error_kinds": dict(kinds.most_common(10)),
                    "top_ips": top((e.ip for e in hits if e.ip), limit=5),
                    "top_paths": top((e.path for e in hits if e.path), limit=5),
                },
            )
        )
    return findings
