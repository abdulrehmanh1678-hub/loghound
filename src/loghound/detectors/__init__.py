"""Detectors turn normalized events into findings."""

from __future__ import annotations

from collections.abc import Sequence

from loghound.config import Config
from loghound.detectors.auth import (
    detect_brute_force,
    detect_ssh_probe,
    detect_success_after_bruteforce,
    detect_user_enumeration,
)
from loghound.detectors.errors import detect_error_spikes
from loghound.detectors.scans import detect_path_scan, detect_port_scan
from loghound.detectors.web import detect_suspicious_requests, detect_suspicious_user_agents
from loghound.models import Finding, LogEvent

RULES = (
    "brute_force",
    "success_after_bruteforce",
    "user_enumeration",
    "ssh_probe",
    "port_scan",
    "path_scan",
    "suspicious_user_agent",
    "suspicious_request",
    "error_spike",
)

__all__ = ["RULES", "run_detectors"]


def run_detectors(events: Sequence[LogEvent], config: Config) -> list[Finding]:
    """Run every enabled detector and return findings, most severe first."""
    brute_force = detect_brute_force(events, config)
    findings = [
        *brute_force,
        *detect_success_after_bruteforce(events, config, brute_force),
        *detect_user_enumeration(events, config),
        *detect_ssh_probe(events, config),
        *detect_port_scan(events, config),
        *detect_path_scan(events, config),
        *detect_suspicious_user_agents(events, config),
        *detect_suspicious_requests(events, config),
        *detect_error_spikes(events, config),
    ]
    return sorted(findings, key=Finding.sort_key)
