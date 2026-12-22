"""End-to-end checks against the synthetic sample logs.

These pin down what the bundled samples demonstrate, so the README stays true.
"""

from loghound.analyzer import analyze_paths
from tests.conftest import SAMPLES


def findings_by_rule(report):
    result = {}
    for finding in report.findings:
        result.setdefault(finding.rule, set()).add(finding.ip)
    return result


def test_auth_log(config):
    report = analyze_paths([str(SAMPLES / "auth.log")], config, year=2026)
    found = findings_by_rule(report)
    assert found["brute_force"] == {"203.0.113.45", "198.51.100.23"}
    assert found["success_after_bruteforce"] == {"203.0.113.45"}
    assert found["user_enumeration"] == {"198.51.100.23"}
    assert found["ssh_probe"] == {"198.51.100.200"}
    # The slow guesser and the legitimate user with typos stay below the thresholds.
    flagged = {f.ip for f in report.findings}
    assert "192.0.2.77" not in flagged
    assert "10.0.4.20" not in flagged
    assert report.files[0].skipped > 0  # sudo and cron lines


def test_access_log(config):
    report = analyze_paths([str(SAMPLES / "access.log")], config)
    found = findings_by_rule(report)
    assert found["path_scan"] == {"203.0.113.10"}
    assert found["brute_force"] == {"198.51.100.99"}
    assert "error_spike" in found
    assert {"203.0.113.66", "192.0.2.150"} <= found["suspicious_request"]
    assert {"203.0.113.10", "203.0.113.66", "198.51.100.31"} <= found["suspicious_user_agent"]


def test_app_jsonl(config):
    report = analyze_paths([str(SAMPLES / "app.jsonl")], config)
    found = findings_by_rule(report)
    assert found["port_scan"] == {"203.0.113.200"}
    assert found["success_after_bruteforce"] == {"198.51.100.77"}
    assert "error_spike" in found
    assert "10.1.2.3" not in {f.ip for f in report.findings}


def test_example_rules_allowlist_health_checker():
    from loghound.config import load_config

    config = load_config(SAMPLES.parent / "examples" / "rules.toml")
    report = analyze_paths([str(SAMPLES / "access.log")], config)
    assert "10.0.0.5" not in {f.ip for f in report.findings}
