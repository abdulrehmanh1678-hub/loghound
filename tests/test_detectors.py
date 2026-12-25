from datetime import timedelta

from loghound.config import config_from_dict
from loghound.detectors import RULES, run_detectors
from loghound.detectors.auth import (
    detect_brute_force,
    detect_ssh_probe,
    detect_success_after_bruteforce,
    detect_user_enumeration,
    is_failed_login,
)
from loghound.detectors.common import evidence, peak_count, peak_distinct, plural
from loghound.detectors.errors import _median_with_zeros, detect_error_spikes
from loghound.detectors.scans import detect_path_scan, detect_port_scan
from loghound.detectors.web import detect_suspicious_requests, detect_suspicious_user_agents
from loghound.models import Severity
from tests.conftest import event

ATTACKER = "203.0.113.5"


def failures(n, spacing=10.0, ip=ATTACKER, start=0.0, **kwargs):
    return [event(start + i * spacing, ip=ip, action="failed", user="root", **kwargs) for i in range(n)]


# --- helpers -------------------------------------------------------------------------


def test_peak_count_sliding_window():
    events = [event(s) for s in (0, 10, 20, 400, 410)]
    assert peak_count(events, timedelta(seconds=30)) == 3
    assert peak_count(events, timedelta(seconds=5)) == 1
    assert peak_count([event(None), event(None)], timedelta(seconds=1)) == 2


def test_peak_distinct():
    events = [event(i, path=p) for i, p in enumerate(["/a", "/a", "/b", "/c"])]
    assert peak_distinct(events, timedelta(seconds=10), key=lambda e: e.path) == 3
    assert peak_distinct(events, timedelta(seconds=1), key=lambda e: e.path) == 2
    untimed = [event(None, path=p) for p in ["/a", "/b", "/a"]]
    assert peak_distinct(untimed, timedelta(seconds=1), key=lambda e: e.path) == 2


def test_evidence_is_limited_and_truncated():
    long_line = "x" * 1000
    items = evidence([event(raw=long_line) for _ in range(10)])
    assert len(items) == 5
    assert len(items[0].line) == 400
    assert items[0].line.endswith("…")


def test_a_line_that_stands_for_many_events_is_shown_once(config):
    folded, other = event(0, ip="192.0.2.1", action="failed", raw="5 times"), event(9, ip="192.0.2.1", action="failed")
    (finding,) = detect_brute_force([folded] * 5 + [other], config)
    assert finding.count == 6
    assert [e.line for e in finding.evidence] == ["5 times", "raw line"]


def test_plural():
    assert plural(1, "request") == "1 request"
    assert plural(2, "request") == "2 requests"


def test_median_with_zeros():
    assert _median_with_zeros([], 0) == 0
    assert _median_with_zeros([5], 0) == 5
    assert _median_with_zeros([4, 6], 0) == 5
    assert _median_with_zeros([10], 4) == 0
    assert _median_with_zeros([2, 8], 1) == 2
    assert _median_with_zeros([2, 8, 9], 1) == 5


# --- brute force ---------------------------------------------------------------------


def test_brute_force_threshold_and_window(config):
    assert detect_brute_force(failures(4), config) == []
    (finding,) = detect_brute_force(failures(5), config)
    assert finding.rule == "brute_force"
    assert finding.ip == ATTACKER
    assert finding.count == 5
    assert finding.severity is Severity.HIGH
    assert finding.details["peak_in_window"] == 5
    assert finding.details["users"] == ["root"]
    # Same number of failures spread over hours stays below the window threshold.
    assert detect_brute_force(failures(20, spacing=3600), config) == []


def test_brute_force_respects_allowlist_and_disable():
    allow = config_from_dict({"allowlist": {"ips": ["203.0.113.0/24"]}})
    assert detect_brute_force(failures(10), allow) == []
    disabled = config_from_dict({"rules": {"brute_force": {"enabled": False}}})
    assert detect_brute_force(failures(10), disabled) == []


def test_http_login_failures_count(config):
    login = event(0, ip=ATTACKER, path="/wp-login.php", status=401)
    other = event(0, ip=ATTACKER, path="/api/data", status=401)
    ok = event(0, ip=ATTACKER, path="/login", status=200)
    assert is_failed_login(login, config)
    assert not is_failed_login(other, config)
    assert not is_failed_login(ok, config)
    hits = [event(i, ip=ATTACKER, path="/user/LOGIN", status=403) for i in range(6)]
    (finding,) = detect_brute_force(hits, config)
    assert "unknown accounts" in finding.description


def test_success_after_bruteforce(config):
    events = [
        event(-60, ip=ATTACKER, action="accepted", user="old"),  # before the attack: ignored
        *failures(8),
        event(200, ip=ATTACKER, action="accepted", user="admin"),
        event(300, ip="10.0.0.1", action="accepted", user="alice"),
    ]
    brute = detect_brute_force(events, config)
    (finding,) = detect_success_after_bruteforce(events, config, brute)
    assert finding.severity is Severity.CRITICAL
    assert finding.details == {"users": ["admin"], "failed_attempts": 8}
    assert detect_success_after_bruteforce(events, config, []) == []


def test_success_before_attack_only_is_not_flagged(config):
    events = [event(-60, ip=ATTACKER, action="accepted", user="old"), *failures(8)]
    brute = detect_brute_force(events, config)
    assert detect_success_after_bruteforce(events, config, brute) == []


def test_user_enumeration(config):
    names = ["a", "b", "c", "d"]
    events = [event(i, ip=ATTACKER, action="invalid_user", user=u) for i, u in enumerate(names)]
    assert detect_user_enumeration(events, config) == []
    events.append(
        event(9, ip=ATTACKER, action="failed", user="e", message="Failed password for invalid user e from x port 1")
    )
    events.append(event(10, ip=ATTACKER, action="failed", user="real", message="Failed password for real"))
    (finding,) = detect_user_enumeration(events, config)
    assert finding.details["distinct_users"] == 5


def test_ssh_probe(config):
    probes = [event(i, ip=ATTACKER, action="probe") for i in range(3)]
    assert detect_ssh_probe(probes[:2], config) == []
    (finding,) = detect_ssh_probe(probes, config)
    assert finding.severity is Severity.LOW


# --- scans ---------------------------------------------------------------------------


def test_port_scan(config):
    hits = [event(i, ip=ATTACKER, dst_port=1000 + i) for i in range(20)]
    (finding,) = detect_port_scan(hits, config)
    assert finding.details["distinct_ports"] == 20
    assert "…" in finding.description
    same_port = [event(i, ip=ATTACKER, dst_port=443) for i in range(50)]
    assert detect_port_scan(same_port, config) == []
    slow = [event(i * 120, ip=ATTACKER, dst_port=1000 + i) for i in range(20)]
    assert detect_port_scan(slow, config) == []


def test_path_scan(config):
    hits = [event(i, ip=ATTACKER, path=f"/p{i}", status=404) for i in range(25)]
    (finding,) = detect_path_scan(hits, config)
    assert finding.details["distinct_paths"] == 25
    found = [event(i, ip=ATTACKER, path=f"/p{i}", status=200) for i in range(25)]
    assert detect_path_scan(found, config) == []


def test_scans_disabled():
    cfg = config_from_dict({"rules": {"port_scan": {"enabled": False}, "path_scan": {"enabled": False}}})
    assert detect_port_scan([event(i, ip=ATTACKER, dst_port=i) for i in range(50)], cfg) == []
    assert detect_path_scan([event(i, ip=ATTACKER, path=f"/{i}", status=404) for i in range(50)], cfg) == []


# --- web -----------------------------------------------------------------------------


def test_suspicious_user_agents(config):
    events = [
        event(0, ip=ATTACKER, user_agent="sqlmap/1.8"),
        event(1, ip=ATTACKER, user_agent="sqlmap/1.9"),
        event(2, ip="192.0.2.1", user_agent="python-requests/2.31 nikto"),  # highest severity wins
        event(3, ip="192.0.2.2", user_agent="-"),
        event(4, ip="192.0.2.3", user_agent="Mozilla/5.0"),
        event(5, ip="192.0.2.4"),  # no user agent field at all
        event(6, user_agent="sqlmap"),  # no IP
    ]
    findings = {(f.ip, f.details["match"]): f for f in detect_suspicious_user_agents(events, config)}
    assert set(findings) == {(ATTACKER, "sqlmap"), ("192.0.2.1", "nikto"), ("192.0.2.2", "empty user agent")}
    assert findings[(ATTACKER, "sqlmap")].count == 2
    assert "2 variants" in findings[(ATTACKER, "sqlmap")].description
    assert findings[("192.0.2.2", "empty user agent")].severity is Severity.LOW
    assert "without a User-Agent" in findings[("192.0.2.2", "empty user agent")].description


def test_empty_user_agent_can_be_ignored():
    cfg = config_from_dict({"rules": {"suspicious_user_agent": {"flag_empty": False}}})
    assert detect_suspicious_user_agents([event(0, ip=ATTACKER, user_agent="")], cfg) == []
    off = config_from_dict({"rules": {"suspicious_user_agent": {"enabled": False}}})
    assert detect_suspicious_user_agents([event(0, ip=ATTACKER, user_agent="sqlmap")], off) == []


def test_suspicious_requests(config):
    events = [
        event(0, ip=ATTACKER, path="/?id=1%20UNION%20SELECT%20password", status=200),
        event(1, ip=ATTACKER, path="/../../etc/passwd", status=404),
        event(2, ip=ATTACKER, path="/", user_agent="${jndi:ldap://x/a}", status=200),
        event(3, ip="192.0.2.9", path="/search?q=%3Cscript%3Ealert(1)", status=400),
        event(4, ip="192.0.2.10", path="/products?page=2", status=200),
        event(5, ip="192.0.2.11"),
    ]
    findings = {(f.ip, f.details["match"]): f for f in detect_suspicious_requests(events, config)}
    assert set(findings) == {
        (ATTACKER, "sql injection"),
        (ATTACKER, "path traversal"),
        (ATTACKER, "sensitive file probe"),
        (ATTACKER, "log4shell"),
        ("192.0.2.9", "cross-site scripting"),
    }
    assert findings[(ATTACKER, "log4shell")].severity is Severity.CRITICAL
    assert "answered with 200" in findings[(ATTACKER, "sql injection")].description
    assert "answered" not in findings[(ATTACKER, "path traversal")].description
    off = config_from_dict({"rules": {"suspicious_request": {"enabled": False}}})
    assert detect_suspicious_requests(events, off) == []


# --- error spikes --------------------------------------------------------------------


def test_error_spike(config):
    background = [event(i * 60, status=200) for i in range(30)]
    trickle = [event(i * 300, status=500) for i in range(6)]
    burst = [event(900 + i * 5, status=503, ip="10.0.0.1", path="/api") for i in range(30)]
    burst += [event(960 + i * 5, level="error", message="db down") for i in range(12)]
    (finding,) = detect_error_spikes(background + trickle + burst, config)
    assert finding.rule == "error_spike"
    assert finding.ip is None
    assert finding.details["peak_per_bucket"] >= 12
    # The tail of the burst (6 errors in the third minute) is below min_count, so it is not part of the spike.
    assert finding.details["error_kinds"]["503"] == 24
    assert finding.details["error_kinds"]["error"] == 12
    assert finding.details["top_ips"] == ["10.0.0.1"]


def test_error_spike_quiet_cases(config):
    assert detect_error_spikes([event(i, status=200) for i in range(10)], config) == []
    steady = [event(i * 6, status=500) for i in range(200)]  # constant ~10/min is the baseline, not a spike
    assert detect_error_spikes(steady, config) == []
    off = config_from_dict({"rules": {"error_spike": {"enabled": False}}})
    assert detect_error_spikes([event(i, status=500) for i in range(100)], off) == []


def test_error_spike_separate_runs(config):
    first = [event(i, status=500) for i in range(20)]
    second = [event(3600 + i, status=500) for i in range(20)]
    quiet = [event(i * 60, status=200) for i in range(70)]
    assert len(detect_error_spikes(first + second + quiet, config)) == 2


# --- orchestration -------------------------------------------------------------------


def test_run_detectors_sorts_by_severity(config):
    events = [
        *failures(8),
        event(300, ip=ATTACKER, action="accepted", user="admin"),
        *[event(i, ip="192.0.2.5", action="probe") for i in range(4)],
    ]
    findings = run_detectors(events, config)
    assert [f.rule for f in findings] == ["success_after_bruteforce", "brute_force", "ssh_probe"]
    assert set(RULES) >= {f.rule for f in findings}
