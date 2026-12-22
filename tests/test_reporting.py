import io
import json

import pytest

from loghound.analyzer import FileSummary, Report, analyze_events
from loghound.models import Evidence, Finding, Severity
from loghound.reporting import render_html, render_json, render_terminal
from loghound.reporting.terminal import use_color
from tests.conftest import T0, event


@pytest.fixture
def report() -> Report:
    finding = Finding(
        rule="suspicious_request",
        severity=Severity.CRITICAL,
        title="Possible <script> attempt from 192.0.2.1",
        description="1 request matching the 'x' pattern & more.",
        ip="192.0.2.1",
        count=1,
        first_seen=T0,
        last_seen=T0,
        evidence=[Evidence("access.log:3", 'GET /?q=<script>alert("x")</script>')],
    )
    low = Finding(rule="ssh_probe", severity=Severity.LOW, title="Probe", description="d", ip="192.0.2.2", count=3)
    return Report(
        files=[FileSummary("access.log", "access", 10, 9, 0, 1)],
        findings=[finding, low],
        events=9,
        start=T0,
        end=T0,
        top_ips=[("192.0.2.1", 5)],
    )


class FakeTTY(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_use_color(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert use_color(FakeTTY()) is True
    assert use_color(io.StringIO()) is False
    assert use_color(io.StringIO(), requested=True) is True
    monkeypatch.setenv("NO_COLOR", "1")
    assert use_color(FakeTTY()) is False


def test_terminal_plain(report):
    out = io.StringIO()
    render_terminal(report, out, color=False)
    text = out.getvalue()
    assert "\033[" not in text
    assert "[CRITICAL]" in text
    assert "Findings: 2   (critical: 1  low: 1)" in text
    assert "1 unparsed" in text
    assert "Most active IPs" in text
    assert "access.log:3" not in text  # evidence only in verbose mode


def test_terminal_color_and_verbose(report):
    out = io.StringIO()
    render_terminal(report, out, color=True, verbose=True)
    text = out.getvalue()
    assert "\033[1;97;41m" in text
    assert "access.log:3" in text


def test_terminal_empty_report(report):
    empty = report.filtered(Severity.CRITICAL)
    empty.findings.clear()
    empty.top_ips.clear()
    empty.start = empty.end = None
    out = io.StringIO()
    render_terminal(empty, out, color=False)
    assert "Nothing suspicious found" in out.getvalue()


def test_json_report(report):
    data = json.loads(render_json(report))
    assert data["tool"] == "loghound"
    assert data["summary"]["findings"] == 2
    assert data["summary"]["by_severity"]["critical"] == 1
    assert data["summary"]["by_severity"]["high"] == 0
    assert data["files"][0]["malformed"] == 1
    assert data["top_ips"] == [{"ip": "192.0.2.1", "events": 5}]
    assert data["findings"][0]["evidence"][0]["location"] == "access.log:3"


def test_html_report_escapes_log_content(report):
    html = render_html(report)
    assert html.startswith("<!DOCTYPE html>")
    assert "<script>" not in html
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in html
    assert "Possible &lt;script&gt; attempt" in html
    assert "&amp; more" in html
    assert "<b>1</b><span>critical</span>" in html


def test_html_report_without_findings(report, config):
    html = render_html(report.filtered(Severity.CRITICAL))
    assert html.count('class="finding"') == 1
    nothing = analyze_events([], [], config)
    assert "Nothing suspicious found" in render_html(nothing)


def test_report_filtered_and_highest(report):
    assert report.highest_severity() is Severity.CRITICAL
    high_only = report.filtered(Severity.HIGH)
    assert [f.severity for f in high_only.findings] == [Severity.CRITICAL]
    assert high_only.generated_at == report.generated_at


def test_analyze_events_summary(config):
    events = [event(10, ip="192.0.2.1"), event(None, ip="192.0.2.1"), event(0, ip="192.0.2.2")]
    report = analyze_events(events, [], config)
    assert report.events == 3
    assert report.start == T0
    assert report.top_ips[0] == ("192.0.2.1", 2)
    assert report.highest_severity() is None
