from datetime import UTC, datetime, timedelta, timezone

import pytest

from loghound.models import Evidence, Finding, Severity, to_utc
from tests.conftest import event


def test_severity_parse_and_order():
    assert Severity.parse("HIGH") is Severity.HIGH
    assert Severity.parse(" low ") is Severity.LOW
    assert Severity.parse(Severity.MEDIUM) is Severity.MEDIUM
    assert Severity.CRITICAL > Severity.HIGH > Severity.MEDIUM > Severity.LOW > Severity.INFO
    assert str(Severity.CRITICAL) == "critical"


def test_severity_parse_rejects_unknown():
    with pytest.raises(ValueError, match="unknown severity"):
        Severity.parse("urgent")


def test_to_utc_handles_naive_and_aware():
    naive = datetime(2026, 1, 1, 12, 0)
    assert to_utc(naive) == datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    karachi = datetime(2026, 1, 1, 17, 0, tzinfo=timezone(timedelta(hours=5)))
    assert to_utc(karachi) == datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"status": 500}, True),
        ({"status": 503}, True),
        ({"status": 404}, False),
        ({"level": "ERROR"}, True),
        ({"level": "fatal"}, True),
        ({"level": "warning"}, False),
        ({}, False),
    ],
)
def test_is_error(kwargs, expected):
    assert event(**kwargs).is_error is expected


def test_event_location():
    assert event(file="a.log", line_no=7).location == "a.log:7"


def test_finding_to_dict_and_sorting():
    first = event(0).timestamp
    low = Finding("r", Severity.LOW, "low", "d", first_seen=first)
    high_late = Finding("r", Severity.HIGH, "late", "d", first_seen=first + timedelta(minutes=5))
    high_early = Finding("r", Severity.HIGH, "early", "d", first_seen=first)
    no_time = Finding("r", Severity.HIGH, "none", "d")
    ordered = sorted([low, no_time, high_late, high_early], key=Finding.sort_key)
    assert [f.title for f in ordered] == ["early", "late", "none", "low"]

    high_early.evidence.append(Evidence("x.log:1", "line"))
    data = high_early.to_dict()
    assert data["severity"] == "high"
    assert data["first_seen"] == first.isoformat()
    assert data["last_seen"] is None
    assert data["evidence"] == [{"location": "x.log:1", "line": "line"}]
