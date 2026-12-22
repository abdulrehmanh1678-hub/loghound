from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from loghound.config import Config, load_config
from loghound.models import LogEvent

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
T0 = datetime(2026, 12, 21, 12, 0, 0, tzinfo=UTC)


@pytest.fixture
def config() -> Config:
    return load_config()


def event(seconds: float = 0, **kwargs: object) -> LogEvent:
    """Build a LogEvent ``seconds`` after T0. ``seconds=None`` gives no timestamp."""
    kwargs.setdefault("source", "test")
    kwargs.setdefault("raw", "raw line")
    kwargs.setdefault("line_no", 1)
    timestamp = None if seconds is None else T0 + timedelta(seconds=seconds)
    return LogEvent(timestamp=timestamp, **kwargs)  # type: ignore[arg-type]
