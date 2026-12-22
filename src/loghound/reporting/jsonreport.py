"""Machine-readable JSON report."""

from __future__ import annotations

import json

from loghound.analyzer import Report


def render_json(report: Report, indent: int | None = 2) -> str:
    return json.dumps(report.to_dict(), indent=indent, ensure_ascii=False) + "\n"
