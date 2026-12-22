"""Self-contained HTML report (no external assets, safe to email or archive)."""

from __future__ import annotations

from datetime import datetime
from html import escape

from loghound.analyzer import Report
from loghound.models import Severity

_CSS = """
:root{--bg:#0f1419;--panel:#161d26;--line:#263241;--text:#e6edf3;--muted:#8b98a8;
--critical:#ff4d6d;--high:#ff8c42;--medium:#f2c94c;--low:#4fc3f7;--info:#9aa5b1}
*{box-sizing:border-box}
body{margin:0;font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text)}
main{max-width:1100px;margin:0 auto;padding:32px 20px 64px}
h1{margin:0 0 4px;font-size:28px}h2{margin:36px 0 12px;font-size:19px}
.muted{color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-top:20px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card b{display:block;font-size:26px}
.card span{color:var(--muted);font-size:13px;text-transform:uppercase;letter-spacing:.04em}
.finding{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--sev);
border-radius:10px;padding:14px 18px;margin:12px 0}
.finding h3{margin:0 0 6px;font-size:16px}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:700;
text-transform:uppercase;background:var(--sev);color:#111;margin-right:8px;vertical-align:1px}
.meta{color:var(--muted);font-size:13px;margin-top:6px}
details{margin-top:8px}summary{cursor:pointer;color:var(--muted);font-size:13px}
pre{background:#0b0f14;border:1px solid var(--line);border-radius:8px;padding:10px;overflow:auto;
font:12px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre-wrap;word-break:break-all}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);
border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);font-size:14px}
th{color:var(--muted);font-weight:600}
tr:last-child td{border-bottom:0}
code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
footer{margin-top:40px;color:var(--muted);font-size:13px}
"""


def _t(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S UTC") if value else "-"


def _sev_var(severity: Severity) -> str:
    return f"var(--{severity.name.lower()})"


def render_html(report: Report, title: str = "loghound report") -> str:
    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>{escape(title)}</title><style>{_CSS}</style></head><body><main>",
        f"<h1>{escape(title)}</h1>",
        f'<div class="muted">Generated {_t(report.generated_at)} by loghound {escape(report.version)}'
        f" &middot; logs from {_t(report.start)} to {_t(report.end)}</div>",
        '<div class="cards">',
        f'<div class="card"><b>{report.events:,}</b><span>events</span></div>',
        f'<div class="card"><b>{len(report.findings)}</b><span>findings</span></div>',
    ]
    for name, count in report.severity_counts().items():
        if count:
            style = f"border-top:3px solid var(--{name})"
            parts.append(f'<div class="card" style="{style}"><b>{count}</b><span>{name}</span></div>')
    parts.append("</div>")

    parts.append("<h2>Findings</h2>")
    if not report.findings:
        parts.append('<p class="muted">Nothing suspicious found with the current rules.</p>')
    for finding in report.findings:
        parts.append(f'<section class="finding" style="--sev:{_sev_var(finding.severity)}">')
        parts.append(f'<h3><span class="badge">{escape(str(finding.severity))}</span>{escape(finding.title)}</h3>')
        parts.append(f"<div>{escape(finding.description)}</div>")
        parts.append(
            f'<div class="meta">rule <code>{escape(finding.rule)}</code> &middot; {finding.count} events'
            f" &middot; {_t(finding.first_seen)} &rarr; {_t(finding.last_seen)}</div>"
        )
        if finding.evidence:
            lines = "\n".join(f"{e.location}: {e.line}" for e in finding.evidence)
            summary = f"Evidence ({len(finding.evidence)} lines)"
            parts.append(f"<details><summary>{summary}</summary><pre>{escape(lines)}</pre></details>")
        parts.append("</section>")

    headers = "".join(f"<th>{h}</th>" for h in ("File", "Format", "Lines", "Events", "Unparsed"))
    parts.append(f"<h2>Input files</h2><table><tr>{headers}</tr>")
    for f in report.files:
        parts.append(
            f"<tr><td><code>{escape(f.path)}</code></td><td>{escape(f.format)}</td>"
            f"<td>{f.lines:,}</td><td>{f.events:,}</td><td>{f.malformed:,}</td></tr>"
        )
    parts.append("</table>")

    if report.top_ips:
        parts.append("<h2>Most active IPs</h2><table><tr><th>IP</th><th>Events</th></tr>")
        for ip, count in report.top_ips:
            parts.append(f"<tr><td><code>{escape(ip)}</code></td><td>{count:,}</td></tr>")
        parts.append("</table>")

    link = '<a href="https://github.com/abdulrehmanh1678-hub/loghound" style="color:inherit">loghound</a>'
    parts.append(f"<footer>Generated by {link}.</footer>")
    parts.append("</main></body></html>")
    return "\n".join(parts) + "\n"
