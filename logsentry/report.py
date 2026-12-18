"""Write alerts out as terminal text, JSON or a self-contained HTML page.

Log lines are written by whoever sent the traffic, so they are untrusted.
Every value that reaches the HTML report goes through ``html.escape``;
an attacker who puts ``<script>`` in a URL gets it shown as text, not run.
"""

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime

from .rules import SEVERITY_ORDER, Alert

ATTACK_URL = "https://attack.mitre.org/techniques/{}/"


def _attack_url(technique: str) -> str:
    return ATTACK_URL.format(technique.replace(".", "/"))


def _fmt(ts: datetime) -> str:
    return ts.strftime("%d %b %Y %H:%M:%S")


def _when(a: Alert) -> str:
    if a.first_seen == a.last_seen:
        return _fmt(a.first_seen)
    same_day = a.first_seen.date() == a.last_seen.date()
    end = a.last_seen.strftime("%H:%M:%S") if same_day else _fmt(a.last_seen)
    return f"{_fmt(a.first_seen)} to {end}"


# --- terminal ---------------------------------------------------------------

_COLOURS = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m"}
_RESET = "\033[0m"


def to_text(alerts: list[Alert], stats: dict, colour: bool = False) -> str:
    lines = [f"LogSentry scanned {stats['files']} file(s), {stats['lines_matched']} events."]
    if not alerts:
        lines.append("No alerts. Nothing crossed a detection threshold.")
        return "\n".join(lines)

    counts = Counter(a.severity for a in alerts)
    lines.append(", ".join(f"{counts[s]} {s}" for s in sorted(counts, key=lambda s: -SEVERITY_ORDER[s])))
    lines.append("")
    for a in alerts:
        tag = f"[{a.severity.upper()}]"
        if colour:
            tag = f"{_COLOURS[a.severity]}{tag}{_RESET}"
        lines.append(f"{tag} {a.title}: {a.subject}  ({a.attack_id})")
        lines.append(f"    {_when(a)}")
        lines.append(f"    {a.summary}")
        for e in a.evidence[:2]:
            lines.append(f"    > {e.origin}  {e.raw[:140]}")
        lines.append("")
    return "\n".join(lines).rstrip()


# --- JSON -------------------------------------------------------------------


def to_json(alerts: list[Alert], stats: dict) -> str:
    return json.dumps({"stats": stats, "alerts": [a.to_dict() for a in alerts]}, indent=2)


# --- HTML -------------------------------------------------------------------

_CSS = """
:root{--ink:#1b2430;--muted:#5b6573;--rule:#dde1e6;--paper:#ffffff;--band:#f4f6f8;
--critical:#9b1c1c;--high:#c2410c;--medium:#a16207;--low:#3f5f7a}
*{box-sizing:border-box}
body{margin:0;background:var(--band);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,Ubuntu,sans-serif}
main{max-width:1080px;margin:0 auto;padding:40px 24px 64px}
header{margin-bottom:28px}
h1{font-size:28px;line-height:1.2;margin:0 0 6px;letter-spacing:-.01em}
.meta{color:var(--muted);margin:0}
.totals{display:flex;flex-wrap:wrap;gap:28px;margin:24px 0 8px;padding:0;list-style:none}
.totals li{display:flex;align-items:baseline;gap:8px}
.totals b{font-size:30px;font-variant-numeric:tabular-nums}
.totals .critical b{color:var(--critical)}.totals .high b{color:var(--high)}
.totals .medium b{color:var(--medium)}.totals .low b{color:var(--low)}
table{width:100%;table-layout:fixed;border-collapse:collapse;background:var(--paper);border:1px solid var(--rule)}
th,td{text-align:left;vertical-align:top;padding:12px 14px;border-bottom:1px solid var(--rule)}
th{font-size:13px;font-weight:600;color:var(--muted);background:var(--band)}
tr:last-child td{border-bottom:0}
.sev{display:inline-block;min-width:74px;padding:2px 8px;border-radius:3px;font-size:12px;font-weight:700;color:#fff;text-align:center;text-transform:capitalize}
.sev.critical{background:var(--critical)}.sev.high{background:var(--high)}
.sev.medium{background:var(--medium)}.sev.low{background:var(--low)}
.subject{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:14px}
.when{color:var(--muted);font-size:13px}
.title{font-weight:600}
.summary{margin:2px 0 0}
details{margin-top:8px}
summary{cursor:pointer;color:var(--low);font-size:13px}
pre{margin:8px 0 0;padding:10px 12px;background:#0f1720;color:#e6edf3;border-radius:4px;white-space:pre-wrap;overflow-wrap:anywhere;font-size:12.5px;line-height:1.5}
pre span{color:#8b98a5}
a{color:var(--low)}
.empty{background:var(--paper);border:1px solid var(--rule);padding:28px;font-size:17px}
footer{margin-top:28px;color:var(--muted);font-size:13px}
@media (max-width:760px){thead,colgroup{display:none}table,tbody{display:block;width:100%}.totals{gap:18px}tr,td{display:block}td{border:0;padding:6px 14px;width:auto!important}
tr{border-bottom:1px solid var(--rule);padding:8px 0}table{table-layout:auto}}
"""


def to_html(alerts: list[Alert], stats: dict) -> str:
    e = html.escape
    counts = Counter(a.severity for a in alerts)
    totals = "".join(
        f'<li class="{s}"><b>{counts.get(s, 0)}</b> {s}</li>' for s in ("critical", "high", "medium", "low")
    )

    if alerts:
        rows = []
        for a in alerts:
            evidence = "\n".join(f"<span>{e(ev.origin)}</span>  {e(ev.raw)}" for ev in a.evidence)
            more = f" (showing {len(a.evidence)} of {a.count})" if a.count > len(a.evidence) else ""
            rows.append(
                "<tr>"
                f'<td><span class="sev {a.severity}">{a.severity}</span></td>'
                f'<td><div class="title">{e(a.title)}</div><p class="summary">{e(a.summary)}</p>'
                f"<details><summary>Evidence{more}</summary><pre>{evidence}</pre></details></td>"
                f'<td class="subject">{e(a.subject)}</td>'
                f'<td class="when">{e(_when(a))}</td>'
                f'<td><a href="{e(_attack_url(a.attack_id))}" target="_blank" rel="noopener">{e(a.attack_id)}</a></td>'
                "</tr>"
            )
        body = (
            "<table><colgroup><col style=\"width:104px\"><col><col style=\"width:150px\"><col style=\"width:150px\"><col style=\"width:96px\"></colgroup><thead><tr><th>Severity</th><th>Alert</th><th>Source</th><th>When</th><th>ATT&amp;CK</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
        )
    else:
        body = '<p class="empty">No alerts. Nothing in these logs crossed a detection threshold.</p>'

    span = ""
    if stats.get("first_event") and stats.get("last_event"):
        span = f" covering {e(stats['first_event'])} to {e(stats['last_event'])}"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>LogSentry report</title>
<style>{_CSS}</style>
</head>
<body>
<main>
<header>
<h1>LogSentry report</h1>
<p class="meta">{stats['files']} file(s), {stats['lines_matched']} events{span}. Generated {e(stats['generated'])}.</p>
<ul class="totals">{totals}</ul>
</header>
{body}
<footer>Techniques link to MITRE ATT&amp;CK. Thresholds: {e(stats['thresholds'])}.</footer>
</main>
</body>
</html>
"""
