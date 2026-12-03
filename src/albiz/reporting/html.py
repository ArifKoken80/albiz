"""Self-contained HTML rendering of a report.

Security: every value from the scan (file names, command lines, registry data)
can be attacker-controlled, so everything goes through ``html.escape``. The page
contains no script, loads nothing external and declares a CSP that forbids both.
"""

from __future__ import annotations

import json
from html import escape
from typing import Any

SEV_COLORS = {
    "critical": "#b42318",
    "high": "#c4320a",
    "medium": "#b54708",
    "low": "#3b7a57",
    "informational": "#475467",
}
STATE_COLORS = {"completed": "#3b7a57", "not_applicable": "#475467", "partial": "#b54708"}

CSS = """
body{font-family:Segoe UI,Arial,sans-serif;color:#101828;margin:32px;max-width:1100px}
h1{margin:0 0 4px;font-size:26px} h2{border-bottom:2px solid #e4e7ec;padding-bottom:4px;
margin-top:28px;font-size:19px} h3{margin:18px 0 4px;font-size:15px}
.muted{color:#667085} .box{border:1px solid #e4e7ec;border-radius:8px;padding:12px 16px;
margin:10px 0;background:#f9fafb} .big{font-size:20px;font-weight:600}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{border-bottom:1px solid #e4e7ec;text-align:left;padding:5px 6px;vertical-align:top}
th{background:#f2f4f7} .tag{font-weight:600} pre{white-space:pre-wrap;word-break:break-all;
font-size:11px;background:#f2f4f7;padding:8px;border-radius:6px}
.disclaimer{border-left:4px solid #b54708;padding:8px 12px;background:#fffaeb}
"""


def e(v: Any) -> str:
    return escape("" if v is None else str(v), quote=True)


def _sev(s: str) -> str:
    return f'<span class="tag" style="color:{SEV_COLORS.get(s, "#101828")}">{e(s)}</span>'


def _state(s: str) -> str:
    return f'<span class="tag" style="color:{STATE_COLORS.get(s, "#b42318")}">{e(s)}</span>'


def render_html(r: dict[str, Any]) -> str:
    a, h, s, c = r["assessment"], r["host"], r["session"], r["coverage"]
    out: list[str] = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; "
        "style-src 'unsafe-inline'\">",
        f"<title>ALBIZ report - {e(h['hostname'])}</title><style>{CSS}</style></head><body>",
        f"<h1>ALBIZ security assessment - {e(h['hostname'])}</h1>",
        f"<div class='muted'>Session {e(s['session_id'])} · {e(s['profile'])} profile · "
        f"{e(s['mode'])} · state {e(s['state'])} · authorized by {e(s['authorized_by'])} at "
        f"{e(s['authorized_at'])} · generated {e(r['generated_at'])} · ALBIZ "
        f"{e(r['albiz_version'])} · rules {e(r['rule_set'])}</div>",
        f"<p class='disclaimer'>{e(r['disclaimer'])}</p>",
        "<h2>Assessment</h2><table class='kpis'><tr><th>Verdict</th><th>Relative risk</th>"
        "<th>Confidence</th><th>Weighted coverage</th><th>Findings</th></tr><tr>",
        f"<td class='big'>{e(a['verdict_label'])}</td>",
        f"<td class='big'>{e(a['risk_score'])}/100</td>",
        f"<td class='big'>{e(a['confidence'])}</td><td class='big'>{e(c['percent'])}%</td>",
        f"<td class='big'>{e(a['counts']['findings'])}</td></tr></table><div class='box'>",
        f"<p>{e(a['explanation'])}</p></div>",
    ]
    if a["factors"]:
        out.append(
            "<h3>Risk factors</h3><table><tr><th>Factor</th><th>Contribution</th>"
            "<th>Explanation</th></tr>"
        )
        out += [
            f"<tr><td>{e(f['name'])}</td><td>+{e(f['contribution'])}</td>"
            f"<td>{e(f['explanation'])}</td></tr>"
            for f in a["factors"]
        ]
        out.append("</table>")
    out.append(f"<h2>Coverage</h2><p>{e(c['explanation'])}</p>")
    if c["gaps"]:
        out.append("<table><tr><th>Check</th><th>State</th><th>Lost</th><th>Reason</th></tr>")
        out += [
            f"<tr><td>{e(g['check_id'])} - {e(g['title'])}</td><td>{_state(g['state'])}</td>"
            f"<td>{e(g['lost_percent'])}%</td><td>{e(g['reason'])}</td></tr>"
            for g in c["gaps"]
        ]
        out.append("</table>")

    out.append(f"<h2>Findings ({len(r['findings'])})</h2>")
    if not r["findings"]:
        out.append(
            "<p>No findings in the checks that completed. See coverage above for what "
            "was not checked.</p>"
        )
    for i, f in enumerate(r["findings"], 1):
        out += [
            f"<h3>{i}. {_sev(f['severity'])} · {e(f['title'])}</h3>",
            f"<div class='muted'>{e(f['kind'])} · confidence {e(f['confidence'])} · "
            f"{e(f['category'])} · module {e(f['module_id'])} · resource "
            f"{e(f['affected_resource'])}</div>",
            f"<p>{e(f['description'])}</p><p><b>Why it matters:</b> {e(f['explanation'])}</p>",
            f"<p><b>Recommended action:</b> {e(f['recommended_action'])}</p>",
        ]
        for ev in f["evidence"]:
            data = json.dumps(ev.get("data", {}), indent=1, ensure_ascii=False)[:4000]
            out.append(
                f"<div class='muted'>Evidence {e(ev['source'])}: {e(ev['description'])}"
                f"{' · sha256 ' + e(ev['sha256']) if ev.get('sha256') else ''}</div>"
                f"<pre>{e(data)}</pre>"
            )

    out.append(
        "<h2>All checks</h2><table><tr><th>Check</th><th>State</th><th>Items</th>"
        "<th>Reason</th></tr>"
    )
    for ch in r["checks"]:
        items = (
            f"{ch['items_inspected']}/{ch['items_total']}"
            if ch.get("items_total") is not None
            else ""
        )
        out.append(
            f"<tr><td>{e(ch['check_id'])} - {e(ch['title'])}</td>"
            f"<td>{_state(ch['state'])}</td><td>{e(items)}</td>"
            f"<td>{e(ch['reason'])}</td></tr>"
        )
    out.append("</table><h2>Host</h2><table>")
    out += [f"<tr><th>{e(k)}</th><td>{e(v)}</td></tr>" for k, v in h.items()]
    out.append(
        "</table><p class='muted'>Integrity: SHA-256 hashes of every report file are "
        "listed in SHA256SUMS next to this file. Verify with "
        "<code>albiz --verify-report &lt;folder&gt;</code>.</p></body></html>"
    )
    return "\n".join(out)
