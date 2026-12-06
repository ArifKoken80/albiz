"""Self-contained HTML rendering of a report.

Security: every value from the scan (file names, command lines, registry data)
can be attacker-controlled, so everything goes through ``html.escape``. The page
contains no script, loads nothing external and declares a CSP that forbids both.
"""

from __future__ import annotations

import json
from html import escape
from typing import Any

from albiz.ui import brand

# Same severity colours as the application (readable on pearl, >= 4.5:1).
SEV_COLORS = {
    "critical": "#a8261d",
    "high": "#b0480f",
    "medium": "#8a5a00",
    "low": "#2c639a",
    "informational": "#6e6a62",
}
STATE_COLORS = {"completed": "#2b7150", "not_applicable": "#6e6a62", "partial": "#8a5a00"}
PDF_MARK = "albiz-mark.png"  # image resource registered by the PDF writer

CSS = f"""
body{{font-family:Segoe UI,Arial,sans-serif;color:#1b2433;margin:32px auto;max-width:1100px;
background:{brand.PEARL};padding:0 24px}}
.head{{border-bottom:2px solid {brand.GOLD};padding-bottom:12px;margin-bottom:6px;background:none}}
.head td{{border:none;padding:0 14px 0 0;vertical-align:middle}}
h1{{margin:0 0 4px;font-size:26px;font-weight:600;color:{brand.INK}}}
.brand{{color:{brand.GOLD};font-size:11px;letter-spacing:3px;font-weight:600}}
h2{{border-bottom:1px solid {brand.GOLD_LIGHT};padding-bottom:4px;margin-top:28px;
font-size:19px;color:{brand.INK}}} h3{{margin:18px 0 4px;font-size:15px;color:{brand.INK}}}
.muted{{color:#6e6a62}} .box{{border:1px solid #e0d6c4;border-radius:8px;padding:12px 16px;
margin:10px 0;background:#fffdf9}} .big{{font-size:20px;font-weight:600;color:{brand.INK}}}
table{{border-collapse:collapse;width:100%;font-size:13px;background:#fffdf9}}
th,td{{border-bottom:1px solid #e9e1d2;text-align:left;padding:5px 6px;vertical-align:top}}
th{{background:#efe9de;color:#4f4b44}} .tag{{font-weight:600}}
pre{{white-space:pre-wrap;word-break:break-all;font-size:11px;background:#f3eee4;padding:8px;
border-radius:6px}}
.disclaimer{{border-left:4px solid {brand.GOLD};padding:8px 12px;background:#fbf5e8}}
"""


def e(v: Any) -> str:
    return escape("" if v is None else str(v), quote=True)


def _sev(s: str) -> str:
    return f'<span class="tag" style="color:{SEV_COLORS.get(s, "#101828")}">{e(s)}</span>'


def _state(s: str) -> str:
    return f'<span class="tag" style="color:{STATE_COLORS.get(s, "#b42318")}">{e(s)}</span>'


def _mark(for_pdf: bool) -> str:
    # Browsers get inline SVG markup (no external resource, CSP stays 'none');
    # Qt's PDF text engine cannot draw SVG, so it gets a PNG it registers itself.
    if for_pdf:
        return f"<img src='{PDF_MARK}' width='64' height='64'>"
    # inline SVG in HTML needs no namespace URL; keeps the page free of any http(s) string
    return brand.mark_svg(64).replace(' xmlns="http://www.w3.org/2000/svg"', "")


def render_html(r: dict[str, Any], for_pdf: bool = False) -> str:
    a, h, s, c = r["assessment"], r["host"], r["session"], r["coverage"]
    out: list[str] = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; "
        "style-src 'unsafe-inline'\">",
        f"<title>ALBIZ report - {e(h['hostname'])}</title><style>{CSS}</style></head><body>",
        "<table class='head'><tr><td width='72'>",
        _mark(for_pdf),
        "</td><td><div class='brand'>ALBIZ · INSPECT · DETECT · DEFEND</div>",
        f"<h1>Security assessment - {e(h['hostname'])}</h1></td></tr></table>",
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
