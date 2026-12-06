"""Compare two saved reports of the same host: what is new, fixed, still open.

Works on report.json (the source of truth), so any two saved reports can be
compared without the original scan data.

Honesty rule, the same as everywhere in ALBIZ: a finding missing from the newer
report is only called *resolved* when the module that produced it ran again and
every one of its checks completed. Otherwise it is *not re-checked*: absence of a
finding in an incomplete check is not evidence that the problem is gone.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


def finding_key(f: dict[str, Any]) -> tuple[str, str, str]:
    """Stable identity across scans (finding ids are random per scan)."""
    return (str(f.get("module_id", "")), str(f["category"]), str(f["affected_resource"]))


@dataclass(frozen=True)
class FindingChange:
    key: tuple[str, str, str]
    title: str
    severity: str
    old_severity: str | None = None  # set when the severity changed

    @property
    def label(self) -> str:
        sev = self.severity
        if self.old_severity and self.old_severity != self.severity:
            sev = f"{self.old_severity} -> {self.severity}"
        return f"[{sev}] {self.title} ({self.key[2]})"


@dataclass
class Comparison:
    old_id: str
    new_id: str
    old_date: str
    new_date: str
    same_host: bool
    risk_old: float
    risk_new: float
    coverage_old: float
    coverage_new: float
    verdict_old: str
    verdict_new: str
    new: list[FindingChange] = field(default_factory=list)
    resolved: list[FindingChange] = field(default_factory=list)
    not_rechecked: list[FindingChange] = field(default_factory=list)
    persisting: list[FindingChange] = field(default_factory=list)
    worse: list[FindingChange] = field(default_factory=list)  # persisting, severity went up
    checks_lost: list[str] = field(default_factory=list)  # completed before, not now
    checks_gained: list[str] = field(default_factory=list)

    @property
    def risk_delta(self) -> float:
        return round(self.risk_new - self.risk_old, 1)

    @property
    def coverage_delta(self) -> float:
        return round(self.coverage_new - self.coverage_old, 1)


def _completed_modules(report: dict[str, Any]) -> set[str]:
    """Modules that ran and whose every check completed (or did not apply)."""
    by_module: dict[str, list[str]] = {}
    for c in report.get("checks", []):
        by_module.setdefault(c["module_id"], []).append(c["state"])
    return {
        m
        for m, states in by_module.items()
        if all(s in ("completed", "not_applicable") for s in states)
    }


def _completed_checks(report: dict[str, Any]) -> dict[str, str]:
    return {
        c["check_id"]: c.get("title", c["check_id"])
        for c in report.get("checks", [])
        if c["state"] == "completed"
    }


def _change(f: dict[str, Any], old: dict[str, Any] | None = None) -> FindingChange:
    return FindingChange(
        finding_key(f), f["title"], f["severity"], old["severity"] if old else None
    )


def compare(a: dict[str, Any], b: dict[str, Any]) -> Comparison:
    """Compare two reports; the older one (by scan start) is the baseline."""
    old, new = sorted((a, b), key=lambda r: r["session"]["created_at"])
    o_find = {finding_key(f): f for f in old["findings"]}
    n_find = {finding_key(f): f for f in new["findings"]}
    complete_now = _completed_modules(new)

    c = Comparison(
        old_id=old["session"]["session_id"],
        new_id=new["session"]["session_id"],
        old_date=old["session"]["created_at"],
        new_date=new["session"]["created_at"],
        same_host=old["host"].get("hostname") == new["host"].get("hostname"),
        risk_old=float(old["assessment"]["risk_score"]),
        risk_new=float(new["assessment"]["risk_score"]),
        coverage_old=float(old["coverage"]["percent"]),
        coverage_new=float(new["coverage"]["percent"]),
        verdict_old=old["assessment"]["verdict_label"],
        verdict_new=new["assessment"]["verdict_label"],
    )
    for k, f in n_find.items():
        if k not in o_find:
            c.new.append(_change(f))
        else:
            ch = _change(f, o_find[k])
            c.persisting.append(ch)
            if SEVERITY_RANK[f["severity"]] > SEVERITY_RANK[o_find[k]["severity"]]:
                c.worse.append(ch)
    for k, f in o_find.items():
        if k in n_find:
            continue
        (c.resolved if k[0] in complete_now else c.not_rechecked).append(_change(f))

    o_checks, n_checks = _completed_checks(old), _completed_checks(new)
    c.checks_lost = sorted(o_checks[k] for k in o_checks.keys() - n_checks.keys())
    c.checks_gained = sorted(n_checks[k] for k in n_checks.keys() - o_checks.keys())

    def order(x: FindingChange) -> tuple[int, str]:
        return (-SEVERITY_RANK[x.severity], x.title)

    for lst in (c.new, c.resolved, c.not_rechecked, c.persisting, c.worse):
        lst.sort(key=order)
    return c


def load_report(folder: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    if not str(data.get("schema", "")).startswith("albiz.report/"):
        raise ValueError(f"{folder.name} is not an ALBIZ report")
    return data


def render_text(c: Comparison) -> str:
    def sign(v: float) -> str:
        return f"{v:+.0f}"  # same precision as the values shown next to it

    lines = [
        f"Baseline: {c.old_date[:19].replace('T', ' ')}  ({c.old_id[:8]})",
        f"Current:  {c.new_date[:19].replace('T', ' ')}  ({c.new_id[:8]})",
    ]
    if not c.same_host:
        lines.append("WARNING: the two reports are from different hosts.")
    lines += [
        "",
        f"Relative risk  {c.risk_old:.0f} -> {c.risk_new:.0f}  ({sign(c.risk_delta)})",
        f"Coverage       {c.coverage_old:.0f}% -> {c.coverage_new:.0f}%"
        f"  ({sign(c.coverage_delta)})",
        f"Verdict        {c.verdict_old} -> {c.verdict_new}",
    ]
    if c.coverage_delta < 0:
        lines.append("Coverage went down: a lower risk score may only mean less was checked.")
    sections = (
        ("New findings", c.new),
        ("Severity increased", c.worse),
        ("Resolved (re-checked with full coverage)", c.resolved),
        ("Not re-checked (module skipped or incomplete; NOT evidence of a fix)", c.not_rechecked),
        ("Still open", c.persisting),
    )
    for title, items in sections:
        lines += ["", f"{title}: {len(items)}"]
        lines += [f"  - {x.label}" for x in items]
    if c.checks_lost:
        lines += ["", "Checks completed before but not now:"]
        lines += [f"  - {t}" for t in c.checks_lost]
    if c.checks_gained:
        lines += ["", "Checks completed now but not before:"]
        lines += [f"  - {t}" for t in c.checks_gained]
    return "\n".join(lines)
