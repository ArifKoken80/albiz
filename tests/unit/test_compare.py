"""Comparing two saved reports (Phase 16)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from albiz.reporting.compare import compare, load_report, render_text


def finding(cat: str, sev: str, res: str = "r", module: str = "security_config") -> dict[str, Any]:
    return {"category": cat, "severity": sev, "title": f"{cat} title", "affected_resource": res,
            "module_id": module}  # fmt: skip


def check(cid: str, state: str = "completed", module: str = "security_config") -> dict[str, Any]:
    return {"check_id": f"{module}.{cid}", "module_id": module, "title": cid, "state": state}


def report(
    when: str,
    findings: list[dict[str, Any]],
    checks: list[dict[str, Any]],
    risk: float = 30,
    cov: float = 90,
    host: str = "TEST-HOST",
) -> dict[str, Any]:
    return {
        "schema": "albiz.report/1",
        "session": {"session_id": f"id-{when}", "created_at": f"2026-12-0{when}T10:00:00+00:00"},
        "host": {"hostname": host},
        "assessment": {"risk_score": risk, "verdict_label": "Scan incomplete"},
        "coverage": {"percent": cov},
        "findings": findings,
        "checks": checks,
    }


BASE_CHECKS = [check("lsa"), check("smb"), check("events", module="event_log")]


def test_new_resolved_persisting_and_worse() -> None:
    old = report("1", [finding("wdigest", "high"), finding("llmnr", "medium"),
                       finding("smb_signing", "low")], BASE_CHECKS, risk=40)  # fmt: skip
    new = report("2", [finding("smb_signing", "medium"), finding("smb1", "high")],
                 BASE_CHECKS, risk=25)  # fmt: skip
    c = compare(new, old)  # argument order does not matter: older is the baseline
    assert c.old_id == "id-1"
    assert [x.key[1] for x in c.new] == ["smb1"]
    assert {x.key[1] for x in c.resolved} == {"wdigest", "llmnr"}
    assert [x.key[1] for x in c.persisting] == ["smb_signing"]
    assert [x.label for x in c.worse] == ["[low -> medium] smb_signing title (r)"]
    assert c.risk_delta == -15
    assert c.not_rechecked == []


def test_missing_finding_in_incomplete_module_is_not_resolved() -> None:
    old = report("1", [finding("wdigest", "high"), finding("audit", "low", module="event_log")],
                 BASE_CHECKS)  # fmt: skip
    partial = [check("lsa"), check("smb", "permission_denied"), check("events", module="event_log")]
    new = report("2", [], partial)
    c = compare(old, new)
    assert [x.key[1] for x in c.not_rechecked] == ["wdigest"]  # its module was incomplete
    assert [x.key[1] for x in c.resolved] == ["audit"]
    assert c.checks_lost == ["smb"]
    text = render_text(c)
    assert "NOT evidence of a fix" in text


def test_module_not_run_is_not_resolved() -> None:
    old = report("1", [finding("audit", "low", module="event_log")], BASE_CHECKS)
    new = report("2", [], [check("lsa"), check("smb")])  # event_log not run at all
    assert [x.key[1] for x in compare(old, new).not_rechecked] == ["audit"]


def test_coverage_drop_and_host_mismatch_are_called_out() -> None:
    old = report("1", [], BASE_CHECKS, cov=95)
    new = report("2", [], BASE_CHECKS, cov=60, host="OTHER")
    text = render_text(compare(old, new))
    assert "different hosts" in text
    assert "less was checked" in text


def test_same_category_on_different_resources_are_distinct() -> None:
    old = report("1", [finding("autorun", "medium", "A")], BASE_CHECKS)
    new = report("2", [finding("autorun", "medium", "B")], BASE_CHECKS)
    c = compare(old, new)
    assert len(c.new) == 1 and len(c.resolved) == 1


def test_load_report_rejects_non_reports(tmp_path: Path) -> None:
    (tmp_path / "report.json").write_text('{"schema": "x"}', encoding="utf-8")
    with pytest.raises(ValueError):
        load_report(tmp_path)


def test_cli_compare(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from albiz.__main__ import _compare

    a, b = tmp_path / "a", tmp_path / "b"
    for d, r in ((a, report("1", [finding("x", "high")], BASE_CHECKS)),
                 (b, report("2", [], BASE_CHECKS))):  # fmt: skip
        d.mkdir()
        (d / "report.json").write_text(json.dumps(r), encoding="utf-8")
    assert _compare(a, b) == 0
    assert "Resolved (re-checked with full coverage): 1" in capsys.readouterr().out
    assert _compare(a, tmp_path / "missing") == 2


def test_inputs_not_mutated() -> None:
    old = report("1", [finding("x", "high")], BASE_CHECKS)
    snapshot = copy.deepcopy(old)
    compare(old, report("2", [], BASE_CHECKS))
    assert old == snapshot
