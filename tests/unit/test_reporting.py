"""Reporting (Phase 10): model, HTML escaping, bundle integrity, history, pages."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from tests.unit.test_risk import DONE, cov, finding, result, session

from albiz.domain.enums import Confidence, CoverageState, FindingKind, Severity
from albiz.domain.models import Evidence
from albiz.reporting.history import ScanHistory
from albiz.reporting.html import render_html
from albiz.reporting.model import DISCLAIMER, REPORT_SCHEMA, build_report
from albiz.reporting.writer import SUMS, verify_bundle, write_bundle

XSS = "<script>alert(1)</script>"


def sample(title_extra: str = "") -> Any:
    ev = Evidence(source="registry", collector="startup", description=f"run key {XSS}")
    hi = finding(
        "startup_run",
        Severity.HIGH,
        Confidence.MEDIUM,
        FindingKind.MISCONFIGURATION,
        res=f"HKCU\\Run\\{XSS}{title_extra}",
        ev=ev,
    )
    lo = finding("net_listen", Severity.LOW, Confidence.HIGH, FindingKind.MISCONFIGURATION)
    return session(
        result("startup", [cov("startup", "run", DONE)], [lo, hi], [ev]),
        result("network", [cov("network", "ports", CoverageState.PERMISSION_DENIED)]),
    )


class TestModel:
    def test_structure(self) -> None:
        d = build_report(sample())
        assert d["schema"] == REPORT_SCHEMA and d["disclaimer"] == DISCLAIMER
        assert [f["severity"] for f in d["findings"]] == ["high", "low"]
        assert d["findings"][0]["evidence"][0]["collector"] == "startup"
        assert d["findings"][0]["module_id"] == "startup"
        assert d["coverage"]["gaps"][0]["state"] == "permission_denied"
        assert d["assessment"]["counts"]["findings"] == 2
        assert "clean" not in d["assessment"]["verdict_label"].lower()
        json.dumps(d)  # serialisable

    def test_never_says_clean(self) -> None:
        d = build_report(session(result("inventory", [cov("inventory", "a", DONE)])))
        text = render_html(d).lower()
        assert "never declares a system clean" in text
        assert "system is clean" not in text


class TestHtml:
    def test_escapes_everything(self) -> None:
        html = render_html(build_report(sample()))
        assert XSS not in html
        assert "&lt;script&gt;" in html
        assert "<script" not in html.lower()
        assert "Content-Security-Policy" in html

    def test_self_contained(self) -> None:
        html = render_html(build_report(sample()))
        for bad in ("http://", "https://", "<link", "src="):
            assert bad not in html

    def test_brand_mark_inline_in_html_and_image_in_pdf(self) -> None:
        from albiz.reporting.html import PDF_MARK

        d = build_report(sample())
        html = render_html(d)
        assert "<svg" in html and 'aria-label="ALBIZ"' in html
        assert PDF_MARK not in html
        pdf_html = render_html(d, for_pdf=True)
        assert f"src='{PDF_MARK}'" in pdf_html and "<svg" not in pdf_html
        assert "default-src 'none'" in html  # CSP not loosened for the logo


class TestBundle:
    def test_write_and_verify(self, tmp_path: Path) -> None:
        b = write_bundle(sample(), tmp_path, pdf=False)
        assert set(b.files) == {"report.json", "report.html", "session.json"}
        assert (b.folder / SUMS).is_file()
        assert set(verify_bundle(b.folder).values()) == {"ok"}
        data = json.loads((b.folder / "report.json").read_text(encoding="utf-8"))
        assert data["session"]["session_id"] == b.data["session"]["session_id"]

    def test_tamper_detected(self, tmp_path: Path) -> None:
        b = write_bundle(sample(), tmp_path, pdf=False)
        p = b.folder / "report.json"
        p.write_text(p.read_text(encoding="utf-8").replace("high", "low"), encoding="utf-8")
        (b.folder / "report.html").unlink()
        (b.folder / "extra.txt").write_text("x", encoding="utf-8")
        r = verify_bundle(b.folder)
        assert r == {
            "report.json": "modified",
            "report.html": "missing",
            "session.json": "ok",
            "extra.txt": "unlisted",
        }

    def test_path_traversal_rejected(self, tmp_path: Path) -> None:
        b = write_bundle(sample(), tmp_path, pdf=False)
        with (b.folder / SUMS).open("a", encoding="utf-8") as fh:
            fh.write(f"{'0' * 64}  ../outside.txt\n{'0' * 64}  ..\\x\n")
        r = verify_bundle(b.folder)
        assert r["../outside.txt"] == "invalid name" and r["..\\x"] == "invalid name"

    def test_missing_sums(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            verify_bundle(tmp_path)

    def test_pdf(self, qapp: Any, tmp_path: Path) -> None:
        b = write_bundle(sample(), tmp_path, pdf=True)
        assert not b.notes, b.notes
        pdf = b.folder / "report.pdf"
        assert pdf.read_bytes()[:5] == b"%PDF-"
        assert "report.pdf" in b.files and verify_bundle(b.folder)["report.pdf"] == "ok"


class TestHistory:
    def test_record_list_rebuild(self, tmp_path: Path) -> None:
        h = ScanHistory(tmp_path)
        b1 = write_bundle(sample(), tmp_path, pdf=False)
        h.record(b1.data, b1.folder)
        b2 = write_bundle(sample("2"), tmp_path, pdf=False)
        h.record(b2.data, b2.folder)
        assert len(h.list()) == 2
        h.path.unlink()
        assert {e.report_dir for e in h.list()} == {b1.folder.name, b2.folder.name}

    def test_corrupt_report_skipped(self, tmp_path: Path) -> None:
        (tmp_path / "bad").mkdir()
        (tmp_path / "bad" / "report.json").write_text("{not json", encoding="utf-8")
        assert ScanHistory(tmp_path).rebuild() == 0


class TestPages:
    def test_findings_page(self, qtbot: Any) -> None:
        from albiz.ui.pages.findings import FindingsPage

        p = FindingsPage()
        qtbot.addWidget(p)
        p.apply_scan(sample())
        assert p.table.rowCount() == 2
        assert XSS not in p.details.toHtml()
        p.filter.setCurrentIndex(p.filter.findData(Severity.HIGH))
        assert p.table.rowCount() == 1

    def test_risk_page(self, qtbot: Any) -> None:
        from albiz.ui.pages.risk import RiskPage

        p = RiskPage()
        qtbot.addWidget(p)
        p.apply_scan(sample())
        assert p.factors.rowCount() >= 1 and p.gaps.rowCount() == 1

    def test_reports_page(self, qtbot: Any, tmp_path: Path) -> None:
        from albiz.ui.pages.reports import ReportsPage

        p = ReportsPage(tmp_path)
        qtbot.addWidget(p)
        assert p.verify_selected() is None
        b = p.save(sample())
        assert b is not None and p.table.rowCount() == 1
        assert set((p.verify_selected() or {}).values()) == {"ok"}
        (b.folder / "report.json").write_text("{}", encoding="utf-8")
        assert (p.verify_selected() or {})["report.json"] == "modified"
        assert "FAILED" in p.status.text()


class TestSavedSession:
    def test_latest_session_round_trips(self, tmp_path: Path) -> None:
        from albiz.reporting.writer import SESSION, load_latest_session

        assert load_latest_session(tmp_path / "none") is None
        first = write_bundle(sample(), tmp_path, pdf=False)
        s = sample("2")
        s = s.model_copy(update={"finished_at": datetime(2030, 1, 1, tzinfo=UTC)})
        write_bundle(s, tmp_path, pdf=False)
        loaded = load_latest_session(tmp_path)
        assert loaded == s
        assert verify_bundle(first.folder)[SESSION] == "ok"

    def test_tampered_session_is_skipped(self, tmp_path: Path) -> None:
        from albiz.reporting.writer import SESSION, load_latest_session

        b = write_bundle(sample(), tmp_path, pdf=False)
        path = b.folder / SESSION
        path.write_text(path.read_text(encoding="utf-8").replace("high", "low"), "utf-8")
        assert load_latest_session(tmp_path) is None
