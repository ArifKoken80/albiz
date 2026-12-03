"""Coverage and risk engines (Phase 9). Synthetic sessions only."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from tests.fakes import SCENARIOS

from albiz.application.coverage import (
    MODULE_WEIGHTS,
    PARTIAL_WITHOUT_COUNTS,
    assess_coverage,
    credit,
)
from albiz.application.risk import (
    CRITICAL_FLOOR,
    DETECTION_FLOOR,
    assess_risk,
    finding_points,
)
from albiz.domain.enums import (
    AssessmentVerdict,
    Confidence,
    CoverageState,
    FindingKind,
    ScanProfileKind,
    SessionState,
    Severity,
)
from albiz.domain.models import (
    CoverageRecord,
    Evidence,
    Finding,
    ModuleResult,
    ScanProfile,
    ScanSession,
)
from albiz.platform.windows.adapter import WindowsPlatformAdapter

T = datetime(2026, 12, 3, tzinfo=UTC)


def cov(
    mid: str,
    cid: str,
    state: CoverageState,
    weight: float = 1.0,
    total: int | None = None,
    inspected: int | None = None,
) -> CoverageRecord:
    reason = "" if state is CoverageState.COMPLETED else "synthetic"
    return CoverageRecord(
        check_id=f"{mid}.{cid}",
        module_id=mid,
        title=cid,
        state=state,
        weight=weight,
        reason=reason,
        items_total=total,
        items_inspected=inspected,
    )


def finding(
    cat: str,
    sev: Severity,
    conf: Confidence,
    kind: FindingKind,
    res: str = "r",
    ev: Evidence | None = None,
) -> Finding:
    return Finding(
        title=f"{cat} {sev.value}",
        description="d",
        category=cat,
        kind=kind,
        severity=sev,
        confidence=conf,
        detection_source="t",
        affected_resource=res,
        evidence_ids=(ev.evidence_id,) if ev else (),
        explanation="e",
        recommended_action="a",
    )


def result(
    mid: str,
    coverage: list[CoverageRecord],
    findings: list[Finding] = (),  # type: ignore[assignment]
    evidence: list[Evidence] = (),
) -> ModuleResult:  # type: ignore[assignment]
    return ModuleResult(
        module_id=mid,
        started_at=T,
        finished_at=T,
        coverage=tuple(coverage),
        findings=tuple(findings),
        evidence=tuple(evidence),
    )


def session(*results: ModuleResult, state: SessionState = SessionState.COMPLETED) -> ScanSession:
    reg, nat = SCENARIOS["win11_25h2_pro_limited_admin"]
    h = WindowsPlatformAdapter(reg, nat).host_info()
    profile = ScanProfile(
        kind=ScanProfileKind.CUSTOM,
        role=h.role,
        module_ids=tuple(r.module_id for r in results) or ("inventory",),
        max_workers=1,
        low_impact=True,
    )
    s = ScanSession(host=h, profile=profile, albiz_version="t").authorize("tester")
    return s.model_copy(update={"results": tuple(results), "state": state})


DONE = CoverageState.COMPLETED


# ---------------------------------------------------------------- coverage


class TestCoverage:
    def test_credit(self) -> None:
        assert credit(cov("m", "a", DONE)) == 1.0
        assert credit(cov("m", "a", CoverageState.NOT_APPLICABLE)) is None
        assert credit(cov("m", "a", CoverageState.PARTIAL, total=4, inspected=3)) == 0.75
        assert credit(cov("m", "a", CoverageState.PARTIAL)) == PARTIAL_WITHOUT_COUNTS
        for s in (
            CoverageState.SKIPPED,
            CoverageState.PERMISSION_DENIED,
            CoverageState.UNSUPPORTED,
            CoverageState.ERROR,
        ):
            assert credit(cov("m", "a", s)) == 0.0

    def test_full_and_not_applicable(self) -> None:
        r = assess_coverage(
            session(
                result(
                    "inventory",
                    [
                        cov("inventory", "a", DONE),
                        cov("inventory", "b", CoverageState.NOT_APPLICABLE),
                    ],
                )
            )
        )
        assert r.percent == 100.0 and not r.gaps

    def test_module_weights_matter(self) -> None:
        # malware (3.0) fully done, inventory (1.0) fully missing -> 75 %
        s = session(
            result("malware", [cov("malware", "a", DONE)]),
            result("inventory", [cov("inventory", "a", CoverageState.ERROR)]),
        )
        r = assess_coverage(s)
        assert r.percent == pytest.approx(75.0)
        (gap,) = r.gaps
        assert gap.check_id == "inventory.a" and gap.lost_weight == pytest.approx(25.0)

    def test_check_weights_inside_module(self) -> None:
        s = session(
            result(
                "malware",
                [
                    cov("malware", "rules", DONE, weight=1.0),
                    cov(
                        "malware", "scan", CoverageState.PARTIAL, weight=3.0, total=10, inspected=5
                    ),
                ],
            )
        )
        assert assess_coverage(s).percent == pytest.approx(62.5)

    def test_unimplemented_module_counts_as_missing(self) -> None:
        s = session(
            result("defender_health", [cov("defender_health", "s", DONE)]),
            result("event_log", [cov("event_log", "none", CoverageState.UNSUPPORTED)]),
        )
        r = assess_coverage(s)
        expected = (
            100
            * MODULE_WEIGHTS["defender_health"]
            / (MODULE_WEIGHTS["defender_health"] + MODULE_WEIGHTS["event_log"])
        )
        assert r.percent == pytest.approx(expected, abs=0.1)
        assert "event_log: none (unsupported)" in r.explanation()


# -------------------------------------------------------------------- risk


class TestRisk:
    def test_no_findings_is_zero_but_never_clean(self) -> None:
        r = assess_risk(session(result("inventory", [cov("inventory", "a", DONE)])))
        assert r.score == 0.0 and r.verdict is AssessmentVerdict.NO_THREAT_DETECTED
        assert "not a probability" in r.explanation and "clean" not in r.explanation.lower()
        assert r.confidence is Confidence.HIGH

    def test_points(self) -> None:
        f = finding("config_x", Severity.HIGH, Confidence.MEDIUM, FindingKind.MISCONFIGURATION)
        assert finding_points(f) == pytest.approx(20 * 0.7 * 0.6)
        info = finding("x_y", Severity.INFORMATIONAL, Confidence.HIGH, FindingKind.INFORMATIONAL)
        assert finding_points(info) == 0.0

    def test_detection_floor(self) -> None:
        ev = Evidence(source="yara", collector="malware", description="m")
        f = finding("malware_yara", Severity.MEDIUM, Confidence.HIGH, FindingKind.DETECTION, ev=ev)
        r = assess_risk(session(result("malware", [cov("malware", "a", DONE)], [f], [ev])))
        assert r.score == DETECTION_FLOOR and r.verdict is AssessmentVerdict.THREAT_DETECTED
        assert "Floor applied" in r.explanation

    def test_critical_floor(self) -> None:
        f = finding("vuln_os_eol", Severity.CRITICAL, Confidence.HIGH, FindingKind.VULNERABILITY)
        r = assess_risk(session(result("vulnerability", [cov("vulnerability", "a", DONE)], [f])))
        assert r.score == CRITICAL_FLOOR

    def test_many_low_findings_cannot_beat_one_serious(self) -> None:
        lows = [
            finding(
                "config_x", Severity.LOW, Confidence.HIGH, FindingKind.MISCONFIGURATION, res=f"r{i}"
            )
            for i in range(30)
        ]
        serious = finding(
            "startup_x", Severity.HIGH, Confidence.HIGH, FindingKind.SUSPICIOUS_INDICATOR
        )
        low_r = assess_risk(
            session(result("security_config", [cov("security_config", "a", DONE)], lows))
        )
        hi_r = assess_risk(
            session(result("startup_audit", [cov("startup_audit", "a", DONE)], [serious]))
        )
        assert low_r.score < hi_r.score

    def test_duplicates_count_once(self) -> None:
        f1 = finding("process_x", Severity.HIGH, Confidence.HIGH, FindingKind.SUSPICIOUS_INDICATOR)
        f2 = finding("process_x", Severity.HIGH, Confidence.HIGH, FindingKind.SUSPICIOUS_INDICATOR)
        one = assess_risk(session(result("process_audit", [cov("process_audit", "a", DONE)], [f1])))
        two = assess_risk(
            session(result("process_audit", [cov("process_audit", "a", DONE)], [f1, f2]))
        )
        assert one.score == two.score and "1 duplicate" in two.explanation

    def test_shared_evidence_counts_once_within_family(self) -> None:
        ev = Evidence(source="file:sha256", collector="m", description="x", sha256="a" * 64)
        ev2 = Evidence(
            evidence_id=ev.evidence_id + "2",
            source="file:sha256",
            collector="m",
            description="x",
            sha256="a" * 64,
        )
        f1 = finding(
            "malware_a",
            Severity.HIGH,
            Confidence.MEDIUM,
            FindingKind.SUSPICIOUS_INDICATOR,
            res="p1",
            ev=ev,
        )
        f2 = finding(
            "malware_b",
            Severity.HIGH,
            Confidence.MEDIUM,
            FindingKind.SUSPICIOUS_INDICATOR,
            res="p2",
            ev=ev2,
        )
        r = assess_risk(
            session(result("malware", [cov("malware", "a", DONE)], [f1, f2], [ev, ev2]))
        )
        assert len(r.factors[0].finding_ids) == 1

    def test_factors_are_explained_and_ordered(self) -> None:
        fs = [
            finding("config_a", Severity.MEDIUM, Confidence.HIGH, FindingKind.MISCONFIGURATION),
            finding(
                "startup_b", Severity.HIGH, Confidence.MEDIUM, FindingKind.SUSPICIOUS_INDICATOR
            ),
        ]
        r = assess_risk(session(result("startup_audit", [cov("startup_audit", "a", DONE)], fs)))
        assert [x.name for x in r.factors] == ["Persistence / autostart", "Security configuration"]
        assert "Main factors" in r.explanation and 0 < r.score < 100

    def test_low_coverage_lowers_confidence(self) -> None:
        s = session(
            result("malware", [cov("malware", "a", CoverageState.PERMISSION_DENIED)]),
            result("inventory", [cov("inventory", "a", DONE)]),
            state=SessionState.CANCELLED,
        )
        r = assess_risk(s)
        assert r.confidence is Confidence.LOW and r.verdict is AssessmentVerdict.SCAN_INCOMPLETE
        assert r.coverage_percent == pytest.approx(25.0)
