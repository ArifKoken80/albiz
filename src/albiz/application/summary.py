"""Preliminary scan summary (Phase 4).

Counts checks by state and derives a conservative verdict. The weighted
coverage engine and the explainable risk score replace the counting in
Phase 9; the conservative rules below already hold:

* any incomplete check, or a cancelled scan, yields SCAN_INCOMPLETE;
* there is no "clean" verdict - the best possible is NO_THREAT_DETECTED.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from albiz.domain.enums import (
    AssessmentVerdict,
    Confidence,
    CoverageState,
    FindingKind,
    SessionState,
    Severity,
)
from albiz.domain.models import ScanSession

_DONE = {CoverageState.COMPLETED, CoverageState.NOT_APPLICABLE}


@dataclass(frozen=True)
class ScanSummary:
    total_checks: int
    completed_checks: int
    states: dict[CoverageState, int]
    findings: int
    critical: int
    high: int
    verdict: AssessmentVerdict

    @property
    def incomplete_checks(self) -> int:
        return self.total_checks - self.completed_checks


def summarize(session: ScanSession) -> ScanSummary:
    coverage = [c for r in session.results for c in r.coverage]
    findings = [f for r in session.results for f in r.findings]
    states = Counter(c.state for c in coverage)
    completed = sum(n for s, n in states.items() if s in _DONE)
    critical = sum(f.severity is Severity.CRITICAL for f in findings)
    high = sum(f.severity is Severity.HIGH for f in findings)

    if any(f.kind is FindingKind.DETECTION and f.confidence is Confidence.HIGH for f in findings):
        verdict = AssessmentVerdict.THREAT_DETECTED
    elif any(f.kind is FindingKind.DETECTION for f in findings) or any(
        f.kind is FindingKind.SUSPICIOUS_INDICATOR for f in findings
    ):
        verdict = AssessmentVerdict.SUSPICIOUS_INDICATORS
    elif any(f.category == "detection_engine_outdated" for f in findings):
        verdict = AssessmentVerdict.ENGINE_OUTDATED
    elif session.state is not SessionState.COMPLETED or completed < len(coverage):
        verdict = AssessmentVerdict.SCAN_INCOMPLETE
    elif states.get(CoverageState.ERROR):
        verdict = AssessmentVerdict.SCAN_ERROR
    else:
        verdict = AssessmentVerdict.NO_THREAT_DETECTED

    return ScanSummary(
        total_checks=len(coverage),
        completed_checks=completed,
        states=dict(states),
        findings=len(findings),
        critical=critical,
        high=high,
        verdict=verdict,
    )


VERDICT_LABELS = {
    AssessmentVerdict.NO_THREAT_DETECTED: "No threat detected",
    AssessmentVerdict.THREAT_DETECTED: "Threat detected",
    AssessmentVerdict.SUSPICIOUS_INDICATORS: "Suspicious indicators",
    AssessmentVerdict.SCAN_INCOMPLETE: "Scan incomplete",
    AssessmentVerdict.ENGINE_OUTDATED: "Detection engine outdated",
    AssessmentVerdict.SCANNER_UNAVAILABLE: "Scanner unavailable",
    AssessmentVerdict.SCAN_ERROR: "Scan error",
}
