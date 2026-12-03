"""Explainable risk engine (Phase 9).

The score is a *relative* 0-100 indicator of how much attention a host needs.
It is not a probability of infection, and 0 never means "clean".

1. Points per finding = severity base x confidence factor x kind factor.
2. Duplicates count once: same category + affected resource, or findings that
   rest on the same evidence (Evidence.dedup_key) across modules.
3. Findings are grouped into factors (by category family, e.g. "process",
   "config"). Inside a factor the n-th finding counts 1/2^(n-1): ten low
   findings cannot outweigh one serious one.
4. Raw total -> score with a saturating curve: 100 * (1 - e^(-raw / SCALE)).
5. Floors: a high-confidence detection gives at least 70, a high-confidence
   critical finding at least 60.
6. Assessment confidence follows weighted coverage: >= 85 % high,
   >= 60 % medium, else low.
"""

from __future__ import annotations

import math
from collections import defaultdict

from albiz.application.coverage import CoverageReport, assess_coverage
from albiz.application.summary import summarize
from albiz.domain.enums import Confidence, FindingKind, Severity
from albiz.domain.models import Evidence, Finding, RiskAssessment, RiskFactor, ScanSession

SEVERITY_POINTS = {Severity.CRITICAL: 40.0, Severity.HIGH: 20.0, Severity.MEDIUM: 8.0,
                   Severity.LOW: 3.0, Severity.INFORMATIONAL: 0.0}  # fmt: skip
CONFIDENCE_FACTOR = {Confidence.HIGH: 1.0, Confidence.MEDIUM: 0.7, Confidence.LOW: 0.4}
KIND_FACTOR = {FindingKind.DETECTION: 1.0, FindingKind.SUSPICIOUS_INDICATOR: 0.8,
               FindingKind.VULNERABILITY: 0.8, FindingKind.MISCONFIGURATION: 0.6,
               FindingKind.INFORMATIONAL: 0.2}  # fmt: skip
SCALE = 50.0
DETECTION_FLOOR = 70.0
CRITICAL_FLOOR = 60.0

FAMILY_LABELS = {
    "malware": "Malicious or suspicious files",
    "detection": "Defender detection engine",
    "defender": "Microsoft Defender protection",
    "process": "Suspicious running processes",
    "startup": "Persistence / autostart",
    "network": "Network exposure",
    "account": "Accounts and privileges",
    "config": "Security configuration",
    "eventlog": "Security events",
    "vuln": "Unpatched or unsupported software",
    "integrity": "System file integrity",
    "server": "Server hardening",
}


def finding_points(f: Finding) -> float:
    return SEVERITY_POINTS[f.severity] * CONFIDENCE_FACTOR[f.confidence] * KIND_FACTOR[f.kind]


def family(f: Finding) -> str:
    return f.category.split("_", 1)[0]


def _dedupe(findings: list[Finding], evidence: dict[str, Evidence]) -> list[Finding]:
    """Keep the strongest finding per (category, resource) and per shared evidence."""
    out: list[Finding] = []
    seen_keys: set[tuple[str, str]] = set()
    seen_evidence: set[tuple[str, str]] = set()
    for f in sorted(findings, key=finding_points, reverse=True):
        key = (f.category, f.affected_resource.lower())
        ev_keys = {evidence[e].dedup_key() for e in f.evidence_ids if e in evidence}
        # evidence shared with an already-counted finding of the same family -> duplicate
        fam_ev = {(family(f), k[0] + "|" + k[1]) for k in ev_keys}
        if key in seen_keys or (fam_ev and fam_ev <= seen_evidence):
            continue
        seen_keys.add(key)
        seen_evidence |= fam_ev
        out.append(f)
    return out


def assess_risk(session: ScanSession, coverage: CoverageReport | None = None) -> RiskAssessment:
    coverage = coverage or assess_coverage(session)
    findings = [f for r in session.results for f in r.findings]
    evidence = {e.evidence_id: e for r in session.results for e in r.evidence}
    counted = _dedupe(findings, evidence)

    groups: dict[str, list[Finding]] = defaultdict(list)
    for f in counted:
        groups[family(f)].append(f)
    factors: list[RiskFactor] = []
    raw = 0.0
    for fam, items in groups.items():
        items.sort(key=finding_points, reverse=True)
        contribution = sum(finding_points(f) / (2**i) for i, f in enumerate(items))
        if contribution <= 0:
            continue
        raw += contribution
        top = items[0]
        factors.append(RiskFactor(
            name=FAMILY_LABELS.get(fam, fam),
            weight=round(finding_points(top), 2),
            contribution=round(contribution, 2),
            finding_ids=tuple(f.finding_id for f in items),
            explanation=f"{len(items)} finding(s); strongest: {top.title} "
            f"({top.severity.value}, {top.confidence.value} confidence).",
        ))  # fmt: skip
    factors.sort(key=lambda x: x.contribution, reverse=True)

    score = 100.0 * (1.0 - math.exp(-raw / SCALE))
    floors = []
    if any(f.kind is FindingKind.DETECTION and f.confidence is Confidence.HIGH for f in counted):
        score = max(score, DETECTION_FLOOR)
        floors.append("a high-confidence detection sets a minimum of 70")
    if any(f.severity is Severity.CRITICAL and f.confidence is Confidence.HIGH for f in counted):
        score = max(score, CRITICAL_FLOOR)
        floors.append("a high-confidence critical finding sets a minimum of 60")

    pct = coverage.percent
    confidence = (Confidence.HIGH if pct >= 85 else
                  Confidence.MEDIUM if pct >= 60 else Confidence.LOW)  # fmt: skip
    verdict = summarize(session).verdict
    parts = [f"Relative risk {score:.0f}/100 (not a probability of infection)."]
    if factors:
        parts.append("Main factors: " + "; ".join(
            f"{x.name} (+{x.contribution:.0f})" for x in factors[:3]) + ".")  # fmt: skip
    else:
        parts.append("No scored findings in the checks that completed.")
    if floors:
        parts.append("Floor applied: " + ", ".join(floors) + ".")
    if len(counted) < len(findings):
        parts.append(f"{len(findings) - len(counted)} duplicate finding(s) counted once.")
    parts.append(coverage.explanation())
    parts.append(f"Assessment confidence: {confidence.value} (based on coverage).")
    return RiskAssessment(
        session_id=session.session_id,
        score=round(min(score, 100.0), 1),
        verdict=verdict,
        confidence=confidence,
        factors=tuple(factors),
        explanation=" ".join(parts),
        coverage_percent=pct,
    )
