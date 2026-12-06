"""Report data model: one JSON-serialisable document per scan session.

The JSON report is the source of truth; HTML and PDF are renderings of it.
Schema changes must bump REPORT_SCHEMA.
"""

from __future__ import annotations

from typing import Any

from albiz.application.coverage import assess_coverage
from albiz.application.risk import assess_risk
from albiz.application.summary import VERDICT_LABELS, summarize
from albiz.domain.models import ScanSession, utc_now
from albiz.updates.store import current_rule_label

REPORT_SCHEMA = "albiz.report/1"
DISCLAIMER = (
    "ALBIZ never declares a system clean. This report states what was checked, what could "
    "not be checked and with what confidence. A low risk score with incomplete coverage is "
    "not evidence that the system is safe. Severity and confidence are reported separately."
)
SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]


def build_report(session: ScanSession) -> dict[str, Any]:
    summary = summarize(session)
    coverage = assess_coverage(session)
    risk = assess_risk(session, coverage)
    evidence = {e.evidence_id: e for r in session.results for e in r.evidence}

    findings = []
    for r in session.results:
        for f in r.findings:
            d = f.model_dump(mode="json")
            d["module_id"] = r.module_id
            d["evidence"] = [
                evidence[e].model_dump(mode="json") for e in f.evidence_ids if e in evidence
            ]
            findings.append(d)
    findings.sort(key=lambda d: (SEVERITY_ORDER.index(d["severity"]), d["category"]))

    return {
        "schema": REPORT_SCHEMA,
        "generated_at": utc_now().isoformat(),
        "albiz_version": session.albiz_version,
        "rule_set": current_rule_label(),
        "disclaimer": DISCLAIMER,
        "session": {
            "session_id": session.session_id,
            "state": session.state.value,
            "profile": session.profile.kind.value,
            "role": session.profile.role.value,
            "mode": session.profile.mode.value,
            "modules": list(session.profile.module_ids),
            "authorized_by": session.authorized_by,
            "authorized_at": session.authorized_at.isoformat() if session.authorized_at else None,
            "created_at": session.created_at.isoformat(),
            "finished_at": session.finished_at.isoformat() if session.finished_at else None,
        },
        "host": session.host.model_dump(mode="json"),
        "assessment": {
            "verdict": risk.verdict.value,
            "verdict_label": VERDICT_LABELS[risk.verdict],
            "risk_score": risk.score,
            "confidence": risk.confidence.value,
            "explanation": risk.explanation,
            "factors": [x.model_dump(mode="json") for x in risk.factors],
            "counts": {
                "findings": summary.findings,
                "critical": summary.critical,
                "high": summary.high,
                "checks_total": summary.total_checks,
                "checks_completed": summary.completed_checks,
            },
        },
        "coverage": {
            "percent": coverage.percent,
            "explanation": coverage.explanation(),
            "modules": [
                {"module_id": m.module_id, "percent": m.percent, "weight": m.weight}
                for m in coverage.modules
            ],
            "gaps": [
                {
                    "check_id": g.check_id,
                    "title": g.title,
                    "state": g.state.value,
                    "lost_percent": round(g.lost_weight, 2),
                    "reason": g.reason,
                }
                for g in coverage.gaps
            ],
            "states": {k.value: v for k, v in coverage.states.items()},
        },
        "findings": findings,
        "checks": [c.model_dump(mode="json") for r in session.results for c in r.coverage],
        "module_errors": {r.module_id: r.error for r in session.results if r.error},
    }
