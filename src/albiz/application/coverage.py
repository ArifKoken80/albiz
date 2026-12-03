"""Weighted coverage engine (Phase 9).

Coverage answers "how much of what we intended to check was actually checked?".

* Each check's weight = module importance x the check's own weight.
* Credit per state:
    completed                     -> 1.0
    partial with item counts      -> inspected / total
    partial without counts        -> 0.5
    not applicable                -> excluded (neither credit nor weight)
    skipped / permission denied /
    unsupported / error           -> 0.0
* A module that was selected but is not implemented counts as 0 for its weight,
  so a scan can never look complete because modules were missing.

Every lost point is listed as a gap with its reason, so the percentage is explainable.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from albiz.domain.enums import CoverageState
from albiz.domain.models import CoverageRecord, ScanSession

# Relative importance of modules for the security assessment. Documented in
# docs/risk-and-coverage.md; changing a value changes every coverage figure.
MODULE_WEIGHTS: dict[str, float] = {
    "malware": 3.0,
    "defender_health": 3.0,
    "process_audit": 2.0,
    "startup_audit": 2.0,
    "security_config": 2.0,
    "vulnerability": 2.0,
    "server_profile": 2.0,
    "network_audit": 1.5,
    "account_audit": 1.5,
    "event_log": 1.5,
    "file_integrity": 1.5,
    "inventory": 1.0,
}
DEFAULT_MODULE_WEIGHT = 1.0
PARTIAL_WITHOUT_COUNTS = 0.5


@dataclass(frozen=True)
class CoverageGap:
    check_id: str
    title: str
    state: CoverageState
    lost_weight: float
    reason: str


@dataclass(frozen=True)
class ModuleCoverage:
    module_id: str
    percent: float | None  # None when every check was not applicable
    weight: float


@dataclass(frozen=True)
class CoverageReport:
    percent: float
    modules: tuple[ModuleCoverage, ...]
    gaps: tuple[CoverageGap, ...]  # largest loss first
    states: dict[CoverageState, int] = field(default_factory=dict)

    def explanation(self, top: int = 3) -> str:
        if not self.gaps:
            return f"Coverage {self.percent:.0f}%: every planned check completed."
        worst = "; ".join(
            f"{g.check_id.split('.', 1)[0]}: {g.title} ({g.state.value})" for g in self.gaps[:top]
        )
        return f"Coverage {self.percent:.0f}%. Largest gaps: {worst}."


def credit(rec: CoverageRecord) -> float | None:
    """Fraction of the check that counts as done; None = excluded."""
    if rec.state is CoverageState.NOT_APPLICABLE:
        return None
    if rec.state is CoverageState.COMPLETED:
        return 1.0
    if rec.state is CoverageState.PARTIAL:
        if rec.items_total:
            return min(1.0, (rec.items_inspected or 0) / rec.items_total)
        return PARTIAL_WITHOUT_COUNTS
    return 0.0


def assess_coverage(session: ScanSession) -> CoverageReport:
    total = done = 0.0
    per_module: dict[str, list[float]] = defaultdict(lambda: [0.0, 0.0])
    gaps: list[CoverageGap] = []
    states: dict[CoverageState, int] = defaultdict(int)
    for result in session.results:
        mw = MODULE_WEIGHTS.get(result.module_id, DEFAULT_MODULE_WEIGHT)
        # the module weight is split across its applicable checks by check weight
        module_total = sum(r.weight for r in result.coverage if credit(r) is not None) or 1.0
        for rec in result.coverage:
            states[rec.state] += 1
            c = credit(rec)
            if c is None:
                continue
            w = mw * rec.weight / module_total
            total += w
            done += w * c
            per_module[result.module_id][0] += w
            per_module[result.module_id][1] += w * c
            if c < 1.0:
                gaps.append(CoverageGap(rec.check_id, rec.title, rec.state, w * (1 - c),
                                        rec.reason))  # fmt: skip
    percent = 100.0 * done / total if total else 0.0
    modules = tuple(
        ModuleCoverage(r.module_id,
                       100.0 * per_module[r.module_id][1] / per_module[r.module_id][0]
                       if per_module[r.module_id][0] else None,
                       MODULE_WEIGHTS.get(r.module_id, DEFAULT_MODULE_WEIGHT))
        for r in session.results
    )  # fmt: skip
    gaps.sort(key=lambda g: g.lost_weight, reverse=True)
    if total:
        gaps = [CoverageGap(g.check_id, g.title, g.state, 100.0 * g.lost_weight / total, g.reason)
                for g in gaps]  # fmt: skip
    return CoverageReport(round(percent, 1), modules, tuple(gaps), dict(states))
