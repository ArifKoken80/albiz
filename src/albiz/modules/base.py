"""Shared machinery for scan modules.

``ResultBuilder.check()`` is a context manager that guarantees every check ends
with exactly one CoverageRecord, whatever happens inside it:

* normal exit without an explicit state  -> COMPLETED
* PermissionError / PermissionDeniedError -> PERMISSION_DENIED
* ComponentUnavailableError               -> UNSUPPORTED
* ScanCancelledError                      -> SKIPPED, then re-raised
* any other exception                     -> ERROR (logged, not raised)

This is what makes "no findings" distinguishable from "not checked".
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from albiz.domain.enums import Confidence, CoverageState, FindingKind, Severity
from albiz.domain.models import CoverageRecord, Evidence, Finding, ModuleResult, utc_now
from albiz.infra.errors import (
    ComponentUnavailableError,
    PermissionDeniedError,
    ScanCancelledError,
)

log = logging.getLogger("albiz.modules")


@dataclass
class Check:
    check_id: str
    title: str
    weight: float = 1.0
    state: CoverageState | None = None
    reason: str = ""
    items_total: int | None = None
    items_inspected: int | None = None

    def counted(self, total: int, inspected: int, reason_if_partial: str) -> None:
        """Mark COMPLETED if every item was inspected, else PARTIAL with a reason."""
        self.items_total, self.items_inspected = total, inspected
        if inspected < total:
            self.state = CoverageState.PARTIAL
            self.reason = reason_if_partial  # counts are kept in items_* fields
        else:
            self.state = CoverageState.COMPLETED

    def set(self, state: CoverageState, reason: str) -> None:
        self.state, self.reason = state, reason


@dataclass
class ResultBuilder:
    module_id: str
    started_at: Any = field(default_factory=utc_now)
    findings: list[Finding] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    coverage: list[CoverageRecord] = field(default_factory=list)

    @contextmanager
    def check(self, check_id: str, title: str, weight: float = 1.0) -> Iterator[Check]:
        chk = Check(f"{self.module_id}.{check_id}", title, weight)
        try:
            yield chk
        except ScanCancelledError:
            chk.set(CoverageState.SKIPPED, "cancelled by operator")
            self._record(chk)
            raise
        except (PermissionError, PermissionDeniedError) as exc:
            chk.set(CoverageState.PERMISSION_DENIED, f"access denied: {exc}")
        except ComponentUnavailableError as exc:
            chk.set(CoverageState.UNSUPPORTED, str(exc))
        except Exception as exc:
            log.exception("check %s failed", chk.check_id)
            chk.set(CoverageState.ERROR, f"{type(exc).__name__}: {exc}")
        self._record(chk)

    def _record(self, chk: Check) -> None:
        self.coverage.append(
            CoverageRecord(
                check_id=chk.check_id,
                module_id=self.module_id,
                title=chk.title,
                state=chk.state or CoverageState.COMPLETED,
                weight=chk.weight,
                reason=chk.reason,
                items_total=chk.items_total,
                items_inspected=chk.items_inspected,
            )
        )

    def add_evidence(
        self, source: str, description: str, data: dict[str, Any] | None = None
    ) -> Evidence:
        ev = Evidence(
            source=source, collector=self.module_id, description=description, data=data or {}
        )
        self.evidence.append(ev)
        return ev

    def add_finding(
        self,
        *,
        title: str,
        description: str,
        category: str,
        kind: FindingKind,
        severity: Severity,
        confidence: Confidence,
        affected_resource: str,
        evidence: list[Evidence],
        explanation: str,
        recommended_action: str,
    ) -> Finding:
        f = Finding(
            title=title,
            description=description,
            category=category,
            kind=kind,
            severity=severity,
            confidence=confidence,
            detection_source=self.module_id,
            affected_resource=affected_resource,
            evidence_ids=tuple(e.evidence_id for e in evidence),
            explanation=explanation,
            recommended_action=recommended_action,
        )
        self.findings.append(f)
        return f

    def build(self, error: str | None = None) -> ModuleResult:
        if not self.coverage:
            self.coverage.append(
                CoverageRecord(
                    check_id=f"{self.module_id}.none",
                    module_id=self.module_id,
                    title="Module produced no checks",
                    state=CoverageState.ERROR,
                    reason=error or "module returned without recording any check",
                )
            )
        return ModuleResult(
            module_id=self.module_id,
            started_at=self.started_at,
            finished_at=utc_now(),
            findings=tuple(self.findings),
            evidence=tuple(self.evidence),
            coverage=tuple(self.coverage),
            error=error,
        )
