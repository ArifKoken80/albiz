"""Scan orchestration (workflow steps 3-4).

Runs the modules of an authorized ScanSession, one at a time in Phase 4
(bounded concurrency comes with heavier modules). Guarantees:

* only AUTHORIZED sessions run;
* every planned module ends with a ModuleResult, including modules that are
  not implemented (UNSUPPORTED), crash (ERROR) or are cancelled (SKIPPED);
* cancellation is cooperative and returns a CANCELLED session with partial
  results instead of throwing them away.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from albiz.application.catalog import MODULES_BY_ID
from albiz.application.tasks import CancellationToken, TaskContext
from albiz.domain.enums import CoverageState, SessionState
from albiz.domain.models import (
    CoverageRecord,
    HostInfo,
    ModuleResult,
    ScanProfile,
    ScanSession,
    utc_now,
)
from albiz.domain.ports import ScanModule
from albiz.infra.errors import ScanCancelledError

log = logging.getLogger("albiz.orchestrator")

ModuleFactory = Callable[[], ScanModule]


# ---------------------------------------------------------------- events


@dataclass(frozen=True)
class ModuleStarted:
    module_id: str
    index: int
    total: int


@dataclass(frozen=True)
class ModuleProgress:
    module_id: str
    fraction: float
    message: str


@dataclass(frozen=True)
class ModuleFinished:
    module_id: str
    result: ModuleResult


# --------------------------------------------------------------- context


class _Progress:
    def __init__(self, ctx: TaskContext, index: int, total: int) -> None:
        self._ctx, self._index, self._total = ctx, index, total

    def report(self, module_id: str, fraction: float, message: str) -> None:
        fraction = min(max(fraction, 0.0), 1.0)
        self._ctx.emit(ModuleProgress(module_id, fraction, message))
        self._ctx.progress((self._index + fraction) / self._total, message)


@dataclass
class ModuleContext:
    """Implements domain.ports.ScanContext for one module run."""

    host: HostInfo
    cancel: CancellationToken
    progress: _Progress
    profile: ScanProfile


# ---------------------------------------------------------- orchestrator


def _single_record_result(
    module_id: str, title: str, state: CoverageState, reason: str
) -> ModuleResult:
    now = utc_now()
    return ModuleResult(
        module_id=module_id,
        started_at=now,
        finished_at=now,
        coverage=(
            CoverageRecord(
                check_id=f"{module_id}.module",
                module_id=module_id,
                title=title,
                state=state,
                reason=reason,
            ),
        ),
        error=reason if state is CoverageState.ERROR else None,
    )


class ScanOrchestrator:
    title = "Security assessment"

    def __init__(self, session: ScanSession, registry: Mapping[str, ModuleFactory]) -> None:
        if session.state is not SessionState.AUTHORIZED:
            raise ValueError("a scan session must be explicitly authorized before it runs")
        self.session = session
        self.registry = registry

    def run(self, ctx: TaskContext) -> ScanSession:
        ids = self.session.profile.module_ids
        session = self.session.model_copy(update={"state": SessionState.RUNNING})
        results: list[ModuleResult] = []
        cancelled = False
        log.info("scan %s started: %s", session.session_id[:8], ", ".join(ids))

        for index, module_id in enumerate(ids):
            title = MODULES_BY_ID[module_id].title if module_id in MODULES_BY_ID else module_id
            if cancelled or ctx.cancel.cancelled:
                cancelled = True
                result = _single_record_result(
                    module_id, title, CoverageState.SKIPPED, "scan cancelled by operator"
                )
            else:
                ctx.emit(ModuleStarted(module_id, index, len(ids)))
                result, cancelled = self._run_one(module_id, title, ctx, index, len(ids))
            results.append(result)
            ctx.emit(ModuleFinished(module_id, result))
            ctx.progress((index + 1) / len(ids), f"{title} finished")

        final = SessionState.CANCELLED if cancelled else SessionState.COMPLETED
        log.info("scan %s %s", session.session_id[:8], final.value)
        return session.model_copy(
            update={"state": final, "finished_at": utc_now(), "results": tuple(results)}
        )

    def _run_one(
        self, module_id: str, title: str, ctx: TaskContext, index: int, total: int
    ) -> tuple[ModuleResult, bool]:
        factory = self.registry.get(module_id)
        if factory is None:
            return (
                _single_record_result(
                    module_id,
                    title,
                    CoverageState.UNSUPPORTED,
                    "module not implemented in this ALBIZ version",
                ),
                False,
            )
        module_ctx = ModuleContext(
            self.session.host, ctx.cancel, _Progress(ctx, index, total), self.session.profile
        )
        try:
            result = factory().run(module_ctx)
        except ScanCancelledError:
            return (
                _single_record_result(
                    module_id, title, CoverageState.SKIPPED, "cancelled by operator"
                ),
                True,
            )
        except Exception as exc:  # a crashing module must not end the scan
            log.exception("module %s crashed", module_id)
            return (
                _single_record_result(
                    module_id, title, CoverageState.ERROR, f"{type(exc).__name__}: {exc}"
                ),
                False,
            )
        if result.module_id != module_id:
            return (
                _single_record_result(
                    module_id,
                    title,
                    CoverageState.ERROR,
                    f"module returned a result for {result.module_id!r}",
                ),
                False,
            )
        return result, ctx.cancel.cancelled
