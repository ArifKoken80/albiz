"""Startup self-check task (workflow step 1, partial).

Phase 2 covers what is available now: app root, writability, configuration,
runtime directories and rule-package presence. Integrity verification of the
release and rule packages arrives with signed manifests in Phase 12; until then
it is reported honestly as UNSUPPORTED rather than passed.
"""

from __future__ import annotations

import platform
import sys
from dataclasses import dataclass

from albiz import __version__
from albiz.application.tasks import TaskContext
from albiz.domain.enums import CoverageState
from albiz.infra.config import load_settings
from albiz.infra.errors import ConfigError
from albiz.infra.paths import AppPaths


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    title: str
    state: CoverageState
    detail: str


@dataclass(frozen=True)
class SelfCheckReport:
    albiz_version: str
    python_version: str
    checks: tuple[CheckResult, ...]

    @property
    def ok(self) -> bool:
        return all(c.state is CoverageState.COMPLETED for c in self.checks)


class SelfCheckTask:
    title = "Startup self-check"

    def __init__(self, paths: AppPaths) -> None:
        self._paths = paths

    def run(self, ctx: TaskContext) -> SelfCheckReport:
        steps = [
            self._check_root,
            self._check_writable,
            self._check_config,
            self._check_rules,
            self._check_integrity,
            self._check_python,
        ]
        results: list[CheckResult] = []
        for i, step in enumerate(steps):
            ctx.cancel.raise_if_cancelled()
            result = step()
            results.append(result)
            ctx.progress((i + 1) / len(steps), result.title)
        return SelfCheckReport(__version__, platform.python_version(), tuple(results))

    def _check_root(self) -> CheckResult:
        ok = self._paths.root.is_dir()
        return CheckResult(
            "app_root",
            "Application root",
            CoverageState.COMPLETED if ok else CoverageState.ERROR,
            str(self._paths.root),
        )

    def _check_writable(self) -> CheckResult:
        if self._paths.is_writable():
            return CheckResult(
                "media_writable", "Media writable", CoverageState.COMPLETED, "reports can be saved"
            )
        return CheckResult(
            "media_writable",
            "Media writable",
            CoverageState.PARTIAL,
            "application media is read-only; choose another report destination",
        )

    def _check_config(self) -> CheckResult:
        try:
            load_settings(self._paths.config / "albiz.toml")
        except ConfigError as exc:
            return CheckResult("config", "Configuration", CoverageState.ERROR, str(exc))
        return CheckResult("config", "Configuration", CoverageState.COMPLETED, "valid")

    def _check_rules(self) -> CheckResult:
        """Active rules (bundled + verified signed package) must compile."""
        from albiz.detection.yara_engine import YaraEngine
        from albiz.updates.store import RuleStore

        active = RuleStore(self._paths.rules).load()
        engine = YaraEngine(active.rule_set)
        detail = f"{active.label}: {engine.rule_count} YARA rules"
        if active.problem:
            detail += f"; installed package not used: {active.problem}"
            return CheckResult("rules", "Detection rules", CoverageState.PARTIAL, detail)
        return CheckResult("rules", "Detection rules", CoverageState.COMPLETED, detail)

    def _check_integrity(self) -> CheckResult:
        from albiz.infra.integrity import verify_install

        try:
            result = verify_install(self._paths.root)
        except FileNotFoundError as exc:
            return CheckResult(
                "integrity", "Program integrity", CoverageState.UNSUPPORTED, str(exc)
            )
        bad = {n: s for n, s in result.items() if s != "ok"}
        if bad:
            sample = ", ".join(f"{n} {s}" for n, s in list(bad.items())[:5])
            return CheckResult(
                "integrity",
                "Program integrity",
                CoverageState.ERROR,
                f"{len(bad)} of {len(result)} program file(s) differ: {sample}",
            )
        return CheckResult(
            "integrity",
            "Program integrity",
            CoverageState.COMPLETED,
            f"{len(result)} program files match PROGRAM.SHA256SUMS (hashes, not a signature)",
        )

    def _check_python(self) -> CheckResult:
        ok = sys.version_info[:2] == (3, 12)
        return CheckResult(
            "runtime",
            "Python runtime",
            CoverageState.COMPLETED if ok else CoverageState.PARTIAL,
            platform.python_version(),
        )
