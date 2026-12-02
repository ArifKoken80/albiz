"""Orchestrator, inventory module and summary tests (synthetic hosts, no real system access)."""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from typing import Any

import pytest
from tests.fakes import SCENARIOS, FakeInventory

from albiz.application.orchestrator import ModuleFinished, ModuleStarted, ScanOrchestrator
from albiz.application.summary import summarize
from albiz.application.tasks import TaskContext
from albiz.domain.enums import (
    AssessmentVerdict,
    Confidence,
    CoverageState,
    ScanProfileKind,
    SessionState,
    Severity,
    TargetRole,
)
from albiz.domain.models import HostInfo, ModuleResult, ScanProfile, ScanSession
from albiz.domain.ports import ScanContext
from albiz.infra.errors import ComponentUnavailableError
from albiz.modules.base import ResultBuilder
from albiz.modules.inventory import InventoryModule, Partial, ServiceInfo
from albiz.platform.windows.adapter import WindowsPlatformAdapter


def host(name: str = "win11_25h2_pro_limited_admin") -> HostInfo:
    reg, nat = SCENARIOS[name]
    return WindowsPlatformAdapter(reg, nat).host_info()


def session(module_ids: tuple[str, ...], h: HostInfo | None = None) -> ScanSession:
    h = h or host()
    profile = ScanProfile(
        kind=ScanProfileKind.CUSTOM,
        role=h.role,
        module_ids=module_ids,
        max_workers=1,
        low_impact=h.role is TargetRole.SERVER,
    )
    return ScanSession(host=h, profile=profile, albiz_version="test").authorize("tester")


def inventory_registry(provider: FakeInventory) -> dict[str, Any]:
    return {"inventory": lambda: InventoryModule(provider)}


def states(result: ModuleResult) -> dict[str, CoverageState]:
    return {c.check_id.split(".", 1)[1]: c.state for c in result.coverage}


class Crashing:
    module_id = "process_audit"
    title = "crash"
    requires_admin = False

    def run(self, ctx: ScanContext) -> ModuleResult:
        raise RuntimeError("synthetic crash")


class WrongId:
    module_id = "process_audit"
    title = "wrong id"
    requires_admin = False

    def run(self, ctx: ScanContext) -> ModuleResult:
        b = ResultBuilder("someone_else")
        with b.check("x", "x"):
            pass
        return b.build()


# ------------------------------------------------------------ orchestrator


class TestOrchestrator:
    def test_requires_authorized_session(self) -> None:
        h = host()
        s = ScanSession(
            host=h,
            profile=ScanProfile(kind=ScanProfileKind.QUICK, role=h.role, module_ids=("inventory",)),
            albiz_version="t",
        )
        with pytest.raises(ValueError, match="authorized"):
            ScanOrchestrator(s, {})

    def test_every_module_gets_a_result(self) -> None:
        reg = inventory_registry(FakeInventory()) | {"process_audit": Crashing}
        events: list[object] = []
        done = ScanOrchestrator(
            session(("inventory", "process_audit", "defender_health")), reg
        ).run(TaskContext(on_event=events.append))
        assert done.state is SessionState.COMPLETED and done.finished_at is not None
        by_id = {r.module_id: r for r in done.results}
        assert set(by_id) == {"inventory", "process_audit", "defender_health"}
        assert by_id["process_audit"].coverage[0].state is CoverageState.ERROR
        assert "synthetic crash" in (by_id["process_audit"].error or "")
        assert by_id["defender_health"].coverage[0].state is CoverageState.UNSUPPORTED
        assert sum(isinstance(e, ModuleStarted) for e in events) == 3
        assert sum(isinstance(e, ModuleFinished) for e in events) == 3

    def test_wrong_module_id_is_error(self) -> None:
        done = ScanOrchestrator(session(("process_audit",)), {"process_audit": WrongId}).run(
            TaskContext()
        )
        assert done.results[0].coverage[0].state is CoverageState.ERROR

    def test_cancel_before_start_skips_everything(self) -> None:
        ctx = TaskContext()
        ctx.cancel.cancel()
        done = ScanOrchestrator(session(("inventory", "defender_health")), {}).run(ctx)
        assert done.state is SessionState.CANCELLED
        assert all(r.coverage[0].state is CoverageState.SKIPPED for r in done.results)

    def test_cancel_mid_module_keeps_partial_results(self) -> None:
        ctx = TaskContext()

        class CancelDuringServices(FakeInventory):
            def services(self, cancel: Callable[[], None]) -> Partial[ServiceInfo]:
                ctx.cancel.cancel()
                cancel()  # raises ScanCancelledError
                raise AssertionError("unreachable")

        reg = inventory_registry(CancelDuringServices())
        done = ScanOrchestrator(session(("inventory", "defender_health")), reg).run(ctx)
        assert done.state is SessionState.CANCELLED
        inv = states(done.results[0])
        assert inv["os"] is CoverageState.COMPLETED  # work done before cancel is kept
        assert inv["services"] is CoverageState.SKIPPED
        assert inv["software"] is CoverageState.SKIPPED
        assert done.results[1].coverage[0].state is CoverageState.SKIPPED

    def test_progress_monotonic_and_complete(self) -> None:
        seen: list[float] = []
        ScanOrchestrator(
            session(("inventory", "defender_health")), inventory_registry(FakeInventory())
        ).run(TaskContext(on_progress=lambda f, _m: seen.append(f)))
        assert seen == sorted(seen) and seen[-1] == 1.0

    def test_does_not_mutate_input_session(self) -> None:
        s = session(("inventory",))
        ScanOrchestrator(s, inventory_registry(FakeInventory())).run(TaskContext())
        assert s.state is SessionState.AUTHORIZED and s.results == ()


# --------------------------------------------------------------- inventory


def run_inventory(provider: FakeInventory, h: HostInfo | None = None) -> ModuleResult:
    done = ScanOrchestrator(session(("inventory",), h), inventory_registry(provider)).run(
        TaskContext()
    )
    return done.results[0]


class TestInventory:
    def test_healthy_host(self) -> None:
        r = run_inventory(FakeInventory())
        assert all(s is CoverageState.COMPLETED for s in states(r).values())
        assert len(r.coverage) == 6 and not r.findings
        assert {e.source for e in r.evidence} >= {"psutil:disk_usage", "registry:uninstall"}

    def test_low_disk_finding_with_evidence(self) -> None:
        (f,) = run_inventory(FakeInventory(free_percent=4)).findings
        assert f.severity is Severity.LOW and f.evidence_ids
        assert "4.0%" in f.explanation

    def test_no_antivirus_is_high_but_medium_confidence(self) -> None:
        (f,) = run_inventory(FakeInventory(av_products=0)).findings
        assert f.severity is Severity.HIGH and f.confidence is Confidence.MEDIUM

    def test_denied_services_are_partial(self) -> None:
        r = run_inventory(FakeInventory(services_denied=2))
        cov = next(c for c in r.coverage if c.check_id == "inventory.services")
        assert cov.state is CoverageState.PARTIAL
        assert (cov.items_total, cov.items_inspected) == (5, 3)

    def test_permission_error_maps_to_permission_denied(self) -> None:
        r = run_inventory(FakeInventory(software_raises=PermissionError("nope")))
        assert states(r)["software"] is CoverageState.PERMISSION_DENIED
        assert states(r)["security_products"] is CoverageState.COMPLETED  # others continue

    def test_unavailable_component_is_unsupported_not_a_finding(self) -> None:
        r = run_inventory(FakeInventory(av_raises=ComponentUnavailableError("no WMI")))
        assert states(r)["security_products"] is CoverageState.UNSUPPORTED
        assert not r.findings  # cannot claim "no antivirus" when we could not look

    def test_unexpected_error_is_error(self) -> None:
        r = run_inventory(FakeInventory(software_raises=KeyError("boom")))
        assert states(r)["software"] is CoverageState.ERROR

    def test_server_security_center_not_applicable(self) -> None:
        r = run_inventory(FakeInventory(av_products=0), host("server_2022_dc"))
        assert states(r)["security_products"] is CoverageState.NOT_APPLICABLE
        assert not r.findings

    def test_no_personal_data_fields(self) -> None:
        blob = str([e.data for e in run_inventory(FakeInventory()).evidence]).lower()
        for forbidden in ("password", "documents", "desktop", "browser"):
            assert forbidden not in blob


# ----------------------------------------------------------------- summary


class TestSummary:
    def test_unimplemented_modules_make_scan_incomplete(self) -> None:
        done = ScanOrchestrator(
            session(("inventory", "defender_health")), inventory_registry(FakeInventory())
        ).run(TaskContext())
        s = summarize(done)
        assert s.verdict is AssessmentVerdict.SCAN_INCOMPLETE
        assert (s.total_checks, s.completed_checks) == (7, 6)

    def test_complete_without_findings_is_not_clean(self) -> None:
        s = summarize(
            ScanOrchestrator(session(("inventory",)), inventory_registry(FakeInventory())).run(
                TaskContext()
            )
        )
        assert s.verdict is AssessmentVerdict.NO_THREAT_DETECTED
        assert "clean" not in s.verdict.value

    def test_cancelled_is_incomplete(self) -> None:
        ctx = TaskContext()
        ctx.cancel.cancel()
        s = summarize(ScanOrchestrator(session(("inventory",)), {}).run(ctx))
        assert s.verdict is AssessmentVerdict.SCAN_INCOMPLETE

    def test_misconfiguration_does_not_become_threat(self) -> None:
        s = summarize(
            ScanOrchestrator(
                session(("inventory",)), inventory_registry(FakeInventory(av_products=0))
            ).run(TaskContext())
        )
        assert s.high == 1 and s.findings == 1
        assert s.verdict is AssessmentVerdict.NO_THREAT_DETECTED  # a gap, not malware


# ------------------------------------------------------------- real host


@pytest.mark.windows
def test_real_windows_inventory() -> None:
    import sys

    if sys.platform != "win32":
        pytest.skip("requires Windows")
    from albiz.platform.windows.inventory import WindowsInventoryProvider

    p = WindowsInventoryProvider()
    assert any(d.is_system for d in p.disks())
    assert p.services(lambda: None).total > 20
    assert p.installed_software(lambda: None).total >= 0
    # Windows Server / CI runners may lack Security Center
    with contextlib.suppress(ComponentUnavailableError):
        p.security_products()
