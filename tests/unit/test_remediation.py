"""Assisted remediation (Phase 11). Uses an in-memory FakeOps: never touches the host."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from tests.unit.test_risk import DONE, cov, finding, result, session

from albiz.domain.enums import Confidence, FindingKind, RemediationState, Severity
from albiz.domain.models import ApprovalRecord, ScanSession
from albiz.remediation.audit import AuditLog
from albiz.remediation.catalog import CATALOG, K_SPOOLER, K_WDIGEST
from albiz.remediation.engine import Plan, RemediationEngine, RemediationError


class FakeOps:
    def __init__(self) -> None:
        self.reg: dict[tuple[str, str], int] = {(K_WDIGEST, "UseLogonCredential"): 1}
        self.services: dict[str, bool] = {"Spooler": True}
        self.fail_on: str | None = None
        self.ignore_writes = False
        self.calls: list[str] = []

    def get_dword(self, key: str, name: str) -> int | None:
        return self.reg.get((key, name))

    def set_dword(self, key: str, name: str, value: int) -> None:
        self.calls.append(f"set {name}={value}")
        if self.fail_on == name:
            raise OSError("access denied")
        if not self.ignore_writes:
            self.reg[(key, name)] = value

    def delete_value(self, key: str, name: str) -> None:
        self.calls.append(f"del {name}")
        self.reg.pop((key, name), None)

    def service_running(self, name: str) -> bool | None:
        return self.services.get(name)

    def stop_service(self, name: str) -> None:
        self.calls.append(f"stop {name}")
        self.services[name] = False

    def start_service(self, name: str) -> None:
        self.calls.append(f"start {name}")
        if self.reg.get((K_SPOOLER, "Start")) == 4:
            raise OSError("service is disabled")
        self.services[name] = True


def scan(*categories: str) -> ScanSession:
    fs = [
        finding(c, Severity.HIGH, Confidence.HIGH, FindingKind.MISCONFIGURATION) for c in categories
    ]
    return session(result("security_config", [cov("security_config", "a", DONE)], fs))


@pytest.fixture
def ops() -> FakeOps:
    return FakeOps()


@pytest.fixture
def engine(ops: FakeOps, tmp_path: Path) -> RemediationEngine:
    return RemediationEngine(ops, tmp_path, elevated=True)


def approve(plan: Plan, ok: bool = True, op: str = "analyst") -> ApprovalRecord:
    return ApprovalRecord(action_id=plan.action.action_id, operator=op, approved=ok)


def only(engine: RemediationEngine, category: str) -> Plan:
    (plan,) = engine.propose(scan(category))
    return plan


class TestPlanning:
    def test_catalog_is_safe(self) -> None:
        for fix in CATALOG.values():
            text = (fix.title + fix.description).lower()
            assert "defender" not in text and fix.consequences
            for t in fix.dwords:
                assert not t.key.lower().startswith("software\\microsoft\\windows defender")

    def test_propose_only_catalogued_and_dedup(self, engine: RemediationEngine) -> None:
        plans = engine.propose(scan("config_wdigest", "config_wdigest", "net_listen"))
        assert [p.fix.category for p in plans] == ["config_wdigest"]
        assert plans[0].action.state is RemediationState.PROPOSED

    def test_preview_shows_exact_change(self, engine: RemediationEngine) -> None:
        text = only(engine, "config_wdigest").preview()
        assert "UseLogonCredential: 1 -> 0" in text and "Consequences" in text

    def test_already_set_is_not_needed(self, engine: RemediationEngine, ops: FakeOps) -> None:
        ops.reg[(K_WDIGEST, "UseLogonCredential")] = 0
        assert not only(engine, "config_wdigest").needed

    def test_absent_value(self, engine: RemediationEngine) -> None:
        plan = only(engine, "config_llmnr")
        assert "(not set) -> 0" in plan.preview()


class TestExecute:
    def test_apply_verify_audit(
        self, engine: RemediationEngine, ops: FakeOps, tmp_path: Path
    ) -> None:
        plan = only(engine, "config_wdigest")
        action = engine.execute(plan, approve(plan))
        assert action.state is RemediationState.VERIFIED
        assert ops.reg[(K_WDIGEST, "UseLogonCredential")] == 0
        backup = json.loads((tmp_path / "backups" / f"{action.action_id}.json").read_text())
        assert backup["changes"][0]["before"] == 1
        events = [e["event"] for e in engine.audit.entries()]
        assert events == ["approved", "backup_written", "executed", "verified"]
        assert engine.audit.verify()[0]

    def test_rejected_changes_nothing(self, engine: RemediationEngine, ops: FakeOps) -> None:
        plan = only(engine, "config_wdigest")
        assert engine.execute(plan, approve(plan, ok=False)).state is RemediationState.REJECTED
        assert ops.calls == []

    def test_wrong_approval_refused(self, engine: RemediationEngine, ops: FakeOps) -> None:
        a, b = engine.propose(scan("config_wdigest", "config_llmnr"))
        with pytest.raises(RemediationError, match="different action"):
            engine.execute(a, approve(b))
        assert ops.calls == []

    def test_not_elevated_refused(self, ops: FakeOps, tmp_path: Path) -> None:
        eng = RemediationEngine(ops, tmp_path, elevated=False)
        plan = only(eng, "config_wdigest")
        with pytest.raises(RemediationError, match="administrator"):
            eng.execute(plan, approve(plan))
        assert ops.calls == []

    def test_state_changed_since_preview(self, engine: RemediationEngine, ops: FakeOps) -> None:
        plan = only(engine, "config_wdigest")
        ops.reg[(K_WDIGEST, "UseLogonCredential")] = 2
        with pytest.raises(RemediationError, match="changed since the preview"):
            engine.execute(plan, approve(plan))
        assert ops.calls == []

    def test_failure_undone(self, engine: RemediationEngine, ops: FakeOps) -> None:
        plan = only(engine, "server_print_spooler")
        ops.fail_on = "Start"
        with pytest.raises(RemediationError, match="undone"):
            engine.execute(plan, approve(plan))
        assert ops.services["Spooler"] is True  # restarted
        assert plan.action.state is RemediationState.FAILED

    def test_verify_failure_rolls_back(self, engine: RemediationEngine, ops: FakeOps) -> None:
        plan = only(engine, "config_wdigest")
        ops.ignore_writes = True  # e.g. a policy reverts the value immediately
        with pytest.raises(RemediationError, match="Verification failed"):
            engine.execute(plan, approve(plan))
        assert engine.audit.entries()[-1]["event"] == "verify_failed_rolled_back"

    def test_cannot_run_twice(self, engine: RemediationEngine) -> None:
        plan = only(engine, "config_wdigest")
        engine.execute(plan, approve(plan))
        with pytest.raises(RemediationError):
            engine.execute(plan, approve(plan))


class TestRollback:
    def test_spooler_roundtrip_order(self, engine: RemediationEngine, ops: FakeOps) -> None:
        ops.reg[(K_SPOOLER, "Start")] = 2
        plan = only(engine, "server_print_spooler")
        engine.execute(plan, approve(plan))
        assert ops.services["Spooler"] is False and ops.reg[(K_SPOOLER, "Start")] == 4
        engine.rollback(plan.action.action_id, "analyst")
        assert ops.services["Spooler"] is True and ops.reg[(K_SPOOLER, "Start")] == 2
        assert ops.calls[-2:] == ["set Start=2", "start Spooler"]

    def test_absent_value_deleted_on_rollback(
        self, engine: RemediationEngine, ops: FakeOps
    ) -> None:
        plan = only(engine, "config_llmnr")
        engine.execute(plan, approve(plan))
        engine.rollback(plan.action.action_id, "analyst")
        assert ops.calls[-1] == "del EnableMulticast"
        assert engine.history()[0]["rolled_back"] is True
        with pytest.raises(RemediationError, match="already"):
            engine.rollback(plan.action.action_id, "analyst")

    def test_drift_refused(self, engine: RemediationEngine, ops: FakeOps) -> None:
        plan = only(engine, "config_wdigest")
        engine.execute(plan, approve(plan))
        ops.reg[(K_WDIGEST, "UseLogonCredential")] = 7
        with pytest.raises(RemediationError, match="changed since"):
            engine.rollback(plan.action.action_id, "analyst")
        assert ops.reg[(K_WDIGEST, "UseLogonCredential")] == 7

    def test_bad_ids(self, engine: RemediationEngine) -> None:
        for bad in ("..\\..\\x", "nope"):
            with pytest.raises(RemediationError):
                engine.rollback(bad, "analyst")


class TestAudit:
    def test_tamper_detection(self, tmp_path: Path) -> None:
        log = AuditLog(tmp_path / "a.jsonl")
        for i in range(3):
            log.append("e", f"id{i}", "op", n=i)
        assert log.verify() == (True, 3, "3 entries, chain intact")
        lines = log.path.read_text(encoding="utf-8").splitlines()
        log.path.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
        assert "chain broken" in log.verify()[2]
        log.path.write_text("\n".join(lines).replace('"op"', '"eve"', 1) + "\n", encoding="utf-8")
        assert "modified" in log.verify()[2]


class TestPage:
    def test_page_requires_review_and_name(
        self, qtbot: Any, engine: RemediationEngine, ops: FakeOps
    ) -> None:
        from albiz.ui.pages.remediation import RemediationPage

        p = RemediationPage(engine, confirm=False)
        qtbot.addWidget(p)
        p.apply_scan(scan("config_wdigest"))
        assert "1 -> 0" in p.preview.toPlainText()
        assert not p.apply_btn.isEnabled()
        p.operator.setText("analyst")
        assert not p.apply_btn.isEnabled()
        p.reviewed.setChecked(True)
        assert p.apply_btn.isEnabled()
        p.apply_selected()
        assert ops.reg[(K_WDIGEST, "UseLogonCredential")] == 0
        assert "verified" in p.status.text() and p.done.rowCount() == 1
        assert not p.apply_btn.isEnabled()
        p.done.selectRow(0)
        p.rollback_selected()
        assert ops.reg[(K_WDIGEST, "UseLogonCredential")] == 1

    def test_not_elevated_cannot_apply(self, qtbot: Any, ops: FakeOps, tmp_path: Path) -> None:
        from albiz.ui.pages.remediation import RemediationPage

        p = RemediationPage(RemediationEngine(ops, tmp_path, elevated=False), confirm=False)
        qtbot.addWidget(p)
        p.apply_scan(scan("config_wdigest"))
        p.operator.setText("analyst")
        p.reviewed.setChecked(True)
        assert not p.apply_btn.isEnabled()
