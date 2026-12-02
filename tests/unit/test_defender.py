"""Defender module tests. All Defender data is synthetic, modelled on real WMI output."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import pytest
from tests.fakes import SCENARIOS

from albiz.application.orchestrator import ScanOrchestrator
from albiz.application.summary import summarize
from albiz.application.tasks import CancellationToken, TaskContext
from albiz.domain.enums import (
    AssessmentVerdict,
    Confidence,
    CoverageState,
    FindingKind,
    PrivilegeLevel,
    ScanProfileKind,
    Severity,
)
from albiz.domain.models import HostInfo, ModuleResult, ScanProfile, ScanSession
from albiz.infra.errors import (
    ComponentUnavailableError,
    ProcessTimeoutError,
    ScanCancelledError,
)
from albiz.infra.process import SafeProcessRunner
from albiz.modules.defender import (
    ADMIN_SENTINEL,
    DefenderHealthModule,
    QuickScanOutcome,
    correlate_threats,
    exclusion_rules,
    exclusions_visible,
    preference_rules,
    scan_history_rules,
    signature_rules,
    status_rules,
)
from albiz.platform.windows.adapter import WindowsPlatformAdapter
from albiz.platform.windows.wmi import parse_wmi_datetime

# Values copied from a real, healthy Windows 11 25H2 host (non-elevated query).
HEALTHY_STATUS: dict[str, object] = {
    "AMRunningMode": "Normal",
    "AMServiceEnabled": True,
    "AntivirusEnabled": True,
    "RealTimeProtectionEnabled": True,
    "BehaviorMonitorEnabled": True,
    "IoavProtectionEnabled": True,
    "OnAccessProtectionEnabled": True,
    "IsTamperProtected": True,
    "AntivirusSignatureAge": 0,
    "AntivirusSignatureVersion": "1.463.568.0",
    "DefenderSignaturesOutOfDate": False,
    "QuickScanAge": 3,
    "FullScanAge": -1,
}
NONADMIN_EXCLUSIONS = [f"{ADMIN_SENTINEL} to view exclusions"]
HEALTHY_PREFS: dict[str, object] = {
    "MAPSReporting": 2,
    "PUAProtection": 1,
    "ExclusionPath": NONADMIN_EXCLUSIONS,
    "ExclusionExtension": NONADMIN_EXCLUSIONS,
    "ExclusionProcess": NONADMIN_EXCLUSIONS,
}


def with_(base: dict[str, object], **kw: object) -> dict[str, object]:
    return {**base, **kw}


def titles(rules: list[Any]) -> set[str]:
    return {r.title for r in rules}


# ------------------------------------------------------------------ rules


class TestStatusRules:
    def test_healthy_has_no_findings(self) -> None:
        assert status_rules(HEALTHY_STATUS) == []

    def test_disabled_antivirus_is_critical_and_stops_further_rules(self) -> None:
        rules = status_rules(with_(HEALTHY_STATUS, AntivirusEnabled=False, IsTamperProtected=False))
        assert [r.severity for r in rules] == [Severity.CRITICAL]

    def test_passive_mode_is_informational_only(self) -> None:
        rules = status_rules(
            with_(HEALTHY_STATUS, AMRunningMode="Passive Mode", RealTimeProtectionEnabled=False)
        )
        assert len(rules) == 1 and rules[0].kind is FindingKind.INFORMATIONAL

    def test_realtime_off(self) -> None:
        rules = status_rules(with_(HEALTHY_STATUS, RealTimeProtectionEnabled=False))
        assert titles(rules) == {"Real-time protection is turned off"}
        assert "Expected: RealTimeProtectionEnabled=True" in rules[0].explanation

    def test_components_off_grouped(self) -> None:
        rules = status_rules(
            with_(HEALTHY_STATUS, BehaviorMonitorEnabled=False, IoavProtectionEnabled=False)
        )
        (r,) = rules
        assert "behavior monitoring" in r.observed and "IOAV" in r.observed

    def test_tamper_off(self) -> None:
        rules = status_rules(with_(HEALTHY_STATUS, IsTamperProtected=False))
        assert titles(rules) == {"Tamper protection is off"}

    def test_string_booleans_from_wmi(self) -> None:
        assert status_rules(with_(HEALTHY_STATUS, RealTimeProtectionEnabled="False"))


class TestSignatureRules:
    @pytest.mark.parametrize(
        ("age", "expected"),
        [(0, None), (2, None), (3, Severity.MEDIUM), (6, Severity.MEDIUM), (7, Severity.HIGH),
         (30, Severity.HIGH)],
    )  # fmt: skip
    def test_age_thresholds(self, age: int, expected: Severity | None) -> None:
        rules = signature_rules(with_(HEALTHY_STATUS, AntivirusSignatureAge=age))
        assert (rules[0].severity if rules else None) is expected

    def test_out_of_date_flag_alone(self) -> None:
        (r,) = signature_rules(with_(HEALTHY_STATUS, DefenderSignaturesOutOfDate=True))
        assert r.severity is Severity.MEDIUM and r.category == "detection_engine_outdated"

    def test_unknown_age_is_not_guessed(self) -> None:
        assert signature_rules(with_(HEALTHY_STATUS, AntivirusSignatureAge=None)) == []


class TestScanHistoryRules:
    def test_recent(self) -> None:
        assert scan_history_rules(HEALTHY_STATUS) == []

    @pytest.mark.parametrize("age", [30, 4294967295, -1])
    def test_stale_or_never(self, age: int) -> None:
        (r,) = scan_history_rules(with_(HEALTHY_STATUS, QuickScanAge=age))
        assert r.severity is Severity.LOW


class TestPreferenceRules:
    def test_healthy(self) -> None:
        assert preference_rules(HEALTHY_PREFS) == []

    def test_cloud_and_pua_off(self) -> None:
        rules = preference_rules(with_(HEALTHY_PREFS, MAPSReporting=0, PUAProtection=0))
        assert {r.severity for r in rules} == {Severity.MEDIUM, Severity.LOW}


class TestExclusionRules:
    def test_admin_sentinel_is_not_an_exclusion(self) -> None:
        assert not exclusions_visible(HEALTHY_PREFS)

    def test_empty_exclusions(self) -> None:
        prefs = with_(HEALTHY_PREFS, ExclusionPath=None, ExclusionExtension=None,
                      ExclusionProcess=None)  # fmt: skip
        assert exclusions_visible(prefs) and exclusion_rules(prefs) == []

    @pytest.mark.parametrize(
        ("field_name", "value", "fragment"),
        [
            ("ExclusionPath", ["C:\\"], "whole drive"),
            ("ExclusionPath", ["D:"], "whole drive"),
            ("ExclusionPath", ["C:\\Users\\bob\\Downloads"], "staging"),
            ("ExclusionPath", ["%TEMP%\\build"], "staging"),
            ("ExclusionExtension", [".exe"], ".exe"),
            ("ExclusionExtension", ["ps1"], ".ps1"),
            ("ExclusionProcess", ["C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"],
             "living-off-the-land"),
        ],
    )  # fmt: skip
    def test_risky(self, field_name: str, value: list[str], fragment: str) -> None:
        prefs = with_(HEALTHY_PREFS, ExclusionPath=[], ExclusionExtension=[], ExclusionProcess=[])
        prefs[field_name] = value
        (r,) = exclusion_rules(prefs)
        assert r.severity is Severity.HIGH and r.confidence is Confidence.MEDIUM
        assert fragment in r.observed

    def test_benign_exclusion_is_informational(self) -> None:
        prefs = with_(HEALTHY_PREFS, ExclusionPath=["C:\\BuildCache\\obj"], ExclusionExtension=[],
                      ExclusionProcess=[])  # fmt: skip
        (r,) = exclusion_rules(prefs)
        assert r.kind is FindingKind.INFORMATIONAL


class TestThreatCorrelation:
    def test_active_and_resolved(self) -> None:
        threats = [
            {"ThreatID": 1, "ThreatName": "Test:Win32/SyntheticA", "SeverityID": 5,
             "IsActive": False},
            {"ThreatID": 2, "ThreatName": "Test:Win32/SyntheticB", "SeverityID": 1,
             "IsActive": False},
        ]  # fmt: skip
        detections = [
            {"ThreatID": 1, "ThreatStatusID": 103, "Resources": ["file:_C:\\x\\a.bin"],
             "InitialDetectionTime": "20261201"},
            {"ThreatID": 2, "ThreatStatusID": 3, "Resources": ["file:_C:\\x\\b.bin"],
             "InitialDetectionTime": "20261101"},
        ]  # fmt: skip
        views = {v.threat_id: v for v in correlate_threats(threats, detections)}
        assert views["1"].unresolved and views["1"].status == "remove failed"
        assert views["1"].severity is Severity.CRITICAL
        assert not views["2"].unresolved and views["2"].status == "quarantined"

    def test_latest_detection_wins(self) -> None:
        detections = [
            {"ThreatID": 7, "ThreatStatusID": 1, "InitialDetectionTime": "20260101"},
            {"ThreatID": 7, "ThreatStatusID": 4, "InitialDetectionTime": "20260201"},
        ]
        (v,) = correlate_threats([], detections)
        assert v.status == "removed" and not v.unresolved


# ----------------------------------------------------------------- module


@dataclass
class FakeDefender:
    status: dict[str, object] = field(default_factory=lambda: dict(HEALTHY_STATUS))
    prefs: dict[str, object] = field(default_factory=lambda: dict(HEALTHY_PREFS))
    threat_rows: list[dict[str, object]] = field(default_factory=list)
    detection_rows: list[dict[str, object]] = field(default_factory=list)
    unavailable: bool = False
    scan_code: int = 0
    scans: int = 0

    def computer_status(self) -> dict[str, object]:
        if self.unavailable:
            raise ComponentUnavailableError("WMI namespace or class not present")
        return self.status

    def preferences(self) -> dict[str, object]:
        if self.unavailable:
            raise ComponentUnavailableError("WMI namespace or class not present")
        return self.prefs

    def threats(self) -> list[dict[str, object]]:
        if self.unavailable:
            raise ComponentUnavailableError("WMI namespace or class not present")
        return self.threat_rows

    def detections(self) -> list[dict[str, object]]:
        return self.detection_rows

    def quick_scan(self, cancel: Any, timeout_s: int) -> QuickScanOutcome:
        self.scans += 1
        return QuickScanOutcome(self.scan_code, "synthetic", 1.0)


def host(name: str = "win11_25h2_pro_limited_admin") -> HostInfo:
    reg, nat = SCENARIOS[name]
    return WindowsPlatformAdapter(reg, nat).host_info()


def run(
    provider: FakeDefender, *, quick_scan: bool = False, h: HostInfo | None = None
) -> tuple[ModuleResult, ScanSession]:
    h = h or host()
    profile = ScanProfile(
        kind=ScanProfileKind.CUSTOM,
        role=h.role,
        module_ids=("defender_health",),
        max_workers=1,
        low_impact=True,
        defender_quick_scan=quick_scan,
    )
    s = ScanSession(host=h, profile=profile, albiz_version="t").authorize("tester")
    done = ScanOrchestrator(s, {"defender_health": lambda: DefenderHealthModule(provider)}).run(
        TaskContext()
    )
    return done.results[0], done


def states(r: ModuleResult) -> dict[str, CoverageState]:
    return {c.check_id.split(".", 1)[1]: c.state for c in r.coverage}


class TestDefenderModule:
    def test_healthy_nonadmin(self) -> None:
        r, _ = run(FakeDefender())
        assert not r.findings
        st = states(r)
        assert st["status"] is CoverageState.COMPLETED
        assert st["exclusions"] is CoverageState.PERMISSION_DENIED
        assert st["threat_history"] is CoverageState.PARTIAL
        assert "quick_scan" not in st  # not requested -> not planned, not "skipped"

    def test_elevated_sees_exclusions_and_full_history(self) -> None:
        prefs = with_(HEALTHY_PREFS, ExclusionPath=["C:\\"], ExclusionExtension=[],
                      ExclusionProcess=[])  # fmt: skip
        r, _ = run(FakeDefender(prefs=prefs), h=host("win11_24h2_enterprise_elevated"))
        st = states(r)
        assert st["exclusions"] is CoverageState.COMPLETED
        assert st["threat_history"] is CoverageState.COMPLETED
        assert {f.severity for f in r.findings} == {Severity.HIGH}

    def test_defender_missing_is_unsupported_without_false_findings(self) -> None:
        r, done = run(FakeDefender(unavailable=True))
        st = states(r)
        assert st["status"] is CoverageState.UNSUPPORTED
        assert st["threat_history"] is CoverageState.UNSUPPORTED
        assert not r.findings  # cannot claim "disabled" when we could not look
        assert summarize(done).verdict is AssessmentVerdict.SCAN_INCOMPLETE

    def test_unresolved_threat_is_high_confidence_detection(self) -> None:
        fd = FakeDefender(
            threat_rows=[{"ThreatID": 9, "ThreatName": "Test:Win32/Synthetic", "SeverityID": 2,
                          "IsActive": True}],
            detection_rows=[{"ThreatID": 9, "ThreatStatusID": 1, "Resources": ["file:_C:\\t"]}],
        )  # fmt: skip
        r, done = run(fd)
        (f,) = r.findings
        assert f.kind is FindingKind.DETECTION and f.confidence is Confidence.HIGH
        assert f.severity is Severity.HIGH  # medium threat, but unresolved -> at least high
        assert f.evidence_ids
        assert summarize(done).verdict is AssessmentVerdict.THREAT_DETECTED

    def test_resolved_threat_is_informational(self) -> None:
        fd = FakeDefender(
            threat_rows=[{"ThreatID": 3, "ThreatName": "Test:Win32/Old", "SeverityID": 4}],
            detection_rows=[{"ThreatID": 3, "ThreatStatusID": 3}],
        )
        r, _ = run(fd)
        (f,) = r.findings
        assert f.kind is FindingKind.INFORMATIONAL and f.severity is Severity.LOW

    def test_outdated_signatures_set_engine_outdated_verdict(self) -> None:
        _r, done = run(FakeDefender(status=with_(HEALTHY_STATUS, AntivirusSignatureAge=10)))
        assert summarize(done).verdict is AssessmentVerdict.ENGINE_OUTDATED

    def test_passive_mode_marks_dependent_checks_not_applicable(self) -> None:
        r, _ = run(
            FakeDefender(status=with_(HEALTHY_STATUS, AMRunningMode="Passive Mode")),
            quick_scan=True,
        )
        st = states(r)
        assert st["scan_history"] is CoverageState.NOT_APPLICABLE
        assert st["quick_scan"] is CoverageState.NOT_APPLICABLE

    def test_quick_scan_only_when_opted_in(self) -> None:
        fd = FakeDefender()
        run(fd)
        assert fd.scans == 0
        r, _ = run(fd, quick_scan=True)
        assert fd.scans == 1 and states(r)["quick_scan"] is CoverageState.COMPLETED
        order = [c.check_id for c in r.coverage]
        assert order.index("defender_health.quick_scan") < order.index(
            "defender_health.threat_history"
        )

    def test_quick_scan_detection(self) -> None:
        r, _done = run(FakeDefender(scan_code=2), quick_scan=True)
        assert any(f.kind is FindingKind.DETECTION for f in r.findings)

    def test_quick_scan_error_code(self) -> None:
        r, _ = run(FakeDefender(scan_code=5), quick_scan=True)
        assert states(r)["quick_scan"] is CoverageState.ERROR

    def test_never_writes(self) -> None:
        """The provider port has no method that changes Defender configuration."""
        from albiz.modules.defender import DefenderProvider

        names = {n for n in dir(DefenderProvider) if not n.startswith("_")}
        assert names == {"computer_status", "preferences", "threats", "detections", "quick_scan"}

    def test_privilege_assumption(self) -> None:
        assert host().privilege is PrivilegeLevel.STANDARD


# --------------------------------------------------------------- helpers


class TestWmiDatetime:
    def test_parse(self) -> None:
        assert parse_wmi_datetime("20261202032717.000000+000") == datetime(
            2026, 12, 2, 3, 27, 17, tzinfo=UTC
        )

    def test_offset_minutes(self) -> None:
        dt = parse_wmi_datetime("20261202120000.000000+180")
        assert dt == datetime(2026, 12, 2, 9, 0, tzinfo=UTC)

    @pytest.mark.parametrize("bad", [None, "", "garbage", 123])
    def test_invalid(self, bad: object) -> None:
        assert parse_wmi_datetime(bad) is None


class TestRunCancellable:
    def _runner(self) -> SafeProcessRunner:
        from pathlib import Path

        return SafeProcessRunner({"python": Path(sys.executable)})

    def test_completes_with_output(self) -> None:
        r = self._runner().run_cancellable(
            "python", ["-c", "print('x' * 200000)"], timeout=30, is_cancelled=lambda: False
        )
        assert r.returncode == 0 and len(r.stdout.strip()) == 200000  # no pipe deadlock

    def test_cancel_calls_hook_and_terminates(self) -> None:
        tok = CancellationToken()
        hooked: list[bool] = []
        import threading

        threading.Timer(0.5, tok.cancel).start()
        with pytest.raises(ScanCancelledError):
            self._runner().run_cancellable(
                "python",
                ["-c", "import time; time.sleep(30)"],
                timeout=60,
                is_cancelled=lambda: tok.cancelled,
                on_cancel=lambda: hooked.append(True),
            )
        assert hooked == [True]

    def test_timeout(self) -> None:
        with pytest.raises(ProcessTimeoutError):
            self._runner().run_cancellable(
                "python", ["-c", "import time; time.sleep(30)"], timeout=1,
                is_cancelled=lambda: False,
            )  # fmt: skip


@pytest.mark.windows
def test_real_defender_status_readable() -> None:
    if sys.platform != "win32":
        pytest.skip("requires Windows")
    from albiz.platform.windows.defender import WindowsDefenderProvider

    try:
        status = WindowsDefenderProvider().computer_status()
    except ComponentUnavailableError:
        pytest.skip("Defender WMI interface not present on this host")
    assert "AMRunningMode" in status
