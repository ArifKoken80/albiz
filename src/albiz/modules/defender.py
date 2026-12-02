"""MODULE 2 - Microsoft Defender health (+ optional on-demand quick scan).

Reads Defender's own supported interfaces (WMI ``MSFT_MpComputerStatus``,
``MSFT_MpPreference``, ``MSFT_MpThreat``, ``MSFT_MpThreatDetection``). ALBIZ never
changes Defender preferences, never disables or bypasses Defender, and starts
a scan only when the operator explicitly opted in for this session.

Every rule below is explainable: it states the expected and the observed value.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol

from albiz.domain.enums import (
    Confidence,
    CoverageState,
    FindingKind,
    PrivilegeLevel,
    Severity,
)
from albiz.domain.models import Evidence, ModuleResult
from albiz.domain.ports import CancellationToken, ScanContext
from albiz.infra.errors import ScanCancelledError
from albiz.modules.base import Check, ResultBuilder

MODULE_ID = "defender_health"
ADMIN_SENTINEL = "N/A: Must be an administrator"
NEVER = (-1, 4294967295)  # Defender reports "never" as -1 / UINT32_MAX

SIGNATURE_AGE_MEDIUM_DAYS = 3
SIGNATURE_AGE_HIGH_DAYS = 7
QUICK_SCAN_STALE_DAYS = 30

PASSIVE_MODES = {"passive mode", "sxs passive mode", "edr block mode"}

# ThreatStatusID values that mean the threat may still be present
UNRESOLVED_STATUS = {0: "unknown", 1: "detected", 5: "allowed", 102: "quarantine failed",
                     103: "remove failed", 104: "allow failed", 105: "abandoned",
                     107: "block failed"}  # fmt: skip
RESOLVED_STATUS = {2: "cleaned", 3: "quarantined", 4: "removed", 6: "blocked"}
SEVERITY_MAP = {0: Severity.MEDIUM, 1: Severity.LOW, 2: Severity.MEDIUM, 4: Severity.HIGH,
                5: Severity.CRITICAL}  # fmt: skip

RISKY_EXTENSIONS = {"exe", "dll", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse",
                    "wsf", "hta", "scr", "msi", "com", "lnk", "jar"}  # fmt: skip
RISKY_PROCESSES = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                   "mshta.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe",
                   "certutil.exe", "bitsadmin.exe", "explorer.exe", "svchost.exe"}  # fmt: skip
_DRIVE_ROOT = re.compile(r"^[a-z]:\\?\*?$", re.IGNORECASE)
_RISKY_PATH_PARTS = ("\\temp", "\\tmp", "\\downloads", "\\appdata", "\\users\\public",
                     "%temp%", "%appdata%", "%userprofile%")  # fmt: skip


# ------------------------------------------------------------------ port


@dataclass(frozen=True)
class QuickScanOutcome:
    returncode: int
    output: str
    duration_s: float


class DefenderProvider(Protocol):
    def computer_status(self) -> dict[str, object]: ...
    def preferences(self) -> dict[str, object]: ...
    def threats(self) -> list[dict[str, object]]: ...
    def detections(self) -> list[dict[str, object]]: ...
    def quick_scan(self, cancel: CancellationToken, timeout_s: int) -> QuickScanOutcome: ...


# --------------------------------------------------------------- helpers


@dataclass(frozen=True)
class Rule:
    """A finding candidate produced by a pure rule function."""

    title: str
    severity: Severity
    confidence: Confidence
    resource: str
    expected: str
    observed: str
    why: str
    action: str
    kind: FindingKind = FindingKind.MISCONFIGURATION
    category: str = "defender"

    @property
    def explanation(self) -> str:
        return f"Expected: {self.expected}. Observed: {self.observed}. {self.why}"


def _bool(v: object) -> bool | None:
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.lower() in ("true", "false"):
        return v.lower() == "true"
    return None


def _int(v: object) -> int | None:
    try:
        return int(v)  # type: ignore[call-overload,no-any-return]
    except (TypeError, ValueError):
        return None


def _list(v: object) -> list[str]:
    if v is None:
        return []
    if isinstance(v, list | tuple):
        return [str(x) for x in v if x not in (None, "")]
    return [str(v)] if str(v) else []


def is_passive(status: dict[str, object]) -> bool:
    return str(status.get("AMRunningMode", "")).lower() in PASSIVE_MODES


# ----------------------------------------------------------------- rules


def status_rules(status: dict[str, object]) -> list[Rule]:
    rules: list[Rule] = []
    mode = str(status.get("AMRunningMode", "") or "unknown")

    if is_passive(status):
        rules.append(Rule(
            "Microsoft Defender is in passive mode", Severity.INFORMATIONAL, Confidence.HIGH,
            "Microsoft Defender Antivirus", "Normal (Defender is the primary antivirus)",
            f"AMRunningMode={mode}",
            "Another antivirus is primary. ALBIZ cannot assess that product's health; "
            "Defender real-time checks are not applicable in this mode.",
            "Verify the health of the primary antivirus product with its own tools.",
            kind=FindingKind.INFORMATIONAL,
        ))  # fmt: skip
        return rules

    if (
        _bool(status.get("AMServiceEnabled")) is False
        or _bool(status.get("AntivirusEnabled")) is False
    ):
        rules.append(Rule(
            "Microsoft Defender Antivirus is disabled", Severity.CRITICAL, Confidence.HIGH,
            "Microsoft Defender Antivirus", "AMServiceEnabled=True and AntivirusEnabled=True",
            f"AMServiceEnabled={status.get('AMServiceEnabled')}, "
            f"AntivirusEnabled={status.get('AntivirusEnabled')}, AMRunningMode={mode}",
            "Without an active antivirus, known malware is not blocked.",
            "Enable Microsoft Defender Antivirus, or confirm another antivirus is active.",
        ))  # fmt: skip
        return rules

    if _bool(status.get("RealTimeProtectionEnabled")) is False:
        rules.append(Rule(
            "Real-time protection is turned off", Severity.HIGH, Confidence.HIGH,
            "Microsoft Defender real-time protection", "RealTimeProtectionEnabled=True",
            "RealTimeProtectionEnabled=False",
            "Files are not scanned when opened or executed, so malware can run unnoticed.",
            "Turn on real-time protection in Windows Security.",
        ))  # fmt: skip
    else:
        components = {
            "BehaviorMonitorEnabled": "behavior monitoring",
            "IoavProtectionEnabled": "download/attachment scanning (IOAV)",
            "OnAccessProtectionEnabled": "on-access protection",
        }
        off = [label for key, label in components.items() if _bool(status.get(key)) is False]
        if off:
            rules.append(Rule(
                "Real-time protection components are disabled", Severity.MEDIUM,
                Confidence.HIGH, "Microsoft Defender real-time protection",
                "all real-time components enabled", "disabled: " + ", ".join(off),
                "Each disabled component removes a layer of protection.",
                "Re-enable the listed components (check Group Policy if they revert).",
            ))  # fmt: skip

    if _bool(status.get("IsTamperProtected")) is False:
        rules.append(Rule(
            "Tamper protection is off", Severity.MEDIUM, Confidence.HIGH,
            "Microsoft Defender tamper protection", "IsTamperProtected=True",
            "IsTamperProtected=False",
            "Malware or users with admin rights can silently disable Defender settings.",
            "Turn on tamper protection in Windows Security (or via your management tool).",
        ))  # fmt: skip

    rules.extend(signature_rules(status))
    return rules


def signature_rules(status: dict[str, object]) -> list[Rule]:
    age = _int(status.get("AntivirusSignatureAge"))
    out_of_date = _bool(status.get("DefenderSignaturesOutOfDate"))
    version = status.get("AntivirusSignatureVersion", "unknown")
    if age is None or age in NEVER:
        if out_of_date:
            age = SIGNATURE_AGE_HIGH_DAYS
        else:
            return []
    if age >= SIGNATURE_AGE_HIGH_DAYS:
        sev = Severity.HIGH
    elif age >= SIGNATURE_AGE_MEDIUM_DAYS or out_of_date:
        sev = Severity.MEDIUM
    else:
        return []
    return [Rule(
        "Defender security intelligence is out of date", sev, Confidence.HIGH,
        "Microsoft Defender security intelligence",
        f"signatures younger than {SIGNATURE_AGE_MEDIUM_DAYS} days",
        f"AntivirusSignatureAge={age} days, version {version}, "
        f"DefenderSignaturesOutOfDate={out_of_date}",
        "Defender normally updates several times a day; old signatures miss new malware.",
        "Update security intelligence (Windows Update or offline definition package).",
        category="detection_engine_outdated",
    )]  # fmt: skip


def scan_history_rules(status: dict[str, object]) -> list[Rule]:
    q_age = _int(status.get("QuickScanAge"))
    f_age = _int(status.get("FullScanAge"))
    if q_age is None:
        return []
    never = q_age in NEVER
    if not never and q_age < QUICK_SCAN_STALE_DAYS:
        return []
    observed = "no quick scan recorded" if never else f"last quick scan {q_age} days ago"
    observed += (
        ", no full scan recorded" if f_age in NEVER else f", last full scan {f_age} days ago"
    )
    return [Rule(
        "No recent Defender scan", Severity.LOW, Confidence.HIGH,
        "Microsoft Defender scheduled scans",
        f"a quick scan within {QUICK_SCAN_STALE_DAYS} days", observed,
        "Scheduled scans find dormant malware that real-time protection did not see.",
        "Check the scheduled scan configuration or run a quick scan.",
    )]  # fmt: skip


def preference_rules(prefs: dict[str, object]) -> list[Rule]:
    rules: list[Rule] = []
    if _int(prefs.get("MAPSReporting")) == 0:
        rules.append(Rule(
            "Cloud-delivered protection is disabled", Severity.MEDIUM, Confidence.HIGH,
            "Microsoft Defender cloud protection (MAPS)", "MAPSReporting=1 or 2",
            "MAPSReporting=0",
            "Cloud protection blocks new threats within seconds, before signatures exist.",
            "Enable cloud-delivered protection in Windows Security.",
        ))  # fmt: skip
    if _int(prefs.get("PUAProtection")) == 0:
        rules.append(Rule(
            "Potentially unwanted app (PUA) blocking is off", Severity.LOW, Confidence.HIGH,
            "Microsoft Defender PUA protection", "PUAProtection=1 (block)", "PUAProtection=0",
            "Adware, bundlers and similar unwanted software are not blocked.",
            "Enable PUA protection (reputation-based protection in Windows Security).",
        ))  # fmt: skip
    return rules


def exclusions_visible(prefs: dict[str, object]) -> bool:
    values = [*_list(prefs.get("ExclusionPath")), *_list(prefs.get("ExclusionExtension")),
              *_list(prefs.get("ExclusionProcess"))]  # fmt: skip
    return not any(v.startswith(ADMIN_SENTINEL) for v in values)


def exclusion_rules(prefs: dict[str, object]) -> list[Rule]:
    """Only call when ``exclusions_visible``; the admin sentinel is not an exclusion."""
    paths = _list(prefs.get("ExclusionPath"))
    exts = [e.lstrip("*.").lower() for e in _list(prefs.get("ExclusionExtension"))]
    procs = [p.lower() for p in _list(prefs.get("ExclusionProcess"))]
    risky: list[str] = []
    for p in paths:
        low = p.lower().rstrip("\\")
        if _DRIVE_ROOT.match(p.strip()) or low in ("c:", "\\", "*"):
            risky.append(f"path {p!r} excludes a whole drive")
        elif any(part in low for part in _RISKY_PATH_PARTS):
            risky.append(f"path {p!r} is a common malware staging location")
    risky += [
        f"extension .{e} covers executable/script files" for e in exts if e in RISKY_EXTENSIONS
    ]
    risky += [f"process {p!r} is a common living-off-the-land binary"
              for p in procs if p.rsplit("\\", 1)[-1] in RISKY_PROCESSES]  # fmt: skip

    rules: list[Rule] = []
    if risky:
        rules.append(Rule(
            "Broad or high-risk Defender exclusions", Severity.HIGH, Confidence.MEDIUM,
            "Microsoft Defender exclusions", "no exclusions covering drives, staging "
            "folders, executable types or script hosts", "; ".join(risky),
            "Malware placed in or launched through an excluded location is never scanned. "
            "Confidence is medium because some exclusions are deliberate.",
            "Review each exclusion with its owner; narrow or remove it.",
        ))  # fmt: skip
    total = len(paths) + len(exts) + len(procs)
    if total and not risky:
        rules.append(Rule(
            "Defender exclusions are configured", Severity.INFORMATIONAL, Confidence.HIGH,
            "Microsoft Defender exclusions", "exclusions reviewed periodically",
            f"{len(paths)} path, {len(exts)} extension, {len(procs)} process exclusion(s)",
            "No exclusion matched a high-risk pattern.", "Review exclusions periodically.",
            kind=FindingKind.INFORMATIONAL,
        ))  # fmt: skip
    return rules


@dataclass(frozen=True)
class ThreatView:
    threat_id: str
    name: str
    severity: Severity
    status: str
    unresolved: bool
    resources: list[str]
    detected: str


def correlate_threats(
    threats: Sequence[dict[str, object]], detections: Sequence[dict[str, object]]
) -> list[ThreatView]:
    by_id = {str(t.get("ThreatID")): t for t in threats}
    latest: dict[str, dict[str, object]] = {}
    for d in detections:
        tid = str(d.get("ThreatID"))
        if tid not in latest or str(d.get("InitialDetectionTime", "")) > str(
            latest[tid].get("InitialDetectionTime", "")
        ):
            latest[tid] = d
    out: list[ThreatView] = []
    for tid in sorted(set(by_id) | set(latest)):
        t, d = by_id.get(tid, {}), latest.get(tid, {})
        status_id = _int(d.get("ThreatStatusID"))
        active = _bool(t.get("IsActive")) is True
        unresolved = active or (status_id in UNRESOLVED_STATUS)
        if status_id in UNRESOLVED_STATUS:
            status = UNRESOLVED_STATUS[status_id]
        else:
            status = RESOLVED_STATUS.get(status_id if status_id is not None else -1, "unknown")
        out.append(ThreatView(
            threat_id=tid,
            name=str(t.get("ThreatName") or d.get("ThreatName") or f"Threat {tid}"),
            severity=SEVERITY_MAP.get(_int(t.get("SeverityID")) or 0, Severity.MEDIUM),
            status="active" if active else status,
            unresolved=unresolved,
            resources=_list(d.get("Resources")) or _list(t.get("Resources")),
            detected=str(d.get("InitialDetectionTime") or ""),
        ))  # fmt: skip
    return out


# ---------------------------------------------------------------- module


class DefenderHealthModule:
    module_id = MODULE_ID
    title = "Defender health"
    requires_admin = False

    def __init__(self, provider: DefenderProvider, scan_timeout_s: int = 3600) -> None:
        self._p = provider
        self._timeout = scan_timeout_s
        self._status: dict[str, object] | None = None

    def run(self, ctx: ScanContext) -> ModuleResult:
        b = ResultBuilder(MODULE_ID)
        steps: list[tuple[str, str, Callable[[ResultBuilder, Check, ScanContext], None]]] = [
            ("status", "Antivirus and real-time protection", self._check_status),
            ("scan_history", "Scheduled scan history", self._check_scan_history),
            ("preferences", "Protection preferences", self._check_preferences),
            ("exclusions", "Exclusions", self._check_exclusions),
        ]
        if ctx.profile.defender_quick_scan:
            # before threat history, so detections from this scan are included
            steps.append(("quick_scan", "On-demand quick scan", self._quick_scan))
        steps.append(("threat_history", "Threat history", self._check_threats))
        for i, (cid, title, fn) in enumerate(steps):
            if ctx.cancel.cancelled:
                self._skip(b, steps[i:])
                break
            ctx.progress.report(MODULE_ID, i / len(steps), title)
            try:
                with b.check(cid, title) as chk:
                    fn(b, chk, ctx)
            except ScanCancelledError:
                self._skip(b, steps[i + 1 :])
                break
        ctx.progress.report(MODULE_ID, 1.0, "Defender assessment complete")
        return b.build()

    @staticmethod
    def _skip(b: ResultBuilder, rest: Sequence[tuple[str, str, object]]) -> None:
        for cid, title, _ in rest:
            with b.check(cid, title) as chk:
                chk.set(CoverageState.SKIPPED, "cancelled by operator")

    def _emit(self, b: ResultBuilder, rules: list[Rule], ev: Evidence) -> None:
        for r in rules:
            b.add_finding(
                title=r.title, description=r.observed, category=r.category, kind=r.kind,
                severity=r.severity, confidence=r.confidence, affected_resource=r.resource,
                evidence=[ev], explanation=r.explanation, recommended_action=r.action,
            )  # fmt: skip

    def status(self) -> dict[str, object]:
        if self._status is None:
            self._status = self._p.computer_status()
        return self._status

    # ----------------------------------------------------------- checks

    def _check_status(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        s = self.status()
        ev = b.add_evidence("wmi:MSFT_MpComputerStatus", "Defender computer status", dict(s))
        self._emit(b, status_rules(s), ev)

    def _check_scan_history(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        s = self.status()
        if is_passive(s):
            chk.set(CoverageState.NOT_APPLICABLE, "Defender is in passive mode")
            return
        keys = ("QuickScanAge", "QuickScanEndTime", "FullScanAge", "FullScanEndTime")
        ev = b.add_evidence(
            "wmi:MSFT_MpComputerStatus", "Scan history", {k: s.get(k) for k in keys}
        )
        self._emit(b, scan_history_rules(s), ev)

    def _check_preferences(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        if is_passive(self.status()):
            chk.set(CoverageState.NOT_APPLICABLE, "Defender is in passive mode")
            return
        prefs = self._p.preferences()
        keys = ("MAPSReporting", "PUAProtection", "SubmitSamplesConsent",
                "DisableRealtimeMonitoring", "DisableTamperProtection")  # fmt: skip
        ev = b.add_evidence(
            "wmi:MSFT_MpPreference", "Selected protection preferences",
            {k: prefs.get(k) for k in keys},
        )  # fmt: skip
        self._emit(b, preference_rules(prefs), ev)

    def _check_exclusions(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        prefs = self._p.preferences()
        if not exclusions_visible(prefs):
            chk.set(
                CoverageState.PERMISSION_DENIED,
                "Defender hides exclusions from non-administrators; run ALBIZ elevated",
            )
            return
        keys = ("ExclusionPath", "ExclusionExtension", "ExclusionProcess")
        ev = b.add_evidence(
            "wmi:MSFT_MpPreference", "Defender exclusions", {k: _list(prefs.get(k)) for k in keys}
        )
        self._emit(b, exclusion_rules(prefs), ev)

    def _check_threats(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        views = correlate_threats(self._p.threats(), self._p.detections())
        ev = b.add_evidence(
            "wmi:MSFT_MpThreat+MSFT_MpThreatDetection",
            f"{len(views)} threat(s) in Defender history",
            {"threats": [v.__dict__ | {"severity": v.severity.value} for v in views]},
        )
        for v in views:
            where = ", ".join(v.resources[:3]) or "unknown resource"
            if v.unresolved:
                b.add_finding(
                    title=f"Unresolved threat: {v.name}", category="malware",
                    description=f"Microsoft Defender reports {v.name} with status '{v.status}'.",
                    kind=FindingKind.DETECTION, severity=max(v.severity, Severity.HIGH,
                                                             key=lambda s: s.rank),
                    confidence=Confidence.HIGH, affected_resource=where, evidence=[ev],
                    explanation=f"Detected by Microsoft Defender (threat id {v.threat_id}); "
                    f"remediation status: {v.status}. First detected {v.detected or 'unknown'}.",
                    recommended_action="Open Windows Security > Protection history and "
                    "remediate; isolate the host if the threat executed.",
                )  # fmt: skip
            else:
                b.add_finding(
                    title=f"Previously remediated threat: {v.name}", category="malware_history",
                    description=f"{v.name} was {v.status} by Microsoft Defender.",
                    kind=FindingKind.INFORMATIONAL, severity=Severity.LOW,
                    confidence=Confidence.HIGH, affected_resource=where, evidence=[ev],
                    explanation="Past detections can indicate risky behaviour or a source "
                    "of reinfection, but the threat itself was handled.",
                    recommended_action="Review how the threat arrived.",
                )  # fmt: skip
        if ctx.host.privilege is not PrivilegeLevel.ADMINISTRATOR:
            chk.set(
                CoverageState.PARTIAL,
                "threat history may be incomplete without elevation",
            )

    def _quick_scan(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        if is_passive(self.status()):
            chk.set(CoverageState.NOT_APPLICABLE, "Defender is in passive mode")
            return
        out = self._p.quick_scan(ctx.cancel, self._timeout)
        ev = b.add_evidence(
            "process:MpCmdRun -Scan -ScanType 1",
            f"Defender quick scan exit code {out.returncode}",
            {"returncode": out.returncode, "duration_s": round(out.duration_s, 1),
             "output_tail": out.output[-2000:]},
        )  # fmt: skip
        if out.returncode == 2:
            b.add_finding(
                title="Defender quick scan found threats", category="malware",
                description="MpCmdRun reported detections during the on-demand quick scan.",
                kind=FindingKind.DETECTION, severity=Severity.HIGH, confidence=Confidence.HIGH,
                affected_resource="Microsoft Defender quick scan", evidence=[ev],
                explanation="MpCmdRun exit code 2 means threats were detected. Details are in "
                "Defender's protection history (see the threat history check).",
                recommended_action="Review Windows Security > Protection history.",
            )  # fmt: skip
        elif out.returncode != 0:
            chk.set(CoverageState.ERROR, f"MpCmdRun exited with code {out.returncode}")
