"""MODULE 4 - Process audit. Read-only: processes are listed, never touched.

Indicators (each named in the finding):
* a system process name running from outside the Windows folder (masquerading)
* a name one character away from a system process name (look-alike)
* a process running from a staging folder (Temp, Downloads, Public, ...)
* a command line matching a known living-off-the-land pattern
* an executable whose Authenticode signature is invalid
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from albiz.domain.enums import Confidence, CoverageState, FindingKind, Severity
from albiz.domain.models import ModuleResult
from albiz.domain.ports import ScanContext
from albiz.modules.base import Check, ResultBuilder
from albiz.modules.common import (
    SYSTEM_PROCESS_NAMES,
    cmdline_indicators,
    is_staging_path,
    is_windows_dir,
    lookalike_of,
    norm,
    run_steps,
    safe_cmdline,
)

MODULE_ID = "process_audit"
MAX_SIGNATURE_CHECKS = 200


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    ppid: int | None
    name: str
    exe: str | None  # None when access was denied
    cmdline: str | None
    username: str | None = None


@dataclass
class ProcessSnapshot:
    processes: list[ProcessInfo] = field(default_factory=list)
    denied: int = 0  # processes whose path/command line could not be read


class ProcessProvider(Protocol):
    def snapshot(self, cancel: Callable[[], None]) -> ProcessSnapshot: ...


class SignatureVerifier(Protocol):
    def verify(self, paths: list[Path]) -> Mapping[str, object]: ...


class ProcessAuditModule:
    module_id = MODULE_ID
    title = "Process audit"
    requires_admin = False

    def __init__(self, provider: ProcessProvider, verifier: SignatureVerifier | None) -> None:
        self._p = provider
        self._verifier = verifier
        self._snap: ProcessSnapshot | None = None

    def run(self, ctx: ScanContext) -> ModuleResult:
        b = ResultBuilder(MODULE_ID)
        return run_steps(
            b,
            ctx,
            MODULE_ID,
            [
                ("processes", "Running processes", self._processes),
                ("signatures", "Signatures of non-Windows executables", self._signatures),
            ],
            "Process audit complete",
        )

    # -------------------------------------------------------------- checks

    def _processes(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        snap = self._snap = self._p.snapshot(ctx.cancel.raise_if_cancelled)
        total = len(snap.processes)
        chk.counted(
            total,
            total - snap.denied,
            "path or command line of some processes is hidden from non-administrators "
            "(typically system and service processes)",
        )
        b.add_evidence(
            "psutil:processes",
            f"{total} processes, {snap.denied} not fully readable",
            {"total": total, "denied": snap.denied},
        )
        for p in snap.processes:
            self._rules(b, p)

    def _rules(self, b: ResultBuilder, p: ProcessInfo) -> None:
        name = p.name.lower()
        data = {
            "pid": p.pid,
            "ppid": p.ppid,
            "name": p.name,
            "exe": p.exe,
            "cmdline": safe_cmdline(p.cmdline),
            "user": p.username,
        }
        res = p.exe or p.name
        if p.exe and name in SYSTEM_PROCESS_NAMES and not is_windows_dir(p.exe):
            ev = b.add_evidence("psutil:process", f"{p.name} runs from {p.exe}", data)
            b.add_finding(
                title=f"System process name outside Windows folder: {p.name}",
                description=f"PID {p.pid} is named like a Windows component but runs from {p.exe}.",
                category="process_masquerading",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                affected_resource=res,
                evidence=[ev],
                explanation=f"Expected: {p.name} inside the Windows folder. Observed: {p.exe}. "
                "Malware often borrows system process names to blend in.",
                recommended_action="Check the file's signature and origin; scan it with "
                "Microsoft Defender. Do not end the process before collecting details.",
            )
        look = lookalike_of(name)
        if look:
            ev = b.add_evidence("psutil:process", f"{p.name} resembles {look}", data)
            b.add_finding(
                title=f"Process name resembles {look}: {p.name}",
                description=f"PID {p.pid} has a name one character away from {look}.",
                category="process_lookalike",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.MEDIUM,
                confidence=Confidence.LOW,
                affected_resource=res,
                evidence=[ev],
                explanation="Look-alike names (for example svch0st.exe) are a common disguise, "
                "but coincidences happen.",
                recommended_action="Verify what the program is and where it came from.",
            )
        if is_staging_path(p.exe):
            ev = b.add_evidence("psutil:process", f"{p.name} runs from a staging folder", data)
            b.add_finding(
                title=f"Process running from a temporary/download folder: {p.name}",
                description=f"PID {p.pid} runs from {p.exe}.",
                category="process_staging_path",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.MEDIUM,
                confidence=Confidence.LOW,
                affected_resource=res,
                evidence=[ev],
                explanation="Installers legitimately run from Temp and Downloads, but malware is "
                "also commonly launched from these user-writable folders.",
                recommended_action="Confirm the program is expected (for example an installer "
                "you started).",
            )
        hits = cmdline_indicators(p.cmdline)
        if hits:
            ev = b.add_evidence("psutil:process", f"{p.name}: {', '.join(hits)}", data)
            b.add_finding(
                title=f"Suspicious command line: {hits[0]}",
                description=f"PID {p.pid} ({p.name}) matches: {', '.join(hits)}.",
                category="process_cmdline",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.HIGH if len(hits) > 1 else Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                affected_resource=res,
                evidence=[ev],
                explanation="These command-line patterns are typical of script-based attacks "
                "(living off the land). Administrators use some of them too.",
                recommended_action="Identify who started the process (parent PID in evidence) "
                "and whether it is expected.",
            )

    def _signatures(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        if self._verifier is None:
            chk.set(CoverageState.UNSUPPORTED, "signature verification is not available")
            return
        snap = self._snap
        if snap is None:
            chk.set(CoverageState.SKIPPED, "process list was not available")
            return
        by_exe: dict[str, ProcessInfo] = {}
        for p in snap.processes:
            if p.exe and not is_windows_dir(p.exe):
                by_exe.setdefault(norm(p.exe), p)
        if not by_exe:
            chk.set(CoverageState.NOT_APPLICABLE, "no readable non-Windows executables")
            return
        exes = sorted(by_exe)[:MAX_SIGNATURE_CHECKS]
        ctx.cancel.raise_if_cancelled()
        results = self._verifier.verify([Path(by_exe[e].exe or e) for e in exes])
        checked = 0
        for e in exes:
            p = by_exe[e]
            info = results.get(p.exe or "")
            status = str(getattr(info, "status", "")) if info is not None else ""
            if status in ("", "Error"):
                continue
            checked += 1
            bad = status in ("HashMismatch", "NotTrusted")
            staging_unsigned = status == "NotSigned" and is_staging_path(p.exe)
            if not (bad or staging_unsigned):
                continue
            ev = b.add_evidence(
                "authenticode", f"{p.exe}: {status}", {"exe": p.exe, "pid": p.pid, "status": status}
            )
            b.add_finding(
                title=f"Running executable has an invalid signature: {p.name}"
                if bad
                else f"Unsigned program running from a staging folder: {p.name}",
                description=f"{p.exe}: Authenticode status {status}.",
                category="process_signature",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM if bad else Confidence.LOW,
                affected_resource=p.exe or p.name,
                evidence=[ev],
                explanation="Expected: a valid signature from a trusted publisher. "
                f"Observed: {status}.",
                recommended_action="Scan the file with Microsoft Defender and verify its origin.",
            )
        reason = f"{len(by_exe) - checked} of {len(by_exe)} executables not verified"
        if len(by_exe) > MAX_SIGNATURE_CHECKS:
            reason += f" (limit {MAX_SIGNATURE_CHECKS})"
        chk.counted(len(by_exe), checked, reason)
