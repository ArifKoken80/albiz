"""MODULE 5 - Startup & persistence audit. Read-only.

Sources: Run/RunOnce registry keys, Startup folders, scheduled tasks, services,
Winlogon Shell/Userinit, Image File Execution Options debuggers.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from albiz.domain.enums import Confidence, CoverageState, FindingKind, Severity
from albiz.domain.models import ModuleResult
from albiz.domain.ports import ScanContext
from albiz.modules.base import Check, ResultBuilder
from albiz.modules.common import (
    cmdline_indicators,
    exe_from_command,
    is_staging_path,
    is_unquoted_with_spaces,
    norm,
    run_steps,
    safe_cmdline,
)

MODULE_ID = "startup_audit"

ACCESSIBILITY_BINARIES = {
    "sethc.exe",
    "utilman.exe",
    "osk.exe",
    "magnify.exe",
    "narrator.exe",
    "displayswitch.exe",
    "atbroker.exe",
}
DEFAULT_SHELL = "explorer.exe"
DEFAULT_USERINIT = "userinit.exe"


@dataclass(frozen=True)
class AutostartEntry:
    source: str  # "registry", "startup_folder", "scheduled_task", "service"
    location: str  # key path, folder, task path or service name
    name: str
    command: str
    enabled: bool = True
    auto_start: bool = True  # services: start type automatic


@dataclass
class Collected[T]:
    items: list[T] = field(default_factory=list)
    denied: int = 0
    total: int | None = None  # defaults to len(items) + denied


class StartupProvider(Protocol):
    def run_keys(self) -> Collected[AutostartEntry]: ...
    def startup_folders(self) -> Collected[AutostartEntry]: ...
    def scheduled_tasks(self, cancel: Callable[[], None]) -> Collected[AutostartEntry]: ...
    def services(self, cancel: Callable[[], None]) -> Collected[AutostartEntry]: ...
    def winlogon(self) -> dict[str, str]: ...
    def ifeo_debuggers(self) -> dict[str, str]: ...  # image name -> debugger command
    def exists(self, path: str) -> bool: ...


class StartupAuditModule:
    module_id = MODULE_ID
    title = "Startup & persistence"
    requires_admin = False

    def __init__(self, provider: StartupProvider) -> None:
        self._p = provider

    def run(self, ctx: ScanContext) -> ModuleResult:
        b = ResultBuilder(MODULE_ID)
        return run_steps(
            b,
            ctx,
            MODULE_ID,
            [
                (
                    "run_keys",
                    "Registry Run keys",
                    lambda b, c, x: self._entries(b, c, self._p.run_keys()),
                ),
                (
                    "startup_folders",
                    "Startup folders",
                    lambda b, c, x: self._entries(b, c, self._p.startup_folders()),
                ),
                (
                    "scheduled_tasks",
                    "Scheduled tasks",
                    lambda b, c, x: self._entries(
                        b, c, self._p.scheduled_tasks(x.cancel.raise_if_cancelled)
                    ),
                ),
                (
                    "services",
                    "Auto-start services",
                    lambda b, c, x: self._entries(
                        b, c, self._p.services(x.cancel.raise_if_cancelled)
                    ),
                ),
                ("winlogon", "Winlogon shell and userinit", self._winlogon),
                ("ifeo", "Image File Execution Options debuggers", self._ifeo),
            ],
            "Startup audit complete",
        )

    # ------------------------------------------------------------ entries

    def _entries(self, b: ResultBuilder, chk: Check, col: Collected[AutostartEntry]) -> None:
        total = col.total if col.total is not None else len(col.items) + col.denied
        chk.counted(total, total - col.denied, f"{col.denied} item(s) could not be read")
        if total == 0:
            chk.set(CoverageState.NOT_APPLICABLE, "no entries found")
        active = [e for e in col.items if e.enabled and e.auto_start]
        b.add_evidence(
            f"startup:{active[0].source}" if active else "startup",
            f"{len(active)} active entries",
            {
                "entries": [
                    {"name": e.name, "location": e.location, "command": safe_cmdline(e.command)}
                    for e in active[:300]
                ],
                "truncated": len(active) > 300,
            },
        )
        for e in active:
            self._rules(b, e)

    def _rules(self, b: ResultBuilder, e: AutostartEntry) -> None:
        exe = exe_from_command(e.command)
        data = {
            "source": e.source,
            "location": e.location,
            "name": e.name,
            "command": safe_cmdline(e.command),
            "executable": exe,
        }
        hits = cmdline_indicators(e.command)
        if hits:
            ev = b.add_evidence(f"startup:{e.source}", f"{e.name}: {', '.join(hits)}", data)
            b.add_finding(
                title=f"Autostart entry runs a suspicious command: {e.name}",
                description=f"{e.source} entry '{e.name}' matches: {', '.join(hits)}.",
                category="startup_cmdline",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                affected_resource=e.location,
                evidence=[ev],
                explanation="An entry that starts automatically and runs encoded or downloaded "
                "script code is a common persistence technique.",
                recommended_action="Identify who created the entry; disable it only after "
                "confirming it is not needed (Phase 11 will offer guided removal).",
            )
        if is_staging_path(exe):
            ev = b.add_evidence(f"startup:{e.source}", f"{e.name} starts {exe}", data)
            b.add_finding(
                title=f"Autostart entry runs from a temporary/download folder: {e.name}",
                description=f"{e.source} entry '{e.name}' starts {exe}.",
                category="startup_staging_path",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.HIGH if e.source == "service" else Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                affected_resource=e.location,
                evidence=[ev],
                explanation="Legitimate software installs into Program Files; programs that "
                "start automatically from Temp or Downloads are unusual.",
                recommended_action="Scan the file with Microsoft Defender and verify its origin.",
            )
        elif (
            exe
            and Path(os.path.expandvars(exe)).is_absolute()
            and e.source != "scheduled_task"
            and not self._p.exists(os.path.expandvars(exe))
        ):
            ev = b.add_evidence(f"startup:{e.source}", f"{e.name}: target missing", data)
            b.add_finding(
                title=f"Autostart entry points to a missing file: {e.name}",
                description=f"{e.source} entry '{e.name}' starts {exe}, which does not exist.",
                category="startup_orphaned",
                kind=FindingKind.INFORMATIONAL,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                affected_resource=e.location,
                evidence=[ev],
                explanation="Usually a leftover from uninstalled software. If the folder is "
                "writable, someone could place a program there that then starts automatically.",
                recommended_action="Remove the entry if the software is no longer installed.",
            )
        if e.source == "service" and is_unquoted_with_spaces(e.command):
            ev = b.add_evidence("startup:service", f"{e.name}: unquoted path", data)
            b.add_finding(
                title=f"Service path with spaces is not quoted: {e.name}",
                description=f"Service '{e.name}' image path is {e.command[:200]}.",
                category="startup_unquoted_service",
                kind=FindingKind.VULNERABILITY,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                affected_resource=e.name,
                evidence=[ev],
                explanation="Windows tries each space-separated prefix of an unquoted path. If "
                "a user can write to one of those folders, they can run code as the service "
                "account. Folder permissions were not checked, hence medium confidence.",
                recommended_action="Ask the vendor for an update, or quote the ImagePath value.",
            )

    # ------------------------------------------------------------ special

    def _winlogon(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        values = self._p.winlogon()
        b.add_evidence("registry:winlogon", "Winlogon Shell/Userinit", dict(values))
        checks = (("Shell", DEFAULT_SHELL), ("Userinit", DEFAULT_USERINIT))
        for key, expected in checks:
            raw = values.get(key)
            if raw is None:
                continue
            parts = [p for p in (x.strip() for x in raw.split(",")) if p]
            extra = [p for p in parts if Path(norm(p)).name != expected]
            if not extra:
                continue
            ev = b.add_evidence("registry:winlogon", f"{key} = {raw}", {"value": key, "data": raw})
            b.add_finding(
                title=f"Winlogon {key} runs an additional program",
                description=f"Winlogon {key} is '{raw}'.",
                category="startup_winlogon",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                affected_resource=rf"HKLM\...\Winlogon\{key}",
                evidence=[ev],
                explanation=f"Expected: only {expected}. Observed extra: {', '.join(extra)}. "
                "Adding programs here makes them run at every logon.",
                recommended_action="Verify the extra program; restore the default value if it "
                "is not required.",
            )

    def _ifeo(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        debuggers = self._p.ifeo_debuggers()
        b.add_evidence(
            "registry:ifeo",
            f"{len(debuggers)} IFEO debugger values",
            {"debuggers": dict(debuggers)},
        )
        for image, command in debuggers.items():
            access = image.lower() in ACCESSIBILITY_BINARIES
            ev = b.add_evidence(
                "registry:ifeo",
                f"{image} -> {command}",
                {"image": image, "debugger": safe_cmdline(command)},
            )
            b.add_finding(
                title=f"Program launch redirected via IFEO debugger: {image}",
                description=f"Starting {image} runs '{command[:200]}' instead.",
                category="startup_ifeo",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.HIGH if access else Severity.MEDIUM,
                confidence=Confidence.HIGH if access else Confidence.MEDIUM,
                affected_resource=image,
                evidence=[ev],
                explanation="An Image File Execution Options 'Debugger' value replaces a program "
                "at launch. On accessibility tools (sticky keys, utilman) it is a well-known "
                "logon-screen backdoor; developer tools also use it legitimately.",
                recommended_action="Confirm a developer tool set this; otherwise remove the "
                "Debugger value.",
            )
