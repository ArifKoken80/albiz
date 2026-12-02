"""Compatibility and permission assessment for the current host.

Answers, before any scan: is this platform supported by ALBIZ, what is its
Microsoft support status, and which planned checks will be limited by the
current privilege level — and why.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from enum import StrEnum

from albiz.application.catalog import MODULES_BY_ID, AdminNeed, ModuleSpec
from albiz.domain.enums import ElevationType, PrivilegeLevel, SupportStatus, TargetRole
from albiz.domain.models import HostInfo
from albiz.platform.lifecycle import LifecycleResult, LifecycleTable, evaluate

MIN_SUPPORTED_BUILD = {TargetRole.WORKSTATION: 17763, TargetRole.SERVER: 14393}


class AlbizSupport(StrEnum):
    SUPPORTED = "supported"
    LIMITED = "limited"  # runs, with documented gaps
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class ModuleAccess:
    spec: ModuleSpec
    limited: bool
    reason: str


@dataclass(frozen=True)
class CompatibilityReport:
    host: HostInfo
    lifecycle: LifecycleResult
    albiz_support: AlbizSupport
    albiz_notes: tuple[str, ...]
    modules: tuple[ModuleAccess, ...]
    elevation_advice: str

    @property
    def limited_modules(self) -> tuple[ModuleAccess, ...]:
        return tuple(m for m in self.modules if m.limited)


def _albiz_support(host: HostInfo) -> tuple[AlbizSupport, list[str]]:
    notes: list[str] = []
    if not host.os_name.startswith("Windows"):
        return AlbizSupport.UNSUPPORTED, ["ALBIZ v1 supports Windows only."]
    try:
        build = int(host.os_build.split(".")[0])
    except ValueError:
        return AlbizSupport.LIMITED, ["OS build could not be determined."]
    if build < MIN_SUPPORTED_BUILD[host.role]:
        return AlbizSupport.UNSUPPORTED, [f"Build {build} is older than ALBIZ supports."]
    support = AlbizSupport.SUPPORTED
    if host.architecture.upper() not in ("AMD64", "X86_64"):
        support = AlbizSupport.LIMITED
        notes.append(f"Architecture {host.architecture} is not tested (v1 targets x64).")
    if host.is_server_core:
        support = AlbizSupport.LIMITED
        notes.append("Server Core has no desktop; a CLI mode is planned.")
    if host.is_domain_controller:
        notes.append("Domain controller detected: scans default to read-only, low impact.")
    notes.append("Platform behaviour is not yet verified on this OS in an isolated VM.")
    return support, notes


def _elevation_advice(host: HostInfo) -> str:
    if host.privilege is PrivilegeLevel.ADMINISTRATOR:
        return "Running elevated: all planned checks can access the data they need."
    if host.elevation is ElevationType.LIMITED:
        return (
            "Your account is an administrator but ALBIZ is not elevated. Restart ALBIZ "
            "with 'Run as administrator' to unlock the limited checks."
        )
    return (
        "Running as a standard user. Limited checks will be reported as partial or "
        "permission-denied; an administrator is needed for full coverage."
    )


def assess(
    host: HostInfo, table: LifecycleTable, today: date, module_ids: tuple[str, ...] | None = None
) -> CompatibilityReport:
    support, notes = _albiz_support(host)
    lifecycle = evaluate(host, table, today)
    if lifecycle.status is SupportStatus.OUT_OF_SUPPORT:
        notes.insert(0, "The operating system no longer receives security updates.")
    elevated = host.privilege is PrivilegeLevel.ADMINISTRATOR
    ids = module_ids or tuple(MODULES_BY_ID)
    access: list[ModuleAccess] = []
    for mid in ids:
        spec = MODULES_BY_ID[mid]
        if host.role not in spec.roles:
            continue
        limited = not elevated and spec.admin is not AdminNeed.NONE
        access.append(ModuleAccess(spec, limited, spec.admin_reason if limited else ""))
    return CompatibilityReport(
        host, lifecycle, support, tuple(notes), tuple(access), _elevation_advice(host)
    )
