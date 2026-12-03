"""Catalog of scan modules and scan profiles.

The catalog is declarative metadata used for planning, authorization and the
permission explanation shown *before* a scan starts. Implementations arrive in
later phases; ``implemented`` keeps the UI honest about what will actually run.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from albiz.domain.enums import ScanProfileKind, TargetRole


class Impact(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class AdminNeed(StrEnum):
    NONE = "none"  # works fully as standard user
    PARTIAL = "partial"  # runs, but some checks need elevation
    REQUIRED = "required"  # cannot run meaningfully without elevation


@dataclass(frozen=True)
class ModuleSpec:
    module_id: str
    title: str
    phase: int
    admin: AdminNeed
    admin_reason: str
    impact: Impact
    roles: frozenset[TargetRole] = frozenset({TargetRole.WORKSTATION, TargetRole.SERVER})
    implemented: bool = False


MODULES: tuple[ModuleSpec, ...] = (
    ModuleSpec("inventory", "System inventory", 4, AdminNeed.PARTIAL,
               "Some service and software details are only visible to administrators.",

               Impact.LOW, implemented=True),
    ModuleSpec("defender_health", "Defender health", 5, AdminNeed.PARTIAL,
               "Exclusion lists and full threat history require elevation.", Impact.LOW,
               implemented=True),
    ModuleSpec("malware", "Malware analysis", 6, AdminNeed.PARTIAL,
               "Protected system and other users' files can only be read when elevated.",
               Impact.HIGH, implemented=True),
    ModuleSpec("process_audit", "Process audit", 7, AdminNeed.PARTIAL,
               "Paths and signatures of system/service processes need elevation.",
               Impact.LOW, implemented=True),
    ModuleSpec("startup_audit", "Startup & persistence", 7, AdminNeed.PARTIAL,
               "Some scheduled tasks and service configurations need elevation.",
               Impact.LOW, implemented=True),
    ModuleSpec("network_audit", "Network audit", 7, AdminNeed.PARTIAL,
               "Owning process of some connections is hidden from standard users.",

               Impact.LOW, implemented=True),
    ModuleSpec("account_audit", "Accounts & privileges", 7, AdminNeed.PARTIAL,
               "Some account policy settings need elevation.",
               Impact.LOW, implemented=True),
    ModuleSpec("security_config", "Security configuration", 7, AdminNeed.PARTIAL,
               "Several hardening settings are readable only by administrators.",
               Impact.LOW, implemented=True),
    ModuleSpec("event_log", "Event log audit", 7, AdminNeed.REQUIRED,
               "The Security event log is restricted to administrators.",
               Impact.MEDIUM, implemented=True),
    ModuleSpec("file_integrity", "File integrity", 8, AdminNeed.PARTIAL,
               "Some protected system files are unreadable without elevation.",
               Impact.MEDIUM, implemented=True),
    ModuleSpec("vulnerability", "Vulnerability assessment", 8, AdminNeed.PARTIAL,
               "Full update history requires elevation.", Impact.LOW, implemented=True),
    ModuleSpec("server_profile", "Server security profile", 8, AdminNeed.REQUIRED,
               "Role, feature and service configuration queries require elevation.",
               Impact.MEDIUM, roles=frozenset({TargetRole.SERVER}),
               implemented=True),
)  # fmt: skip

MODULES_BY_ID = {m.module_id: m for m in MODULES}

_QUICK = ("inventory", "defender_health", "process_audit", "startup_audit", "security_config")


def profile_modules(kind: ScanProfileKind, role: TargetRole) -> tuple[str, ...]:
    """Module ids for a profile. CUSTOM starts from the quick set; the user edits it."""
    if kind is ScanProfileKind.FULL:
        ids = tuple(m.module_id for m in MODULES)
    else:
        ids = _QUICK + (("server_profile",) if role is TargetRole.SERVER else ())
    return tuple(i for i in ids if role in MODULES_BY_ID[i].roles)
