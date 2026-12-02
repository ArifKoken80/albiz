"""MODULE 7 - Local accounts & privileges. Read-only; no account is changed.

Only local accounts are assessed. On a domain controller local accounts do not
exist, so the checks are reported as not applicable (domain review is out of scope).
Account names are evidence; passwords and hashes are never read.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from albiz.domain.enums import Confidence, CoverageState, FindingKind, Severity
from albiz.domain.models import ModuleResult
from albiz.domain.ports import ScanContext
from albiz.modules.base import Check, ResultBuilder
from albiz.modules.common import run_steps

MODULE_ID = "account_audit"
MANY_ADMINS = 3


@dataclass(frozen=True)
class LocalUser:
    name: str
    sid: str
    disabled: bool
    password_required: bool
    password_expires: bool
    locked: bool = False

    @property
    def rid(self) -> int:
        try:
            return int(self.sid.rsplit("-", 1)[1])
        except (IndexError, ValueError):
            return -1


@dataclass(frozen=True)
class GroupMember:
    domain: str
    name: str
    is_group: bool = False


class AccountProvider(Protocol):
    def local_users(self) -> list[LocalUser]: ...
    def administrators(self) -> list[GroupMember]: ...


class AccountAuditModule:
    module_id = MODULE_ID
    title = "Accounts & privileges"
    requires_admin = False

    def __init__(self, provider: AccountProvider) -> None:
        self._p = provider
        self._users: list[LocalUser] = []

    def run(self, ctx: ScanContext) -> ModuleResult:
        b = ResultBuilder(MODULE_ID)
        return run_steps(
            b,
            ctx,
            MODULE_ID,
            [
                ("local_users", "Local user accounts", self._local_users),
                ("administrators", "Local Administrators group", self._admins),
            ],
            "Account audit complete",
        )

    def _local_users(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        if ctx.host.is_domain_controller:
            chk.set(CoverageState.NOT_APPLICABLE, "domain controllers have no local accounts")
            return
        users = self._users = self._p.local_users()
        enabled = [u for u in users if not u.disabled]
        b.add_evidence(
            "wmi:Win32_UserAccount",
            f"{len(users)} local accounts, {len(enabled)} enabled",
            {
                "accounts": [
                    {
                        "name": u.name,
                        "rid": u.rid,
                        "disabled": u.disabled,
                        "password_required": u.password_required,
                        "password_expires": u.password_expires,
                    }
                    for u in users
                ]
            },
        )
        for u in enabled:
            ev = None
            if u.rid == 501:
                ev = b.add_evidence(
                    "wmi:Win32_UserAccount",
                    f"{u.name} (Guest) enabled",
                    {"name": u.name, "rid": u.rid},
                )
                b.add_finding(
                    title="Guest account is enabled",
                    description=f"The built-in Guest account ({u.name}) is enabled.",
                    category="account_guest",
                    kind=FindingKind.MISCONFIGURATION,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_resource=u.name,
                    evidence=[ev],
                    explanation="Expected: disabled. Guest allows anonymous-style local and "
                    "network access.",
                    recommended_action="Disable the Guest account.",
                )
            elif u.rid == 500:
                ev = b.add_evidence(
                    "wmi:Win32_UserAccount",
                    f"{u.name} (built-in admin) enabled",
                    {"name": u.name, "rid": u.rid},
                )
                b.add_finding(
                    title="Built-in Administrator account is enabled",
                    description=f"The built-in Administrator account ({u.name}) is enabled.",
                    category="account_builtin_admin",
                    kind=FindingKind.MISCONFIGURATION,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    affected_resource=u.name,
                    evidence=[ev],
                    explanation="Its name and SID are well known, it is a common brute-force "
                    "target, and by default it is not subject to UAC.",
                    recommended_action="Disable it and use named administrator accounts "
                    "(or manage it with Windows LAPS).",
                )
            if not u.password_required:
                ev = b.add_evidence(
                    "wmi:Win32_UserAccount",
                    f"{u.name}: password not required",
                    {"name": u.name, "rid": u.rid},
                )
                b.add_finding(
                    title=f"Enabled account may have no password: {u.name}",
                    description=f"Account {u.name} has the 'password not required' flag.",
                    category="account_no_password",
                    kind=FindingKind.MISCONFIGURATION,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    affected_resource=u.name,
                    evidence=[ev],
                    explanation="The flag allows an empty password. It does not prove the "
                    "password is empty, hence medium confidence.",
                    recommended_action="Set a strong password and clear the flag "
                    "(net user NAME /passwordreq:yes).",
                )

    def _admins(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        if ctx.host.is_domain_controller:
            chk.set(CoverageState.NOT_APPLICABLE, "use domain tools for Domain Admins review")
            return
        members = self._p.administrators()
        ev = b.add_evidence(
            "wmi:Win32_GroupUser",
            f"{len(members)} Administrators members",
            {"members": [f"{m.domain}\\{m.name}" for m in members]},
        )
        disabled = {u.name.lower() for u in self._users if u.disabled}
        active_users = [m for m in members if not m.is_group and m.name.lower() not in disabled]
        if len(active_users) >= MANY_ADMINS:
            b.add_finding(
                title=f"{len(active_users)} accounts have administrator rights",
                description="Members of the local Administrators group: "
                + ", ".join(f"{m.domain}\\{m.name}" for m in active_users)
                + ".",
                category="account_many_admins",
                kind=FindingKind.INFORMATIONAL,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_resource="Administrators",
                evidence=[ev],
                explanation="Every administrator account is a path to full control. Daily "
                "work should use a standard account.",
                recommended_action="Remove administrator rights from accounts that do not "
                "need them.",
            )
