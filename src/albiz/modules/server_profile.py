"""MODULE 12 - Server security profile (Windows Server only). Read-only, low impact.

Server-specific hardening that the workstation checks do not cover: installed
roles, Print Spooler exposure, SMB signing, NTLM level, LDAP signing on domain
controllers and non-default file shares.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from albiz.domain.enums import Confidence, CoverageState, FindingKind, Severity
from albiz.domain.models import ModuleResult
from albiz.domain.ports import ScanContext
from albiz.modules.base import Check, ResultBuilder
from albiz.modules.common import run_steps

MODULE_ID = "server_profile"

K_SMB_SERVER = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
K_LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
K_NTDS = r"SYSTEM\CurrentControlSet\Services\NTDS\Parameters"
DEFAULT_SHARES = {"admin$", "ipc$", "print$", "netlogon", "sysvol"}
PRINT_ROLE_HINTS = ("print", "printing")


@dataclass(frozen=True)
class Share:
    name: str
    path: str


class ServerProvider(Protocol):
    def features(self) -> list[str]: ...
    def shares(self) -> list[Share]: ...
    def service_state(self, name: str) -> tuple[str, str] | None: ...  # (status, start type)
    def read_values(self, key: str) -> dict[str, object] | None: ...


def _int(v: object, default: int) -> int:
    try:
        return int(v)  # type: ignore[call-overload,no-any-return]
    except (TypeError, ValueError):
        return default


class ServerProfileModule:
    module_id = MODULE_ID
    title = "Server security profile"
    requires_admin = True

    def __init__(self, provider: ServerProvider) -> None:
        self._p = provider
        self._features: list[str] = []

    def run(self, ctx: ScanContext) -> ModuleResult:
        b = ResultBuilder(MODULE_ID)
        return run_steps(
            b,
            ctx,
            MODULE_ID,
            [
                ("roles", "Installed roles and features", self._roles),
                ("print_spooler", "Print Spooler service", self._spooler),
                ("smb_signing", "SMB signing", self._smb_signing),
                ("ntlm", "LAN Manager authentication level", self._ntlm),
                ("ldap_signing", "LDAP signing (domain controllers)", self._ldap),
                ("shares", "File shares", self._shares),
            ],
            "Server profile complete",
        )

    def _roles(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        self._features = self._p.features()
        b.add_evidence(
            "wmi:Win32_ServerFeature",
            f"{len(self._features)} roles/features",
            {"features": sorted(self._features)},
        )

    def _spooler(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        state = self._p.service_state("Spooler")
        if state is None:
            chk.set(CoverageState.NOT_APPLICABLE, "Print Spooler service not installed")
            return
        status, start = state
        ev = b.add_evidence(
            "service:Spooler",
            f"Spooler {status} ({start})",
            {"status": status, "start_type": start},
        )
        if status != "running":
            return
        is_print_server = any(h in f.lower() for f in self._features for h in PRINT_ROLE_HINTS)
        dc = ctx.host.is_domain_controller
        if dc or not is_print_server:
            b.add_finding(
                title="Print Spooler is running on a domain controller"
                if dc
                else "Print Spooler is running on a server that is not a print server",
                description=f"The Spooler service is {status} (start type {start}).",
                category="server_print_spooler",
                kind=FindingKind.MISCONFIGURATION,
                severity=Severity.HIGH if dc else Severity.MEDIUM,
                confidence=Confidence.HIGH if dc else Confidence.MEDIUM,
                affected_resource="Spooler",
                evidence=[ev],
                explanation="The spooler has a long history of remote code execution and "
                "privilege escalation flaws (PrintNightmare). Microsoft recommends disabling it "
                "on domain controllers and servers that do not print.",
                recommended_action="Stop the Print Spooler service and set it to Disabled if "
                "printing is not needed.",
            )

    def _smb_signing(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        v = self._p.read_values(K_SMB_SERVER) or {}
        ev = b.add_evidence(
            "registry:LanmanServer",
            "SMB server signing",
            {"RequireSecuritySignature": v.get("RequireSecuritySignature")},
        )
        if _int(v.get("RequireSecuritySignature"), 0) != 1:
            dc = ctx.host.is_domain_controller
            b.add_finding(
                title="SMB signing is not required",
                description="RequireSecuritySignature is not 1 on the SMB server.",
                category="server_smb_signing",
                kind=FindingKind.MISCONFIGURATION,
                severity=Severity.HIGH if dc else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_resource="LanmanServer",
                evidence=[ev],
                explanation="Without mandatory signing, attackers on the network can relay or "
                "tamper with SMB sessions (NTLM relay).",
                recommended_action="Enable 'Microsoft network server: Digitally sign "
                "communications (always)'.",
            )

    def _ntlm(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        v = self._p.read_values(K_LSA) or {}
        level = _int(v.get("LmCompatibilityLevel"), 3)  # 3 is the modern default when unset
        ev = b.add_evidence(
            "registry:Lsa",
            f"LmCompatibilityLevel={level}",
            {"LmCompatibilityLevel": v.get("LmCompatibilityLevel"), "effective": level},
        )
        if level < 3:
            b.add_finding(
                title="LM or NTLMv1 authentication is allowed",
                description=f"LmCompatibilityLevel is {level}.",
                category="server_ntlm",
                kind=FindingKind.MISCONFIGURATION,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_resource="Lsa",
                evidence=[ev],
                explanation="Expected 3 or higher (NTLMv2 only; 5 recommended). LM and NTLMv1 "
                "responses can be cracked quickly.",
                recommended_action="Set 'Network security: LAN Manager authentication level' to "
                "'Send NTLMv2 response only. Refuse LM & NTLM'.",
            )

    def _ldap(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        if not ctx.host.is_domain_controller:
            chk.set(CoverageState.NOT_APPLICABLE, "not a domain controller")
            return
        v = self._p.read_values(K_NTDS) or {}
        ev = b.add_evidence(
            "registry:NTDS",
            "LDAP server signing",
            {"LDAPServerIntegrity": v.get("LDAPServerIntegrity")},
        )
        if _int(v.get("LDAPServerIntegrity"), 1) != 2:
            b.add_finding(
                title="LDAP signing is not required on this domain controller",
                description="LDAPServerIntegrity is not 2.",
                category="server_ldap_signing",
                kind=FindingKind.MISCONFIGURATION,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_resource="NTDS",
                evidence=[ev],
                explanation="Unsigned LDAP binds can be relayed or modified in transit.",
                recommended_action="Set 'Domain controller: LDAP server signing requirements' "
                "to 'Require signing' after checking client compatibility.",
            )

    def _shares(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        shares = self._p.shares()
        custom = [
            s for s in shares if s.name.lower() not in DEFAULT_SHARES and not s.name.endswith("$")
        ]
        ev = b.add_evidence(
            "wmi:Win32_Share",
            f"{len(shares)} shares",
            {"shares": [f"{s.name} -> {s.path}" for s in shares]},
        )
        if custom:
            b.add_finding(
                title=f"{len(custom)} non-default file share(s)",
                description=", ".join(f"{s.name} ({s.path})" for s in custom[:20]) + ".",
                category="server_shares",
                kind=FindingKind.INFORMATIONAL,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                affected_resource="Shares",
                evidence=[ev],
                explanation="Listed for review. Share and NTFS permissions were not evaluated.",
                recommended_action="Confirm each share is needed and that 'Everyone' does not "
                "have write access.",
            )
