"""MODULE 8 - Security configuration (hardening baseline). Read-only.

Every check reads one documented setting and states expected vs observed.
A setting that cannot be read is reported as permission denied or unsupported,
never as compliant.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from albiz.domain.enums import Confidence, CoverageState, FindingKind, Severity, TargetRole
from albiz.domain.models import Evidence, ModuleResult
from albiz.domain.ports import ScanContext
from albiz.modules.base import Check, ResultBuilder
from albiz.modules.common import run_steps

MODULE_ID = "security_config"

K_POLICIES = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
K_SMB1_CLIENT = r"SYSTEM\CurrentControlSet\Services\mrxsmb10"
K_SMB_SERVER = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
K_TS = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
K_RDP_TCP = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
K_SECUREBOOT = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State"
K_LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
K_WDIGEST = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
K_PSV2 = r"SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine"
K_LLMNR = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"


@dataclass(frozen=True)
class VolumeProtection:
    drive: str
    protected: bool


class ConfigProvider(Protocol):
    def read_values(self, key: str) -> dict[str, object] | None:
        """HKLM values; None if the key does not exist. PermissionError if denied."""
        ...

    def system_volume_protection(self) -> VolumeProtection | None: ...


def _int(v: object, default: int | None = None) -> int | None:
    try:
        return int(v)  # type: ignore[call-overload,no-any-return]
    except (TypeError, ValueError):
        return default


class SecurityConfigModule:
    module_id = MODULE_ID
    title = "Security configuration"
    requires_admin = False

    def __init__(self, provider: ConfigProvider) -> None:
        self._p = provider

    def run(self, ctx: ScanContext) -> ModuleResult:
        b = ResultBuilder(MODULE_ID)
        return run_steps(
            b,
            ctx,
            MODULE_ID,
            [
                ("uac", "User Account Control", self._uac),
                ("smb1", "SMBv1 protocol", self._smb1),
                ("rdp", "Remote Desktop", self._rdp),
                ("secure_boot", "Secure Boot", self._secure_boot),
                ("bitlocker", "BitLocker on the system drive", self._bitlocker),
                ("credential_protection", "Credential protection (LSA, WDigest)", self._creds),
                ("powershell_v2", "PowerShell 2.0 engine", self._psv2),
                ("llmnr", "LLMNR name resolution", self._llmnr),
            ],
            "Security configuration complete",
        )

    def _ev(self, b: ResultBuilder, key: str, values: dict[str, object] | None) -> Evidence:
        return b.add_evidence(
            f"registry:HKLM\\{key}", key, {"exists": values is not None, "values": values or {}}
        )

    def _flag(
        self,
        b: ResultBuilder,
        ev: Evidence,
        *,
        title: str,
        category: str,
        kind: FindingKind,
        severity: Severity,
        confidence: Confidence,
        resource: str,
        explanation: str,
        action: str,
    ) -> None:
        b.add_finding(
            title=title,
            description=title + ".",
            category=category,
            kind=kind,
            severity=severity,
            confidence=confidence,
            affected_resource=resource,
            evidence=[ev],
            explanation=explanation,
            recommended_action=action,
        )

    # ------------------------------------------------------------- checks

    def _uac(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        v = self._p.read_values(K_POLICIES) or {}
        ev = self._ev(b, K_POLICIES, v)
        if _int(v.get("EnableLUA"), 1) == 0:
            self._flag(
                b,
                ev,
                title="User Account Control is disabled",
                category="config_uac",
                kind=FindingKind.MISCONFIGURATION,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                resource="EnableLUA",
                explanation="Expected EnableLUA=1, observed 0. Every program an "
                "administrator starts gets full rights without a prompt.",
                action="Turn UAC back on (requires a restart).",
            )
        elif _int(v.get("ConsentPromptBehaviorAdmin"), 5) == 0:
            self._flag(
                b,
                ev,
                title="UAC elevates administrators without prompting",
                category="config_uac",
                kind=FindingKind.MISCONFIGURATION,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                resource="ConsentPromptBehaviorAdmin",
                explanation="Expected a consent prompt (5 = default), observed 0: "
                "malware running as an administrator can elevate silently.",
                action="Set UAC to at least 'Notify me only when apps try to make changes'.",
            )

    def _smb1(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        client = self._p.read_values(K_SMB1_CLIENT)
        server = self._p.read_values(K_SMB_SERVER) or {}
        ev = b.add_evidence(
            "registry:smb1",
            "SMBv1 client driver and server setting",
            {
                "client_driver_present": client is not None,
                "client_start": (client or {}).get("Start"),
                "server_SMB1": server.get("SMB1"),
            },
        )
        client_on = client is not None and _int(client.get("Start"), 3) != 4
        server_on = _int(server.get("SMB1"), 0) == 1
        if client_on or server_on:
            parts = [n for n, on in (("client", client_on), ("server", server_on)) if on]
            self._flag(
                b,
                ev,
                title=f"SMBv1 is enabled ({' and '.join(parts)})",
                category="config_smb1",
                kind=FindingKind.VULNERABILITY,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                resource="SMBv1",
                explanation="SMBv1 is obsolete and was used by WannaCry and NotPetya. "
                "Microsoft removes it by default on current Windows versions.",
                action="Remove the 'SMB 1.0/CIFS File Sharing Support' feature.",
            )

    def _rdp(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        ts = self._p.read_values(K_TS) or {}
        tcp = self._p.read_values(K_RDP_TCP) or {}
        ev = b.add_evidence(
            "registry:rdp",
            "Remote Desktop settings",
            {
                "fDenyTSConnections": ts.get("fDenyTSConnections"),
                "UserAuthentication": tcp.get("UserAuthentication"),
            },
        )
        if _int(ts.get("fDenyTSConnections"), 1) != 0:
            return  # RDP off
        if _int(tcp.get("UserAuthentication"), 1) == 0:
            self._flag(
                b,
                ev,
                title="Remote Desktop accepts connections without NLA",
                category="config_rdp",
                kind=FindingKind.MISCONFIGURATION,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                resource="RDP-Tcp\\UserAuthentication",
                explanation="Without Network Level Authentication the logon screen is "
                "exposed to anyone who can reach the port (BlueKeep-class attacks, "
                "brute force).",
                action="Require Network Level Authentication for Remote Desktop.",
            )
        elif ctx.host.role is TargetRole.WORKSTATION:
            self._flag(
                b,
                ev,
                title="Remote Desktop is enabled",
                category="config_rdp",
                kind=FindingKind.INFORMATIONAL,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                resource="fDenyTSConnections",
                explanation="RDP is on, with NLA. Fine if it is used; otherwise it is "
                "unnecessary attack surface.",
                action="Turn Remote Desktop off if nobody connects to this PC.",
            )

    def _secure_boot(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        v = self._p.read_values(K_SECUREBOOT)
        ev = self._ev(b, K_SECUREBOOT, v)
        if v is None:
            chk.set(CoverageState.NOT_APPLICABLE, "no UEFI Secure Boot state (legacy BIOS or VM)")
            self._flag(
                b,
                ev,
                title="Secure Boot is not available (legacy BIOS boot)",
                category="config_secure_boot",
                kind=FindingKind.INFORMATIONAL,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                resource="Firmware",
                explanation="The system does not report a UEFI Secure Boot state, so "
                "boot-level malware (bootkits) is not blocked by firmware.",
                action="Switch to UEFI boot with Secure Boot if the hardware allows.",
            )
        elif _int(v.get("UEFISecureBootEnabled"), 0) != 1:
            self._flag(
                b,
                ev,
                title="Secure Boot is turned off",
                category="config_secure_boot",
                kind=FindingKind.MISCONFIGURATION,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                resource="UEFISecureBootEnabled",
                explanation="Expected 1, observed 0. Unsigned boot loaders can run "
                "before Windows and its defenses start.",
                action="Enable Secure Boot in the UEFI firmware settings.",
            )

    def _bitlocker(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        vol = self._p.system_volume_protection()  # PermissionError when not elevated
        if vol is None:
            chk.set(CoverageState.NOT_APPLICABLE, "system volume is not encryptable/reported")
            return
        ev = b.add_evidence(
            "wmi:Win32_EncryptableVolume",
            f"{vol.drive} protection",
            {"drive": vol.drive, "protected": vol.protected},
        )
        if not vol.protected:
            server = ctx.host.role is TargetRole.SERVER
            self._flag(
                b,
                ev,
                title=f"System drive {vol.drive} is not protected by BitLocker",
                category="config_bitlocker",
                kind=FindingKind.MISCONFIGURATION,
                severity=Severity.LOW if server else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                resource=vol.drive,
                explanation="Anyone with physical access (lost or stolen device) can "
                "read the disk.",
                action="Turn on BitLocker (or Device Encryption) and back up the recovery key.",
            )

    def _creds(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        lsa = self._p.read_values(K_LSA) or {}
        wd = self._p.read_values(K_WDIGEST) or {}
        ev = b.add_evidence(
            "registry:credentials",
            "LSA protection and WDigest",
            {
                "RunAsPPL": lsa.get("RunAsPPL"),
                "RunAsPPLBoot": lsa.get("RunAsPPLBoot"),
                "UseLogonCredential": wd.get("UseLogonCredential"),
            },
        )
        if _int(wd.get("UseLogonCredential"), 0) == 1:
            self._flag(
                b,
                ev,
                title="WDigest stores logon passwords in memory",
                category="config_wdigest",
                kind=FindingKind.MISCONFIGURATION,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                resource="WDigest\\UseLogonCredential",
                explanation="Expected 0 (default since Windows 8.1). With 1, plaintext "
                "passwords can be dumped from LSASS memory; attackers set this on purpose.",
                action="Set UseLogonCredential to 0 and investigate who changed it.",
            )
        if _int(lsa.get("RunAsPPL"), 0) not in (1, 2) and _int(lsa.get("RunAsPPLBoot"), 0) not in (
            1,
            2,
        ):
            self._flag(
                b,
                ev,
                title="LSA protection is not configured",
                category="config_lsa",
                kind=FindingKind.MISCONFIGURATION,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                resource="Lsa\\RunAsPPL",
                explanation="LSA protection makes credential theft from LSASS harder. "
                "Some Windows 11 systems enable it through other mechanisms that are not "
                "visible here, hence medium confidence.",
                action="Enable 'Local Security Authority protection' in Windows Security "
                "> Device security > Core isolation.",
            )

    def _psv2(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        v = self._p.read_values(K_PSV2)
        ev = self._ev(b, K_PSV2, v)
        if v is not None and str(v.get("PowerShellVersion", "")).startswith("2."):
            self._flag(
                b,
                ev,
                title="PowerShell 2.0 engine is installed",
                category="config_powershell_v2",
                kind=FindingKind.MISCONFIGURATION,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                resource="PowerShell 2.0",
                explanation="PowerShell 2.0 lacks script-block logging and AMSI; attackers "
                "use 'powershell -version 2' to evade detection.",
                action="Remove the 'Windows PowerShell 2.0' optional feature.",
            )

    def _llmnr(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        v = self._p.read_values(K_LLMNR)
        ev = self._ev(b, K_LLMNR, v)
        if _int((v or {}).get("EnableMulticast"), 1) != 0:
            self._flag(
                b,
                ev,
                title="LLMNR name resolution is enabled",
                category="config_llmnr",
                kind=FindingKind.MISCONFIGURATION,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                resource="DNSClient\\EnableMulticast",
                explanation="On shared networks an attacker can answer LLMNR queries and "
                "capture password hashes (Responder-style attacks). Default is enabled.",
                action="Enable the Group Policy 'Turn off multicast name resolution'.",
            )
