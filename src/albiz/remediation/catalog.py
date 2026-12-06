"""The fixed catalogue of remediations ALBIZ can offer.

Only small, documented, reversible configuration changes are listed. Nothing here
deletes files, kills processes, removes software or touches Microsoft Defender.
Each fix is keyed by the finding category that it addresses.
"""

from __future__ import annotations

from dataclasses import dataclass

K_WDIGEST = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
K_LLMNR = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
K_SMB_SERVER = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
K_LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
K_SPOOLER = r"SYSTEM\CurrentControlSet\Services\Spooler"


@dataclass(frozen=True)
class DwordTarget:
    key: str
    name: str
    value: int


@dataclass(frozen=True)
class Fix:
    category: str
    title: str
    description: str
    consequences: str
    dwords: tuple[DwordTarget, ...] = ()
    stop_service: str | None = None  # stopped now, restarted on rollback if it was running
    reboot_required: bool = False


CATALOG: dict[str, Fix] = {
    f.category: f
    for f in (
        Fix(
            "config_wdigest",
            "Stop WDigest from caching plaintext passwords",
            "Set WDigest UseLogonCredential to 0 (the Windows default since 8.1).",
            "Legacy HTTP Digest authentication that needs cleartext credentials stops "
            "working. Passwords already in memory stay there until users sign out or the "
            "computer restarts. Investigate who set the value: attackers do this on purpose.",
            dwords=(DwordTarget(K_WDIGEST, "UseLogonCredential", 0),),
        ),
        Fix(
            "config_llmnr",
            "Turn off LLMNR multicast name resolution",
            "Set the policy value DNSClient EnableMulticast to 0.",
            "Names that only resolve through LLMNR on the local network stop resolving; DNS "
            "is unaffected. A domain Group Policy may override this local value.",
            dwords=(DwordTarget(K_LLMNR, "EnableMulticast", 0),),
        ),
        Fix(
            "config_smb1",
            "Disable the SMBv1 server",
            "Set LanmanServer SMB1 to 0. The SMBv1 client is not changed: remove the "
            "'SMB 1.0/CIFS File Sharing Support' feature for that.",
            "Very old devices (Windows XP, old NAS or printers) can no longer connect to "
            "shares on this computer. Takes effect after a restart.",
            dwords=(DwordTarget(K_SMB_SERVER, "SMB1", 0),),
            reboot_required=True,
        ),
        Fix(
            "server_smb_signing",
            "Require SMB server signing",
            "Set LanmanServer RequireSecuritySignature to 1.",
            "Clients that cannot sign SMB traffic can no longer connect; signing costs some "
            "throughput on very fast links. A domain Group Policy may override this.",
            dwords=(DwordTarget(K_SMB_SERVER, "RequireSecuritySignature", 1),),
        ),
        Fix(
            "server_ntlm",
            "Allow NTLMv2 only",
            "Set Lsa LmCompatibilityLevel to 5 (send NTLMv2 only, refuse LM and NTLMv1).",
            "Old systems and applications that only speak LM or NTLMv1 fail to "
            "authenticate. Test on a non-critical system first in mixed environments.",
            dwords=(DwordTarget(K_LSA, "LmCompatibilityLevel", 5),),
        ),
        Fix(
            "server_print_spooler",
            "Stop and disable the Print Spooler",
            "Stop the Spooler service and set its start type to Disabled (Start = 4).",
            "Printing from and to this computer stops, including 'Print to PDF'. Roll back "
            "if this computer must print.",
            dwords=(DwordTarget(K_SPOOLER, "Start", 4),),
            stop_service="Spooler",
        ),
    )
}
