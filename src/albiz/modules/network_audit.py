"""MODULE 6 - Network audit. Read-only: no packets are sent, nothing is changed.

* Windows Firewall profile state.
* Listening ports and which program owns them.
* Connections owned by programs running from staging folders.
Remote addresses are kept only for flagged connections.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from albiz.domain.enums import Confidence, CoverageState, FindingKind, Severity, TargetRole
from albiz.domain.models import ModuleResult
from albiz.domain.ports import ScanContext
from albiz.modules.base import Check, ResultBuilder
from albiz.modules.common import is_staging_path, run_steps

MODULE_ID = "network_audit"

# Services that should rarely be reachable from the network on a workstation.
EXPOSED_PORTS = {
    21: "FTP",
    23: "Telnet",
    69: "TFTP",
    1433: "SQL Server",
    3306: "MySQL",
    5432: "PostgreSQL",
    5900: "VNC",
    5901: "VNC",
    5985: "WinRM (HTTP)",
    5986: "WinRM (HTTPS)",
    6379: "Redis",
    27017: "MongoDB",
}
FW_ALLOW = 2  # MSFT_NetFirewallProfile.DefaultInboundAction: 0 not configured, 2 allow, 4 block


@dataclass(frozen=True)
class FirewallProfile:
    name: str
    enabled: bool
    default_inbound: int


@dataclass(frozen=True)
class Connection:
    laddr: str
    lport: int
    raddr: str | None
    rport: int | None
    status: str  # LISTEN, ESTABLISHED, ...
    pid: int | None
    process: str | None = None
    exe: str | None = None


@dataclass
class ConnectionSnapshot:
    connections: list[Connection] = field(default_factory=list)
    unattributed: int = 0  # owning process could not be identified


class NetworkProvider(Protocol):
    def firewall_profiles(self) -> list[FirewallProfile]: ...
    def connections(self) -> ConnectionSnapshot: ...


def _is_loopback(addr: str) -> bool:
    return addr.startswith("127.") or addr in ("::1", "localhost")


class NetworkAuditModule:
    module_id = MODULE_ID
    title = "Network audit"
    requires_admin = False

    def __init__(self, provider: NetworkProvider) -> None:
        self._p = provider

    def run(self, ctx: ScanContext) -> ModuleResult:
        b = ResultBuilder(MODULE_ID)
        return run_steps(
            b,
            ctx,
            MODULE_ID,
            [
                ("firewall", "Windows Firewall profiles", self._firewall),
                ("connections", "Listening ports and connections", self._connections),
            ],
            "Network audit complete",
        )

    def _firewall(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        profiles = self._p.firewall_profiles()
        if not profiles:
            chk.set(CoverageState.UNSUPPORTED, "no firewall profiles reported")
            return
        ev = b.add_evidence(
            "wmi:MSFT_NetFirewallProfile",
            "Firewall profiles",
            {
                p.name: {"enabled": p.enabled, "default_inbound": p.default_inbound}
                for p in profiles
            },
        )
        for p in profiles:
            if not p.enabled:
                b.add_finding(
                    title=f"Windows Firewall is off for the {p.name} profile",
                    description=f"The {p.name} firewall profile is disabled.",
                    category="network_firewall",
                    kind=FindingKind.MISCONFIGURATION,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_resource=f"Firewall/{p.name}",
                    evidence=[ev],
                    explanation="Expected: enabled. Observed: disabled. Without the firewall, "
                    "every listening service is reachable from that network type. (A "
                    "third-party firewall may be in use; check Registered security products.)",
                    recommended_action="Turn the profile on in Windows Security > Firewall.",
                )
            elif p.default_inbound == FW_ALLOW:
                b.add_finding(
                    title=f"Firewall allows inbound connections by default ({p.name})",
                    description=f"The {p.name} profile's default inbound action is Allow.",
                    category="network_firewall",
                    kind=FindingKind.MISCONFIGURATION,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_resource=f"Firewall/{p.name}",
                    evidence=[ev],
                    explanation="Expected: Block (only explicitly allowed traffic). "
                    "Observed: Allow.",
                    recommended_action="Set the default inbound action back to Block.",
                )

    def _connections(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        snap = self._p.connections()
        total = len(snap.connections)
        chk.counted(
            total,
            total - snap.unattributed,
            "owning program of some connections is hidden from non-administrators",
        )
        listeners = [c for c in snap.connections if c.status == "LISTEN"]
        b.add_evidence(
            "psutil:net_connections",
            f"{len(listeners)} listening sockets, {total} total",
            {"listening": sorted({(c.laddr, c.lport, c.process or "?") for c in listeners})[:200]},
        )
        server = ctx.host.role is TargetRole.SERVER
        seen: set[tuple[int, str | None]] = set()
        for c in listeners:
            svc = EXPOSED_PORTS.get(c.lport)
            if svc and not _is_loopback(c.laddr) and (c.lport, c.process) not in seen:
                seen.add((c.lport, c.process))
                ev = b.add_evidence(
                    "psutil:listen",
                    f"{svc} on {c.laddr}:{c.lport}",
                    {
                        "port": c.lport,
                        "address": c.laddr,
                        "pid": c.pid,
                        "process": c.process,
                        "exe": c.exe,
                    },
                )
                b.add_finding(
                    title=f"{svc} is listening on the network (port {c.lport})",
                    description=f"{c.process or 'Unknown process'} accepts {svc} connections "
                    f"on {c.laddr}:{c.lport}.",
                    category="network_exposed_service",
                    kind=FindingKind.MISCONFIGURATION,
                    severity=Severity.LOW if server else Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    affected_resource=f"{c.laddr}:{c.lport}",
                    evidence=[ev],
                    explanation=f"{svc} is rarely needed on a workstation and is a frequent "
                    "attack target. The firewall may still block it; firewall rules were not "
                    "evaluated.",
                    recommended_action="Stop the service if it is not needed, or limit it to "
                    "localhost or specific addresses.",
                )
        flagged: set[str] = set()
        for c in snap.connections:
            if not is_staging_path(c.exe) or (c.exe or "") in flagged:
                continue
            flagged.add(c.exe or "")
            ev = b.add_evidence(
                "psutil:connection",
                f"{c.process} uses the network",
                {
                    "pid": c.pid,
                    "exe": c.exe,
                    "status": c.status,
                    "local": f"{c.laddr}:{c.lport}",
                    "remote": f"{c.raddr}:{c.rport}" if c.raddr else None,
                },
            )
            b.add_finding(
                title=f"Program in a temporary/download folder uses the network: {c.process}",
                description=f"{c.exe} has a {c.status} connection.",
                category="network_staging_process",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.MEDIUM,
                confidence=Confidence.LOW,
                affected_resource=c.exe or str(c.pid),
                evidence=[ev],
                explanation="Installers download from Temp legitimately; persistent network "
                "activity from these folders deserves a look.",
                recommended_action="Verify the program and the remote address.",
            )
