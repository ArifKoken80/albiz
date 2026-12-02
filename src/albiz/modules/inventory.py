"""MODULE 1 - System inventory.

Collects what the host *is*: OS, hardware summary, uptime, storage, services,
installed software and registered security products. It does not read user
files or personal data; installed-software entries are product metadata only.

Findings are deliberately few and explainable; inventory is mainly evidence
for later modules (vulnerability matching, persistence audit, risk context).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from albiz.domain.enums import Confidence, CoverageState, FindingKind, Severity, TargetRole
from albiz.domain.models import ModuleResult, utc_now
from albiz.domain.ports import ScanContext
from albiz.infra.errors import ScanCancelledError
from albiz.modules.base import Check, ResultBuilder

MODULE_ID = "inventory"
LOW_DISK_PERCENT = 10.0


# ------------------------------------------------------------------ data


@dataclass(frozen=True)
class DiskInfo:
    mount: str
    filesystem: str
    total_bytes: int
    free_bytes: int
    is_system: bool

    @property
    def free_percent(self) -> float:
        return 100.0 * self.free_bytes / self.total_bytes if self.total_bytes else 0.0


@dataclass(frozen=True)
class ServiceInfo:
    name: str
    display_name: str
    status: str
    start_type: str
    binary_path: str | None  # None when access to the detail was denied
    account: str | None


@dataclass(frozen=True)
class SoftwareInfo:
    name: str
    version: str
    publisher: str
    install_date: str
    scope: str  # "machine-64", "machine-32", "user"


@dataclass(frozen=True)
class SecurityProduct:
    name: str
    product_state: int | None
    path: str


@dataclass(frozen=True)
class Partial[T]:
    """Items plus how many could not be fully read."""

    items: list[T] = field(default_factory=list)
    total: int = 0
    denied: int = 0


class InventoryProvider(Protocol):
    def boot_time(self) -> datetime: ...
    def hardware(self) -> dict[str, object]: ...
    def disks(self) -> list[DiskInfo]: ...
    def services(self, cancel: Callable[[], None]) -> Partial[ServiceInfo]: ...
    def installed_software(self, cancel: Callable[[], None]) -> Partial[SoftwareInfo]: ...
    def security_products(self) -> list[SecurityProduct]: ...


# ---------------------------------------------------------------- module


class InventoryModule:
    module_id = MODULE_ID
    title = "System inventory"
    requires_admin = False

    def __init__(self, provider: InventoryProvider) -> None:
        self._p = provider

    def run(self, ctx: ScanContext) -> ModuleResult:
        b = ResultBuilder(MODULE_ID)
        steps: list[tuple[str, str, Callable[[ResultBuilder, Check, ScanContext], None]]] = [
            ("os", "Operating system", self._os),
            ("hardware", "Hardware and uptime", self._hardware),
            ("storage", "Storage", self._storage),
            ("services", "Services", self._services),
            ("software", "Installed software", self._software),
            ("security_products", "Registered security products", self._security_products),
        ]
        for i, (cid, title, fn) in enumerate(steps):
            if ctx.cancel.cancelled:
                self._skip_rest(b, steps[i:])
                break
            ctx.progress.report(MODULE_ID, i / len(steps), title)
            try:
                with b.check(cid, title) as chk:
                    fn(b, chk, ctx)
            except ScanCancelledError:
                self._skip_rest(b, steps[i + 1 :])
                break
        ctx.progress.report(MODULE_ID, 1.0, "Inventory complete")
        return b.build()

    @staticmethod
    def _skip_rest(b: ResultBuilder, rest: Sequence[tuple[str, str, object]]) -> None:
        for cid, title, _ in rest:
            with b.check(cid, title) as chk:
                chk.set(CoverageState.SKIPPED, "cancelled by operator")

    # ----------------------------------------------------------- checks

    def _os(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        h = ctx.host
        b.add_evidence(
            "platform:host_info",
            f"{h.os_name} {h.display_version} build {h.os_build}",
            h.model_dump(mode="json", exclude={"collected_at"}),
        )

    def _hardware(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        boot = self._p.boot_time()
        uptime_days = (utc_now() - boot).total_seconds() / 86400
        data = dict(self._p.hardware())
        data.update(boot_time=boot.isoformat(), uptime_days=round(uptime_days, 2))
        b.add_evidence("psutil:hardware", "Hardware summary and uptime", data)

    def _storage(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        disks = self._p.disks()
        ev = b.add_evidence(
            "psutil:disk_usage",
            f"{len(disks)} fixed volume(s)",
            {"volumes": [d.__dict__ | {"free_percent": round(d.free_percent, 1)} for d in disks]},
        )
        for d in disks:
            if d.is_system and d.free_percent < LOW_DISK_PERCENT:
                b.add_finding(
                    title="Low free space on system volume",
                    description=f"{d.mount} has {d.free_percent:.1f}% free space.",
                    category="system_health",
                    kind=FindingKind.MISCONFIGURATION,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    affected_resource=d.mount,
                    evidence=[ev],
                    explanation=(
                        f"Expected at least {LOW_DISK_PERCENT:.0f}% free on the system volume; "
                        f"observed {d.free_percent:.1f}%. Low space can block security "
                        "updates, definition updates and event logging."
                    ),
                    recommended_action="Free disk space or extend the system volume.",
                )

    def _services(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        res = self._p.services(ctx.cancel.raise_if_cancelled)
        running = sum(s.status == "running" for s in res.items)
        b.add_evidence(
            "psutil:win_service_iter",
            f"{res.total} services, {running} running",
            {"services": [s.__dict__ for s in res.items]},
        )
        chk.counted(res.total, res.total - res.denied, "service details denied")

    def _software(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        res = self._p.installed_software(ctx.cancel.raise_if_cancelled)
        b.add_evidence(
            "registry:uninstall",
            f"{len(res.items)} installed software entries",
            {"software": [s.__dict__ for s in res.items]},
        )
        chk.counted(res.total, res.total - res.denied, "registry keys unreadable")

    def _security_products(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        if ctx.host.role is TargetRole.SERVER:
            chk.set(
                CoverageState.NOT_APPLICABLE,
                "Windows Security Center is not available on Windows Server; "
                "Defender status is assessed by the Defender health module.",
            )
            return
        products = self._p.security_products()
        ev = b.add_evidence(
            "wmi:root/SecurityCenter2/AntiVirusProduct",
            f"{len(products)} registered antivirus product(s)",
            {"products": [p.__dict__ for p in products]},
        )
        if not products:
            b.add_finding(
                title="No antivirus registered with Windows Security Center",
                description="Security Center reports no antivirus product on this workstation.",
                category="security_products",
                kind=FindingKind.MISCONFIGURATION,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                affected_resource="Windows Security Center",
                evidence=[ev],
                explanation=(
                    "Workstations are expected to have an antivirus registered. Confidence is "
                    "medium because some managed products do not register with Security Center."
                ),
                recommended_action="Verify antivirus protection; enable Microsoft Defender "
                "if no other product is in use.",
            )
