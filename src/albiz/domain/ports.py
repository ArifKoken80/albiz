"""Interfaces (ports) that outer layers implement.

The domain never imports Windows code. Platform adapters and scan modules
satisfy these Protocols, which also makes them trivially mockable in tests.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from albiz.domain.enums import PrivilegeLevel
from albiz.domain.models import HostInfo, ModuleResult, ScanProfile


@runtime_checkable
class CancellationToken(Protocol):
    @property
    def cancelled(self) -> bool: ...

    def raise_if_cancelled(self) -> None: ...


class ProgressSink(Protocol):
    def report(self, module_id: str, fraction: float, message: str) -> None: ...


class ScanContext(Protocol):
    @property
    def host(self) -> HostInfo: ...
    @property
    def cancel(self) -> CancellationToken: ...
    @property
    def progress(self) -> ProgressSink: ...
    @property
    def profile(self) -> ScanProfile: ...


class ScanModule(Protocol):
    module_id: str
    title: str
    requires_admin: bool

    def run(self, ctx: ScanContext) -> ModuleResult:
        """Must never raise for expected failures; report them as coverage instead."""
        ...


class PlatformAdapter(Protocol):
    def host_info(self) -> HostInfo: ...

    def privilege_level(self) -> PrivilegeLevel: ...
