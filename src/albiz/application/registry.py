"""Maps module ids to factories for the current platform."""

from __future__ import annotations

import sys

from albiz.application.orchestrator import ModuleFactory
from albiz.infra.config import Settings


def default_module_registry(settings: Settings | None = None) -> dict[str, ModuleFactory]:
    settings = settings or Settings()
    registry: dict[str, ModuleFactory] = {}
    if sys.platform == "win32":
        from albiz.modules.defender import DefenderHealthModule
        from albiz.modules.inventory import InventoryModule
        from albiz.platform.windows.defender import WindowsDefenderProvider
        from albiz.platform.windows.inventory import WindowsInventoryProvider

        timeout = settings.scan.defender_scan_timeout_s
        registry["inventory"] = lambda: InventoryModule(WindowsInventoryProvider())
        registry["defender_health"] = lambda: DefenderHealthModule(
            WindowsDefenderProvider(), scan_timeout_s=timeout
        )
    return registry
