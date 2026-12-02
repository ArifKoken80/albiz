"""Maps module ids to factories for the current platform."""

from __future__ import annotations

import sys

from albiz.application.orchestrator import ModuleFactory


def default_module_registry() -> dict[str, ModuleFactory]:
    registry: dict[str, ModuleFactory] = {}
    if sys.platform == "win32":
        from albiz.modules.inventory import InventoryModule
        from albiz.platform.windows.inventory import WindowsInventoryProvider

        registry["inventory"] = lambda: InventoryModule(WindowsInventoryProvider())
    return registry
