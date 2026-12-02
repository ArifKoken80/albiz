"""Platform layer. Only this package may contain OS-specific code."""

from __future__ import annotations

import sys

from albiz.domain.ports import PlatformAdapter


def get_platform_adapter() -> PlatformAdapter:
    if sys.platform == "win32":
        from albiz.platform.windows.adapter import WindowsPlatformAdapter

        return WindowsPlatformAdapter()
    from albiz.platform.unsupported import UnsupportedPlatformAdapter

    return UnsupportedPlatformAdapter()
