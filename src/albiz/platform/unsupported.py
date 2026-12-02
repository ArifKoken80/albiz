"""Fallback adapter for non-Windows hosts (Linux/macOS are not supported in v1)."""

from __future__ import annotations

import platform
import socket

from albiz.domain.enums import PrivilegeLevel, TargetRole
from albiz.domain.models import HostInfo


class UnsupportedPlatformAdapter:
    def host_info(self) -> HostInfo:
        return HostInfo(
            hostname=socket.gethostname(),
            os_name=f"{platform.system()} (unsupported in ALBIZ v1)",
            os_version=platform.release(),
            os_build="",
            architecture=platform.machine(),
            role=TargetRole.WORKSTATION,
            privilege=self.privilege_level(),
        )

    def privilege_level(self) -> PrivilegeLevel:
        return PrivilegeLevel.STANDARD
