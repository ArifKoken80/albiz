"""Recorded host fixtures for platform tests (values modelled on real systems)."""

from __future__ import annotations

from dataclasses import dataclass

from albiz.domain.enums import ElevationType
from albiz.platform.windows.native import (
    VER_NT_DOMAIN_CONTROLLER,
    VER_NT_SERVER,
    VER_NT_WORKSTATION,
    OsVersionInfo,
)


@dataclass
class FakeRegistry:
    values: dict[str, object]
    fail: bool = False

    def read_values(self, key: str) -> dict[str, object]:
        if self.fail:
            raise PermissionError("access denied")
        return dict(self.values)


@dataclass
class FakeNative:
    version: OsVersionInfo
    elevation: ElevationType = ElevationType.DEFAULT
    elevated: bool = False
    arch: str = "AMD64"

    def os_version(self) -> OsVersionInfo:
        return self.version

    def elevation_type(self) -> ElevationType:
        return self.elevation

    def is_elevated(self) -> bool:
        return self.elevated

    def hostname(self) -> str:
        return "TEST-HOST"

    def architecture(self) -> str:
        return self.arch


def _cv(
    product: str, edition: str, display: str, ubr: int, inst: str = "Client"
) -> dict[str, object]:
    return {
        "ProductName": product,
        "EditionID": edition,
        "DisplayVersion": display,
        "UBR": ubr,
        "InstallationType": inst,
    }


SCENARIOS: dict[str, tuple[FakeRegistry, FakeNative]] = {
    # Windows 11 still says "Windows 10" in ProductName
    "win11_25h2_pro_limited_admin": (
        FakeRegistry(_cv("Windows 10 Pro", "Professional", "25H2", 7000)),
        FakeNative(OsVersionInfo(10, 0, 26200, VER_NT_WORKSTATION), ElevationType.LIMITED),
    ),
    "win11_24h2_home": (
        FakeRegistry(_cv("Windows 10 Home", "Core", "24H2", 5000)),
        FakeNative(OsVersionInfo(10, 0, 26100, VER_NT_WORKSTATION)),
    ),
    "win11_24h2_enterprise_elevated": (
        FakeRegistry(_cv("Windows 10 Enterprise", "Enterprise", "24H2", 5000)),
        FakeNative(OsVersionInfo(10, 0, 26100, VER_NT_WORKSTATION), ElevationType.FULL, True),
    ),
    "win11_ltsc_2024": (
        FakeRegistry(_cv("Windows 10 Enterprise LTSC 2024", "EnterpriseS", "24H2", 5000)),
        FakeNative(OsVersionInfo(10, 0, 26100, VER_NT_WORKSTATION)),
    ),
    "win10_22h2_pro": (
        FakeRegistry(_cv("Windows 10 Pro", "Professional", "22H2", 6000)),
        FakeNative(OsVersionInfo(10, 0, 19045, VER_NT_WORKSTATION)),
    ),
    "win10_ltsc_2021": (
        FakeRegistry(_cv("Windows 10 Enterprise LTSC 2021", "EnterpriseS", "21H2", 6000)),
        FakeNative(OsVersionInfo(10, 0, 19044, VER_NT_WORKSTATION)),
    ),
    "server_2025_standard": (
        FakeRegistry(_cv("Windows Server 2025 Standard", "ServerStandard", "24H2", 2000, "Server")),
        FakeNative(OsVersionInfo(10, 0, 26100, VER_NT_SERVER), ElevationType.FULL, True),
    ),
    "server_2022_dc": (
        FakeRegistry(
            _cv("Windows Server 2022 Datacenter", "ServerDatacenter", "21H2", 3000, "Server")
        ),
        FakeNative(OsVersionInfo(10, 0, 20348, VER_NT_DOMAIN_CONTROLLER), ElevationType.FULL, True),
    ),
    "server_2019_core": (
        FakeRegistry(
            _cv("Windows Server 2019 Standard", "ServerStandard", "", 6000, "Server Core")
        ),
        FakeNative(OsVersionInfo(10, 0, 17763, VER_NT_SERVER), ElevationType.FULL, True),
    ),
    "server_2016": (
        FakeRegistry(_cv("Windows Server 2016 Standard", "ServerStandard", "", 7000, "Server")),
        FakeNative(OsVersionInfo(10, 0, 14393, VER_NT_SERVER), ElevationType.FULL, True),
    ),
    "server_2012r2": (
        FakeRegistry(_cv("Windows Server 2012 R2 Standard", "ServerStandard", "", 0, "Server")),
        FakeNative(OsVersionInfo(6, 3, 9600, VER_NT_SERVER)),
    ),
}
