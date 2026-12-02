"""Windows host identification.

Pitfalls handled here:
* Windows 11 still reports ``ProductName = "Windows 10 ..."`` in the registry;
  the real major release is derived from the build number (>= 22000 is 11).
* Workstation vs server comes from ``wProductType`` (RtlGetVersion), with the
  registry ``InstallationType`` as a cross-check; domain controllers are flagged.
* ``IsUserAnAdmin``-style checks miss the UAC "limited admin" case; the token
  elevation type distinguishes it so the UI can explain how to elevate.
"""

from __future__ import annotations

import logging

from albiz.domain.enums import ElevationType, PrivilegeLevel, TargetRole
from albiz.domain.models import HostInfo
from albiz.platform.windows.native import (
    CURRENT_VERSION_KEY,
    VER_NT_DOMAIN_CONTROLLER,
    VER_NT_WORKSTATION,
    NativeApi,
    RegistryReader,
)

log = logging.getLogger("albiz.platform.windows")

WINDOWS_11_FIRST_BUILD = 22000


def derive_os_name(product_name: str, build: int, is_server: bool) -> str:
    if is_server or not product_name:
        return product_name or ("Windows Server" if is_server else "Windows")
    if build >= WINDOWS_11_FIRST_BUILD and product_name.startswith("Windows 10"):
        return "Windows 11" + product_name[len("Windows 10") :]
    return product_name


class WindowsPlatformAdapter:
    def __init__(
        self, registry: RegistryReader | None = None, native: NativeApi | None = None
    ) -> None:
        if registry is None or native is None:
            from albiz.platform.windows.native import WinNativeApi, WinRegistryReader

            registry = registry or WinRegistryReader()
            native = native or WinNativeApi()
        self._reg = registry
        self._native = native

    def privilege_level(self) -> PrivilegeLevel:
        return (
            PrivilegeLevel.ADMINISTRATOR if self._native.is_elevated() else PrivilegeLevel.STANDARD
        )

    def host_info(self) -> HostInfo:
        ver = self._native.os_version()
        try:
            cv = self._reg.read_values(CURRENT_VERSION_KEY)
        except OSError as exc:
            log.warning("cannot read CurrentVersion registry key: %s", exc)
            cv = {}

        installation_type = str(cv.get("InstallationType", ""))
        is_server = ver.product_type != VER_NT_WORKSTATION or installation_type.startswith("Server")
        build = ver.build
        ubr = cv.get("UBR")
        build_str = f"{build}.{ubr}" if isinstance(ubr, int) else str(build)
        elevation = self._native.elevation_type()
        privilege = self.privilege_level()
        if privilege is PrivilegeLevel.ADMINISTRATOR and elevation is ElevationType.UNKNOWN:
            elevation = ElevationType.FULL

        return HostInfo(
            hostname=self._native.hostname(),
            os_name=derive_os_name(str(cv.get("ProductName", "")), build, is_server),
            os_version=f"{ver.major}.{ver.minor}.{build}",
            os_build=build_str,
            architecture=self._native.architecture(),
            role=TargetRole.SERVER if is_server else TargetRole.WORKSTATION,
            privilege=privilege,
            edition=str(cv.get("EditionID", "")),
            display_version=str(cv.get("DisplayVersion", "") or cv.get("ReleaseId", "")),
            installation_type=installation_type,
            is_domain_controller=ver.product_type == VER_NT_DOMAIN_CONTROLLER,
            elevation=elevation,
        )
