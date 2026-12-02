"""Windows implementation of the inventory provider. Read-only."""

from __future__ import annotations

import logging
import os
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import psutil

from albiz.modules.inventory import (
    DiskInfo,
    Partial,
    SecurityProduct,
    ServiceInfo,
    SoftwareInfo,
)
from albiz.platform.windows import wmi

log = logging.getLogger("albiz.platform.windows.inventory")

UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"


class WindowsInventoryProvider:
    def boot_time(self) -> datetime:
        return datetime.fromtimestamp(psutil.boot_time(), UTC)

    def hardware(self) -> dict[str, object]:
        vm = psutil.virtual_memory()
        return {
            "logical_cpus": psutil.cpu_count(logical=True),
            "physical_cpus": psutil.cpu_count(logical=False),
            "memory_total_bytes": vm.total,
            "memory_available_bytes": vm.available,
        }

    def disks(self) -> list[DiskInfo]:
        system_drive = os.environ.get("SYSTEMDRIVE", "C:").rstrip("\\").upper()
        out: list[DiskInfo] = []
        for part in psutil.disk_partitions(all=False):
            if "cdrom" in part.opts or not part.fstype:
                continue
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except (PermissionError, OSError) as exc:  # e.g. locked BitLocker volume
                log.info("skipping volume %s: %s", part.mountpoint, exc)
                continue
            out.append(
                DiskInfo(
                    mount=part.mountpoint,
                    filesystem=part.fstype,
                    total_bytes=usage.total,
                    free_bytes=usage.free,
                    is_system=part.mountpoint.rstrip("\\").upper() == system_drive,
                )
            )
        return out

    def services(self, cancel: Callable[[], None]) -> Partial[ServiceInfo]:
        items: list[ServiceInfo] = []
        denied = 0
        for svc in psutil.win_service_iter():
            cancel()
            try:
                d = svc.as_dict()
                items.append(
                    ServiceInfo(
                        name=d["name"],
                        display_name=d.get("display_name") or "",
                        status=d.get("status") or "unknown",
                        start_type=d.get("start_type") or "unknown",
                        binary_path=d.get("binpath"),
                        account=d.get("username"),
                    )
                )
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                denied += 1
                items.append(ServiceInfo(svc.name(), "", "unknown", "unknown", None, None))
        return Partial(items, len(items), denied)

    def installed_software(self, cancel: Callable[[], None]) -> Partial[SoftwareInfo]:
        import winreg

        roots = [
            (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY, "machine-64"),
            (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY, "machine-32"),
            (winreg.HKEY_CURRENT_USER, 0, "user"),
        ]
        items: list[SoftwareInfo] = []
        seen: set[tuple[str, str]] = set()
        total = denied = 0
        for hive, view, scope in roots:
            try:
                root = winreg.OpenKey(hive, UNINSTALL, 0, winreg.KEY_READ | view)
            except FileNotFoundError:
                continue
            with root:
                for i in range(winreg.QueryInfoKey(root)[0]):
                    cancel()
                    total += 1
                    try:
                        sub = winreg.EnumKey(root, i)
                        with winreg.OpenKey(root, sub) as k:
                            vals = _values(k)
                    except OSError:
                        denied += 1
                        continue
                    name = str(vals.get("DisplayName", "")).strip()
                    # Skip updates/components that are not user-visible products.
                    if not name or vals.get("SystemComponent") == 1 or vals.get("ParentKeyName"):
                        continue
                    version = str(vals.get("DisplayVersion", "")).strip()
                    if (name, version) in seen:
                        continue
                    seen.add((name, version))
                    items.append(
                        SoftwareInfo(
                            name=name,
                            version=version,
                            publisher=str(vals.get("Publisher", "")).strip(),
                            install_date=str(vals.get("InstallDate", "")).strip(),
                            scope=scope,
                        )
                    )
        items.sort(key=lambda s: s.name.lower())
        return Partial(items, total, denied)

    def security_products(self) -> list[SecurityProduct]:
        rows = wmi.query(
            r"root\SecurityCenter2",
            "SELECT displayName, productState, pathToSignedProductExe FROM AntiVirusProduct",
        )
        return [
            SecurityProduct(
                name=str(r.get("displayName") or ""),
                product_state=_int_or_none(r.get("productState")),
                path=str(r.get("pathToSignedProductExe") or ""),
            )
            for r in rows
        ]


def _values(key: Any) -> dict[str, object]:
    import winreg

    out: dict[str, object] = {}
    i = 0
    while True:
        try:
            name, value, _ = winreg.EnumValue(key, i)
        except OSError:
            return out
        out[name] = value
        i += 1


def _int_or_none(v: object) -> int | None:
    try:
        return int(v)  # type: ignore[call-overload,no-any-return]
    except (TypeError, ValueError):
        return None
