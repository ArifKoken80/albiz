"""Windows implementation of the inventory provider. Read-only."""

from __future__ import annotations

import logging
import os
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import psutil

from albiz.infra.errors import ComponentUnavailableError
from albiz.modules.inventory import (
    DiskInfo,
    Partial,
    SecurityProduct,
    ServiceInfo,
    SoftwareInfo,
)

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
        try:
            import pythoncom
            import win32com.client
        except ImportError as exc:
            raise ComponentUnavailableError(f"pywin32 not available: {exc}") from exc
        pythoncom.CoInitialize()  # worker threads need their own COM apartment
        try:
            return _query_av_products(win32com.client, pythoncom.com_error)
        finally:
            # All COM references are gone once _query_av_products returns, so
            # uninitializing here cannot release live interfaces.
            pythoncom.CoUninitialize()


def _query_av_products(client: Any, com_error: type[Exception]) -> list[SecurityProduct]:
    import gc

    try:
        svc = client.GetObject(r"winmgmts:\\.\root\SecurityCenter2")
        rows = svc.ExecQuery(
            "SELECT displayName, productState, pathToSignedProductExe FROM AntiVirusProduct"
        )
        products = [
            SecurityProduct(
                name=str(r.displayName),
                product_state=_int_or_none(r.productState),
                path=str(r.pathToSignedProductExe or ""),
            )
            for r in rows
        ]
    except com_error as exc:
        raise ComponentUnavailableError(f"SecurityCenter2 query failed: {exc}") from exc
    finally:
        svc = rows = None
        gc.collect()  # drop COM wrappers before the apartment is torn down
    return products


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
