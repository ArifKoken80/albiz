"""System operations used by remediation: the only code in ALBIZ that writes to the host.

Kept deliberately small: HKLM DWORD values and Windows service run state. Every
operation is a single, reversible primitive; policy (what to change, approval,
backup, verification) lives in the engine.
"""

from __future__ import annotations

from typing import Protocol

from albiz.infra.process import SafeProcessRunner


class SystemOps(Protocol):
    def get_dword(self, key: str, name: str) -> int | None: ...
    def set_dword(self, key: str, name: str, value: int) -> None: ...
    def delete_value(self, key: str, name: str) -> None: ...
    def service_running(self, name: str) -> bool | None: ...
    def stop_service(self, name: str) -> None: ...
    def start_service(self, name: str) -> None: ...


class WindowsSystemOps:
    """HKLM (64-bit view) registry and sc.exe. Requires an elevated process to write."""

    def __init__(self, runner: SafeProcessRunner | None = None) -> None:
        self._run = runner or SafeProcessRunner(default_timeout=60)

    def get_dword(self, key: str, name: str) -> int | None:
        import winreg

        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
            ) as k:
                value, kind = winreg.QueryValueEx(k, name)
        except FileNotFoundError:
            return None
        if kind != winreg.REG_DWORD:
            raise ValueError(f"{key}\\{name} is not a DWORD")
        return int(value)

    def set_dword(self, key: str, name: str, value: int) -> None:
        import winreg

        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
        ) as k:
            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, int(value))

    def delete_value(self, key: str, name: str) -> None:
        import winreg

        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
            ) as k:
                winreg.DeleteValue(k, name)
        except FileNotFoundError:
            pass

    def service_running(self, name: str) -> bool | None:
        r = self._run.run("sc", ["query", name])
        if r.returncode == 1060:  # service does not exist
            return None
        if r.returncode != 0:
            raise OSError(f"sc query {name} failed ({r.returncode})")
        for line in r.stdout.splitlines():
            if "STATE" in line:  # numeric code is locale independent
                return " 4 " in f" {line.split(':', 1)[-1].strip()} "
        raise OSError(f"sc query {name}: state not found")

    def stop_service(self, name: str) -> None:
        r = self._run.run("sc", ["stop", name])
        if r.returncode not in (0, 1062):  # 1062: not started
            raise OSError(f"sc stop {name} failed ({r.returncode})")

    def start_service(self, name: str) -> None:
        r = self._run.run("sc", ["start", name])
        if r.returncode not in (0, 1056):  # 1056: already running
            raise OSError(f"sc start {name} failed ({r.returncode})")
