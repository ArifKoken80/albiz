"""Thin, read-only wrappers over Windows APIs (stdlib winreg + ctypes).

Kept behind small Protocols so the adapter logic is testable on any machine
with recorded values. Nothing here writes to the registry or changes state.
"""

from __future__ import annotations

import ctypes
import os
import platform
import socket
import sys
from ctypes import wintypes
from dataclasses import dataclass
from typing import Protocol

from albiz.domain.enums import ElevationType

CURRENT_VERSION_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"

# RTL_OSVERSIONINFOEXW.wProductType
VER_NT_WORKSTATION = 1
VER_NT_DOMAIN_CONTROLLER = 2
VER_NT_SERVER = 3


@dataclass(frozen=True)
class OsVersionInfo:
    major: int
    minor: int
    build: int
    product_type: int  # VER_NT_*


class RegistryReader(Protocol):
    def read_values(self, key: str) -> dict[str, object]: ...


class NativeApi(Protocol):
    def os_version(self) -> OsVersionInfo: ...
    def elevation_type(self) -> ElevationType: ...
    def is_elevated(self) -> bool: ...
    def hostname(self) -> str: ...
    def architecture(self) -> str: ...


class WinRegistryReader:
    """Reads string/int values from HKLM, always via the 64-bit registry view."""

    def read_values(self, key: str) -> dict[str, object]:
        import winreg

        out: dict[str, object] = {}
        access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, access) as k:
            i = 0
            while True:
                try:
                    name, value, kind = winreg.EnumValue(k, i)
                except OSError:
                    break
                if kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ, winreg.REG_DWORD):
                    out[name] = value
                i += 1
        return out


class _RtlOsVersionInfoExW(ctypes.Structure):
    _fields_ = [
        ("dwOSVersionInfoSize", wintypes.DWORD),
        ("dwMajorVersion", wintypes.DWORD),
        ("dwMinorVersion", wintypes.DWORD),
        ("dwBuildNumber", wintypes.DWORD),
        ("dwPlatformId", wintypes.DWORD),
        ("szCSDVersion", wintypes.WCHAR * 128),
        ("wServicePackMajor", wintypes.WORD),
        ("wServicePackMinor", wintypes.WORD),
        ("wSuiteMask", wintypes.WORD),
        ("wProductType", wintypes.BYTE),
        ("wReserved", wintypes.BYTE),
    ]


TOKEN_QUERY = 0x0008
TOKEN_ELEVATION_TYPE_CLASS = 18
TOKEN_ELEVATION_CLASS = 20
_ELEVATION_MAP = {1: ElevationType.DEFAULT, 2: ElevationType.FULL, 3: ElevationType.LIMITED}


class WinNativeApi:
    def os_version(self) -> OsVersionInfo:
        # RtlGetVersion is not subject to the manifest-based version lie of GetVersionEx.
        info = _RtlOsVersionInfoExW()
        info.dwOSVersionInfoSize = ctypes.sizeof(info)
        rtl_get_version = ctypes.WinDLL("ntdll").RtlGetVersion
        rtl_get_version.argtypes = [ctypes.POINTER(_RtlOsVersionInfoExW)]
        rtl_get_version.restype = ctypes.c_long
        status = rtl_get_version(ctypes.byref(info))
        if status != 0:
            raise OSError(f"RtlGetVersion failed: NTSTATUS {status:#x}")
        return OsVersionInfo(
            info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber, info.wProductType
        )

    def _token_dword(self, info_class: int) -> int:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        # Explicit prototypes: without them ctypes truncates 64-bit handles.
        kernel32.GetCurrentProcess.argtypes = []
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        advapi32.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            value = wintypes.DWORD()
            size = wintypes.DWORD()
            if not advapi32.GetTokenInformation(
                token, info_class, ctypes.byref(value), ctypes.sizeof(value), ctypes.byref(size)
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            return int(value.value)
        finally:
            kernel32.CloseHandle(token)

    def elevation_type(self) -> ElevationType:
        try:
            return _ELEVATION_MAP.get(
                self._token_dword(TOKEN_ELEVATION_TYPE_CLASS), ElevationType.UNKNOWN
            )
        except OSError:
            return ElevationType.UNKNOWN

    def is_elevated(self) -> bool:
        try:
            return self._token_dword(TOKEN_ELEVATION_CLASS) != 0
        except OSError:
            return False

    def hostname(self) -> str:
        return os.environ.get("COMPUTERNAME") or socket.gethostname()

    def architecture(self) -> str:
        # A 32-bit Python on 64-bit Windows reports x86; prefer the real OS architecture.
        return os.environ.get("PROCESSOR_ARCHITEW6432") or platform.machine() or "unknown"


def is_windows() -> bool:
    return sys.platform == "win32"
