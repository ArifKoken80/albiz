"""The single, reviewed gateway for running external programs.

Rules enforced here:
* argument arrays only, never a shell;
* executables must be on an allow-list of absolute paths under trusted
  system directories (prevents PATH hijacking from the USB or CWD);
* every call has a timeout; output size is capped.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from albiz.infra.errors import (
    ComponentUnavailableError,
    ProcessExecutionError,
    ProcessTimeoutError,
)

MAX_OUTPUT_BYTES = 16 * 1024 * 1024


def _system_root() -> Path:
    return Path(os.environ.get("SYSTEMROOT", r"C:\Windows"))


def _program_files() -> Path:
    return Path(os.environ.get("PROGRAMFILES", r"C:\Program Files"))


def default_allowlist() -> dict[str, Path]:
    sys32 = _system_root() / "System32"
    return {
        "powershell": sys32 / "WindowsPowerShell" / "v1.0" / "powershell.exe",
        "mpcmdrun": _program_files() / "Windows Defender" / "MpCmdRun.exe",
        "netsh": sys32 / "netsh.exe",
        "schtasks": sys32 / "schtasks.exe",
        "wevtutil": sys32 / "wevtutil.exe",
    }


@dataclass(frozen=True)
class ProcessResult:
    returncode: int
    stdout: str
    stderr: str


class SafeProcessRunner:
    def __init__(
        self, allowlist: dict[str, Path] | None = None, default_timeout: float = 120
    ) -> None:
        self._allow = allowlist if allowlist is not None else default_allowlist()
        self._timeout = default_timeout

    def resolve(self, tool: str) -> Path:
        path = self._allow.get(tool)
        if path is None:
            raise ProcessExecutionError(f"tool {tool!r} is not on the allow-list")
        if not path.is_absolute():
            raise ProcessExecutionError(f"allow-listed path must be absolute: {path}")
        if not path.is_file():
            raise ComponentUnavailableError(f"{tool} not found at {path}")
        return path

    def run(
        self,
        tool: str,
        args: Sequence[str],
        *,
        timeout: float | None = None,
        check: bool = False,
    ) -> ProcessResult:
        if isinstance(args, str):
            raise TypeError("args must be a sequence of strings, not a single string")
        exe = self.resolve(tool)
        cmd = [str(exe), *map(str, args)]
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                timeout=timeout or self._timeout,
                shell=False,
                stdin=subprocess.DEVNULL,
                creationflags=flags,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ProcessTimeoutError(f"{tool} timed out after {exc.timeout}s") from exc
        except OSError as exc:
            raise ProcessExecutionError(f"failed to start {tool}: {exc}") from exc

        result = ProcessResult(
            proc.returncode,
            proc.stdout[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace"),
            proc.stderr[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace"),
        )
        if check and result.returncode != 0:
            raise ProcessExecutionError(
                f"{tool} exited with {result.returncode}", result.returncode
            )
        return result
