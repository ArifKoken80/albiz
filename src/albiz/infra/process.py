"""The single, reviewed gateway for running external programs.

Rules enforced here:
* argument arrays only, never a shell;
* executables must be on an allow-list of absolute paths under trusted
  system directories (prevents PATH hijacking from the USB or CWD);
* every call has a timeout; output size is capped;
* long-running calls can be cancelled cooperatively (``run_cancellable``).
"""

from __future__ import annotations

import os
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from albiz.infra.errors import (
    ComponentUnavailableError,
    ProcessExecutionError,
    ProcessTimeoutError,
    ScanCancelledError,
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
        "sc": sys32 / "sc.exe",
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
        input_data: bytes | None = None,
    ) -> ProcessResult:
        """Run to completion. ``input_data`` is passed on stdin (data, never a command)."""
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
                input=input_data,
                stdin=None if input_data is not None else subprocess.DEVNULL,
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

    def run_cancellable(
        self,
        tool: str,
        args: Sequence[str],
        *,
        timeout: float,
        is_cancelled: Callable[[], bool],
        on_cancel: Callable[[], None] | None = None,
        poll_interval: float = 0.25,
    ) -> ProcessResult:
        """Run a long process, polling for cancellation.

        On cancellation ``on_cancel`` runs first (e.g. ask the service to stop
        its own work), then the child is terminated and ScanCancelledError is
        raised. Output is drained by reader threads so pipes cannot deadlock.
        """
        if isinstance(args, str):
            raise TypeError("args must be a sequence of strings, not a single string")
        exe = self.resolve(tool)
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.Popen(
                [str(exe), *map(str, args)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                shell=False,
                creationflags=flags,
            )
        except OSError as exc:
            raise ProcessExecutionError(f"failed to start {tool}: {exc}") from exc

        chunks: dict[str, bytearray] = {"out": bytearray(), "err": bytearray()}

        def drain(stream: object, key: str) -> None:
            for block in iter(lambda: stream.read(65536), b""):  # type: ignore[attr-defined]
                if len(chunks[key]) < MAX_OUTPUT_BYTES:
                    chunks[key].extend(block)

        readers = [
            threading.Thread(target=drain, args=(proc.stdout, "out"), daemon=True),
            threading.Thread(target=drain, args=(proc.stderr, "err"), daemon=True),
        ]
        for r in readers:
            r.start()

        deadline = time.monotonic() + timeout
        try:
            while True:
                try:
                    proc.wait(timeout=poll_interval)
                    break
                except subprocess.TimeoutExpired:
                    pass
                if is_cancelled():
                    if on_cancel is not None:
                        on_cancel()
                    self._stop(proc)
                    raise ScanCancelledError(f"{tool} cancelled by operator")
                if time.monotonic() > deadline:
                    self._stop(proc)
                    raise ProcessTimeoutError(f"{tool} timed out after {timeout}s")
        finally:
            for r in readers:
                r.join(timeout=5)

        return ProcessResult(
            proc.returncode,
            bytes(chunks["out"][:MAX_OUTPUT_BYTES]).decode("utf-8", errors="replace"),
            bytes(chunks["err"][:MAX_OUTPUT_BYTES]).decode("utf-8", errors="replace"),
        )

    @staticmethod
    def _stop(proc: subprocess.Popen[bytes]) -> None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)
