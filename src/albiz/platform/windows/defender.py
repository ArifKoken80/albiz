"""Windows implementation of the Defender provider. Read-only, except the
operator-approved quick scan, which uses Defender's own supported CLI."""

from __future__ import annotations

import logging
import time

from albiz.domain.ports import CancellationToken
from albiz.infra.errors import ProcessExecutionError
from albiz.infra.process import SafeProcessRunner
from albiz.modules.defender import QuickScanOutcome
from albiz.platform.windows import wmi

log = logging.getLogger("albiz.platform.windows.defender")

NAMESPACE = r"root\Microsoft\Windows\Defender"
_CLASSES = {"MSFT_MpComputerStatus", "MSFT_MpPreference"}


class WindowsDefenderProvider:
    def __init__(self, runner: SafeProcessRunner | None = None) -> None:
        self._runner = runner or SafeProcessRunner()

    def _one(self, cls: str) -> dict[str, object]:
        if cls not in _CLASSES:  # class names are constants, never user input
            raise ValueError(f"unexpected WMI class {cls!r}")
        rows = wmi.query(NAMESPACE, f"SELECT * FROM {cls}")  # noqa: S608
        return rows[0] if rows else {}

    def computer_status(self) -> dict[str, object]:
        return self._one("MSFT_MpComputerStatus")

    def preferences(self) -> dict[str, object]:
        return self._one("MSFT_MpPreference")

    def threats(self) -> list[dict[str, object]]:
        return wmi.query(NAMESPACE, "SELECT * FROM MSFT_MpThreat")

    def detections(self) -> list[dict[str, object]]:
        return wmi.query(NAMESPACE, "SELECT * FROM MSFT_MpThreatDetection")

    def quick_scan(self, cancel: CancellationToken, timeout_s: int) -> QuickScanOutcome:
        def stop_service_scan() -> None:
            # Killing MpCmdRun alone can leave the scan running inside the
            # Defender service; ask Defender to cancel it properly.
            try:
                self._runner.run("mpcmdrun", ["-Scan", "-Cancel"], timeout=60)
            except ProcessExecutionError as exc:
                log.warning("could not cancel Defender scan: %s", exc)

        start = time.monotonic()
        result = self._runner.run_cancellable(
            "mpcmdrun",
            ["-Scan", "-ScanType", "1"],
            timeout=timeout_s,
            is_cancelled=lambda: cancel.cancelled,
            on_cancel=stop_service_scan,
        )
        return QuickScanOutcome(
            result.returncode, result.stdout + result.stderr, time.monotonic() - start
        )
