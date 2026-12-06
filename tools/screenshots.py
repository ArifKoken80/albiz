"""Render README screenshots of the GUI with a synthetic host and scan.

    uv run python tools/screenshots.py [--out docs/screenshots]

Uses the fake platform from the test suite (host "TEST-HOST"), so no real host
name, user name or registry value can appear in a published image. Nothing is
scanned and nothing on the host is read beyond what Qt needs to draw.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO / "src"), str(REPO)]
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
# the offscreen platform does not see system fonts unless told where they are
os.environ.setdefault("QT_QPA_FONTDIR", str(Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts"))

from PySide6.QtWidgets import QApplication  # noqa: E402
from tests.fakes import SCENARIOS  # noqa: E402

from albiz.application.context import build_context  # noqa: E402
from albiz.domain.enums import (  # noqa: E402
    Confidence,
    CoverageState,
    FindingKind,
    ScanProfileKind,
    SessionState,
    Severity,
)
from albiz.domain.models import (  # noqa: E402
    CoverageRecord,
    Finding,
    ModuleResult,
    ScanProfile,
    ScanSession,
)
from albiz.infra.config import Settings  # noqa: E402
from albiz.infra.paths import AppPaths  # noqa: E402
from albiz.platform.windows.adapter import WindowsPlatformAdapter  # noqa: E402

T = datetime(2026, 12, 6, 9, 30, tzinfo=UTC)
DONE, PART, NA = CoverageState.COMPLETED, CoverageState.PARTIAL, CoverageState.NOT_APPLICABLE


def _cov(
    mid: str, cid: str, title: str, state: CoverageState = DONE, w: float = 1.0, why: str = ""
) -> CoverageRecord:
    return CoverageRecord(
        check_id=f"{mid}.{cid}", module_id=mid, title=title, state=state, weight=w,
        reason="" if state is DONE else why,
    )  # fmt: skip


def _f(
    cat: str, title: str, sev: Severity, conf: Confidence, res: str, why: str, act: str
) -> Finding:
    return Finding(
        title=title, description=why, category=cat, kind=FindingKind.MISCONFIGURATION,
        severity=sev, confidence=conf, detection_source="registry", affected_resource=res,
        explanation=why, recommended_action=act,
    )  # fmt: skip


def demo_session(adapter: WindowsPlatformAdapter) -> ScanSession:
    host = adapter.host_info()
    results = (
        ModuleResult(
            module_id="defender", started_at=T, finished_at=T,
            coverage=(_cov("defender", "status", "Defender status"),
                      _cov("defender", "signatures", "Signature age"),
                      _cov("defender", "exclusions", "Exclusions", PART,
                           why="Exclusion lists are only visible when elevated")),
        ),
        ModuleResult(
            module_id="security_config", started_at=T, finished_at=T,
            coverage=(_cov("security_config", "lsa", "Credential protection"),
                      _cov("security_config", "smb", "SMB configuration"),
                      _cov("security_config", "name_resolution", "Name resolution")),
            findings=(
                _f("config_wdigest", "WDigest caches plaintext passwords", Severity.HIGH,
                   Confidence.HIGH, r"HKLM\...\WDigest\UseLogonCredential = 1",
                   "Credentials of signed-in users are kept in memory in clear text.",
                   "Set UseLogonCredential to 0 and find out who changed it."),
                _f("config_llmnr", "LLMNR multicast name resolution is on", Severity.MEDIUM,
                   Confidence.HIGH, "DNSClient EnableMulticast (not set)",
                   "Lets anyone on the local network answer name lookups.",
                   "Turn off LLMNR by policy."),
                _f("config_smb_signing", "SMB signing is not required", Severity.MEDIUM,
                   Confidence.MEDIUM, "LanmanServer RequireSecuritySignature = 0",
                   "SMB sessions can be relayed or tampered with.",
                   "Require SMB signing on this host."),
            ),
        ),
        ModuleResult(
            module_id="event_log", started_at=T, finished_at=T,
            coverage=(_cov("event_log", "security", "Security log", PART, 2.0,
                           why="Security event log needs administrator rights"),
                      _cov("event_log", "system", "System log")),
        ),
        ModuleResult(
            module_id="vulnerability", started_at=T, finished_at=T,
            coverage=(_cov("vulnerability", "os_support", "OS support state"),
                      _cov("vulnerability", "reboot_pending", "Pending restart")),
            findings=(
                _f("vuln_reboot_pending", "A restart is pending to finish updates",
                   Severity.LOW, Confidence.HIGH, "Component Based Servicing",
                   "Installed updates are not active until the computer restarts.",
                   "Restart at the next maintenance window."),
            ),
        ),
    )  # fmt: skip
    profile = ScanProfile(
        kind=ScanProfileKind.QUICK, role=host.role,
        module_ids=tuple(r.module_id for r in results), max_workers=1, low_impact=True,
    )  # fmt: skip
    s = ScanSession(host=host, profile=profile, albiz_version="0.1.0").authorize("analyst")
    return s.model_copy(update={"results": results, "state": SessionState.COMPLETED})


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=REPO / "docs" / "screenshots")
    ap.add_argument("--lang", choices=("en", "tr"), default="en")
    ap.add_argument("--all-pages", action="store_true", help="also render the other pages")
    args = ap.parse_args()
    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)

    from albiz.ui.i18n import set_language
    from albiz.ui.logo import app_icon
    from albiz.ui.main_window import MainWindow
    from albiz.ui.theme import STYLESHEET, apply_palette
    from albiz.ui.workers import TaskRunner

    set_language(args.lang)
    suffix = "" if args.lang == "en" else f"-{args.lang}"
    app = QApplication([])
    app.setStyle("Fusion")
    apply_palette(app)
    app.setStyleSheet(STYLESHEET)
    app.setWindowIcon(app_icon())

    reg, nat = SCENARIOS["win11_25h2_pro_limited_admin"]
    adapter = WindowsPlatformAdapter(reg, nat)
    with tempfile.TemporaryDirectory() as tmp:
        ctx = build_context(AppPaths(Path(tmp)), Settings(), adapter)
        win = MainWindow(ctx, TaskRunner(1), auto_report=False)
        win.resize(1280, 800)
        session = demo_session(adapter)
        for page in (win.dashboard, win.findings, win.risk):
            page.apply_scan(session)
        win.show()
        for page_id, name in (
            ("dashboard", "dashboard"),
            ("new_scan", "new-scan"),
            ("findings", "findings"),
            ("risk", "risk"),
            *(
                [(p, p) for p in ("progress", "reports", "remediation", "updates", "settings")]
                if args.all_pages
                else []
            ),
        ):
            win.show_page(page_id)
            app.processEvents()
            win.grab().save(str(out / f"{name}{suffix}.png"))
            print(out / f"{name}{suffix}.png")
        win.close()


if __name__ == "__main__":
    main()
