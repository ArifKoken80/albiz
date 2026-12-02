"""GUI tests (pytest-qt, offscreen)."""

from __future__ import annotations

import threading
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtWidgets import QApplication
from tests.fakes import SCENARIOS

from albiz.application.context import AppContext, build_context
from albiz.application.tasks import TaskContext
from albiz.domain.enums import ScanMode, SessionState, TargetRole
from albiz.infra.config import Settings
from albiz.infra.paths import AppPaths
from albiz.platform.windows.adapter import WindowsPlatformAdapter
from albiz.ui.main_window import PLANNED_PAGES, MainWindow
from albiz.ui.pages.new_scan import NewScanPage
from albiz.ui.workers import TaskRunner


class SlowTask:
    """Loops until cancelled or ``steps`` done; uses token.wait so it reacts instantly."""

    title = "slow"

    def __init__(self, steps: int = 50, delay: float = 0.02) -> None:
        self.steps, self.delay = steps, delay
        self.thread_name = ""

    def run(self, ctx: TaskContext) -> int:
        self.thread_name = threading.current_thread().name
        for i in range(self.steps):
            if ctx.cancel.wait(self.delay):
                ctx.cancel.raise_if_cancelled()
            ctx.progress((i + 1) / self.steps, f"step {i}")
        return self.steps


class FailingTask:
    title = "boom"

    def run(self, ctx: TaskContext) -> Any:
        raise RuntimeError("synthetic failure")


@pytest.fixture
def runner(qtbot: Any) -> TaskRunner:
    r = TaskRunner(max_threads=2)
    yield r
    r.shutdown(3000)


def make_ctx(tmp_path: Path, scenario: str = "win11_25h2_pro_limited_admin") -> AppContext:
    reg, native = SCENARIOS[scenario]
    return build_context(
        AppPaths(tmp_path), Settings(), WindowsPlatformAdapter(reg, native), date(2026, 12, 2)
    )


@pytest.fixture
def window(qtbot: Any, tmp_path: Path, runner: TaskRunner) -> MainWindow:
    w = MainWindow(make_ctx(tmp_path), runner)
    qtbot.addWidget(w)
    return w


class TestWorkers:
    def test_success_progress_and_off_gui_thread(self, qtbot: Any, runner: TaskRunner) -> None:
        task = SlowTask(steps=5, delay=0.001)
        progress: list[float] = []
        w = runner.start(task)
        w.signals.progress.connect(lambda f, _m: progress.append(f))
        with qtbot.waitSignal(w.signals.succeeded, timeout=5000) as blocker:
            pass
        assert blocker.args == [5]
        qtbot.waitUntil(lambda: runner.active_count == 0, timeout=2000)
        assert progress and progress[-1] == 1.0
        assert task.thread_name != threading.main_thread().name

    def test_cancellation(self, qtbot: Any, runner: TaskRunner) -> None:
        w = runner.start(SlowTask(steps=10_000, delay=0.01))
        succeeded: list[object] = []
        w.signals.succeeded.connect(succeeded.append)
        with qtbot.waitSignal(w.signals.cancelled, timeout=5000):
            w.cancel()
        assert not succeeded

    def test_failure_is_reported_not_raised(self, qtbot: Any, runner: TaskRunner) -> None:
        w = runner.start(FailingTask())
        with qtbot.waitSignal(w.signals.failed, timeout=5000) as blocker:
            pass
        assert "synthetic failure" in blocker.args[0]

    def test_gui_stays_responsive(self, qtbot: Any, runner: TaskRunner) -> None:
        """The event loop must keep processing while a long task runs."""
        w = runner.start(SlowTask(steps=10_000, delay=0.01))
        ticks = 0
        for _ in range(20):
            QApplication.processEvents()
            qtbot.wait(10)
            ticks += 1
        assert ticks == 20 and runner.active_count == 1
        with qtbot.waitSignal(w.signals.finished, timeout=5000):
            w.cancel()


class TestMainWindow:
    def test_all_twelve_pages(self, window: MainWindow) -> None:
        assert window.nav.count() == 12
        assert window.stack.count() == 12
        assert len(PLANNED_PAGES) == 8
        assert {"new_scan", "settings", "dashboard", "about"} <= set(window.pages)

    def test_navigation(self, window: MainWindow) -> None:
        window.show_page("reports")
        assert window.stack.currentWidget() is window.pages["reports"]
        with pytest.raises(KeyError):
            window.show_page("nope")

    def test_dashboard_never_shows_secure_without_scan(self, window: MainWindow) -> None:
        dash = window.pages["dashboard"]
        texts = " ".join(c.value.text() for c in dash.cards.values()).lower()  # type: ignore[attr-defined]
        assert "not assessed" in texts and "no scan yet" in texts
        for word in ("clean", "secure", "protected"):
            assert word not in texts

    def test_self_check_flow(self, qtbot: Any, window: MainWindow) -> None:
        dash = window.pages["dashboard"]
        dash.start_self_check()  # type: ignore[attr-defined]
        assert not dash.check_btn.isEnabled()  # type: ignore[attr-defined]
        qtbot.waitUntil(lambda: dash.check_btn.isEnabled(), timeout=5000)  # type: ignore[attr-defined]
        assert dash.table.rowCount() == 6  # type: ignore[attr-defined]
        assert "incomplete" in dash.status.text()  # type: ignore[attr-defined]

    def test_dashboard_shows_real_host_and_lifecycle(self, window: MainWindow) -> None:
        cards = window.pages["dashboard"].cards  # type: ignore[attr-defined]
        assert cards["os"].value.text() == "Windows 11 Pro"
        assert "supported until 2027-10-12" in cards["os"].note.text()
        assert "admin, not elevated" in cards["host"].note.text()


class TestNewScan:
    def _page(self, qtbot: Any, tmp_path: Path, scenario: str) -> NewScanPage:
        page = NewScanPage(make_ctx(tmp_path, scenario))
        qtbot.addWidget(page)
        return page

    def test_authorization_requires_operator_and_confirmation(
        self, qtbot: Any, tmp_path: Path
    ) -> None:
        page = self._page(qtbot, tmp_path, "win11_25h2_pro_limited_admin")
        assert not page.authorize_btn.isEnabled()
        page.operator.setText("analyst")
        assert not page.authorize_btn.isEnabled()
        page.confirm.setChecked(True)
        assert page.authorize_btn.isEnabled()
        with qtbot.waitSignal(page.session_authorized, timeout=1000) as blocker:
            page.authorize_btn.click()
        session = blocker.args[0]
        assert session.state is SessionState.AUTHORIZED
        assert session.authorized_by == "analyst"
        assert session.profile.mode is ScanMode.READ_ONLY
        assert "no checks were run" in page.result.text()
        assert not page.confirm.isChecked()  # fresh confirmation for the next scan

    def test_server_profile_is_low_impact(self, qtbot: Any, tmp_path: Path) -> None:
        page = self._page(qtbot, tmp_path, "server_2022_dc")
        profile = page.build_profile()
        assert profile.role is TargetRole.SERVER
        assert profile.low_impact and profile.max_workers == 1
        assert "server_profile" in profile.module_ids

    def test_remediation_mode_unavailable(self, qtbot: Any, tmp_path: Path) -> None:
        page = self._page(qtbot, tmp_path, "win11_25h2_pro_limited_admin")
        assert page.read_only.isChecked() and not page.assisted.isEnabled()
        assert "Remediation: disabled" in page.summary.text()

    def test_full_profile_and_summary_honesty(self, qtbot: Any, tmp_path: Path) -> None:
        page = self._page(qtbot, tmp_path, "win11_25h2_pro_limited_admin")
        page.profile_box.setCurrentIndex(1)  # Full
        assert len(page.selected_modules()) == 11
        assert "not implemented yet" in page.summary.text()
        assert "will be limited" in page.summary.text()

    def test_custom_profile_toggle(self, qtbot: Any, tmp_path: Path) -> None:
        from PySide6.QtCore import Qt

        page = self._page(qtbot, tmp_path, "win11_25h2_pro_limited_admin")
        page.profile_box.setCurrentIndex(2)  # Custom
        before = len(page.selected_modules())
        item = page.table.item(0, 0)
        item.setCheckState(Qt.CheckState.Unchecked)
        assert len(page.selected_modules()) == before - 1
