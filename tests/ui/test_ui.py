"""GUI tests (pytest-qt, offscreen)."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtWidgets import QApplication
from tests.fakes import SCENARIOS, FakeInventory

from albiz.application.context import AppContext, build_context
from albiz.application.tasks import TaskContext
from albiz.domain.enums import ScanMode, SessionState, TargetRole
from albiz.infra.config import Settings
from albiz.infra.paths import AppPaths
from albiz.modules.inventory import InventoryModule, Partial, ServiceInfo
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


def fake_registry(provider: FakeInventory | None = None) -> dict[str, Any]:
    p = provider or FakeInventory(av_products=0)
    return {"inventory": lambda: InventoryModule(p)}


@pytest.fixture
def window(qtbot: Any, tmp_path: Path, runner: TaskRunner) -> MainWindow:
    w = MainWindow(make_ctx(tmp_path), runner, fake_registry())
    qtbot.addWidget(w)
    return w


def authorize(w: MainWindow) -> None:
    w.new_scan.operator.setText("analyst")
    w.new_scan.confirm.setChecked(True)
    w.new_scan.authorize_btn.click()


class TestScanFlow:
    def test_authorize_runs_scan_and_updates_dashboard(
        self, qtbot: Any, window: MainWindow
    ) -> None:
        with qtbot.waitSignal(window.progress.scan_finished, timeout=10_000) as blocker:
            authorize(window)
            assert window.stack.currentWidget() is window.progress
        assert blocker.args[0].state is SessionState.COMPLETED
        qtbot.waitUntil(lambda: not window.progress.running, timeout=3000)
        assert window.progress.findings.rowCount() == 1  # synthetic "no antivirus"
        assert window.progress.checks.rowCount() == 6 + 4  # inventory + 4 unsupported
        cards = window.dashboard.cards
        assert cards["assessment"].value.text() == "Scan incomplete"
        assert cards["high"].value.text() == "1"
        # 6 of 10 checks done, but only inventory (weight 1 of 10) completed
        assert cards["coverage"].value.text() == "10% weighted"
        assert "6 / 10 checks completed" in cards["coverage"].note.text()
        assert "not treated as passed" in window.progress.status.text()
        # results come first, in plain language
        assert window.stack.currentWidget() is window.dashboard
        dash = window.dashboard
        assert dash.banner.headline.text() == "1 important security problem(s) found"
        assert "could not be completed" in dash.banner.detail.text()
        assert dash.tiles["problems"].value.text() == "1"
        assert dash.tiles["threats"].value.text() == "0"
        assert dash.issues.count() == 1
        assert dash.gaps.isVisibleTo(dash)

    def test_cancel_scan(self, qtbot: Any, tmp_path: Path, runner: TaskRunner) -> None:
        class SlowInventory(FakeInventory):
            def services(self, cancel: Callable[[], None]) -> Partial[ServiceInfo]:
                for _ in range(500):
                    cancel()
                    time.sleep(0.01)
                return super().services(cancel)

        w = MainWindow(make_ctx(tmp_path), runner, fake_registry(SlowInventory()))
        qtbot.addWidget(w)
        authorize(w)
        qtbot.waitUntil(lambda: w.progress.cancel_btn.isEnabled(), timeout=2000)
        with qtbot.waitSignal(w.progress.scan_finished, timeout=10_000) as blocker:
            w.progress.cancel()
        assert blocker.args[0].state is SessionState.CANCELLED
        assert "Scan incomplete" in w.progress.status.text()

    def test_second_scan_refused_while_running(
        self, qtbot: Any, tmp_path: Path, runner: TaskRunner
    ) -> None:
        class SlowInventory(FakeInventory):
            def services(self, cancel: Callable[[], None]) -> Partial[ServiceInfo]:
                for _ in range(300):
                    cancel()
                    time.sleep(0.01)
                return super().services(cancel)

        w = MainWindow(make_ctx(tmp_path), runner, fake_registry(SlowInventory()))
        qtbot.addWidget(w)
        authorize(w)
        authorize(w)
        assert "already running" in w.new_scan.result.text()
        with qtbot.waitSignal(w.progress.scan_finished, timeout=10_000):
            w.progress.cancel()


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
    def test_all_pages(self, window: MainWindow) -> None:
        assert window.nav.count() == 10
        assert window.stack.count() == 10
        assert len(PLANNED_PAGES) == 0
        assert {
            "new_scan",
            "settings",
            "dashboard",
            "about",
            "findings",
            "risk",
            "reports",
            "remediation",
        } <= set(window.pages)

    def test_navigation(self, window: MainWindow) -> None:
        window.show_page("reports")
        assert window.stack.currentWidget() is window.pages["reports"]
        with pytest.raises(KeyError):
            window.show_page("nope")

    def test_dashboard_never_shows_secure_without_scan(self, window: MainWindow) -> None:
        assert window.dashboard.banner.headline.text() == "No scan yet"
        assert window.dashboard.tiles["threats"].value.text() == "—"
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
        assert "The scan is starting" in page.result.text()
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
        assert "Remediation: never during a scan" in page.summary.text()

    def test_full_profile_and_summary_honesty(self, qtbot: Any, tmp_path: Path) -> None:
        page = self._page(qtbot, tmp_path, "win11_25h2_pro_limited_admin")
        page.profile_box.setCurrentIndex(1)  # Full
        assert len(page.selected_modules()) == 11
        # every workstation module is implemented now: no "not implemented" note
        assert "not implemented yet" not in page.summary.text()
        assert "will be limited" in page.summary.text()

    def test_custom_profile_toggle(self, qtbot: Any, tmp_path: Path) -> None:
        from PySide6.QtCore import Qt

        page = self._page(qtbot, tmp_path, "win11_25h2_pro_limited_admin")
        page.profile_box.setCurrentIndex(2)  # Custom
        before = len(page.selected_modules())
        item = page.table.item(0, 0)
        item.setCheckState(Qt.CheckState.Unchecked)
        assert len(page.selected_modules()) == before - 1


class TestDefenderOption:
    def test_checkbox_follows_module_selection(self, qtbot: Any, tmp_path: Path) -> None:
        from PySide6.QtCore import Qt

        page = NewScanPage(make_ctx(tmp_path))
        qtbot.addWidget(page)
        assert page.defender_scan.isEnabled() and not page.defender_scan.isChecked()
        page.defender_scan.setChecked(True)
        assert "Defender quick scan: requested" in page.summary.text()
        assert "impact: high" in page.summary.text()
        assert page.build_profile().defender_quick_scan
        page.profile_box.setCurrentIndex(2)  # Custom
        row = next(
            r for r in range(page.table.rowCount())
            if page.table.item(r, 0).data(Qt.ItemDataRole.UserRole) == "defender_health"
        )  # fmt: skip
        page.table.item(row, 0).setCheckState(Qt.CheckState.Unchecked)
        assert not page.defender_scan.isEnabled() and not page.defender_scan.isChecked()
        assert not page.build_profile().defender_quick_scan


def test_last_saved_scan_is_shown_after_restart(
    qtbot: Any, tmp_path: Path, runner: TaskRunner
) -> None:
    from tests.unit.test_reporting import sample

    from albiz.reporting.writer import write_bundle

    ctx = make_ctx(tmp_path)
    write_bundle(sample().model_copy(update={"host": ctx.host}), ctx.report_dir, pdf=False)
    w = MainWindow(ctx, runner, fake_registry())
    qtbot.addWidget(w)
    assert w.dashboard.banner.headline.text() != "No scan yet"
    assert "Saved result from" in w.dashboard.host_line.text()

    # a report from another computer is not presented as this one's
    other = make_ctx(tmp_path / "other")
    foreign = sample()
    foreign = foreign.model_copy(
        update={"host": foreign.host.model_copy(update={"hostname": "OTHER-PC"})}
    )
    write_bundle(foreign, other.report_dir, pdf=False)
    w2 = MainWindow(other, runner, fake_registry())
    qtbot.addWidget(w2)
    assert w2.dashboard.banner.headline.text() == "No scan yet"
