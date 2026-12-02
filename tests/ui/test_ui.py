"""GUI tests (pytest-qt, offscreen)."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtWidgets import QApplication

from albiz.application.tasks import TaskContext
from albiz.infra.paths import AppPaths
from albiz.ui.main_window import PLANNED_PAGES, MainWindow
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


@pytest.fixture
def window(qtbot: Any, tmp_path: Path, runner: TaskRunner) -> MainWindow:
    w = MainWindow(AppPaths(tmp_path), runner)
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
        assert len(PLANNED_PAGES) == 10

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
