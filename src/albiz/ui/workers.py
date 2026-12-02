"""Bridge between Qt-free tasks and the GUI thread.

``TaskWorker`` runs a ``Task`` on a ``QThreadPool`` thread. All communication
back to the GUI happens through Qt signals, which are delivered on the GUI
thread via queued connections, so widgets are never touched from a worker.
"""

from __future__ import annotations

import logging
from typing import Any

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal

from albiz.application.tasks import CancellationToken, Task, TaskContext
from albiz.infra.errors import ScanCancelledError

log = logging.getLogger("albiz.ui.workers")


class WorkerSignals(QObject):
    progress = Signal(float, str)
    task_event = Signal(object)  # not 'event': that would shadow QObject.event()
    succeeded = Signal(object)
    failed = Signal(str)
    cancelled = Signal()
    finished = Signal()  # always emitted last


class TaskWorker(QRunnable):
    def __init__(self, task: Task) -> None:
        super().__init__()
        self.setAutoDelete(False)  # we keep a reference until finished
        self.task = task
        self.signals = WorkerSignals()
        self.token = CancellationToken()

    def cancel(self) -> None:
        self.token.cancel()

    def run(self) -> None:
        ctx = TaskContext(
            cancel=self.token,
            on_progress=self.signals.progress.emit,
            on_event=self.signals.task_event.emit,
        )
        try:
            result: Any = self.task.run(ctx)
        except ScanCancelledError:
            self.signals.cancelled.emit()
        except Exception as exc:  # report, never crash the GUI
            log.exception("task %r failed", self.task.title)
            self.signals.failed.emit(f"{type(exc).__name__}: {exc}")
        else:
            # A task that returns normally owns its result, even if it was
            # cancelled: e.g. a cancelled scan returns its partial results,
            # which must reach the UI rather than be discarded.
            self.signals.succeeded.emit(result)
        finally:
            self.signals.finished.emit()


class TaskRunner(QObject):
    """Owns the thread pool and keeps workers alive while they run."""

    def __init__(self, max_threads: int = 2, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.pool = QThreadPool(self)
        self.pool.setMaxThreadCount(max_threads)
        self._active: set[TaskWorker] = set()

    def start(self, task: Task) -> TaskWorker:
        worker = TaskWorker(task)
        self._active.add(worker)
        worker.signals.finished.connect(lambda: self._active.discard(worker))
        self.pool.start(worker)
        return worker

    @property
    def active_count(self) -> int:
        return len(self._active)

    def cancel_all(self) -> None:
        for w in list(self._active):
            w.cancel()

    def shutdown(self, timeout_ms: int = 5000) -> bool:
        self.cancel_all()
        return self.pool.waitForDone(timeout_ms)
