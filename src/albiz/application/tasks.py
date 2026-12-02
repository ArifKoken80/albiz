"""Qt-independent background task primitives.

A ``Task`` is plain Python: it receives a ``TaskContext`` with a cancellation
token and a progress callback. The UI layer wraps tasks in Qt workers, so the
same task can also run from a CLI or a test without Qt.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from albiz.infra.errors import ScanCancelledError

ProgressCallback = Callable[[float, str], None]
EventCallback = Callable[[object], None]


class CancellationToken:
    """Cooperative cancellation. Tasks must poll ``cancelled`` or call ``raise_if_cancelled``."""

    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def raise_if_cancelled(self) -> None:
        if self._event.is_set():
            raise ScanCancelledError("operation cancelled by operator")

    def wait(self, timeout: float) -> bool:
        """Sleep that wakes up immediately on cancellation. Returns True if cancelled."""
        return self._event.wait(timeout)


@dataclass
class TaskContext:
    cancel: CancellationToken = field(default_factory=CancellationToken)
    on_progress: ProgressCallback = lambda _f, _m: None
    on_event: EventCallback = lambda _e: None

    def progress(self, fraction: float, message: str = "") -> None:
        self.on_progress(min(max(fraction, 0.0), 1.0), message)

    def emit(self, event: object) -> None:
        """Structured events (e.g. module started/finished) for richer UIs."""
        self.on_event(event)


class Task(Protocol):
    title: str

    def run(self, ctx: TaskContext) -> Any: ...
