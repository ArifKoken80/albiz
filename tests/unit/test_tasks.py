from pathlib import Path

import pytest

from albiz.application.self_check import SelfCheckTask
from albiz.application.tasks import CancellationToken, TaskContext
from albiz.domain.enums import CoverageState
from albiz.infra.errors import ScanCancelledError
from albiz.infra.paths import AppPaths


def test_token() -> None:
    t = CancellationToken()
    assert not t.cancelled
    t.raise_if_cancelled()
    t.cancel()
    assert t.cancelled and t.wait(0)
    with pytest.raises(ScanCancelledError):
        t.raise_if_cancelled()


def test_progress_is_clamped() -> None:
    seen: list[float] = []
    ctx = TaskContext(on_progress=lambda f, _m: seen.append(f))
    ctx.progress(-1)
    ctx.progress(2)
    assert seen == [0.0, 1.0]


class TestSelfCheck:
    def test_fresh_root_reports_honestly(self, tmp_path: Path) -> None:
        progress: list[float] = []
        report = SelfCheckTask(AppPaths(tmp_path)).run(
            TaskContext(on_progress=lambda f, _m: progress.append(f))
        )
        states = {c.check_id: c.state for c in report.checks}
        assert states["app_root"] is CoverageState.COMPLETED
        assert states["media_writable"] is CoverageState.COMPLETED
        assert states["config"] is CoverageState.COMPLETED
        assert states["rules"] is CoverageState.COMPLETED  # bundled rules compile
        # no PROGRAM.SHA256SUMS (source checkout): must never be reported as passed
        assert states["integrity"] is CoverageState.UNSUPPORTED
        assert not report.ok
        assert progress[-1] == 1.0 and progress == sorted(progress)

    def test_invalid_config_is_error(self, tmp_path: Path) -> None:
        (tmp_path / "config").mkdir()
        (tmp_path / "config" / "albiz.toml").write_text("[scan]\nbogus = 1\n", encoding="utf-8")
        report = SelfCheckTask(AppPaths(tmp_path)).run(TaskContext())
        cfg = next(c for c in report.checks if c.check_id == "config")
        assert cfg.state is CoverageState.ERROR

    def test_cancellation(self, tmp_path: Path) -> None:
        ctx = TaskContext()
        ctx.cancel.cancel()
        with pytest.raises(ScanCancelledError):
            SelfCheckTask(AppPaths(tmp_path)).run(ctx)
