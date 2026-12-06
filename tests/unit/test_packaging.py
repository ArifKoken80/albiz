"""Portable packaging (Phase 13): program integrity manifest and frozen-mode helpers."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from albiz.application.self_check import SelfCheckTask
from albiz.application.tasks import TaskContext
from albiz.domain.enums import CoverageState
from albiz.infra.integrity import PROGRAM_SUMS, program_files, verify_install, write_manifest
from albiz.infra.paths import AppPaths


def fake_build(root: Path) -> Path:
    (root / "_internal" / "lib").mkdir(parents=True)
    (root / "ALBIZ.exe").write_bytes(b"MZ-gui")
    (root / "albiz-cli.exe").write_bytes(b"MZ-cli")
    (root / "_internal" / "lib" / "core.dll").write_bytes(b"dll")
    for d in ("reports", "logs", "config"):
        (root / d).mkdir()
        (root / d / "x.txt").write_text("runtime", encoding="utf-8")
    return root


class TestIntegrity:
    def test_runtime_folders_excluded(self, tmp_path: Path) -> None:
        files = program_files(fake_build(tmp_path))
        assert sorted(files) == ["ALBIZ.exe", "_internal/lib/core.dll", "albiz-cli.exe"]

    def test_roundtrip_and_tamper(self, tmp_path: Path) -> None:
        root = fake_build(tmp_path)
        assert write_manifest(root) == 3
        assert set(verify_install(root).values()) == {"ok"}
        (root / "logs" / "new.log").write_text("ok", encoding="utf-8")  # runtime: ignored
        assert set(verify_install(root).values()) == {"ok"}
        (root / "_internal" / "lib" / "core.dll").write_bytes(b"evil")
        (root / "albiz-cli.exe").unlink()
        (root / "_internal" / "planted.dll").write_bytes(b"x")
        r = verify_install(root)
        assert r["_internal/lib/core.dll"] == "modified"
        assert r["albiz-cli.exe"] == "missing"
        assert r["_internal/planted.dll"] == "unlisted"

    def test_traversal_names(self, tmp_path: Path) -> None:
        root = fake_build(tmp_path)
        write_manifest(root)
        with (root / PROGRAM_SUMS).open("a", encoding="utf-8") as fh:
            fh.write(f"{'0' * 64}  ../outside.dll\n{'0' * 64}  C:/Windows/x.dll\n")
        r = verify_install(root)
        assert r["../outside.dll"] == "invalid name" and r["C:/Windows/x.dll"] == "invalid name"

    def test_missing_manifest(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            verify_install(tmp_path)

    def test_self_check_uses_manifest(self, tmp_path: Path) -> None:
        root = fake_build(tmp_path)
        write_manifest(root)

        def state() -> CoverageState:
            report = SelfCheckTask(AppPaths(root)).run(TaskContext())
            return next(c.state for c in report.checks if c.check_id == "integrity")

        assert state() is CoverageState.COMPLETED
        (root / "ALBIZ.exe").write_bytes(b"MZ-patched")
        assert state() is CoverageState.ERROR


class TestFrozenHelpers:
    def test_streams_none_do_not_crash(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from albiz.__main__ import _fix_streams

        monkeypatch.setattr(sys, "stdout", None)
        monkeypatch.setattr(sys, "stderr", None)
        _fix_streams()
        print("windowed builds have no console")  # must not raise
        assert sys.stdout is not None

    def test_frozen_root_is_exe_folder(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from albiz.infra.paths import detect_app_root

        monkeypatch.delenv("ALBIZ_ROOT", raising=False)
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(sys, "executable", str(tmp_path / "ALBIZ.exe"))
        assert detect_app_root() == tmp_path.resolve()

    def test_spec_never_uses_onefile_or_upx(self) -> None:
        spec = (Path(__file__).parents[2] / "packaging" / "albiz.spec").read_text(encoding="utf-8")
        assert "COLLECT(" in spec  # onedir
        assert "upx=True" not in spec and "uac_admin=True" not in spec
