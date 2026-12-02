import logging
import sys
from pathlib import Path

import pytest

from albiz.infra.config import Settings, load_settings
from albiz.infra.errors import (
    ComponentUnavailableError,
    ConfigError,
    ProcessExecutionError,
    ProcessTimeoutError,
    UnsafePathError,
)
from albiz.infra.logging_setup import configure_logging, redact
from albiz.infra.paths import AppPaths, safe_join
from albiz.infra.process import SafeProcessRunner


class TestSafeJoin:
    def test_normal(self, tmp_path: Path) -> None:
        assert (
            safe_join(tmp_path, "reports", "a.json") == (tmp_path / "reports" / "a.json").resolve()
        )

    @pytest.mark.parametrize("bad", ["..", "../x", "a/../../x", "C:\\Windows", "/etc", ""])
    def test_traversal_rejected(self, tmp_path: Path, bad: str) -> None:
        with pytest.raises(UnsafePathError):
            safe_join(tmp_path, bad)


class TestAppPaths:
    def test_writable_and_dirs(self, tmp_path: Path) -> None:
        p = AppPaths(tmp_path)
        assert p.is_writable()
        p.ensure_runtime_dirs()
        assert p.reports.is_dir() and p.logs.is_dir()
        assert not list(tmp_path.glob(".albiz_probe_*"))  # probe cleaned up

    def test_unknown_attr(self, tmp_path: Path) -> None:
        with pytest.raises(AttributeError):
            AppPaths(tmp_path).secrets  # noqa: B018


class TestConfig:
    def test_missing_file_gives_defaults(self, tmp_path: Path) -> None:
        assert load_settings(tmp_path / "none.toml") == Settings()

    def test_valid_override(self, tmp_path: Path) -> None:
        f = tmp_path / "albiz.toml"
        f.write_text("[scan]\nmax_workers = 4\n", encoding="utf-8")
        assert load_settings(f).scan.max_workers == 4

    @pytest.mark.parametrize(
        "content",
        [
            "[scan]\nmax_workers = 999\n",  # out of range
            "[scan]\nmax_wrokers = 2\n",  # typo must not be ignored
            '[updates]\nendpoint = "http://insecure"\n',  # HTTPS only
            "not = [valid toml",
        ],
    )
    def test_invalid_rejected(self, tmp_path: Path, content: str) -> None:
        f = tmp_path / "albiz.toml"
        f.write_text(content, encoding="utf-8")
        with pytest.raises(ConfigError):
            load_settings(f)


class TestLogging:
    @pytest.mark.parametrize(
        ("raw", "leak"),
        [
            ("login password=hunter2 ok", "hunter2"),
            ("api_key: ABC123", "ABC123"),
            ("Authorization: Bearer eyJabc", "eyJabc"),
        ],
    )
    def test_redact(self, raw: str, leak: str) -> None:
        out = redact(raw)
        assert leak not in out and "[REDACTED]" in out

    def test_file_log_is_redacted(self, tmp_path: Path) -> None:
        log = configure_logging(tmp_path, "INFO")
        log.info("connecting token=%s", "s3cr3t")
        for h in log.handlers:
            h.flush()
        text = (tmp_path / "albiz.log").read_text(encoding="utf-8")
        assert "s3cr3t" not in text and "[REDACTED]" in text
        for h in list(log.handlers):
            h.close()
            log.removeHandler(h)
        logging.getLogger("albiz").handlers.clear()


class TestSafeProcessRunner:
    def _runner(self) -> SafeProcessRunner:
        return SafeProcessRunner({"python": Path(sys.executable), "missing": Path("C:/nope/x.exe")})

    def test_runs_allowlisted(self) -> None:
        r = self._runner().run("python", ["-c", "print('ok')"], timeout=30)
        assert r.returncode == 0 and r.stdout.strip() == "ok"

    def test_shell_metacharacters_are_literal(self) -> None:
        r = self._runner().run("python", ["-c", "import sys; print(sys.argv[1])", "a & echo pwned"])
        assert r.stdout.strip() == "a & echo pwned"

    def test_not_allowlisted(self) -> None:
        with pytest.raises(ProcessExecutionError, match="allow-list"):
            self._runner().run("cmd", ["/c", "dir"])

    def test_missing_component(self) -> None:
        with pytest.raises(ComponentUnavailableError):
            self._runner().run("missing", [])

    def test_string_args_rejected(self) -> None:
        with pytest.raises(TypeError):
            self._runner().run("python", "-c print(1)")

    def test_timeout(self) -> None:
        with pytest.raises(ProcessTimeoutError):
            self._runner().run("python", ["-c", "import time; time.sleep(10)"], timeout=1)

    def test_check_nonzero(self) -> None:
        with pytest.raises(ProcessExecutionError) as ei:
            self._runner().run("python", ["-c", "raise SystemExit(3)"], check=True)
        assert ei.value.returncode == 3
