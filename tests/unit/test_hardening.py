"""Phase 14 security review: regressions for the issues found and fixed."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tests.unit.test_remediation import FakeOps, approve, only
from tests.unit.test_updates import pkg

from albiz.remediation.catalog import K_WDIGEST
from albiz.remediation.engine import RemediationEngine, RemediationError
from albiz.updates.package import PackageError, verify_package
from albiz.updates.store import RuleStore

K_DEFENDER = r"SYSTEM\CurrentControlSet\Services\WinDefend"


def _applied_wdigest(tmp_path: Path) -> tuple[RemediationEngine, FakeOps, Path]:
    ops = FakeOps()
    engine = RemediationEngine(ops, tmp_path, elevated=True)
    plan = only(engine, "config_wdigest")
    engine.execute(plan, approve(plan))
    return engine, ops, tmp_path / "backups" / f"{plan.action.action_id}.json"


def _edit(backup: Path, fn: Any) -> None:
    data = json.loads(backup.read_text(encoding="utf-8"))
    fn(data)
    backup.write_text(json.dumps(data), encoding="utf-8")


class TestTamperedBackup:
    """Rollback runs elevated from a backup on writable media; it must not trust it."""

    def test_untouched_backup_still_rolls_back(self, tmp_path: Path) -> None:
        engine, ops, backup = _applied_wdigest(tmp_path)
        engine.rollback(backup.stem, "analyst")
        assert ops.reg[(K_WDIGEST, "UseLogonCredential")] == 1

    @pytest.mark.parametrize(
        "mutate",
        [
            # redirect the write to another key (e.g. disable Defender: Start=4)
            lambda d: d["changes"][0].update(key=K_DEFENDER, name="Start", before=4, after=None),
            lambda d: d["changes"].append(
                {"kind": "dword", "key": K_DEFENDER, "name": "Start", "before": 4, "after": 2}
            ),
            lambda d: d["changes"][0].update(name="Other"),
            lambda d: d["changes"][0].update(after=5),
            lambda d: d["changes"][0].update(before="1"),
            lambda d: d["changes"][0].update(before=2**40),
            lambda d: d["changes"].append(
                {
                    "kind": "service",
                    "key": "WinDefend",
                    "name": "state",
                    "before": "stopped",
                    "after": "running",
                }
            ),
            lambda d: d["changes"][0].update(extra=1),
            lambda d: d.update(category="nonexistent"),
            lambda d: d.update(changes=[]),
            lambda d: d.update(changes="x"),
        ],
    )
    def test_refused_and_nothing_written(self, tmp_path: Path, mutate: Any) -> None:
        engine, ops, backup = _applied_wdigest(tmp_path)
        _edit(backup, mutate)
        ops.reg[(K_DEFENDER, "Start")] = 2
        before_calls = list(ops.calls)
        with pytest.raises(RemediationError):
            engine.rollback(backup.stem, "analyst")
        assert ops.calls == before_calls
        assert ops.reg[(K_DEFENDER, "Start")] == 2
        assert ops.reg[(K_WDIGEST, "UseLogonCredential")] == 0

    def test_garbage_backup_is_a_clean_error(self, tmp_path: Path) -> None:
        engine, _, backup = _applied_wdigest(tmp_path)
        backup.write_text("[1, 2", encoding="utf-8")
        with pytest.raises(RemediationError, match="cannot be read"):
            engine.rollback(backup.stem, "analyst")
        backup.write_text("[]", encoding="utf-8")
        with pytest.raises(RemediationError, match="malformed"):
            engine.rollback(backup.stem, "analyst")


class TestCorruptRuleState:
    @pytest.fixture
    def key(self) -> Ed25519PrivateKey:
        return Ed25519PrivateKey.generate()

    @pytest.fixture
    def store(self, key: Ed25519PrivateKey, tmp_path: Path) -> RuleStore:
        from albiz.updates.package import key_id

        s = RuleStore(tmp_path, {key_id(key.public_key()): key.public_key()})
        s.install(pkg(key, 3), "test")
        return s

    @pytest.mark.parametrize(
        "state",
        [
            {"highest_version": 3, "active": 5},
            {"highest_version": "3", "active": "albiz-rules-3.zip"},
            {"highest_version": True, "active": "albiz-rules-3.zip"},
            [1, 2],
        ],
    )
    def test_load_falls_back_without_crashing(self, store: RuleStore, state: Any) -> None:
        store.state_path.write_text(json.dumps(state), encoding="utf-8")
        active = store.load()
        assert active.package is None  # bundled rules only

    def test_corrupt_counter_blocks_install(self, store: RuleStore, key: Ed25519PrivateKey) -> None:
        store.state_path.write_text('{"highest_version": "x"}', encoding="utf-8")
        with pytest.raises(PackageError, match="corrupt"):
            store.install(pkg(key, 2), "test")


def test_non_utf8_payload_rejected() -> None:
    from albiz.updates.package import key_id

    k = Ed25519PrivateKey.generate()
    data = pkg(k, 1, files={"bad.yar": b"rule x { condition: true } // \xff\xfe\n"})
    with pytest.raises(PackageError, match="UTF-8"):
        verify_package(data, {key_id(k.public_key()): k.public_key()})


@pytest.mark.parametrize(
    "toml",
    [
        "[risk]\nseverity_critical = -1000\n",  # scoring weights are fixed, not configurable
        "[reports]\nmask_usernames = true\n",  # was accepted but never applied
        "[scan]\ncpu_limit_percent = 10\n",
    ],
)
def test_settings_without_effect_are_rejected(tmp_path: Path, toml: str) -> None:
    from albiz.infra.config import load_settings
    from albiz.infra.errors import ConfigError

    f = tmp_path / "albiz.toml"
    f.write_text(toml, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_settings(f)


def test_report_sums_reject_drive_relative_names(tmp_path: Path) -> None:
    from albiz.reporting.writer import SUMS, verify_bundle

    (tmp_path / "report.json").write_text("{}", encoding="utf-8")
    (tmp_path / SUMS).write_text(f"{'0' * 64}  C:outside.txt\n", encoding="utf-8")
    assert verify_bundle(tmp_path)["C:outside.txt"] == "invalid name"
