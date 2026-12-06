"""Turkish interface: dictionary completeness and the language setting."""

from __future__ import annotations

import ast
import string
from collections.abc import Iterator
from pathlib import Path

import pytest

import albiz.ui
from albiz.application.catalog import MODULES, AdminNeed, Impact
from albiz.application.risk import FAMILY_LABELS
from albiz.application.summary import VERDICT_LABELS
from albiz.domain import enums
from albiz.infra.config import load_settings, set_ui_language
from albiz.infra.errors import ConfigError
from albiz.ui import i18n
from albiz.ui.locale_tr import TR

UI_DIR = Path(albiz.ui.__file__).parent


def _literal_keys() -> Iterator[tuple[str, str]]:
    for path in sorted(UI_DIR.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "t"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                yield path.name, node.args[0].value


def _fields(text: str) -> set[str]:
    return {f for _, f, _, _ in string.Formatter().parse(text) if f}


def test_every_ui_literal_has_a_turkish_entry() -> None:
    keys = list(_literal_keys())
    assert len(keys) > 200
    missing = sorted({f"{name}: {key!r}" for name, key in keys if key not in TR})
    assert not missing, "\n".join(missing)


def test_placeholders_match() -> None:
    wrong = [k for k, v in TR.items() if _fields(k) != _fields(v)]
    assert not wrong


@pytest.mark.parametrize(
    "enum",
    [
        enums.Severity,
        enums.Confidence,
        enums.FindingKind,
        enums.FindingStatus,
        enums.CoverageState,
        enums.ScanProfileKind,
        enums.TargetRole,
        enums.SessionState,
        enums.RemediationState,
        Impact,
        AdminNeed,
    ],
)
def test_enum_values_translated(enum: type) -> None:
    assert [m.value for m in enum if m.value not in TR] == []


def test_dynamic_labels_translated() -> None:
    labels = [s.title for s in MODULES] + [s.admin_reason for s in MODULES]
    labels += list(FAMILY_LABELS.values()) + list(VERDICT_LABELS.values())
    assert [x for x in labels if x not in TR] == []


def test_t_switches_language_and_falls_back() -> None:
    try:
        i18n.set_language("tr")
        assert i18n.t("Settings") == "Ayarlar"
        assert i18n.t("{n} days", n=3) == "3 gün"
        assert i18n.t("not in dictionary") == "not in dictionary"
        i18n.set_language("en")
        assert i18n.t("{n} days", n=3) == "3 days"
        i18n.set_language("xx")
        assert i18n.language() == "en"
    finally:
        i18n.set_language("en")


def test_resolve(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(i18n, "detect_system_language", lambda: "tr")
    assert i18n.resolve("auto") == "tr"
    assert i18n.resolve("en") == "en"


def test_set_ui_language_creates_and_updates(tmp_path: Path) -> None:
    cfg = tmp_path / "config" / "albiz.toml"
    set_ui_language(cfg, "tr")
    assert load_settings(cfg).ui.language == "tr"
    cfg.write_text('log_level = "INFO"\n\n[ui]\nlanguage = "tr"\n\n[scan]\nmax_workers = 2\n')
    set_ui_language(cfg, "en")
    text = cfg.read_text(encoding="utf-8")
    assert 'language = "en"' in text and "max_workers = 2" in text
    assert load_settings(cfg).ui.language == "en"


def test_set_ui_language_rejects_and_restores(tmp_path: Path) -> None:
    cfg = tmp_path / "albiz.toml"
    with pytest.raises(ConfigError):
        set_ui_language(cfg, "de")
    assert not cfg.exists()
    broken = "[scan]\nmax_workers = -5\n"
    cfg.write_text(broken, encoding="utf-8")
    with pytest.raises(ConfigError):
        set_ui_language(cfg, "tr")
    assert cfg.read_text(encoding="utf-8") == broken


def test_elevation_advice_translated() -> None:
    from albiz.application import compatibility
    from albiz.domain.enums import ElevationType, PrivilegeLevel

    class Host:
        privilege = PrivilegeLevel.ADMINISTRATOR
        elevation = ElevationType.LIMITED

    host = Host()
    advice = {compatibility._elevation_advice(host)}  # type: ignore[arg-type]
    for privilege in PrivilegeLevel:
        host.privilege = privilege
        advice.add(compatibility._elevation_advice(host))  # type: ignore[arg-type]
    host.elevation = next(e for e in ElevationType if e is not ElevationType.LIMITED)
    for privilege in PrivilegeLevel:
        host.privilege = privilege
        advice.add(compatibility._elevation_advice(host))  # type: ignore[arg-type]
    assert len(advice) == 3
    assert [a for a in advice if a not in TR] == []
