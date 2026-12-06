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


# --- texts written by the assessment modules ---------------------------------

FINDING_FIELDS = {
    "title",
    "description",
    "explanation",
    "recommended_action",
    "action",
    "expected",
    "observed",
    "why",
}
SRC_DIR = UI_DIR.parent


def _template(node: ast.expr) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        out, i = "", 0
        for part in node.values:
            if isinstance(part, ast.Constant):
                out += str(part.value)
            else:
                out += "{" + str(i) + "}"
                i += 1
        return out
    return None


def _module_texts() -> Iterator[tuple[str, str]]:
    for path in sorted(SRC_DIR.rglob("*.py")):
        if "ui" in path.relative_to(SRC_DIR).parts or path.name == "__main__.py":
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name) and node.func.id == "Rule":
                # Defender rules: title, why, action are positional (0, 6, 7)
                for arg in node.args[0:1] + node.args[6:8]:
                    text = _template(arg)
                    if text:
                        yield path.name, text
            for kw in node.keywords:
                if kw.arg not in FINDING_FIELDS:
                    continue
                text = _template(kw.value)
                if text and " " in text and any(c.isalpha() for c in text):
                    yield path.name, text


def _coverage_texts() -> Iterator[tuple[str, str]]:
    """Check titles (step tables) and coverage reasons (chk.set / counted)."""
    positional = {"check": 1, "set": 1, "counted": 2}
    for path in sorted((SRC_DIR / "modules").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Tuple)
                and len(node.elts) == 3
                and isinstance(node.elts[0], ast.Constant)
                and isinstance(node.elts[0].value, str)
                and node.elts[0].value.isidentifier()
                and isinstance(node.elts[1], ast.Constant)
                and isinstance(node.elts[1].value, str)
                and isinstance(node.elts[2], ast.Name | ast.Attribute)
            ):
                yield path.name, node.elts[1].value
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                index = positional.get(node.func.attr)
                if index is None:
                    continue
                values = list(node.args[index : index + 1])
                values += [k.value for k in node.keywords if k.arg == "reason_if_partial"]
                for value in values:
                    text = _template(value)
                    if text and any(c.isalpha() for c in text):
                        yield path.name, text


def test_every_check_title_and_coverage_reason_translated() -> None:
    from albiz.ui.locale_tr import TR
    from albiz.ui.locale_tr_findings import TR_FINDINGS

    texts = list(_coverage_texts())
    assert len(texts) > 80
    missing = sorted({f"{n}: {x!r}" for n, x in texts if x not in TR_FINDINGS and x not in TR})
    assert not missing, "\n".join(missing)


def test_every_module_text_has_a_turkish_entry() -> None:
    from albiz.ui.locale_tr_findings import TR_FINDINGS

    texts = list(_module_texts())
    assert len(texts) > 200
    missing = sorted({f"{name}: {text!r}" for name, text in texts if text not in TR_FINDINGS})
    assert not missing, "\n".join(missing)


def test_finding_placeholders_match() -> None:
    from albiz.ui.locale_tr_findings import TR_FINDINGS

    assert [k for k, v in TR_FINDINGS.items() if _fields(k) != _fields(v)] == []


def test_tf_fills_slots_and_falls_back() -> None:
    try:
        i18n.set_language("tr")
        assert i18n.tf("Guest account is enabled") == "Konuk hesabı etkin"
        assert i18n.tf(r"PID 42 runs from C:\Temp\a b.exe.") == (
            r"PID 42, C:\Temp\a b.exe konumundan çalışıyor."
        )
        # values move to where Turkish word order needs them
        assert i18n.tf("Event 4732 at 09:00: bob added by alice.") == (
            "Olay 4732, 09:00: bob, alice tarafından eklendi."
        )
        # several sentences: known ones are translated, unknown ones kept
        mixed = "Windows 11 is supported until 2027-10-12. Some vendor remark."
        assert i18n.tf(mixed) == (
            "Windows 11, 2027-10-12 tarihine kadar destekleniyor. Some vendor remark."
        )
        assert i18n.tf("text no template knows") == "text no template knows"
        assert i18n.tf("") == ""
        i18n.set_language("en")
        assert i18n.tf("Guest account is enabled") == "Guest account is enabled"
    finally:
        i18n.set_language("en")


def test_tf_nested_lists_and_titles_with_separators() -> None:
    try:
        i18n.set_language("tr")
        text = (
            "Coverage 90%. Largest gaps: event_log: Security log (logons, accounts, log "
            "clearing) (partial); defender: Exclusions (partial)."
        )
        assert i18n.tf(text) == (
            "Kapsam %90. En büyük boşluklar: event_log: Güvenlik günlüğü (oturumlar, hesaplar, "
            "günlük temizleme) (kısmi); defender: Dışlamalar (kısmi)."
        )
        assert (
            i18n.tf("3 finding(s); strongest: Guest account is enabled (high, medium confidence).")
            == "3 bulgu; en güçlüsü: Konuk hesabı etkin (yüksek, orta güven)."
        )
    finally:
        i18n.set_language("en")


def test_verdict_wording_is_honest() -> None:
    from datetime import UTC, datetime

    from albiz.application.coverage import CoverageReport
    from albiz.domain.enums import Confidence, FindingKind, Severity
    from albiz.domain.models import Finding
    from albiz.ui.results import verdict_for

    def finding(kind: FindingKind, sev: Severity) -> Finding:
        return Finding(
            title="x", description="", category="c", kind=kind, severity=sev,
            confidence=Confidence.HIGH, detection_source="m", affected_resource="",
            evidence_ids=("e",), explanation="", recommended_action="",
            first_seen=datetime(2026, 1, 1, tzinfo=UTC), last_seen=datetime(2026, 1, 1, tzinfo=UTC),
        )  # fmt: skip

    full = CoverageReport.__new__(CoverageReport)
    object.__setattr__(full, "gaps", ())
    assert verdict_for([], None).headline == "No scan yet"
    clean = verdict_for([], full)
    assert clean.headline == "No problem found in the checked areas"
    assert "not a guarantee" in clean.detail
    threat = verdict_for([finding(FindingKind.DETECTION, Severity.HIGH)], full)
    assert threat.headline == "1 threat(s) found"
    weak = verdict_for([finding(FindingKind.MISCONFIGURATION, Severity.HIGH)], full)
    assert weak.headline == "1 important security problem(s) found"
