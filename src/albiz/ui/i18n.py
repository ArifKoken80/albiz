"""User-interface language (English, Turkish).

The English text is the key: ``t("Run self-check")`` returns the Turkish
translation when Turkish is active and the English text otherwise, so a missing
translation never breaks the interface. ``tests/unit/test_i18n.py`` checks that
every literal passed to ``t`` in the UI has a Turkish entry.

Placeholders use ``str.format`` names: ``t("{n} finding(s)", n=3)``.

``tf`` translates text produced by the assessment modules (finding titles,
descriptions, explanations, actions) for display. Modules keep writing English;
``tf`` matches the text against English templates in ``locale_tr_findings``
whose ``{0}`` slots carry values such as paths or names, and returns the text
unchanged when no template matches. Reports are not translated.
"""

from __future__ import annotations

import ctypes
import logging
import re
import sys
from functools import cache

log = logging.getLogger("albiz.ui.i18n")

LANGUAGES = {"en": "English", "tr": "Türkçe"}
_lang = "en"


def detect_system_language() -> str:
    """'tr' when the Windows display language is Turkish, else 'en'."""
    if sys.platform != "win32":
        return "en"
    try:
        lang_id = ctypes.windll.kernel32.GetUserDefaultUILanguage()
    except (AttributeError, OSError):
        return "en"
    return "tr" if (lang_id & 0x3FF) == 0x1F else "en"  # LANG_TURKISH primary id


def resolve(setting: str) -> str:
    return detect_system_language() if setting == "auto" else setting


def set_language(code: str) -> None:
    global _lang
    _lang = code if code in LANGUAGES else "en"


def language() -> str:
    return _lang


def t(text: str, **values: object) -> str:
    out = text
    if _lang == "tr":
        from albiz.ui.locale_tr import TR

        out = TR.get(text, text)
    if values:
        try:
            return out.format(**values)
        except (KeyError, IndexError, ValueError):
            log.warning("bad placeholders in translation of %r", text)
            return text.format(**values)
    return out


@cache
def _finding_patterns() -> tuple[tuple[tuple[re.Pattern[str], ...], str], ...]:
    """(lazy, greedy) regexes per template, most specific template first."""
    from albiz.ui.locale_tr_findings import TR_FINDINGS

    # A slot never spans a sentence boundary, so multi-sentence text falls
    # through to per-sentence translation instead of swallowing the rest.
    body = r"(?:(?![.!?] [A-Z]).)"
    out: list[tuple[int, tuple[re.Pattern[str], ...], str]] = []
    for key, value in TR_FINDINGS.items():
        parts = re.split(r"\{(\d+)\}", key)
        if len(parts) == 1:
            continue
        variants = tuple(
            re.compile(
                "".join(
                    re.escape(p) if i % 2 == 0 else f"(?P<g{p}>{body}{quant})"
                    for i, p in enumerate(parts)
                ),
                re.DOTALL,
            )
            for quant in ("+?", "+")
        )
        out.append((len("".join(parts[::2])), variants, value))
    out.sort(key=lambda item: -item[0])
    return tuple((variants, value) for _, variants, value in out)


def _slot(value: str) -> str:
    """A value inside a sentence: a nested finding title, a state word or a list."""
    from albiz.ui.locale_tr import TR
    from albiz.ui.locale_tr_findings import TR_FINDINGS

    if value in TR_FINDINGS:
        return TR_FINDINGS[value]
    if value in TR:
        return TR[value]
    # A list is split before matching, so one item's template cannot swallow the rest.
    for sep in ("; ", ", "):
        parts = value.split(sep)
        if len(parts) > 1:
            done = [_slot(p) for p in parts]
            if done != parts:
                return sep.join(done)
    whole = _translate_whole(value)
    return value if whole is None else whole


def _fill(template: str, slots: dict[str, str]) -> str:
    return re.sub(r"\{(\d+)\}", lambda g: _slot(slots[f"g{g.group(1)}"]), template)


def _translate_whole(text: str) -> str | None:
    from albiz.ui.locale_tr_findings import TR_FINDINGS

    if text in TR_FINDINGS:
        return TR_FINDINGS[text]
    for variants, value in _finding_patterns():
        matches = [m.groupdict() for rx in variants if (m := rx.fullmatch(text))]
        if matches:
            # Where values contain the template's own separators, keep the split
            # that lets more of them be translated.
            best = max(matches, key=lambda slots: sum(_slot(v) != v for v in slots.values()))
            return _fill(value, best)
    return None


def tf(text: str) -> str:
    """Display text written by an assessment module in the active language."""
    if _lang != "tr" or not text:
        return text
    whole = _translate_whole(text)
    if whole is not None:
        return whole
    # Text built from several sentences (for example a lifecycle note with an
    # extra remark): translate each known sentence, keep the others.
    pieces = re.split(r"(?<=[.!?]) (?=[A-Z])", text)
    if len(pieces) == 1:
        return text
    return " ".join(_translate_whole(p) or p for p in pieces)
