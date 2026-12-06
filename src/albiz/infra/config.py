"""Validated application settings loaded from config/albiz.toml.

Unknown keys are rejected so a typo cannot silently disable a safety limit.
Only settings that the code actually uses are defined: a value that is shown
but has no effect (e.g. a privacy option) would mislead the operator.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from albiz.infra.errors import ConfigError


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ScanLimits(_Section):
    max_workers: int = Field(default=2, ge=1, le=16)
    max_file_size_mb: int = Field(default=200, ge=1, le=4096)
    defender_scan_timeout_s: int = Field(default=3600, ge=60, le=14400)
    max_files_per_scan: int = Field(default=20000, ge=100, le=1_000_000)
    max_total_scan_mb: int = Field(default=4096, ge=64, le=1_048_576)
    max_dir_depth: int = Field(default=8, ge=1, le=64)
    yara_timeout_s: int = Field(default=30, ge=1, le=600)
    event_log_days: int = Field(default=7, ge=1, le=90)


class ReportSettings(_Section):
    destination: Path | None = None  # None = <app_root>/reports


class UpdateSettings(_Section):
    enabled: bool = True
    endpoint: str = Field(default="", pattern=r"^(https://.*)?$")  # HTTPS only
    freshness_warning_days: int = Field(default=14, ge=1, le=365)


class UiSettings(_Section):
    # "auto" follows the Windows display language (Turkish -> tr, otherwise en)
    language: str = Field(default="auto", pattern=r"^(auto|en|tr)$")


class Settings(_Section):
    log_level: str = Field(default="INFO", pattern=r"^(DEBUG|INFO|WARNING|ERROR)$")
    scan: ScanLimits = ScanLimits()
    reports: ReportSettings = ReportSettings()
    updates: UpdateSettings = UpdateSettings()
    ui: UiSettings = UiSettings()


def load_settings(path: Path) -> Settings:
    """Load settings; a missing file yields safe defaults, an invalid one is an error."""
    if not path.exists():
        return Settings()
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        return Settings.model_validate(raw)
    except (tomllib.TOMLDecodeError, ValidationError, UnicodeDecodeError) as exc:
        raise ConfigError(f"invalid configuration in {path.name}: {exc}") from exc


def set_ui_language(path: Path, code: str) -> None:
    """Set ``[ui] language`` in albiz.toml, changing nothing else in the file.

    The result is validated like any configuration; if it would not load, the
    original file is restored and ConfigError is raised.
    """
    import re

    if code not in ("auto", "en", "tr"):
        raise ConfigError(f"unsupported language {code!r}")
    line = f'language = "{code}"'
    original = path.read_text(encoding="utf-8") if path.exists() else None
    text = original or ""
    header = re.search(r"(?m)^\[ui\][ \t]*$", text)
    if header is None:
        text = text.rstrip("\n") + ("\n\n" if text.strip() else "") + f"[ui]\n{line}\n"
    else:
        start = header.end()
        nxt = re.search(r"(?m)^\[", text[start:])
        end = start + nxt.start() if nxt else len(text)
        section = text[start:end]
        if re.search(r"(?m)^[ \t]*language[ \t]*=", section):
            section = re.sub(r"(?m)^[ \t]*language[ \t]*=.*$", line, section, count=1)
        else:
            section = "\n" + line + section
        text = text[:start] + section + text[end:]
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".toml.tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)
    try:
        load_settings(path)
    except ConfigError:
        if original is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(original, encoding="utf-8")
        raise
