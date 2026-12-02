"""Validated application settings loaded from config/albiz.toml.

Unknown keys are rejected so a typo cannot silently disable a safety limit.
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
    cpu_limit_percent: int = Field(default=50, ge=5, le=100)
    max_file_size_mb: int = Field(default=200, ge=1, le=4096)
    max_archive_depth: int = Field(default=2, ge=0, le=5)
    max_archive_total_mb: int = Field(default=500, ge=1, le=8192)
    process_timeout_s: int = Field(default=120, ge=5, le=3600)
    defender_scan_timeout_s: int = Field(default=3600, ge=60, le=14400)
    max_files_per_scan: int = Field(default=20000, ge=100, le=1_000_000)
    max_total_scan_mb: int = Field(default=4096, ge=64, le=1_048_576)
    max_dir_depth: int = Field(default=8, ge=1, le=64)
    yara_timeout_s: int = Field(default=30, ge=1, le=600)
    event_log_days: int = Field(default=7, ge=1, le=90)


class ReportSettings(_Section):
    destination: Path | None = None  # None = <app_root>/reports
    mask_usernames: bool = False
    formats: tuple[str, ...] = ("json", "html", "pdf")


class UpdateSettings(_Section):
    enabled: bool = True
    endpoint: str = Field(default="", pattern=r"^(https://.*)?$")  # HTTPS only
    freshness_warning_days: int = Field(default=14, ge=1, le=365)


class RiskWeights(_Section):
    severity_critical: float = 40.0
    severity_high: float = 20.0
    severity_medium: float = 8.0
    severity_low: float = 2.0
    confidence_high: float = 1.0
    confidence_medium: float = 0.6
    confidence_low: float = 0.3


class Settings(_Section):
    log_level: str = Field(default="INFO", pattern=r"^(DEBUG|INFO|WARNING|ERROR)$")
    scan: ScanLimits = ScanLimits()
    reports: ReportSettings = ReportSettings()
    updates: UpdateSettings = UpdateSettings()
    risk: RiskWeights = RiskWeights()


def load_settings(path: Path) -> Settings:
    """Load settings; a missing file yields safe defaults, an invalid one is an error."""
    if not path.exists():
        return Settings()
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        return Settings.model_validate(raw)
    except (tomllib.TOMLDecodeError, ValidationError, UnicodeDecodeError) as exc:
        raise ConfigError(f"invalid configuration in {path.name}: {exc}") from exc
