"""Application context assembled once at startup and shared with the UI."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from pathlib import Path

from albiz.application.compatibility import CompatibilityReport, assess
from albiz.domain.models import HostInfo
from albiz.domain.ports import PlatformAdapter
from albiz.infra.config import Settings
from albiz.infra.paths import AppPaths
from albiz.platform.lifecycle import LifecycleTable, load_bundled_table


@dataclass(frozen=True)
class AppContext:
    paths: AppPaths
    settings: Settings
    host: HostInfo
    compatibility: CompatibilityReport
    lifecycle_table: LifecycleTable

    @property
    def config_file(self) -> Path:
        return self.paths.config / "albiz.toml"

    @property
    def report_dir(self) -> Path:
        return self.settings.reports.destination or self.paths.reports


def build_context(
    paths: AppPaths,
    settings: Settings,
    adapter: PlatformAdapter | None = None,
    today: date | None = None,
) -> AppContext:
    if adapter is None:
        from albiz.platform import get_platform_adapter

        adapter = get_platform_adapter()
    host = adapter.host_info()
    table = load_bundled_table()
    report = assess(host, table, today or date.today())
    return AppContext(paths, settings, host, report, table)
