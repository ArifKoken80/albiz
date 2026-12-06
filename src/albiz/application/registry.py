"""Maps module ids to factories for the current platform."""

from __future__ import annotations

import sys

from albiz.application.orchestrator import ModuleFactory
from albiz.infra.config import Settings
from albiz.infra.paths import detect_app_root
from albiz.modules.filewalk import WalkLimits
from albiz.modules.malware import MalwareAnalysisModule
from albiz.updates.store import current_rule_set


def default_module_registry(settings: Settings | None = None) -> dict[str, ModuleFactory]:
    settings = settings or Settings()
    registry: dict[str, ModuleFactory] = {}
    scan = settings.scan
    limits = WalkLimits(
        max_depth=scan.max_dir_depth,
        max_files=scan.max_files_per_scan,
        max_file_bytes=scan.max_file_size_mb * 1024 * 1024,
        max_total_bytes=scan.max_total_scan_mb * 1024 * 1024,
    )
    verifier = None
    if sys.platform == "win32":
        from albiz.platform.windows.signatures import WindowsSignatureVerifier

        verifier = WindowsSignatureVerifier()
    registry["malware"] = lambda: MalwareAnalysisModule(
        current_rule_set,
        verifier,
        limits=limits,
        exclude_root=detect_app_root(),
        yara_timeout_s=scan.yara_timeout_s,
    )
    if sys.platform == "win32":
        from albiz.modules.defender import DefenderHealthModule
        from albiz.modules.inventory import InventoryModule
        from albiz.platform.windows.defender import WindowsDefenderProvider
        from albiz.platform.windows.inventory import WindowsInventoryProvider

        timeout = settings.scan.defender_scan_timeout_s
        from albiz.modules.account_audit import AccountAuditModule
        from albiz.modules.event_log import EventLogModule
        from albiz.modules.network_audit import NetworkAuditModule
        from albiz.modules.process_audit import ProcessAuditModule
        from albiz.modules.security_config import SecurityConfigModule
        from albiz.modules.startup_audit import StartupAuditModule
        from albiz.platform.windows import endpoint as ep

        days = scan.event_log_days
        registry["process_audit"] = lambda: ProcessAuditModule(
            ep.WindowsProcessProvider(), verifier
        )
        registry["startup_audit"] = lambda: StartupAuditModule(ep.WindowsStartupProvider())
        registry["network_audit"] = lambda: NetworkAuditModule(ep.WindowsNetworkProvider())
        registry["account_audit"] = lambda: AccountAuditModule(ep.WindowsAccountProvider())
        registry["security_config"] = lambda: SecurityConfigModule(ep.WindowsConfigProvider())
        registry["event_log"] = lambda: EventLogModule(ep.WindowsEventLogProvider(), days=days)
        import os
        from datetime import date
        from pathlib import Path

        from albiz.modules.file_integrity import FileIntegrityModule
        from albiz.modules.server_profile import ServerProfileModule
        from albiz.modules.vulnerability import VulnerabilityModule
        from albiz.platform.lifecycle import evaluate, load_bundled_table

        table = load_bundled_table()
        sysroot = Path(os.environ.get("SYSTEMROOT", r"C:\Windows"))
        baselines = detect_app_root() / "baselines"
        registry["vulnerability"] = lambda: VulnerabilityModule(
            ep.WindowsVulnerabilityProvider(), lambda c: evaluate(c.host, table, date.today())
        )
        registry["file_integrity"] = lambda: FileIntegrityModule(sysroot, verifier, baselines)
        registry["server_profile"] = lambda: ServerProfileModule(ep.WindowsServerProvider())
        registry["inventory"] = lambda: InventoryModule(WindowsInventoryProvider())
        registry["defender_health"] = lambda: DefenderHealthModule(
            WindowsDefenderProvider(), scan_timeout_s=timeout
        )
    return registry
