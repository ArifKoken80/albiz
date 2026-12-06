"""Entry point.

albiz                 launch the desktop application
albiz --self-check    run the startup self-check headless and print results
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from albiz import PRODUCT_NAME, TAGLINE, __version__
from albiz.application.context import AppContext
from albiz.application.self_check import SelfCheckTask
from albiz.application.tasks import TaskContext
from albiz.infra.config import load_settings
from albiz.infra.errors import ConfigError
from albiz.infra.logging_setup import configure_logging
from albiz.infra.paths import AppPaths, detect_app_root


def _fix_streams() -> None:
    """Windowed builds have no console (stdout is None); legacy code pages cannot print
    every character. Neither may crash ALBIZ."""
    import os

    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if stream is None:
            setattr(sys, name, Path(os.devnull).open("w", encoding="utf-8"))  # noqa: SIM115
        elif hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")


def main(argv: list[str] | None = None) -> int:
    _fix_streams()
    parser = argparse.ArgumentParser(prog="albiz", description=f"{PRODUCT_NAME} — {TAGLINE}")
    parser.add_argument("--self-check", action="store_true", help="run self-check without GUI")
    parser.add_argument(
        "--host-info", action="store_true", help="print host compatibility assessment and exit"
    )
    parser.add_argument(
        "--scan",
        choices=["quick", "full"],
        help="run a read-only scan without GUI (requires --operator and --i-am-authorized)",
    )
    parser.add_argument("--operator", default="", help="operator name recorded with the scan")
    parser.add_argument(
        "--defender-quick-scan",
        action="store_true",
        help="also run a Microsoft Defender quick scan (minutes, uses CPU)",
    )
    parser.add_argument(
        "--scan-path",
        action="append",
        default=[],
        metavar="DIR",
        help="extra folder for malware analysis (repeatable)",
    )
    parser.add_argument(
        "--i-am-authorized",
        action="store_true",
        help="confirm you are authorized to assess this computer",
    )
    parser.add_argument(
        "--no-report", action="store_true", help="do not save a report after --scan"
    )
    parser.add_argument(
        "--verify-report", metavar="DIR", help="check a report folder against its SHA256SUMS"
    )
    parser.add_argument(
        "--compare",
        nargs=2,
        metavar=("DIR_A", "DIR_B"),
        help="compare two report folders: new, resolved, not re-checked and open findings",
    )
    parser.add_argument(
        "--verify-audit", action="store_true", help="check the remediation audit log hash chain"
    )
    parser.add_argument(
        "--rollback",
        metavar="ACTION_ID",
        help="restore the backup of an applied fix (requires --operator, administrator)",
    )
    parser.add_argument(
        "--import-rules", metavar="ZIP", help="verify and install a signed rule package"
    )
    parser.add_argument(
        "--check-updates", action="store_true", help="download and verify the latest package"
    )
    parser.add_argument(
        "--rules-status", action="store_true", help="show the active rule set and exit"
    )
    parser.add_argument(
        "--verify-install", action="store_true", help="check program files against the build"
    )
    parser.add_argument("--version", action="version", version=f"{PRODUCT_NAME} {__version__}")
    args = parser.parse_args(argv)

    paths = AppPaths(detect_app_root())
    writable = paths.is_writable()
    try:
        settings = load_settings(paths.config / "albiz.toml")
    except ConfigError as exc:
        print(f"{PRODUCT_NAME}: {exc}", file=sys.stderr)
        return 2
    if writable:
        paths.ensure_runtime_dirs()
    log = configure_logging(paths.logs if writable else None, settings.log_level)
    log.info("%s %s - %s", PRODUCT_NAME, __version__, TAGLINE)
    log.info("app root: %s (writable=%s)", paths.root, writable)

    if args.verify_install:
        return _verify_install(paths.root)
    if args.self_check:
        report = SelfCheckTask(paths).run(TaskContext())
        for c in report.checks:
            print(f"{c.state.value:<18} {c.title:<20} {c.detail}")
        return 0 if report.ok else 1

    from albiz.application.context import build_context

    ctx = build_context(paths, settings)
    log.info(
        "host: %s %s build %s, role=%s, privilege=%s, support=%s",
        ctx.host.os_name,
        ctx.host.display_version,
        ctx.host.os_build,
        ctx.host.role.value,
        ctx.host.elevation.value,
        ctx.compatibility.lifecycle.status.value,
    )
    if args.host_info:
        _print_host_info(ctx)
        return 0
    if args.verify_report:
        return _verify(Path(args.verify_report))
    if args.compare:
        return _compare(Path(args.compare[0]), Path(args.compare[1]))
    if args.import_rules or args.check_updates or args.rules_status:
        return _rules(ctx, args.import_rules, args.check_updates)
    if args.verify_audit:
        from albiz.remediation.audit import AuditLog

        ok, _, msg = AuditLog(paths.remediation / "audit.jsonl").verify()
        print(("Audit log OK: " if ok else "Audit log FAILED: ") + msg)
        return 0 if ok else 1
    if args.rollback:
        return _rollback(ctx, args.rollback, args.operator)
    if args.scan:
        return _cli_scan(
            ctx,
            args.scan,
            args.operator,
            args.i_am_authorized,
            args.defender_quick_scan,
            tuple(args.scan_path),
            not args.no_report,
        )

    from albiz.ui.app import run_gui  # import Qt only when the GUI is requested

    return run_gui(ctx)


def _print_host_info(ctx: AppContext) -> None:
    h, c = ctx.host, ctx.compatibility
    print(f"OS:            {h.os_name} {h.display_version} (build {h.os_build}, {h.edition})")
    print(
        f"Role:          {h.role.value}{' (domain controller)' if h.is_domain_controller else ''}"
    )
    print(f"Architecture:  {h.architecture}")
    print(f"Privilege:     {h.privilege.value} (token elevation: {h.elevation.value})")
    print(f"MS lifecycle:  {c.lifecycle.status.value} - {c.lifecycle.explanation}")
    print(f"ALBIZ support: {c.albiz_support.value}")
    for note in c.albiz_notes:
        print(f"  - {note}")
    print(f"Elevation:     {c.elevation_advice}")
    print("Modules limited by current privileges:")
    for m in c.limited_modules:
        print(f"  - {m.spec.title}: {m.reason}")


def _cli_scan(
    ctx: AppContext,
    kind: str,
    operator: str,
    authorized: bool,
    defender_scan: bool = False,
    scan_paths: tuple[str, ...] = (),
    save_report: bool = True,
) -> int:
    from albiz.application.catalog import profile_modules
    from albiz.application.orchestrator import ScanOrchestrator
    from albiz.application.registry import default_module_registry
    from albiz.domain.enums import ScanProfileKind, TargetRole
    from albiz.domain.models import ScanProfile, ScanSession

    if not authorized or not operator.strip():
        print("Refusing to scan: pass --operator NAME and --i-am-authorized.", file=sys.stderr)
        return 2
    role = ctx.host.role
    server = role is TargetRole.SERVER
    profile = ScanProfile(
        kind=ScanProfileKind(kind),
        role=role,
        module_ids=profile_modules(ScanProfileKind(kind), role),
        max_workers=1 if server else ctx.settings.scan.max_workers,
        low_impact=server,
        defender_quick_scan=defender_scan,
        scan_paths=scan_paths,
    )
    session = ScanSession(host=ctx.host, profile=profile, albiz_version=__version__)
    session = session.authorize(operator)
    done = ScanOrchestrator(session, default_module_registry(ctx.settings)).run(TaskContext())
    print(f"Session {done.session_id[:8]}: {done.state.value}")
    from albiz.application.risk import assess_risk

    risk = assess_risk(done)
    print(
        f"Verdict: {risk.verdict.value} | risk {risk.score:.0f}/100 | "
        f"coverage {risk.coverage_percent:.0f}% | confidence {risk.confidence.value}"
    )
    print(risk.explanation)
    if save_report:
        from albiz.reporting.history import ScanHistory
        from albiz.reporting.writer import write_bundle

        try:
            bundle = write_bundle(done, ctx.report_dir)
            ScanHistory(ctx.report_dir).record(bundle.data, bundle.folder)
            print(f"Report: {bundle.folder}")
            for note in bundle.notes:
                print(f"  note: {note}")
        except OSError as exc:
            print(f"Report not saved (media not writable?): {exc}", file=sys.stderr)
    for r in done.results:
        print(f"[{r.module_id}] findings={len(r.findings)} evidence={len(r.evidence)}")
        for c in r.coverage:
            extra = f" - {c.reason}" if c.reason else ""
            print(f"    {c.state.value:<18} {c.title}{extra}")
        for f in r.findings:
            print(f"    FINDING {f.severity.value}/{f.confidence.value}: {f.title}")
    return 0


def _verify(folder: Path) -> int:
    from albiz.reporting.writer import verify_bundle

    try:
        result = verify_bundle(folder)
    except FileNotFoundError as exc:
        print(exc, file=sys.stderr)
        return 2
    for name, status in sorted(result.items()):
        print(f"{status:10} {name}")
    bad = [n for n, st in result.items() if st != "ok"]
    print("Integrity OK" if not bad else f"Integrity FAILED: {len(bad)} problem(s)")
    return 0 if not bad else 1


def _compare(a: Path, b: Path) -> int:
    from albiz.reporting.compare import compare, load_report, render_text

    try:
        print(render_text(compare(load_report(a), load_report(b))))
    except (OSError, ValueError, KeyError) as exc:
        print(f"Cannot compare: {exc}", file=sys.stderr)
        return 2
    return 0


def _rollback(ctx: AppContext, action_id: str, operator: str) -> int:
    from albiz.remediation.engine import RemediationEngine, RemediationError, is_elevated
    from albiz.remediation.ops import WindowsSystemOps

    if not operator.strip():
        print("--rollback requires --operator NAME", file=sys.stderr)
        return 2
    engine = RemediationEngine(WindowsSystemOps(), ctx.paths.remediation, is_elevated(ctx.host))
    try:
        for line in engine.rollback(action_id, operator.strip()):
            print(f"restored  {line}")
    except RemediationError as exc:
        print(f"Rollback failed: {exc}", file=sys.stderr)
        return 1
    return 0


def _rules(ctx: AppContext, zip_path: str | None, online: bool) -> int:
    from albiz.updates.online import fetch_latest
    from albiz.updates.package import PackageError
    from albiz.updates.store import RuleStore

    store = RuleStore(ctx.paths.rules)
    try:
        if zip_path:
            pkg = store.install(Path(zip_path).read_bytes(), f"file:{Path(zip_path).name}")
            print(f"Installed {pkg.label}")
        elif online:
            up = ctx.settings.updates
            if not (up.enabled and up.endpoint):
                print("No update endpoint configured (updates.endpoint).", file=sys.stderr)
                return 2
            pkg = store.install(fetch_latest(up.endpoint), "online")
            print(f"Installed {pkg.label}")
    except (OSError, PackageError) as exc:
        print(f"Rejected: {exc}", file=sys.stderr)
        return 1
    active = store.load()
    print(f"Active rules: {active.label}")
    if active.problem:
        print(f"Installed package not used: {active.problem}")
    return 0


def _verify_install(root: Path) -> int:
    from albiz.infra.integrity import verify_install

    try:
        result = verify_install(root)
    except FileNotFoundError as exc:
        print(exc, file=sys.stderr)
        return 2
    bad = {n: s for n, s in result.items() if s != "ok"}
    for name, status in sorted(bad.items()):
        print(f"{status:10} {name}")
    print(
        f"Program integrity OK: {len(result)} files"
        if not bad
        else f"Program integrity FAILED: {len(bad)} of {len(result)} files"
    )
    return 0 if not bad else 1


if __name__ == "__main__":
    raise SystemExit(main())
