"""Entry point.

albiz                 launch the desktop application
albiz --self-check    run the startup self-check headless and print results
"""

from __future__ import annotations

import argparse
import sys

from albiz import PRODUCT_NAME, TAGLINE, __version__
from albiz.application.context import AppContext
from albiz.application.self_check import SelfCheckTask
from albiz.application.tasks import TaskContext
from albiz.infra.config import load_settings
from albiz.infra.errors import ConfigError
from albiz.infra.logging_setup import configure_logging
from albiz.infra.paths import AppPaths, detect_app_root


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="albiz", description=f"{PRODUCT_NAME} — {TAGLINE}")
    parser.add_argument("--self-check", action="store_true", help="run self-check without GUI")
    parser.add_argument(
        "--host-info", action="store_true", help="print host compatibility assessment and exit"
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


if __name__ == "__main__":
    raise SystemExit(main())
