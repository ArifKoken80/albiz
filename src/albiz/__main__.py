"""Entry point.

albiz                 launch the desktop application
albiz --self-check    run the startup self-check headless and print results
"""

from __future__ import annotations

import argparse
import sys

from albiz import PRODUCT_NAME, TAGLINE, __version__
from albiz.application.self_check import SelfCheckTask
from albiz.application.tasks import TaskContext
from albiz.infra.config import load_settings
from albiz.infra.errors import ConfigError
from albiz.infra.logging_setup import configure_logging
from albiz.infra.paths import AppPaths, detect_app_root


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="albiz", description=f"{PRODUCT_NAME} — {TAGLINE}")
    parser.add_argument("--self-check", action="store_true", help="run self-check without GUI")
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

    from albiz.ui.app import run_gui  # import Qt only when the GUI is requested

    return run_gui(paths, settings)


if __name__ == "__main__":
    raise SystemExit(main())
