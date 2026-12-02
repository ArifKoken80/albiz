"""Entry point. Phase 1: bootstrap only (paths, config, logging)."""

from __future__ import annotations

import sys

from albiz import PRODUCT_NAME, TAGLINE, __version__
from albiz.infra.config import load_settings
from albiz.infra.errors import ConfigError
from albiz.infra.logging_setup import configure_logging
from albiz.infra.paths import AppPaths, detect_app_root


def main() -> int:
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
    if not writable:
        log.warning("application media is read-only; logs and reports need another destination")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
