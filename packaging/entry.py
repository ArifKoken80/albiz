"""PyInstaller entry point for ALBIZ.exe (windowed) and albiz-cli.exe (console)."""

from albiz.__main__ import main

raise SystemExit(main())
