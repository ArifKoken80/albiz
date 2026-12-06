# Portable packaging (Phase 13)

## Build

```
uv sync
uv run python tools/build_portable.py
```

Output:

```
dist/ALBIZ/                          the portable folder
    ALBIZ.exe                        graphical interface (no console window)
    albiz-cli.exe                    command line (same program, console subsystem)
    _internal/                       Python 3.12 runtime, Qt, YARA-X, cryptography
    PROGRAM.SHA256SUMS               hash of every program file
    README.txt, LICENSE.txt, docs/, config/albiz.toml.example
dist/ALBIZ-<version>-win64.zip       the same folder, ready to copy to a USB stick
dist/ALBIZ-<version>-win64.zip.sha256
```

CI builds the package on every push to `main` and keeps the ZIP as a build
artifact for 14 days.

## Design decisions

- **One folder, not one file.** A PyInstaller one-file exe unpacks itself into
  `%TEMP%` on every start. That leaves files on the host and is slower. In onedir
  mode, ALBIZ writes only inside its own folder. Checked on Windows 11 25H2: after
  starting the GUI, no new entries appeared in `%LOCALAPPDATA%`, `%APPDATA%` or
  `%TEMP%`.
- **No UPX.** Compressed executables trigger antivirus heuristics.
- **No forced elevation** (`uac_admin=False`). The operator chooses
  "Run as administrator" when they need full coverage.
- **Two executables.** A windowed exe cannot print to a console. `albiz-cli.exe`
  is the same program built as a console app, for scripting and remote shells.
- **Trimmed Qt.** QML, Quick, WebEngine, multimedia, the software OpenGL fallback
  and the translations are excluded (≈128 MB unpacked, ≈55 MB zipped).

## Program integrity

`PROGRAM.SHA256SUMS` lists every program file. It is checked by
`albiz-cli.exe --verify-install` and by the self-check ("Program integrity").
Modified, missing, unlisted (planted) files and path tricks are reported. Runtime
folders (`reports/`, `logs/`, `rules/`, ...) are excluded.

This catches corrupted copies and naive tampering, such as a swapped DLL. It is
**not a signature**: someone who can rewrite the stick can rewrite the list.

## Not done (needs the maintainer)

- **Authenticode signing** of `ALBIZ.exe` / `albiz-cli.exe` requires a code-signing
  certificate. Unsigned executables may show SmartScreen warnings, and some
  application-control policies block them.
- **Reproducible builds** are not guaranteed. PyInstaller embeds timestamps.
- Only x64 is built. Windows on ARM runs it through emulation (untested).
