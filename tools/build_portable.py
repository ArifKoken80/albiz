"""Build the portable ALBIZ folder and ZIP.

    uv run python tools/build_portable.py [--skip-smoke]

Output:
    dist/ALBIZ/                         ALBIZ.exe, albiz-cli.exe, _internal/, docs,
                                        config/albiz.toml.example, PROGRAM.SHA256SUMS
    dist/ALBIZ-<version>-win64.zip      the same folder, ready to copy to a USB stick
    dist/ALBIZ-<version>-win64.zip.sha256

The smoke test runs the built CLI with ALBIZ_ROOT unset (so it uses the build
folder), checks --version, --verify-install and --self-check, then removes the
runtime folders it created so the ZIP contains only program files.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from albiz import __version__  # noqa: E402
from albiz.infra.integrity import RUNTIME, verify_install, write_manifest  # noqa: E402
from albiz.infra.paths import RUNTIME_DIRS  # noqa: E402

PKG = REPO / "packaging"
DIST = REPO / "dist"
OUT = DIST / "ALBIZ"

EXAMPLE_CONFIG = """# ALBIZ configuration. Copy to albiz.toml in this folder to use it.
# Every value is optional; unknown keys are rejected.

log_level = "INFO"

[ui]
# "auto" follows the Windows display language; "en" or "tr" forces one.
language = "auto"

[scan]
# max_files_per_scan = 200000
# event_log_days = 7

[reports]
# destination = "D:\\\\ALBIZ-reports"   # default: <ALBIZ>/reports

[updates]
enabled = true
# HTTPS only. Packages are accepted only with a valid signature by a key built into ALBIZ.
endpoint = ""
"""

README = f"""ALBIZ {__version__} - portable Windows endpoint security assessment

Start:   ALBIZ.exe              (graphical interface)
         albiz-cli.exe --help   (command line)

Run from this folder (USB stick or local disk). Nothing is installed. ALBIZ writes
only inside this folder: reports/, logs/, cache/, rules/, baselines/, remediation/.

Check the program files before use:
         albiz-cli.exe --verify-install

ALBIZ never declares a system clean. Read docs/ for what is checked and how.
Use it only on computers you are authorized to assess.
"""


def _version_info() -> None:
    nums = [int(x) for x in __version__.split(".")[:3] if x.isdigit()]
    nums = [*nums, 0, 0, 0, 0][:4]
    t = tuple(nums)
    (PKG / "version_info.txt").write_text(
        f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={t}, prodvers={t}, mask=0x3f, flags=0x0, OS=0x40004,
                    fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('ProductName', 'ALBIZ'),
      StringStruct('FileDescription', 'ALBIZ endpoint security assessment'),
      StringStruct('ProductVersion', '{__version__}'),
      StringStruct('FileVersion', '{__version__}'),
      StringStruct('LegalCopyright', 'See LICENSE'),
    ])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
""",
        encoding="utf-8",
    )


def _icon() -> None:
    """Render the exe icon from the mark geometry (no binary asset in the repo)."""
    import os

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtGui import QGuiApplication

    from albiz.ui.logo import ico_bytes

    _app = QGuiApplication.instance() or QGuiApplication([])
    (PKG / "albiz.ico").write_bytes(ico_bytes())


def build() -> None:
    _version_info()
    _icon()
    if OUT.exists():
        shutil.rmtree(OUT)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--clean",
            "--distpath",
            str(DIST),
            "--workpath",
            str(REPO / "build"),
            str(PKG / "albiz.spec"),
        ],
        cwd=PKG,
        check=True,
    )
    shutil.copy(REPO / "LICENSE", OUT / "LICENSE.txt")
    (OUT / "README.txt").write_text(README, encoding="utf-8")
    shutil.copytree(REPO / "docs", OUT / "docs", ignore=shutil.ignore_patterns("screenshots"))
    (OUT / "config").mkdir()
    (OUT / "config" / "albiz.toml.example").write_text(EXAMPLE_CONFIG, encoding="utf-8")


def _clean_runtime() -> None:
    for d in set(RUNTIME_DIRS) | RUNTIME:
        if d == "config":
            continue
        shutil.rmtree(OUT / d, ignore_errors=True)


def smoke() -> None:
    cli = OUT / "albiz-cli.exe"
    env = {k: v for k, v in __import__("os").environ.items() if k != "ALBIZ_ROOT"}

    def run(*args: str, ok: tuple[int, ...] = (0,)) -> str:
        r = subprocess.run(
            [str(cli), *args], capture_output=True, text=True, env=env, timeout=300, check=False
        )
        print(f"$ albiz-cli {' '.join(args)} -> {r.returncode}")
        if r.returncode not in ok:
            print(r.stdout, r.stderr)
            raise SystemExit(f"smoke test failed: {args}")
        return r.stdout

    if __version__ not in run("--version"):
        raise SystemExit("--version does not report the build version")
    print(run("--verify-install").strip().splitlines()[-1])
    # self-check returns 1 when anything is not fully completed; print it either way
    out = run("--self-check", ok=(0, 1))
    print(out)
    if "integrity" not in out.lower() and "program integrity" not in out.lower():
        raise SystemExit("self-check did not report program integrity")
    for line in out.splitlines():
        if "Program integrity" in line and not line.startswith("completed"):
            raise SystemExit("program integrity check did not pass")
        if "Detection rules" in line and not line.startswith("completed"):
            raise SystemExit("detection rules did not load in the build")
    _clean_runtime()


def package() -> Path:
    z = DIST / f"ALBIZ-{__version__}-win64.zip"
    z.unlink(missing_ok=True)
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for p in sorted(OUT.rglob("*")):
            if p.is_file():
                zf.write(p, Path("ALBIZ") / p.relative_to(OUT))
    digest = hashlib.sha256(z.read_bytes()).hexdigest()
    (z.parent / (z.name + ".sha256")).write_text(f"{digest}  {z.name}\n", encoding="utf-8")
    return z


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-smoke", action="store_true")
    a = ap.parse_args()
    build()
    n = write_manifest(OUT)
    print(f"PROGRAM.SHA256SUMS: {n} files")
    if not a.skip_smoke:
        smoke()
    bad = {k: v for k, v in verify_install(OUT).items() if v != "ok"}
    if bad:
        raise SystemExit(f"build folder changed during smoke test: {bad}")
    z = package()
    size = sum(p.stat().st_size for p in OUT.rglob("*") if p.is_file())
    print(f"{OUT}: {size / 1e6:.1f} MB unpacked\n{z}: {z.stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
