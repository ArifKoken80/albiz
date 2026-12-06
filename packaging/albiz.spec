# PyInstaller spec: one folder (onedir), two executables sharing one runtime.
# onefile is not used: it unpacks to %TEMP% on every start, leaving traces on the host.
# Build with:  uv run python tools/build_portable.py
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files

datas = collect_data_files("albiz.data", includes=["**/*.json", "**/*.yar", "**/*.txt", "**/*.pub"])

EXCLUDES = [
    "tkinter", "unittest", "pydoc_data", "test", "lib2to3",
    "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtQuickWidgets", "PySide6.QtNetwork",
    "PySide6.QtOpenGL", "PySide6.QtOpenGLWidgets", "PySide6.QtSql", "PySide6.QtTest",
    "PySide6.QtDBus", "PySide6.QtConcurrent", "PySide6.QtXml", "PySide6.QtSvg",
    "PySide6.QtSvgWidgets", "PySide6.QtDesigner", "PySide6.QtHelp", "PySide6.QtUiTools",
    "PySide6.QtMultimedia", "PySide6.QtWebEngineCore",
]

a = Analysis(
    ["entry.py"],
    pathex=["../src"],
    datas=datas,
    hiddenimports=["win32timezone"],
    excludes=EXCLUDES,
    noarchive=False,
)
# Not needed by a Qt Widgets app: software OpenGL fallback (20 MB) and Qt translations.
DROP = ("opengl32sw.dll", "PySide6/translations/", "PySide6" + chr(92) + "translations" + chr(92))
a.binaries = [b for b in a.binaries if not any(d in b[0] for d in DROP)]
a.datas = [d for d in a.datas if not any(x in d[0] for x in DROP)]
pyz = PYZ(a.pure)

common = dict(
    exclude_binaries=True,
    debug=False,
    strip=False,
    upx=False,  # UPX-packed binaries trigger antivirus heuristics
    version="version_info.txt",
    icon=str(Path(SPECPATH) / "albiz.ico"),
    uac_admin=False,  # never force elevation; the user decides
)
gui = EXE(pyz, a.scripts, [], name="ALBIZ", console=False, **common)
cli = EXE(pyz, a.scripts, [], name="albiz-cli", console=True, **common)

coll = COLLECT(gui, cli, a.binaries, a.datas, strip=False, upx=False, name="ALBIZ")
