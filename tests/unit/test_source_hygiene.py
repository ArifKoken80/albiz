"""Repository hygiene: catch encoding corruption before it reaches the UI."""

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FILES = [
    p for d in ("src", "tests", "docs") for p in (ROOT / d).rglob("*") if p.suffix in {".py", ".md"}
]
# UTF-8 text that was mis-read as cp1252 and re-encoded. Defined as bytes so no
# formatter can turn them into literal characters that would match this file.
MOJIBAKE = tuple(
    b.decode("utf-8")
    for b in (
        b"\xc3\xa2\xe2\x82\xac",  # em dash / ellipsis prefix
        b"\xc3\x82\xc2\xb7",  # middle dot
        b"\xc3\x83\xc2\xa7",  # Turkish c-cedilla
        b"\xc3\x84\xc2\xb1",  # Turkish dotless i
    )
)


@pytest.mark.parametrize("path", FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_utf8_without_bom_or_mojibake(path: Path) -> None:
    raw = path.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf"), "UTF-8 BOM found"
    text = raw.decode("utf-8")
    for seq in MOJIBAKE:
        assert seq not in text, f"double-encoded text {seq!r} found"
