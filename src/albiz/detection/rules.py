"""Trusted rule and indicator loading.

Until signed rule packages exist (Phase 12), ALBIZ loads **only the rules
bundled inside the application build**. Rules placed on the USB stick in
``rules/`` are ignored on purpose: an unverified rule file could be used to
hide detections or flood the report, and the product principles forbid
accepting unsigned or unverified rule packages.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from importlib import resources

BUNDLED_PACKAGE = "albiz.data.rules"


@dataclass(frozen=True)
class RuleSource:
    namespace: str
    filename: str
    text: str
    sha256: str


@dataclass(frozen=True)
class RuleSet:
    """A loaded, trusted set of YARA sources plus SHA-256 indicators."""

    origin: str  # "bundled" (later: "signed-package <version>")
    sources: tuple[RuleSource, ...]
    sha256_iocs: dict[str, str]  # sha256 -> indicator name
    digest: str  # SHA-256 over all source digests, identifies this exact rule set

    @property
    def rule_files(self) -> int:
        return len(self.sources)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_ioc_list(text: str) -> dict[str, str]:
    """Lines: ``<sha256> <name>``; '#' starts a comment. Invalid lines are rejected."""
    out: dict[str, str] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        digest, _, name = line.partition(" ")
        digest = digest.lower()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"invalid SHA-256 on line {n}")
        out[digest] = name.strip() or "unnamed indicator"
    return out


def bundled_label() -> str:
    """Short human-readable identity of the bundled rule set."""
    rs = load_bundled()
    return f"bundled · {rs.digest[:8]}"


def load_bundled() -> RuleSet:
    pkg = resources.files(BUNDLED_PACKAGE)
    sources: list[RuleSource] = []
    iocs: dict[str, str] = {}
    entries = sorted(pkg.iterdir(), key=lambda p: p.name)
    for entry in entries:
        if entry.name.endswith(".yar"):
            data = entry.read_bytes()
            sources.append(
                RuleSource(entry.name.removesuffix(".yar"), entry.name, data.decode("utf-8"),
                           _sha(data))
            )  # fmt: skip
        elif entry.name.endswith(".sha256.txt"):
            iocs.update(parse_ioc_list(entry.read_text(encoding="utf-8")))
    digest = _sha("".join(s.sha256 for s in sources).encode() + repr(sorted(iocs)).encode())
    return RuleSet("bundled", tuple(sources), iocs, digest)
