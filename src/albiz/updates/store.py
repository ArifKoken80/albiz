"""Installed rule packages on the ALBIZ media and the active rule set.

Layout (``<ALBIZ>/rules``):
    packages/albiz-rules-<version>.zip   verified packages, kept as signed ZIPs
    state.json                           {"highest_version": n, "active": "<file>"}
    updates.log                          one line per install / rejection

The installed ZIP is re-verified (signature, hashes, expiry) every time rules are
loaded, so editing files on the stick cannot change the rules: tampering makes
ALBIZ fall back to the bundled rules and say so. Package rules are added to the
bundled rules; a package cannot remove or replace bundled rules.

Anti-rollback: a package must have a higher version than any installed before.
The counter lives on the stick; someone who can write to the stick could reset it
and install an *older, still validly signed and unexpired* package. Expiry dates
limit that window.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from albiz.detection.rules import RuleSet, RuleSource, load_bundled, parse_ioc_list
from albiz.domain.models import utc_now
from albiz.infra.paths import AppPaths, detect_app_root
from albiz.updates.package import (
    PackageError,
    VerifiedPackage,
    bundled_trust_anchors,
    verify_package,
)

log = logging.getLogger("albiz.updates")


@dataclass(frozen=True)
class ActiveRules:
    rule_set: RuleSet
    label: str
    package: VerifiedPackage | None = None
    problem: str | None = None  # why an installed package is not in use


def merge(bundled: RuleSet, pkg: VerifiedPackage) -> RuleSet:
    sources = list(bundled.sources)
    iocs = dict(bundled.sha256_iocs)
    for name, blob in sorted(pkg.files.items()):
        if name.endswith(".yar"):
            stem = name.removesuffix(".yar")
            sources.append(
                RuleSource(f"pkg_{stem}", f"package/{name}", blob.decode("utf-8"),
                           hashlib.sha256(blob).hexdigest())
            )  # fmt: skip
        else:
            for digest, label in parse_ioc_list(blob.decode("utf-8")).items():
                iocs.setdefault(digest, label)  # bundled names win
    digest = hashlib.sha256(
        "".join(s.sha256 for s in sources).encode() + repr(sorted(iocs)).encode()
    ).hexdigest()
    return RuleSet(pkg.label, tuple(sources), iocs, digest)


class RuleStore:
    def __init__(self, rules_dir: Path, anchors: dict[str, Ed25519PublicKey] | None = None) -> None:
        self.dir = rules_dir
        self.packages = rules_dir / "packages"
        self.state_path = rules_dir / "state.json"
        self._anchors = anchors

    @property
    def anchors(self) -> dict[str, Ed25519PublicKey]:
        if self._anchors is None:
            self._anchors = bundled_trust_anchors()
        return self._anchors

    # ---------------------------------------------------------------- state

    def state(self) -> dict[str, Any]:
        try:
            data: dict[str, Any] = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"highest_version": 0, "active": None}
        if not isinstance(data, dict):
            return {"highest_version": 0, "active": None}
        hv = data.get("highest_version", 0)
        active = data.get("active")
        return {
            # a corrupt counter must never lower the anti-rollback floor below a real value;
            # unreadable means "unknown", and load() then refuses the package (version mismatch)
            "highest_version": hv if type(hv) is int and hv >= 0 else -1,
            "active": active if isinstance(active, str) else None,
        }

    def _write_state(self, state: dict[str, Any]) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=1), encoding="utf-8")
        tmp.replace(self.state_path)

    def _log(self, text: str) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        with (self.dir / "updates.log").open("a", encoding="utf-8") as fh:
            fh.write(f"{utc_now().isoformat()} {text}\n")

    # -------------------------------------------------------------- install

    def install(self, data: bytes, source: str, now: datetime | None = None) -> VerifiedPackage:
        try:
            pkg = verify_package(data, self.anchors, now)
            highest = self.state()["highest_version"]
            if highest < 0:
                raise PackageError(
                    "rules/state.json is corrupt; refusing to install (anti-rollback)"
                )
            if pkg.manifest.version <= highest:
                raise PackageError(
                    f"version {pkg.manifest.version} is not newer than installed "
                    f"version {highest} (anti-rollback)"
                )
            merged = merge(load_bundled(), pkg)
            from albiz.detection.yara_engine import RuleCompileError, YaraEngine

            try:
                YaraEngine(merged)  # never install rules that do not compile
            except RuleCompileError as exc:
                raise PackageError(f"rules do not compile: {exc}") from exc
        except PackageError as exc:
            self._log(f"REJECTED source={source} reason={exc}")
            raise

        self.packages.mkdir(parents=True, exist_ok=True)
        name = f"albiz-rules-{pkg.manifest.version}.zip"
        tmp = self.packages / (name + ".tmp")
        with tmp.open("wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(self.packages / name)
        self._write_state({"highest_version": pkg.manifest.version, "active": name})
        self._log(
            f"INSTALLED source={source} version={pkg.manifest.version} key={pkg.key_id} "
            f"sha256={pkg.sha256}"
        )
        return pkg

    # ----------------------------------------------------------------- load

    def load(self, now: datetime | None = None) -> ActiveRules:
        bundled = load_bundled()
        base = f"bundled {bundled.digest[:8]}"
        st = self.state()
        active = st.get("active")
        if not active:
            return ActiveRules(bundled, base)
        problem: str
        try:
            if "/" in active or "\\" in active or not active.endswith(".zip"):
                raise PackageError("state.json names an invalid file")
            data = (self.packages / active).read_bytes()
            pkg = verify_package(data, self.anchors, now)
            if pkg.manifest.version != st["highest_version"]:
                raise PackageError("installed package is older than the highest seen version")
            merged = merge(bundled, pkg)
            return ActiveRules(merged, f"{pkg.label} + {base}", pkg)
        except (OSError, PackageError, ValueError) as exc:
            problem = str(exc)
        log.warning("installed rule package not used: %s", problem)
        return ActiveRules(bundled, f"{base} (package rejected)", None, problem)


def default_store() -> RuleStore:
    return RuleStore(AppPaths(detect_app_root()).rules)


def current_rule_set() -> RuleSet:
    return default_store().load().rule_set


def current_rule_label() -> str:
    return default_store().load().label
