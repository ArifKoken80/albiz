"""MODULE 11 - File integrity of critical Windows files. Read-only on the host.

* Critical system binaries must carry a valid Microsoft signature.
* Accessibility tools must not be copies of cmd.exe / powershell.exe / explorer.exe
  (the "sticky keys" logon-screen backdoor).
* The hosts file must not redirect security or update sites.
* SHA-256 baseline: stored on the ALBIZ media (never on the host) and compared on
  the next scan. The first scan only creates it.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from albiz.domain.enums import Confidence, CoverageState, FindingKind, Severity
from albiz.domain.models import ModuleResult, utc_now
from albiz.domain.ports import ScanContext
from albiz.modules.base import Check, ResultBuilder
from albiz.modules.common import run_steps
from albiz.modules.malware import sha256_file

MODULE_ID = "file_integrity"
BASELINE_VERSION = 1

CRITICAL = [
    r"System32\lsass.exe",
    r"System32\winlogon.exe",
    r"System32\services.exe",
    r"System32\svchost.exe",
    r"System32\smss.exe",
    r"System32\csrss.exe",
    r"System32\wininit.exe",
    r"System32\userinit.exe",
    r"System32\cmd.exe",
    r"System32\conhost.exe",
    r"System32\taskmgr.exe",
    r"explorer.exe",
    r"System32\WindowsPowerShell\v1.0\powershell.exe",
    r"System32\sethc.exe",
    r"System32\utilman.exe",
    r"System32\osk.exe",
    r"System32\magnify.exe",
    r"System32\narrator.exe",
    r"System32\displayswitch.exe",
    r"System32\atbroker.exe",
    r"System32\drivers\etc\hosts",
]
ACCESSIBILITY = [
    "sethc.exe",
    "utilman.exe",
    "osk.exe",
    "magnify.exe",
    "narrator.exe",
    "displayswitch.exe",
    "atbroker.exe",
]
SHELLS = ["cmd.exe", "powershell.exe", "explorer.exe", "taskmgr.exe"]
HOSTS = r"System32\drivers\etc\hosts"

PROTECTED_DOMAINS = re.compile(
    r"(microsoft|windowsupdate|windows\.com|msftncsi|live\.com|office|defender|smartscreen|"
    r"virustotal|kaspersky|eset|avast|avg|bitdefender|norton|symantec|mcafee|malwarebytes|"
    r"sophos|trendmicro|f-secure|google\.com|github\.com)",
    re.IGNORECASE,
)


class SignatureVerifier(Protocol):
    def verify(self, paths: list[Path]) -> Mapping[str, object]: ...


@dataclass(frozen=True)
class HostsEntry:
    address: str
    names: tuple[str, ...]


def parse_hosts(text: str) -> list[HostsEntry]:
    out = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            out.append(HostsEntry(parts[0], tuple(parts[1:])))
    return out


def _null_route(addr: str) -> bool:
    return addr in ("0.0.0.0", "::", "::0") or addr.startswith("127.") or addr == "::1"  # noqa: S104


class FileIntegrityModule:
    module_id = MODULE_ID
    title = "File integrity"
    requires_admin = False

    def __init__(
        self,
        system_root: Path,
        verifier: SignatureVerifier | None,
        baseline_dir: Path | None,
        hosts_file: Path | None = None,
    ) -> None:
        self._root = system_root
        # injectable so tests never write a hijack-looking file at a ...\drivers\etc\hosts
        # path (Defender flags those as SettingsModifier:Win32/PossibleHostsFileHijack)
        self._hosts_file = hosts_file or system_root / HOSTS
        self._verifier = verifier
        self._baseline_dir = baseline_dir
        self._hashes: dict[str, str] = {}

    def run(self, ctx: ScanContext) -> ModuleResult:
        b = ResultBuilder(MODULE_ID)
        return run_steps(
            b,
            ctx,
            MODULE_ID,
            [
                ("hashes", "Hash critical system files", self._hash),
                ("signatures", "Signatures of critical system binaries", self._signatures),
                ("accessibility", "Accessibility tool replacement", self._accessibility),
                ("hosts", "Hosts file", self._hosts),
                ("baseline", "Comparison with previous baseline", self._baseline),
            ],
            "File integrity check complete",
        )

    def _path(self, rel: str) -> Path:
        return self._root / rel

    # ------------------------------------------------------------- checks

    def _hash(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        present = 0
        for rel in CRITICAL:
            p = self._path(rel)
            if not p.is_file():
                continue  # e.g. no accessibility tools on Server Core
            present += 1
            try:
                self._hashes[rel], _ = sha256_file(p, ctx.cancel.raise_if_cancelled)
            except OSError:
                continue
        chk.counted(present, len(self._hashes), "some critical files could not be read")
        b.add_evidence(
            "file:sha256",
            f"{len(self._hashes)} critical files hashed",
            {"files": dict(self._hashes)},
        )

    def _signatures(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        if self._verifier is None:
            chk.set(CoverageState.UNSUPPORTED, "signature verification is not available")
            return
        exes = [rel for rel in self._hashes if rel.lower().endswith(".exe")]
        if not exes:
            chk.set(CoverageState.NOT_APPLICABLE, "no critical binaries found")
            return
        results = self._verifier.verify([self._path(r) for r in exes])
        checked = 0
        for rel in exes:
            info = results.get(str(self._path(rel)))
            status = str(getattr(info, "status", "")) if info is not None else ""
            if status in ("", "Error"):
                continue
            checked += 1
            if status == "Valid":
                continue
            ev = b.add_evidence(
                "authenticode", f"{rel}: {status}", {"file": str(self._path(rel)), "status": status}
            )
            ev = ev.model_copy(update={"sha256": self._hashes[rel]})
            b.evidence[-1] = ev
            b.add_finding(
                title=f"Windows system file is not validly signed: {Path(rel).name}",
                description=f"{self._path(rel)}: Authenticode status {status}.",
                category="integrity_signature",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_resource=str(self._path(rel)),
                evidence=[ev],
                explanation="Windows system binaries are always signed by Microsoft (directly or "
                f"via catalog). Observed: {status}. The file may have been replaced or patched.",
                recommended_action="Run 'sfc /scannow' as administrator and scan the system with "
                "Microsoft Defender (offline scan).",
            )
        chk.counted(len(exes), checked, "some signatures could not be verified")

    def _accessibility(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        by_name = {Path(r).name.lower(): (r, h) for r, h in self._hashes.items()}
        shells = {by_name[s][1]: s for s in SHELLS if s in by_name}
        tools = [t for t in ACCESSIBILITY if t in by_name]
        if not tools:
            chk.set(CoverageState.NOT_APPLICABLE, "no accessibility tools present")
            return
        for t in tools:
            rel, h = by_name[t]
            if h in shells:
                ev = b.add_evidence(
                    "file:sha256",
                    f"{t} is identical to {shells[h]}",
                    {"file": str(self._path(rel)), "same_as": shells[h]},
                )
                ev = ev.model_copy(update={"sha256": h})
                b.evidence[-1] = ev
                b.add_finding(
                    title=f"{t} has been replaced by {shells[h]}",
                    description=f"{self._path(rel)} has the same SHA-256 as {shells[h]}.",
                    category="integrity_accessibility_backdoor",
                    kind=FindingKind.SUSPICIOUS_INDICATOR,
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    affected_resource=str(self._path(rel)),
                    evidence=[ev],
                    explanation="Replacing an accessibility tool with a shell gives anyone at "
                    "the logon screen a SYSTEM command prompt without a password.",
                    recommended_action="Treat the host as compromised: restore the file "
                    "(sfc /scannow), reset credentials and investigate.",
                )

    def _hosts(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        p = self._hosts_file
        if not p.is_file():
            chk.set(CoverageState.NOT_APPLICABLE, "no hosts file")
            return
        entries = parse_hosts(p.read_text(encoding="utf-8", errors="replace"))
        ev = b.add_evidence(
            "file:hosts",
            f"{len(entries)} active hosts entries",
            {"entries": [f"{e.address} {' '.join(e.names)}" for e in entries[:200]]},
        )
        redirected = [
            (e, n)
            for e in entries
            for n in e.names
            if PROTECTED_DOMAINS.search(n) and n.lower() != "localhost"
        ]
        hijack = [(e, n) for e, n in redirected if not _null_route(e.address)]
        blocked = [(e, n) for e, n in redirected if _null_route(e.address)]
        if hijack:
            b.add_finding(
                title="Hosts file redirects security or update sites",
                description="; ".join(f"{n} -> {e.address}" for e, n in hijack[:10]),
                category="integrity_hosts_redirect",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                affected_resource=str(p),
                evidence=[ev],
                explanation="Redirecting Microsoft, update or antivirus domains to another "
                "address can feed fake content or block protection. Some corporate proxies do "
                "this deliberately.",
                recommended_action="Remove the entries unless your IT department added them.",
            )
        if blocked:
            b.add_finding(
                title="Hosts file blocks security or update sites",
                description="; ".join(f"{n} -> {e.address}" for e, n in blocked[:10]),
                category="integrity_hosts_block",
                kind=FindingKind.SUSPICIOUS_INDICATOR,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                affected_resource=str(p),
                evidence=[ev],
                explanation="Blocking update or antivirus domains stops protection updates; "
                "malware does this, but so do some privacy and anti-telemetry tools.",
                recommended_action="Remove the entries unless you added them on purpose.",
            )

    # ----------------------------------------------------------- baseline

    def _baseline_file(self, ctx: ScanContext) -> Path | None:
        if self._baseline_dir is None:
            return None
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", ctx.host.hostname) or "host"
        return self._baseline_dir / f"{safe}.json"

    def _baseline(self, b: ResultBuilder, chk: Check, ctx: ScanContext) -> None:
        path = self._baseline_file(ctx)
        if path is None:
            chk.set(CoverageState.UNSUPPORTED, "no baseline storage configured")
            return
        if not self._hashes:
            chk.set(CoverageState.SKIPPED, "no hashes to compare")
            return
        old = None
        if path.is_file():
            try:
                old = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                old = None
        current = {
            "version": BASELINE_VERSION,
            "os_build": ctx.host.os_build,
            "created": utc_now().isoformat(),
            "files": self._hashes,
        }
        if old is None or old.get("version") != BASELINE_VERSION:
            self._save(chk, path, current)
            b.add_evidence("albiz:baseline", "baseline created", {"file": path.name})
            if chk.state is None:
                chk.set(CoverageState.PARTIAL, "first scan: baseline created, nothing to compare")
            return
        if old.get("os_build") != ctx.host.os_build:
            self._save(chk, path, current)
            b.add_evidence(
                "albiz:baseline",
                "OS build changed; baseline renewed",
                {"old_build": old.get("os_build"), "new_build": ctx.host.os_build},
            )
            if chk.state is None:
                chk.set(CoverageState.PARTIAL, "Windows was updated since the baseline; renewed")
            return
        changed = sorted(r for r, h in self._hashes.items() if old["files"].get(r) not in (None, h))
        ev = b.add_evidence(
            "albiz:baseline",
            f"{len(changed)} files changed since {old.get('created')}",
            {"changed": changed, "baseline_created": old.get("created")},
        )
        if changed:
            b.add_finding(
                title=f"{len(changed)} critical file(s) changed since the last baseline",
                description="Changed: " + ", ".join(Path(c).name for c in changed) + ".",
                category="integrity_baseline_changed",
                kind=FindingKind.INFORMATIONAL,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                affected_resource=", ".join(changed[:5]),
                evidence=[ev],
                explanation="The Windows build is unchanged, so updates are a less likely "
                "cause. The signature check above shows whether the new files are genuine.",
                recommended_action="Review the changed files; if their signatures are valid, "
                "the change is probably a servicing update.",
            )
            # the baseline is deliberately NOT updated here: a change keeps being reported
            # until Windows is updated (build change) or the operator resets the baseline

    @staticmethod
    def _save(chk: Check, path: Path, data: dict[str, object]) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data, indent=1), encoding="utf-8")
        except OSError as exc:
            chk.set(CoverageState.PARTIAL, f"baseline could not be saved: {exc}")
