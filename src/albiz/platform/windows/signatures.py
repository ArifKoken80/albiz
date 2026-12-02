"""Authenticode verification through PowerShell ``Get-AuthenticodeSignature``.

Paths travel as base64-encoded UTF-8 JSON on stdin and results come back the
same way, so no path is ever interpolated into a command line (no injection,
non-ASCII paths round-trip exactly). ``-LiteralPath`` stops wildcard expansion.
Files are only read for verification, never executed.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from pathlib import Path

from albiz.infra.errors import ComponentUnavailableError
from albiz.infra.process import SafeProcessRunner

BATCH_SIZE = 200

_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
# A parent PowerShell 7 leaks its PSModulePath; Windows PowerShell must load its own modules.
$env:PSModulePath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules"
Import-Module Microsoft.PowerShell.Security
$in = [Console]::In.ReadToEnd()
$paths = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($in.Trim())) | ConvertFrom-Json
$out = foreach ($p in @($paths)) {
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $p
    $subj = $null; if ($s.SignerCertificate) { $subj = $s.SignerCertificate.Subject }
    [pscustomobject]@{ p = $p; s = [string]$s.Status; t = [string]$s.SignatureType; n = $subj }
  } catch {
    $m = $_.Exception.GetType().Name + ': ' + $_.Exception.Message
    $m = $m.Substring(0, [Math]::Min(300, $m.Length))
    [pscustomobject]@{ p = $p; s = 'Error'; t = ''; n = $m }
  }
}
$json = ConvertTo-Json -InputObject @($out) -Compress -Depth 3
[Console]::Out.Write([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)))
"""


@dataclass(frozen=True)
class SignatureInfo:
    path: str
    status: str  # Valid, NotSigned, HashMismatch, NotTrusted, UnknownError, Error, ...
    signature_type: str  # Authenticode, Catalog, None
    signer: str | None  # certificate subject, or the error detail when status is "Error"


class WindowsSignatureVerifier:
    def __init__(self, runner: SafeProcessRunner | None = None, timeout_s: int = 120) -> None:
        self._runner = runner or SafeProcessRunner()
        self._timeout = timeout_s

    def verify(self, paths: list[Path]) -> dict[str, SignatureInfo]:
        out: dict[str, SignatureInfo] = {}
        for i in range(0, len(paths), BATCH_SIZE):
            out.update(self._batch([str(p) for p in paths[i : i + BATCH_SIZE]]))
        return out

    def _batch(self, paths: list[str]) -> dict[str, SignatureInfo]:
        payload = base64.b64encode(json.dumps(paths).encode("utf-8"))
        result = self._runner.run(
            "powershell",
            ["-NoProfile", "-NonInteractive", "-Command", _SCRIPT],
            timeout=self._timeout,
            input_data=payload,
        )
        if result.returncode != 0 or not result.stdout.strip():
            raise ComponentUnavailableError(
                f"signature verification via PowerShell failed (exit {result.returncode})"
            )
        rows = json.loads(base64.b64decode(result.stdout.strip()).decode("utf-8"))
        return {
            r["p"]: SignatureInfo(r["p"], r.get("s") or "", r.get("t") or "", r.get("n"))
            for r in rows
        }
