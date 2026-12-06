# Known limitations (0.1.0)

Read this before relying on any ALBIZ result.

## What results mean
- ALBIZ reads the host through user-mode Windows interfaces. Malware with kernel or
  administrator control can hide from all of them. No result proves a host is clean.
- Detection is only as good as Microsoft Defender, the bundled YARA rules and the
  indicator lists. The bundled rules are a small starter set.
- The risk score is expert judgement with fixed weights, not a statistical model
  ([risk-and-coverage.md](risk-and-coverage.md)).

## Verification
- Partly verified on Windows 11 25H2 Pro (one development host) and Windows
  Server 2025 (CI runner). Every other platform is untested
  ([compatibility-matrix.md](compatibility-matrix.md)).
- Remediation fixes have been tested against a simulated system only. They have
  not been applied to a real host. Use them on a test machine first.
- No external security audit or penetration test has been done
  ([security-review.md](security-review.md) is an internal review).

## Trust and integrity
- The executables are not Authenticode-signed. SmartScreen may warn, and
  application-control policies may block them.
- `PROGRAM.SHA256SUMS`, report `SHA256SUMS` and the remediation audit log detect
  accidental damage and naive tampering only. Someone who can rewrite the USB
  stick can rewrite them too. They are not signatures.
- Rule-package anti-rollback state is kept on the stick; deleting it allows an
  older, still validly signed and unexpired package to be installed again.
- Only the development signing key is trusted in this build. There is no update
  server yet; online updates are off until an endpoint is configured.

## Scope
- x64 only; no ARM64. No Server Core or headless GUI mode (the CLI works).
- The user interface is available in English and Turkish (Settings > Interface language,
  or `[ui] language` in albiz.toml). In Turkish mode finding texts, check names,
  coverage reasons and the risk summary are shown in Turkish as well; values inside
  them (paths, account names, Defender status words) stay as reported.
- Reports (JSON, HTML, PDF) stay English in every mode: they are the evidence record
  and must read the same for every reviewer. Error details from Windows (exception
  messages) and the names of rules in signed rule packages are not translated.
- Builds are not reproducible byte for byte.
