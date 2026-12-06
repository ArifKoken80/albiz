# Changelog

## 0.1.0 - 2026-12-06 (preview)

First preview release. Not production-ready; see
[docs/known-limitations.md](docs/known-limitations.md).

### Assessment
- Platform detection with Microsoft lifecycle data, privilege and elevation.
- Microsoft Defender health (status, signatures, real-time protection, exclusions,
  tamper protection, unresolved threats) and an optional Defender quick scan.
- Malware analysis of chosen paths: Defender, bundled YARA-X rules and SHA-256
  indicators. Files are never executed; reparse points and cloud placeholders are skipped.
- Audits of processes, startup locations and scheduled tasks, network listeners and
  firewall, local accounts, security configuration, and event logs.
- Vulnerability assessment (OS end of support, end-of-life software, update recency,
  pending reboot), file-integrity baselines and a read-only server profile.

### Results
- Weighted coverage of every check, and a risk score with severity and confidence
  kept separate. A host is never reported as "clean".
- Reports in JSON (source of truth), HTML (escaped, no scripts) and PDF, with
  SHA256SUMS and `--verify-report`. History index rebuildable from the reports.

### Changes to the host
- Six reversible fixes (WDigest, LLMNR, SMBv1 server, SMB signing, NTLMv2-only,
  Print Spooler). Each needs per-action approval and elevation, re-reads the
  state, takes an fsynced backup, verifies, rolls back on failure, and writes a
  hash-chained audit log. Rollback accepts only changes that the catalogue fix makes.

### Updates and packaging
- Rule packages accepted only with an Ed25519 signature from a key built into
  ALBIZ; anti-rollback, expiry and re-verification on every load. Offline import
  and optional HTTPS check.
- Portable onedir build (`ALBIZ.exe`, `albiz-cli.exe`) with `PROGRAM.SHA256SUMS`
  and `--verify-install`. Writes only inside its own folder.

### Security review
- See [docs/security-review.md](docs/security-review.md) for the threat model and
  the issues found and fixed before this release.
