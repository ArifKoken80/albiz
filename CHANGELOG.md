# Changelog

## Unreleased

### Results in plain language
- The last result is shown again after a restart. Each report bundle now also
  holds `session.json` (listed in `SHA256SUMS`); at start-up the newest one whose
  checksum matches and whose host name is this computer's is loaded and labelled
  as a saved result. Tampered or foreign sessions are skipped.
- The Dashboard now leads with the outcome: one verdict sentence ("1 threat
  found", "No problem found in the checked areas — not a guarantee"), counters
  for threats, important problems, recommendations and incomplete checks, and a
  card per finding saying what it is, why it matters and what to do. Areas that
  could not be checked are listed with the reason. The technical cards moved
  behind "Show technical details". After a scan the results open automatically.

### Turkish interface
- The interface is available in Turkish: menus, pages, buttons, tables, states,
  severities, module names and verdicts. "Automatic" follows the Windows display
  language; change it under Settings or with `[ui] language` in albiz.toml (takes
  effect on restart).
- In Turkish mode finding titles, descriptions, explanations and recommended actions,
  check names, coverage reasons and the risk summary are translated for display.
  Modules still write English; the interface matches their text against translation
  templates and shows the original when none fits. Reports stay English.

### Comparing scans
- Compare two saved reports in Reports & History or with `--compare A B`: new
  findings, severity increases, still open, and resolved. A finding only counts as
  resolved when its module ran again with every check completed; otherwise it is
  listed as "not re-checked". Coverage drops and host mismatches are called out.

### Reports
- HTML and PDF reports carry the ALBIZ mark and the pearl theme; the HTML CSP is unchanged.

### Interface and brand
- New ALBIZ mark: a shield with a pointed Seljuk-arch top holding an eight-pointed
  star (tezhip) and a lens. Drawn in code from one geometry, used for the window
  icon, the exe icon and the README graphics; a simplified variant for 16-32 px.
- Pearl-white theme with ink navy and antique gold: ornamented sidebar lattice,
  gold title rules, severity colours checked for 4.5:1 contrast on the light theme.
- Animated README banner and feature strip (SVG with CSS only, reduced-motion aware),
  new screenshots rendered from a synthetic host (`tools/screenshots.py`).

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
