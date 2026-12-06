# Reporting (Phase 10)

Every finished scan (GUI and CLI, unless `--no-report`) writes a bundle to the
ALBIZ media:

```
reports/<UTC yyyymmdd-HHMMSS>_<session8>/
    report.json   source of truth (schema "albiz.report/1")
    report.html   self-contained rendering: no scripts, no external resources, strict CSP
    report.pdf    rendered from the HTML with Qt (skipped with a note if it fails)
    SHA256SUMS    sha256sum-format hashes of the files above
reports/history.db  SQLite index of all bundles (rebuildable)
```

## Contents

Session (profile, operator authorisation, timestamps), host, assessment (verdict,
relative risk, confidence, factors), weighted coverage with every gap and its
reason, findings sorted by severity with inline evidence, all coverage records,
module errors and the fixed disclaimer: ALBIZ never declares a system clean.

## Safety

- All text from the host (paths, registry values, command lines) is HTML-escaped;
  the HTML carries `default-src 'none'` CSP and contains no script.
- Reports are only written to the ALBIZ media; a read-only medium produces a
  warning, never a write elsewhere.

## Integrity

`albiz --verify-report <folder>` (or *Verify integrity* in Reports & History)
recomputes the hashes and reports `ok`, `modified`, `missing`, `unlisted` or
`invalid name` (path components in SHA256SUMS are rejected). Exit codes: 0 OK,
1 failed, 2 no SHA256SUMS.

**The hashes are not a signature.** They catch accidental or naive changes, but
anyone who edits a report can recompute SHA256SUMS. Reports are not signed:
that would need a private key on the portable media, which ALBIZ never carries.

## History

`history.db` uses stdlib `sqlite3` (one table, no ORM). It is only an index: if it
is deleted or corrupted, it is rebuilt from the `report.json` files.
