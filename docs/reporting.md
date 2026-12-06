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

## Comparing two reports

Select two rows in **Reports & History** (Ctrl+click) and press **Compare
selected**, or from the command line:

```powershell
albiz-cli.exe --compare reports\<older> reports\<newer>
```

The older report is the baseline, whatever the order. Findings are matched by
module, category and affected resource (finding ids are random per scan). The
result lists:

| Section | Meaning |
|---|---|
| New findings | Present now, not before |
| Severity increased | Still open, and worse |
| Resolved | Gone, **and** the module that found it ran again with every check completed |
| Not re-checked | Gone, but the module was skipped or incomplete. This is **not** evidence of a fix |
| Still open | Present in both |

It also shows the change in relative risk, coverage and verdict, warns when
coverage went down (a lower score may only mean less was checked) or when the
reports are from different hosts, and lists checks that completed in one scan
but not the other.

## Look

HTML and PDF reports use the ALBIZ mark and the pearl, ink and gold palette of
the application. In HTML the mark is inline SVG markup, so the Content Security
Policy stays `default-src 'none'`; Qt's PDF engine cannot draw SVG, so the PDF
writer registers a PNG rendering of the same mark.
