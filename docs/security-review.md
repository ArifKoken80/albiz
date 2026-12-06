# Security and quality review (Phase 14)

A review of the whole code base against the threat model below. It was done by
reading code and running tools; it is not an external audit or a penetration test.

## Threat model

ALBIZ runs from removable media on a host that may already be compromised, often
elevated. Assets: the integrity of the verdict, the host's configuration
(remediation writes HKLM), the operator's trust in reports, and the privacy of
the people using the host.

| Adversary | Can | ALBIZ must not |
|---|---|---|
| Malware on the scanned host | Plant files, names, command lines, registry and event data that ALBIZ reads | Execute it, be exploited by parsing it, inject it into reports (HTML) or commands |
| Someone with write access to the stick | Edit config, rules, backups, audit log, state files, program files | Make an elevated ALBIZ change arbitrary host settings; accept unsigned rules; silently weaken checks |
| Network attacker / hostile update server | Serve any bytes, redirect | Make ALBIZ accept rules that are not signed by a bundled key |
| The operator | Make mistakes | Change the host without an explicit, previewed approval |

Out of scope: an attacker with kernel or administrator control of the host can
lie to every user-mode API ALBIZ uses (stated in every report), and someone who
can rewrite the stick can replace ALBIZ itself (no Authenticode signature yet).

## What was checked

* Every external process call (`infra/process.py` and all callers): allow-listed
  absolute paths, argument arrays, no shell, no host-controlled text in commands
  (file paths go to PowerShell on stdin as data), timeouts, output caps.
* Every parser of untrusted input: rule package ZIP, manifests, `state.json`,
  remediation backups, audit log, report `SHA256SUMS`, `PROGRAM.SHA256SUMS`,
  TOML config, wevtutil XML.
* Report rendering: every value is HTML-escaped; CSP forbids scripts and remote loads.
* SQLite history: parameterised queries only.
* File enumeration: reparse points never followed, cloud placeholders skipped.
* Logs: no user names, command lines or file contents.
* Tools: `ruff` (incl. flake8-bandit rules), `mypy --strict`, `bandit -ll`
  (3 medium hits, all reviewed false positives: a constant WQL class name, a
  `0.0.0.0` comparison, and stdlib XML on OS tool output), `pip-audit --strict`
  on runtime dependencies (no known vulnerabilities).

## Findings and fixes

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | High | **Rollback trusted the backup file.** `backups/<id>.json` is on writable media; rollback runs elevated and wrote whatever key/value it listed. An edited backup could make "Roll back" set e.g. `WinDefend\Start=4`. | Every backup entry is now checked against its catalogue fix: only that fix's keys and service, its own target value as `after`, an integer DWORD or "absent" as `before`, exact field set, no duplicates. Anything else refuses the whole rollback before any write. |
| 2 | Medium | **Settings with no effect.** `mask_usernames`, `formats`, `cpu_limit_percent`, `max_archive_*`, `process_timeout_s` and the whole `[risk]` section were validated and shown on the Settings page but never used. "Mask usernames: yes" promised privacy that did not happen. | Removed. They are now rejected as unknown keys, so nobody believes they are in effect. Risk weights are fixed in code (documented in risk-and-coverage.md), which also keeps reports comparable. |
| 3 | Low | **Corrupt `rules/state.json` crashed** loading or install (non-string `active`, non-integer counter). | Typed parsing. A corrupt counter blocks installs (anti-rollback cannot be judged) and loading falls back to bundled rules with the reason shown. |
| 4 | Low | **Non-UTF-8 rule payload** raised an unhandled `UnicodeDecodeError` during install. | Rejected during package verification with a clear message. |
| 5 | Low | **Drive-relative names in report `SHA256SUMS`** (`C:x`) were joined outside the report folder by `pathlib` and hashed. | Names containing `:` are rejected, as `PROGRAM.SHA256SUMS` already did. |

Each fix has a regression test in `tests/unit/test_hardening.py`; the
tampered-backup tests were confirmed to fail against the previous code.

## Accepted residual risks

* Program files, rules state, audit log and report hashes are integrity checks,
  not signatures: someone who rewrites the stick consistently is not detected.
  Mitigation path: Authenticode-signed executables and signed reports.
* Anti-rollback state lives on the stick; deleting it allows re-installing an
  older package that is still validly signed and unexpired. Expiry bounds this.
* A corrupt audit log stops remediation (fail closed) rather than starting a new chain.
* A rolled-back catalogue fix restores the value that was there before, which may
  itself have been weak; this is what rollback means, and it requires an elevated
  operator action with confirmation.
* stdlib `xml.etree` parses wevtutil output; Python 3.12's expat limits entity
  expansion and the OS tool emits no DTD.
