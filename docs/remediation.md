# Assisted remediation (Phase 11)

Scans never change the host. After a scan, the **Remediation Center** lists the
fixes ALBIZ can offer for the findings. A fix is applied only when an operator
reviews the exact changes, enters their name, ticks the review box and confirms.

## Catalogue

Only small, documented, reversible configuration changes. Nothing deletes files,
kills processes, uninstalls software or touches Microsoft Defender.

| Finding | Change |
|---|---|
| `config_wdigest` | `WDigest\UseLogonCredential` = 0 |
| `config_llmnr` | `Policies\...\DNSClient\EnableMulticast` = 0 |
| `config_smb1` | `LanmanServer\Parameters\SMB1` = 0 (server only; restart) |
| `server_smb_signing` | `LanmanServer\Parameters\RequireSecuritySignature` = 1 |
| `server_ntlm` | `Lsa\LmCompatibilityLevel` = 5 |
| `server_print_spooler` | stop Spooler, `Services\Spooler\Start` = 4 |

## Safety rules (enforced by the engine, not only the UI)

1. An `ApprovalRecord` for exactly that action, by a named operator, is required.
2. ALBIZ must be elevated; otherwise fixes can only be previewed.
3. The current values are re-read before applying. If they differ from the
   preview, the action is refused: the operator approved something else.
4. A backup of every previous value (or "not set") is written and fsynced to
   `<ALBIZ>/remediation/backups/<action_id>.json` before the first change.
5. Every value is read back after applying. Any mismatch (e.g. a Group Policy
   reverting it) undoes the whole action.
6. Rollback restores the backup, in reverse order (start type before service
   start), and refuses if something else changed the value since.

## Audit log

`<ALBIZ>/remediation/audit.jsonl`: one JSON line per step (approved,
backup_written, executed, verified, rejected, failed_rolled_back, rolled_back, ...),
each carrying the SHA-256 of the previous line. `albiz --verify-audit` checks the
chain. Like report hashes, this detects edits but is not a signature.

## CLI

```
albiz --verify-audit
albiz --rollback <action_id> --operator NAME      # elevated
```

Applying fixes is GUI-only, so that each change is shown before it is approved.

## Limitations

- Domain Group Policy can override local values; verification then fails and
  the change is undone.
- SMBv1 client removal, PowerShell 2.0 removal, LSA protection, BitLocker, UAC
  and RDP are not automated: they need feature changes, reboots or decisions that
  should stay manual.
- `config_smb1` is offered for client-only findings too; it then only pins the
  server value.
