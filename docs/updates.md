# Signed rule updates (Phase 12)

ALBIZ ships with bundled YARA rules and indicators. More rules can be added only
through **signed rule packages**. Loose `.yar` files on the USB stick are ignored.

## Package format

A ZIP file:

```
manifest.json   package name "albiz-rules", monotonic version, created/expires,
                minimum ALBIZ version, SHA-256 and size of every payload file
manifest.sig    {"key_id": "<16 hex>", "signature": "<base64 Ed25519 over manifest.json>"}
files/*.yar, files/*.sha256.txt
```

## Trust

- The trust anchors are the public keys in `src/albiz/data/keys/*.pub`. They are
  built into ALBIZ. Keys placed on the stick are not trusted.
- Current key: `albiz-dev-2026` (id `da5dd200f5ac8a9c`). This is a **development
  key**. Production releases need a key generated and kept offline by the
  maintainer, with that public key replacing this one.
- The private key is never in the repository: `.gitignore` excludes `*.pem` and
  `*.key`, and `tools/sign_package.py` refuses key paths inside the repo.
- HTTPS (online check) protects only the transfer. Downloaded bytes go through
  the same verification as an offline file.

## Verification (all must pass, otherwise the whole package is rejected)

1. ZIP ≤ 50 MB, ≤ 500 entries, each file ≤ 20 MB. Header sizes are not trusted,
   and reads are bounded.
2. No absolute paths, `..`, backslashes, drive letters, duplicates or symlinks.
3. The key id is a bundled anchor, and the Ed25519 signature over the exact
   `manifest.json` bytes is valid. The manifest content is parsed only after this.
4. The package name is right, the package has not expired, and the ALBIZ version
   is new enough.
5. The payload file set equals the manifest. Size and SHA-256 match for each file.
   Only `.yar` and `.sha256.txt` files are allowed.
6. The version is higher than any version installed before (anti-rollback).
7. The merged rules compile with YARA-X, with includes disabled.

Installed packages are kept as the signed ZIP in `<ALBIZ>/rules/packages/`. They
are **verified again on every load**. If a package is tampered with, has expired
or was swapped for an older file, ALBIZ falls back to the bundled rules and says
so in the Update Center and in the report's rule-set label.

Package rules are **added** to the bundled rules (namespace `pkg_*`). A package
cannot remove or weaken bundled rules.

## Use

```
albiz --rules-status
albiz --import-rules albiz-rules-7.zip
albiz --check-updates            # needs updates.endpoint = "https://..." in albiz.toml
```

Or use the Update Center page. Every install and rejection is written to
`<ALBIZ>/rules/updates.log`.

## Maintainers

```
python tools/sign_package.py keygen <outside-repo>/key.pem src/albiz/data/keys/name.pub
python tools/sign_package.py build  <outside-repo>/key.pem <rules-dir> <version> out.zip --valid-days 30
```

## Limitations

- The anti-rollback counter is stored on the stick. Someone with write access
  could reset it and install an older package that is still validly signed and
  unexpired. Short expiry periods limit this.
- There is no key revocation or rotation yet. Replacing a key means a new ALBIZ build.
- Reports are not signed. That would need a private key on the portable media.
- Packages contain YARA rules and SHA-256 indicators only. Lifecycle and EOL
  tables still come with the build.
