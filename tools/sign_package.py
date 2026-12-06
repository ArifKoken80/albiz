"""ALBIZ rule package signing tool (maintainers only; not part of the application).

    python tools/sign_package.py keygen  <private-key-path> <public-key-out.pub>
    python tools/sign_package.py build   <private-key-path> <rules-dir> <version> <out.zip>
                                         [--valid-days N]

The private key must live outside the repository (refused otherwise) and should be
kept offline. The .pub file goes to src/albiz/data/keys/ to become a trust anchor.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    load_pem_private_key,
)

from albiz.updates.package import PAYLOAD_SUFFIXES, key_id
from albiz.updates.signing import build_package, public_key_text

REPO = Path(__file__).resolve().parents[1]


def _outside_repo(p: Path) -> Path:
    p = p.resolve()
    if p == REPO or REPO in p.parents:
        sys.exit(f"refusing: private key path {p} is inside the repository")
    return p


def keygen(private_path: Path, public_out: Path) -> None:
    private_path = _outside_repo(private_path)
    if private_path.exists():
        sys.exit(f"refusing to overwrite {private_path}")
    key = Ed25519PrivateKey.generate()
    private_path.parent.mkdir(parents=True, exist_ok=True)
    private_path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    public_out.write_text(public_key_text(key) + "\n", encoding="ascii")
    print(f"key id {key_id(key.public_key())}\nprivate: {private_path}\npublic:  {public_out}")


def build(private_path: Path, rules_dir: Path, version: int, out: Path, days: int) -> None:
    key = load_pem_private_key(_outside_repo(private_path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        sys.exit("not an Ed25519 private key")
    files = {
        p.name: p.read_bytes()
        for p in sorted(rules_dir.iterdir())
        if p.is_file() and p.name.endswith(PAYLOAD_SUFFIXES)
    }
    if not files:
        sys.exit(f"no .yar or .sha256.txt files in {rules_dir}")
    out.write_bytes(build_package(files, version, key, valid_days=days))
    print(f"wrote {out} (version {version}, {len(files)} file(s), key {key_id(key.public_key())})")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("private", type=Path)
    k.add_argument("public", type=Path)
    b = sub.add_parser("build")
    b.add_argument("private", type=Path)
    b.add_argument("rules", type=Path)
    b.add_argument("version", type=int)
    b.add_argument("out", type=Path)
    b.add_argument("--valid-days", type=int, default=30)
    a = ap.parse_args()
    if a.cmd == "keygen":
        keygen(a.private, a.public)
    else:
        build(a.private, a.rules, a.version, a.out, a.valid_days)


if __name__ == "__main__":
    main()
