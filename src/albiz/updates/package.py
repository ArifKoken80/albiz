"""Signed rule package format and verification.

A package is a ZIP file:

    manifest.json   UpdateManifest (package name, monotonic version, expiry, file hashes)
    manifest.sig    {"key_id": "...", "signature": "<base64 Ed25519 over manifest.json>"}
    files/...       payload: *.yar rule files and *.sha256.txt indicator lists

Trust comes only from the Ed25519 signature by a key bundled in ALBIZ
(``albiz/data/keys/*.pub``). TLS, file names and download location are never trusted.
Verification is strict: unknown key, bad signature, wrong package name, expiry,
an unlisted, missing or modified file, path tricks, symlinks or oversized
content all reject the whole package.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import stat
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from importlib import resources

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import ValidationError

from albiz import __version__
from albiz.domain.models import UpdateManifest, utc_now

PACKAGE_NAME = "albiz-rules"
MANIFEST = "manifest.json"
SIGNATURE = "manifest.sig"
PAYLOAD_PREFIX = "files/"
PAYLOAD_SUFFIXES = (".yar", ".sha256.txt")
MAX_PACKAGE_BYTES = 50 * 1024 * 1024
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_TOTAL_BYTES = 100 * 1024 * 1024
MAX_FILES = 500
MAX_MANIFEST_BYTES = 1024 * 1024


class PackageError(Exception):
    """The package must not be used. The message says why."""


@dataclass(frozen=True)
class VerifiedPackage:
    manifest: UpdateManifest
    key_id: str
    sha256: str  # of the whole ZIP
    files: dict[str, bytes] = field(default_factory=dict)  # payload name (no prefix) -> bytes

    @property
    def label(self) -> str:
        return f"signed package v{self.manifest.version}, key {self.key_id[:8]}"


def key_id(public_key: Ed25519PublicKey) -> str:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    raw = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def parse_public_key(text: str) -> Ed25519PublicKey:
    raw = base64.b64decode(text.strip(), validate=True)
    if len(raw) != 32:
        raise ValueError("an Ed25519 public key is 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def bundled_trust_anchors() -> dict[str, Ed25519PublicKey]:
    """Public keys shipped inside the ALBIZ build. Keys on the USB stick are ignored."""
    anchors: dict[str, Ed25519PublicKey] = {}
    for entry in resources.files("albiz.data.keys").iterdir():
        if entry.name.endswith(".pub"):
            k = parse_public_key(entry.read_text(encoding="ascii"))
            anchors[key_id(k)] = k
    return anchors


def version_tuple(v: str) -> tuple[int, ...]:
    """'0.1.0.dev0' -> (0, 1, 0). Only leading numeric components count."""
    out = []
    for part in v.split("."):
        m = re.match(r"\d+", part)
        if not m:
            break
        out.append(int(m.group()))
        if m.group() != part:
            break
    return tuple(out)


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    return stat.S_ISLNK(info.external_attr >> 16)


def _read(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    # file_size in the header can lie; never read more than the limit
    with zf.open(info) as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise PackageError(f"{info.filename} is larger than allowed")
    return data


def verify_package(
    data: bytes,
    anchors: dict[str, Ed25519PublicKey],
    now: datetime | None = None,
    albiz_version: str = __version__,
) -> VerifiedPackage:
    if len(data) > MAX_PACKAGE_BYTES:
        raise PackageError("package is larger than 50 MB")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise PackageError("not a valid ZIP file") from exc

    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if len(infos) > MAX_FILES:
            raise PackageError("too many files in package")
        by_name: dict[str, zipfile.ZipInfo] = {}
        for i in infos:
            name = i.filename
            if name in by_name:
                raise PackageError(f"duplicate entry {name}")
            if (
                name.startswith(("/", "\\"))
                or "\\" in name
                or ":" in name
                or ".." in name.split("/")
            ):
                raise PackageError(f"unsafe path in package: {name!r}")
            if _is_symlink(i):
                raise PackageError(f"symbolic link in package: {name}")
            by_name[name] = i

        if MANIFEST not in by_name or SIGNATURE not in by_name:
            raise PackageError("manifest.json or manifest.sig missing")
        manifest_bytes = _read(zf, by_name[MANIFEST], MAX_MANIFEST_BYTES)
        try:
            sig = json.loads(_read(zf, by_name[SIGNATURE], 4096))
            kid = str(sig["key_id"])
            signature = base64.b64decode(sig["signature"], validate=True)
        except (ValueError, KeyError, TypeError) as exc:
            raise PackageError("manifest.sig is malformed") from exc

        key = anchors.get(kid)
        if key is None:
            raise PackageError(f"signed by an untrusted key ({kid[:16]})")
        try:
            key.verify(signature, manifest_bytes)
        except InvalidSignature as exc:
            raise PackageError("signature is not valid: the manifest was modified") from exc

        # Only now, after the signature check, is the manifest content looked at.
        try:
            manifest = UpdateManifest.model_validate_json(manifest_bytes)
        except ValidationError as exc:
            raise PackageError(f"manifest is invalid: {exc.errors()[0]['msg']}") from exc
        if manifest.package_name != PACKAGE_NAME:
            raise PackageError(f"not an ALBIZ rule package ({manifest.package_name})")
        if manifest.is_expired(now or utc_now()):
            raise PackageError("package has expired; get a current one")
        if version_tuple(albiz_version) < version_tuple(manifest.min_albiz_version):
            raise PackageError(f"package needs ALBIZ {manifest.min_albiz_version} or newer")

        listed = {f.path: f for f in manifest.files}
        payload = {n for n in by_name if n not in (MANIFEST, SIGNATURE)}
        expected = {PAYLOAD_PREFIX + p for p in listed}
        if payload != expected:
            extra = sorted(payload - expected)
            missing = sorted(expected - payload)
            raise PackageError(
                f"files do not match the manifest (extra {extra}, missing {missing})"
            )

        files: dict[str, bytes] = {}
        total = 0
        for path, entry in listed.items():
            if not path.endswith(PAYLOAD_SUFFIXES) or "/" in path:
                raise PackageError(f"unsupported payload file {path}")
            blob = _read(zf, by_name[PAYLOAD_PREFIX + path], MAX_FILE_BYTES)
            total += len(blob)
            if total > MAX_TOTAL_BYTES:
                raise PackageError("package content is larger than allowed")
            if len(blob) != entry.size or hashlib.sha256(blob).hexdigest() != entry.sha256:
                raise PackageError(f"{path} does not match its hash in the manifest")
            try:
                blob.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise PackageError(f"{path} is not UTF-8 text") from exc
            files[path] = blob

    return VerifiedPackage(manifest, kid, hashlib.sha256(data).hexdigest(), files)
