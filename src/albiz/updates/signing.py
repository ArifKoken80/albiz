"""Building and signing rule packages. Used by tools/sign_package.py and tests only.

The private key never ships with ALBIZ and must never be stored in the repository.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import zipfile
from datetime import timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from albiz.domain.models import PackageFile, UpdateManifest, utc_now
from albiz.updates.package import MANIFEST, PACKAGE_NAME, PAYLOAD_PREFIX, SIGNATURE, key_id


def public_key_text(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def build_package(
    files: dict[str, bytes],
    version: int,
    private_key: Ed25519PrivateKey,
    valid_days: int = 30,
    min_albiz_version: str = "0.1.0",
    package_name: str = PACKAGE_NAME,
) -> bytes:
    now = utc_now()
    manifest = UpdateManifest(
        package_name=package_name,
        version=version,
        created_at=now,
        expires_at=now + timedelta(days=valid_days),
        min_albiz_version=min_albiz_version,
        files=tuple(
            PackageFile(path=n, sha256=hashlib.sha256(b).hexdigest(), size=len(b))
            for n, b in sorted(files.items())
        ),
    )
    manifest_bytes = manifest.model_dump_json(indent=1).encode("utf-8")
    sig = {
        "key_id": key_id(private_key.public_key()),
        "signature": base64.b64encode(private_key.sign(manifest_bytes)).decode("ascii"),
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(MANIFEST, manifest_bytes)
        zf.writestr(SIGNATURE, json.dumps(sig))
        for n, b in sorted(files.items()):
            zf.writestr(PAYLOAD_PREFIX + n, b)
    return buf.getvalue()
