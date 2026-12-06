"""Signed rule packages (Phase 12). Ephemeral test keys only; the real private key
is never used or needed by tests."""

from __future__ import annotations

import base64
import io
import json
import urllib.request
import zipfile
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from albiz.domain.models import utc_now
from albiz.updates.online import fetch_latest
from albiz.updates.package import (
    PackageError,
    bundled_trust_anchors,
    key_id,
    verify_package,
    version_tuple,
)
from albiz.updates.signing import build_package
from albiz.updates.store import RuleStore

RULE = b'rule pkg_marker { strings: $a = "ALBIZ-PKG-TEST-7f3c" condition: $a }\n'
IOC = b"a" * 64 + b" pkg-test-indicator\n"


@pytest.fixture
def key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def anchors(key: Ed25519PrivateKey) -> dict[str, Any]:
    return {key_id(key.public_key()): key.public_key()}


def pkg(key: Ed25519PrivateKey, version: int = 1, **kw: Any) -> bytes:
    files = kw.pop("files", {"marker.yar": RULE, "extra.sha256.txt": IOC})
    return build_package(files, version, key, **kw)


def rezip(data: bytes, change: dict[str, bytes | None]) -> bytes:
    src = zipfile.ZipFile(io.BytesIO(data))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        for n in src.namelist():
            if n in change:
                if change[n] is not None:
                    zf.writestr(n, change[n])  # type: ignore[arg-type]
            else:
                zf.writestr(n, src.read(n))
        for n, b in change.items():
            if n not in src.namelist() and b is not None:
                zf.writestr(n, b)
    return out.getvalue()


class TestVerify:
    def test_valid(self, key: Ed25519PrivateKey, anchors: dict[str, Any]) -> None:
        v = verify_package(pkg(key), anchors)
        assert v.manifest.version == 1 and set(v.files) == {"marker.yar", "extra.sha256.txt"}

    def test_untrusted_key(self, key: Ed25519PrivateKey) -> None:
        other = Ed25519PrivateKey.generate()
        with pytest.raises(PackageError, match="untrusted key"):
            verify_package(pkg(key), {key_id(other.public_key()): other.public_key()})

    def test_forged_signature_with_trusted_key_id(
        self, key: Ed25519PrivateKey, anchors: dict[str, Any]
    ) -> None:
        evil = Ed25519PrivateKey.generate()
        data = pkg(evil)
        sig = json.loads(zipfile.ZipFile(io.BytesIO(data)).read("manifest.sig"))
        sig["key_id"] = key_id(key.public_key())
        with pytest.raises(PackageError, match="signature is not valid"):
            verify_package(rezip(data, {"manifest.sig": json.dumps(sig).encode()}), anchors)

    def test_modified_manifest(self, key: Ed25519PrivateKey, anchors: dict[str, Any]) -> None:
        data = pkg(key)
        m = zipfile.ZipFile(io.BytesIO(data)).read("manifest.json")
        tampered = m.replace(b'"version": 1', b'"version": 99')
        with pytest.raises(PackageError, match="signature"):
            verify_package(rezip(data, {"manifest.json": tampered}), anchors)

    def test_modified_payload(self, key: Ed25519PrivateKey, anchors: dict[str, Any]) -> None:
        data = rezip(pkg(key), {"files/marker.yar": b"rule x { condition: false }"})
        with pytest.raises(PackageError, match="does not match its hash"):
            verify_package(data, anchors)

    @pytest.mark.parametrize(
        "change",
        [
            {"files/evil.yar": b"rule e { condition: true }"},
            {"files/marker.yar": None},
            {"../escape.txt": b"x"},
        ],
    )
    def test_file_set_must_match(
        self, key: Ed25519PrivateKey, anchors: dict[str, Any], change: dict[str, bytes | None]
    ) -> None:
        with pytest.raises(PackageError):
            verify_package(rezip(pkg(key), change), anchors)

    def test_symlink_rejected(self, key: Ed25519PrivateKey, anchors: dict[str, Any]) -> None:
        src = zipfile.ZipFile(io.BytesIO(pkg(key)))
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as zf:
            for n in src.namelist():
                zf.writestr(n, src.read(n))
            link = zipfile.ZipInfo("files/link.yar")
            link.external_attr = 0o120777 << 16
            zf.writestr(link, "C:/Windows/System32/config/SAM")
        with pytest.raises(PackageError, match="symbolic link"):
            verify_package(out.getvalue(), anchors)

    def test_expired(self, key: Ed25519PrivateKey, anchors: dict[str, Any]) -> None:
        with pytest.raises(PackageError, match="expired"):
            verify_package(pkg(key), anchors, now=utc_now() + timedelta(days=31))

    def test_wrong_name_and_version(self, key: Ed25519PrivateKey, anchors: dict[str, Any]) -> None:
        with pytest.raises(PackageError, match="not an ALBIZ rule package"):
            verify_package(pkg(key, package_name="other"), anchors)
        with pytest.raises(PackageError, match="needs ALBIZ"):
            verify_package(pkg(key, min_albiz_version="9.0"), anchors)

    def test_not_zip_and_oversize(self, anchors: dict[str, Any]) -> None:
        with pytest.raises(PackageError, match="ZIP"):
            verify_package(b"hello", anchors)
        with pytest.raises(PackageError, match="larger"):
            verify_package(b"0" * (50 * 1024 * 1024 + 1), anchors)

    def test_unsupported_payload_type(
        self, key: Ed25519PrivateKey, anchors: dict[str, Any]
    ) -> None:
        with pytest.raises(PackageError, match="unsupported"):
            verify_package(pkg(key, files={"run.exe": b"MZ"}), anchors)

    def test_version_tuple(self) -> None:
        assert version_tuple("0.1.0.dev0") == (0, 1, 0)
        assert version_tuple("1.2") < version_tuple("1.10")

    def test_bundled_anchor_loads(self) -> None:
        anchors = bundled_trust_anchors()
        assert len(anchors) >= 1 and all(len(k) == 16 for k in anchors)


class TestStore:
    def test_install_load_merge(
        self, key: Ed25519PrivateKey, anchors: dict[str, Any], tmp_path: Path
    ) -> None:
        store = RuleStore(tmp_path, anchors)
        assert store.load().package is None
        store.install(pkg(key), "test")
        active = store.load()
        assert active.package is not None and "signed package v1" in active.label
        names = {s.namespace for s in active.rule_set.sources}
        assert "pkg_marker" in names and "albiz_test" in names  # bundled kept
        assert "a" * 64 in active.rule_set.sha256_iocs
        assert "INSTALLED" in (tmp_path / "updates.log").read_text(encoding="utf-8")

    def test_package_rule_detects(
        self, key: Ed25519PrivateKey, anchors: dict[str, Any], tmp_path: Path
    ) -> None:
        from albiz.detection.yara_engine import YaraEngine

        store = RuleStore(tmp_path, anchors)
        store.install(pkg(key), "test")
        sample = tmp_path / "sample.bin"
        sample.write_bytes(b"xx ALBIZ-PKG-TEST-7f3c yy")
        matches = YaraEngine(store.load().rule_set).scan_file(sample)
        assert any(m.namespace == "pkg_marker" for m in matches)

    def test_anti_rollback(
        self, key: Ed25519PrivateKey, anchors: dict[str, Any], tmp_path: Path
    ) -> None:
        store = RuleStore(tmp_path, anchors)
        store.install(pkg(key, 5), "test")
        for v in (5, 4):
            with pytest.raises(PackageError, match="anti-rollback"):
                store.install(pkg(key, v), "test")
        store.install(pkg(key, 6), "test")
        assert store.load().package.manifest.version == 6  # type: ignore[union-attr]
        assert "REJECTED" in (tmp_path / "updates.log").read_text(encoding="utf-8")

    def test_non_compiling_rules_rejected(
        self, key: Ed25519PrivateKey, anchors: dict[str, Any], tmp_path: Path
    ) -> None:
        store = RuleStore(tmp_path, anchors)
        with pytest.raises(PackageError, match="compile"):
            store.install(pkg(key, files={"bad.yar": b"rule { nope"}), "test")
        assert store.load().package is None

    def test_include_disabled(
        self, key: Ed25519PrivateKey, anchors: dict[str, Any], tmp_path: Path
    ) -> None:
        inc = b'include "C:/Windows/win.ini"\nrule i { condition: true }\n'
        with pytest.raises(PackageError, match="compile"):
            RuleStore(tmp_path, anchors).install(pkg(key, files={"i.yar": inc}), "test")

    def test_tampered_install_falls_back(
        self, key: Ed25519PrivateKey, anchors: dict[str, Any], tmp_path: Path
    ) -> None:
        store = RuleStore(tmp_path, anchors)
        store.install(pkg(key), "test")
        z = tmp_path / "packages" / "albiz-rules-1.zip"
        z.write_bytes(rezip(z.read_bytes(), {"files/marker.yar": b"rule x { condition: false }"}))
        active = store.load()
        assert active.package is None and "rejected" in active.label
        assert active.problem and "hash" in active.problem

    def test_expired_install_falls_back(
        self, key: Ed25519PrivateKey, anchors: dict[str, Any], tmp_path: Path
    ) -> None:
        store = RuleStore(tmp_path, anchors)
        store.install(pkg(key, valid_days=1), "test")
        active = store.load(now=utc_now() + timedelta(days=2))
        assert active.package is None and "expired" in (active.problem or "")

    def test_older_file_swapped_in(
        self, key: Ed25519PrivateKey, anchors: dict[str, Any], tmp_path: Path
    ) -> None:
        store = RuleStore(tmp_path, anchors)
        old = pkg(key, 1)
        store.install(pkg(key, 2), "test")
        (tmp_path / "packages" / "albiz-rules-2.zip").write_bytes(old)
        assert "older" in (store.load().problem or "")

    def test_state_path_injection(self, anchors: dict[str, Any], tmp_path: Path) -> None:
        (tmp_path / "state.json").write_text(
            json.dumps({"highest_version": 1, "active": "..\\..\\evil.zip"}), encoding="utf-8"
        )
        assert "invalid" in (RuleStore(tmp_path, anchors).load().problem or "")

    def test_loose_rule_files_ignored(self, anchors: dict[str, Any], tmp_path: Path) -> None:
        (tmp_path / "evil.yar").write_text("rule e { condition: true }", encoding="utf-8")
        rs = RuleStore(tmp_path, anchors).load().rule_set
        assert all("evil" not in s.filename for s in rs.sources)


class _Resp(io.BytesIO):
    def __enter__(self) -> _Resp:
        return self

    def __exit__(self, *a: object) -> None:
        self.close()


class TestOnline:
    def test_https_only(self) -> None:
        with pytest.raises(PackageError, match="HTTPS"):
            fetch_latest("http://example.invalid/")

    def test_fetch_and_size_cap(self) -> None:
        seen: list[str] = []

        def fake(req: urllib.request.Request, timeout: float) -> _Resp:
            seen.append(req.full_url)
            return _Resp(b"PK-data")

        assert fetch_latest("https://updates.example.invalid/albiz/", open_url=fake) == b"PK-data"
        assert seen == ["https://updates.example.invalid/albiz/albiz-rules-latest.zip"]

        def huge(req: urllib.request.Request, timeout: float) -> _Resp:
            return _Resp(b"0" * (50 * 1024 * 1024 + 10))

        with pytest.raises(PackageError, match="larger"):
            fetch_latest("https://updates.example.invalid", open_url=huge)


class TestPage:
    def test_import_good_and_bad(
        self, qtbot: Any, key: Ed25519PrivateKey, anchors: dict[str, Any], tmp_path: Path
    ) -> None:
        from albiz.ui.pages.updates import UpdatesPage

        store = RuleStore(tmp_path / "rules", anchors)
        page = UpdatesPage(store)
        qtbot.addWidget(page)
        assert page.package.value.text() == "None"  # type: ignore[attr-defined]
        assert not page.online_btn.isEnabled()
        bad = tmp_path / "bad.zip"
        bad.write_bytes(pkg(Ed25519PrivateKey.generate()))
        assert not page.import_file(bad) and "untrusted" in page.status.text()
        good = tmp_path / "good.zip"
        good.write_bytes(pkg(key, 3))
        assert page.import_file(good)
        assert page.package.value.text() == "v3"  # type: ignore[attr-defined]


def test_signature_format_is_base64(key: Ed25519PrivateKey) -> None:
    sig = json.loads(zipfile.ZipFile(io.BytesIO(pkg(key))).read("manifest.sig"))
    assert len(base64.b64decode(sig["signature"])) == 64
