"""Optional online check: download the latest package over HTTPS.

HTTPS protects the transfer only. The downloaded bytes go through exactly the same
signature verification as an offline package; a compromised server cannot make
ALBIZ accept rules that are not signed by a bundled key.
"""

from __future__ import annotations

import urllib.request
from collections.abc import Callable
from typing import Any

from albiz import __version__
from albiz.updates.package import MAX_PACKAGE_BYTES, PackageError

LATEST = "albiz-rules-latest.zip"


class _NoRedirectToHttp(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str):  # type: ignore[no-untyped-def]
        if not newurl.lower().startswith("https://"):
            raise PackageError("refusing redirect away from HTTPS")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _default_open(req: urllib.request.Request, timeout: float) -> Any:
    opener = urllib.request.build_opener(_NoRedirectToHttp)
    return opener.open(req, timeout=timeout)


def fetch_latest(
    endpoint: str,
    timeout: float = 30,
    open_url: Callable[[urllib.request.Request, float], Any] = _default_open,
) -> bytes:
    if not endpoint.lower().startswith("https://"):
        raise PackageError("update endpoint must use HTTPS")
    url = endpoint.rstrip("/") + "/" + LATEST
    req = urllib.request.Request(url, headers={"User-Agent": f"ALBIZ-updater/{__version__}"})  # noqa: S310
    with open_url(req, timeout) as resp:
        data: bytes = resp.read(MAX_PACKAGE_BYTES + 1)
    if len(data) > MAX_PACKAGE_BYTES:
        raise PackageError("download is larger than 50 MB")
    return data
